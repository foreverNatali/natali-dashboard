/* ============================================================================
   МОДУЛЬ АВТОРИЗАЦИИ, КОНФЛИКТОУСТОЙЧИВОЙ СИНХРОНИЗАЦИИ И ЗАЩИТЫ (sync.js)
   ============================================================================
   1. Обязательная авторизация Google: до проверки владельца в Firestore дашборд
      полностью скрыт (body.auth-locked), личные данные не загружаются.
   2. Сохранение сессии (browserLocalPersistence): на iPhone, iPad и MacBook не
      нужно входить заново при следующих посещениях.
   3. В коде НЕТ email и UID владельца — проверка прав выполняется на сервере
      Firebase Security Rules (посторонний аккаунт получает отказ и разлогинивается).
   4. Защита от потери данных и перезаписи старыми вкладками: посекционные,
      помесячные и подневные метки времени (_ts) + транзакции Firestore.
   5. Никаких постоянных секретных ключей в localStorage: прокси Oura проверяет
      короткоживущий Firebase ID Token владельца.
   6. При выходе («Выйти»): мгновенная блокировка экрана, обнуление памяти и
      полная очистка приватного кеша и токенов.
   ============================================================================ */

const GSHEET_TOKEN_KEY = 'natali_gsheet_oauth_session_v1';
const LEGACY_KEYS = [
  'natali_sync_overrides_v1',
  'natali_gsheet_oauth_v1',
  'natali_lifehub_2027_clean_v1',
  'natali_lifehub_2027_v1'
];
const CLIENT_ID = 'cl_' + Math.random().toString(36).slice(2, 10);

const bridge = window.NataliBridge;

// Сразу очищаем любые старые ключи настроек, если они оставались от прошлых версий
try {
  localStorage.removeItem('natali_sync_overrides_v1');
} catch (e) {}

function getBaseConfig() {
  const base = window.NATALI_CONFIG || {};
  const st = bridge ? bridge.getState() : {};
  const gs = Object.assign(
    {
      spreadsheetId: '',
      sheets: { debts: 'Долги', ledger: 'Доходы и расходы', game: 'Игра +10% к доходу' }
    },
    base.googleSheets || {}
  );
  gs.spreadsheetId = String(st.spreadsheetId || gs.spreadsheetId || '').trim();
  const ouraUrl = String(st.ouraProxyUrl || (base.oura && base.oura.proxyUrl) || '').trim();
  return {
    firebase: base.firebase || {},
    googleSheets: gs,
    oura: { proxyUrl: ouraUrl },
    useFirebaseStorage: Boolean(base.useFirebaseStorage)
  };
}

function isFirebaseConfigured(cfg) {
  return Boolean(cfg && cfg.firebase && cfg.firebase.apiKey && cfg.firebase.projectId && cfg.firebase.appId);
}

function isStateEmpty(st) {
  if (!st) return true;
  const noGoals = !Array.isArray(st.goals) || st.goals.length === 0;
  const noWeights = !Array.isArray(st.weights) || st.weights.length === 0;
  const noLoans = !Array.isArray(st.loans) || st.loans.every(l => !l.start);
  const noCash = !st.cashNow || (!st.cashNow.cards && !st.cashNow.usdCash && !st.cashNow.usdCard);
  return noGoals && noWeights && noLoans && noCash && !st.gameBase;
}

/* ============================================================================
   УПРАВЛЕНИЕ ЭКРАНОМ ОБЯЗАТЕЛЬНОЙ АВТОРИЗАЦИИ (AUTH GATE)
   ============================================================================ */
function setAuthGateState({ locked, message, showSignInButton }) {
  if (locked) {
    document.body.classList.add('auth-locked');
  } else {
    document.body.classList.remove('auth-locked');
  }
  const msgEl = document.getElementById('authGateStatus');
  if (msgEl && message) msgEl.textContent = message;
  const btnEl = document.getElementById('authGateSignInBtn');
  if (btnEl) {
    btnEl.style.display = showSignInButton ? 'inline-flex' : 'none';
    btnEl.style.justifyContent = 'center';
  }
}

/* ============================================================================
   ПОСЕКЦИОННЫЕ МЕТКИ ВРЕМЕНИ (_ts) ПРОТИВ ПЕРЕЗАПИСИ УСТАРЕВШИМИ ДАННЫМИ
   ============================================================================ */
let lastSectionHashes = {};
const syncedPhotoIds = new Set();
let photosLoadedFromServer=false;

function stableHash(val) {
  try {
    return JSON.stringify(val === undefined ? null : val);
  } catch (e) {
    return '';
  }
}

function splitDayLog(log) {
  const day = {...(log || {})}, nutrition = {}, oura = {};
  ['protein','calories','nutritionSource','proteinEntered','caloriesEntered','proteinImported','caloriesImported','proteinPartial','caloriesPartial'].forEach(k => { if (k in day) nutrition[k] = day[k]; delete day[k]; });
  ['steps','stepsSource','sleepTicks','sleepDuration','sleepDeepRem','sleepDeep','sleepRem','sleepHrv'].forEach(k => { if (k in day) oura[k] = day[k]; delete day[k]; });
  return {day,nutrition,oura};
}

function computeSectionHashes(st) {
  const h = {
    theme: stableHash(st.theme),
    wheel: stableHash(st.wheel),
    paidThroughIdx: stableHash(st.paidThroughIdx),
    cashNow: stableHash(st.cashNow),
    loans: stableHash([bridge ? bridge.getLoans() : st.loans, st.avalancheMilestones]),
    game: stableHash([st.gameBase, st.gameShowAll, st.gameMonths]),
    ledgerMonthIdx: stableHash(st.ledgerMonthIdx),
    goals: stableHash(st.goals),
    weights: stableHash([st.weights, st.weightStart]),
    photoEdits: stableHash([st.progPhotos, st.dreamPhotos]),
    settings: stableHash([st.spreadsheetId || '', st.ouraProxyUrl || ''])
  };
  const logs = st.dailyLogs || {};
  Object.keys(logs).forEach((dk) => {
    const {day, nutrition, oura} = splitDayLog(logs[dk]);
    h['day_' + dk] = stableHash(day);
    h['nutrition_' + dk] = stableHash(nutrition);
    h['oura_' + dk] = stableHash(oura);
  });
  const lbm = st.ledgerByMonth || {};
  Object.keys(lbm).forEach((mk) => {
    h['ledger_' + mk] = stableHash(lbm[mk]);
  });
  return h;
}

function snapshotCurrentHashes() {
  if (!bridge) return;
  lastSectionHashes = computeSectionHashes(bridge.getState());
}

function stampModifiedSections() {
  if (!bridge) return [];
  const st = bridge.getState();
  if (!st._ts || typeof st._ts !== 'object') st._ts = {};
  const now = Date.now();
  const nextHashes = computeSectionHashes(st);
  const changedKeys = [];

  Object.keys(nextHashes).forEach((k) => {
    if (lastSectionHashes[k] !== nextHashes[k]) {
      st._ts[k] = now;
      changedKeys.push(k);
    }
  });
  lastSectionHashes = nextHashes;
  return changedKeys;
}

function mergeStatesByTimestamp(localSt, remoteSt) {
  const lTs = (localSt && localSt._ts && typeof localSt._ts === 'object') ? localSt._ts : {};
  const rTs = (remoteSt && remoteSt._ts && typeof remoteSt._ts === 'object') ? remoteSt._ts : {};
  const mergedTs = Object.assign({}, rTs);
  const out = {};

  const pick = (tsKey, localVal, remoteVal, fallbackVal) => {
    const lt = Number(lTs[tsKey]) || 0;
    const rt = Number(rTs[tsKey]) || 0;
    if ((lt > rt || remoteVal === undefined) && localVal !== undefined) {
      if (lt > 0) mergedTs[tsKey] = lt;
      return localVal;
    }
    if (rt > 0) mergedTs[tsKey] = rt;
    return remoteVal !== undefined ? remoteVal : (localVal !== undefined ? localVal : fallbackVal);
  };

  out.theme = pick('theme', localSt.theme, remoteSt.theme, 'dark');
  out.wheel = pick('wheel', localSt.wheel, remoteSt.wheel, []);
  out.paidThroughIdx = pick('paidThroughIdx', localSt.paidThroughIdx, remoteSt.paidThroughIdx, -1);
  out.cashNow = pick('cashNow', localSt.cashNow, remoteSt.cashNow, { cards: 0, usdCash: 0, usdCard: 0 });

  const useLocalLoans = (Number(lTs.loans) || 0) > (Number(rTs.loans) || 0) || remoteSt.loans === undefined;
  out.loans = useLocalLoans
    ? (bridge ? bridge.getLoans().map(l => Object.assign({}, l)) : (localSt.loans || []))
    : (remoteSt.loans || localSt.loans || []);
  out.avalancheMilestones = useLocalLoans
    ? (localSt.avalancheMilestones || {})
    : (remoteSt.avalancheMilestones || localSt.avalancheMilestones || {});
  if (Math.max(Number(lTs.loans) || 0, Number(rTs.loans) || 0) > 0) {
    mergedTs.loans = Math.max(Number(lTs.loans) || 0, Number(rTs.loans) || 0);
  }

  const useLocalGame = (Number(lTs.game) || 0) > (Number(rTs.game) || 0) || remoteSt.gameMonths === undefined;
  out.gameBase = Number(useLocalGame ? localSt.gameBase : (remoteSt.gameBase ?? localSt.gameBase)) || 0;
  out.gameShowAll = Boolean(useLocalGame ? localSt.gameShowAll : (remoteSt.gameShowAll ?? localSt.gameShowAll));
  out.gameMonths = (useLocalGame ? localSt.gameMonths : remoteSt.gameMonths) || localSt.gameMonths || [];
  if (Math.max(Number(lTs.game) || 0, Number(rTs.game) || 0) > 0) {
    mergedTs.game = Math.max(Number(lTs.game) || 0, Number(rTs.game) || 0);
  }

  out.ledgerMonthIdx = Number(pick('ledgerMonthIdx', localSt.ledgerMonthIdx, remoteSt.ledgerMonthIdx, 3)) || 0;
  out.goals = pick('goals', localSt.goals, remoteSt.goals, []);

  const useLocalWeights = (Number(lTs.weights) || 0) > (Number(rTs.weights) || 0) || remoteSt.weights === undefined;
  out.weights = (useLocalWeights ? localSt.weights : remoteSt.weights) || [];
  out.weightStart = Number(useLocalWeights ? localSt.weightStart : (remoteSt.weightStart ?? localSt.weightStart)) || 0;
  if (Math.max(Number(lTs.weights) || 0, Number(rTs.weights) || 0) > 0) {
    mergedTs.weights = Math.max(Number(lTs.weights) || 0, Number(rTs.weights) || 0);
  }

  out.spreadsheetId = pick('settings', localSt.spreadsheetId, remoteSt.spreadsheetId, '');
  out.ouraProxyUrl = pick('settings', localSt.ouraProxyUrl, remoteSt.ouraProxyUrl, '');
  if (Math.max(Number(lTs.settings) || 0, Number(rTs.settings) || 0) > 0) {
    mergedTs.settings = Math.max(Number(lTs.settings) || 0, Number(rTs.settings) || 0);
  }

  // Помесячное слияние Доходов и расходов
  const mergedLbm = {};
  const lLbm = localSt.ledgerByMonth || {};
  const rLbm = remoteSt.ledgerByMonth || {};
  const allMonths = new Set([...Object.keys(rLbm), ...Object.keys(lLbm)]);
  allMonths.forEach((mk) => {
    const tk = 'ledger_' + mk;
    const lt = Number(lTs[tk]) || 0;
    const rt = Number(rTs[tk]) || 0;
    if (lLbm[mk] !== undefined && (rLbm[mk] === undefined || lt > rt)) {
      mergedLbm[mk] = lLbm[mk];
      if (lt > 0) mergedTs[tk] = lt;
    } else if (rLbm[mk] !== undefined) {
      mergedLbm[mk] = rLbm[mk];
      if (rt > 0) mergedTs[tk] = rt;
    }
  });
  out.ledgerByMonth = mergedLbm;
  const ledgerMonths = bridge ? bridge.getLedgerMonths() : [];
  const activeM = ledgerMonths[out.ledgerMonthIdx] || { key: '2026-12' };
  out.ledger = mergedLbm[activeM.key] || remoteSt.ledger || localSt.ledger || [];

  // Подневное слияние ежедневных логов (вода, белок, калории, шаги, сон, привычки, инсайт)
  const mergedLogs = {};
  const lLogs = localSt.dailyLogs || {};
  const rLogs = remoteSt.dailyLogs || {};
  const allDays = new Set([...Object.keys(rLogs), ...Object.keys(lLogs)]);
  allDays.forEach((dk) => {
    const local = splitDayLog(lLogs[dk]), remote = splitDayLog(rLogs[dk]);
    let log = {};
    for (const [part,prefix] of [['day','day_'],['nutrition','nutrition_'],['oura','oura_']]) {
      const tk = prefix + dk;
      // Old clients had only a per-day clock; use it for migration.
      const lt = Number(lTs[tk] ?? lTs['day_'+dk]) || 0;
      const rt = Number(rTs[tk] ?? rTs['day_'+dk]) || 0;
      const l = local[part], r = remote[part];
      const hasL=Object.keys(l).length>0, hasR=Object.keys(r).length>0;
      const useLocal=hasL && (!hasR || lt>rt);
      Object.assign(log,useLocal?l:r);
      if (Math.max(lt,rt)>0) mergedTs[tk]=Math.max(lt,rt);
    }
    mergedLogs[dk]=log;
  });
  out.dailyLogs = mergedLogs;
  out._ts = mergedTs;

  return out;
}

/* ============================================================================
   ПАРСЕРЫ GOOGLE ТАБЛИЦЫ («ФИНАНСЫ И ДОЛГИ»)
   ============================================================================ */
function parseRuNumber(val) {
  if (typeof val === 'number') return isFinite(val) ? val : 0;
  if (val === null || val === undefined) return 0;
  const cleaned = String(val)
    .replace(/[₽$€%\s\u00a0]/g, '')
    .replace(/,/g, '.')
    .replace(/[^0-9.\-]/g, '');
  if (!cleaned || cleaned === '-' || cleaned === '.') return 0;
  const n = parseFloat(cleaned);
  return isFinite(n) ? n : 0;
}

function parseRateValue(raw) {
  if (raw === null || raw === undefined || String(raw).trim() === '') {
    return { rateStr: '0%', apr: 0 };
  }
  const s = String(raw).trim();
  const hasPct = s.includes('%');
  const num = parseRuNumber(s);
  if (num <= 0) return { rateStr: '0%', apr: 0 };
  let apr = num;
  let pctDisp = num;
  if (hasPct || num > 1) {
    apr = num / 100;
    pctDisp = num;
  } else {
    apr = num;
    pctDisp = Math.round(num * 10000) / 100;
  }
  return { rateStr: String(pctDisp).replace('.', ',') + '%', apr };
}

const MONTH_ALIASES = [
  { mIdx: '09', short: 'Сен', match: ['сен', 'сент', 'sep', '.09', '-09'] },
  { mIdx: '10', short: 'Окт', match: ['окт', 'oct', '.10', '-10'] },
  { mIdx: '11', short: 'Ноя', match: ['ноя', 'нояб', 'nov', '.11', '-11'] },
  { mIdx: '12', short: 'Дек', match: ['дек', 'dec', '.12', '-12'] },
  { mIdx: '01', short: 'Янв', match: ['янв', 'jan', '.01', '-01'] },
  { mIdx: '02', short: 'Фев', match: ['фев', 'февр', 'feb', '.02', '-02'] },
  { mIdx: '03', short: 'Мар', match: ['мар', 'март', 'mar', '.03', '-03'] },
  { mIdx: '04', short: 'Апр', match: ['апр', 'apr', '.04', '-04'] },
  { mIdx: '05', short: 'Май', match: ['май', 'мая', 'may', '.05', '-05'] },
  { mIdx: '06', short: 'Июн', match: ['июн', 'jun', '.06', '-06'] },
  { mIdx: '07', short: 'Июл', match: ['июл', 'jul', '.07', '-07'] },
  { mIdx: '08', short: 'Авг', match: ['авг', 'aug', '.08', '-08'] }
];

function normalizeMonthKey(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s) return null;
  const iso = s.match(/^(202\d)[.\-/](\d{1,2})/);
  if (iso) return `${iso[1]}-${String(iso[2]).padStart(2, '0')}`;
  const yrMatch = s.match(/(2026|2027|2028|\b26\b|\b27\b|\b28\b)/);
  let year = yrMatch ? yrMatch[1] : '';
  if (year.length === 2) year = '20' + year;
  for (const al of MONTH_ALIASES) {
    if (al.match.some(tok => s.includes(tok))) {
      if (!year) year = Number(al.mIdx) >= 9 ? '2026' : '2027';
      return `${year}-${al.mIdx}`;
    }
  }
  return null;
}

function normalizeGameMonthLabel(raw) {
  const key = normalizeMonthKey(raw);
  if (!key) return null;
  const [yr, mm] = key.split('-');
  const al = MONTH_ALIASES.find(x => x.mIdx === mm);
  return al ? `${al.short} ${yr.slice(2)}` : null;
}

function applyDebtsRows(rows) {
  if (!Array.isArray(rows) || !rows.length || !bridge) return false;
  const currentLoans = bridge.getLoans().map(l => Object.assign({}, l));

  let nameCol = 0, balCol = -1, rateCol = -1, payCol = -1, headerRowIdx = -1;
  for (let r = 0; r < Math.min(rows.length, 12); r++) {
    const low = rows[r].map(c => String(c || '').toLowerCase());
    const bIdx = low.findIndex(c => c.includes('остат') || c.includes('долг') || c.includes('сумма') || c.includes('баланс') || c.includes('тело'));
    const pIdx = low.findIndex(c => c.includes('плат') || c.includes('ежемес'));
    const rtIdx = low.findIndex(c => c.includes('ставк') || c.includes('%') || c.includes('проц'));
    if (bIdx !== -1 || pIdx !== -1) {
      headerRowIdx = r;
      const nIdx = low.findIndex(c => c.includes('назв') || c.includes('кредит') || c.includes('банк'));
      if (nIdx !== -1) nameCol = nIdx;
      balCol = bIdx; rateCol = rtIdx; payCol = pIdx;
      break;
    }
  }

  const parsedItems = [];
  let paidMonthsCount = null;
  for (let r = headerRowIdx + 1; r < rows.length; r++) {
    const row = rows[r];
    if (!row || !row.length) continue;
    const joined = row.join(' ').toLowerCase();
    if (joined.includes('закрыто месяц') || joined.includes('оплачено месяц')) {
      const nums = row.map(parseRuNumber).filter(n => n >= 0 && n <= 18);
      if (nums.length) paidMonthsCount = nums[nums.length - 1];
      continue;
    }
    const rawName = String(row[nameCol] || '').trim();
    if (!rawName) continue;
    const lowName = rawName.toLowerCase();
    if (lowName.startsWith('итого') || lowName.startsWith('всего') || lowName.includes('название') || lowName.includes('сетка') || normalizeMonthKey(rawName)) {
      continue;
    }
    let start = 0, rateStr = '0%', apr = 0, basePay = 0;
    if (balCol !== -1 && row[balCol] !== undefined) start = Math.max(0, Math.round(parseRuNumber(row[balCol])));
    if (rateCol !== -1 && row[rateCol] !== undefined) { const rt = parseRateValue(row[rateCol]); rateStr = rt.rateStr; apr = rt.apr; }
    if (payCol !== -1 && row[payCol] !== undefined) basePay = Math.max(0, Math.round(parseRuNumber(row[payCol])));

    if (balCol === -1 && payCol === -1) {
      const rest = row.slice(nameCol + 1).filter(x => String(x).trim() !== '');
      const pctCell = rest.find(x => String(x).includes('%'));
      if (pctCell) { const rt = parseRateValue(pctCell); rateStr = rt.rateStr; apr = rt.apr; }
      const nums = rest.filter(x => !String(x).includes('%')).map(parseRuNumber).filter(n => n > 0);
      if (nums.length >= 2) { start = Math.round(Math.max(nums[0], nums[1])); basePay = Math.round(Math.min(nums[0], nums[1])); }
      else if (nums.length === 1) start = Math.round(nums[0]);
    }
    if (start > 0 || basePay > 0) parsedItems.push({ name: rawName, rate: rateStr, apr, start, basePay });
  }

  let updatedCount = 0;
  if (parsedItems.length > 0) {
    parsedItems.sort((a, b) => b.start - a.start);
    currentLoans.forEach((slot, idx) => {
      const item = parsedItems[idx];
      if (item) {
        slot.name = item.name; slot.rate = item.rate; slot.apr = item.apr; slot.start = item.start; slot.basePay = item.basePay;
        updatedCount++;
      } else {
        slot.start = 0; slot.basePay = 0; slot.apr = 0; slot.rate = '0%';
      }
    });
  }

  let checkedGridIdx = -1, gridMonthCounter = -1;
  for (let r = 0; r < rows.length; r++) {
    const mk = normalizeMonthKey(String(rows[r][0] || ''));
    if (mk && mk >= '2027-01' && mk <= '2028-06') {
      gridMonthCounter++;
      const rowStr = rows[r].join(' ').toLowerCase();
      if (rowStr.includes('✓') || rowStr.includes('✔') || /\b(да|оплач|закрыт|paid|true)\b/.test(rowStr)) checkedGridIdx = gridMonthCounter;
    }
  }

  if (updatedCount > 0) {
    const patch = { loans: currentLoans };
    if (paidMonthsCount !== null) patch.paidThroughIdx = Math.round(paidMonthsCount) - 1;
    else if (checkedGridIdx >= 0) patch.paidThroughIdx = checkedGridIdx;
    bridge.applyExternalState(patch, { persistLocal: true, triggerCloud: true });
    return true;
  }
  return false;
}

function applyLedgerRows(rows) {
  if (!Array.isArray(rows) || !rows.length || !bridge) return false;
  const st = bridge.getState();
  const ledgerMonths = bridge.getLedgerMonths();
  const curMonthObj = ledgerMonths[st.ledgerMonthIdx] || { key: '2026-12' };

  const normalizeGroup = (raw) => {
    const s = String(raw || '').trim().toLowerCase();
    if (s.includes('доход')) return 'Доходы';
    if (s.includes('обязат')) return 'Обязательные';
    if (s.includes('базов')) return 'Базовые';
    if (s.includes('управл')) return 'Управляемые';
    return null;
  };

  let headerIdx = -1, monthCol = -1, grpCol = -1, catCol = -1, planCol = -1, factCol = -1;
  for (let r = 0; r < Math.min(rows.length, 10); r++) {
    const low = rows[r].map(c => String(c || '').toLowerCase());
    const pIdx = low.findIndex(c => c.includes('план'));
    const fIdx = low.findIndex(c => c.includes('факт'));
    if (pIdx !== -1 && fIdx !== -1) {
      headerIdx = r; planCol = pIdx; factCol = fIdx;
      monthCol = low.findIndex(c => c.includes('месяц') || c.includes('период') || c.includes('дата'));
      grpCol = low.findIndex(c => c.includes('групп') || c.includes('тип') || c.includes('блок'));
      catCol = low.findIndex((c, idx) => idx !== monthCol && idx !== grpCol && idx !== planCol && idx !== factCol && (c.includes('категор') || c.includes('статья') || c.includes('назв') || c !== ''));
      if (catCol === -1) catCol = grpCol !== -1 ? grpCol + 1 : 0;
      break;
    }
  }
  if (headerIdx === -1) return false;

  const byMonth = {};
  let currentGrp = 'Базовые', activeMonthKey = curMonthObj.key, counter = 1;
  for (let r = headerIdx + 1; r < rows.length; r++) {
    const row = rows[r];
    if (!row || !row.length) continue;
    const nonEmpty = row.filter(c => String(c || '').trim() !== '');
    if (nonEmpty.length === 1) {
      const maybeG = normalizeGroup(nonEmpty[0]);
      if (maybeG) { currentGrp = maybeG; continue; }
      const maybeM = normalizeMonthKey(nonEmpty[0]);
      if (maybeM) { activeMonthKey = maybeM; continue; }
    }
    if (monthCol !== -1 && row[monthCol]) { const mk = normalizeMonthKey(row[monthCol]); if (mk) activeMonthKey = mk; }
    if (grpCol !== -1 && row[grpCol]) { const g = normalizeGroup(row[grpCol]); if (g) currentGrp = g; }

    const name = String(row[catCol] || '').trim();
    if (!name) continue;
    const nameLow = name.toLowerCase();
    if (nameLow.startsWith('итого') || nameLow.startsWith('всего') || nameLow === 'баланс') continue;
    const inlineGrp = normalizeGroup(name);
    if (inlineGrp && !row[planCol] && !row[factCol]) { currentGrp = inlineGrp; continue; }

    if (!byMonth[activeMonthKey]) byMonth[activeMonthKey] = [];
    byMonth[activeMonthKey].push({
      id: 'l' + (byMonth[activeMonthKey].length + 1),
      grp: currentGrp,
      name,
      plan: Math.max(0, parseRuNumber(row[planCol])),
      fact: Math.max(0, parseRuNumber(row[factCol])),
      inc: currentGrp === 'Доходы'
    });
    counter++;
  }

  if (!Object.keys(byMonth).length || counter === 1) return false;
  const mergedLedgerByMonth = Object.assign({}, st.ledgerByMonth || {}, byMonth);
  const patch = { ledgerByMonth: mergedLedgerByMonth };
  if (mergedLedgerByMonth[curMonthObj.key]) patch.ledger = JSON.parse(JSON.stringify(mergedLedgerByMonth[curMonthObj.key]));
  bridge.applyExternalState(patch, { persistLocal: true, triggerCloud: true });
  return true;
}

function applyGameRows(rows) {
  if (!Array.isArray(rows) || !rows.length || !bridge) return false;
  const st = bridge.getState();
  let newBase = Number(st.gameBase) || 0;

  for (let r = 0; r < Math.min(rows.length, 8); r++) {
    for (let c = 0; c < rows[r].length; c++) {
      const cell = String(rows[r][c] || '').toLowerCase();
      if (cell.includes('база')) {
        const inlineNum = parseRuNumber(cell);
        const nextNum = parseRuNumber(rows[r][c + 1]);
        if (nextNum >= 10000) newBase = nextNum;
        else if (inlineNum >= 10000) newBase = inlineNum;
      }
    }
  }

  let headerIdx = -1, mCol = 0, pCol = 1, fCol = 2;
  for (let r = 0; r < Math.min(rows.length, 10); r++) {
    const low = rows[r].map(c => String(c || '').toLowerCase());
    const mi = low.findIndex(c => c.includes('месяц') || c.includes('период'));
    const pi = low.findIndex(c => c.includes('план'));
    const fi = low.findIndex(c => c.includes('факт'));
    if (pi !== -1 && fi !== -1) { headerIdx = r; if (mi !== -1) mCol = mi; pCol = pi; fCol = fi; break; }
  }

  const gameMonths = JSON.parse(JSON.stringify(st.gameMonths || []));
  let matched = 0;
  for (let r = headerIdx + 1; r < rows.length; r++) {
    const row = rows[r];
    if (!row || !row.length) continue;
    const lbl = normalizeGameMonthLabel(row[mCol]);
    if (!lbl) continue;
    const plan = Math.max(0, parseRuNumber(row[pCol]));
    const fact = Math.max(0, parseRuNumber(row[fCol]));
    const existing = gameMonths.find(g => g.m.toLowerCase() === lbl.toLowerCase());
    if (existing) {
      if (plan > 0) existing.plan = plan;
      existing.fact = fact; existing.d15 = fact; existing.d30 = 0;
      matched++;
    }
  }

  if (matched > 0) {
    if (!newBase && gameMonths[0] && gameMonths[0].plan > 0) newBase = Math.round(gameMonths[0].plan / 1.1);
    bridge.applyExternalState({ gameBase: newBase || st.gameBase || 0, gameMonths }, { persistLocal: true, triggerCloud: true });
    return true;
  }
  return false;
}

/* ============================================================================
   ЗАКРЫТАЯ GOOGLE ТАБЛИЦА (КРАТКОСРОЧНЫЙ СЕССИОННЫЙ ТОКЕН OAUTH2)
   ============================================================================ */
let inMemorySheetsToken = null;

function getSavedGoogleToken() {
  if (inMemorySheetsToken && Date.now() < inMemorySheetsToken.expiresAt) {
    return inMemorySheetsToken.token;
  }
  try {
    const raw = sessionStorage.getItem(GSHEET_TOKEN_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (parsed.expiresAt && Date.now() > parsed.expiresAt) {
      sessionStorage.removeItem(GSHEET_TOKEN_KEY);
      return null;
    }
    inMemorySheetsToken = parsed;
    return parsed.token || null;
  } catch (e) {
    return null;
  }
}

function saveGoogleToken(token, expiresInSec = 3400) {
  if (!token) return;
  const obj = { token, expiresAt: Date.now() + expiresInSec * 1000 };
  inMemorySheetsToken = obj;
  try {
    sessionStorage.setItem(GSHEET_TOKEN_KEY, JSON.stringify(obj));
  } catch (e) {}
}

function extractSpreadsheetId(raw) {
  const s = String(raw || '').trim();
  const m = s.match(/\/spreadsheets\/d\/([a-zA-Z0-9-_]+)/);
  return m ? m[1] : s;
}

// Private settings stay in the existing protected spreadsheetId field (two IDs, separated by |).
// This is backward compatible with existing one-ID documents and requires no rule change.
function parseSheetSources(raw) {
  const [finance = '', nutrition = ''] = String(raw || '').split('|');
  return { finance: extractSpreadsheetId(finance), nutrition: extractSpreadsheetId(nutrition) };
}
function sheetNumber(v) {
  if (typeof v === 'number') return Number.isFinite(v) ? v : null;
  if (v == null || String(v).trim() === '') return null;
  const s = String(v).trim().replace(/(?:руб\.?|р\.|₽|%|\$|\s|\u00a0)/gi, '').replace(',', '.');
  return /^[-+]?\d+(?:\.\d+)?$/.test(s) && Number.isFinite(Number(s)) ? Number(s) : null;
}
function sheetDate(v) {
  let key = '';
  if (typeof v === 'number' && Number.isFinite(v) && v >= 30000 && v < 80000) {
    key = new Date(Date.UTC(1899, 11, 30) + Math.floor(v) * 86400000).toISOString().slice(0, 10);
  } else {
    const s = String(v || '').trim();
    const m = s.match(/^(\d{1,2})[./](\d{1,2})[./](\d{2}|\d{4})$/);
    if (m) key = (m[3].length === 2 ? '20' + m[3] : m[3]) + '-' + m[2].padStart(2, '0') + '-' + m[1].padStart(2, '0');
    else if (/^\d{4}-\d{2}-\d{2}$/.test(s)) key = s;
  }
  if (!key) return null;
  const d = new Date(key + 'T12:00:00Z');
  return Number.isFinite(+d) && d.toISOString().slice(0, 10) === key ? key : null;
}
const normalizeLabel = v => String(v ?? '').trim().toLowerCase().replace(/ё/g, 'е').replace(/\s+/g,' ');
function findHeaders(rows, required) {
  for (let i = 0; i < Math.min(rows.length, 12); i++) {
    const names = rows[i].map(normalizeLabel);
    const cols = Object.fromEntries(Object.entries(required).map(([k, aliases]) => [k, names.findIndex(n => aliases.includes(n))]));
    if (Object.values(cols).every(n => n >= 0)) return { i, cols };
  }
  return null;
}
function safeLabel(v) { return String(v ?? '').trim().replace(/[<>&"'\x00-\x1f]/g, '').slice(0, 120); }

const BUDGET_GROUPS = ['Доходы','Обязательные','Базовые','Управляемые','Развлечения','Переменные'];
function budgetGroup(src) {
  return BUDGET_GROUPS.find(g=>normalizeLabel(g)===normalizeLabel(src)) || safeLabel(src);
}
function budgetName(name) {
  const clean=safeLabel(name);
  // A former spelling of the same computer-equipment category.
  return normalizeLabel(clean)==='техника для компьютера, шнуры и тд' ? 'техника для компьютера, шнуры, аппараты и тд' : clean;
}
function budgetKey(group,name) { return normalizeLabel(group)+'|'+normalizeLabel(name); }
function budgetId(key) {
  // Stable across months and devices, with no executable characters.
  return 'b_'+Array.from(key,c=>c.codePointAt(0).toString(36)).join('_');
}
function parseTransactions(rows, income) {
  const header = findHeaders(rows, { date:['дата'], source:['источник'], amount:['сумма'], ...(!income ? { category:['подкатегория'] } : {}) });
  if (!header) throw new Error('Не найдены столбцы ' + (income ? 'доходов' : 'расходов'));
  const { i, cols } = header;
  const months = {};
  for (const row of rows.slice(i + 1)) {
    const date = sheetDate(row[cols.date]), amount = sheetNumber(row[cols.amount]);
    const src = safeLabel(row[cols.source]);
    if (!date || amount === null || !src || /^(итого|всего)/i.test(src)) continue;
    const month = date.slice(0, 7);
    const group = income ? 'Доходы' : budgetGroup(src);
    const name = income ? src : budgetName(row[cols.category] || src);
    const key = budgetKey(group,name);
    const map = months[month] ||= new Map();
    const existing = map.get(key) || { grp: group, name, fact: 0, inc: income };
    existing.fact += amount;
    map.set(key, existing);
  }
  return months;
}
function makeLedgerPatch(incomeRows, expenseRows, state, months) {
  const income = parseTransactions(incomeRows, true), expense = parseTransactions(expenseRows, false);
  const old = state.ledgerByMonth || {};
  const next = { ...old };
  const catalog=new Map();
  for (const transactions of [income,expense]) for (const rows of Object.values(transactions))
    for (const [k,item] of rows) if (!catalog.has(k)) catalog.set(k,{grp:item.grp,name:item.name,inc:item.inc});
  // Old template rows were aggregated. Keep their plans, but transfer them to a
  // corresponding spreadsheet category; never create a second row for the fact.
  const legacy={
    l1:['Доходы','зарплата'], l2:['Доходы','прочее'],
    l3:['Обязательные','кредит'], l4:['Обязательные','квартплата'],
    l5:['Базовые','продукты, бытовая химия'], l6:['Управляемые','косметика'],
    l7:['Развлечения','рестораны, кафе'], l8:['Управляемые','одежда']
  };
  function canonical(it) {
    if (legacy[it.id]) { const [grp,name]=legacy[it.id]; return {grp,name,inc:grp==='Доходы'}; }
    let grp=budgetGroup(it.grp),name=budgetName(it.name);
    // Migrate old importer labels such as "развлечения: рестораны, кафе".
    const prefixed=name.match(/^(развлечения|переменные):\s*(.+)$/i);
    if (prefixed) {grp=budgetGroup(prefixed[1]);name=budgetName(prefixed[2]);}
    const k=budgetKey(grp,name), direct=catalog.get(k);
    if (direct) return direct;
    const matches=[...catalog.values()].filter(x=>x.inc===Boolean(it.inc)&&normalizeLabel(x.name)===normalizeLabel(name));
    return matches.length===1 ? matches[0] : {grp,name,inc:Boolean(it.inc)};
  }
  for (const list of Object.values(old)) if (Array.isArray(list)) for (const it of list) {
    const item=canonical(it), k=budgetKey(item.grp,item.name);
    if (!catalog.has(k)&&(Number(it.plan)||Number(it.fact))) catalog.set(k,item);
  }
  if (!catalog.size) return {count:0,patch:{},note:'Бюджет: нет категорий в таблице'};
  const order=(a,b)=>{
    const rank=g=>BUDGET_GROUPS.includes(g)?BUDGET_GROUPS.indexOf(g):BUDGET_GROUPS.length;
    return rank(a.grp)-rank(b.grp)||a.grp.localeCompare(b.grp,'ru')||a.name.localeCompare(b.name,'ru');
  };
  let count=0;
  for (const {key:month} of months) {
    const prev=Array.isArray(old[month])?old[month]:(month==='2026-12'&&Array.isArray(state.ledger)?state.ledger:[]);
    const rows=new Map([...(income[month]||[]),...(expense[month]||[])]);
    const result=new Map([...catalog].map(([k,item])=>[k,{id:budgetId(k),...item,plan:0,fact:0}]));
    for (const it of prev) {
      const item=canonical(it),k=budgetKey(item.grp,item.name);
      if (!result.has(k)) {
        // Preserve any genuinely unmatched nonempty manual row.
        if (!Number(it.plan)&&!Number(it.fact)) continue;
        result.set(k,{id:budgetId(k),...item,plan:0,fact:0});
      }
      const target=result.get(k);
      target.plan+=Number(it.plan)||0;
      target.fact+=Number(it.fact)||0;
      if (it.factSource) target.factSource=it.factSource;
      if (it.factBeforeSheet!==undefined) target.factBeforeSheet=(target.factBeforeSheet||0)+(Number(it.factBeforeSheet)||0);
      if (Array.isArray(it.legacyPlanParts)) target.legacyPlanParts=[...(target.legacyPlanParts||[]),...it.legacyPlanParts];
      if (legacy[it.id]&&Number(it.plan)) target.legacyPlanParts=[...(target.legacyPlanParts||[]),{name:it.name,amount:Number(it.plan)}];
    }
    for (const [k,item] of result) {
      item.plan=Math.round(item.plan*100)/100;
      const covered=item.inc?Boolean(income[month]):Boolean(expense[month]);
      if (covered) {
        if (item.factSource!=='sheets'&&item.factBeforeSheet===undefined&&item.fact) item.factBeforeSheet=item.fact;
        item.fact=Math.round((rows.get(k)?.fact||0)*100)/100;
        item.factSource='sheets';
      } else item.fact=Math.round(item.fact*100)/100;
    }
    const updated=[...result.values()].sort(order);
    if (updated.length>150) throw new Error('Слишком много категорий в бюджете');
    next[month]=updated;
    count++;
  }
  const active=months[state.ledgerMonthIdx]?.key;
  return {count,patch:{ledgerByMonth:next,...(active&&next[active]?{ledger:next[active]}:{})}};
}
function makeBankPatch(rows, currentLoans, state) {
  const header = findHeaders(rows, { name:['банк'], rate:['%','ставка'], balance:['остаток'], payment:['ежемесячной платеж','ежемесячный платеж'] });
  if (!header) throw new Error('Не найдены столбцы банков');
  // start is the baseline of the existing repayment schedule; changing it after payments would double-count them.
  if (Number(state.paidThroughIdx) >= 0) return { count: 0, patch: {}, note: 'Кредиты: график уже начат, базу расчёта не меняю' };
  const {i, cols} = header;
  const bankRows = rows.slice(i+1).filter(r => safeLabel(r[cols.name]) && !/^(итого|всего)/i.test(r[cols.name]));
  if (bankRows.length !== currentLoans.length) return { count: 0, patch: {}, note:'Кредиты: число строк не совпадает с графиком' };
  const available = bankRows.slice();
  const next = currentLoans.map((loan, idx) => {
    let pos = available.findIndex(r => normalizeLabel(r[cols.name]) === normalizeLabel(loan.name));
    if (pos < 0 && /^(кредит \d+|рассрочка)$/i.test(loan.name)) pos = 0;
    if (pos < 0) throw new Error('Кредиты: не удалось однозначно сопоставить строки');
    const r = available.splice(pos, 1)[0];
    const start = sheetNumber(r[cols.balance]), basePay = sheetNumber(r[cols.payment]), rawRate = sheetNumber(r[cols.rate]);
    if ([start,basePay,rawRate].some(v => v === null || v < 0)) throw new Error('Кредиты: неполные данные');
    const rate = typeof r[cols.rate] === 'number' ? rawRate : String(r[cols.rate]).includes('%') ? rawRate/100 : rawRate;
    return { ...loan, name:safeLabel(r[cols.name]), start, basePay, apr:rate, rate:String(Math.round(rate*10000)/100).replace('.',',')+'%' };
  });
  return { count: next.length, patch: {loans: next} };
}
function makeNutritionPatch(rows, state, makeDay) {
  const header = findHeaders(rows, {date:['дата'], product:['продукт'], protein:['белки','белок'], calories:['ккал','калории']});
  if (!header) throw new Error('Не найдены столбцы питания');
  const sums = {};
  for (const r of rows.slice(header.i+1)) {
    const c=header.cols, date=sheetDate(r[c.date]), product=normalizeLabel(r[c.product]);
    const p=sheetNumber(r[c.protein]), k=sheetNumber(r[c.calories]);
    if (!date || !product || /^(итого|всего|сумма|за день)/.test(product)) continue;
    const day=sums[date] ||= {protein:0,calories:0,pCount:0,kCount:0,pMissing:false,kMissing:false};
    if (p!==null && p>=0) { day.protein+=p; day.pCount++; } else day.pMissing=true;
    if (k!==null && k>=0) { day.calories+=k; day.kCount++; } else day.kMissing=true;
  }
  const days = {...(state.dailyLogs || {})};
  for (const [date, totals] of Object.entries(sums)) {
    if (!totals.pCount && !totals.kCount) { delete sums[date]; continue; }
    const log={...(days[date] || {}),nutritionSource:'sheets'};
    if (totals.pCount) Object.assign(log,{protein:Math.round(totals.protein*10)/10,proteinImported:true,proteinPartial:totals.pMissing,proteinEntered:false});
    if (totals.kCount) Object.assign(log,{calories:Math.round(totals.calories),caloriesImported:true,caloriesPartial:totals.kMissing,caloriesEntered:false});
    days[date]=log;
  }
  const count=Object.keys(sums).length;
  return {count, patch: count ? {dailyLogs:days} : {}};
}
function makeWeightPatch(rows, state) {
  const header = findHeaders(rows, {date:['дата'], weight:['вес','вес кг']});
  if (!header) throw new Error('Не найдены столбцы веса');
  const byDate = new Map();
  for (const r of rows.slice(header.i+1)) {
    const date=sheetDate(r[header.cols.date]), v=sheetNumber(r[header.cols.weight]);
    if (date && v!==null && v>0 && v<500) byDate.set(date,{d:date,v,source:'sheets'});
  }
  if (!byDate.size) return {count:0,patch:{}};
  const old=state.weights || [];
  const unknown=[];
  for (const entry of old) {
    const d=sheetDate(entry.d);
    if (d) {
      if (!byDate.has(d)) byDate.set(d,entry);
      else if (Number(entry.v)!==Number(byDate.get(d).v) && entry.source!=='sheets') unknown.push(entry);
    }
    else {
      // Preserve old short-date/manual entries, unless identical to a sourced day.
      const duplicate=[...byDate.values()].some(e => {
        const label=new Date(e.d+'T12:00:00Z').toLocaleDateString('ru-RU',{day:'numeric',month:'short',timeZone:'UTC'}).replace('.','');
        return normalizeLabel(label)===normalizeLabel(entry.d) && Number(e.v)===Number(entry.v);
      });
      if (!duplicate) unknown.push(entry);
    }
  }
  const sorted=[...byDate.entries()].sort(([a],[b])=>a.localeCompare(b)).map(([,entry])=>entry);
  return {count:byDate.size,patch:{weights:[...unknown,...sorted],weightStart:Number(state.weightStart)||sorted[0].v}};
}
// User-selected source: the spreadsheet's overall accounting balance, not a card total.
function makeBalancePatch(rows, state) {
  if (!rows || normalizeLabel(rows[0]?.[4]) !== 'остаток')
    return {count:0,patch:{},note:'Остаток: не найден заголовок E1 на листе «дашборд финансы»'};
  const value=sheetNumber(rows[1]?.[4]);
  if (value===null)
    return {count:0,patch:{},note:'Остаток: E2 пустая или содержит ошибку, сохранён предыдущий результат'};
  return {count:1,patch:{cashNow:{...(state.cashNow || {}),sheetBalance:value,sheetBalanceAt:Date.now()}},note:'Остаток E2 обновлён'};
}
async function readSheetTabs(id, token, wanted) {
  if (!/^[\w-]{15,100}$/.test(id)) throw new Error('Неверная ссылка на Google Таблицу');
  const base='https://sheets.googleapis.com/v4/spreadsheets/'+encodeURIComponent(id);
  const headers={Authorization:'Bearer '+token};
  const meta=await fetch(base+'?fields=sheets.properties(title,gridProperties(rowCount,columnCount))',{headers});
  if (!meta.ok) throw Object.assign(new Error('Google Sheets: '+meta.status),{status:meta.status});
  const sheets=(await meta.json()).sheets || [];
  const selected=wanted.map(([title,col,maxRows,optional])=>{
    const found=sheets.find(s=>normalizeLabel(s.properties.title)===normalizeLabel(title)) || (title==='дашборд финансы' ? sheets.find(s=>normalizeLabel(s.properties.title)==='дашбоард финансы') : null);
    if (!found && optional) return null;
    if (!found) throw new Error('Не найден лист «'+title+'»');
    const n=maxRows ? Math.min(maxRows,found.properties.gridProperties?.rowCount || 0) : found.properties.gridProperties?.rowCount || 0;
    if (!n || n>10000) throw new Error('Размер листа требует настройки диапазона');
    return [title,"'"+found.properties.title.replace(/'/g,"''")+"'!A1:"+col+n];
  }).filter(Boolean);
  if (!selected.length) return {};
  const params=new URLSearchParams({valueRenderOption:'UNFORMATTED_VALUE',dateTimeRenderOption:'SERIAL_NUMBER'});
  selected.forEach(([,range])=>params.append('ranges',range));
  const result=await fetch(base+'/values:batchGet?'+params,{headers});
  if (!result.ok) throw Object.assign(new Error('Google Sheets: '+result.status),{status:result.status});
  const ranges=(await result.json()).valueRanges || [];
  if (ranges.length!==selected.length) throw new Error('Получены не все листы');
  return Object.fromEntries(selected.map(([title],i)=>[title,ranges[i].values || []]));
}
// Planner integration is read-only in Sheets and private in the dashboard's Firebase.
const PLANNER_SOURCE_KEY = 'natali_dashboard_planner_source_v1';
let plannerSettings=null, plannerUnsub=null, plannerPending=Promise.resolve(), plannerInFlight=null;
function getPlannerSource() { return firebaseCtx.ownerVerified ? plannerSettings?.sourceId || '' : ''; }
function plannerRef(uid) { return firebaseCtx.sdk.fsMod.doc(firebaseCtx.db,'users',uid,'plannerIntegration','settings'); }
function plannerOwner(uid) { return firebaseCtx.ownerVerified && firebaseCtx.user?.uid===uid; }
function applyPlannerSettings(data,uid) {
  if (!plannerOwner(uid)) return;
  plannerSettings=data || {sourceId:'',snapshotJson:'',updatedAt:0};
  let snap=null;
  try {
    const parsed=JSON.parse(plannerSettings.snapshotJson || 'null');
    if (parsed && Array.isArray(parsed.habits) && parsed.marks && typeof parsed.marks==='object') {
      snap={...parsed,updatedAt:plannerSettings.updatedAt,stale:Date.now()-plannerSettings.updatedAt>15*60*1000};
    }
  } catch(e) {}
  window.plannerHabitSnapshot=snap;
  window.plannerHabitStatus=plannerSettings.sourceId ? (snap?'':'Нажми «Обновить привычки»') : 'Подключи таблицу Natali Planner в ☁️';
  bridge.renderAll(); updateSyncModalUI();
}
async function loadPlannerSettings(uid) {
  const {fsMod}=firebaseCtx.sdk, ref=plannerRef(uid);
  try {
    const remote=await fsMod.getDocFromServer(ref);
    if (!plannerOwner(uid)) return;
    if (remote.exists()) applyPlannerSettings(remote.data(),uid);
    else {
      let legacy=''; try { legacy=localStorage.getItem(PLANNER_SOURCE_KEY)||''; } catch(e) {}
      if (/^[A-Za-z0-9_-]{15,100}$/.test(legacy)) {
        const data=await fsMod.runTransaction(firebaseCtx.db,async tx=>{
          const doc=await tx.get(ref);
          if(doc.exists()) return doc.data();
          const next={sourceId:legacy,snapshotJson:'',updatedAt:0}; tx.set(ref,next); return next;
        });
        applyPlannerSettings(data,uid);
      } else applyPlannerSettings(null,uid);
    }
    if (!plannerOwner(uid)) return;
    try { localStorage.removeItem(PLANNER_SOURCE_KEY); } catch(e) {}
    if (plannerUnsub) plannerUnsub();
    plannerUnsub=fsMod.onSnapshot(ref,snap=>{
      if (plannerOwner(uid)&&!snap.metadata.fromCache&&!snap.metadata.hasPendingWrites&&snap.exists()) {
        const data=snap.data();
        if (JSON.stringify(data)!==JSON.stringify(plannerSettings)) applyPlannerSettings(data,uid);
      }
    },()=>{});
  } catch(e) {
    if(plannerOwner(uid)) { window.plannerHabitStatus='Не удалось прочитать защищённые настройки привычек'; bridge.renderAll(); }
  }
}
function savePlannerSource(value) {
  const uid=firebaseCtx.user?.uid;
  if (!plannerOwner(uid)) return Promise.resolve(false);
  const id=extractSpreadsheetId(value);
  if (id && !/^[A-Za-z0-9_-]{15,100}$/.test(id)) { bridge.showToast('Проверь ссылку Natali Planner'); return Promise.resolve(false); }
  plannerPending=plannerPending.catch(()=>{}).then(async()=>{
    if(!plannerOwner(uid)) return false;
    if(id===getPlannerSource()) return true;
    const data={sourceId:id,snapshotJson:'',updatedAt:0};
    try {
      await firebaseCtx.sdk.fsMod.setDoc(plannerRef(uid),data);
      applyPlannerSettings(data,uid);
      return true;
    } catch(e) { bridge.showToast('Не удалось сохранить подключение привычек'); return false; }
  });
  return plannerPending;
}
function parsePlannerHabits(tabs) {
  const habits = new Map(), marks = Object.create(null);
  for (const [id,name,freq,active,raw] of (tabs['Привычки'] || []).slice(1)) {
    let extra={}; try { extra=JSON.parse(raw || '{}') || {}; } catch(e) {}
    const key=String(id || '').trim(), label=String(name || extra.name || '').trim();
    if (!key || !label || ['__proto__','constructor','prototype'].includes(key)) continue;
    if (String(active ?? extra.active ?? true).toUpperCase()==='FALSE') continue;
    const target=Number(freq || extra.perWeek || 7);
    habits.set(key,{id:key,name:label.slice(0,200),target:Number.isInteger(target)&&target>=1&&target<=7?target:7,created:sheetDate(extra.created),order:Number(extra.order)||habits.size+1});
  }
  for (const [date,raw] of (tabs['История привычек'] || []).slice(1)) {
    const key=sheetDate(date); if (!key) continue;
    let obj={}; try { obj=JSON.parse(raw || '{}'); } catch(e) { throw new Error('Некорректная история привычек'); }
    if (!obj || typeof obj!=='object' || Array.isArray(obj)) throw new Error('Некорректная история привычек');
    marks[key]=Object.fromEntries([...habits.keys()].map(id=>[id,Object.hasOwn(obj,id)&&obj[id]===true]));
  }
  return {habits:[...habits.values()].sort((a,b)=>a.order-b.order),marks};
}
async function syncPlannerHabits(id,token,uid) {
  if (!plannerOwner(uid) || getPlannerSource()!==id) return false;
  if (plannerInFlight?.id===id && plannerInFlight.uid===uid) return plannerInFlight.promise;
  const job={id,uid};
  job.promise=(async()=>{
    const tabs=await readSheetTabs(id,token,[['Привычки','E'],['История привычек','B']]);
    if (!plannerOwner(uid) || getPlannerSource()!==id) return false;
    const parsed=parsePlannerHabits(tabs);
    // Retain full source history when possible; compact false values (absence means unchecked).
    for (const [date,flags] of Object.entries(parsed.marks)) parsed.marks[date]=Object.fromEntries(Object.entries(flags).filter(([,v])=>v===true));
    const updatedAt=Date.now(), snapshotJson=JSON.stringify(parsed);
    if (snapshotJson.length>200000) throw new Error('История слишком велика для кеша');
    const data={sourceId:id,snapshotJson,updatedAt};
    const saved=await firebaseCtx.sdk.fsMod.runTransaction(firebaseCtx.db,async tx=>{
      const ref=plannerRef(uid), remote=await tx.get(ref);
      if(!remote.exists() || remote.data().sourceId!==id || !plannerOwner(uid)) return false;
      if(remote.data().updatedAt>updatedAt) return false;
      tx.set(ref,data); return true;
    });
    if (saved && plannerOwner(uid) && getPlannerSource()===id) applyPlannerSettings(data,uid);
    return saved;
  })().finally(()=>{if(plannerInFlight===job) plannerInFlight=null;});
  plannerInFlight=job; return job.promise;
}
async function refreshPlannerHabits(interactive=false) {
  const uid=firebaseCtx.user?.uid;
  if(!plannerOwner(uid)) return false;
  await plannerPending;
  const id=getPlannerSource();
  if(!id) { if(interactive) document.getElementById('syncHdrBtn')?.click(); return false; }
  let token=getSavedGoogleToken();
  if(!token && interactive) token=await startGoogleSignIn({forceSheetsConsent:true});
  if(!token) {
    window.plannerHabitStatus='Для обновления нужно разрешение Google';
    bridge.renderAll(); return false;
  }
  try {
    const ok=await syncPlannerHabits(id,token,uid);
    if(ok&&interactive) bridge.showToast('Привычки обновлены из Natali Planner');
    return ok;
  } catch(e) {
    if(plannerOwner(uid)) {
      if(e.status===401||e.status===403) { inMemorySheetsToken=null; sessionStorage.removeItem(GSHEET_TOKEN_KEY); }
      if(window.plannerHabitSnapshot) window.plannerHabitSnapshot.stale=true;
      window.plannerHabitStatus='Не удалось обновить привычки: '+e.message;
      bridge.renderAll(); if(interactive) bridge.showToast(window.plannerHabitStatus);
    }
    return false;
  }
}
window.refreshPlannerHabits=()=>refreshPlannerHabits(true);
let sheetsInFlight = false;
async function syncGoogleSheets({silent=true,requestTokenIfMissing=false,nutritionOnly=false}={}) {
  if (!firebaseCtx.ownerVerified || sheetsInFlight) return false;
  const uid=firebaseCtx.user?.uid;
  const sources=parseSheetSources(getBaseConfig().googleSheets.spreadsheetId);
  const plannerId=getPlannerSource();
  if (!sources.finance && !sources.nutrition && !plannerId) {
    if (!silent) bridge.showToast('Укажи ссылки на таблицы в меню ☁️');
    return false;
  }
  sheetsInFlight=true;
  const notes=[];
  let token=getSavedGoogleToken();
  let applied=0;
  try {
    if (!token && requestTokenIfMissing) token=await startGoogleSignIn({forceSheetsConsent:true});
    if (!token) { syncStatus.sheetsMessage='Нужно разрешение Google Sheets — нажми «Из таблиц»'; return false; }
    for (const [kind,id] of Object.entries(sources)) {
      if (!id) { notes.push(kind==='finance'?'Финансы не подключены':'Питание и вес не подключены'); continue; }
      try {
        const balanceTab=['дашборд финансы','E',2,true];
        const tabs=await readSheetTabs(id,token,kind==='finance'?(nutritionOnly?[balanceTab]:[['доходы','E'],['расходы','E'],['банки','F'],balanceTab]):[['питание','H'],['тело','G']]);
        if (!firebaseCtx.ownerVerified || firebaseCtx.user?.uid!==uid) return false;
        const state=bridge.getState();
        const parsers=kind==='finance'?[()=>makeBalancePatch(tabs['дашборд финансы'],state),...(!nutritionOnly?[()=>makeLedgerPatch(tabs['доходы'],tabs['расходы'],state,bridge.getLedgerMonths()),()=>makeBankPatch(tabs['банки'],bridge.getLoans(),state)]:[])]:[()=>makeNutritionPatch(tabs['питание'],state,()=>bridge.newDayLog()),()=>makeWeightPatch(tabs['тело'],state)];
        const results=parsers.map(parse=>{try{return parse();}catch(e){return {count:0,patch:{},note:e.message};}});
        const patch={};
        for (const res of results) {
          if (res.count) { Object.assign(patch,res.patch); applied+=res.count; }
          if (res.note) notes.push(res.note);
        }
        if (Object.keys(patch).length) bridge.applyExternalState(patch,{persistLocal:true,triggerCloud:true});
        notes.push((kind==='finance'?'Финансы':'Питание и вес')+': '+(results.some(r=>r.count)?'данные получены':'нет подходящих записей'));
      } catch(e) {
        if (e.status===401 || e.status===403) { inMemorySheetsToken=null; sessionStorage.removeItem(GSHEET_TOKEN_KEY); }
        notes.push((kind==='finance'?'Финансы':'Питание и вес')+': '+e.message);
      }
    }
    if (plannerId) {
      try {
        if (await syncPlannerHabits(plannerId,token,uid)) { applied++; notes.push('Привычки: обновлены'); }
      } catch(e) {
        if (firebaseCtx.ownerVerified && firebaseCtx.user?.uid===uid) {
          if (window.plannerHabitSnapshot) window.plannerHabitSnapshot.stale=true;
          bridge.renderAll();
          notes.push('Привычки: '+e.message);
        }
      }
    }
    if (applied) syncStatus.lastSheetsAt=new Date();
    syncStatus.sheetsMessage=notes.join(' • ');
    return applied>0;
  } finally {
    sheetsInFlight=false;
    if (firebaseCtx.ownerVerified && firebaseCtx.user?.uid===uid) {
      updateSyncModalUI();
      if (!silent) bridge.showToast(syncStatus.sheetsMessage || 'Нет данных');
    }
  }
}

/* ============================================================================
   ЗАЩИЩЁННЫЙ ПРОКСИ OURA RING (ПО ТОКЕНУ ВХОДА FIREBASE, БЕЗ КЛЮЧЕЙ В БРАУЗЕРЕ!)
   ============================================================================ */
async function syncOura({ dateKey, silent = true } = {}) {
  if (!bridge || !firebaseCtx.ownerVerified || !firebaseCtx.user) return false;
  const cfg = getBaseConfig();
  const proxyUrl = (cfg.oura && cfg.oura.proxyUrl ? cfg.oura.proxyUrl : '').trim();
  if (!proxyUrl) {
    if (!silent) bridge.showToast('Укажи HTTPS-адрес своего прокси Oura в окне ☁️');
    return false;
  }

  const targetDate = dateKey || bridge.getActiveDateKey();

  try {
    const u = new URL(proxyUrl);
    if (u.protocol !== 'https:' || !(u.hostname === 'script.google.com' || u.hostname.endsWith('.workers.dev'))) {
      if (!silent) bridge.showToast('Прокси Oura должен работать только по HTTPS');
      return false;
    }

    const uid = firebaseCtx.user.uid;
    const idToken = await firebaseCtx.user.getIdToken();
    let res;
    if (u.hostname === 'script.google.com') {
      res = await fetch(u.toString(), {
        method: 'POST',
        headers: { 'Content-Type': 'text/plain;charset=utf-8' },
        body: JSON.stringify({ date: targetDate, idToken }),
        cache: 'no-store'
      });
    } else {
      u.searchParams.set('date', targetDate);
      res = await fetch(u.toString(), {
        method: 'GET',
        headers: { Authorization: `Bearer ${idToken}` },
        cache: 'no-store'
      });
    }

    if (!res.ok) {
      if (!silent) bridge.showToast('Прокси Oura отклонил запрос (' + res.status + ')');
      return false;
    }
    const data = await res.json();
    if (!firebaseCtx.ownerVerified || firebaseCtx.user?.uid !== uid) return false;
    if (data?.ok && data.date !== targetDate) throw new Error('Дата Oura не совпадает');
    if (!data || !data.ok) {
      if (!silent) bridge.showToast((data && data.error) || 'Нет данных Oura');
      return false;
    }

    syncStatus.ouraMessage = data.activity?.status === 'error' ? 'Шаги: ошибка Oura API' : typeof data.activity?.steps === 'number' ? 'Шаги получены из Oura' : 'Шаги: Oura пока не вернула запись за выбранный день';
    let changed = false;
    if (data.sleep && (data.sleep.score !== null || data.sleep.duration)) {
      if (targetDate === bridge.getActiveDateKey() && typeof window.applySleepSnapshot === 'function') {
        window.applySleepSnapshot({
          score: typeof data.sleep.score === 'number' ? data.sleep.score : undefined,
          duration: data.sleep.duration || undefined,
          deepRem: data.sleep.deepRem || undefined,
          deep: data.sleep.deep || undefined,
          rem: data.sleep.rem || undefined,
          hrvHr: data.sleep.hrvHr || undefined
        });
      } else {
        const log = bridge.getDayLog(targetDate);
        if (typeof data.sleep.score === 'number') {
          log.sleepTicks = Math.max(0, Math.min(41, Math.round((data.sleep.score / 100) * 41)));
        }
        if (data.sleep.duration) log.sleepDuration = data.sleep.duration;
        if (data.sleep.deepRem) log.sleepDeepRem = data.sleep.deepRem;
        if (data.sleep.deep) log.sleepDeep = data.sleep.deep;
        if (data.sleep.rem) log.sleepRem = data.sleep.rem;
        if (data.sleep.hrvHr) log.sleepHrv = data.sleep.hrvHr;
      }
      changed = true;
    }

    if (data.activity && typeof data.activity.steps === 'number' && data.activity.steps >= 0) {
      const log = bridge.getDayLog(targetDate);
      log.steps = Math.round(data.activity.steps);
      log.stepsSource = 'Oura';
      changed = true;
    }

    if (changed) {
      bridge.applyExternalState({}, { persistLocal: true, triggerCloud: true });
      syncStatus.lastOuraAt = new Date();
      updateSyncModalUI();
      if (!silent) bridge.showToast(data.activity && typeof data.activity.steps === 'number' ? 'Oura: данные обновлены ✓' : 'Oura: сон обновлён, шаги пока не поступили');
    } else if (!silent) {
      updateSyncModalUI();
      bridge.showToast('В Oura пока нет записей за ' + targetDate);
    }
    return changed;
  } catch (err) {
    console.warn('[sync] Oura ошибка сети:', err);
    if (!silent) bridge.showToast('Нет сети до Oura — используем сохранённые данные');
    return false;
  }
}

/* ============================================================================
   FIREBASE AUTH + FIRESTORE (ТРАНЗАКЦИИ БЕЗ ПЕРЕЗАПИСИ + ОЧИСТКА ПРИ ВЫХОДЕ)
   ============================================================================ */
const firebaseCtx = {
  sdk: null,
  app: null,
  auth: null,
  db: null,
  user: null,
  ownerVerified: false,
  unsubDoc: null,
  unsubPhotos: null,
  saveTimer: null,
  pushInFlight: false,
  pushQueued: false
};

const syncStatus = {
  cloudConnected: false,
  userEmail: '',
  lastCloudAt: null,
  lastSheetsAt: null,
  sheetsMessage: '',
  lastOuraAt: null,
  ouraMessage: ''
};

async function loadFirebaseSdk() {
  if (firebaseCtx.sdk) return firebaseCtx.sdk;
  const base = 'https://www.gstatic.com/firebasejs/11.1.0';
  const [appMod, authMod, fsMod] = await Promise.all([
    import(`${base}/firebase-app.js`),
    import(`${base}/firebase-auth.js`),
    import(`${base}/firebase-firestore.js`)
  ]);
  firebaseCtx.sdk = { appMod, authMod, fsMod };
  return firebaseCtx.sdk;
}

function buildDocFromMergedState(merged) {
  const payload = {
    theme: merged.theme || 'dark',
    dailyLogs: merged.dailyLogs || {},
    wheel: merged.wheel || [],
    paidThroughIdx: typeof merged.paidThroughIdx === 'number' ? merged.paidThroughIdx : -1,
    cashNow: merged.cashNow || { cards: 0, usdCash: 0, usdCard: 0 },
    loans: merged.loans || [],
    avalancheMilestones: merged.avalancheMilestones || {},
    gameBase: Number(merged.gameBase) || 0,
    gameShowAll: Boolean(merged.gameShowAll),
    gameMonths: merged.gameMonths || [],
    ledgerMonthIdx: Number(merged.ledgerMonthIdx) || 0,
    ledgerByMonth: merged.ledgerByMonth || {},
    ledger: merged.ledger || [],
    goals: merged.goals || [],
    weights: merged.weights || [],
    weightStart: Number(merged.weightStart) || 0,
    _ts: merged._ts || {},
    updatedAt: Date.now(),
    clientId: CLIENT_ID
  };
  if (typeof merged.spreadsheetId === 'string' && merged.spreadsheetId.length <= 128) {
    payload.spreadsheetId = String(merged.spreadsheetId);
  }
  if (typeof merged.ouraProxyUrl === 'string' && (merged.ouraProxyUrl === '' || /^https:\/\//.test(merged.ouraProxyUrl))) {
    payload.ouraProxyUrl = String(merged.ouraProxyUrl);
  }
  return payload;
}

async function syncPhotosToCloud() {
  if (!firebaseCtx.ownerVerified || !firebaseCtx.user || !firebaseCtx.db || !bridge || !photosLoadedFromServer) return;
  const { fsMod } = firebaseCtx.sdk;
  const uid = firebaseCtx.user.uid;
  const st = bridge.getState();
  const currentIds = new Set();

  try {
    const progList = Array.isArray(st.progPhotos) ? st.progPhotos : [];
    for (const p of progList) {
      if (!p || !p.id || !p.img) continue;
      currentIds.add(p.id);
      if (p._syncedHash !== p.img.slice(0, 64)) {
        await fsMod.setDoc(
          fsMod.doc(firebaseCtx.db, 'users', uid, 'photos', p.id),
          {
            id: p.id,
            kind: 'progress',
            stage: p.stage || 'В процессе',
            date: p.date || '',
            weight: p.weight || '',
            img: p.img,
            updatedAt: Date.now()
          },
          { merge: true }
        );
        Object.defineProperty(p, '_syncedHash', { value: p.img.slice(0, 64), enumerable: false, configurable: true });
      }
      syncedPhotoIds.add(p.id);
    }

    const dreams = st.dreamPhotos || {};
    for (const dreamId of Object.keys(dreams)) {
      const val = dreams[dreamId];
      if (!val) continue;
      const docId = 'dream_' + dreamId;
      currentIds.add(docId);
      if (dreams['_hash_' + dreamId] !== val.slice(0, 64)) {
        await fsMod.setDoc(
          fsMod.doc(firebaseCtx.db, 'users', uid, 'photos', docId),
          {
            id: docId,
            kind: 'dream',
            stage: dreamId,
            img: val,
            updatedAt: Date.now()
          },
          { merge: true }
        );
        Object.defineProperty(dreams, '_hash_' + dreamId, { value: val.slice(0, 64), enumerable: false, configurable: true });
      }
      syncedPhotoIds.add(docId);
    }

    // Удаление фотографий, которые пользователь удалил локально
    for (const oldId of Array.from(syncedPhotoIds)) {
      if (!currentIds.has(oldId)) {
        await fsMod.deleteDoc(fsMod.doc(firebaseCtx.db, 'users', uid, 'photos', oldId)).catch(() => {});
        syncedPhotoIds.delete(oldId);
      }
    }
  } catch (err) {
    console.warn('[sync] Ошибка синхронизации фото:', err);
  }
}

async function executeTransactionalCloudPush() {
  if (!firebaseCtx.ownerVerified || !firebaseCtx.user || !firebaseCtx.db || !bridge) return;
  if (firebaseCtx.pushInFlight) {
    firebaseCtx.pushQueued = true;
    return;
  }
  firebaseCtx.pushInFlight = true;
  try {
    const { fsMod } = firebaseCtx.sdk;
    const userDocRef = fsMod.doc(firebaseCtx.db, 'users', firebaseCtx.user.uid);
    let mergedForLocal = null;
    let committedSnapshot = null;
    const uid = firebaseCtx.user.uid;

    await fsMod.runTransaction(firebaseCtx.db, async (tx) => {
      const remoteSnap = await tx.get(userDocRef);
      if (!firebaseCtx.ownerVerified || firebaseCtx.user?.uid !== uid) throw new Error('Session changed');
      const localSt = structuredClone(bridge.getState());
      committedSnapshot = stableHash(localSt);
      const remoteSt = remoteSnap.exists() ? (remoteSnap.data() || {}) : {};
      const merged = mergeStatesByTimestamp(localSt, remoteSt);
      const docPayload = buildDocFromMergedState(merged);
      tx.set(userDocRef, docPayload, { merge: true });
      if (remoteSnap.exists()) {
        mergedForLocal = merged;
      }
    });

    if (!firebaseCtx.ownerVerified || firebaseCtx.user?.uid !== uid) return;
    if (mergedForLocal && stableHash(bridge.getState()) === committedSnapshot) {
      bridge.applyExternalState(mergedForLocal, { persistLocal: true, triggerCloud: false });
      snapshotCurrentHashes();
    }
    await syncPhotosToCloud();
    syncStatus.lastCloudAt = new Date();
    updateSyncModalUI();
    return true;
  } catch (err) {
    console.warn('[sync] Транзакция Firestore отложена (изменения сохранены локально):', err);
    return false;
  } finally {
    firebaseCtx.pushInFlight = false;
    if (firebaseCtx.pushQueued) {
      firebaseCtx.pushQueued = false;
      scheduleCloudPush(250);
    }
  }
}

function scheduleCloudPush(delayMs = 700) {
  if (!firebaseCtx.ownerVerified || !firebaseCtx.user || !firebaseCtx.db || !bridge) return;
  clearTimeout(firebaseCtx.saveTimer);
  firebaseCtx.saveTimer = setTimeout(() => {
    executeTransactionalCloudPush();
  }, delayMs);
}

async function tryAutoSeedOnLocalhostAfterOwnerAuth() {
  const host = location.hostname;
  if (host !== 'localhost' && host !== '127.0.0.1') return null;
  try {
    const res = await fetch('./private-data.local.json', { cache: 'no-store' });
    if (!res.ok) return null;
    return await res.json();
  } catch (e) {
    return null;
  }
}

async function verifyOwnerAndStartSync(user) {
  const { fsMod, authMod } = firebaseCtx.sdk;
  const userDocRef = fsMod.doc(firebaseCtx.db, 'users', user.uid);

  setAuthGateState({
    locked: true,
    message: 'Проверяем права доступа владельца в Firebase…',
    showSignInButton: false
  });

  try {
    const initialSnap = await fsMod.getDocFromServer(userDocRef);

    // Если запрос не выбросил permission-denied, серверные правила Firebase подтвердили, что это владелец!
    firebaseCtx.ownerVerified = true;
    syncStatus.cloudConnected = true;
    syncStatus.userEmail = user.email || 'Владелец';

    if (initialSnap.exists()) {
      const remoteData = initialSnap.data() || {};
      const merged = mergeStatesByTimestamp(bridge.getState(), remoteData);
      bridge.applyExternalState(merged, { persistLocal: true, triggerCloud: false });
      snapshotCurrentHashes();
      syncStatus.lastCloudAt = new Date();
    } else {
      // Первый вход владельца в новую базу natali-dashboard-2027:
      const localSeed = await tryAutoSeedOnLocalhostAfterOwnerAuth();
      if (localSeed && isStateEmpty(bridge.getState())) {
        bridge.applyExternalState(localSeed, { persistLocal: true, triggerCloud: false });
      }
      stampModifiedSections();
      if (!isStateEmpty(bridge.getState())) {
        await executeTransactionalCloudPush();
      }
    }

    setAuthGateState({ locked: false });
    updateHeaderIndicator();
    updateSyncModalUI();

    attachRealtimeListeners(user);
    await loadPlannerSettings(user.uid);
    if (getSavedGoogleToken()) syncGoogleSheets({silent:true,nutritionOnly:true});
    syncOura({ silent: true });
  } catch (err) {
    // Посторонний Google-аккаунт (или неопубликованные правила): сервер Firebase вернул permission-denied
    console.warn('[sync] Доступ отклонён правилами безопасности Firebase:', err);
    firebaseCtx.ownerVerified = false;
    wipePrivateLocalCacheAndLock();
    await authMod.signOut(firebaseCtx.auth).catch(() => {});
    setAuthGateState({
      locked: true,
      message: '⛔ Доступ запрещён. Этот Google-аккаунт не является владельцем дашборда.',
      showSignInButton: true
    });
  }
}

function attachRealtimeListeners(user) {
  const { fsMod } = firebaseCtx.sdk;
  if (firebaseCtx.unsubDoc) firebaseCtx.unsubDoc();
  if (firebaseCtx.unsubPhotos) firebaseCtx.unsubPhotos();

  const userDocRef = fsMod.doc(firebaseCtx.db, 'users', user.uid);
  firebaseCtx.unsubDoc = fsMod.onSnapshot(
    userDocRef,
    (snap) => {
      if (!firebaseCtx.ownerVerified || firebaseCtx.user?.uid !== user.uid || snap.metadata.fromCache || snap.metadata.hasPendingWrites || !snap.exists()) return;
      const remote = snap.data();
      if (!remote) return;
      if (remote.clientId === CLIENT_ID && syncStatus.lastCloudAt) return;

      const merged = mergeStatesByTimestamp(bridge.getState(), remote);
      bridge.applyExternalState(merged, { persistLocal: true, triggerCloud: false });
      snapshotCurrentHashes();
      syncStatus.lastCloudAt = new Date();
      updateSyncModalUI();
    },
    (err) => {
      console.warn('[sync] Ошибка realtime-подписки Firestore:', err);
    }
  );

  const photosColRef = fsMod.collection(firebaseCtx.db, 'users', user.uid, 'photos');
  firebaseCtx.unsubPhotos = fsMod.onSnapshot(
    photosColRef,
    (qSnap) => {
      if (!firebaseCtx.ownerVerified || firebaseCtx.user?.uid !== user.uid || qSnap.metadata.fromCache || qSnap.metadata.hasPendingWrites) return;
      photosLoadedFromServer=true;
      const st = bridge.getState();
      const remoteProg = [];
      const remoteDreams = {};
      syncedPhotoIds.clear();

      qSnap.forEach((docSnap) => {
        const d = docSnap.data();
        if (!d || !d.img) return;
        syncedPhotoIds.add(docSnap.id);
        if (d.kind === 'progress') {
          remoteProg.push({
            id: d.id || docSnap.id,
            stage: d.stage || 'В процессе',
            date: d.date || '',
            weight: d.weight || '',
            img: d.img
          });
        } else if (d.kind === 'dream' && d.stage) {
          remoteDreams[d.stage] = d.img;
        }
      });

      const curProgHash = stableHash((st.progPhotos || []).map(p => p.id));
      const newProgHash = stableHash(remoteProg.map(p => p.id));
      const curDreamHash = stableHash(Object.keys(st.dreamPhotos || {}));
      const newDreamHash = stableHash(Object.keys(remoteDreams));

      if (curProgHash !== newProgHash || curDreamHash !== newDreamHash) {
        bridge.applyExternalState(
          { progPhotos: remoteProg, dreamPhotos: remoteDreams },
          { persistLocal: true, triggerCloud: false }
        );
      }
    },
    () => {}
  );
}

/* ============================================================================
   БЕЗОПАСНАЯ ОЧИСТКА ДАННЫХ, ПРИВАТНОГО КЕША И ТОКЕНОВ ПРИ ВЫХОДЕ
   ============================================================================ */
function wipePrivateLocalCacheAndLock() {
  clearTimeout(firebaseCtx.saveTimer);
  if (firebaseCtx.unsubDoc) { firebaseCtx.unsubDoc(); firebaseCtx.unsubDoc = null; }
  if (firebaseCtx.unsubPhotos) { firebaseCtx.unsubPhotos(); firebaseCtx.unsubPhotos = null; }

  firebaseCtx.ownerVerified = false;
  if (plannerUnsub) { plannerUnsub(); plannerUnsub=null; }
  plannerSettings=null; plannerInFlight=null; plannerPending=Promise.resolve();
  window.plannerHabitSnapshot=null; window.plannerHabitStatus='';
  try { localStorage.removeItem(PLANNER_SOURCE_KEY); } catch(e) {}
  syncStatus.cloudConnected = false;
  syncStatus.userEmail = '';
  syncStatus.lastCloudAt = null;
  syncStatus.lastSheetsAt = null;
  syncStatus.sheetsMessage = '';
  syncStatus.lastOuraAt = null;
  syncStatus.ouraMessage = '';
  inMemorySheetsToken = null;
  lastSectionHashes = {};
  syncedPhotoIds.clear();
  photosLoadedFromServer=false;

  const syncModal = document.getElementById('syncModal');
  if (syncModal) syncModal.classList.remove('open');

  setAuthGateState({
    locked: true,
    message: 'Для доступа к личному дашборду войди под своим Google-аккаунтом.',
    showSignInButton: true
  });

  if (bridge && typeof bridge.resetToBlankState === 'function') {
    bridge.resetToBlankState();
  }

  try {
    if (bridge && bridge.STORAGE_KEY) localStorage.removeItem(bridge.STORAGE_KEY);
    LEGACY_KEYS.forEach(k => localStorage.removeItem(k));
  } catch (e) {}

  try {
    sessionStorage.clear();
  } catch (e) {}

  updateHeaderIndicator();
}

async function signOutAndWipe() {
  // Don't discard a local edit just because the user clicked sign out.
  clearTimeout(firebaseCtx.saveTimer);
  for (let attempts=0; firebaseCtx.pushInFlight && attempts<50; attempts++) await new Promise(r=>setTimeout(r,100));
  if (firebaseCtx.ownerVerified && (firebaseCtx.pushInFlight || !(await executeTransactionalCloudPush()))) {
    bridge.showToast('Не удалось сохранить данные в облако. Скачай резервную копию и повтори выход.');
    return;
  }
  wipePrivateLocalCacheAndLock();
  if (firebaseCtx.auth && firebaseCtx.sdk) {
    await firebaseCtx.sdk.authMod.signOut(firebaseCtx.auth).catch(() => {});
  }
}

async function startGoogleSignIn({ forceSheetsConsent = false } = {}) {
  if (!firebaseCtx.auth || !firebaseCtx.sdk) return null;
  const { authMod } = firebaseCtx.sdk;
  const provider = new authMod.GoogleAuthProvider();
  provider.addScope('https://www.googleapis.com/auth/spreadsheets.readonly');
  if (forceSheetsConsent) {
    provider.setCustomParameters({ prompt: 'consent' });
  }

  try {
    setAuthGateState({
      locked: !firebaseCtx.ownerVerified,
      message: 'Открываем окно входа Google…',
      showSignInButton: false
    });
    const result = forceSheetsConsent && firebaseCtx.ownerVerified && firebaseCtx.auth.currentUser
      ? await authMod.reauthenticateWithPopup(firebaseCtx.auth.currentUser, provider)
      : await authMod.signInWithPopup(firebaseCtx.auth, provider);
    const cred = authMod.GoogleAuthProvider.credentialFromResult(result);
    const token = cred && cred.accessToken ? cred.accessToken : null;
    if (token) saveGoogleToken(token);
    return token;
  } catch (err) {
    const code = (err && err.code) || '';
    // На iPhone / iPad при блокировке всплывающего окна автоматически переключаемся на Redirect
    if (code === 'auth/popup-blocked') {
      if (forceSheetsConsent && firebaseCtx.ownerVerified && firebaseCtx.auth.currentUser) {
        await authMod.reauthenticateWithRedirect(firebaseCtx.auth.currentUser, provider);
      } else await authMod.signInWithRedirect(firebaseCtx.auth, provider);
      return null;
    }
    console.warn('[sync] Вход Google не завершён:', err);
    if (!firebaseCtx.ownerVerified) {
      let msg = 'Вход не выполнен. Нажми кнопку ниже, чтобы войти через Google.';
      if (code === 'auth/unauthorized-domain') {
        msg = 'Этот домен ещё не добавлен в Authorized domains в Firebase Console → Authentication → Settings.';
      } else if (code === 'auth/operation-not-allowed') {
        msg = 'Включи вход через Google в Firebase Console → Authentication → Sign-in method → Google.';
      }
      setAuthGateState({ locked: true, message: msg, showSignInButton: true });
    } else {
      bridge.showToast('Окно Google закрыто');
    }
    return null;
  }
}

async function initAuthAndSync() {
  const cfg = getBaseConfig();
  const gateBtn = document.getElementById('authGateSignInBtn');
  if (gateBtn) {
    gateBtn.onclick = () => startGoogleSignIn();
  }

  // Строго очищаем любой незащищённый кеш до подтверждения владельца
  try {
    if (bridge && bridge.STORAGE_KEY && !firebaseCtx.ownerVerified) {
      // Держим интерфейс скрытым до завершения проверки Firebase Auth
      document.body.classList.add('auth-locked');
    }
  } catch (e) {}

  if (!isFirebaseConfigured(cfg)) {
    setAuthGateState({
      locked: true,
      message: 'Проект Firebase ещё не указан в config.js.',
      showSignInButton: false
    });
    return;
  }

  try {
    const { appMod, authMod, fsMod } = await loadFirebaseSdk();
    const existingApps = appMod.getApps();
    firebaseCtx.app = existingApps.length ? existingApps[0] : appMod.initializeApp(cfg.firebase);
    firebaseCtx.auth = authMod.getAuth(firebaseCtx.app);

    // Долгосрочное сохранение входа между посещениями на iPhone, iPad и MacBook
    await authMod.setPersistence(firebaseCtx.auth, authMod.browserLocalPersistence);

    firebaseCtx.db = fsMod.getFirestore(firebaseCtx.app);

    // Обработка возврата после signInWithRedirect на iOS
    authMod.getRedirectResult(firebaseCtx.auth).then((res) => {
      if (res) {
        const cred = authMod.GoogleAuthProvider.credentialFromResult(res);
        if (cred && cred.accessToken) saveGoogleToken(cred.accessToken);
      }
    }).catch(() => {});

    authMod.onAuthStateChanged(firebaseCtx.auth, async (user) => {
      firebaseCtx.user = user || null;
      if (!user) {
        wipePrivateLocalCacheAndLock();
        return;
      }
      await verifyOwnerAndStartSync(user);
    });
  } catch (err) {
    console.error('[sync] Ошибка инициализации Firebase:', err);
    setAuthGateState({
      locked: true,
      message: 'Не удалось подключиться к серверу авторизации Firebase. Проверь интернет-соединение.',
      showSignInButton: false
    });
  }
}

/* ============================================================================
   ИМПОРТ / ЭКСПОРТ РЕЗЕРВНОЙ КОПИИ (ТОЛЬКО ПОСЛЕ АВТОРИЗАЦИИ ВЛАДЕЛЬЦА)
   ============================================================================ */
function exportBackupJson() {
  if (!bridge || !firebaseCtx.ownerVerified) return;
  const st = bridge.getState();
  const full = Object.assign({}, st, { loans: bridge.getLoans() });
  const blob = new Blob([JSON.stringify(full, null, 2)], { type: 'application/json;charset=utf-8' });
  const a = document.createElement('a');
  const dt = new Date().toISOString().slice(0, 10);
  a.href = URL.createObjectURL(blob);
  a.download = `natali-dashboard-backup-${dt}.json`;
  a.click();
  URL.revokeObjectURL(a.href);
  bridge.showToast('Резервная копия скачана');
}

function importBackupJson(file) {
  if (!file || !bridge || !firebaseCtx.ownerVerified) return;
  const reader = new FileReader();
  reader.onload = async (ev) => {
    try {
      const parsed = JSON.parse(String(ev.target.result || ''));
      if (!parsed || typeof parsed !== 'object') throw new Error('Bad JSON');
      const now = Date.now();
      const newTs = {};
      ['theme', 'wheel', 'paidThroughIdx', 'cashNow', 'loans', 'game', 'ledgerMonthIdx', 'goals', 'weights', 'settings'].forEach(k => { newTs[k] = now; });
      Object.keys(parsed.dailyLogs || {}).forEach(dk => { newTs['day_' + dk] = now; });
      Object.keys(parsed.ledgerByMonth || {}).forEach(mk => { newTs['ledger_' + mk] = now; });
      parsed._ts = newTs;
      if (parsed.spreadsheetId) parsed.spreadsheetId = extractSpreadsheetId(parsed.spreadsheetId);

      bridge.applyExternalState(parsed, { persistLocal: true, triggerCloud: false });
      snapshotCurrentHashes();
      await executeTransactionalCloudPush();
      bridge.showToast('Данные загружены и синхронизированы в Firebase ✓');
      updateSyncModalUI();
    } catch (err) {
      bridge.showToast('Не удалось прочитать JSON-файл');
    }
  };
  reader.readAsText(file);
}

/* ============================================================================
   ОКНО «☁️ СИНХРОНИЗАЦИЯ И ЗАЩИТА ДАННЫХ»
   ============================================================================ */
function updateHeaderIndicator() {
  const btn = document.getElementById('syncHdrBtn');
  if (!btn) return;
  if (syncStatus.cloudConnected) {
    btn.innerHTML = '☁️ <span style="display:inline-block;width:7px;height:7px;border-radius:50%;background:#10b981;margin-left:2px;"></span>';
    btn.title = 'Защищённое облако подключено (' + syncStatus.userEmail + ')';
  } else {
    btn.textContent = '☁️';
    btn.title = 'Синхронизация';
  }
}

function fmtTime(dt) {
  if (!dt) return 'ещё не обновлялось';
  return dt.toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' });
}

function escAttr(s) {
  return String(s || '').replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
}

function updateSyncModalUI() {
  const box = document.getElementById('syncModalDynamic');
  if (!box || !firebaseCtx.ownerVerified) return;
  if (box.contains(document.activeElement) && ['INPUT','TEXTAREA'].includes(document.activeElement.tagName)) return;
  const cfg = getBaseConfig();
  const sources = parseSheetSources(cfg.googleSheets.spreadsheetId);

  box.innerHTML = `
    <div class="sub-box stack" style="gap:8px;">
      <div class="between wrap">
        <div>
          <strong style="font-size:13px;">1. Защищённое облако Firebase (iPhone • iPad • MacBook)</strong>
          <div class="muted" style="font-size:11px;">
            Вход: <b>${escAttr(syncStatus.userEmail)}</b> • Синхр.: ${fmtTime(syncStatus.lastCloudAt)}
          </div>
        </div>
        <span class="badge b-ok">Защищено</span>
      </div>
      <div class="row wrap" style="gap:8px;">
        <button class="btn-primary" id="syncForceCloudBtn" type="button">☁️ Синхронизировать сейчас</button>
        <button class="btn-ghost" id="syncSignOutBtn" type="button" style="color:var(--rose);">🚪 Выйти и очистить кеш</button>
      </div>
    </div>

    <div class="sub-box stack" style="gap:8px;">
      <div class="between wrap">
        <div>
          <strong style="font-size:13px;">2. Закрытые Google Таблицы</strong>
          <div class="muted" style="font-size:11px;">
            Хранятся приватно в Firestore • Получено: ${fmtTime(syncStatus.lastSheetsAt)}<br>${escAttr(syncStatus.sheetsMessage || "Общий остаток: лист «дашборд финансы», E2. Карты и доллары — отдельно.")}
          </div>
        </div>
        <button class="btn-ghost" id="syncSheetsNowBtn" type="button">🔄 Из таблиц</button>
      </div>
      <input id="sheetIdInp" class="input" type="text" placeholder="Ссылка на таблицу финансов" value="${escAttr(sources.finance)}" />
      <input id="nutritionSheetInp" class="input" type="text" placeholder="Ссылка на таблицу Питание и тело" value="${escAttr(sources.nutrition)}" />
      <input id="plannerSheetInp" class="input" type="text" placeholder="Ссылка на таблицу Natali Planner (привычки)" value="${escAttr(getPlannerSource())}" />
      <div class="muted" style="font-size:10px;">Привычки — только чтение; ссылка и отметки сохраняются в закрытом Firebase.</div>
    </div>

    <div class="sub-box stack" style="gap:8px;">
      <div class="between wrap">
        <div>
          <strong style="font-size:13px;">3. Кольцо Oura Ring (Сон 180° + Шаги)</strong>
          <div class="muted" style="font-size:11px;">
            Проверка по токену входа Firebase (без ключей в браузере) • Обновлено: ${fmtTime(syncStatus.lastOuraAt)}<br>${escAttr(syncStatus.ouraMessage)}
          </div>
        </div>
        <button class="btn-ghost" id="syncOuraNowBtn" type="button">💍 Обновить Oura</button>
      </div>
      <input id="ouraUrlInp" class="input" type="url" placeholder="HTTPS URL твоего защищённого прокси Oura" value="${escAttr((cfg.oura && cfg.oura.proxyUrl) || '')}" />
    </div>

    <div class="sub-box between wrap" style="gap:8px;">
      <div>
        <strong style="font-size:12.5px;">📦 Резервная копия данных (JSON)</strong>
        <div class="muted" style="font-size:11px;">Загрузи <code>private-data.local.json</code> или скачай бэкап</div>
      </div>
      <div class="row wrap" style="gap:6px;">
        <label class="btn-primary" style="cursor:pointer;">
          📥 Загрузить JSON
          <input id="importJsonFileInp" type="file" accept=".json,application/json" style="display:none;" />
        </label>
        <button class="btn-ghost" id="exportJsonBtn" type="button">📤 Скачать</button>
      </div>
    </div>
  `;

  const forceCloudBtn = document.getElementById('syncForceCloudBtn');
  if (forceCloudBtn) forceCloudBtn.onclick = () => { savePrivateCloudSettings(); executeTransactionalCloudPush(); bridge.showToast('Синхронизация запущена'); };

  const signOutBtn = document.getElementById('syncSignOutBtn');
  if (signOutBtn) signOutBtn.onclick = () => signOutAndWipe();

  const sheetsBtn = document.getElementById('syncSheetsNowBtn');
  if (sheetsBtn) sheetsBtn.onclick = async () => { if (savePrivateCloudSettings() !== false && (await savePlannerSource(document.getElementById('plannerSheetInp')?.value || '')) !== false) syncGoogleSheets({ silent: false, requestTokenIfMissing: true }); };

  const ouraBtn = document.getElementById('syncOuraNowBtn');
  if (ouraBtn) ouraBtn.onclick = () => { savePrivateCloudSettings(); syncOura({ silent: false }); };

  ['sheetIdInp', 'nutritionSheetInp', 'ouraUrlInp'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.onchange = savePrivateCloudSettings;
  });

  const plannerInp=document.getElementById('plannerSheetInp');
  if(plannerInp) plannerInp.onchange=()=>savePlannerSource(plannerInp.value);
  const expBtn = document.getElementById('exportJsonBtn');
  if (expBtn) expBtn.onclick = exportBackupJson;

  const impInp = document.getElementById('importJsonFileInp');
  if (impInp) impInp.onchange = (e) => importBackupJson(e.target.files && e.target.files[0]);
}

function savePrivateCloudSettings() {
  if (!bridge || !firebaseCtx.ownerVerified) return;
  const st = bridge.getState();
  const sheetEl = document.getElementById('sheetIdInp');
  const nutritionEl = document.getElementById('nutritionSheetInp');
  const ouraEl = document.getElementById('ouraUrlInp');
  let changed = false;

  if (sheetEl) {
    const fin = extractSpreadsheetId(sheetEl.value);
    const nut = extractSpreadsheetId(nutritionEl?.value || '');
    if ([fin,nut].some(x => x && !/^[\w-]{15,100}$/.test(x)) || (fin+'|'+nut).length>128) { bridge.showToast('Проверь ссылки на Google Таблицы'); return false; }
    const nextSid = nut ? fin+'|'+nut : fin;
    if ((st.spreadsheetId || '') !== nextSid) {
      st.spreadsheetId = nextSid;
      changed = true;
    }
  }
  if (ouraEl) {
    const nextUrl = ouraEl.value.trim();
    if ((st.ouraProxyUrl || '') !== nextUrl) {
      st.ouraProxyUrl = nextUrl;
      changed = true;
    }
  }
  if (changed) {
    stampModifiedSections();
    bridge.applyExternalState({}, { persistLocal: true, triggerCloud: true });
    scheduleCloudPush();
  }
  return true;
}

function mountSyncUI() {
  const hdrActions = document.querySelector('.hdr-actions');
  if (hdrActions && !document.getElementById('syncHdrBtn')) {
    const btn = document.createElement('button');
    btn.id = 'syncHdrBtn';
    btn.className = 'btn-ghost';
    btn.type = 'button';
    btn.textContent = '☁️';
    btn.onclick = () => {
      if (!firebaseCtx.ownerVerified) return;
      updateSyncModalUI();
      const m = document.getElementById('syncModal');
      if (m) m.classList.add('open');
    };
    hdrActions.insertBefore(btn, hdrActions.firstChild);

    const refreshBtn = document.getElementById('refreshAllBtn');
    if (refreshBtn) {
      refreshBtn.addEventListener('click', () => {
        if (!firebaseCtx.ownerVerified) return;
        bridge.renderAll();
        syncGoogleSheets({silent:false,requestTokenIfMissing:true});
        syncOura({ silent: true });
      });
    }
  }

  if (!document.getElementById('syncModal')) {
    const modal = document.createElement('div');
    modal.id = 'syncModal';
    modal.className = 'modal-bg';
    modal.onclick = (e) => { if (e.target === modal) modal.classList.remove('open'); };
    modal.innerHTML = `
      <div class="modal-box" style="max-width:540px;">
        <div class="card-head">
          <h3 style="font-size:16.5px; font-weight:800;">☁️ Синхронизация и защита данных</h3>
          <button class="btn-ghost" type="button" style="padding:4px 9px;" onclick="document.getElementById('syncModal').classList.remove('open')">✕</button>
        </div>
        <div id="syncModalDynamic" class="stack" style="gap:10px;"></div>
      </div>
    `;
    document.body.appendChild(modal);
  }
}

/* ============================================================================
   ЗАПУСК И ПОДПИСКА НА ЛОКАЛЬНЫЕ СОБЫТИЯ / ПРОБУЖДЕНИЕ УСТРОЙСТВ
   ============================================================================ */
function bootstrap() {
  if (!bridge) return;
  mountSyncUI();
  snapshotCurrentHashes();

  bridge.onSave(() => {
    if (!firebaseCtx.ownerVerified) return;
    const changed = stampModifiedSections();
    if (changed.length > 0) {
      scheduleCloudPush(650);
    }
  });

  bridge.onDateChange((newDateKey) => {
    if (!firebaseCtx.ownerVerified) return;
    syncOura({ dateKey: newDateKey, silent: true });
  });

  // При пробуждении iPhone / iPad / MacBook или появлении интернета — синхронизируем без потерь
  window.addEventListener('online', () => {
    if (firebaseCtx.ownerVerified) executeTransactionalCloudPush();
  });
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && firebaseCtx.ownerVerified) {
      executeTransactionalCloudPush();
      if (getPlannerSource() && !sheetsInFlight) refreshPlannerHabits(false);
    }
  });

  setInterval(()=>{ if(document.visibilityState==='visible' && getPlannerSource() && getSavedGoogleToken() && !sheetsInFlight) refreshPlannerHabits(false); },5*60*1000);
  initAuthAndSync();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', bootstrap);
} else {
  bootstrap();
}
