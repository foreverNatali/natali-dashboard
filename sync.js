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

function stableHash(val) {
  try {
    return JSON.stringify(val === undefined ? null : val);
  } catch (e) {
    return '';
  }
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
    settings: stableHash([st.spreadsheetId || '', st.ouraProxyUrl || ''])
  };
  const logs = st.dailyLogs || {};
  Object.keys(logs).forEach((dk) => {
    h['day_' + dk] = stableHash(logs[dk]);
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

  const useLocalSettings = (Number(lTs.settings) || 0) > (Number(rTs.settings) || 0);
  const sid = String(useLocalSettings ? (localSt.spreadsheetId || remoteSt.spreadsheetId || '') : (remoteSt.spreadsheetId || localSt.spreadsheetId || '')).trim();
  const ouraUrl = String(useLocalSettings ? (localSt.ouraProxyUrl || remoteSt.ouraProxyUrl || '') : (remoteSt.ouraProxyUrl || localSt.ouraProxyUrl || '')).trim();
  if (sid) out.spreadsheetId = sid;
  if (ouraUrl) out.ouraProxyUrl = ouraUrl;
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
    const tk = 'day_' + dk;
    const lt = Number(lTs[tk]) || 0;
    const rt = Number(rTs[tk]) || 0;
    if (lLogs[dk] !== undefined && (rLogs[dk] === undefined || lt > rt)) {
      mergedLogs[dk] = lLogs[dk];
      if (lt > 0) mergedTs[tk] = lt;
    } else if (rLogs[dk] !== undefined) {
      mergedLogs[dk] = rLogs[dk];
      if (rt > 0) mergedTs[tk] = rt;
    }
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

async function syncGoogleSheets({ silent = true, requestTokenIfMissing = false } = {}) {
  if (!firebaseCtx.ownerVerified) return false;
  const cfg = getBaseConfig();
  const gs = cfg.googleSheets || {};
  const spreadsheetId = extractSpreadsheetId(gs.spreadsheetId);
  if (!spreadsheetId) {
    if (!silent) bridge.showToast('Укажи ссылку на свою закрытую Google Таблицу в окне ☁️');
    return false;
  }

  try {
    let token = getSavedGoogleToken();
    if (!token && requestTokenIfMissing) {
      token = await startGoogleSignIn({ forceSheetsConsent: true });
    }
    if (!token) {
      if (!silent) bridge.showToast('Нажми «🔄 Из таблицы» ещё раз для подтверждения чтения Google Sheets');
      return false;
    }

    const metaRes = await fetch(
      `https://sheets.googleapis.com/v4/spreadsheets/${encodeURIComponent(spreadsheetId)}?fields=sheets.properties.title`,
      { headers: { Authorization: `Bearer ${token}` } }
    );

    if (metaRes.status === 401 || metaRes.status === 403) {
      inMemorySheetsToken = null;
      sessionStorage.removeItem(GSHEET_TOKEN_KEY);
      if (!silent) {
        const errJson = await metaRes.json().catch(() => ({}));
        const msg = (errJson && errJson.error && errJson.error.message) || '';
        if (msg.includes('Sheets API has not been used') || msg.includes('disabled')) {
          bridge.showToast('Включи Google Sheets API в проекте natali-dashboard-2027 (см. SETUP.md)');
        } else {
          bridge.showToast('Доступ к таблице истёк — нажми «🔄 Из таблицы» для обновления токена');
        }
      }
      return false;
    }
    if (!metaRes.ok) return false;

    const meta = await metaRes.json();
    const titles = (meta.sheets || []).map(s => s.properties && s.properties.title).filter(Boolean);
    const findTab = (preferred, keywords) => {
      const exact = titles.find(t => t.toLowerCase().trim() === String(preferred || '').toLowerCase().trim());
      if (exact) return exact;
      return titles.find(t => keywords.some(kw => t.toLowerCase().includes(kw))) || null;
    };

    const debtsTab = findTab(gs.sheets.debts, ['долг', 'кредит']);
    const ledgerTab = findTab(gs.sheets.ledger, ['доход', 'расход', 'бюджет']);
    const gameTab = findTab(gs.sheets.game, ['игра', '+10', '10%']);
    const ranges = [debtsTab, ledgerTab, gameTab].filter(Boolean);
    if (!ranges.length) {
      if (!silent) bridge.showToast('В таблице не найдены листы Долги / Доходы и расходы / Игра +10%');
      return false;
    }

    const q = ranges.map(r => `ranges=${encodeURIComponent(`'${r.replace(/'/g, "''")}'!A1:Z200`)}`).join('&');
    const valRes = await fetch(
      `https://sheets.googleapis.com/v4/spreadsheets/${encodeURIComponent(spreadsheetId)}/values:batchGet?valueRenderOption=FORMATTED_VALUE&${q}`,
      { headers: { Authorization: `Bearer ${token}` } }
    );
    if (!valRes.ok) return false;

    const valJson = await valRes.json();
    const valueRanges = valJson.valueRanges || [];
    let updatedAny = false;

    ranges.forEach((tabName, idx) => {
      const rows = (valueRanges[idx] && valueRanges[idx].values) || [];
      if (tabName === debtsTab) updatedAny = applyDebtsRows(rows) || updatedAny;
      else if (tabName === ledgerTab) updatedAny = applyLedgerRows(rows) || updatedAny;
      else if (tabName === gameTab) updatedAny = applyGameRows(rows) || updatedAny;
    });

    syncStatus.lastSheetsAt = new Date();
    updateSyncModalUI();
    if (!silent) {
      bridge.showToast(updatedAny ? 'Закрытая Google Таблица синхронизирована ✓' : 'Таблица прочитана (изменений нет)');
    }
    return updatedAny;
  } catch (err) {
    console.warn('[sync] Google Sheets ошибка сети:', err);
    if (!silent) bridge.showToast('Нет связи с Google Таблицей');
    return false;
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
    if (u.protocol !== 'https:' && u.hostname !== 'localhost' && u.hostname !== '127.0.0.1') {
      if (!silent) bridge.showToast('Прокси Oura должен работать только по HTTPS');
      return false;
    }

    const idToken = await firebaseCtx.user.getIdToken();
    let res;
    if (u.hostname.includes('script.google.com') || u.hostname.includes('googleusercontent.com')) {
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
    if (!data || !data.ok) {
      if (!silent) bridge.showToast((data && data.error) || 'Нет данных Oura');
      return false;
    }

    let changed = false;
    if (data.sleep && (data.sleep.score !== null || data.sleep.duration)) {
      if (targetDate === bridge.getActiveDateKey() && typeof window.applySleepSnapshot === 'function') {
        window.applySleepSnapshot({
          score: typeof data.sleep.score === 'number' ? data.sleep.score : undefined,
          duration: data.sleep.duration || undefined,
          deepRem: data.sleep.deepRem || undefined,
          hrvHr: data.sleep.hrvHr || undefined
        });
      } else {
        const log = bridge.getDayLog(targetDate);
        if (typeof data.sleep.score === 'number') {
          log.sleepTicks = Math.max(0, Math.min(41, Math.round((data.sleep.score / 100) * 41)));
        }
        if (data.sleep.duration) log.sleepDuration = data.sleep.duration;
        if (data.sleep.deepRem) log.sleepDeepRem = data.sleep.deepRem;
        if (data.sleep.hrvHr) log.sleepHrv = data.sleep.hrvHr;
      }
      changed = true;
    }

    if (data.activity && typeof data.activity.steps === 'number' && data.activity.steps >= 0) {
      const log = bridge.getDayLog(targetDate);
      log.steps = Math.round(data.activity.steps);
      changed = true;
    }

    if (changed) {
      bridge.applyExternalState({}, { persistLocal: true, triggerCloud: true });
      syncStatus.lastOuraAt = new Date();
      updateSyncModalUI();
      if (!silent) bridge.showToast('Данные Oura Ring обновлены ✓');
    } else if (!silent) {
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
  lastOuraAt: null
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
  if (merged.spreadsheetId && String(merged.spreadsheetId).length <= 128) {
    payload.spreadsheetId = String(merged.spreadsheetId);
  }
  if (merged.ouraProxyUrl && /^https:\/\//.test(String(merged.ouraProxyUrl))) {
    payload.ouraProxyUrl = String(merged.ouraProxyUrl);
  }
  return payload;
}

async function syncPhotosToCloud() {
  if (!firebaseCtx.ownerVerified || !firebaseCtx.user || !firebaseCtx.db || !bridge) return;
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

    await fsMod.runTransaction(firebaseCtx.db, async (tx) => {
      const remoteSnap = await tx.get(userDocRef);
      const localSt = bridge.getState();
      const remoteSt = remoteSnap.exists() ? (remoteSnap.data() || {}) : {};
      const merged = mergeStatesByTimestamp(localSt, remoteSt);
      const docPayload = buildDocFromMergedState(merged);
      tx.set(userDocRef, docPayload, { merge: true });
      if (remoteSnap.exists()) {
        mergedForLocal = merged;
      }
    });

    if (mergedForLocal) {
      bridge.applyExternalState(mergedForLocal, { persistLocal: true, triggerCloud: false });
      snapshotCurrentHashes();
    }
    await syncPhotosToCloud();
    syncStatus.lastCloudAt = new Date();
    updateSyncModalUI();
  } catch (err) {
    console.warn('[sync] Транзакция Firestore отложена (изменения сохранены локально):', err);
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
    const initialSnap = await fsMod.getDoc(userDocRef);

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
      if (!snap.exists()) return;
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
  syncStatus.cloudConnected = false;
  syncStatus.userEmail = '';
  syncStatus.lastCloudAt = null;
  syncStatus.lastSheetsAt = null;
  syncStatus.lastOuraAt = null;
  inMemorySheetsToken = null;
  lastSectionHashes = {};
  syncedPhotoIds.clear();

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
    const result = await authMod.signInWithPopup(firebaseCtx.auth, provider);
    const cred = authMod.GoogleAuthProvider.credentialFromResult(result);
    const token = cred && cred.accessToken ? cred.accessToken : null;
    if (token) saveGoogleToken(token);
    return token;
  } catch (err) {
    const code = (err && err.code) || '';
    // На iPhone / iPad при блокировке всплывающего окна автоматически переключаемся на Redirect
    if (code === 'auth/popup-blocked') {
      await authMod.signInWithRedirect(firebaseCtx.auth, provider);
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
  const cfg = getBaseConfig();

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
          <strong style="font-size:13px;">2. Закрытая Google Таблица «Финансы и долги»</strong>
          <div class="muted" style="font-size:11px;">
            Хранится приватно в твоём Firestore • Обновлено: ${fmtTime(syncStatus.lastSheetsAt)}
          </div>
        </div>
        <button class="btn-ghost" id="syncSheetsNowBtn" type="button">🔄 Из таблицы</button>
      </div>
      <input id="sheetIdInp" class="input" type="text" placeholder="Ссылка или ID закрытой Google Таблицы" value="${escAttr(cfg.googleSheets.spreadsheetId)}" />
    </div>

    <div class="sub-box stack" style="gap:8px;">
      <div class="between wrap">
        <div>
          <strong style="font-size:13px;">3. Кольцо Oura Ring (Сон 180° + Шаги)</strong>
          <div class="muted" style="font-size:11px;">
            Проверка по токену входа Firebase (без ключей в браузере) • Обновлено: ${fmtTime(syncStatus.lastOuraAt)}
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
  if (sheetsBtn) sheetsBtn.onclick = () => { savePrivateCloudSettings(); syncGoogleSheets({ silent: false, requestTokenIfMissing: true }); };

  const ouraBtn = document.getElementById('syncOuraNowBtn');
  if (ouraBtn) ouraBtn.onclick = () => { savePrivateCloudSettings(); syncOura({ silent: false }); };

  ['sheetIdInp', 'ouraUrlInp'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.onchange = savePrivateCloudSettings;
  });

  const expBtn = document.getElementById('exportJsonBtn');
  if (expBtn) expBtn.onclick = exportBackupJson;

  const impInp = document.getElementById('importJsonFileInp');
  if (impInp) impInp.onchange = (e) => importBackupJson(e.target.files && e.target.files[0]);
}

function savePrivateCloudSettings() {
  if (!bridge || !firebaseCtx.ownerVerified) return;
  const st = bridge.getState();
  const sheetEl = document.getElementById('sheetIdInp');
  const ouraEl = document.getElementById('ouraUrlInp');
  let changed = false;

  if (sheetEl) {
    const nextSid = extractSpreadsheetId(sheetEl.value);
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
  }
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

    const refreshBtn = hdrActions.querySelector('.btn-primary');
    if (refreshBtn) {
      refreshBtn.addEventListener('click', () => {
        if (!firebaseCtx.ownerVerified) return;
        executeTransactionalCloudPush();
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
    }
  });

  initAuthAndSync();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', bootstrap);
} else {
  bootstrap();
}
