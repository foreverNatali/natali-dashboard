/**
 * Защищённый Google Apps Script для Oura Ring API v2 (Fail-Closed, 0 ₽)
 * Авторизация: проверяет короткоживущий токен входа Firebase Auth (idToken),
 * поэтому НИКАКИЕ постоянные пароли или ключи в браузере (localStorage) не хранятся!
 *
 * Настройка в script.google.com → ⚙️ Настройки проекта → Свойства скрипта:
 *   - OURA_TOKEN       = твой Personal Access Token из cloud.ouraring.com
 *   - FIREBASE_API_KEY = AIzaSyBBZsbrfDIrrQp9dmjFXV93_qNvjaCUobQ (Web API Key проекта natali-dashboard-2027)
 *   - OWNER_EMAIL      = твой Google-email владельца
 *   - OWNER_UID        = (по желанию) твой Firebase UID владельца
 */

function doPost(e) {
  var props = PropertiesService.getScriptProperties();
  var ouraToken = (props.getProperty('OURA_TOKEN') || '').trim();
  var fbApiKey = (props.getProperty('FIREBASE_API_KEY') || '').trim();
  var ownerEmail = (props.getProperty('OWNER_EMAIL') || '').trim().toLowerCase();
  var ownerUid = (props.getProperty('OWNER_UID') || '').trim();

  // FAIL-CLOSED: без настроенных серверных свойств скрипт полностью закрыт
  if (!ouraToken || !fbApiKey || !ownerEmail) {
    return jsonOut({ ok: false, error: 'Сервер закрыт: задайте OURA_TOKEN, FIREBASE_API_KEY и OWNER_EMAIL в Свойствах скрипта' });
  }

  var body = {};
  try {
    body = JSON.parse((e && e.postData && e.postData.contents) ? e.postData.contents : '{}');
  } catch (err) {
    return jsonOut({ ok: false, error: 'Некорректный формат запроса' });
  }

  var idToken = String(body.idToken || '').trim();
  if (!verifyFirebaseOwner(idToken, fbApiKey, ownerEmail, ownerUid)) {
    return jsonOut({ ok: false, error: 'Доступ запрещён: требуется активный вход владельца через Firebase Google Auth' });
  }

  var date = /^\d{4}-\d{2}-\d{2}$/.test(body.date || '')
    ? body.date
    : Utilities.formatDate(new Date(), 'GMT+3', 'yyyy-MM-dd');

  var parts = date.split('-').map(Number);
  var prevDate = Utilities.formatDate(new Date(Date.UTC(parts[0], parts[1] - 1, parts[2] - 1)), 'UTC', 'yyyy-MM-dd');
  var nextDate = Utilities.formatDate(new Date(Date.UTC(parts[0], parts[1] - 1, parts[2] + 1)), 'UTC', 'yyyy-MM-dd');

  var opts = {
    method: 'get',
    headers: { Authorization: 'Bearer ' + ouraToken },
    muteHttpExceptions: true
  };

  try {
    var dsRes = UrlFetchApp.fetch('https://api.ouraring.com/v2/usercollection/daily_sleep?start_date=' + date + '&end_date=' + date, opts);
    var slRes = UrlFetchApp.fetch('https://api.ouraring.com/v2/usercollection/sleep?start_date=' + prevDate + '&end_date=' + nextDate, opts);
    var acRes = UrlFetchApp.fetch('https://api.ouraring.com/v2/usercollection/daily_activity?start_date=' + date + '&end_date=' + date, opts);

    var dsData = dsRes.getResponseCode() === 200 ? (JSON.parse(dsRes.getContentText()).data || []) : [];
    var slData = slRes.getResponseCode() === 200 ? (JSON.parse(slRes.getContentText()).data || []) : [];
    var acData = acRes.getResponseCode() === 200 ? (JSON.parse(acRes.getContentText()).data || []) : [];

    var dsItem = dsData.filter(function(x) { return x.day === date; })[0] || dsData[0] || null;
    var daySessions = slData.filter(function(x) { return x.day === date; });
    var mainSession = daySessions.filter(function(x) { return x.type === 'long_sleep'; })[0] ||
      daySessions.sort(function(a, b) { return (b.total_sleep_duration || 0) - (a.total_sleep_duration || 0); })[0] || null;
    var actItem = acData.filter(function(x) { return x.day === date; })[0] || acData[0] || null;

    var score = (dsItem && typeof dsItem.score === 'number') ? dsItem.score : null;
    var duration = mainSession ? fmtSecRu(mainSession.total_sleep_duration) : '';
    var deepRem = mainSession ? fmtSecRu((Number(mainSession.deep_sleep_duration) || 0) + (Number(mainSession.rem_sleep_duration) || 0)) : '';
    var hrvHr = '';
    if (mainSession) {
      var hrv = mainSession.average_hrv ? Math.round(mainSession.average_hrv) : null;
      var hr = mainSession.lowest_heart_rate ? Math.round(mainSession.lowest_heart_rate) : (mainSession.average_heart_rate ? Math.round(mainSession.average_heart_rate) : null);
      if (hrv !== null || hr !== null) hrvHr = (hrv !== null ? hrv : '—') + ' / ' + (hr !== null ? hr : '—');
    }
    var steps = (actItem && typeof actItem.steps === 'number') ? actItem.steps : null;

    return jsonOut({
      ok: true,
      date: date,
      sleep: { score: score, duration: duration, deepRem: deepRem, hrvHr: hrvHr },
      activity: { steps: steps }
    });
  } catch (err) {
    return jsonOut({ ok: false, error: 'Ошибка запроса к Oura API' });
  }
}

function verifyFirebaseOwner(idToken, fbApiKey, ownerEmail, ownerUid) {
  if (!idToken) return false;
  try {
    var verifyRes = UrlFetchApp.fetch(
      'https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=' + encodeURIComponent(fbApiKey),
      {
        method: 'post',
        contentType: 'application/json',
        payload: JSON.stringify({ idToken: idToken }),
        muteHttpExceptions: true
      }
    );
    if (verifyRes.getResponseCode() !== 200) return false;
    var data = JSON.parse(verifyRes.getContentText());
    var user = (data && data.users && data.users.length) ? data.users[0] : null;
    if (!user || user.emailVerified !== true) return false;
    if (String(user.email || '').toLowerCase() !== ownerEmail) return false;
    if (ownerUid && String(user.localId || '') !== ownerUid) return false;
    return true;
  } catch (e) {
    return false;
  }
}

function doGet() {
  return jsonOut({ ok: false, error: 'Прямой GET-доступ отключён. Используется проверка токена владельца Firebase Auth.' });
}

function fmtSecRu(seconds) {
  var sec = Number(seconds) || 0;
  if (sec <= 0) return '';
  var totalMin = Math.round(sec / 60);
  var h = Math.floor(totalMin / 60);
  var m = totalMin % 60;
  return h > 0 ? (h + 'ч ' + m + 'м') : (m + 'м');
}

function jsonOut(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj)).setMimeType(ContentService.MimeType.JSON);
}
