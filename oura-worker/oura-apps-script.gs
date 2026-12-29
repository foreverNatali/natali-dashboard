/** Private Oura OAuth2 proxy. See OURA-SETUP.md. Requires verified Firebase owner email + UID.
 * OAuth client secret and rotating tokens remain in private Script Properties.
 * Public GET is only the one-time, state-checked OAuth callback; POST checks Firebase owner.
 */
function doPost(e) {
  var props = PropertiesService.getScriptProperties();
  var fbApiKey = (props.getProperty('FIREBASE_API_KEY') || '').trim();
  var ownerEmail = (props.getProperty('OWNER_EMAIL') || '').trim().toLowerCase();
  var ownerUid = (props.getProperty('OWNER_UID') || '').trim();
  if (!fbApiKey || !ownerEmail || !ownerUid) return jsonOut({ok:false,error:'Прокси не настроен'});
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

  var ouraToken;
  try { ouraToken = getOuraAccessToken_(); } catch(e) { return jsonOut({ok:false,error:'Нужно подключить Oura OAuth в настройках скрипта'}); }

  var date = /^\d{4}-\d{2}-\d{2}$/.test(body.date || '')
    ? body.date
    : Utilities.formatDate(new Date(), 'GMT+3', 'yyyy-MM-dd');

  var parts = date.split('-').map(Number);
  var prevDate = Utilities.formatDate(new Date(Date.UTC(parts[0], parts[1] - 1, parts[2] - 1)), 'UTC', 'yyyy-MM-dd');
  var nextDate = Utilities.formatDate(new Date(Date.UTC(parts[0], parts[1] - 1, parts[2] + 1)), 'UTC', 'yyyy-MM-dd');

  var opts = {
    method: 'get',
    headers: { Authorization: 'Bearer ' + ouraToken, 'User-Agent':'NataliDashboard/1.1' },
    muteHttpExceptions: true
  };

  try {
    var dsRes = UrlFetchApp.fetch('https://api.ouraring.com/v2/usercollection/daily_sleep?start_date=' + prevDate + '&end_date=' + nextDate, opts);
    var slRes = UrlFetchApp.fetch('https://api.ouraring.com/v2/usercollection/sleep?start_date=' + prevDate + '&end_date=' + nextDate, opts);
    var acRes = UrlFetchApp.fetch('https://api.ouraring.com/v2/usercollection/daily_activity?start_date=' + prevDate + '&end_date=' + nextDate, opts);

    if ([dsRes,slRes,acRes].every(function(res){return res.getResponseCode() !== 200;})) return jsonOut({ok:false,error:'Oura API не вернул данные'});
    var dsData = dsRes.getResponseCode() === 200 ? (JSON.parse(dsRes.getContentText()).data || []) : [];
    var slData = slRes.getResponseCode() === 200 ? (JSON.parse(slRes.getContentText()).data || []) : [];
    var acData = acRes.getResponseCode() === 200 ? (JSON.parse(acRes.getContentText()).data || []) : [];

    var dsItem = dsData.filter(function(x) { return x.day === date; })[0] || null;
    var daySessions = slData.filter(function(x) { return x.day === date; });
    var mainSession = daySessions.filter(function(x) { return x.type === 'long_sleep'; })[0] ||
      daySessions.sort(function(a, b) { return (b.total_sleep_duration || 0) - (a.total_sleep_duration || 0); })[0] || null;
    var actItem = acData.filter(function(x) { return x.day === date; })[0] || null;

    var score = (dsItem && typeof dsItem.score === 'number') ? dsItem.score : null;
    var duration = mainSession ? fmtSecRu(mainSession.total_sleep_duration) : '';
    var deep = mainSession && typeof mainSession.deep_sleep_duration === 'number' ? fmtSecRu(mainSession.deep_sleep_duration) || '0м' : '';
    var rem = mainSession && typeof mainSession.rem_sleep_duration === 'number' ? fmtSecRu(mainSession.rem_sleep_duration) || '0м' : '';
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
      sleep: { score: score, duration: duration, deepRem: deepRem, deep: deep, rem: rem, hrvHr: hrvHr },
      activity: { steps: steps, status: acRes.getResponseCode() !== 200 ? 'error' : steps === null ? 'pending' : 'ok' }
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
    if (!ownerUid || String(user.localId || '') !== ownerUid) return false;
    return true;
  } catch (e) {
    return false;
  }
}

// Run this function from the private Apps Script editor. Never expose it as a web endpoint.
function beginOuraAuthorization() {
  var props=PropertiesService.getScriptProperties();
  var clientId=props.getProperty('OURA_CLIENT_ID');
  var redirect=props.getProperty('OURA_REDIRECT_URI');
  if (!clientId || !props.getProperty('OURA_CLIENT_SECRET') || !redirect || !/^https:\/\/script\.google\.com\//.test(redirect)) throw new Error('Configure Oura OAuth properties');
  var state=Utilities.getUuid().replace(/-/g,'')+Utilities.getUuid().replace(/-/g,'');
  var verifier=Utilities.getUuid().replace(/-/g,'')+Utilities.getUuid().replace(/-/g,'');
  var challenge=Utilities.base64EncodeWebSafe(Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256,verifier)).replace(/=+$/,'');
  props.setProperty('OURA_PENDING',JSON.stringify({state:state,verifier:verifier,expires:Date.now()+600000}));
  var url='https://cloud.ouraring.com/oauth/authorize?response_type=code&client_id='+encodeURIComponent(clientId)+'&redirect_uri='+encodeURIComponent(redirect)+'&scope=daily&state='+encodeURIComponent(state)+'&code_challenge='+encodeURIComponent(challenge)+'&code_challenge_method=S256';
  console.log(url); // One-time authorization URL; do not share the log.
}
function doGet(e) {
  var params=(e && e.parameter)||{};
  var lock=LockService.getScriptLock();
  if (!lock.tryLock(10000)) return jsonOut({ok:false,error:'Повтори позже'});
  try {
    var props=PropertiesService.getScriptProperties();
    var pending=JSON.parse(props.getProperty('OURA_PENDING')||'null');
    if (!pending || pending.expires<Date.now() || !params.code || params.state!==pending.state) return jsonOut({ok:false,error:'Недействительная или просроченная авторизация'});
    props.deleteProperty('OURA_PENDING');
    exchangeOuraToken_(props,{grant_type:'authorization_code',code:params.code,redirect_uri:props.getProperty('OURA_REDIRECT_URI'),code_verifier:pending.verifier});
    return jsonOut({ok:true,message:'Oura подключено. Вернись в дашборд.'});
  } catch(err) { return jsonOut({ok:false,error:'Не удалось завершить Oura OAuth'}); }
  finally { lock.releaseLock(); }
}
function exchangeOuraToken_(props,payload) {
  var client=props.getProperty('OURA_CLIENT_ID'), secret=props.getProperty('OURA_CLIENT_SECRET');
  if (!client || !secret) throw new Error('Missing Oura OAuth configuration');
  var res=UrlFetchApp.fetch('https://api.ouraring.com/oauth/token',{
    method:'post',payload:payload,headers:{Authorization:'Basic '+Utilities.base64Encode(client+':'+secret),'User-Agent':'NataliDashboard/1.1'},muteHttpExceptions:true
  });
  if (res.getResponseCode()!==200) throw new Error('Oura OAuth failed');
  var token=JSON.parse(res.getContentText());
  if (!token.access_token || !token.refresh_token || !(Number(token.expires_in)>0)) throw new Error('Incomplete token response');
  props.setProperty('OURA_OAUTH_SESSION',JSON.stringify({access:token.access_token,refresh:token.refresh_token,expires:Date.now()+Number(token.expires_in)*1000}));
  return token.access_token;
}
function getOuraAccessToken_() {
  var lock=LockService.getScriptLock();
  lock.waitLock(10000);
  try {
    var props=PropertiesService.getScriptProperties();
    var token=JSON.parse(props.getProperty('OURA_OAUTH_SESSION')||'null');
    if (!token || !token.refresh) throw new Error('Oura not connected');
    if (token.expires>Date.now()+60000 && token.access) return token.access;
    return exchangeOuraToken_(props,{grant_type:'refresh_token',refresh_token:token.refresh});
  } finally {lock.releaseLock();}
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
