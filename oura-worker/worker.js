/**
 * Cloudflare Worker — ЗАЩИЩЁННЫЙ прокси для Oura Ring API v2
 * Авторизация: по короткоживущему токену входа Firebase Auth (Google Sign-In),
 * БЕЗ хранения каких-либо постоянных ключей в браузере (localStorage) или в коде сайта!
 *
 * Секреты задаются ТОЛЬКО на сервере Cloudflare (Workers → Settings → Variables and Secrets):
 *   - OURA_TOKEN       : твой Personal Access Token из cloud.ouraring.com (Secret)
 *   - FIREBASE_API_KEY : публичный Web API Key проекта natali-dashboard-2027
 *   - OWNER_EMAIL      : твой Google-email владельца (Secret)
 *   - OWNER_UID        : (рекомендуется) твой Firebase UID владельца (Secret)
 *   - ALLOWED_ORIGIN   : https://forevernatali.github.io
 */

function shiftIsoDate(isoDate, deltaDays) {
  const [y, m, d] = isoDate.split('-').map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d + deltaDays));
  return dt.toISOString().slice(0, 10);
}

function formatDurationRu(seconds) {
  const sec = Number(seconds) || 0;
  if (sec <= 0) return '';
  const totalMin = Math.round(sec / 60);
  const h = Math.floor(totalMin / 60);
  const m = totalMin % 60;
  return h > 0 ? `${h}ч ${m}м` : `${m}м`;
}

function checkOrigin(request, env) {
  const origin = request.headers.get('Origin') || '';
  const allowedList = (env.ALLOWED_ORIGIN || 'https://forevernatali.github.io')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean);
  const isLocal = origin.startsWith('http://localhost:') || origin.startsWith('http://127.0.0.1:');
  const isAllowed = !origin || allowedList.includes(origin) || isLocal;
  return {
    isAllowed,
    headers: {
      'Access-Control-Allow-Origin': isAllowed && origin ? origin : allowedList[0],
      'Access-Control-Allow-Methods': 'GET, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Vary': 'Origin'
    }
  };
}

async function verifyFirebaseOwnerToken(idToken, env) {
  if (!idToken || !env.FIREBASE_API_KEY || !env.OWNER_EMAIL) return false;
  const res = await fetch(
    `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(env.FIREBASE_API_KEY)}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ idToken })
    }
  );
  if (!res.ok) return false;
  const data = await res.json();
  const user = data && Array.isArray(data.users) ? data.users[0] : null;
  if (!user || user.emailVerified !== true) return false;
  if (String(user.email || '').toLowerCase() !== String(env.OWNER_EMAIL).trim().toLowerCase()) {
    return false;
  }
  if (env.OWNER_UID && String(user.localId || '') !== String(env.OWNER_UID).trim()) {
    return false;
  }
  return true;
}

export default {
  async fetch(request, env) {
    const { isAllowed, headers } = checkOrigin(request, env);

    if (!isAllowed) {
      return new Response(JSON.stringify({ ok: false, error: 'Forbidden origin' }), {
        status: 403,
        headers: { 'Content-Type': 'application/json; charset=utf-8' }
      });
    }

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers });
    }

    if (request.method !== 'GET') {
      return new Response(JSON.stringify({ ok: false, error: 'Method not allowed' }), {
        status: 405,
        headers: { ...headers, 'Content-Type': 'application/json; charset=utf-8' }
      });
    }

    // FAIL-CLOSED: без настроенных секретов владельца прокси закрыт
    if (!env.OURA_TOKEN || !env.FIREBASE_API_KEY || !env.OWNER_EMAIL) {
      return new Response(
        JSON.stringify({ ok: false, error: 'Server security policy: OURA_TOKEN, FIREBASE_API_KEY, and OWNER_EMAIL are required' }),
        { status: 503, headers: { ...headers, 'Content-Type': 'application/json; charset=utf-8' } }
      );
    }

    const authHdr = request.headers.get('Authorization') || '';
    const idToken = authHdr.startsWith('Bearer ') ? authHdr.slice(7).trim() : '';
    const isOwner = await verifyFirebaseOwnerToken(idToken, env);
    if (!isOwner) {
      return new Response(JSON.stringify({ ok: false, error: 'Unauthorized: valid owner Firebase session required' }), {
        status: 401,
        headers: { ...headers, 'Content-Type': 'application/json; charset=utf-8' }
      });
    }

    const url = new URL(request.url);
    const nowMsk = new Date(Date.now() + 3 * 3600 * 1000).toISOString().slice(0, 10);
    const date = /^\d{4}-\d{2}-\d{2}$/.test(url.searchParams.get('date') || '')
      ? url.searchParams.get('date')
      : nowMsk;

    const prevDate = shiftIsoDate(date, -1);
    const nextDate = shiftIsoDate(date, 1);
    const ouraAuth = { Authorization: `Bearer ${env.OURA_TOKEN}` };

    try {
      const [dailySleepRes, sleepRes, activityRes] = await Promise.all([
        fetch(`https://api.ouraring.com/v2/usercollection/daily_sleep?start_date=${date}&end_date=${date}`, { headers: ouraAuth }),
        fetch(`https://api.ouraring.com/v2/usercollection/sleep?start_date=${prevDate}&end_date=${nextDate}`, { headers: ouraAuth }),
        fetch(`https://api.ouraring.com/v2/usercollection/daily_activity?start_date=${date}&end_date=${date}`, { headers: ouraAuth })
      ]);

      const dailySleepJson = dailySleepRes.ok ? await dailySleepRes.json() : { data: [] };
      const sleepJson = sleepRes.ok ? await sleepRes.json() : { data: [] };
      const activityJson = activityRes.ok ? await activityRes.json() : { data: [] };

      const dsItem = (dailySleepJson.data || []).find(x => x.day === date) || (dailySleepJson.data || [])[0] || null;
      const daySessions = (sleepJson.data || []).filter(x => x.day === date);
      const mainSession =
        daySessions.find(x => x.type === 'long_sleep') ||
        daySessions.sort((a, b) => (b.total_sleep_duration || 0) - (a.total_sleep_duration || 0))[0] ||
        null;

      const actItem = (activityJson.data || []).find(x => x.day === date) || (activityJson.data || [])[0] || null;

      const score = dsItem && typeof dsItem.score === 'number' ? dsItem.score : null;
      const duration = mainSession ? formatDurationRu(mainSession.total_sleep_duration) : '';
      const deepRem = mainSession
        ? formatDurationRu((Number(mainSession.deep_sleep_duration) || 0) + (Number(mainSession.rem_sleep_duration) || 0))
        : '';

      let hrvHr = '';
      if (mainSession) {
        const hrv = mainSession.average_hrv ? Math.round(mainSession.average_hrv) : null;
        const hr = mainSession.lowest_heart_rate
          ? Math.round(mainSession.lowest_heart_rate)
          : (mainSession.average_heart_rate ? Math.round(mainSession.average_heart_rate) : null);
        if (hrv !== null || hr !== null) {
          hrvHr = `${hrv !== null ? hrv : '—'} / ${hr !== null ? hr : '—'}`;
        }
      }

      const steps = actItem && typeof actItem.steps === 'number' ? actItem.steps : null;

      return new Response(
        JSON.stringify({
          ok: true,
          date,
          sleep: { score, duration, deepRem, hrvHr },
          activity: { steps }
        }),
        {
          status: 200,
          headers: {
            ...headers,
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store'
          }
        }
      );
    } catch (err) {
      return new Response(JSON.stringify({ ok: false, error: 'Upstream Oura API error' }), {
        status: 502,
        headers: { ...headers, 'Content-Type': 'application/json; charset=utf-8' }
      });
    }
  }
};
