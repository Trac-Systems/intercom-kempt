// Talks to the local Kempt app (src/server.js). Same origin only. #mock / ?mock=1 swaps in the in-browser fake.

// "#mock" or "#mock=alarm" becomes "?mock=…" so the hash stays free for the router.
{
  const m = /^#mock(?:=([a-z]+))?/.exec(location.hash);
  if (m) history.replaceState(null, '', location.pathname + '?mock=' + (m[1] || '1') + '#/');
}
export const params = new URLSearchParams(location.search);
export const mockMode = params.get('mock');
export const isMock = !!mockMode && mockMode !== '0';

let mock = null;
const getMock = async () => (mock ??= await import('./mock.js'));

export class ApiError extends Error {
  constructor(code, message) { super(message || 'Something went wrong'); this.code = code; }
}

function unauthorized() { window.dispatchEvent(new CustomEvent('kempt:unauthorized')); }

async function answer(r) {
  let j;
  try { j = await r.json(); } catch { throw new ApiError('http_' + r.status, 'Kempt did not answer properly (' + r.status + ')'); }
  if (!j || !j.ok) {
    const code = j?.error?.code || 'error';
    if (code === 'unauthorized') unauthorized();
    throw new ApiError(code, typeof j?.error?.message === 'string' ? j.error.message.slice(0, 300) : 'Something went wrong');
  }
  return j.data;
}

async function request(method, path, body) {
  let r;
  try {
    r = await fetch(path, {
      method, credentials: 'same-origin', cache: 'no-store',
      headers: body ? { 'content-type': 'application/json' } : undefined,
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch { throw new ApiError('offline', 'Kempt is not reachable. Is it still running?'); }
  return answer(r);
}

export async function tool(name, args = {}) {
  if (isMock) return (await getMock()).tool(name, args);
  return request('POST', '/api/v1/tools/' + encodeURIComponent(name), args);
}

export async function status() {
  if (isMock) return (await getMock()).tool('status', {});
  return request('GET', '/api/v1/status');
}

/** Live changes. onChange({areas, revision}); onState(connected); onJob(job progress). Returns stop(). */
export function events(onChange, onState = () => {}, onJob = () => {}) {
  if (isMock) {
    let off = () => {};
    getMock().then(m => { off = m.subscribe(onChange, onJob); onState(true); });
    return () => off();
  }
  let es, retry, stopped = false;
  const open = () => {
    es = new EventSource('/api/v1/events', { withCredentials: true });
    es.addEventListener('open', () => onState(true));
    es.addEventListener('reset', () => onChange({ areas: ['*'] }));
    es.addEventListener('change', e => { try { onChange(JSON.parse(e.data)); } catch { /* ignore */ } });
    es.addEventListener('job', e => { try { onJob(JSON.parse(e.data)); } catch { /* ignore */ } });
    es.addEventListener('error', () => {
      onState(false); es.close();
      if (!stopped) retry = setTimeout(open, 3000);
    });
  };
  open();
  return () => { stopped = true; clearTimeout(retry); es?.close(); };
}

/**
 * Opened as /#ticket=<t>: trade the one-time ticket for a session cookie, then drop the hash.
 * Returns 'none' (no ticket in the URL), 'ok', or 'expired'.
 */
export async function ticketLogin() {
  const m = /(?:^#|&)ticket=([A-Za-z0-9_-]{22,128})/.exec(location.hash);
  if (!/ticket=/.test(location.hash)) return 'none';
  history.replaceState(null, '', location.pathname + location.search + '#/');
  if (isMock) return 'ok';
  if (!m) return 'expired';
  try { await request('POST', '/api/v1/session', { ticket: m[1] }); return 'ok'; }
  catch (e) { return e.code === 'unauthorized' ? 'expired' : Promise.reject(e); }
}
