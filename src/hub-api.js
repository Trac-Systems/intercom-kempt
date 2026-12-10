// Client for the AgentHub app API (hub >= 0.2.43). Loopback only. Kempt works without it (standalone).

const LOOPBACK = /^http:\/\/(127\.0\.0\.1|\[::1\]|localhost):\d{1,5}\/app-api\/v1$/u;
const TIMEOUT_MS = 5000;
const RESPONSE_MAX = 4 << 20;
const QUEUE_MAX = 20;

export class HubError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

/** Reads the hub settings from env. Returns null when Kempt runs without AgentHub app API. */
export function hubFromEnv(env = process.env) {
  const base = env.AGENTHUB_APP_API, token = env.AGENTHUB_APP_TOKEN;
  if (typeof base !== 'string' || typeof token !== 'string' || !LOOPBACK.test(base) || token.length < 16) return null;
  return { base, token };
}

/** Optional features the person turned on for this app in AgentHub. */
export function featuresFromEnv(env = process.env) {
  const accepted = new Set(['community']);
  return new Set(String(env.AGENTHUB_FEATURES ?? '').split(',').map(s => s.trim()).filter(s => accepted.has(s)));
}

/**
 * Creates the authenticated client for the loopback app API.
 * Alerts are queued (bounded, serialized) and retried on the next send; summaries are attempted once per call.
 */
export function createHub(config, { fetchImpl = globalThis.fetch, log = () => {} } = {}) {
  const queue = [];
  async function call(method, path, body) {
    if (!config) throw new HubError(503, 'AgentHub is not connected');
    let res;
    try {
      res = await fetchImpl(config.base + path, {
        method, signal: AbortSignal.timeout(TIMEOUT_MS), redirect: 'error',
        headers: { authorization: 'Bearer ' + config.token, ...(body ? { 'content-type': 'application/json' } : {}) },
        ...(body ? { body: JSON.stringify(body) } : {}),
      });
    } catch (e) { throw new HubError(503, 'AgentHub did not answer: ' + (e?.name === 'TimeoutError' ? 'timeout' : e?.message)); }
    let data = null;
    if (res.body) {
      const reader = res.body.getReader();
      const chunks = [];
      let received = 0;
      try {
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          received += value.byteLength;
          if (received > RESPONSE_MAX) throw new HubError(502, 'AgentHub returned too much data');
          if (value.byteLength) chunks.push(value);
        }
        if (received) data = JSON.parse(Buffer.concat(chunks, received).toString('utf8'));
      } catch (error) {
        await reader.cancel().catch(() => {});
        if (error instanceof HubError) throw error;
      } finally { reader.releaseLock(); }
    }
    if (!res.ok) throw new HubError(res.status, data?.error?.message ?? data?.message ?? 'AgentHub refused (' + res.status + ')');
    return data;
  }
  // Best effort sends (alerts, summaries): keep the newest per key, bounded.
  let sending = false;
  async function soft(path, body, key) {
    if (!config) return { ok: false, queued: false };
    const previous = queue.findIndex(q => q.key === key);
    if (previous >= 0) queue.splice(previous, 1);
    const current = { path, body, key };
    queue.push(current);
    while (queue.length > QUEUE_MAX) queue.shift();
    if (sending) return { ok: false, queued: true };
    sending = true;
    try {
      let refused = false;
      for (const item of [...queue]) {
        if (!queue.includes(item)) continue;
        try { await call('POST', item.path, item.body); }
        catch (error) {
          if (!(error.status >= 400 && error.status < 500 && error.status !== 429)) return { ok: false, queued: true };
          if (item === current) refused = true;
          log('AgentHub refused ' + item.path + ' (' + error.status + ').');
        }
        const index = queue.indexOf(item);
        if (index >= 0) queue.splice(index, 1);
      }
      return { ok: !refused, queued: false };
    } finally { sending = false; }
  }
  return {
    available: !!config,
    alert: a => soft('/alerts', a, 'alert:' + a.key),
    clearAlert: key => soft('/alerts/clear', { key }, 'alert:' + key),
    // Summaries are sent once per call; a newer scan replaces old data, so nothing is queued.
    async summary(s) {
      if (!config) return { ok: false };
      try { return await call('POST', '/machine-summary', s); }
      catch { return { ok: false }; }
    },
    task: t => call('POST', '/tasks', t),
    // Take a task back out of the AgentHub inbox (AgentHub 0.2.46). Older hubs answer 404: the request stays there.
    async withdrawTask(id) {
      if (!config) return { withdrawn: false };
      try { return await call('POST', '/tasks/withdraw', { id }); }
      catch (error) {
        if (error.status === 404) return { withdrawn: false, unsupported: true };
        throw error;
      }
    },
    machines: () => call('GET', '/machines'),
    agents: () => call('GET', '/agents'),
    // This app's own agent schedule (AgentHub 0.2.45). Older hubs answer 404: no schedule known.
    async agentLoop() {
      if (!config) return null;
      try { return await call('GET', '/agent-loop'); }
      catch (error) {
        if (error.status === 404 || error.status === 403) return null;
        throw error;
      }
    },
    async apps() {
      try { return await call('GET', '/apps'); }
      catch (error) {
        if (error.status === 403 || error.status === 404) return null;
        throw error;
      }
    },
  };
}
