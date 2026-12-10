// The local server on 127.0.0.1: the dashboard (one-time ticket -> session cookie), the tools for the page and for
// agents (bearer tokens in private files), live change events. Adapted from Qord's server.
import { createHmac, randomBytes, timingSafeEqual, createHash } from 'node:crypto';
import { createServer } from 'node:http';
import { readFile, realpath } from 'node:fs/promises';
import { extname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { rmSync } from 'node:fs';
import { writePrivate } from './files.js';
import { callTool, errorResult, toolsFor } from './tools.js';

const ticketsFor = 60_000;
const sessionsFor = 12 * 60 * 60_000;
const limit = 256 * 1024;
const nonce = /^[A-Za-z0-9_-]{22,128}$/u;
const bytes = () => randomBytes(32).toString('base64url');
export const digest = v => createHash('sha256').update(v).digest('hex');
const equal = (a, b) => typeof a === 'string' && typeof b === 'string' && Buffer.byteLength(a) === Buffer.byteLength(b) && timingSafeEqual(Buffer.from(a), Buffer.from(b));
const status = { unauthorized: 401, forbidden: 403, not_found: 404, invalid_argument: 400, conflict: 409, too_large: 413,
  unsupported_media_type: 415, bad_host: 421, rate_limited: 429, internal: 500 };
const httpCode = code => status[code] ?? 400;
const pageDir = fileURLToPath(new URL('../page/', import.meta.url));
const types = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.webp': 'image/webp', '.jpg': 'image/jpeg', '.woff2': 'font/woff2', '.ttf': 'font/ttf', '.ico': 'image/x-icon', '.json': 'application/json',
};
export const TOKEN_FILES = { owner: 'owner-token', agent: 'control-token', stop: 'stop-token' };
class ApiError extends Error { constructor(code, message) { super(message); this.code = code; } }
const need = (ok, code, message) => { if (!ok) throw new ApiError(code, message); };

export function proof(hash, port, kind, id, challenge) {
  return createHmac('sha256', hash).update(['kempt/http/v1', String(port), kind, id, challenge].join('\n')).digest('hex');
}


export async function body(req, keys) {
  need(/^application\/json(?:[;\s]|$)/iu.test(req.headers['content-type'] ?? ''), 'unsupported_media_type', 'Send application/json');
  need(Number(req.headers['content-length'] ?? 0) <= limit, 'too_large', 'Request body is too large');
  const chunks = []; let size = 0;
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > limit) { req.resume(); throw new ApiError('too_large', 'Request body is too large'); }
    chunks.push(chunk);
  }
  let value;
  try { value = JSON.parse(Buffer.concat(chunks).toString() || '{}'); } catch { throw new ApiError('invalid_argument', 'Invalid JSON body'); }
  need(value && typeof value === 'object' && !Array.isArray(value), 'invalid_argument', 'Send a JSON object');
  if (keys) need(Object.keys(value).every(key => keys.includes(key)), 'invalid_argument', 'Unexpected request field');
  return value;
}

async function page(res, pathname, head) {
  const name = pathname === '/' ? '/index.html' : pathname;
  const pieces = name.split('/').slice(1);
  const type = types[extname(name)];
  need(type && pieces.every(p => /^[a-zA-Z0-9][a-zA-Z0-9._-]*$/u.test(p)) && !pieces.includes('node_modules'), 'not_found', 'Not found');
  const root = await realpath(pageDir).catch(() => null);
  const target = root && await realpath(resolve(pageDir, ...pieces)).catch(() => null);
  need(target && target.startsWith(root + sep), 'not_found', 'Not found');
  const data = await readFile(target).catch(() => null);
  need(data, 'not_found', 'Not found');
  res.writeHead(200, { 'content-type': type, 'content-length': data.length });
  res.end(head ? undefined : data);
}

export function writeEventFrame(res, text) {
  if (res.writableLength + Buffer.byteLength(text) > 65536) res.destroy();
  else res.write(text);
}

export async function serve(market, { port = 7461, dataDir, stop, hubOrigin = process.env.AGENT_HUB_ORIGIN } = {}) {
  const safeOrigin = /^http:\/\/127\.0\.0\.1:([1-9]\d{0,4})$/u.exec(hubOrigin ?? '');
  const embedder = safeOrigin && Number(safeOrigin[1]) <= 65535 ? safeOrigin[0] : '';
  const csp = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
    "font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors " + (embedder ? "'self' " + embedder : "'none'");
  const tokens = { owner: bytes(), agent: bytes(), stop: bytes() };
  const hashes = new Map(Object.entries(tokens).map(([k, t]) => [k, digest(t)]));
  const tickets = new Map(), sessions = new Map(), streams = new Map(), pending = new Set();
  let revision = 0, timer, bound, cookieName;
  const OWNER = { kind: 'owner', id: 'owner' }, AGENT = { kind: 'agent', id: 'default' }, STOP = { kind: 'stop', id: 'stop' };
  const setCookie = (v, maxAge) => cookieName + '=' + v + '; Path=/api/v1; HttpOnly; SameSite=Strict; Max-Age=' + maxAge;
  const bounded = (map, key, value, max) => { const now = Date.now(); for (const [k, v] of map) if (v.expires <= now) map.delete(k); while (map.size >= max) map.delete(map.keys().next().value); map.set(key, value); };
  const newTicket = host => { const t = bytes(); bounded(tickets, t, { expires: Date.now() + ticketsFor }, 32); return { url: 'http://' + host + '/#ticket=' + t, expiresIn: ticketsFor / 1000 }; };

  function credentials(req) {
    const a = req.headers.authorization;
    if (a !== undefined) {
      const token = a.startsWith('Bearer ') ? a.slice(7) : '';
      if (!nonce.test(token)) return {};
      const h = digest(token);
      if (equal(h, hashes.get('owner'))) return { caller: OWNER };
      if (equal(h, hashes.get('agent'))) {
        const scope = req.headers['x-kempt-agent-scope'];
        return { caller: typeof scope === 'string' && /^[A-Za-z0-9_-]{43}$/u.test(scope)
          ? { kind: 'agent', id: digest(scope) } : AGENT };
      }
      if (equal(h, hashes.get('stop'))) return { caller: STOP };
      return {};
    }
    const raw = req.headers.cookie?.split(/;\s*/u).find(c => c.startsWith(cookieName + '='))?.slice(cookieName.length + 1);
    const s = nonce.test(raw ?? '') && sessions.get(raw);
    return s && s.expires > Date.now() ? { caller: OWNER, session: raw } : {};
  }
  const json = (res, code, result) => { res.writeHead(code, { 'content-type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(result)); };
  const ok = (res, data) => json(res, 200, { ok: true, data });
  const event = (res, name, data) => writeEventFrame(res, 'id: ' + revision + '\nevent: ' + name + '\ndata: ' + JSON.stringify(data) + '\n\n');
  const heartbeat = setInterval(() => { for (const r of streams.keys()) writeEventFrame(r, ': heartbeat\n\n'); }, 15_000).unref();
  const changed = area => {
    pending.add(area);
    timer ??= setTimeout(() => {
      timer = undefined; revision++;
      const data = { areas: [...pending], revision }; pending.clear();
      for (const r of streams.keys()) event(r, 'change', data);
    }, 150).unref();
  };

  const jobChanged = data => {
    revision++;
    for (const [res, caller] of streams) if (caller.kind === 'owner') event(res, 'job', data);
  };

  const server = createServer(async (req, res) => {
    res.setHeader('cache-control', 'no-store');
    res.setHeader('content-security-policy', csp);
    res.setHeader('referrer-policy', 'no-referrer');
    res.setHeader('x-content-type-options', 'nosniff');
    res.setHeader('cross-origin-resource-policy', embedder ? 'same-site' : 'same-origin');
    try {
      const host = req.headers.host;
      need(host === '127.0.0.1:' + bound || host === 'localhost:' + bound, 'bad_host', 'Use the kempt loopback origin');
      const origin = 'http://' + host;
      need(!req.headers.origin || req.headers.origin === origin, 'forbidden', 'Cross-origin request refused');
      need(typeof req.url === 'string' && req.url.startsWith('/') && !req.url.startsWith('//'), 'invalid_argument', 'Invalid request target');
      const url = new URL(req.url, origin);
      const path = url.pathname, method = req.method, api = '/api/v1/';
      if (!path.startsWith(api) && (method === 'GET' || method === 'HEAD')) return await page(res, path, method === 'HEAD');
      if (path === api + 'proof' && method === 'GET') {
        const kind = url.searchParams.get('kind'), id = url.searchParams.get('id'), challenge = url.searchParams.get('nonce') ?? '';
        need(nonce.test(challenge), 'invalid_argument', 'Invalid challenge');
        const h = (kind === 'owner' && id === 'owner') || (kind === 'stop' && id === 'stop') || (kind === 'agent' && id === 'default') ? hashes.get(kind) : null;
        need(h, 'unauthorized', 'Unknown local credential');
        return ok(res, { proof: proof(h, bound, kind, id, challenge) });
      }
      if (path === api + 'session' && method === 'POST') {
        const { ticket } = await body(req, ['ticket']);
        const item = typeof ticket === 'string' && nonce.test(ticket) && tickets.get(ticket);
        need(item && item.expires > Date.now(), 'unauthorized', 'The dashboard ticket expired or was already used');
        tickets.delete(ticket);
        const session = bytes();
        bounded(sessions, session, { expires: Date.now() + sessionsFor }, 64);
        res.setHeader('set-cookie', setCookie(session, sessionsFor / 1000));
        return ok(res, { expiresAt: Date.now() + sessionsFor });
      }
      const auth = credentials(req), { caller } = auth;
      need(caller, 'unauthorized', 'Local authorization required');
      if (caller.kind === 'stop') {
        need(path === api + 'stop' && method === 'POST', 'forbidden', 'Stop credential has one operation');
        await body(req, []); res.on('finish', stop); return ok(res, { stopped: true });
      }
      if (path === api + 'ticket' && method === 'POST') {
        need(caller.kind === 'owner', 'forbidden', 'Owner authorization required');
        await body(req, []);
        return ok(res, newTicket(host));
      }
      if (path === api + 'session/end' && method === 'POST') {
        await body(req, []); sessions.delete(auth.session); res.setHeader('set-cookie', setCookie('', 0)); return ok(res, {});
      }
      if (path === api + 'status' && method === 'GET') return ok(res, { ...market.status(), port: bound });
      if (path === api + 'tools' && method === 'GET') return ok(res, { tools: toolsFor(caller) });
      if (path === api + 'events' && method === 'GET') {
        need(streams.size < 32, 'rate_limited', 'Too many live views');
        res.writeHead(200, { 'content-type': 'text/event-stream', connection: 'keep-alive', 'x-accel-buffering': 'no' });
        streams.set(res, caller); event(res, 'reset', { revision }); res.once('close', () => streams.delete(res));
        return;
      }
      const m = /^\/api\/v1\/tools\/([a-z_]{1,64})$/u.exec(path);
      if (m && method === 'POST') {
        try { return ok(res, await callTool(market, caller, m[1], await body(req))); }
        catch (error) {
          const result = errorResult(error);
          if (result.error.code === 'internal') market.log(`tool ${m[1]}: ${error.stack ?? error.message}`);
          return json(res, httpCode(result.error.code), result);
        }
      }
      throw new ApiError('not_found', 'Not found');
    } catch (error) {
      if (res.headersSent) return res.destroy();
      const result = errorResult(error);
      if (result.error.code === 'internal') market.log(error.stack ?? error.message);
      json(res, httpCode(result.error.code), result);
    }
  });
  server.requestTimeout = 60_000; server.headersTimeout = 10_000; server.maxConnections = 128;
  let closing;
  const close = () => closing ??= new Promise(done => {
    clearInterval(heartbeat); clearTimeout(timer); market.off('change', changed); market.off('job', jobChanged);
    for (const r of streams.keys()) r.end();
    server.closeAllConnections?.();
    server.close(() => { for (const n of ['control.json', ...Object.values(TOKEN_FILES)]) rmSync(join(dataDir, n), { force: true }); done(); });
  });
  await new Promise((done, fail) => { server.once('error', fail); server.listen(port, '127.0.0.1', () => { server.off('error', fail); done(); }); });
  bound = server.address().port;
  cookieName = 'kempt_session_' + bound;
  for (const [kind, token] of Object.entries(tokens)) writePrivate(join(dataDir, TOKEN_FILES[kind]), token + '\n');
  writePrivate(join(dataDir, 'control.json'), JSON.stringify({ port: bound, pid: process.pid }) + '\n');
  market.on('change', changed); market.on('job', jobChanged);
  return { port: bound, close, ticket: () => newTicket('127.0.0.1:' + bound) };
}
