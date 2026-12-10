// Calls the running app's local API with a private token after the app proves it holds the same token.
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { join } from 'node:path';
import { readPrivate } from './files.js';
import { proof, TOKEN_FILES, digest } from './server.js';

export function client(dataDir, { kind = 'agent', id = kind === 'agent' ? 'default' : kind,
  scope = kind === 'agent' ? randomBytes(32).toString('base64url') : undefined, timeout = 10 * 60_000 } = {}) {
  async function send(method, route, body) {
    let base, token;
    try {
      const { port } = JSON.parse(readPrivate(join(dataDir, 'control.json')));
      if (!Number.isInteger(port) || port < 1 || port > 65535) throw Error('port');
      base = 'http://127.0.0.1:' + port + '/api/v1/';
      token = readPrivate(join(dataDir, TOKEN_FILES[kind]));
      const nonce = randomBytes(24).toString('base64url');
      const reply = (await (await fetch(base + 'proof?' + new URLSearchParams({ kind, id, nonce }), { redirect: 'error', signal: AbortSignal.timeout(Math.min(timeout, 5000)) })).json()).data?.proof;
      const expected = proof(digest(token), port, kind, id, nonce);
      if (typeof reply !== 'string' || !/^[a-f0-9]{64}$/u.test(reply) || !timingSafeEqual(Buffer.from(reply, 'hex'), Buffer.from(expected, 'hex'))) throw Error('proof');
    } catch {
      throw Object.assign(new Error('kempt is not running (or this local credential is unavailable)'), { code: 'unavailable' });
    }
    const res = await fetch(base + route, { method, redirect: 'error', signal: AbortSignal.timeout(timeout),
      headers: { authorization: 'Bearer ' + token, ...(scope && { 'x-kempt-agent-scope': scope }), ...(body !== undefined && { 'content-type': 'application/json' }) },
      ...(body !== undefined && { body: JSON.stringify(body) }) });
    return res.json();
  }
  return async (method, route, body) => {
    const r = await send(method, route, body);
    if (!r.ok) throw Object.assign(new Error(r.error?.message ?? 'request failed'), { code: r.error?.code });
    return r.data;
  };
}
