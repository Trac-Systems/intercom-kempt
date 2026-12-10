// Recognise credential-looking values WITHOUT keeping them. Callers get { type, provider, fingerprint } only.
import { createHash } from 'node:crypto';

/** Known provider formats. Each regex must be anchored on a distinctive prefix to keep false alarms low. */
export const PATTERNS = [
  { type: 'aws-access-key', provider: 'AWS', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/gu },
  { type: 'github-token', provider: 'GitHub', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b/gu },
  { type: 'anthropic-key', provider: 'Anthropic', re: /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,120}\b/gu },
  { type: 'openai-key', provider: 'OpenAI', re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b|\bsk-proj-[A-Za-z0-9_-]{80,200}\b/gu },
  { type: 'google-api-key', provider: 'Google', re: /\bAIza[0-9A-Za-z_-]{35}\b/gu },
  { type: 'slack-token', provider: 'Slack', re: /\bxox[abposr]-[0-9A-Za-z-]{10,200}\b/gu },
  { type: 'stripe-key', provider: 'Stripe', re: /\b(?:sk|rk)_live_[0-9A-Za-z]{20,200}\b/gu },
  { type: 'npm-token', provider: 'npm', re: /\bnpm_[A-Za-z0-9]{36}\b/gu },
  { type: 'huggingface-token', provider: 'Hugging Face', re: /\bhf_[A-Za-z0-9]{34,40}\b/gu },
  { type: 'telegram-bot-token', provider: 'Telegram', re: /\b\d{8,10}:AA[0-9A-Za-z_-]{33}\b/gu },
  { type: 'gitlab-token', provider: 'GitLab', re: /\bglpat-[0-9A-Za-z_-]{20,}\b/gu },
  { type: 'private-key', provider: 'Private key', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/gu },
];

export const fingerprint = value => createHash('sha256').update(value).digest('hex').slice(0, 8);

/** Find credential-looking values in text. Returns at most `max` hits: { type, provider, line, fingerprint }. */
export function findSecrets(text, { max = 20 } = {}) {
  const hits = [];
  if (typeof text !== 'string' || !text) return hits;
  for (const p of PATTERNS) {
    p.re.lastIndex = 0;
    for (let m; (m = p.re.exec(text)) && hits.length < max;) {
      if (/(?:x{8,}|X{8,}|0{12,}|example|EXAMPLE|placeholder|your[_-]?key)/u.test(m[0])) continue;
      hits.push({ type: p.type, provider: p.provider, line: lineOf(text, m.index), fingerprint: fingerprint(m[0]) });
    }
  }
  return hits;
}

const lineOf = (text, index) => { let n = 1; for (let i = 0; i < index; i++) if (text.charCodeAt(i) === 10) n++; return n; };

const SECRET_NAME = /(?:^|_|-)(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|CREDENTIALS?|AUTH|COOKIE|SESSION|PRIVATE)(?:$|_|-)/iu;

/** Is this env/config entry likely a plaintext secret? (name hints + value not a reference like ${VAR} / op:// / keychain). */
export function secretEntry(name, value) {
  if (typeof value !== 'string' || value.length < 12) return null;
  if (/^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$|^(?:op|vault|keychain|env|secret|aws-sm|gcp-sm):\/\//u.test(value)) return null;
  const known = findSecrets(value, { max: 1 })[0];
  if (known) return { type: known.type, provider: known.provider, fingerprint: known.fingerprint };
  if (SECRET_NAME.test(name) && /^[A-Za-z0-9_\-+/=.]{16,}$/u.test(value) && entropy(value) > 3.5) return { type: 'generic-secret', provider: 'API', fingerprint: fingerprint(value) };
  return null;
}

export function entropy(s) {
  const counts = new Map(); for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  let e = 0; for (const n of counts.values()) { const p = n / s.length; e -= p * Math.log2(p); }
  return e;
}

/** Redact credential-shaped arguments, secret options, and embedded URL logins. */
export function redactArgs(args, { flattened = false } = {}) {
  const out = [];
  let hideNext = false, hideRemainder = false;
  for (const raw of (args ?? []).slice(0, 40).map(String)) {
    const quoted = (raw.startsWith('"') && raw.endsWith('"')) || (raw.startsWith("'") && raw.endsWith("'"));
    const a = quoted ? raw.slice(1, -1) : raw;
    const eq = /^((?:--?)?[A-Za-z_][A-Za-z0-9_-]*)=(.*)$/su.exec(a);
    const option = /^--?[A-Za-z][A-Za-z0-9_-]*(?:=|$)/u.test(a);
    if (hideNext || (hideRemainder && !option)) {
      out.push('[hidden]');
      hideNext = false;
      hideRemainder = flattened && !quoted;
      continue;
    }
    hideRemainder = false;
    if (eq && SECRET_NAME.test(eq[1].replace(/^-+/u, ''))) {
      out.push(eq[1] + '=[hidden]');
      hideRemainder = flattened && !/^["']/u.test(eq[2]) && !quoted;
      continue;
    }
    if (option && !eq && SECRET_NAME.test(a.replace(/^-+/u, ''))) { out.push(a); hideNext = true; continue; }
    const header = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key):/iu.exec(a);
    if (header || /^(bearer|basic)$/iu.test(a)) {
      out.push(header ? header[0] + ' [hidden]' : '[hidden]');
      hideNext = !quoted;
      continue;
    }
    const url = a.replace(/(https?:\/\/)[^/\s@]+@/giu, '$1[hidden]@')
      .replace(/([?&])([A-Za-z_][A-Za-z0-9_-]*)=[^&#]*/gu, (pair, sep, key) =>
        SECRET_NAME.test(key) ? sep + key + '=[hidden]' : pair);
    const secret = findSecrets(a, { max: 1 }).length || (!a.startsWith('/') && a.length >= 32 && /^[A-Za-z0-9_\-+/=]+$/u.test(a) && entropy(a) > 4);
    out.push(secret ? '[hidden]' : url.replace(/[\x00-\x1f\x7f]/gu, '').slice(0, 200));
  }
  return out;
}
