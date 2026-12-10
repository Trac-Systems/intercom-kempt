import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { basename } from 'node:path';
import { hostname, userInfo } from 'node:os';
import { entropy, findSecrets, secretEntry } from './secretlike.js';

export const COMMUNITY_ID = '53bbf4f8684f91e4723bf00a284a1b172d02d18e24a8be680453408b808b7735';
export const TIP_KINDS = ['malicious-package', 'compromised-extension', 'malicious-mcp', 'incident', 'other'];
export const VERDICTS = ['confirmed', 'refuted', 'unsure'];

export function communityError(message, code = 'invalid_argument') {
  throw Object.assign(new Error(message), { code });
}

const invalid = () => communityError('Use public details only. Remove private names, paths, addresses and credentials.');
const escape = s => s.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
const controls = /[\p{Cc}\p{Cf}]/u;
const hex = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})$/iu;
const domain = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/iu;
const ipv4 = /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])/gu;

function privateText(value, identities) {
  const cleaned = value.normalize('NFKC');
  if (controls.test(cleaned) || identities.some(re => re.test(cleaned))) return true;
  if (/(?:^|[^\w])(?:~(?:[\w.-]+)?[\\/]|[a-z]:[\\/]|\\\\[^\\]|file:[\\/])/iu.test(cleaned) ||
    /(?:^|[^\w])\/(?:home|users|private|root|documents and settings)(?:[\\/]|$)/iu.test(cleaned) ||
    /[\w.+%-]+@[\w-]+(?:\.[a-z][\w-]*)+/iu.test(cleaned)) return true;
  if ([...cleaned.matchAll(ipv4)].some(([ip]) => isIP(ip) === 4) ||
    (cleaned.match(/[\da-f:.]+(?:%[\w.-]+)?/giu) ?? []).some(word => word.includes(':') && isIP(word) === 6)) return true;
  if (findSecrets(cleaned, { max: 1 }).length || /-----BEGIN [\w ]*PRIVATE KEY-----/u.test(cleaned)) return true;
  if (/\b(?:bearer\s+|[\w-]*(?:api.?key|password|token|secret|auth|credentials?)\s*[:=]\s*)[^\s&]{8,}/iu.test(cleaned)) return true;
  // Inside links, check each path segment and query value on its own: a link path such as
  // /vulnerability/MAL-2026-21737 is not a token, while a long random segment still is.
  const unlinked = cleaned.replace(/https?:\/\/[^\s<>"']+/giu, link => link.replace(/[/?#&=]+/gu, ' '));
  if ((unlinked.match(/[A-Za-z0-9_+/=-]{24,}/gu) ?? []).some(word => !hex.test(word) &&
    /[A-Z]/u.test(word) && /[a-z]/u.test(word) && /\d/u.test(word) && entropy(word) > 4 &&
    (secretEntry('TOKEN', word) || /[+/=]/u.test(word)))) return true;
  for (const [link] of cleaned.matchAll(/https?:\/\/[^\s<>"']+/giu)) {
    try {
      const u = new URL(link);
      if (u.username || u.password || isIP(u.hostname.replace(/^\[|\]$/gu, '')) || /(?:^|\.)(?:localhost|local|internal)$/iu.test(u.hostname)) return true;
    } catch { /* an invalid link cannot pass source validation */ }
  }
  return false;
}

export function createPublicText({ home, user, host } = {}) {
  let login = user;
  if (login === undefined) { try { login = userInfo().username; } catch { /* home basename is still checked */ } }
  const names = [login, host ?? hostname(), home ? basename(home) : ''].filter(x => x && x !== '/');
  for (const name of names.slice()) if (/\./u.test(name)) names.push(name.split('.')[0]);
  const identities = [...new Set(names)].map(name => new RegExp('(?:^|[^\\p{L}\\p{N}_-])' + escape(name) + '(?=$|[^\\p{L}\\p{N}_-])', 'iu'));
  return function publicText(value, max, empty = false) {
    if (typeof value !== 'string' || value.length > max || !empty && !value.trim()) communityError('This text is missing or too long');
    let decoded = value;
    for (let i = 0; i < 4; i++) {
      if (privateText(decoded, identities)) invalid();
      const next = decoded.replace(/%([a-f0-9]{2})/giu, (_, h) => String.fromCharCode(parseInt(h, 16)))
        .replace(/&#(?:x([a-f0-9]{1,6})|(\d{1,7}));?/giu, (original, hexValue, decimal) => {
          const codepoint = hexValue ? parseInt(hexValue, 16) : Number(decimal);
          return codepoint <= 0x10ffff ? String.fromCodePoint(codepoint) : original;
        });
      if (next === decoded) break;
      decoded = next;
    }
    return value.trim();
  };
}

export function publicSources(sources, text) {
  if (!Array.isArray(sources) || sources.length < 1 || sources.length > 5) communityError('Provide one to five public HTTPS sources');
  return [...new Set(sources.map(value => {
    const source = text(value, 500);
    let url;
    try { url = new URL(source); } catch { /* invalid below */ }
    if (url?.protocol !== 'https:' || !domain.test(url.hostname) || url.username || url.password) {
      communityError('Use public HTTPS links for sources');
    }
    return text(url.href, 500);
  }))].sort();
}

export function publicVersions(versions, text, max = 20) {
  if (!Array.isArray(versions) || !versions.length || versions.length > max) communityError('Provide the affected versions');
  return [...new Set(versions.map(value => {
    const version = text(value, 100);
    if (!/^[\w.><=^~+*!, -]+$/u.test(version)) communityError('Use public version numbers');
    return version;
  }))].sort();
}

export function makeShareDraft(data, text) {
  const { kind } = data;
  if (!TIP_KINDS.includes(kind)) communityError('Choose an incident type');
  const summary = text(data.summary, 240);
  const sources = publicSources(data.sources, text);
  const ecosystem = data.ecosystem === undefined ? undefined : text(data.ecosystem, 40);
  const name = data.name === undefined ? undefined : text(data.name, 214);
  const versions = data.versions === undefined ? [] : publicVersions(data.versions, text);
  if (ecosystem && !/^[\w. -]+$/u.test(ecosystem) || name && !/^@?[\w.-]+(?:\/[\w.-]+)*$/u.test(name)) communityError('Use public package or tool names');
  function list(values, label, pattern) {
    if (values === undefined) return [];
    if (!Array.isArray(values) || values.length < 1 || values.length > 20) communityError('Check the ' + label + ' list');
    return [...new Set(values.map(value => {
      const entry = text(value, 253);
      if (!pattern.test(entry)) communityError('Check the ' + label + ' list');
      return entry.toLowerCase();
    }))].sort();
  }
  const hashes = list(data.hashes, 'hash', hex);
  const domains = list(data.domains, 'domain', domain);
  const hash = () => createHash('sha256').update(sources.join('\n')).digest('hex').slice(0, 8);
  const identity = ecosystem && name && !['incident', 'other'].includes(kind) ?
    ecosystem.toLowerCase().replace(/ /gu, '-') + '/' + name.toLowerCase() : undefined; // no ':' — Rocket refuses non-http link schemes
  const suffix = versions.length === 1 && /^[\w.+-]+$/u.test(versions[0]) ? versions[0] : hash();
  const key = identity && identity.length + suffix.length < 76 ? identity + (versions.length ? '@' : '#') + suffix : hash();
  const lines = [
    '#kempt ' + key, summary,
    name && [ecosystem, name, versions.join(', ')].filter(Boolean).join(' '),
    hashes.length && 'Hashes ' + hashes.join(', '),
    domains.length && 'Domains ' + domains.join(', '),
    ...sources,
  ].filter(Boolean);
  const post = lines.join('\n');
  if (post.length > 500) communityError('Shorten the draft to 500 characters, including the sources and indicators');
  return { key, text: post };
}
