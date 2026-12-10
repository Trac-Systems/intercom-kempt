// Firefox exposes some content-process site labels in ps. Only the registrable
// domain survives parsing. Callers keep the result in memory for the local owner.
import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { domainToASCII } from 'node:url';
import { findSecrets } from '../secretlike.js';

let suffixes;
function publicSuffixes() {
  suffixes ??= new Set(readFileSync(new URL('../data/public-suffixes.txt', import.meta.url), 'utf8')
    .split('\n').filter(line => line && !line.startsWith('//')));
  return suffixes;
}

function registrableDomain(host) {
  if (isIP(host.replace(/^\[|\]$/gu, ''))) return null;
  const labels = host.replace(/\.$/u, '').split('.');
  const rules = publicSuffixes();
  let length = 1;
  for (let i = labels.length - 1; i >= 0; i--) {
    const suffix = labels.slice(i).join('.');
    if (rules.has('!' + suffix)) { length = labels.length - i - 1; break; }
    if (rules.has(suffix) || rules.has('*.' + labels.slice(i + 1).join('.'))) length = labels.length - i;
  }
  return labels.length > length ? labels.slice(-length - 1).join('.') : null;
}

export function firefoxSite(args) {
  for (const arg of args) {
    const origin = /^(?:--?remote(?:[Tt]ype|-type)=)?(?:webIsolated|webCOOP\+COEP)=(https?:\/\/[^\s^]+)(?:\^[\w&=.%+-]+)?$/u.exec(arg)?.[1];
    if (!origin || findSecrets(origin, { max: 1 }).length) continue;
    try {
      const url = new URL(origin);
      if (url.username || url.password || url.search || url.hash || url.pathname !== '/') continue;
      const host = domainToASCII(url.hostname);
      if (host) return registrableDomain(host);
    } catch { /* a command-line label may be malformed */ }
  }
  return null;
}
