import { createHash } from 'node:crypto';
import { readJsonOr, writePrivate } from '../files.js';
import { packageName } from './versions.js';

const MAX_INDICATORS = 5000;
const MAX_FILE = 16 * 1024 * 1024;
export const validFeed = name => typeof name === 'string' && /^[a-z0-9][a-z0-9._:-]{0,39}$/iu.test(name);

function invalid(message) {
  return Object.assign(new Error(message), { code: 'invalid_argument' });
}

function limit() {
  return Object.assign(new Error('The local package report list is full'), { code: 'rate_limited' });
}

function clean(input) {
  const { ecosystem, versions, source, note, by } = input ?? {};
  if (!validFeed(ecosystem)) throw invalid('Choose a package list');
  const name = packageName(ecosystem, input.name);
  if (!name || name.length > 214 || /[\s\x00-\x1f]/u.test(name)) throw invalid('Enter a package name');
  if (!Array.isArray(versions) || !versions.length || versions.length > 200
    || versions.some(v => typeof v !== 'string' || !v.length || v.length > 100 || /[\s\x00-\x1f]/u.test(v))) {
    throw invalid('Enter the exact versions named in the report');
  }
  let url;
  try { if (typeof source === 'string' && source.length <= 500 && !/\s/u.test(source)) url = new URL(source); } catch { /* invalid below */ }
  if (url?.protocol !== 'https:' || !url.hostname || url.username || url.password) throw invalid('Enter an HTTPS link to the public report');
  return {
    ecosystem, name, versions: [...new Set(versions)].sort(), source: url.href,
    note: typeof note === 'string' ? note.slice(0, 500) : '',
    by: typeof by === 'string' ? by.slice(0, 60) : 'agent',
    at: Number.isSafeInteger(input.at) ? input.at : Date.now(),
  };
}

const keyOf = ({ ecosystem, name, source }) => JSON.stringify([ecosystem, name, source]);
export const indicatorId = indicator => 'indicator-' + createHash('sha256').update(keyOf(indicator)).digest('hex').slice(0, 24);
const clone = indicator => ({ ...indicator, versions: [...indicator.versions] });

export function createIndicators(file, log) {
  const table = new Map();
  const packages = new Map();
  const insert = (key, indicator) => {
    const pkg = JSON.stringify([indicator.ecosystem, indicator.name]);
    if (!packages.has(pkg)) packages.set(pkg, new Set());
    packages.get(pkg).add(key);
    table.set(key, indicator);
  };

  let loadError = false;
  try {
    const saved = readJsonOr(file, [], MAX_FILE);
    if (!Array.isArray(saved) || saved.length > MAX_INDICATORS) throw new Error('Invalid local reports');
    const validated = new Map();
    for (const input of saved) {
      const indicator = clean(input);
      const key = keyOf(indicator);
      const earlier = validated.get(key);
      if (earlier) {
        earlier.versions = [...new Set([...earlier.versions, ...indicator.versions])].sort();
        if (earlier.versions.length > 200) throw limit();
      } else {
        validated.set(key, indicator);
      }
    }
    for (const [key, indicator] of validated) insert(key, indicator);
  } catch {
    loadError = true;
    log('The local package reports could not be read');
  }
  return {
    get count() { return table.size; },
    list: () => [...table.values()].map(clone),
    add(input) {
      let indicator = clean({ ...input, at: Date.now() });
      const key = keyOf(indicator);
      if (loadError) throw Object.assign(new Error('The local package reports could not be read'), { code: 'conflict' });
      const earlier = table.get(key);
      if (earlier) {
        const versions = [...new Set([...earlier.versions, ...indicator.versions])].sort();
        if (versions.length === earlier.versions.length) return clone(earlier);
        if (versions.length > 200) throw limit();
        indicator = { ...earlier, versions };
      } else if (table.size >= MAX_INDICATORS) {
        throw limit();
      }
      const next = new Map(table);
      next.set(key, indicator);
      const json = JSON.stringify([...next.values()]) + '\n';
      if (Buffer.byteLength(json) > MAX_FILE) throw limit();
      writePrivate(file, json);
      insert(key, indicator);
      return clone(indicator);
    },
    match(ecosystem, name, version) {
      return [...(packages.get(JSON.stringify([ecosystem, name])) ?? [])]
        .map(key => ({ key, indicator: table.get(key) }))
        .filter(({ indicator }) => version == null || indicator.versions.includes(version))
        .map(({ indicator }) => ({
          id: indicatorId(indicator),
          aliases: [], summary: indicator.note.replace(/\s+/gu, ' ').trim().slice(0, 200),
          severity: 'unknown', malicious: false, withdrawn: false,
          fixed: [], url: indicator.source, source: 'indicator',
        }));
    },
  };
}
