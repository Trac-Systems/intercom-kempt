// Finding schema, stable ids and the findings store (first-seen times, ignores, history for stats).
import { boundEvidence } from './finding-evidence.js';
import { createHash } from 'node:crypto';

export const LEVELS = ['alarm', 'warn', 'info', 'ok'];
export const KINDS = [
  // space
  'agent-created', 'build-output', 'cache', 'log', 'agent-history', 'backup', 'leftover-process', 'watcher', 'disk', 'drive-health',
  'drive-disconnected', 'memory', 'quarantine',
  // safety
  'advisory', 'malicious-package', 'indicator', 'extension', 'mcp-server', 'agent-hook', 'agent-permission', 'startup',
  'secret', 'wallet', 'wallet-extension', 'seed-phrase', 'keystore', 'coverage-gap',
];

export const short = value => createHash('sha256').update(String(value)).digest('hex').slice(0, 12);
export const findingId = (scanner, kind, key) => scanner + ':' + kind + ':' + short(key);

const MAX_SCANNER_FINDINGS = 2000;
const MAX_FINDINGS = 10_000;
const MAX_SCANNERS = 32;
const MAX_SCANNER_BYTES = 850_000;
const MAX_IGNORES = 5000;
const MAX_FIRST_SEEN = 50_000;
const retentionOrder = (a, b) => LEVELS.indexOf(a.level) - LEVELS.indexOf(b.level) ||
  b.since - a.since || a.id.localeCompare(b.id);

const clip = (s, n) => (typeof s === 'string' ? (s.length > n ? s.slice(0, n - 1) + '…' : s) : '');

/** Validate + normalise one finding from a scanner. Throws on contract violations (tests catch scanner bugs). */
export function normalise(f, scanner) {
  if (!f || typeof f !== 'object') throw new Error(scanner + ': finding must be an object');
  if (!KINDS.includes(f.kind)) throw new Error(scanner + ': unknown kind ' + f.kind);
  if (!LEVELS.includes(f.level)) throw new Error(scanner + ': unknown level ' + f.level);
  if (typeof f.id !== 'string' || !f.id.startsWith(scanner + ':')) throw new Error(scanner + ': id must start with the scanner id');
  const paths = Array.isArray(f.paths) ? f.paths.filter(p => typeof p === 'string') : [];
  const evidence = boundEvidence(f.expert && typeof f.expert === 'object' && !Array.isArray(f.expert) ? f.expert : {},
    { arrayLimits: scanner === 'secrets' ? { places: 30 } : scanner === 'agents' ? { advisories: 20 } : {} });
  return {
    id: f.id, scanner, kind: f.kind, level: f.level,
    title: clip(f.title, 120), detail: clip(f.detail, 600),
    expert: evidence.expert, ...(evidence.truncated || f.expertTruncated ? { expertTruncated: true } : {}),
    ...(Object.keys(evidence.totals).length ? { expertTotals: { ...f.expertTotals, ...evidence.totals } } :
      f.expertTotals ? { expertTotals: f.expertTotals } : {}),
    paths: paths.slice(0, 50), pathsTotal: Math.max(paths.length, Number.isSafeInteger(f.pathsTotal) ? f.pathsTotal : 0),
    bytes: Number.isSafeInteger(f.bytes) && f.bytes > 0 ? f.bytes : 0,
    actions: Array.isArray(f.actions) ? f.actions.filter(a => a && typeof a.id === 'string').slice(0, 2).map(a => ({ id: a.id, label: clip(a.label, 40), safe: !!a.safe })) : [],
    fix: clip(f.fix, 600),
    ...(typeof f.howTo === 'string' ? { howTo: clip(f.howTo, 12_000) } : {}),
    group: f.group === 'space' || f.group === 'safety' ? f.group : groupOf(f.kind),
  };
}

export function groupOf(kind) {
  return ['agent-created', 'build-output', 'cache', 'log', 'agent-history', 'backup', 'leftover-process', 'watcher', 'disk', 'drive-health',
    'drive-disconnected', 'memory', 'quarantine'].includes(kind) ? 'space' : 'safety';
}

/**
 * The in-memory findings store. `replace(scanner, findings)` swaps one scanner's results, keeps first-seen times,
 * and reports which ids are new (for stats: issues found) and which went away (resolved).
 */
export class FindingStore {
  constructor(saved = {}) {
    this.items = new Map();
    this.ignored = new Map(Object.entries(saved.ignored ?? {}).filter(([id]) => id.length <= 120)
      .map(([id, row]) => [id, { at: Number.isFinite(row?.at) ? row.at : 0, note: clip(row?.note, 200) }]));
    this.firstSeen = new Map(Object.entries(saved.firstSeen ?? {}).filter(([id, at]) => id.length <= 120 && Number.isFinite(at)));
    this.omittedByScanner = Object.create(null);
    const groups = new Map();
    for (const f of Array.isArray(saved.items) ? saved.items : []) {
      if (!f || typeof f.scanner !== 'string' || typeof f.id !== 'string' || f.id.length > 120 || !KINDS.includes(f.kind) ||
          !LEVELS.includes(f.level) || !f.id?.startsWith(f.scanner + ':')) continue;
      if (!groups.has(f.scanner)) {
        if (groups.size >= MAX_SCANNERS) continue;
        groups.set(f.scanner, new Map());
      }
      groups.get(f.scanner).set(f.id, { ...normalise(f, f.scanner), since: this.firstSeen.get(f.id) ?? f.since ?? 0 });
    }
    for (const [scanner, rows] of groups) {
      this.retain(scanner, rows.values(), saved.omittedByScanner?.[scanner]);
    }
    for (const [scanner, count] of Object.entries(saved.omittedByScanner ?? {})) {
      if (Object.keys(this.omittedByScanner).length >= MAX_SCANNERS) break;
      if (!groups.has(scanner) && /^[a-z-]{1,30}$/u.test(scanner) && Number.isSafeInteger(count) && count > 0) this.omittedByScanner[scanner] = count;
    }
    this.trim();
    for (const f of this.items.values()) f.ignored = this.ignored.has(f.id);
  }
  get omitted() { return Object.values(this.omittedByScanner).reduce((sum, count) => sum + count, 0); }
  retain(scanner, list, previousOmitted = 0) {
    let count = 0, bytes = 0, omitted = Number.isSafeInteger(previousOmitted) && previousOmitted > 0 ? previousOmitted : 0;
    for (const f of [...list].sort(retentionOrder)) {
      const row = { ...f, ignored: this.ignored.has(f.id) };
      const length = Buffer.byteLength(JSON.stringify(row)) + 1;
      if (count >= MAX_SCANNER_FINDINGS || bytes + length > MAX_SCANNER_BYTES) { omitted++; continue; }
      count++;
      bytes += length;
      this.items.set(f.id, row);
    }
    if (omitted) this.omittedByScanner[scanner] = omitted;
    else delete this.omittedByScanner[scanner];
  }
  trim() {
    // Leave room under the private file read limit for timestamps and ignores.
    let bytes = 0, count = 0;
    for (const f of [...this.items.values()].sort(retentionOrder)) {
      const length = Buffer.byteLength(JSON.stringify(f)) + 1;
      if (count >= MAX_FINDINGS || bytes + length > 6_000_000) {
        this.items.delete(f.id);
        this.omittedByScanner[f.scanner] = (this.omittedByScanner[f.scanner] ?? 0) + 1;
      } else {
        count++;
        bytes += length;
      }
    }
    const compare = ([a], [b]) => Number(this.items.has(b)) - Number(this.items.has(a));
    const ignores = [...this.ignored].sort((a, b) => compare(a, b) || b[1].at - a[1].at);
    for (const [id] of ignores.slice(MAX_IGNORES)) this.ignored.delete(id);
    const seen = [...this.firstSeen].sort((a, b) => compare(a, b) || b[1] - a[1]);
    for (const [id] of seen.slice(MAX_FIRST_SEEN)) this.firstSeen.delete(id);
  }
  replace(scanner, list, now = Date.now()) {
    const fresh = new Map(list.map(f => [f.id, { ...f, since: this.firstSeen.get(f.id) ?? now }]));
    const removed = [];
    for (const [id, f] of this.items) {
      if (f.scanner !== scanner) continue;
      this.items.delete(id);
      if (!fresh.has(id)) removed.push(f);
    }
    this.retain(scanner, fresh.values());
    const added = [];
    for (const f of this.items.values()) {
      if (f.scanner !== scanner || this.firstSeen.has(f.id)) continue;
      this.firstSeen.set(f.id, f.since);
      added.push(f);
    }
    this.trim();
    return { added, removed };
  }
  ignore(id, note = '', now = Date.now()) {
    if (!this.ignored.has(id) && this.ignored.size >= MAX_IGNORES) {
      const stale = [...this.ignored].filter(([key]) => !this.items.has(key)).sort((a, b) => a[1].at - b[1].at)[0];
      if (!stale) throw Object.assign(new Error('The active ignore list is full. Unhide a finding first.'), { code: 'rate_limited' });
      this.ignored.delete(stale[0]);
    }
    this.ignored.set(id, { at: now, note: clip(note, 200) });
    const f = this.items.get(id); if (f) f.ignored = true;
  }
  unignore(id) { this.ignored.delete(id); const f = this.items.get(id); if (f) f.ignored = false; }
  list({ level, group, scanner, includeIgnored = false } = {}) {
    const rank = l => LEVELS.indexOf(l);
    return [...this.items.values()]
      .filter(f => (includeIgnored || !f.ignored) && (!level || f.level === level) && (!group || f.group === group) && (!scanner || f.scanner === scanner))
      .sort((a, b) => rank(a.level) - rank(b.level) || b.bytes - a.bytes || a.title.localeCompare(b.title));
  }
  get(id) { return this.items.get(id) ?? null; }
  toJSON() { return { items: [...this.items.values()], ignored: Object.fromEntries(this.ignored), firstSeen: Object.fromEntries(this.firstSeen), omittedByScanner: this.omittedByScanner }; }
}
