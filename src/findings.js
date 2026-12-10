// Finding schema, stable ids and the findings store (first-seen times, ignores, history for stats).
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

const clip = (s, n) => (typeof s === 'string' ? (s.length > n ? s.slice(0, n - 1) + '…' : s) : '');

/** Validate + normalise one finding from a scanner. Throws on contract violations (tests catch scanner bugs). */
export function normalise(f, scanner) {
  if (!f || typeof f !== 'object') throw new Error(scanner + ': finding must be an object');
  if (!KINDS.includes(f.kind)) throw new Error(scanner + ': unknown kind ' + f.kind);
  if (!LEVELS.includes(f.level)) throw new Error(scanner + ': unknown level ' + f.level);
  if (typeof f.id !== 'string' || !f.id.startsWith(scanner + ':')) throw new Error(scanner + ': id must start with the scanner id');
  return {
    id: f.id, scanner, kind: f.kind, level: f.level,
    title: clip(f.title, 120), detail: clip(f.detail, 600),
    expert: f.expert && typeof f.expert === 'object' ? f.expert : {},
    paths: Array.isArray(f.paths) ? f.paths.filter(p => typeof p === 'string').slice(0, 50) : [],
    bytes: Number.isSafeInteger(f.bytes) && f.bytes > 0 ? f.bytes : 0,
    actions: Array.isArray(f.actions) ? f.actions.filter(a => a && typeof a.id === 'string').map(a => ({ id: a.id, label: clip(a.label, 40), safe: !!a.safe })) : [],
    fix: clip(f.fix, 600),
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
    this.items = new Map((saved.items ?? []).map(f => [f.id, f]));
    this.ignored = new Map(Object.entries(saved.ignored ?? {}));   // id -> { at, note }
    this.firstSeen = new Map(Object.entries(saved.firstSeen ?? {})); // id -> ms (kept after resolve so re-appearing is not "new")
  }
  replace(scanner, list, now = Date.now()) {
    const fresh = new Map(list.map(f => [f.id, f]));
    const added = [], removed = [];
    for (const [id, f] of this.items) if (f.scanner === scanner && !fresh.has(id)) { this.items.delete(id); removed.push(f); }
    for (const [id, f] of fresh) {
      if (!this.firstSeen.has(id)) { this.firstSeen.set(id, now); added.push(f); }
      this.items.set(id, { ...f, since: this.firstSeen.get(id), ignored: this.ignored.has(id) });
    }
    if (this.firstSeen.size > 50_000) for (const id of [...this.firstSeen.keys()].slice(0, 10_000)) if (!this.items.has(id)) this.firstSeen.delete(id);
    return { added, removed };
  }
  ignore(id, note = '', now = Date.now()) {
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
  toJSON() { return { items: [...this.items.values()], ignored: Object.fromEntries(this.ignored), firstSeen: Object.fromEntries(this.firstSeen) }; }
}
