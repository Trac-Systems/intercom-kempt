// Bounded lists: every list the page draws is a window, every browser set has a hard size. Pure helpers (no DOM),
// shared by the views, the data store and the preview, and tested in node.

/** Server batch limits: one task takes 200 findings, one set-aside job 500 (src/tools.js). */
export const BATCH = { task: 200, setAside: 500 };
/** Rows per window. */
export const PAGE = 25;

const isInt = n => Number.isSafeInteger(n) && n >= 0;

/**
 * One page from a tool answer. A current server sends { [key]: rows, total, next }; an older one sends every row:
 * then the page cuts the window itself, so the screen stays bounded either way.
 */
export function pageOf(r, key, { cursor = 0, limit = PAGE } = {}) {
  const all = Array.isArray(r?.[key]) ? r[key] : Array.isArray(r) ? r : [];
  const paged = isInt(r?.total) || r?.next === null || isInt(r?.next);
  const rows = paged ? all.slice(0, limit) : all.slice(cursor, cursor + limit);
  const total = paged ? (isInt(r?.total) ? r.total : cursor + rows.length) : all.length;
  const next = paged ? (isInt(r?.next) ? r.next : null) : cursor + limit < all.length ? cursor + limit : null;
  return { rows, total: Math.max(total, rows.length), next, cursor };
}

/** "26–50 of 600" for a window, or null when everything fits on one page. */
export function rangeText(cursor, shown, total) {
  if (!(total > shown) && !cursor) return null;
  if (!shown) return '0 of ' + total;
  return (cursor + 1) + '–' + (cursor + shown) + ' of ' + total;
}

/** The previous page's cursor (never below 0). */
export const prevCursor = (cursor, limit = PAGE) => Math.max(0, (cursor | 0) - limit);

/** A client-side window over a list already in memory (at most `limit` rows). */
export function windowOf(list, cursor = 0, limit = PAGE) {
  const rows = Array.isArray(list) ? list : [];
  const last = rows.length ? Math.floor((rows.length - 1) / limit) * limit : 0;
  const start = Math.min(Math.max(0, cursor | 0), last);
  return { rows: rows.slice(start, start + limit), cursor: start, total: rows.length, next: start + limit < rows.length ? start + limit : null };
}

/** Add to a Set that may hold at most `max` entries. Returns false when it is full. */
export function addCapped(set, value, max) {
  if (set.has(value)) return true;
  if (set.size >= max) return false;
  set.add(value);
  return true;
}

/** Keep the newest `max` entries of a Set or Map (insertion order: oldest first). */
export function trimOldest(coll, max) {
  while (coll.size > max) coll.delete(coll.keys().next().value);
  return coll;
}

/** Remember a value as recently used: move it to the end, then trim. */
export function touch(coll, key, max, value) {
  if (coll instanceof Map) { const v = value ?? coll.get(key); coll.delete(key); coll.set(key, v); }
  else { coll.delete(key); coll.add(key); }
  return trimOldest(coll, max);
}

/** Keep only entries still in `keep` (a Set of ids). */
export function keepOnly(coll, keep) {
  for (const k of [...coll.keys()]) if (!keep.has(k)) coll.delete(k);
  return coll;
}

// ---------- saved set-aside jobs (localStorage) ----------
export const JOBS_SAVED = 3;
export const JOBS_KEPT = 20;
const LEFT = BATCH.setAside;
const short = (v, n) => (typeof v === 'string' ? v.slice(0, n) : undefined);
const leftover = x => (x && typeof x === 'object' ? {
  findingId: short(x.findingId, 200), title: short(x.title, 300), path: short(x.path, 1024), reason: short(x.reason, 500),
  state: short(x.state, 20), retryAt: isInt(x.retryAt) ? x.retryAt : undefined, attempts: isInt(x.attempts) ? x.attempts : undefined,
} : null);
/** A saved job, cut to known fields and bounded lists (500 ids, failures and waiting rows at most). */
export function cleanJob(j) {
  if (!j || typeof j !== 'object' || typeof j.jobId !== 'string' || j.jobId.length > 100) return null;
  const num = v => (Number.isFinite(v) ? v : 0);
  return {
    jobId: j.jobId, kind: short(j.kind, 30) ?? 'set_aside', done: num(j.done), total: num(j.total), bytes: num(j.bytes), planned: num(j.planned),
    finished: !!j.finished, lost: !!j.lost, dismissed: !!j.dismissed, startedAt: num(j.startedAt), endedAt: num(j.endedAt) || undefined,
    ids: (Array.isArray(j.ids) ? j.ids : []).filter(x => typeof x === 'string').slice(0, LEFT),
    failed: (Array.isArray(j.failed) ? j.failed : []).slice(0, LEFT).map(leftover).filter(Boolean),
    waiting: (Array.isArray(j.waiting) ? j.waiting : []).slice(0, LEFT).map(leftover).filter(Boolean),
  };
}
/** Read what localStorage held: at most three clean jobs. */
export function restoreJobsFrom(text) {
  let saved;
  try { saved = JSON.parse(typeof text === 'string' && text.length < 6_000_000 ? text : '[]'); } catch { saved = []; }
  return (Array.isArray(saved) ? saved.slice(0, JOBS_SAVED) : []).map(cleanJob).filter(Boolean);
}
/** Which jobs to keep in memory: every running one, then the newest finished ones not dismissed, 20 in all. */
export function keepJobs(jobs) {
  const list = Object.values(jobs).filter(Boolean);
  const running = list.filter(j => !j.finished);
  const done = list.filter(j => j.finished && !j.dismissed).sort((a, b) => (b.startedAt ?? 0) - (a.startedAt ?? 0));
  const keep = [...running, ...done].slice(0, Math.max(JOBS_KEPT, running.length));
  return Object.fromEntries(keep.map(j => [j.jobId, j]));
}

// ---------- older servers: they ignore paging, the page filters and cuts ----------
const LEVELS = ['alarm', 'warn', 'info', 'ok'];
/** all_findings from a server without filters: filter, sort and count like the current server does. */
export function findingsPageLocal(list, { group, level, ignored, limit = 50, cursor = 0 } = {}) {
  const all = (Array.isArray(list) ? list : []).filter(f => f && (!group || f.group === group));
  const counts = { alarm: 0, warn: 0, info: 0, ignored: 0 };
  for (const f of all) { if (f.ignored) counts.ignored++; else if (f.level in counts) counts[f.level]++; }
  const rows = all.filter(f => (!level || f.level === level) && (ignored === undefined || !!f.ignored === ignored))
    .sort((a, b) => LEVELS.indexOf(a.level) - LEVELS.indexOf(b.level) || (b.since ?? 0) - (a.since ?? 0));
  return { findings: rows.slice(cursor, cursor + limit), total: rows.length, next: cursor + limit < rows.length ? cursor + limit : null, counts };
}
