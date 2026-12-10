import { readJsonOr, writeJson } from '../files.js';
import { quietPeriod } from './quarantine.js';

const LIMIT = 500;
const delays = [10, 30, 60].map(minutes => minutes * 60_000);

export function createSetAsideRetries({ file, move, settled, log, now = Date.now, setTimer = setTimeout, clearTimer = clearTimeout }) {
  const saved = readJsonOr(file, []);
  const valid = (Array.isArray(saved) ? saved : []).filter(row => typeof row?.finding?.id === 'string' &&
    Array.isArray(row.finding.paths) && row.finding.paths.length > 0 && row.finding.paths.length <= 50 &&
    Array.isArray(row.finding.expected) && row.finding.expected.length === row.finding.paths.length &&
    Number.isFinite(row.retryAt) && Number.isInteger(row.attempt) && row.attempt >= 0 && row.attempt < delays.length);
  const pending = new Map([...new Map(valid.map(row => [row.finding.id, row])).values()]
    .sort((a, b) => a.retryAt - b.retryAt).slice(0, LIMIT).map(row => [row.finding.id, row]));
  let timer, running, closed = false;
  const persist = () => {
    if (pending.size > LIMIT) throw new Error('The retry queue is full.');
    writeJson(file, [...pending.values()]);
  };
  if (pending.size !== saved.length) {
    log('Kempt normalized saved set-aside retries. Review findings to retry items removed from the queue.');
    persist();
  }
  const view = row => ({ findingId: row.finding.id, title: row.finding.title, path: row.path,
    reason: row.reason, retryAt: row.retryAt, attempt: row.attempt + 1 });

  function arm() {
    clearTimer(timer);
    if (closed || running || !pending.size) return;
    const retryAt = Math.min(...[...pending.values()].map(item => item.retryAt));
    timer = setTimer(() => {
      running = check().catch(() => log('Kempt could not update a set-aside retry.')).finally(() => { running = undefined; arm(); });
    }, Math.max(0, retryAt - now()));
    timer?.unref?.();
  }

  function reschedule(row, error) {
    row.path = error.itemPath ?? row.path;
    row.reason = error.message + ' Kempt will check again after 10 quiet minutes.';
    row.retryAt = Math.max(now() + delays[row.attempt], error.newest + quietPeriod);
  }

  async function check() {
    const row = [...pending.values()].find(item => item.retryAt <= now());
    if (!row) return;
    const id = row.finding.id;
    let result, failure;
    try { result = await move(row.finding); }
    catch (error) {
      if (closed) return;
      row.attempt++;
      if (Number.isFinite(error.newest) && row.attempt < delays.length) {
        reschedule(row, error); persist(); settled(view(row), null, null);
        return;
      }
      failure = ['conflict', 'rate_limited'].includes(error.code) ? error.message : 'Kempt could not set this item aside.';
      if (Number.isFinite(error.newest)) failure += ' Kempt stopped retrying after three checks.';
    }
    pending.delete(id); persist(); settled(view(row), result, failure);
  }

  arm();
  return {
    get: id => pending.has(id) ? view(pending.get(id)) : null,
    add(finding, error) {
      if (pending.size >= LIMIT && !pending.has(finding.id)) return null;
      if (!Array.isArray(finding.paths) || !finding.paths.length || finding.paths.length > 50 ||
          !Array.isArray(error.expected) || error.expected.length !== finding.paths.length) return null;
      const row = { finding: { id: finding.id, scanner: finding.scanner, title: finding.title, kind: finding.kind,
        paths: finding.paths, bytes: finding.bytes, expected: error.expected }, path: error.itemPath ?? finding.paths[0] ?? '', attempt: 0 };
      reschedule(row, error);
      pending.set(finding.id, row);
      persist(); arm();
      return view(row);
    },
    close() { closed = true; clearTimer(timer); return running; },
  };
}
