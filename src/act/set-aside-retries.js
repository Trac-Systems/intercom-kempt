import { readJsonOr, writeJson } from '../files.js';
import { quietPeriod } from './quarantine.js';

const delays = [10, 30, 60].map(minutes => minutes * 60_000);

export function createSetAsideRetries({ file, move, settled, log, now = Date.now, setTimer = setTimeout, clearTimer = clearTimeout }) {
  const pending = new Map(readJsonOr(file, []).map(row => [row.finding.id, row]));
  let timer, running, closed = false;
  const persist = () => writeJson(file, [...pending.values()]);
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
      failure = error.code === 'conflict' ? error.message : 'Kempt could not set this item aside.';
      if (Number.isFinite(error.newest)) failure += ' Kempt stopped retrying after three checks.';
    }
    pending.delete(id); persist(); settled(view(row), result, failure);
  }

  arm();
  return {
    get: id => pending.has(id) ? view(pending.get(id)) : null,
    add(finding, error) {
      if (pending.size >= 500) return null;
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
