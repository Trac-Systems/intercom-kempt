import { readJsonOr, writeJson } from './files.js';
import { safeInventory } from './agent-read.js';
import { workspaceError } from './workspace-paths.js';

const maxEvents = 2500;
const maxTips = 500;
const tipKeys = keys => new Set([...keys].filter(key => typeof key === 'string' && key.length <= 160).slice(0, maxTips));
const maxReturned = 200;
const time = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/u;
const findingEvent = ({ id, title, level }) => ({ id, title, level });

export function createChanges({ file, history, now = Date.now }) {
  const saved = readJsonOr(file, {});
  const prior = Array.isArray(saved.events) ? saved.events : [];
  let events = prior.slice(-maxEvents);
  let tips = tipKeys(Array.isArray(saved.tips) ? new Set(saved.tips) : []);
  let retainedSince = Math.max(saved.retainedSince ?? now(), prior.length > maxEvents ? prior[prior.length - maxEvents - 1].at : 0);
  if (prior.length > maxEvents || tips.size !== (saved.tips?.length ?? 0)) writeJson(file, { events, tips: [...tips], retainedSince });

  function append(additions, nextTips = tips) {
    if (!additions.length && nextTips === tips) return;
    const updated = [...events, ...additions];
    const excess = Math.max(0, updated.length - maxEvents);
    const nextRetained = excess ? Math.max(retainedSince, updated[excess - 1].at) : retainedSince;
    const nextEvents = updated.slice(excess);
    nextTips = tipKeys(nextTips);
    writeJson(file, { events: nextEvents, tips: [...nextTips], retainedSince: nextRetained });
    events = nextEvents;
    tips = nextTips;
    retainedSince = nextRetained;
  }

  return {
    findings(added, cleared, at = now()) {
      append([
        ...added.filter(f => !f.ignored).map(f => ({ ...findingEvent(f), at, type: 'newFindings' })),
        ...cleared.filter(f => !f.ignored).map(f => ({ ...findingEvent(f), at, type: 'clearedFindings' })),
      ]);
    },
    community(tipsMatched, at = now()) {
      const current = tipKeys(new Set(tipsMatched.map(tip => tip.key)));
      if (current.size === tips.size && [...current].every(key => tips.has(key))) return;
      append(tipsMatched.filter(tip => current.has(tip.key) && !tips.has(tip.key)).map(tip => ({ ...tip, at, type: 'communityTips' })), current);
    },
    read(since, vitals, tasks) {
      const until = now(), start = Date.parse(since);
      if (!time.test(since) || !Number.isFinite(start) || start > until) {
        throw workspaceError('invalid-time', 'Enter a time in the past with a time zone.', 'invalid_argument');
      }
      const disk = [];
      if (vitals?.at > start) for (const volume of vitals.volumes) {
        if (!volume.historySeries) continue;
        const samples = history.read(volume.historySeries).filter(point => point.t < vitals.at && point.total === volume.total);
        const first = samples.find(point => point.t >= start) ?? samples.at(-1);
        // Prefer the last sample at or before the requested boundary when it exists.
        const baseline = samples.findLast(point => point.t <= start) ?? first;
        if (baseline) disk.push({ type: 'disk', at: vitals.at, mount: volume.mount, label: volume.label,
          from: baseline.t, freeBytesChange: volume.free - baseline.free, freeBytes: volume.free });
      }
      const rows = [...events.filter(event => event.at > start), ...disk,
        ...tasks.createdSince(start).map(task => ({ ...task, at: task.createdAt, type: 'newTasks' }))]
        .filter(row => row.at <= until).sort((a, b) => b.at - a.at);
      const result = { since: start, through: until, retainedSince, truncated: rows.length > maxReturned || start < retainedSince,
        newFindings: [], clearedFindings: [], disk: [], newTasks: [], communityTips: [] };
      for (const { type, ...row } of rows.slice(0, maxReturned)) result[type].push(row);
      return safeInventory(result);
    },
  };
}
