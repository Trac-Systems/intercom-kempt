import { safeInventory } from './agent-read.js';
import { listPage } from './list-page.js';
import { short } from './findings.js';
import { diskAlertLevel, diskKey } from './volumes.js';

const FIVE_MINUTES = 5 * 60_000;
const STALE_AFTER = 24 * 3600_000;
const MAX_PAYLOAD_BYTES = 8192;
const MEMORY = { critical: 'critical', elevated: 'high', high: 'high', normal: 'ok', ok: 'ok' };
const TASK_STATES = new Set(['queued', 'sent', 'working', 'done', 'failed', 'cancelled']);
const TASK_OUTCOMES = new Set(['fixed', 'still-there', 'partly']);

const count = n => Number.isSafeInteger(n) && n >= 0 ? n : 0;
const when = t => typeof t === 'string' ? Date.parse(t) : Number.isSafeInteger(t) ? t : NaN;
const validKey = key => typeof key === 'string' && key.length <= 80 && /^[\w./@:+#-]+$/u.test(key);

function addWithinLimit(list, item, summary) {
  list.push(item);
  if (Buffer.byteLength(JSON.stringify(summary)) <= MAX_PAYLOAD_BYTES) return true;
  list.pop();
  return false;
}

function safeDisks(volumes) {
  return volumes.map(volume => {
    const { total, free, ttfHours } = volume;
    const key = diskKey(volume);
    // Filesystem labels can be arbitrary private names. Use a stable alias for
    // custom names and recognize only the standard main drive name.
    const label = volume.system && volume.mount !== '/System/Volumes/Data' ? 'Main drive' : 'Drive ' + key.slice(5);
    const measured = Number.isSafeInteger(total) && total > 0 && Number.isSafeInteger(free) && free >= 0 && free <= total;
    const disk = { label, freeBytes: measured ? free : null, totalBytes: measured ? total : null,
      external: volume.external === true, connected: volume.connected !== false };
    if (disk.connected && Number.isFinite(ttfHours) && ttfHours >= 0) disk.daysToFull = Math.round(ttfHours * 10 / 24) / 10;
    return { drive: disk, key, level: diskAlertLevel(volume) };
  });
}

function findingAlerts(findings, disks, communityAlerts) {
  const alerts = new Map();
  for (const { drive, key, level } of disks) {
    if (level) alerts.set(key, { key, level, title: 'Low disk space on ' + drive.label });
  }
  for (const f of findings) {
    if (f.level !== 'alarm' || f.kind === 'disk') continue;
    const key = f.kind === 'memory' ? 'memory' : /^[a-z-]+:[a-z-]+:[a-f0-9]{12}$/u.test(f.id) ? f.id : 'finding:' + short(f.id);
    const title = {
      memory: 'Memory has been under heavy pressure', secret: 'A credential may be exposed',
      'malicious-package': 'A known harmful package was found',
    }[f.kind] ?? 'Kempt found a serious problem';
    alerts.set(key, { key, level: 'alarm', title });
  }
  for (const alert of communityAlerts) {
    if (validKey(alert.key) && alert.key.startsWith('tip:')) {
      alerts.set(alert.key, { key: alert.key, level: 'warn', title: 'A community report matches this computer' });
    }
  }
  return [...alerts.values()].sort((a, b) => Number(b.level === 'alarm') - Number(a.level === 'alarm'));
}

export function machineSummary({ status, findings, scannedAt, communityAlerts = [], tasks = [] }) {
  const disks = safeDisks(status.vitals?.volumes ?? []);
  const counts = { alarm: count(status.counts.alarm), warn: count(status.counts.warn), info: count(status.counts.info) };
  const allAlerts = findingAlerts(findings, disks, communityAlerts);
  const alerts = allAlerts.slice(0, 20);
  const summary = {
    verdict: counts.alarm || alerts.some(a => a.level === 'alarm') ? 'alarm' : counts.warn || alerts.length ? 'warn' : 'ok',
    counts,
    disks: [], disksTotal: Math.max(disks.length, count(status.vitals?.volumesTotal)),
    memory: { pressure: MEMORY[status.vitals?.memory?.pressure] ?? 'ok' },
    alerts, alertsTotal: allAlerts.length, tasksTotal: tasks.length, scannedAt,
  };
  for (const { drive } of disks.slice(0, 20)) if (!addWithinLimit(summary.disks, drive, summary)) break;
  if (tasks.length) {
    summary.tasks = [];
    for (const t of tasks) {
      if (summary.tasks.length >= 50) break;
      if (!/^[\w-]{1,80}$/u.test(t.id ?? '') || !TASK_STATES.has(t.state)) continue;
      const task = { id: t.id, state: t.state };
      if (TASK_OUTCOMES.has(t.outcome)) task.outcome = t.outcome;
      if (!addWithinLimit(summary.tasks, task, summary)) break;
    }
  }
  return summary;
}

const text = (value, limit) => typeof value === 'string' ? safeInventory(value.slice(0, limit)) : undefined;
const number = value => Number.isFinite(value) && value >= 0 ? value : null;
const date = value => Number.isFinite(when(value)) ? value : null;
const array = value => Array.isArray(value) ? value : [];
function remoteSummary(summary) {
  if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return undefined;
  const disks = array(summary.disks);
  const alerts = array(summary.alerts);
  const tasks = array(summary.tasks);
  return {
    verdict: ['ok', 'warn', 'alarm'].includes(summary.verdict) ? summary.verdict : 'ok',
    counts: { alarm: count(summary.counts?.alarm), warn: count(summary.counts?.warn), info: count(summary.counts?.info) },
    memory: { pressure: Object.hasOwn(MEMORY, summary.memory?.pressure) ? MEMORY[summary.memory.pressure] : 'ok' },
    scannedAt: date(summary.scannedAt),
    disks: disks.slice(0, 20).filter(row => row && typeof row === 'object').map(row => ({
      label: text(row.label, 100), freeBytes: number(row.freeBytes), totalBytes: number(row.totalBytes),
      daysToFull: number(row.daysToFull), external: row.external === true, connected: row.connected !== false,
    })),
    alerts: alerts.slice(0, 20).filter(row => validKey(row?.key) && ['alarm', 'warn'].includes(row.level)).map(row => ({
      key: text(row.key, 80), level: row.level, title: text(row.title, 120),
    })),
    tasks: tasks.slice(0, 50).filter(row => validKey(row?.id) && TASK_STATES.has(row.state)).map(row => ({
      id: text(row.id, 80), state: row.state, outcome: TASK_OUTCOMES.has(row.outcome) ? row.outcome : undefined,
    })),
    disksTotal: Math.max(disks.length, count(summary.disksTotal)),
    alertsTotal: Math.max(alerts.length, count(summary.alertsTotal)),
    tasksTotal: Math.max(tasks.length, count(summary.tasksTotal)),
  };
}

export function createMachines({ hub, status, vitals, store, community, tasks = () => [], now = Date.now, elapsed = () => performance.now() }) {
  let scannedAt = null, lastSent = -Infinity;
  function local() {
    const state = status();
    const summary = machineSummary({ status: { ...state, vitals: vitals?.() ?? state.vitals }, findings: store.list({ level: 'alarm' }), scannedAt,
      communityAlerts: community.matchingAlerts(), tasks: tasks() });
    return { id: 'local', name: state.machine.name, os: state.machine.os, lastSeen: scannedAt, summary };
  }

  return {
    async afterScan(at) {
      scannedAt = at;
      const time = elapsed();
      if (!hub.available || time - lastSent < FIVE_MINUTES) return;
      lastSent = time;
      await hub.summary(local().summary);
    },
    async list(args = {}) {
      const current = local();
      const empty = { local: current, machines: [], total: 0, next: null, hubAvailable: hub.available };
      if (!hub.available) return empty;
      try {
        const response = await hub.machines();
        if (!Array.isArray(response?.machines)) throw new Error('Invalid machine list');
        const at = now();
        const { rows, total, next } = listPage(response.machines, args, 20, 50);
        const machines = rows.filter(machine => validKey(machine?.id)).map(machine => {
          const seen = when(machine.lastSeen);
          const stale = !Number.isFinite(seen) || at - seen >= STALE_AFTER;
          return { id: text(machine.id, 80), name: text(machine.name, 120), os: text(machine.os, 24),
            lastSeen: date(machine.lastSeen), summary: remoteSummary(machine.summary), stale };
        });
        const upstreamTotal = Math.max(total, count(response.total));
        return { local: current, machines, total: upstreamTotal, next, hubAvailable: true,
          ...(upstreamTotal > total || response.next != null ? { truncated: true } : {}) };
      } catch {
        return { ...empty, remoteError: 'Paired computers could not be loaded' };
      }
    },
  };
}
