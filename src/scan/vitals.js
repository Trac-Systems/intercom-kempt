import { totalmem, freemem } from 'node:os';
import { posix, win32 } from 'node:path';
import { bytesLabel, dateLabel, pathLabel } from '../finding-text.js';
import { findSecrets } from '../secretlike.js';
import { findingId, short } from '../findings.js';
import { decodeJson, driveHealthReport, platformQuery, readVolumes, scanSetting } from '../volumes.js';

const STORED_VOLUMES = 500;
const VOLUME_PAGE = 50;
const REMEMBERED_DISCONNECTED = 200;

export function boundVitals(inventory, { limit = VOLUME_PAGE, cursor = 0 } = {}) {
  if (!inventory) return inventory;
  const volumes = Array.isArray(inventory.volumes) ? inventory.volumes : [];
  limit = Math.min(limit, STORED_VOLUMES);
  const total = Math.max(volumes.length, Number.isSafeInteger(inventory.volumesTotal) ? inventory.volumesTotal : 0);
  const top = Array.isArray(inventory.topMemoryUsers) ? inventory.topMemoryUsers : null;
  return { ...inventory, volumes: volumes.slice(cursor, cursor + limit), volumesTotal: total,
    volumesNext: cursor + limit < Math.min(volumes.length, STORED_VOLUMES) ? cursor + limit : null,
    ...(total > STORED_VOLUMES ? { volumesTruncated: true } : {}),
    topMemoryUsers: top?.slice(0, 10) ?? null, topMemoryUsersTotal: Math.max(top?.length ?? 0, inventory.topMemoryUsersTotal ?? 0) };
}

const minute = 60_000;
const hour = 60 * minute;
const sampleInterval = 5 * minute;
const corrections = new WeakMap();
const GiB = 2 ** 30;

const rowsOf = result => {
  const value = decodeJson(result);
  return value == null ? null : Array.isArray(value) ? value : [value];
};

async function query(ctx, command, args, timeout) {
  const result = await platformQuery(ctx, command, args, timeout);
  return result?.code === 0 ? result : null;
}

export async function memoryUsers(ctx, counts) {
  const windows = ctx.platform.os === 'win32';
  const report = windows ? await query(ctx, 'powershell', ['memory_users'], 3000)
    : await query(ctx, 'ps', ['-axo', 'rss=,comm='], 1500);
  if (typeof report?.stdout !== 'string') return null;
  const rows = windows ? rowsOf(report)?.map(row => [row?.Name, Number(row?.WorkingSet64)])
    : report.stdout.split('\n').flatMap(line => {
      const row = /^\s*(\d+)\s+(.+)$/u.exec(line);
      return row ? [[posix.basename(row[2].trim()), Number(row[1]) * 1024]] : [];
    });
  if (!rows) return null;
  const programs = new Map();
  for (const [name, bytes] of rows) {
    if (typeof name !== 'string' || !name || findSecrets(name, { max: 1 }).length || !Number.isSafeInteger(bytes) || bytes <= 0) continue;
    const label = name.replace(/[\x00-\x1f\x7f]/gu, '').slice(0, 100);
    const group = programs.get(label) ?? { name: label, bytes: 0, processes: 0 };
    group.bytes += bytes;
    group.processes++;
    programs.set(label, group);
  }
  if (counts) counts.total = programs.size;
  return [...programs.values()].sort((a, b) => b.bytes - a.bytes || a.name.localeCompare(b.name)).slice(0, 10);
}

function cacheFor(ctx) {
  if (!corrections.has(ctx.platform)) corrections.set(ctx.platform, {});
  return corrections.get(ctx.platform);
}

const bytesFrom = text => Object.fromEntries([...String(text ?? '').matchAll(/^([A-Za-z_()]+):\s+(\d+)\s+kB$/gmu)].map(m => [m[1], Number(m[2]) * 1024]));
const pressureFor = ratio => ratio < 0.04 ? 'critical' : ratio < 0.12 ? 'elevated' : 'normal';

function linuxMemory(meminfo, psi, vmstat) {
  const m = bytesFrom(meminfo);
  const total = m.MemTotal;
  if (!total) return null;
  const available = m.MemAvailable ?? ((m.MemFree ?? 0) + (m.Buffers ?? 0) + (m.Cached ?? 0) + (m.SReclaimable ?? 0) - (m.Shmem ?? 0));
  const averages = {};
  for (const row of String(psi ?? '').matchAll(/^(some|full) avg10=(\d+(?:\.\d+)?) avg60=(\d+(?:\.\d+)?)/gmu)) {
    averages[row[1]] = { avg10: Number(row[2]), avg60: Number(row[3]) };
  }
  let pressure = pressureFor(available / total);
  if ((averages.full?.avg10 >= 5 && averages.full.avg60 >= 2) ||
      (averages.some?.avg10 >= 20 && averages.some.avg60 >= 10)) pressure = 'critical';
  else if (pressure === 'normal' && ((averages.some?.avg10 >= 2 && averages.some.avg60 >= 1) ||
      (averages.full?.avg10 >= 1 && averages.full.avg60 >= 0.5))) pressure = 'elevated';
  const paging = [...String(vmstat ?? '').matchAll(/^pswp(?:in|out) (\d+)$/gmu)];
  return { total, available, swapUsed: (m.SwapTotal ?? 0) - (m.SwapFree ?? 0), swapTotal: m.SwapTotal ?? 0, pressure,
    counter: paging.length === 2 ? Number(paging[0][1]) + Number(paging[1][1]) : null };
}

function macMemory(vm, swap, pressureOutput) {
  const pageSize = Number(/page size of (\d+) bytes/u.exec(vm)?.[1]);
  if (!pageSize) return null;
  const pages = Object.fromEntries([...vm.matchAll(/^([^:\n]+):\s*(\d+)\.?$/gmu)].map(m => [m[1].trim().toLowerCase(), Number(m[2])]));
  const sum = (...fields) => fields.reduce((n, field) => n + (pages[field] ?? 0), 0);
  const total = sum('pages free', 'pages active', 'pages inactive', 'pages speculative', 'pages throttled', 'pages wired down', 'pages occupied by compressor') * pageSize;
  if (!total) return null;
  const available = sum('pages free', 'pages inactive', 'pages speculative') * pageSize;
  const pct = Number(/free percentage:\s*(\d+)%/iu.exec(pressureOutput ?? '')?.[1]);
  const swapBytes = {};
  for (const row of String(swap ?? '').matchAll(/\b(total|used)\s*=\s*(\d+(?:\.\d+)?)([KMGT])/gu)) {
    swapBytes[row[1]] = Math.round(Number(row[2]) * 1024 ** ('KMGT'.indexOf(row[3]) + 1));
  }
  return { total, available, swapUsed: swapBytes.used ?? null, swapTotal: swapBytes.total ?? null,
    pressure: pressureFor(Number.isFinite(pct) ? pct / 100 : available / total),
    counter: Number.isFinite(pages.swapins) && Number.isFinite(pages.swapouts) ? sum('swapins', 'swapouts') : null };
}

function windowsMemory(result) {
  const row = rowsOf(result)?.[0];
  const total = Number(row?.total);
  if (!total) return null;
  const available = Number(row.free ?? row.available);
  if (!Number.isFinite(available)) return null;
  const pageRate = Number(row.pagesPerSec ?? 0);
  const remainingCommit = Number(row.commitFree) / Number(row.commitTotal);
  let pressure = pressureFor(available / total);
  if (remainingCommit >= 0 && remainingCommit < 0.025) pressure = 'critical';
  else if (remainingCommit >= 0 && remainingCommit < 0.1 && pressure === 'normal') pressure = 'elevated';
  return { total, available, swapUsed: Number(row.pageFileUsedMB ?? 0) * 1024 ** 2, swapTotal: Number(row.pageFileMB ?? 0) * 1024 ** 2, pressure,
    pageRate: Number.isFinite(pageRate) && row.pagesPerSec != null ? pageRate : null };
}

async function readMemory(ctx, at) {
  if (ctx.platform.os === 'linux') {
    return linuxMemory(...await Promise.all([
      ctx.readText('/proc/meminfo', 16 << 10), ctx.readText('/proc/pressure/memory', 4096), ctx.readText('/proc/vmstat', 32 << 10),
    ]));
  }
  if (ctx.platform.os === 'win32') {
    // Starting PowerShell costs 1-3 s, so its commit and page-file details refresh every 10 minutes. Total and free
    // memory come from Node every minute.
    const cache = cacheFor(ctx);
    let fresh = null;
    if (!cache.win || at - cache.win.at >= 10 * minute) {
      fresh = rowsOf(await query(ctx, 'powershell', ['memory'], 15_000))?.[0] ?? null;
      cache.win = { at, row: fresh ?? cache.win?.row ?? null };
    }
    const row = fresh ?? { ...(cache.win.row ?? {}), total: totalmem(), free: freemem() };
    return windowsMemory({ code: 0, stdout: JSON.stringify(row) });
  }

  const cache = cacheFor(ctx);
  const refresh = !cache.pressure || at - cache.pressure.at >= 10 * minute;
  if (refresh) cache.pressure = { at };
  const [vm, swap, pressure] = await Promise.all([
    query(ctx, 'vm_stat', []), query(ctx, 'sysctl', ['-n', 'vm.swapusage']),
    refresh ? query(ctx, 'memory_pressure', [], 150) : null,
  ]);
  // Use the slow reporter only for the sample when it ran, so a stale
  // reading cannot hide a change on the next minute's vm_stat sample.
  return macMemory(vm?.stdout ?? '', swap?.stdout, pressure?.stdout);
}

export function timeToFull(points) {
  if (points.length < 6 || points.at(-1).t - points[0].t < 6 * hour) return null;
  const last = points.at(-1);
  if (!Number.isFinite(last.free)) return null;
  // Use only the uninterrupted readings at the current capacity.
  let start = points.length - 1;
  while (start > 0) {
    const previous = points[start - 1];
    if (!Number.isFinite(previous.free) || previous.total !== last.total || points[start].t - previous.t > hour) break;
    start--;
  }
  const recent = points.slice(start);
  if (recent.length < 6 || last.t - recent[0].t < 6 * hour) return null;
  const xs = recent.map(p => (p.t - recent[0].t) / hour);
  const ys = recent.map(p => p.free);
  const mean = values => values.reduce((a, b) => a + b, 0) / values.length;
  const x = mean(xs), y = mean(ys);
  let xx = 0, xy = 0, yy = 0;
  for (let i = 0; i < xs.length; i++) {
    xx += (xs[i] - x) ** 2;
    xy += (xs[i] - x) * (ys[i] - y);
    yy += (ys[i] - y) ** 2;
  }
  const r2 = xy ** 2 / (xx * yy);
  if (xy >= 0 || !(r2 >= 0.8) || last.free >= recent[0].free) return null;
  return last.free / (-xy / xx);
}

function sample(history, series, point, since) {
  const points = (history?.read(series, since) ?? []).filter(p => p.t <= point.t).sort((a, b) => a.t - b.t);
  if (!points.length || point.t - points.at(-1).t >= sampleInterval) history?.append(series, point);
  return [...points.filter(p => p.t < point.t), point];
}

function sustained(points, predicate) {
  const last = points.at(-1);
  if (!last || !predicate(last)) return false;
  let previous = last;
  for (let i = points.length - 2; i >= 0; i--) {
    const point = points[i];
    if (!predicate(point) || previous.t - point.t > 7 * minute) return false;
    if (last.t - point.t > 10 * minute) return true;
    previous = point;
  }
  return false;
}

function memoryFinding(ctx, memory, at) {
  const { history } = ctx;
  const { counter, ...values } = memory;
  const previous = history?.read('mem', at - 7 * minute).filter(p => p.t < at).at(-1);
  if (values.pageRate === undefined) {
    values.pageRate = previous && Number.isFinite(previous.counter) && Number.isFinite(counter) && counter >= previous.counter
      ? (counter - previous.counter) / ((at - previous.t) / 1000) : null;
  }
  const heavy = values.swapUsed >= GiB && (values.swapUsed >= values.total * 0.25 ||
    (values.swapUsed >= values.total * 0.10 && values.swapUsed >= values.swapTotal * 0.5));
  const cache = cacheFor(ctx);
  const last = cache.lastMemory;
  if (last && last.t <= at && last.t >= at - 7 * minute) {
    if (last.pressure === 'normal') cache.memoryNormalAt = last.t;
    if (last.pressure !== 'critical') cache.memoryNoncriticalAt = last.t;
    if (!last.heavy) cache.lightSwapAt = last.t;
  }
  cache.lastMemory = { t: at, pressure: values.pressure, heavy };
  const points = sample(history, 'mem', { t: at, ...values, counter, heavy }, at - 30 * minute);
  const alarm = sustained(points.filter(p => p.t > (cache.memoryNoncriticalAt ?? -Infinity)), p => p.pressure === 'critical');
  const warn = sustained(points.filter(p => p.t > (cache.memoryNormalAt ?? -Infinity)), p => p.pressure !== 'normal') ||
    sustained(points.filter(p => p.t > (cache.lightSwapAt ?? -Infinity)), p => p.heavy);
  const finding = alarm || warn ? { id: findingId('vitals', 'memory', 'memory'), kind: 'memory', level: alarm ? 'alarm' : 'warn',
    title: alarm ? 'Memory is under heavy pressure' : 'Memory is under pressure',
    detail: [
      'This computer has been short on memory for over 10 minutes',
      Number.isFinite(values.available) && bytesLabel(Math.max(0, values.total - values.available)) + ' of ' + bytesLabel(values.total) + ' in use',
      values.swapUsed > 0 && bytesLabel(values.swapUsed) + ' moved to the drive',
    ].filter(Boolean).join(' · ') + '. Closing a large app may make room.',
    expert: values } : null;
  return { finding, values };
}

function connectionHistory(ctx, disk, at) {
  const cache = cacheFor(ctx);
  const saved = ctx.memo?.get('externalVolumes') ?? cache.externalVolumes;
  const known = new Map((Array.isArray(saved) ? saved : []).filter(volume => typeof volume?.key === 'string' && typeof volume.label === 'string')
    .map(volume => [volume.key, volume]));
  for (const volume of disk.volumes) {
    const { key, external } = volume;
    if (!external) { known.delete(key); continue; }
    const previous = known.get(key);
    const { drives, ...publicDetails } = volume;
    known.set(key, { ...previous, ...publicDetails, lastSeen: at, disconnectedAt: null,
      connectedSince: previous?.disconnectedAt ? at : previous?.connectedSince ?? at });
  }
  const current = new Set(disk.volumes.map(volume => volume.key));
  for (const volume of known.values()) {
    if (!current.has(volume.key) && disk.complete) volume.disconnectedAt ??= at;
  }
  const recent = [...known.values()].sort((a, b) => b.lastSeen - a.lastSeen || a.key.localeCompare(b.key));
  const mounted = recent.filter(volume => current.has(volume.key)).slice(0, STORED_VOLUMES - REMEMBERED_DISCONNECTED);
  const disconnected = recent.filter(volume => !current.has(volume.key));
  cache.externalVolumes = [...mounted, ...disconnected.slice(0, REMEMBERED_DISCONNECTED)];
  ctx.memo?.set('externalVolumes', cache.externalVolumes);
  return { known, overflow: recent.length - cache.externalVolumes.length };
}

export default {
  id: 'vitals', title: 'Machine health', every: minute,
  async run(ctx) {
    const at = Date.now();
    const cache = cacheFor(ctx);
    const userCounts = {};
    const users = !cache.memoryUsers || at - cache.memoryUsers.at >= sampleInterval ?
      memoryUsers(ctx, userCounts).then(items => { cache.memoryUsers = { at, items, total: userCounts.total ?? 0 }; }) : null;
    const [disk, memory] = await Promise.all([readVolumes(ctx, { health: true }), readMemory(ctx, at), users]);
    ctx.observeDrives?.(disk, at);
    const findings = [];
    const { known, overflow } = connectionHistory(ctx, disk, at);
    const volumes = disk.volumes.map(({ drives, ...volume }) => {
      const { key, mount, label, total, free } = volume;
      if (!Number.isFinite(total)) return { ...volume, ttfHours: null };
      const since = Math.max(at - 24 * hour, known.get(key)?.connectedSince ?? 0);
      const points = sample(ctx.history, 'disk-' + key, { t: at, free, total }, since);
      const ttfHours = timeToFull(points);
      const baseline = points.find(point => point.t < at && point.total === total);
      const trend = baseline ? { since: baseline.t, freeBytesChange: free - baseline.free } : null;
      const stats = { ...volume, ttfHours, trend, historySeries: 'disk-' + key };
      const almostFull = free / total < 0.02;
      const filling = ttfHours !== null && ttfHours < 24;
      // The fixed 20 GB floor only makes sense on volumes big enough to hold it comfortably (>= 200 GB).
      // A read-only volume (a disk image, a mounted installer or simulator runtime) cannot fill up or be cleaned.
      if (!volume.readOnly && (almostFull || filling || free / total < 0.10 || (total >= 200 * GiB && free < 20 * GiB))) {
        findings.push({ id: findingId('vitals', 'disk', key), kind: 'disk', level: almostFull || filling ? 'alarm' : 'warn',
          title: ('Low disk space on ' + label).slice(0, 80),
          detail: pathLabel(mount, ctx.platform.home) + ' · ' + bytesLabel(free) + ' free of ' + bytesLabel(total) +
            ' · measured ' + dateLabel(at, at) + '. ' + (filling ? 'At this rate it may fill in ' + Math.max(1, Math.ceil(ttfHours)) + ' hours.' :
              'Setting aside old files is reversible. Space becomes free when those files are emptied.'),
          paths: [mount], expert: stats });
      }
      return stats;
    });
    for (const previous of known.values()) {
      if (!previous.disconnectedAt) continue;
      const date = dateLabel(previous.disconnectedAt, at);
      const title = 'External drive “' + previous.label.slice(0, 49) + '” not connected since ' + date.split(' (')[0];
      const volume = { ...previous, connected: false, lastMount: previous.mount, mount: null, health: 'unknown', ttfHours: null,
        scan: scanSetting(previous, ctx.settings) };
      volumes.push(volume);
      findings.push({ id: findingId('vitals', 'drive-disconnected', volume.key), kind: 'drive-disconnected', level: 'info',
        title, detail: 'External drive “' + previous.label + '” has been disconnected since ' + date + '. Last seen at ' +
          pathLabel(volume.lastMount, ctx.platform.home) +
          (volume.total ? ' · ' + bytesLabel(volume.total) : '') + '. Reconnect it to check its current space.',
        expert: volume });
    }

    for (const report of driveHealthReport(disk.volumes, at, ctx.platform.os)) {
      findings.push({ id: findingId('vitals', 'drive-health', report.key), kind: 'drive-health', level: 'warn',
        title: report.title.slice(0, 80), detail: report.title + '. Back up this drive now. ' +
          [report.labels, report.paths.map(path => pathLabel(path, ctx.platform.home)).join(', '),
            report.capacities.map(bytesLabel).join(', '), 'checked ' + dateLabel(at, at)].filter(Boolean).join(' · ') + '.',
        paths: report.paths, pathsTotal: report.pathsTotal, expert: report });
    }
    const health = disk.volumes.filter(volume => volume.health === 'unknown').map(volume => ({
      area: 'drive health', source: volume.label, state: 'unsupported', note: ctx.platform.os === 'linux'
        ? 'Drive health needs admin rights on Linux when the drive does not share it with this account.'
        : 'This drive or its adapter did not report its health.',
    }));
    if (disk.volumes.length && !health.length) health.push({ area: 'drive health', source: 'Local drives', state: 'ok', note: '' });
    if (!disk.volumes.length) health.push({ area: 'drive health', source: 'Local drives', state: 'no-access',
      note: 'Kempt could not read health for any local drive.' });

    const mem = memory ? memoryFinding(ctx, memory, at) : null;
    if (mem?.finding) findings.push(mem.finding);
    const inventory = boundVitals({ volumes, memory: mem?.values ?? null, topMemoryUsers: cache.memoryUsers?.items ?? null,
      topMemoryUsersTotal: cache.memoryUsers?.total, topMemoryUsersAt: cache.memoryUsers?.at, at }, { limit: STORED_VOLUMES });
    return { findings, inventory, coverage: [
      ...(overflow ? [{ area: 'disk', source: 'External drive history', state: 'skipped', note: overflow + ' drive records exceeded history retention.' }] : []),
      { area: 'disk', source: 'Local volumes', state: disk.complete && volumes.length && !disk.missed ? 'ok' : volumes.length ? 'skipped' : 'no-access',
        note: disk.complete && !disk.missed ? '' : 'Some drives could not be checked.' },
      { area: 'memory', source: 'Programs using memory', state: cache.memoryUsers?.items ? 'ok' : 'no-access',
        note: cache.memoryUsers?.items ? '' : 'Memory use by program could not be read.' },
      { area: 'disk', source: 'Network shares', state: 'unsupported', note: 'Kempt checks local drives only.' },
      ...health,
      { area: 'memory', source: 'System memory', state: memory ? 'ok' : 'no-access', note: memory ? '' : 'Memory readings are unavailable.' },
    ] };
  },
};
