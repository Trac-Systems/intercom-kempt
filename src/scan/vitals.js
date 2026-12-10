import { totalmem, freemem } from 'node:os';
import { stat, statfs } from 'node:fs/promises';
import { posix, win32 } from 'node:path';
import { findingId, short } from '../findings.js';

const minute = 60_000;
const hour = 60 * minute;
const sampleInterval = 5 * minute;
const corrections = new WeakMap();
const GiB = 2 ** 30;
const linuxFilesystems = new Set(['ext2', 'ext3', 'ext4', 'xfs', 'btrfs', 'zfs', 'f2fs', 'ntfs', 'ntfs3', 'exfat', 'vfat', 'jfs', 'reiserfs', 'bcachefs', 'nilfs2']);
const macLocal = new Set(['apfs', 'hfs', 'msdos', 'exfat', 'ntfs', 'ufs']);
const decodeMount = value => value.replace(/\\([0-7]{3})/gu, (_, octal) => String.fromCharCode(parseInt(octal, 8)));

export function linuxMounts(text = '', home) {
  const mounts = [];
  let homeMount;
  for (const line of (text ?? '').split('\n')) {
    const [left, right] = line.split(' - ');
    if (!right) continue;
    const [, , device, , escaped, options] = left.split(' ');
    const [type, source] = right.split(' ');
    if (!escaped || !options) continue;
    const mount = decodeMount(escaped);
    const candidate = { mount, device: type + ':' + (type === 'btrfs' || type === 'zfs' ? source : device) };
    if ((mount === '/' || home === mount || home?.startsWith(mount + '/')) && (!homeMount || mount.length >= homeMount.mount.length)) homeMount = candidate;
    if (linuxFilesystems.has(type) && !options.split(',').includes('ro') &&
        !/^\/(?:boot|efi)(?:\/|$)/u.test(mount)) mounts.push(candidate); // boot partitions are managed by the system
  }
  if (home && (!homeMount || !mounts.some(m => m.device === homeMount.device))) {
    mounts.push({ mount: home, device: homeMount?.device });
  }
  return mounts;
}

export function macMounts(text = '') {
  const mounts = [{ mount: '/' }];
  for (const line of text.split('\n')) {
    const row = /^(.+?) on (.+) \(([^,()]+)(?:, (.*))?\)$/u.exec(line);
    if (!row) continue;
    const [, source, raw, type, rawFlags = ''] = row;
    const mount = decodeMount(raw);
    const flags = rawFlags.split(', ');
    if (mount === '/') {
      Object.assign(mounts[0], { device: source, type });
    } else if (mount === '/System/Volumes/Data' ||
      (posix.dirname(mount) === '/Volumes' && !posix.basename(mount).toLowerCase().startsWith('.timemachine') &&
       macLocal.has(type) && !flags.some(flag => flag === 'read-only' || flag === 'automounted'))) {
      mounts.push({ mount, device: source, type });
    }
  }
  if (!mounts.some(m => m.mount === '/System/Volumes/Data')) mounts.push({ mount: '/System/Volumes/Data' });
  return mounts;
}

const rowsOf = result => {
  if (result?.code !== 0 || !result.stdout.trim()) return null;
  try {
    const parsed = JSON.parse(result.stdout.replace(/^\uFEFF/u, ''));
    return Array.isArray(parsed) ? parsed : [parsed];
  } catch { return null; }
};

async function query(ctx, command, args, timeout = 250) {
  try {
    const result = await ctx.run(command, args, { timeout });
    if (result.code === 0) return result;
  } catch { /* optional platform query */ }
  return null;
}

function cacheFor(ctx) {
  // The app reuses its platform object across checks.
  if (!corrections.has(ctx.platform)) corrections.set(ctx.platform, {});
  return corrections.get(ctx.platform);
}

async function volumeCandidates(ctx, at) {
  const { platform } = ctx;
  if (platform.os === 'linux') {
    const data = await ctx.readText('/proc/self/mountinfo', 1 << 20);
    return { mounts: linuxMounts(data, platform.home), complete: data !== null };
  }
  if (platform.os === 'darwin') {
    const result = await query(ctx, 'mount', []);
    return { mounts: macMounts(result?.stdout), complete: !!result };
  }
  const cache = cacheFor(ctx);
  if (!cache.drives || at - cache.drives.at >= 10 * minute) {
    const result = await query(ctx, 'powershell', ['volumes'], 2500);
    const rows = rowsOf(result);
    cache.drives = { at, rows: rows ?? cache.drives?.rows };
  }
  const rows = cache.drives.rows;
  const mounts = rows ? rows.filter(row => /^[C-Z]:$/iu.test(row?.DeviceID ?? '')).map(row => ({
    mount: row.DeviceID.toUpperCase() + '\\', label: row.VolumeName, fallback: row,
  })) : Array.from({ length: 24 }, (_, i) => ({ mount: String.fromCharCode(67 + i) + ':\\' }));
  return { mounts, complete: !!rows };
}

async function measureVolumes(ctx, at) {
  const { mounts, complete } = await volumeCandidates(ctx, at);
  const fs = ctx.fs ?? { stat, statfs };
  const path = ctx.platform.os === 'win32' ? win32 : posix;
  const volumes = [];
  const devices = new Set();
  let missed = 0;
  // Limit concurrent filesystem calls even when many drives are present.
  for (let offset = 0; offset < mounts.length; offset += 3) {
    const measurements = await Promise.all(mounts.slice(offset, offset + 3).map(async candidate => {
      if (ctx.signal?.aborted) return null;
      const { mount, label, fallback } = candidate;
      let total, free, identity = candidate.device ?? (ctx.platform.os === 'win32' ? mount : null), sharedApfs;
      try {
        const f = await fs.statfs(mount);
        total = Number(f.blocks) * Number(f.bsize);
        free = Number(f.bavail) * Number(f.bsize);
        if (!identity) {
          const info = await fs.stat(mount);
          identity ??= String(info.dev);
        }
        // The sealed system snapshot and Data are distinct APFS volumes with
        // different device numbers, but report a shared pool of free blocks.
        if (candidate.type === 'apfs' && (mount === '/' || mount === '/System/Volumes/Data')) {
          sharedApfs = /^\/dev\/(disk\d+)s\d+/u.exec(candidate.device)?.[1];
        }
      } catch {
        if (!fallback) return null;
        total = Number(fallback.Size);
        free = Number(fallback.FreeSpace);
      }
      if (!Number.isFinite(total) || total <= 0 || !Number.isFinite(free)) return null;
      free = Math.min(total, Math.max(0, free));
      return { mount, label: typeof label === 'string' && label.trim() ? label : path.basename(mount) || mount,
        total, free, used: total - free, identity, sharedApfs };
    }));
    for (const volume of measurements) {
      if (!volume) { missed++; continue; }
      if (volume.identity && devices.has(volume.identity)) continue;
      if (volume.mount === '/System/Volumes/Data' && volume.sharedApfs && volume.sharedApfs === volumes.find(v => v.mount === '/')?.sharedApfs) continue;
      if (volume.identity) devices.add(volume.identity);
      volumes.push(volume);
    }
  }
  return { volumes, complete, missed };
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
    detail: alarm ? 'Memory pressure has stayed high for over 10 minutes.' : 'Memory has been tight or the computer has used the drive to make room for over 10 minutes.',
    expert: values } : null;
  return { finding, values };
}

export default {
  id: 'vitals', title: 'Machine health', every: minute,
  async run(ctx) {
    const at = Date.now();
    const [disk, memory] = await Promise.all([measureVolumes(ctx, at), readMemory(ctx, at)]);
    const findings = [];
    const volumes = disk.volumes.map(({ identity, sharedApfs, ...volume }) => {
      const key = short(volume.mount + ':' + (identity ?? ''));
      const { mount, label, total, free } = volume;
      const points = sample(ctx.history, 'disk-' + key, { t: at, free, total }, at - 24 * hour);
      const ttfHours = timeToFull(points);
      const stats = { ...volume, ttfHours };
      const almostFull = free / total < 0.02;
      const filling = ttfHours !== null && ttfHours < 24;
      // The fixed 20 GB floor only makes sense on volumes big enough to hold it comfortably (>= 200 GB).
      if (almostFull || filling || free / total < 0.10 || (total >= 200 * GiB && free < 20 * GiB)) {
        findings.push({ id: findingId('vitals', 'disk', mount), kind: 'disk', level: almostFull || filling ? 'alarm' : 'warn',
          title: ('Low disk space on ' + label.replace(/[\x00-\x1f\x7f]/gu, ' ')).slice(0, 80),
          detail: filling ? 'This drive may be full within a day if current use continues.' : 'This drive is running low on free space.',
          paths: [mount], expert: stats });
      }
      return stats;
    });
    const mem = memory ? memoryFinding(ctx, memory, at) : null;
    if (mem?.finding) findings.push(mem.finding);
    return { findings, inventory: { volumes, memory: mem?.values ?? null, at }, coverage: [
      { area: 'disk', source: 'Local volumes', state: disk.complete && volumes.length && !disk.missed ? 'ok' : volumes.length ? 'skipped' : 'no-access',
        note: disk.complete && !disk.missed ? '' : 'Some drives could not be checked.' },
      { area: 'memory', source: 'System memory', state: memory ? 'ok' : 'no-access', note: memory ? '' : 'Memory readings are unavailable.' },
    ] };
  },
};
