import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import vitals, { timeToFull } from '../src/scan/vitals.js';
import { readText } from '../src/walk.js';

const GiB = 2 ** 30;
const minute = 60_000;
const hour = 60 * minute;
const response = stdout => ({ code: 0, stdout, stderr: '' });
const baseTime = 500 * hour;
const filesystem = (total, free) => ({ type: 0, bsize: 4096, blocks: total * GiB / 4096, bavail: free * GiB / 4096 });

function history() {
  const values = {};
  return {
    values,
    read(series, since) { return (values[series] ?? []).filter(point => point.t >= since); },
    append(series, point) { (values[series] ??= []).push(point); },
  };
}

test('Linux reads block and home volumes, PSI, and sustained pressure from fixtures', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'kempt-vitals-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const files = {
    '/proc/self/mountinfo': '20 1 8:1 / / rw - ext4 /dev/sda1 rw\n21 1 8:1 /projects /copy rw - ext4 /dev/sda1 rw\n' +
      '22 1 8:2 / /local\\040disk rw - xfs /dev/sda2 rw\n23 1 0:27 / /home rw - overlay overlay rw\n' +
      '24 1 8:4 / /boot/efi rw - vfat /dev/sda4 rw\n25 1 0:29 / /remote rw - nfs fileserver:/data rw\n',
    '/proc/meminfo': 'MemTotal:       16777216 kB\nMemAvailable:     500000 kB\nSwapTotal:       8388608 kB\nSwapFree:        4000000 kB\n',
    '/proc/pressure/memory': 'some avg10=25.00 avg60=15.00 avg300=0.00 total=1\nfull avg10=8.50 avg60=4.25 avg300=0.00 total=2\n',
    '/proc/vmstat': 'pswpin 50\npswpout 40\n',
  };
  const pathOf = path => join(root, path.replaceAll('/', '_'));
  for (const [path, content] of Object.entries(files)) await writeFile(pathOf(path), content);
  const ctx = {
    platform: { os: 'linux', home: '/home/fixture' }, history: history(),
    readText: (path, max) => readText(pathOf(path), max),
    fs: { statfs: async mount => ({ '/': filesystem(200, 80), '/copy': filesystem(200, 80),
      '/local disk': filesystem(200, 2), '/home/fixture': filesystem(200, 60) })[mount] },
  };
  let now = baseTime;
  t.mock.method(Date, 'now', () => now);
  const first = await vitals.run(ctx);
  assert.deepEqual(first.inventory.volumes.map(v => v.mount), ['/', '/local disk', '/home/fixture']);
  assert.equal(first.inventory.memory.pressure, 'critical');
  assert.deepEqual(first.findings.map(f => [f.kind, f.level]), [['disk', 'alarm']]);
  now += 1 * minute;
  await vitals.run(ctx);
  now = baseTime + 5 * minute;
  assert.equal((await vitals.run(ctx)).findings.length, 1);
  now = baseTime + 10 * minute;
  assert.equal((await vitals.run(ctx)).findings.length, 1);
  now = baseTime + 11 * minute;
  assert.equal((await vitals.run(ctx)).findings.find(f => f.kind === 'memory')?.level, 'alarm');
  assert.equal(ctx.history.values.mem.length, 3);
  assert.equal(Object.keys(ctx.history.values).filter(s => s.startsWith('disk-')).length, 3);
});

test('macOS deduplicates APFS and skips network, read-only and Time Machine mounts', async t => {
  let now = baseTime;
  const calls = [];
  t.mock.method(Date, 'now', () => now);
  const ctx = {
    platform: { os: 'darwin' }, history: history(),
    fs: { statfs: async path => path === '/Volumes/Work' ? filesystem(500, 60) : filesystem(150, 40), stat: async () => ({ dev: 1 }) },
    run: async (name, args) => {
      calls.push(name);
      const answers = {
        mount: '/dev/disk1s1s1 on / (apfs, local, read-only)\n/dev/disk1s5 on /System/Volumes/Data (apfs, local)\n' +
          '/dev/disk2s1 on /Volumes/Work (apfs, local)\n/dev/disk3s1 on /Volumes/RO (apfs, local, read-only)\n' +
          'fixture:/share on /Volumes/Share (nfs)\n/dev/disk4s2 on /Volumes/.timemachine (apfs, local)\n',
        vm_stat: 'Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free: 500.\nPages active: 500.\nPages inactive: 600.\nPages wired down: 500.\nSwapins: 100.\nSwapouts: 80.\n',
        sysctl: 'total = 2048.00M  used = 50.00M  free = 1998.00M',
        memory_pressure: 'System-wide memory free percentage: 40%',
      };
      if (name === 'sysctl') assert.deepEqual(args, ['-n', 'vm.swapusage']);
      return response(answers[name]);
    },
  };
  const first = await vitals.run(ctx);
  assert.deepEqual(first.inventory.volumes.map(v => v.mount), ['/', '/Volumes/Work']);
  assert.equal(first.inventory.memory.total, 2100 * 16384);
  assert.equal(first.inventory.memory.swapUsed, 50 * 1024 ** 2);
  assert.equal(first.findings.length, 0);
  now += minute;
  await vitals.run(ctx);
  now += 9 * minute;
  await vitals.run(ctx);
  assert.equal(calls.filter(name => name === 'memory_pressure').length, 2);
});

test('Windows uses the local drive table and prefers statfs for capacity', async t => {
  let now = baseTime;
  t.mock.method(Date, 'now', () => now);
  let driveQueries = 0;
  const ctx = {
    platform: { os: 'win32' }, history: history(),
    fs: { statfs: async mount => {
      if (mount === 'C:\\') return filesystem(200, 32);
      throw new Error('statfs unavailable for the fixture');
    } },
    run: async (name, [snippet]) => {
      assert.equal(name, 'powershell');
      if (snippet === 'volumes') {
        driveQueries++;
        return response(JSON.stringify([
          { DeviceID: 'C:', VolumeName: 'System', Size: 200 * GiB, FreeSpace: 20 * GiB },
          { DeviceID: 'D:', VolumeName: 'Work', Size: 300 * GiB, FreeSpace: 60 * GiB },
        ]));
      }
      assert.equal(snippet, 'memory');
      return response(JSON.stringify({ total: 16 * GiB, free: 6 * GiB, commitFree: 16 * GiB, commitTotal: 32 * GiB,
        pageFileMB: 4096, pageFileUsedMB: 512, pagesPerSec: 8 }));
    },
  };
  const result = await vitals.run(ctx);
  assert.equal(result.inventory.memory.pageRate, 8);
  assert.equal(result.inventory.memory.pressure, 'normal');
  assert.deepEqual(result.inventory.volumes.map(v => [v.label, v.free]), [['System', 32 * GiB], ['Work', 60 * GiB]]);
  assert.deepEqual(result.findings, []);
  now += minute;
  await vitals.run(ctx);
  assert.equal(driveQueries, 1);
});

test('disk forecasts need a stable slope and at least six hours of history', () => {
  const down = Array.from({ length: 7 }, (_, i) => ({ free: (50 - 5 * i) * GiB, total: 100 * GiB, t: i * hour }));
  assert.equal(timeToFull(down), 4);
  assert.equal(timeToFull(down.slice(1)), null);
  assert.equal(timeToFull(down.map(p => ({ ...p, free: 50 * GiB }))), null);
  assert.equal(timeToFull(down.map((p, i) => ({ ...p, free: (i % 2 ? 10 : 80) * GiB }))), null);
  assert.equal(timeToFull(down.map((p, i) => i === 1 ? { ...p, total: 200 * GiB } : p)), null);
});
