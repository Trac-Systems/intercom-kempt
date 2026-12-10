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
      '/local disk': filesystem(200, 2), '/home': filesystem(200, 60) })[mount] },
  };
  let now = baseTime;
  t.mock.method(Date, 'now', () => now);
  const first = await vitals.run(ctx);
  assert.deepEqual(first.inventory.volumes.map(v => v.mount), ['/', '/local disk', '/home']);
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

test('macOS deduplicates the main APFS pool and marks read-only and backup volumes', async t => {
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
  assert.deepEqual(first.inventory.volumes.map(v => [v.mount, v.scan, v.readOnly, v.backup]), [
    ['/', false, true, false], ['/Volumes/Work', null, false, false],
    ['/Volumes/RO', false, true, false], ['/Volumes/.timemachine', false, false, true],
  ]);
  assert.ok(first.coverage.some(row => row.area === 'drive health' && row.state === 'unsupported'));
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
          { DeviceID: 'D:', VolumeName: 'Work', DiskId: 'disk-work', BusType: 7, Size: 300 * GiB, FreeSpace: 60 * GiB },
        ]));
      }
      if (snippet === 'physical_disks') return response(JSON.stringify({
        UniqueId: 'disk-work', FriendlyName: 'Fixture USB disk', HealthStatus: 0, OperationalStatus: [5], BusType: 7,
      }));
      assert.equal(snippet, 'memory');
      return response(JSON.stringify({ total: 16 * GiB, free: 6 * GiB, commitFree: 16 * GiB, commitTotal: 32 * GiB,
        pageFileMB: 4096, pageFileUsedMB: 512, pagesPerSec: 8 }));
    },
  };
  const result = await vitals.run(ctx);
  assert.equal(result.inventory.memory.pageRate, 8);
  assert.equal(result.inventory.memory.pressure, 'normal');
  assert.deepEqual(result.inventory.volumes.map(v => [v.label, v.free]), [['System', 32 * GiB], ['Work', 60 * GiB]]);
  assert.equal(result.inventory.volumes[1].external, true);
  assert.equal(result.inventory.volumes[1].health, 'failing');
  assert.deepEqual(result.findings.map(f => [f.kind, f.level, f.title]), [
    ['drive-health', 'warn', 'Drive “Fixture USB disk” reports a failure'],
  ]);
  now += minute;
  await vitals.run(ctx);
  assert.equal(driveQueries, 2);
});

test('disk forecasts need a stable slope and at least six hours of history', () => {
  const down = Array.from({ length: 7 }, (_, i) => ({ free: (50 - 5 * i) * GiB, total: 100 * GiB, t: i * hour }));
  assert.equal(timeToFull(down), 4);
  assert.equal(timeToFull(down.slice(1)), null);
  assert.equal(timeToFull(down.map(p => ({ ...p, free: 50 * GiB }))), null);
  assert.equal(timeToFull(down.map((p, i) => ({ ...p, free: (i % 2 ? 10 : 80) * GiB }))), null);
  assert.equal(timeToFull(down.map((p, i) => i === 1 ? { ...p, total: 200 * GiB } : p)), null);
});

test('Windows remembers a USB disk across restart and drive letters without using offline time', async t => {
  let now = baseTime;
  t.mock.method(Date, 'now', () => now);
  const base = { DeviceID: 'C:', DriveType: 3, VolumeSerialNumber: 'system', DiskId: 'disk-system',
    Size: 512 * GiB, FreeSpace: 256 * GiB };
  const portable = { DeviceID: 'D:', DriveType: 3, VolumeId: 'volume-fixture-work', DiskId: 'fixture-usb',
    BusType: 'USB', VolumeName: 'Work', Size: 256 * GiB, FreeSpace: 48 * GiB };
  const mem = {};
  let rows = [base, portable, { DeviceID: 'N:', DriveType: 4, VolumeName: 'Network' }];
  const ctx = {
    settings: { drives: {} }, platform: { os: 'win32' }, history: history(),
    memo: { get: key => mem[key], set: (key, value) => { mem[key] = structuredClone(value); } },
    fs: { statfs: async () => { throw new Error('use fixture measurements'); } },
    run: async (_name, [query]) => {
      if (query === 'volumes') return rows ? response(JSON.stringify(rows)) : { code: 1, stdout: '' };
      if (query === 'physical_disks') return response(JSON.stringify({
        UniqueId: 'fixture-usb', FriendlyName: 'Fixture USB SSD', HealthStatus: 'Healthy', OperationalStatus: ['OK'], BusType: 'USB',
      }));
      return response(JSON.stringify({ total: 16 * GiB, free: 8 * GiB }));
    },
  };
  const first = await vitals.run(ctx);
  const drive = first.inventory.volumes.find(volume => volume.external);
  assert.deepEqual([drive.mount, drive.scan, drive.health], ['D:\\', null, 'healthy']);
  assert.ok(!first.inventory.volumes.some(volume => volume.mount === 'N:\\'));

  ctx.settings.drives[drive.key] = { scan: true };
  for (let hourNumber = 1; hourNumber <= 6; hourNumber++) {
    now = baseTime + hourNumber * hour;
    portable.FreeSpace -= GiB;
    await vitals.run(ctx);
  }
  assert.equal((await vitals.run(ctx)).inventory.volumes.find(volume => volume.key === drive.key).ttfHours, 42);

  now += minute;
  rows = null;
  assert.ok(!(await vitals.run(ctx)).findings.some(f => f.kind === 'drive-disconnected'));
  now += minute;
  rows = [base];
  const restarted = { ...ctx, platform: { ...ctx.platform } };
  const offline = await vitals.run(restarted);
  assert.deepEqual(offline.inventory.volumes.filter(volume => volume.connected === false).map(volume =>
    [volume.key, volume.label, volume.mount, volume.lastMount, volume.ttfHours, volume.scan]), [[drive.key, 'Work', null, 'D:\\', null, true]]);
  assert.match(offline.findings.find(f => f.kind === 'drive-disconnected')?.title, /External drive “Work” not connected since/u);
  assert.equal(offline.findings.find(f => f.kind === 'drive-disconnected')?.level, 'info');
  rows = [base, { ...portable, DeviceID: 'E:' }];
  now += minute;
  const online = await vitals.run(restarted);
  const reconnected = online.inventory.volumes.find(volume => volume.key === drive.key);
  assert.deepEqual([reconnected.connected, reconnected.mount, reconnected.scan, reconnected.ttfHours], [true, 'E:\\', true, null]);
  assert.ok(!online.findings.some(f => f.kind === 'drive-disconnected'));
});

test('macOS uses the physical disk model and volume names for a failing APFS store', async () => {
  const plist = content => response('<plist>' + content + '</plist>');
  const dict = content => '<dict>' + content + '</dict>';
  const prop = (k, v) => '<key>' + k + '</key><string>' + v + '</string>';
  const mounted = '/dev/disk4s1 on /Volumes/Edit (apfs, local)\n/dev/disk4s2 on /Volumes/Time Machine 2 (apfs, local)';
  const ctx = {
    platform: { os: 'darwin' }, fs: { statfs: async () => filesystem(500, 300) },
    run: async (name, args) => {
      if (name === 'mount') return response(mounted);
      if (name !== 'diskutil') return { code: 1, stdout: '' };
      if (args[0] === 'apfs') return plist(dict('<key>Containers</key><array>' +
        dict(prop('ContainerReference', 'disk4') + '<key>PhysicalStores</key><array>' +
          dict(prop('DeviceIdentifier', 'disk3s1')) + '</array><key>Volumes</key><array>' +
          dict(prop('DeviceIdentifier', 'disk4s1')) +
          dict(prop('DeviceIdentifier', 'disk4s2') + '<key>Roles</key><array><string>Backup</string></array>') +
          '</array>') + '</array>'));
      if (args[2] === '/dev/disk3') return plist(dict(prop('MediaName', 'Fixture USB Stick') + prop('SMARTStatus', 'Failing')));
      if (args[2] === '/dev/disk4s1') return plist(dict(prop('VolumeUUID', 'fixture-volume-1') + '<key>Internal</key><false/>'));
      return plist(dict(prop('VolumeUUID', 'fixture-volume-2') + '<key>Internal</key><false/>'));
    },
  };
  const result = await vitals.run(ctx);
  assert.deepEqual(result.inventory.volumes.map(v => [v.label, v.health, v.scan, v.backup]), [
    ['Edit', 'failing', null, false], ['Time Machine 2', 'failing', false, true],
  ]);
  assert.equal(result.findings.length, 1);
  const [warning] = result.findings;
  assert.equal(warning.level, 'warn');
  assert.match(warning.title, /Fixture USB Stick/u);
  assert.match(warning.detail, /Back up this drive now.*Edit.*Time Machine 2/u);
});

test('Linux maps partitions to sysfs devices and reports missing SMART coverage', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'kempt-drive-health-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const files = {
    '/proc/self/mountinfo': '20 1 8:1 / / rw - ext4 /dev/sda1 rw\n21 1 8:17 / /run/media/user/Work ro - ext4 /dev/sdb1 ro',
    '/sys/block/sda/device/state': 'running',
    '/sys/block/sdb/device/state': 'offline',
  };
  for (const [path, content] of Object.entries(files)) await writeFile(join(root, path.replaceAll('/', '_')), content);
  const rows = [
    { name: 'sda', path: '/dev/sda', type: 'disk', 'maj:min': '8:0', model: 'Internal SSD', rm: '0' },
    { name: 'sda1', path: '/dev/sda1', pkname: 'sda', 'maj:min': '8:1', type: 'part', uuid: 'sys-fixture' },
    { name: 'sdb', path: '/dev/sdb', type: 'disk', 'maj:min': '8:16', model: 'Fixture USB', tran: 'usb' },
    { name: 'sdb1', path: '/dev/sdb1', pkname: 'sdb', 'maj:min': '8:17', type: 'part', uuid: 'usb-fixture', label: 'Work' },
  ];
  const ctx = {
    platform: { os: 'linux', home: '/home/fixture' }, fs: { statfs: async () => filesystem(200, 80) },
    readText: (path, max) => readText(join(root, path.replaceAll('/', '_')), max),
    run: async (name, args) => {
      if (name === 'lsblk') return response(JSON.stringify({ blockdevices: rows }));
      assert.equal(name, 'smartctl');
      assert.deepEqual(args, ['-H', args[1]]);
      return { code: -1, stdout: '' };
    },
  };
  const result = await vitals.run(ctx);
  assert.deepEqual(result.inventory.volumes.map(v => [v.label, v.health, v.external, v.readOnly]), [
    ['/', 'unknown', false, false], ['Work', 'degraded', true, true],
  ]);
  assert.match(result.findings[0].title, /Fixture USB/u);
  assert.equal(result.findings[0].level, 'warn');
  assert.ok(result.coverage.some(c => c.state === 'unsupported' && /needs admin rights on Linux/u.test(c.note)));
});

test('macOS home paths belong to the writable Data volume; read-only images never warn or ask to be scanned', async () => {
  const { holdingVolumeAt, scanSetting, diskAlertLevel } = await import('../src/volumes.js');
  const GB = 2 ** 30;
  const rows = [
    { mount: '/', label: 'Macintosh HD', system: true, readOnly: true },
    { mount: '/System/Volumes/Data', label: 'Data', system: true, readOnly: false },
    { mount: '/Library/Developer/CoreSimulator/Volumes/iOS_23D8133', label: 'iOS 26.3.1 Simulator', external: true, readOnly: true,
      key: '0123456789ab', total: 18 * GB, free: 0.45 * GB },
  ];
  assert.equal(holdingVolumeAt(rows, '/Users/someone/.npm/_cacache', 'darwin').label, 'Data');
  assert.equal(holdingVolumeAt(rows, '/Applications/Example', 'darwin').label, 'Data');
  assert.equal(holdingVolumeAt(rows, '/System/Library/Fonts', 'darwin').label, 'Macintosh HD');
  assert.equal(holdingVolumeAt(rows, '/Library/Developer/CoreSimulator/Volumes/iOS_23D8133/x', 'darwin').label, 'iOS 26.3.1 Simulator');
  assert.equal(holdingVolumeAt(rows.slice(0, 1), '/Users/someone', 'darwin').label, 'Macintosh HD');
  assert.equal(holdingVolumeAt([{ mount: '/', label: 'root', readOnly: true }], '/home/x', 'linux').label, 'root');
  assert.equal(scanSetting(rows[2], {}), false);
  assert.equal(diskAlertLevel(rows[2]), null);
  assert.equal(diskAlertLevel({ ...rows[2], readOnly: false, free: 0.2 * GB }), 'alarm');
});
