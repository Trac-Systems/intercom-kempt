import { statfs, access, lstat } from 'node:fs/promises';
import { posix, win32 } from 'node:path';
import { short } from './findings.js';
import { parsePlist } from './plist.js';
import { within } from './path-scope.js';
import { findSecrets } from './secretlike.js';

export const quarantineName = '.kempt-quarantine';
const dataMount = '/System/Volumes/Data';
const linuxTypes = new Set(['ext2', 'ext3', 'ext4', 'xfs', 'btrfs', 'zfs', 'f2fs', 'ntfs', 'ntfs3', 'exfat', 'vfat', 'jfs', 'reiserfs', 'bcachefs', 'nilfs2']);
const macTypes = new Set(['apfs', 'hfs', 'msdos', 'exfat', 'ntfs', 'ufs']);
const backupMarkers = ['Backups.backupdb', 'WindowsImageBackup', '.timemachine', '.backupdb'];
const portable = /^(usb|sd|mmc|1394|firewire|thunderbolt)$/iu;
const windowsPortable = bus => portable.test(bus ?? '') || /^(4|7|12|13)$/u.test(bus ?? '');
const decodeMount = value => value.replace(/\\([0-7]{3})/gu, (_, octal) => String.fromCharCode(parseInt(octal, 8)));
const labelOf = (value, fallback) => {
  const label = typeof value === 'string' && value.trim() ? value.trim() : fallback;
  return findSecrets(label, { max: 1 }).length ? 'Drive' : label.replace(/[\x00-\x1f\x7f]/gu, ' ').slice(0, 100);
};
const linuxFlag = value => value === true || value === 1 || value === '1';
const present = path => access(path).then(() => true, () => false);
const healthText = state => state === 'failing' ? 'reports a failure' : 'reports a problem';

export function scanSetting(volume, settings) {
  // Read-only volumes (disk images such as Xcode's simulator runtimes) hold nothing Kempt could set aside.
  if (volume.system || volume.backup || volume.ambiguous || volume.readOnly) return false;
  return settings?.drives?.[volume.key]?.scan ?? (volume.external ? null : true);
}

export function validDriveSettings(value) {
  return !!value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length <= 500 &&
    Object.entries(value).every(([key, row]) => /^[a-f0-9]{12}$/u.test(key) &&
      row && typeof row.scan === 'boolean' && Object.keys(row).length === 1);
}

export function volumeAt(volumes, path, os) {
  let nearest;
  for (const volume of volumes) {
    if (volume.connected !== false && within(volume.mount, path, os) &&
        (!nearest || volume.mount.length > nearest.mount.length)) nearest = volume;
  }
  return nearest;
}

/**
 * The volume that really holds a path. macOS shows the writable Data volume through firmlinked paths such as
 * /Users and /Applications while `/` itself is the sealed, read-only system volume, so a plain prefix match would
 * call every home folder read-only.
 */
export function holdingVolumeAt(volumes, path, os) {
  const volume = volumeAt(volumes, path, os);
  if (os === 'darwin' && volume?.mount === '/' && volume.readOnly && !within('/System', path, os)) {
    const data = volumes.find(row => row.mount === '/System/Volumes/Data' && row.connected !== false);
    if (data) return data;
  }
  return volume;
}

export function diskKey(volume) {
  return 'disk:' + (/^[a-f0-9]{12}$/u.test(volume.key ?? '') ? volume.key : short(volume.mount ?? volume.label));
}

export function diskAlertLevel(volume) {
  const { free, total, ttfHours } = volume;
  if (volume.connected === false || volume.readOnly || !Number.isFinite(free) || !(total > 0)) return null;
  const forecast = Number.isFinite(ttfHours) && ttfHours < 72;
  if (free < total * 0.02 || forecast && ttfHours < 24) return 'alarm';
  return forecast || total >= 200 * 2 ** 30 && free < 20 * 2 ** 30 ? 'warn' : null;
}

export function decodeJson(result) {
  if (result?.code !== 0 || !result.stdout?.trim()) return null;
  try { return JSON.parse(result.stdout.replace(/^\uFEFF/u, '')); } catch { return null; }
}

const rowsOf = result => {
  const value = decodeJson(result);
  return value == null ? [] : Array.isArray(value) ? value : [value];
};

export async function platformQuery(ctx, command, args, timeout = 250) {
  try { return await ctx.run(command, args, { timeout, maxBuffer: 1 << 20 }); } catch { return null; }
}

async function plistQuery(ctx, args, timeout) {
  const result = await platformQuery(ctx, 'diskutil', args, timeout);
  return result?.code === 0 && result.stdout ? parsePlist(Buffer.from(result.stdout)) : null;
}

function readMacMounts(text = '') {
  const mounts = [];
  for (const line of text.split('\n')) {
    const row = /^(.+?) on (.+) \(([^,()]+)(?:, (.*))?\)$/u.exec(line);
    if (!row) continue;
    const [, device, raw, type, rawFlags = ''] = row;
    const mount = decodeMount(raw);
    const flags = rawFlags.split(', ');
    const system = mount === '/' || mount === dataMount;
    const local = /^\/dev\/disk\d+(?:s\d+){0,3}$/u.test(device) && macTypes.has(type) &&
      (system || !mount.startsWith('/System/Volumes/')) && !flags.includes('automounted');
    const backup = /(?:^|\/)\.?timemachine(?:\/|$)/iu.test(mount);
    mounts.push({ mount, device, type, local, system, backup, readOnly: flags.includes('read-only'),
      privateModes: !flags.includes('noowners') });
  }
  return mounts;
}

function readLinuxMounts(text, home) {
  const mounts = [];
  for (const line of (text ?? '').split('\n')) {
    const [left, right] = line.split(' - ');
    if (!right) continue;
    const [, , number, root, escaped, options] = left.split(' ');
    const [type, source, superOptions] = right.split(' ');
    if (!root || !escaped || !options || !source) continue;
    const mount = decodeMount(escaped);
    const system = mount === '/' || /^\/(?:boot|efi|usr|var|etc|opt)(?:\/|$)/u.test(mount) ||
      /^\/run(?:\/|$)/u.test(mount) && !mount.startsWith('/run/media/');
    const homeOverlay = type === 'overlay' && home &&
      (mount === '/' || home === mount || home.startsWith(mount + '/'));
    const local = linuxTypes.has(type) || type === 'fuseblk' && source.startsWith('/dev/') || !!homeOverlay;
    mounts.push({ mount, device: decodeMount(source), number, type, system, local, root: decodeMount(root),
      readOnly: [options, superOptions].some(value => value?.split(',').includes('ro')) });
  }
  return mounts;
}

const fileId = row => row.VolumeId || row.VolumeSerialNumber;
const connectedHealth = states => states.includes('failing') ? 'failing' :
  states.includes('degraded') ? 'degraded' : states.length && states.every(state => state === 'healthy') ? 'healthy' : 'unknown';

function windowsHealth(text, op = []) {
  const status = String(text ?? '').trim();
  const states = (Array.isArray(op) ? op : [op]).map(value => String(value).replace(/[\s-]+/gu, ''));
  if (/^(2|unhealthy|failed|failing)$/iu.test(status) ||
      states.some(value => /^(5|7|failed|predictivefailure|nonrecoverableerror)$/iu.test(value))) return 'failing';
  if (/^(1|warning|degraded)$/iu.test(status) ||
      states.some(value => /^(3|4|6|12|13|16|degraded|stressed|error|lostcommunication|noredundancy|abnormallatency|ioerror|transienterror)$/iu.test(value))) return 'degraded';
  return /^(0|healthy)$/iu.test(status) ? 'healthy' : 'unknown';
}

async function windowsVolumes(ctx, health) {
  const result = await platformQuery(ctx, 'powershell', ['volumes'], 8000);
  const rows = rowsOf(result).filter(row => row && (row.DriveType == null || [2, 3].includes(Number(row.DriveType))));
  const physical = health ? rowsOf(await platformQuery(ctx, 'powershell', ['physical_disks'], 5000)) : [];
  const systemDrive = win32.parse(ctx.platform.systemRoot ?? 'C:\\Windows').root.toUpperCase();
  const mounts = rows.flatMap(row => {
    const matches = row.DiskId && physical.filter(disk => disk.UniqueId === row.DiskId);
    const disk = matches?.length === 1 ? matches[0] : null;
    const physicalHealth = windowsHealth(disk?.HealthStatus, disk?.OperationalStatus);
    const diskHealth = windowsHealth(row.HealthStatus);
    const state = connectedHealth([physicalHealth, diskHealth].filter(value => value !== 'unknown'));
    const paths = [row.DeviceID, ...[row.Mounts].flat()].filter(value => typeof value === 'string').flatMap(value => {
      if (/^[A-Z]:\\?$/iu.test(value)) return [value.slice(0, 2).toUpperCase() + '\\'];
      if (/^[A-Z]:\\[^<>:"|?*\x00-\x1f]+$/iu.test(value) && win32.normalize(value) === value) return [value.replace(/\\$/u, '')];
      return [];
    });
    const unique = [...new Set(paths)];
    const primary = unique[0];
    return unique.map(mount => ({
      mount, local: true, fallback: row, label: row.VolumeName, uuid: fileId(row), primary,
      device: row.DiskId ? row.DiskId + ':' + (row.PartitionNumber ?? row.VolumeSerialNumber ?? primary) : primary,
      external: Number(row.DriveType) === 2 || windowsPortable(disk?.BusType ?? row.BusType),
      system: mount === systemDrive || row.BootVolume === true || row.SystemVolume === true,
      readOnly: row.IsReadOnly === true,
      drives: [{ key: short('win32:' + (row.DiskId || row.DiskNumber || primary)), model: disk?.FriendlyName ?? row.Model, health: state }],
    }));
  });
  return { complete: result?.code === 0 && (!result.stdout?.trim() || decodeJson(result) !== null), mounts };
}

async function inGroups(items, callback) {
  for (let i = 0; i < items.length; i += 3) await Promise.all(items.slice(i, i + 3).map(callback));
}

async function macVolumes(ctx, health) {
  const result = await platformQuery(ctx, 'mount', [], 1000);
  const mounts = readMacMounts(result?.stdout);
  const local = mounts.filter(row => row.local && !row.backup);
  const deadline = performance.now() + 7500;
  const infos = new Map();
  const infoOf = device => {
    if (!infos.has(device)) infos.set(device, ctx.signal?.aborted || performance.now() >= deadline ? null
      : plistQuery(ctx, ['info', '-plist', device], Math.min(1500, Math.ceil(deadline - performance.now()))));
    return infos.get(device);
  };
  await inGroups(local, async row => {
    const info = await infoOf(row.device);
    row.info = info;
    row.uuid = info?.VolumeUUID;
    row.label = info?.VolumeName;
    row.external = typeof info?.Internal === 'boolean' ? !info.Internal || info.Removable === true || info.RemovableMedia === true
      : !row.system;
    row.readOnly ||= info?.ReadOnlyVolume === true || info?.ReadOnlyMedia === true;
    row.privateModes &&= info?.GlobalPermissionsEnabled !== false;
    row.backup ||= [info?.APFSVolumeRoles, info?.APFSVolumeRole, info?.VolumeRole].flat().includes('Backup');
  });
  const apfs = local.some(row => row.type === 'apfs' && row.info) && !ctx.signal?.aborted && performance.now() < deadline
    ? await plistQuery(ctx, ['apfs', 'list', '-plist'], Math.min(1500, Math.ceil(deadline - performance.now()))) : null;
  await inGroups(local, async row => {
    const container = apfs?.Containers?.find(item => item.ContainerReference === row.info?.APFSContainerReference ||
      item.Volumes?.some(volume => '/dev/' + volume.DeviceIdentifier === row.device));
    const details = container?.Volumes?.find(volume => '/dev/' + volume.DeviceIdentifier === row.device);
    row.backup ||= details?.Roles?.includes('Backup') ?? false;
    if (!health) return;
    const stores = container?.PhysicalStores ?? row.info?.APFSPhysicalStores ?? [];
    const devices = [...new Set((stores.length ? stores.map(store => store.DeviceIdentifier ?? store) :
      [row.info?.ParentWholeDisk ?? row.info?.PartOfWhole ?? row.device]).map(id =>
        typeof id === 'string' ? /^(?:\/dev\/)?(disk\d+)(?:s\d+)*$/u.exec(id)?.[1] : null).filter(Boolean))];
    row.drives = [];
    // A Fusion or multi-store volume can have several physical disks.
    for (const device of devices) {
      const info = await infoOf('/dev/' + device);
      const reported = info?.SMARTStatus ?? info?.['SMART Status'] ?? row.info?.SMARTStatus;
      const state = /^(failing|failed)$/iu.test(reported ?? '') ? 'failing' :
        /^(degraded|warning)$/iu.test(reported ?? '') ? 'degraded' :
          /^(verified|passed)$/iu.test(reported ?? '') ? 'healthy' : 'unknown';
      row.drives.push({ key: short('darwin:' + (info?.DiskUUID ?? info?.MediaUUID ?? device)),
        model: info?.MediaName ?? row.info?.DeviceModel ?? row.info?.MediaName, health: state });
    }
  });
  return { mounts, complete: result?.code === 0 && !!mounts.length };
}

async function linuxVolumes(ctx, health) {
  const text = await ctx.readText('/proc/self/mountinfo', 1 << 20);
  const mounts = readLinuxMounts(text, ctx.platform.home);
  const blocks = decodeJson(await platformQuery(ctx, 'lsblk', [], 1500))?.blockdevices ?? [];
  const byName = new Map(blocks.map(row => [row.name, row]));
  const byNumber = new Map(blocks.map(row => [row['maj:min'], row]));
  const disks = new Map();
  const deadline = performance.now() + 6000;
  const readDisk = async block => {
    const state = /^[a-zA-Z0-9_-]+$/u.test(block.name)
      ? (await ctx.readText('/sys/block/' + block.name + '/device/state', 256))?.trim() : null;
    let health = /^(offline|transport-offline|blocked)$/iu.test(state ?? '') ? 'degraded' : 'unknown';
    if (!ctx.signal?.aborted && performance.now() < deadline && /^\/dev\/(?:[sh]d[a-z]+|nvme\d+n\d+)$/u.test(block.path ?? '')) {
      const result = await platformQuery(ctx, 'smartctl', ['-H', block.path], Math.min(1200, Math.ceil(deadline - performance.now())));
      const output = result?.stdout ?? '';
      if (/SMART.*(?:FAILED|FAILING|BAD)/iu.test(output) || result?.code > 0 && (result.code & 8)) health = 'failing';
      else if (result?.code === 0 && health === 'unknown' && /SMART.*(?:PASSED|OK)/iu.test(output)) health = 'healthy';
    }
    return { key: short('linux:' + block.path + ':' + (block.model ?? '')), model: block.model, health };
  };
  await inGroups(mounts.filter(row => row.local), async row => {
    const block = byNumber.get(row.number) ?? byName.get(posix.basename(row.device));
    let physical = block;
    for (let depth = 0; physical?.pkname && depth < 16; depth++) physical = byName.get(physical.pkname) ?? physical;
    row.uuid = block?.uuid;
    row.label = block?.label;
    row.external = !!(linuxFlag(physical?.rm) || linuxFlag(physical?.hotplug) || portable.test(physical?.tran ?? '') ||
      /^\/(?:media|run\/media)(?:\/|$)/u.test(row.mount));
    row.readOnly ||= linuxFlag(block?.ro);
    if (health && physical?.type === 'disk') {
      if (!disks.has(physical.name)) disks.set(physical.name, readDisk(physical));
      row.drives = [await disks.get(physical.name)];
    }
  });
  return { mounts, complete: text != null && !!mounts.length };
}

export async function readVolumes(ctx, { health = false, capacity = true } = {}) {
  const os = ctx.platform.os;
  const path = os === 'win32' ? win32 : posix;
  const { mounts, complete } = await (os === 'linux' ? linuxVolumes(ctx, health) :
    os === 'darwin' ? macVolumes(ctx, health) : windowsVolumes(ctx, health));
  const fs = ctx.fs ?? { statfs, present, lstat };
  const volumes = [];
  const mountRows = [];
  let missed = 0;
  const candidates = mounts.filter(row => row.local &&
    (os !== 'linux' || !/^\/(?:boot|efi)(?:\/|$)/u.test(row.mount)));
  await inGroups(candidates, async row => {
    if (ctx.signal?.aborted) return;
    const { mount, device, fallback } = row;
    const label = labelOf(row.label, path.basename(mount) || mount);
    const identity = row.uuid ? 'uuid:' + String(row.uuid).toLowerCase()
      : 'device:' + (row.type === 'overlay' ? row.number : device) + ':' + (row.label ?? '');
    const key = short(os + ':' + identity);
    let backup = !!row.backup || /^(?:(?:time machine|timemachine)(?: backups?)?|backup|backups)$/iu.test(label);
    if (!backup && !row.system && fs.present) {
      for (const marker of backupMarkers) {
        if (await fs.present(path.join(mount, marker))) { backup = true; break; }
      }
    }
    const volume = { key, label, mount, external: !!row.external, connected: true,
      system: !!row.system, backup, readOnly: !!row.readOnly, privateModes: row.privateModes !== false,
      health: connectedHealth((row.drives ?? []).map(drive => drive.health)), drives: row.drives ?? [] };
    volume.scan = scanSetting(volume, ctx.settings);
    row.volume = volume;
    if (!capacity) return;
    let total, free;
    try {
      const info = await fs.statfs(mount);
      total = Number(info.blocks) * Number(info.bsize);
      free = Number(info.bavail) * Number(info.bsize);
    } catch {
      total = Number(fallback?.Size);
      free = Number(fallback?.FreeSpace);
    }
    if (!Number.isSafeInteger(total) || total <= 0 || !Number.isSafeInteger(free)) { missed++; return; }
    free = Math.min(total, Math.max(0, free));
    Object.assign(volume, { total, free, used: total - free });
  });
  const filesystems = new Map();
  for (const row of candidates) {
    if (!row.volume) continue;
    if (!filesystems.has(row.volume.key)) filesystems.set(row.volume.key, new Set());
    filesystems.get(row.volume.key).add(os === 'linux' && row.type !== 'btrfs' && row.type !== 'zfs' ? row.number : row.device);
  }
  const unique = new Set();
  const macData = candidates.find(row => row.mount === dataMount);
  const macSystem = candidates.find(row => row.mount === '/');
  for (const row of candidates) {
    const volume = row.volume;
    if (!volume) continue;
    if (filesystems.get(volume.key).size > 1) {
      volume.ambiguous = true;
      volume.scan = false;
      volume.key = short(volume.key + ':' + row.device);
    }
    // Keep mount aliases for scope checks. Prefer the actual filesystem root
    // when an additional entry is a bind mount of only part of that filesystem.
    const realRoot = candidates.find(candidate => candidate !== row && candidate.volume?.key === volume.key &&
      candidate.root === '/' && row.root && row.root !== '/');
    if (!realRoot && row.root && row.root !== '/' && !row.system && /^(ext[234]|xfs|f2fs)$/u.test(row.type)) {
      volume.system = true; // An isolated bind mount has no verified filesystem root here.
      volume.scan = false;
    }
    mountRows.push({ ...volume, top: row.primary ?? realRoot?.mount ?? volume.mount });
    const mainPair = macSystem?.type === 'apfs' && macData?.type === 'apfs' &&
      /^\/dev\/(disk\d+)s/u.exec(macSystem.device)?.[1] === /^\/dev\/(disk\d+)s/u.exec(macData.device)?.[1];
    if (row === macData && mainPair && macSystem.volume?.total) continue;
    const measurementId = os === 'linux' && !row.uuid && row.device.startsWith('/dev/') ? row.device : volume.key;
    if (unique.has(measurementId)) continue;
    unique.add(measurementId);
    volumes.push(volume);
  }
  if (fs.lstat) {
    const witnesses = new Map();
    await inGroups(mountRows, async row => {
      if (!witnesses.has(row.top)) witnesses.set(row.top, fs.lstat(row.top, { bigint: true })
        .then(stat => String(stat.dev) + ':' + String(stat.ino), () => null));
      row.witness = await witnesses.get(row.top);
    });
  }
  const available = new Set(candidates);
  return { volumes, mountRows, excluded: mounts.filter(row => !available.has(row)).map(row => row.mount),
    complete: complete && !ctx.signal?.aborted, missed };
}

export function driveHealthReport(volumes, at, os) {
  const physical = new Map();
  for (const volume of volumes) {
    for (const disk of volume.drives) {
      if (!physical.has(disk.key)) physical.set(disk.key, { ...disk, volumes: [] });
      const report = physical.get(disk.key);
      if (disk.health === 'failing' || disk.health === 'degraded' && report.health !== 'failing') report.health = disk.health;
      report.volumes.push(volume);
    }
  }
  return [...physical.values()].filter(disk => ['failing', 'degraded'].includes(disk.health)).map(disk => {
    const displayed = disk.volumes.slice(0, 50);
    const labels = displayed.map(volume => volume.label).join(', ');
    const model = labelOf(disk.model, labels);
    const title = 'Drive “' + model + '” ' + healthText(disk.health);
    return { key: disk.key, title, labels, model,
      paths: displayed.map(volume => volume.mount), pathsTotal: disk.volumes.length,
      capacities: disk.volumes.flatMap(volume => Number.isFinite(volume.total) ? [volume.total] : []).slice(0, 50),
      capacitiesTotal: disk.volumes.filter(volume => Number.isFinite(volume.total)).length,
      mounts: displayed.map(volume => ({ path: volume.mount, capacity: Number.isFinite(volume.total) ? volume.total : null })),
      mountsTotal: disk.volumes.length, at, os, health: disk.health };
  });
}
