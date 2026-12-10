import { lstatSync, realpathSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { privateDir, readJsonOr, writeJson } from '../files.js';
import { canonicalPathMatches, within } from '../path-scope.js';
import { quarantineName, volumeAt } from '../volumes.js';

const INDEX_BYTE_LIMIT = 12 << 20;
const sampleWindow = 2 * 60_000;

export function volumeQuarantine({ dir, platform, run, signal, fault, checkDirectory }) {
  const file = join(dirname(dir), 'quarantine-index.json');
  const saved = readJsonOr(file, [], 128 << 20);
  if (!Array.isArray(saved)) throw fault('The set-aside drive index could not be verified.');
  const index = new Map(saved.map(row => {
    if (!row || typeof row.id !== 'string' || !Array.isArray(row.paths)) throw fault('The set-aside drive index could not be verified.');
    return [row.id, { ...row, connected: false, available: false }];
  }));
  const save = () => writeJson(file, [...index.values()]);
  const unavailable = row => fault('Connect drive “' + row.label + '” to restore or empty this item.');
  const unverified = row => fault('Kempt could not verify the set-aside folder on drive “' + row.label + '”.');
  const readOnly = row => fault('Drive “' + row.label + '” is read-only.');
  const noPrivate = row => fault('Kempt cannot make a private set-aside folder on drive “' + row.label + '”.');

  function verifiedDirectory(path) {
    checkDirectory(path);
    if (!canonicalPathMatches(path, realpathSync(path), platform.os)) throw fault('The set-aside folder passes through a link.');
    return lstatSync(path, { bigint: true });
  }

  function connection(volume) {
    const top = volume.top ?? volume.mount;
    let stat;
    try { stat = verifiedDirectory(top); } catch { throw unavailable(volume); }
    if (volume.witness !== undefined && volume.witness !== String(stat.dev) + ':' + String(stat.ino)) throw unavailable(volume);
    return { top, stat, volume };
  }

  function assertConnection(drive) {
    const now = verifiedDirectory(drive.top);
    if (now.dev !== drive.stat.dev || now.ino !== drive.stat.ino) throw unavailable(drive.volume);
  }

  function guard(drive, paths) {
    const checked = paths.map(path => [path, verifiedDirectory(path)]);
    if (checked.some(([, stat]) => stat.dev !== drive.stat.dev)) throw unavailable(drive.volume);
    return () => {
      try {
        assertConnection(drive);
        for (const [path, before] of checked) {
          const after = verifiedDirectory(path);
          if (after.dev !== before.dev || after.ino !== before.ino) throw unavailable(drive.volume);
        }
      } catch { throw unavailable(drive.volume); }
    };
  }

  function sourceDrive(catalog, checked) {
    const { mountRows, excluded } = catalog;
    const volume = volumeAt(mountRows, checked.path, platform.os);
    if (excluded.some(path => within(path, checked.path, platform.os) && (!volume || path.length > volume.mount.length))) {
      throw fault('This path is on a drive Kempt does not check.');
    }
    if (!volume) return null;
    if (volume.backup) throw fault('Drive “' + volume.label + '” is used for backups.');
    if (volume.ambiguous) throw fault('Kempt could not tell this drive apart from another connected drive.');
    let drive = connection(volume);
    // macOS presents the writable Data volume through paths such as /Users.
    if ((volume.readOnly || drive.stat.dev !== checked.stat.dev) && platform.os === 'darwin' && volume.mount === '/') {
      const data = mountRows.find(row => row.mount === '/System/Volumes/Data');
      if (data && !data.readOnly) {
        const alias = join(data.mount, relative(volume.mount, checked.target));
        try {
          const stat = lstatSync(alias, { bigint: true });
          if (stat.dev === checked.stat.dev && stat.ino === checked.stat.ino) drive = connection(data);
        } catch { /* the original path is on the read-only system volume */ }
      }
    }
    if (drive.volume.readOnly) throw readOnly(drive.volume);
    if (drive.stat.dev !== checked.stat.dev) throw fault('Kempt could not verify the drive for this path.');
    return drive;
  }

  async function rootOf(drive, create) {
    const root = join(drive.top, quarantineName);
    assertConnection(drive);
    if (drive.volume.privateModes === false) throw noPrivate(drive.volume);
    if (platform.os === 'win32') {
      // Node's filesystem API cannot set Hidden or a Windows ACL. A missing root is created by one fixed PowerShell step
      // (new folder only, private ACL, Hidden); every root is verified read-only before use.
      const privateRoot = async () => (await run('windows_private_drive_root', [root], { timeout: 3500, signal }).catch(() => null))?.stdout?.trim() === 'private';
      if (!await privateRoot()) {
        let exists = true;
        try { lstatSync(root); } catch (error) { if (error.code === 'ENOENT') exists = false; else throw noPrivate(drive.volume); }
        if (exists || !create) throw noPrivate(drive.volume);
        const made = await run('windows_make_private_drive_root', [root], { timeout: 8000, signal }).catch(() => null);
        if (made?.code !== 0 || made.stdout.trim() !== 'created' || !await privateRoot()) throw noPrivate(drive.volume);
      }
    } else if (create) {
      try { privateDir(root); }
      catch (error) {
        if (error.code === 'EROFS') throw readOnly(drive.volume);
        if (['EACCES', 'EPERM', 'EEXIST'].includes(error.code)) throw noPrivate(drive.volume);
        throw error;
      }
    }
    assertConnection(drive);
    const stat = verifiedDirectory(root);
    if (stat.dev !== drive.stat.dev || platform.os !== 'win32' &&
        ((stat.mode & 0o077n) !== 0n || stat.uid !== BigInt(process.getuid?.() ?? -1))) throw noPrivate(drive.volume);
    return root;
  }

  function observe(row, at, connected, available = connected) {
    if (row.available && available && at >= row.checkedAt && at - row.checkedAt <= sampleWindow) {
      row.activeMs += at - row.checkedAt;
    }
    row.checkedAt = Math.max(at, row.checkedAt);
    row.connected = connected;
    row.available = available;
  }

  function reserve(groups) {
    if (!groups.length) return;
    const projected = groups.reduce((bytes, group) => bytes + 4096 + Buffer.byteLength(JSON.stringify(group.entries.map(entry => entry.path))), 0);
    if (Buffer.byteLength(JSON.stringify([...index.values()])) + projected > INDEX_BYTE_LIMIT) {
      throw fault('The drive restore index is full. Restore or empty existing items first.', 'rate_limited');
    }
  }

  function begin(record, drive) {
    const { id, at, title, findingId, kind, entries } = record.meta;
    const { key, label } = drive.volume;
    index.set(id, { id, key, label, mount: drive.top, at, title, findingId, kind,
      paths: entries.map(entry => entry.path), bytes: entries.reduce((sum, entry) => sum + entry.bytes, 0),
      activeMs: 0, checkedAt: at, connected: true, available: true });
    save();
  }

  async function open(row, catalog, at, load, { write = false } = {}) {
    const volume = catalog.mountRows.find(volume => volume.key === row.key && volume.top === volume.mount) ??
      catalog.mountRows.find(volume => volume.key === row.key);
    if (!volume) {
      observe(row, at, false);
      throw unavailable(row);
    }
    row.label = volume.label;
    row.mount = volume.top ?? volume.mount;
    let drive;
    try { drive = connection(volume); } catch {
      observe(row, at, false);
      throw unavailable(row);
    }
    let record;
    try {
      const root = await rootOf(drive, false);
      assertConnection(drive);
      record = load(row.id, root, row.key);
      record.drive = drive;
      record.catalog = catalog;
      record.checkDrive = guard(drive, [root, record.folder, record.payload]);
      record.checkDrive();
    } catch {
      observe(row, at, true, false);
      throw unverified(row);
    }
    observe(row, at, true);
    if (write && volume.readOnly) throw readOnly(volume);
    return record;
  }

  function publish(record, slots) {
    const row = index.get(record.meta.id);
    if (!row) return;
    if (!slots.length) index.delete(row.id);
    else {
      row.paths = slots.map(slot => destination(record, slot.entry));
      row.bytes = slots.reduce((sum, slot) => sum + slot.entry.bytes, 0);
    }
    save();
  }

  function destination(record, entry) {
    if (!record.drive) return entry.path;
    const path = resolve(record.drive.top, entry.relativePath);
    if (!entry.relativePath || !within(record.drive.top, path, platform.os) || !relative(record.drive.top, path) ||
        relative(record.drive.top, path) !== entry.relativePath) throw fault('The original path could not be verified.');
    return path;
  }

  return { index, save, reserve, sourceDrive, rootOf, assertConnection, guard, begin, open, publish, destination };
}
