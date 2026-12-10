// The journal is written before the first move. Payload slots are authoritative
// after interruption: anything still in a numbered slot remains restorable.
import { randomUUID } from 'node:crypto';
import { lstatSync, opendirSync, renameSync } from 'node:fs';
import { lstat, mkdir, realpath, rm, statfs } from 'node:fs/promises';
import { dirname, isAbsolute, join, parse, relative, resolve, sep } from 'node:path';
import { homedir } from 'node:os';
import { createDataDir, privateDir, readJson, writeJson } from '../files.js';
import { platformInfo, run as runCommand } from '../platform.js';
import { canonicalPathMatches, overlaps, systemPath, within } from '../path-scope.js';
import { privatePathName } from '../workspace-paths.js';
import { du } from '../walk.js';
import { quarantineName, volumeAt } from '../volumes.js';
import { volumeQuarantine } from './volume-quarantine.js';

export const QUARANTINE_LIMIT = 1000;
const QUEUE_LIMIT = 20;
const day = 24 * 3600_000;
export const quietPeriod = 10 * 60_000;
export const setAsideLimits = { maxMs: 60_000, maxEntries: 3_000_000 };
const remaining = deadline => Math.max(0, deadline - performance.now());

function quietError(newest) {
  const minutes = Math.max(0, Math.floor((Date.now() - newest) / 60_000));
  const when = new Date(newest).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
  const age = minutes === 0 ? 'less than a minute ago' : minutes + (minutes === 1 ? ' minute ago' : ' minutes ago');
  return Object.assign(fault('Files changed recently, ' + age + ' (' + when + ').'), { newest });
}
const idPattern = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/u;
const missing = error => error.code === 'ENOENT';
const fault = (message, code = 'conflict') => Object.assign(new Error(message), { code });
const statIfPresent = async path => {
  try { return await lstat(path, { bigint: true }); } catch (error) { if (!missing(error)) throw error; }
};
function statIfPresentSync(path) {
  try { return lstatSync(path); } catch (error) { if (!missing(error)) throw error; }
}


async function canonicalWithMissing(path) {
  const parent = dirname(path);
  try { return await realpath(path); } catch (error) {
    if (!missing(error) || path === parent) throw error;
    return join(await canonicalWithMissing(parent), relative(parent, path));
  }
}

function checkDirectory(path) {
  const stat = lstatSync(path);
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw fault('The set-aside folder could not be verified.');
}

function validJournal(meta, id, key) {
  return meta?.version === (key ? 2 : 1) && meta.volumeKey === key && meta.id === id && Number.isFinite(meta.at) && typeof meta.title === 'string' &&
    typeof meta.kind === 'string' && typeof meta.findingId === 'string' && Array.isArray(meta.entries) &&
    meta.entries.length <= 50 && meta.entries.every(entry => typeof entry?.path === 'string' && isAbsolute(entry.path) &&
      (!key || typeof entry.relativePath === 'string') &&
      Number.isSafeInteger(entry.bytes) && entry.bytes >= 0);
}

function slotsAt(payload, entries) {
  return entries.flatMap((entry, index) => {
    const path = join(payload, String(index));
    const stat = statIfPresentSync(path);
    if (!stat) return [];
    if (!stat.isDirectory() && !stat.isFile()) throw fault('A set-aside item could not be verified.');
    return [{ entry, index, path }];
  });
}

export function createQuarantine({ dir, log = () => {}, neverTouch = () => [], roots = () => [],
  days = () => 14, platform = platformInfo(process.env, process.platform, homedir()), run = runCommand, signal,
  readDrives = async () => ({ mountRows: [], excluded: [], complete: false }), now = Date.now }) {
  dir = resolve(dir);
  const items = new Map();
  const volumeStore = volumeQuarantine({ dir, platform, run, signal, fault, checkDirectory });
  let queue = Promise.resolve(), queued = 0;
  const maintenance = new Map();
  const serial = (job, key) => {
    if (key && maintenance.has(key)) return maintenance.get(key);
    if (queued >= QUEUE_LIMIT) return Promise.reject(fault('The set-aside queue is full. Try again shortly.', 'rate_limited'));
    queued++;
    const result = queue.then(job).finally(() => {
      queued--;
      if (key) maintenance.delete(key);
    });
    queue = result.catch(() => {});
    if (key) maintenance.set(key, result);
    return result;
  };

  function* journals() {
    if (!statIfPresentSync(dir)) return;
    const directory = opendirSync(dir);
    try {
      for (let entry; (entry = directory.readSync());) if (idPattern.test(entry.name)) yield entry.name;
    } finally { directory.closeSync(); }
  }
  function full(count = 0) {
    let reserved = volumeStore.index.size + count;
    if (reserved > QUARANTINE_LIMIT) return true;
    for (const id of journals()) if (++reserved > QUARANTINE_LIMIT) return true;
    return false;
  }
  function reserve(count) {
    if (full(count)) {
      throw fault('The set-aside catalog is full. Restore or empty existing items before setting aside more.', 'rate_limited');
    }
  }

  function load(id, root = dir, key) {
    if (!idPattern.test(id)) throw fault('No such set-aside item.', 'not_found');
    checkDirectory(root);
    const folder = join(root, id);
    const payload = join(folder, 'payload');
    checkDirectory(folder);
    checkDirectory(payload);
    const metaPath = join(folder, 'meta.json');
    const meta = readJson(metaPath);
    if (!validJournal(meta, id, key)) throw fault('The set-aside record could not be verified.');
    return { folder, payload, metaPath, meta };
  }

  function publish(record) {
    const { meta, payload } = record;
    record.checkDrive?.();
    const slots = slotsAt(payload, meta.entries);
    if (record.drive) volumeStore.publish(record, slots);
    else if (!slots.length) items.delete(meta.id);
    else items.set(meta.id, { id: meta.id, at: meta.at, title: meta.title, findingId: meta.findingId, kind: meta.kind,
      volumeLabel: meta.volumeLabel, connected: true, paths: slots.map(s => s.entry.path), bytes: slots.reduce((sum, s) => sum + s.entry.bytes, 0) });
    return slots;
  }

  function update(record) {
    record.checkDrive?.();
    writeJson(record.metaPath, record.meta);
    return publish(record);
  }

  function recover() {
    if (!statIfPresentSync(dir)) return;
    checkDirectory(dir);
    for (const id of journals()) {
      try {
        const record = load(id);
        const present = new Set(publish(record).map(slot => slot.index));
        let changed = false;
        for (const [index, entry] of record.meta.entries.entries()) {
          if (present.has(index) && entry.state !== 'done') {
            entry.state = 'done';
            changed = true;
          } else if (!present.has(index) && entry.state !== 'gone') {
            entry.state = 'gone';
            changed = true;
          }
        }
        if (changed) update(record);
      } catch {
        log('A set-aside record could not be read.');
      }
    }
  }

  async function checkedPath(input, { allowMissing = false, recovering = false, catalog, volumeRoot } = {}) {
    if (typeof input !== 'string' || !isAbsolute(input) || input.includes('\0') ||
      (platform.os === 'win32' && input.slice(2).includes(':'))) throw fault('Choose a full local path.');
    const path = resolve(input);
    const canonicalDir = await canonicalWithMissing(dirname(dir));
    const selected = catalog?.mountRows.filter(drive => drive.scan === true).map(drive => drive.mount) ?? [];
    const inScope = [platform.home, ...roots(), ...selected, volumeRoot].filter(base =>
      within(base, path, platform.os) && relative(resolve(base), path));
    // A previous owner setting may have changed since the item was put aside.
    // Restore still checks the saved path, its parents and protected locations.
    const scope = volumeRoot ?? inScope.sort((a, b) => b.length - a.length)[0] ?? (recovering ? parse(path).root : null);
    if (!scope) throw fault('This path is outside your home and selected folders.');
    const base = allowMissing ? await canonicalWithMissing(resolve(scope)) : await realpath(scope);
    if (!canonicalPathMatches(scope, base, platform.os)) throw fault('This path passes through a link.');
    const parts = relative(resolve(scope), path).split(sep);
    const target = join(base, ...parts);
    const drive = catalog && volumeAt(catalog.mountRows, path, platform.os);
    const localRoot = volumeRoot ?? (drive && !drive.system ? drive.mount : undefined);
    if (path.split(sep).some(part => part.toLowerCase() === quarantineName) ||
      systemPath(path, platform, localRoot) || systemPath(target, platform, localRoot) ||
      overlaps(dirname(dir), path, platform.os) || overlaps(canonicalDir, target, platform.os)) {
      throw fault('This path is protected.');
    }
    for (const item of neverTouch()) {
      if (typeof item !== 'string' || !isAbsolute(item)) continue;
      if (overlaps(item, path, platform.os) || overlaps(await canonicalWithMissing(resolve(item)), target, platform.os)) {
        throw fault('This path is on your never-touch list.');
      }
    }
    let current = base, stat, nearest = await statIfPresent(base);
    for (const [index, part] of parts.entries()) {
      current = join(current, part);
      stat = await statIfPresent(current);
      if (!stat && allowMissing) break;
      if (!stat || stat.isSymbolicLink() || (!stat.isDirectory() && (index < parts.length - 1 || !stat.isFile()))) {
        throw fault('This path is missing or passes through a link.');
      }
      nearest = stat;
    }
    return { path, target, stat, nearest };
  }

  async function checkInUse(target, directory, allowance = directory ? 30_000 : 8000) {
    if (platform.os === 'win32') {
      // Windows allows renaming a file if existing handles share delete access.
      // A read-only exclusive open can still detect those handles.
      let result;
      try {
        result = await run('windows_open_files', [target], { timeout: Math.min(allowance, 30_000), signal, maxBuffer: 8 << 10 });
      } catch { throw fault('Could not check whether this item is in use.'); }
      if (result.code === 0 && !result.stderr.trim() && !result.error) {
        const status = result.stdout.trim();
        if (status === 'busy') throw fault('This item is in use.');
        if (status === 'clear') return;
      }
      throw fault('Could not check whether this item is in use.');
    }
    let result;
    try {
      const flags = ['-nP', '-Fpc', directory ? '+D' : '--', target];
      result = await run('lsof', flags, { timeout: Math.min(allowance, directory ? 30_000 : 2500), signal, maxBuffer: 128 << 10 });
    } catch { throw fault('Could not check whether this item is in use.'); }
    // macOS lsof can return 1 for a directory walk even when it prints matches.
    if (/^p\d+$/mu.test(result.stdout)) throw fault('This item is in use.');
    if (result.code !== 1 || result.stdout.trim() || result.stderr.trim() || result.error) {
      throw fault('Could not check whether this item is in use.');
    }
  }

  const sameEntry = (a, b) => a && b && a.dev === b.dev && a.ino === b.ino && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;

  async function inspect(path, deadline, expected, catalog, registered = false) {
    if (signal?.aborted) throw fault('Kempt stopped before the check finished.');
    if (!remaining(deadline)) throw fault('The check reached its time limit.');
    const checked = await checkedPath(path, { catalog });
    const drive = volumeStore.sourceDrive(catalog, checked);
    if (expected && (String(checked.stat.dev) !== expected.dev || String(checked.stat.ino) !== expected.ino)) {
      throw fault('A different item now exists at this path.');
    }
    const size = await du(checked.target, { ...setAsideLimits, maxMs: remaining(deadline), strict: true, signal, excluded: registered ? privatePathName : undefined });
    if (size.missing) throw fault('The item disappeared while Kempt was checking it.');
    if (size.truncated) {
      const reason = { time: 'The size check reached its time limit.', entries: 'The size check reached its file count limit.',
        depth: 'The folders are nested too deeply to check.', stopped: 'Kempt stopped before the check finished.' };
      throw fault(reason[size.reason] ?? 'Some files could not be checked safely.');
    }
    // Even scratch space moves with the cache. Treat recent writes anywhere in the item as activity.
    if (size.newest > Date.now() - quietPeriod) throw quietError(size.newest);
    return { ...checked, drive, bytes: size.bytes, newest: size.newest };
  }

  function noClobberRename(from, to) {
    // Node's portable rename can replace a destination. Keep the final check
    // and rename together, without yielding between them.
    if (statIfPresentSync(to)) throw fault('Something already exists at the original path.');
    try { renameSync(from, to); } catch (error) {
      if (error.code === 'EXDEV') throw fault('The original path is on a different drive.');
      if (['EACCES', 'EPERM', 'EBUSY'].includes(error.code)) throw fault('This item is in use or cannot be moved.');
      throw error;
    }
  }

  async function restoreSlot(record, slot, destination) {
    record.checkDrive?.();
    if (platform.os === 'win32') await checkInUse(slot.path);
    record.checkDrive?.();
    const { target } = destination;
    if (record.drive && (destination.nearest?.dev !== record.drive.stat.dev || record.catalog.mountRows.some(row =>
      within(record.drive.top, row.mount, platform.os) && row.mount !== record.drive.top && within(row.mount, target, platform.os)) ||
      record.catalog.excluded.some(mount => within(record.drive.top, mount, platform.os) && within(mount, target, platform.os)))) {
      throw fault('The original path is on a different drive.');
    }
    await mkdir(dirname(target), { recursive: true, mode: 0o700 });
    const checked = await checkedPath(volumeStore.destination(record, slot.entry),
      { allowMissing: true, recovering: true, volumeRoot: record.drive?.top });
    if (checked.target !== target || checked.stat ||
        record.drive && checked.nearest?.dev !== record.drive.stat.dev) throw fault('The original path changed during restore.');
    record.checkDrive?.();
    noClobberRename(slot.path, checked.target);
    slot.entry.state = 'gone';
  }

  async function put({ finding, paths, expected, validate }, checking) {
    if (!Array.isArray(paths) || !paths.length || paths.length > 50 || !finding || !Number.isSafeInteger(finding.bytes) || finding.bytes < 0) {
      throw fault('This finding has no current size and path information.');
    }
    reserve(1);
    const catalog = await readDrives();
    createDataDir(dir);
    const device = (await lstat(dir, { bigint: true })).dev;
    const planned = [];
    const deadline = performance.now() + setAsideLimits.maxMs;
    for (const path of paths) {
      checking(path);
      const checked = await inspect(path, deadline, expected?.find(item => item.path === path), catalog, Boolean(validate));
      if (planned.some(other => overlaps(other.target, checked.target, platform.os))) throw fault('Some of these paths overlap.');
      planned.push(checked);
    }
    const groups = new Map();
    const availableRoots = new Map();
    for (const item of planned) {
      checking(item.path);
      let drive = item.drive;
      let root = dir;
      if (drive && within(drive.top, item.target, platform.os)) {
        const key = drive.volume.key;
        if (!availableRoots.has(key)) {
          try { availableRoots.set(key, await volumeStore.rootOf(drive, true)); }
          catch (error) {
            if (item.stat.dev !== device || !drive.volume.system || /read-only/u.test(error.message)) throw error;
            availableRoots.set(key, dir);
          }
        }
        root = availableRoots.get(key);
      }
      if (root === dir) {
        if (item.stat.dev !== device || drive && !drive.volume.system) throw fault('Kempt could not make a private folder on this drive.');
        drive = null;
      }
      const group = groups.get(root) ?? { drive, root, entries: [] };
      group.entries.push(item);
      groups.set(root, group);
    }

    // Operations are serialized, so these slots stay reserved through journal creation and rollback.
    reserve(groups.size);
    volumeStore.reserve([...groups.values()].filter(group => group.drive));
    const records = [];
    const at = now();
    try {
      // Write every affected drive's journal and index entry before the first move.
      for (const { drive, root, entries } of groups.values()) {
        const id = randomUUID();
        if (drive) volumeStore.assertConnection(drive);
        const folder = privateDir(join(root, id));
        checkDirectory(folder);
        const payload = privateDir(join(folder, 'payload'));
        checkDirectory(payload);
        const record = { folder, payload, drive, catalog, metaPath: join(folder, 'meta.json'), meta: {
          version: drive ? 2 : 1, volumeKey: drive?.volume.key, volumeLabel: drive?.volume.label ?? entries[0].drive?.volume.label,
          id, at, findingId: String(finding.id ?? ''), title: String(finding.title ?? ''), kind: String(finding.kind ?? ''),
          entries: entries.map(({ path, target, bytes }) => ({
            path, bytes, relativePath: drive ? relative(drive.top, target) : undefined, state: 'pending',
          })),
        } };
        if (drive) record.checkDrive = volumeStore.guard(drive, [root, folder, payload]);
        records.push(record);
        record.checkDrive?.();
        writeJson(record.metaPath, record.meta);
        if (drive) volumeStore.begin(record, drive);
      }
      for (const record of records) {
        for (const [index, entry] of record.meta.entries.entries()) {
          const item = planned.find(candidate => candidate.path === entry.path);
          checking(item.path);
          record.checkDrive?.();
          const current = await inspect(item.path, deadline, undefined, catalog, Boolean(validate));
          if (!sameEntry(item.stat, current.stat) || item.bytes !== current.bytes || item.newest !== current.newest || current.target !== item.target) {
            throw fault('This item changed while it was checked.');
          }
          if (!remaining(deadline)) throw fault('The check reached its time limit.');
          await checkInUse(item.target, item.stat.isDirectory(), remaining(deadline));
          const final = await checkedPath(item.path, { catalog });
          if (final.target !== item.target || !sameEntry(item.stat, final.stat)) throw fault('This item changed while it was checked.');
          record.checkDrive?.();
          validate?.();
          const target = join(record.payload, String(index));
          if (statIfPresentSync(target)) throw fault('The set-aside folder changed during the move.');
          try { renameSync(item.target, target); }
          catch (error) {
            if (['EXDEV', 'EROFS'].includes(error.code)) throw fault('The drive changed or became read-only during the move.');
            if (['EBUSY', 'EACCES', 'EPERM'].includes(error.code)) throw fault('This item is in use or cannot be moved.');
            throw error;
          }
          entry.state = 'done';
          update(record);
        }
      }
    } catch (error) {
      let left = false;
      for (const record of records.reverse()) {
        try {
          record.checkDrive?.();
          for (const slot of slotsAt(record.payload, record.meta.entries).reverse()) {
            try {
              const target = volumeStore.destination(record, slot.entry);
              const checked = await checkedPath(target, { allowMissing: true, recovering: true, volumeRoot: record.drive?.top });
              if (!checked.stat) await restoreSlot(record, slot, checked);
            } catch { /* leave recoverable payload when rollback cannot complete */ }
          }
          if (publish(record).length) left = true;
          else { record.checkDrive?.(); await rm(record.folder, { recursive: true, force: true }); }
        } catch { left = true; }
      }
      if (left) {
        log('Some items are still set aside after a move was interrupted.');
        throw fault('Some items could not be moved back. Reconnect their drives to check what is available to restore.');
      }
      throw error;
    }
    const ids = records.map(record => record.meta.id);
    return { id: ids[0], ...(ids.length > 1 ? { ids } : {}), bytes: planned.reduce((sum, item) => sum + item.bytes, 0), sameVolume: true };
  }

  async function itemRecord(id, catalog, at = now()) {
    const row = volumeStore.index.get(id);
    if (row) {
      try { return await volumeStore.open(row, catalog ?? await readDrives(), at, load, { write: true }); }
      finally { volumeStore.save(); }
    }
    if (!items.has(id)) throw fault('No such set-aside item.', 'not_found');
    return load(id);
  }

  async function restore(id) {
    const record = await itemRecord(id);
    const slots = publish(record);
    const destinations = [];
    for (const slot of slots) {
      const destination = await checkedPath(volumeStore.destination(record, slot.entry),
        { allowMissing: true, recovering: true, volumeRoot: record.drive?.top });
      if (destination.stat) throw fault('Something already exists at the original path.');
      destinations.push(destination);
    }
    const restored = [];
    try {
      for (const [index, slot] of slots.entries()) {
        const destination = await checkedPath(destinations[index].path,
          { allowMissing: true, recovering: true, volumeRoot: record.drive?.top });
        if (destination.stat) throw fault('Something already exists at the original path.');
        await restoreSlot(record, slot, destination);
        restored.push({ ...slot.entry, path: destination.path });
        update(record);
      }
    } catch (error) {
      try { publish(record); } catch { /* preserve the index until the drive is verified again */ }
      if (!restored.length) throw error;
      log('Some items could not be restored. The remaining items are still set aside.');
    }
    if (!items.has(id) && !volumeStore.index.has(id)) { record.checkDrive?.(); await rm(record.folder, { recursive: true, force: true }); }
    return { id, bytes: restored.reduce((sum, entry) => sum + entry.bytes, 0), paths: restored.map(entry => entry.path) };
  }

  async function empty(id, prepared) {
    const record = prepared ?? await itemRecord(id);
    let freed = 0, removed = 0;
    const device = (await lstat(record.payload, { bigint: true })).dev;
    const freeOnVolume = async () => {
      try {
        const volume = await statfs(record.payload, { bigint: true });
        return volume.bfree * volume.bsize;
      } catch { return null; }
    };
    for (const slot of publish(record)) {
      try {
        record.checkDrive?.();
        const stats = await lstat(slot.path, { bigint: true });
        if (stats.dev !== device) throw fault('This set-aside item is on a different drive.');
        const measured = await du(slot.path, { ...setAsideLimits, strict: true, signal });
        if (measured.truncated || measured.missing) throw fault('This set-aside item could not be checked.');
        await checkInUse(slot.path, stats.isDirectory());
        const before = await freeOnVolume();
        record.checkDrive?.();
        if (!sameEntry(stats, await lstat(slot.path, { bigint: true }))) throw fault('This set-aside item changed during the check.');
        record.checkDrive?.();
        await rm(slot.path, { recursive: true, force: false });
        const after = await freeOnVolume();
        slot.entry.state = 'gone';
        // Shared extents and snapshots can retain blocks even after unlink.
        // Count only an observed increase, capped by this payload's own blocks.
        if (before !== null && after !== null) freed += Math.min(measured.reclaimable, Math.max(0, Number(after - before)));
        removed++;
        update(record);
      } catch {
        log('A set-aside item could not be emptied.');
      }
    }
    if (!publish(record).length) { record.checkDrive?.(); await rm(record.folder, { recursive: true, force: true }); }
    if (!removed) throw fault('This set-aside item could not be emptied.');
    return freed;
  }

  recover();
  if (full()) {
    log('The existing set-aside catalog exceeds capacity. All restore records were kept. New set-asides are blocked.');
  }
  return {
    close: () => queue,
    put: input => serial(async () => {
      let path = Array.isArray(input.paths) ? input.paths[0] : null;
      let expected;
      try { return await put(input, target => { path = target; }); }
      catch (error) {
        if (Number.isFinite(error.newest)) {
          // Keep the identity of every approved object across the retry delay.
          try {
            const catalog = await readDrives();
            expected = await Promise.all(input.paths.map(async target => {
              const { stat } = await checkedPath(target, { catalog });
              return { path: target, dev: String(stat.dev), ino: String(stat.ino) };
            }));
          } catch { /* an unverified path cannot be retried */ }
        }
        const { finding } = input;
        const displayPath = typeof path === 'string' && within(platform.home, path, platform.os)
          ? '~' + sep + relative(platform.home, path) : path;
        const item = (finding?.title || 'Set-aside item') + (displayPath ? ' (' + displayPath + ')' : '');
        const reason = ['conflict', 'rate_limited'].includes(error.code) ? error.message
          : { ENOENT: 'The path is missing.', EACCES: 'Kempt cannot access the path.',
              EPERM: 'Kempt does not have permission to move it.', EROFS: 'The drive is read-only.', ENOSPC: 'There is no room to save the restore record.' }[error.code]
            ?? 'Kempt could not complete the move.';
        throw Object.assign(fault(item + ': ' + reason, error.code === 'rate_limited' ? 'rate_limited' : 'conflict'), { newest: expected ? error.newest : undefined, itemPath: path, expected });
      }
    }),
    checkInUse,
    restore: id => serial(() => restore(id)),
    empty: id => serial(() => empty(id)),
    syncVolumes: (catalog, at = now()) => serial(async () => {
      const state = () => [...volumeStore.index.values()].map(row => [row.id, row.connected, row.available, row.label, row.mount, row.bytes]);
      const before = state();
      for (const row of volumeStore.index.values()) {
        if (row.checkedAt > at) continue;
        try { publish(await volumeStore.open(row, catalog, at, load)); }
        catch { /* keep the index until the journal is available */ }
      }
      if (before.length) volumeStore.save();
      return JSON.stringify(before) !== JSON.stringify(state());
    }, 'sync'),
    expire: (at, keepDays) => serial(async () => {
      if (!Number.isFinite(at) || !Number.isFinite(keepDays) || keepDays < 0) return 0;
      let freed = 0;
      for (const entry of items.values()) {
        if (entry.at + keepDays * day > at) continue;
        try { freed += await empty(entry.id); } catch { /* keep it for a later retry */ }
      }
      if (volumeStore.index.size) {
        const catalog = await readDrives();
        for (const row of volumeStore.index.values()) {
          try {
            const record = await itemRecord(row.id, catalog, at);
            if (row.activeMs >= keepDays * day) freed += await empty(row.id, record);
          } catch { /* an unverified drive never expires */ }
        }
      }
      return freed;
    }, 'expire'),
    list: () => [
      ...[...items.values()].map(item => ({ ...item, paths: [...item.paths], expires: item.at + days() * day })),
      ...[...volumeStore.index.values()].map(row => ({
        id: row.id, at: row.at, title: row.title, findingId: row.findingId, kind: row.kind, paths: [...row.paths], bytes: row.bytes,
        volumeKey: row.key, volumeLabel: row.label, connected: row.connected, available: row.available,
        location: 'on drive “' + row.label + '”' +
          (!row.connected ? ' (not connected)' : row.available ? '' : ' (set-aside folder unavailable)'),
        expires: row.available ? row.checkedAt + Math.max(0, days() * day - row.activeMs) : null,
      })),
    ],
    summary: () => {
      let bytes = 0, oldest = null;
      for (const item of [...items.values(), ...volumeStore.index.values()]) {
        bytes += item.bytes;
        oldest = oldest === null ? item.at : Math.min(oldest, item.at);
      }
      return { count: items.size + volumeStore.index.size, bytes, oldest, capacity: QUARANTINE_LIMIT,
        full: full(1) };
    },
  };
}
