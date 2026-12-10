// The journal is written before the first move. Payload slots are authoritative
// after interruption: anything still in a numbered slot remains restorable.
import { randomUUID } from 'node:crypto';
import { lstatSync, realpathSync, readdirSync, renameSync } from 'node:fs';
import { lstat, mkdir, realpath, rm, statfs } from 'node:fs/promises';
import { dirname, isAbsolute, join, parse, relative, resolve, sep } from 'node:path';
import { homedir } from 'node:os';
import { createDataDir, privateDir, readJson, writeJson } from '../files.js';
import { platformInfo, run as runCommand } from '../platform.js';
import { canonicalPathMatches, overlaps, within } from '../path-scope.js';
import { du } from '../walk.js';

const day = 24 * 3600_000;
const recent = 10 * 60_000;
const idPattern = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/u;
const missing = error => error.code === 'ENOENT';
const fault = (message, code = 'conflict') => Object.assign(new Error(message), { code });
const statIfPresent = async path => {
  try { return await lstat(path, { bigint: true }); } catch (error) { if (!missing(error)) throw error; }
};
function statIfPresentSync(path) {
  try { return lstatSync(path); } catch (error) { if (!missing(error)) throw error; }
}

function systemPath(path, platform) {
  const { os } = platform;
  const root = parse(path).root;
  const protectedTrees = os === 'win32' ? [
    platform.systemRoot, platform.programData, ...(platform.programFiles ?? []),
    join(root, 'Windows'), join(root, 'Program Files'), join(root, 'Program Files (x86)'),
    join(root, 'ProgramData'), join(root, '$Recycle.Bin'), join(root, 'System Volume Information'),
  ] : [
    '/System', '/usr', '/bin', '/sbin', '/etc', '/proc', '/sys', '/dev', '/boot', '/run', '/Library',
    '/var/lib', '/var/cache', '/var/log', '/var/spool', '/private/etc', '/private/var/db', '/private/var/root',
  ];
  return path === root || (os !== 'win32' && ['/Applications', '/Users', '/Volumes', '/home', '/var', '/private', '/tmp'].includes(path.toLowerCase())) ||
    protectedTrees.some(protectedPath => within(protectedPath, path, os));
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

function validJournal(meta, id) {
  return meta?.version === 1 && meta.id === id && Number.isFinite(meta.at) && typeof meta.title === 'string' &&
    typeof meta.kind === 'string' && typeof meta.findingId === 'string' && Array.isArray(meta.entries) &&
    meta.entries.length <= 50 && meta.entries.every(entry => typeof entry?.path === 'string' && isAbsolute(entry.path) &&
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
  days = () => 14, platform = platformInfo(process.env, process.platform, homedir()), run = runCommand }) {
  dir = resolve(dir);
  const items = new Map();
  let queue = Promise.resolve();
  const serial = job => {
    const result = queue.then(job);
    queue = result.catch(() => {});
    return result;
  };

  function load(id) {
    if (!idPattern.test(id)) throw fault('No such set-aside item.', 'not_found');
    checkDirectory(dir);
    const folder = join(dir, id);
    const payload = join(folder, 'payload');
    checkDirectory(folder);
    checkDirectory(payload);
    const metaPath = join(folder, 'meta.json');
    const meta = readJson(metaPath);
    if (!validJournal(meta, id)) throw fault('The set-aside record could not be verified.');
    return { folder, payload, metaPath, meta };
  }

  function publish(record) {
    const { meta, payload } = record;
    const slots = slotsAt(payload, meta.entries);
    if (!slots.length) items.delete(meta.id);
    else items.set(meta.id, { id: meta.id, at: meta.at, title: meta.title, findingId: meta.findingId, kind: meta.kind,
      paths: slots.map(s => s.entry.path), bytes: slots.reduce((sum, s) => sum + s.entry.bytes, 0) });
    return slots;
  }

  function update(record) {
    writeJson(record.metaPath, record.meta);
    return publish(record);
  }

  function recover() {
    if (!statIfPresentSync(dir)) return;
    checkDirectory(dir);
    for (const id of readdirSync(dir)) {
      if (!idPattern.test(id)) continue;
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

  async function checkedPath(input, { allowMissing = false, recovering = false } = {}) {
    if (typeof input !== 'string' || !isAbsolute(input) || input.includes('\0') ||
      (platform.os === 'win32' && input.slice(2).includes(':'))) throw fault('Choose a full local path.');
    const path = resolve(input);
    const canonicalDir = await canonicalWithMissing(dirname(dir));
    const inScope = [platform.home, ...roots()].filter(base => within(base, path, 'linux') && relative(resolve(base), path));
    // A previous owner setting may have changed since the item was put aside.
    // Restore still checks the saved path, its parents and protected locations.
    const scope = inScope.sort((a, b) => b.length - a.length)[0] ?? (recovering ? parse(path).root : null);
    if (!scope) throw fault('This path is outside your home and selected folders.');
    const base = allowMissing ? await canonicalWithMissing(resolve(scope)) : await realpath(scope);
    if (!canonicalPathMatches(scope, base, platform.os)) throw fault('This path passes through a link.');
    const parts = relative(resolve(scope), path).split(sep);
    const target = join(base, ...parts);
    if (systemPath(path, platform) || systemPath(target, platform) ||
      overlaps(dirname(dir), path, platform.os) || overlaps(canonicalDir, target, platform.os)) {
      throw fault('This path is protected.');
    }
    for (const item of neverTouch()) {
      if (typeof item !== 'string' || !isAbsolute(item)) continue;
      if (overlaps(item, path, platform.os) || overlaps(await canonicalWithMissing(resolve(item)), target, platform.os)) {
        throw fault('This path is on your never-touch list.');
      }
    }
    let current = base, stat;
    for (const [index, part] of parts.entries()) {
      current = join(current, part);
      stat = await statIfPresent(current);
      if (!stat && allowMissing) break;
      if (!stat || stat.isSymbolicLink() || (!stat.isDirectory() && (index < parts.length - 1 || !stat.isFile()))) {
        throw fault('This path is missing or passes through a link.');
      }
    }
    return { path, target, stat };
  }

  async function checkInUse(target, directory) {
    if (platform.os === 'win32') {
      // Windows allows renaming a file if existing handles share delete access.
      // A read-only exclusive open can still detect those handles.
      let result;
      try {
        result = await run('windows_open_files', [target], { timeout: 8000, maxBuffer: 8 << 10 });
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
      result = await run('lsof', flags, { timeout: 2500, maxBuffer: 128 << 10 });
    } catch { throw fault('Could not check whether this item is in use.'); }
    // macOS lsof can return 1 for a directory walk even when it prints matches.
    if (/^p\d+$/mu.test(result.stdout)) throw fault('This item is in use.');
    if (result.code !== 1 || result.stdout.trim() || result.stderr.trim() || result.error) {
      throw fault('Could not check whether this item is in use.');
    }
  }

  const similar = (expected, actual) => Math.abs(expected - actual) <= Math.max(4096, expected * 0.10);
  const sameEntry = (a, b) => a && b && a.dev === b.dev && a.ino === b.ino && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;

  async function inspect(path, finding, device) {
    const checked = await checkedPath(path);
    if (device !== checked.stat.dev) throw fault('Setting aside works only on the same drive.');
    const size = await du(checked.target, { maxMs: 6000, maxEntries: 250_000, strict: true });
    if (size.missing || size.truncated) throw fault('Could not check this whole item safely.');
    const evidence = Array.isArray(finding.expert?.entries) ? finding.expert.entries.find(item => item.path === path) : null;
    if (size.newest > Date.now() - recent || (Number.isFinite(evidence?.newest) && size.newest > evidence.newest + 1)) {
      throw fault('This item changed recently. Check it again before setting it aside.');
    }
    if (Number.isFinite(evidence?.bytes) && !similar(evidence.bytes, size.bytes)) throw fault('The size changed. Check this item again.');
    return { ...checked, bytes: size.bytes, newest: size.newest };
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

  async function restoreSlot(slot, target) {
    if (platform.os === 'win32') await checkInUse(slot.path);
    await mkdir(dirname(target), { recursive: true, mode: 0o700 });
    const checked = await checkedPath(slot.entry.path, { allowMissing: true, recovering: true });
    if (checked.target !== target || checked.stat) throw fault('The original path changed during restore.');
    noClobberRename(slot.path, checked.target);
    slot.entry.state = 'gone';
  }

  async function put({ finding, paths }) {
    if (!Array.isArray(paths) || !paths.length || paths.length > 50 || !finding || !Number.isSafeInteger(finding.bytes) || finding.bytes < 0) {
      throw fault('This finding has no current size and path information.');
    }
    createDataDir(dir);
    const device = (await lstat(dir, { bigint: true })).dev;
    const id = randomUUID();
    const planned = [];
    const deadline = Date.now() + 60_000;
    for (const path of paths) {
      if (Date.now() >= deadline) throw fault('These items could not be checked in time.');
      const checked = await inspect(path, finding, device);
      if (planned.some(other => overlaps(other.target, checked.target, platform.os))) throw fault('Some of these paths overlap.');
      planned.push(checked);
    }
    const bytes = planned.reduce((sum, item) => sum + item.bytes, 0);
    if (!similar(finding.bytes, bytes)) throw fault('The size changed. Check this item again.');
    const folder = privateDir(join(dir, id));
    const payload = privateDir(join(folder, 'payload'));
    const record = { folder, payload, metaPath: join(folder, 'meta.json'), meta: {
      version: 1, id, at: Date.now(), findingId: String(finding.id ?? ''), title: String(finding.title ?? ''), kind: String(finding.kind ?? ''),
      entries: planned.map(({ path, bytes: size }) => ({ path, bytes: size, state: 'pending' })),
    } };
    update(record);
    try {
      for (const [index, item] of planned.entries()) {
        if (Date.now() >= deadline) throw fault('These items could not be checked in time.');
        const current = await inspect(item.path, finding, device);
        if (!sameEntry(item.stat, current.stat) || item.bytes !== current.bytes || item.newest !== current.newest || current.target !== item.target) {
          throw fault('This item changed while it was checked.');
        }
        await checkInUse(item.target, item.stat.isDirectory());
        const final = await checkedPath(item.path);
        if (final.target !== item.target || !sameEntry(item.stat, final.stat)) throw fault('This item changed while it was checked.');
        const target = join(payload, String(index));
        try { renameSync(item.target, target); } catch (error) {
          if (error.code === 'EXDEV') throw fault('Setting aside works only on the same drive.');
          if (['EBUSY', 'EACCES', 'EPERM'].includes(error.code)) throw fault(platform.os === 'win32' ? 'This item is in use.' : 'This item is in use or cannot be moved.');
          throw error;
        }
        record.meta.entries[index].state = 'done';
        update(record);
      }
    } catch (error) {
      for (const slot of publish(record).reverse()) {
        try {
          const checked = await checkedPath(slot.entry.path, { allowMissing: true, recovering: true });
          if (!checked.stat) await restoreSlot(slot, checked.target);
        } catch { /* leave recoverable payload when rollback cannot complete */ }
      }
      const left = publish(record);
      if (left.length) {
        log('Some items are still set aside after a move was interrupted.');
        throw fault('Some items could not be moved back. They are still available to restore.');
      }
      await rm(folder, { recursive: true, force: true });
      throw error;
    }
    return { id, bytes, sameVolume: true };
  }

  async function restore(id) {
    if (!items.has(id)) throw fault('No such set-aside item.', 'not_found');
    const record = load(id);
    const slots = publish(record);
    const destinations = [];
    for (const slot of slots) {
      const destination = await checkedPath(slot.entry.path, { allowMissing: true, recovering: true });
      if (destination.stat) throw fault('Something already exists at the original path.');
      destinations.push(destination);
    }
    const restored = [];
    try {
      for (const [index, slot] of slots.entries()) {
        const destination = await checkedPath(destinations[index].path, { allowMissing: true, recovering: true });
        if (destination.stat) throw fault('Something already exists at the original path.');
        await restoreSlot(slot, destination.target);
        restored.push(slot.entry);
        update(record);
      }
    } catch (error) {
      publish(record);
      if (!restored.length) throw error;
      log('Some items could not be restored. The remaining items are still set aside.');
    }
    if (!items.has(id)) await rm(record.folder, { recursive: true, force: true });
    return { id, bytes: restored.reduce((sum, entry) => sum + entry.bytes, 0), paths: restored.map(entry => entry.path) };
  }

  async function empty(id) {
    if (!items.has(id)) throw fault('No such set-aside item.', 'not_found');
    const record = load(id);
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
        const stats = await lstat(slot.path, { bigint: true });
        if (stats.dev !== device) throw fault('This set-aside item is on a different drive.');
        const measured = await du(slot.path, { maxMs: 6000, maxEntries: 250_000, strict: true });
        if (measured.truncated || measured.missing) throw fault('This set-aside item could not be checked.');
        await checkInUse(slot.path, stats.isDirectory());
        const before = await freeOnVolume();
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
    if (!publish(record).length) await rm(record.folder, { recursive: true, force: true });
    if (!removed) throw fault('This set-aside item could not be emptied.');
    return freed;
  }

  recover();
  return {
    put: input => serial(() => put(input)),
    restore: id => serial(() => restore(id)),
    empty: id => serial(() => empty(id)),
    expire: (now, keepDays) => serial(async () => {
      if (!Number.isFinite(now) || !Number.isFinite(keepDays) || keepDays < 0) return 0;
      let freed = 0;
      for (const entry of items.values()) {
        if (entry.at + keepDays * day > now) continue;
        try { freed += await empty(entry.id); } catch { /* keep it for a later retry */ }
      }
      return freed;
    }),
    list: () => [...items.values()].map(item => ({ ...item, paths: [...item.paths], expires: item.at + days() * day })),
    summary: () => {
      let bytes = 0, oldest = null;
      for (const item of items.values()) {
        bytes += item.bytes;
        oldest = oldest === null ? item.at : Math.min(oldest, item.at);
      }
      return { count: items.size, bytes, oldest };
    },
  };
}
