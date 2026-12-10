import { lstat } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { within } from './path-scope.js';

const missing = error => ['ENOENT', 'ENOTDIR'].includes(error.code);

async function repository(ctx, checked) {
  const fs = ctx.fs ?? { lstat };
  let dir = checked.stat?.isDirectory() ? checked.target : dirname(checked.target);
  for (let depth = 0; depth < 64 && within(checked.scope, dir, ctx.platform.os); depth++) {
    try {
      const dotGit = await fs.lstat(join(dir, '.git'));
      if (dotGit.isSymbolicLink() || !(dotGit.isFile() || dotGit.isDirectory())) return undefined;
      return dir;
    } catch (error) {
      if (!missing(error)) return undefined;
    }
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

function readIndex(text) {
  const rows = [];
  let from = 0;
  while (from < text.length && rows.length < 20_000) {
    const end = text.indexOf('\0', from);
    if (end < 0) return null;
    const entry = /^(\d+) [0-9a-f]{40,64} ([0-3])\t([\s\S]+)$/u.exec(text.slice(from, end));
    const details = /^(?:  ctime: (\d+):(\d+)\r?\n)(?:  mtime: (\d+):(\d+)\r?\n)(?:[^\n]*\n){2}  size: (\d+)\s+flags: ([\da-f]+)\r?\n/iu.exec(text.slice(end + 1, end + 500));
    if (!entry || !details) return null;
    const [, mode, stage, path] = entry;
    const [, csec, cnsec, msec, mnsec, size, flags] = details;
    rows.push({ mode, stage: Number(stage), path, flags: parseInt(flags, 16), size: Number(size),
      mtime: Number(msec) * 1000 + Number(mnsec) / 1e6, ctime: Number(csec) * 1000 + Number(cnsec) / 1e6 });
    from = end + 1 + details[0].length;
  }
  return from === text.length ? rows : null;
}

// Listing and comparing the index avoids running checkout filters on modified files.
export async function reviewGit(ctx, checked, { onlyRoot = false } = {}) {
  const dir = await repository(ctx, checked);
  if (dir === undefined) return 'unavailable';
  if (!dir || onlyRoot && relative(dir, checked.target)) return 'none';
  const query = method => ctx.run('git_read', [dir, method], { timeout: 1250, maxBuffer: 2 << 20 })
    .catch(() => null);
  const [staged, untracked, index] = await Promise.all(['staged', 'untracked', 'index'].map(query));
  if (staged?.code === 1 || untracked?.code === 0 && untracked.stdout.includes('\0')) return 'changed';
  if (untracked?.code !== 0 || index?.code !== 0) return 'unavailable';
  const entries = readIndex(index.stdout);
  if (!entries) return 'unavailable';
  if (staged?.code !== 0) {
    // When HEAD does not exist yet, anything in the index is uncommitted.
    if (staged?.code === 128 && /bad revision|unknown revision|ambiguous argument/iu.test(staged.stderr)) {
      return entries.length ? 'changed' : 'clean';
    }
    return 'unavailable';
  }
  const fs = ctx.fs ?? { lstat };
  const directories = new Map([[dir, true]]);
  async function safeParent(path) {
    if (directories.has(path)) return directories.get(path);
    if (!await safeParent(dirname(path))) return false;
    const ok = await fs.lstat(path).then(stat => stat.isDirectory() && !stat.isSymbolicLink(), () => false);
    directories.set(path, ok);
    return ok;
  }
  const until = performance.now() + 1700;
  let unknown = false;
  for (const item of entries) {
    if (performance.now() > until || ctx.signal?.aborted) return 'unavailable';
    if (item.stage) return 'changed';
    if (item.mode === '160000' || item.flags & 0x40000000) { unknown = true; continue; }
    const leaf = resolve(dir, item.path);
    if (isAbsolute(item.path) || !relative(dir, leaf) || relative(dir, leaf).split(sep)[0] === '..') return 'unavailable';
    if (!await safeParent(dirname(leaf))) return 'unavailable';
    let stat;
    try { stat = await fs.lstat(leaf); } catch (error) { return missing(error) ? 'changed' : 'unavailable'; }
    const mode = stat.isSymbolicLink() ? '120000' : stat.isFile() ? (stat.mode & 0o100 ? '100755' : '100644') : '';
    if (mode !== item.mode && !(ctx.platform.os === 'win32' && mode.startsWith('100') && item.mode.startsWith('100'))) return 'changed';
    if (stat.size !== item.size || Math.abs(stat.mtimeMs - item.mtime) >= 1 ||
        ctx.platform.os !== 'win32' && item.ctime && Math.abs(stat.ctimeMs - item.ctime) >= 1) return 'changed';
  }
  return unknown ? 'unavailable' : 'clean';
}
