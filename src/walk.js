// Bounded, read-only directory walking. Never follows symlinks, junctions or other reparse points.
import { opendir, lstat, readFile, open } from 'node:fs/promises';
import { constants } from 'node:fs';
import { join } from 'node:path';
import { setImmediate as tick } from 'node:timers/promises';

const DEFAULTS = { maxDepth: 6, maxEntries: 200_000, maxMs: 60_000 };

/**
 * Walk `root` breadth-first. `visit(entry)` gets { path, name, depth, dirent } for every entry and may return
 * 'skip' to omit a directory or 'stop' to end the walk. Resolves { entries, truncated, reason }.
 */
export async function walk(root, visit, { maxDepth = DEFAULTS.maxDepth, maxEntries = DEFAULTS.maxEntries, maxMs = DEFAULTS.maxMs, signal, strict = false, onError } = {}) {
  const started = performance.now();
  let entries = 0, truncated = false, reason;
  let level = [root];
  for (let depth = 0; depth <= maxDepth && level.length; depth++) {
    const next = [];
    for (const dir of level) {
      if (signal?.aborted) return { entries, truncated: true, reason: 'stopped' };
      if (performance.now() - started > maxMs) return { entries, truncated: true, reason: 'time' };
      let handle;
      try {
        if (strict && !(await lstat(dir)).isDirectory()) return { entries, truncated: true, reason: 'access' };
        handle = await opendir(dir, { bufferSize: 64 });
      } catch (error) {
        onError?.(error);
        if (strict) return { entries, truncated: true, reason: 'access' };
        continue;
      }
      try {
        for await (const dirent of handle) {
          if (signal?.aborted) return { entries, truncated: true, reason: 'stopped' };
          if (performance.now() - started > maxMs) return { entries, truncated: true, reason: 'time' };
          if (++entries > maxEntries) { truncated = true; reason = 'entries'; break; }
          if (dirent.isSymbolicLink()) continue;
          const path = join(dir, dirent.name);
          const verdict = await visit({ path, name: dirent.name, depth, dirent });
          if (verdict === 'stop') return { entries, truncated: false, stopped: true };
          if (dirent.isDirectory() && verdict !== 'skip') {
            if (depth < maxDepth) next.push(path);
            else if (strict) return { entries, truncated: true, reason: 'depth' };
          }
        }
      } catch (error) {
        onError?.(error);
        if (strict) return { entries, truncated: true, reason: 'access' };
      }
      if (truncated) return { entries, truncated, reason };
      if (entries % 2000 < 64) await tick();
    }
    level = next;
  }
  return { entries, truncated, reason };
}

/** Allocated size of a file or tree (blocks * 512 where available, else size). Bounded like walk(). */
export async function du(path, { maxEntries = 500_000, maxMs = 30_000, signal, strict = false, excluded, skip } = {}) {
  let bytes = 0, reclaimable = 0, files = 0, newest = 0;
  let st;
  try { st = await lstat(path, { bigint: true }); } catch { return { bytes: 0, files: 0, newest: 0, missing: true }; }
  const links = new Map();
  const add = s => {
    newest = Math.max(newest, Number(s.mtimeNs) / 1e6);
    const allocated = Number(s.blocks == null ? s.size : s.blocks * 512n);
    if (s.isFile() && s.nlink > 1n && s.ino !== 0n) {
      const key = s.dev + ':' + s.ino;
      const link = links.get(key);
      if (link) link.seen++;
      else { links.set(key, { seen: 1n, count: s.nlink, allocated }); bytes += allocated; }
    } else {
      bytes += allocated;
      if (!s.isFile() || s.nlink === 1n) reclaimable += allocated;
    }
  };
  if (strict && !st.isFile() && !st.isDirectory()) return { bytes, files, newest, truncated: true };
  add(st);
  if (!st.isDirectory()) return { bytes, reclaimable, files: 1, newest };
  let unsafe = false;
  const r = await walk(path, async ({ path: p, dirent }) => {
    if (excluded?.(p)) { unsafe = true; return 'stop'; }
    if (skip?.(p)) return 'skip';
    if (strict && !dirent.isFile() && !dirent.isDirectory()) { unsafe = true; return 'stop'; }
    if (dirent.isFile() || dirent.isDirectory()) {
      try {
        const s = await lstat(p, { bigint: true });
        if (strict && (s.dev !== st.dev || s.isDirectory() !== dirent.isDirectory() || s.isFile() !== dirent.isFile())) { unsafe = true; return 'stop'; }
        add(s);
        if (dirent.isFile()) files++;
      } catch {
        if (strict) { unsafe = true; return 'stop'; }
      }
    }
  }, { maxDepth: 64, maxEntries, maxMs, signal, strict });
  for (const link of links.values()) if (link.seen === link.count) reclaimable += link.allocated;
  return { bytes, reclaimable, files, newest, entries: r.entries, truncated: r.truncated || unsafe, reason: unsafe ? 'access' : r.reason };
}

/** Read at most `max` bytes of a regular file; null when missing, not a file or unreadable. */
export async function readBytes(path, max = 1 << 20) {
  let fh;
  try {
    const st = await lstat(path);
    if (!st.isFile()) return null;
    fh = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    const opened = await fh.stat();
    if (!opened.isFile() || opened.dev !== st.dev || opened.ino !== st.ino) return null;
    // procfs files can report zero size while still returning text.
    const buf = Buffer.alloc(Math.min(st.size || max, max));
    let offset = 0;
    while (offset < buf.length) {
      const { bytesRead } = await fh.read(buf, offset, buf.length - offset, offset);
      if (!bytesRead) break;
      offset += bytesRead;
    }
    return buf.subarray(0, offset);
  } catch { return null; } finally { await fh?.close(); }
}

export async function readText(path, max) {
  return (await readBytes(path, max))?.toString('utf8') ?? null;
}

export async function readJson(path, max = 4 << 20) {
  const text = await readText(path, max);
  if (text == null) return null;
  try { return JSON.parse(stripJsonComments(text)); } catch { return null; }
}

/** VS Code style JSONC: drop // and /* *\/ comments outside strings and trailing commas. */
export function stripJsonComments(text) {
  let out = '', i = 0, inStr = false;
  while (i < text.length) {
    const c = text[i], d = text[i + 1];
    if (inStr) { out += c; if (c === '\\') { out += d ?? ''; i += 2; continue; } if (c === '"') inStr = false; i++; continue; }
    if (c === '"') { inStr = true; out += c; i++; continue; }
    if (c === '/' && d === '/') { while (i < text.length && text[i] !== '\n') i++; continue; }
    if (c === '/' && d === '*') { i += 2; while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i++; i += 2; continue; }
    out += c; i++;
  }
  return out.replace(/,(\s*[}\]])/gu, '$1');
}

export const readFileBytes = readFile;
