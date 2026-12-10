import { randomUUID } from 'node:crypto';
import { closeSync, constants, fchmodSync, fstatSync, lstatSync, openSync, realpathSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { appendPrivate, readPrivate, writePrivate } from '../files.js';
import { canonicalPathMatches, overlaps, within } from '../path-scope.js';

const JOURNAL_LIMIT = 10_000;
const WORKING_LIMIT = 20;
const JOURNAL_BYTES = 12 << 20;
const fault = message => Object.assign(new Error(message), { code: 'conflict' });

export function permissionFix(st, os) {
  if (os === 'win32' || !(st?.mode & 0o077)) return undefined;
  if (!st.isDirectory() && (!st.isFile() || st.nlink !== 1)) return undefined;
  return { dev: st.dev, ino: st.ino, uid: st.uid, mode: st.mode & 0o7777, directory: st.isDirectory() };
}

export const privateAction = evidence => evidence ? [{ id: 'fix', label: 'Make private', safe: true }] : [];

function makePrivate({ finding, platform, settings }) {
  const { permissionFix: evidence } = finding.expert;
  const [path] = finding.paths;
  if (platform.os === 'win32') throw fault('Windows uses different file permissions. Ask your agent to review access to this item.');
  if (!evidence || finding.paths.length !== 1 || typeof path !== 'string' || !isAbsolute(path) || path.includes('\0')) {
    throw fault('Kempt could not verify the file to make private.');
  }
  const inScope = [platform.home, ...(settings.roots ?? [])].some(root =>
    within(root, path, platform.os) && resolve(root) !== resolve(path));
  if (!inScope || (settings.neverTouch ?? []).some(root => overlaps(root, path, platform.os))) {
    throw fault('This path is protected by your folder settings.');
  }

  let fd;
  try {
    const current = lstatSync(path);
    const matches = st => st.dev === evidence.dev && st.ino === evidence.ino &&
      st.uid === evidence.uid && st.uid === process.getuid?.() &&
      (evidence.directory ? st.isDirectory() : st.isFile() && st.nlink === 1);
    if (!matches(current) || !canonicalPathMatches(path, realpathSync(path), platform.os)) {
      throw fault('The path or owner changed after the check.');
    }
    const before = current.mode & 0o7777;
    const mode = evidence.directory ? 0o700 : 0o600;
    if (before === mode) return { what: 'Access is already private for ' + finding.title + '.', before, mode };
    if (before !== evidence.mode) throw fault('File permissions changed after the check.');
    fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0) |
      (evidence.directory ? constants.O_DIRECTORY ?? 0 : 0));
    const opened = fstatSync(fd);
    if (!matches(opened) || (opened.mode & 0o7777) !== before) throw fault('File permissions changed while Kempt was checking.');
    fchmodSync(fd, mode);
    return { what: 'Restricted access to ' + path + ' to your account.', before, mode };
  } catch (error) {
    if (error.code === 'conflict') throw error;
    if (error.code === 'ENOENT') throw fault('The file no longer exists.');
    throw fault('Kempt could not change access to this item.');
  } finally { if (fd !== undefined) closeSync(fd); }
}

export function createFixes({ file, platform, settings, log }) {
  const working = new Set();
  let rows = [];
  let bytes = 0;
  let unreadable = false;
  try {
    const saved = readPrivate(file, 64 << 20);
    rows = saved ? saved.split('\n').map(line => JSON.parse(line)) : [];
    bytes = Buffer.byteLength(saved) + 1;
  } catch (error) {
    if (error.code !== 'ENOENT') {
      unreadable = true;
      log('Kempt could not read the fix journal. Existing records were kept, and new fixes are blocked.');
    }
  }

  function compact() {
    const completed = new Set(rows.filter(row => row?.state === 'done' || row?.state === 'refused').map(row => row.id));
    const unresolved = rows.filter(row => !completed.has(row?.id));
    const history = rows.filter(row => completed.has(row?.id));
    const unresolvedBytes = Buffer.byteLength(unresolved.map(row => JSON.stringify(row) + '\n').join(''));
    if (unresolved.length > JOURNAL_LIMIT || unresolvedBytes > JOURNAL_BYTES) return false;
    const keep = new Set(unresolved);
    let remaining = JOURNAL_BYTES - unresolvedBytes;
    for (let i = history.length - 1; i >= 0 && keep.size < JOURNAL_LIMIT - 2 * WORKING_LIMIT; i--) {
      remaining -= Buffer.byteLength(JSON.stringify(history[i])) + 1;
      if (remaining < 0) break;
      keep.add(history[i]);
    }
    const next = rows.filter(row => keep.has(row));
    const text = next.map(row => JSON.stringify(row) + '\n').join('');
    writePrivate(file, text);
    rows = next;
    bytes = Buffer.byteLength(text);
    return true;
  }
  if (!unreadable && (rows.length > JOURNAL_LIMIT || bytes > JOURNAL_BYTES)) {
    if (!compact()) log('The fix journal exceeds capacity with incomplete operations. Existing records were kept.');
  }

  function write(row) {
    if (unreadable) throw fault('The fix journal could not be verified.');
    const line = JSON.stringify(row) + '\n';
    const length = Buffer.byteLength(line);
    if (row.state === 'started' && (rows.length + working.size + 1 > JOURNAL_LIMIT || bytes + (working.size + 1) * 4096 > JOURNAL_BYTES)) {
      if (!compact() || rows.length + working.size + 1 > JOURNAL_LIMIT || bytes + (working.size + 1) * 4096 > JOURNAL_BYTES) {
        throw fault('The fix journal is full of incomplete work.');
      }
    }
    appendPrivate(file, line);
    rows.push(row);
    bytes += length;
  }

  async function journal(finding, action, work) {
    if (working.size >= WORKING_LIMIT) throw fault('Too many fixes are running. Try again shortly.');
    if (working.has(finding.id)) throw fault('Kempt is already working on ' + finding.title + '.');
    const entry = { id: randomUUID(), findingId: finding.id, action, at: Date.now() };
    if (action === 'permissions') entry.path = finding.paths[0];
    if (action === 'stop_process') entry.pid = finding.expert.pid;
    working.add(finding.id);
    try {
      try { write({ ...entry, state: 'started' }); }
      catch (error) {
        if (error.code === 'conflict') throw error;
        throw fault('Kempt could not save the fix record.');
      }

      try {
        const result = await work();
        try {
          const encoded = JSON.stringify(result);
          write({ ...entry, state: 'done', result: Buffer.byteLength(encoded ?? '') <= 2048 ? result : { truncated: true } });
        }
        catch { log('Kempt completed a fix but could not save the result to the fix record.'); }
        return result;
      } catch (error) {
        try { write({ ...entry, state: 'refused' }); }
        catch { log('Kempt could not save the refusal to the fix record.'); }
        throw error;
      }
    } finally { working.delete(finding.id); }
  }

  return {
    permissions: finding => journal(finding, 'permissions', () => makePrivate({ finding, platform, settings })),
    stop: (finding, work) => journal(finding, 'stop_process', work),
  };
}
