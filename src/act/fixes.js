import { randomUUID } from 'node:crypto';
import { closeSync, constants, fchmodSync, fstatSync, lstatSync, openSync, realpathSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { appendPrivate } from '../files.js';
import { canonicalPathMatches, overlaps, within } from '../path-scope.js';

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
  const write = row => appendPrivate(file, JSON.stringify(row) + '\n');

  async function journal(finding, action, work) {
    if (working.has(finding.id)) throw fault('Kempt is already working on ' + finding.title + '.');
    const entry = { id: randomUUID(), findingId: finding.id, action, at: Date.now() };
    if (action === 'permissions') entry.path = finding.paths[0];
    if (action === 'stop_process') entry.pid = finding.expert.pid;
    working.add(finding.id);
    try {
      try { write({ ...entry, state: 'started' }); }
      catch { throw fault('Kempt could not save the fix record.'); }

      try {
        const result = await work();
        try { write({ ...entry, state: 'done', result }); }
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
