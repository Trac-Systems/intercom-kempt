import { lstat, realpath } from 'node:fs/promises';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { canonicalPathMatches, overlaps, systemPath, within } from './path-scope.js';
import { hasPrivateText } from './agent-read.js';
import { credentialFiles } from './scan/secrets.js';
import { walletDirs } from './scan/wallets.js';

export const privatePathName = path => /(?:^|[\\/])(?:\.ssh|\.gnupg|\.env(?:\.[^/\\]+)?|\.git-credentials|id_(?:rsa|ed25519|ecdsa|dsa)|credentials\.(?:json|toml)|[^/\\]+\.(?:key|pem|p12|pfx|kdbx))(?:[\\/]|$)/iu.test(path);

export const workspaceError = (reason, message, code = 'conflict') => Object.assign(new Error(message), { code, reason });

export function fullPath(input, os) {
  if (typeof input !== 'string' || !isAbsolute(input) || /[\x00-\x1f\x7f]/u.test(input) || hasPrivateText(input) ||
      (os === 'win32' && (input.slice(2).includes(':') || /^\\\\/u.test(input) || /[ .](?:[\\/]|$)/u.test(input)))) {
    throw workspaceError('invalid-path', 'Enter a full local path without credentials.', 'invalid_argument');
  }
  return resolve(input);
}

export function pathRestriction(ctx, path, { protectParent = true } = {}) {
  const { platform, settings, dataDir } = ctx;
  const { home, os } = platform;
  const matches = (base, child) => protectParent ? overlaps(base, child, os) : within(base, child, os);
  if ((settings.neverTouch ?? []).some(base => matches(base, path))) {
    return workspaceError('never-touch', 'This path overlaps a folder on your never-touch list.');
  }
  if (dataDir && matches(join(dataDir, 'quarantine'), path)) {
    return workspaceError('quarantine', 'This path overlaps Kempt’s set-aside folder.');
  }
  const protectedTrees = [join(home, '.ssh'), join(home, '.gnupg'), join(home, '.aws'), join(home, '.azure'),
    join(home, '.kube'), ...walletDirs(platform).map(wallet => wallet.path),
    ...credentialFiles(platform).map(([, file]) => file), ...(ctx.credentialPlaces?.() ?? [])];
  if (protectedTrees.some(base => matches(base, path)) || privatePathName(path)) {
    return workspaceError('private-area', 'This path overlaps a wallet, key or credential location.');
  }
  if (systemPath(path, platform) || (dataDir && matches(dataDir, path))) {
    return workspaceError('protected', 'This path overlaps a protected location.');
  }
  return null;
}

/** Check the lexical path and every parent under a selected root. Do not follow links. */
export async function inspectWorkspacePath(ctx, input, { allowMissing = false, allowRoot = false, protectParent = true } = {}) {
  const { platform, settings } = ctx;
  const path = fullPath(input, platform.os);
  const scope = [platform.home, ...(settings.roots ?? [])]
    .filter(base => within(base, path, platform.os === 'darwin' ? 'linux' : platform.os) && (allowRoot || relative(base, path)))
    .sort((a, b) => b.length - a.length)[0];
  const restricted = pathRestriction(ctx, path, { protectParent });
  if (restricted) throw restricted;
  if (!scope) throw workspaceError('out-of-scope', 'This path is outside the folders selected in Kempt.');
  const fs = ctx.fs ?? { lstat, realpath };
  const failed = error => {
    if (error.code === 'ENOENT') return workspaceError('missing', 'No item exists at this path.', 'not_found');
    return workspaceError('unavailable', 'Kempt could not check this path.');
  };
  const base = await fs.realpath(scope).catch(error => { throw failed(error); });
  if (!canonicalPathMatches(scope, base, platform.os)) throw workspaceError('link', 'This path passes through a link.');
  const parts = relative(scope, path).split(sep).filter(Boolean);
  let current = base, stat;
  for (const [index, part] of parts.entries()) {
    current = join(current, part);
    try { stat = await fs.lstat(current, { bigint: true }); } catch (error) {
      if (allowMissing && error.code === 'ENOENT') return { path, target: path, scope, stat: null };
      throw failed(error);
    }
    if (stat.isSymbolicLink() || (!stat.isDirectory() && (index < parts.length - 1 || !stat.isFile()))) {
      throw workspaceError('link', 'This path passes through a link or a special file.');
    }
  }
  if (!stat) stat = await fs.lstat(base, { bigint: true }).catch(error => { throw failed(error); });
  return { path, target: current, scope, stat };
}
