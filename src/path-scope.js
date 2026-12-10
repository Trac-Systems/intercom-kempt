import { isAbsolute, join, parse, relative, resolve, sep } from 'node:path';

export function within(parent, child, os = process.platform) {
  if (typeof parent !== 'string' || typeof child !== 'string' || !isAbsolute(parent) || !isAbsolute(child)) return false;
  const fold = value => os === 'linux' ? value : value.toLowerCase();
  const part = relative(fold(resolve(parent)), fold(resolve(child)));
  return !part || (part !== '..' && !part.startsWith('..' + sep) && !isAbsolute(part));
}

export function overlaps(a, b, os = process.platform) {
  return within(a, b, os) || within(b, a, os);
}

export function canonicalPathMatches(path, canonical, os) {
  if (!canonical) return false;
  const normal = resolve(path);
  return os === 'win32' ? normal.toLowerCase() === canonical.toLowerCase() : normal === canonical;
}

export function systemPath(path, platform, volumeRoot) {
  const { os } = platform;
  const root = parse(path).root;
  // A path on another drive is judged as if that drive's top were the root (D:\Windows, /Volumes/X/System ...).
  if (volumeRoot && within(volumeRoot, path, os)) path = join(root, relative(volumeRoot, path));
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
