import { isAbsolute, relative, resolve, sep } from 'node:path';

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
