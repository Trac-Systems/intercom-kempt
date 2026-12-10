import { sep } from 'node:path';

const monthAndDay = new Intl.DateTimeFormat('en-US', { month: 'short', day: 'numeric' });

export function pathLabel(path, home) {
  if (typeof path !== 'string') return '';
  const clean = path.replace(/[\x00-\x1f\x7f]/gu, '');
  if (!home) return clean;
  if (path === home) return '~';
  const base = home.replace(/[\\/]$/u, '');
  if (path.startsWith(base + sep) || path.startsWith(base + '/') || path.startsWith(base + '\\')) {
    return '~' + clean.slice(base.length).replaceAll('\\', '/');
  }
  return clean;
}

export function bytesLabel(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return '';
  let unit = 0;
  while (bytes >= 1000 && unit < 4) { bytes /= 1000; unit++; }
  const digits = unit >= 3 && bytes < 10 ? 1 : 0;
  return bytes.toFixed(digits) + ' ' + ['B', 'KB', 'MB', 'GB', 'TB'][unit];
}

export function dateLabel(at, now = Date.now()) {
  if (!(at > 0) || !Number.isFinite(at)) return '';
  const day = monthAndDay.format(at);
  const age = Math.max(0, Math.floor((now - at) / 86_400_000));
  return day + (age === 0 ? ' (today)' : ' (' + age + (age === 1 ? ' day ago)' : ' days ago)'));
}

export function fileFacts(path, stats, home, now) {
  const date = dateLabel(stats?.mtimeMs, now);
  const bytes = stats?.isFile() ? bytesLabel(stats.size) : '';
  return [pathLabel(path, home), date && 'changed ' + date, bytes].filter(Boolean).join(' · ');
}
