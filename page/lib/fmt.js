// Formatting. Pure functions (no DOM) so node --test can check them. Sizes are decimal units like Finder/Explorer:
// GB with one decimal, MB below 0.1 GB, TB from 1000 GB.

const num0 = new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 });
const num1 = new Intl.NumberFormat('en-US', { minimumFractionDigits: 1, maximumFractionDigits: 1 });

export const isNum = v => typeof v === 'number' && Number.isFinite(v);

export function count(n) { return isNum(n) ? num0.format(n) : '–'; }

/** Split a byte count into [value, unit] so the unit can be styled smaller. */
export function sizeParts(bytes) {
  if (!isNum(bytes) || bytes < 0) return ['–', ''];
  if (bytes >= 1e12) return [num1.format(bytes / 1e12), 'TB'];
  if (bytes >= 1e8) return [num1.format(bytes / 1e9), 'GB'];
  if (bytes >= 1e6) return [num0.format(bytes / 1e6), 'MB'];
  if (bytes > 0) return [num0.format(Math.max(1, bytes / 1e3)), 'KB'];
  return ['0', 'GB'];
}
export function size(bytes) { const [v, u] = sizeParts(bytes); return u ? v + ' ' + u : v; }

/** "4 min ago", "2 h ago", "3 days ago". */
export function ago(ms, now = Date.now()) {
  if (!isNum(ms) || ms <= 0) return '';
  const s = Math.max(0, Math.round((now - ms) / 1000));
  if (s < 45) return 'just now';
  const m = Math.round(s / 60);
  if (m < 60) return m + ' min ago';
  const h = Math.round(m / 60);
  if (h < 24) return h + ' h ago';
  const d = Math.round(h / 24);
  return d === 1 ? 'yesterday' : d + ' days ago';
}

/** Time left until ms: "in 3 days", "tomorrow", "today". */
export function until(ms, now = Date.now()) {
  if (!isNum(ms)) return '';
  const days = Math.ceil((ms - now) / 86400_000);
  if (days <= 0) return 'today';
  if (days === 1) return 'tomorrow';
  return 'in ' + days + ' days';
}

/** Hours until full -> plain words. null/undefined -> null (caller decides). */
export function timeToFull(hours) {
  if (!isNum(hours) || hours < 0) return null;
  if (hours < 1) return 'full within the hour';
  if (hours < 36) return 'full in about ' + Math.round(hours) + ' hours';
  const days = Math.round(hours / 24);
  if (days < 60) return 'full in about ' + days + ' days';
  const months = Math.round(days / 30);
  if (months < 24) return 'full in about ' + months + ' months';
  return 'not filling up';
}

const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
const MON = MONTHS.map(m => m.slice(0, 3));
export function month(ms) { return isNum(ms) ? MONTHS[new Date(ms).getMonth()] : ''; }
export function dayMonth(ms) { if (!isNum(ms)) return ''; const d = new Date(ms); return MON[d.getMonth()] + ' ' + d.getDate(); }
export function stamp(ms) {
  if (!isNum(ms)) return '';
  const d = new Date(ms), p = n => String(n).padStart(2, '0');
  return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
}

export const plural = (n, one, many = one + 's') => (n === 1 ? one : many);
export const things = n => n + ' ' + plural(n, 'thing');

/** What to call this machine in sentences. */
export function machineNoun(os) {
  return os === 'darwin' ? 'Mac' : os === 'win32' ? 'PC' : 'computer';
}
export function osName(os) {
  return os === 'darwin' ? 'macOS' : os === 'win32' ? 'Windows' : os === 'linux' ? 'Linux' : '';
}

/** Show a home-relative path the way people say it (~/code/x). Display only. */
export function tidyPath(p, home) {
  if (typeof p !== 'string') return '';
  if (home && p.startsWith(home) && (p.length === home.length || /[\\/]/.test(p[home.length]))) return '~' + p.slice(home.length);
  return p;
}

/** Pick the volume people care about: the system volume, else the biggest. */
export function mainVolume(volumes) {
  if (!Array.isArray(volumes) || !volumes.length) return null;
  const ok = volumes.filter(v => v && typeof v === 'object');
  return ok.find(v => v.system && v.connected !== false) ?? ok.find(v => v.mount === '/' || /^[A-Za-z]:\\?$/.test(v.mount ?? '') && /^c/i.test(v.mount))
    ?? ok.find(v => v.mount === '/System/Volumes/Data')
    ?? ok.slice().sort((a, b) => (b.total ?? 0) - (a.total ?? 0))[0] ?? null;
}

/** Memory pressure word -> [label, level]. Accepts strings or a 0..1 number. */
export function pressure(p) {
  const v = typeof p === 'string' ? p.toLowerCase() : isNum(p) ? (p > 0.85 ? 'critical' : p > 0.6 ? 'warn' : 'normal') : null;
  if (v === 'critical' || v === 'strained' || v === 'high') return ['Strained', 2];
  if (v === 'warn' || v === 'warning' || v === 'busy' || v === 'medium') return ['Busy', 1];
  if (v === 'normal' || v === 'ok' || v === 'low' || v === 'relaxed') return ['Relaxed', 0];
  return [null, -1];
}
