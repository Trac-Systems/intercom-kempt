// Plain words for drives (helper D's status.vitals.volumes) and resources per program (helper E's `usage` and
// `program` tools). Pure functions (no DOM) so node --test can check them. Every line names the thing.
import { size, isNum, dayMonth, timeToFull, plural } from './fmt.js';

const obj = v => v && typeof v === 'object' && !Array.isArray(v);

// ---------- drives ----------
/** System drive first, then other built-in drives, then connected external drives, then the ones not connected. */
export function sortDrives(volumes) {
  const list = Array.isArray(volumes) ? volumes.filter(obj) : [];
  const rank = v => (v.connected === false ? 3 : v.system || v.mount === '/' ? 0 : v.external ? 2 : 1);
  return list.slice().sort((a, b) => rank(a) - rank(b) || (b.total ?? 0) - (a.total ?? 0) || String(a.label).localeCompare(String(b.label)));
}
/** The drive's name as people see it in Finder or Explorer. */
export const driveName = v => (typeof v?.label === 'string' && v.label) || v?.mount || v?.lastMount || 'Drive';
/** "Built-in" / "External" / "Backup drive" (with "system" for the one the computer starts from). */
export function driveKind(v) {
  if (v?.backup) return v.external ? 'External backup drive' : 'Backup drive';
  if (v?.system) return 'Built-in, system';
  if (v?.readOnly) return 'Read-only disk image';
  return v?.external ? 'External' : 'Built-in';
}
/** Health -> [words, level]. Red only when the drive itself reports a failure. null when it did not say. */
export function driveHealth(v) {
  const h = v?.health;
  if (h === 'failing') return ['Failing: back up now', 'bad'];
  if (h === 'degraded') return ['Has problems: back up soon', 'warn'];
  if (h === 'healthy') return ['Healthy', 'ok'];
  return null;
}
/** "212.4 GB free of 994.7 GB" (last known for a drive that is not connected). */
export function driveFree(v) {
  if (!isNum(v?.total) || v.total <= 0) return v?.connected === false ? 'Size not known' : 'Not measured yet';
  const free = isNum(v.free) ? v.free : isNum(v.used) ? v.total - v.used : null;
  if (free == null) return size(v.total);
  return (v.connected === false ? 'Last seen with ' : '') + size(free) + ' free of ' + size(v.total);
}
/** 0..1 of the drive in use, for the bar. null when unknown. */
export function driveUsed(v) {
  if (!isNum(v?.total) || v.total <= 0) return null;
  const used = isNum(v.used) ? v.used : isNum(v.free) ? v.total - v.free : null;
  return used == null ? null : Math.max(0, Math.min(1, used / v.total));
}
/** "Not connected since Dec 3" or null when it is connected. */
export function driveAway(v) {
  if (v?.connected !== false) return null;
  return isNum(v.disconnectedAt) ? 'Not connected since ' + dayMonth(v.disconnectedAt) : 'Not connected';
}
/** Time to full in words, only for connected drives that are filling up. */
export function driveFill(v) {
  if (v?.connected === false) return null;
  return timeToFull(v?.ttfHours);
}
/** Whether Kempt looks for space on it: 'always' (system), 'never' (backup), true, false, or null (not asked yet). */
export function driveScan(v) {
  if (v?.system) return 'always';
  if (v?.backup) return 'never';
  return typeof v?.scan === 'boolean' ? v.scan : null;
}
/** The one question for an external drive Kempt has not asked about yet; null when there is nothing to ask. */
export function driveQuestion(v) {
  if (!v || v.system || v.backup || v.connected === false || driveScan(v) !== null) return null;
  return 'Check “' + driveName(v) + '” for space too?';
}
/** A set-aside item on a drive that is not connected: [where, button words] or null when it can be restored now. */
export function setAsideAway(it) {
  if (!obj(it) || (it.connected !== false && it.available !== false)) return null;
  const label = it.volumeLabel || 'the drive';
  if (it.connected === false) return [it.location || 'on drive “' + label + '” (not connected)', 'Connect “' + label + '” first'];
  return [it.location || 'on drive “' + label + '” (set-aside folder unavailable)', 'Not available on “' + label + '” right now'];
}

// ---------- programs ----------
/** Badge for a program row: AgentHub app, Agent, Browser, AgentHub. null for everything else. */
export function programKind(p) {
  const id = String(p?.id ?? '');
  if (id === 'agenthub') return 'AgentHub';
  if (id.startsWith('hub-app:')) return 'AgentHub app';
  if (id.startsWith('agent:')) return 'Agent';
  if (obj(p?.browser) || typeof p?.browser === 'string') return 'Browser';
  // Disk rows carry no browser field: known browser names still get the badge.
  if (/^(?:google chrome|chrome|chromium|firefox|safari|microsoft edge|edge|brave browser|brave|arc|vivaldi|opera)$/iu.test(String(p?.name ?? ''))) return 'Browser';
  return null;
}
/** Program names carry "(AgentHub)" from the scanner; the badge says it already. */
export const programName = p => String(p?.name ?? 'Program').replace(/\s*\(AgentHub\)$/u, '') || 'Program';
/** Memory reads like Activity Monitor: MB below 1 GB, GB with one decimal above. */
const mem = b => (isNum(b) && b > 0 && b < 1e9 ? Math.round(b / 1e6) + ' MB' : size(b));
/** "about 6.2 GB": memory is an estimate (shared memory counts more than once). */
export const aboutMem = b => (isNum(b) && b > 0 ? 'about ' + mem(b) : 'not measured');
/** "at least 29.4 GB" when some folders could only be measured in part. */
export const diskSize = (bytes, partial) => (isNum(bytes) ? (partial ? 'at least ' : '') + size(bytes) : '–');
/** "45 processes · CPU 48 %" */
export function programFacts(p) {
  const out = [];
  if (isNum(p?.processes) && p.processes > 0) out.push(p.processes + ' ' + plural(p.processes, 'process', 'processes'));
  if (isNum(p?.cpuPercent)) out.push('CPU ' + (p.cpuPercent >= 10 ? Math.round(p.cpuPercent) : Math.round(p.cpuPercent * 10) / 10) + ' %');
  return out.join(' · ');
}
// What a process does, in plain words. Roles come from the scanner ("renderer", "GPU", "extension host", ...).
const ROLE = {
  'main process': ['Main window', 'The program itself'],
  'child process': ['Helper', 'A helper the program started'],
  renderer: ['Pages and tabs', 'Draws web pages. Browsers run one for each site or group of tabs'],
  GPU: ['Graphics', 'Draws the screen with the graphics chip'],
  extension: ['Extension', 'Runs a browser or editor extension'],
  'extension host': ['Extensions', 'Runs the editor or browser extensions'],
  'background service': ['Background service', 'Network, audio or storage work in the background'],
};
/** role -> [plain words, tooltip]. Unknown roles are shown as they come. */
export function roleWords(role) {
  if (typeof role !== 'string' || !role) return ['Process', ''];
  return ROLE[role] ?? [role.charAt(0).toUpperCase() + role.slice(1), ''];
}
/** Browser processes in words: "38 for pages and tabs · 3 extensions · 1 for graphics". */
export function browserLine(b) {
  if (!obj(b)) return '';
  const out = [];
  if (isNum(b.renderers) && b.renderers > 0) out.push(b.renderers + ' for pages and tabs');
  if (isNum(b.extensions) && b.extensions > 0) out.push(b.extensions + ' for extensions');
  if (isNum(b.gpu) && b.gpu > 0) out.push(b.gpu + ' for graphics');
  return out.length ? 'Processes: ' + out.join(' · ') : '';
}
/** Disk split of a program: [[key, words, bytes]] for the parts that are there, biggest first. */
export const DISK_PARTS = [['install', 'Program files'], ['data', 'Data'], ['cache', 'Caches'], ['logs', 'Logs']];
export function diskParts(p) {
  return DISK_PARTS.map(([k, w]) => [k, w, isNum(p?.[k + 'Bytes']) ? p[k + 'Bytes'] : 0]).filter(x => x[2] > 0).sort((a, b) => b[2] - a[2]);
}

/** SVG polyline points for a sparkline. history = [[ms, bytes], …]; the last `span` ms (24 h) fill the width. */
export function sparkPoints(history, w = 120, h = 28, now = null, span = 24 * 3600_000) {
  const pts = (Array.isArray(history) ? history : []).filter(p => Array.isArray(p) && isNum(p[0]) && isNum(p[1])).sort((a, b) => a[0] - b[0]);
  if (pts.length < 2) return '';
  const end = isNum(now) ? now : pts[pts.length - 1][0];
  const start = end - span;
  const shown = pts.filter(p => p[0] >= start && p[0] <= end);
  if (shown.length < 2) return '';
  const max = Math.max(...shown.map(p => p[1]));
  const min = Math.min(...shown.map(p => p[1]), max * 0.5);
  const range = max - min || 1;
  const pad = 1.5;
  return shown.map(([t, v]) => {
    const x = ((t - start) / span) * (w - 2 * pad) + pad;
    const y = h - pad - ((v - min) / range) * (h - 2 * pad);
    return x.toFixed(1) + ',' + y.toFixed(1);
  }).join(' ');
}

/** Paths: is `p` the folder `base` or inside it? Works for / and \ paths. */
export function inside(p, base) {
  if (typeof p !== 'string' || typeof base !== 'string' || !p || !base) return false;
  const norm = s => s.replace(/[\\/]+$/u, '');
  const a = norm(p), b = norm(base);
  const win = /^[A-Za-z]:[\\/]/u.test(b);
  const x = win ? a.toLowerCase() : a, y = win ? b.toLowerCase() : b;
  return x === y || x.startsWith(y + '/') || x.startsWith(y + '\\');
}
/**
 * Space findings Kempt can already set aside that lie inside these program folders. Only those can back a
 * "Set aside caches" button on the Resources page: Kempt never moves a program's folders on its own.
 */
export function coveredBy(components, findings, kinds = ['cache', 'logs']) {
  const dirs = (Array.isArray(components) ? components : []).filter(c => obj(c) && kinds.includes(c.kind) && typeof c.path === 'string');
  return (Array.isArray(findings) ? findings : []).filter(f => obj(f) && !f.ignored && f.group === 'space' &&
    Array.isArray(f.actions) && f.actions.some(a => a?.id === 'quarantine') &&
    Array.isArray(f.paths) && f.paths.length && f.paths.every(p => dirs.some(c => inside(p, c.path))));
}
