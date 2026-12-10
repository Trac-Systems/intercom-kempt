// Pieces several screens share: finding rows, kind groups, "set aside" with honest feedback.
import { h, icon } from '../lib/dom.js';
import { ago, size, plural } from '../lib/fmt.js';
import { dot, toast, fail } from '../lib/ui.js';
import { tool } from '../api.js';
import { data, refresh } from '../app.js';

// Space groups (Space screen), in the order people care about.
export const SPACE_GROUPS = [
  { id: 'build', title: 'Old build folders', kinds: ['build-output'], icon: 'folder' },
  { id: 'cache', title: 'Package caches', kinds: ['cache'], icon: 'pkg' },
  { id: 'history', title: 'Agent chat histories', kinds: ['agent-history'], icon: 'chat' },
  { id: 'backup', title: 'Old backups and snapshots', kinds: ['backup'], icon: 'archive' },
  { id: 'log', title: 'Logs', kinds: ['log'], icon: 'file' },
  { id: 'procs', title: 'Leftover programs and file watchers', kinds: ['leftover-process', 'watcher'], icon: 'pulse' },
  { id: 'vitals', title: 'Disk and memory', kinds: ['disk', 'memory', 'quarantine'], icon: 'disk' },
];
// Safety kinds (Safety screen).
export const SAFETY_GROUPS = [
  { id: 'packages', title: 'Packages', kinds: ['malicious-package', 'advisory', 'indicator'], icon: 'pkg' },
  { id: 'secrets', title: 'Secrets', kinds: ['secret', 'keystore'], icon: 'key' },
  { id: 'wallets', title: 'Wallets', kinds: ['wallet', 'wallet-extension', 'seed-phrase'], icon: 'wallet' },
  { id: 'extensions', title: 'Extensions', kinds: ['extension'], icon: 'puzzle' },
  { id: 'agents', title: 'Agents and MCP', kinds: ['mcp-server', 'agent-hook', 'agent-permission'], icon: 'bot' },
  { id: 'startup', title: 'Startup', kinds: ['startup'], icon: 'startup' },
  { id: 'gaps', title: 'Not checked', kinds: ['coverage-gap'], icon: 'radar' },
];
export function groupFor(f, groups) {
  return groups.find(g => g.kinds.includes(f.kind)) ?? groups[groups.length - 1];
}
export const kindIcon = f => groupFor(f, f.group === 'space' ? SPACE_GROUPS : SAFETY_GROUPS).icon;

export const canSetAside = f => Array.isArray(f.actions) && f.actions.some(a => a.id === 'quarantine');
export const safeToSetAside = f => Array.isArray(f.actions) && f.actions.some(a => a.id === 'quarantine' && a.safe);

/** Paths on the never-touch list (or inside one) are left alone. */
export function neverTouched(f) {
  const list = Array.isArray(data.settings?.neverTouch) ? data.settings.neverTouch : [];
  const norm = p => String(p).replace(/[\\/]+$/, '');
  return (f.paths ?? []).some(p => list.some(n => { const a = norm(p), b = norm(n); return a === b || a.startsWith(b + '/') || a.startsWith(b + '\\'); }));
}

/** Where a finding is shown in full. */
export const findingHref = f => '#/' + (f.group === 'space' ? 'space' : 'safety') + '/' + encodeURIComponent(f.id);

export function findingRow(f, { right } = {}) {
  return h('a.k-row.k-link', { href: findingHref(f) },
    dot(f.level),
    h('div.k-t', h('b', f.title || 'Untitled finding'), f.detail ? h('small.k-clamp', f.detail) : null),
    h('div.k-v', right ?? (f.group === 'space' && f.bytes ? h('b.k-num', size(f.bytes)) : h('small', ago(f.since)))),
    icon('right', 'k-s k-dim'));
}

/** Set several findings aside. Shows one calm toast with the honest outcome. */
export async function setAsideMany(ids) {
  if (!ids.length) return null;
  try {
    const r = await tool('set_aside_many', { ids });
    const done = Array.isArray(r?.done) ? r.done : [], failed = Array.isArray(r?.failed) ? r.failed : [];
    const bytes = done.reduce((n, d) => n + (Number.isFinite(d?.bytes) ? d.bytes : 0), 0);
    if (done.length) toast('Set aside ' + size(bytes) + ' in ' + done.length + ' ' + plural(done.length, 'item') + '. You can put any of it back.');
    if (failed.length) toast(failed.length + ' ' + plural(failed.length, 'item') + ' stayed where ' + plural(failed.length, 'it was', 'they were') + ': ' + (failed[0]?.error || 'not possible right now'), 'bad');
    refresh('findings', 'quarantine', 'stats', 'status');
    return r;
  } catch (e) { fail(e); return null; }
}

export function sectionHead(title, extra) {
  return h('div.k-sec-h', h('span.k-label', title), extra ? h('span.k-sp') : null, extra ?? null);
}

export function loading() { return h('div.k-loading', h('span.k-spin'), 'Loading…'); }
