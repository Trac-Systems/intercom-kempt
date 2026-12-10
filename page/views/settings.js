// Settings drawer: never-touch list, quarantine days, scan roots, the two honest opt-ins, theme, expert details.
import { h, icon, mount } from '../lib/dom.js';
import { tidyPath } from '../lib/fmt.js';
import { toggle, seg, toast, fail, drawer, pager, searchBox } from '../lib/ui.js';
import { windowOf } from '../lib/paging.js';
import { driveName } from '../lib/resources.js';
import { tool } from '../api.js';
import { data, load, applyTheme, machine, go, watch } from '../app.js';
import { drives, driveSettingRow } from './drives.js';

const ABS = /^(\/|[A-Za-z]:[\\/])/;
let current = null;

// Long lists in the drawer show a window: 25 never-touch folders, 20 drives, each with a search when it is long.
const CHIPS = 25, DRIVES = 20;
let at = {}, query = {}, boxes = {};
const box = (key, label) => (boxes[key] ??= searchBox(query[key] ?? '', q => { query[key] = q; at[key] = 0; current?.paint?.(); }, label));

export async function openSettings() {
  if (current) return;
  const body = h('div.k-settings');
  let off = null, closed = false;
  const d = drawer('Settings', body, () => { closed = true; if (current === me) current = null; off?.(); });
  const me = { body, d };
  current = me;
  at = {}; query = {}; boxes = {};
  const paint = () => {
    const focused = Object.values(boxes).find(b => b === document.activeElement);
    mount(body, content());
    focused?.focus();
  };
  if (!data.settings) { mount(body, h('div.k-loading', h('span.k-spin'), 'Loading…')); await load('settings'); }
  // Closed (or replaced) while loading: this drawer must not paint or subscribe.
  if (closed || current !== me) return;
  paint();
  me.paint = paint;
  // Drive choices live in status (status.vitals.volumes[].scan): repaint only when they change, so a live update
  // never wipes what the person is typing into a path field.
  const sig = () => drives().map(v => v.key + ':' + v.scan + ':' + v.connected).join('|');
  let last = sig();
  off = watch(['status'], () => { const now = sig(); if (now !== last) { last = now; current?.paint?.(); } });
}

async function save(patch, said) {
  try {
    data.settings = await tool('settings_set', { patch });
    if ('theme' in patch) applyTheme(data.settings.theme);
    if (said) toast(said);
  } catch (e) { fail(e); }
  current?.paint?.();
}

function pathList(key, list, placeholder, addLabel) {
  const home = data.status?.machine?.home;
  const input = h('input.k-input.k-mono', { type: 'text', placeholder, spellcheck: false, autocomplete: 'off', 'aria-label': addLabel });
  const add = () => {
    const v = input.value.trim();
    if (!v) return;
    if (!ABS.test(v) || v.length >= 1024) { toast('Use a full path, for example ' + (machine().os === 'win32' ? 'D:\\Projects' : '/Users/you/Pictures'), 'bad'); return; }
    if (list.includes(v)) { input.value = ''; return; }
    save({ [key]: [...list, v] });
  };
  input.addEventListener('keydown', e => { if (e.key === 'Enter') add(); });
  const q = (query[key] ?? '').toLowerCase();
  const shown = q ? list.filter(p => p.toLowerCase().includes(q)) : list;
  const w = windowOf(shown, at[key] ?? 0, CHIPS);
  at[key] = w.cursor;
  return h('div.k-plist',
    list.length > CHIPS ? h('div.k-addrow', box(key, 'Search ' + addLabel.toLowerCase())) : null,
    w.rows.length ? h('div.k-chips', w.rows.map(p => h('span.k-chip', { title: p }, tidyPath(p, home),
      h('button', { type: 'button', 'aria-label': 'Remove ' + p, onclick: () => save({ [key]: list.filter(x => x !== p) }) }, icon('x', 'k-xs'))))) : q ? h('small.k-muted', 'No folder matches.') : null,
    pager({ cursor: w.cursor, shown: w.rows.length, total: w.total, limit: CHIPS }, c => { at[key] = c; current?.paint?.(); }, 'folders'),
    h('div.k-addrow', input, h('button.k-btn.k-sec.k-sm', { type: 'button', onclick: add }, icon('plus', 'k-s'), 'Add')));
}

function row(title, text, control) {
  return h('div.k-set', h('div.k-t', h('b', title), text ? h('small', text) : null), control);
}

// AgentHub owns Telegram: Kempt only links there. Alerts for alarms, a disk about to fill up and memory trouble go
// through AgentHub, without paths or names.
function telegramRow() {
  const hub = data.status?.hub;
  const url = hub?.links?.telegram;
  const text = hub?.connected
    ? 'Kempt sends alarms, a disk about to fill up and memory trouble to AgentHub. AgentHub can pass them to Telegram, without paths or names.'
    : 'Needs AgentHub. Without it, alerts show only here.';
  return h('div.k-set', h('div.k-t', h('b', 'Alerts on your phone'), h('small', text)),
    hub?.connected && url ? h('a.k-btn.k-sec.k-sm', { href: url, target: '_top' }, icon('ext', 'k-s'), 'Set up Telegram in AgentHub') : null);
}

/** Which drives Kempt looks at for space. Only shown when there is more than the one system drive. */
function drivesSection() {
  const list = drives();
  if (list.length < 2) return null;
  const q = (query.drives ?? '').toLowerCase();
  const shown = q ? list.filter(v => [driveName(v), v.mount, v.lastMount].some(x => String(x ?? '').toLowerCase().includes(q))) : list;
  const w = windowOf(shown, at.drives ?? 0, DRIVES);
  at.drives = w.cursor;
  return h('div.k-set.k-col', h('div.k-t', h('b', 'Drives'), h('small', 'Kempt looks for old builds and caches on the drives you turn on here. It never cleans backup drives.')),
    list.length > DRIVES ? h('div.k-addrow', box('drives', 'Search drives')) : null,
    h('div.k-dsets', w.rows.map(driveSettingRow), q && !w.rows.length ? h('small.k-muted', 'No drive matches.') : null),
    pager({ cursor: w.cursor, shown: w.rows.length, total: w.total, limit: DRIVES }, c => { at.drives = c; current?.paint?.(); }, 'drives'));
}

function content() {
  const s = data.settings ?? {};
  const never = Array.isArray(s.neverTouch) ? s.neverTouch : [];
  const roots = Array.isArray(s.roots) ? s.roots : [];
  const m = machine();
  return [
    h('section',
      h('span.k-label', 'Safety'),
      h('div.k-set.k-col', h('div.k-t', h('b', 'Never touch'), h('small', 'Kempt never suggests or moves anything inside these folders.')),
        pathList('neverTouch', never, m.os === 'win32' ? 'D:\\Taxes' : '/Users/you/Documents/Taxes', 'Add a folder Kempt must never touch')),
      row('Keep quarantine for', null, seg([[7, '7'], [14, '14 days'], [30, '30']], s.quarantineDays ?? 14, v => save({ quarantineDays: v }), 'Days to keep quarantine'))),
    h('section',
      h('span.k-label', 'What Kempt checks'),
      h('div.k-set.k-col', h('div.k-t', h('b', 'Extra folders'), h('small', 'Your home folder is always checked. Add project folders that live elsewhere.')),
        pathList('roots', roots, m.os === 'win32' ? 'D:\\Projects' : '/Volumes/Work/code', 'Add a folder to check')),
      drivesSection(),
      row('Look for keys in text files',
        'Kempt reads plain text files to spot API keys and tokens. It never stores, shows or sends a key: only the file, the line and a short fingerprint. Off by default because it reads many files.',
        toggle(!!s.secretsScan, v => save({ secretsScan: v }, v ? 'Kempt will look for keys on its next check' : 'Kempt no longer reads text files for keys'), 'Look for keys in text files')),
      row('Look for wallet recovery words',
        'Kempt looks for runs of seed-phrase words in text files. It never stores or shows the words, only where they are. Off by default.',
        toggle(!!s.seedScan, v => save({ seedScan: v }, v ? 'Kempt will look for recovery words on its next check' : 'Kempt no longer looks for recovery words'), 'Look for wallet recovery words'))),
    h('section',
      h('span.k-label', 'Display'),
      row('Theme', null, seg([['auto', 'Auto'], ['dark', 'Dark'], ['light', 'Light']], s.theme ?? 'auto', v => save({ theme: v }), 'Theme')),
      row('Expert details: always open', 'Paths, versions and rule names on every card', toggle(!!s.expertOpen, v => save({ expertOpen: v }), 'Expert details always open'))),
    h('section',
      h('span.k-label', 'Alerts'),
      telegramRow()),
    h('section',
      h('span.k-label', 'Machines'),
      h('div.k-set', h('div.k-t', h('b', 'This ' + m.noun), h('small', [m.name, m.osName].filter(Boolean).join(' · '))), h('span.k-pill.k-ok', h('span.k-dot'), 'Here')),
      h('button.k-set.k-linkrow', { type: 'button', onclick: () => { current?.d.close(); go('computers'); } },
        h('div.k-t', h('b', 'Your other computers'), h('small', 'See them here and add one')), icon('right', 'k-s'))),
    h('button.k-set.k-linkrow', { type: 'button', onclick: () => { current?.d.close(); go('coverage'); } },
      h('div.k-t', h('b', 'What Kempt checked'), h('small', 'And what it could not check on this machine')), icon('right', 'k-s')),
    h('p.k-dim.k-small.k-setfoot', 'Kempt ' + (data.status?.version ?? '') + ' · cleanup always goes to quarantine first'),
  ];
}
