// Space: grouped suggestions with sizes and checkboxes, one "Set aside N GB safely", and the quarantine list.
import { h, icon, mount } from '../lib/dom.js';
import { size, count, plural, until, ago, tidyPath } from '../lib/fmt.js';
import { check, toggle, busy, confirmButton, toast, fail, empty, expertTable } from '../lib/ui.js';
import { tool } from '../api.js';
import { data, watch, visible, refresh, firstRun, lastCheck } from '../app.js';
import { openSettings } from './settings.js';
import { SPACE_GROUPS, groupFor, canSetAside, safeToSetAside, neverTouched, setAsideMany, loading } from './common.js';

const selected = new Set();   // finding ids the person wants to set aside
const seen = new Set();       // ids we already applied the default selection to
const open = new Set();       // expanded group ids
const showAll = new Set();    // groups showing every item
const expertOpen = new Set(); // items showing their expert details
let focusId = null;

export function render(main, route) {
  focusId = route.arg;
  if (focusId) {
    const f = (data.findings ?? []).find(x => x.id === focusId);
    if (f) open.add(groupFor(f, SPACE_GROUPS).id);
  }
  const paint = () => {
    const y = main.parentElement?.scrollTop;
    mount(main, view());
    if (y != null && !focusId) main.parentElement.scrollTop = y;
    if (focusId) {
      const el = main.querySelector('[data-id="' + CSS.escape(focusId) + '"]');
      if (el) { el.scrollIntoView({ block: 'center' }); el.classList.add('k-flash'); focusId = null; }
    }
  };
  rerenderFn = paint;
  const off = watch(['findings', 'quarantine', 'settings', 'status'], paint);
  paint();
  return () => { off(); rerenderFn = null; };
}

function items() {
  const list = visible(data.findings).filter(f => f.group === 'space');
  for (const f of list) {
    if (seen.has(f.id)) continue;
    seen.add(f.id);
    if (safeToSetAside(f) && !neverTouched(f)) selected.add(f.id);
  }
  const ids = new Set(list.map(f => f.id));
  for (const id of [...selected]) if (!ids.has(id)) selected.delete(id);
  return list;
}

function view() {
  if (!data.findings) return loading();
  const list = items();
  const pickable = f => canSetAside(f) && !neverTouched(f);
  const chosen = list.filter(f => selected.has(f.id) && pickable(f));
  const bytes = chosen.reduce((n, f) => n + (f.bytes || 0), 0);
  const groups = SPACE_GROUPS.map(g => ({ g, items: list.filter(f => groupFor(f, SPACE_GROUPS) === g) })).filter(x => x.items.length);

  let left;
  if (!groups.length) {
    left = h('div.k-card', firstRun()
      ? empty('scan', 'Checking for space…', 'Old builds, caches and logs show up here as Kempt finds them.')
      : lastCheck() ? empty('check', 'Nothing to clear up', 'No old builds, caches or logs worth moving right now.')
        : empty('scan', 'Nothing checked yet', 'Use Check now to look for old builds, caches and logs.'));
  } else {
    const btn = h('button.k-btn.k-go.k-lg', { type: 'button', disabled: !chosen.length },
      chosen.length ? 'Set aside ' + size(bytes) + ' safely' : 'Pick something to set aside');
    btn.addEventListener('click', () => busy(btn, async () => {
      await setAsideMany(chosen.map(f => f.id));
    }));
    const days = data.settings?.quarantineDays ?? 14;
    left = h('div.k-stack',
      h('div.k-card.k-groups', groups.map(({ g, items }) => group(g, items, pickable))),
      h('div.k-card.k-pad.k-actbar',
        h('div', h('b.k-num', size(bytes) + ' selected · ' + count(chosen.length) + ' ' + plural(chosen.length, 'item')),
          h('small.k-muted', 'Moved to quarantine, not deleted. You can put it back for ' + days + ' days.')),
        btn));
  }
  return h('div.k-two', left, quarantineCard());
}

function group(g, list, pickable) {
  const can = list.filter(pickable);
  const on = can.filter(f => selected.has(f.id));
  const state = !can.length ? false : on.length === can.length ? true : on.length ? 'part' : false;
  const bytes = list.reduce((n, f) => n + (f.bytes || 0), 0);
  const isOpen = open.has(g.id);
  const flip = () => { isOpen ? open.delete(g.id) : open.add(g.id); rerender(); };
  const summary = summaryFor(g, list);
  const head = h('div.k-ghead', { onclick: flip, role: 'button', tabindex: 0, 'aria-expanded': String(isOpen), onkeydown: e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); flip(); } } },
    can.length ? check(state, v => { for (const f of can) v ? selected.add(f.id) : selected.delete(f.id); rerender(); }, 'Select all ' + g.title) : h('span.k-check.k-none'),
    h('span.k-gicon', icon(g.icon)),
    h('div.k-t', h('b', g.title), h('small', summary)),
    bytes ? h('b.k-num.k-gsize', size(bytes)) : null,
    icon(isOpen ? 'up' : 'down', 'k-s k-dim'));
  if (!isOpen) return h('div.k-group', head);
  const limit = showAll.has(g.id) ? list.length : 8;
  const rest = list.slice(limit);
  return h('div.k-group.k-open', head,
    h('div.k-gitems',
      list.slice(0, limit).map(f => item(f, pickable(f))),
      rest.length ? h('button.k-more-row', { type: 'button', onclick: () => { showAll.add(g.id); rerender(); } },
        h('span', '+ ' + rest.length + ' more · ' + size(rest.reduce((n, f) => n + (f.bytes || 0), 0))), h('span.k-sp'), h('span', 'Show all')) : null));
}

function summaryFor(g, list) {
  const n = list.length;
  if (n === 1) return list[0].title;
  return count(n) + ' ' + plural(n, 'item');
}

function item(f, pickable) {
  const home = data.status?.machine?.home;
  const path = f.paths?.[0];
  const never = neverTouched(f);
  const name = path ? tidyPath(path, home) : f.title;
  return h('div.k-item' + (never ? '.k-never' : ''), { dataset: { id: f.id } },
    pickable ? check(selected.has(f.id), v => { v ? selected.add(f.id) : selected.delete(f.id); rerender(); }, 'Select ' + f.title) : h('span.k-check.k-none'),
    h('div.k-t',
      h('b' + (path ? '.k-mono' : ''), { title: path || null }, name),
      never ? h('small', icon('lock', 'k-xs'), ' On your never-touch list. Kempt leaves it alone.')
        : h('small', path ? f.detail || f.title : f.detail || ''),
      !pickable && !never && f.fix ? h('small.k-fix', f.fix) : null,
      expertOpen.has(f.id) || data.settings?.expertOpen ? expertTable(f.expert, [['paths', f.paths], ['id', f.id], ['first seen', f.since]]) : null),
    data.settings?.expertOpen ? null : h('button.k-tipdot', { type: 'button', 'aria-label': 'Expert details', 'aria-expanded': String(expertOpen.has(f.id)), tip: 'Expert details',
      onclick: () => { expertOpen.has(f.id) ? expertOpen.delete(f.id) : expertOpen.add(f.id); rerender(); } }, icon('info', 'k-xs')),
    f.bytes ? h('span.k-num.k-isize', size(f.bytes)) : null,
    f.actions?.some(a => a.id === 'stop') ? stopButton(f) : null,
    path ? h('label.k-never-t', h('span', 'Never touch'), toggle(never, v => setNever(f.paths, v), 'Never touch ' + name)) : null);
}

// A leftover process: stopping it cannot be undone, so the button asks once more (confirmButton).
function stopButton(f) {
  const label = f.actions.find(a => a.id === 'stop')?.label || 'Stop it';
  return confirmButton(label, 'Stop now', async () => {
    try { await tool('stop_process', { id: f.id }); toast('Stopped'); refresh('findings', 'status'); } catch (e) { fail(e); }
  });
}

async function setNever(paths, on) {
  const cur = Array.isArray(data.settings?.neverTouch) ? data.settings.neverTouch : [];
  const next = on ? [...new Set([...cur, ...paths])] : cur.filter(p => !paths.includes(p));
  try {
    data.settings = await tool('settings_set', { patch: { neverTouch: next } });
    toast(on ? 'Kempt will leave this alone' : 'Removed from your never-touch list');
    rerender();
  } catch (e) { fail(e); }
}

function quarantineCard() {
  const q = data.quarantine;
  const items = Array.isArray(q?.items) ? q.items : [];
  const sum = q?.summary ?? data.status?.quarantine ?? {};
  const days = data.settings?.quarantineDays ?? 14;
  return h('aside.k-card.k-quar',
    h('div.k-quar-h', icon('archive'), h('h3', 'Quarantine'), h('span.k-sp'),
      h('span.k-muted.k-num', count(sum.count ?? items.length) + ' ' + plural(sum.count ?? items.length, 'item') + ' · ' + size(sum.bytes ?? 0))),
    !q ? loading()
      : !items.length ? h('p.k-muted.k-qempty', 'Nothing set aside. Things you set aside wait here before they are deleted.')
        : h('div.k-qlist', items.map(qItem)),
    h('button.k-quar-f', { type: 'button', onclick: () => openSettings() }, icon('clock', 'k-s'), 'Kept for ' + days + ' days, then deleted for good', h('span.k-sp'), h('span.k-dim', 'Change')));
}

function qItem(it) {
  const home = data.status?.machine?.home;
  const restore = h('button.k-btn.k-sec.k-sm', { type: 'button' }, icon('undo', 'k-s'), 'Put back');
  restore.addEventListener('click', () => busy(restore, async () => {
    await tool('restore', { id: it.id });
    toast('Put back where it was');
    refresh('quarantine', 'findings', 'stats', 'status');
  }));
  const del = confirmButton('Delete', 'Delete for good?', async () => {
    try {
      const r = await tool('empty', { id: it.id });
      toast('Deleted. ' + size(r?.freed ?? it.bytes ?? 0) + ' freed.');
      refresh('quarantine', 'stats', 'status');
    } catch (e) { fail(e); }
  });
  const where = Array.isArray(it.paths) && it.paths[0] ? tidyPath(it.paths[0], home) : '';
  return h('div.k-qitem',
    h('div.k-t', h('b', { title: where || null }, it.title || where || 'Item'),
      h('small.k-num', size(it.bytes ?? 0), ' · ', it.expires ? 'deleted ' + until(it.expires) : 'set aside ' + ago(it.at))),
    h('div.k-qbtns', del, restore));
}

let rerenderFn = null;
function rerender() { rerenderFn?.(); }
