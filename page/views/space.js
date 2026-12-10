// Space: grouped suggestions with sizes and checkboxes, one "Set aside N GB safely", and the quarantine list.
import { h, icon, mount } from '../lib/dom.js';
import { size, count, plural, until, ago, tidyPath } from '../lib/fmt.js';
import { check, toggle, busy, confirmButton, toast, fail, empty, expertTable, pager } from '../lib/ui.js';
import { BATCH, PAGE, windowOf, touch, keepOnly, trimOldest } from '../lib/paging.js';
import { tool } from '../api.js';
import { data, watch, refresh, firstRun, lastCheck, currentJob, startSetAside, inJob, goPage, pageState, fetchPage } from '../app.js';
import { openSettings } from './settings.js';
import { SPACE_GROUPS, groupFor, canSetAside, safeToSetAside, neverTouched, loading, jobCard, fixButtons, handToAgent, factsLine, keepButton } from './common.js';
import { drives, driveRow } from './drives.js';
import { setAsideAway } from '../lib/resources.js';

// Bounded browser state: selection holds at most one set-aside job (500), `seen` the newest 1,000 ids, expanded
// details only rows on screen (25 at most).
const selected = new Map();   // id -> finding the person wants to set aside or hand over
const seen = new Set();       // ids we already applied the default selection to
const open = new Set();       // expanded group ids (8 groups)
const groupAt = new Map();    // group id -> row cursor inside the group
const expertOpen = new Set(); // items showing their expert details
// One page per open group, read from the server with `kinds` (its true size comes from kindCounts). Cleared when
// the Space data changes. At most 8 groups x 25 rows.
const groupPages = new Map(); // group id -> { cursor, rows, total, loading }
let spaceStamp = null;
const SEEN_MAX = 1000, EXPERT_MAX = 25;
let driveAt = 0;
let focusId = null, focusFinding = null;

export function render(main, route) {
  focusId = route.arg;
  focusFinding = null;
  const openFor = f => { if (f) { open.add(groupFor(f, SPACE_GROUPS).id); const list = groupItems(groupFor(f, SPACE_GROUPS)); const i = list.findIndex(x => x.id === f.id); if (i >= 0) groupAt.set(groupFor(f, SPACE_GROUPS).id, Math.floor(i / PAGE) * PAGE); } };
  if (focusId) {
    const f = windowRows().find(x => x.id === focusId);
    if (f) openFor(f);
    else tool('finding', { id: focusId }).then(x => { if (x && x.group === 'space') { focusFinding = x; rerender(); } }).catch(() => {});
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
  const off = watch(['space', 'quarantine', 'settings', 'status', 'jobs', 'registered'], () => { if (focusId && !open.size) openFor(windowRows().find(x => x.id === focusId)); paint(); });
  paint();
  return () => { off(); rerenderFn = null; };
}

const windowRows = () => (Array.isArray(data.space?.rows) ? data.space.rows : []);
const groupItems = g => windowRows().filter(f => groupFor(f, SPACE_GROUPS) === g);
// True group size and bytes from the server (older servers: the window only).
const exactGroups = () => Boolean(data.space?.kindCounts);
const groupTotal = g => exactGroups() ? g.kinds.reduce((n, k) => n + (data.space.kindCounts[k] ?? 0), 0) : groupItems(g).length;
const groupBytes = g => exactGroups() && data.space.kindBytes ? g.kinds.reduce((n, k) => n + (data.space.kindBytes[k] ?? 0), 0) : groupItems(g).reduce((n, f) => n + (f.bytes || 0), 0);
function groupRows(g) {
  if (data.space !== spaceStamp) { groupPages.clear(); spaceStamp = data.space; }
  const cursor = groupAt.get(g.id) ?? 0;
  const local = groupItems(g);
  if (!exactGroups() || groupTotal(g) <= local.length) return windowOf(local, cursor, PAGE);
  const got = groupPages.get(g.id);
  if (!got || got.cursor !== cursor) {
    if (!got?.loading || got.cursor !== cursor) {
      groupPages.set(g.id, { cursor, rows: got?.rows ?? local.slice(cursor, cursor + PAGE), total: groupTotal(g), loading: true });
      fetchPage('all_findings', 'findings', { group: 'space', ignored: false, kinds: g.kinds, limit: PAGE, cursor })
        .then(p => { if (groupPages.get(g.id)?.cursor === cursor) { groupPages.set(g.id, { cursor, rows: p.rows, total: p.total ?? groupTotal(g), loading: false }); rerender(); } })
        .catch(() => { groupPages.delete(g.id); });
    }
  }
  const page = groupPages.get(g.id);
  return { rows: page.rows, total: page.total, cursor };
}

function items() {
  const list = windowRows();
  for (const f of list) {
    if (seen.has(f.id)) { if (selected.has(f.id)) selected.set(f.id, f); continue; }
    touch(seen, f.id, SEEN_MAX);
    if (safeToSetAside(f) && !neverTouched(f)) addPick(f);
  }
  // Everything fits in the window: drop picks that are gone. Otherwise picks on other pages stay.
  if (data.space && data.space.total <= list.length) keepOnly(selected, new Set(list.map(f => f.id)));
  for (const j of Object.values(data.jobs)) if (j.finished && Array.isArray(j.ids)) for (const id of j.ids) selected.delete(id);
  keepOnly(expertOpen, new Set(list.map(f => f.id)));
  trimOldest(expertOpen, EXPERT_MAX);
  return list;
}
const addPick = f => (selected.has(f.id) || selected.size < BATCH.setAside ? (selected.set(f.id, f), true) : false);

function view() {
  if (!data.space) return h('div.k-stack', drivesCard(), loading());
  const list = items();
  // Any item can be picked (for "Let my agent fix"); only items Kempt can move count for "Set aside".
  const pickable = f => !neverTouched(f) && !inJob(f.id);
  const movable = f => canSetAside(f) && pickable(f);
  const picked = [...selected.values()].filter(pickable);
  const chosen = picked.filter(movable);
  const bytes = chosen.reduce((n, f) => n + (f.bytes || 0), 0);
  const job = currentJob('set_aside');
  const running = job && !job.finished;
  const groups = SPACE_GROUPS.map(g => ({ g, items: list.filter(f => groupFor(f, SPACE_GROUPS) === g) })).filter(x => groupTotal(x.g) > 0);
  const S = data.space;

  let left;
  if (!groups.length && !focusFinding) {
    left = h('div.k-card', firstRun()
      ? empty('scan', 'Checking for space…', 'Old builds, caches and logs show up here as Kempt finds them.')
      : lastCheck() ? empty('check', 'Nothing to clear up', 'No old builds, caches or logs worth moving right now.')
        : empty('scan', 'Nothing checked yet', 'Use Check now to look for old builds, caches and logs.'));
  } else {
    const btn = h('button.k-btn.k-go.k-lg', { type: 'button', disabled: !chosen.length || running },
      chosen.length ? 'Set aside ' + size(bytes) + ' safely' : 'Pick something to set aside');
    btn.addEventListener('click', () => startSetAside(chosen));
    const toAgent = picked.slice(0, BATCH.task);
    const agentBtn = picked.length ? h('button.k-btn.k-sec', { type: 'button' }, icon('bot', 'k-s'), 'Let my agent fix ' + count(toAgent.length) + ' ' + plural(toAgent.length, 'item')) : null;
    agentBtn?.addEventListener('click', () => busy(agentBtn, () => handToAgent(toAgent)));
    const days = data.settings?.quarantineDays ?? 14;
    const limits = selected.size >= BATCH.setAside ? 'Up to ' + BATCH.setAside + ' at a time. ' : picked.length > BATCH.task ? 'Your agent gets ' + BATCH.task + ' at a time. ' : '';
    left = h('div.k-stack',
      job ? jobCard(job) : null,
      focusFinding && !list.some(f => f.id === focusFinding.id) ? h('div.k-card.k-groups', h('div.k-gitems', item(focusFinding, pickable(focusFinding)))) : null,
      groups.length ? h('div.k-card.k-groups', groups.map(({ g, items }) => group(g, items, pickable)),
        !exactGroups() && S.total > list.length ? h('div.k-list', pager({ cursor: S.cursor, shown: list.length, total: S.total, next: S.next, limit: pageState('space').limit }, c => { groupAt.clear(); goPage('space', { cursor: c }); }, 'items')) : null) : null,
      h('div.k-card.k-pad.k-actbar.k-sticky',
        h('div', h('b.k-num', size(bytes) + ' · ' + count(chosen.length) + ' ' + plural(chosen.length, 'item') + ' to set aside'),
          h('small.k-muted', limits, picked.length > chosen.length ? (picked.length - chosen.length) + ' more picked for your agent. ' : '', 'Moved to quarantine, not deleted. You can put it back for ' + days + ' days.')),
        h('div.k-actbtns', agentBtn, btn)));
  }
  return h('div.k-stack', drivesCard(), h('div.k-two', left, quarantineCard()));
}

/** Drives: built-in, external, not connected; health; the one question for a new external drive. 20 at a time. */
const DRIVES = 20;
function drivesCard() {
  const list = drives();
  if (!list.length) return null;
  const total = Math.max(list.length, data.status?.vitals?.volumesTotal ?? 0);
  const away = list.filter(v => v.connected === false).length;
  const w = windowOf(list, driveAt, DRIVES);
  driveAt = w.cursor;
  return h('section.k-card.k-pad.k-drives',
    h('div.k-sec-h', h('span.k-label', list.length === 1 ? 'Drive' : 'Drives'),
      h('span.k-dim.k-num', count(total) + (away ? ' · ' + away + ' not connected' : '')),
      h('span.k-sp'),
      list.length > 1 ? h('button.k-more', { type: 'button', onclick: () => openSettings() }, 'Which drives Kempt checks', icon('right', 'k-s')) : null),
    h('div.k-dgrid', w.rows.map(v => driveRow(v))),
    pager({ cursor: w.cursor, shown: w.rows.length, total: w.total, limit: DRIVES }, c => { driveAt = c; rerender(); }, 'drives'),
    total > list.length ? h('small.k-dim', 'Kempt lists the first ' + list.length + '.') : null);
}

function group(g, list, pickable) {
  const can = list.filter(pickable);
  const on = can.filter(f => selected.has(f.id));
  const state = !can.length ? false : on.length === can.length ? true : on.length ? 'part' : false;
  const bytes = groupBytes(g);
  const isOpen = open.has(g.id);
  const flip = () => { isOpen ? open.delete(g.id) : open.add(g.id); rerender(); };
  const summary = summaryFor(g, list);
  const head = h('div.k-ghead', { onclick: flip, role: 'button', tabindex: 0, 'aria-expanded': String(isOpen), onkeydown: e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); flip(); } } },
    can.length ? check(state, v => { for (const f of can) v ? addPick(f) : selected.delete(f.id); rerender(); }, 'Select all ' + g.title) : h('span.k-check.k-none'),
    h('span.k-gicon', icon(g.icon)),
    h('div.k-t', h('b', g.title), h('small', summary)),
    bytes ? h('b.k-num.k-gsize', size(bytes)) : null,
    icon(isOpen ? 'up' : 'down', 'k-s k-dim'));
  if (!isOpen) return h('div.k-group', head);
  const w = groupRows(g);
  return h('div.k-group.k-open', head,
    h('div.k-gitems',
      w.rows.map(f => item(f, pickable(f))),
      g.id === 'agents' ? keptByAgents() : null,
      pager({ cursor: w.cursor, shown: w.rows.length, total: w.total, limit: PAGE }, c => { groupAt.set(g.id, c); rerender(); }, 'items')));
}

/** Agent items still inside their keep time are not findings; say how many and where to see them. */
function keptByAgents() {
  const r = data.registered;
  const rows = Array.isArray(r?.rows) ? r.rows : [];
  const kept = rows.filter(x => x.state !== 'expired').length;
  if (!kept) return null;
  const exact = !(r.total > rows.length);
  return h('a.k-more-row', { href: '#/agents' }, h('span', exact ? kept + ' more ' + (kept === 1 ? 'item agents made is' : 'items agents made are') + ' still in use' : 'More items agents made are still in use'), h('span.k-sp'), h('span', 'See on Agents'));
}

function summaryFor(g, list) {
  const n = groupTotal(g);
  if (n === 1 && list.length === 1) return list[0].title;
  return count(n) + ' ' + plural(n, 'item');
}

function item(f, pickable) {
  const home = data.status?.machine?.home;
  const path = f.paths?.[0];
  const never = neverTouched(f);
  const moving = inJob(f.id);
  // Name the thing first (title), then where it is.
  const own = !canSetAside(f);
  return h('div.k-item' + (never ? '.k-never' : '') + (moving ? '.k-moving' : ''), { dataset: { id: f.id } },
    moving ? h('span.k-spin.k-xs.k-ckspin', { 'aria-label': 'Being set aside' })
      : pickable ? check(selected.has(f.id), v => { v ? addPick(f) || toast('Up to ' + BATCH.setAside + ' at a time.', 'bad') : selected.delete(f.id); rerender(); }, 'Select ' + f.title) : h('span.k-check.k-none'),
    h('div.k-t',
      h('b', f.title || (path ? tidyPath(path, home) : 'Item')),
      never ? h('small', icon('lock', 'k-xs'), ' On your never-touch list. Kempt leaves it alone.')
        : f.detail ? h('small', f.detail) : null,
      factsLine(f, { path: true, bytes: false }),
      own && !never ? h('div.k-acts', fixButtons(f)) : f.kind === 'agent-created' && !never ? h('div.k-acts', keepButton(f)) : null,
      expertOpen.has(f.id) || data.settings?.expertOpen ? expertTable(f.expert, [['paths', f.paths], ['id', f.id], ['first seen', f.since]]) : null),
    data.settings?.expertOpen ? null : h('button.k-tipdot', { type: 'button', 'aria-label': 'Expert details', 'aria-expanded': String(expertOpen.has(f.id)), tip: 'Expert details',
      onclick: () => { expertOpen.has(f.id) ? expertOpen.delete(f.id) : touch(expertOpen, f.id, EXPERT_MAX); rerender(); } }, icon('info', 'k-xs')),
    f.bytes ? h('span.k-num.k-isize', size(f.bytes)) : null,
    path && !own ? h('label.k-never-t', h('span', 'Never touch'), toggle(never, v => setNever(f.paths, v), 'Never touch ' + (f.title || path))) : null);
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
  const items = Array.isArray(q?.rows) ? q.rows : [];
  const sum = q?.summary ?? data.status?.quarantine ?? {};
  const total = sum.count ?? q?.total ?? items.length;
  const days = data.settings?.quarantineDays ?? 14;
  return h('aside.k-card.k-quar',
    h('div.k-quar-h', icon('archive'), h('h3', 'Quarantine'), h('span.k-sp'),
      h('span.k-muted.k-num', count(total) + ' ' + plural(total, 'item') + ' · ' + size(sum.bytes ?? 0))),
    !q ? loading()
      : !items.length ? h('p.k-muted.k-qempty', 'Nothing set aside. Things you set aside wait here before they are deleted.')
        : [h('div.k-qlist', items.map(qItem)), pager({ cursor: q.cursor, shown: items.length, total: q.total, next: q.next, limit: pageState('quarantine').limit }, c => goPage('quarantine', { cursor: c }), 'items')],
    h('button.k-quar-f', { type: 'button', onclick: () => openSettings() }, icon('clock', 'k-s'), 'Kept for ' + days + ' days, then deleted for good', h('span.k-sp'), h('span.k-dim', 'Change')));
}

function qItem(it) {
  const home = data.status?.machine?.home;
  const away = setAsideAway(it);
  if (away) {
    const where = Array.isArray(it.paths) && it.paths[0] ? tidyPath(it.paths[0], home) : '';
    return h('div.k-qitem.k-away',
      h('div.k-t', h('b', { title: where || null }, it.title || where || 'Item'),
        h('small.k-num', size(it.bytes ?? 0), ' · ', away[0]),
        h('small.k-dim', 'The ' + (data.settings?.quarantineDays ?? 14) + ' days wait while the drive is away.')),
      h('div.k-qbtns', h('button.k-btn.k-ghost.k-sm', { type: 'button', disabled: true }, icon('plug', 'k-s'), away[1])));
  }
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
      h('small.k-num', size(it.bytes ?? 0), ' · ', it.expires ? 'deleted ' + until(it.expires) : 'set aside ' + ago(it.at), it.volumeLabel ? ' · ' + (it.location || 'on drive “' + it.volumeLabel + '”') : '')),
    h('div.k-qbtns', del, restore));
}

let rerenderFn = null;
function rerender() { rerenderFn?.(); }
