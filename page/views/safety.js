// Safety: alarms and warnings by kind (packages, secrets, wallets, extensions, agents/MCP, startup). Each card is
// plain text first; the raw facts sit in "Expert details".
import { h, icon, mount } from '../lib/dom.js';
import { ago, plural, things, tidyPath, size, count } from '../lib/fmt.js';
import { pill, busy, toast, empty, expander, expertTable, check, pager } from '../lib/ui.js';
import { BATCH } from '../lib/paging.js';
import { looksTechnical } from '../lib/words.js';
import { tool } from '../api.js';
import { data, watch, load, refresh, firstRun, lastCheck, machine, goPage, pageState } from '../app.js';
import { SAFETY_GROUPS, groupFor, loading, fixButtons, handToAgent, bulkBar, factsLine } from './common.js';

let focusId = null;
let focusFinding = null; // the finding a link points at when it is not in the windows below
let showInfo = false, showHidden = false;
// Picked for "Let my agent fix N items": one task takes at most 200 findings.
const picked = new Map(); // id -> finding
let rerenderFn = null;
const KEYS = ['safety.alarm', 'safety.warn', 'safety.info', 'safety.hidden'];

export function render(main, route) {
  focusId = route.arg;
  focusFinding = null;
  const paint = () => {
    const y = main.parentElement?.scrollTop;
    mount(main, view());
    if (y != null && !focusId) main.parentElement.scrollTop = y;
    if (focusId) {
      const el = main.querySelector('[data-id="' + CSS.escape(focusId) + '"]');
      if (el) { el.scrollIntoView({ block: 'start' }); el.classList.add('k-flash'); focusId = null; }
    }
  };
  rerenderFn = paint;
  const off = watch([...KEYS, 'settings', 'status', 'jobs'], paint, ['safety.alarm', 'safety.warn', 'settings', 'status']);
  if (showInfo) load('safety.info');
  if (showHidden) load('safety.hidden');
  if (focusId) tool('finding', { id: focusId }).then(f => { if (f && f.group !== 'space') { focusFinding = f; if (f.ignored) showHidden = true; rerender(); } }).catch(() => {});
  paint();
  return () => { off(); rerenderFn = null; };
}
const rerender = () => rerenderFn?.();
const rowsOf = key => (Array.isArray(data[key]?.rows) ? data[key].rows : []);

function view() {
  const A = data['safety.alarm'], W = data['safety.warn'];
  if (!A || !W) return loading();
  const counts = A.counts ?? W.counts ?? {};
  const alarms = rowsOf('safety.alarm'), warns = rowsOf('safety.warn');
  const nAlarm = counts.alarm ?? A.total, nWarn = counts.warn ?? W.total;
  const nInfo = counts.info ?? data['safety.info']?.total ?? 0, nHidden = counts.ignored ?? data['safety.hidden']?.total ?? 0;
  const m = machine();
  const inWindows = KEYS.some(k => rowsOf(k).some(f => f.id === focusFinding?.id));
  const pinned = focusFinding && !inWindows ? focusFinding : null;

  let head;
  if (nAlarm) head = h('div.k-pagehead', h('h2', things(nAlarm) + ' ' + plural(nAlarm, 'needs', 'need') + ' you'), nWarn ? h('span.k-muted', 'and ' + things(nWarn) + ' to look at when you have a minute') : null);
  else if (nWarn) head = h('div.k-pagehead', h('h2', things(nWarn) + ' to look at'), h('span.k-muted', 'nothing urgent'));
  else if (firstRun()) head = h('div.k-pagehead', h('h2', 'Checking this ' + m.noun + '…'), h('span.k-muted', 'results appear as they come in'));
  else if (!lastCheck()) head = h('div.k-pagehead', h('h2', 'Nothing checked yet'), h('span.k-muted', 'use Check now to start'));
  else head = h('div.k-pagehead', h('h2', 'Nothing risky found'), h('span.k-muted', 'packages, extensions, agents and startup items look fine'));

  // Picks stay across pages; the windows on screen refresh what is known about them.
  for (const f of [...alarms, ...warns]) if (picked.has(f.id)) picked.set(f.id, f);
  const pickedList = [...picked.values()];
  const fixable = [...alarms, ...warns];
  const full = picked.size >= BATCH.task;
  const allOn = fixable.length > 0 && fixable.every(f => picked.has(f.id));
  const agentBtn = h('button.k-btn.k-sec', { type: 'button' }, icon('bot', 'k-s'), 'Let my agent fix ' + pickedList.length + ' ' + plural(pickedList.length, 'item'));
  agentBtn.addEventListener('click', () => busy(agentBtn, async () => { const t = await handToAgent(pickedList); if (t) { picked.clear(); rerender(); } }));
  const pickAll = v => { for (const f of fixable) { if (!v) picked.delete(f.id); else if (!picked.has(f.id) && picked.size < BATCH.task) picked.set(f.id, f); } rerender(); };
  if (fixable.length > 1) head.append(h('span.k-sp'), h('label.k-pickall', check(allOn ? true : fixable.some(f => picked.has(f.id)) ? 'part' : false, pickAll, 'Pick everything on this page'), h('span', 'Pick all')));

  let first = true;
  const card = f => { const c = findingCard(f, first && f.level === 'alarm', full); first = false; return c; };
  const byKind = list => SAFETY_GROUPS.map(g => ({ g, items: list.filter(f => groupFor(f, SAFETY_GROUPS) === g) })).filter(x => x.items.length);
  const pg = key => { const d = data[key]; return d ? pager({ cursor: d.cursor, shown: d.rows.length, total: d.total, next: d.next, limit: pageState(key).limit }, c => goPage(key, { cursor: c }), 'findings') : null; };
  const fold = (title, n, open, flip, key, body) => h('section.k-stack',
    h('button.k-fold', { type: 'button', onclick: flip }, icon(open ? 'down' : 'right', 'k-s'), h('span', title), h('span.k-dim.k-num', count(n))),
    open ? (data[key] ? [body(), pg(key)] : loading()) : null);

  return h('div.k-stack',
    head,
    pinned ? h('div.k-stack', findingCard(pinned, false, full)) : null,
    alarms.length ? h('div.k-stack', alarms.map(card), pg('safety.alarm')) : null,
    byKind(warns).map(({ g, items }) => h('section.k-stack.k-kind',
      h('div.k-kind-h', icon(g.icon, 'k-s'), h('span.k-label', g.title), h('span.k-dim.k-num', String(items.length))),
      h('div.k-cards', items.map(card)))),
    warns.length ? pg('safety.warn') : null,
    !nAlarm && !nWarn && !firstRun() && lastCheck() ? h('div.k-card', empty('shieldok', 'All clear', 'Kempt keeps checking and tells you when something changes.')) : null,
    nInfo ? fold('Also noted', nInfo, showInfo, () => { showInfo = !showInfo; if (showInfo) load('safety.info'); rerender(); }, 'safety.info',
      () => h('div.k-cards', rowsOf('safety.info').map(card))) : null,
    nHidden ? fold('Hidden by you', nHidden, showHidden, () => { showHidden = !showHidden; if (showHidden) load('safety.hidden'); rerender(); }, 'safety.hidden',
      () => h('div.k-cards', rowsOf('safety.hidden').map(f => findingCard(f, false, full)))) : null,
    bulkBar(pickedList.length, full ? 'Up to ' + BATCH.task + ' at a time.' : 'Your agent gets one task with all of them. Kempt checks the result itself.', agentBtn, () => { picked.clear(); rerender(); }));
}

function findingCard(f, primary, full = false) {
  const home = data.status?.machine?.home;
  const paths = Array.isArray(f.paths) ? f.paths : [];
  const acts = [];
  if (f.ignored) {
    const b = h('button.k-btn.k-sec.k-sm', { type: 'button' }, icon('eye', 'k-s'), 'Show again');
    b.addEventListener('click', () => busy(b, async () => { await tool('unignore', { id: f.id }); toast('Shown again'); refresh('findings', 'status'); }));
    acts.push(b);
  } else {
    acts.push(...fixButtons(f, { primary }));
    const hide = h('button.k-btn.k-ghost.k-sm', { type: 'button' }, icon('eyeoff', 'k-s'), f.level === 'alarm' ? 'I know, hide it' : 'Hide');
    hide.addEventListener('click', () => busy(hide, async () => { await tool('ignore', { id: f.id }); toast('Hidden. Find it again under "Hidden by you".'); refresh('findings', 'status'); }));
    acts.push(hide);
  }
  // Commands are for agents and experts: plain words stay on the card, command lines go to Expert details.
  const tech = looksTechnical(f.fix);
  const canPick = !f.ignored && (f.level === 'alarm' || f.level === 'warn');
  return h('article.k-card.k-fcard.k-lv-' + (f.level || 'info') + (f.ignored ? '.k-ignored' : '') + (picked.has(f.id) ? '.k-picked' : ''), { dataset: { id: f.id } },
    h('div.k-fcard-h', canPick ? (full && !picked.has(f.id) ? null : check(picked.has(f.id), v => { v ? picked.set(f.id, f) : picked.delete(f.id); rerender(); }, 'Pick ' + (f.title || 'this'))) : null,
      pill(f.level), f.since ? h('span.k-dim', 'Found ' + ago(f.since)) : null),
    h('h3', f.title || 'Untitled finding'),
    f.detail ? h('p', f.detail) : null,
    factsLine(f, { path: false }),
    paths.length ? h('ul.k-paths', paths.slice(0, 3).map(p => h('li.k-mono', { title: p }, icon('folder', 'k-xs'), tidyPath(p, home))),
      paths.length > 3 ? h('li.k-dim', '+ ' + (paths.length - 3) + ' more in Expert details') : null) : null,
    f.fix && !tech ? h('div.k-todo', h('span.k-label', 'What to do'), h('p', f.fix)) : null,
    f.fix && tech ? h('p.k-small.k-muted', 'Your agent can do this for you. The exact steps are in Expert details.') : null,
    acts.length ? h('div.k-acts', acts) : null,
    expander('Expert details', () => expertTable(f.expert, [['kind', f.kind], ['check', f.scanner], ['id', f.id], ['first seen', f.since],
      ...(tech ? [['steps', f.fix]] : []), ...(f.howTo ? [['steps for an agent', f.howTo]] : []), ...(paths.length > 3 ? [['paths', paths]] : [])]), !!data.settings?.expertOpen));
}

