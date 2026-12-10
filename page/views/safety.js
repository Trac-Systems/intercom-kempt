// Safety: alarms and warnings by kind (packages, secrets, wallets, extensions, agents/MCP, startup). Each card is
// plain text first; the raw facts sit in "Expert details".
import { h, icon, mount } from '../lib/dom.js';
import { ago, plural, things, tidyPath, size } from '../lib/fmt.js';
import { pill, busy, toast, empty, expander, expertTable, check } from '../lib/ui.js';
import { looksTechnical } from '../lib/words.js';
import { tool } from '../api.js';
import { data, watch, visible, refresh, firstRun, lastCheck, machine } from '../app.js';
import { SAFETY_GROUPS, groupFor, loading, fixButtons, handToAgent, bulkBar, factsLine } from './common.js';

let focusId = null;
let showInfo = false, showHidden = false;
const picked = new Set(); // finding ids picked for "Let my agent fix N items"
let rerenderFn = null;

export function render(main, route) {
  focusId = route.arg;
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
  const off = watch(['findings', 'settings', 'status', 'jobs'], paint);
  paint();
  return () => { off(); rerenderFn = null; };
}
const rerender = () => rerenderFn?.();

function view() {
  if (!data.findings) return loading();
  const all = (data.findings ?? []).filter(f => f && f.group !== 'space');
  const shown = visible(all);
  const alarms = shown.filter(f => f.level === 'alarm');
  const warns = shown.filter(f => f.level === 'warn');
  const infos = shown.filter(f => f.level === 'info' || f.level === 'ok');
  const hidden = all.filter(f => f.ignored);
  const m = machine();
  if (focusId) {
    const f = all.find(x => x.id === focusId);
    if (f?.ignored) showHidden = true;
    if (f && (f.level === 'info' || f.level === 'ok')) showInfo = true;
  }

  let head;
  if (alarms.length) head = h('div.k-pagehead', h('h2', things(alarms.length) + ' ' + plural(alarms.length, 'needs', 'need') + ' you'), warns.length ? h('span.k-muted', 'and ' + things(warns.length) + ' to look at when you have a minute') : null);
  else if (warns.length) head = h('div.k-pagehead', h('h2', things(warns.length) + ' to look at'), h('span.k-muted', 'nothing urgent'));
  else if (firstRun()) head = h('div.k-pagehead', h('h2', 'Checking this ' + m.noun + '…'), h('span.k-muted', 'results appear as they come in'));
  else if (!lastCheck()) head = h('div.k-pagehead', h('h2', 'Nothing checked yet'), h('span.k-muted', 'use Check now to start'));
  else head = h('div.k-pagehead', h('h2', 'Nothing risky found'), h('span.k-muted', 'packages, extensions, agents and startup items look fine'));

  const ids = new Set(shown.map(f => f.id));
  for (const id of [...picked]) if (!ids.has(id)) picked.delete(id);
  const pickedList = shown.filter(f => picked.has(f.id));
  const fixable = [...alarms, ...warns];
  const allOn = fixable.length > 0 && fixable.every(f => picked.has(f.id));
  const agentBtn = h('button.k-btn.k-sec', { type: 'button' }, icon('bot', 'k-s'), 'Let my agent fix ' + pickedList.length + ' ' + plural(pickedList.length, 'item'));
  agentBtn.addEventListener('click', () => busy(agentBtn, async () => { const t = await handToAgent(pickedList); if (t) { picked.clear(); rerender(); } }));
  if (fixable.length > 1) head.append(h('span.k-sp'), h('label.k-pickall', check(allOn ? true : pickedList.length ? 'part' : false, v => { for (const f of fixable) v ? picked.add(f.id) : picked.delete(f.id); rerender(); }, 'Pick everything to look at'), h('span', 'Pick all')));

  let first = true;
  const card = f => { const c = findingCard(f, first && f.level === 'alarm'); first = false; return c; };
  const byKind = list => SAFETY_GROUPS.map(g => ({ g, items: list.filter(f => groupFor(f, SAFETY_GROUPS) === g) })).filter(x => x.items.length);

  return h('div.k-stack',
    head,
    alarms.length ? h('div.k-stack', alarms.map(card)) : null,
    byKind(warns).map(({ g, items }) => h('section.k-stack.k-kind',
      h('div.k-kind-h', icon(g.icon, 'k-s'), h('span.k-label', g.title), h('span.k-dim.k-num', String(items.length))),
      h('div.k-cards', items.map(card)))),
    !alarms.length && !warns.length && !firstRun() && lastCheck() ? h('div.k-card', empty('shieldok', 'All clear', 'Kempt keeps checking and tells you when something changes.')) : null,
    infos.length ? h('section.k-stack',
      h('button.k-fold', { type: 'button', onclick: () => { showInfo = !showInfo; rerender(); } }, icon(showInfo ? 'down' : 'right', 'k-s'),
        h('span', 'Also noted'), h('span.k-dim.k-num', String(infos.length))),
      showInfo ? h('div.k-cards', infos.map(card)) : null) : null,
    hidden.length ? h('section.k-stack',
      h('button.k-fold', { type: 'button', onclick: () => { showHidden = !showHidden; rerender(); } }, icon(showHidden ? 'down' : 'right', 'k-s'),
        h('span', 'Hidden by you'), h('span.k-dim.k-num', String(hidden.length))),
      showHidden ? h('div.k-cards', hidden.map(f => findingCard(f, false))) : null) : null,
    bulkBar(pickedList.length, 'Your agent gets one task with all of them. Kempt checks the result itself.', agentBtn, () => { picked.clear(); rerender(); }));
}

function findingCard(f, primary) {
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
    h('div.k-fcard-h', canPick ? check(picked.has(f.id), v => { v ? picked.add(f.id) : picked.delete(f.id); rerender(); }, 'Pick ' + (f.title || 'this')) : null,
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

