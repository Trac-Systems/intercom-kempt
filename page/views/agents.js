// Agents: every agent Kempt found, whether it checks in, and the ONE next step to get it there (CONTRACTS 6);
// what agents proposed (Accept / Decline), and the house rule that only the person decides.
import { h, icon, mount } from '../lib/dom.js';
import { ago, plural, size, count, tidyPath, isNum, dayMonth } from '../lib/fmt.js';
import { busy, toast, empty, pill, ask, copy, tipDot, pager, searchBox } from '../lib/ui.js';
import { PAGE, windowOf } from '../lib/paging.js';
import { agentState, RULE_TEXT } from '../lib/words.js';
import { tool } from '../api.js';
import { data, watch, refresh, machine, goPage, pageState } from '../app.js';
import { openSettings } from './settings.js';
import { loading, sectionHead, keepButton, runAction, findingHref, lookupFinding } from './common.js';

const DAY = 24 * 3600_000;
const ACTION = { set_aside: 'Set aside', ignore: 'Hide', fix: 'Fix' };

// The roster shows 25 agents at a time; search narrows check-ins on the server and known agents here.
let rosterAt = 0;
let search = null;
export function render(main) {
  search = searchBox(pageState('agents').query, q => { rosterAt = 0; goPage('agents', { query: q }); }, 'Search agents');
  const paint = () => {
    const had = document.activeElement === search;
    mount(main, view());
    if (had) search.focus();
  };
  rerender = paint;
  const off = watch(['agents', 'agentsDecided', 'findings', 'status', 'registered'], paint);
  paint();
  return () => { off(); rerender = () => {}; };
}
let rerender = () => {};

function initials(name) {
  const w = String(name).replace(/[^A-Za-z0-9 ]+/g, ' ').trim().split(/\s+/).filter(Boolean);
  return (w.length > 1 ? w[0][0] + w[1][0] : String(name).slice(0, 2)).toUpperCase() || '?';
}

const norm = n => String(n ?? '').toLowerCase().replace(/[^a-z0-9]/g, '');
const firstWord = n => String(n ?? '').toLowerCase().split(/[\s-]+/)[0];

/** Every agent Kempt found (inventory) merged with every agent that checked in. */
function roster(a) {
  const seen = Array.isArray(a.agents) ? a.agents : [];
  const found = (Array.isArray(a.installed) ? a.installed : []).filter(x => x && x.name);
  const out = found.map(i => {
    const s = seen.find(x => norm(x.name) === norm(i.name) || (i.id && norm(x.client) === norm(i.id)))
      ?? seen.find(x => firstWord(x.name) === firstWord(i.name) && !found.some(o => o !== i && firstWord(o.name) === firstWord(i.name)));
    const last = Math.max(isNum(i.checkedIn) ? i.checkedIn : 0, isNum(i.lastSeen) ? i.lastSeen : 0, isNum(s?.lastSeen) ? s.lastSeen : 0);
    return { ...s, ...i, id: i.id ?? norm(i.name), lastSeen: last || null, seen: s ?? null };
  });
  for (const s of seen) if (!out.some(x => x.seen === s)) out.push({ ...s, id: s.client ?? norm(s.name), known: true, hub: 'connected', seen: s });
  for (const u of Array.isArray(a.unknown) ? a.unknown : []) out.push({ name: u.name || u.folder, id: 'unknown:' + (u.folder ?? u.name), known: false, folder: u.folder, files: u.files });
  const q = String(pageState('agents').query ?? '').toLowerCase();
  const order = { 'hub-only': 0, 'no-hub': 1, 'checks-in': 2, unknown: 3 };
  return out.filter(x => !q || String(x.name ?? '').toLowerCase().includes(q)).map(x => ({ ...x, state: agentState(x) })).sort((x, y) => order[x.state[0]] - order[y.state[0]] || (y.lastSeen ?? 0) - (x.lastSeen ?? 0));
}

function view() {
  const a = data.agents;
  if (!a) return loading();
  const agents = roster(a);
  const seen = Array.isArray(a.agents) ? a.agents.length : 0;
  // Check-ins the server did not send (past the first 100) still count.
  const nAgents = agents.length + Math.max(0, (Number.isSafeInteger(a.total) ? a.total : seen) - seen);
  const w = windowOf(agents, rosterAt, PAGE);
  rosterAt = w.cursor;
  const proposals = Array.isArray(a.proposals) ? a.proposals : [];
  const openP = proposals.filter(p => p.state === 'open').sort((x, y) => (y.at ?? 0) - (x.at ?? 0)).slice(0, PAGE);
  const nOpen = Number.isSafeInteger(a.proposalsTotal) ? a.proposalsTotal : openP.length;
  const pAt = pageState('agents').proposalCursor;
  const decided = (Array.isArray(data.agentsDecided?.proposals) ? data.agentsDecided.proposals : []).filter(p => p.state !== 'open').slice(0, 8);
  const checking = agents.filter(x => x.state[0] === 'checks-in').length + (nAgents - agents.length);
  const todo = agents.filter(x => x.state[0] === 'hub-only' || x.state[0] === 'no-hub').length;
  const openTasks = data.status?.tasks?.open ?? 0;
  const query = pageState('agents').query;
  recommendedUsed = false;

  return h('div.k-stack',
    h('div.k-pagehead',
      h('h2', nAgents || query ? count(nAgents) + ' ' + plural(nAgents, 'agent') + (query ? '' : ' on this ' + machine().noun) : 'No agents found yet'),
      agents.length ? h('span.k-muted', checking + ' ' + plural(checking, 'checks', 'check') + ' in with Kempt') : null,
      h('span.k-sp'),
      h('button.k-btn.k-sec.k-sm', { type: 'button', onclick: () => openSettings() }, icon('sliders', 'k-s'), 'Settings')),
    todo ? h('div.k-card.k-pad.k-explain',
      icon('info', 'k-s k-dim'),
      h('div', h('b', 'Why check in? '), 'An agent that checks in sees what Kempt found, checks packages before adding them, never deletes things itself, and picks up the tasks you hand over. Each agent below shows the one step that gets it there.')) : null,
    openP.length ? h('section.k-card.k-list',
      sectionHead('Waiting for you', h('span.k-dim.k-num', count(nOpen))),
      openP.map(proposal),
      pager({ cursor: pAt, shown: openP.length, total: nOpen, next: a.proposalsNext, limit: PAGE }, c => goPage('agents', { proposalCursor: c }), 'proposals')) : null,
    h('section.k-card.k-list.k-agentlist',
      nAgents > PAGE || query ? h('div.k-sec-h', h('span.k-sp'), search) : null,
      w.rows.length ? w.rows.map(agentRow)
        : query ? h('p.k-muted.k-pad', 'No agent matches.')
          : empty('bot', 'No agent found on this ' + machine().noun, 'Kempt looks for Claude Code, Codex, Gemini CLI, Hermes, Cursor and many more. When one is installed it shows up here with the step to connect it.'),
      pager({ cursor: w.cursor, shown: w.rows.length, total: w.total, limit: PAGE }, c => { rosterAt = c; rerender(); }, 'agents')),
    createdByAgents(),
    promptsCard(),
    h('a.k-card.k-pad.k-row.k-link.k-taskslink', { href: '#/tasks' }, h('span.k-gicon', icon('list')),
      h('div.k-t', h('b', 'Tasks you handed to agents'), h('small', openTasks ? openTasks + ' open · Kempt checks every result itself' : 'None open. Use "Let my agent fix this" on any finding.')), icon('right', 'k-s k-dim')),
    decided.length ? h('section.k-card.k-list',
      sectionHead('Decided'),
      decided.map(p => h('div.k-row.k-quiet',
        h('div.k-t', h('b', proposalTitle(p)), h('small', 'By ' + (p.by || 'an agent') + ' · ' + ago(p.decided ?? p.at))),
        p.state === 'accepted' ? pill('ok', 'Accepted') : pill('info', 'Declined')))) : null,
    h('div.k-rule', icon('lock', 'k-s'),
      h('p', h('b', 'Agents can report, never decide. '), 'No agent can set something aside, add to the never-touch list or hide a finding. Only you can, here.')));
}

let recommendedUsed = false;
/** The ONE recommended button on this screen gets the gradient; every other next step is a plain button. */
function stepBtn(label, ic, run) {
  const cls = recommendedUsed ? 'k-sec' : 'k-go';
  recommendedUsed = true;
  const b = h('button.k-btn.k-sm.' + cls, { type: 'button' }, icon(ic, 'k-s'), label);
  b.addEventListener('click', () => busy(b, run));
  return b;
}
const promptText = () => (typeof data.agents?.prompt === 'string' && data.agents.prompt) || RULE_TEXT;
const promptBtn = () => h('button.k-btn.k-ghost.k-sm', { type: 'button', onclick: () => copy(promptText()) }, icon('file', 'k-s'), 'Copy prompt');
const KIND = { file: 'file', folder: 'folder', worktree: 'worktree', branch: 'branch', container: 'container', process: 'process', watcher: 'file watcher', server: 'server' };
const keepWords = item => item.keptByOwner ? 'Kept by you' : item.keepWhile === 'session' ? 'Kept while its session runs' : 'Kept until ' + dayMonth(Date.parse(item.keepUntil));
/** Things agents made and registered with Kempt: what, which agent, when, how big; Keep or Set aside once it is due. */
function createdByAgents() {
  const r = data.registered;
  const items = Array.isArray(r?.rows) ? r.rows : [];
  if (!items.length) return null;
  const home = data.status?.machine?.home;
  const due = items.filter(x => x.state === 'expired').length;
  const total = Number.isSafeInteger(r.total) ? r.total : items.length;
  return h('section.k-card.k-list.k-made',
    sectionHead('Created by agents', h('span.k-dim.k-num', count(total) + (due && total <= items.length ? ' · ' + due + ' ready for review' : ''))),
    items.map(item => {
      const expired = item.state === 'expired';
      const f = item.findingId ? lookupFinding(item.findingId).f : null;
      const bytes = f?.bytes || (isNum(item.bytes) ? item.bytes : 0);
      const bits = [item.agent || 'An agent', KIND[item.kind] ?? item.kind, 'made ' + ago(item.createdAt)];
      if (bytes) bits.push(size(bytes));
      if (item.pid) bits.push('process ' + item.pid);
      const acts = [];
      if (expired && f) {
        acts.push(keepButton(f));
        const q = f.actions?.find(a => a.id === 'quarantine');
        if (q) { const b = h('button.k-btn.k-sec.k-sm', { type: 'button' }, icon('archive', 'k-s'), 'Set aside'); b.addEventListener('click', () => busy(b, () => runAction(f, q))); acts.push(b); }
        else acts.push(h('a.k-btn.k-ghost.k-sm', { href: findingHref(f) }, 'Review'));
      } else if (expired && item.findingId) acts.push(h('a.k-btn.k-ghost.k-sm', { href: findingHref({ id: item.findingId, group: 'space' }) }, 'Review'));
      return h('div.k-row.k-madeitem',
        h('div.k-t', h('b', item.purpose || 'Untitled item'), h('small.k-num', bits.join(' · ')),
          item.path ? h('small.k-mono.k-ellipsis', { title: item.path }, tidyPath(item.path, home)) : null,
          acts.length ? h('div.k-acts', acts) : null),
        pill(expired ? 'warn' : 'ok', expired ? (f ? 'Past its end date' : 'Ended') : keepWords(item)));
    }),
    pager({ cursor: r.cursor, shown: items.length, total, next: r.next, limit: pageState('registered').limit }, c => goPage('registered', { cursor: c }), 'items'));
}

// MCP prompts agents can run (CONTRACTS / helper C). Plain names; the text is what an agent reads.
const PROMPT_WORDS = {
  session_start: 'Start of a session', before_install: 'Before adding a package or MCP server', session_end: 'End of a session',
  health_review: 'Health check of this computer', work_tasks: 'Work through handed-over tasks', start: 'Community review (scheduled)',
};
function promptsCard() {
  const list = Array.isArray(data.agents?.prompts) ? data.agents.prompts.filter(p => p && p.name && p.text) : [];
  if (!list.length) return null;
  return h('section.k-card.k-list.k-prompts',
    sectionHead('Prompts for your agents', tipDot('Agents that support MCP prompts list these by name, for example /' + list[0].name + '. In any other agent, copy the text and paste it into the chat.')),
    list.map(p => {
      const short = String(p.name).replace(/^kempt_/u, '');
      const pre = h('pre.k-copytext.k-ptext', p.text);
      const d = h('details.k-pdetails', h('summary', 'Show the text'), pre);
      return h('div.k-row.k-prompt',
        h('div.k-t', h('b', PROMPT_WORDS[short] ?? short.replace(/_/gu, ' ')), h('small', p.description || ''), h('small.k-mono.k-dim', p.name), d),
        h('button.k-btn.k-ghost.k-sm', { type: 'button', onclick: () => copy(p.text, pre) }, icon('file', 'k-s'), 'Copy'));
    }));
}

/** "Registered 2 things it made · 1 ready for review" for one agent. */
function registrations(ag) {
  const items = Array.isArray(data.registered?.rows) ? data.registered.rows : [];
  const mine = items.filter(x => norm(x.agent) === norm(ag.name) || (ag.id && norm(x.agent) === norm(ag.id)));
  if (!mine.length) return null;
  const due = mine.filter(x => x.state === 'expired').length;
  return h('small', icon('box', 'k-xs k-dim'), ' Registered ' + mine.length + ' ' + plural(mine.length, 'thing') + ' it made' + (due ? ' · ' + due + ' ready for review' : ' · all still in use'));
}

function agentRow(ag) {
  const home = data.status?.machine?.home;
  const [key, words, level] = ag.state;
  const rule = ag.rule && typeof ag.rule === 'object' ? ag.rule : null;
  const hook = ag.hook && typeof ag.hook === 'object' ? ag.hook : null;
  const lines = [], acts = [];
  if (key === 'checks-in') {
    const bits = ['Last check-in ' + ago(ag.lastSeen)];
    if (ag.seen?.workdir) bits.push(tidyPath(ag.seen.workdir, home));
    lines.push(h('small.k-num', bits.join(' · ')));
    if (rule?.added) lines.push(h('small', icon('check', 'k-xs k-ok'), ' Kempt rule in ', h('span.k-mono', tidyPath(rule.file, home))));
    if (hook?.supported && !hook.added) acts.push(h('button.k-btn.k-ghost.k-sm', { type: 'button', onclick: e => busy(e.currentTarget, () => addHook(ag)) }, icon('startup', 'k-s'), 'Add start check'));
  } else if (key === 'hub-only') {
    if (rule?.added) {
      lines.push(h('small', 'Kempt rule added to ', h('span.k-mono', tidyPath(rule.file, home)), rule.at ? ' ' + ago(rule.at) : '', '. It checks in from its next session.'));
    } else if (rule?.file) {
      lines.push(h('small', 'Next step: add a short Kempt rule to ', h('span.k-mono', tidyPath(rule.file, home)), ', the instructions it reads at every start.'));
      acts.push(stepBtn('Add Kempt rule', 'plus', () => addRule(ag)));
    } else {
      lines.push(h('small', 'It has no global instructions file Kempt can add to. Paste the prompt into it once instead.'));
    }
    if (hook?.supported && !hook.added) acts.push(h('button.k-btn.k-sec.k-sm', { type: 'button', onclick: e => busy(e.currentTarget, () => addHook(ag)) }, icon('startup', 'k-s'), 'Add start check'));
  } else if (key === 'no-hub') {
    const cmd = ag.connect?.command;
    lines.push(h('small', 'AgentHub does not reach this agent yet, so it cannot talk to Kempt. Connect it once in AgentHub:'));
    if (cmd) lines.push(h('div.k-cmd', h('code.k-mono', cmd), h('button.k-ib', { type: 'button', 'aria-label': 'Copy command', tip: 'Copy', onclick: () => copy(cmd) }, icon('file', 'k-s'))));
    const url = ag.connect?.url ?? data.status?.hub?.links?.agents;
    if (url) acts.push(h('a.k-btn.k-sec.k-sm', { href: url, target: '_top' }, icon('ext', 'k-s'), 'Connect in AgentHub'));
  } else {
    lines.push(h('small', 'Kempt found ', h('span.k-mono', tidyPath(ag.folder || '', home)), ag.files?.length ? ' with ' + ag.files.slice(0, 3).join(', ') : '', '. It does not know this agent yet, so it does not check it.'));
  }
  if (key !== 'unknown') { const r = registrations(ag); if (r) lines.push(r); acts.push(promptBtn()); }
  if (rule?.added) acts.push(h('button.k-btn.k-ghost.k-sm', { type: 'button', onclick: e => busy(e.currentTarget, () => removeRule(ag)) }, 'Remove rule'));
  if (hook?.added) acts.push(h('button.k-btn.k-ghost.k-sm', { type: 'button', onclick: e => busy(e.currentTarget, () => removeHook(ag)) }, 'Remove start check'));
  const recent = key === 'checks-in';
  return h('div.k-row.k-agentrow', { dataset: { agent: ag.id } },
    h('span.k-agent', initials(ag.name), h('span.k-dot.' + (recent ? 'k-ok' : 'k-off'))),
    h('div.k-t',
      h('b', ag.name, ag.client && norm(ag.client) !== norm(ag.name) ? h('span.k-tag', ag.client) : null),
      h('div.k-agentstate', pill(level, words)),
      lines,
      acts.length ? h('div.k-acts', acts) : null));
}

async function addRule(ag) {
  const home = data.status?.machine?.home;
  const pv = await tool('agent_rule_preview', { agent: ag.id });
  const file = pv?.file ?? ag.rule?.file ?? '';
  const ok = await ask({
    title: 'Add the Kempt rule to ' + ag.name + '?',
    text: 'Kempt adds this block at the end of ' + tidyPath(file, home) + '. It keeps a copy of the file first, and Remove rule takes the block out again.',
    body: h('pre.k-copytext', pv?.text || RULE_TEXT), ok: 'Add rule',
  });
  if (!ok) return;
  await tool('agent_rule_add', { agent: ag.id });
  toast('Rule added. ' + ag.name + ' checks in from its next session.');
  refresh('agents');
}
async function removeRule(ag) {
  const home = data.status?.machine?.home;
  if (!(await ask({ title: 'Remove the Kempt rule from ' + ag.name + '?', text: 'Kempt takes its marked block out of ' + tidyPath(ag.rule?.file ?? '', home) + '. Nothing else in the file changes.', ok: 'Remove rule' }))) return;
  await tool('agent_rule_remove', { agent: ag.id });
  toast('Rule removed from ' + ag.name);
  refresh('agents');
}
async function addHook(ag) {
  const home = data.status?.machine?.home;
  const cmd = ag.hook?.command ?? 'kempt check-in --agent ' + ag.id;
  const ok = await ask({
    title: 'Add a start check to ' + ag.name + '?',
    text: 'At the start of every session ' + ag.name + ' runs this command' + (ag.hook?.file ? ' (a ' + (ag.hook.kind || 'start') + ' hook in ' + tidyPath(ag.hook.file, home) + ')' : '') + '. It prints what Kempt found into the session and records the check-in. Remove start check takes it out again.',
    body: h('pre.k-copytext', cmd), ok: 'Add start check',
  });
  if (!ok) return;
  await tool('agent_hook_add', { agent: ag.id });
  toast('Start check added to ' + ag.name);
  refresh('agents');
}
async function removeHook(ag) {
  if (!(await ask({ title: 'Remove the start check from ' + ag.name + '?', text: 'Kempt takes out only the hook it added.', ok: 'Remove start check' }))) return;
  await tool('agent_hook_remove', { agent: ag.id });
  toast('Start check removed from ' + ag.name);
  refresh('agents');
}

function findingFor(p) { return lookupFinding(p.findingId).f; }
function proposalTitle(p) {
  const f = findingFor(p);
  return (ACTION[p.action] ?? 'Act on') + ': ' + (f?.title ?? (lookupFinding(p.findingId).gone ? 'a finding that is gone now' : 'a finding Kempt found'));
}

function proposal(p) {
  const f = findingFor(p);
  const accept = h('button.k-btn.k-sec.k-sm', { type: 'button', disabled: !f && p.action !== 'fix' && lookupFinding(p.findingId).gone }, icon('check', 'k-s'), p.action === 'fix' ? 'Done' : 'Accept');
  const decline = h('button.k-btn.k-ghost.k-sm', { type: 'button' }, 'Decline');
  accept.addEventListener('click', () => busy(accept, async () => {
    // The server carries out the accepted action and records the decision in one step.
    await tool('decide', { id: p.id, accept: true });
    toast(p.action === 'set_aside' ? 'Set aside. You can put it back from Space.' : p.action === 'ignore' ? 'Hidden' : 'Marked as done');
    refresh('agents', 'findings', 'quarantine', 'stats', 'status');
  }));
  decline.addEventListener('click', () => busy(decline, async () => {
    await tool('decide', { id: p.id, accept: false });
    toast('Declined');
    refresh('agents', 'status');
  }));
  return h('div.k-row.k-prop',
    h('span.k-agent', initials(p.by || 'agent')),
    h('div.k-t',
      h('b', proposalTitle(p)),
      h('small', (p.by || 'An agent') + ' · ' + ago(p.at) + (f?.bytes ? ' · ' + size(f.bytes) : '')),
      p.note ? h('small.k-note', { title: 'Written by the agent' }, '“' + p.note + '”') : null,
      f ? h('a.k-more', { href: '#/' + (f.group === 'space' ? 'space' : 'safety') + '/' + encodeURIComponent(f.id) }, 'See the finding', icon('right', 'k-xs')) : null),
    h('div.k-qbtns', decline, accept));
}
