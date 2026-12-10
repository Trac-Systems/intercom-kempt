// Tasks: work the person handed to an agent (CONTRACTS 3). Each task shows where it is (queued, sent, working, done)
// and, per finding, what Kempt itself found when it checked again. Kempt never takes the agent's word for it.
import { h, icon, mount } from '../lib/dom.js';
import { ago, plural, count } from '../lib/fmt.js';
import { busy, toast, empty, pill, ask } from '../lib/ui.js';
import { taskWord, taskLevel, taskOpen, outcomeLine, outcomeWord, TASK_STATES, clock } from '../lib/words.js';
import { tool } from '../api.js';
import { data, watch, refresh } from '../app.js';
import { loading, sectionHead, findingHref, showCopyRequest } from './common.js';

export function render(main) {
  const paint = () => mount(main, view());
  const off = watch(['tasks', 'findings', 'status'], paint);
  paint();
  return off;
}

function view() {
  const tasks = data.tasks;
  if (!tasks) return loading();
  const list = (Array.isArray(tasks) ? tasks : []).filter(t => t && t.id).sort((a, b) => (b.createdAt ?? 0) - (a.createdAt ?? 0));
  const open = list.filter(taskOpen);
  const ended = list.filter(t => !taskOpen(t)).slice(0, 30);
  const hub = data.status?.hub?.connected;
  return h('div.k-stack',
    h('div.k-pagehead', h('h2', open.length ? count(open.length) + ' ' + plural(open.length, 'task') + ' with your agents' : 'Tasks'),
      h('span.k-muted', 'Kempt checks every result itself')),
    !list.length ? h('div.k-card', empty('list', 'No tasks yet', 'Use "Let my agent fix this" on a finding, or pick several in Safety or Space. ' +
      (hub ? 'Kempt sends the task to your agent through AgentHub.' : 'Without AgentHub, Kempt gives you the request to paste into your agent.'))) : null,
    open.length ? h('section.k-stack', sectionHead('Open'), open.map(taskCard)) : null,
    ended.length ? h('section.k-stack', sectionHead('Finished'), ended.map(taskCard)) : null);
}

function steps(t) {
  const at = TASK_STATES.indexOf(t.state);
  if (at < 0) return null;
  return h('ol.k-steps', { 'aria-label': 'Progress' }, TASK_STATES.map((s, i) =>
    h('li', { class: i < at ? 'k-past' : i === at ? 'k-now' : '' }, h('i'), h('span', s === 'queued' ? 'Queued' : s === 'sent' ? 'Sent' : s === 'working' ? 'Working' : 'Checked'))));
}

function waitingLine() {
  return data.status?.hub?.agentsOnline === 0
    ? 'No agent is connected to AgentHub. Open Claude Code and send it any message, or paste the request.'
    : 'An open Claude Code session picks this up within seconds. Codex picks it up the next time it uses AgentHub.';
}

function taskCard(t) {
  const findings = data.findings ?? [];
  const ids = Array.isArray(t.findingIds) ? t.findingIds : [];
  const via = t.sentVia === 'agenthub' ? 'Sent through AgentHub' : 'Copied for your agent';
  const head = t.state === 'done' ? outcomeWord(t) : taskWord(t.state);
  const lvl = taskLevel(t.state, t.outcome);
  const acts = [];
  // Not picked up yet: Claude Code sessions watch the AgentHub inbox (AgentHub 0.2.44), other agents see the task on
  // their next AgentHub call. Say so, and offer the text to paste.
  const waiting = t.state === 'queued' || t.state === 'sent';
  if (waiting || (t.sentVia === 'copy' && taskOpen(t))) acts.push(h('button.k-btn.k-sec.k-sm', { type: 'button', onclick: () => showCopyRequest(t, t.copyText) }, icon('file', 'k-s'), 'Copy request for your agent'));
  if (taskOpen(t)) {
    const c = h('button.k-btn.k-ghost.k-sm', { type: 'button' }, 'Cancel task');
    c.addEventListener('click', () => busy(c, async () => {
      if (!(await ask({ title: 'Cancel "' + (t.title || 'this task') + '"?', text: 'Your agent sees that the task was cancelled. Nothing it already did is undone.', ok: 'Cancel task', cancel: 'Keep it' }))) return;
      await tool('task_cancel', { id: t.id }); toast('Task cancelled'); refresh('tasks', 'status');
    }));
    acts.push(c);
  }
  const shown = ids.slice(0, 12);
  return h('article.k-card.k-pad.k-task', { dataset: { id: t.id } },
    h('div.k-fcard-h', pill(lvl === 'off' ? 'info' : lvl, head), h('span.k-dim', via + ' · ' + ago(t.createdAt)), t.agent ? h('span.k-tag', t.agent) : null),
    h('h3', t.title || 'Task'),
    steps(t),
    waiting && t.sentVia === 'agenthub' ? h('p.k-muted', waitingLine()) : null,
    t.note ? h('p.k-note', { title: 'Written by the agent' }, '“' + t.note + '”') : null,
    h('div.k-tfind', shown.map(id => {
      const f = findings.find(x => x.id === id);
      const [l, words] = outcomeLine(t, id);
      return h('div.k-trow',
        h('span.k-dot.k-' + l),
        f ? h('a.k-t', { href: findingHref(f) }, h('b', f.title)) : h('span.k-t', h('b.k-dim', t.perFinding?.[id] === 'fixed' ? 'Fixed and gone from the list' : 'A finding that is gone now')),
        h('small.k-' + (l === 'off' ? 'muted' : l), words));
    }), ids.length > shown.length ? h('small.k-dim', '+ ' + (ids.length - shown.length) + ' more') : null),
    t.verifiedAt && t.state === 'done' ? h('small.k-muted', icon('check', 'k-xs'), ' Checked by Kempt at ' + clock(t.verifiedAt)) : null,
    acts.length ? h('div.k-acts', acts) : null);
}
