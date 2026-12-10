// Agents: who checked in, what they proposed (Accept / Decline), and the house rule that only the person decides.
import { h, icon, mount } from '../lib/dom.js';
import { ago, plural, size, count, tidyPath, isNum } from '../lib/fmt.js';
import { busy, toast, empty, pill } from '../lib/ui.js';
import { tool } from '../api.js';
import { data, watch, refresh } from '../app.js';
import { openSettings } from './settings.js';
import { loading, sectionHead } from './common.js';

const DAY = 24 * 3600_000;
const ACTION = { set_aside: 'Set aside', ignore: 'Hide', fix: 'Fix' };

export function render(main) {
  const paint = () => mount(main, view());
  const off = watch(['agents', 'findings', 'status'], paint);
  paint();
  return off;
}

function initials(name) {
  const w = String(name).replace(/[^A-Za-z0-9 ]+/g, ' ').trim().split(/\s+/).filter(Boolean);
  return (w.length > 1 ? w[0][0] + w[1][0] : String(name).slice(0, 2)).toUpperCase() || '?';
}

function view() {
  const a = data.agents;
  if (!a) return loading();
  const seen = (Array.isArray(a.agents) ? a.agents : []).slice().sort((x, y) => (y.lastSeen ?? 0) - (x.lastSeen ?? 0));
  const key = n => String(n).toLowerCase().split(/[\s-]+/)[0];
  // Agents found installed on the machine that never checked in show up as "Not checked in".
  const quiet = (Array.isArray(a.installed) ? a.installed : []).filter(i => !i.checkedIn && !seen.some(x => key(x.name) === key(i.name))).map(i => ({ name: i.name, lastSeen: null }));
  const agents = [...seen, ...quiet];
  const proposals = Array.isArray(a.proposals) ? a.proposals : [];
  const openP = proposals.filter(p => p.state === 'open').sort((x, y) => (y.at ?? 0) - (x.at ?? 0));
  const decided = proposals.filter(p => p.state !== 'open').sort((x, y) => (y.decided ?? y.at ?? 0) - (x.decided ?? x.at ?? 0)).slice(0, 8);
  const active = agents.filter(x => isNum(x.lastSeen) && Date.now() - x.lastSeen < DAY).length;

  return h('div.k-stack',
    h('div.k-pagehead',
      h('h2', agents.length ? count(agents.length) + ' ' + plural(agents.length, 'agent') + ' on this machine' : 'No agents yet'),
      agents.length ? h('span.k-muted', active + ' checked in today') : null,
      h('span.k-sp'),
      h('button.k-btn.k-sec.k-sm', { type: 'button', onclick: () => openSettings() }, icon('sliders', 'k-s'), 'Settings')),
    openP.length ? h('section.k-card.k-list',
      sectionHead('Waiting for you', h('span.k-dim.k-num', String(openP.length))),
      openP.map(proposal)) : null,
    h('section.k-card.k-list',
      agents.length ? agents.map(agentRow)
        : empty('bot', 'No agent has checked in', 'Agents that use Kempt through AgentHub check in here before they work.')),
    decided.length ? h('section.k-card.k-list',
      sectionHead('Decided'),
      decided.map(p => h('div.k-row.k-quiet',
        h('div.k-t', h('b', proposalTitle(p)), h('small', 'By ' + (p.by || 'an agent') + ' · ' + ago(p.decided ?? p.at))),
        p.state === 'accepted' ? pill('ok', 'Accepted') : pill('info', 'Declined')))) : null,
    h('div.k-rule', icon('lock', 'k-s'),
      h('p', h('b', 'Agents can report, never decide. '), 'No agent can set something aside, add to the never-touch list or hide a finding. Only you can, here.')));
}

function agentRow(ag) {
  const recent = isNum(ag.lastSeen) && Date.now() - ag.lastSeen < DAY;
  const home = data.status?.machine?.home;
  const bits = [];
  if (ag.workdir) bits.push(h('span.k-mono.k-ellipsis', { title: ag.workdir }, icon('folder', 'k-xs'), ' ' + tidyPath(ag.workdir, home)));
  if (isNum(ag.first) && ag.first !== ag.lastSeen) bits.push(h('span', 'First seen ' + ago(ag.first)));
  return h('div.k-row.k-agentrow',
    h('span.k-agent', initials(ag.name), h('span.k-dot.' + (recent ? 'k-ok' : 'k-off'))),
    h('div.k-t',
      h('b', ag.name, ag.client && ag.client.replace(/[^a-z0-9]/gi, '').toLowerCase() !== String(ag.name).replace(/[^a-z0-9]/gi, '').toLowerCase() ? h('span.k-tag', ag.client) : null),
      bits.length ? h('small.k-meta', bits) : null),
    h('div.k-v', h('small', { tip: isNum(ag.pid) ? 'Process ' + ag.pid : null }, ag.lastSeen ? 'Checked in ' + ago(ag.lastSeen) : 'Not checked in')));
}

function findingFor(p) { return (data.findings ?? []).find(f => f.id === p.findingId) ?? null; }
function proposalTitle(p) {
  const f = findingFor(p);
  return (ACTION[p.action] ?? 'Act on') + ': ' + (f?.title ?? 'a finding that is gone now');
}

function proposal(p) {
  const f = findingFor(p);
  const accept = h('button.k-btn.k-sec.k-sm', { type: 'button', disabled: !f && p.action !== 'fix' }, icon('check', 'k-s'), p.action === 'fix' ? 'Done' : 'Accept');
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
