// Computers: this one plus the ones paired in AgentHub (CONTRACTS 7). Each runs its own Kempt; the hub carries a short
// summary (verdict, disks, memory, alerts). A computer that has been quiet for over an hour is itself a warning.
import { h, icon, mount } from '../lib/dom.js';
import { size, plural, count, isNum, pressure, mainVolume, machineNoun, osName } from '../lib/fmt.js';
import { pill, busy, toast } from '../lib/ui.js';
import { seenState, clock } from '../lib/words.js';
import { tool } from '../api.js';
import { data, watch, machine, refresh } from '../app.js';
import { loading } from './common.js';

export function render(main) {
  const paint = () => mount(main, view());
  const off = watch(['machines', 'status'], paint);
  paint();
  return off;
}

/** This computer's summary, from the machines tool or built from status. */
function selfCard() {
  const st = data.status ?? {};
  const s = data.machines?.self?.summary;
  if (s) return { ...data.machines.self, self: true, lastSeen: Date.now() };
  const vols = Array.isArray(st.vitals?.volumes) ? st.vitals.volumes : [];
  return {
    self: true, name: st.machine?.name || 'This computer', os: st.machine?.os, lastSeen: Date.now(),
    summary: {
      verdict: st.verdict ?? 'ok', counts: st.counts ?? {},
      disks: vols.map(v => ({ label: v.label || v.mount, freeBytes: v.free, totalBytes: v.total, daysToFull: isNum(v.ttfHours) ? v.ttfHours / 24 : null })),
      memory: { pressure: st.vitals?.memory?.pressure ?? 'ok' }, alerts: [],
    },
  };
}

function view() {
  const m = data.machines;
  if (!m && !data.status) return loading();
  const others = Array.isArray(m?.machines) ? m.machines.filter(x => x && x.id) : [];
  const hub = !!(m?.hub ?? data.status?.hub?.connected);
  const quiet = others.filter(x => seenState(x.lastSeen)[1] === 'warn').length;
  return h('div.k-stack',
    h('div.k-pagehead', h('h2', others.length ? count(others.length + 1) + ' computers' : 'Your computers'),
      h('span.k-muted', others.length ? (quiet ? quiet + ' not seen for a while' : 'all seen in the last hour') : 'Kempt checks only the computer it runs on')),
    h('section.k-cards.k-pcs', computerCard(selfCard()), others.map(computerCard), addCard(hub, !others.length)));
}

function computerCard(c) {
  const s = c.summary && typeof c.summary === 'object' ? c.summary : {};
  const [seen, seenLvl] = c.self ? ['This computer, now', 'ok'] : seenState(c.lastSeen);
  const verdict = s.verdict === 'alarm' ? pill('alarm', 'Needs you') : s.verdict === 'warn' ? pill('warn', 'Something to look at') : pill('ok', 'Fine');
  const counts = s.counts ?? {};
  const disks = Array.isArray(s.disks) ? s.disks.filter(d => d && isNum(d.totalBytes) && d.totalBytes > 0) : [];
  const [mem, memLvl] = pressure(s.memory?.pressure);
  const alerts = Array.isArray(s.alerts) ? s.alerts.slice(0, 5) : [];
  const ic = c.os === 'darwin' ? 'laptop' : c.os === 'linux' ? 'server' : 'monitor';
  return h('article.k-card.k-pad.k-pc' + (seenLvl === 'warn' ? '.k-quiet-pc' : ''), { dataset: { id: c.id ?? 'self' } },
    h('div.k-pc-h', h('span.k-gicon', icon(ic)),
      h('div.k-t', h('b', c.name || machineNoun(c.os)), h('small', [osName(c.os), c.self ? 'here' : null].filter(Boolean).join(' · '))),
      verdict),
    h('div.k-pc-seen.k-' + seenLvl, icon('clock', 'k-s'), seen,
      s.scannedAt && !c.self ? h('span.k-dim', ' · checked ' + clock(s.scannedAt)) : null),
    disks.map(d => {
      const pct = 1 - (d.freeBytes ?? 0) / d.totalBytes;
      // Red only for a real alarm (full within a day); under 3 days is a warning.
      const lvl = isNum(d.daysToFull) && d.daysToFull < 1 ? 'bad' : (isNum(d.daysToFull) && d.daysToFull < 3) || pct > 0.9 ? 'warn' : 'n';
      return h('div.k-pc-disk',
        h('div.k-kv', h('span', icon('disk', 'k-xs'), ' ', d.label || 'Disk'), h('span.k-num', size(d.freeBytes) + ' free of ' + size(d.totalBytes))),
        h('div.k-meter', h('i.k-fill-' + lvl, { style: { width: Math.min(100, Math.max(0, pct * 100)).toFixed(1) + '%' } })),
        isNum(d.daysToFull) ? h('small.' + (lvl === 'n' ? 'k-muted' : 'k-' + lvl), d.daysToFull < 1 ? 'Full within a day at this pace' : 'Full in about ' + Math.round(d.daysToFull) + ' ' + plural(Math.round(d.daysToFull), 'day') + ' at this pace') : null);
    }),
    h('div.k-kv', h('span', icon('chip', 'k-xs'), ' Memory'), h('span.' + (memLvl === 2 ? 'k-bad' : memLvl === 1 ? 'k-warn' : 'k-ok'), mem ?? 'Not measured')),
    h('div.k-kv', h('span', icon('shield', 'k-xs'), ' Findings'), h('span.k-num', (counts.alarm ?? 0) + ' alarm · ' + (counts.warn ?? 0) + ' ' + plural(counts.warn ?? 0, 'warning'))),
    alerts.length ? h('div.k-pc-alerts', alerts.map(a => h('div.k-trow', h('span.k-dot.k-' + (a.level === 'alarm' ? 'bad' : 'warn')), h('span.k-t', a.title),
      c.self ? null : remoteFix(c, a)))) : null,
    c.self ? h('a.k-more', { href: '#/home' }, 'Open the full view', icon('right', 'k-s')) : null);
}

/** Remote fixes go to that computer's own hub inbox; its Kempt resolves the finding there. */
function remoteFix(c, a) {
  const b = h('button.k-btn.k-ghost.k-sm', { type: 'button', tip: 'Sends a task to the agent on ' + (c.name || 'that computer') }, icon('bot', 'k-s'), 'Ask its agent');
  b.addEventListener('click', () => busy(b, async () => {
    await tool('task_create', { findingIds: [a.key], machine: c.id, note: 'Check and fix: ' + a.title });
    toast('Sent to the agent on ' + (c.name || 'that computer') + '. Its state comes back with the next summary.');
    refresh('tasks', 'machines');
  }));
  return b;
}

function addCard(hub, first) {
  const url = data.machines?.pairUrl ?? data.status?.hub?.links?.pair;
  const n = machine().noun;
  return h('article.k-card.k-pad.k-pc.k-addpc',
    h('div.k-pc-h', h('span.k-gicon', icon('plus')), h('div.k-t', h('b', 'Add a computer'), h('small', first ? 'See all your computers here' : 'Another laptop, desktop or server'))),
    h('ol.k-howto',
      h('li', h('b', 'Install AgentHub on the other computer.'), h('small', 'The same app you use on this ' + n + '.')),
      h('li', h('b', 'Install Kempt there.'), h('small', 'In AgentHub on that computer, open Apps and add Kempt. It checks only that computer.')),
      h('li', h('b', 'Pair the two in AgentHub.'), h('small', 'Here: AgentHub > My computers shows a code. There: enter the code. The link is end-to-end encrypted.'))),
    hub && url ? h('a.k-btn.k-sec', { href: url, target: '_top' }, icon('ext', 'k-s'), 'Open pairing in AgentHub')
      : h('p.k-small.k-muted', hub ? 'Open AgentHub > My computers to show the pairing code.' : 'Pairing needs AgentHub on this ' + n + ' too. Kempt on its own only sees this ' + n + '.'));
}
