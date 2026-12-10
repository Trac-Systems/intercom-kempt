// Pieces several screens share: finding rows, kind groups, the set-aside job block, Kempt's own fixes and
// "Let my agent fix this".
import { h, icon, mount } from '../lib/dom.js';
import { ago, size, plural, tidyPath } from '../lib/fmt.js';
import { dot, toast, fail, busy, ask, copyBox, drawer, pager } from '../lib/ui.js';
import { BATCH, windowOf } from '../lib/paging.js';
import { jobProgress, jobFraction, jobResult, jobLeftovers, retryText, primaryAction, stopQuestion, findingFacts, thingName } from '../lib/words.js';
import { tool } from '../api.js';
import { data, refresh, dismissJob, inJob, go, repaint } from '../app.js';

// Space groups (Space screen), in the order people care about.
export const SPACE_GROUPS = [
  { id: 'build', title: 'Old build folders', kinds: ['build-output'], icon: 'folder' },
  { id: 'cache', title: 'Package caches', kinds: ['cache'], icon: 'pkg' },
  { id: 'agents', title: 'Created by agents', kinds: ['agent-created'], icon: 'bot' },
  { id: 'history', title: 'Agent chat histories', kinds: ['agent-history'], icon: 'chat' },
  { id: 'backup', title: 'Old backups and snapshots', kinds: ['backup'], icon: 'archive' },
  { id: 'log', title: 'Logs', kinds: ['log'], icon: 'file' },
  { id: 'procs', title: 'Leftover programs and file watchers', kinds: ['leftover-process', 'watcher'], icon: 'pulse' },
  { id: 'vitals', title: 'Drives, disk and memory', kinds: ['disk', 'drive-health', 'drive-disconnected', 'memory', 'quarantine'], icon: 'disk' },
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

/** A finding by id from the shared window (100 rows). gone = sure it no longer exists (the window holds them all). */
export function lookupFinding(id) {
  const list = Array.isArray(data.findings) ? data.findings : [];
  const f = list.find(x => x.id === id && !x.ignored) ?? null;
  const all = !(data.findingsMeta?.total > list.length);
  return { f, gone: !f && all };
}

/** Where a finding is shown in full. */
export const findingHref = f => '#/' + (f.group === 'space' ? 'space' : 'safety') + '/' + encodeURIComponent(f.id);

/** "~/code/x · 6.4 GB · found Nov 17": which thing, how big, since when. */
export function factsLine(f, { path = true, bytes = true, since = true } = {}) {
  const home = data.status?.machine?.home;
  const p = path && Array.isArray(f.paths) ? f.paths[0] : null;
  // Skip facts the detail already says ("620 MB", "Nov 17"), and "found …" where the row shows the age anyway.
  const said = String(f.detail ?? '').toLowerCase();
  const facts = findingFacts(f, Date.now(), { bytes }).filter(x => !said.includes(x.replace(/^(uses|started|found) /, '').toLowerCase()) && !(since === false && x.startsWith('found ')));
  if (!p && !facts.length) return null;
  return h('small.k-facts', p ? h('span.k-mono', { title: p }, tidyPath(p, home)) : null, facts.map(x => h('span.k-num', x)));
}

export function findingRow(f, { right } = {}) {
  return h('a.k-row.k-link', { href: findingHref(f) },
    dot(f.level),
    h('div.k-t', h('b', f.title || 'Untitled finding'), f.detail ? h('small.k-clamp', f.detail) : null, factsLine(f, { path: true, bytes: false, since: false })),
    h('div.k-v', right ?? (f.group === 'space' && f.bytes ? h('b.k-num', size(f.bytes)) : h('small', ago(f.since)))),
    icon('right', 'k-s k-dim'));
}

// ---------- the set-aside job: progress while it runs, then a result card that stays until dismissed ----------
export function jobCard(job) {
  if (!job) return null;
  const days = data.settings?.quarantineDays ?? 14;
  if (!job.finished) {
    const pct = Math.round(jobFraction(job) * 100);
    return h('div.k-card.k-pad.k-job', { role: 'status', 'aria-live': 'polite', dataset: { job: job.jobId } },
      h('div.k-job-h', h('span.k-spin'), h('b.k-num', jobProgress(job))),
      h('div.k-meter.k-jobbar', { role: 'progressbar', 'aria-valuemin': 0, 'aria-valuemax': job.total || 0, 'aria-valuenow': job.done || 0 },
        h('i', { style: { width: Math.max(2, pct) + '%' } })),
      job.current?.path ? h('small.k-mono.k-ellipsis.k-dim', { title: job.current.path }, tidyPath(job.current.path, data.status?.machine?.home)) : null,
      h('small.k-muted', 'Kempt checks each item again right before it moves it. You can keep using Kempt meanwhile.'));
  }
  const r = jobResult(job, days);
  const { waiting, failed } = jobLeftovers(job);
  const home = data.status?.machine?.home;
  const row = (it, kind) => h('div.k-jrow',
    icon(kind === 'waiting' ? 'clock' : 'info', 'k-s ' + (kind === 'waiting' ? 'k-dim' : 'k-warn')),
    h('div.k-t',
      h('b', it.title || 'Item', it.path ? h('span.k-mono.k-dim', ' ' + tidyPath(it.path, home)) : null),
      h('small', it.reason || (kind === 'waiting' ? 'It changed after the last check.' : 'Kempt could not move it.')),
      kind === 'waiting' ? h('small.k-when2', icon('clock', 'k-xs'), ' ' + retryText(it)) : null));
  return h('div.k-card.k-pad.k-job.k-done', { dataset: { job: job.jobId } },
    h('div.k-job-h', h('span.k-shield.k-sm.' + (failed.length ? 'k-warn' : 'k-ok'), icon(failed.length ? 'info' : 'check')),
      h('div.k-t', h('b', r.title), h('small.k-muted', r.text)),
      h('button.k-ib', { type: 'button', 'aria-label': 'Dismiss', tip: 'Dismiss', onclick: () => dismissJob(job.jobId) }, icon('x'))),
    leftovers(job, 0, waiting, h('span.k-label', 'Kempt will try again'), it => row(it, 'waiting')),
    leftovers(job, 1, failed, h('span.k-label', 'Stayed where ' + plural(failed.length, 'it was', 'they were')), it => row(it, 'failed')),
    h('div.k-acts', h('a.k-btn.k-sec.k-sm', { href: '#/space' }, icon('archive', 'k-s'), 'See quarantine'),
      h('button.k-btn.k-ghost.k-sm', { type: 'button', onclick: () => dismissJob(job.jobId) }, 'Done')));
}

// Waiting and failed rows of a finished job: 20 at a time. Cursors for the one job on screen only.
const LEFTOVERS = 20;
let leftAt = { jobId: null, at: [0, 0] };
function leftovers(job, i, list, label, row) {
  if (!list.length) return null;
  if (leftAt.jobId !== job.jobId) leftAt = { jobId: job.jobId, at: [0, 0] };
  const w = windowOf(list, leftAt.at[i], LEFTOVERS);
  return h('div.k-jlist', label, w.rows.map(row),
    pager({ cursor: w.cursor, shown: w.rows.length, total: w.total, limit: LEFTOVERS }, c => { leftAt.at[i] = c; repaint('jobs'); }, 'items'));
}

// ---------- Kempt's own fix, and handing work to the person's agent ----------
/** Run a finding's own action (fix / stop / set aside) after a question that names the thing. */
export async function runAction(f, act) {
  const home = data.status?.machine?.home;
  const where = f.paths?.[0] ? tidyPath(f.paths[0], home) : null;
  if (act.id === 'stop') {
    if (!(await ask({ title: stopQuestion(f), text: 'Kempt checks that it is still the same program, then asks it to quit. Anything it was doing stops. This cannot be undone.', ok: act.label || 'Stop ' + thingName(f) }))) return;
    const r = await tool('stop_process', { id: f.id });
    toast(r?.what || 'Stopped ' + thingName(f));
  } else if (act.id === 'fix') {
    if (!(await ask({ title: (act.label || 'Fix it') + (where ? ': ' + where : '') + '?', text: act.confirm || f.expert?.fixWhat || 'Kempt checks the item again right before it changes it, and writes down what it did.', ok: act.label || 'Fix it' }))) return;
    const r = await tool('fix', { id: f.id });
    toast(r?.what || 'Done');
  } else if (act.id === 'quarantine') {
    const r = await tool('set_aside', { id: f.id });
    toast('Set aside ' + (where ? where + ' ' : '') + (r?.bytes ? '(' + size(r.bytes) + ')' : '') + '. You can put it back.');
  }
  refresh('findings', 'quarantine', 'stats', 'status');
}

/** Primary button (Kempt's fix) + "Let my agent fix this". */
export function fixButtons(f, { primary = false } = {}) {
  const act = primaryAction(f);
  const out = [];
  const locked = inJob(f.id);
  if (act && !(act.id === 'quarantine' && neverTouched(f))) {
    const b = h('button.k-btn.k-sm.' + (primary ? 'k-go' : 'k-sec'), { type: 'button', disabled: locked }, act.id === 'stop' ? icon('ban', 'k-s') : act.id === 'fix' ? icon('check', 'k-s') : icon('archive', 'k-s'), act.label);
    b.addEventListener('click', () => busy(b, () => runAction(f, act)));
    out.push(b);
  }
  if (f.level !== 'ok' && !f.ignored) {
    const a = h('button.k-btn.k-sm.' + (act || primary ? 'k-ghost' : 'k-sec'), { type: 'button', disabled: locked }, icon('bot', 'k-s'), 'Let my agent fix this');
    a.addEventListener('click', () => busy(a, () => handToAgent([f])));
    out.push(a);
  }
  return out;
}

/** "Keep": the person wants this agent-made item. Kempt hides the finding so it stops suggesting it. */
export function keepButton(f) {
  const b = h('button.k-btn.k-ghost.k-sm', { type: 'button', disabled: inJob(f.id), tip: 'Keep it. Kempt stops suggesting it.' }, icon('check', 'k-s'), 'Keep');
  b.addEventListener('click', () => busy(b, async () => {
    const registration = f.expert?.registrationId;
    if (registration) await tool('registration_keep', { id: registration });
    else await tool('ignore', { id: f.id, note: 'Kept by the owner' });
    toast('Kept. Kempt will not suggest it again.');
    refresh('findings', 'registered', 'status');
  }));
  return b;
}

/** Create one task for these findings. Through AgentHub it lands in the agent's inbox; without it, show the text. */
export async function handToAgent(findings, note) {
  const ids = findings.map(f => f.id).slice(0, BATCH.task);
  if (!ids.length) return null;
  const r = await tool('task_create', note ? { findingIds: ids, note } : { findingIds: ids });
  const task = r?.task ?? r;
  const text = r?.copyText ?? r?.text ?? task?.copyText;
  refresh('tasks', 'status');
  if (task?.sentVia === 'copy' || (text && task?.sentVia !== 'agenthub')) { showCopyRequest(task, text); return task; }
  toast('Sent to your agent through AgentHub. Follow it under Tasks.');
  return task;
}

/** Without AgentHub: the request text to paste into an agent. */
export function showCopyRequest(task, text) {
  const t = text || task?.copyText || '';
  const d = drawer('Request for your agent', h('div.k-stack',
    h('p.k-muted', task?.sentVia === 'agenthub'
      ? 'Paste this into Claude Code or Codex with AgentHub connected. Kempt checks the result itself when the agent reports back.'
      : 'AgentHub is not connected, so Kempt cannot send this by itself. Copy the text and paste it into your agent (Claude Code, Codex, ...). Kempt checks the result itself when the agent reports back.'),
    copyBox(t, 'Copy request for your agent'),
    h('button.k-btn.k-ghost.k-sm', { type: 'button', onclick: () => { d.close(); go('tasks'); } }, 'See it under Tasks', icon('right', 'k-s'))));
  return d;
}

/** A bar for selected items: "12 selected" + actions. Sticks to the bottom of the screen while scrolling. */
export function bulkBar(count, text, actions, onClear) {
  if (!count) return null;
  return h('div.k-bulk.k-card',
    h('div.k-t', h('b.k-num', count + ' selected'), text ? h('small.k-muted', text) : null),
    h('span.k-sp'),
    onClear ? h('button.k-btn.k-ghost.k-sm', { type: 'button', onclick: onClear }, 'Clear') : null,
    actions);
}

export function sectionHead(title, extra) {
  return h('div.k-sec-h', h('span.k-label', title), extra ? h('span.k-sp') : null, extra ?? null);
}

export function loading() { return h('div.k-loading', h('span.k-spin'), 'Loading…'); }

/** A drawer that pages through rows 25 at a time. fetchPage(cursor) -> { rows, total, next, cursor, limit }. */
export function pagedDrawer(title, fetchPage, row, label = 'items') {
  const body = h('div.k-list');
  let alive = true;
  drawer(title, body, () => { alive = false; });
  const show = async cursor => {
    try {
      const p = await fetchPage(cursor);
      if (!alive) return;
      mount(body, p.rows.length ? p.rows.map(row) : h('p.k-muted', 'Nothing here now.'),
        pager({ cursor: p.cursor, shown: p.rows.length, total: p.total, next: p.next, limit: p.limit ?? 25 }, show, label));
    } catch (e) { if (alive) mount(body, h('p.k-muted', e?.message || 'That did not work')); }
  };
  mount(body, loading());
  show(0);
}
