// Plain-words builders for jobs, tasks, fixes, agents, computers and community tips. Pure functions (no DOM) so
// node --test can check them. Every sentence names the thing: which item, why, since when, how big.
import { size, isNum, plural, dayMonth, ago } from './fmt.js';

const p2 = n => String(n).padStart(2, '0');
/** Memory reads in MB below 1 GB ("620 MB"), like Activity Monitor; files keep fmt.size. */
export const memSize = b => (isNum(b) && b > 0 && b < 1e9 ? Math.round(b / 1e6) + ' MB' : size(b));
/** "07:15" today, "Dec 11, 07:15" on another day. */
export function clock(ms, now = Date.now()) {
  if (!isNum(ms)) return '';
  const d = new Date(ms), n = new Date(now);
  const hm = p2(d.getHours()) + ':' + p2(d.getMinutes());
  return d.toDateString() === n.toDateString() ? hm : dayMonth(ms) + ', ' + hm;
}

// ---------- set-aside jobs (CONTRACTS 1.1, helper A's `job` events) ----------
const list = v => (Array.isArray(v) ? v.filter(x => x && typeof x === 'object') : []);
const isWaiting = it => it.state === 'waiting' || isNum(it.retryAt);
/** Items that did not move, split into "Kempt tries again" and "stayed where it was". */
export function jobLeftovers(job) {
  const all = [...list(job?.failed), ...list(job?.waiting)];
  return { waiting: all.filter(isWaiting), failed: all.filter(x => !isWaiting(x)) };
}
/** How many items really moved. `done` counts every processed item, moved or not. */
export function jobMoved(job) {
  const done = isNum(job?.done) ? job.done : 0;
  return Math.max(0, done - list(job?.failed).length - list(job?.waiting).length);
}
/** "Setting aside 3 of 21 · 4.1 GB · now: Gradle caches" */
export function jobProgress(job) {
  const total = isNum(job?.total) ? job.total : 0;
  const n = Math.min(total, (isNum(job?.done) ? job.done : 0) + 1);
  const bits = ['Setting aside ' + (total ? n + ' of ' + total : '…')];
  if (isNum(job?.bytes) && job.bytes > 0) bits.push(size(job.bytes));
  if (job?.current?.title) bits.push('now: ' + job.current.title);
  else if (job?.pending) bits.push('starting');
  return bits.join(' · ');
}
/** 0..1 for the bar. */
export function jobFraction(job) {
  const total = isNum(job?.total) && job.total > 0 ? job.total : 0;
  if (!total) return 0;
  return Math.max(0, Math.min(1, (isNum(job.done) ? job.done : 0) / total));
}
/** The result card head: "Set aside 17.9 GB in 20 items." + "You can put any of it back for 14 days." */
export function jobResult(job, days = 14) {
  const moved = jobMoved(job);
  const { waiting, failed } = jobLeftovers(job);
  if (!moved) {
    return { title: 'Nothing was set aside', text: waiting.length ? 'Kempt will try again by itself. Nothing for you to do.' : 'Everything stayed where it was. The reasons are below.' };
  }
  const more = [];
  if (waiting.length) more.push(waiting.length + ' ' + plural(waiting.length, 'item') + ' Kempt will try again');
  if (failed.length) more.push(failed.length + ' stayed where ' + plural(failed.length, 'it was', 'they were'));
  return {
    title: 'Set aside ' + size(job.bytes || 0) + ' in ' + moved + ' ' + plural(moved, 'item') + '.',
    text: 'You can put any of it back for ' + days + ' days.' + (more.length ? ' ' + more.join(', ') + '.' : ''),
  };
}
/** "Kempt will try again at 07:15" (or "soon" when no time is known). */
export function retryText(item, now = Date.now()) {
  if (!isNum(item?.retryAt)) return 'Kempt will try again when it is quiet';
  return item.retryAt <= now ? 'Kempt is trying again now' : 'Kempt will try again at ' + clock(item.retryAt, now);
}

// ---------- findings: which thing, and what the action will do ----------
/** The thing a finding is about, in its own name: "Watchman", "npm cache", "QuickTab Notes". */
export function thingName(f) {
  const e = f?.expert && typeof f.expert === 'object' ? f.expert : {};
  for (const k of ['program', 'name', 'extension', 'package', 'agent', 'server']) if (typeof e[k] === 'string' && e[k]) return e[k];
  const stop = Array.isArray(f?.actions) ? f.actions.find(a => a?.id === 'stop') : null;
  const m = stop && /^Stop (.+)$/.exec(stop.label || '');
  if (m && m[1] !== 'it') return m[1];
  return f?.title || 'this item';
}
/** "Stop Watchman (started Nov 17, 620 MB)?" */
export function stopQuestion(f) {
  const e = f?.expert ?? {};
  const bits = [];
  const start = isNum(e.start) ? e.start : isNum(e.started) ? e.started : null;
  if (start) bits.push('started ' + dayMonth(start));
  const rss = isNum(e.rss) ? e.rss : isNum(e.memory) ? e.memory : null;
  if (rss) bits.push(memSize(rss));
  return 'Stop ' + thingName(f) + (bits.length ? ' (' + bits.join(', ') + ')' : '') + '?';
}
/** Kempt's own one-click fix for a finding, best first: fix > stop > set aside. null when only an agent can fix it. */
export function primaryAction(f) {
  const acts = Array.isArray(f?.actions) ? f.actions.filter(a => a && typeof a.id === 'string') : [];
  for (const id of ['fix', 'stop', 'quarantine']) {
    const a = acts.find(x => x.id === id);
    if (a) return { id, label: a.label || (id === 'fix' ? 'Fix it' : id === 'stop' ? 'Stop ' + thingName(f) : 'Set aside'), safe: !!a.safe };
  }
  return null;
}
/** Small facts under a title: how big, since when. Strings only; the path is shown by the caller. */
export function findingFacts(f, now = Date.now(), { bytes = true } = {}) {
  const e = f?.expert ?? {};
  const out = [];
  if (isNum(f?.bytes) && f.bytes > 0) { if (bytes) out.push(size(f.bytes)); }
  else if (isNum(e.rss) && e.rss > 0) out.push('uses ' + memSize(e.rss));
  const start = isNum(e.start) ? e.start : null;
  if (start) out.push('started ' + dayMonth(start));
  else if (isNum(f?.since)) out.push('found ' + (now - f.since < 86400_000 ? ago(f.since, now) : dayMonth(f.since)));
  return out;
}

// ---------- tasks (CONTRACTS 3) ----------
export const TASK_STATES = ['queued', 'sent', 'working', 'done'];
const TASK_WORD = { queued: 'Waiting to send', sent: 'Sent to your agent', working: 'Your agent is on it', done: 'Done', failed: 'Your agent could not do it', cancelled: 'Cancelled' };
export const taskWord = state => TASK_WORD[state] ?? 'Unknown';
export const taskLevel = (state, outcome) => state === 'failed' ? 'warn' : state === 'done' ? (outcome === 'fixed' ? 'ok' : 'warn') : state === 'cancelled' ? 'info' : 'off';
export const taskOpen = t => ['queued', 'sent', 'working'].includes(t?.state);
/** One finding inside a task: "Fixed, checked by Kempt at 07:02" / "Still there" / "Waiting for your agent". */
export function outcomeLine(task, findingId, now = Date.now()) {
  const per = task?.perFinding && typeof task.perFinding === 'object' ? task.perFinding[findingId] : null;
  const at = isNum(task?.verifiedAt) ? ' at ' + clock(task.verifiedAt, now) : '';
  if (per === 'fixed') return ['ok', 'Fixed, checked by Kempt' + at];
  if (per === 'still-there') return ['warn', 'Still there, checked by Kempt' + at];
  if (task?.state === 'done' && !per) return ['off', 'Kempt is checking'];
  if (task?.state === 'cancelled') return ['off', 'Cancelled'];
  if (task?.state === 'failed') return ['warn', 'Not fixed'];
  return ['off', task?.state === 'working' ? 'Your agent is working on it' : 'Waiting for your agent'];
}
/** The verified outcome of a whole task in words. */
export function outcomeWord(task) {
  if (task?.state !== 'done') return taskWord(task?.state);
  if (task.outcome === 'fixed') return 'Fixed, checked by Kempt';
  if (task.outcome === 'partly') return 'Partly fixed, checked by Kempt';
  if (task.outcome === 'still-there') return 'Still there, checked by Kempt';
  return 'Kempt is checking';
}

// ---------- agents onboarding (CONTRACTS 6) ----------
export const RULE_TEXT = [
  '<!-- kempt:begin -->',
  'Kempt looks after this computer. At the start of every session call `kempt_check_in`.',
  'Before adding any dependency call `kempt_check_package`.',
  'Never delete caches, builds or logs yourself: use `kempt_propose` and let the person decide.',
  'Check `kempt_tasks` for work the person handed over.',
  '<!-- kempt:end -->',
].join('\n');
/** status of one found agent -> [key, words, level]. */
export function agentState(a, now = Date.now()) {
  const recent = isNum(a?.lastSeen) && now - a.lastSeen < 7 * 86400_000;
  if (a?.known === false) return ['unknown', 'Found, not checked yet', 'info'];
  if (recent) return ['checks-in', 'Checks in with Kempt', 'ok'];
  if (a?.hub === 'connected') return ['hub-only', 'Connected to AgentHub, but does not check in yet', 'warn'];
  return ['no-hub', 'Not connected to AgentHub', 'info'];
}

// ---------- computers (CONTRACTS 7) ----------
/** "Seen 4 min ago" (fine) or "Not seen for 3 h" (warning once a computer is quiet for over an hour). */
export function seenState(lastSeen, now = Date.now()) {
  if (!isNum(lastSeen)) return ['Never seen', 'warn'];
  const m = Math.round((now - lastSeen) / 60_000);
  if (m < 60) return [m < 1 ? 'Seen just now' : 'Seen ' + m + ' min ago', 'ok'];
  const h = Math.round(m / 60);
  return [h < 48 ? 'Not seen for ' + h + ' h' : 'Not seen for ' + Math.round(h / 24) + ' days', 'warn'];
}

// ---------- community (CONTRACTS 4) ----------
/** Author reputation -> 0..5 filled segments + a word. Unknown authors start at 0; negative is "doubtful". */
export function repMeter(rep) {
  const r = isNum(rep) ? rep : 0;
  const bars = Math.max(0, Math.min(5, Math.round(r)));
  return { bars, word: r < 0 ? 'Doubtful' : r >= 3 ? 'Trusted' : r > 0 ? 'Some record' : 'New', value: Math.round(r * 10) / 10 };
}
/** Other authors' verdicts -> "2 confirm · 1 unsure". */
export function verdictCounts(verdicts) {
  const n = { confirmed: 0, refuted: 0, unsure: 0 };
  for (const v of list(verdicts)) if (v.verdict in n) n[v.verdict]++;
  const out = [];
  if (n.confirmed) out.push(n.confirmed + ' confirm');
  if (n.refuted) out.push(n.refuted + ' refute');
  if (n.unsure) out.push(n.unsure + ' unsure');
  return out.join(' · ');
}

/** True when a "what to do" text is really a command line (those belong to agents and the expert layer). */
export function looksTechnical(text) {
  if (typeof text !== 'string' || !text.trim()) return false;
  return /`|\$\(|\b(?:npm|npx|pnpm|yarn|pip3?|uvx?|brew|chmod|chown|icacls|rm|sudo|git|kill|launchctl|systemctl|reg|cargo|go get)\s+-?[\w.@/~-]/.test(text);
}
