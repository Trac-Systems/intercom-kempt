// Kempt dashboard: boot (ticket -> session), shared data store with live refresh, router, shell, settings drawer.
import { h, icon, logo, mount } from './lib/dom.js';
import { initTips, toast, fail, busy, drawer } from './lib/ui.js';
import { ago, size, machineNoun, osName, plural, isNum as isNumber } from './lib/fmt.js';
import { isMock, ticketLogin, status as getStatus, tool, events } from './api.js';
import { openSettings } from './views/settings.js';

// ---------- data store: load once per key, refetch only what an event says changed ----------
const loaders = {
  status: () => getStatus(),
  findings: () => tool('all_findings').then(r => (Array.isArray(r?.findings) ? r.findings : [])),
  settings: () => tool('settings'),
  quarantine: () => tool('quarantine_list'),
  agents: () => tool('agents'),
  registered: () => tool('registered'),
  stats: () => tool('stats'),
  coverage: () => tool('coverage'),
  tasks: () => tool('tasks', { all: true }).then(r => (Array.isArray(r?.tasks) ? r.tasks : Array.isArray(r) ? r : [])),
  machines: () => tool('machines'),
  community: () => tool('community'),
  usageMemory: () => tool('usage', { kind: 'memory', limit: 40 }),
  usageDisk: () => tool('usage', { kind: 'disk', limit: 40 }),
};
const FIXED_AREAS = new Set(['quarantine', 'settings', 'agents', 'proposals', 'findings', 'intel', 'tasks', 'machines', 'community', 'rules']);
// data.jobs lives only in the page: it is filled from `job` events (never loaded), so it is there from the start.
export const data = { jobs: {} };
const errors = {};
const inflight = {};
const subs = new Set();
const used = new Set();

export function load(key) {
  used.add(key);
  if (inflight[key]) return inflight[key];
  inflight[key] = loaders[key]()
    .then(v => { data[key] = v; delete errors[key]; })
    .catch(e => { errors[key] = e; if (e.code !== 'unauthorized') console.warn('kempt: ' + key + ': ' + e.message); })
    .finally(() => { delete inflight[key]; notify(key); });
  return inflight[key];
}
export const loadError = key => errors[key] ?? null;
function notify(key) { for (const s of subs) if (s.keys.includes(key)) s.fn(key); }
/** Re-run fn when any of keys changes. Starts loading keys that were never loaded. Returns unsubscribe. */
export function watch(keys, fn) {
  const sub = { keys, fn };
  subs.add(sub);
  for (const k of keys) if (!(k in data) && !inflight[k]) load(k);
  return () => subs.delete(sub);
}
function keysFor(areas) {
  if (areas.includes('*')) return [...used];
  const out = new Set(['status']);
  for (const a of areas) {
    if (a === 'quarantine') { out.add('quarantine'); out.add('registered'); out.add('stats'); out.add('findings'); }
    else if (a === 'settings') out.add('settings');
    else if (a === 'agents' || a === 'proposals' || a === 'rules') out.add('agents');
    else if (a === 'tasks') out.add('tasks');
    else if (a === 'machines') out.add('machines');
    else if (a === 'community') { out.add('community'); out.add('coverage'); }
    else if (a === 'registered') { out.add('registered'); out.add('findings'); out.add('coverage'); }
    else if (a === 'findings') out.add('findings');
    else if (a === 'intel') out.add('coverage');
    else if (a === 'usage') { out.add('usageMemory'); out.add('findings'); }
    else if (a === 'usage-disk') { out.add('usageDisk'); out.add('coverage'); }
    else if (!FIXED_AREAS.has(a)) { out.add('findings'); out.add('coverage'); out.add('stats'); }
  }
  return [...out].filter(k => used.has(k));
}
const pendingKeys = new Set();
let refreshTimer;
function onChange(ev) {
  for (const k of keysFor(Array.isArray(ev?.areas) ? ev.areas : ['*'])) pendingKeys.add(k);
  refreshTimer ??= setTimeout(() => { refreshTimer = undefined; const ks = [...pendingKeys]; pendingKeys.clear(); for (const k of ks) load(k); }, 200);
}
/** After an owner action: refetch these now (the event will follow, this just makes it feel instant). */
export function refresh(...keys) { for (const k of keys) load(k); }

// ---------- jobs: long owner actions (set aside many). State lives here, keyed by jobId, and is drawn from `job`
// events, so a repaint of any screen never loses it. Finished jobs stay until the person dismisses the result. ----------
const JOB_KEY = 'kempt-jobs';
const jobList = () => Object.values(data.jobs);
function saveJobs() {
  const keep = jobList().filter(j => !j.dismissed && !j.pending).sort((a, b) => (b.startedAt ?? 0) - (a.startedAt ?? 0)).slice(0, 3);
  try { localStorage.setItem(JOB_KEY, JSON.stringify(keep)); } catch { /* private mode */ }
}
function restoreJobs() {
  let saved = [];
  try { saved = JSON.parse(localStorage.getItem(JOB_KEY) || '[]'); } catch { /* ignore */ }
  for (const j of Array.isArray(saved) ? saved : []) if (j && typeof j.jobId === 'string') data.jobs[j.jobId] = { ...j, seenAt: 0 };
}
/** A job event (or a `job` tool answer) came in. */
export function onJob(ev) {
  if (!ev || typeof ev.jobId !== 'string') return;
  let prev = data.jobs[ev.jobId];
  if (!prev) {
    // The event can beat the tool answer: adopt the placeholder the button made.
    const local = jobList().find(j => j.pending && j.kind === (ev.kind ?? 'set_aside'));
    if (local) { delete data.jobs[local.jobId]; prev = local; }
  }
  const was = prev?.finished;
  data.jobs[ev.jobId] = { ...prev, ...ev, pending: false, seenAt: Date.now(), startedAt: prev?.startedAt ?? Date.now() };
  if (ev.finished && !was) { data.jobs[ev.jobId].endedAt = Date.now(); refresh('findings', 'quarantine', 'stats', 'status'); }
  saveJobs();
  notify('jobs');
}
/** The job to show for a kind: the running one, else the newest finished one not dismissed yet. */
export function currentJob(kind = 'set_aside') {
  const mine = jobList().filter(j => j.kind === kind && !j.dismissed).sort((a, b) => (b.startedAt ?? 0) - (a.startedAt ?? 0));
  return mine.find(j => !j.finished) ?? mine[0] ?? null;
}
export function dismissJob(id) {
  if (data.jobs[id]) data.jobs[id].dismissed = true;
  saveJobs(); notify('jobs');
}
/** Findings inside a running job (their buttons and boxes are locked while it runs). */
export function inJob(findingId) {
  return jobList().some(j => !j.finished && Array.isArray(j.ids) && j.ids.includes(findingId));
}
/**
 * Start "set aside" for these findings. The progress block shows at once (a placeholder job), the server answers
 * with { jobId, total } and then sends `job` events. A server without jobs answers { done, failed } directly.
 */
export async function startSetAside(findings) {
  const list = findings.filter(Boolean);
  if (!list.length || currentJob()?.finished === false) return;
  const tmp = 'local-' + Date.now();
  data.jobs[tmp] = { jobId: tmp, kind: 'set_aside', pending: true, done: 0, total: list.length, bytes: 0, failed: [], finished: false,
    current: { title: list[0].title }, ids: list.map(f => f.id), planned: list.reduce((n, f) => n + (f.bytes || 0), 0), startedAt: Date.now(), seenAt: Date.now() };
  notify('jobs');
  try {
    const r = await tool('set_aside_many', { ids: list.map(f => f.id) });
    const local = data.jobs[tmp];
    if (typeof r?.jobId === 'string') {
      delete data.jobs[tmp];
      const real = data.jobs[r.jobId];
      data.jobs[r.jobId] = { ...local, ...real, jobId: r.jobId, total: real?.total ?? r.total ?? local?.total, pending: false, seenAt: Date.now(), ids: local?.ids ?? [] };
    } else if (Array.isArray(r?.done)) {
      // Older Kempt: everything happened inside the call.
      delete data.jobs[tmp];
      const failed = (Array.isArray(r.failed) ? r.failed : []).map(x => ({ findingId: x.id ?? x.findingId, title: list.find(f => f.id === (x.id ?? x.findingId))?.title ?? 'Item', reason: x.error ?? x.reason ?? '' }));
      const id = 'sync-' + Date.now();
      data.jobs[id] = { jobId: id, kind: 'set_aside', done: list.length, total: list.length, bytes: r.done.reduce((n, d) => n + (Number.isFinite(d?.bytes) ? d.bytes : 0), 0), failed, finished: true, startedAt: Date.now(), endedAt: Date.now() };
      refresh('findings', 'quarantine', 'stats', 'status');
    }
    saveJobs(); notify('jobs'); pollJobs();
  } catch (e) {
    delete data.jobs[tmp];
    notify('jobs');
    fail(e);
  }
}
// If live events stall (connection dropped), ask for the job state directly until it ends.
let pollTimer;
function pollJobs() {
  clearTimeout(pollTimer);
  const open = jobList().filter(j => !j.finished && !j.pending && !/^(local|sync)-/.test(j.jobId));
  if (!open.length) return;
  pollTimer = setTimeout(async () => {
    for (const j of open) {
      if (Date.now() - (j.seenAt ?? 0) < 2500) continue;
      try { onJob(await tool('job', { id: j.jobId })); }
      catch (e) { if (e.code === 'not_found') { data.jobs[j.jobId] = { ...j, finished: true, lost: true }; notify('jobs'); } }
    }
    pollJobs();
  }, 1500);
}

// ---------- helpers shared by views ----------
export const visible = list => (Array.isArray(list) ? list.filter(f => f && !f.ignored) : []);
export function machine() {
  const m = data.status?.machine ?? {};
  return { name: m.name || '', os: m.os || '', noun: machineNoun(m.os), osName: osName(m.os) };
}
export function lastCheck() {
  const scans = data.status?.scans;
  const times = scans && typeof scans === 'object' ? Object.values(scans).map(s => s?.at).filter(n => typeof n === 'number') : [];
  return times.length ? Math.max(...times) : null;
}
export const firstRun = () => {
  const st = data.status;
  return !!st && Array.isArray(st.scanning) && st.scanning.length > 0 && !lastCheck();
};
export async function checkNow(btn) {
  await busy(btn, async () => { await tool('scan_now', {}); toast('Checking this ' + machine().noun + ' now'); refresh('status'); });
}

// ---------- theme ----------
const media = matchMedia('(prefers-color-scheme: light)');
export function applyTheme(theme) {
  const t = theme === 'light' || theme === 'dark' ? theme : 'auto';
  try { localStorage.setItem('kempt-theme', t); } catch { /* private mode */ }
  document.documentElement.classList.toggle('light', t === 'light' || (t === 'auto' && media.matches));
}
media.addEventListener('change', () => applyTheme(data.settings?.theme ?? 'auto'));
try { applyTheme(localStorage.getItem('kempt-theme') || 'auto'); } catch { applyTheme('auto'); }

// ---------- router ----------
const VIEWS = {
  home: { title: 'Home', icon: 'home', load: () => import('./views/home.js') },
  space: { title: 'Space', icon: 'broom', load: () => import('./views/space.js') },
  resources: { title: 'Resources', icon: 'gauge', load: () => import('./views/resources.js') },
  safety: { title: 'Safety', icon: 'shield', load: () => import('./views/safety.js') },
  agents: { title: 'Agents', icon: 'bot', load: () => import('./views/agents.js') },
  tasks: { title: 'Tasks', icon: 'list', load: () => import('./views/tasks.js') },
  computers: { title: 'Computers', icon: 'laptop', load: () => import('./views/computers.js') },
  community: { title: 'Community', icon: 'globe', load: () => import('./views/community.js') },
  stats: { title: 'Stats', icon: 'chart', load: () => import('./views/stats.js') },
  coverage: { title: 'Coverage', icon: 'radar', load: () => import('./views/coverage.js') },
};
const TABBAR = ['home', 'space', 'safety', 'agents'];
const MORE = ['resources', 'tasks', 'computers', 'community', 'stats', 'coverage'];

export function go(path) { if (location.hash !== '#/' + path) location.hash = '/' + path; else route(); }
function parseHash() {
  const raw = location.hash.replace(/^#\/?/, '');
  const [path, qs = ''] = raw.split('?');
  const [view, ...rest] = path.split('/').filter(Boolean);
  return { view: VIEWS[view] ? view : 'home', arg: rest.length ? decodeURIComponent(rest.join('/')) : null, q: Object.fromEntries(new URLSearchParams(qs)) };
}

let current = { key: '', destroy: null };
let shell = null;
async function route() {
  if (!shell) return;
  const r = parseHash();
  const key = r.view + '/' + (r.arg ?? '') + '?' + new URLSearchParams(r.q);
  if (key === current.key) return;
  current.destroy?.();
  current = { key, destroy: null };
  paintNav(r.view);
  const main = shell.page;
  mount(main);
  shell.scroller.scrollTop = 0;
  const mod = await VIEWS[r.view].load();
  if (current.key !== key) return;
  current.destroy = mod.render(main, r) || null;
  if (r.q.settings) openSettings();
}

// ---------- shell ----------
function navItem(id, compact) {
  const v = VIEWS[id];
  const badge = h('em.k-num');
  const a = h('a', { href: '#/' + id, dataset: { view: id } }, icon(v.icon), h('span', v.title), compact ? null : badge);
  a.badge = badge;
  return a;
}

function machineSwitch() {
  const sw = h('div.k-machines', { role: 'tablist', 'aria-label': 'Machine' });
  const paint = () => {
    const m = machine();
    const ic = m.os === 'darwin' ? 'laptop' : m.os === 'linux' ? 'server' : 'monitor';
    const v = data.status?.verdict;
    const others = isNumber(data.status?.computers) ? data.status.computers : 0;
    mount(sw,
      h('span.k-on', { role: 'tab', 'aria-selected': 'true', tip: [m.name, m.osName].filter(Boolean).join(' · ') || null },
        icon(ic), 'This ' + m.noun, v === 'alarm' ? h('i.k-dot.k-bad', { 'aria-label': 'Needs you' }) : null),
      h('a.k-slot', { href: '#/computers', tip: others ? others + ' other ' + plural(others, 'computer') : 'Add another computer' },
        others ? h('span.k-num', '+' + others) : icon('plus', 'k-s')));
  };
  paint();
  return { el: sw, paint };
}

function buildShell(root) {
  const side = h('nav.k-sidebar', { 'aria-label': 'Kempt' });
  const items = Object.keys(VIEWS).map(id => navItem(id));
  const settingsLink = h('a', { href: '#', onclick: e => { e.preventDefault(); openSettings(); } }, icon('sliders'), h('span', 'Settings'));
  const ver = h('div.k-ver');
  mount(side,
    h('div.k-logo', logo(), h('span', 'Kempt')),
    h('div.k-menu', items),
    h('div.k-side-foot', h('div.k-menu', settingsLink), ver));

  const title = h('h1');
  const sw = machineSwitch();
  const when = h('span.k-muted.k-when.k-num');
  const scanBtn = h('button.k-btn.k-sec.k-sm', { type: 'button', onclick: () => checkNow(scanBtn) }, icon('scan', 'k-s'), h('span', 'Check now'));
  const phoneSettings = h('button.k-ib.k-phone-only', { type: 'button', 'aria-label': 'Settings', onclick: () => openSettings() }, icon('sliders'));
  const top = h('header.k-top',
    h('div.k-logo.k-phone-only', logo(), h('span', 'Kempt')),
    title, sw.el, h('span.k-sp'), when, scanBtn, phoneSettings);

  const page = h('main.k-page#main');
  const scroller = h('div.k-scroll', page);
  const tabs = TABBAR.map(id => navItem(id, true));
  const moreTab = h('a.k-more-tab', { href: '#', dataset: { view: 'more' }, onclick: e => { e.preventDefault(); openMore(); } }, icon('list'), h('span', 'More'));
  const tabbar = h('nav.k-tabbar', { 'aria-label': 'Sections' }, tabs, moreTab);
  const live = h('div.k-live', { hidden: true }, icon('info', 'k-s'), 'Live updates paused. Kempt may have stopped.');
  mount(root, h('div.k-shell', side, h('div.k-main', top, live, scroller, tabbar)));

  const paint = () => {
    const st = data.status;
    const counts = st?.counts ?? {};
    const issues = (counts.alarm ?? 0) + (counts.warn ?? 0);
    for (const a of [...items, ...tabs]) {
      const id = a.dataset.view;
      if (!a.badge) continue;
      a.badge.className = 'k-num';
      a.badge.textContent = '';
      if (id === 'space' && st?.reclaimable > 0) a.badge.textContent = size(st.reclaimable);
      if (id === 'safety' && issues) { a.badge.textContent = String(issues); if (counts.alarm) a.badge.classList.add('k-alert'); }
      if (id === 'agents' && st?.proposals) a.badge.textContent = String(st.proposals);
      if (id === 'tasks' && st?.tasks?.open) a.badge.textContent = String(st.tasks.open);
      if (id === 'computers' && st?.computersWarn) a.badge.textContent = String(st.computersWarn);
    }
    for (const a of tabs) a.classList.toggle('k-has-alarm', a.dataset.view === 'safety' && !!counts.alarm);
    sw.paint();
    const last = lastCheck();
    const scanning = Array.isArray(st?.scanning) && st.scanning.length > 0;
    when.textContent = scanning ? 'Checking…' : last ? 'Checked ' + ago(last) : '';
    scanBtn.disabled = scanning;
    ver.textContent = st ? 'Kempt ' + (st.version ?? '') + ' · runs on this ' + machine().noun : '';
  };
  watch(['status'], paint);
  paint();
  setInterval(paint, 30_000);
  return { root, page, scroller, title, items, tabs, moreTab, live, paint };
}

function paintNav(view) {
  shell.moreTab.classList.toggle('k-on', MORE.includes(view));
  for (const a of [...shell.items, ...shell.tabs]) {
    const on = a.dataset.view === view;
    a.classList.toggle('k-on', on);
    if (on) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  }
  shell.title.textContent = view === 'home' ? '' : VIEWS[view].title;
  document.title = view === 'home' ? 'Kempt' : VIEWS[view].title + ' · Kempt';
}

// Phone: the screens that do not fit in the tab bar.
function openMore() {
  const d = drawer('More', h('div.k-morelist',
    MORE.map(id => h('a.k-set.k-linkrow', { href: '#/' + id, onclick: () => d.close() }, h('span.k-gicon', icon(VIEWS[id].icon)), h('div.k-t', h('b', VIEWS[id].title)), icon('right', 'k-s'))),
    h('button.k-set.k-linkrow', { type: 'button', onclick: () => { d.close(); openSettings(); } }, h('span.k-gicon', icon('sliders')), h('div.k-t', h('b', 'Settings')), icon('right', 'k-s'))));
}

// ---------- the calm "open it again" screen ----------
let lockedOut = false;
function reopenScreen(root) {
  if (lockedOut) return;
  lockedOut = true;
  stopEvents?.();
  mount(root, h('div.k-gate',
    h('div.k-gate-card.k-card',
      logo(),
      h('h2', 'Open Kempt from AgentHub again'),
      h('p.k-muted', 'This page needs a fresh link to see this machine. Links work once and only for a minute, so nothing else can open your dashboard.'),
      h('p.k-dim.k-small', 'Without AgentHub: run ', h('code.k-mono', 'kempt open'), ' in a terminal.'))));
}

// ---------- boot ----------
let stopEvents;
async function boot() {
  initTips();
  const root = document.getElementById('app');
  window.addEventListener('kempt:unauthorized', () => reopenScreen(root));
  if (isMock) document.documentElement.classList.add('k-mock');
  let login;
  try { login = await ticketLogin(); } catch (e) { login = 'error'; fail(e); }
  if (login === 'expired') return reopenScreen(root);
  // Probe the session before drawing the app, so an expired one shows the calm screen and not an empty dashboard.
  try { data.status = await getStatus(); used.add('status'); } catch (e) {
    if (e.code === 'unauthorized') return reopenScreen(root);
    mount(root, h('div.k-gate', h('div.k-gate-card.k-card', logo(), h('h2', 'Kempt is not answering'), h('p.k-muted', e.message))));
    return;
  }
  shell = buildShell(root);
  watch(['settings'], () => { if (data.settings) applyTheme(data.settings.theme); });
  restoreJobs();
  stopEvents = events(onChange, ok => { shell.live.hidden = ok; if (ok) pollJobs(); }, onJob);
  window.addEventListener('hashchange', route);
  if (!location.hash || location.hash === '#') history.replaceState(null, '', location.pathname + location.search + '#/home');
  route();
}
boot();

// Inside AgentHub the frame may not navigate the hub window. Links to AgentHub screens (target _top, href on the hub's
// loopback origin) ask the hub to open the screen instead; the hub accepts only its own settings, Computers, Settings
// and Agents. Opened directly in a browser tab, they open AgentHub in a new tab.
document.addEventListener('click', e => {
  const a = e.target instanceof Element ? e.target.closest('a[target="_top"]') : null;
  if (!a) return;
  let url;
  try { url = new URL(a.href); } catch { return; }
  if (!/^http:\/\/127\.0\.0\.1:\d{1,5}$/u.test(url.origin) || url.origin === location.origin) return;
  e.preventDefault();
  if (window.parent !== window) window.parent.postMessage({ type: 'agenthub:navigate', route: url.hash }, url.origin);
  else window.open(url.href, '_blank', 'noopener');
});
