// Kempt dashboard: boot (ticket -> session), shared data store with live refresh, router, shell, settings drawer.
import { h, icon, logo, mount } from './lib/dom.js';
import { initTips, toast, fail, busy } from './lib/ui.js';
import { ago, size, machineNoun, osName } from './lib/fmt.js';
import { isMock, ticketLogin, status as getStatus, tool, events } from './api.js';
import { openSettings } from './views/settings.js';

// ---------- data store: load once per key, refetch only what an event says changed ----------
const loaders = {
  status: () => getStatus(),
  findings: () => tool('all_findings').then(r => (Array.isArray(r?.findings) ? r.findings : [])),
  settings: () => tool('settings'),
  quarantine: () => tool('quarantine_list'),
  agents: () => tool('agents'),
  stats: () => tool('stats'),
  coverage: () => tool('coverage'),
};
const FIXED_AREAS = new Set(['quarantine', 'settings', 'agents', 'proposals', 'findings', 'intel']);
export const data = {};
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
    if (a === 'quarantine') { out.add('quarantine'); out.add('stats'); out.add('findings'); }
    else if (a === 'settings') out.add('settings');
    else if (a === 'agents' || a === 'proposals') out.add('agents');
    else if (a === 'findings') out.add('findings');
    else if (a === 'intel') out.add('coverage');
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
  safety: { title: 'Safety', icon: 'shield', load: () => import('./views/safety.js') },
  agents: { title: 'Agents', icon: 'bot', load: () => import('./views/agents.js') },
  stats: { title: 'Stats', icon: 'chart', load: () => import('./views/stats.js') },
  coverage: { title: 'Coverage', icon: 'radar', load: () => import('./views/coverage.js') },
};
const TABBAR = ['home', 'space', 'safety', 'agents', 'stats'];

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
    mount(sw,
      h('span.k-on', { role: 'tab', 'aria-selected': 'true', tip: [m.name, m.osName].filter(Boolean).join(' · ') || null },
        icon(ic), 'This ' + m.noun, v === 'alarm' ? h('i.k-dot.k-bad', { 'aria-label': 'Needs you' }) : null),
      h('span.k-slot', { tip: 'Your other computers can join here later', 'aria-disabled': 'true' }, icon('plus', 'k-s')));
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
  const tabbar = h('nav.k-tabbar', { 'aria-label': 'Sections' }, tabs);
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
  return { root, page, scroller, title, items, tabs, live, paint };
}

function paintNav(view) {
  for (const a of [...shell.items, ...shell.tabs]) {
    const on = a.dataset.view === view;
    a.classList.toggle('k-on', on);
    if (on) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  }
  shell.title.textContent = view === 'home' ? '' : VIEWS[view].title;
  document.title = view === 'home' ? 'Kempt' : VIEWS[view].title + ' · Kempt';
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
  stopEvents = events(onChange, ok => { shell.live.hidden = ok; });
  window.addEventListener('hashchange', route);
  if (!location.hash || location.hash === '#') history.replaceState(null, '', location.pathname + location.search + '#/home');
  route();
}
boot();
