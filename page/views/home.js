// Home: the verdict, the vitals, the ONE recommended action, and short lists of what needs attention.
import { h, icon, mount } from '../lib/dom.js';
import { ago, size, sizeParts, count, timeToFull, mainVolume, pressure, things, plural, isNum } from '../lib/fmt.js';
import { data, watch, visible, machine, firstRun, lastCheck, currentJob, startSetAside } from '../app.js';
import { findingRow, safeToSetAside, neverTouched, sectionHead, jobCard } from './common.js';
import { driveRow, drives } from './drives.js';
import { driveHealth, driveQuestion, programKind, programName, aboutMem, diskSize } from '../lib/resources.js';

export function render(main) {
  const paint = () => mount(main, view());
  const off = watch(['status', 'findings', 'stats', 'settings', 'jobs', 'usageMemory', 'usageDisk'], paint);
  paint();
  return off;
}

function view() {
  const st = data.status ?? {};
  const all = visible(data.findings);
  const alarms = all.filter(f => f.level === 'alarm');
  const warns = all.filter(f => f.level === 'warn');
  // The findings window holds 100 at most; the counts come from the server.
  const c = data.findingsMeta?.counts ?? st.counts ?? {};
  const nA = Math.max(alarms.length, c.alarm ?? 0), nW = Math.max(warns.length, c.warn ?? 0);
  const job = currentJob('set_aside');
  return h('div.k-stack',
    h('section.k-home-top', hero(st, nA, nW), (firstRun() || !lastCheck()) && !all.length ? null : recommended(st, all, alarms, warns, nW)),
    job && alarms.length ? jobCard(job) : null,
    h('section.k-grid3', diskCard(st.vitals), memoryCard(st.vitals), agentsCard(st)),
    lists(alarms, warns, nA + nW),
    biggestUsers(),
    weekStrip());
}

function hero(st, nA, nW) {
  const m = machine();
  const checking = firstRun();
  const last = lastCheck();
  let cls = 'k-ok', ic = 'shieldok', title, text;
  if (checking) {
    cls = 'k-busy'; ic = 'scan';
    title = 'Checking this ' + m.noun + '…';
    text = 'Disk, memory, packages, agents and extensions, for the first time. Results appear as they come in.';
  } else if (nA) {
    cls = 'k-bad'; ic = 'shieldalert';
    title = things(nA) + ' ' + plural(nA, 'needs', 'need') + ' you';
    text = nW ? 'And ' + things(nW) + ' to look at when you have a minute.' : 'Everything else on this ' + m.noun + ' looks fine.';
  } else if (nW) {
    cls = 'k-warn'; ic = 'shield';
    title = 'This ' + m.noun + ' is fine';
    text = things(nW) + ' to look at when you have a minute. Nothing urgent.';
  } else if (!last) {
    cls = 'k-busy.k-still'; ic = 'shield';
    title = 'Nothing checked yet';
    text = 'Kempt has not finished a check on this ' + m.noun + ' yet. Use Check now to start one.';
  } else {
    title = 'This ' + m.noun + ' is tidy and safe';
    text = 'Nothing needs you right now.' + (last ? ' Last checked ' + ago(last) + '.' : '');
  }
  return h('div.k-hero',
    h('div.k-shield.' + cls, icon(ic)),
    h('div', h('h2', title), h('p', text)));
}

function recommended(st, all, alarms, warns, nW = warns.length) {
  const job = currentJob('set_aside');
  if (job && !alarms.length) return jobCard(job);
  if (alarms.length) {
    const f = alarms[0];
    return h('div.k-card.k-pad.k-reco.k-reco-alarm',
      h('span.k-label', 'Do this first'),
      h('h3', f.title),
      f.detail ? h('p.k-muted.k-clamp3', f.detail) : null,
      h('div.k-reco-act', h('a.k-btn.k-go.k-lg', { href: '#/safety/' + encodeURIComponent(f.id) }, 'Show me what to do')));
  }
  const safe = all.filter(f => f.group === 'space' && safeToSetAside(f) && !neverTouched(f));
  const bytes = safe.reduce((n, f) => n + (f.bytes || 0), 0);
  if (safe.length && bytes >= 500e6) {
    const btn = h('button.k-btn.k-go.k-lg', { type: 'button' }, 'Set aside ' + size(bytes) + ' safely');
    btn.addEventListener('click', () => startSetAside(safe));
    const days = data.settings?.quarantineDays ?? 14;
    return h('div.k-card.k-pad.k-reco',
      h('span.k-label', 'Recommended'),
      h('h3', 'Old builds and caches nobody uses'),
      h('p.k-muted', count(safe.length) + ' ' + plural(safe.length, 'item') + ' Kempt thinks are safe to move. They go to quarantine first, so you can put them back for ' + days + ' days.'),
      h('div.k-reco-act', btn, h('a.k-btn.k-ghost', { href: '#/space' }, "See what's inside")));
  }
  if (warns.length) {
    return h('div.k-card.k-pad.k-reco',
      h('span.k-label', 'Recommended'),
      h('h3', warns[0].title),
      warns[0].detail ? h('p.k-muted.k-clamp3', warns[0].detail) : null,
      h('div.k-reco-act', h('a.k-btn.k-go.k-lg', { href: '#/' + (warns[0].group === 'space' ? 'space' : 'safety') + '/' + encodeURIComponent(warns[0].id) }, 'Have a look'),
        nW > 1 ? h('a.k-btn.k-ghost', { href: '#/safety' }, 'All ' + count(nW)) : null));
  }
  return h('div.k-card.k-pad.k-reco.k-reco-calm',
    h('span.k-label', 'Nothing to do'),
    h('p.k-muted', 'Kempt keeps checking in the background and tells you when something changes.'),
    h('div.k-reco-act', h('a.k-btn.k-ghost', { href: '#/coverage' }, icon('radar', 'k-s'), 'What was checked')));
}

function big(bytes) {
  const [v, u] = sizeParts(bytes);
  return [v, h('small', ' ' + u)];
}

function diskCard(vitals) {
  const vol = mainVolume(vitals?.volumes);
  const head = h('div.k-vh', icon('disk', 'k-s'), h('span.k-label', 'Disk'), vol?.label && (vitals.volumes?.length ?? 0) > 1 ? h('span.k-dim.k-ellipsis', vol.label) : null);
  if (!vol || !isNum(vol.total) || vol.total <= 0) return h('div.k-card.k-pad.k-vital', head, h('div.k-vwait', firstRun() ? 'Measuring…' : 'Not measured yet'));
  const free = isNum(vol.free) ? vol.free : vol.total - (vol.used ?? 0);
  const used = isNum(vol.used) ? vol.used : vol.total - free;
  const pctFree = free / vol.total;
  const ttf = timeToFull(vol.ttfHours);
  const lvl = pctFree < 0.02 ? 'k-fill-bad' : pctFree < 0.1 ? 'k-fill-warn' : 'k-fill-n';
  // Every other drive as its own line: which one, how full, connected or not, failing in red.
  // Read-only disk images (installers, simulator runtimes) cannot fill up or be cleaned: Space lists them, Home does not.
  const others = drives().filter(v => v !== vol && v.key !== vol.key && !v.readOnly);
  const asks = others.filter(v => driveQuestion(v)).length;
  const failing = others.some(v => driveHealth(v)?.[1] === 'bad');
  return h('a.k-card.k-pad.k-vital.k-link' + (failing ? '.k-failing' : ''), { href: '#/space' }, head,
    h('div.k-vbig.k-num', big(free), h('span.k-vsub', ' free of ' + size(vol.total))),
    h('div.k-meter', { tip: Math.round(pctFree * 100) + ' % free' }, h('i.' + lvl, { style: { width: Math.min(100, Math.max(0, used / vol.total * 100)).toFixed(1) + '%' } })),
    h('div.k-vnote', icon('clock', 'k-s'), ttf ? 'At this pace, ' + ttf : 'Not filling up at the moment'),
    others.length ? h('div.k-dlist', others.slice(0, 4).map(v => driveRow(v, { compact: true })),
      others.length > 4 ? h('small.k-dim', '+ ' + (others.length - 4) + ' more') : null,
      asks ? h('small.k-dq', icon('info', 'k-xs'), ' ' + asks + ' ' + plural(asks, 'drive') + ' to decide on in Space') : null) : null);
}

function memoryCard(vitals) {
  const mem = vitals?.memory;
  const head = h('div.k-vh', icon('chip', 'k-s'), h('span.k-label', 'Memory'));
  if (!mem || !isNum(mem.total)) return h('div.k-card.k-pad.k-vital', head, h('div.k-vwait', firstRun() ? 'Measuring…' : 'Not measured yet'));
  const [word, lvl] = pressure(mem.pressure);
  const used = isNum(mem.available) ? mem.total - mem.available : null;
  const segs = ['Relaxed', 'Busy', 'Strained'];
  return h('div.k-card.k-pad.k-vital', head,
    h('div.k-vbig', word ?? (used != null ? size(used) : '–'), h('span.k-vsub.k-num', used != null ? ' ' + size(used) + ' of ' + size(mem.total) + ' in use' : ' of ' + size(mem.total))),
    h('div.k-press', segs.map((s, i) => h('div', { class: i === lvl ? 'k-on k-l' + i : '' }, h('i'), h('span', s)))),
    h('div.k-vnote.k-num', isNum(mem.swapUsed) && mem.swapUsed > 0 ? 'Swap ' + size(mem.swapUsed) : 'No swap in use',
      isNum(mem.pageRate) && mem.pageRate > 0 ? h('span.k-dim', { tip: 'Pages moved to disk per second (' + Math.round(mem.pageRate) + '/s)' }, ' · some paging') : null));
}

function initials(name) {
  const w = String(name).replace(/[^A-Za-z0-9 ]+/g, ' ').trim().split(/\s+/);
  return (w.length > 1 ? w[0][0] + w[1][0] : String(name).slice(0, 2)).toUpperCase();
}

function agentsCard(st) {
  const agents = Array.isArray(st.agents) ? st.agents : [];
  const recent = agents.filter(a => isNum(a.lastSeen) && Date.now() - a.lastSeen < 24 * 3600_000);
  const head = h('div.k-vh', icon('bot', 'k-s'), h('span.k-label', 'Agents'));
  if (!agents.length) {
    return h('a.k-card.k-pad.k-vital.k-link', { href: '#/agents' }, head, h('div.k-vbig', 'None yet'), h('div.k-vnote', 'Agents show up here once they check in'));
  }
  return h('a.k-card.k-pad.k-vital.k-link', { href: '#/agents' }, head,
    h('div.k-vbig.k-num', String(recent.length), h('span.k-vsub', ' checked in today')),
    h('div.k-badges', agents.slice(0, 6).map(a => h('span.k-agent', { tip: a.name + (a.lastSeen ? ' · ' + ago(a.lastSeen) : '') }, initials(a.name),
      h('span.k-dot.' + (recent.includes(a) ? 'k-ok' : 'k-off'))))),
    h('div.k-vnote', st.proposals ? h('span', h('b', String(st.proposals)), ' ' + plural(st.proposals, 'proposal') + ' waiting for you') : 'Agents can propose, only you decide'));
}

function lists(alarms, warns, total) {
  if (firstRun() && !alarms.length && !warns.length) return null;
  if (!alarms.length && !warns.length) return null;
  const rows = [...alarms, ...warns].slice(0, 5);
  return h('section.k-card.k-list',
    sectionHead(alarms.length ? 'Needs you' : 'Worth a look',
      total > rows.length ? h('a.k-more', { href: '#/safety' }, 'All ' + count(total), icon('right', 'k-s')) : null),
    rows.map(f => findingRow(f)));
}

/** The biggest memory and disk users, linking to Resources. */
function biggestUsers() {
  const mem = Array.isArray(data.usageMemory?.programs) ? data.usageMemory.programs.slice(0, 3) : [];
  const disk = Array.isArray(data.usageDisk?.programs) ? data.usageDisk.programs.slice(0, 3) : [];
  if (!mem.length && !disk.length) return null;
  const col = (label, rows, tab, value) => h('div.k-bu',
    h('span.k-label', label),
    rows.map(p => h('a.k-burow', { href: '#/resources/' + encodeURIComponent(p.id) + '?tab=' + tab },
      h('span.k-ellipsis', programName(p)), programKind(p) ? h('span.k-tag', programKind(p)) : null, h('span.k-sp'), h('b.k-num', value(p)))));
  return h('section.k-card.k-pad.k-biggest',
    h('div.k-sec-h', h('span.k-label', 'Biggest users'), h('span.k-sp'), h('a.k-more', { href: '#/resources' }, 'Resources', icon('right', 'k-s'))),
    h('div.k-bucols',
      mem.length ? col('Memory', mem, 'memory', p => aboutMem(p.bytes)) : null,
      disk.length ? col('Disk', disk, 'disk', p => diskSize(p.bytes, p.partial)) : null));
}

function weekStrip() {
  const s = data.stats;
  if (!s?.allTime || !(s.allTime.freed || s.allTime.setAside || s.allTime.issues)) return null;
  const w = s.thisWeek ?? {}, a = s.allTime;
  const n = v => h('b.k-num', count(v || 0));
  const sz = v => h('b.k-num', size(v || 0));
  const week = [];
  if (w.setAside) week.push(sz(w.setAside), ' set aside · ');
  if (w.freed) week.push(sz(w.freed), ' freed · ');
  week.push(n(w.issues), ' ' + plural(w.issues || 0, 'issue') + ' caught');
  return h('section.k-card.k-strip',
    h('div', h('span.k-label', 'This week'), week),
    h('div.k-sep'),
    h('div', h('span.k-label', 'All time'), sz(a.freed), ' freed · ', n(a.issues), ' ' + plural(a.issues || 0, 'issue')),
    h('span.k-sp'),
    h('a.k-more', { href: '#/stats', tip: 'Counted, not estimated' }, 'Stats', icon('right', 'k-s')));
}
