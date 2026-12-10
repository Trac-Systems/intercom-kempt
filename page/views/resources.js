// Resources: which programs (AgentHub apps, agents, browsers, everything else) use memory and disk space, from
// helper E's `usage` and `program` tools. List per tab, then one program: its biggest processes in plain roles, the
// browser drill-down (Firefox by site; Chrome/Safari point to their own task manager) and where its disk space is.
import { h, s, icon, mount } from '../lib/dom.js';
import { ago, size, dayMonth, tidyPath, isNum, plural, count, pressure } from '../lib/fmt.js';
import { seg, tipDot, expertTable, expander, busy, empty, pager } from '../lib/ui.js';
import { programKind, programName, aboutMem, diskSize, programFacts, roleWords, browserLine, diskParts, sparkPoints, coveredBy, DISK_PARTS } from '../lib/resources.js';
import { tool } from '../api.js';
import { data, watch, go, startSetAside, currentJob, goPage } from '../app.js';
import { BATCH, windowOf } from '../lib/paging.js';
const FOLDERS = 15, LINKS = 20;
import { loading, jobCard, findingHref } from './common.js';

const ABOUT = 'Memory numbers are estimates. Programs share some memory, and the shared part counts once for every program that uses it, so the numbers can add up to more than this computer has.';
const CPU = 'How busy the program kept the processor over the last minutes. 100 % is one full core; above that it used more than one.';
let mine = new Set(); // the one batch (500 at most) this page started setting aside; its job card shows here
const partAt = new Map(); // part kind -> [folder cursor, finding cursor]
let rerender = () => {};
const PARTIAL = 'Some folders could only be measured in part, so the real size is bigger than shown.';

export function render(main, route) {
  const tab = route.q.tab === 'disk' ? 'disk' : 'memory';
  if (route.arg) return programPage(main, route.arg, tab);
  const paint = () => mount(main, listView(tab));
  const off = watch(['usageMemory', 'usageDisk', 'status', 'space'], paint);
  paint();
  return off;
}

function tabs(tab, id) {
  return seg([['memory', 'Memory'], ['disk', 'Disk']], tab, v => go('resources' + (id ? '/' + encodeURIComponent(id) : '') + '?tab=' + v), 'Memory or disk');
}

function spark(history, w, h0, cls = '') {
  const pts = sparkPoints(history, w, h0, Date.now());
  if (!pts) return h('span.k-spark.k-none' + cls, { tip: 'Not enough history yet' });
  return s('svg.k-spark' + cls, { viewBox: '0 0 ' + w + ' ' + h0, preserveAspectRatio: 'none', role: 'img', 'aria-label': 'Memory over the last 24 hours' },
    s('polyline', { points: pts, fill: 'none', 'vector-effect': 'non-scaling-stroke' }));
}

function measured(u, word) {
  if (!u?.at) return null;
  return h('span.k-muted', (u.stale ? 'Last ' + word + ' ' : word.charAt(0).toUpperCase() + word.slice(1) + ' ') + ago(u.at));
}

// ---------- the lists ----------
function listView(tab) {
  const u = tab === 'memory' ? data.usageMemory : data.usageDisk;
  const key = tab === 'memory' ? 'usageMemory' : 'usageDisk';
  const programs = Array.isArray(u?.programs) ? u.programs : [];
  return h('div.k-stack',
    h('div.k-pagehead', h('h2', tab === 'memory' ? 'Memory by program' : 'Disk space by program'), h('span.k-sp'), tabs(tab)),
    tab === 'memory' ? memoryHead(u) : diskHead(u),
    !(key in data) ? loading()
      : !programs.length ? h('div.k-card', empty(tab === 'memory' ? 'chip' : 'disk', 'Not measured yet',
        tab === 'memory' ? 'Kempt measures running programs every two minutes.' : 'Kempt measures programs’ folders a few times a day.'))
        : h('section.k-card.k-list.k-prog-list', programs.map(p => tab === 'memory' ? memoryRow(p, u.topBytes ?? programs[0].bytes) : diskRow(p, u.topBytes ?? programs[0].bytes)),
          'cursor' in u ? pager({ cursor: u.cursor, shown: programs.length, total: u.listed ?? u.total, next: u.next, limit: 40 }, c => goPage(key, { cursor: c }), 'programs')
            : u.total > programs.length ? h('div.k-pager', h('small.k-dim.k-num', 'Top ' + count(programs.length) + ' of ' + count(u.total))) : null));
}

function memoryHead(u) {
  const mem = data.status?.vitals?.memory;
  const [word] = pressure(mem?.pressure);
  const used = isNum(mem?.total) && isNum(mem?.available) ? mem.total - mem.available : null;
  return h('div.k-reshead',
    used != null ? h('span', h('b.k-num', size(used) + ' of ' + size(mem.total)), ' in use', word ? ' · ' + word : '') : null,
    measured(u, 'measured'),
    h('span.k-sp'),
    h('span.k-muted', 'Sizes are estimates', tipDot(ABOUT)));
}

function diskHead(u) {
  return h('div.k-reshead',
    h('span.k-legend', DISK_PARTS.map(([k, w]) => h('span', h('i.k-part.k-p-' + k), w))),
    h('span.k-sp'),
    measured(u, 'measured'),
    u?.partial ? h('span.k-muted', 'Some sizes are “at least”', tipDot(PARTIAL)) : null);
}

function nameCell(p) {
  const kind = programKind(p);
  return h('b.k-pname', h('span.k-ellipsis', programName(p)), kind ? h('span.k-tag', kind) : null);
}

function memoryRow(p, top) {
  const share = top > 0 && isNum(p.bytes) ? Math.max(0.01, p.bytes / top) : 0;
  return h('a.k-row.k-link.k-prow', { href: '#/resources/' + encodeURIComponent(p.id) + '?tab=memory', dataset: { program: p.id } },
    h('div.k-t', nameCell(p),
      h('small.k-num', programFacts(p) || ' '),
      h('div.k-meter.k-pmeter', h('i.k-fill-n', { style: { width: (share * 100).toFixed(1) + '%' } }))),
    spark(p.history, 120, 28),
    h('b.k-num.k-psize', aboutMem(p.bytes)),
    icon('right', 'k-s k-dim'));
}

function stacked(p, top) {
  const parts = diskParts(p);
  const width = top > 0 && isNum(p.bytes) ? Math.max(0.02, p.bytes / top) : 0;
  return h('div.k-stackbar', { style: { width: (width * 100).toFixed(1) + '%' } },
    parts.map(([k, w, b]) => h('i.k-part.k-p-' + k, { style: { flexGrow: String(b) }, tip: w + ': ' + diskSize(b, p.partial) })));
}

function diskRow(p, top) {
  const parts = diskParts(p);
  return h('a.k-row.k-link.k-prow.k-drow2', { href: '#/resources/' + encodeURIComponent(p.id) + '?tab=disk', dataset: { program: p.id } },
    h('div.k-t', nameCell(p),
      h('small.k-num', parts.map(([, w, b]) => w + ' ' + size(b)).join(' · ') || ' '),
      stacked(p, top)),
    h('b.k-num.k-psize', diskSize(p.bytes, p.partial)),
    icon('right', 'k-s k-dim'));
}

// ---------- one program ----------
function programPage(main, id, tab) {
  let detail = null, error = null, gone = false;
  const fetchIt = () => tool('program', { id }).then(r => { detail = r; error = null; paint(); }, e => { if (e.code === 'not_found') gone = true; else error = e; paint(); });
  const paint = () => mount(main, programView(id, tab, detail, error, gone));
  partAt.clear();
  rerender = paint;
  // Re-read when a new measurement arrives; repaint when findings or a set-aside job change.
  const off = watch(['usageMemory', 'usageDisk'], fetchIt);
  const off2 = watch(['space', 'jobs', 'status'], paint);
  paint();
  fetchIt();
  return () => { off(); off2(); rerender = () => {}; };
}

function programView(id, tab, d, error, gone) {
  const back = h('a.k-more', { href: '#/resources?tab=' + tab }, icon('left', 'k-s'), 'All programs');
  if (gone) return h('div.k-stack', back, h('div.k-card', empty('chip', 'Kempt has no measurement of this program now', 'It may have closed. Programs show up again the next time Kempt measures them.')));
  if (error) return h('div.k-stack', back, h('div.k-card', empty('info', 'Could not load this program', error.message)));
  if (!d) return h('div.k-stack', back, loading());
  const home = data.status?.machine?.home;
  const p = d.memory ?? d.disk ?? {};
  const kind = programKind({ ...p, id: d.id });
  const path = d.memory?.path ?? d.disk?.components?.find(c => c.kind === 'install')?.path ?? null;
  const memory = d.memory ? memorySection(d.memory) : null;
  const disk = d.disk ? diskSection(d.disk) : null;
  const sections = tab === 'disk' ? [disk, memory] : [memory, disk];
  return h('div.k-stack.k-progpage',
    back,
    h('div.k-pagehead', h('h2', programName({ name: d.name })), kind ? h('span.k-tag', kind) : null, h('span.k-sp'), tabs(tab, id)),
    path ? h('small.k-mono.k-dim.k-ellipsis', { title: path }, tidyPath(path, home)) : null,
    sections.filter(Boolean).length ? sections : h('div.k-card', empty('info', 'Nothing measured for this program yet', '')),
    !d.memory && tab === 'memory' ? h('p.k-muted.k-small', programName({ name: d.name }) + ' is not running right now, so it uses no memory.') : null,
    !d.disk && tab === 'disk' ? h('p.k-muted.k-small', 'Kempt has not measured the folders of ' + programName({ name: d.name }) + ' yet. It measures the biggest programs a few times a day.') : null,
    expander('Expert details', () => expertTable({ id: d.id, path, processes: d.memory?.top?.map(t => t.pid + ' ' + t.name), measuredAt: d.memory?.at ?? d.disk?.at })));
}

function memorySection(m) {
  const b = m.browser && typeof m.browser === 'object' ? m.browser : null;
  const top = Array.isArray(m.top) ? m.top : [];
  return h('section.k-card.k-pad.k-psec',
    h('div.k-sec-h', h('span.k-label', 'Memory'), h('span.k-sp'), m.at ? h('small.k-muted', (m.stale ? 'Last measured ' : 'Measured ') + ago(m.at)) : null),
    h('div.k-pbig',
      h('div', h('div.k-vbig.k-num', aboutMem(m.bytes), tipDot(ABOUT)),
        h('small.k-muted.k-num', [programFacts(m), isNum(m.startedAt) ? 'running since ' + dayMonth(m.startedAt) : null].filter(Boolean).join(' · '),
          isNum(m.cpuPercent) ? tipDot(CPU) : null)),
      h('div.k-bigspark', spark(m.history, 300, 64, '.k-lg'), h('div.k-sparkx', h('span', '24 h ago'), h('span', '12 h'), h('span', 'now')))),
    b ? browserBlock(b) : null,
    top.length ? h('div.k-ptop',
      h('span.k-label', 'Biggest processes'),
      top.map(t => {
        const [role, tip] = roleWords(t.role);
        return h('div.k-trow.k-proc',
          h('div.k-t', h('b', role, tip ? tipDot(tip) : null), h('small.k-mono.k-dim', t.name + ' · pid ' + t.pid)),
          isNum(t.cpuPercent) ? h('small.k-num.k-muted', 'CPU ' + Math.round(t.cpuPercent) + ' %') : null,
          h('b.k-num', aboutMem(t.bytes)));
      }),
      isNum(m.processes) && m.processes > top.length ? h('small.k-muted', '+ ' + (m.processes - top.length) + ' smaller ' + plural(m.processes - top.length, 'process', 'processes')) : null) : null);
}

function browserBlock(b) {
  const sites = Array.isArray(b.sites) ? b.sites : null;
  const line = browserLine(b);
  return h('div.k-browser',
    h('span.k-label', 'Which tabs'),
    line ? h('p', line) : null,
    sites && sites.length ? h('div.k-sites',
      h('small.k-muted', 'Pages grouped by site. Only shown here, never sent anywhere.'),
      sites.slice(0, 12).map(x => h('div.k-trow', h('div.k-t', h('b', x.site), h('small.k-muted', x.processes + ' ' + plural(x.processes, 'process', 'processes'))), h('b.k-num', aboutMem(x.bytes)))),
      sites.length > 12 ? h('small.k-muted', '+ ' + (sites.length - 12) + ' more sites') : null)
      : b.siteNote ? h('p.k-muted', b.siteNote) : null,
    b.note ? h('p.k-hint', icon('info', 'k-s'), h('span', b.note)) : null);
}

function diskSection(dk) {
  const home = data.status?.machine?.home;
  const parts = diskParts(dk);
  const comps = Array.isArray(dk.components) ? dk.components : [];
  const findings = Array.isArray(data.space?.rows) ? data.space.rows : [];
  const cover = coveredBy(comps, findings);
  const coverBytes = cover.reduce((n, f) => n + (f.bytes || 0), 0);
  const job = currentJob('set_aside');
  const showJob = job && Array.isArray(job.ids) && job.ids.some(fid => mine.has(fid) || cover.some(f => f.id === fid));
  const running = job && !job.finished;
  let action = null;
  if (cover.length) {
    const btn = h('button.k-btn.k-sec', { type: 'button', disabled: running }, icon('archive', 'k-s'), 'Set aside caches (' + size(coverBytes) + ')');
    btn.addEventListener('click', () => busy(btn, async () => { const batch = cover.slice(0, BATCH.setAside); mine = new Set(batch.map(f => f.id)); await startSetAside(batch); if (currentJob('set_aside')?.finished !== false) mine = new Set(); }));
    action = h('div.k-pact', btn,
      h('small.k-muted', count(cover.length) + ' ' + plural(cover.length, 'item') + ' Kempt already found in Space. ' + (cover.length === 1 ? 'It goes to quarantine first, so you can put it back.' : 'They go to quarantine first, so you can put them back.')));
  }
  return h('section.k-card.k-pad.k-psec',
    h('div.k-sec-h', h('span.k-label', 'Disk space'), h('span.k-sp'), dk.at ? h('small.k-muted', 'Measured ' + ago(dk.at)) : null),
    h('div.k-vbig.k-num', diskSize(dk.bytes, dk.partial), dk.partial ? tipDot(PARTIAL) : null),
    h('div.k-stackbar.k-wide', parts.map(([k, w, b]) => h('i.k-part.k-p-' + k, { style: { flexGrow: String(b) }, tip: w + ': ' + size(b) }))),
    h('div.k-parts', parts.map(([k, w, b]) => {
      const folders = comps.filter(c => c.kind === k);
      const inPart = coveredBy(folders, findings, [k]);
      const [fAt, lAt] = partAt.get(k) ?? [0, 0];
      const fw = windowOf(folders, fAt, FOLDERS), lw = windowOf(inPart, lAt, LINKS);
      const move = (i, c) => { const cur = partAt.get(k) ?? [0, 0]; cur[i] = c; partAt.set(k, cur); rerender(); };
      return h('div.k-partrow',
        h('div.k-parth', h('i.k-part.k-p-' + k), h('b', w), h('span.k-sp'), h('b.k-num', diskSize(b, folders.some(c => c.partial)))),
        fw.rows.map(c => h('div.k-folder', h('span.k-mono.k-ellipsis', { title: c.path }, tidyPath(c.path, home)), h('span.k-sp'),
          folders.length > 1 ? h('small.k-num.k-muted', diskSize(c.bytes, c.partial)) : null)),
        pager({ cursor: fw.cursor, shown: fw.rows.length, total: fw.total, limit: FOLDERS }, c => move(0, c), 'folders'),
        inPart.length && k !== 'cache' && k !== 'logs' ? [lw.rows.map(f => h('a.k-more', { href: findingHref(f) }, f.title + ' · ' + size(f.bytes), icon('right', 'k-xs'))),
          pager({ cursor: lw.cursor, shown: lw.rows.length, total: lw.total, limit: LINKS }, c => move(1, c), 'findings')]
          : inPart.length ? h('small.k-ok', icon('check', 'k-xs'), ' Kempt can set ' + plural(inPart.length, 'this', 'these') + ' aside') : null);
    })),
    showJob ? jobCard(job) : action,
    !cover.length && parts.some(([k]) => k === 'cache') ? h('p.k-muted.k-small', 'Kempt has not found caches here that are safe to set aside. It only offers that for folders it checks in Space.') : null);
}
