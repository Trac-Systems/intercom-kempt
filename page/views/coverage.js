// Coverage: what Kempt checked on this machine and what it could not check (gaps), plus the advisory feeds.
import { h, icon, mount } from '../lib/dom.js';
import { ago, count, plural, size } from '../lib/fmt.js';
import { pill, tipDot, pager, seg, searchBox } from '../lib/ui.js';
import { windowOf } from '../lib/paging.js';
import { data, watch, machine, goPage, pageState, fetchPage } from '../app.js';
import { loading, sectionHead, pagedDrawer } from './common.js';
import { gapsCard } from './community.js';

const CHECKS = [
  ['vitals', 'Disk and memory', 'disk'], ['garbage', 'Space', 'broom'], ['processes', 'Running programs', 'pulse'],
  ['packages', 'Packages', 'pkg'], ['agents', 'Agents and MCP', 'bot'], ['extensions', 'Extensions', 'puzzle'],
  ['startup', 'Startup items', 'startup'], ['secrets', 'Secrets', 'key'], ['wallets', 'Wallets', 'wallet'],
];
const STATE = {
  ok: ['ok', 'Checked'], 'not-found': ['info', 'Not on this machine'], skipped: ['warn', 'Skipped'],
  'no-access': ['warn', 'No access'], unsupported: ['info', 'Not supported here'],
};
const isGap = r => r.state === 'skipped' || r.state === 'no-access' || r.state === 'unsupported';

const GAP_STATES = [['skipped', 'Skipped'], ['no-access', 'No access'], ['unsupported', 'Not supported']];
const FEEDS = 20, ROWS = 30;
let feedAt = 0, feedQuery = '';
let rerender = () => {};
export function render(main) {
  const search = searchBox(feedQuery, q => { feedQuery = q; feedAt = 0; rerender(); }, 'Search feeds');
  const paint = () => { const had = document.activeElement === search; mount(main, view(search)); if (had) search.focus(); };
  rerender = paint;
  const off = watch(['coverage', 'coverage.gaps', 'status', 'community'], paint);
  paint();
  return () => { off(); rerender = () => {}; };
}

/** Counts per state, per check: from the server summary, or counted here from an older server's full list. */
function summaryOf(c) {
  if (c.summary?.byState) return c.summary;
  const byScanner = {}, byState = {};
  for (const r of Array.isArray(c.allRows) ? c.allRows : []) {
    if (!r || typeof r !== 'object') continue;
    (byScanner[r.scanner] ??= {})[r.state] = (byScanner[r.scanner][r.state] ?? 0) + 1;
    byState[r.state] = (byState[r.state] ?? 0) + 1;
  }
  return { byScanner, byState };
}

function view(search) {
  const c = data.coverage;
  if (!c) return loading();
  const rows = (Array.isArray(c.coverage) ? c.coverage : []).filter(r => r && typeof r === 'object');
  const sum = summaryOf(c);
  const G = data['coverage.gaps'];
  const gapState = pageState('coverage.gaps').state;
  const nGaps = GAP_STATES.reduce((n, [st]) => n + (sum.byState[st] ?? 0), 0);
  const gaps = Array.isArray(G?.rows) ? G.rows.filter(r => r && typeof r === 'object') : [];
  if (nGaps && !sum.byState[gapState]) goPage('coverage.gaps', { state: GAP_STATES.find(([st]) => sum.byState[st])[0], cursor: 0 });
  const scans = data.status?.scans ?? {};
  const scanning = new Set(data.status?.scanning ?? []);
  const m = machine();
  const allFeeds = (Array.isArray(c.intel?.feeds) ? c.intel.feeds : []).filter(f => f && f.name);
  const feeds = feedQuery ? allFeeds.filter(f => String(f.name).toLowerCase().includes(feedQuery.toLowerCase())) : allFeeds;
  const fw = windowOf(feeds, feedAt, FEEDS);
  feedAt = fw.cursor;
  const checked = sum.byState.ok ?? rows.filter(r => r.state === 'ok').length;
  const asked = data.community?.on && Array.isArray(data.community.gaps) ? data.community.gaps.filter(g => g && g.gap) : [];

  return h('div.k-stack',
    h('div.k-pagehead', h('h2', 'What Kempt checked on this ' + m.noun),
      h('span.k-muted.k-num', count(checked) + ' checked · ' + count(nGaps) + ' ' + plural(nGaps, 'gap'))),
    nGaps ? h('section.k-card.k-list',
      sectionHead('Could not check', seg(GAP_STATES.filter(([st]) => sum.byState[st]).map(([st, w]) => [st, w + ' ' + count(sum.byState[st])]), gapState, v => goPage('coverage.gaps', { state: v, cursor: 0 }), 'Which gaps')),
      !G ? loading() : gaps.length ? gaps.map(r => h('div.k-row',
        h('span.k-gicon', icon(iconFor(r.scanner))),
        h('div.k-t', h('b', r.area || r.scanner), h('small', r.note || r.source || '')),
        stateTag(r.state))) : h('p.k-muted.k-small', 'None.'),
      G ? pager({ cursor: G.cursor, shown: gaps.length, total: G.total, next: G.next, limit: pageState('coverage.gaps').limit }, cur => goPage('coverage.gaps', { cursor: cur }), 'gaps') : null) : null,
    asked.length ? gapsCard(data.community) : null,
    h('section.k-grid2.k-covgrid', CHECKS.map(([id, title, ic]) => {
      const run = scans[id];
      const mine = rows.filter(r => r.scanner === id).slice(0, ROWS);
      const n = Object.values(sum.byScanner?.[id] ?? {}).reduce((a, b) => a + b, 0);
      const more = Math.max(0, n - mine.length);
      const status = scanning.has(id) ? h('span.k-pill.k-off', h('span.k-spin.k-xs'), 'Checking')
        : !run ? h('span.k-pill.k-off', 'Not run yet')
          : run.ok === false ? pill('warn', 'Failed') : null;
      return h('div.k-card.k-cov',
        h('div.k-cov-h', h('span.k-gicon', icon(ic)), h('div.k-t', h('b', title),
          h('small', run?.at ? 'Checked ' + ago(run.at) + ' · ' + count(run.count ?? 0) + ' ' + plural(run.count ?? 0, 'finding') : 'Waiting for its first run')), status),
        mine.length ? h('div.k-covrows', mine.map(covRow),
          more ? h('button.k-more', { type: 'button', onclick: () => evidence(id, title) }, '+ ' + count(more) + ' more', icon('right', 'k-xs')) : null) : null);
    })),
    h('section.k-card.k-list',
      sectionHead('Advisory feeds', [c.intel?.indicators ? h('span.k-dim.k-num', count(c.intel.indicators) + ' local ' + plural(c.intel.indicators, 'indicator')) : null,
        allFeeds.length > FEEDS ? search : null]),
      fw.rows.length ? fw.rows.map(f => h('div.k-row',
        h('div.k-t', h('b', f.name), h('small.k-num', f.records ? count(f.records) + ' advisories' + (f.bytes ? ' · ' + size(f.bytes) : '') : 'empty')),
        f.ok === false ? h('span', { tip: f.error || 'Last update failed' }, pill('warn', 'Update failed')) : h('small.k-muted', f.at ? 'Updated ' + ago(f.at) : 'Not downloaded yet')))
        : feedQuery ? h('p.k-muted.k-pad', 'No feed matches.') : h('p.k-muted.k-pad', 'Not downloaded yet. Until then, package checks cannot tell you about known problems.'),
      pager({ cursor: fw.cursor, shown: fw.rows.length, total: fw.total, limit: FEEDS }, cur => { feedAt = cur; rerender(); }, 'feeds')));
}

function covRow(r) {
  return h('div.k-covrow',
    h('span.k-dot.' + (r.state === 'ok' ? 'k-ok' : isGap(r) ? 'k-warn' : 'k-off')),
    h('span.k-t', r.area || r.source || '', r.source && r.area ? h('span.k-dim', ' · ' + r.source) : null),
    r.note ? tipDot(r.note) : null);
}
/** Everything one check looked at, 25 rows at a time. */
function evidence(id, title) {
  pagedDrawer(title, cursor => fetchPage('coverage', 'coverage', { scanner: id, limit: 25, cursor }, r => r?.scanner === id), covRow, 'rows');
}

function iconFor(id) { return CHECKS.find(c => c[0] === id)?.[2] ?? 'radar'; }
function stateTag(state) { const [lvl, text] = STATE[state] ?? ['info', state || 'Unknown']; return pill(lvl, text); }
