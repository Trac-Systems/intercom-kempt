// Coverage: what Kempt checked on this machine and what it could not check (gaps), plus the advisory feeds.
import { h, icon, mount } from '../lib/dom.js';
import { ago, count, plural, size } from '../lib/fmt.js';
import { pill, tipDot } from '../lib/ui.js';
import { data, watch, machine } from '../app.js';
import { loading, sectionHead } from './common.js';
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

export function render(main) {
  const paint = () => mount(main, view());
  const off = watch(['coverage', 'status', 'community'], paint);
  paint();
  return off;
}

function view() {
  const c = data.coverage;
  if (!c) return loading();
  const rows = (Array.isArray(c.coverage) ? c.coverage : []).filter(r => r && typeof r === 'object');
  const gaps = rows.filter(isGap);
  const scans = data.status?.scans ?? {};
  const scanning = new Set(data.status?.scanning ?? []);
  const m = machine();
  const feeds = Array.isArray(c.intel?.feeds) ? c.intel.feeds : [];
  const checked = rows.filter(r => r.state === 'ok').length;
  const asked = data.community?.on && Array.isArray(data.community.gaps) ? data.community.gaps.filter(g => g && g.gap) : [];

  return h('div.k-stack',
    h('div.k-pagehead', h('h2', 'What Kempt checked on this ' + m.noun),
      h('span.k-muted.k-num', count(checked) + ' checked · ' + count(gaps.length) + ' ' + plural(gaps.length, 'gap'))),
    gaps.length ? h('section.k-card.k-list',
      sectionHead('Could not check'),
      gaps.map(r => h('div.k-row',
        h('span.k-gicon', icon(iconFor(r.scanner))),
        h('div.k-t', h('b', r.area || r.scanner), h('small', r.note || r.source || '')),
        stateTag(r.state)))) : null,
    asked.length ? gapsCard(asked) : null,
    h('section.k-grid2.k-covgrid', CHECKS.map(([id, title, ic]) => {
      const run = scans[id];
      const mine = rows.filter(r => r.scanner === id);
      const status = scanning.has(id) ? h('span.k-pill.k-off', h('span.k-spin.k-xs'), 'Checking')
        : !run ? h('span.k-pill.k-off', 'Not run yet')
          : run.ok === false ? pill('warn', 'Failed') : null;
      return h('div.k-card.k-cov',
        h('div.k-cov-h', h('span.k-gicon', icon(ic)), h('div.k-t', h('b', title),
          h('small', run?.at ? 'Checked ' + ago(run.at) + ' · ' + count(run.count ?? 0) + ' ' + plural(run.count ?? 0, 'finding') : 'Waiting for its first run')), status),
        mine.length ? h('div.k-covrows', mine.slice(0, 30).map(r => h('div.k-covrow',
          h('span.k-dot.' + (r.state === 'ok' ? 'k-ok' : isGap(r) ? 'k-warn' : 'k-off')),
          h('span.k-t', r.area || r.source || '', r.source && r.area ? h('span.k-dim', ' · ' + r.source) : null),
          r.note ? tipDot(r.note) : null))) : null);
    })),
    h('section.k-card.k-list',
      sectionHead('Advisory feeds', c.intel?.indicators ? h('span.k-dim.k-num', count(c.intel.indicators) + ' local ' + plural(c.intel.indicators, 'indicator')) : null),
      feeds.length ? feeds.map(f => h('div.k-row',
        h('div.k-t', h('b', f.name), h('small.k-num', f.records ? count(f.records) + ' advisories' + (f.bytes ? ' · ' + size(f.bytes) : '') : 'empty')),
        f.ok === false ? h('span', { tip: f.error || 'Last update failed' }, pill('warn', 'Update failed')) : h('small.k-muted', f.at ? 'Updated ' + ago(f.at) : 'Not downloaded yet')))
        : h('p.k-muted.k-pad', 'Not downloaded yet. Until then, package checks cannot tell you about known problems.')));
}

function iconFor(id) { return CHECKS.find(c => c[0] === id)?.[2] ?? 'radar'; }
function stateTag(state) { const [lvl, text] = STATE[state] ?? ['info', state || 'Unknown']; return pill(lvl, text); }
