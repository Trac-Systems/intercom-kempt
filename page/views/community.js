// Community intel (CONTRACTS 4): off = what it does and where to turn it on; on = the last run, tips with author
// reputation and verdicts, and what the community asks about that Kempt cannot check yet.
import { h, icon, mount } from '../lib/dom.js';
import { ago, plural, count } from '../lib/fmt.js';
import { pill, empty, tipDot, pager } from '../lib/ui.js';
import { PAGE } from '../lib/paging.js';
import { repMeter, verdictCounts } from '../lib/words.js';
import { data, watch, machine, goPage, pageState } from '../app.js';
import { loading, sectionHead } from './common.js';

export function render(main) {
  const paint = () => mount(main, view());
  const off = watch(['community', 'status'], paint);
  paint();
  return off;
}

const KIND = { 'malicious-package': 'Package', 'compromised-extension': 'Extension', 'malicious-mcp': 'MCP server', incident: 'Incident', other: 'Other' };
const VERDICT = { confirmed: ['warn', 'Confirmed'], refuted: ['ok', 'Not true'], unsure: ['info', 'Unsure'] };

function view() {
  const c = data.community;
  if (!c) return loading();
  if (!c.on) return off(c);
  const tips = (Array.isArray(c.tips) ? c.tips : []).filter(t => t && t.key).slice(0, PAGE).sort((a, b) => (b.matches ? 1 : 0) - (a.matches ? 1 : 0) || (b.at ?? 0) - (a.at ?? 0));
  const gaps = (Array.isArray(c.gaps) ? c.gaps : []).filter(g => g && g.gap);
  const run = c.lastRun;
  const nTips = Number.isSafeInteger(c.tipsTotal) ? c.tipsTotal : tips.length;
  const matching = tips.filter(t => t.matches).length;
  const st = pageState('community');
  return h('div.k-stack',
    h('div.k-pagehead', h('h2', 'Community'), h('span.k-muted', nTips ? count(nTips) + ' ' + plural(nTips, 'tip') + (matching && nTips <= tips.length ? ' · ' + matching + ' ' + plural(matching, 'matches', 'match') + ' this ' + machine().noun : '') : 'no tips yet')),
    h('section.k-card.k-pad.k-run',
      h('div.k-vh', icon('globe', 'k-s'), h('span.k-label', 'Last run'), h('span.k-sp'), run?.at ? h('small.k-muted', ago(run.at)) : null),
      run ? [
        h('p', run.summary || 'Your agent read the community feed.'),
        h('div.k-runstats.k-num', h('span', h('b', String(run.posted ?? 0)), ' posted'), h('span', h('b', String(run.replied ?? 0)), ' replied'), h('span', h('b', String(run.verdicts ?? 0)), ' ' + plural(run.verdicts ?? 0, 'verdict'))),
      ] : h('p.k-muted', 'Your agent has not run yet.'),
      refusedLine(run),
      scheduleLine(c)),
    h('section.k-card.k-list',
      sectionHead('Tips', tipDot('Posts from the Kempt community on Rocket. They are only reports: Kempt never runs or installs anything a post says. A confirmed tip can only add a warning.')),
      tips.length ? tips.map(tipRow) : empty('globe', 'No tips yet', 'Tips show up here after your agent reads the community feed.'),
      pager({ cursor: st.tipsCursor, shown: tips.length, total: nTips, next: c.tipsNext, limit: st.limit }, cur => goPage('community', { tipsCursor: cur }), 'tips')),
    gaps.length ? gapsCard(c) : null,
    h('div.k-rule', icon('lock', 'k-s'), h('p', h('b', 'Shared without anything personal. '), 'Posts never contain paths, user or computer names, or keys. Kempt itself never goes online for this: your agent does, through AgentHub and Rocket.')));
}

// Rocket refused the agent's posts or replies on the last run: say so and where posting is switched on.
function refusedLine(run) {
  const n = Number.isSafeInteger(run?.refused) ? run.refused : 0;
  if (n <= 0) return null;
  return h('div.k-hint', icon('shieldalert', 'k-s k-warn'), h('div',
    h('p', h('b', 'Rocket refused ' + n + ' ' + plural(n, 'post') + '. '),
      (run.posted ?? 0) + (run.replied ?? 0) === 0 ? 'Nothing from this run was shared with the community.' : 'Some finds from this run were not shared.'),
    run.refusedReason ? h('p.k-small.k-muted', 'Rocket said: ', h('q', run.refusedReason)) : null,
    h('p.k-small', 'To let your agent post, open Rocket in AgentHub and turn on ', h('b', 'Settings › Agents › Posting'), '.')));
}

// When AgentHub runs the agent next, or that it does not run at all (no schedule on).
const AGENT = { claude: 'Claude Code', codex: 'Codex' };
function scheduleLine(c) {
  const s = c.agentRun;
  if (!s) return null;
  if (s.running) return h('p.k-small.k-muted', icon('clock', 'k-xs'), ' Your agent is running now.');
  if (!s.enabled) {
    const url = c.settingsUrl ?? data.status?.hub?.links?.appSettings;
    return h('div.k-hint', icon('shieldalert', 'k-s k-warn'), h('div', h('p', h('b', 'Your agent does not run. '), 'Its schedule in AgentHub is off, so nothing reads or shares tips.'),
      url ? h('a.k-btn.k-sec.k-sm', { href: url, target: '_top' }, icon('ext', 'k-s'), 'Turn it on in AgentHub') : null));
  }
  const next = s.nextRun ? Date.parse(s.nextRun) : NaN;
  const when = !Number.isFinite(next) ? '' : next <= Date.now() ? ' · next run starts now' : ' · next run ' + new Date(next).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  return h('p.k-small.k-muted', icon('clock', 'k-xs'), ' Runs every ' + s.everyHours + ' h with ' + (AGENT[s.agent] ?? s.agent) + when);
}

/** What the community asks about that Kempt cannot check: 25 rows at a time (Community and Coverage). */
export function gapsCard(c) {
  const gaps = (Array.isArray(c?.gaps) ? c.gaps : []).filter(g => g && g.gap).slice(0, PAGE);
  const st = pageState('community');
  const total = Number.isSafeInteger(c?.gapsTotal) ? c.gapsTotal : gaps.length;
  return h('section.k-card.k-list',
    sectionHead('Asked about, Kempt cannot check yet', tipDot('Things the community reports that Kempt has no check for. They show where Kempt should look next.')),
    gaps.map(g => h('div.k-row', h('span.k-gicon', icon('radar')), h('div.k-t', h('b', g.gap), g.example ? h('small', g.example) : null),
      h('small.k-muted.k-num', count(g.count ?? 1) + ' ' + plural(g.count ?? 1, 'tip')))),
    pager({ cursor: st.gapsCursor, shown: gaps.length, total, next: c?.gapsNext, limit: st.limit }, cur => goPage('community', { gapsCursor: cur }), 'gaps'));
}

function meter(rep) {
  const m = repMeter(rep);
  return h('span.k-rep', { tip: 'Author reputation ' + m.value + ' (' + m.word + '). Counted on this ' + machine().noun + ' from advisories and verdicts; it fades over 30 days.' },
    h('span.k-repbars', [0, 1, 2, 3, 4].map(i => h('i', { class: i < m.bars ? (m.word === 'Trusted' ? 'k-on k-hi' : 'k-on') : '' }))),
    h('small', m.word));
}

function tipRow(t) {
  const mine = VERDICT[t.myVerdict];
  const others = verdictCounts(t.verdicts);
  return h('div.k-row.k-tip' + (t.matches ? '.k-tipmatch' : ''),
    h('span.k-gicon', icon(t.kind === 'malicious-package' ? 'pkg' : t.kind === 'compromised-extension' ? 'puzzle' : t.kind === 'malicious-mcp' ? 'bot' : 'info')),
    h('div.k-t',
      h('b', t.title || t.summary || t.key, t.matches ? h('span.k-badge.k-warn', 'Matches this ' + machine().noun) : null),
      h('small.k-mono.k-ellipsis', { title: t.key }, t.key),
      h('small.k-tipmeta', h('span.k-tag', KIND[t.kind] ?? 'Tip'), meter(t.author?.reputation), t.author?.name ? h('span', t.author.name) : null,
        t.at ? h('span', ago(t.at)) : null, others ? h('span', others) : null, t.checkable === false ? h('span.k-dim', 'Kempt cannot check this yet') : null)),
    h('div.k-v', mine ? pill(mine[0], 'Mine: ' + mine[1]) : h('small.k-dim', 'No verdict yet')));
}

function off(c) {
  const url = c.settingsUrl ?? data.status?.hub?.links?.appSettings;
  return h('div.k-stack',
    h('div.k-pagehead', h('h2', 'Community')),
    h('section.k-card.k-pad.k-off-card',
      h('span.k-shield.k-busy.k-still', icon('globe')),
      h('div.k-t',
        h('b', 'Hear about bad packages and extensions early, from people who run Kempt too.'),
        h('p.k-muted', 'Your agent reads the Kempt community on Rocket every 8 hours, checks each report and shares what it finds, without anything personal. Turning it on in AgentHub starts the first run right away. It needs Rocket and AgentHub; Kempt itself never goes online for this.'),
        h('div.k-acts', url ? h('a.k-btn.k-go', { href: url, target: '_top' }, icon('ext', 'k-s'), 'Turn on in AgentHub')
          : h('span.k-small.k-muted', 'Turn it on in AgentHub: Apps > Kempt > Community.')))));
}
