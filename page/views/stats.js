// Stats: honest counters (freed vs set aside), this week + all time, 12-week bars.
import { h, icon, mount } from '../lib/dom.js';
import { size, sizeParts, count, month, dayMonth, plural, isNum } from '../lib/fmt.js';
import { empty } from '../lib/ui.js';
import { data, watch } from '../app.js';
import { loading } from './common.js';

export function render(main) {
  const paint = () => mount(main, view());
  const off = watch(['stats'], paint);
  paint();
  return off;
}

function view() {
  const s = data.stats;
  if (!s) return loading();
  const a = s.allTime ?? {}, w = s.thisWeek ?? {};
  const weeks = Array.isArray(s.weeks) ? s.weeks : [];
  const startedThisMonth = !isNum(s.since) || Date.now() - s.since < 31 * 86400_000;
  const nothing = !a.freed && !a.setAside && !a.issues;
  const head = nothing
    ? h('h2.k-stathead', 'Nothing counted yet', h('span', ' Kempt counts only what really happened.'))
    : h('h2.k-stathead', (startedThisMonth ? 'So far' : 'Since ' + month(s.since)) + ', Kempt freed ' + size(a.freed || 0) + ' and caught ' + count(a.issues || 0) + ' ' + plural(a.issues || 0, 'issue') + '.',
      a.setAside ? h('span', ' ' + size(a.setAside) + ' more is set aside and can still be put back.') : null);

  return h('div.k-stack',
    head,
    h('section.k-grid4',
      tile('disk', 'Space freed', a.freed, w.freed, true, 'Deleted for good after quarantine, or emptied by you'),
      tile('archive', 'Set aside', a.setAside, w.setAside, true, 'Moved to quarantine. ' + size(a.restored || 0) + ' was put back and is not counted as freed.'),
      tile('shield', 'Issues caught', a.issues, w.issues, false, (a.alarms || 0) + ' of them were alarms'),
      tile('check', 'Fixed', a.fixed, w.fixed, false, 'Things you set aside or resolved in Kempt')),
    weeks.length ? h('section.k-grid2',
      chart('Space freed per week', weeks.map(x => ({ v: x.freed || 0, start: x.start })), true),
      chart('Issues caught per week', weeks.map(x => ({ v: x.issues || 0, start: x.start })), false)) : h('div.k-card', empty('chart', 'No weeks yet')),
    h('div.k-card.k-pad.k-honest', icon('check', 'k-ok'),
      h('p', h('b', 'Counted, not estimated. '), 'Every number is a real file Kempt moved or a real issue it found. Anything you put back from quarantine is not counted as freed.')));
}

function tile(ic, label, all, week, bytes, tip) {
  const [v, u] = bytes ? sizeParts(all || 0) : [count(all || 0), ''];
  return h('div.k-card.k-pad.k-tile', { tip },
    h('div.k-vh', icon(ic, 'k-s'), h('span.k-label', label)),
    h('div.k-tbig.k-num', v, u ? h('small', ' ' + u) : null),
    h('div.k-muted', 'This week ', h('b.k-num', bytes ? size(week || 0) : count(week || 0))));
}

function niceMax(v) {
  if (v <= 0) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 2, 2.5, 4, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

function chart(title, series, bytes) {
  const fmt = v => (bytes ? size(v) : count(v));
  const max = Math.max(0, ...series.map(x => x.v));
  const top = niceMax(max);
  const total = series.reduce((n, x) => n + x.v, 0);
  const peak = max > 0 ? series.findIndex(x => x.v === max) : -1;
  const last = series.length - 1;
  const ticks = [top, top / 2, 0];
  const tickLabel = t => (!bytes ? count(t) : t === 0 ? '0' : t >= 1e12 ? +(t / 1e12).toFixed(1) + ' TB' : t >= 1e9 ? +(t / 1e9).toFixed(1) + ' GB' : Math.round(t / 1e6) + ' MB');
  return h('div.k-card.k-pad.k-chart',
    h('div.k-chart-h', h('b', title), h('span.k-muted.k-num', 'last ' + series.length + ' weeks · ' + fmt(total))),
    h('div.k-plot',
      h('div.k-grid', ticks.map(t => h('div', h('span.k-num', tickLabel(t))))),
      h('div.k-bars', { role: 'img', 'aria-label': title + ', ' + series.map((x, i) => (i === last ? 'this week' : 'week of ' + dayMonth(x.start)) + ': ' + fmt(x.v)).join('; ') },
        series.map((x, i) => {
          const pct = top ? (x.v / top) * 100 : 0;
          const label = i === last || (i === peak && x.v > 0);
          return h('div.k-col', { tip: (i === last ? 'This week' : 'Week of ' + dayMonth(x.start)) + ': ' + fmt(x.v), tabindex: 0 },
            h('div.k-bar' + (i === last ? '.k-now' : ''), { style: { height: x.v > 0 ? Math.max(2, pct) + '%' : '0' } },
              label ? h('span.k-blabel.k-num', fmt(x.v)) : null));
        }))),
    h('div.k-xaxis', series.map((x, i) => h('span', i === last ? 'This week' : i % 4 === 0 && i < last - 1 ? dayMonth(x.start) : ''))));
}
