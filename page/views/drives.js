// Drives (helper D): one row per drive from status.vitals.volumes. Shared by Home (compact), Space (full) and
// Settings (which drives Kempt checks for space). The only question Kempt asks: "Check “Travel USB” for space too?"
import { h, icon } from '../lib/dom.js';
import { toggle, toast, fail, busy } from '../lib/ui.js';
import { tidyPath } from '../lib/fmt.js';
import { sortDrives, driveName, driveKind, driveHealth, driveFree, driveUsed, driveAway, driveFill, driveScan, driveQuestion } from '../lib/resources.js';
import { tool } from '../api.js';
import { data, refresh } from '../app.js';

export const drives = () => sortDrives(data.status?.vitals?.volumes);

/** Remember whether Kempt looks for space on this drive. */
export async function setDriveScan(v, scan) {
  try {
    data.settings = await tool('settings_set', { patch: { drives: { [v.key]: { scan } } } });
    toast(scan ? 'Kempt checks “' + driveName(v) + '” for space from its next check' : 'Kempt leaves “' + driveName(v) + '” out of space checks');
    refresh('status');
  } catch (e) { fail(e); }
}

const meterClass = (v, used) => (driveHealth(v)?.[1] === 'bad' ? 'k-fill-bad' : used > 0.98 ? 'k-fill-bad' : used > 0.9 ? 'k-fill-warn' : 'k-fill-n');

function bar(v) {
  const used = driveUsed(v);
  if (used == null) return null;
  return h('div.k-meter.k-dmeter', { tip: Math.round((1 - used) * 100) + ' % free' },
    h('i.' + meterClass(v, used), { style: { width: (used * 100).toFixed(1) + '%' } }));
}

/** "Check “Travel USB” for space too?" Yes / No. */
export function driveAsk(v) {
  const q = driveQuestion(v);
  if (!q) return null;
  const yes = h('button.k-btn.k-sec.k-sm', { type: 'button' }, 'Yes, check it');
  const no = h('button.k-btn.k-ghost.k-sm', { type: 'button' }, 'No');
  yes.addEventListener('click', () => busy(yes, () => setDriveScan(v, true)));
  no.addEventListener('click', () => busy(no, () => setDriveScan(v, false)));
  return h('div.k-dask', h('span', q), h('span.k-sp'), no, yes);
}

/** One drive. compact = Home card (one line), else the full Space row. */
export function driveRow(v, { compact = false } = {}) {
  const home = data.status?.machine?.home;
  const away = driveAway(v);
  const health = driveHealth(v);
  const fill = driveFill(v);
  const scan = driveScan(v);
  const ic = v.external ? 'usb' : 'disk';
  const where = v.mount || v.lastMount;
  if (compact) {
    // One line: which drive, then the one thing to know (failing, away, or how much is free).
    const right = health && health[1] !== 'ok' ? h('small.k-' + health[1], health[0])
      : away ? h('small', away) : h('small.k-num', driveFree(v).replace(/ free of .*/u, ' free'));
    return h('div.k-drow.k-compact' + (away ? '.k-away' : ''), { dataset: { drive: v.key ?? '' }, tip: driveKind(v) + ' · ' + (away ?? driveFree(v)) },
      icon(ic, 'k-s k-dim'), h('b.k-ellipsis', driveName(v)), h('span.k-sp'), right);
  }
  const lines = [];
  if (away) lines.push(h('small', icon('plug', 'k-xs'), ' ', away, v.lastMount ? h('span.k-mono.k-dim', ' · ' + v.lastMount) : null));
  else if (where) lines.push(h('small.k-mono.k-dim', tidyPath(where, home)));
  const notes = [];
  if (fill) notes.push(h('span', icon('clock', 'k-xs'), ' At this pace, ' + fill));
  else if (!away && v.total) notes.push(h('span', 'Not filling up at the moment'));
  if (scan === 'always') notes.push(h('span', 'Checked for space'));
  else if (scan === 'never') notes.push(h('span', 'Backup drive: Kempt never cleans it'));
  else if (scan === true) notes.push(h('span', 'Checked for space'));
  else if (scan === false) notes.push(h('span', 'Not checked for space'));
  return h('div.k-drow' + (away ? '.k-away' : '') + (health?.[1] === 'bad' ? '.k-failing' : ''), { dataset: { drive: v.key ?? '' } },
    h('span.k-gicon', icon(ic)),
    h('div.k-t',
      h('div.k-dhead', h('b', driveName(v)), h('span.k-tag', driveKind(v)), h('span.k-sp'),
        health ? h('span.k-pill.k-' + health[1], h('span.k-dot'), health[0]) : null),
      h('div.k-dfree.k-num', driveFree(v)),
      bar(v),
      lines,
      notes.length ? h('small.k-dnotes', notes) : null,
      driveAsk(v)));
}

/** Settings: which drives Kempt checks for space. */
export function driveSettingRow(v) {
  const scan = driveScan(v);
  const away = driveAway(v);
  const text = scan === 'always' ? 'The drive this computer starts from. Always checked.'
    : scan === 'never' ? 'A backup drive. Kempt never suggests cleaning it.'
      : [driveKind(v), away, scan === null ? 'Not decided yet' : null].filter(Boolean).join(' · ');
  return h('div.k-set', h('div.k-t', h('b', icon(v.external ? 'usb' : 'disk', 'k-xs k-dim'), ' ', driveName(v)), h('small', text)),
    scan === 'always' || scan === 'never' ? null
      : toggle(scan === true, on => setDriveScan(v, on), 'Check ' + driveName(v) + ' for space'));
}
