import { readJsonOr, writeJson } from './files.js';
import { diskAlertLevel, diskKey } from './volumes.js';

const rank = { warn: 1, alarm: 2 };
const higher = (a, b) => rank[a] > (rank[b] ?? 0);

function forFinding(finding) {
  const titles = {
    'malicious-package': 'A package known to be harmful is installed',
    secret: 'A credential is exposed in a shared location',
    'seed-phrase': 'A wallet recovery phrase is exposed',
    keystore: 'An unprotected wallet key is exposed',
  };
  return { key: finding.id, level: 'alarm', title: titles[finding.kind] ?? 'Kempt found a serious safety issue',
    path: '#/safety/' + encodeURIComponent(finding.id) };
}

function diskAlert(volume) {
  const level = diskAlertLevel(volume);
  if (!level) return null;
  const { ttfHours } = volume;
  const forecast = Number.isFinite(ttfHours) && ttfHours < 72;
  return { key: diskKey(volume), level,
    title: 'A drive is running low on free space',
    text: forecast ? 'At the current rate this drive may fill within ' + Math.max(1, Math.ceil(ttfHours)) + ' hours.' :
      'Review the affected drive in Kempt.', path: '#/space' };
}

export function createAlerts({ hub, file, changed, log }) {
  const sent = new Map(readJsonOr(file, []).map(row => [row.key, row]));
  const wanted = new Map();
  const seen = new Map();
  const refused = new Map();
  let active, closed = false;

  function canClear(row) {
    const scan = seen.get(row.scanner);
    if (!scan) return false;
    if (row.scanner !== 'vitals') return scan.complete;
    if (row.key === 'memory') return scan.memory;
    return scan.disks.has(row.key) || scan.completeDisks;
  }

  function next() {
    for (const [key, state] of sent) {
      if (!wanted.has(key) && canClear(state) && refused.get(key) !== 'clear') return { key, clear: true };
    }
    for (const row of wanted.values()) {
      if (refused.get(row.key) === row.alert.level) continue;
      const previous = sent.get(row.key);
      if (!previous || higher(row.alert.level, previous.level) || !previous.accepted) {
        return { key: row.key, ...row };
      }
    }
    return null;
  }

  async function send() {
    for (let count = 0; count < 20 && !closed; count++) {
      const row = next();
      if (!row) return;
      const { key } = row;
      const previous = sent.get(key);
      if (!row.clear) {
        sent.set(key, { key, scanner: row.scanner, level: row.alert.level, accepted: false });
        writeJson(file, [...sent.values()]);
      }
      const result = await (row.clear ? hub.clearAlert(key) : hub.alert(row.alert));
      if (!result?.ok && result?.queued) return;
      if (!result?.ok) {
        refused.set(key, row.clear ? 'clear' : row.alert.level);
        if (!row.clear && previous?.accepted) sent.set(key, previous);
        else if (!row.clear) sent.delete(key);
      } else if (row.clear) {
        sent.delete(key);
        refused.delete(key);
      } else {
        sent.get(key).accepted = true;
        refused.delete(key);
      }
      writeJson(file, [...sent.values()]);
    }
  }

  return {
    list: () => [...wanted.values()].map(({ alert }) => ({ ...alert })).sort((a, b) => rank[b.level] - rank[a.level]),
    update(scanner, { findings, inventory, coverage = [] }) {
      if (!findings || closed) return;
      const before = JSON.stringify([...wanted.keys()].map(key => [key, wanted.get(key).alert]));
      const diskRows = inventory?.volumes ?? [];
      const complete = !coverage.some(row => row.state === 'no-access' || row.state === 'skipped' && /time|partly|truncat|stopped/iu.test(row.note ?? ''));
      seen.set(scanner, { complete, memory: !!inventory?.memory,
        disks: new Set(diskRows.filter(volume => volume.connected === false || Number.isFinite(volume.free)).map(diskKey)),
        completeDisks: coverage.some(row => row.area === 'disk' && row.state === 'ok') });
      for (const [key, previous] of wanted) if (previous.scanner === scanner && canClear(previous)) wanted.delete(key);

      const matches = findings.filter(f => f.level === 'alarm' && !(scanner === 'vitals' && ['disk', 'memory'].includes(f.kind))).map(forFinding);
      if (scanner === 'vitals') {
        matches.push(...diskRows.map(diskAlert).filter(Boolean));
        if (findings.some(f => f.kind === 'memory' && f.level === 'alarm')) {
          matches.push({ key: 'memory', level: 'alarm', title: 'Memory has been under heavy pressure for over 10 minutes', path: '#/' });
        }
      }
      for (const alert of matches) {
        const previous = wanted.get(alert.key);
        if (!previous || higher(alert.level, previous.alert.level)) wanted.set(alert.key, { key: alert.key, scanner, alert });
      }
      for (const [key, level] of refused) if (level !== 'clear' && !wanted.has(key)) refused.delete(key);
      if (before !== JSON.stringify([...wanted.keys()].map(key => [key, wanted.get(key).alert]))) changed('alerts');
      if (hub.available && !active) {
        active = send().catch(() => log('Kempt could not sync alerts with AgentHub.')).finally(() => { active = null; });
      }
    },
    close() { closed = true; return active; },
  };
}
