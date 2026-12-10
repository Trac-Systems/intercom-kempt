import { readJsonOr, writeJson } from './files.js';
import { diskAlertLevel, diskKey } from './volumes.js';

const LIMIT = 1000;
const WARN_SLOTS = 800;
const REFUSAL_TTL = 60 * 60_000;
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

export function createAlerts({ hub, file, changed, log, now = Date.now }) {
  const saved = readJsonOr(file, []);
  const admitted = (Array.isArray(saved) ? saved : []).filter(row => typeof row?.key === 'string' && row.key.length <= 120 &&
    typeof row.scanner === 'string' && Object.hasOwn(rank, row.level))
    .sort((a, b) => rank[b.level] - rank[a.level] || Number(b.accepted) - Number(a.accepted)).slice(0, LIMIT);
  const sent = new Map(admitted.map(({ key, scanner, level, accepted }) => [key, { key, scanner, level, accepted: accepted === true }]));
  if (sent.size !== saved.length) {
    log('Kempt normalized the alert delivery history. Some older remote alerts may need manual review.');
    writeJson(file, [...sent.values()]);
  }
  const wanted = new Map();
  const seen = new Map();
  const refused = new Map();
  const omissions = new Map();
  let active, closed = false;
  function suppression(key) {
    const row = refused.get(key);
    if (row && row.until <= now()) refused.delete(key);
    else return row?.operation;
  }
  function suppress(key, operation) {
    refused.delete(key);
    if (refused.size >= LIMIT) refused.delete(refused.keys().next().value);
    refused.set(key, { operation, until: now() + REFUSAL_TTL });
  }

  function canClear(row) {
    const scan = seen.get(row.scanner);
    if (!scan) return false;
    if (row.scanner !== 'vitals') return scan.complete;
    if (row.key === 'memory') return scan.memory;
    return scan.disks.has(row.key) || scan.completeDisks;
  }

  function next() {
    const warnings = [...sent.values()].filter(row => row.level === 'warn').length;
    for (const [key, state] of sent) {
      if (!wanted.has(key) && canClear(state) && suppression(key) !== 'clear') return { key, clear: true };
    }
    for (const row of wanted.values()) {
      if (suppression(row.key) === row.alert.level) continue;
      const previous = sent.get(row.key);
      if (!previous && (sent.size >= LIMIT || row.alert.level === 'warn' && warnings >= WARN_SLOTS)) continue;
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
        suppress(key, row.clear ? 'clear' : row.alert.level);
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
    total: () => wanted.size + [...omissions.values()].reduce((sum, count) => sum + count, 0),
    truncated: () => [...omissions.values()].some(count => count > 0),
    list: () => [...wanted.values()].map(({ alert }) => ({ ...alert })).sort((a, b) => rank[b.level] - rank[a.level]),
    update(scanner, { findings, inventory, coverage = [] }) {
      if (!findings || closed) return;
      const before = JSON.stringify([...wanted.keys()].map(key => [key, wanted.get(key).alert]));
      const diskRows = inventory?.volumes ?? [];
      const complete = !coverage.some(row => row.state === 'no-access' || row.state === 'skipped' && /time|partly|truncat|stopped/iu.test(row.note ?? ''));
      seen.set(scanner, { complete, memory: !!inventory?.memory,
        disks: new Set(diskRows.filter(volume => volume.connected === false || Number.isFinite(volume.free)).map(diskKey)),
        completeDisks: !inventory?.volumesTruncated && coverage.some(row => row.area === 'disk' && row.state === 'ok') });
      for (const [key, previous] of wanted) if (previous.scanner === scanner && canClear(previous)) wanted.delete(key);

      const matches = findings.filter(f => f.level === 'alarm' && !(scanner === 'vitals' && ['disk', 'memory'].includes(f.kind))).map(forFinding);
      if (scanner === 'vitals') {
        matches.push(...diskRows.map(diskAlert).filter(Boolean));
        if (findings.some(f => f.kind === 'memory' && f.level === 'alarm')) {
          matches.push({ key: 'memory', level: 'alarm', title: 'Memory has been under heavy pressure for over 10 minutes', path: '#/' });
        }
      }
      const candidates = new Map(wanted);
      for (const alert of matches) {
        const previous = candidates.get(alert.key);
        if (!previous || higher(alert.level, previous.alert.level)) candidates.set(alert.key, { key: alert.key, scanner, alert });
      }
      const ordered = [...candidates.values()].sort((a, b) => rank[b.alert.level] - rank[a.alert.level] ||
        Number(sent.has(b.key)) - Number(sent.has(a.key)));
      wanted.clear();
      for (const row of ordered.slice(0, LIMIT)) wanted.set(row.key, row);
      let omitted = 0;
      for (const row of ordered.slice(LIMIT)) {
        // Keep delivery state for a still-present key until a later complete scan can reconcile it.
        if (row.scanner === scanner) omitted++;
        else {
          const prior = seen.get(row.scanner);
          if (prior) { prior.complete = false; prior.completeDisks = false; prior.disks.delete(row.key); }
          omissions.set(row.scanner, (omissions.get(row.scanner) ?? 0) + 1);
        }
      }
      omissions.set(scanner, omitted || (!complete ? omissions.get(scanner) ?? 0 : 0));
      if (omitted) {
        const prior = seen.get(scanner);
        prior.complete = false;
        prior.completeDisks = false;
        for (const row of ordered.slice(LIMIT)) prior.disks.delete(row.key);
      }
      for (const [key, row] of refused) if (row.until <= now() || row.operation !== 'clear' && !wanted.has(key)) refused.delete(key);
      if (before !== JSON.stringify([...wanted.keys()].map(key => [key, wanted.get(key).alert]))) changed('alerts');
      if (hub.available && !active) {
        active = send().catch(() => log('Kempt could not sync alerts with AgentHub.')).finally(() => { active = null; });
      }
    },
    close() { closed = true; return active; },
  };
}
