import { randomUUID } from 'node:crypto';
import { readdirSync, unlinkSync } from 'node:fs';
import { listPage, countBy } from './list-page.js';
import { join } from 'node:path';
import { readJsonOr, writeJson } from './files.js';
import { boundEvidence } from './finding-evidence.js';
import { findingHelp } from './finding-help.js';
import { findSecrets } from './secretlike.js';
import { findSeeds } from './seed.js';

export const TASK_FINDING_LIMIT = 200;
const OPEN_LIMIT = 200;
const HISTORY_LIMIT = 1000;
const VERIFY_LIMIT = 20;
const idPattern = /^[a-z0-9][a-z0-9-]{0,79}$/iu;
const open = new Set(['queued', 'sent', 'working']);
const states = [...open, 'done', 'failed', 'cancelled'];
export const taskStates = states;
const fault = (message, code = 'conflict') => Object.assign(new Error(message), { code });
const copyText = task => 'Kempt asks your agent: ' + task.title + '. Start with kempt_task ' + JSON.stringify({ id: task.id }) + '.';

function cleanNote(note) {
  if (note && (findSecrets(note, { max: 1 }).length || findSeeds(note, { max: 1 }).length)) throw fault('Leave credentials out of the task note.', 'invalid_argument');
  return note;
}

function facts(finding, os) {
  const { id, scanner, kind, level, title, detail, expert, paths, bytes, since } = finding;
  const bounded = boundEvidence(expert, { byteLimit: 20_000 });
  const howTo = boundEvidence(finding.howTo ?? findingHelp({ ...finding, expert: { ...expert, remediation: finding.fix } }, os),
    { byteLimit: 10_000 });
  return { id, scanner, kind, level, title, detail, expert: bounded.expert,
    expertTotals: { ...finding.expertTotals, ...bounded.totals }, expertTruncated: Boolean(finding.expertTruncated || bounded.truncated),
    paths: (paths ?? []).slice(0, 50), pathsTotal: finding.pathsTotal ?? paths?.length ?? 0, bytes, since,
    howTo: howTo.expert, ...(howTo.truncated || finding.howToTruncated ? { howToTruncated: true } : {}) };
}

export function createTasks({ file, store, scan, hub, platform, changed, log, now = Date.now }) {
  const location = file('tasks.json');
  const loaded = readJsonOr(location, []);
  const records = new Map();
  for (const task of Array.isArray(loaded) ? loaded : []) {
    if (!idPattern.test(task?.id ?? '') || !states.includes(task.state)) continue;
    const ids = Array.isArray(task.findingIds) ? [...new Set(task.findingIds.filter(id => typeof id === 'string' && id.length <= 120))] : [];
    const findingIds = ids.slice(0, TASK_FINDING_LIMIT);
    const findingIdsTotal = Math.max(ids.length, Number.isSafeInteger(task.findingIdsTotal) ? task.findingIdsTotal : 0);
    const { id, title, state, createdAt, updatedAt, sentVia, note, hubId, agent, verifiedAt, outcome, perFinding } = task;
    const text = (value, limit) => typeof value === 'string' && !findSecrets(value, { max: 1 }).length &&
      !findSeeds(value, { max: 1 }).length ? value.slice(0, limit) : undefined;
    const time = value => Number.isFinite(value) ? value : undefined;
    records.set(id, { id, title: text(title, 120), state, createdAt: time(createdAt), updatedAt: time(updatedAt),
      sentVia: ['agenthub', 'copy'].includes(sentVia) ? sentVia : undefined, note: text(note, 1000), hubId: text(hubId, 120),
      agent: text(agent, 60), verifiedAt: time(verifiedAt), outcome: ['fixed', 'still-there', 'partly'].includes(outcome) ? outcome : undefined, findingIds,
      ...(findingIdsTotal > findingIds.length ? { findingIdsTotal } : {}),
      ...(perFinding ? { perFinding: Object.fromEntries(findingIds.filter(id => Object.hasOwn(perFinding, id)).map(id => [id, perFinding[id] === 'fixed' ? 'fixed' : 'still-there'])) } : {}),
    });
  }
  const verifying = new Map();
  const deliveries = new Set();
  let closed = false;
  const snapshot = task => structuredClone(task);
  // Open tasks carry the request text, so the person can also paste it into an agent when none picks the task up.
  const withCopy = task => ({ ...snapshot(task), ...(open.has(task.state) ? { copyText: copyText(task) } : {}) });
  const factsFile = id => file(join('task-facts', id + '.json'));
  function trim() {
    const recent = [...records.values()].sort((a, b) => b.updatedAt - a.updatedAt || b.createdAt - a.createdAt || b.id.localeCompare(a.id));
    const removed = [...recent.filter(task => open.has(task.state)).slice(OPEN_LIMIT),
      ...recent.filter(task => !open.has(task.state)).slice(HISTORY_LIMIT)];
    for (const task of removed) records.delete(task.id);
    return removed;
  }
  function removeFacts(id) {
    try { unlinkSync(factsFile(id)); } catch (error) {
      if (error.code !== 'ENOENT') log('Kempt could not prune an old task snapshot.');
    }
  }
  const save = () => {
    const removed = trim();
    writeJson(location, [...records.values()]);
    for (const task of removed) removeFacts(task.id);
    changed('tasks');
  };
  const removed = trim();
  if (removed.length || JSON.stringify([...records.values()]) !== JSON.stringify(loaded)) {
    log(removed.length ? 'Kempt retired ' + removed.length + ' saved task records and their generated snapshots at the retention limit.'
      : 'Kempt normalized saved task evidence to its retention limits.');
    writeJson(location, [...records.values()]);
  }
  try {
    for (const name of readdirSync(file('task-facts'))) {
      if (name.endsWith('.json') && idPattern.test(name.slice(0, -5)) && !records.has(name.slice(0, -5))) removeFacts(name.slice(0, -5));
    }
  } catch (error) { if (error.code !== 'ENOENT') throw error; }
  const requireTask = id => {
    const task = records.get(id);
    if (!task) throw fault('Kempt could not find this task.', 'not_found');
    return task;
  };
  const touch = (task, state, note) => {
    task.state = state;
    task.updatedAt = now();
    if (note !== undefined) task.note = note;
    save();
  };

  function detail(id) {
    const task = requireTask(id);
    const location = factsFile(id);
    const previous = readJsonOr(location, {}, 128 << 20);
    const bounded = Object.fromEntries(task.findingIds.filter(fid => Object.hasOwn(previous, fid) && previous[fid])
      .map(fid => [fid, facts(previous[fid], platform.os)]));
    if (JSON.stringify(previous) !== JSON.stringify(bounded)) writeJson(location, bounded);
    const findings = task.findingIds.map(fid => {
      const finding = store.get(fid);
      const saved = Object.hasOwn(bounded, fid) ? bounded[fid] : null;
      return finding ? facts(finding, platform.os) : { ...saved, id: fid, present: false };
    });
    return { ...withCopy(task), findings };
  }

  async function create(findingIds, note) {
    if (closed) throw fault('Kempt is stopping. Try again when it is running.');
    if (!Array.isArray(findingIds) || findingIds.length < 1 || findingIds.length > TASK_FINDING_LIMIT) {
      throw fault('Choose between 1 and ' + TASK_FINDING_LIMIT + ' findings.', 'invalid_argument');
    }
    if ([...records.values()].filter(task => open.has(task.state)).length >= OPEN_LIMIT) {
      throw fault('The open task list is full.', 'rate_limited');
    }
    note = cleanNote(note);
    const ids = [...new Set(findingIds)];
    const findings = ids.map(id => {
      const finding = store.get(id);
      if (!finding) throw fault('Kempt could not find ' + id + '.', 'not_found');
      return facts(finding, platform.os);
    });
    const task = { id: randomUUID(), findingIds: ids,
      title: ids.length === 1 ? 'Check and fix a Kempt finding' : 'Check and fix ' + ids.length + ' Kempt findings',
      state: 'queued', createdAt: now(), updatedAt: now(), sentVia: hub.available ? 'agenthub' : 'copy',
      ...(note ? { note } : {}) };
    writeJson(factsFile(task.id), Object.fromEntries(findings.map(f => [f.id, f])));
    records.set(task.id, task);
    save();

    if (!hub.available || deliveries.size >= 20) return offerCopy(task);
    const delivery = deliver(task).finally(() => deliveries.delete(delivery));
    deliveries.add(delivery);
    return delivery;
  }

  function offerCopy(task) {
    if (task.sentVia !== 'copy') {
      task.sentVia = 'copy';
      save();
    }
    return { ...snapshot(task), copyText: copyText(task) };
  }

  async function deliver(task) {
    try {
      const answer = await hub.task({ title: task.title, tool: 'task', args: { id: task.id } });
      if (answer?.ok && typeof answer.id === 'string') {
        task.hubId = answer.id.slice(0, 120);
        if (task.state === 'queued') touch(task, 'sent');
        else save();
        return snapshot(task);
      }
    } catch {
      log('AgentHub could not deliver a Kempt task.');
    }
    return offerCopy(task);
  }

  async function verify(task) {
    const findings = detail(task.id).findings;
    const scanners = [...new Set(findings.map(f => f.scanner ?? f.id.split(':')[0]))];
    const results = await Promise.allSettled(scanners.map(id => scan(id)));
    if (!open.has(task.state)) return snapshot(task);
    const byScanner = new Map(scanners.map((id, index) => [id, results[index]]));
    const checked = f => {
      const scanner = f.scanner ?? f.id.split(':')[0];
      const result = byScanner.get(scanner);
      if (result?.status !== 'fulfilled' || !result.value?.ok || result.value.coverageTruncated || result.value.findingsTruncated || store.omittedByScanner?.[scanner] || task.findingIdsTotal) return false;
      return !(result.value.coverage ?? []).some(row => {
        if (row.state === 'no-access') return scanner !== 'vitals' || row.area === f.kind;
        if (row.state !== 'skipped') return false;
        if (/turn on/iu.test(row.note ?? '')) {
          if (scanner === 'secrets') return Boolean(f.expert?.places || f.kind === 'seed-phrase' || f.kind === 'wallet');
          return scanner === 'wallets' && f.kind === 'seed-phrase';
        }
        if (/advisory list not downloaded/iu.test(row.note ?? '')) return scanner === 'packages' &&
          (row.source === f.expert?.ecosystem || f.expert?.packages?.some(p => p.ecosystem === row.source));
        return /time limit|stopped early|not enough time|partly read|fully checked|could not be read|unavailable/iu.test(row.note ?? '');
      });
    };
    task.perFinding = Object.fromEntries(findings.map(f => [f.id, checked(f) && !store.get(f.id) ? 'fixed' : 'still-there']));
    const fixed = Object.values(task.perFinding).filter(value => value === 'fixed').length;
    task.outcome = fixed === 0 ? 'still-there' : fixed === findings.length ? 'fixed' : 'partly';
    task.verifiedAt = now();
    touch(task, 'done');
    return snapshot(task);
  }

  function update(id, state, note, agent) {
    note = cleanNote(note);
    const task = requireTask(id);
    if (state === 'done' && task.state === 'done') return snapshot(task);
    if (!open.has(task.state)) throw fault('This task is already closed.');
    if (verifying.has(id)) {
      if (state === 'done') return verifying.get(id);
      throw fault('Kempt is already checking the result of this task.');
    }
    if (state === 'done' && verifying.size >= VERIFY_LIMIT) throw fault('Too many task checks are running.', 'rate_limited');
    if (agent && agent !== 'default') task.agent = agent;
    if (state !== 'done') {
      touch(task, state, note);
      return snapshot(task);
    }
    touch(task, 'working', note);
    const work = verify(task).finally(() => verifying.delete(id));
    verifying.set(id, work);
    return work;
  }

  return {
    create, detail, update,
    pageDetail(id, args) {
      const { findings, ...task } = detail(id);
      const { rows, total, next } = listPage(findings, args, TASK_FINDING_LIMIT, TASK_FINDING_LIMIT);
      return { ...task, findings: rows, findingsTotal: task.findingIdsTotal ?? total, findingsNext: next };
    },
    createdSince: since => [...records.values()].filter(task => task.createdAt > since)
      .map(({ id, title, state, createdAt }) => ({ id, title, state, createdAt })),
    openCount: () => [...records.values()].filter(task => open.has(task.state)).length,
    list(state, all = false, args) {
      const recordsList = [...records.values()].reverse();
      const counts = countBy(recordsList, 'state', Object.fromEntries(states.map(state => [state, 0])));
      const { rows, total, next } = listPage(recordsList.filter(task => state ? task.state === state : all || open.has(task.state)), args, 25);
      return { tasks: rows.map(withCopy), total, next, counts };
    },
    cancel(id) {
      const task = requireTask(id);
      if (task.state !== 'cancelled') {
        if (!open.has(task.state)) throw fault('This task is already closed.');
        touch(task, 'cancelled');
        if (task.sentVia === 'agenthub' && task.hubId && hub.withdrawTask) {
          const withdrawal = Promise.resolve().then(() => hub.withdrawTask(task.hubId))
            .catch(() => log('AgentHub could not take a cancelled Kempt task out of its inbox.'))
            .finally(() => deliveries.delete(withdrawal));
          deliveries.add(withdrawal);
        }
      }
      return snapshot(task);
    },
    close() {
      closed = true;
      return Promise.allSettled([...verifying.values(), ...deliveries]);
    },
  };
}
