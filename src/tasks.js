import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { readJsonOr, writeJson } from './files.js';
import { findingHelp } from './finding-help.js';
import { findSecrets } from './secretlike.js';
import { findSeeds } from './seed.js';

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
  const safe = Object.fromEntries(Object.entries(expert ?? {}).map(([key, value]) => {
    if (!Array.isArray(value)) return [key, value];
    const bounded = [];
    let left = 10_000;
    for (const entry of value.slice(0, 100)) {
      left -= Buffer.byteLength(JSON.stringify(entry) ?? '');
      if (left < 0) break;
      bounded.push(entry);
    }
    return [key, bounded];
  }));
  return { id, scanner, kind, level, title, detail, expert: safe, paths, bytes, since,
    howTo: finding.howTo ?? findingHelp({ ...finding, expert: { ...expert, remediation: finding.fix } }, os) };
}

export function createTasks({ file, store, scan, hub, platform, changed, log, now = Date.now }) {
  const location = file('tasks.json');
  const records = new Map(readJsonOr(location, []).map(task => [task.id, task]));
  const verifying = new Map();
  const deliveries = new Set();
  let closed = false;
  const snapshot = task => structuredClone(task);
  // Open tasks carry the request text, so the person can also paste it into an agent when none picks the task up.
  const withCopy = task => ({ ...snapshot(task), ...(open.has(task.state) ? { copyText: copyText(task) } : {}) });
  const factsFile = id => file(join('task-facts', id + '.json'));
  const save = () => { writeJson(location, [...records.values()]); changed('tasks'); };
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
    const previous = readJsonOr(factsFile(id), {});
    const findings = task.findingIds.map(fid => {
      const finding = store.get(fid);
      return finding ? facts(finding, platform.os) : { ...previous[fid], id: fid, present: false };
    });
    return { ...withCopy(task), findings };
  }

  async function create(findingIds, note) {
    if (closed) throw fault('Kempt is stopping. Try again when it is running.');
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
        task.hubId = answer.id;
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
      if (result?.status !== 'fulfilled' || !result.value?.ok) return false;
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
    createdSince: since => [...records.values()].filter(task => task.createdAt > since)
      .map(({ id, title, state, createdAt }) => ({ id, title, state, createdAt })),
    openCount: () => [...records.values()].filter(task => open.has(task.state)).length,
    // all: every recent task (closed ones too, newest 50) so the person can see verified outcomes.
    list: (state, all = false) => ({ tasks: [...records.values()].filter(task => state ? task.state === state : all || open.has(task.state))
      .reverse().slice(0, all ? 50 : undefined).map(withCopy) }),
    cancel(id) {
      const task = requireTask(id);
      if (task.state !== 'cancelled') {
        if (!open.has(task.state)) throw fault('This task is already closed.');
        touch(task, 'cancelled');
      }
      return snapshot(task);
    },
    close() {
      closed = true;
      return Promise.allSettled([...verifying.values(), ...deliveries]);
    },
  };
}
