import { randomUUID } from 'node:crypto';
import { setImmediate as tick } from 'node:timers/promises';
import { readJsonOr, writeJson } from './files.js';
import { hasPrivateText } from './agent-read.js';
import { findingId } from './findings.js';
import { bytesLabel, dateLabel } from './finding-text.js';
import { overlaps } from './path-scope.js';
import { inspectWorkspacePath, pathRestriction, privatePathName, workspaceError } from './workspace-paths.js';
import { observeProcesses, processWorkingDir } from './scan/processes.js';
import { reviewGit } from './git-review.js';

export const registrationKinds = ['worktree', 'folder', 'file', 'process', 'watcher', 'container', 'branch', 'other'];
const pathKinds = new Set(['worktree', 'folder', 'file']);
const processKinds = new Set(['process', 'watcher']);
const lease = 30 * 24 * 3600_000;
const maxRecords = 2500;
const maxSessions = 3000;
const iso = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/u;
const stamp = stat => ({ dev: String(stat.dev), ino: String(stat.ino), birth: String(stat.birthtimeNs) });
const sameFile = (a, b) => a && b && a.dev === b.dev && a.ino === b.ino && a.birth === b.birth;
const fault = (message, code) => workspaceError('registration', message, code);
const onDeadline = (record, at) => !record.keptByOwner && at >= Date.parse(record.keepUntil);
const recordFinding = record => findingId('registered', processKinds.has(record.kind) ? 'leftover-process' : 'agent-created', record.id);

export function createRegistrations({ file, context, changed, log = () => {}, now = Date.now, observe = observeProcesses }) {
  const saved = readJsonOr(file, {});
  const savedRecords = Array.isArray(saved.records) ? saved.records : [];
  const savedSessions = Array.isArray(saved.sessions) ? saved.sessions : [];
  const eligible = savedRecords.filter(row => typeof row?.id === 'string' && typeof row.agent === 'string');
  const current = [...new Map(eligible.map(row => [row.id, row])).values()];
  const loadedAt = now();
  const retained = new Set(current.slice().sort((a, b) => Number(Boolean(b.keptByOwner)) - Number(Boolean(a.keptByOwner)) ||
    Number(onDeadline(a, loadedAt)) - Number(onDeadline(b, loadedAt)) || b.createdAt - a.createdAt).slice(0, maxRecords).map(row => row.id));
  let records = new Map(current.filter(row => retained.has(row.id)).map(row => [row.id, row]));
  const referenced = new Set([...records.values()].map(row => row.session));
  const candidates = [...new Map(savedSessions.filter(row => typeof row?.id === 'string').map(row => [row.id, row])).values()];
  let sessions = new Map(candidates.sort((a, b) => Number(referenced.has(b.id)) - Number(referenced.has(a.id)) ||
    Number(Boolean(a.ended)) - Number(Boolean(b.ended)) || b.at - a.at).slice(0, maxSessions).map(row => [row.id, row]));
  if (records.size !== savedRecords.length || sessions.size !== savedSessions.length) {
    log('Kempt normalized saved registration metadata. Registered files and processes were left in place.');
    writeJson(file, { records: [...records.values()], sessions: [...sessions.values()] });
  }
  const recent = new Map();
  const measured = new Map();
  let cursor = 0;

  function commit(nextRecords, nextSessions = sessions) {
    if (nextRecords.size > maxRecords || nextSessions.size > maxSessions) throw fault('The registration list is full.', 'rate_limited');
    writeJson(file, { records: [...nextRecords.values()], sessions: [...nextSessions.values()] });
    records = nextRecords;
    sessions = nextSessions;
    changed('registered');
  }

  function activeCaller(caller) {
    if (!caller?.id || caller.id === 'default') throw fault('Connect through a Kempt MCP client first.', 'forbidden');
    return caller.id;
  }

  function begin({ name, pid }, caller) {
    const callerId = activeCaller(caller);
    if (recent.size >= maxSessions && !recent.has(callerId)) recent.delete(recent.keys().next().value);
    const previous = recent.get(callerId);
    if (previous?.name === name && previous.pid === pid && previous.at > now() - lease) return previous.id;
    const session = { id: randomUUID(), callerId, name, pid, at: now() };
    recent.set(callerId, session);
    return session.id;
  }

  function end(id, caller) {
    const callerId = activeCaller(caller);
    const session = sessions.get(id);
    const pending = recent.get(callerId);
    if ((session?.callerId ?? (pending?.id === id && pending.callerId)) !== callerId) {
      throw fault('Kempt could not find this session for your connection.', 'not_found');
    }
    if (session && !session.ended) {
      const next = new Map(sessions);
      next.set(id, { ...session, ended: now() });
      commit(records, next);
    }
    if (pending?.id === id) recent.delete(callerId);
    return { ended: id };
  }

  function display(record, at = now()) {
    const { callerId, pathIdentity, processStart, ...data } = record;
    const ended = sessions.get(record.session)?.ended;
    return { ...data, state: !record.keptByOwner && (onDeadline(record, at) || Number.isFinite(ended)) ? 'expired' : 'kept',
      findingId: measured.get(record.id)?.id };
  }

  async function register(args, caller) {
    const callerId = activeCaller(caller);
    const ctx = context(), at = now();
    const purpose = args.purpose.trim();
    if (!purpose || hasPrivateText(purpose) || /[\x00-\x1f\x7f]/u.test(purpose)) throw fault('Describe the item without credentials.', 'invalid_argument');
    if ((args.keepUntil !== undefined) === (args.keepWhile !== undefined)) {
      throw fault('Choose a keep-until time or keep it for this session.', 'invalid_argument');
    }
    const deadline = args.keepUntil === undefined ? at + lease : Date.parse(args.keepUntil);
    if ((args.keepUntil !== undefined && !iso.test(args.keepUntil)) || !(deadline > at && deadline <= at + lease)) {
      throw fault('Choose a future time within 30 days, with a time zone.', 'invalid_argument');
    }
    const pending = recent.get(callerId);
    const sessionId = args.session ?? pending?.id;
    let session = sessions.get(sessionId) ?? (pending?.id === sessionId ? pending : undefined);
    if (args.keepWhile === 'session' && (!session || session.ended || session.callerId !== callerId || session.at <= at - lease)) {
      throw fault('Check in with this connection before registering a session item.', 'conflict');
    }
    if (args.session !== undefined && args.keepWhile !== 'session') throw fault('A session only applies to session items.', 'invalid_argument');
    if (pathKinds.has(args.kind) && !args.path || processKinds.has(args.kind) && !args.pid) {
      throw fault('Enter the path or process number for this kind of item.', 'invalid_argument');
    }
    let path, pathIdentity, processStart;
    if (args.path !== undefined) {
      const checked = await inspectWorkspacePath(ctx, args.path);
      if (args.kind === 'file' && !checked.stat.isFile() ||
          ['folder', 'worktree'].includes(args.kind) && !checked.stat.isDirectory()) {
        throw fault('The item does not match this kind of registration.', 'invalid_argument');
      }
      ({ path } = checked);
      pathIdentity = stamp(checked.stat);
    }
    if (args.pid || args.keepWhile === 'session' && session?.pid && !session.start) {
      const find = await observe(ctx);
      if (args.pid) {
        const process = await find?.(args.pid);
        if (!process) throw fault('Kempt could not verify this running process.', 'conflict');
        processStart = process.start;
      }
      if (args.keepWhile === 'session' && session.pid && !session.start) {
        const process = await find?.(session.pid);
        if (process) session = { ...session, start: process.start };
      }
    }
    const nextSessions = new Map(sessions);
    if (args.keepWhile === 'session') {
      const current = sessions.get(sessionId);
      if (current?.ended || (!current && recent.get(callerId)?.id !== sessionId)) throw fault('This session has ended.', 'conflict');
      if (!current && sessions.size >= maxSessions) throw fault('The session list is full.', 'rate_limited');
      nextSessions.set(sessionId, current?.start ? current : session);
    }
    const agent = (session?.callerId === callerId ? session.name : pending?.name) ?? (caller.kind === 'owner' ? 'Owner' : 'Agent');
    const sameAgent = [...records.values()].filter(item => item.callerId === callerId || item.agent.toLowerCase() === agent.toLowerCase());
    const existing = sameAgent.find(item => item.callerId === callerId && item.kind === args.kind && item.path === path && item.pid === args.pid &&
      (!path || sameFile(item.pathIdentity, pathIdentity)) && item.processStart === processStart &&
      (path || args.pid || item.purpose === purpose));
    if (!existing && (sameAgent.length >= 500 || records.size >= maxRecords)) throw fault('The registration list is full.', 'rate_limited');
    const record = { id: existing?.id ?? randomUUID(), callerId, agent, kind: args.kind, purpose,
      path, pathIdentity, pid: args.pid, processStart, createdAt: existing?.createdAt ?? at,
      keepUntil: new Date(deadline).toISOString(), keepWhile: args.keepWhile, session: args.keepWhile ? sessionId : undefined };
    if (path) {
      const restricted = pathRestriction(ctx, path);
      if (restricted) throw restricted;
    }
    const next = new Map(records).set(record.id, record);
    commit(next, nextSessions);
    if (measured.delete(record.id)) changed('findings');
    return display(record);
  }

  function unregister(id, caller) {
    const callerId = activeCaller(caller);
    const record = records.get(id);
    if (!record || record.callerId !== callerId && caller.kind !== 'owner') throw fault('Kempt could not find this registration for your connection.', 'not_found');
    const next = new Map(records);
    next.delete(id);
    commit(next);
    measured.delete(id);
    return { unregistered: id, findingId: recordFinding(record) };
  }

  // The person keeps an item an agent made: it no longer expires and Kempt stops suggesting it. Owner only.
  function keep(id, caller) {
    if (caller?.kind !== 'owner') throw fault('Only the person who uses this computer can keep an item.', 'forbidden');
    const record = records.get(id);
    if (!record) throw fault('Kempt could not find this registration.', 'not_found');
    const next = new Map(records);
    next.set(id, { ...record, keptByOwner: now() });
    commit(next);
    measured.delete(id);
    return { kept: id, findingId: recordFinding(record) };
  }

  function list(caller, mine = false) {
    return [...records.values()].reverse().filter(record => !mine || record.callerId === caller?.id).map(record => display(record));
  }

  function overlapping(path, caller, ctx) {
    return [...records.values()].filter(record => record.path && record.callerId !== caller?.id &&
      overlaps(record.path, path, ctx.platform.os) && display(record).state === 'kept');
  }

  async function scan(ctx) {
    const at = now(), deadline = performance.now() + 10_000;
    const snapshot = [...records.values()];
    const needsProcesses = snapshot.some(record => record.pid && onDeadline(record, at) || sessions.get(record.session)?.start || record.pid && sessions.get(record.session)?.ended);
    const read = needsProcesses ? await observe(ctx, at) : null;
    const observations = new Map();
    const getProcess = pid => {
      if (!observations.has(pid)) observations.set(pid, read?.(pid));
      return observations.get(pid);
    };
    const ended = new Map();
    const forgotten = new Map();
    const quarantine = ctx.quarantined?.() ?? [];
    let processed = 0, incomplete = needsProcesses && !read;
    for (; processed < snapshot.length; processed++) {
      if (ctx.signal?.aborted || performance.now() >= deadline) { incomplete = true; break; }
      const record = snapshot[(cursor + processed) % snapshot.length];
      if (records.get(record.id) !== record) continue;
      if (processed % 32 === 0) await tick();
      const session = sessions.get(record.session);
      const sessionProcess = session?.start ? await getProcess(session.pid) : undefined;
      if (session && !session.ended && (sessionProcess === null || sessionProcess?.start && sessionProcess.start !== session.start)) {
        ended.set(session.id, session);
      }
      const expired = !record.keptByOwner && (onDeadline(record, at) || Number.isFinite(session?.ended) || ended.has(record.session));
      if (!expired) { measured.delete(record.id); continue; }
      let finding;
      if (record.pid) {
        const process = await getProcess(record.pid);
        if (process === undefined) { incomplete = true; continue; }
        if (!process || process.start !== record.processStart) { measured.delete(record.id); forgotten.set(record.id, record); continue; }
        const { program, name, startedAt, bytes } = process;
        const workdir = record.path ?? await processWorkingDir(ctx, record.pid);
        const paths = [record.path, program].filter(Boolean);
        finding = { kind: 'leftover-process', title: name + ' is still running after ' + record.agent + '’s work',
          detail: [record.purpose, 'process ' + record.pid, program,
            startedAt > 0 && 'started ' + dateLabel(startedAt, at), bytes > 0 && 'uses ' + bytesLabel(bytes)].filter(Boolean).join(' · ') +
            '. Review whether it is still needed.', paths,
          expert: { program, name, startedAt, rss: bytes, pid: record.pid, workdir } };
      } else if (record.path) {
        if (quarantine.some(item => item.paths.some(path => overlaps(path, record.path, ctx.platform.os)))) {
          measured.delete(record.id);
          continue;
        }
        let checked;
        try { checked = await inspectWorkspacePath(ctx, record.path); } catch (error) {
          if (error.reason === 'missing') forgotten.set(record.id, record);
          if (error.reason === 'unavailable') { incomplete = true; continue; }
        }
        if (!checked || !sameFile(stamp(checked.stat), record.pathIdentity)) {
          measured.delete(record.id);
          if (checked) forgotten.set(record.id, record);
          continue;
        }
        const size = await ctx.du(checked.target, { maxMs: Math.max(1, Math.min(350, deadline - performance.now())), maxEntries: 8000, strict: true, excluded: privatePathName });
        if (size.missing) { incomplete = true; continue; }
        const git = pathKinds.has(record.kind) && checked.stat.isDirectory() && !size.truncated
          ? await reviewGit(ctx, checked, { onlyRoot: true }) : 'none';
        const canMove = pathKinds.has(record.kind) && !size.truncated && ['none', 'clean'].includes(git) &&
          !overlapping(record.path, { id: record.callerId }, ctx).length;
        if (size.truncated) incomplete = true;
        finding = { kind: 'agent-created', title: 'Left behind by ' + record.agent + ': ' + record.purpose,
          detail: [record.path, size.truncated ? 'size not fully checked' : bytesLabel(size.bytes), 'registered ' + dateLabel(record.createdAt, at)].join(' · ') +
            (canMove ? '. Setting this aside moves it to a folder you can restore from.' : git === 'changed' ? '. This Git worktree has uncommitted changes.' : '. Review this item before moving it.'),
          paths: [record.path], bytes: size.truncated ? 0 : size.bytes, actions: canMove ? [{ id: 'quarantine', label: 'Set aside', safe: true }] : [],
          expert: { modifiedAt: Number(checked.stat.mtimeNs) / 1e6, createdAt: record.createdAt } };
      } else {
        finding = { kind: 'agent-created', title: 'Left behind by ' + record.agent + ': ' + record.purpose,
          detail: 'Registered ' + dateLabel(record.createdAt, at) + '. Review this ' + record.kind + ' with the person who uses this computer.' };
      }
      if (records.get(record.id) !== record) continue;
      measured.set(record.id, { ...finding, id: recordFinding(record), level: 'info',
        expert: { ...finding.expert, registrationId: record.id, agent: record.agent, purpose: record.purpose, keepUntil: record.keepUntil } });
    }
    cursor = snapshot.length ? (cursor + processed) % snapshot.length : 0;
    const nextRecords = new Map(records), nextSessions = new Map(sessions);
    for (const [id, record] of forgotten) if (nextRecords.get(id) === record) nextRecords.delete(id);
    for (const [id, session] of ended) {
      if (sessions.get(id) === session) nextSessions.set(id, { ...session, ended: at });
    }
    const referenced = new Set([...nextRecords.values()].map(item => item.session));
    for (const [id, session] of nextSessions) if (!referenced.has(id) && (session.ended || session.at <= at - lease)) nextSessions.delete(id);
    if (nextRecords.size !== records.size || nextSessions.size !== sessions.size || ended.size) commit(nextRecords, nextSessions);
    return { findings: [...measured.values()], inventory: { count: records.size }, coverage: [
      { area: 'registered', source: 'Items created by agents', state: incomplete ? 'skipped' : 'ok',
        note: incomplete ? 'Some registered items could not be fully checked.' : '' },
    ] };
  }

  function isCurrent(finding) {
    return measured.get(finding.expert.registrationId)?.id === finding.id;
  }

  function guard(finding) {
    const ctx = context();
    const record = records.get(finding.expert.registrationId);
    if (!record || !record.path || display(record).state !== 'expired' || record.keepUntil !== finding.expert.keepUntil ||
        record.purpose !== finding.expert.purpose || pathRestriction(ctx, record.path) ||
        overlapping(record.path, { id: record.callerId }, ctx).length) {
      throw fault('This registration changed. Check the item again.', 'conflict');
    }
    return record;
  }

  async function verify(finding) {
    const record = guard(finding);
    const ctx = context();
    const checked = await inspectWorkspacePath(ctx, record.path);
    if (checked.stat.isDirectory() && !['none', 'clean'].includes(await reviewGit(ctx, checked, { onlyRoot: true }))) {
      throw fault('Kempt could not confirm this Git worktree is clean.');
    }
    guard(finding);
    if (!sameFile(stamp(checked.stat), record.pathIdentity)) throw fault('A different item now exists at this path.', 'conflict');
    return [{ path: record.path, dev: record.pathIdentity.dev, ino: record.pathIdentity.ino }];
  }

  return { register, unregister, keep, list, overlapping, scan, begin, end, verify, guard, isCurrent };
}
