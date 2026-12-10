import { createHash } from 'node:crypto';
import { readlink, stat } from 'node:fs/promises';
import { posix, win32 } from 'node:path';
import { findingId } from '../findings.js';

const minute = 60_000;
const day = 24 * 60 * minute;
const psArgs = ['-axww', '-o', 'pid=,ppid=,uid=,etime=,time=,rss=,lstart=,command='];
const runtimes = new Set(['node', 'nodejs', 'bun', 'deno', 'python', 'python2', 'python3', 'uv', 'ruby']);
const devTools = new Set(['vite', 'vite-node', 'webpack-dev-server', 'nodemon', 'ts-node-dev', 'watchman', 'next-server',
  'chrome-headless-shell', 'headless_shell', 'chromedriver', 'geckodriver', 'playwright', 'live-server', 'browser-sync', 'http-server',
  'cargo-watch', 'watchexec']);
const modes = new Map([
  ['next', new Set(['dev'])], ['nuxt', new Set(['dev'])], ['astro', new Set(['dev'])], ['parcel', new Set(['watch', 'serve'])],
  ['webpack', new Set(['serve', 'watch', '--watch', '-w'])], ['tsc', new Set(['--watch', '-w'])],
  ['esbuild', new Set(['--watch', '--serve'])], ['cargo', new Set(['watch'])],
  ['jest', new Set(['--watch', '--watchall', '-w'])], ['vitest', new Set(['watch', '--watch', '-w'])],
  ['rollup', new Set(['--watch', '-w'])], ['flask', new Set(['run'])], ['uvicorn', new Set(['--reload'])],
  ['manage.py', new Set(['runserver'])], ['node', new Set(['--watch', '--watch-path'])], ['bun', new Set(['--watch', '--hot'])],
  ['deno', new Set(['--watch'])], ['python', new Set(['http.server'])], ['python3', new Set(['http.server'])],
  ['chromium', new Set(['--headless'])], ['chrome', new Set(['--headless'])], ['google-chrome', new Set(['--headless'])],
]);
const runners = new Set([...runtimes, 'cargo', 'npm', 'pnpm', 'yarn', 'env']);
const hubPattern = /(?:^|[^a-z0-9])(?:intercom[-_. ]?)?agent[-_. ]?hub(?:$|[^a-z0-9])/iu;
const tokenise = cmd => cmd.match(/"[^"]*"|'[^']*'|[^\s]+/gu) ?? [];
const base = token => win32.basename(posix.basename(token.replace(/^["']|["']$/gu, ''))).toLowerCase().replace(/\.(?:exe|cmd|cjs|mjs|js|bat)$/u, '');
const runtimeName = name => /^python3\.\d+$/u.test(name) ? 'python3' : name;
const hash = value => createHash('sha256').update(value).digest('hex');

function elapsedSeconds(value) {
  const match = /^(?:(\d+)-)?(?:(\d+):)?(\d+):(\d+(?:\.\d+)?)$/u.exec(value);
  return match ? Number(match[1] ?? 0) * 86400 + Number(match[2] ?? 0) * 3600 + Number(match[3]) * 60 + Number(match[4]) : null;
}

function classify(words, executable) {
  const names = words.slice(0, 9).map(word => runtimeName(base(word)));
  const options = names.map(name => name.split('=')[0]);
  const first = runtimeName(executable || names[0] || '');
  if (devTools.has(first)) return first;
  const commandIndex = names.findIndex((name, index) => index > 0 && !name.startsWith('-'));
  const flags = first === 'node' || first === 'bun' ? options.slice(1, commandIndex < 0 ? undefined : commandIndex) : options.slice(1);
  if (modes.get(first) && flags.some(option => modes.get(first).has(option))) return first;
  const isRunner = runners.has(first) || /^npm (?:run|exec)$/u.test(first);
  if (!isRunner) return null;
  let scriptIndex = commandIndex;
  if (['exec', 'run', 'dlx', 'x'].includes(names[scriptIndex]) && ['npm', 'pnpm', 'yarn', 'deno', 'uv'].includes(first)) {
    scriptIndex = names.findIndex((name, index) => index > scriptIndex && !name.startsWith('-'));
  }
  const script = names[scriptIndex];
  if (devTools.has(script) || modes.get(script) && options.slice(scriptIndex + 1).some(option => modes.get(script).has(option))) return script;
  return null;
}

function processRow({ pid, ppid, uid, start, cpu, age, rss, raw, executable }) {
  const words = tokenise(raw);
  const tool = classify(words, executable);
  const first = executable || base(words[0] ?? '');
  // Keep the identified command name and redact all arguments. POSIX ps
  // flattens argv, so quoting alone cannot identify credential boundaries.
  const command = tool ? [runners.has(first) && first !== tool ? first : '', tool,
    ...words.slice(1).map(() => '[redacted]')].filter(Boolean).join(' ').slice(0, 300) : null;
  return { pid, ppid, uid, start, cpu, age, rss, tool, command, commandHash: tool && raw ? hash(raw) : null,
    isHub: hubPattern.test(first) || hubPattern.test(words.slice(0, 6).join(' ')),
    isInit: first === 'launchd' || first === 'init' || (first === 'systemd' && words.includes('--user')) };
}

export function parsePosixProcesses(text) {
  const rows = [];
  for (const line of text.split('\n')) {
    const m = /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(\w{3}\s+\w{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d\s+\d{4})\s*(.*)$/u.exec(line);
    if (!m) continue;
    const [, pid, ppid, uid, age, cpu, rss, start, raw] = m;
    rows.push(processRow({ pid: Number(pid), ppid: Number(ppid), uid: Number(uid), age: elapsedSeconds(age),
      cpu: elapsedSeconds(cpu), rss: Number(rss) * 1024, start: start.replace(/\s+/gu, ' '), raw }));
  }
  return rows;
}

export function parseWindowsProcesses(text, now = Date.now()) {
  let records;
  try { records = JSON.parse(text.replace(/^\uFEFF/u, '')); } catch { return null; }
  const rows = [];
  for (const record of Array.isArray(records) ? records : [records]) {
    const pid = Number(record?.ProcessId);
    if (!Number.isSafeInteger(pid) || pid <= 0) continue;
    const start = record.CreationDate;
    const timestamp = Date.parse(start);
    const cpu = Number(record.KernelModeTime) + Number(record.UserModeTime);
    rows.push(processRow({ pid, ppid: Number(record.ParentProcessId), start: Number.isFinite(timestamp) ? start : null,
      age: Number.isFinite(timestamp) ? Math.max(0, (now - timestamp) / 1000) : null,
      cpu: record.KernelModeTime != null && record.UserModeTime != null && Number.isFinite(cpu) ? cpu / 10_000_000 : null,
      rss: Number(record.WorkingSetSize) || 0, raw: typeof record.CommandLine === 'string' ? record.CommandLine : '',
      executable: base(typeof record.Name === 'string' ? record.Name : '') }));
  }
  return rows;
}

async function listProcesses(ctx, at) {
  try {
    const windows = ctx.platform.os === 'win32';
    const result = await ctx.run(windows ? 'powershell' : 'ps', windows ? ['processes'] : psArgs, { timeout: windows ? 5000 : 1500 });
    if (result.code !== 0) return null;
    const rows = windows ? parseWindowsProcesses(result.stdout, at) : parsePosixProcesses(result.stdout);
    return rows?.length ? rows : null;
  } catch { return null; }
}

function protectedPids(ctx, table) {
  const protectedSet = new Set([0, 1]);
  const chain = pid => {
    while (Number.isSafeInteger(pid) && pid > 1 && !protectedSet.has(pid)) {
      protectedSet.add(pid);
      pid = table.get(pid)?.ppid;
    }
  };
  chain(ctx.selfPid ?? process.pid);
  chain(ctx.parentPid ?? process.ppid);
  for (const row of table.values()) if (row.isHub) chain(row.pid);
  for (const pid of ctx.hubPids ?? [process.env.AGENT_HUB_PID, process.env.AGENTHUB_PID]) chain(Number(pid));
  return protectedSet;
}

function isOrphan(row, table) {
  const parent = table.get(row.ppid);
  return !parent || row.ppid <= 1 || parent.isInit ||
    (parent.age !== null && row.age !== null && parent.age + 1 < row.age);
}

async function cwdDeleted(ctx, pid) {
  const fs = ctx.fs ?? { readlink, stat };
  if (ctx.platform.os === 'linux') {
    try {
      const cwd = await fs.readlink('/proc/' + pid + '/cwd');
      if (!cwd.endsWith(' (deleted)')) return false;
      // Linux appends this suffix, but it can also be part of a real name.
      try { await fs.stat(cwd); } catch (error) { return error.code === 'ENOENT'; }
    } catch { /* process went away or is inaccessible */ }
    return false;
  }
  if (ctx.platform.os !== 'darwin') return false;
  try {
    const result = await ctx.run('lsof', ['-a', '-d', 'cwd', '-p', String(pid), '-Fn'], { timeout: 350, maxBuffer: 32 << 10 });
    if (result.error || (result.code !== 0 && result.code !== 1)) return false;
    const cwd = /^n(\/[^\n]+)$/mu.exec(result.stdout)?.[1];
    if (cwd) {
      try { await fs.stat(cwd); } catch (error) { return error.code === 'ENOENT' || error.code === 'ENOTDIR'; }
    }
  } catch { /* process went away or is inaccessible */ }
  return false;
}

async function preciseStart(ctx, row) {
  if (ctx.platform.os !== 'linux') return row.start;
  const data = await ctx.readText('/proc/' + row.pid + '/stat', 8192);
  const end = data?.lastIndexOf(')') ?? -1;
  if (end < 0) return null;
  const fields = data.slice(end + 2).trim().split(/\s+/u);
  const ticks = fields?.[19];
  return /^\d+$/u.test(ticks ?? '') ? row.start + '/' + ticks : null;
}

function allowedCandidate(ctx, row, protectedSet) {
  const uid = ctx.uid ?? process.getuid?.();
  return row.tool && row.start && row.commandHash && !protectedSet.has(row.pid) &&
    (ctx.platform.os === 'win32' || uid == null || uid === row.uid);
}

export async function stopProcess(ctx, evidence, signalProcess = process.kill) {
  const { pid, start, commandHash } = evidence ?? {};
  const conflict = message => Object.assign(new Error(message), { code: 'conflict' });
  if (!Number.isSafeInteger(pid) || pid <= 1 || typeof start !== 'string' || typeof commandHash !== 'string') {
    throw conflict('This process could not be verified.');
  }
  const rows = await listProcesses(ctx, Date.now());
  if (!rows) throw conflict('The running processes could not be checked.');
  const table = new Map(rows.map(row => [row.pid, row]));
  const row = table.get(pid);
  if (!table.has(ctx.selfPid ?? process.pid)) throw conflict('Kempt could not verify its own process.');
  if (!row || !allowedCandidate(ctx, row, protectedPids(ctx, table)) || row.commandHash !== commandHash || await preciseStart(ctx, row) !== start) {
    throw conflict('This process changed, ended, or is protected.');
  }
  try {
    if (ctx.platform.os === 'win32') signalProcess(pid);
    else signalProcess(pid, 'SIGTERM');
  } catch { throw conflict('This process could not be stopped.'); }
  return { pid, stopped: true };
}

export default {
  id: 'processes', title: 'Leftover processes', every: 10 * minute,
  async run(ctx) {
    const at = Date.now();
    const rows = await listProcesses(ctx, at);
    if (!rows) return { findings: [], coverage: [{ area: 'processes', source: 'Running processes', state: 'no-access', note: 'Running processes could not be read.' }] };
    const table = new Map(rows.map(row => [row.pid, row]));
    const protectedSet = protectedPids(ctx, table);
    const allCandidates = rows.filter(row => allowedCandidate(ctx, row, protectedSet));
    const candidates = allCandidates.slice(0, 500);
    const previous = ctx.history?.read('processes', at - 30 * minute).filter(p => p.t < at).at(-1)?.items ?? {};
    const items = {};
    const findings = [];
    let cwdChecks = 0;
    for (let offset = 0; offset < candidates.length; offset += 4) {
      if (ctx.signal?.aborted) break;
      const group = await Promise.all(candidates.slice(offset, offset + 4).map(async row => {
        const { pid, ppid, commandHash, cpu } = row;
        const start = await preciseStart(ctx, row);
        if (!start) return null;
        const identity = hash(pid + ':' + start + ':' + commandHash).slice(0, 24);
        const old = previous[identity];
        const idleSince = old?.cpu === cpu ? old.since : at;
        if (cpu !== null) items[identity] = { cpu, since: idleSince };
        const idle = Number.isFinite(idleSince) && at - idleSince > day;
        const orphan = isOrphan(row, table);
        const deleted = !orphan && !idle && ctx.platform.os !== 'win32' && cwdChecks++ < 60 && await cwdDeleted(ctx, pid);
        if (!orphan && !idle && !deleted) return null;
        return { id: findingId('processes', 'leftover-process', identity), kind: 'leftover-process', level: deleted ? 'warn' : 'info',
          title: 'A development process may be left running',
          detail: deleted ? 'Its working folder was removed.' : orphan ? 'The process that started it is gone.' : 'It has shown no processing activity for over a day.',
          expert: { pid, ppid, start, command: row.command, commandHash, rss: row.rss, cpu, idleSince, orphan, deleted },
          actions: [{ id: 'stop', label: 'Stop it' }] };
      }));
      findings.push(...group.filter(Boolean));
    }
    ctx.history?.append('processes', { t: at, items }, { limit: 32 });
    const partial = allCandidates.length > candidates.length || cwdChecks > 60 || ctx.signal?.aborted;
    return { findings, inventory: { at, checked: rows.length, candidates: candidates.length },
      coverage: [{ area: 'processes', source: 'Running processes', state: partial ? 'skipped' : 'ok',
        note: partial ? 'Some processes could not be fully checked in time.' : '' },
      ...(ctx.platform.os === 'win32' ? [{ area: 'processes', source: 'Working folders', state: 'unsupported', note: 'Windows does not report working folders here.' }] : [])] };
  },
};
