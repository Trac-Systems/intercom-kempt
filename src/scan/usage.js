import { totalmem } from 'node:os';
import { findingId } from '../findings.js';
import { bytesLabel, dateLabel, pathLabel } from '../finding-text.js';
import { withoutHubPrograms } from './usage-hub.js';
import { collectProgramProcesses } from './usage-processes.js';

const minute = 60_000;
const day = 24 * 60 * minute;
const MiB = 2 ** 20;
const sampleLimit = 100;
const displayLimit = 100;
const emptyMap = () => Object.create(null);

function cpuFor(row, previous, at) {
  if (!Number.isFinite(row.cpu) || row.cpu < 0) return null;
  const seconds = previous && row.start && previous[0] === row.start && at > previous[1] && at - previous[1] <= 5 * minute
    ? (at - previous[1]) / 1000 : 0;
  if (seconds > 0 && row.cpu >= previous[2]) return 100 * (row.cpu - previous[2]) / seconds;
  return row.age > 0 ? 100 * row.cpu / row.age : null;
}

function aggregate(processes, previous, at) {
  const groups = new Map(), counters = emptyMap();
  for (const { row, group } of processes) {
    if (!groups.has(group.id)) groups.set(group.id, {
      ...group, items: [], sites: new Map(), bytes: 0, cpu: 0, cpuSamples: 0, oldest: null, instance: null,
    });
    const target = groups.get(group.id);
    // The program's leader can appear after a forked process in the snapshot.
    if (!target.browser && group.browser) target.browser = group.browser;
    const age = row.age;
    const started = Number.isFinite(age) ? at - age * 1000 : Date.parse(row.start);
    if (Number.isFinite(started) && row.start &&
        (target.oldest == null || started < target.oldest || started === target.oldest && row.pid < target.instancePid)) {
      target.oldest = started;
      target.instance = row.pid + ':' + row.start;
      target.instancePid = row.pid;
    }
    const cpu = cpuFor(row, previous[row.pid], at);
    if (row.start && Number.isFinite(row.cpu)) counters[row.pid] = [row.start, at, row.cpu];
    if (cpu != null) { target.cpu += cpu; target.cpuSamples++; }
    target.bytes += row.rss;
    target.items.push({ pid: row.pid, name: row.name, role: row.role, bytes: row.rss, cpuPercent: rounded(cpu), startedAt: Number.isFinite(started) ? started : null });
    if (row.site && target.browser === 'Firefox') {
      const site = target.sites.get(row.site) ?? { site: row.site, bytes: 0, processes: 0 };
      site.bytes += row.rss;
      site.processes++;
      target.sites.set(row.site, site);
    }
  }
  return { groups: [...groups.values()].sort((a, b) => b.bytes - a.bytes || a.id.localeCompare(b.id)), counters };
}

const rounded = value => value == null ? null : Math.round(value * 10) / 10;
const byMemory = (a, b) => b.bytes - a.bytes || a.name.localeCompare(b.name) || a.pid - b.pid;
const browserHint = browser => {
  if (browser === 'Safari') return 'Activity Monitor shows Safari web processes and the memory they use.';
  if (browser === 'Firefox') return 'Firefox’s Process Manager (about:processes) shows individual pages.';
  return browser + '’s own task manager (Shift+Esc on Windows and Linux) shows which tab. On macOS, look for Task Manager in the browser menu.';
};

function browserMemory(program) {
  const counts = { renderers: 0, extensions: 0, gpu: 0 };
  for (const item of program.items) {
    if (item.role === 'renderer') counts.renderers++;
    else if (item.role === 'extension' || item.role === 'extension host') counts.extensions++;
    else if (item.role === 'GPU') counts.gpu++;
  }
  return { name: program.browser, ...counts, note: browserHint(program.browser) };
}

function sampled(program, previous, at, total, high) {
  const history = (previous?.history ?? []).filter(point => point[0] >= at - day && point[0] <= at);
  if (!history.length || at - history.at(-1)[0] >= 5 * minute) history.push([at, program.bytes]);
  const recent = previous?.instance && previous.instance === program.instance && at - previous.at <= 5 * minute
    ? (previous.recent ?? []).filter(point => point[0] >= at - 30 * minute && point[0] < at) : [];
  const large = high && total > 0 && program.bytes > total * 0.4;
  const highSince = large ? (recent.length ? previous.highSince ?? at : at) : null;
  // Large two-minute deltas for a small app or a newly started process are common.
  const baseline = program.bytes >= 512 * MiB && recent.find(point => at - point[0] >= 2 * minute &&
    point[1] >= 128 * MiB && program.bytes - point[1] >= 256 * MiB && program.bytes >= 2 * point[1]);
  const warning = highSince != null && at - highSince >= 10 * minute ?
    { key: 'high', at: highSince } : baseline ? { key: 'growth', at: baseline[0], before: baseline[1] } : null;
  recent.push([at, program.bytes]);
  return { memo: { at, instance: program.instance, history: history.slice(-289), recent: recent.slice(-20), highSince }, warning };
}

function warningFor(program, warning, ctx, at) {
  const { id, name, path, bytes } = program;
  const growth = warning.key === 'growth';
  const timing = growth ? 'up from ' + bytesLabel(warning.before) + ' at ' + dateLabel(warning.at, at) :
    'using over 40% of this computer’s memory since ' + dateLabel(warning.at, at);
  return {
    id: findingId('usage', 'memory', id), kind: 'memory', level: 'warn',
    title: (name + (growth ? ' is using much more memory' : ' is using a large share of memory')).slice(0, 80),
    detail: [path && pathLabel(path, ctx.platform.home), 'About ' + bytesLabel(bytes) + ' in memory', timing].filter(Boolean).join(' · ') +
      '. Save your work before closing or restarting ' + name + '.',
    paths: path ? [path] : [],
    expert: { programId: id, currentBytes: bytes, previousBytes: warning.before, since: warning.at, processes: program.items.length },
  };
}

export default {
  id: 'usage', title: 'Memory by program', every: 2 * minute,
  async run(ctx) {
    const at = Date.now();
    const snapshot = await collectProgramProcesses(ctx, at);
    if (!snapshot.processes) return { findings: [],
      inventory: ctx.previousInventory ? { ...withoutHubPrograms(ctx.previousInventory), stale: true } : null,
      ephemeral: new Map(), coverage: [
        { area: 'memory', source: 'Running programs', state: 'no-access', note: 'Running programs could not be read.' },
        snapshot.hubCoverage,
      ] };
    const pressure = ctx.vitals?.memory?.pressure;
    const recentVitals = Number.isFinite(ctx.vitals?.at) && Math.abs(at - ctx.vitals.at) <= 5 * minute;
    const high = recentVitals && ['high', 'elevated', 'critical'].includes(pressure);
    const total = ctx.vitals?.memory?.total ?? totalmem();
    const previous = ctx.memo?.get('programs') ?? {};
    const { groups, counters } = aggregate(snapshot.processes, ctx.memo?.get('cpu') ?? {}, at);
    const records = emptyMap(), sites = new Map(), findings = [];
    // Keep browser counters available even if many other programs are running.
    const tracked = [...new Set([...groups.slice(0, sampleLimit), ...groups.filter(group => group.browser).slice(0, 16)])];
    const programs = tracked.map(program => {
      const { id, name, path, bytes, items } = program;
      const { memo, warning } = sampled(program, previous[id], at, total, high);
      records[id] = memo;
      if (warning) findings.push(warningFor(program, warning, ctx, at));
      if (program.browser === 'Firefox') {
        sites.set(id, [...program.sites.values()].sort((a, b) => b.bytes - a.bytes || a.site.localeCompare(b.site)).slice(0, 100));
      }
      const top = items.slice().sort(byMemory).slice(0, 5).map(item =>
        ({ ...item, role: item.role ?? (item.pid === program.instancePid ? 'main process' : 'child process') }));
      return { id, name, path, bytes, cpuPercent: rounded(program.cpuSamples ? program.cpu : null),
        processes: items.length, startedAt: program.oldest, top, history: memo.history,
        ...(program.browser ? { browser: { ...browserMemory(program), ...(program.browser === 'Firefox' ? { sitesTotal: program.sites.size } : {}) } } : {}) };
    });
    // Retain sparkline data for recently closed programs without keeping their last warning or CPU state.
    let closed = 0;
    for (const [id, record] of Object.entries(previous)) {
      if (!records[id] && record.at >= at - day && closed++ < 36) records[id] = { at: record.at, history: record.history };
    }
    ctx.memo?.set('cpu', counters);
    ctx.memo?.set('programs', records);
    const partial = snapshot.limited || snapshot.detailLimited;
    const coverage = [
      { area: 'memory', source: 'Running programs', state: partial ? 'skipped' : 'ok',
        note: partial ? 'Some running programs could not be fully identified in time.' : '' },
      { area: 'memory', source: 'Browser processes', state: 'ok', note: 'Browser process counts may differ from the number of open tabs.' },
      snapshot.hubCoverage,
    ];
    return { findings, inventory: { at, checked: snapshot.checked, total: groups.length, partial,
      bytesEstimated: true, note: 'About this much memory. Shared memory can count more than once.', programs: programs.slice(0, displayLimit + 16) },
    coverage, ephemeral: sites };
  },
};
