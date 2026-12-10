// The running Kempt app: state, scheduler, owner actions, events.
import { randomUUID } from 'node:crypto';
import { hasPrivateText } from './agent-read.js';
import { createRegistrations } from './registrations.js';
import { checkPath, workdirContext } from './workflow-checks.js';
import { createChanges } from './workflow-changes.js';
import { AGENT_RULES } from './workflow-instructions.js';
import { EventEmitter } from 'node:events';
import { readFileSync, renameSync } from 'node:fs';
import { hostname, release, arch, totalmem, userInfo } from 'node:os';
import { basename, join, win32 } from 'node:path';
import { acquireLock, createDataDir, readJsonOr, writeJson, appendPrivate, size } from './files.js';
import { countBy } from './list-page.js';
import { FindingStore } from './findings.js';
import { Stats } from './stats.js';
import { platformInfo } from './platform.js';
import { SCANNERS, loadScanners, makeContext, runScanner } from './scan/index.js';
import { boundInventory } from './inventory-limits.js';
import { boundVitals } from './scan/vitals.js';
import { stopProcess } from './scan/processes.js';
import { withoutHubPrograms } from './scan/usage-hub.js';
import { createSetAsideRetries } from './act/set-aside-retries.js';
import { createSetAsideJobs } from './act/set-aside-jobs.js';
import { createQuarantine } from './act/quarantine.js';
import { createIntel } from './intel/index.js';
import { createHistory } from './history.js';
import { createHub, featuresFromEnv, hubFromEnv } from './hub-api.js';
import { createTasks } from './tasks.js';
import { createAgentRules } from './agent-rules.js';
import { createAlerts } from './alerts.js';
import { createFixes } from './act/fixes.js';
import { createMachines } from './machines.js';
import { createCommunity, tipCoverage } from './community.js';
import { COMMUNITY_ID } from './community-drafts.js';
import { agentDefs } from './scan/agents.js';
import { readVolumes, scanSetting, validDriveSettings } from './volumes.js';

export const version = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

export const DEFAULT_SETTINGS = {
  roots: [],                 // extra project roots (absolute); home is always scanned with a depth limit
  drives: {},                // volume key -> { scan: true | false }
  neverTouch: [],            // absolute paths Kempt must never propose or quarantine
  quarantineDays: 14,        // 7 | 14 | 30
  secretsScan: false,        // opt-in: read eligible plaintext files to detect keys (values never stored)
  seedScan: false,           // opt-in: look for seed-phrase-like word runs in text files
  expertOpen: false,
  theme: 'auto',             // auto | dark | light
  communityId: COMMUNITY_ID,
  feeds: ['npm', 'PyPI', 'crates.io', 'Go', 'Maven', 'NuGet', 'RubyGems', 'Packagist'],
};

const SETTINGS_SCHEMA = {
  roots: v => Array.isArray(v) && v.length <= 50 && v.every(p => typeof p === 'string' && p.length < 1024 && /^(\/|[A-Za-z]:[\\/])/u.test(p)),
  drives: validDriveSettings,
  neverTouch: v => Array.isArray(v) && v.length <= 500 && v.every(p => typeof p === 'string' && p.length < 1024 && /^(\/|[A-Za-z]:[\\/])/u.test(p)),
  quarantineDays: v => [7, 14, 30].includes(v),
  secretsScan: v => typeof v === 'boolean',
  seedScan: v => typeof v === 'boolean',
  expertOpen: v => typeof v === 'boolean',
  theme: v => ['auto', 'dark', 'light'].includes(v),
  communityId: v => typeof v === 'string' && /^[a-f0-9]{64}$/iu.test(v),
  feeds: v => Array.isArray(v) && v.length <= 30 && v.every(x => typeof x === 'string' && /^[A-Za-z0-9.:_-]{1,40}$/u.test(x)),
};

const AGENTS_LIMIT = 500;
const PROPOSALS_OPEN = 200;
const PROPOSALS_LIMIT = 1000;
const SCAN_COVERAGE_LIMIT = 250;

export function scanCoverage(evidence) {
  return { coverage: evidence.slice(0, SCAN_COVERAGE_LIMIT), coverageTotal: evidence.length,
    coverageCounts: countBy(evidence, 'state'), coverageTruncated: evidence.length > SCAN_COVERAGE_LIMIT };
}

function recentAgents(agents) {
  return Object.values(agents).sort((a, b) => b.lastSeen - a.lastSeen || a.name.localeCompare(b.name));
}

function trimAgents(agents) {
  for (const agent of recentAgents(agents).slice(AGENTS_LIMIT)) delete agents[agent.name];
}

function trimProposals(proposals) {
  const dropped = new Set(proposals.filter(p => p.state === 'open').slice(0, -PROPOSALS_OPEN));
  const pending = proposals.filter(p => p.state === 'open' && !dropped.has(p)).length;
  for (const closed of proposals.filter(p => p.state !== 'open').slice(0, -(PROPOSALS_LIMIT - pending))) dropped.add(closed);
  if (dropped.size) proposals.splice(0, proposals.length, ...proposals.filter(p => !dropped.has(p)));
}

function settingsFrom(saved) {
  const settings = { ...DEFAULT_SETTINGS };
  for (const [key, validate] of Object.entries(SETTINGS_SCHEMA)) {
    const value = saved?.[key];
    if (validate(value)) settings[key] = value;
    else if (key === 'neverTouch' && Array.isArray(value)) {
      // If the original protected paths cannot fit, protect their entire filesystem roots.
      const roots = value.filter(path => typeof path === 'string').map(path => path.startsWith('/') ? '/' : win32.parse(path).root);
      const valid = [...new Set(value.filter(path => SETTINGS_SCHEMA.neverTouch([path])))];
      settings.neverTouch = valid.length <= 500 ? valid :
        [...new Set(roots.filter(path => /^(\/|[A-Za-z]:[\\/])$/u.test(path)))];
    } else if (['roots', 'feeds'].includes(key) && Array.isArray(value)) {
      const limit = key === 'roots' ? 50 : 30;
      settings[key] = [...new Set(value.filter(entry => validate([entry])))].slice(0, limit);
    } else if (key === 'drives' && value && typeof value === 'object' && !Array.isArray(value)) {
      settings.drives = Object.fromEntries(Object.entries(value).filter(([id, row]) => validDriveSettings({ [id]: row })).slice(0, 500));
    }
  }
  return settings;
}

export async function startApp({ dataDir, port = 7461, scanners: only, noSchedule = false, fetchImpl = globalThis.fetch, env = process.env, hubConfig = hubFromEnv(env), platform = platformInfo(), hubOrigin = env.AGENT_HUB_ORIGIN, runCommand, onStopped } = {}) {
  createDataDir(dataDir);
  const release_ = acquireLock(dataDir);
  const file = name => join(dataDir, name);
  const ev = new EventEmitter();
  const logFile = file('kempt.log');
  const log = msg => { const line = new Date().toISOString() + ' ' + msg + '\n'; try { if (size(logFile) > 4 << 20) renameSync(logFile, logFile + '.old'); appendPrivate(logFile, line); } catch { /* ignore */ } process.stderr.write(line); };

  const savedSettings = readJsonOr(file('settings.json'), null);
  const settings = settingsFrom(savedSettings);
  if (savedSettings && Object.entries(savedSettings).some(([key, value]) => !Object.hasOwn(SETTINGS_SCHEMA, key) || !SETTINGS_SCHEMA[key](value))) {
    log('Kempt normalized saved settings. Oversized protected paths were replaced by protected filesystem roots.');
    writeJson(file('settings.json'), settings);
  }
  const savedFindings = readJsonOr(file('findings.json'), null, 128 << 20);
  const store = new FindingStore(savedFindings ?? {});
  if (savedFindings && JSON.stringify(savedFindings) !== JSON.stringify(store)) writeJson(file('findings.json'), store);
  const savedStats = readJsonOr(file('stats.json'), null);
  const stats = new Stats(savedStats ?? {});
  if (savedStats && JSON.stringify(savedStats) !== JSON.stringify(stats)) writeJson(file('stats.json'), stats);
  const savedAgents = readJsonOr(file('agents.json'), {});
  const agents = Object.assign(Object.create(null), Object.fromEntries(Object.entries(savedAgents).flatMap(([name, row]) =>
    name.length <= 60 && Number.isFinite(row?.lastSeen) && ![name, row.client, row.workdir].some(hasPrivateText) ?
      [[name, { name, lastSeen: row.lastSeen, first: Number.isFinite(row.first) ? row.first : row.lastSeen,
        pid: Number.isSafeInteger(row.pid) ? row.pid : undefined,
        client: typeof row.client === 'string' ? row.client.slice(0, 80) : undefined,
        workdir: typeof row.workdir === 'string' ? row.workdir.slice(0, 500) : undefined }]] : [])));
  trimAgents(agents);
  if (JSON.stringify(agents) !== JSON.stringify(savedAgents)) writeJson(file('agents.json'), agents);
  const savedProposals = readJsonOr(file('proposals.json'), []);
  const proposals = (Array.isArray(savedProposals) ? savedProposals : []).filter(p => p && typeof p.id === 'string')
    .map(({ id, callerId, findingId, action, by, note, at, state, decided }) => {
      const text = (value, limit) => typeof value === 'string' && !hasPrivateText(value) ? value.slice(0, limit) : undefined;
      return { id: id.slice(0, 40), callerId: text(callerId, 120), findingId: text(findingId, 120), action: text(action, 40),
        by: text(by, 60), note: text(note, 500), at: Number.isFinite(at) ? at : 0, state: text(state, 20),
        decided: Number.isFinite(decided) ? decided : undefined };
    });
  trimProposals(proposals);
  if (JSON.stringify(proposals) !== JSON.stringify(savedProposals)) {
    log('Kempt normalized saved proposals to its retention limits.');
    writeJson(file('proposals.json'), proposals);
  }
  const callerNames = new Map();
  const runs = {};                                              // scanner -> { at, ms, ok, error, coverage, count }
  const inventory = {};
  let browserSites;
  for (const id of SCANNERS) {
    try {
      const cached = readJsonOr(file(join('inventory', id + '.json')), null, 128 << 20);
      const normalized = boundInventory(id, cached);
      if (cached && JSON.stringify(cached) !== JSON.stringify(normalized)) writeJson(file(join('inventory', id + '.json')), normalized);
      inventory[id] = id === 'usage' || id === 'usage-disk' ? withoutHubPrograms(normalized) : normalized;
    }
    catch { log('Kempt could not read the previous ' + id + ' inventory.'); }
  }
  const abort = new AbortController();
  const readDrives = () => readVolumes(makeContext({ platform, settings, signal: abort.signal }), { capacity: false });
  let quarantine;
  try {
    quarantine = createQuarantine({ dir: file('quarantine'), log, platform, neverTouch: () => settings.neverTouch,
      roots: () => settings.roots, days: () => settings.quarantineDays, run: runCommand, signal: abort.signal, readDrives });
  } catch (error) {
    release_();
    throw error;
  }
  const intel = createIntel({ dir: file('intel'), log, fetch: fetchImpl, feeds: () => settings.feeds });
  const history = createHistory(file('history'));
  const changes = createChanges({ file: file('changes.json'), history });
  const hub = createHub(hubConfig, { fetchImpl, log });
  const scanners = await loadScanners(only);
  const changed = area => ev.emit('change', area);
  const localContext = () => {
    let places;
    return {
      ...makeContext({ platform, settings, intel, signal: abort.signal, history, runCommand, log }),
      dataDir, quarantined: () => quarantine.list(),
      credentialPlaces: () => places ??= store.list({ includeIgnored: true }).filter(f =>
        ['secret', 'seed-phrase', 'wallet', 'keystore'].includes(f.kind)).flatMap(f => f.paths),
    };
  };
  const registrations = createRegistrations({ file: file('registered.json'), context: localContext, changed, log });
  let username = '';
  try { username = userInfo().username; } catch { /* the home basename still protects common labels */ }
  const privateNames = [username, basename(platform.home), hostname().split('.')[0]].map(name => name.toLowerCase());
  const alerts = createAlerts({ hub, file: file('alerts.json'), privateNames, changed, log });
  const community = createCommunity({ file: file('community.json'), enabled: featuresFromEnv(env).has('community'),
    settings, inventory, log, knownAgents: new Set(agentDefs(platform, {}).map(a => a.name)), intel, store, identity: { home: platform.home }, changed: area => {
      changed(area);
      changes.community(community.matchingTips());
    } });
  const computers = createMachines({ hub, status, vitals: () => inventory.vitals, store, community });
  let dirty = new Set(), saveTimer;

  const save = what => {
    dirty.add(what);
    saveTimer ??= setTimeout(flush, 500);
    saveTimer.unref?.();
  };
  function flush() {
    saveTimer = undefined;
    const items = dirty; dirty = new Set();
    if (items.has('findings')) writeJson(file('findings.json'), store);
    if (items.has('stats')) writeJson(file('stats.json'), stats);
    if (items.has('settings')) {
      for (const [key, validate] of Object.entries(SETTINGS_SCHEMA)) {
        if (!validate(settings[key])) throw new Error('Invalid saved setting: ' + key);
      }
      writeJson(file('settings.json'), settings);
    }
    if (items.has('agents')) { trimAgents(agents); writeJson(file('agents.json'), agents); }
    if (items.has('proposals')) { trimProposals(proposals); writeJson(file('proposals.json'), proposals); }
  }

  function removeFinding(id) {
    const finding = store.get(id);
    if (!finding) return;
    store.items.delete(id);
    save('findings');
    changes.findings([], [finding]);
  }

  const moving = new Set();
  async function quarantineFinding(id, bulk = false, retry = null) {
    const f = retry ?? store.get(id);
    if (!f) throw Object.assign(new Error('Kempt could not find ' + id + '.'), { code: 'not_found' });
    const label = f.title + (f.paths[0] ? ' (' + f.paths[0] + ')' : '');
    if (store.ignored.has(id) || (!retry && !f.actions.some(a => a.id === 'quarantine'))) {
      throw Object.assign(new Error(label + ' cannot be set aside.'), { code: 'conflict' });
    }
    if (retry && f.scanner === 'registered' && !store.get(id)) {
      throw Object.assign(new Error('The registration is no longer available.'), { code: 'conflict' });
    }
    if (moving.has(id) || (!bulk && setAsideJobs.holds(id))) {
      throw Object.assign(new Error(label + ' is already being checked.'), { code: 'conflict' });
    }
    if (!retry && retries.get(id)) return { waiting: retries.get(id) };
    if (moving.size >= 20) throw Object.assign(new Error('The set-aside queue is full. Try again shortly.'), { code: 'rate_limited' });
    moving.add(id);
    try {
      const registrationFinding = f.scanner === 'registered' ? store.get(id) : null;
      const registered = registrationFinding ? await registrations.verify(registrationFinding) : undefined;
      const r = await quarantine.put({ finding: f, paths: f.paths, expected: retry?.expected ?? registered,
        validate: registered ? () => registrations.guard(registrationFinding) : undefined });
      stats.add('setAside', r.bytes); stats.add('fixed', 1); save('stats');
      if (!bulk) removeFinding(id);
      return r;
    } catch (error) {
      if (!retry && Number.isFinite(error.newest)) {
        const waiting = retries.add(f, error);
        if (waiting) return { waiting };
        error.message += ' Kempt’s retry list is full.';
      }
      throw error;
    } finally {
      moving.delete(id);
      if (!bulk) changed('quarantine');
    }
  }

  const setAsideJobs = createSetAsideJobs({ store, move: quarantineFinding, signal: abort.signal,
    emit: job => ev.emit('job', job),
    finish: ids => { for (const id of ids) removeFinding(id); changed('findings'); changed('quarantine'); },
  });

  const retries = createSetAsideRetries({ file: file('set-aside-retries.json'), log,
    move: async finding => {
      if (setAsideJobs.holds(finding.id)) await setAsideJobs.close();
      return quarantineFinding(finding.id, false, finding);
    },
    settled: (waiting, result, failure) => setAsideJobs.settled(waiting, result, failure),
  });

  const busy = new Map(); // scanner id -> promise
  async function scan(id, { verify = false } = {}) {
    const scanner = scanners.find(s => s.id === id);
    if (!scanner) throw Object.assign(new Error('Unknown check: ' + id), { code: 'invalid_argument' });
    if (busy.has(id)) return busy.get(id);
    const job = (async () => {
      const ctx = { ...localContext(), hub, registrations, previousInventory: inventory[id], vitals: inventory.vitals };
      if (id === 'garbage') ctx.readDrives = readDrives;
      if (id === 'vitals') ctx.observeDrives = (catalog, at) => {
        void quarantine.syncVolumes(catalog, at).then(updated => {
          if (updated) changed('quarantine');
        }, () => log('The set-aside drive index could not be updated.'));
      };
      const memoFile = file(join('memo', id + '.json'));
      let memo = verify && id === 'secrets' ? {} : readJsonOr(memoFile, {}, id === 'secrets' || id === 'vitals' ? 128 << 20 : undefined);
      ctx.memo = { get: k => memo[k], set: (k, v) => { memo[k] = v; }, all: () => memo, replace: m => { memo = m; } };
      const r = await runScanner(scanner, ctx);
      if (r.ok) writeJson(memoFile, memo);
      runs[id] = { at: Date.now(), ms: r.ms, ok: r.ok, error: r.error,
        ...scanCoverage(r.coverage ?? []), count: r.findings?.length ?? 0 };
      if (r.inventory && r.inventory !== inventory[id]) {
        inventory[id] = boundInventory(id, r.inventory);
        writeJson(file(join('inventory', id + '.json')), inventory[id]);
      }
      if (id === 'usage') browserSites = r.ephemeral;
      if (r.findings) {
        if (id === 'registered') r.findings = r.findings.filter(registrations.isCurrent);
        const reported = new Set(r.findings.map(f => f.id));
        const held = store.list({ scanner: id, includeIgnored: true }).filter(f => setAsideJobs.holds(f.id) && !reported.has(f.id));
        const appeared = r.findings.filter(f => !store.get(f.id) && !store.ignored.has(f.id));
        const { added, removed } = store.replace(id, [...r.findings, ...held]);
        runs[id].findingsTruncated = Boolean(store.omittedByScanner[id]);
        changes.findings(appeared, removed);
        const realIssues = added.filter(f => f.level === 'alarm' || f.level === 'warn');
        stats.add('issues', realIssues.length);
        stats.add('alarms', added.filter(f => f.level === 'alarm').length);
        save('findings'); save('stats');
      }
      if (r.ok && ['packages', 'agents', 'extensions'].includes(id)) changes.community(community.matchingTips());
      alerts.update(id, r);
      changed(id);
      if (r.ok) void computers.afterScan(runs[id].at).catch(() => log('Machine summary could not be sent'));
      return runs[id];
    })().finally(() => busy.delete(id));
    busy.set(id, job);
    return job;
  }

  const fixes = createFixes({ file: file('fixes.jsonl'), platform, settings, log });
  const tasks = createTasks({ file, store, hub, platform, changed, log,
    scan: async id => {
      if (busy.has(id)) await busy.get(id);
      if (abort.signal.aborted) return null;
      return scan(id, { verify: true });
    },
  });

  const hubBase = hubOrigin ?? hubConfig?.base?.split('/app-api/v1')[0];
  // AgentHub screens the dashboard links to. Inside AgentHub the page asks the hub to open them (postMessage).
  const hubLinks = /^http:\/\/127\.0\.0\.1:\d{1,5}$/u.test(hubBase ?? '') ? {
    appSettings: hubBase + '/#/app/intercom-kempt/settings', pair: hubBase + '/#/computers',
    telegram: hubBase + '/#/settings', agents: hubBase + '/#/agents',
  } : null;
  // Agents connected to AgentHub right now (names only), refreshed every minute while AgentHub is there.
  let liveAgentNames = [], liveAgentsTotal = 0, refreshingAgents;
  function refreshLiveAgents() {
    if (!hub.available) return;
    refreshingAgents ??= (async () => {
      try {
        const result = await hub.agents();
        if (!Array.isArray(result?.agents)) return;
        liveAgentsTotal = result.agents.length;
        liveAgentNames = result.agents.slice(0, 50).flatMap(agent => {
          const name = agent?.name;
          return typeof name === 'string' && name.length <= 60 && !hasPrivateText(name) ? [name] : [];
        });
      } catch { /* keep the last list */ }
    })().finally(() => { refreshingAgents = undefined; });
    return refreshingAgents;
  }
  if (!noSchedule && hub.available) {
    void refreshLiveAgents();
    const liveTimer = setInterval(() => void refreshLiveAgents(), 60_000);
    liveTimer.unref?.();
    abort.signal.addEventListener('abort', () => clearInterval(liveTimer));
  }
  const agentRules = createAgentRules({ dataDir, platform, settings, changed, liveAgents: () => liveAgentNames,
    hubOrigin: hubBase,
    inventory: () => inventory.agents ?? {}, seen: () => agents });

  // Scheduler: each scanner on its own interval; one full pass at start (vitals first).
  const timers = [];
  let fullScan;
  function scanAll() {
    fullScan ??= (async () => {
      for (const s of scanners) {
        if (abort.signal.aborted) return;
        await scan(s.id).catch(e => log('scan ' + s.id + ': ' + e.message));
      }
    })().finally(() => { fullScan = undefined; });
    return fullScan;
  }
  if (!noSchedule) {
    setTimeout(() => scanAll(), 1000).unref?.();
    for (const s of scanners) {
      const t = setInterval(() => scan(s.id).catch(e => log('scan ' + s.id + ': ' + e.message)), Math.max(30_000, s.every ?? 6 * 3600_000));
      t.unref?.(); timers.push(t);
    }
    const q = setInterval(async () => {
      try {
        const before = quarantine.summary();
        const freed = await quarantine.expire(Date.now(), settings.quarantineDays);
        const after = quarantine.summary();
        if (freed > 0) { stats.add('freed', freed); save('stats'); }
        if (before.count !== after.count || before.bytes !== after.bytes) changed('quarantine');
      }
      catch (e) { log('quarantine expire: ' + e.message); }
    }, 3600_000); q.unref?.(); timers.push(q);
    const f = setInterval(() => intel.update({ signal: abort.signal }).then(() => changed('intel'), e => log('intel update: ' + e.message)), 6 * 3600_000);
    f.unref?.(); timers.push(f);
    setTimeout(() => intel.update({ signal: abort.signal }).then(() => { changed('intel'); return scan('packages').catch(() => {}); }, e => log('intel update: ' + e.message)), 5000).unref?.();
  }

  function status() {
    const counts = { alarm: 0, warn: 0, info: 0 };
    let reclaimable = 0;
    for (const f of store.list()) { if (counts[f.level] !== undefined) counts[f.level]++; if (f.group === 'space' && f.actions.some(a => a.id === 'quarantine')) reclaimable += f.bytes; }
    const page = boundVitals(inventory.vitals);
    const v = page ? { ...page, volumes: page.volumes.map(volume => ({ ...volume, scan: scanSetting(volume, settings) })) } : null;
    const recent = recentAgents(agents);
    const midnight = new Date();
    midnight.setHours(0, 0, 0, 0);
    const currentAlerts = alerts.list();
    return {
      running: true, version, machine: { name: hostname(), os: platform.os, release: release(), arch: arch(), memory: totalmem(), home: platform.home },
      counts, reclaimable, ...(store.omitted ? { findingsTruncated: true } : {}), verdict: counts.alarm ? 'alarm' : counts.warn ? 'warn' : 'ok',
      vitals: v, scans: Object.fromEntries(Object.entries(runs).map(([k, r]) => [k, { at: r.at, ok: r.ok, count: r.count }])),
      scanning: [...busy.keys()], intel: intel.status(), quarantine: quarantine.summary(),
      alerts: currentAlerts.slice(0, 20), alertsTotal: alerts.total(), ...(alerts.truncated() ? { alertsTruncated: true } : {}), openTasks: tasks.openCount(), tasks: { open: tasks.openCount() },
      hub: { connected: hub.available, features: [...featuresFromEnv(env)], links: hubLinks, agentsOnline: liveAgentsTotal, agentsOnlineSampled: liveAgentNames.length },
      agents: recent.slice(0, 6).map(a => ({ name: a.name, lastSeen: a.lastSeen })), agentsTotal: recent.length,
      agentsCheckedInToday: recent.filter(agent => agent.lastSeen >= midnight.getTime()).length, proposals: proposals.filter(p => p.state === 'open').length,
    };
  }

  const app = {
    version, dataDir, settings, store, stats, intel, quarantine, platform, log, status, scan, scanAll, inventory, runs, agents, proposals, hub, tasks, alerts, agentRules,
    community, machines: computers.list, hubLinks, registrations,
    // When AgentHub runs Kempt's agent (Community intel): on/off, agent, next and last run. Null without AgentHub.
    async agentSchedule() {
      try {
        const view = await hub.agentLoop?.();
        const s = view?.schedule;
        return s ? { enabled: s.enabled === true, agent: s.agent, everyHours: s.everyHours, nextRun: s.nextRun, running: view.running === true } : view ? { enabled: false } : null;
      } catch { return null; }
    },
    browserSites: id => Date.now() - inventory.usage?.at <= 5 * 60_000 ? browserSites?.get(id) ?? [] : [],
    checkPath: (args, caller) => checkPath({ ctx: localContext(), quarantine, registrations }, args, caller),
    agentName: caller => callerNames.get(caller.id),
    workdirContext: workdir => workdirContext(app, localContext(), workdir),
    changes: since => changes.read(since, inventory.vitals, tasks),
    unregister(id, caller) {
      const result = registrations.unregister(id, caller);
      removeFinding(result.findingId);
      changed('findings');
      return { unregistered: id };
    },
    keepRegistered(id, caller) {
      const result = registrations.keep(id, caller);
      removeFinding(result.findingId);
      changed('findings');
      return { kept: id };
    },
    on: (e, f) => ev.on(e, f), off: (e, f) => ev.off(e, f), changed,
    coverage: () => [
      ...Object.entries(runs).flatMap(([id, r]) => (r.coverage ?? []).map(c => ({ scanner: id, ...c }))),
      ...tipCoverage(community.gaps()),
    ],
    coverageSummary() {
      const byScanner = Object.fromEntries(Object.entries(runs).map(([id, run]) => [id, run.coverageCounts]));
      const gapCount = community.gaps().length;
      if (gapCount) byScanner.community = { unsupported: gapCount };
      const byState = {};
      for (const counts of Object.values(byScanner)) {
        for (const [state, count] of Object.entries(counts)) byState[state] = (byState[state] ?? 0) + count;
      }
      return { byScanner, byState, total: Object.values(byState).reduce((sum, count) => sum + count, 0) };
    },
    setSettings(patch) {
      for (const [k, v] of Object.entries(patch ?? {})) {
        if (!Object.hasOwn(SETTINGS_SCHEMA, k)) throw Object.assign(new Error('Unknown setting: ' + k), { code: 'invalid_argument' });
        if (!SETTINGS_SCHEMA[k](v)) throw Object.assign(new Error('Invalid value for ' + k), { code: 'invalid_argument' });
      }
      const driveChanged = Object.entries(patch?.drives ?? {}).some(([key, value]) => settings.drives?.[key]?.scan !== value.scan);
      if (patch?.drives) {
        const drives = { ...settings.drives, ...patch.drives };
        if (!validDriveSettings(drives)) throw Object.assign(new Error('Invalid value for drives'), { code: 'invalid_argument' });
        patch = { ...patch, drives };
      }
      Object.assign(settings, patch); save('settings'); changed('settings');
      if (driveChanged) {
        changed('vitals');
        if (!noSchedule && scanners.some(scanner => scanner.id === 'garbage')) {
          void Promise.resolve(busy.get('garbage')).then(() => !abort.signal.aborted && scan('garbage'))
            .catch(() => log('The space check could not be restarted.'));
        }
      }
      return { ...settings };
    },
    quarantineFinding, setAsideMany: setAsideJobs.start, job: setAsideJobs.get,
    async restore(qid) {
      const r = await quarantine.restore(qid);
      stats.add('restored', r.bytes); save('stats'); changed('quarantine');
      return r;
    },
    async emptyQuarantine(qid) {
      const freed = await quarantine.empty(qid);
      stats.add('freed', freed); save('stats'); changed('quarantine');
      return { freed };
    },
    async stopProcess(id) {
      const finding = store.get(id);
      if (!finding || finding.scanner !== 'processes' || finding.kind !== 'leftover-process' || !finding.actions.some(a => a.id === 'stop')) {
        throw Object.assign(new Error('No such process finding.'), { code: 'not_found' });
      }
      const ctx = makeContext({ platform, settings, signal: abort.signal, log });
      const name = finding.expert.name ?? finding.title;
      try {
        const stopped = await fixes.stop(finding, () => stopProcess(ctx, finding.expert));
        removeFinding(id);
        stats.add('fixed', 1); save('stats'); changed(finding.scanner);
        return stopped;
      } catch (error) {
        if (error.code === 'conflict') error.message = name + ': ' + error.message;
        throw error;
      }
    },
    async fix(id) {
      const finding = store.get(id);
      if (!finding || finding.ignored) throw Object.assign(new Error('Kempt could not find this issue.'), { code: 'not_found' });
      if (finding.kind === 'leftover-process' && finding.scanner === 'processes') {
        try {
          await app.stopProcess(id);
          return { ok: true, what: 'Stop requested for ' + (finding.expert.name ?? finding.title) + '.' };
        } catch (error) {
          if (error.code !== 'conflict') throw error;
          return { ok: false, what: error.message };
        }
      }
      if (!['secrets', 'wallets'].includes(finding.scanner) ||
          !finding.actions.some(action => action.id === 'fix') || !finding.expert.permissionFix) {
        const next = platform.os === 'win32' && ['secret', 'wallet', 'keystore'].includes(finding.kind)
          ? 'Windows file permissions need review. Ask your agent to check access.' : 'Send this finding to your agent for review.';
        return { ok: false, what: next };
      }
      try {
        const result = await fixes.permissions(finding);
        if (result.before !== result.mode) { stats.add('fixed', 1); save('stats'); }
        if (busy.has(finding.scanner)) await busy.get(finding.scanner);
        await scan(finding.scanner).catch(() => changed('findings'));
        return { ok: true, what: result.what };
      } catch (error) {
        if (error.code !== 'conflict') throw error;
        return { ok: false, what: finding.title + ': ' + error.message };
      }
    },
    ignore(id, note) { if (!store.get(id)) throw Object.assign(new Error('No such finding'), { code: 'not_found' }); store.ignore(id, note); save('findings'); changed('findings'); return { ignored: id }; },
    unignore(id) { store.unignore(id); save('findings'); changed('findings'); return { unignored: id }; },
    checkIn({ name, client, pid, workdir, endedSession }, caller) {
      if (endedSession !== undefined) return registrations.end(endedSession, caller);
      if (!name.trim() || [name, client, workdir].some(hasPrivateText)) {
        throw Object.assign(new Error('Enter an agent name and leave credentials out of check-in.'), { code: 'invalid_argument' });
      }
      const key = String(name).slice(0, 60);
      agents[key] = { name: key, client: client ? String(client).slice(0, 80) : undefined, pid: Number.isSafeInteger(pid) ? pid : undefined,
        workdir: typeof workdir === 'string' ? workdir.slice(0, 500) : undefined, lastSeen: Date.now(), first: agents[key]?.first ?? Date.now() };
      if (caller?.id && caller.id !== 'default') {
        if (callerNames.size >= 1000 && !callerNames.has(caller.id)) callerNames.delete(callerNames.keys().next().value);
        callerNames.set(caller.id, key);
      }
      trimAgents(agents); save('agents'); changed('agents');
      const session = caller?.id && caller.id !== 'default' ? registrations.begin({ name: key, pid }, caller) : undefined;
      return { ok: true, rules: AGENT_RULES, session };
    },
    propose({ findingId: fid, action, by, note }, caller) {
      if ([by, note].some(hasPrivateText)) throw Object.assign(new Error('Leave credentials out of the proposal.'), { code: 'invalid_argument' });
      if (!store.get(fid)) throw Object.assign(new Error('No such finding'), { code: 'not_found' });
      const open = proposals.filter(p => p.state === 'open');
      if (open.length >= PROPOSALS_OPEN) throw Object.assign(new Error('Too many open proposals'), { code: 'rate_limited' });
      const p = { id: randomUUID(), callerId: caller?.id === 'default' ? undefined : caller?.id, findingId: fid, action: String(action).slice(0, 40), by: String((caller?.id && callerNames.get(caller.id)) ?? by ?? 'agent').slice(0, 60), note: String(note ?? '').slice(0, 500), at: Date.now(), state: 'open' };
      proposals.push(p); trimProposals(proposals);
      save('proposals'); changed('proposals');
      const { callerId, ...view } = p;
      return view;
    },
    async decide(pid, accept) {
      const p = proposals.find(x => x.id === pid && x.state === 'open');
      if (!p) throw Object.assign(new Error('No such open proposal'), { code: 'not_found' });
      let result;
      if (accept && p.action === 'set_aside') result = await app.quarantineFinding(p.findingId);
      else if (accept && p.action === 'ignore') result = app.ignore(p.findingId, 'proposed by ' + p.by);
      else if (accept && p.action === 'fix') {
        result = await app.fix(p.findingId);
        if (!result.ok) throw Object.assign(new Error(result.what), { code: 'conflict' });
      }
      p.state = accept ? 'accepted' : 'declined'; p.decided = Date.now(); save('proposals'); changed('proposals');
      const { callerId, ...view } = p;
      return { ...view, result };
    },
    async close() {
      abort.abort();
      for (const t of timers) clearInterval(t);
      await Promise.allSettled([fullScan, ...busy.values(), setAsideJobs.close(), retries.close(), tasks.close(), alerts.close()]);
      await quarantine.close();
      clearTimeout(saveTimer); flush();
      release_();
    },
  };
  return app;
}

export { AGENT_RULES };
