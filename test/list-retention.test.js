import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { randomUUID } from 'node:crypto';
import { Readable, Writable } from 'node:stream';
import { setImmediate as tick } from 'node:timers/promises';
import { createQuarantine, QUARANTINE_LIMIT } from '../src/act/quarantine.js';
import { createSetAsideRetries } from '../src/act/set-aside-retries.js';
import { createFixes } from '../src/act/fixes.js';
import { createAlerts } from '../src/alerts.js';
import { startApp } from '../src/app.js';
import { createHistory } from '../src/history.js';
import { createRegistrations } from '../src/registrations.js';
import { createChanges } from '../src/workflow-changes.js';
import { createHub, featuresFromEnv } from '../src/hub-api.js';
import { readJson, readPrivate, writeJson, writePrivate } from '../src/files.js';
import { createIntel } from '../src/intel/index.js';
import { advisoryEvidence, compactRecords } from '../src/intel/advisories.js';
import { boundEvidence } from '../src/finding-evidence.js';
import { boundInventory } from '../src/inventory-limits.js';
import { readHubUsage } from '../src/scan/usage-hub.js';
import { readInventory } from '../src/agent-read.js';
import { callTool } from '../src/tools.js';
import { body } from '../src/server.js';
import { handleRpc, serveMcp } from '../src/mcp.js';

const rows = (n, fn) => Array.from({ length: n }, (_, index) => fn(index));
const owner = { kind: 'owner', id: 'owner' };
const noop = () => {};
function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kempt-retention-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return name => join(dir, name);
}

test('quarantine refuses new moves at the combined catalog cap and keeps oversized legacy recoveries', async t => {
  const file = fixture(t);
  const items = rows(QUARANTINE_LIMIT + 1, i => ({ id: randomUUID(), at: i, paths: ['/example/build'], bytes: 42 }));
  writeJson(file('quarantine-index.json'), items);
  const log = [];
  const quarantine = createQuarantine({ dir: file('quarantine'), log: value => log.push(value),
    readDrives: async () => assert.fail('admission must precede drive checks') });
  assert.equal(quarantine.summary().count, QUARANTINE_LIMIT + 1);
  assert.equal(quarantine.summary().full, true);
  await assert.rejects(quarantine.put({ paths: ['/example/build'], finding: { bytes: 42 } }), err =>
    err.code === 'rate_limited' && /restore or empty/iu.test(err.message));
  const page = await callTool({ quarantine }, owner, 'quarantine_list', { cursor: QUARANTINE_LIMIT, limit: 1 });
  assert.equal(page.items[0].id, items[0].id);
  assert.equal(page.total, QUARANTINE_LIMIT + 1);
  assert.deepEqual(readJson(file('quarantine-index.json')), items);
  assert.match(log[0], /exceeds capacity/u);
});

test('the serialized quarantine queue rejects new operations at 20 pending or active', async t => {
  const file = fixture(t);
  let unblock;
  const gate = new Promise(resolve => { unblock = resolve; });
  const quarantine = createQuarantine({ dir: file('quarantine'), readDrives: async () => {
    await gate;
    return { mountRows: [], excluded: [], complete: false };
  } });
  const ops = [quarantine.put({ paths: ['/outside/fixture'], finding: { bytes: 1 } }).catch(error => error)];
  for (let i = 0; i < 19; i++) ops.push(quarantine.restore('unknown').catch(error => error));
  await assert.rejects(quarantine.empty('unknown'), { code: 'rate_limited' });
  unblock();
  await Promise.all(ops);
  await assert.rejects(quarantine.restore('unknown'), { code: 'not_found' });
});

test('alerts limit legacy delivery state and retain alarms ahead of warnings', async t => {
  const file = fixture(t)('alerts.json');
  writeJson(file, rows(1100, i => ({ key: 'warn-' + i, scanner: 'vitals', level: 'warn', accepted: true })));
  const alerts = createAlerts({ file, hub: { available: false }, changed: noop, log: noop });
  assert.equal(readJson(file).length, 1000);
  const findings = rows(1200, i => ({ id: 'alert-' + i, kind: 'advisory', level: 'alarm' }));
  alerts.update('packages', { findings });
  assert.equal(alerts.list().length, 1000);
  assert.equal(alerts.truncated(), true);
  alerts.update('packages', { findings: [findings[0]] });
  assert.equal(alerts.truncated(), false);
  assert.equal(alerts.list().length, 1);
});

test('saved history and stats retention are enforced before an unrelated write', async t => {
  const file = fixture(t);
  writeJson(file('history/processes.json'), rows(100, i => ({ t: i })));
  writeJson(file('history/mem.json'), [{ t: 1 }]);
  for (let i = 0; i < 701; i++) writeJson(file('history/disk-' + i + '.json'), [{ t: 1 }]);
  const history = createHistory(file('history'));
  assert.equal(readdirSync(file('history')).length, 702);
  assert.equal(history.read('processes').length, 32);
  assert.equal(readJson(file('history/processes.json')).length, 32);
  history.append('processes', { t: 101 }, { limit: 5 });
  assert.equal(readJson(file('history/processes.json')).length, 5);
  history.append('disk-new', { t: 101 });
  assert.equal(readdirSync(file('history')).length, 702);
  const week = Object.fromEntries(rows(110, i => [i, { freed: i }]));
  writeJson(file('stats.json'), { weeks: week });
  const app = await startApp({ dataDir: file(''), scanners: [], noSchedule: true, env: {} });
  try {
    assert.equal(Object.keys(readJson(file('stats.json')).weeks).length, 104);
    assert.equal(readJson(file('stats.json')).weeks['109'].freed, 109);
  } finally { await app.close(); }
});

test('fix journal compacts completed records and preserves an incomplete operation', async t => {
  const file = fixture(t)('fixes.jsonl');
  const pending = { id: 'incomplete', state: 'started' };
  const log = [pending, ...rows(5002, i => [{ id: 'fix-' + i, state: 'started' }, { id: 'fix-' + i, state: 'done' }]).flat()];
  writePrivate(file, log.map(row => JSON.stringify(row)).join('\n') + '\n');
  const fixes = createFixes({ file, log: noop });
  await fixes.stop({ id: 'finding', title: 'fixture', expert: { pid: 1 } }, async () => ({ what: 'fixture' }));
  const saved = readPrivate(file, 12 << 20).split('\n').map(line => JSON.parse(line));
  assert.ok(saved.length <= 10_000);
  assert.deepEqual(saved[0], pending);
  assert.equal(saved.at(-1).state, 'done');
});

test('registrations normalize both saved maps while retaining a referenced live session', t => {
  const file = fixture(t)('registered.json');
  const sessions = rows(3100, i => ({ id: 's-' + i, at: i }));
  const records = rows(2550, i => ({ id: 'r-' + i, state: 'kept', callerId: owner.id, kind: 'other', agent: 'Fixture',
    purpose: 'fixture', createdAt: i, keepUntil: '2035-01-01T00:00:00Z' }));
  records.at(-1).session = sessions[0].id;
  writeJson(file, { records, sessions });
  const store = createRegistrations({ file, context: () => ({}), changed: noop });
  assert.equal(store.list(owner, true).length, 2500);
  store.keep(records.at(-1).id, owner);
  const saved = readJson(file);
  assert.equal(saved.records.length, 2500);
  assert.equal(saved.sessions.length, 3000);
  assert.ok(saved.sessions.some(session => session.id === sessions[0].id));
});

test('saved retries and matching community keys are bounded before their next writes', async t => {
  const file = fixture(t);
  const path = '/example/build';
  const queue = rows(510, i => ({ retryAt: 60_000 + i, attempt: 0, finding: { id: 'f-' + i, paths: [path],
    expected: [{ path, dev: '1', ino: '2' }] } }));
  writeJson(file('retries.json'), queue);
  const retries = createSetAsideRetries({ file: file('retries.json'), log: noop, now: () => 0 });
  assert.equal(readJson(file('retries.json')).length, 500);
  assert.equal(retries.get('f-509'), null);
  await retries.close();
  writeJson(file('changes.json'), { tips: rows(600, i => 'tip-' + i), retainedSince: 0 });
  const changes = createChanges({ file: file('changes.json'), history: {}, now: () => 1 });
  changes.findings([{ id: 'a', level: 'info' }], []);
  assert.equal(readJson(file('changes.json')).tips.length, 500);
});

test('legacy settings are normalized without dropping path protections on unrelated saves', async t => {
  const file = fixture(t);
  const settings = { roots: rows(60, i => '/example/' + i), neverTouch: rows(510, i => '/protected/' + i),
    feeds: rows(35, i => 'Feed' + i), drives: Object.fromEntries(rows(510, i => [i.toString(16).padStart(12, '0'), { scan: false }])) };
  writeJson(file('settings.json'), settings);
  const app = await startApp({ dataDir: file(''), scanners: [], noSchedule: true, env: {} });
  app.setSettings({ theme: 'dark' });
  await app.close();
  const saved = readJson(file('settings.json'));
  assert.equal(saved.theme, 'dark');
  assert.equal(saved.roots.length, 50);
  assert.equal(saved.feeds.length, 30);
  assert.ok(Object.keys(saved.drives).length <= 500);
  assert.deepEqual(saved.neverTouch, ['/']);
});

test('MCP never echoes list IDs, limits parallel tools and serializes backpressured replies', async () => {
  const invalid = await handleRpc({ tools: [] }, { id: [1, 2], method: 'test' });
  assert.equal(invalid.id, null);
  let active = 0, max = 0, started = 0, writes = 0;
  let releaseTools;
  const gate = new Promise(resolve => { releaseTools = resolve; });
  const callbacks = [], responses = [];
  const input = Readable.from(rows(36, id => JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call',
    params: { name: 'fixture' } }) + '\n'));
  const output = new Writable({ highWaterMark: 1, write(chunk, _encoding, done) {
    writes++;
    responses.push(JSON.parse(chunk.toString()));
    callbacks.push(done);
  } });
  const work = serveMcp({ input, output, tools: [{ name: 'fixture', async call() {
    started++;
    max = Math.max(max, ++active);
    await gate;
    active--;
    return { value: 'passed' };
  } }] });
  await tick();
  assert.equal(started, 16);
  releaseTools();
  await tick();
  assert.equal(writes, 1);
  assert.equal(started, 16);
  for (let i = 0; i < 36; i++) {
    assert.equal(callbacks.length, 1);
    callbacks.shift()();
    await tick();
  }
  await work;
  assert.equal(max, 16);
  assert.equal(new Set(responses.map(row => row.id)).size, 36);
});

test('MCP discards oversized lines and resumes framing, and HTTP object-only routes reject extra arrays', async () => {
  const sentences = ['x'.repeat(1 << 20), 'x\n', '{"jsonrpc":"2.0","id":9,"method":"ping"}\n'];
  const replies = [];
  const output = new Writable({ write(chunk, _encoding, done) { replies.push(JSON.parse(chunk.toString())); done(); } });
  await serveMcp({ input: Readable.from(sentences), output, tools: [] });
  assert.equal(replies[0].error.message, 'Message too large');
  assert.equal(replies[1].id, 9);
  const request = value => Object.assign(Readable.from([Buffer.from(JSON.stringify(value))]), { headers: { 'content-type': 'application/json' } });
  await assert.rejects(body(request({ extra: [1, 2] }), []), { code: 'invalid_argument' });
  assert.deepEqual(await body(request({ ticket: 'fixture' }), ['ticket']), { ticket: 'fixture' });
});

test('AgentHub caps manifest and PID inputs and bounds the network body', async () => {
  const apps = rows(120, i => ({ id: 'app-' + i, pids: rows(140, j => [0, 'not a PID'][j] ?? i * 1000 + j), extra: [] }));
  const { catalog, coverage } = await readHubUsage({ apps: async () => ({ hub: { pid: 1, extra: [] }, apps }) }, 'fixture');
  assert.equal(catalog.apps.length, 100);
  assert.equal(catalog.appsTotal, 120);
  assert.equal(catalog.apps[0].app.pids.length, 126);
  assert.equal(catalog.apps.reduce((n, { app }) => n + app.pids.length, 0), 4095);
  assert.equal(catalog.hub.extra, undefined);
  assert.equal(coverage.state, 'skipped');
  const hub = createHub({ base: 'http://127.0.0.1:1234/app-api/v1', token: 'fixture' },
    { fetchImpl: async () => new Response(' '.repeat((4 << 20) + 1)) });
  await assert.rejects(hub.agents(), { status: 502 });
  assert.deepEqual([...featuresFromEnv({ AGENTHUB_FEATURES: 'community,' + rows(100, i => 'feature-' + i).join(',') })], ['community']);
});

test('advisory feed admission rejects oversized matching data and bounds evidence copies', () => {
  const base = { id: 'fixture', aliases: rows(30, i => 'ALIAS-' + i) };
  const entry = { package: { ecosystem: 'npm', name: 'fixture' } };
  const build = affected => compactRecords('npm', { ...base, affected: [{ ...entry, ...affected }] }).get('fixture');
  const ranged = events => ({ type: 'SEMVER', events });
  assert.throws(() => build({ versions: rows(10_001, i => '1.0.' + i) }), /count limits/u);
  assert.throws(() => build({ ranges: rows(1001, i => ranged([{ introduced: '0' }, { fixed: '1.0.' + i }])) }), /count limits/u);
  assert.throws(() => build({ ranges: [ranged(rows(10_001, i => ({ fixed: '1.0.' + i })))] }), /count limits/u);
  const aliases = build({ versions: ['1.0.0'] });
  assert.equal(aliases.aliases.length, 25);
  assert.equal(aliases.aliasesTotal, 30);
  const projected = advisoryEvidence({ fixed: rows(60, i => String(i)), versions: rows(40, i => String(i)) });
  assert.equal(projected.fixed.length, 25);
  assert.equal(projected.versions.length, 25);
  assert.equal(projected.fixedTotal, 60);
  assert.equal(projected.versionsTotal, 40);
});

test('archived advisory caches and feed status windows stay bounded', t => {
  const file = fixture(t);
  const active = rows(30, i => 'Active' + i);
  for (const name of [...active, ...rows(15, i => 'Archive' + i)]) {
    mkdirSync(file(name));
    writeJson(file(join(name, 'current.json')), { version: 1 });
  }
  const intel = createIntel({ dir: file(''), feeds: () => active });
  assert.equal(readdirSync(file('')).length, 40);
  assert.equal(intel.status().feeds.length, 30);
  assert.equal(intel.status().feedsTotal, 40);
  assert.equal(intel.feed('Archive0').name, 'Archive0');
});

test('inventory revalidates nested collections and carries per-list cursor metadata', () => {
  const startup = boundInventory('startup', { entries: rows(1200, i => ({ label: 's-' + i, args: rows(45, () => '--fixture') })) });
  const processes = boundInventory('processes', { entries: rows(240, i => ({ pid: i })) });
  const agents = boundInventory('agents', {
    servers: [...rows(250, () => ({ file: '/sample' })), ...rows(2100, i => ({ file: '/fixture-' + i }))],
    agents: rows(110, i => ({ id: 'u-' + i, known: false, files: rows(161, () => 'file'), history: rows(101, () => 'history') })),
  });
  const extensions = boundInventory('extensions', {
    browsers: rows(12, () => ({ profile: [], extensions: rows(510, () => ({ mv: [], name: 'fixture', risky: ['proxy', 'proxy'] })) })),
    editors: [{ extensions: [{ source: [], installedAt: [] }] }],
    jetbrains: rows(2010, i => ({ ide: 'ide', plugin: 'plugin-' + i })),
  });
  const disk = boundInventory('usage-disk', { programs: [...rows(65, i => ({ id: 'm-' + i, bytes: 1,
    components: rows(121, () => ({ bytes: 1 })), aliases: rows(35, j => 'alias-' + j) })),
    ...rows(110, i => ({ id: 'p-' + i, bytes: null }))] });
  const app = { inventory: { startup, processes, agents, extensions, 'usage-disk': disk } };
  const startupPage = readInventory(app, 'startup', 950, true);
  assert.equal(startupPage.entriesTotal, 1200);
  assert.equal(startupPage.entries.length, 50);
  assert.equal(startupPage.entriesNext, null);
  assert.equal(startupPage.entries[0].argsTotal, 45);
  assert.equal(startupPage.entries[0].args.length, 40);
  assert.equal(readInventory(app, 'processes', 150, true).entriesTotal, 240);
  assert.equal(agents.servers.length, 2000);
  assert.equal(agents.servers.filter(row => row.file === '/sample').length, 200);
  assert.equal(agents.agents.length, 100);
  assert.equal(agents.unknownTotal, 110);
  assert.equal(agents.agents[0].files.length, 160);
  assert.equal(agents.agents[0].history.length, 100);
  assert.equal(readInventory(app, 'agents', 0, true).serversNext, 50);
  assert.equal(extensions.browsers.reduce((sum, row) => sum + row.extensions.length, 0), 5000);
  assert.equal(extensions.browsers[0].profile, undefined);
  assert.equal(extensions.browsers[0].extensions[0].mv, undefined);
  assert.deepEqual(extensions.browsers[0].extensions[0].risky, ['proxy']);
  assert.equal(extensions.editors[0].extensions.length, 0);
  const ext = readInventory(app, 'extensions', 0, true, { extensionsCursor: 450 });
  assert.equal(ext.browsers[0].extensionsTotal, 510);
  assert.equal(ext.browsers[0].extensions.length, 50);
  assert.equal(ext.browsers[0].extensionsNext, null);
  assert.equal(ext.jetbrainsTotal, 2010);
  assert.equal(ext.jetbrainsNext, 50);
  assert.equal(disk.programs.length, 150);
  assert.equal(disk.measuredTotal, 65);
  assert.equal(disk.pendingTotal, 110);
  assert.equal(disk.programs[0].aliases.length, 32);
  assert.equal(disk.programs[0].components.length, 100);
  const detail = readInventory(app, 'usage-disk', 0, true).programs[0];
  assert.equal(detail.components.length, 25);
  assert.equal(detail.componentsTotal, 121);
  assert.equal(detail.componentsNext, 25);
});

test('finding and task evidence bounds are recursive and disclose smaller nested samples', () => {
  const sample = boundEvidence({ affected: [{ versions: rows(42, i => '1.0.' + i) }],
    entries: rows(100, i => ({ path: '/fixture/' + i })) }, { byteLimit: 20_000 });
  assert.equal(sample.expert.affected[0].versions.length, 25);
  assert.equal(sample.expert.entries.length, 50);
  assert.equal(sample.totals['affected.0.versions'], 42);
  assert.equal(sample.totals.entries, 100);
  assert.equal(sample.truncated, true);
});

test('refused alert operations enter backoff and can be retried after it expires', async t => {
  const file = fixture(t)('alerts.json');
  let at = 0, calls = 0;
  let finish;
  const hub = { available: true, alert: async () => { calls++; finish?.(); return { ok: false }; } };
  const alerts = createAlerts({ file, hub, changed: noop, log: noop, now: () => at });
  const finding = { id: 'fixture', kind: 'advisory', level: 'alarm' };
  const notified = new Promise(resolve => { finish = resolve; });
  alerts.update('packages', { findings: [finding] });
  await notified;
  await tick();
  alerts.update('packages', { findings: [finding] });
  await tick();
  assert.equal(calls, 1);
  at += 60 * 60_000;
  alerts.update('packages', { findings: [finding] });
  await tick();
  assert.equal(calls, 2);
  await alerts.close();
});

test('memory and external volume evidence report their unsliced totals', async () => {
  const { default: vitals } = await import('../src/scan/vitals.js');
  const saved = new Map([['externalVolumes', rows(250, i => ({ key: 'drive-' + i, label: 'Fixture ' + i,
    mount: '/fixture/drive-' + i, external: true, lastSeen: i, disconnectedAt: i + 1 }))]]);
  const context = {
    platform: { os: 'linux', home: '/fixture' }, settings: {},
    memo: { get: key => saved.get(key), set: (key, value) => saved.set(key, value) },
    readText: async path => path === '/proc/self/mountinfo' ? '1 0 8:1 / / rw - ext4 /dev/sda1 rw\n' : null,
    fs: { statfs: async () => ({ blocks: 100, bavail: 50, bsize: 4096 }) },
    run: async name => ({ code: 0, stdout: name === 'ps' ? rows(20, i => '100 /app-' + i).join('\n') : '' }),
  };
  const result = await vitals.run(context);
  assert.equal(saved.get('externalVolumes').length, 200);
  assert.equal(result.inventory.topMemoryUsers.length, 10);
  assert.equal(result.inventory.topMemoryUsersTotal, 20);
  assert.ok(result.findings.some(f => f.kind === 'drive-disconnected'));
});

test('an oversized secrets memo is normalized with content detection disabled', async t => {
  const file = fixture(t);
  const { default: secrets } = await import('../src/scan/secrets.js');
  const path = file('fixture-history');
  const hits = Object.fromEntries(rows(105, i => ['fixture-' + i, { fingerprint: i.toString(16).padStart(8, '0'),
    type: 'fixture', provider: 'Test', tool: 'Fixture', file: path, ignoredField: ['discarded'] }]));
  const offsets = Object.fromEntries(rows(10_005, i => [file('unread-fixture-' + i), i]));
  const saved = new Map(Object.entries({ hits, offsets }));
  const context = { platform: { os: 'linux', home: file(''), xdgConfig: file('.config') }, settings: {},
    memo: { get: key => saved.get(key), set: (key, value) => saved.set(key, value) } };
  const result = await secrets.run(context);
  assert.equal(Object.keys(saved.get('hits')).length, 100);
  assert.equal(Object.keys(saved.get('offsets')).length, 10_000);
  assert.ok(!JSON.stringify(saved.get('hits')).includes('ignoredField'));
  assert.ok(result.coverage.some(c => c.state === 'skipped'));
});

test('advisory, indicator and free-space answers preserve counts across cursors', async () => {
  const findings = rows(105, i => ({ id: 'f-' + i, group: 'space', level: 'info' }));
  const hits = rows(102, i => ({ id: 'a-' + i, severity: 'high', fixed: rows(35, j => '1.0.' + j) }));
  hits.at(-1).malicious = true;
  const app = { store: { list: () => findings }, status: () => ({}), quarantine: { summary: () => ({}) },
    intel: { match: () => hits, feed: () => ({}), indicators: () => hits } };
  const check = { ecosystem: 'npm', name: 'fixture' };
  const advisory = await callTool(app, owner, 'check_package', check);
  assert.equal(advisory.total, 102);
  assert.equal(advisory.next, 50);
  assert.equal(advisory.advisories[0].fixedTotal, 35);
  assert.equal(advisory.verdict, 'malicious');
  for (const [tool, key, args] of [['indicators', 'indicators', {}], ['space', 'items', {}], ['check_package', 'advisories', check]]) {
    const page = await callTool(app, owner, tool, { ...args, limit: 100 });
    const tail = await callTool(app, owner, tool, { ...args, cursor: page.next });
    assert.equal(page[key].length, 100);
    assert.equal(tail[key].length, page.total - 100);
    assert.equal(tail.next, null);
  }
});

test('credential location evidence keeps 30 places and counts distinct cached locations', async t => {
  const file = fixture(t);
  const { default: secrets } = await import('../src/scan/secrets.js');
  const hits = Object.fromEntries(rows(42, i => {
    const path = file('fixture-history-' + i);
    writePrivate(path, '');
    return ['history-' + i, { fingerprint: '12345678', type: 'fixture', provider: 'Test', tool: 'Fixture', file: path }];
  }));
  const saved = new Map([['hits', hits]]);
  const context = { platform: { os: 'linux', home: file(''), xdgConfig: file('.config') }, settings: { secretsScan: true },
    memo: { get: key => saved.get(key), set: (key, value) => saved.set(key, value) }, readText: async () => null, walk: async () => {} };
  const result = await secrets.run(context);
  const match = result.findings.find(finding => finding.expert.fingerprint === '12345678');
  assert.equal(match.expert.placesTotal, 42);
  assert.equal(match.expert.places.length, 30);
  assert.equal(match.paths.length, 20);
  assert.equal(match.pathsTotal, 42);
  const app = { inventory: { secrets: result.inventory }, store: { list: () => result.findings } };
  const view = await callTool(app, { kind: 'agent' }, 'inventory', { check: 'secrets', limit: 20 });
  assert.equal(view.credentialLocations.length, 20);
  assert.equal(view.credentialLocationsTotal, 30);
  assert.equal(view.credentialLocationsNext, 20);
});

test('legacy tip replies, versions and sources are normalized and serialized within their caps', async t => {
  const file = fixture(t)('community.json');
  const { createCommunity } = await import('../src/community.js');
  const sources = rows(7, i => 'https://example.org/report-' + i);
  const tip = { key: 'fixture', author: 'a'.repeat(64), kind: 'malicious-package', checkable: true, at: 1,
    replies: Object.fromEntries(rows(45, i => [i.toString(16).padStart(64, '0'), { value: 'confirmed', at: i }])),
    indicator: { name: 'fixture', ecosystem: 'npm', versions: rows(23, i => '1.2.' + i), sources },
    verdict: { value: 'unsure', at: 2, sources } };
  writeJson(file, { tips: [tip] });
  const community = createCommunity({ file, enabled: true, settings: {}, inventory: {},
    knownAgents: new Set(), intel: {}, store: { list: () => [] }, identity: {} });
  community.done({ summary: 'Reviewed fixture evidence.', posted: 0, replied: 0, verdicts: 0 });
  const saved = readJson(file).tips[0];
  assert.equal(Object.keys(saved.replies).length, 40);
  assert.equal(saved.indicator.versions.length, 20);
  assert.equal(saved.indicator.sources.length, 5);
  assert.equal(saved.verdict.sources.length, 5);
});

test('drive health projects mount paths and paired capacities with their original counts', async () => {
  const { driveHealthReport } = await import('../src/volumes.js');
  const drive = { key: 'fixture', health: 'failing', model: 'Fixture' };
  const volumes = rows(70, i => ({ drives: [drive], label: 'Mount ' + i, mount: '/fixture/' + i, total: i ? i : undefined }));
  const [result] = driveHealthReport(volumes, 10, 'linux');
  assert.equal(result.paths.length, 50);
  assert.equal(result.pathsTotal, 70);
  assert.equal(result.capacities.length, 50);
  assert.equal(result.capacitiesTotal, 69);
  assert.deepEqual(result.mounts[0], { path: '/fixture/0', capacity: null });
  assert.deepEqual(result.mounts[49], { path: '/fixture/49', capacity: 49 });
  assert.equal(result.mountsTotal, 70);
});

test('advisory metadata lookup evicts the least recently used state at 64 entries', t => {
  const file = fixture(t);
  mkdirSync(file('Fixture'));
  writeJson(file('Fixture/current.json'), { version: 1 });
  const intel = createIntel({ dir: file(''), feeds: () => ['Fixture'] });
  assert.match(intel.feed('Fixture').error, /damaged/u);
  rmSync(file('Fixture/current.json'));
  for (let i = 0; i < 64; i++) intel.feed('other-' + i);
  assert.equal(intel.feed('Fixture').error, null);
});

test('history evicts its least recently used point series at 128 entries', t => {
  const file = fixture(t);
  writeJson(file('disk-0.json'), [{ t: 1 }]);
  const history = createHistory(file(''));
  assert.equal(history.read('disk-0')[0].t, 1);
  writeJson(file('disk-0.json'), [{ t: 2 }]);
  for (let i = 1; i < 128; i++) history.read('disk-' + i);
  assert.equal(history.read('disk-0')[0].t, 1);
  for (let i = 1; i <= 128; i++) history.read('disk-' + i);
  assert.equal(history.read('disk-0')[0].t, 2);
});

test('SSE heartbeats and event frames refuse writes over the shared buffer ceiling', async () => {
  const { writeEventFrame } = await import('../src/server.js');
  const sent = [];
  let closed = false;
  const res = {
    writableLength: 0, write: data => sent.push(data), destroy: () => { closed = true; },
  };
  writeEventFrame(res, ': heartbeat\n\n');
  assert.equal(sent.length, 1);
  res.writableLength = 65_530;
  writeEventFrame(res, ': heartbeat\n\n');
  assert.equal(sent.length, 1);
  assert.equal(closed, true);
});

test('the live AgentHub roster samples fifty names and reports input count', async t => {
  const file = fixture(t);
  const app = await startApp({ dataDir: file(''), scanners: [], env: {},
    hubConfig: { base: 'http://127.0.0.1:1234/app-api/v1', token: 'fixture' },
    fetchImpl: async () => Response.json({ agents: rows(75, i => ({ name: 'Live Agent ' + i })) }) });
  try {
    await tick();
    assert.equal(app.status().hub.agentsOnline, 75);
    assert.equal(app.status().hub.agentsOnlineSampled, 50);
  } finally { await app.close(); }
});

test('MCP package checks and workdir context signal nested report overflow', async t => {
  const file = fixture(t);
  const { realpathSync } = await import('node:fs');
  // Native, like Kempt's own realpath: Windows runners keep TEMP under an 8.3 short name (RUNNER~1).
  const home = realpathSync.native(file(''));
  const root = join(home, 'work');
  mkdirSync(root);
  writeJson(join(root, 'package-lock.json'), { lockfileVersion: 3, packages: { 'node_modules/fixture': { version: '1.2.3' } } });
  const { workdirContext } = await import('../src/workflow-checks.js');
  const { walk, readText } = await import('../src/walk.js');
  const reports = rows(24, i => ({ id: 'TEST-' + i, severity: 'high', fixed: rows(27, j => '2.0.' + j) }));
  const app = { inventory: {}, store: { list: () => [] }, registrations: { list: () => [] },
    intel: { match: () => reports, feed: () => ({ at: 1, ok: true }) } };
  const check = await callTool(app, owner, 'check_mcp', { command: 'npx', args: ['fixture@1.2.3'] });
  assert.equal(check.packages[0].advisories.length, 20);
  assert.equal(check.packages[0].advisoriesTotal, 24);
  const context = await workdirContext(app, { platform: { os: process.platform, home }, settings: {}, walk, readText }, root);
  assert.equal(context.packageAdvisories[0].reports.length, 20);
  assert.equal(context.packageAdvisories[0].reportsTotal, 24);
  assert.equal(context.packageAdvisories[0].reports[0].fixed.length, 25);
  assert.equal(context.packageAdvisories[0].reports[0].fixedTotal, 27);
  assert.equal(context.truncated, true);
});

test('package aggregation deduplicates evidence types and reports the full fix count', async () => {
  const { summarise } = await import('../src/scan/packages.js');
  const packageFor = (index, severity) => ({
    touched: 100, project: false, f: { kind: 'advisory', paths: ['/fixture/' + index], fix: 'Confirm the fixed version',
      expert: { ecosystem: 'npm', name: 'fixture-' + severity, scope: '/fixture/' + index,
        versions: ['1.0.0'], advisories: rows(12, i => ({ id: 'TEST-' + i, severity, evidence: ['installed', 'locked', 'installed'] })) },
    },
  });
  const raw = [...rows(25, i => packageFor(i, 'high')), ...rows(23, i => packageFor(i, 'medium'))];
  const [detail, summary] = summarise(raw, 100, '/fixture');
  assert.deepEqual(detail.expert.affected[0].evidence, ['installed', 'locked']);
  assert.equal(detail.expert.fixes.length, 20);
  assert.equal(detail.expert.fixesTotal, 25);
  assert.equal(summary.expert.packages[0].fixes.length, 20);
  assert.equal(summary.expert.packages[0].fixesTotal, 23);
});
