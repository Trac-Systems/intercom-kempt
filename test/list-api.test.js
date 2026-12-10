import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startApp } from '../src/app.js';
import { FindingStore } from '../src/findings.js';
import { readJson, writeJson } from '../src/files.js';
import { createMachines } from '../src/machines.js';
import { createCommunity } from '../src/community.js';
import { boundVitals } from '../src/scan/vitals.js';
import { createTasks } from '../src/tasks.js';
import { callTool } from '../src/tools.js';

const owner = { kind: 'owner', id: 'owner' };
const rows = (n, fn) => Array.from({ length: n }, (_, index) => fn(index));
const finding = (index, group = 'space') => ({
  id: 'vitals:disk:' + index, scanner: 'vitals', kind: 'disk', group, level: ['info', 'warn', 'alarm'][index % 3],
  title: 'Volume ' + index, since: index, paths: [], actions: [],
});
function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kempt-list-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return name => join(dir, name);
}

test('findings pages rank severity and recency and count the group before level and ignore filters', async () => {
  const items = rows(180, i => finding(i, i < 150 ? 'space' : 'safety'));
  const ignored = { 'vitals:disk:149': { at: 1 } };
  const app = { store: new FindingStore({ items, ignored }) };
  const call = args => callTool(app, owner, 'all_findings', args);
  const first = await call({ group: 'space', level: 'alarm', ignored: false, limit: 10 });
  assert.equal(first.findings.length, 10);
  assert.equal(first.findings[0].since, 146);
  assert.equal(first.total, 49);
  assert.deepEqual(first.counts, { alarm: 49, warn: 50, info: 50, ignored: 1 });
  const second = await call({ group: 'space', level: 'alarm', ignored: false, limit: 10, cursor: first.next });
  assert.equal(second.findings[0].since, 116);
  assert.equal((await call({ ignored: true })).findings[0].id, 'vitals:disk:149');
  assert.equal((await call({})).findings.length, 50);
  await assert.rejects(call({ limit: 101 }), { code: 'invalid_argument' });
  await assert.rejects(call({ cursor: -1 }), { code: 'invalid_argument' });
});

test('finding storage normalizes legacy counts and preserves severe findings on replacement', () => {
  const items = rows(2100, finding).map(f => ({ ...f, group: 'space' }));
  const firstSeen = Object.fromEntries(rows(50_005, i => ['old:' + i, i]));
  const ignored = Object.fromEntries(rows(5010, i => ['old:' + i, { at: i }]));
  const store = new FindingStore({ items, firstSeen, ignored });
  assert.equal(store.items.size, 2000);
  assert.equal(store.omitted, 100);
  assert.equal(store.firstSeen.size, 50_000);
  assert.equal(store.ignored.size, 5000);
  const alarms = items.filter(f => f.level === 'alarm');
  assert.ok(alarms.every(f => store.get(f.id)));
  store.replace('vitals', items);
  assert.equal(store.items.size, 2000);
  assert.equal(store.omitted, 100);
});

test('task retention normalizes old rows and facts, caps open tasks, and pages all states', async t => {
  const file = fixture(t);
  const ids = rows(201, i => 'vitals:disk:' + i);
  const saved = rows(1002, i => ({ id: 'done-' + i, state: 'done', findingIds: ids, createdAt: i, updatedAt: i }));
  saved.push(...rows(201, i => ({ id: 'working-' + i, state: 'working', findingIds: [ids[0]], createdAt: i, updatedAt: i })));
  writeJson(file('tasks.json'), saved);
  writeJson(file('task-facts/done-0.json'), {});
  const tasks = createTasks({ file, store: { get: () => finding(0) }, hub: {}, platform: { os: 'linux' }, changed() {}, log() {} });
  assert.equal(tasks.openCount(), 200);
  assert.equal(tasks.detail('done-1001').findingIdsTotal, 201);
  assert.equal(tasks.detail('done-1001').findings.length, 200);
  const detail = await callTool({ tasks }, owner, 'task', { id: 'done-1001', limit: 25 });
  assert.equal(detail.findings.length, 25);
  assert.equal(detail.findingsTotal, 201);
  assert.equal(detail.findingsNext, 25);
  assert.equal(readJson(file('tasks.json')).length, 1200);
  assert.equal(existsSync(file('task-facts/done-0.json')), false);
  await assert.rejects(tasks.create([ids[0]]), { code: 'rate_limited' });
  const first = await callTool({ tasks }, owner, 'tasks', { state: 'done' });
  assert.equal(first.tasks.length, 25);
  assert.equal(first.total, 1000);
  assert.equal(first.counts.working, 200);
  const next = await callTool({ tasks }, owner, 'tasks', { all: true, limit: 100, cursor: 1200 });
  assert.equal(next.tasks.length, 0);
  assert.equal(next.next, null);
});

test('status and roster normalize old check-ins and page proposals independently', async t => {
  const file = fixture(t);
  writeJson(file('agents.json'), Object.fromEntries(rows(510, i => ['Agent ' + i, { lastSeen: 1000 + i }])));
  writeJson(file('proposals.json'), rows(1050, i => ({ id: 'p-' + i, state: i < 205 ? 'open' : 'declined', at: i })));
  const app = await startApp({ dataDir: file(''), scanners: [], noSchedule: true, env: {} });
  try {
    assert.equal(app.status().agents.length, 6);
    assert.equal(app.status().agentsTotal, 500);
    assert.equal(app.status().agents[0].name, 'Agent 509');
    const firstRoster = await callTool(app, owner, 'agents');
    assert.equal(firstRoster.agents.length, 50);
    assert.equal(firstRoster.total, 500);
    const nextRoster = await callTool(app, owner, 'agents', { cursor: firstRoster.next });
    assert.equal(nextRoster.agents[0].name, 'Agent 459');
    app.checkIn({ name: 'Current agent' }, owner);
    assert.equal(app.status().agents[0].name, 'Current agent');
    assert.equal(app.status().agentsCheckedInToday, 1);
    assert.equal(app.status().agentsTotal, 500);
    assert.equal(app.scanAll(), app.scanAll());
    app.alerts.update('packages', { findings: rows(25, id => ({ id: 'alarm-' + id, level: 'alarm' })) });
    assert.equal(app.status().alerts.length, 20);
    assert.equal(app.status().alertsTotal, 25);
    const page = await callTool(app, owner, 'agents', { query: '509', limit: 1, open: true, proposalLimit: 2 });
    assert.equal(page.total, 1);
    assert.equal(page.agents[0].name, 'Agent 509');
    assert.equal(page.proposalsTotal, 200);
    assert.equal(page.proposalsNext, 2);
    const second = await callTool(app, owner, 'agents', { open: true, proposalLimit: 2, proposalCursor: page.proposalsNext });
    assert.equal(second.proposals[0].id, 'p-202');
    assert.equal(readJson(file('proposals.json')).length, 1000);
    assert.equal(Object.keys(readJson(file('agents.json'))).length, 500);
  } finally { await app.close(); }
});

test('quarantine, registered and coverage responses page filtered rows', async () => {
  const entries = rows(120, id => ({ id, state: id % 2 ? 'expired' : 'kept', scanner: 'test' }));
  const app = {
    quarantine: { list: () => entries, summary: () => ({ count: entries.length }) },
    registrations: { list: () => entries },
    coverage: () => entries,
    coverageSummary: () => ({ byScanner: { test: { expired: 60, kept: 60 } }, byState: { expired: 60, kept: 60 }, total: 120 }),
    intel: { status: () => ({}) },
  };
  for (const name of ['quarantine', 'quarantine_list', 'registered', 'coverage']) {
    const key = name === 'coverage' ? 'coverage' : 'items';
    const filters = ['coverage', 'registered'].includes(name) ? { state: 'expired' } : {};
    const page = await callTool(app, owner, name, filters);
    assert.equal(page[key].length, 50);
    assert.equal(page.total, Object.keys(filters).length ? 60 : 120);
    const next = await callTool(app, owner, name, { ...filters, cursor: page.next, limit: 100 });
    assert.equal(next[key].length, page.total - 50);
    assert.equal(next.next, null);
    await assert.rejects(callTool(app, owner, name, { limit: 101 }), { code: 'invalid_argument' });
  }
});

test('machine lists and network summaries have independent outer and nested caps', async () => {
  const summary = { disks: rows(26, () => ({ label: 'Disk', extra: [1] })),
    alerts: rows(23, i => ({ key: 'alert-' + i, level: 'warn' })), tasks: rows(55, i => ({ id: 'task-' + i, state: 'sent' })),
    extra: [1] };
  const hub = { available: true, machines: async () => ({ machines: rows(72, i => ({ id: 'host-' + i, summary, extra: [1] })) }) };
  const machines = createMachines({ hub, status: () => ({ counts: {}, machine: {} }), store: { list: () => [] },
    community: { matchingAlerts: () => [] } });
  const first = await callTool({ machines: machines.list }, owner, 'machines');
  assert.equal(first.machines.length, 20);
  assert.equal(first.total, 72);
  for (const [key, count, total] of [['disks', 20, 26], ['alerts', 20, 23], ['tasks', 50, 55]]) {
    assert.equal(first.machines[0].summary[key].length, count);
    assert.equal(first.machines[0].summary[key + 'Total'], total);
  }
  assert.equal(first.machines[0].extra, undefined);
  assert.equal(first.machines[0].summary.disks[0].extra, undefined);
  const second = await machines.list({ cursor: first.next, limit: 50 });
  assert.equal(second.machines.length, 50);
  assert.equal(second.machines[0].id, 'host-20');
});

test('vitals pages retain and return different volume counts', () => {
  const volumes = rows(520, i => ({ label: 'Volume ' + i }));
  const retained = boundVitals({ volumes }, { limit: 500 });
  assert.equal(retained.volumes.length, 500);
  const page = boundVitals(retained, { cursor: 450 });
  assert.equal(page.volumes.length, 50);
  assert.equal(page.volumesTotal, 520);
  assert.equal(page.volumesNext, null);
  assert.equal(page.volumesTruncated, true);
});

test('community collections page independently and reject undeclared nested fields', async t => {
  const file = fixture(t);
  const author = 'b'.repeat(64);
  const tips = rows(61, i => ({ key: 'tip-' + i, kind: 'malicious-package', gap: 'Gap ' + i, checkable: false, author, at: i, replies: {} }));
  writeJson(file('community.json'), { tips });
  const community = createCommunity({ file: file('community.json'), enabled: true, settings: {}, inventory: {},
    knownAgents: new Set(), intel: {}, store: { list: () => [] }, identity: {} });
  const app = { community, coverage: () => [], agentSchedule: async () => null };
  for (const name of ['community', 'community_brief']) {
    const first = await callTool(app, owner, name, { tipsCursor: 50 });
    assert.equal(first.tips.length, 11);
    assert.equal(first.tipsTotal, 61);
    assert.equal(first.tipsNext, null);
    assert.equal(first.openTips.length, 50);
    assert.equal(first.gaps.length, 50);
    assert.equal(first.gapsNext, 50);
  }
  await assert.rejects(callTool(app, owner, 'tip_record', { key: 'tip', post: { key: author, id: 'post', extra: [1] } }),
    { code: 'invalid_argument' });
});

test('scan coverage retains 250 evidence rows, answers with 50, and keeps counts for CLI continuation', async () => {
  const { scanCoverage } = await import('../src/app.js');
  const { scanOutput } = await import('../src/cli.js');
  const rows_ = rows(310, i => ({ scanner: 'fixture', state: i < 100 ? 'ok' : 'unsupported', source: 'source-' + i }));
  const run = scanCoverage(rows_);
  const app = {
    runs: { fixture: run }, scan: async () => run, store: new FindingStore({ items: rows(120, i => finding(i)) }),
    coverage: () => run.coverage, coverageSummary: () => ({ byScanner: { fixture: run.coverageCounts }, byState: run.coverageCounts, total: 310 }),
  };
  assert.equal(app.runs.fixture.coverage.length, 250);
  const scanned = await callTool(app, owner, 'scan_now', { check: 'fixture' });
  assert.equal(scanned.coverage.length, 50);
  assert.equal(scanned.coverageTotal, 310);
  assert.equal(scanned.coverageCounts.unsupported, 210);
  assert.equal(scanned.coverageTruncated, true);
  const first = scanOutput(app, { limit: 50 }, { limit: 50 });
  const second = scanOutput(app, { limit: 50, cursor: first.findingsNext }, { limit: 50, cursor: first.coverageNext });
  assert.equal(first.findings.length, 50);
  assert.equal(first.findingsTotal, 120);
  assert.equal(second.coverage[0].source, 'source-50');
  assert.equal(second.coverageTotal, 310);
  assert.equal(second.coverageTruncated, true);
  assert.equal(second.runs.fixture.coverage.length, 50);
});

test('task verification coalesces by ID and refuses a twenty-first in-flight check', async t => {
  const file = fixture(t);
  const source = finding(1);
  let unblock, calls = 0;
  const gate = new Promise(resolve => { unblock = resolve; });
  const tasks = createTasks({ file, store: { get: () => source }, hub: {}, platform: { os: 'linux' }, changed() {}, log() {},
    scan: async () => { calls++; await gate; return { ok: true }; } });
  const records = await Promise.all(rows(21, () => tasks.create([source.id])));
  const pending = records.slice(0, 20).map(task => tasks.update(task.id, 'done'));
  assert.equal(tasks.update(records[0].id, 'done'), pending[0]);
  assert.throws(() => tasks.update(records[20].id, 'done'), { code: 'rate_limited' });
  assert.equal(calls, 20);
  unblock();
  await Promise.all(pending);
  assert.equal((await tasks.update(records[20].id, 'done')).state, 'done');
});

test('all_findings: kinds filter pages one kind group and kindCounts/kindBytes cover the whole group', async () => {
  const { findingsPage } = await import('../src/tools.js');
  const rows = [];
  for (let i = 0; i < 130; i++) rows.push({ id: 'b' + i, kind: 'build-output', group: 'space', level: 'info', since: i, bytes: 10 });
  for (let i = 0; i < 7; i++) rows.push({ id: 'l' + i, kind: 'log', group: 'space', level: 'info', since: i, bytes: 1 });
  const store = { list: () => rows };
  const all = findingsPage(store, { group: 'space', limit: 100 });
  assert.equal(all.findings.length, 100);
  assert.deepEqual(all.kindCounts, { 'build-output': 130, log: 7 });
  assert.deepEqual(all.kindBytes, { 'build-output': 1300, log: 7 });
  const logs = findingsPage(store, { group: 'space', kinds: ['log'], limit: 25 });
  assert.equal(logs.total, 7);
  assert.ok(logs.findings.every(f => f.kind === 'log'));
  const builds = findingsPage(store, { group: 'space', kinds: ['build-output'], limit: 25, cursor: 125 });
  assert.equal(builds.findings.length, 5);
  assert.equal(builds.total, 130);
});
