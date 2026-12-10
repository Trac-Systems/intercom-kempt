import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startApp } from '../src/app.js';
import { createHub, hubFromEnv } from '../src/hub-api.js';
import { createMachines, machineSummary } from '../src/machines.js';
import { callTool } from '../src/tools.js';

const env = { AGENTHUB_APP_API: 'http://127.0.0.1:7499/app-api/v1', AGENTHUB_APP_TOKEN: 'fixture-app-token-generated-for-test' };
const GiB = 2 ** 30;
const minute = 60_000;
const at = 1765000000000;
const status = () => ({
  machine: { name: 'private-host', os: 'darwin', home: '/Users/private-owner' },
  counts: { alarm: 1, warn: 2, info: 3 },
  vitals: { volumes: [
    { key: '0123456789ab', label: 'Private mount label', mount: '/Users/private-owner/private-project',
      system: true, total: 512 * GiB, free: 22 * GiB, ttfHours: 60 },
    { key: '0123456789ac', label: 'Footage', total: 512 * GiB, free: 200 * GiB, ttfHours: null },
    { key: '0123456789ad', label: 'Private backup', external: true, connected: false, total: 512 * GiB, free: 0, ttfHours: 0 },
  ], memory: { pressure: 'elevated', available: 20 } },
});
const findings = [
  { id: 'secrets:secret:01abcdef0123', kind: 'secret', level: 'alarm', title: 'Key in private-project', paths: ['/home/private-owner/.env'] },
  { id: '/home/private-owner/.env', kind: 'memory', level: 'alarm', title: 'Private data in title' },
];
const communityAlerts = [{ key: 'tip:npm/example@1.2.3', title: 'Private note', level: 'alarm' }];

test('machine summary contains bounded health totals and no identifying details', () => {
  const snapshot = machineSummary({ status: status(), findings, scannedAt: at, communityAlerts,
    tasks: [{ id: 'task-1', title: 'private-project', note: 'Private note', state: 'done', outcome: 'fixed', findingIds: ['private-info'] }] });
  assert.deepEqual(snapshot, {
    verdict: 'alarm', counts: { alarm: 1, warn: 2, info: 3 }, scannedAt: at,
    disks: [{ label: 'Main drive', freeBytes: 22 * GiB, totalBytes: 512 * GiB, daysToFull: 2.5, external: false, connected: true },
      { label: 'Drive 0123456789ac', freeBytes: 200 * GiB, totalBytes: 512 * GiB, external: false, connected: true },
      { label: 'Drive 0123456789ad', freeBytes: 0, totalBytes: 512 * GiB, external: true, connected: false }],
    memory: { pressure: 'high' }, disksTotal: 3, alertsTotal: 4, tasksTotal: 1,
    alerts: [{ key: 'secrets:secret:01abcdef0123', level: 'alarm', title: 'A credential may be exposed' },
      { key: 'memory', level: 'alarm', title: 'Memory has been under heavy pressure' },
      { key: 'disk:0123456789ab', level: 'warn', title: 'Low disk space on Main drive' },
      { key: 'tip:npm/example@1.2.3', level: 'warn', title: 'A community report matches this computer' }],
    tasks: [{ id: 'task-1', state: 'done', outcome: 'fixed' }],
  });
  const many = machineSummary({
    status: { ...status(), vitals: { volumes: Array(90).fill(status().vitals.volumes[0]) } },
    findings: Array.from({ length: 60 }, (_, i) => ({ id: 'test:' + i, kind: 'advisory', level: 'alarm' })),
    scannedAt: at, tasks: Array.from({ length: 70 }, (_, i) => ({ id: 'x'.repeat(78) + i, state: 'done', outcome: 'still-there' })),
  });
  assert.ok(Buffer.byteLength(JSON.stringify(many)) <= 8192);
  assert.equal(many.alerts.length, 20);
  assert.ok(many.tasks.length <= 50);
});

test('machines throttles summary attempts, retains fresh local state and handles unavailable peers', async () => {
  let time = at;
  let fail = true;
  const calls = [];
  const hub = createHub(hubFromEnv(env), { fetchImpl: async (url, opts) => {
    calls.push({ path: new URL(url).pathname, opts });
    if (url.endsWith('machine-summary')) return new Response('{}', { status: fail ? 429 : 200 });
    if (url.endsWith('machines')) return Response.json({ machines: [
      { id: 'fresh', lastSeen: new Date(time - minute).toISOString() },
      { id: 'stale', lastSeen: time - 25 * 60 * minute },
    ] }, { status: fail ? 503 : 200 });
    return Response.json({ ok: true });
  } });
  const options = { status, store: { list: () => findings }, community: { matchingAlerts: () => communityAlerts },
    now: () => time, elapsed: () => time - at };
  const machines = createMachines({ ...options, hub });
  await machines.afterScan(time);
  time += 4 * minute;
  await machines.afterScan(time);
  await hub.alert({ key: 'memory', title: 'Memory under pressure', level: 'alarm' });
  assert.equal(calls.filter(c => c.path.endsWith('machine-summary')).length, 1);
  const missing = await machines.list();
  assert.equal(missing.local.lastSeen, time);
  assert.match(missing.remoteError, /could not be loaded/u);
  fail = false;
  time += minute;
  await machines.afterScan(time);
  const sends = calls.filter(c => c.path.endsWith('machine-summary'));
  assert.equal(sends.length, 2);
  assert.equal(JSON.parse(sends[1].opts.body).scannedAt, time);
  assert.equal(sends[1].opts.redirect, 'error');
  assert.ok(sends[1].opts.signal instanceof AbortSignal);
  assert.deepEqual((await machines.list()).machines.map(m => m.stale), [false, true]);
  const standalone = createMachines({ ...options, hub: createHub(null) });
  await standalone.afterScan(time);
  assert.deepEqual(await standalone.list(), {
    local: { id: 'local', name: 'private-host', os: 'darwin', lastSeen: time,
      summary: machineSummary({ status: status(), findings, scannedAt: time, communityAlerts }) },
    machines: [], total: 0, next: null, hubAvailable: false,
  });
});

test('app sends a private summary after a successful scan and exposes the machines tool', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kempt-machine-'));
  const calls = [];
  const fetchImpl = async (url, opts) => {
    calls.push({ url, opts });
    return Response.json(url.endsWith('/machines') ? { machines: [] } : { ok: true });
  };
  const app = await startApp({ dataDir, noSchedule: true, scanners: ['vitals'], fetchImpl, env });
  try {
    assert.equal((await app.scan('vitals')).ok, true);
    assert.equal((await app.scan('vitals')).ok, true);
    const result = await callTool(app, { kind: 'agent' }, 'machines', {});
    assert.equal(result.hubAvailable, true);
    assert.equal(result.local.id, 'local');
    assert.deepEqual(result.machines, []);
    assert.equal(calls.length, 2);
    assert.equal(calls[0].url, env.AGENTHUB_APP_API + '/machine-summary');
    assert.equal(calls[0].opts.method, 'POST');
    const body = JSON.parse(calls[0].opts.body);
    assert.deepEqual(Object.keys(body), ['verdict', 'counts', 'disks', 'disksTotal', 'memory', 'alerts', 'alertsTotal', 'tasksTotal', 'scannedAt']);
    assert.ok(body.scannedAt <= result.local.summary.scannedAt);
    assert.equal(calls[1].url, env.AGENTHUB_APP_API + '/machines');
  } finally { await app.close(); rmSync(dataDir, { recursive: true, force: true }); }
});
