import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setImmediate } from 'node:timers/promises';
import { createAlerts } from '../src/alerts.js';
import { startApp } from '../src/app.js';

const gb = 2 ** 30;
const clear = { findings: [], inventory: { volumes: [], memory: { pressure: 'normal' } },
  coverage: [{ area: 'disk', state: 'ok' }, { area: 'memory', state: 'ok' }] };

test('alerts raise on threshold and escalation, clear on healthy readings, and omit private text', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'kempt-alerts-'));
  const calls = [];
  const hub = {
    available: true,
    async alert(alert) { calls.push(alert); return { ok: true }; },
    async clearAlert(key) { calls.push({ clear: key }); return { ok: true }; },
  };
  const options = { file: join(dir, 'alerts.json'), hub, privateNames: ['mira', 'fixture-host'],
    changed: area => assert.equal(area, 'alerts'), log: message => assert.fail(message) };
  let alerts = createAlerts(options);
  t.after(async () => { await alerts.close(); await rm(dir, { recursive: true, force: true }); });
  const volume = { mount: '/home/mira/data', label: 'mira disk', free: 30 * gb, total: 250 * gb, ttfHours: 60 };
  const vitals = (disk, findings = []) => ({ ...clear, findings, inventory: { ...clear.inventory, volumes: [disk] } });
  alerts.update('vitals', vitals(volume));
  await setImmediate();
  assert.equal(calls[0].level, 'warn');
  assert.match(calls[0].key, /^disk:/u);
  const key = calls[0].key;
  alerts.update('vitals', vitals(volume));
  await setImmediate();
  assert.equal(calls.length, 1);
  alerts.update('vitals', vitals({ ...volume, ttfHours: 21 }, [{ kind: 'disk', id: 'vitals:disk:fixture', level: 'alarm' }]));
  await setImmediate();
  assert.equal(calls.length, 2);
  assert.equal(calls[1].level, 'alarm');
  assert.equal(calls[1].key, key);
  alerts.update('vitals', { findings: [], inventory: { volumes: [], memory: null }, coverage: [{ area: 'disk', state: 'no-access' }] });
  await setImmediate();
  assert.equal(calls.length, 2);
  await alerts.close();
  alerts = createAlerts(options);
  alerts.update('vitals', clear);
  await setImmediate();
  assert.deepEqual(calls[2], { clear: key });

  const finding = { kind: 'secret', id: 'secrets:secret:fixture', level: 'alarm', title: 'Mira file', detail: '/home/mira/token' };
  alerts.update('secrets', { findings: [finding] });
  await setImmediate();
  assert.equal(calls[3].path, '#/safety/' + encodeURIComponent(finding.id));
  assert.doesNotMatch(JSON.stringify(calls), /mira|fixture-host|home|token/u);
  alerts.update('secrets', { findings: [] });
  await setImmediate();
  assert.deepEqual(calls[4], { clear: finding.id });
  alerts.update('vitals', vitals({ ...volume, ttfHours: null }, [{ kind: 'memory', id: 'vitals:memory:fixture', level: 'alarm' }]));
  await setImmediate();
  assert.equal(calls[5].key, 'memory');
  alerts.update('vitals', clear);
  await setImmediate();
  assert.deepEqual(calls[6], { clear: 'memory' });
});

test('standalone app keeps local alerts without making a network request', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'kempt-local-alerts-'));
  const app = await startApp({ dataDir: dir, scanners: [], noSchedule: true, hubConfig: null,
    fetchImpl: async () => assert.fail('standalone app made a request') });
  t.after(async () => { await app.close(); await rm(dir, { recursive: true, force: true }); });
  app.alerts.update('vitals', { ...clear, findings: [{ kind: 'memory', level: 'alarm' }] });
  assert.equal(app.status().alerts[0].key, 'memory');
});

test('disk alerts use stable volume keys and clear when an external drive disconnects', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'kempt-drive-alert-'));
  const calls = [];
  const hub = { available: true, alert: async a => { calls.push(a); return { ok: true }; },
    clearAlert: async key => { calls.push({ clear: key }); return { ok: true }; } };
  const alerts = createAlerts({ hub, file: join(dir, 'alerts.json'), changed: () => {}, log: message => assert.fail(message) });
  t.after(async () => { await alerts.close(); await rm(dir, { recursive: true, force: true }); });
  const volume = { key: '0123456789ab', label: 'Same label', mount: 'D:\\', total: 256 * gb, free: gb, connected: true };
  const update = volumes => alerts.update('vitals', { ...clear, inventory: { ...clear.inventory, volumes } });
  update([volume, { ...volume, mount: 'E:\\', key: '0123456789ac' }]);
  await setImmediate();
  update([{ ...volume, mount: 'F:\\' }, { ...volume, key: '0123456789ac', mount: null, connected: false }]);
  await setImmediate();
  assert.deepEqual(calls.map(call => call.key ?? call.clear), ['disk:0123456789ab', 'disk:0123456789ac', 'disk:0123456789ac']);
  assert.deepEqual(alerts.list().map(row => row.key), ['disk:0123456789ab']);
});
