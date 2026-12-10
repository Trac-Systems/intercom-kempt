import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startApp } from '../src/app.js';
import { platformInfo } from '../src/platform.js';
import { callTool } from '../src/tools.js';

const agent = { kind: 'agent', id: 'fixture-agent' };
const owner = { kind: 'owner' };

test('standalone task persists, remains owner-created, and verifies each finding with a fresh scan', async t => {
  const root = await mkdtemp(join(tmpdir(), 'kempt-tasks-'));
  const home = join(root, 'home');
  await mkdir(home);
  const npm = join(home, '.npmrc');
  await writeFile(npm, '_authToken=fixture-credential-value');
  await writeFile(join(home, '.pypirc'), 'password=other-fixture-value');
  const options = { dataDir: join(root, 'data'), scanners: ['secrets'], noSchedule: true, hubConfig: null,
    platform: platformInfo({}, 'darwin', home) };
  let app = await startApp(options);
  t.after(async () => { await app.close(); await rm(root, { recursive: true, force: true }); });
  await app.scan('secrets');
  const findings = app.store.list();
  assert.equal(findings.length, 2);
  const ids = findings.map(f => f.id);
  await assert.rejects(callTool(app, agent, 'task_create', { findingIds: ids }), { code: 'forbidden' });
  await assert.rejects(callTool(app, owner, 'task_create', { findingIds: [] }), { code: 'invalid_argument' });
  await assert.rejects(callTool(app, owner, 'task_create', { findingIds: Array(201).fill(ids[0]) }), { code: 'invalid_argument' });
  const task = await callTool(app, owner, 'task_create', { findingIds: ids, note: 'Review both files' });
  assert.equal(task.sentVia, 'copy');
  assert.match(task.copyText, /kempt_task/u);
  await assert.rejects(callTool(app, agent, 'task_cancel', { id: task.id }), { code: 'forbidden' });
  await app.close();
  app = await startApp(options);
  const queued = await callTool(app, agent, 'tasks', {});
  assert.equal(queued.tasks[0].id, task.id);
  const detail = await callTool(app, agent, 'task', { id: task.id });
  assert.match(detail.findings[0].howTo, /owner/u);
  assert.doesNotMatch(JSON.stringify(detail), /fixture-credential-value|other-fixture-value/u);
  await rm(npm);
  const result = await callTool(app, agent, 'task_update', { id: task.id, state: 'done' });
  assert.equal(result.outcome, 'partly');
  const npmId = findings.find(f => f.paths[0] === npm).id;
  assert.equal(result.perFinding[npmId], 'fixed');
  assert.equal((await callTool(app, agent, 'tasks', {})).tasks.length, 0);
  assert.equal((await callTool(app, agent, 'task', { id: task.id })).findings.find(f => f.id === npmId).present, false);
});

test('AgentHub delivery carries a task ID only, and cancelled tasks stay closed', async t => {
  const root = await mkdtemp(join(tmpdir(), 'kempt-hub-task-'));
  const calls = [];
  const app = await startApp({ dataDir: join(root, 'data'), scanners: [], noSchedule: true,
    hubConfig: { base: 'http://127.0.0.1:8000/app-api/v1', token: 'fixture-invented-value' },
    fetchImpl: async (url, opts) => {
      calls.push({ url, body: JSON.parse(opts.body), signal: opts.signal, redirect: opts.redirect });
      return Response.json({ ok: true, id: 'hub-task-1' });
    } });
  t.after(async () => { await app.close(); await rm(root, { recursive: true, force: true }); });
  const fid = 'startup:startup:fixture';
  app.store.replace('startup', [{ id: fid, scanner: 'startup', kind: 'startup', expert: {}, paths: ['/local/private/path'],
    title: 'Private startup issue', detail: '', actions: [] }]);

  const record = await callTool(app, owner, 'task_create', { findingIds: [fid], note: 'A local note' });
  assert.equal(record.state, 'sent');
  assert.equal(record.hubId, 'hub-task-1');
  assert.equal(calls[0].url, 'http://127.0.0.1:8000/app-api/v1/tasks');
  assert.deepEqual(calls[0].body.args, { id: record.id });
  assert.equal(calls[0].body.tool, 'task');
  assert.doesNotMatch(JSON.stringify(calls[0].body), /private|local note/u);
  assert.ok(calls[0].signal instanceof AbortSignal);
  assert.equal(calls[0].redirect, 'error');
  // Until an agent picks it up, the person can paste the request instead (the Tasks page lists it with the text).
  const listed = (await callTool(app, owner, 'tasks', { all: true })).tasks.find(x => x.id === record.id);
  assert.equal(listed.copyText, 'Kempt asks your agent: ' + record.title + '. Start with kempt_task ' + JSON.stringify({ id: record.id }) + '.');
  assert.doesNotMatch(listed.copyText, /private|local note/u);
  await callTool(app, owner, 'task_cancel', { id: record.id });
  await new Promise(resolve => setImmediate(resolve));
  const withdrawn = calls.find(call => call.url.endsWith('/tasks/withdraw'));
  assert.deepEqual(withdrawn?.body, { id: 'hub-task-1' }, 'cancelling takes the request back out of the AgentHub inbox');
  assert.equal((await callTool(app, owner, 'tasks', { all: true })).tasks.find(x => x.id === record.id).copyText, undefined);
  await assert.rejects(callTool(app, agent, 'task_update', { id: record.id, state: 'working' }), { code: 'conflict' });
});
