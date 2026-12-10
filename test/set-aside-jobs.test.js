import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startApp } from '../src/app.js';
import { callTool } from '../src/tools.js';

test('bulk set-aside returns before moving and holds findings until progress finishes', async t => {
  const dataDir = await mkdtemp(join(tmpdir(), 'kempt-job-'));
  const app = await startApp({ dataDir, scanners: [], noSchedule: true });
  t.after(async () => { await app.close(); await rm(dataDir, { recursive: true, force: true }); });
  const a = { id: 'one', scanner: 'garbage', title: 'First cache', paths: ['/first'], actions: [{ id: 'quarantine' }] };
  const b = { ...a, id: 'two', title: 'Second cache', paths: ['/second'] };
  app.store.replace('garbage', [a, b]);
  const changes = [], progress = [];
  app.on('change', area => changes.push(area));
  app.on('job', job => progress.push(job));
  let finishSecond;
  app.quarantine.put = ({ finding }) => finding.id === 'one' ? { bytes: 42 }
    : new Promise((resolve, reject) => {
        finishSecond = () => reject(Object.assign(new Error('Second cache is in use.'), { code: 'conflict' }));
      });
  const owner = { kind: 'owner' };
  const { jobId, total } = await callTool(app, owner, 'set_aside_many', { ids: ['one', 'two', 'one'] });
  assert.equal(total, 2);
  assert.equal(progress.length, 0);
  assert.equal(app.job(jobId).done, 0);
  const agent = { kind: 'agent', id: 'fixture' };
  assert.deepEqual(await callTool(app, agent, 'job', { id: jobId }), app.job(jobId));
  await assert.rejects(callTool(app, agent, 'set_aside_many', { ids: ['one'] }), { code: 'forbidden' });
  await assert.rejects(callTool(app, owner, 'set_aside', { id: 'one' }), { code: 'conflict' });
  const update = await new Promise(resolve => {
    const onJob = job => { if (job.done === 1) { app.off('job', onJob); resolve(job); } };
    app.on('job', onJob);
  });
  assert.equal(update.done, 1);
  assert.equal(update.current.title, 'Second cache');
  assert.equal(app.store.get('one').title, 'First cache');
  assert.deepEqual(changes, []);
  const finished = new Promise(resolve => app.on('job', job => { if (job.finished) resolve(job); }));
  finishSecond();
  assert.deepEqual((await finished).failed, [
    { findingId: 'two', title: 'Second cache', path: '/second', reason: 'Second cache is in use.' },
  ]);
  assert.equal(app.job(jobId).bytes, 42);
  assert.equal(app.store.get('one'), null);
  assert.equal(app.store.get('two').title, 'Second cache');
  assert.deepEqual(changes, ['findings', 'quarantine']);
});

test('HTTP progress is sent only to owner streams', async t => {
  const { serve } = await import('../src/server.js');
  const { client } = await import('../src/client.js');
  const { readPrivate } = await import('../src/files.js');
  const dataDir = await mkdtemp(join(tmpdir(), 'kempt-job-sse-'));
  const app = await startApp({ dataDir, scanners: [], noSchedule: true, hubConfig: null });
  const server = await serve(app, { port: 0, dataDir });
  t.after(async () => { await server.close(); await app.close(); await rm(dataDir, { recursive: true, force: true }); });
  const finding = { id: 'garbage:cache:sse', scanner: 'garbage', title: 'SSE fixture cache',
    paths: ['/local/sse-fixture'], actions: [{ id: 'quarantine' }] };
  app.store.replace('garbage', [finding]);
  app.quarantine.put = async () => ({ bytes: 42 });
  const request = async tokenName => {
    const response = await fetch('http://127.0.0.1:' + server.port + '/api/v1/events', {
      signal: AbortSignal.timeout(3000), headers: { authorization: 'Bearer ' + readPrivate(join(dataDir, tokenName)) },
    });
    assert.equal(response.status, 200);
    return response.body.getReader();
  };
  const [owner, agent] = await Promise.all([request('owner-token'), request('control-token')]);
  const { jobId } = await client(dataDir, { kind: 'owner' })('POST', 'tools/set_aside_many', { ids: [finding.id] });
  const eventsUntilChange = async reader => {
    const decoder = new TextDecoder();
    let buffer = '';
    while (!buffer.includes('event: change')) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
    }
    return buffer;
  };
  const [ownerEvents, agentEvents] = await Promise.all([eventsUntilChange(owner), eventsUntilChange(agent)]);
  assert.match(ownerEvents, /event: job/u);
  assert.match(ownerEvents, /"path":"\/local\/sse-fixture"/u);
  assert.match(ownerEvents, new RegExp(jobId, 'u'));
  assert.doesNotMatch(agentEvents, /event: job|sse-fixture/u);
  assert.match(agentEvents, /event: change/u);
});
