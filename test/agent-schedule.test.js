import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startApp } from '../src/app.js';
import { callTool } from '../src/tools.js';

const owner = { kind: 'owner' };

async function appWith(t, answer) {
  const root = await mkdtemp(join(tmpdir(), 'kempt-sched-'));
  const app = await startApp({ dataDir: join(root, 'data'), scanners: [], noSchedule: true,
    hubConfig: { base: 'http://127.0.0.1:8000/app-api/v1', token: 'fixture-invented-value' },
    fetchImpl: async url => answer(String(url)) });
  t.after(async () => { await app.close(); await rm(root, { recursive: true, force: true }); });
  return app;
}

test('Community page shows the agent schedule AgentHub reports for Kempt', async t => {
  const app = await appWith(t, url => url.endsWith('/agent-loop')
    ? Response.json({ available: true, running: false, schedule: { enabled: true, agent: 'codex', everyHours: 8, nextRun: '2026-12-10T20:00:00.000Z', lastRun: null, byFeature: 'community' } })
    : Response.json({ ok: true }));
  const view = await callTool(app, owner, 'community', {});
  assert.deepEqual(view.agentRun, { enabled: true, agent: 'codex', everyHours: 8, nextRun: '2026-12-10T20:00:00.000Z', running: false });
});

test('no schedule set = not running; an older AgentHub without the route = unknown', async t => {
  const none = await appWith(t, () => Response.json({ available: true, running: false, schedule: null }));
  assert.deepEqual((await callTool(none, owner, 'community', {})).agentRun, { enabled: false });
  const old = await appWith(t, () => Response.json({ error: 'Unknown app API route.' }, { status: 404 }));
  assert.equal((await callTool(old, owner, 'community', {})).agentRun, null);
});
