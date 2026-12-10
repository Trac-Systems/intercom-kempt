// Dashboard lists stay bounded: paging helpers, saved jobs, and the preview answering with production limits.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as paging from '../page/lib/paging.js';

const PAGE = fileURLToPath(new URL('../page/', import.meta.url));
Object.defineProperty(globalThis, 'location', { configurable: true, value: { hash: '', search: '?mock=many' } });
const mock = await import('../page/mock.js');
const refuse = (p, code = 'invalid_argument') => assert.rejects(p, e => e.code === code);

test('pages: server pages pass through, older full answers are cut to the window', () => {
  const rows = Array.from({ length: 300 }, (_, i) => i);
  assert.deepEqual(paging.pageOf({ items: rows.slice(25, 50), total: 300, next: 50 }, 'items', { cursor: 25, limit: 25 }),
    { rows: rows.slice(25, 50), total: 300, next: 50, cursor: 25 });
  const old = paging.pageOf({ items: rows }, 'items', { cursor: 275, limit: 25 });
  assert.equal(old.rows.length, 25); assert.equal(old.total, 300); assert.equal(old.next, null);
  assert.equal(paging.pageOf({ items: rows.slice(0, 500) }, 'items', { limit: 25 }).rows.length, 25);
  assert.equal(paging.rangeText(25, 25, 600), '26–50 of 600');
  assert.equal(paging.rangeText(0, 10, 10), null);
  const w = paging.windowOf(rows, 1000, 20);
  assert.equal(w.cursor, 280); assert.equal(w.rows.length, 20); assert.equal(w.next, null);
  assert.equal(paging.windowOf([], 50).rows.length, 0);
});

test('browser sets have hard sizes', () => {
  const s = new Set();
  for (let i = 0; i < 600; i++) paging.addCapped(s, i, paging.BATCH.setAside);
  assert.equal(s.size, 500);
  const seen = new Set();
  for (let i = 0; i < 5000; i++) paging.touch(seen, i, 1000);
  assert.equal(seen.size, 1000); assert.ok(seen.has(4999) && !seen.has(0));
  assert.deepEqual([...paging.keepOnly(new Set([1, 2, 3]), new Set([2]))], [2]);
  assert.deepEqual(paging.BATCH, { task: 200, setAside: 500 });
});

test('saved jobs: three restored, nested lists cut to 500, unknown fields dropped; 20 kept in memory', () => {
  const big = Array.from({ length: 700 }, (_, i) => ({ findingId: 'f' + i, title: 'x'.repeat(320), extra: [1, 2, 3] }));
  const saved = JSON.stringify(Array.from({ length: 6 }, (_, i) => ({ jobId: 'j' + i, finished: true, ids: big.map(b => b.findingId), failed: big, waiting: big, junk: 1 })));
  const jobs = paging.restoreJobsFrom(saved);
  assert.equal(jobs.length, 3);
  for (const j of jobs) {
    assert.equal(j.ids.length, 500); assert.equal(j.failed.length, 500); assert.equal(j.waiting.length, 500);
    assert.equal(j.failed[0].title.length, 300); assert.equal(j.junk, undefined); assert.equal(j.failed[0].extra, undefined);
  }
  assert.deepEqual(paging.restoreJobsFrom('not json'), []);
  assert.deepEqual(paging.restoreJobsFrom('x'.repeat(7_000_000)), []);
  const many = Object.fromEntries(Array.from({ length: 80 }, (_, i) => ['j' + i, { jobId: 'j' + i, finished: i > 1, dismissed: i % 2 === 1 && i > 1, startedAt: i }]));
  const kept = paging.keepJobs(many);
  assert.ok(Object.keys(kept).length <= 20);
  assert.ok(kept.j0 && kept.j1, 'running jobs stay');
  assert.ok(Object.values(kept).every(j => !j.dismissed));
});

test('older all_findings answers are filtered, sorted, counted and cut like the server does', () => {
  const list = [{ id: 'a', level: 'info', group: 'space', since: 1 }, { id: 'b', level: 'alarm', group: 'safety', since: 2 },
    { id: 'c', level: 'warn', group: 'safety', since: 3, ignored: true }, { id: 'd', level: 'warn', group: 'safety', since: 4 }];
  const p = paging.findingsPageLocal(list, { group: 'safety', ignored: false, limit: 1 });
  assert.deepEqual(p.findings.map(f => f.id), ['b']); assert.equal(p.total, 2); assert.equal(p.next, 1);
  assert.deepEqual(p.counts, { alarm: 1, warn: 1, info: 0, ignored: 1 });
});

test('preview lists answer in pages with totals and refuse limits above the server maximum', async () => {
  const { tool, LIMITS } = mock;
  const checks = [['all_findings', {}, 'findings', 50], ['tasks', { all: true }, 'tasks', 25], ['quarantine_list', {}, 'items', 50],
    ['agents', {}, 'agents', 50], ['machines', {}, 'machines', 20], ['coverage', {}, 'coverage', 50], ['registered', {}, 'items', 50]];
  for (const [name, args, key, fallback] of checks) {
    const r = await tool(name, args);
    assert.ok(r[key].length <= fallback, name + ' default page');
    assert.ok(Number.isSafeInteger(r.total) && r.total > r[key].length, name + ' total beyond the page');
    assert.equal(r.next, r[key].length, name + ' next cursor');
    await refuse(tool(name, { ...args, limit: name === 'machines' ? 51 : 101 }));
    await refuse(tool(name, { ...args, unknownField: 1 }));
  }
  const all = await tool('all_findings', { limit: 100, cursor: 0 });
  assert.ok(all.total >= 600 && all.findings.length === 100);
  assert.deepEqual(Object.keys(all.counts).sort(), ['alarm', 'ignored', 'info', 'warn']);
  const st = await tool('status');
  assert.ok(st.agents.length <= 6 && st.agentsTotal >= 300);
  assert.ok(st.vitals.volumes.length <= 50 && st.vitals.volumesTotal >= 80);
  const m = await tool('machines', { limit: 50 });
  assert.ok(m.machines.every(x => x.summary.alerts.length <= 20 && x.summary.disks.length <= 20));
  const c = await tool('community', { limit: 25 });
  assert.ok(c.tips.length === 25 && c.tipsTotal >= 500 && c.gaps.length <= 25 && c.gapsTotal >= 60);
  const ag = await tool('agents', { limit: 1, open: true, proposalLimit: 25 });
  assert.ok(ag.proposals.length <= 25 && ag.proposals.every(p => p.state === 'open') && ag.proposalsTotal > 25);
  assert.equal((await tool('agents', { limit: 100, query: 'Agent 12' })).agents.every(x => /agent 12/i.test(x.name)), true);
  assert.ok(LIMITS.setAside === 500 && LIMITS.taskFindings === 200);
});

test('preview keeps production caps on what it stores', async () => {
  const { tool } = mock;
  await refuse(tool('set_aside_many', { ids: Array.from({ length: 501 }, (_, i) => 'x' + i) }));
  await refuse(tool('set_aside_many', { ids: [] }));
  await refuse(tool('task_create', { findingIds: Array.from({ length: 201 }, (_, i) => 'x' + i) }));
  await refuse(tool('settings_set', { patch: { neverTouch: Array.from({ length: 501 }, (_, i) => '/x/' + i) } }));
  await refuse(tool('settings_set', { patch: { roots: Array.from({ length: 51 }, (_, i) => '/x/' + i) } }));
  await refuse(tool('propose', { findingId: 'x', action: 'ignore', extra: [1, 2, 3] }));
  const done = await tool('community_done', { summary: 'ok', posted: 1, replied: 0, verdicts: 0 });
  assert.deepEqual(Object.keys(done).sort(), ['at', 'posted', 'replied', 'summary', 'verdicts']);
  let open = (await tool('tasks', { limit: 1 })).total;
  let refused = false;
  for (let i = 0; i < 80 && !refused; i++) {
    try { await tool('task_create', { findingIds: ['secrets:secret:many1'] }); open++; } catch (e) { refused = e.code === 'conflict'; }
  }
  assert.ok(refused && open <= 200, 'at most 200 open tasks');
  const ends = (await tool('tasks', { state: 'done', limit: 1 })).counts;
  assert.ok(ends.done + ends.failed + ends.cancelled <= 1000);
});

test('views draw windows, never the whole list', () => {
  const views = readdirSync(join(PAGE, 'views')).map(n => [n, readFileSync(join(PAGE, 'views', n), 'utf8')]);
  for (const [n, src] of views) {
    assert.doesNotMatch(src, /'Show all'|itemLimit|showAll/u, n + ' grows a list on click');
    assert.doesNotMatch(src, /data\.tasks\b|data\.registered\??\.items|data\.quarantine\??\.items/u, n + ' reads a whole list');
  }
  const all = views.map(([, s]) => s).join('\n');
  for (const n of ['safety.js', 'space.js', 'tasks.js', 'agents.js', 'computers.js', 'coverage.js', 'community.js', 'settings.js', 'resources.js', 'common.js'])
    assert.match(views.find(([x]) => x === n)[1], /pager\(/u, n + ' has a pager');
  assert.match(all, /BATCH\.task/u); assert.match(all, /BATCH\.setAside/u);
  const app = readFileSync(join(PAGE, 'app.js'), 'utf8');
  assert.match(app, /slice\(0, BATCH\.setAside\)/u, 'startSetAside sends at most 500');
  assert.match(app, /current\.gen !== gen/u, 'a stale route load never draws');
  const ui = readFileSync(join(PAGE, 'lib', 'ui.js'), 'utf8');
  assert.match(ui, /const TOASTS = 3;/u);
  const settings = readFileSync(join(PAGE, 'views', 'settings.js'), 'utf8');
  assert.match(settings, /if \(closed \|\| current !== me\) return;/u, 'a drawer closed while loading does not subscribe');
});
