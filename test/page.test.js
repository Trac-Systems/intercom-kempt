// Dashboard (page/): formatting, no HTML injection paths, CSP-safe markup, tool names match src/tools.js, served by
// src/server.js with the right types and CSP.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync, mkdtempSync, rmSync, existsSync } from 'node:fs';
import { join, extname } from 'node:path';
import { tmpdir } from 'node:os';
import { EventEmitter } from 'node:events';
import { fileURLToPath } from 'node:url';
import * as fmt from '../page/lib/fmt.js';
import * as words from '../page/lib/words.js';
import { TOOLS } from '../src/tools.js';
import { serve } from '../src/server.js';

const PAGE = fileURLToPath(new URL('../page/', import.meta.url));
function files(dir = PAGE) {
  return readdirSync(dir).flatMap(n => {
    const p = join(dir, n);
    if (n === 'shots' || n === 'node_modules') return [];
    return statSync(p).isDirectory() ? files(p) : [p];
  });
}
const sources = files().filter(p => ['.js', '.html', '.css'].includes(extname(p)));
const js = sources.filter(p => p.endsWith('.js'));

test('sizes: GB with one decimal, MB below 0.1 GB, TB from 1000 GB', () => {
  assert.equal(fmt.size(38.04e9), '38.0 GB');
  assert.equal(fmt.size(0.8e9), '0.8 GB');
  assert.equal(fmt.size(42e6), '42 MB');
  assert.equal(fmt.size(1.234e12), '1.2 TB');
  assert.equal(fmt.size(2400), '2 KB');
  assert.equal(fmt.size(0), '0 GB');
  assert.equal(fmt.size(undefined), '–');
  assert.equal(fmt.size(NaN), '–');
  assert.deepEqual(fmt.sizeParts(212.4e9), ['212.4', 'GB']);
});

test('times read like people talk', () => {
  const now = 1_800_000_000_000;
  assert.equal(fmt.ago(now - 10_000, now), 'just now');
  assert.equal(fmt.ago(now - 4 * 60_000, now), '4 min ago');
  assert.equal(fmt.ago(now - 3 * 3600_000, now), '3 h ago');
  assert.equal(fmt.ago(now - 26 * 3600_000, now), 'yesterday');
  assert.equal(fmt.ago(now - 9 * 86400_000, now), '9 days ago');
  assert.equal(fmt.ago(null, now), '');
  assert.equal(fmt.until(now + 0.5 * 86400_000, now), 'tomorrow');
  assert.equal(fmt.until(now + 12 * 86400_000, now), 'in 12 days');
  assert.equal(fmt.until(now - 1000, now), 'today');
  assert.equal(fmt.timeToFull(41 * 24), 'full in about 41 days');
  assert.equal(fmt.timeToFull(5), 'full in about 5 hours');
  assert.equal(fmt.timeToFull(null), null);
  assert.equal(fmt.timeToFull(24 * 365 * 5), 'not filling up');
});

test('machine words and paths for every OS', () => {
  assert.equal(fmt.machineNoun('darwin'), 'Mac');
  assert.equal(fmt.machineNoun('win32'), 'PC');
  assert.equal(fmt.machineNoun('linux'), 'computer');
  assert.equal(fmt.tidyPath('/Users/mira/code/x', '/Users/mira'), '~/code/x');
  assert.equal(fmt.tidyPath('/Users/miranda/code', '/Users/mira'), '/Users/miranda/code');
  assert.equal(fmt.tidyPath('C:\\Users\\mira\\code', 'C:\\Users\\mira'), '~\\code');
  assert.equal(fmt.tidyPath('/home/mira/.cache', undefined), '/home/mira/.cache');
  assert.equal(fmt.mainVolume([{ mount: '/Volumes/Big', total: 9e12 }, { mount: '/', total: 1e12 }]).mount, '/');
  assert.equal(fmt.mainVolume([{ mount: 'D:\\', total: 9e12 }, { mount: 'C:\\', total: 1e12 }]).mount, 'C:\\');
  assert.equal(fmt.mainVolume([{ mount: '/mnt/data', total: 9e12 }, { mount: '/boot', total: 1e9 }]).mount, '/mnt/data');
  assert.equal(fmt.mainVolume(undefined), null);
  assert.equal(fmt.mainVolume([null, 'x']), null);
});

test('memory pressure words, defensive about shape', () => {
  assert.deepEqual(fmt.pressure('normal'), ['Relaxed', 0]);
  assert.deepEqual(fmt.pressure('warn'), ['Busy', 1]);
  assert.deepEqual(fmt.pressure('critical'), ['Strained', 2]);
  assert.deepEqual(fmt.pressure(0.9), ['Strained', 2]);
  assert.deepEqual(fmt.pressure(undefined), [null, -1]);
  assert.deepEqual(fmt.pressure({}), [null, -1]);
});

test('no HTML parsing of data anywhere in the page', () => {
  for (const p of js) {
    const src = readFileSync(p, 'utf8');
    for (const bad of ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'new Function']) {
      assert.ok(!src.includes(bad), p + ' uses ' + bad);
    }
  }
});

test('markup is CSP-safe: no inline scripts or handlers, no outside URLs', () => {
  const html = readFileSync(join(PAGE, 'index.html'), 'utf8');
  for (const m of html.matchAll(/<script\b([^>]*)>/g)) assert.match(m[1], /\ssrc="/, 'inline <script> would be blocked by CSP');
  assert.doesNotMatch(html, /\son[a-z]+=/i);
  for (const p of sources) {
    const src = readFileSync(p, 'utf8');
    assert.doesNotMatch(src, /(?:url\(|src=|href=|import\(|from )\s*["']?https?:\/\//, p + ' loads something from outside');
  }
  assert.ok(existsSync(join(PAGE, 'fonts', 'exo.ttf')), 'Exo is served locally');
});

// Tools the 0.2 page calls that helpers A (jobs, fixes, tasks, agent rules) and B (machines, community) add on their
// branches (CONTRACTS 3, 4, 6, 7). Once both are merged every name here must be in src/tools.js: then empty this list.
const PENDING_BACKEND = new Set([]);

test('every tool the page calls exists in src/tools.js, and the mock knows every tool', () => {
  const names = new Set(TOOLS.map(t => t.name));
  const called = new Set();
  for (const p of js) for (const m of readFileSync(p, 'utf8').matchAll(/\btool\('([a-z_]+)'/g)) called.add(m[1]);
  assert.ok(called.size >= 15, 'found the tool calls');
  for (const n of called) assert.ok(names.has(n) || PENDING_BACKEND.has(n), 'page calls unknown tool ' + n);
  const mock = readFileSync(join(PAGE, 'mock.js'), 'utf8');
  const body = mock.slice(mock.indexOf('const TOOLS = {'));
  for (const n of [...names, ...PENDING_BACKEND]) assert.match(body, new RegExp('\\n  ' + n + '(?::|,| *\\()'), 'mock is missing tool ' + n);
  for (const n of PENDING_BACKEND) if (names.has(n)) console.log('page.test: ' + n + ' is in src/tools.js now; drop it from PENDING_BACKEND');
});

test('src/server.js serves the dashboard with types and the strict CSP', async () => {
  const data = mkdtempSync(join(tmpdir(), 'kempt-page-'));
  const market = Object.assign(new EventEmitter(), { status: () => ({ running: true }), log: () => {} });
  const http = await serve(market, { port: 0, dataDir: data, stop: () => {} });
  try {
    const base = 'http://127.0.0.1:' + http.port;
    const get = path => fetch(base + path, { signal: AbortSignal.timeout(5000) });
    const index = await get('/');
    assert.equal(index.status, 200);
    assert.match(index.headers.get('content-type'), /text\/html/);
    const csp = index.headers.get('content-security-policy');
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /font-src 'self'/);
    assert.match(await index.text(), /<script type="module" src="app.js">/);
    for (const [path, type] of [['/app.js', /javascript/], ['/app.css', /text\/css/], ['/views/home.js', /javascript/], ['/views/agents.js', /javascript/], ['/lib/fmt.js', /javascript/], ['/fonts/exo.ttf', /font\/ttf/], ['/logo.svg', /svg/]]) {
      const r = await get(path);
      assert.equal(r.status, 200, path);
      assert.match(r.headers.get('content-type'), type, path);
      await r.arrayBuffer();
    }
    const status = await get('/api/v1/status');
    assert.equal(status.status, 401, 'no session, no data');
    assert.equal((await status.json()).error.code, 'unauthorized');
  } finally {
    await http.close();
    rmSync(data, { recursive: true, force: true });
  }
});

// ---------- 0.2 words: every sentence names the thing (CONTRACTS 1) ----------
const T0 = new Date(2026, 11, 10, 6, 30).getTime();
const MINUTE = 60_000, DAY = 86400_000;

test('job progress and result read like the owner asked for', () => {
  const running = { jobId: 'j', total: 21, done: 2, bytes: 4.1e9, current: { title: 'Gradle caches' }, failed: [], finished: false };
  assert.equal(words.jobProgress(running), 'Setting aside 3 of 21 · 4.1 GB · now: Gradle caches');
  assert.equal(words.jobFraction(running), 2 / 21);
  assert.equal(words.jobProgress({ total: 3, done: 0, pending: true }), 'Setting aside 1 of 3 · starting');
  const end = { total: 21, done: 21, bytes: 17.9e9, finished: true, failed: [
    { title: 'npm cache', path: '/u/.npm/_cacache', reason: 'npm wrote to it 4 minutes ago (06:03).', state: 'waiting', retryAt: T0 + 45 * MINUTE }] };
  assert.deepEqual(words.jobResult(end, 14), { title: 'Set aside 17.9 GB in 20 items.', text: 'You can put any of it back for 14 days. 1 item Kempt will try again.' });
  const { waiting, failed } = words.jobLeftovers(end);
  assert.equal(waiting.length, 1);
  assert.equal(failed.length, 0);
  assert.equal(words.retryText(waiting[0], T0), 'Kempt will try again at 07:15');
  assert.equal(words.retryText({}, T0), 'Kempt will try again when it is quiet');
  assert.equal(words.jobMoved({ done: 3, failed: [{}], waiting: [{}] }), 1);
  assert.equal(words.jobResult({ done: 1, total: 1, failed: [{ reason: 'x' }], finished: true }).title, 'Nothing was set aside');
  assert.equal(words.jobFraction({}), 0);
  assert.equal(words.clock(T0 + DAY, T0), 'Dec 11, 06:30');
});

test('findings name the thing: Watchman case, primary action, facts', () => {
  const watchman = { title: 'Watchman is still running without the tool that started it', bytes: 0,
    actions: [{ id: 'stop', label: 'Stop Watchman' }], since: T0 - 23 * DAY,
    expert: { program: 'Watchman', pid: 27691, start: new Date(2026, 10, 17, 9).getTime(), rss: 620e6 } };
  assert.equal(words.thingName(watchman), 'Watchman');
  assert.equal(words.stopQuestion(watchman), 'Stop Watchman (started Nov 17, 620 MB)?');
  assert.deepEqual(words.primaryAction(watchman), { id: 'stop', label: 'Stop Watchman', safe: false });
  assert.deepEqual(words.findingFacts(watchman, T0), ['uses 620 MB', 'started Nov 17']);
  assert.equal(words.thingName({ title: 'x', actions: [{ id: 'stop', label: 'Stop Vite preview' }] }), 'Vite preview');
  assert.equal(words.primaryAction({ actions: [{ id: 'quarantine', label: 'Set aside', safe: true }, { id: 'fix', label: 'Fix permissions', safe: true }] }).id, 'fix');
  assert.equal(words.primaryAction({ actions: [] }), null);
  assert.equal(words.primaryAction({}), null);
  assert.deepEqual(words.findingFacts({ bytes: 6.4e9, since: T0 - 2 * 3600_000 }, T0), ['6.4 GB', 'found 2 h ago']);
  assert.deepEqual(words.findingFacts({ bytes: 6.4e9, since: T0 - 2 * 3600_000 }, T0, { bytes: false }), ['found 2 h ago']);
  assert.ok(words.looksTechnical('Run `chmod 600 ~/.ssh/id_ed25519`.'));
  assert.ok(words.looksTechnical('npm i color-stringify@4.2.0'));
  assert.ok(!words.looksTechnical('Turn the key off at OpenAI and make a new one.'));
  assert.ok(!words.looksTechnical(undefined));
});

test('tasks: states and per-finding outcomes checked by Kempt', () => {
  const t = { state: 'done', verifiedAt: new Date(2026, 11, 10, 7, 2).getTime(), outcome: 'partly', perFinding: { a: 'fixed', b: 'still-there' } };
  assert.deepEqual(words.outcomeLine(t, 'a', T0), ['ok', 'Fixed, checked by Kempt at 07:02']);
  assert.deepEqual(words.outcomeLine(t, 'b', T0), ['warn', 'Still there, checked by Kempt at 07:02']);
  assert.deepEqual(words.outcomeLine({ state: 'sent' }, 'a'), ['off', 'Waiting for your agent']);
  assert.deepEqual(words.outcomeLine({ state: 'working' }, 'a'), ['off', 'Your agent is working on it']);
  assert.equal(words.outcomeWord(t), 'Partly fixed, checked by Kempt');
  assert.equal(words.outcomeWord({ state: 'failed' }), 'Your agent could not do it');
  assert.ok(words.taskOpen({ state: 'queued' }) && !words.taskOpen({ state: 'done' }));
  assert.equal(words.taskLevel('done', 'fixed'), 'ok');
  assert.equal(words.taskLevel('done', 'still-there'), 'warn');
});

test('agents, computers, community words', () => {
  assert.equal(words.agentState({ lastSeen: T0 - 2 * MINUTE }, T0)[0], 'checks-in');
  assert.equal(words.agentState({ lastSeen: T0 - 9 * DAY, hub: 'connected' }, T0)[0], 'hub-only');
  assert.equal(words.agentState({ hub: 'not-connected' }, T0)[0], 'no-hub');
  assert.equal(words.agentState({ known: false, lastSeen: T0 }, T0)[0], 'unknown');
  assert.match(words.RULE_TEXT, /^<!-- kempt:begin -->[\s\S]*kempt_check_in[\s\S]*kempt_check_package[\s\S]*kempt_propose[\s\S]*kempt_tasks[\s\S]*<!-- kempt:end -->$/);
  assert.deepEqual(words.seenState(T0 - 4 * MINUTE, T0), ['Seen 4 min ago', 'ok']);
  assert.deepEqual(words.seenState(T0 - 3 * 3600_000, T0), ['Not seen for 3 h', 'warn']);
  assert.deepEqual(words.seenState(null, T0), ['Never seen', 'warn']);
  assert.deepEqual(words.repMeter(4.2), { bars: 4, word: 'Trusted', value: 4.2 });
  assert.deepEqual(words.repMeter(-1.5), { bars: 0, word: 'Doubtful', value: -1.5 });
  assert.equal(words.repMeter(undefined).word, 'New');
  assert.equal(words.verdictCounts([{ verdict: 'confirmed' }, { verdict: 'confirmed' }, { verdict: 'unsure' }, null]), '2 confirm · 1 unsure');
  assert.equal(words.verdictCounts(undefined), '');
});

test('dashboard mock and Agents page expose kept and expired registrations', async t => {
  Object.defineProperty(globalThis, 'location', { configurable: true, value: { hash: '', search: '?mock=1' } });
  t.after(() => { delete globalThis.location; });
  const { tool } = await import('../page/mock.js');
  const { items } = await tool('registered');
  assert.ok(items.some(item => item.state === 'kept' && item.keepWhile === 'session'));
  const expired = items.find(item => item.state === 'expired');
  assert.ok(expired.path);
  assert.equal((await tool('finding', { id: expired.findingId })).kind, 'agent-created');
  assert.equal((await tool('context', { workdir: '/Users/mira/code/shop-frontend' })).registered[0].id, expired.id);
  const view = readFileSync(join(PAGE, 'views', 'agents.js'), 'utf8');
  assert.match(view, /Created by agents/u);
});

test('drives: every drive named, sorted, healthy or failing, connected or not, one question', async () => {
  const res = await import('../page/lib/resources.js');
  const sys = { key: 'a', label: 'Macintosh HD', system: true, mount: '/', connected: true, health: 'healthy', total: 1000e9, free: 212.4e9, ttfHours: 41 * 24 };
  const work = { key: 'b', label: 'Work', external: true, connected: true, health: 'healthy', scan: true, total: 2000e9, free: 1210e9 };
  const backup = { key: 'c', label: 'Backup', external: true, backup: true, connected: false, health: 'unknown', total: 4000e9, free: 1200e9, disconnectedAt: new Date(2026, 11, 3, 9).getTime() };
  const usb = { key: 'd', label: 'Travel USB', external: true, connected: true, health: 'failing', scan: null, total: 64e9, free: 23e9 };
  const inner = { key: 'e', label: 'Data', connected: true, total: 500e9, free: 100e9, scan: false };
  assert.deepEqual(res.sortDrives([backup, usb, work, sys, inner, null]).map(v => v.key), ['a', 'e', 'b', 'd', 'c']);
  assert.deepEqual(res.driveHealth(usb), ['Failing: back up now', 'bad']);
  assert.deepEqual(res.driveHealth({ health: 'degraded' }), ['Has problems: back up soon', 'warn']);
  assert.deepEqual(res.driveHealth(sys), ['Healthy', 'ok']);
  assert.equal(res.driveHealth(backup), null);
  assert.equal(res.driveFree(sys), '212.4 GB free of 1.0 TB');
  assert.equal(res.driveFree(backup), 'Last seen with 1.2 TB free of 4.0 TB');
  assert.equal(res.driveFree({ connected: true }), 'Not measured yet');
  assert.equal(res.driveAway(backup), 'Not connected since Dec 3');
  assert.equal(res.driveAway(work), null);
  assert.equal(res.driveFill(sys), 'full in about 41 days');
  assert.equal(res.driveFill({ ...backup, ttfHours: 5 }), null);
  assert.equal(res.driveKind(sys), 'Built-in, system');
  assert.equal(res.driveKind(work), 'External');
  assert.equal(res.driveKind(backup), 'External backup drive');
  assert.equal(res.driveScan(sys), 'always');
  assert.equal(res.driveScan(backup), 'never');
  assert.equal(res.driveScan(usb), null);
  assert.equal(res.driveQuestion(usb), 'Check “Travel USB” for space too?');
  for (const v of [sys, work, backup, inner, { ...usb, connected: false }]) assert.equal(res.driveQuestion(v), null);
  assert.ok(Math.abs(res.driveUsed(sys) - 0.7876) < 0.001);
  assert.equal(res.driveUsed({}), null);
  // set-aside items on a drive that is away cannot be restored: say where, and what to do
  assert.deepEqual(res.setAsideAway({ volumeLabel: 'Backup', connected: false, available: false, location: 'on drive “Backup” (not connected)' }),
    ['on drive “Backup” (not connected)', 'Connect “Backup” first']);
  assert.equal(res.setAsideAway({ volumeLabel: 'Work', connected: true, available: true }), null);
  assert.equal(res.setAsideAway({ id: 'q1' }), null);
  assert.match(res.setAsideAway({ volumeLabel: 'Work', connected: true, available: false })[1], /Not available on “Work”/u);
});

test('programs: kind badges, about sizes, roles, browsers, disk split, sparkline, caches Kempt may set aside', async () => {
  const res = await import('../page/lib/resources.js');
  assert.equal(res.programKind({ id: 'hub-app:x1' }), 'AgentHub app');
  assert.equal(res.programKind({ id: 'agent:claude-code' }), 'Agent');
  assert.equal(res.programKind({ id: 'agenthub' }), 'AgentHub');
  assert.equal(res.programKind({ id: 'bundle:c', browser: { name: 'Chrome' } }), 'Browser');
  assert.equal(res.programKind({ id: 'bundle:x' }), null);
  assert.equal(res.programKind({ id: 'bundle:c', name: 'Google Chrome' }), 'Browser');
  assert.equal(res.programName({ name: 'Gator (AgentHub)' }), 'Gator');
  assert.equal(res.aboutMem(6.2e9), 'about 6.2 GB');
  assert.equal(res.aboutMem(620e6), 'about 620 MB');
  assert.equal(res.aboutMem(null), 'not measured');
  assert.equal(res.diskSize(29.4e9, true), 'at least 29.4 GB');
  assert.equal(res.diskSize(40e9, false), '40.0 GB');
  assert.equal(res.programFacts({ processes: 45, cpuPercent: 48.2 }), '45 processes · CPU 48 %');
  assert.equal(res.programFacts({ processes: 1, cpuPercent: 0.43 }), '1 process · CPU 0.4 %');
  assert.equal(res.roleWords('renderer')[0], 'Pages and tabs');
  assert.equal(res.roleWords('GPU')[0], 'Graphics');
  assert.equal(res.roleWords('extension host')[0], 'Extensions');
  assert.equal(res.roleWords('odd thing')[0], 'Odd thing');
  assert.equal(res.browserLine({ renderers: 38, extensions: 3, gpu: 1 }), 'Processes: 38 for pages and tabs · 3 for extensions · 1 for graphics');
  assert.equal(res.browserLine(null), '');
  assert.deepEqual(res.diskParts({ installBytes: 17e9, dataBytes: 5e9, cacheBytes: 18e9, logsBytes: 0 }).map(x => x[0]), ['cache', 'install', 'data']);
  const H = 3600_000, end = 1_800_000_000_000;
  const pts = res.sparkPoints([[end - 30 * H, 1], [end - 12 * H, 2e9], [end, 4e9], ['x', 1]], 100, 20, end);
  assert.equal(pts.split(' ').length, 2, 'only the last 24 h, bad points dropped');
  assert.match(pts, /^50\.0,18\.5 98\.5,1\.5$/u);
  assert.equal(res.sparkPoints([[end, 1]], 100, 20), '');
  assert.ok(res.inside('/Users/mira/Library/Caches/x', '/Users/mira/Library/Caches'));
  assert.ok(!res.inside('/Users/mira/Library/CachesOld', '/Users/mira/Library/Caches'));
  assert.ok(res.inside('C:\\Users\\Mira\\AppData\\Local\\Temp\\x', 'c:\\users\\mira\\appdata\\local\\temp'));
  const comps = [{ kind: 'cache', path: '/u/Library/Developer/Xcode/DerivedData' }, { kind: 'install', path: '/Applications/Xcode.app' }];
  const q = [{ id: 'quarantine', safe: true }];
  const findings = [
    { id: 'a', group: 'space', paths: ['/u/Library/Developer/Xcode/DerivedData'], actions: q },
    { id: 'b', group: 'space', paths: ['/u/Library/Developer/Xcode/DerivedData/Proj-abc'], actions: q },
    { id: 'c', group: 'space', paths: ['/Applications/Xcode.app'], actions: q },
    { id: 'd', group: 'space', paths: ['/u/Library/Developer/Xcode/DerivedData'], actions: [] },
    { id: 'e', group: 'space', paths: ['/u/Library/Developer/Xcode/DerivedData', '/elsewhere'], actions: q },
    { id: 'f', group: 'space', paths: ['/u/Library/Developer/Xcode/DerivedData'], actions: q, ignored: true },
  ];
  assert.deepEqual(res.coveredBy(comps, findings).map(f => f.id), ['a', 'b'], 'only caches, only findings Kempt can set aside, every path inside');
  assert.deepEqual(res.coveredBy(null, findings), []);
});

test('mock carries the drive, usage and prompt shapes the page draws', async t => {
  Object.defineProperty(globalThis, 'location', { configurable: true, value: { hash: '', search: '?mock=1' } });
  t.after(() => { delete globalThis.location; });
  const { tool } = await import('../page/mock.js');
  const st = await tool('status');
  assert.ok(st.vitals.volumes.some(v => v.connected === false && v.disconnectedAt));
  assert.ok(st.vitals.volumes.some(v => v.external && v.scan === null));
  const mem = await tool('usage', { kind: 'memory' });
  assert.ok(mem.programs.every(p => Array.isArray(p.history)), 'list rows keep history for the sparkline');
  assert.ok(mem.programs.some(p => p.id.startsWith('hub-app:')) && mem.programs.some(p => p.id.startsWith('agent:')));
  const ff = await tool('program', { id: 'bundle:demo-firefox' });
  assert.ok(ff.memory.browser.sites.length);
  const xcode = await tool('program', { id: 'bundle:demo-xcode' });
  const res = await import('../page/lib/resources.js');
  const { findings } = await tool('all_findings');
  assert.ok(res.coveredBy(xcode.disk.components, findings).length, 'Xcode caches are covered by a Space finding');
  const ag = await tool('agents');
  assert.ok(ag.prompts.length >= 5 && ag.prompts.every(p => p.name && p.text));
  const views = ['resources.js', 'drives.js'].map(n => readFileSync(join(PAGE, 'views', n), 'utf8')).join('\n');
  assert.match(views, /Check “/u);
  assert.match(readFileSync(join(PAGE, 'app.js'), 'utf8'), /resources: \{ title: 'Resources'/u);
});
