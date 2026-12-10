import test from 'node:test';
import assert from 'node:assert/strict';
import { callTool, toolsFor } from '../src/tools.js';
import { memoryUsers } from '../src/scan/vitals.js';
import { mkdtemp, mkdir, realpath, rm, stat, symlink, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRegistrations } from '../src/registrations.js';
import { platformInfo, READ_ONLY_COMMANDS } from '../src/platform.js';
import { du } from '../src/walk.js';
import { client } from '../src/client.js';
import { serve } from '../src/server.js';
import { startApp } from '../src/app.js';
import { findingId } from '../src/findings.js';

import { createChanges } from '../src/workflow-changes.js';
import { createHistory } from '../src/history.js';


const agent = { kind: 'agent', id: 'one' };
const owner = { kind: 'owner', id: 'owner' };

test('agent read tools hide caller metadata and never return credential values or startup arguments', async () => {
  const credential = 'ghp_' + 'a1'.repeat(18);
  const items = [{ id: 'item', paths: ['/home/example/build'], bytes: 42, expires: 10 }];
  const app = {
    inventory: { vitals: { volumes: [{ mount: '/', free: 500 }] },
      secrets: { credentialFiles: [{ label: 'Npm login', path: '/home/example/.npmrc', token: true, fingerprint: '12345678', value: credential }] },
      startup: { entries: [{ program: '/bin/example', args: ['--token', credential] }] } },
    quarantine: { list: () => items, summary: () => ({ bytes: 42 }) },
    stats: { summary: () => ({ allTime: { freed: 50 } }) },
    job: id => ({ id, done: 2 }),
    proposals: [{ id: 'a', callerId: agent.id, state: 'accepted' }, { id: 'b', callerId: 'other', note: 'private' }, { id: 'legacy' }],
  };
  const names = toolsFor(agent).map(tool => tool.name);
  for (const name of ['vitals', 'quarantine', 'quarantine_list', 'stats', 'inventory', 'job', 'proposals']) assert.ok(names.includes(name), name);
  for (const name of ['all_findings', 'settings', 'restore', 'empty', 'set_aside', 'settings_set']) {
    assert.ok(!names.includes(name));
    await assert.rejects(callTool(app, agent, name, {}), { code: 'forbidden' });
  }
  const vitals = await callTool(app, agent, 'vitals');
  assert.deepEqual(vitals.volumes, app.inventory.vitals.volumes);
  assert.equal(vitals.volumesTotal, 1);
  assert.equal(vitals.volumesNext, null);
  const quarantine = await callTool(app, agent, 'quarantine');
  assert.deepEqual(quarantine.items, [{ ...items[0], restorable: true }]);
  assert.deepEqual(await callTool(app, agent, 'quarantine_list'), quarantine);
  assert.deepEqual(await callTool(app, agent, 'stats'), { allTime: { freed: 50 } });
  assert.deepEqual(await callTool(app, agent, 'job', { id: 'job' }), { id: 'job', done: 2 });
  assert.deepEqual(await callTool(app, agent, 'inventory', { check: 'startup' }), { entries: [{ program: '/bin/example' }], entriesTotal: 1, entriesNext: null });
  assert.deepEqual((await callTool(app, agent, 'inventory', { check: 'secrets' })).credentialFiles,
    [{ kind: 'Npm login', place: '/home/example/.npmrc', fingerprint: '12345678' }]);
  await assert.rejects(callTool(app, agent, 'inventory', { check: 'constructor' }), { code: 'invalid_argument' });
  assert.deepEqual(await callTool(app, agent, 'proposals'), { proposals: [{ id: 'a', state: 'accepted' }], total: 1, next: null });
  assert.equal((await callTool(app, owner, 'proposals')).proposals.length, 3);
});

for (const os of ['darwin', 'linux', 'win32']) {
  test(os + ' memory report groups resident bytes by program name', async () => {
    const windows = os === 'win32';
    const rows = await memoryUsers({ platform: { os }, run: async (name, args) => {
      assert.equal(name, windows ? 'powershell' : 'ps');
      assert.deepEqual(args, windows ? ['memory_users'] : ['-axo', 'rss=,comm=']);
      return { code: 0, stdout: windows ? JSON.stringify([{ Name: 'Node', WorkingSet64: 1024 }, { Name: 'Node', WorkingSet64: 2048 }]) :
        '1 /usr/bin/Node\n2 /usr/bin/Node\n' };
    } });
    assert.deepEqual(rows, [{ name: 'Node', bytes: 3072, processes: 2 }]);
  });
}

async function fixture(t, cleanup = true) {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'kempt-workflow-')));
  if (cleanup) t.after(() => rm(root, { recursive: true, force: true }));
  const home = join(root, 'home');
  await mkdir(home);
  return { root, home };
}

for (const os of ['darwin', 'linux', 'win32']) {
  test(os + ' registrations protect paths and persist session and process identity', async t => {
    const { root, home } = await fixture(t);
    const folder = join(home, 'generated');
    const protectedDir = join(home, 'keep');
    const link = join(home, 'linked');
    await mkdir(folder);
    await mkdir(protectedDir);
    await symlink(folder, link, process.platform === 'win32' ? 'junction' : 'dir');
    const ctx = { platform: platformInfo({}, os, home), settings: { roots: [], neverTouch: [protectedDir] },
      dataDir: join(root, 'app'), du };
    let pidStart = 'first', sessionStart = 'agent', at = Date.UTC(2026, 11, 10);
    const create = () => createRegistrations({ file: join(root, 'registered.json'), context: () => ctx, changed: () => {}, now: () => at,
      observe: async () => async pid => pid === 41 ? { name: 'Watcher', bytes: 3072, start: pidStart, startedAt: at - 60_000 }
        : pid === 42 && sessionStart ? { name: 'Agent', start: sessionStart } : null });
    let store = create();
    const session = store.begin({ name: 'Fixture Agent', pid: 42 }, agent);
    const keep = { keepWhile: 'session', session };
    const registerFolder = path => store.register({ kind: 'folder', path, purpose: 'Review previews', ...keep }, agent);
    await assert.rejects(registerFolder(protectedDir), { reason: 'never-touch' });
    await assert.rejects(registerFolder(link), { reason: 'link' });
    await assert.rejects(registerFolder(join(root, 'outside')), { reason: 'out-of-scope' });
    await assert.rejects(registerFolder('relative'), { code: 'invalid_argument' });
    await assert.rejects(store.register({ kind: 'folder', path: folder, purpose: 'Preview',
      keepUntil: new Date(at + 31 * 86400_000).toISOString() }, agent), { code: 'invalid_argument' });
    const recorded = await registerFolder(folder);
    assert.equal((await registerFolder(folder)).id, recorded.id);
    const watcher = await store.register({ kind: 'watcher', pid: 41, purpose: 'Refresh previews', ...keep }, agent);
    assert.equal((await store.scan(ctx)).findings.length, 0);
    store = create();
    assert.equal(store.list(agent, true).length, 2);
    assert.equal(store.list({ ...agent, id: 'other' }, true).length, 0);
    assert.throws(() => store.unregister(recorded.id, { ...agent, id: 'other' }), { code: 'not_found' });
    sessionStart = null;
    at += 1000;
    const result = await store.scan(ctx);
    const file = result.findings.find(f => f.expert.registrationId === recorded.id);
    const processFinding = result.findings.find(f => f.expert.registrationId === watcher.id);
    assert.equal(file.title, 'Left behind by Fixture Agent: Review previews');
    assert.equal(file.paths[0], folder);
    assert.equal(file.actions[0].id, 'quarantine');
    assert.match(processFinding.title, /Watcher.*Fixture Agent/u);
    assert.equal(processFinding.expert.rss, 3072);
    assert.equal(processFinding.actions, undefined);
    assert.equal((await store.verify(file))[0].path, folder);
    pidStart = 'reused';
    const target = join(folder, 'child');
    await writeFile(target, 'ordinary fixture');
    assert.equal((await store.scan(ctx)).findings.length, 1);
    assert.equal(store.list(agent, true).length, 1);
    store.unregister(recorded.id, agent);
    assert.throws(() => store.guard(file), { code: 'conflict' });
    assert.equal((await store.scan(ctx)).findings.length, 0);
    // The person keeps an expired item: no finding any more, shown as kept; agents cannot do this.
    const again = await store.register({ kind: 'folder', path: folder, purpose: 'Review previews',
      keepUntil: new Date(at + 3600_000).toISOString() }, agent);
    at += 2 * 3600_000;
    assert.equal((await store.scan(ctx)).findings.length, 1);
    assert.throws(() => store.keep(again.id, agent), { code: 'forbidden' });
    store.keep(again.id, { kind: 'owner' });
    assert.equal((await store.scan(ctx)).findings.length, 0);
    assert.equal(store.list(agent, true).find(item => item.id === again.id).state, 'kept');
  });
}

test('loopback clients have separate ownership and registration only reports a finding', async t => {
  const { root, home } = await fixture(t, false);
  const dir = join(home, 'prepared');
  await mkdir(dir);
  const old = Date.now() / 1000 - 7200;
  await utimes(dir, old, old);
  const dataDir = join(root, 'app');
  const app = await startApp({ dataDir, env: {}, platform: platformInfo({}, process.platform, home), scanners: ['registered'], noSchedule: true,
    runCommand: async command => ({ code: command === 'lsof' ? 1 : 0, stdout: command === 'windows_open_files' ? 'clear' : '', stderr: '' }) });
  const http = await serve(app, { dataDir, port: 0 });
  t.after(async () => { await http.close(); await app.close(); await rm(root, { recursive: true, force: true }); });
  const first = client(dataDir), second = client(dataDir);
  const post = (call, name, args) => call('POST', 'tools/' + name, args);
  const checkIn = await post(first, 'check_in', { name: 'Fixture Agent' });
  assert.ok(checkIn.session);
  const registered = await post(first, 'register', { path: dir, kind: 'folder', purpose: 'Prepared files', keepWhile: 'session' });
  assert.equal((await post(second, 'registered', { mine: true })).items.length, 0);
  await assert.rejects(post(second, 'unregister', { id: registered.id }), { code: 'not_found' });
  await assert.rejects(post(second, 'check_in', { name: 'Fixture Agent', endedSession: checkIn.session }), { code: 'not_found' });
  await post(first, 'check_in', { name: 'Fixture Agent', endedSession: checkIn.session });
  await app.scan('registered');
  const id = findingId('registered', 'agent-created', registered.id);
  assert.equal(app.store.get(id).paths[0], dir);
  assert.deepEqual(app.quarantine.list(), []);
  await assert.rejects(post(first, 'set_aside', { id }), { code: 'forbidden' });
  await post(first, 'propose', { action: 'set_aside', findingId: id, by: 'Changed name' });
  assert.equal((await post(first, 'proposals', {})).proposals[0].by, 'Fixture Agent');
  assert.deepEqual((await post(second, 'proposals', {})).proposals, []);
  const moved = await callTool(app, owner, 'set_aside', { id });
  await assert.rejects(stat(dir), { code: 'ENOENT' });
  assert.equal((await post(first, 'quarantine', {})).items[0].restorable, true);
  await callTool(app, owner, 'restore', { id: moved.id });
  assert.ok((await stat(dir)).isDirectory());
  await post(first, 'unregister', { id: registered.id });
  assert.equal(app.store.get(id), null);
  assert.deepEqual((await post(first, 'registered', { mine: true })).items, []);
});

for (const os of ['darwin', 'linux', 'win32']) {
  test(os + ' path checks and folder context use bounded local evidence', async t => {
    const { root, home } = await fixture(t, false);
    const project = join(home, 'project');
    const gitDir = join(project, '.git');
    const busy = join(project, 'busy.txt');
    const vault = join(home, '.ssh');
    const kept = join(project, 'kept');
    const registered = join(project, 'preview');
    await Promise.all([mkdir(gitDir, { recursive: true }), mkdir(vault), mkdir(kept, { recursive: true }), mkdir(registered, { recursive: true })]);
    await writeFile(busy, 'fixture');
    const lockfile = join(project, 'package-lock.json');
    await writeFile(lockfile, JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/fixture': { version: '1.2.3' } } }));
    const dataDir = join(root, 'app');
    const readCommands = [];
    let dirty = false;
    const complete = (stdout = '', code = 0) => ({ code, stdout, stderr: '' });
    const app = await startApp({ dataDir, env: {}, platform: platformInfo({}, os, home), scanners: ['registered'], noSchedule: true,
      runCommand: async (name, args, opts) => {
        readCommands.push([name, args]);
        assert.ok(opts.timeout <= 2000);
        if (name === 'git_read') {
          assert.equal(args[0], project);
          return complete(args[1] === 'untracked' && dirty ? 'fixture.txt\0' : '');
        }
        assert.equal(name, os === 'win32' ? 'windows_open_files' : 'lsof');
        if (os === 'win32') return complete(args[0] === busy ? 'busy' : 'clear');
        return args.at(-1) === busy ? complete('p23\ncExample\n', 1) : complete('', 1);
      } });
    t.after(async () => { await app.close(); await rm(root, { recursive: true, force: true }); });
    app.setSettings({ neverTouch: [kept] });
    const check = (path, intent = 'delete') => callTool(app, agent, 'check_path', { path, intent });
    assert.equal((await check(kept)).verdict, 'stop');
    assert.match((await check(vault, 'modify')).reasons[0], /key or credential/u);
    assert.deepEqual(readCommands, [], 'protected paths are not probed');
    assert.match((await check(busy)).reasons[0], /in use/u);
    assert.equal((await check(busy, 'modify')).verdict, 'careful');
    assert.equal((await check(lockfile)).verdict, 'ok');
    dirty = true;
    assert.equal((await check(lockfile, 'move')).verdict, 'stop');
    assert.match((await check(lockfile, 'modify')).reasons[0], /uncommitted/u);
    dirty = false;
    const other = { kind: 'agent', id: 'other' };
    await callTool(app, other, 'check_in', { name: 'Preview Agent' });
    await callTool(app, other, 'register', { path: registered, kind: 'folder', purpose: 'Preview', keepWhile: 'session' });
    const hold = await check(registered);
    assert.equal(hold.verdict, 'stop');
    assert.match(hold.reasons[0], /Preview Agent/u);
    assert.equal((await callTool(app, other, 'check_path', { path: registered, intent: 'delete' })).verdict, 'ok');
    const removed = join(project, 'set-aside');
    t.mock.method(app.quarantine, 'list', () => [{ paths: [removed] }]);
    assert.match((await check(removed)).reasons[0], /set aside/u);
    app.inventory.vitals = { at: Date.now(), volumes: [{ mount: home, free: 500 }, { mount: project, free: 50 }] };
    const f = { id: 'processes:leftover-process:sample', kind: 'leftover-process', level: 'info', scanner: 'processes',
      title: 'Preview process', detail: 'Uses memory.', paths: ['/opt/example'], expert: { workdir: project, pid: 432, rss: 500 } };
    app.store.replace('processes', [f]);
    const intel = app.intel.match;
    t.mock.method(app.intel, 'match', (...args) => args.join(' ') === 'npm fixture 1.2.3'
      ? [{ id: 'TEST-1', severity: 'high' }] : intel(...args));
    const local = await callTool(app, agent, 'context', { workdir: project });
    assert.deepEqual(local.lockfiles, [lockfile]);
    assert.equal(local.packageAdvisories[0].reports[0].id, 'TEST-1');
    assert.equal(local.registered[0].purpose, 'Preview');
    assert.equal(local.processes[0].pid, 432);
    assert.equal(local.volume.free, 50);
    assert.equal(local.truncated, false);
  });
}

test('MCP command checks distinguish unknown, unpinned, harmful and credential-bearing packages', async () => {
  const app = { inventory: { packages: { entries: [{ ecosystem: 'npm', name: 'fixture', version: '1.2.3' }] } }, intel: {
    match: (eco, name) => name === 'bad-fixture' ? [{ id: 'TEST-2', malicious: true }] : [],
    status: () => ({ feeds: [{ name: 'npm', at: 100, ok: true }, { name: 'PyPI', at: 100, ok: true }] }),
  } };
  const check = (command, args, env = []) => callTool(app, agent, 'check_mcp', { command, args, env });
  assert.equal((await check('npx', ['--package=fixture@1.2.3', 'fixture'])).verdict, 'ok');
  assert.match((await check('npx', ['new-package@1.2.3'])).reasons[0], /no local record/u);
  assert.match((await check('npx', ['fixture'])).reasons[0], /fixed version/u);
  assert.match((await check('uvx', ['fixture'])).reasons[0], /fixed version/u);
  assert.equal((await check('pipx', ['run', '--spec=fixture==1.0', 'fixture'])).packages[0].pinned, true);
  assert.equal((await check('npx', ['bad-fixture@1.2.3'])).verdict, 'stop');
  assert.match((await check('docker', ['run', '--network', 'host', 'fixture'])).reasons[0], /broad access/u);
  const secret = 'fixture-value';
  const passed = await check('node', ['--token', secret], ['API_TOKEN']);
  assert.equal(passed.verdict, 'stop');
  assert.doesNotMatch(JSON.stringify(passed), /fixture-value/u);
  await assert.rejects(check('node', [], ['TOKEN=fixture-value']), { code: 'invalid_argument' });
  assert.equal(READ_ONLY_COMMANDS.git_read(['/fixture', 'status']), null);
  assert.equal(READ_ONLY_COMMANDS.git_read(['-C', 'staged']), null);
});

test('changes persist appearances, clearances, disk differences, tasks and deduplicated matching tips', async t => {
  const { root } = await fixture(t);
  const t0 = Date.UTC(2026, 11, 10);
  let now = t0;
  const history = createHistory(join(root, 'history'));
  const series = 'disk-fixture';
  history.append(series, { t: t0, total: 1000, free: 500 });
  const create = () => createChanges({ file: join(root, 'changes.json'), history, now: () => now });
  let changes = create();
  const issue = { id: 'issue', title: 'Fixture issue', level: 'warn' };
  changes.findings([issue], [], ++now);
  changes.findings([], [issue], ++now);
  changes.community([{ key: 'npm/fixture@1', kind: 'malicious-package' }], ++now);
  changes.community([{ key: 'npm/fixture@1', kind: 'malicious-package' }], ++now);
  changes = create();
  const task = { id: 'task', createdAt: ++now };
  const app = { changes: since => changes.read(since, { at: ++now, volumes: [{ mount: '/', label: 'System',
    free: 425, total: 1000, historySeries: series }] }, { createdSince: () => [task] }) };
  const args = { since: new Date(t0).toISOString() };
  const result = await callTool(app, agent, 'changes', args);
  assert.equal(result.newFindings[0].id, 'issue');
  assert.equal(result.clearedFindings[0].id, 'issue');
  assert.equal(result.disk[0].freeBytesChange, -75);
  assert.equal(result.newTasks[0].id, 'task');
  assert.equal(result.communityTips.length, 1);
  assert.equal(result.truncated, false);
  changes.findings(Array.from({ length: 205 }, (_, i) => ({ ...issue, id: 'issue-' + i })), []);
  const capped = await callTool(app, agent, 'changes', args);
  assert.equal(capped.disk.length + capped.newFindings.length + capped.clearedFindings.length + capped.newTasks.length + capped.communityTips.length, 200);
  assert.equal(capped.truncated, true);
  await assert.rejects(callTool(app, agent, 'changes', { since: 'yesterday' }), { code: 'invalid_argument' });
});

test('workflow prompts are advertised with local and Hub names and render bounded arguments', async () => {
  const { handleRpc } = await import('../src/mcp.js');
  const { workflowPrompts } = await import('../src/workflow-prompts.js');
  const server = { info: { name: 'intercom-kempt', version: '0.2.0' }, tools: [], prompts: workflowPrompts() };
  const rpc = (method, params) => handleRpc(server, { jsonrpc: '2.0', id: 1, method, params });
  const reply = await rpc('prompts/list');
  const names = ['start', 'session_start', 'before_install', 'session_end', 'health_review', 'work_tasks'];
  assert.deepEqual(reply.result.prompts.map(p => p.name), names.map(n => 'kempt_' + n));
  assert.deepEqual(workflowPrompts({ forHub: true }).map(p => p.name), names);
  for (const prompt of reply.result.prompts) {
    const args = prompt.name === 'kempt_before_install' ? { ecosystem: 'npm', name: 'fixture', version: '1.2.3' } : {};
    const rendered = await rpc('prompts/get', { name: prompt.name, arguments: args });
    assert.equal(rendered.result.messages[0].role, 'user', prompt.name);
    assert.ok(rendered.result.messages[0].content.text.includes('kempt_'), prompt.name);
  }
  const route = 'kempt_session_start';
  const contextual = await rpc('prompts/get', { name: route, arguments: { workdir: '/fixture/with spaces' } });
  assert.match(contextual.result.messages[0].content.text, /"\/fixture\/with spaces"/u);
  assert.match(contextual.result.messages[0].content.text, /kempt_context/u);
  for (const args of [{ extra: 'unexpected' }, { workdir: ['path'] }, { workdir: 'folder\nrun something' }]) {
    assert.equal((await rpc('prompts/get', { name: route, arguments: args })).error.code, -32602);
  }
  assert.equal((await rpc('prompts/get', { name: 'kempt_before_install', arguments: { ecosystem: 'npm' } })).error.code, -32602);
});
