import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startApp } from '../src/app.js';
import { platformInfo, run } from '../src/platform.js';
import processes, { stopProcess } from '../src/scan/processes.js';
import { callTool, toolsFor } from '../src/tools.js';
import { readText } from '../src/walk.js';

const response = stdout => ({ code: 0, stdout, stderr: '' });
const start = 'Thu Dec 10 02:50:00 2026';
const proc = (pid, ppid, command, cpu = '0:00.01') => `${pid} ${ppid} 501 02:25 ${cpu} 40 ${start} ${command}`;
const minute = 60_000;

test('macOS checks only candidate working folders and protects Kempt and AgentHub ancestors', async () => {
  const missing = '/fixture/missing';
  const rows = [
    proc(1, 0, '/sbin/launchd'), proc(20, 1, 'node vite'), proc(21, 20, 'node /fixture/agenthub.js'),
    proc(30, 1, 'node nodemon'), proc(31, 30, 'node /fixture/kempt.js'),
    proc(40, 1, '/bin/zsh'), proc(41, 40, 'node node_modules/.bin/vite --token fixture-value --password another-value --port=9000'),
    proc(42, 1, '/fixture/chrome-headless-shell --password plain-fixture'),
    proc(43, 40, 'node /fixture/normal.js'),
  ].join('\n');
  const cwdChecks = [];
  const ctx = { platform: { os: 'darwin' }, selfPid: 31, parentPid: 30, uid: 501, hubPids: [],
    fs: { stat: async path => {
      assert.equal(path, missing);
      throw Object.assign(new Error('Fixture folder was removed'), { code: 'ENOENT' });
    } },
    run: async (name, args) => {
      if (name === 'ps') return response(rows);
      assert.equal(name, 'lsof');
      cwdChecks.push(args[4]);
      return response('p' + args[4] + '\nn' + (args[4] === '41' ? missing : '/fixture/watch') + '\n');
    } };
  const output = await processes.run(ctx);
  assert.deepEqual(cwdChecks, ['41', '42']);
  assert.equal(output.findings[1].expert.workdir, '/fixture/watch');
  assert.deepEqual(output.findings.map(f => [f.expert.pid, f.level]), [[41, 'warn'], [42, 'info']]);
  assert.match(output.findings[0].expert.command, /node node_modules\/\.bin\/vite --token \[hidden\]/u);
  assert.doesNotMatch(JSON.stringify(output), /fixture-value|another-value|plain-fixture/u);
  assert.match(output.findings[0].expert.command, /--port=9000/u);
  await assert.rejects(stopProcess(ctx, { ...output.findings[0].expert, pid: 20 }, () => assert.fail('protected PID')), { code: 'conflict' });
});

test('Linux detects custom start ticks, stale CPU time, and rechecks the ticks before stopping', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'kempt-linux-proc-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const nativeStat = pid => join(root, String(pid));
  const stats = (pid, ticks) => writeFile(nativeStat(pid), pid + ' (node parenthesis)) S ' + '1 '.repeat(18) + ticks + ' 0 0');
  await stats(52, 4200);
  await stats(53, 4300);
  let rows = [proc(1, 0, '/sbin/init'), proc(50, 1, 'node /fixture/kempt.js'), proc(51, 1, '/bin/bash'),
    proc(52, 51, '/usr/bin/python3 -m http.server'), proc(53, 51, 'node esbuild --watch')].join('\n');
  let saved;
  const ctx = { platform: { os: 'linux' }, uid: 501, selfPid: 50, parentPid: 1, hubPids: [],
    run: async () => response(rows), readText: path => readText(nativeStat(path.split('/')[2])),
    fs: { readlink: async () => '/fixture/existing' },
    history: { read: () => saved ? [saved] : [], append: (_, point) => { saved = point; } } };
  const now = Date.now();
  t.mock.method(Date, 'now', () => now);
  const first = await processes.run(ctx);
  assert.equal(first.findings.length, 0);
  saved.t = now - 10 * minute;
  for (const entry of Object.values(saved.items)) entry.since = now - 25 * 60 * minute;
  rows = rows.replace(proc(53, 51, 'node esbuild --watch'), proc(53, 51, 'node esbuild --watch', '1:02.30'));
  const second = await processes.run(ctx);
  assert.equal(second.findings.length, 1);
  const evidence = second.findings[0].expert;
  assert.equal(evidence.pid, 52);
  assert.equal(evidence.start, start + '/4200');
  const calls = [];
  await stopProcess(ctx, evidence, (...args) => calls.push(args));
  assert.deepEqual(calls, [[52, 'SIGTERM']]);
  await stats(52, 5000);
  await assert.rejects(stopProcess(ctx, evidence, () => assert.fail('reused PID')), { code: 'conflict' });
});

test('Windows uses creation time and command identity, and calls the Windows stop path', async () => {
  const now = Date.now();
  const created = new Date(now - 3600_000).toISOString();
  const row = (pid, parent, name, CommandLine) => ({ ProcessId: pid, ParentProcessId: parent,
    Name: name, CommandLine, CreationDate: created, KernelModeTime: '10000000', UserModeTime: '25000000' });
  let rows = [row(100, 4, 'node.exe', 'node.exe kempt.js'), row(101, 555, 'node.exe', '"C:\\Program Files\\node.exe" webpack --watch')];
  const ctx = { platform: { os: 'win32' }, selfPid: 100, parentPid: 4, hubPids: [],
    run: async (name, args) => {
      assert.equal(name, 'powershell');
      assert.deepEqual(args, ['processes']);
      return response(JSON.stringify(rows));
    } };
  const result = await processes.run(ctx);
  assert.equal(result.coverage.at(-1).state, 'unsupported');
  const [finding] = result.findings;
  assert.equal(finding.expert.start, created);
  assert.equal(finding.expert.cpu, 3.5);
  const calls = [];
  await stopProcess(ctx, finding.expert, (...args) => calls.push(args));
  assert.deepEqual(calls, [[101]]);
  rows[1] = { ...rows[1], CommandLine: rows[1].CommandLine + ' --mode development' };
  await assert.rejects(stopProcess(ctx, finding.expert, () => assert.fail('changed command')), { code: 'conflict' });
});

test('the owner tool alone can stop a spawned fixture child', {
  skip: process.platform === 'win32' && 'This test rewrites a POSIX ps row and checks for a SIGTERM exit.',
}, async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'kempt-process-owner-')));
  const app = await startApp({ dataDir: join(root, 'data'), scanners: ['processes'], noSchedule: true });
  const script = join(root, 'vite.js');
  await writeFile(script, 'process.send("ready");\nsetInterval(() => {}, 60_000);\n');
  const child = spawn(process.execPath, [script], { stdio: ['ignore', 'ignore', 'ignore', 'ipc'] });
  const exited = once(child, 'exit');
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
    await exited;
    await app.close();
    await rm(root, { recursive: true, force: true });
  });
  await once(child, 'message');
  const ctx = { platform: platformInfo(), readText, run: async (cmd, args, opts) => {
    const checked = await run(cmd, args, opts);
    if (cmd === 'ps') checked.stdout = checked.stdout.replace(new RegExp('^(\\s*' + child.pid + '\\s+)\\d+', 'mu'), '$1' + '1');
    return checked;
  } };
  const found = (await processes.run(ctx)).findings.find(f => f.expert.pid === child.pid);
  assert.ok(found);
  await assert.rejects(stopProcess({ ...ctx, run }, found.expert, () => assert.fail('parent is still running')), { code: 'conflict' });
  const idleSince = Date.now() - 2 * 24 * 60 * minute;
  app.store.replace('processes', [{ ...found, scanner: 'processes', expert: { ...found.expert, orphan: false, idleSince } }]);
  assert.equal(toolsFor({ kind: 'agent' }).some(tool => tool.name === 'stop_process'), false);
  await assert.rejects(callTool(app, { kind: 'agent' }, 'stop_process', { id: found.id }), { code: 'forbidden' });
  assert.equal(child.signalCode, null);
  const stopped = await callTool(app, { kind: 'owner' }, 'fix', { id: found.id });
  assert.deepEqual(stopped, { ok: true, what: 'Stop requested for vite.' });
  assert.deepEqual(await exited, [null, 'SIGTERM']);
  assert.equal(app.store.get(found.id), null);
});

// Simulated macOS paths (a POSIX state-file path in a ps line) cannot be read on a Windows host; real macOS runs it.
test('Watchman names the executable, start, memory, and roots from an explicit state file',
  { skip: process.platform === 'win32' && 'simulated macOS paths need a POSIX host' }, async t => {
  const home = await realpath(await mkdtemp(join(tmpdir(), 'kempt-watchman-state-')));
  t.after(() => rm(home, { recursive: true, force: true }));
  const { mkdir } = await import('node:fs/promises');
  const folder = join(home, 'watchman-state');
  const statefile = join(folder, 'state');
  await mkdir(folder);
  await writeFile(statefile, JSON.stringify({ watched: Array.from({ length: 505 }, (_, i) => ({ path: '/fixture/folder-' + i })) }));
  const { readJson } = await import('../src/walk.js');
  const now = new Date(2026, 11, 10, 4).getTime();
  t.mock.method(Date, 'now', () => now);
  const uid = process.getuid?.() ?? 501;
  const rows = [
    proc(1, 0, '/sbin/launchd'),
    `27691 1 ${uid} 22-12:00:00 0:00.01 605469 Tue Nov 17 16:00:00 2026 /opt/homebrew/bin/watchman --statefile="${statefile}" --token="fixture-private words" --port=9000${' --fixture'.repeat(45)}`,
  ].join('\n');
  const output = await processes.run({ platform: { os: 'darwin', home }, selfPid: 999, parentPid: 1, uid, hubPids: [],
    readJson, run: async name => { assert.equal(name, 'ps'); return response(rows); } });
  const [finding] = output.findings;
  assert.equal(finding.title, 'Watchman is still running without the tool that started it');
  assert.match(finding.detail, /^Started Nov 17 \(22 days ago\) · uses 620 MB · watches 500 folders/u);
  assert.equal(finding.expert.watchedFolders.length, 50);
  assert.equal(finding.expert.watchedFoldersTotal, 500);
  assert.equal(finding.expert.watchedFoldersTruncated, true);
  assert.equal(finding.expert.args.length, 40);
  assert.equal(finding.expert.argsTotal, 48);
  assert.equal(finding.expert.program, '/opt/homebrew/bin/watchman');
  assert.match(finding.expert.command, /--token=\[hidden\] --port=9000/u);
  assert.doesNotMatch(JSON.stringify(output), /fixture-private words/u);
});
