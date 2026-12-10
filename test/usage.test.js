import test from 'node:test';
import assert from 'node:assert/strict';
import { lstat, mkdir, mkdtemp, opendir, readFile, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, posix, relative, sep, win32 } from 'node:path';
import { startApp } from '../src/app.js';
import { createDataDir, writeJson } from '../src/files.js';
import { createHub } from '../src/hub-api.js';
import { platformInfo } from '../src/platform.js';
import { callTool, toolsFor } from '../src/tools.js';
import { du, readBytes, readJson, readText } from '../src/walk.js';
import usage from '../src/scan/usage.js';
import usageDisk from '../src/scan/usage-disk.js';
import { firefoxSite } from '../src/scan/usage-sites.js';

const MiB = 2 ** 20;
const minute = 60_000;
const day = 24 * 60 * minute;
const start = 'Thu Dec 10 02:50:00 2026';
const ok = stdout => ({ code: 0, stdout, stderr: '' });
const row = (pid, ppid, command, mb, cpu = '0:01', age = '40:00') => `${pid} ${ppid} 501 ${age} ${cpu} ${mb * 1024} ${start} ${command}`;
const owner = { kind: 'owner' };
const agent = { kind: 'agent', id: 'fixture' };
const hubBase = 'http://127.0.0.1:3911/app-api/v1';
const hubConfig = { base: hubBase, token: 'fixture-' + 'x'.repeat(16) };
const hubInventory = (pid, ...apps) => ({ hub: { name: 'AgentHub', version: '0.2.43', pid, bytes: 42, partial: false }, apps });
const appInventory = (id, name, pids, sizes = {}) => ({ id, name, version: '1.0', pids, ...sizes });
const hubCoverage = result => result.coverage.find(coverage => coverage.area === 'AgentHub apps');

function fixtureHub(getData = () => null, status = 200) {
  const requests = [];
  const fetchImpl = async (url, opts) => {
    requests.push({ url, method: opts.method, authenticated: opts.headers.authorization === 'Bearer ' + hubConfig.token,
      bounded: opts.signal instanceof AbortSignal, redirect: opts.redirect });
    return Response.json(getData(), { status });
  };
  return { hub: createHub(hubConfig, { fetchImpl }), fetchImpl, requests };
}

const appsRequest = { url: hubBase + '/apps', method: 'GET', authenticated: true, bounded: true, redirect: 'error' };

async function fixture(t, os) {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'kempt-usage-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const windows = os === 'win32';
  const p = windows ? win32 : posix;
  const home = windows ? 'C:\\Users\\Fixture' : '/home/fixture';
  const native = value => join(root, ...value.replace(/^[a-z]:[\\/]/iu, '').split(/[\\/]/u));
  const platform = platformInfo({}, os, home);
  await mkdir(native(home), { recursive: true });
  const put = async (value, content = Buffer.alloc(8192, 1)) => {
    const target = native(value);
    await mkdir(dirname(target), { recursive: true });
    await writeFile(target, content);
  };
  const memo = new Map(), calls = [];
  const ctx = { platform, uid: 501, memo, signal: new AbortController().signal,
    fs: {
      lstat: path => lstat(native(path)),
      realpath: async path => {
        const actual = await realpath(native(path));
        if (actual === native(path)) return path;
        const parts = relative(root, actual).split(sep);
        return windows ? 'C:\\' + parts.join('\\') : '/' + parts.join('/');
      },
      opendir: path => opendir(native(path)),
      readlink: async () => { throw Object.assign(new Error('Missing fixture link'), { code: 'ENOENT' }); },
    },
    readBytes: (path, max) => readBytes(native(path), max),
    readText: (path, max) => readText(native(path), max),
    readJson: (path, max) => readJson(native(path), max),
    du: async (path, opts) => {
      calls.push(path);
      const measured = native(path);
      return du(measured, { ...opts, ...(opts.skip ? { skip: target => opts.skip(p.join(path, relative(measured, target))) } : {}) });
    },
    run: async () => { throw new Error('Unexpected fixture command'); },
  };
  return { ctx, root, home, p, put, native, calls };
}

test('macOS groups browsers, agents and AgentHub trees from one process snapshot', async t => {
  const { ctx } = await fixture(t, 'darwin');
  const bundle = '/Applications/Google Chrome.app';
  const firefox = '/Applications/Firefox.app/Contents/MacOS/firefox';
  const { hub, requests } = fixtureHub(() => hubInventory(60,
    appInventory('intercom-gator', 'Gator', [61, 70]), appInventory('fixture-other', 'Other app', [63])));
  ctx.hub = hub;
  const snapshot = [
    row(40, 1, bundle + '/Contents/MacOS/Google Chrome', 100),
    row(41, 40, bundle + '/Contents/Frameworks/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper --type=renderer', 300, '0:01', '30:00'),
    row(42, 40, bundle + '/Contents/Frameworks/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper --type=renderer --extension-process', 120, '0:01', '30:00'),
    row(43, 40, bundle + '/Contents/Frameworks/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper --type=gpu-process', 200, '0:01', '30:00'),
    row(45, 1, firefox, 80),
    row(46, 45, firefox + ' -contentproc --remote-type=webIsolated=https://one.fixture.co.uk^userContextId=2 tab', 200, '0:01', '30:00'),
    row(47, 45, firefox + ' -contentproc webCOOP+COEP=https://two.fixture.co.uk tab', 100, '0:01', '30:00'),
    row(50, 1, '/usr/local/bin/claude --token made-up-fixture-secret', 60),
    row(51, 50, '/usr/bin/git status', 15, '0:01', '30:00'),
    row(60, 1, '/usr/bin/node daemon.js', 50),
    row(61, 60, '/usr/bin/node service.mjs', 300, '0:01', '30:00'),
    row(62, 61, '/usr/local/bin/codex', 500, '0:01', '28:00'),
    row(63, 61, '/usr/bin/node another.js', 18, '0:01', '25:00'),
    row(64, 63, '/usr/bin/node task.js', 12, '0:01', '24:00'),
    row(65, 60, '/Applications/Fixture.app/Contents/MacOS/Fixture', 40, '0:01', '23:00'),
    row(70, 1, '/usr/bin/node relative/service.js', 250),
    row(71, 70, '/usr/bin/python3 worker.py', 90, '0:01', '30:00'),
  ].join('\n');
  const commands = [];
  ctx.run = async cmd => {
    commands.push(cmd);
    return ok(snapshot);
  };
  const result = await usage.run(ctx);
  assert.deepEqual(commands, ['ps']);
  assert.deepEqual(requests, [appsRequest]);
  const programs = result.inventory.programs;
  const chrome = programs.find(program => program.name === 'Google Chrome');
  assert.equal(chrome.path, bundle);
  assert.equal(chrome.bytes, 720 * MiB);
  assert.equal(chrome.processes, 4);
  assert.deepEqual(chrome.top.map(process => process.role), ['renderer', 'GPU', 'extension', 'main process']);
  assert.deepEqual({ ...chrome.browser, note: '' }, { name: 'Chrome', renderers: 1, extensions: 1, gpu: 1, note: '' });
  const gator = programs.find(program => program.name === 'Gator (AgentHub)');
  assert.equal(gator.bytes, 1140 * MiB);
  assert.equal(gator.processes, 4);
  assert.equal(gator.path, null);
  assert.equal(programs.find(program => program.name === 'AgentHub').bytes, 90 * MiB);
  assert.equal(programs.find(program => program.name === 'Other app (AgentHub)').bytes, 30 * MiB);
  assert.equal(programs.find(program => program.name === 'Claude Code').processes, 2);
  const firefoxProgram = programs.find(program => program.name === 'Firefox');
  assert.equal(firefoxProgram.browser.renderers, 2);
  assert.deepEqual(result.ephemeral.get(firefoxProgram.id), [{ site: 'fixture.co.uk', bytes: 300 * MiB, processes: 2 }]);
  const stored = JSON.stringify([result.inventory, result.coverage, result.findings, [...ctx.memo]]);
  assert.doesNotMatch(stored, /fixture\.co\.uk|userContextId|made-up-fixture-secret/u);

  assert.equal(firefoxSite(['webIsolated=https://one.tenant.github.io']), 'tenant.github.io');
  assert.equal(firefoxSite(['webIsolated=https://a.b.ck']), 'a.b.ck');
  assert.equal(firefoxSite(['webIsolated=https://www.ck']), 'www.ck');
  assert.equal(firefoxSite(['webIsolated=https://b.ck']), null);
  assert.equal(firefoxSite(['webIsolated=https://192.0.2.1']), null);
  assert.equal(firefoxSite(['webIsolated=https://fixture:password@fixture.com']), null);
  assert.equal(firefoxSite(['webIsolated=https://fixture.com/hidden-path?token=made-up-fixture']), null);
});

test('Windows uses the existing process query for product folders, AgentHub apps and agent children', async t => {
  const { ctx, p } = await fixture(t, 'win32');
  const product = 'C:\\Program Files\\Google\\Chrome';
  const chrome = p.join(product, 'Application', 'chrome.exe');
  const { hub, requests } = fixtureHub(() => hubInventory(44, appInventory('intercom-gator', 'Gator', [45])));
  ctx.hub = hub;
  const record = (ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, WorkingSetSize) =>
    ({ ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, WorkingSetSize: WorkingSetSize * MiB,
      CreationDate: '2026-01-01T10:00:00Z', KernelModeTime: '10000000', UserModeTime: '35000000' });
  ctx.run = async (name, args) => {
    assert.equal(name, 'powershell');
    assert.deepEqual(args, ['processes']);
    return ok(JSON.stringify([
      record(32, 4, 'Chrome.exe', chrome, '"' + chrome + '"', 140),
      record(33, 32, 'Chrome.exe', chrome, '"' + chrome + '" --type=renderer', 210),
      record(34, 32, 'chrome_crashpad_handler.exe', p.join(product, 'Application', 'chrome_crashpad_handler.exe'), 'chrome_crashpad_handler.exe', 10),
      record(44, 4, 'node.exe', 'C:\\Runtime\\node.exe', 'node.exe daemon.mjs', 33),
      record(45, 44, 'node.exe', 'C:\\Runtime\\node.exe', 'node.exe server.mjs', 500),
      record(46, 45, 'worker.exe', 'C:\\Runtime\\worker.exe', 'worker.exe', 200),
      record(49, 4, 'gemini.exe', 'C:\\Cli\\gemini.exe', 'gemini.exe', 150),
      record(50, 49, 'node.exe', 'C:\\Runtime\\node.exe', 'node.exe --type=extensionHost', 120),
    ]));
  };
  const result = await usage.run(ctx);
  const { inventory } = result;
  const browser = inventory.programs.find(program => program.browser);
  assert.equal(browser.path, product);
  assert.equal(browser.bytes, 360 * MiB);
  assert.equal(browser.browser.renderers, 1);
  assert.equal(inventory.programs.find(program => program.name === 'Gator (AgentHub)').bytes, 700 * MiB);
  assert.equal(inventory.programs.find(program => program.name === 'Gemini CLI').top[1].role, 'extension host');
  assert.equal(inventory.programs.find(program => program.name === 'AgentHub').bytes, 33 * MiB);
  assert.equal(hubCoverage(result).state, 'ok');
  assert.deepEqual(requests, [appsRequest]);
});

test('Linux groups Flatpak, Snap, user units and AgentHub PID trees', async t => {
  const { ctx, put } = await fixture(t, 'linux');
  const { hub, requests } = fixtureHub(() => hubInventory(59, appInventory('intercom-qins', 'Qins', [60, 61])));
  ctx.hub = hub;
  const executable = { 21: '/app/lib/firefox/firefox', 22: '/app/lib/firefox/firefox', 30: '/snap/vivaldi/12/opt/vivaldi/vivaldi' };
  const cg = '0::/user.slice/user-501.slice/user@501.service/app.slice/';
  await put('/proc/21/cgroup', cg + 'app-flatpak-org.mozilla.firefox-abc123.scope\n');
  await put('/proc/22/cgroup', cg + 'app-flatpak-org.mozilla.firefox-abc123.scope\n');
  await put('/proc/40/cgroup', cg + 'fixture.service\n');
  await put('/proc/41/cgroup', cg + 'fixture.service\n');
  const links = [];
  ctx.fs.readlink = async path => {
    links.push(path);
    const pid = /^\/proc\/(\d+)\/exe$/u.exec(path)?.[1];
    return executable[pid];
  };
  ctx.run = async name => {
    assert.equal(name, 'ps');
    return ok([
      row(21, 1, '/app/lib/firefox/firefox', 310), row(22, 21, 'Web Content -contentproc tab', 220, '0:01', '30:00'),
      row(30, 1, '/snap/vivaldi/12/opt/vivaldi/vivaldi --type=renderer', 600),
      row(40, 1, '/usr/bin/node fixture-api.js', 53), row(41, 40, '/usr/bin/python3 worker.py', 23, '0:01', '30:00'),
      row(59, 1, '/usr/bin/node daemon.js', 42),
      row(60, 59, '/usr/bin/node run.js', 80), row(61, 60, '/bin/sh helper', 10, '0:01', '30:00'),
      row(62, 61, '/bin/sh child', 6, '0:01', '20:00'),
      row(70, 1, '/usr/bin/python3 -m hermes_cli.main', 170),
    ].join('\n'));
  };
  const { inventory } = await usage.run(ctx);
  const firefox = inventory.programs.find(program => program.id === 'flatpak:org.mozilla.firefox');
  assert.equal(firefox.bytes, 530 * MiB);
  assert.equal(firefox.browser.renderers, 1);
  assert.equal(inventory.programs.find(program => program.id === 'snap:vivaldi').browser.renderers, 1);
  assert.equal(inventory.programs.find(program => program.id === 'unit:fixture.service').bytes, 76 * MiB);
  assert.equal(inventory.programs.find(program => program.name === 'Qins (AgentHub)').bytes, 96 * MiB);
  assert.equal(inventory.programs.find(program => program.name === 'AgentHub').bytes, 42 * MiB);
  assert.equal(inventory.programs.find(program => program.name === 'Hermes Agent').bytes, 170 * MiB);
  assert.deepEqual(requests, [appsRequest]);
  assert.ok(links.length && links.every(path => /^\/proc\/(?:21|22|30|40|41|70)\/exe$/u.test(path)));
});

test('program memory warns on sustained pressure and substantial continuous growth, with bounded history', async t => {
  const { ctx } = await fixture(t, 'darwin');
  const began = Date.now();
  let time = began, main = 600, small = 210, cpuSec = 1, restart = false, missed = false;
  t.mock.method(Date, 'now', () => time);
  ctx.run = async cmd => {
    if (cmd !== 'ps') return ok('');
    if (missed) return { code: -1 };
    return ok([
      row(20, 1, '/Applications/Fixture Studio.app/Contents/MacOS/Fixture Studio', main, '0:' + String(cpuSec).padStart(2, '0')),
      row(restart ? 22 : 21, 1, '/usr/bin/fixture-grow', small),
    ].join('\n'));
  };
  const sample = async (minutes, pressure) => {
    time = began + minutes * minute;
    ctx.vitals = { at: time, memory: { pressure, total: 1400 * MiB } };
    return usage.run(ctx);
  };
  assert.equal((await sample(0, 'elevated')).findings.length, 0);
  cpuSec = 7;
  const after = await sample(2, 'elevated');
  assert.equal(after.inventory.programs[0].cpuPercent, 5);
  for (const minutes of [4, 6, 8]) assert.equal((await sample(minutes, 'elevated')).findings.length, 0);
  const sustained = await sample(10, 'elevated');
  assert.equal(sustained.findings.length, 1);
  assert.match(sustained.findings[0].title, /Fixture Studio/u);
  assert.match(sustained.findings[0].detail, /40%.*since/u);
  assert.deepEqual(sustained.findings[0].paths, ['/Applications/Fixture Studio.app']);
  assert.equal(sustained.findings[0].level, 'warn');
  small = 540;
  const growth = await sample(12, 'normal');
  assert.equal(growth.findings.length, 1);
  assert.match(growth.findings[0].title, /fixture-grow is using much more memory/u);
  assert.equal(growth.findings[0].expert.previousBytes, 210 * MiB);
  assert.equal(growth.inventory.programs[0].history.length, 3);
  restart = true;
  assert.equal((await sample(14, 'normal')).findings.length, 0);
  ctx.previousInventory = growth.inventory;
  missed = true;
  const stale = await sample(16, 'normal');
  assert.equal(stale.inventory.stale, true);
  assert.equal(stale.ephemeral.size, 0);
  missed = false;
  const later = await sample(24 * 60 + 15, 'normal');
  assert.deepEqual(later.inventory.programs[0].history, [[time, 600 * MiB]]);
});

test('macOS disk groups app folders, DerivedData and Docker without overlapping totals', async t => {
  const { ctx, home, p, put, calls, native } = await fixture(t, 'darwin');
  const app = p.join(home, 'Applications', 'Xcode.app');
  const docker = p.join(home, 'Applications', 'Docker.app');
  const lib = p.join(home, 'Library');
  const plist = (name, id) => '<?xml version="1.0"?><plist><dict><key>CFBundleName</key><string>' + name +
    '</string><key>CFBundleIdentifier</key><string>' + id + '</string></dict></plist>';
  await put(p.join(app, 'Contents', 'Info.plist'), plist('Xcode', 'com.apple.dt.Xcode'));
  await put(p.join(app, 'Contents', 'MacOS', 'Xcode'));
  await put(p.join(docker, 'Contents', 'Info.plist'), plist('Docker', 'com.docker.docker'));
  const derived = p.join(lib, 'Developer', 'Xcode', 'DerivedData');
  await put(p.join(derived, 'Fixture', 'build'));
  await put(p.join(lib, 'Developer', 'Xcode', 'Archives', 'fixture'));
  await put(p.join(lib, 'Logs', 'com.apple.dt.Xcode', 'fixture.log'));
  await put(p.join(lib, 'Group Containers', 'ABCD123456.com.apple.dt.Xcode', 'fixture'));
  const image = p.join(lib, 'Containers', 'com.docker.docker', 'Data', 'Docker.raw');
  await put(image);
  await put(p.join(home, '.claude', 'projects', 'sessions.jsonl'), 'fixture');
  await mkdir(native(p.join(lib, 'Caches')), { recursive: true });
  await symlink(native(derived), native(p.join(lib, 'Caches', 'com.apple.dt.Xcode')), process.platform === 'win32' ? 'junction' : 'dir');
  const originalDu = ctx.du;
  ctx.du = async (path, opts) => {
    const out = await originalDu(path, opts);
    return path === p.join(lib, 'Containers', 'com.docker.docker') ? { ...out, truncated: true } : out;
  };

  const result = await usageDisk.run(ctx);
  const programs = result.inventory.programs;
  const xcode = programs.find(program => program.name === 'Xcode');
  assert.ok(xcode.installBytes > 0 && xcode.cacheBytes > 0 && xcode.logsBytes > 0 && xcode.dataBytes > 0);
  assert.equal(xcode.components.find(folder => folder.kind === 'cache').path, derived);
  assert.ok(xcode.components.some(folder => folder.path.includes('ABCD123456')));
  assert.equal(xcode.partial, true);
  assert.ok(!calls.includes(p.join(lib, 'Caches', 'com.apple.dt.Xcode')));
  const dockerDisk = programs.find(program => program.name === 'Docker');
  assert.equal(dockerDisk.partial, true);
  assert.ok(dockerDisk.dataBytes >= (await du(native(image))).bytes);
  assert.ok(!calls.includes(home));
  assert.ok(programs.some(program => program.name === 'Claude Code'));
  assert.ok(programs.every((program, i) => !i || program.bytes <= programs[i - 1].bytes));
  assert.equal(result.coverage[0].state, 'skipped');

  ctx.previousInventory = result.inventory;
  const count = calls.length;
  assert.equal((await usageDisk.run(ctx)).inventory, result.inventory);
  assert.equal(calls.length, count);
  t.mock.method(Date, 'now', () => result.inventory.at + day);
  assert.notEqual((await usageDisk.run(ctx)).inventory, result.inventory);
  assert.ok(calls.length > count);
});

test('Windows disk finds installed products and all three AppData locations', async t => {
  const { ctx, p, put } = await fixture(t, 'win32');
  const install = 'C:\\Program Files\\Fixture Vendor\\Fixture Studio';
  await put(p.join(install, 'fixture.exe'));
  await put(p.join(ctx.platform.appData, 'Fixture Vendor', 'Fixture Studio', 'settings'));
  await put(p.join(ctx.platform.localAppData, 'Fixture Studio', 'Cache', 'data'));
  await put(p.join(ctx.platform.localLowAppData, 'Fixture Studio', 'Logs', 'fixture.log'));
  ctx.run = async (cmd, args) => {
    assert.equal(cmd, 'powershell');
    assert.deepEqual(args, ['apps']);
    return ok(JSON.stringify([{ DisplayName: 'Fixture Studio', Publisher: 'Fixture Vendor', InstallLocation: install }]));
  };
  const { inventory } = await usageDisk.run(ctx);
  const program = inventory.programs.find(row => row.name === 'Fixture Studio');
  assert.ok(program.installBytes > 0 && program.cacheBytes > 0 && program.logsBytes > 0 && program.dataBytes > 0);
  assert.equal(program.partial, false);
  assert.ok(program.components.some(folder => folder.path.includes('LocalLow')));
  assert.ok(program.components.some(folder => folder.path.includes('Roaming')));
});

// Simulated Linux paths are mapped onto the host file system; on a Windows host that mapping does not hold. Linux CI runs it.
test('Linux disk finds native desktop launches, Flatpak storage, Snap archives, and XDG data',
  { skip: process.platform === 'win32' && 'simulated Linux paths need a POSIX host' }, async t => {
  const { ctx, home, p, put } = await fixture(t, 'linux');
  await put('/usr/share/applications/fixture.desktop', '[Desktop Entry]\nName=Fixture Studio\nExec=fixture %U\n[Desktop Action Other]\nExec=sh ignored\n');
  await put('/usr/lib/fixture/fixture');
  await put(p.join(ctx.platform.xdgConfig, 'fixture', 'settings'));
  await put(p.join(ctx.platform.xdgCache, 'fixture', 'data'));
  await put('/var/lib/flatpak/app/org.mozilla.firefox/current-data');
  await put(p.join(home, '.var', 'app', 'org.mozilla.firefox', 'data', 'fixture'));
  await put('/var/lib/snapd/snaps/chromium_123.snap');
  await put(p.join(home, 'snap', 'chromium', '123', 'fixture'));
  const { inventory } = await usageDisk.run(ctx);
  const native = inventory.programs.find(row => row.name === 'Fixture Studio');
  assert.ok(native.installBytes > 0 && native.cacheBytes > 0 && native.dataBytes > 0);
  const flatpak = inventory.programs.find(row => row.id === 'flatpak:org.mozilla.firefox');
  const snap = inventory.programs.find(row => row.id === 'snap:chromium');
  assert.ok(flatpak.installBytes > 0 && flatpak.dataBytes > 0);
  assert.ok(snap.installBytes > 0 && snap.dataBytes > 0);
});

for (const os of ['darwin', 'win32', 'linux']) {
  test(`${os} uses hub disk totals, refreshes pending sizes, and keeps local usage when the hub is unavailable`, async t => {
    const { ctx, p, home, put, calls } = await fixture(t, os);
    const windows = os === 'win32';
    await put(p.join(home, '.claude', 'fixture.txt'));
    ctx.run = async (command, args) => {
      if (!windows) return ok([row(51, 1, '/usr/bin/node agenthub.mjs', 10),
        row(52, 51, '/usr/bin/node fixture.mjs', 20, '0:01', '30:00')].join('\n'));
      if (args[0] === 'apps') return ok('[]');
      return ok(JSON.stringify([51, 52].map(pid => ({ ProcessId: pid, ParentProcessId: pid === 51 ? 4 : 51,
        Name: 'node.exe', CommandLine: 'node.exe agenthub.mjs', WorkingSetSize: 10 * MiB }))));
    };

    const measuredAt = Date.now();
    const app = appInventory('fixture-app', 'Fixture app', [52], { installBytes: 120, dataBytes: 348, partial: true, measuredAt });
    const pending = appInventory('fixture-pending', 'Pending app', [], { installBytes: null, dataBytes: null, measuring: true });
    let response = { ...hubInventory(51, app, pending), hub: { ...hubInventory(51).hub, measuring: true } };
    const { hub, requests } = fixtureHub(() => response);
    ctx.hub = hub;
    const disk = await usageDisk.run(ctx);
    const programs = disk.inventory.programs;
    const measured = programs.find(program => program.name === 'Fixture app (AgentHub)');
    const waiting = programs.find(program => program.name === 'Pending app (AgentHub)');
    const hubRow = programs.find(program => program.id === 'agenthub');
    assert.equal(hubCoverage(disk).state, 'ok');
    assert.ok(disk.inventory.partial);
    assert.equal(measured.bytes, 468);
    assert.equal(measured.installBytes, 120);
    assert.equal(measured.dataBytes, 348);
    assert.equal(measured.measuredAt, measuredAt);
    assert.equal(measured.partial, true);
    assert.match(measured.note, /at least/iu);
    assert.deepEqual(measured.components, [
      { kind: 'install', label: 'app', bytes: 120, path: null, partial: true },
      { kind: 'data', label: 'data', bytes: 348, path: null, partial: true },
    ]);
    const viewApp = { inventory: { 'usage-disk': disk.inventory } };
    assert.equal((await callTool(viewApp, agent, 'program', { id: measured.id })).disk.at, measuredAt);
    for (const program of [waiting, hubRow]) {
      assert.equal(program.bytes, null);
      assert.equal(program.installBytes, null);
      assert.equal(program.dataBytes, null);
      assert.equal(program.measuring, true);
      assert.equal(program.note, 'AgentHub is still measuring');
      assert.ok(program.components.every(component => component.bytes == null));
      assert.equal((await callTool(viewApp, owner, 'program', { id: program.id })).disk.at, null);
    }
    assert.equal((await usage.run(ctx)).inventory.programs.find(program => program.name === measured.name).id, measured.id);
    assert.deepEqual(requests, [appsRequest, appsRequest]);

    const localWalks = calls.length;
    assert.ok(localWalks > 0);
    response = hubInventory(51, { ...app, partial: false }, { ...pending, measuring: false, installBytes: 32, dataBytes: 0 });
    const refreshed = await usageDisk.run(ctx);
    assert.equal(calls.length, localWalks);
    assert.equal(refreshed.inventory.programs.find(program => program.id === hubRow.id).bytes, 42);
    const current = refreshed.inventory.programs.find(program => program.id === waiting.id);
    assert.equal(current.bytes, 32);
    assert.equal(current.dataBytes, 0);
    assert.equal(current.partial, false);
    assert.equal(current.measuring, false);
    assert.deepEqual(requests, [appsRequest, appsRequest, appsRequest]);

    for (const status of [null, 403, 404]) {
      const { hub: unavailable, requests: failedRequests } = fixtureHub(() => ({ message: 'Not available' }), status ?? 200);
      ctx.hub = status == null ? createHub(null) : unavailable;
      for (const check of [usage, usageDisk]) {
        ctx.previousInventory = refreshed.inventory;
        const result = await check.run(ctx);
        assert.equal(hubCoverage(result).state, 'unsupported');
        assert.equal(hubCoverage(result).note, 'Shown when Kempt runs inside AgentHub 0.2.43 or newer.');
        assert.ok(result.inventory.programs.length > 0);
        assert.ok(result.inventory.programs.every(program => program.id !== 'agenthub' && !program.id.startsWith('hub-app:')));
      }
      assert.deepEqual(failedRequests, status == null ? [] : [appsRequest, appsRequest]);
    }
    assert.equal(calls.length, localWalks);
  });
}

test('the app refreshes hub process rows through the hub client and hides pre-upgrade rows', async t => {
  const { root, home } = await fixture(t, 'darwin');
  const dataDir = join(root, 'data');
  createDataDir(dataDir);
  const at = Date.now();
  const local = { id: 'exe:fixture', name: 'Local tool', bytes: 11 };
  const hubRow = { id: 'hub-app:legacy-fixture', name: 'Old fixture (AgentHub)', bytes: 22, path: '/old/fixture/path' };
  for (const kind of ['usage', 'usage-disk']) {
    writeJson(join(dataDir, 'inventory', kind + '.json'), { at, total: 2, programs: [hubRow, local] });
  }
  let answered = true, canReadProcesses = true;
  const appRequests = [];
  const app = await startApp({ dataDir, port: 0, noSchedule: true, scanners: ['usage'], hubConfig,
    platform: platformInfo({}, 'darwin', home), fetchImpl: async (url, opts) => {
      if (!url.endsWith('/apps')) return Response.json({ ok: true });
      appRequests.push(opts.method);
      return answered ? Response.json(hubInventory(55, appInventory('fixture-current', 'Current fixture', [56]))) :
        Response.json({ message: 'No access' }, { status: 403 });
    }, runCommand: async () => canReadProcesses ? ok([
      row(54, 1, '/usr/bin/local-tool', 4), row(55, 1, '/usr/bin/node daemon.js', 20), row(56, 55, '/usr/bin/node run.js', 40, '0:01', '30:00'),
    ].join('\n')) : { code: 1 } });
  t.after(() => app.close());
  for (const kind of ['disk', 'memory']) {
    const stored = await callTool(app, owner, 'usage', { kind });
    assert.deepEqual(stored.programs, [local]);
    assert.equal(stored.total, 1);
  }
  assert.equal((await app.scan('usage')).ok, true);
  const updated = await callTool(app, owner, 'usage', { kind: 'memory' });
  const rowForApp = updated.programs.find(program => program.name === 'Current fixture (AgentHub)');
  assert.equal(rowForApp.bytes, 40 * MiB);
  assert.equal((await callTool(app, agent, 'program', { id: rowForApp.id })).memory.path, null);
  assert.deepEqual(appRequests, ['GET']);
  answered = false;
  canReadProcesses = false;
  await app.scan('usage');
  const stale = await callTool(app, owner, 'usage', { kind: 'memory' });
  assert.equal(stale.stale, true);
  assert.deepEqual(stale.programs.map(program => program.name), ['local-tool']);
  assert.deepEqual(appRequests, ['GET', 'GET']);
});

test('app tools serve Firefox site details only to the local owner and never persist them', async t => {
  const { home, root } = await fixture(t, 'darwin');
  const os = 'darwin';
  const base = '/Applications/Firefox.app/Contents/MacOS/firefox';
  const dataDir = join(root, 'data');
  const site = 'browsing-fixture.example';
  const options = { dataDir, port: 0, noSchedule: true, scanners: ['usage'], hubConfig: null, platform: platformInfo({}, os, home),
    runCommand: async cmd => cmd === 'ps' ? ok([row(45, 1, base, 80),
      row(46, 45, base + ' -contentproc webIsolated=https://child.' + site + ' tab', 143, '0:01', '30:00')].join('\n')) : ok('') };
  let app = await startApp(options);
  t.after(() => app.close());
  assert.equal((await callTool(app, owner, 'usage', { kind: 'memory' })).at, null);
  await app.scan('usage');
  const listed = await callTool(app, agent, 'usage', { kind: 'memory', limit: 1 });
  const id = listed.programs[0].id;
  assert.equal(listed.programs[0].browser.siteNote, 'Site details hidden');
  const firefox = (await callTool(app, owner, 'program', { id })).memory.browser;
  assert.deepEqual(firefox.sites, [{ site, bytes: 143 * MiB, processes: 1 }]);
  assert.equal(firefox.sitesTotal, 1);
  const forAgent = await callTool(app, agent, 'program', { id });
  assert.equal(forAgent.memory.browser.siteNote, 'Site details hidden');
  assert.equal(forAgent.memory.browser.sites, undefined);
  for (const who of [owner, agent]) {
    const inventory = await callTool(app, who, 'inventory', { check: 'usage' });
    assert.ok(!JSON.stringify(inventory).includes(site));
  }
  assert.ok(toolsFor(agent).some(tool => tool.name === 'usage' && tool.who === 'all'));
  assert.ok(toolsFor(agent).some(tool => tool.name === 'program' && tool.who === 'all'));
  await assert.rejects(callTool(app, agent, 'program', { id: 'bad' }), { code: 'not_found' });
  await assert.rejects(callTool(app, agent, 'usage', { kind: 'other' }), { code: 'invalid_argument' });
  for (const path of ['inventory', 'memo']) assert.ok(!(await readFile(join(dataDir, path, 'usage.json'), 'utf8')).includes(site));
  assert.ok(!JSON.stringify(app.status()).includes(site));
  await app.close();
  app = await startApp(options);
  assert.deepEqual((await callTool(app, owner, 'program', { id })).memory.browser.sites, []);
});

test('memory list rows carry at most 24 history points, ending with the newest', async () => {
  const { downsample } = await import('../src/usage-view.js');
  const series = Array.from({ length: 289 }, (_, i) => [i, i * 10]);
  const short = downsample(series, 24);
  assert.equal(short.length, 24);
  assert.deepEqual(short[0], [0, 0]);
  assert.deepEqual(short.at(-1), [288, 2880]);
  assert.deepEqual(downsample(series.slice(0, 5), 24), series.slice(0, 5));
  assert.deepEqual(downsample(undefined, 24), []);
});

test('the owner agents view carries every MCP prompt as copyable text with placeholders', async () => {
  const { promptTexts } = await import('../src/tools.js');
  const list = promptTexts();
  assert.deepEqual(list.map(p => p.name), ['kempt_start', 'kempt_session_start', 'kempt_before_install', 'kempt_session_end', 'kempt_health_review', 'kempt_work_tasks']);
  assert.ok(list.every(p => p.text.length > 40 && p.description));
  assert.match(list.find(p => p.name === 'kempt_before_install').text, /<ecosystem>.*<name>.*<version>/u);
  assert.doesNotMatch(list.map(p => p.text).join(' '), /undefined|\{\}/u);
});

test('programs say which one: scripts by project and file, macOS services by plain name', async () => {
  const { identity } = await import('../src/scan/usage-processes.js');
  const { platformInfo } = await import('../src/platform.js');
  const ctx = { platform: platformInfo({}, 'darwin', '/Users/someone') };
  const node = (script, extra = {}) => identity(ctx, { name: 'node', programPath: '/opt/homebrew/bin/node', script, ...extra });
  assert.equal(node('/Users/someone/code/shop/server/index.js').name, 'shop · index.js (node)');
  assert.equal(node('/Users/someone/apps/intercom-gator/0.1.59/bin/gator.js').name, 'intercom-gator 0.1.59 · gator.js (node)');
  assert.equal(node('build.mjs').name, 'build.mjs (node)');
  assert.notEqual(node('/a/one/x.js').id, node('/a/two/x.js').id);
  assert.equal(node(null).name, 'node');
  assert.equal(identity(ctx, { name: 'mds_stores', programPath: '/System/Library/x/mds_stores' }).name, 'Spotlight search (mds, corespotlightd)');
  assert.equal(identity(ctx, { name: 'corespotlightd', programPath: '/System/y' }).id, 'macos:spotlight');
  assert.equal(identity(ctx, { name: 'fseventsd', programPath: '/System/z' }).name, 'File change tracking (fseventsd)');
});

test('disk folders that do not fit into one run are measured in the next runs, data before program files', async t => {
  const { ctx, home, p, put, calls } = await fixture(t, 'darwin');
  const { limits } = await import('../src/scan/usage-disk.js');
  const saved = { ...limits };
  t.after(() => Object.assign(limits, saved));
  Object.assign(limits, { eachEntries: 4, maxEntries: 12 });
  const lib = p.join(home, 'Library');
  const plist = (name, id) => '<?xml version="1.0"?><plist><dict><key>CFBundleName</key><string>' + name +
    '</string><key>CFBundleIdentifier</key><string>' + id + '</string></dict></plist>';
  for (const [name, id] of [['Alpha', 'com.fixture.alpha'], ['Beta', 'com.fixture.beta'], ['Gamma', 'com.fixture.gamma']]) {
    const app = p.join(home, 'Applications', name + '.app');
    await put(p.join(app, 'Contents', 'Info.plist'), plist(name, id));
    for (const f of ['a', 'b', 'c', 'd', 'e']) await put(p.join(app, 'Contents', 'MacOS', f));
    await put(p.join(lib, 'Application Support', name, 'profile'), 'x'.repeat(5000));
  }
  // Program folders stand for big app bundles: each one uses its whole entry allowance.
  const originalDu = ctx.du;
  ctx.du = async (path, opts) => {
    const out = await originalDu(path, opts);
    return path.endsWith('.app') ? { ...out, entries: opts.maxEntries } : out;
  };
  let memo = {};
  ctx.memo = { get: k => memo[k], set: (k, v) => { memo[k] = v; }, all: () => memo, replace: m => { memo = m; } };
  const first = (await usageDisk.run(ctx)).inventory;
  assert.ok(memo.localDisk.pending > 0, 'some folders wait for the next run');
  // Data folders came first: every program's profile is already counted.
  for (const name of ['Alpha', 'Beta', 'Gamma']) assert.ok(first.programs.find(row => row.name === name)?.dataBytes >= 5000, name);
  let runs = 1;
  while (memo.localDisk.pending && runs < 10) { await usageDisk.run(ctx); runs++; }
  assert.equal(memo.localDisk.pending, undefined);
  const done = memo.localDisk.programs;
  for (const name of ['Alpha', 'Beta', 'Gamma']) assert.ok(done.find(row => row.name === name).installBytes > 0, name);
  // A finished picture is reused: no folder is measured again within the day.
  const count = calls.length;
  await usageDisk.run(ctx);
  assert.equal(calls.length, count);
});
