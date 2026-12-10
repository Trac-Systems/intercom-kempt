import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, realpath, rm, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { platformInfo } from '../src/platform.js';
import { makeContext, runScanner } from '../src/scan/index.js';
import garbage from '../src/scan/garbage.js';
import { du } from '../src/walk.js';

const day = 24 * 3600_000;

async function fixture(t, os = 'linux') {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'kempt-garbage-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const home = join(root, 'home');
  const projects = join(root, 'projects');
  await mkdir(home);
  await mkdir(projects);
  const old = new Date(Date.now() - 90 * day);
  const platform = platformInfo({}, os, home);
  // Size fixtures occupy a few blocks. Scale their measured allocation so the
  // production threshold can be tested without writing gigabytes of data.
  const ctx = makeContext({ platform, settings: { roots: [projects], neverTouch: [] } });
  ctx.du = async path => {
    const size = await du(path, { strict: true });
    const multiple = path.endsWith('small-output') ? 1 : 16_384;
    return { ...size, bytes: size.bytes * multiple };
  };
  ctx.quarantined = () => [];
  const file = async (path, contents = 'fixture\n', date = old) => {
    await mkdir(dirname(path), { recursive: true });
    // Give NTFS a non-resident file. Very small files can occupy zero data blocks.
    await writeFile(path, contents.padEnd(4096, ' '));
    await utimes(path, date, date);
    return path;
  };
  const tree = async (path, contents = 'fixture\n', date = old) => {
    await file(join(path, 'old-file'), contents, date);
    await utimes(path, date, date);
    return path;
  };
  return { root, home, projects, platform, ctx, file, tree, old };
}

test('build outputs require idle source and the right manifest, and group once per project', async t => {
  const f = await fixture(t);
  const js = join(f.projects, 'web');
  await f.file(join(js, 'package.json'), '{}');
  const modules = await f.tree(join(js, 'node_modules'));
  const next = await f.tree(join(js, '.next'));
  await f.tree(join(js, 'dist'));
  await f.tree(join(js, 'build'));

  const java = join(f.projects, 'java');
  await f.file(join(java, 'pom.xml'), '<project/>');
  const target = await f.tree(join(java, 'target'));
  await f.tree(join(java, 'build'));

  const py = join(f.projects, 'py');
  await f.file(join(py, 'pyproject.toml'));
  const venv = await f.tree(join(py, '.venv'));
  await f.file(join(venv, 'pyvenv.cfg'));
  await utimes(venv, f.old, f.old);
  await f.tree(join(py, 'venv'));
  const pycache = await f.tree(join(py, 'src', '__pycache__'));
  await f.file(join(py, 'src', 'module.py'));

  const active = join(f.projects, 'active');
  await f.file(join(active, 'Cargo.toml'));
  await f.tree(join(active, 'target'));
  await f.file(join(active, 'src', 'lib.rs'), 'fixture source', new Date());
  await f.tree(join(f.projects, 'no-manifest', 'node_modules'));

  const result = await runScanner(garbage, f.ctx);
  assert.equal(result.ok, true);
  assert.equal(result.findings.length, 3);
  assert.deepEqual(new Set(result.findings.find(item => item.expert.project === js).paths), new Set([modules, next]));
  assert.deepEqual(result.findings.find(item => item.expert.project === java).paths, [target]);
  assert.deepEqual(new Set(result.findings.find(item => item.expert.project === py).paths), new Set([venv, pycache]));
  for (const item of result.findings) {
    assert.equal(item.level, 'info');
    assert.equal(item.actions[0].id, 'quarantine');
    assert.ok(item.bytes >= 50 * 1024 ** 2);
    assert.ok(item.expert.entries.every(entry => entry.bytes > 0 && entry.reason));
  }
});

test('exclusions apply to candidate trees, caches, histories, and logs', async t => {
  const f = await fixture(t);
  const npm = await f.tree(join(f.home, '.npm', '_cacache'));
  const cargo = await f.tree(join(f.home, '.cargo', 'registry', 'cache'));
  const pip = await f.tree(join(f.platform.xdgCache, 'pip'));
  const model = await f.tree(join(f.home, '.cache', 'huggingface'));
  const logs = await f.file(join(f.home, '.npm', '_logs', 'old.log'));
  const claude = await f.file(join(f.home, '.claude', 'projects', 'project', 'old.jsonl'));
  await f.file(join(f.home, '.claude', 'projects', 'project', 'new.jsonl'), 'fixture', new Date());
  const codex = await f.file(join(f.home, '.codex', 'sessions', '2025', '12', '24', 'old.jsonl'));
  const worktreeRecord = await f.file(join(f.projects, 'repo', '.git', 'worktrees', 'past', 'gitdir'), join(f.root, 'missing', '.git'));
  const editorWorkspace = join(f.platform.xdgConfig, 'Cursor', 'User', 'workspaceStorage', 'random-id');
  await f.file(join(editorWorkspace, 'workspace.json'), JSON.stringify({ folder: pathToFileURL(join(f.root, 'deleted')).href }));
  const smallData = await f.tree(join(f.home, '.bun', 'install', 'cache'));
  const scaledDu = f.ctx.du;
  f.ctx.du = path => path === smallData || path === logs ? du(path, { strict: true }) : scaledDu(path);
  f.ctx.settings.neverTouch = [join(cargo, 'old-file')];
  f.ctx.quarantined = () => [{ paths: [pip] }];

  const { findings } = await runScanner(garbage, f.ctx);
  const forPath = path => findings.find(finding => finding.paths.includes(path));
  assert.equal(forPath(npm).actions[0].id, 'quarantine');
  assert.equal(forPath(cargo), undefined);
  assert.equal(forPath(pip), undefined);
  assert.equal(forPath(smallData), undefined);
  assert.deepEqual(forPath(model).actions, []);
  assert.equal(forPath(logs).kind, 'log');
  assert.ok(forPath(logs).bytes < 50 * 1024 ** 2);
  assert.equal(forPath(claude).actions[0].id, 'quarantine');
  assert.deepEqual(forPath(codex).actions, []);
  assert.equal(forPath(dirname(worktreeRecord)).fix, '');
  assert.match(forPath(dirname(worktreeRecord)).howTo, /git worktree prune --dry-run --verbose/u);
  assert.deepEqual(forPath(editorWorkspace).actions, []);
});

test('macOS uses its cache paths and ages global Xcode output', async t => {
  const f = await fixture(t, 'darwin');
  const brew = await f.tree(join(f.platform.caches, 'Homebrew'));
  const output = await f.tree(join(f.home, 'Library', 'Developer', 'Xcode', 'DerivedData', 'Sample-abcdefghijklmnopqrstuv'));
  const archived = await f.file(join(f.home, 'Library', 'Logs', 'Tool', 'log.txt'));
  const olderBrowser = await f.tree(join(f.platform.caches, 'ms-playwright', 'chromium-101'));
  const currentBrowser = await f.tree(join(f.platform.caches, 'ms-playwright', 'chromium-102'));
  const { findings } = await runScanner(garbage, f.ctx);
  const forPath = path => findings.find(finding => finding.paths.includes(path));
  assert.equal(forPath(brew).kind, 'cache');
  assert.equal(forPath(output).kind, 'build-output');
  assert.equal(forPath(archived).kind, 'log');
  assert.deepEqual(forPath(olderBrowser).actions, []);
  assert.equal(forPath(currentBrowser), undefined);
});

test('Windows uses local and roaming defaults with injected paths for npm, pnpm and uv', async t => {
  const f = await fixture(t, 'win32');
  const paths = [
    join(f.platform.localAppData, 'npm-cache', '_cacache'),
    join(f.platform.localAppData, 'Yarn', 'Cache'),
    join(f.platform.localAppData, 'pnpm', 'store'),
    join(f.platform.localAppData, 'uv', 'cache'),
  ];
  for (const path of paths) await f.tree(path);
  const logs = await f.file(join(f.platform.localAppData, 'npm-cache', '_logs', 'old.log'));
  const editorWorkspace = join(f.platform.appData, 'Cursor', 'User', 'workspaceStorage', 'random-id');
  await f.file(join(editorWorkspace, 'workspace.json'), JSON.stringify({ folder: pathToFileURL(join(f.root, 'deleted')).href }));
  const result = await runScanner(garbage, f.ctx);
  assert.equal(result.ok, true);
  for (const path of paths) assert.equal(result.findings.find(finding => finding.paths.includes(path))?.kind, 'cache');
  assert.equal(result.findings.find(finding => finding.paths.includes(logs))?.kind, 'log');
  assert.equal(result.findings.find(finding => finding.paths.includes(editorWorkspace))?.kind, 'cache');
});

for (const [os, protectedName] of [['darwin', 'Library'], ['linux', 'lost+found'], ['win32', 'System Volume Information']]) {
  test(os + ' scans only approved local drives and skips protected folders and nested mounts', async t => {
    const f = await fixture(t, os);
    const volume = async (label, properties = {}, parent = f.root) => {
      const mount = join(parent, label);
      await mkdir(mount, { recursive: true });
      return { label, mount, top: mount, connected: true, scan: true, ...properties };
    };
    const internal = await volume('Internal');
    const external = await volume('External', { external: true, scan: null });
    const readonly = await volume('Read-only', { readOnly: true });
    const backup = await volume('Backup', { backup: true, scan: false });
    const network = join(internal.mount, 'Network');
    const volumes = [internal, external, readonly, backup];
    f.ctx.readDrives = async () => ({ mountRows: volumes, volumes, excluded: [network] });
    async function project(root, name) {
      await f.file(join(root, name, 'package.json'), '{}');
      return f.tree(join(root, name, 'node_modules'));
    }
    const internalOutput = await project(internal.mount, 'project');
    const externalOutput = await project(external.mount, 'project');
    const readonlyOutput = await project(readonly.mount, 'project');
    const cache = join(external.mount, 'custom', 'npm-cache', '_cacache');
    await f.tree(join(cache, 'content-v2'));
    for (const root of [join(internal.mount, protectedName), join(internal.mount, '.kempt-quarantine'), network, backup.mount]) {
      await project(root, 'hidden-project');
    }
    f.ctx.settings.roots.push(network, external.mount);
    const before = await runScanner(garbage, f.ctx);
    assert.deepEqual(new Set(before.findings.flatMap(finding => finding.paths)), new Set([internalOutput, readonlyOutput]));
    assert.ok(before.coverage.some(c => c.source === 'External' && /Choose whether/u.test(c.note)));
    assert.ok(before.coverage.some(c => c.source === 'Backup' && /backups/u.test(c.note)));
    assert.ok(before.coverage.some(c => /Network shares|network shares/u.test(c.note)));
    assert.deepEqual(before.findings.find(finding => finding.paths.includes(readonlyOutput)).actions, []);

    external.scan = true;
    const after = await runScanner(garbage, f.ctx);
    assert.deepEqual(new Set(after.findings.flatMap(finding => finding.paths)),
      new Set([internalOutput, readonlyOutput, externalOutput, cache]));
    external.scan = false;
    assert.ok(!(await runScanner(garbage, f.ctx)).findings.some(finding => finding.paths.includes(cache)));
  });
}
