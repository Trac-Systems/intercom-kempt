import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, realpath, rm, symlink, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { loadScanners, makeContext, runScanner } from '../src/scan/index.js';
import { scanPackages } from '../src/scan/packages.js';
import {
  parseBunLock, parseCargoInstalls, parseCargoLock, parseComposerLock, parseGemfileLock,
  parseGoMod, parseGoSum, parseGradleLock, parseNpmLock, parseNpmManifest, parseNuGetLock,
  parsePipfileLock, parsePnpmLock, parsePoetryLock, parsePythonMetadata, parseRequirements,
  parseUvLock, parseYarnLock,
} from '../src/scan/package-inventory/parsers.js';

const keys = result => result.map(({ ecosystem, name, version, evidence }) => [ecosystem, name, version, evidence]);
const locked = (ecosystem, name, version) => [ecosystem, name, version, 'locked'];

test('npm v1, v2 and v3 lockfiles and shrinkwrap', () => {
  const v1 = {
    lockfileVersion: 1,
    dependencies: { widget: { version: '1.0.0', dependencies: { alias: { version: 'npm:@scope/real@2.0.0' } } } },
  };
  assert.deepEqual(keys(parseNpmLock(JSON.stringify(v1))), [
    locked('npm', 'widget', '1.0.0'), locked('npm', '@scope/real', '2.0.0'),
  ]);
  for (const lockfileVersion of [2, 3]) {
    const lock = {
      lockfileVersion,
      packages: {
        '': { name: 'project', version: '1.0.0' },
        'node_modules/widget': { version: '1.0.0' },
        'node_modules/alias': { name: '@scope/real', version: '2.0.0' },
        'node_modules/workspace': { link: true, resolved: 'workspace' },
        'workspace/node_modules/widget': { version: '3.0.0' },
      },
    };
    assert.deepEqual(keys(parseNpmLock(JSON.stringify(lock))), [
      locked('npm', 'widget', '1.0.0'), locked('npm', '@scope/real', '2.0.0'), locked('npm', 'widget', '3.0.0'),
    ]);
  }
  assert.throws(() => parseNpmLock('{"lockfileVersion":20}'), /Unsupported/u);
});

test('pnpm v6 through v9 lockfiles and both Yarn formats', () => {
  for (const version of ['6.0', '7.0', '8.0', '9.0']) {
    const pnpm = [
      "lockfileVersion: '" + version + "'",
      'importers:',
      '  .:',
      '    dependencies:',
      '      fake:',
      '        version: 1.0.0',
      'packages:',
      "  '/@sample/widget@1.2.3(peer@4.0.0)':",
      '    resolution: {integrity: fixture}',
      '  extra@3.0.0: {}',
      'snapshots:',
      '  extra@3.0.0: {}',
    ].join('\n');
    assert.deepEqual(keys(parsePnpmLock(pnpm)), [locked('npm', '@sample/widget', '1.2.3'), locked('npm', 'extra', '3.0.0')]);
  }
  const classic = [
    '# yarn lockfile v1',
    '"@sample/widget@^1.0.0", "@sample/widget@^1.2.0":',
    '  version "1.2.3"',
    '  dependencies:',
    '    other "^2.0.0"',
    '"alias@npm:@sample/real@^2":',
    '  version "2.0.0"',
  ].join('\n');
  assert.deepEqual(keys(parseYarnLock(classic)), [locked('npm', '@sample/widget', '1.2.3'), locked('npm', '@sample/real', '2.0.0')]);
  const berry = [
    '__metadata:',
    '  version: 8',
    '"alias@npm:widget@1.0.0":',
    '  version: 1.0.0',
    '  resolution: "widget@npm:1.0.0"',
    '"project@workspace:.":',
    '  version: 0.0.0-use.local',
    '  resolution: "project@workspace:."',
  ].join('\n');
  assert.deepEqual(keys(parseYarnLock(berry)), [locked('npm', 'widget', '1.0.0')]);
});

test('Bun JSONC and Python requirements, Poetry, uv, and Pipfile', () => {
  assert.deepEqual(keys(parseBunLock(`{
    // test lock
    "packages": { "alias": ["@sample/widget@1.0.0", "", {},], "workspace": ["workspace@workspace:.",], },
  }`)), [locked('npm', '@sample/widget', '1.0.0')]);
  assert.deepEqual(keys(parseRequirements([
    'Some.Widget[feature]==1.0 ; python_version >= "3.10"',
    'Some_Unpinned>=2',
    'Some_Wildcard==1.*',
    'some-direct @ https://example.test/source',
    '--extra-index-url https://example.test/',
    'more==3.0 ' + '\\',
    '  --hash=fixture',
  ].join('\n'))), [
    ['PyPI', 'some-widget', '1.0', 'declared'],
    ['PyPI', 'some-unpinned', null, 'declared'],
    ['PyPI', 'some-wildcard', null, 'declared'],
    ['PyPI', 'some-direct', null, 'declared'],
    ['PyPI', 'more', '3.0', 'declared'],
  ]);
  const poetry = [
    '[[package]]', 'name = "Some_Widget"', 'version = "1.2.0"',
    '[package.dependencies]', 'name = "unrelated"',
    '[[package]]', 'name = "local-package"', 'version = "1.0"',
    '[package.source]', 'type = "directory"', 'url = "../example"',
  ].join('\n');
  assert.deepEqual(keys(parsePoetryLock(poetry)), [locked('PyPI', 'some-widget', '1.2.0')]);
  const uv = [
    'version = 1',
    '[[package]]', 'name = "project"', 'version = "0.1.0"', 'source = { editable = "." }',
    '[[package]]', 'name = "file-name"', 'version = "2.0"', 'source = { registry = "https://example.test/simple" }',
  ].join('\n');
  assert.deepEqual(keys(parseUvLock(uv)), [locked('PyPI', 'file-name', '2.0')]);
  const pipfile = {
    _meta: { sources: [] }, default: { 'Some_Widget': { version: '==1.0' } },
    develop: { tool: { version: '*' } }, test: { fixture: { version: '==3.0' }, local: { path: '.' } },
  };
  assert.deepEqual(keys(parsePipfileLock(JSON.stringify(pipfile))), [
    locked('PyPI', 'some-widget', '1.0'), ['PyPI', 'tool', null, 'declared'], locked('PyPI', 'fixture', '3.0'),
  ]);
});

test('Cargo, Go, RubyGems, Composer, NuGet and Gradle lock formats', () => {
  const cargo = [
    'version = 4', '[[package]]', 'name = "crate_widget"', 'version = "1.2.3"',
    'source = "registry+https://example.test/index"',
  ].join('\n');
  assert.deepEqual(keys(parseCargoLock(cargo)), [locked('crates.io', 'crate-widget', '1.2.3')]);
  const goMod = [
    'module example.test/Project', 'go 1.22', 'require (',
    ' example.test/Widget/v2 v2.0.0 // indirect', ' example.test/local v1.0.0',
    ' example.test/old v0.2.0', ' example.test/exclude v1.1.0', ')',
    'replace example.test/local => ../local',
    'replace example.test/old v0.2.0 => example.test/new v1.0.0',
    'exclude example.test/exclude v1.1.0',
  ].join('\n');
  assert.deepEqual(keys(parseGoMod(goMod)), [locked('Go', 'example.test/Widget/v2', 'v2.0.0'), locked('Go', 'example.test/new', 'v1.0.0')]);
  assert.deepEqual(keys(parseGoSum('example.test/Widget/v2 v2.0.0/go.mod h1:fixture\n')), [
    ['Go', 'example.test/Widget/v2', 'v2.0.0', 'checksum'],
  ]);
  const gemfile = [
    'GIT', '  specs:', '    local (1.0.0)',
    'GEM', '  remote: https://example.test/', '  specs:',
    '    Widget (1.2.3-x86_64-linux-gnu)', '      dependency (~> 1.0)', 'PLATFORMS', '  ruby',
  ].join('\n');
  assert.deepEqual(keys(parseGemfileLock(gemfile)), [locked('RubyGems', 'Widget', '1.2.3')]);
  assert.deepEqual(keys(parseComposerLock(JSON.stringify({
    packages: [{ name: 'Vendor/Package', version: 'v1.2.3' }],
    'packages-dev': [{ name: 'Vendor/Tool', version: '2.3.4' }],
  }))), [locked('Packagist', 'vendor/package', 'v1.2.3'), locked('Packagist', 'vendor/tool', '2.3.4')]);
  assert.deepEqual(keys(parseNuGetLock(JSON.stringify({ dependencies: { net8: {
    'Some.Package': { type: 'Direct', requested: '[1.0, )', resolved: '1.2.3' },
    Project: { type: 'Project' },
  } } }))), [locked('NuGet', 'some.package', '1.2.3')]);
  assert.deepEqual(keys(parseGradleLock('org.example:artifact:5.0-rc1=classpath,runtime\nempty=test\n')), [
    locked('Maven', 'org.example:artifact', '5.0-rc1'),
  ]);
});

test('installed package metadata ignores unrelated fields and Python message bodies', () => {
  assert.deepEqual(keys(parseNpmManifest('{"name":"@sample/widget","version":"1.0.0","scripts":{"install":"ignored"}}')), [
    ['npm', '@sample/widget', '1.0.0', 'installed'],
  ]);
  assert.deepEqual(keys(parsePythonMetadata('Metadata-Version: 2.4\r\nName: Some_Widget\r\nVersion: 1.2.3\r\n\r\nVersion: 9.0')), [
    ['PyPI', 'some-widget', '1.2.3', 'installed'],
  ]);
  assert.deepEqual(parsePythonMetadata('Name: Widget\n\nVersion: 9.0\n'), []);
  assert.deepEqual(keys(parseCargoInstalls(JSON.stringify({ installs: {
    'tool 1.2.3 (registry+https://example.test/index)': {},
    'local 1.2.3 (path+file:///fixture)': {},
  } }))), [['crates.io', 'tool', '1.2.3', 'installed']]);
});

async function fixture(t) {
  const path = await mkdtemp(join(tmpdir(), 'kempt-packages-test-'));
  t.after(() => rm(path, { recursive: true, force: true }));
  return realpath(path);
}

async function put(file, contents) {
  await mkdir(dirname(file), { recursive: true });
  await writeFile(file, contents);
}

const lock = packages => JSON.stringify({
  lockfileVersion: 3,
  packages: Object.fromEntries(Object.entries(packages).map(([name, version]) => ['node_modules/' + name, { version }])),
});
const metadata = (name, version) => 'Metadata-Version: 2.4\nName: ' + name + '\nVersion: ' + version + '\n';
const hit = (id, severity = 'unknown', fixed = []) => ({ id, severity, fixed, source: 'osv', withdrawn: false, malicious: id.startsWith('MAL-') });

for (const os of ['win32', 'darwin', 'linux']) {
  test(os + ' paths inventory global npm, user Python, project environments and Cargo', async t => {
    const dir = await fixture(t);
    const home = join(dir, 'home');
    const project = join(home, 'projects', 'sample');
    const extra = join(dir, 'extra');
    const p = { os, home, appData: join(home, 'AppData', 'Roaming'), localAppData: join(home, 'AppData', 'Local') };
    const npm = os === 'win32' ? join(p.appData, 'npm', 'node_modules') : join(home, '.npm-global', 'lib', 'node_modules');
    const npmManager = os === 'win32' ? join(p.appData, 'nvm', 'v23.0.0', 'node_modules')
      : join(home, '.nvm', 'versions', 'node', 'v23.0.0', 'lib', 'node_modules');
    const python = {
      win32: join(p.appData, 'Python', 'Python312', 'site-packages'),
      darwin: join(home, 'Library', 'Python', '3.12', 'lib', 'python', 'site-packages'),
      linux: join(home, '.local', 'lib', 'python3.12', 'site-packages'),
    }[os];
    const projectSite = os === 'win32' ? join(project, '.venv', 'Lib', 'site-packages')
      : join(project, '.venv', 'lib', 'python3.12', 'site-packages');
    const baseConda = os === 'win32' ? join(home, '.conda', 'envs', 'sample', 'Lib', 'site-packages')
      : join(home, '.conda', 'envs', 'sample', 'lib', 'python3.12', 'site-packages');
    const ignored = os === 'darwin' ? 'Library' : os === 'win32' ? 'AppData' : '.private';
    const protectedDir = join(home, 'protected');
    const target = join(dir, 'external-project');
    await Promise.all([
      put(join(npm, '@sample', 'global', 'package.json'), '{"name":"@sample/global","version":"1.0.0"}'),
      put(join(npmManager, 'manager-test', 'package.json'), '{"name":"manager-test","version":"3.0.0"}'),
      put(join(python, 'global_py-2.0.dist-info', 'METADATA'), metadata('Global_Py', '2.0')),
      put(join(projectSite, 'mine-1.0.dist-info', 'METADATA'), metadata('mine', '1.0')),
      put(join(baseConda, 'conda_test-1.0.dist-info', 'METADATA'), metadata('conda-test', '1.0')),
      put(join(home, '.cargo', '.crates2.json'), '{"installs":{"widget 1.0.0 (registry+https://example.test/index)":{}}}'),
      put(join(project, 'npm-shrinkwrap.json'), lock({ sample: '1.0.0' })),
      put(join(project, 'node_modules', 'ignore', 'package-lock.json'), lock({ ignore: '1.0.0' })),
      put(join(project, 'node_modules', '.package-lock.json'), lock({ sample: '1.0.0' })),
      put(join(home, ignored, 'private-project', 'package-lock.json'), lock({ hidden: '1.0.0' })),
      put(join(protectedDir, 'package-lock.json'), lock({ protected: '1.0.0' })),
      put(join(target, 'package-lock.json'), lock({ linked: '1.0.0' })),
      put(join(extra, 'requirements-ci.txt'), 'unpinned>=2.0\n'),
    ]);
    await symlink(target, join(home, 'link'), 'dir');
    await symlink(target, join(home, 'explicit-link'), 'dir');

    const visits = [];
    const intel = {
      match(ecosystem, name, version) { visits.push([ecosystem, name, version]); return []; },
      status: () => ({ feeds: [{ name: 'npm', at: 1, ok: true }] }),
    };
    const ctx = makeContext({ platform: p, settings: { roots: [extra, join(home, 'explicit-link')], neverTouch: [protectedDir] }, intel });
    ctx.run = () => { throw new Error('Package inventory must not run a program'); };
    const result = await scanPackages(ctx, { system: false });
    assert.equal(result.inventory.projects, 2);
    assert.deepEqual(result.inventory.bySource, { lockfile: 2, global: 3, 'site-packages': 3 });
    assert.deepEqual(result.inventory.byEvidence, { checksum: 0, declared: 1, locked: 0, installed: 7 });
    assert.deepEqual(visits.map(v => v[1]).sort(), ['@sample/global', 'conda-test', 'global-py', 'manager-test', 'mine', 'sample', 'widget']);
    assert.ok(result.coverage.some(c => c.source === 'PyPI' && c.state === 'skipped' && c.note === 'advisory list not downloaded yet'));
    assert.ok(result.coverage.some(c => c.source === 'lockfile' && c.state === 'skipped'));
  });
}

test('normal scanner entry point groups advisories, keeps IDs stable, and levels match evidence', async t => {
  const home = await fixture(t);
  const recent = join(home, 'recent');
  const old = join(home, 'old');
  const edited = join(home, 'edited');
  const oldTime = new Date(Date.now() - 150 * 24 * 3600_000);
  const sample = 'widget';
  const recentLock = join(recent, 'package-lock.json'), oldLock = join(old, 'package-lock.json');
  await put(recentLock, lock({ [sample]: '1.0.0' }));
  await put(oldLock, lock({ [sample]: '1.0.0' }));
  await utimes(oldLock, oldTime, oldTime);
  await utimes(old, oldTime, oldTime);
  const editedLock = join(edited, 'package-lock.json');
  await put(editedLock, lock({ [sample]: '1.0.0' }));
  await put(join(edited, 'main.js'), '// fixture\n');
  await utimes(editedLock, oldTime, oldTime);
  await utimes(edited, oldTime, oldTime);
  await put(join(home, 'declared', 'requirements.txt'), 'py-sample==1.0\nunpinned>=2\n');
  await put(join(home, 'historical', 'go.sum'), 'example.test/widget v1.0.0 h1:fixture\n');
  const intel = {
    match(_ecosystem, name, version) {
      if (name === 'py-sample' || name === 'example.test/widget') return [hit('MAL-fixture')];
      if (name !== sample || version !== '1.0.0') return [];
      return [
        hit('MAL-fixture'), ...Array.from({ length: 40 }, (_, i) => hit('OSV-' + i, i ? 'low' : 'high', ['1.2.0'])),
        { ...hit('withdrawn'), withdrawn: true },
        { ...hit('IND-fixture'), source: 'indicator' },
      ];
    },
    status: () => ({ feeds: [{ name: 'npm', at: 1, ok: false }] }),
  };
  const ctx = makeContext({ platform: { os: 'linux', home }, settings: {}, intel });
  const [scanner] = await loadScanners(['packages']);
  assert.equal(scanner.every, 12 * 3600_000);
  // Keep the scanner's normal registry and normalization while injecting the fixture environment.
  const registered = { ...scanner, run: context => scanner.run(context, { system: false }) };
  const result = await runScanner(registered, ctx);
  assert.equal(result.ok, true);
  assert.equal(result.findings.length, 10); // advisories: one per package for active places + one summary for old projects
  const last = await runScanner(registered, ctx);
  assert.deepEqual(result.findings.map(f => f.id), last.findings.map(f => f.id));
  const recentMalicious = result.findings.find(f => f.kind === 'malicious-package' && f.expert.scope === recent);
  const oldMalicious = result.findings.find(f => f.kind === 'malicious-package' && f.expert.scope === old);
  assert.equal(recentMalicious.level, 'warn');
  assert.equal(oldMalicious.level, 'warn');
  assert.equal(result.findings.find(f => f.kind === 'malicious-package' && f.expert.scope === edited).level, 'warn');
  assert.equal(result.findings.find(f => f.expert.name === 'py-sample').level, 'warn');
  const checksum = result.findings.find(f => f.expert.name === 'example.test/widget');
  assert.equal(checksum.level, 'warn');
  assert.equal(checksum.fix, '');
  const advisory = result.findings.find(f => f.kind === 'advisory' && f.level === 'warn');
  assert.match(advisory.title, /^Security problem in widget@/u);
  assert.match(advisory.detail, /widget@[^ ]+ in ~\//u);
  assert.equal(advisory.expert.advisories.length, 40);
  assert.deepEqual(advisory.expert.places.sort(), [edited, recent].sort());
  assert.equal(advisory.fix, '');
  assert.match(advisory.expert.remediation, /^Run `npm install widget@1\.2\.0` in this project\. \(and the same in 1 more place/u);
  const oldSummary = result.findings.find(f => f.kind === 'advisory' && f.level === 'info');
  assert.equal(oldSummary.expert.total, 1);
  assert.equal(oldSummary.expert.packages[0].name, 'widget');
  assert.equal(result.findings.find(f => f.kind === 'indicator').level, 'warn');
});

test('entry, package and abort limits surface coverage', async t => {
  const home = await fixture(t);
  await put(join(home, 'project', 'package-lock.json'), lock({ one: '1.0.0', two: '1.0.0' }));
  const ctx = makeContext({ platform: { os: 'linux', home }, settings: {}, intel: null });
  const byEntry = await scanPackages(ctx, { system: false, maxEntries: 1 });
  assert.equal(byEntry.coverage.find(c => c.source === 'projects').state, 'skipped');
  const byPackage = await scanPackages(ctx, { system: false, maxObservations: 1 });
  assert.equal(byPackage.inventory.packages, 1);
  assert.match(byPackage.coverage.find(c => c.source === 'projects').note, /package limit/u);
  const stopped = await scanPackages({ ...ctx, signal: AbortSignal.abort() }, { system: false });
  assert.equal(stopped.inventory.packages, 0);
  assert.equal(stopped.coverage.find(c => c.source === 'projects').state, 'skipped');
});
