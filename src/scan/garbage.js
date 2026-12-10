import { lstat, realpath } from 'node:fs/promises';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { findingId } from '../findings.js';
import { bytesLabel, dateLabel, pathLabel } from '../finding-text.js';
import { canonicalPathMatches, overlaps, within } from '../path-scope.js';
import { holdingVolumeAt, quarantineName, volumeAt } from '../volumes.js';

const day = 24 * 3600_000;
const large = 50 * 1024 ** 2;
const quarantine = { id: 'quarantine', label: 'Set aside', safe: true };
const ignoredDiscovery = new Set(['node_modules', 'target', 'build', 'dist', '__pycache__', 'venv', 'DerivedData', 'vendor', 'Pods']);
const manifests = new Map([
  ['package.json', 'js'], ['deno.json', 'js'], ['deno.jsonc', 'js'],
  ['Cargo.toml', 'cargo'], ['go.mod', 'go'], ['pyproject.toml', 'python'],
  ['setup.py', 'python'], ['setup.cfg', 'python'], ['requirements.txt', 'python'], ['Pipfile', 'python'],
  ['build.gradle', 'gradle'], ['build.gradle.kts', 'gradle'], ['settings.gradle', 'gradle'], ['settings.gradle.kts', 'gradle'],
  ['pom.xml', 'maven'], ['Package.swift', 'swift'], ['CMakeLists.txt', 'cmake'], ['Gemfile', 'ruby'],
  ['composer.json', 'php'], ['pubspec.yaml', 'dart'], ['mix.exs', 'elixir'],
]);
const jsOutputs = ['node_modules', '.next', '.nuxt', '.turbo', '.parcel-cache', '.svelte-kit'];
const pythonOutputs = ['__pycache__', '.pytest_cache', '.mypy_cache', '.ruff_cache'];
const rotation = /\.log\.(?:\d+(?:\.gz)?|gz)$/iu;
const knownLog = /\.(?:log|out|err|txt)$/iu;
const display = path => basename(path).replace(/[\x00-\x1f\x7f]/gu, '').slice(0, 52) || 'a project';
const systemFolders = {
  win32: new Set(['windows', 'program files', 'program files (x86)', 'programdata', 'recovery',
    'system volume information', '$recycle.bin', 'windowsimagebackup']),
  darwin: new Set(['system', 'library', 'private', 'backups.backupdb', 'mobilebackups']),
  linux: new Set(['boot', 'dev', 'etc', 'proc', 'run', 'sys', 'usr', 'var', 'lost+found']),
};
const backupFolders = new Set(['backups.backupdb', 'windowsimagebackup', 'system volume information', '.snapshots']);

async function pathStat(path) {
  try { return await lstat(path); } catch { return null; }
}

function cleanPaths(platform, dataDir, quarantined, neverTouch, { mountRows, excluded }) {
  const hidden = [...neverTouch, dataDir ?? join(platform.home, '.intercom-kempt'), ...quarantined.flatMap(item => item.paths ?? [])];
  const { os } = platform;
  const mounts = new Set([...excluded, ...mountRows.map(drive => drive.mount)]);
  const nestedMount = (root, path) => mounts.has(path) && !within(path, root, os);
  const protectedDirectory = path => {
    let parent = path;
    for (;;) {
      if (backupFolders.has(basename(parent).toLowerCase()) || basename(parent).toLowerCase() === quarantineName) return true;
      if (dirname(parent) === parent) return false;
      const mount = mountRows.find(drive => drive.mount === dirname(parent));
      if (mount && !mount.system && systemFolders[os].has(basename(parent).toLowerCase())) return true;
      parent = dirname(parent);
    }
  };
  const excludedPath = path => {
    const drive = volumeAt(mountRows, path, os);
    return !!(drive && (drive.backup || !drive.system && drive.scan !== true)) ||
      excluded.some(mount => within(mount, path, os) && (!drive || mount.length > drive.mount.length));
  };
  return {
    os,
    incomplete: 0,
    nestedMount,
    readOnly: path => holdingVolumeAt(mountRows, path, os)?.readOnly === true,
    skip: path => hidden.some(root => within(root, path, os)) || excludedPath(path) || protectedDirectory(path),
    protect: path => hidden.some(root => overlaps(root, path, os)) || excludedPath(path) || protectedDirectory(path) ||
      [...mounts].some(mount => mount !== path && within(path, mount, os)),
  };
}

function cachePaths(p) {
  const home = p.home;
  const windows = p.os === 'win32';
  const mac = p.os === 'darwin';
  const local = p.localAppData ?? join(home, 'AppData', 'Local');
  const userCache = windows ? local : mac ? (p.caches ?? join(home, 'Library', 'Caches')) : p.xdgCache;
  const pnpm = windows ? join(local, 'pnpm') : mac ? join(home, 'Library', 'pnpm') : join(p.xdgData, 'pnpm');
  const npm = windows ? join(local, 'npm-cache') : join(home, '.npm');
  const yarn1 = windows ? join(local, 'Yarn', 'Cache') : join(userCache, mac ? 'Yarn' : 'yarn');
  const pip = windows ? join(local, 'pip', 'Cache') : join(userCache, 'pip');
  const poetry = windows ? join(local, 'pypoetry', 'Cache') : join(userCache, 'pypoetry');
  const electron = windows ? join(local, 'electron', 'Cache') : join(userCache, 'electron');
  const electronBuilder = windows ? join(local, 'electron-builder', 'Cache') : join(userCache, 'electron-builder');
  return {
    npmLogs: [join(npm, '_logs'), join(home, '.npm', '_logs')],
    playwright: join(userCache, 'ms-playwright'),
    derivedData: mac ? join(home, 'Library', 'Developer', 'Xcode', 'DerivedData') : null,
    userLogs: windows ? [join(local, 'Logs')] : mac ? [join(home, 'Library', 'Logs')] : [join(p.xdgState ?? join(home, '.local', 'state'), 'logs'), join(home, '.local', 'log')],
    editorData: windows ? (p.appData ?? join(home, 'AppData', 'Roaming')) : mac ? (p.appSupport ?? join(home, 'Library', 'Application Support')) : p.xdgConfig,
    caches: [
      ['npm', join(npm, '_cacache')], ['Yarn', yarn1], ['Yarn', join(home, '.yarn', 'berry', 'cache')], ['pnpm', join(pnpm, 'store')],
      ['Bun', join(home, '.bun', 'install', 'cache')], ['pip', pip], ['uv', windows ? join(local, 'uv', 'cache') : join(userCache, 'uv')],
      ['Poetry', join(poetry, 'artifacts')], ['Poetry', join(poetry, 'cache', 'repositories')],
      ['Cargo', join(home, '.cargo', 'registry', 'cache')], ['Cargo', join(home, '.cargo', 'git', 'db')],
      ['Go', join(userCache, 'go-build')], ['Gradle', join(home, '.gradle', 'caches')],
      ['Homebrew', !windows && join(userCache, 'Homebrew')],
      ['Electron', electron], ['Electron Builder', electronBuilder],
      ['Hugging Face', join(windows ? join(home, '.cache') : p.xdgCache, 'huggingface'), true],
      ['Hugging Face', join(home, '.cache', 'huggingface'), true],
    ].filter(([, path]) => path),
  };
}

const remaining = (deadline, cap) => Math.max(0, Math.min(cap, deadline - performance.now()));

function makeFinding(kind, key, title, detail, entries, { action = true, minimum = large, extra, fix } = {}) {
  const bytes = entries.reduce((sum, item) => sum + item.bytes, 0);
  if (!entries.length || bytes < minimum) return null;
  return { id: findingId('garbage', kind, key), kind, level: 'info', title, detail, bytes,
    paths: entries.slice(0, 50).map(item => item.path), pathsTotal: entries.length,
    expert: { ...extra, entries: entries.slice(0, 50), entriesTotal: entries.length }, fix,
    actions: action && entries.length <= 50 ? [quarantine] : [] };
}

async function safeRoot(path, policy) {
  if (policy.skip(path)) return null;
  const stats = await pathStat(path);
  if (!stats?.isDirectory()) return null;
  // Do not descend through an alias elsewhere in a configured path.
  const real = await realpath(path).catch(() => null);
  return canonicalPathMatches(path, real, policy.os) ? stats : null;
}

async function measure(ctx, policy, path, reason, deadline, { old = Infinity, log = false, largeCache = false } = {}) {
  if (!remaining(deadline, 1) || policy.protect(path)) return null;
  const st = await pathStat(path);
  if (!st || !(st.isDirectory() || st.isFile()) || st.mtimeMs > old) return null;
  // Walkers do not follow links within trees. Also reject an ancestor alias,
  // since cache paths can be assembled from configurable base directories.
  if (!canonicalPathMatches(path, await realpath(path).catch(() => null), policy.os)) return null;
  const size = await ctx.du(path, { strict: true, maxMs: remaining(deadline, largeCache ? 35_000 : 6000), maxEntries: largeCache ? 3_000_000 : 250_000 });
  if (size.truncated) policy.incomplete++;
  if (size.missing || size.truncated || size.newest > old) return null;
  if (st.isFile() && !log && !size.bytes) return null;
  return { path, bytes: size.bytes, newest: size.newest, reason };
}

function projectOutputNames(types) {
  const names = ['.venv', 'venv'];
  if (types.has('js')) names.push(...jsOutputs);
  if (types.has('python')) names.push(...pythonOutputs);
  if (types.has('cargo') || types.has('maven')) names.push('target');
  if (types.has('gradle')) names.push('.gradle', 'build');
  if (types.has('xcode')) names.push('DerivedData');
  return names;
}

function manifestType(name, dirent) {
  if (dirent.isFile()) return manifests.get(name) ??
    (/\.(?:csproj|fsproj|sln)$/iu.test(name) ? 'dotnet' : null);
  if (dirent.isDirectory() && name.endsWith('.xcodeproj')) return 'xcode';
  return null;
}

async function discover(ctx, policy, roots, driveRoots, deadline) {
  const projects = new Map();
  const pycache = new Set();
  const repos = new Set();
  const logs = new Set();
  const driveCaches = new Set();
  const coverage = [];
  const homeSystemFolders = [ctx.platform.caches, ctx.platform.appData, ctx.platform.localAppData,
    join(ctx.platform.home, 'AppData'), join(ctx.platform.home, 'Library')];
  for (const root of roots) {
    if (ctx.signal?.aborted || !remaining(deadline, 1)) {
      coverage.push({ area: 'space', source: root, state: 'skipped', note: 'This check reached its time limit.' });
      continue;
    }
    if (!await safeRoot(root, policy)) {
      coverage.push({ area: 'space', source: root, state: 'skipped', note: 'This folder could not be checked safely.' });
      continue;
    }
    let inaccessible = false;
    const result = await ctx.walk(root, ({ path, name, dirent }) => {
      if (policy.nestedMount(root, path) || policy.skip(path)) return 'skip';
      if (driveRoots.has(root) && dirent.isDirectory()) {
        // npm uses this layout even with a custom cache location.
        if (name === '_cacache') {
          driveCaches.add(path);
          return 'skip';
        }
        if (name === '.npm' || name.toLowerCase() === 'npm-cache') {
          driveCaches.add(join(path, '_cacache'));
          return 'skip';
        }
      }
      const type = manifestType(name, dirent);
      if (type) {
        const parent = dirname(path);
        if (!projects.has(parent)) projects.set(parent, new Set());
        projects.get(parent).add(type);
      }
      if (dirent.isDirectory()) {
        if (name === '.git') repos.add(path);
        if (name === '__pycache__') pycache.add(path);
        if (name.startsWith('.') || ignoredDiscovery.has(name) || homeSystemFolders.includes(path)) return 'skip';
      } else if (dirent.isFile() && rotation.test(name) && logs.size < 3000) logs.add(path);
    }, { maxDepth: 5, maxEntries: 260_000, maxMs: remaining(deadline, 24_000), onError: () => { inaccessible = true; } });
    coverage.push({ area: 'space', source: root, state: result.truncated || inaccessible ? 'skipped' : 'ok',
      note: result.truncated ? 'This folder reached the scan limit.' : inaccessible ? 'Some folders could not be opened.' : '' });
  }
  const nestedCaches = new Map();
  for (const path of pycache) {
    let parent = dirname(path);
    while (parent !== dirname(parent)) {
      if (projects.has(parent)) {
        if (projects.get(parent).has('python')) {
          if (!nestedCaches.has(parent)) nestedCaches.set(parent, []);
          nestedCaches.get(parent).push(path);
        }
        break;
      }
      parent = dirname(parent);
    }
  }
  return { projects, nestedCaches, repos, logs, driveCaches, coverage };
}

async function idleProject(ctx, policy, project, outputs, latest, deadline) {
  let active = false;
  const rootInfo = await pathStat(project);
  if (!rootInfo?.isDirectory()) return false;
  const children = new Set(outputs);
  const result = await ctx.walk(project, async ({ path, name, dirent }) => {
    if (children.has(path)) return 'skip';
    // Never use an excluded source tree as evidence that a project is idle.
    if (policy.skip(path)) { active = true; return 'stop'; }
    if (name === '.git' && dirent.isDirectory()) {
      for (const pointer of ['index', 'HEAD', join('logs', 'HEAD')]) {
        if ((await pathStat(join(path, pointer)))?.mtimeMs > latest) { active = true; return 'stop'; }
      }
      return 'skip';
    }
    if (dirent.isFile()) {
      const current = await pathStat(path);
      if (!current || current.mtimeMs > latest) { active = true; return 'stop'; }
    }
  }, { strict: true, maxDepth: 40, maxEntries: 65_000, maxMs: remaining(deadline, 2500) });
  if (result.truncated) policy.incomplete++;
  return !active && !result.truncated;
}

async function buildOutputs(ctx, policy, discovery, at, deadline, add) {
  const latest = at - 30 * day;
  for (const [project, types] of discovery.projects) {
    if (!remaining(deadline, 1) || ctx.signal?.aborted) return;
    if (policy.skip(project)) continue;
    const direct = [];
    for (const name of projectOutputNames(types)) {
      const path = join(project, name);
      const st = await pathStat(path);
      if (!st?.isDirectory()) continue;
      if ((name === '.venv' || name === 'venv') && !(await pathStat(join(path, 'pyvenv.cfg')))?.isFile()) continue;
      direct.push(path);
    }
    const paths = [...new Set([...direct, ...(discovery.nestedCaches.get(project) ?? [])])];
    if (!paths.length || !await idleProject(ctx, policy, project, paths, latest, deadline)) continue;
    const entries = [];
    for (const path of paths) {
      const entry = await measure(ctx, policy, path, 'Generated files in a project with no source changes for 30 days.', deadline,
        { old: at - 10 * 60_000 });
      if (entry) entries.push(entry);
    }
    add(makeFinding('build-output', project, 'Old build output in ' + display(project),
      'No source files have changed for at least 30 days. These generated files can be rebuilt.', entries, { extra: { project } }));
  }
}

async function shallowDirs(ctx, policy, root, deadline) {
  const dirs = [];
  if (root && remaining(deadline, 1) && await safeRoot(root, policy)) {
    const result = await ctx.walk(root, ({ path, dirent, name }) => {
      if (dirent.isDirectory() && !policy.protect(path)) dirs.push({ path, name });
      return 'skip';
    }, { maxDepth: 0, maxEntries: 4000, maxMs: remaining(deadline, 1500) });
    if (result.truncated) policy.incomplete++;
  }
  return dirs;
}

async function standaloneCaches(ctx, policy, cache, at, deadline, add) {
  const seen = new Set();
  for (const [name, path, deliberate] of cache.caches) {
    if (ctx.signal?.aborted || !remaining(deadline, 1)) return;
    if (seen.has(path)) continue;
    seen.add(path);
    const reason = deliberate ? 'Downloaded models may be in use or kept for offline work.' : 'This tool can download or rebuild these files again.';
    const entry = await measure(ctx, policy, path, reason, deadline, { largeCache: name === 'npm' });
    if (!entry) continue;
    const recentlyChanged = entry.newest > at - 10 * 60_000;
    add(makeFinding('cache', path, name + (deliberate ? ' model storage' : ' cache'), reason, [entry], { action: !deliberate && !recentlyChanged }));
  }
  const revisions = new Map();
  for (const dir of await shallowDirs(ctx, policy, cache.playwright, deadline)) {
    const m = /^(chromium(?:_headless_shell)?|firefox|webkit|ffmpeg|winldd)-(\d+)$/u.exec(dir.name);
    if (!m) continue;
    const [, browser, revision] = m;
    const group = revisions.get(browser) ?? [];
    group.push({ ...dir, revision: Number(revision) });
    revisions.set(browser, group);
  }
  for (const group of revisions.values()) {
    const newest = Math.max(...group.map(dir => dir.revision));
    for (const { path, revision } of group) {
      if (revision === newest) continue;
      const reason = 'A newer revision is installed. Older tests may still use this copy.';
      const entry = await measure(ctx, policy, path, reason, deadline);
      if (entry) add(makeFinding('cache', path, 'Older Playwright browser files', reason, [entry], { action: false }));
    }
  }
  for (const { path, name } of await shallowDirs(ctx, policy, cache.derivedData, deadline)) {
    if (!/^.+-[a-z]{12,}$/u.test(name)) continue;
    const reason = 'Xcode can rebuild these project files. They have been unchanged for at least 30 days.';
    const entry = await measure(ctx, policy, path, reason, deadline, { old: at - 30 * day });
    if (entry) add(makeFinding('build-output', path, 'Old Xcode build files in ' + display(path), reason, [entry]));
  }
}

async function logsAndHistory(ctx, policy, cache, discovery, at, deadline, add) {
  const logPaths = new Set(discovery.logs);
  for (const root of new Set([...cache.npmLogs, ...cache.userLogs])) {
    if (!remaining(deadline, 1) || !await safeRoot(root, policy)) continue;
    const result = await ctx.walk(root, ({ path, dirent, name }) => {
      if (policy.skip(path)) return 'skip';
      if (dirent.isFile() && (rotation.test(name) || knownLog.test(name)) && logPaths.size < 4000) logPaths.add(path);
    }, { maxDepth: 6, maxEntries: 8000, maxMs: remaining(deadline, 2000) });
    if (result.truncated) policy.incomplete++;
  }
  const entries = [];
  for (const path of logPaths) {
    const entry = await measure(ctx, policy, path, 'This log file has not changed for at least 30 days.', deadline, { old: at - 30 * day, log: true });
    if (entry) entries.push(entry);
  }
  add(makeFinding('log', 'logs', 'Old user logs', 'These log files have not changed for at least 30 days.', entries, { minimum: 0 }));

  const home = ctx.platform.home;
  for (const [name, root, maxDepth] of [
    ['Claude Code', join(home, '.claude', 'projects'), 1],
    ['Codex', join(home, '.codex', 'sessions'), 5],
  ]) {
    if (!remaining(deadline, 1) || !await safeRoot(root, policy)) continue;
    const sessions = [];
    let linked = false;
    const result = await ctx.walk(root, async ({ path, dirent, name: file, depth }) => {
      if (policy.skip(path)) return 'skip';
      if (!dirent.isFile() || !file.endsWith('.jsonl') || (name === 'Claude Code' && depth !== 1)) return;
      const entry = await measure(ctx, policy, path, 'This session file has not changed for at least 60 days.', deadline, { old: at - 60 * day });
      if (!entry) return;
      if (name === 'Claude Code' && await pathStat(path.slice(0, -6))) linked = true;
      sessions.push(entry);
    }, { maxDepth, maxEntries: 6000, maxMs: remaining(deadline, 4000) });
    if (result.truncated) policy.incomplete++;
    add(makeFinding('agent-history', root, 'Old ' + name + ' sessions', 'These session files have not changed for at least 60 days.', sessions,
      { action: name === 'Claude Code' && !linked }));
  }
}

async function missing(path) {
  try { await lstat(path); } catch (error) { return error.code === 'ENOENT' || error.code === 'ENOTDIR'; }
  return false;
}

function fileTarget(value) {
  try {
    const url = new URL(value);
    if (url.protocol !== 'file:' || (url.hostname && url.hostname !== 'localhost') || url.search || url.hash) return null;
    const path = fileURLToPath(url);
    return isAbsolute(path) && !path.includes('\0') ? path : null;
  } catch { return null; }
}

async function staleMetadata(ctx, policy, cache, discovery, deadline, add) {
  for (const editor of ['Cursor', 'Windsurf']) {
    const root = join(cache.editorData, editor, 'User', 'workspaceStorage');
    for (const { path } of await shallowDirs(ctx, policy, root, deadline)) {
      if (!remaining(deadline, 1)) return;
      const config = await ctx.readJson(join(path, 'workspace.json'), 8192);
      const target = fileTarget(config?.folder ?? config?.workspace);
      if (!target || !await missing(target)) continue;
      const reason = 'The editor saved settings for a workspace that is no longer there.';
      const entry = await measure(ctx, policy, path, reason, deadline);
      if (entry) add(makeFinding('cache', path, editor + ' data for a missing workspace', reason, [entry],
        { action: false, extra: { target } }));
    }
  }
  for (const git of discovery.repos) {
    if (!remaining(deadline, 1) || ctx.signal?.aborted) return;
    for (const { path } of await shallowDirs(ctx, policy, join(git, 'worktrees'), deadline)) {
      const value = (await ctx.readText(join(path, 'gitdir'), 8192))?.trim();
      if (!value || /[\0\r\n]/u.test(value)) continue;
      const target = isAbsolute(value) ? value : resolve(path, value);
      if (!await missing(target)) continue;
      const reason = 'Git remembers a working folder that is no longer there.';
      const entry = await measure(ctx, policy, path, reason, deadline);
      if (entry) add(makeFinding('build-output', path, 'Git record for a missing folder', reason, [entry],
        { action: false, minimum: 0, fix: 'From the repository, run git worktree prune.', extra: { target } }));
    }
  }
}

export default {
  id: 'garbage', title: 'Space', every: 6 * 3600_000,
  async run(ctx) {
    const at = Date.now();
    const started = performance.now();
    const deadline = started + 105_000;
    const { platform, settings } = ctx;
    const drives = await ctx.readDrives?.() ?? { mountRows: [], excluded: [], volumes: [] };
    const driveRoots = new Set(drives.mountRows.filter(drive => drive.scan === true && !drive.system &&
      drive.top === drive.mount).map(drive => drive.mount));
    const roots = [...new Set([...(settings.roots ?? []), platform.home, ...driveRoots].filter(isAbsolute).map(path => resolve(path)))];
    const policy = cleanPaths(platform, ctx.dataDir, ctx.quarantined?.() ?? [], settings.neverTouch ?? [], drives);
    const cache = cachePaths(platform);
    const findings = [];
    const add = finding => {
      if (!finding) return;
      const { entries, target } = finding.expert;
      const path = pathLabel(entries[0].path, platform.home);
      const date = dateLabel(Math.max(...entries.map(entry => entry.newest)), at);
      const places = path + (entries.length > 1 ? ' and ' + (entries.length - 1) + ' more' : '');
      const facts = [places, bytesLabel(finding.bytes), date && 'last changed ' + date,
        target && 'missing folder ' + pathLabel(target, platform.home)].filter(Boolean);
      finding.detail = facts.join(' · ') + '. ' + finding.detail;
      if (finding.paths.some(policy.readOnly)) {
        finding.actions = [];
        finding.detail += ' This drive is read-only.';
      }
      if (finding.actions.length) finding.detail += ' Set aside moves it to a folder you can restore from.';
      findings.push(finding);
    };
    const discovery = await discover(ctx, policy, roots, driveRoots, started + 35_000);
    const coverage = [...discovery.coverage];
    for (const drive of drives.volumes.filter(drive => !drive.system && drive.scan !== true)) {
      const note = drive.backup ? 'This drive is used for backups.' :
        drive.ambiguous ? 'Kempt could not tell this drive apart from another connected drive.' :
          drive.scan === null ? 'Choose whether Kempt should scan this drive.' : 'Space scanning is off for this drive.';
      coverage.push({ area: 'space', source: drive.label, state: 'skipped', note });
    }
    if (drives.excluded.length) coverage.push({ area: 'space', source: 'Other mounts', state: 'unsupported',
      note: 'Kempt skips network shares and system mounts.' });
    for (const path of discovery.driveCaches) {
      if (remaining(deadline, 1) && !policy.protect(path) && await safeRoot(path, policy) &&
          (await pathStat(join(path, 'content-v2')))?.isDirectory()) cache.caches.push(['npm', path]);
    }
    const check = async (source, allowance, find) => {
      const until = Math.min(deadline, performance.now() + allowance);
      const before = policy.incomplete;
      if (!ctx.signal?.aborted && remaining(until, 1)) await find(until);
      const complete = remaining(until, 1) && !ctx.signal?.aborted && before === policy.incomplete;
      coverage.push({ area: 'space', source, state: complete ? 'ok' : 'skipped', note: complete ? '' : 'Some items could not be fully checked.' });
    };
    await check('Logs and sessions', 16_000, until => logsAndHistory(ctx, policy, cache, discovery, at, until, add));
    await check('Editor and Git records', 10_000, until => staleMetadata(ctx, policy, cache, discovery, until, add));
    await check('Tool caches', 40_000, until => standaloneCaches(ctx, policy, cache, at, until, add));
    await check('Build output', 105_000, until => buildOutputs(ctx, policy, discovery, at, until, add));
    return { findings, inventory: { at, projects: discovery.projects.size, candidates: findings.length },
      coverage };
  },
};
