import { dateLabel, pathLabel } from '../finding-text.js';
import { findingId } from '../findings.js';
import { lstat } from 'node:fs/promises';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { setImmediate as tick } from 'node:timers/promises';
import { inventoryPaths, pathRules } from './package-inventory/paths.js';
import { packageFindings } from './package-inventory/findings.js';
import {
  lockParser, parseCargoInstalls, parseNpmLock, parseNpmManifest, parsePnpmLock, parsePythonMetadata,
} from './package-inventory/parsers.js';

const MAX_MS = 60_000;
const MAX_ENTRIES = 120_000;
const MAX_OBSERVATIONS = 150_000;
const MAX_LOCK_BYTES = 16 * 1024 * 1024;
const MAX_METADATA = 128 * 1024;
const ECOSYSTEMS = ['npm', 'PyPI', 'crates.io', 'Go', 'Maven', 'NuGet', 'RubyGems', 'Packagist'];
const SOURCES = ['lockfile', 'global', 'site-packages'];
const EVIDENCE = ['checksum', 'declared', 'locked', 'installed'];
const MANIFESTS = new Set([
  'package.json', 'pyproject.toml', 'Pipfile', 'Cargo.toml', 'go.work', 'Gemfile', 'composer.json',
  'pom.xml', 'build.gradle', 'build.gradle.kts', 'settings.gradle', 'settings.gradle.kts',
]);
const IGNORED = new Set(['.git', '.hg', '.svn', '__pycache__', 'site-packages', 'dist-packages']);
const HIDDEN_ENV = new Set(['.venv', '.virtualenv', '.virtualenvs', '.envs', '.tox', '.nox', '.conda']);
const MANAGER_IGNORED = new Set(['pkgs', 'cache', 'bin', 'scripts', 'share', 'include', 'man', '__pycache__', '.git']);
const SOURCE_FILE = /^(?:readme|changelog)(?:\..*)?$|\.(?:[cm]?js|[cm]?ts|jsx|tsx|py|rs|go|rb|php|cs|fs|java|kts?|scala|swift|cpp|cc|c|h|md)$/iu;

function coverageRow(area, source, state, note) {
  return { area, source, state, note };
}

function newInventory() {
  const counts = keys => Object.fromEntries(keys.map(key => [key, 0]));
  return {
    packages: 0, projects: 0, byEcosystem: counts(ECOSYSTEMS),
    bySource: counts(SOURCES), byEvidence: counts(EVIDENCE),
  };
}

function coverageFor(source, counts, found) {
  const rows = [];
  if (found) rows.push(coverageRow('packages', source, 'ok', found + (found === 1 ? ' package entry read' : ' package entries read')));
  else if (counts.read) rows.push(coverageRow('packages', source, 'ok', 'No package entries found'));
  if (counts.denied) rows.push(coverageRow('packages', source, 'no-access', 'Some files or folders could not be read'));
  if (counts.unsupported) rows.push(coverageRow('packages', source, 'unsupported', 'Some files could not be used because of their size or format'));
  if (counts.skipped) rows.push(coverageRow('packages', source, 'skipped', 'Some paths were protected by your settings or were links'));
  if (!rows.length) rows.push(coverageRow('packages', source, 'not-found', 'No matching files found'));
  return rows;
}

export async function scanPackages(ctx, {
  maxMs = MAX_MS, maxEntries = MAX_ENTRIES, maxObservations = MAX_OBSERVATIONS,
  system = ctx.platform.os === process.platform,
  env = system ? process.env : {},
  now = Date.now(),
} = {}) {
  const timeout = AbortSignal.timeout(maxMs);
  const signal = ctx.signal ? AbortSignal.any([ctx.signal, timeout]) : timeout;
  const deadline = performance.now() + maxMs;
  const rules = pathRules(ctx.platform.os, ctx.settings?.neverTouch ?? []);
  const paths = inventoryPaths(ctx.platform, { env, system, execPath: system ? process.execPath : undefined });
  const inventory = newInventory(), coverage = [];
  const sources = Object.fromEntries(SOURCES.map(source => [source, { read: 0, denied: 0, unsupported: 0, skipped: 0 }]));
  const projects = new Map(), packages = new Map(), environments = new Set(), recentSources = new Map();
  const checkedFiles = new Set(), checkedSites = new Set(), checkedGlobals = new Set(), visitedRoots = new Set();
  const parentStats = new Map();
  const findings = [];
  let entries = 0, truncated, matchTruncated = false;

  function stop() {
    if (ctx.signal?.aborted) truncated ??= 'The check was stopped';
    else if (timeout.aborted || performance.now() >= deadline) truncated ??= 'The check reached its time limit';
    else if (entries >= maxEntries) truncated ??= 'The check reached its file and folder limit';
    else if (inventory.packages >= maxObservations) truncated ??= 'The check reached its package limit';
    return Boolean(truncated);
  }

  function stopMatching() {
    if (!signal.aborted && performance.now() < deadline) return false;
    matchTruncated = true;
    return true;
  }

  async function stat(path) {
    try {
      const value = await lstat(path);
      return value.isSymbolicLink() ? { state: 'skipped' } : { value };
    } catch (error) {
      return { state: ['ENOENT', 'ENOTDIR'].includes(error.code) ? 'missing' : 'denied' };
    }
  }

  async function directory(path) {
    const key = rules.key(path);
    if (parentStats.has(key)) return parentStats.get(key);
    const parent = dirname(path);
    const prefix = parent === path ? null : await directory(parent);
    const result = prefix && !prefix.value?.isDirectory() ? prefix : await stat(path);
    if (parentStats.size < 12_000) parentStats.set(key, result);
    return result;
  }

  async function knownDirectory(path, source) {
    if (rules.excluded(path)) { sources[source].skipped++; return false; }
    const result = await directory(path);
    if (result.state === 'denied' || result.state === 'skipped') sources[source][result.state]++;
    return result.value?.isDirectory() ?? false;
  }

  async function walk(root, visit, maxDepth, source) {
    if (stop()) return;
    let used = 0;
    const result = await ctx.walk(root, async entry => {
      if (stop()) return 'stop';
      entries++;
      used++;
      return visit(entry);
    }, {
      maxDepth, maxEntries: maxEntries - entries, maxMs: Math.max(1, deadline - performance.now()), signal,
      onError: error => { if (['EACCES', 'EPERM'].includes(error.code)) sources[source].denied++; },
    });
    entries += Math.max(0, result.entries - used);
    if (result.truncated && !stop()) {
      truncated = result.reason === 'time' ? 'The check reached its time limit'
        : result.reason === 'entries' ? 'The check reached its file and folder limit' : 'The check was stopped';
    }
  }

  function addProject(root, at = 0) {
    const key = rules.key(root);
    const existing = projects.get(key);
    if (existing) existing.at = Math.max(existing.at, at);
    else projects.set(key, { at });
  }

  function observe(item, source, scope, path, stats) {
    const scopeKey = rules.key(scope);
    const key = JSON.stringify([scopeKey, item.ecosystem, item.name]);
    if (!packages.has(key)) {
      packages.set(key, {
        ecosystem: item.ecosystem, name: item.name, displayName: item.displayName, scope, scopeKey, observations: new Map(),
      });
    }
    const group = packages.get(key);
    const id = JSON.stringify([source, item.version]);
    const found = group.observations.get(id);
    if (found) {
      if (found.paths.size < 12) found.paths.add(path);
      if (EVIDENCE.indexOf(item.evidence) > EVIDENCE.indexOf(found.evidence)) {
        inventory.byEvidence[found.evidence]--;
        inventory.byEvidence[item.evidence]++;
        found.evidence = item.evidence;
        found.preferredPath = path;
        found.modifiedAt = stats.mtimeMs;
        found.size = stats.size;
      }
    } else {
      group.observations.set(id, {
        source, version: item.version, evidence: item.evidence, paths: new Set([path]), preferredPath: path, modifiedAt: stats.mtimeMs, size: stats.size,
      });
      inventory.packages++;
      inventory.bySource[source]++;
      inventory.byEcosystem[item.ecosystem]++;
      inventory.byEvidence[item.evidence]++;
    }
  }

  async function scanFile(path, scope, source, parse, { installed = false, prefix = false, parentKnown = false, project = false } = {}) {
    if (stop()) return;
    if (rules.excluded(path)) { sources[source].skipped++; return; }
    const key = rules.key(path);
    if (checkedFiles.has(key)) return;
    checkedFiles.add(key);
    if (!parentKnown && !await knownDirectory(dirname(path), source)) return;
    const result = await stat(path);
    const counts = sources[source];
    if (result.state === 'denied' || result.state === 'skipped') counts[result.state]++;
    const file = result.value;
    if (!file?.isFile()) return;
    if (project) addProject(scope, file.mtimeMs);
    if (!prefix && file.size > MAX_LOCK_BYTES) { counts.unsupported++; return; }
    const contents = await ctx.readText(path, prefix ? MAX_METADATA : MAX_LOCK_BYTES);
    if (contents === null) { counts.denied++; return; }
    let items;
    try { items = parse(contents); }
    catch { counts.unsupported++; return; }
    if (!items.length && prefix) { counts.unsupported++; return; }
    counts.read++;
    for (const [index, item] of items.entries()) {
      if ((index % 512 === 0 || inventory.packages >= maxObservations) && stop()) break;
      observe(installed ? { ...item, evidence: 'installed' } : item, source, scope, path, file);
    }
  }

  async function globalNpm(root, depth = 0, scope = root) {
    if (stop() || checkedGlobals.has(rules.key(root)) || !await knownDirectory(root, 'global')) return;
    checkedGlobals.add(rules.key(root));
    const nested = [];
    await walk(root, async ({ path, name, dirent, depth: within }) => {
      if (rules.excluded(path)) { sources.global.skipped++; return 'skip'; }
      if (!dirent.isDirectory() || name.startsWith('.')) return 'skip';
      if (within === 0 && name.startsWith('@')) return undefined;
      await scanFile(join(path, 'package.json'), scope, 'global', parseNpmManifest, { parentKnown: true });
      if (depth < 5) nested.push(join(path, 'node_modules'));
      return 'skip';
    }, 1, 'global');
    for (const child of nested) {
      if (stop()) break;
      await globalNpm(child, depth + 1, scope);
    }
  }

  async function managerNpm(root) {
    if (!await knownDirectory(root, 'global')) return;
    const children = [];
    await walk(root, ({ path, name, dirent }) => {
      if (rules.excluded(path)) { sources.global.skipped++; return 'skip'; }
      if (!dirent.isDirectory() || MANAGER_IGNORED.has(name.toLowerCase())) return 'skip';
      if (name === 'node_modules') { children.push(path); return 'skip'; }
    }, 5, 'global');
    for (const child of children) {
      if (stop()) break;
      await globalNpm(child);
    }
  }

  function projectFor(path) {
    let candidate = dirname(path);
    while (dirname(candidate) !== candidate) {
      if (projects.has(rules.key(candidate))) return candidate;
      candidate = dirname(candidate);
    }
    return path;
  }

  async function pythonSite(root, scope = root) {
    if (stop() || checkedSites.has(rules.key(root)) || !await knownDirectory(root, 'site-packages')) return;
    checkedSites.add(rules.key(root));
    const count = sources['site-packages'];
    count.read++;
    await walk(root, async ({ path, name, dirent }) => {
      if (rules.excluded(path)) { count.skipped++; return 'skip'; }
      if (dirent.isDirectory() && name.endsWith('.dist-info')) {
        await scanFile(join(path, 'METADATA'), scope, 'site-packages', parsePythonMetadata, { prefix: true, parentKnown: true });
      }
      return 'skip';
    }, 0, 'site-packages');
  }

  async function pythonEnvironments(root) {
    if (!await knownDirectory(root, 'site-packages')) return;
    if (/^(?:site|dist)-packages$/u.test(basename(root))) return pythonSite(root, projectFor(root));
    const sites = [];
    await walk(root, ({ path, name, dirent }) => {
      if (rules.excluded(path)) { sources['site-packages'].skipped++; return 'skip'; }
      if (!dirent.isDirectory() || MANAGER_IGNORED.has(name.toLowerCase())) return 'skip';
      if ((name.startsWith('.') && !HIDDEN_ENV.has(name)) || name === 'conda-meta') return 'skip';
      if (/^(?:site|dist)-packages$/u.test(name)) { sites.push(path); return 'skip'; }
    }, 7, 'site-packages');
    for (const site of sites) {
      if (stop()) break;
      await pythonSite(site, projectFor(site));
    }
  }

  async function discover(root) {
    if (stop() || !await knownDirectory(root, 'lockfile')) return;
    const key = rules.key(root);
    if (visitedRoots.has(key)) return;
    visitedRoots.add(key);
    await walk(root, async ({ path, name, dirent }) => {
      if (rules.excluded(path)) { sources.lockfile.skipped++; return 'skip'; }
      const parent = dirname(path);
      if (dirent.isDirectory()) {
        if (visitedRoots.has(rules.key(path))) return 'skip';
        const folded = ctx.platform.os === 'win32' ? name.toLowerCase() : name;
        if (folded === 'node_modules') {
          if (checkedGlobals.has(rules.key(path))) return 'skip';
          await scanFile(join(path, '.package-lock.json'), parent, 'lockfile', parseNpmLock, { installed: true, parentKnown: true, project: true });
          await scanFile(join(path, '.pnpm', 'lock.yaml'), parent, 'lockfile', parsePnpmLock, { installed: true, project: true });
          return 'skip';
        }
        if (HIDDEN_ENV.has(folded) || /^(venv|env|virtualenv)$/iu.test(name)) {
          environments.add(path);
          return 'skip';
        }
        if (/^(?:site|dist)-packages$/u.test(folded)) {
          environments.add(path);
          return 'skip';
        }
        if (IGNORED.has(folded) || name.startsWith('.') || (ctx.platform.os === 'darwin' && name === 'Library')
          || (ctx.platform.os === 'win32' && folded === 'appdata')) return 'skip';
      } else if (dirent.isFile()) {
        if (name === 'pyvenv.cfg') { environments.add(parent); return; }
        if (name === 'bun.lockb') { sources.lockfile.unsupported++; return; }
        const parser = lockParser(name);
        if (parser || MANIFESTS.has(name) || /\.(?:csproj|fsproj|vbproj|sln|gradle)$/iu.test(name)) {
          const info = await directory(parent);
          addProject(parent, info.value?.mtimeMs);
          if (parser) await scanFile(path, parent, 'lockfile', parser, { project: true, parentKnown: true });
          else {
            const metadata = await stat(path);
            if (metadata.value) addProject(parent, metadata.value.mtimeMs);
          }
        } else if (SOURCE_FILE.test(name) && !recentSources.has(parent)) {
          const info = await directory(parent);
          const directoryTime = info.value?.mtimeMs ?? 0;
          const at = directoryTime >= now - RECENT_PROJECT_MS ? directoryTime : (await stat(path)).value?.mtimeMs ?? 0;
          if (at >= now - RECENT_PROJECT_MS) recentSources.set(parent, at);
        }
      }
    }, 5, 'lockfile');
  }

  for (const root of paths.npm) { if (stop()) break; await globalNpm(root); }
  for (const root of paths.npmManagers) { if (stop()) break; await managerNpm(root); }
  for (const file of paths.cargo) { if (stop()) break; await scanFile(file, dirname(file), 'global', parseCargoInstalls); }
  const roots = [...new Set([...(ctx.settings?.roots ?? []), ctx.platform.home].filter(isAbsolute).map(path => resolve(path)))];
  for (const root of roots) { if (stop()) break; await discover(root); }
  for (const [directory, at] of recentSources) {
    for (let parent = directory; dirname(parent) !== parent; parent = dirname(parent)) {
      const project = projects.get(rules.key(parent));
      if (project) project.at = Math.max(project.at, at);
    }
  }
  for (const path of environments) {
    if (stop()) break;
    await pythonEnvironments(path);
  }
  for (const root of paths.python) { if (stop()) break; await pythonEnvironments(root); }
  inventory.projects = projects.size;
  inventory.entries = [];
  catalog: for (const group of packages.values()) {
    for (const item of group.observations.values()) {
      if (inventory.entries.length >= 5000) break catalog;
      inventory.entries.push({ ecosystem: group.ecosystem, name: group.name, version: item.version, scope: group.scope,
        path: item.preferredPath, source: item.source, evidence: item.evidence, modifiedAt: item.modifiedAt });
    }
  }
  inventory.entriesTruncated = inventory.entries.length < inventory.packages;
  if (inventory.entriesTruncated) coverage.push(coverageRow('packages', 'Inventory', 'skipped', 'The package list shows the first 5,000 entries.'));

  const cached = new Map();
  const lookup = (ecosystem, name, version) => {
    const key = JSON.stringify([ecosystem, name, version]);
    if (!cached.has(key)) cached.set(key, ctx.intel?.match(ecosystem, name, version) ?? []);
    return cached.get(key);
  };
  if (ctx.intel) {
    let checked = 0;
    const raw = [];
    for (const group of packages.values()) {
      if (checked++ % 128 === 0) await tick();
      if (stopMatching()) break;
      const project = projects.get(group.scopeKey);
      const touched = project?.at ?? 0;
      for (const f of packageFindings(group, now, lookup, stopMatching, ctx.platform)) raw.push({ f, touched, project: !!project });
    }
    findings.push(...summarise(raw, now, ctx.platform.home));
  }
  if (truncated) coverage.push(coverageRow('packages', 'projects', 'skipped', truncated));
  else coverage.push(coverageRow('packages', 'projects', projects.size ? 'ok' : 'not-found',
    projects.size ? projects.size + (projects.size === 1 ? ' project found' : ' projects found') : 'No projects found'));
  if (matchTruncated) coverage.push(coverageRow('packages', 'advisories', 'skipped', 'There was not enough time to check every package'));
  for (const source of SOURCES) coverage.push(...coverageFor(source, sources[source], inventory.bySource[source]));

  const feeds = new Map((ctx.intel?.status?.().feeds ?? []).map(feed => [feed.name, feed]));
  for (const name of ECOSYSTEMS) {
    const feed = feeds.get(name);
    coverage.push(coverageRow('packages', name, feed?.at ? 'ok' : 'skipped', feed?.at
      ? feed.ok ? 'Advisory list checked' : 'Earlier advisory list checked because the latest refresh failed'
      : 'advisory list not downloaded yet'));
  }
  return { findings, inventory, coverage };
}

const RECENT_PROJECT_MS = 90 * 24 * 3600_000;
const ACTIVE_MS = 30 * 24 * 3600_000;
const SEVERITY = ['critical', 'high', 'medium', 'low', 'unknown'];
const worst = list => list.map(a => SEVERITY.indexOf(a.severity)).filter(i => i >= 0).sort((a, b) => a - b)[0] ?? 4;

/**
 * Keep the list calm on a developer machine with hundreds of projects. Malicious packages and local indicators stay
 * one finding per place. Advisories become ONE finding per package across all recently active places (installed
 * tools count as active) when a high or critical issue is involved; every other advisory goes into two summary
 * notes (active projects, old projects) whose expert view lists the packages.
 */
export function summarise(raw, now, home) {
  const out = [], perPackage = new Map(), minorActive = new Map(), old = new Map();
  for (const { f, touched, project } of raw) {
    if (f.kind !== 'advisory') { out.push(f); continue; }
    const active = !project || touched >= now - ACTIVE_MS;
    const key = f.expert.ecosystem + '\0' + f.expert.name;
    const sev = worst(f.expert.advisories ?? []);
    const target = active ? (sev <= 1 ? perPackage : minorActive) : old;
    const e = target.get(key) ?? { ecosystem: f.expert.ecosystem, name: f.expert.name, places: [], advisories: new Map(), paths: new Set(), fixes: [], fixesTotal: 0, affected: [], sev: 4 };
    e.places.push(f.expert.scope);
    if (e.affected.length < 50) e.affected.push({ scope: f.expert.scope, versions: f.expert.versions.slice(0, 25), versionsTotal: f.expert.versionsTotal ?? f.expert.versions.length,
      modifiedAt: f.expert.modifiedAt, paths: f.paths, evidence: [...new Set(f.expert.advisories.flatMap(a => a.evidence ?? []))].slice(0, 4) });
    for (const a of f.expert.advisories ?? []) e.advisories.set(a.id, a);
    for (const p of f.paths) if (e.paths.size < 50) e.paths.add(p);
    if (f.fix) {
      e.fixesTotal++;
      if (e.fixes.length < 20) e.fixes.push({ place: f.expert.scope, fix: f.fix });
    }
    e.sev = Math.min(e.sev, sev);
    target.set(key, e);
  }
  const examples = e => e.affected.slice(0, 3).map(affected => {
    const versions = affected.versions.map(v => e.name + '@' + v).join(', ');
    const when = dateLabel(affected.modifiedAt, now);
    return versions + ' in ' + pathLabel(affected.scope, home) + (when ? ' (record changed ' + when + ')' : '');
  }).join(' · ');
  for (const e of perPackage.values()) {
    const advisories = [...e.advisories.values()];
    const first = e.name + '@' + e.affected[0].versions[0];
    out.push({
      id: findingId('packages', 'advisory', JSON.stringify(['pkg', e.ecosystem, e.name])), kind: 'advisory', level: 'warn',
      title: `Security problem in ${first}`.slice(0, 80),
      detail: examples(e) + (e.places.length > 3 ? ' and ' + (e.places.length - 3) + ' more places' : '') +
        '. ' + (advisories.length === 1 ? 'A published report describes the issue.' : advisories.length + ' published reports describe the issues.'),
      paths: [...e.paths],
      expert: { ecosystem: e.ecosystem, name: e.name, places: e.places.slice(0, 100), placesTotal: e.places.length, affected: e.affected, affectedTotal: e.places.length,
        fixes: e.fixes, fixesTotal: e.fixesTotal, advisoriesTotal: advisories.length, advisories: advisories.slice(0, 50).map(a => ({ id: a.id, severity: a.severity, summary: a.summary, fixed: a.fixed, fixedTotal: a.fixedTotal, versions: a.versions, versionsTotal: a.versionsTotal, url: a.url })) },
      fix: e.fixes[0] ? e.fixes[0].fix + (e.fixesTotal > 1 ? ` (and the same in ${e.fixesTotal - 1} more place${e.fixesTotal > 2 ? 's' : ''}; see expert details)` : '') : 'Update it to a fixed version.',
    });
  }
  const summary = (map, kindKey, title, detail) => {
    if (!map.size) return;
    const list = [...map.values()].sort((a, b) => a.sev - b.sev || b.places.length - a.places.length);
    const places = new Set(list.flatMap(e => e.places));
    out.push({ id: findingId('packages', 'advisory', kindKey), kind: 'advisory', level: 'info', title: title(list.length, places.size),
      detail: list.slice(0, 2).map(examples).join(' · ') + '. ' + detail,
      paths: [...new Set(list.flatMap(e => [...e.paths]))].slice(0, 50),
      expert: { packages: list.slice(0, 300).map(e => ({ ecosystem: e.ecosystem, name: e.name, worst: SEVERITY[e.sev], reports: e.advisories.size, places: e.places.length, affected: e.affected, affectedTotal: e.places.length, fixes: e.fixes, fixesTotal: e.fixesTotal })), total: list.length, places: places.size } });
  };
  summary(minorActive, 'summary-active-minor', (n, p) => `${n} package${n > 1 ? 's' : ''} in active projects with minor published issues`,
    'Medium or low severity only. Worth updating when you next work on these projects.');
  summary(old, 'summary-old', (n, p) => `${n} package${n > 1 ? 's' : ''} with published issues in ${p} older project${p > 1 ? 's' : ''}`,
    'Projects nobody has changed for 30 days. They only matter if you start them again: update first.');
  return out;
}

export default { id: 'packages', title: 'Packages', every: 12 * 3600_000, run: scanPackages };
