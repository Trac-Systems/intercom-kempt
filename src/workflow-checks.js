import { advisoryEvidence } from './intel/advisories.js';
import { basename } from 'node:path';
import { hasPrivateText, hasSecretArguments, safeInventory } from './agent-read.js';
import { describeServer, parseSpec } from './scan/agents.js';
import { lockParser } from './scan/package-inventory/parsers.js';
import { within, overlaps } from './path-scope.js';
import { fullPath, inspectWorkspacePath, workspaceError } from './workspace-paths.js';
import { reviewGit } from './git-review.js';
import { packageName } from './intel/versions.js';

const verdict = (reasons, stop = false) => ({ verdict: stop ? 'stop' : reasons.length ? 'careful' : 'ok', reasons });

export async function checkPath({ ctx, quarantine, registrations }, { path: input, intent }, caller) {
  const path = fullPath(input, ctx.platform.os);
  const quarantined = quarantine.list().some(item => item.paths.some(original => overlaps(original, path, ctx.platform.os)));
  if (quarantined) return verdict(['This path overlaps an item that Kempt has set aside.'], true);
  let checked;
  try { checked = await inspectWorkspacePath(ctx, path, { allowMissing: true, allowRoot: true }); }
  catch (error) {
    if (!error.reason) throw error;
    return verdict([error.message], error.reason !== 'unavailable' && error.reason !== 'missing');
  }
  const reasons = [];
  let stop = false;
  const other = registrations.overlapping(path, caller, ctx);
  if (other.length) {
    const names = [...new Set(other.map(item => item.agent))].slice(0, 5);
    reasons.push('This path overlaps work registered by ' + names.join(', ') + '.');
    stop = intent !== 'modify';
  }
  const [open, git] = await Promise.all([
    checked.stat ? quarantine.checkInUse(checked.target, checked.stat.isDirectory(), 2000).then(() => null, error => error.message) : null,
    reviewGit(ctx, checked),
  ]);
  if (open) reasons.push(open);
  if (open === 'This item is in use.') stop ||= intent !== 'modify';
  if (git === 'changed') {
    reasons.push('This Git worktree has uncommitted changes or files Git has not recorded.');
    stop ||= intent !== 'modify';
  } else if (git === 'unavailable') {
    reasons.push('Kempt could not verify the Git worktree.');
  }
  if (!checked.stat && intent !== 'modify') reasons.push('No item exists at this path.');
  return verdict(reasons, stop);
}

function runnerPackages(command, args) {
  const base = basename(command.replaceAll('\\', '/')).replace(/\.(exe|cmd|bat|ps1)$/iu, '').toLowerCase();
  const described = describeServer('proposed', { command, args });
  const npm = base === 'npx' || base === 'npm' && args[0] === 'exec';
  const python = base === 'uvx' || base === 'uv' && args[0] === 'tool' && args[1] === 'run' || base === 'pipx' && args[0] === 'run';
  const values = [];
  if (npm || python) {
    const option = npm ? /^(?:-p|--package)(?:=(.*))?$/u : /^--(?:from|spec|with)(?:=(.*))?$/u;
    for (const [i, arg] of args.entries()) {
      if (arg === '--') break;
      const match = option.exec(arg);
      if (match) values.push(match[1] ?? args[i + 1] ?? '');
    }
    if (values.length) return { expected: true,
      packages: values.map(spec => parseSpec(npm ? 'npm' : 'PyPI', spec)) };
  }
  return { expected: npm || python || !!described.ecosystem,
    packages: described.package ? [described] : [] };
}

const wideFlags = /^(?:-A|--allow-all|--privileged|--dangerously-skip-permissions|--no-sandbox|--allow-(?:read|write|net|run|env)|--network=host|--net=host|--pid=host|--ipc=host|--listen=0\.0\.0\.0|--host=0\.0\.0\.0)$/u;
const fullAccess = /^(?:--allow-(?:read|write)=(?:\/|\*|[A-Za-z]:[\\/])(?:,|$)|--allow-net=(?:\*|0\.0\.0\.0|\[::\])(?:[, :]|$)|\/:|[A-Za-z]:[\\/]:)/u;

export function checkMcp(app, { command, args = [], env = [] }) {
  if (!command.trim() || /[\x00-\x1f\x7f]/u.test(command) || env.some(name => !/^[A-Za-z_][A-Za-z0-9_]*$/u.test(name))) {
    throw workspaceError('mcp-input', 'Enter a command and environment variable names without values.', 'invalid_argument');
  }
  if (hasSecretArguments([command]) || hasSecretArguments(args)) return verdict(['This command appears to pass a credential in its arguments.'], true);
  const reasons = [];
  let stop = false;
  if (args.some((arg, index) => wideFlags.test(arg) || fullAccess.test(arg) || /^(?:\/|[A-Za-z]:[\\/])$/u.test(arg) ||
    /^(?:--network|--net|--pid|--ipc)$/u.test(arg) && args[index + 1] === 'host' ||
    /^(?:--host|--listen)$/u.test(arg) && ['0.0.0.0', '::', '[::]'].includes(args[index + 1]) ||
    /(?:^|,)(?:source|src)=\/(?:,|$)/u.test(arg) || arg.includes('/var/run/docker.sock'))) {
    reasons.push('This command asks for broad access to files, programs or the network.');
  }

  const runner = runnerPackages(command, args);
  if (!runner.packages.length || runner.packages.some(item => !item.package)) {
    reasons.push(runner.expected ? 'Kempt could not identify every package this command would start.' : 'Kempt could not identify a package for this command.');
  }
  const packages = [];
  for (const spec of runner.packages) {
    const { ecosystem, package: rawName, version, pinned } = spec;
    if (!rawName || hasPrivateText(rawName) || hasPrivateText(version)) continue;
    const name = packageName(ecosystem, rawName);
    if (!name) continue;
    const advisories = app.intel.match(ecosystem, name, pinned ? version : null).filter(hit => !hit.withdrawn);
    const malicious = advisories.some(hit => hit.malicious);
    if (!pinned) reasons.push('The command does not use a fixed version of ' + name + '.');
    if (malicious) {
      reasons.push('A public report identifies ' + name + ' as harmful' + (pinned ? '.' : ' in at least one version.'));
      stop = true;
    } else if (advisories.length) reasons.push('There are safety reports for ' + name + '.');
    else if (!(app.inventory.packages?.entries ?? []).some(item => item.ecosystem === ecosystem && item.name === name &&
      (!pinned || item.version === version)) && !(app.inventory.agents?.servers ?? []).some(item => item.ecosystem === ecosystem &&
        item.package === name && (!pinned || item.version === version))) reasons.push('Kempt has no local record or safety report for ' + name + '.');
    const feed = app.intel.feed?.(ecosystem) ?? app.intel.status().feeds.find(item => item.name === ecosystem);
    if (!feed?.at || !feed.ok) reasons.push('The current safety list for ' + ecosystem + ' is unavailable.');
    packages.push({ ecosystem, name, version, pinned,
      advisoriesTotal: advisories.length, advisories: advisories.slice(0, 20).map(({ id, severity, url, malicious }) => safeInventory({ id, severity, url, malicious })) });
  }
  return { ...verdict([...new Set(reasons)], stop), packages };
}

export async function workdirContext(app, ctx, input) {
  const checked = await inspectWorkspacePath(ctx, input, { allowRoot: true, protectParent: false });
  if (!checked.stat.isDirectory()) throw workspaceError('not-directory', 'Choose a working folder.', 'invalid_argument');
  const workdir = checked.target;
  const withinWorkdir = path => within(workdir, path, ctx.platform.os);
  const all = app.store.list();
  const findings = all.flatMap(finding => {
    const paths = finding.paths.filter(withinWorkdir);
    if (!paths.length) return [];
    const { id, title, level, kind, detail } = finding;
    return [{ id, title, level, kind, detail, paths }];
  });
  const processes = all.filter(f => f.kind === 'leftover-process' && withinWorkdir(f.expert?.workdir)).map(f => ({
    id: f.id, title: f.title, pid: f.expert.pid, program: f.expert.program, workdir: f.expert.workdir, bytes: f.expert.rss,
  }));
  const items = app.registrations.list().filter(item => withinWorkdir(item.path));
  const volume = (app.inventory.vitals?.volumes ?? []).filter(item => within(item.mount, workdir, ctx.platform.os))
    .sort((a, b) => b.mount.length - a.mount.length)[0] ?? null;
  const lockfiles = [], advisories = [], checkedPackages = new Map();
  const deadline = performance.now() + 1800;
  let truncated = false;
  const walked = await ctx.walk(workdir, async ({ path, name, dirent }) => {
    if (performance.now() >= deadline || lockfiles.length >= 16 || advisories.length >= 100 || checkedPackages.size >= 5000) {
      truncated = true;
      return 'stop';
    }
    if (dirent.isDirectory() && ['.git', 'node_modules', 'target', 'vendor', '.venv', '.pnpm'].includes(name)) return 'skip';
    const parser = lockParser(name);
    if (!dirent.isDirectory() && (!dirent.isFile() || !parser)) return;
    let entry;
    try { entry = await inspectWorkspacePath(ctx, path, { protectParent: false }); }
    catch (error) {
      if (dirent.isDirectory()) return 'skip';
      truncated ||= error.reason === 'unavailable';
      return;
    }
    if (dirent.isDirectory()) return;
    if (entry.stat.size > 2n * 1024n ** 2n) { truncated = true; return; }
    const text = await ctx.readText(entry.target, 2 << 20);
    if (text === null) { truncated = true; return; }
    const packages = parser(text);
    if (!packages) { truncated = true; return; }
    lockfiles.push(path);
    for (const pkg of packages) {
      if (performance.now() >= deadline || advisories.length >= 100 || checkedPackages.size >= 5000) {
        truncated = true;
        return 'stop';
      }
      if (!pkg.version || hasPrivateText(pkg.name) || hasPrivateText(pkg.version)) continue;
      const key = JSON.stringify([pkg.ecosystem, pkg.name, pkg.version]);
      if (checkedPackages.has(key)) {
        const match = checkedPackages.get(key);
        if (match && !match.lockfiles.includes(path)) match.lockfiles.push(path);
        continue;
      }
      const issues = app.intel.match(pkg.ecosystem, pkg.name, pkg.version).filter(hit => !hit.withdrawn);
      const match = issues.length ? { ecosystem: pkg.ecosystem, name: pkg.name, version: pkg.version, lockfile: path, lockfiles: [path],
        reportsTotal: issues.length,
        reports: issues.slice(0, 20).map(({ id, severity, fixed, url }) => advisoryEvidence({ id, severity, fixed, url })) } : null;
      checkedPackages.set(key, match);
      if (match) advisories.push(match);
    }
  }, { maxDepth: 3, maxEntries: 1600, maxMs: 1800, onError: () => { truncated = true; } });
  return safeInventory({ workdir, findings: findings.slice(0, 200), packageAdvisories: advisories, lockfiles, registered: items.slice(0, 200),
    processes: processes.slice(0, 100), volume, vitalsAt: app.inventory.vitals?.at ?? null,
    truncated: truncated || advisories.some(row => row.reportsTotal > row.reports.length) || walked.truncated || findings.length > 200 || items.length > 200 || processes.length > 100 });
}
