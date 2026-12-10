import { readlink } from 'node:fs/promises';
import { win32 } from 'node:path';
import { redactArgs } from '../secretlike.js';
import { listProcesses } from './processes.js';
import { AGENTS, browserName, cleanLabel, localPath, macBundle, pathFor, pathId, windowsProduct } from './usage-paths.js';
import { hubProgram, readHubUsage } from './usage-hub.js';
import { firefoxSite } from './usage-sites.js';

const runtimes = /^(?:node|nodejs|bun|deno|uv|python(?:\d+(?:\.\d+)?)?|ruby|java|dotnet|bash|dash|sh|zsh|env|pwsh|powershell|cmd)$/iu;
const tokenise = command => command.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/gu) ?? [];
const unquote = word => word?.replace(/^["']|["']$/gu, '');
const nameOf = word => win32.basename(word ?? '').replace(/\.(?:app|exe|cmd|cjs|mjs|js|bat|py)$/iu, '');
const entryPoint = spec => spec && !spec.startsWith('-') && !spec.includes('=') ? nameOf(spec).toLowerCase() : '';
const firefoxProcessTitle = /^(?:(?:Isolated |Privileged )?Web Content|Isolated Web Co|Privileged Cont(?:ent)?|Socket Process|RDD Process|Utility Process|GPU Process|Extension Process)(?=\s|$)/u;

function commandPath(raw, first, platform) {
  if (platform.os === 'darwin' && raw.startsWith('/')) {
    const bundle = macBundle(raw.split(/\s--?[^\s-]/u, 1)[0].split('/Contents/', 1)[0]);
    if (bundle && raw.startsWith(bundle + '/Contents/') && !/\s\//u.test(bundle)) {
      // BSD ps flattens argv, so the first word of an app path can end inside its name.
      return localPath(platform, first.startsWith(bundle + '/') ? first : bundle);
    }
  }
  return localPath(platform, first);
}

const firefoxRenderer = /^(?:--?remote(?:[Tt]ype|-type)=)?web(?:Isolated|COOP\+COEP)=/u;

function roleOf(name, args) {
  const role = args.find(arg => arg.startsWith('--type='))?.slice(7);
  if (role === 'gpu-process' || /(?:^|[ .-])gpu(?:$|[ .-])/iu.test(name) || args.includes('gpu')) return 'GPU';
  if (args.includes('--extension-process') || /^Extension(?:s| Process)?$/iu.test(name) ||
      args.includes('-contentproc') && args.some(arg => arg === 'extension' || /^--?remote(?:[Tt]ype|-type)=extension$/u.test(arg))) return 'extension';
  if (args.includes('--extensionHost') || args.includes('--type=extensionHost') || /extension host/iu.test(name)) return 'extension host';
  if (role === 'renderer' || /renderer|(?:^|\.)WebContent$|^(?:(?:Isolated |Privileged )?Web Content|Isolated Web Co|Privileged Cont(?:ent)?)$/iu.test(name) ||
      args.some(arg => firefoxRenderer.test(arg)) || args.includes('-contentproc') && args.includes('tab')) return 'renderer';
  if (/utility|networking|socket process/iu.test(name) || role === 'utility' || args.includes('socket')) return 'background service';
  if (/crashpad|crashreporter/iu.test(name)) return 'crash reporter';
  return null;
}

function processDetails(platform, row) {
  const { raw, executable, executablePath, flattened, ...fields } = row;
  const tokens = tokenise(raw);
  const first = unquote(tokens[0]) ?? '';
  const programPath = localPath(platform, executablePath) ?? commandPath(raw, first, platform);
  const name = cleanLabel(executable || firefoxProcessTitle.exec(raw)?.[0] || nameOf(programPath ?? first)) || 'Process';
  const args = redactArgs(tokens.slice(1), { flattened }).map(unquote);
  const role = roleOf(name, args);
  const script = runtimes.test(name) ? args.find((arg, index) => arg && !arg.startsWith('-') &&
    (index === 0 || args[index - 1] === '-m' || args[index - 1].startsWith('-'))) : null;
  const directAgent = AGENTS.find(agent => agent.executables.includes(name.toLowerCase()) ||
    agent.executables.includes(entryPoint(script)) || agent.id === 'agent:hermes' && /^hermes_cli\./u.test(script ?? ''));
  const linuxPackage = platform.os === 'linux' ? packageFromPath(programPath) ?? packageFromArgs(first, args) : null;
  const browser = browserName(name, macBundle(programPath) && pathFor(platform).basename(macBundle(programPath)), linuxPackage?.name);
  return { ...fields, name, programPath, role, directAgent, linuxPackage, browser, script: script ?? null,
    site: (role === 'renderer' && (!browser || browser === 'Firefox')) ? firefoxSite(args) : null };
}

const flatpakID = '[a-zA-Z0-9_-]+(?:\\.[a-zA-Z0-9_-]+){2,}';
const flatpakDir = new RegExp('/flatpak/app/(' + flatpakID + ')(?:/|$)', 'u');
const flatpakArg = new RegExp('^' + flatpakID + '$', 'u');
const flatpakScope = new RegExp('^app-flatpak-(' + flatpakID + ')-[0-9a-f]+\\.scope$', 'iu');
const packageFromPath = path => {
  const flatpak = flatpakDir.exec(path ?? '')?.[1];
  if (flatpak) return { id: 'flatpak:' + flatpak, name: flatpak };
  const snap = /^\/snap\/([a-z0-9][a-z0-9-]+)\/[^/]+(?:\/|$)/u.exec(path ?? '')?.[1];
  return snap ? { id: 'snap:' + snap, name: snap } : null;
};
function packageFromArgs(first, args) {
  const name = nameOf(first);
  if (name === 'flatpak' && args[0] === 'run') {
    const app = args.slice(1).find(arg => !arg.startsWith('-'));
    if (flatpakArg.test(app ?? '')) return { id: 'flatpak:' + app, name: app };
  }
  if (name === 'snap' && args[0] === 'run') {
    const app = /^[a-z0-9][a-z0-9-]+/u.exec(args[1] ?? '')?.[0];
    if (app) return { id: 'snap:' + app, name: app };
  }
  return null;
}

function linuxScope(text) {
  for (const line of (text ?? '').split('\n')) {
    const match = /(?:^|\/)user@\d+\.service\/(.+)$/u.exec(line);
    if (!match) continue;
    for (const unit of match[1].split('/').reverse()) {
      const decoded = unit.replace(/\\x2d/giu, '-');
      const flatpak = flatpakScope.exec(decoded)?.[1];
      if (flatpak) return { package: { id: 'flatpak:' + flatpak, name: flatpak } };
      const snap = /^snap\.([a-z0-9][a-z0-9-]+)\.[a-z0-9._-]+\.scope$/iu.exec(decoded)?.[1];
      if (snap) return { package: { id: 'snap:' + snap, name: snap } };
      if (/^(?!init\.scope$)[\w.@:-]{1,120}\.(?:service|scope)$/u.test(decoded) && cleanLabel(decoded)) return { unit: decoded };
    }
  }
  return {};
}

const owned = (ctx, row) => row.uid === (ctx.uid ?? process.getuid?.());
async function addLinuxEvidence(ctx, rows) {
  const fs = ctx.fs ?? { readlink };
  const selected = rows.filter(row => owned(ctx, row) && row.pid > 1).sort((a, b) => b.rss - a.rss);
  const end = performance.now() + 800;
  let index = 0;
  const workers = Array.from({ length: 4 }, async () => {
    while (index < Math.min(640, selected.length) && !ctx.signal?.aborted && performance.now() < end) {
      const row = selected[index++];
      const dir = '/proc/' + row.pid;
      // The executable link is read as metadata. Its target is never opened.
      let target;
      try { target = await fs.readlink(dir + '/exe'); } catch { /* the process may have exited */ }
      const exe = localPath(ctx.platform, target?.replace(/ \(deleted\)$/u, ''));
      if (exe) {
        row.programPath = exe;
        row.linuxPackage ??= packageFromPath(exe);
        row.directAgent ??= AGENTS.find(agent => agent.executables.includes(nameOf(exe)));
        row.browser ??= browserName(nameOf(exe), row.linuxPackage?.name);
      }
      if (!row.directAgent) {
        const scope = linuxScope(await ctx.readText(dir + '/cgroup', 8192));
        row.linuxPackage ??= scope.package;
        row.unit = scope.unit;
        row.browser ??= browserName(row.linuxPackage?.name);
      }
    }
  });
  await Promise.all(workers);
  return index < selected.length;
}

// macOS services people meet in Activity Monitor, with a plain name (the process name stays in brackets).
const MAC_SERVICES = [
  [/^(?:corespotlightd|mds|mds_stores|mdworker(?:_shared)?|mdsync|spotlightknowledged)$/u, 'macos:spotlight', 'Spotlight search', 'mds, corespotlightd'],
  [/^fseventsd$/u, 'macos:fseventsd', 'File change tracking'],
  [/^com\.apple\.Virtualization\.VirtualMachine$/u, 'macos:virtualization', 'Virtual machine'],
  [/^WindowServer$/u, 'macos:windowserver', 'Screen drawing'],
  [/^kernel_task$/u, 'macos:kernel', 'macOS kernel'],
  [/^(?:photoanalysisd|mediaanalysisd)$/u, 'macos:media-analysis', 'Photo and video analysis'],
  [/^(?:backupd|backupd-helper)$/u, 'macos:time-machine', 'Time Machine backup'],
  [/^(?:bird|cloudd|fileproviderd)$/u, 'macos:icloud', 'iCloud Drive sync'],
];
const FOLDER_WORDS = new Set(['bin', 'src', 'dist', 'lib', 'build', 'out', 'scripts', 'server', 'app', 'cli']);

/** A runtime (node, python, ...) running a script: name it after the script and the folder it belongs to. */
function scriptIdentity(platform, row) {
  if (!row.script || !runtimes.test(row.name)) return null;
  const path = pathFor(platform);
  const script = row.script;
  const absolute = path.isAbsolute(script);
  const file = path.basename(script);
  let folder = absolute ? path.dirname(script) : '';
  while (folder && FOLDER_WORDS.has(path.basename(folder).toLowerCase()) && path.dirname(folder) !== folder) folder = path.dirname(folder);
  let project = folder && path.dirname(folder) !== folder ? cleanLabel(path.basename(folder)) : '';
  // Installed versions live in a version folder: name the app folder above it with the version.
  if (/^v?\d+\.\d+\.\d+(?:[-+][\w.-]+)?$/u.test(project) && path.dirname(path.dirname(folder)) !== path.dirname(folder)) {
    project = cleanLabel(path.basename(path.dirname(folder)) + ' ' + project);
  }
  const label = cleanLabel((project && project !== file ? project + ' · ' : '') + file);
  if (!label) return null;
  return { id: 'script:' + (absolute ? pathId(platform, 'file', script).slice(5) : row.name.toLowerCase() + ':' + script.toLowerCase()),
    name: label + ' (' + row.name.toLowerCase() + ')', path: absolute ? script : row.programPath };
}

export function identity(ctx, row) {
  const { platform } = ctx;
  const path = pathFor(platform);
  const { programPath, name, browser } = row;
  if (row.directAgent) return { id: row.directAgent.id, name: row.directAgent.name, path: programPath };
  if (platform.os === 'darwin' && !browser) {
    const service = MAC_SERVICES.find(([pattern]) => pattern.test(name));
    if (service) return { id: service[1], name: service[2] + ' (' + (service[3] ?? name) + ')', path: programPath, system: true };
  }
  if (platform.os === 'darwin') {
    const bundle = macBundle(programPath);
    if (bundle) return { id: pathId(platform, 'bundle', bundle), name: cleanLabel(path.basename(bundle, '.app')) || name, path: bundle, browser };
  }
  if (platform.os === 'win32' && programPath) {
    const product = windowsProduct(platform, programPath);
    if (product) {
      const label = cleanLabel(path.basename(product));
      const family = browser ?? browserName(label);
      return { id: pathId(platform, 'product', product), name: family || label || name, path: product, browser: family };
    }
  }
  if (row.linuxPackage) return { ...row.linuxPackage, name: browser || row.linuxPackage.name, path: programPath, browser };
  if (row.unit) return { id: 'unit:' + row.unit, name: browser || row.unit, path: programPath, browser };
  const script = !browser && scriptIdentity(platform, row);
  if (script) return script;
  return { id: programPath ? pathId(platform, 'exe', programPath) : 'process:' + name.toLowerCase(), name: browser || name, path: programPath, browser };
}

const couldBeParent = (parent, child) => parent && (child.age == null || parent.age == null || parent.age + 1 >= child.age);

function assignHubPrograms(rows, catalog) {
  const assignments = new Map();
  if (!catalog) return assignments;
  const byPid = new Map(rows.map(row => [row.pid, row]));
  const children = new Map();
  for (const row of rows) {
    if (row.ppid === row.pid || !couldBeParent(byPid.get(row.ppid), row)) continue;
    if (!children.has(row.ppid)) children.set(row.ppid, []);
    children.get(row.ppid).push(row.pid);
  }

  function assignTrees(roots) {
    const queue = [];
    const add = (pid, group) => {
      if (!byPid.has(pid) || assignments.has(pid)) return;
      assignments.set(pid, group);
      queue.push(pid);
    };
    for (const [pid, group] of roots) add(pid, group);
    for (let i = 0; i < queue.length; i++) {
      const pid = queue[i];
      for (const child of children.get(pid) ?? []) add(child, assignments.get(pid));
    }
  }

  // Seed the app PIDs together so nested app roots are counted only with their own app.
  const seeds = [];
  for (const { app, program } of catalog.apps) {
    for (const pid of (Array.isArray(app.pids) ? app.pids : []).slice(0, 128)) {
      if (seeds.length >= 4095) break;
      if (Number.isSafeInteger(pid) && pid > 0) seeds.push([pid, { ...program, path: null }]);
    }
  }
  assignTrees(seeds);
  assignTrees([[catalog.hub.pid, { ...hubProgram, path: null }]]);
  return assignments;
}

function groupFor(ctx, rows, assignments) {
  const table = new Map(rows.map(row => [row.pid, row]));
  function find(row, chain = new Set()) {
    if (assignments.has(row.pid)) return assignments.get(row.pid);
    const group = identity(ctx, row);
    if (chain.has(row.pid) || chain.size >= 64) return group;
    chain.add(row.pid);
    const parent = table.get(row.ppid);
    const sameUser = parent && (row.uid == null || row.uid === parent.uid);
    const validParent = sameUser && couldBeParent(parent, row);
    const upstream = validParent ? find(parent, chain) : null;
    const inherited = upstream && !row.directAgent && (
      upstream.id.startsWith('agent:') ||
      upstream.browser && (row.role || group.browser === upstream.browser) ||
      upstream.id.startsWith('flatpak:') || upstream.id.startsWith('snap:') ||
      // Workers and helpers a script starts (node, python, a shell) count to that script.
      upstream.id.startsWith('script:') && runtimes.test(row.name) && !row.script?.startsWith('/'));
    const resolved = inherited ? upstream : group;
    assignments.set(row.pid, resolved);
    return resolved;
  }
  return rows.map(row => ({ row, group: find(row) }));
}

export async function collectProgramProcesses(ctx, at) {
  const [snapshot, { catalog, coverage: hubCoverage }] = await Promise.all([
    listProcesses(ctx, at, row => processDetails(ctx.platform, row)),
    readHubUsage(ctx.hub, 'Memory'),
  ]);
  if (!snapshot) return { processes: null, hubCoverage };
  const rows = snapshot.filter(row => row.pid > 0 && Number.isSafeInteger(row.rss) && row.rss >= 0);
  // Use the entire snapshot for ancestry, including parents outside the memory display budget.
  const assignments = assignHubPrograms(rows, catalog);
  const limited = rows.length > 4096;
  rows.sort((a, b) => b.rss - a.rss);
  rows.length = Math.min(rows.length, 4096);
  const detailLimited = ctx.platform.os === 'linux' && await addLinuxEvidence(ctx, rows.filter(row => !assignments.has(row.pid)));
  return { processes: groupFor(ctx, rows, assignments), limited, detailLimited, checked: rows.length, hubCoverage };
}
