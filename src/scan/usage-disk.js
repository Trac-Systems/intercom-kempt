import { opendir } from 'node:fs/promises';
import { parsePlist } from '../plist.js';
import { readBytes } from '../walk.js';
import { AGENTS, beneath, browserName, cleanLabel,
  inspectPath, localPath, pathFor, pathId, pathKey, windowsProduct, windowsProgramRoots } from './usage-paths.js';
import { hubProgram, readHubUsage } from './usage-hub.js';

const day = 24 * 3600_000;
const maxPrograms = 300;
const discoveryMs = 6500;
// Per run. Tests lower them to check that unmeasured folders carry over to the next run.
export const limits = { measureMs: 22_000, eachEntries: 80_000, maxEntries: 1_200_000, folderMs: 3000 };
const kinds = ['install', 'data', 'cache', 'logs'];
const bySize = (a, b) => (b.bytes ?? -1) - (a.bytes ?? -1) || a.name.localeCompare(b.name) || a.id.localeCompare(b.id);

function makeCatalog(ctx) {
  const { platform } = ctx;
  const path = pathFor(platform);
  const programs = new Map(), started = performance.now();
  let partial = false, remaining = 4000;
  const limited = () => ctx.signal?.aborted || performance.now() - started >= discoveryMs || remaining <= 0;
  async function entries(dir, accept, limit = 320, allowLinks = false) {
    if (limited()) { partial = true; return []; }
    const status = await inspectPath(ctx, dir);
    if (!status.directory) { partial ||= status.state === 'inaccessible'; return []; }
    const fs = ctx.fs ?? { opendir };
    const accepted = [];
    try {
      const handle = await fs.opendir(dir);
      for await (const entry of handle) {
        if (limited() || accepted.length === limit) { partial = true; break; }
        remaining--;
        if ((allowLinks || !entry.isSymbolicLink()) && accept(entry)) accepted.push(entry.name);
      }
    } catch { partial = true; }
    return accepted.sort((a, b) => a.localeCompare(b));
  }
  function record(id, name, roots = [], aliases = []) {
    if (!programs.has(id)) {
      if (programs.size >= maxPrograms) { partial = true; return; }
      programs.set(id, { id, name, aliases: new Set(), roots: new Map() });
    }
    const program = programs.get(id);
    for (const [kind, value] of roots) {
      const root = localPath(platform, value);
      if (root) {
        const key = pathKey(platform, root);
        if (!program.roots.has(key)) program.roots.set(key, { kind, path: root });
      }
    }
    for (const alias of aliases) if (alias !== id) program.aliases.add(alias);
  }
  return { ctx, platform, path, programs, entries, record, exhausted: limited, incomplete: () => { partial = true; },
    partial: () => partial };
}

function recordAgents(catalog) {
  const { platform: p, path, record } = catalog;
  const win = p.os === 'win32', mac = p.os === 'darwin';
  for (const agent of AGENTS) {
    const roots = agent.homes.map(dir => ['data', path.join(p.home, dir)]);
    const xdg = win ? [['data', p.appData], ['cache', p.localAppData]] : mac
      ? [['data', p.xdgData], ['data', p.xdgConfig], ['cache', p.xdgCache]]
      : [['data', p.xdgData], ['data', p.xdgConfig], ['data', p.xdgState], ['cache', p.xdgCache]];
    for (const dir of agent.xdg ?? []) for (const [kind, base] of xdg) {
      if (base) roots.push([kind, path.join(base, dir)]);
    }
    if (agent.id === 'agent:codex' && p.codexHome) roots.unshift(['data', p.codexHome]);
    const binRoots = win ? [path.join(p.localAppData ?? path.join(p.home, 'AppData', 'Local'), 'Microsoft', 'WinGet', 'Links')]
      : [path.join(p.home, '.local', 'bin'), '/usr/local/bin', ...(mac ? ['/opt/homebrew/bin'] : ['/usr/bin'])];
    for (const bin of binRoots) for (const executable of agent.executables.slice(0, 2)) {
      roots.push(['install', path.join(bin, executable + (win ? '.exe' : ''))]);
    }
    record(agent.id, agent.name, roots);
  }
}

function macDataPaths(platform, name, bundleId) {
  const path = pathFor(platform);
  const library = path.join(platform.home, 'Library');
  const names = [name, bundleId].filter(Boolean).filter(value => !value.includes('/') && value !== '.' && value !== '..');
  if (bundleId === 'com.google.Chrome') names.push('Google/Chrome');
  if (bundleId === 'com.brave.Browser') names.push('BraveSoftware/Brave-Browser');
  const roots = names.flatMap(value => [
    ['data', path.join(library, 'Application Support', value)], ['cache', path.join(library, 'Caches', value)],
    ['logs', path.join(library, 'Logs', value)],
  ]);
  if (bundleId) roots.push(['data', path.join(library, 'Containers', bundleId)], ['data', path.join(library, 'Group Containers', bundleId)]);
  if (bundleId === 'com.apple.dt.Xcode' || name === 'Xcode') {
    roots.push(['data', path.join(library, 'Developer', 'Xcode')], ['cache', path.join(library, 'Developer', 'Xcode', 'DerivedData')],
      ['data', path.join(library, 'Developer', 'CoreSimulator')]);
  }
  if (bundleId === 'com.docker.docker' || /^(?:Docker|Docker Desktop)$/iu.test(name)) {
    roots.push(['data', path.join(library, 'Group Containers', 'group.com.docker')], ['data', path.join(platform.home, '.docker')]);
  }
  return roots;
}

async function recordMac(catalog) {
  const { ctx, platform, path, entries, record } = catalog;
  const library = path.join(platform.home, 'Library');
  const groups = await entries(path.join(library, 'Group Containers'), e => e.isDirectory());
  const read = ctx.readBytes ?? readBytes;
  async function recordBundle(bundle) {
    const base = path.basename(bundle).replace(/\.app$/iu, '');
    const plist = path.join(bundle, 'Contents', 'Info.plist');
    const buf = (await inspectPath(ctx, plist)).state === 'present' ? await read(plist, 512 << 10) : null;
    const metadata = buf ? parsePlist(buf) : null;
    const bundleId = /^[a-z0-9][a-z0-9.-]{1,199}$/iu.test(metadata?.CFBundleIdentifier ?? '') ? metadata.CFBundleIdentifier : null;
    const name = cleanLabel(metadata?.CFBundleDisplayName) || cleanLabel(metadata?.CFBundleName) || cleanLabel(base);
    if (!name) return;
    const roots = macDataPaths(platform, name, bundleId);
    if (cleanLabel(base) && name !== base) roots.push(...macDataPaths(platform, base, null));
    if (bundleId) for (const group of groups) {
      if ([bundleId, 'group.' + bundleId].includes(group) || /^[A-Z0-9]{10}\./u.test(group) && group.endsWith('.' + bundleId)) {
        roots.push(['data', path.join(library, 'Group Containers', group)]);
      }
    }
    record(pathId(platform, 'bundle', bundle), name, [['install', bundle], ...roots]);
  }
  const roots = [path.join(platform.home, 'Applications'), '/Applications', '/System/Applications', '/System/Applications/Utilities', '/System/Library/CoreServices'];
  for (const root of roots) {
    const found = await entries(root, e => e.isDirectory());
    for (const name of found.filter(name => /\.app$/iu.test(name))) {
      if (catalog.exhausted()) { catalog.incomplete(); break; }
      await recordBundle(path.join(root, name));
    }
    if (root === '/Applications' || root === roots[0]) for (const folder of found.filter(name => !/\.app$/iu.test(name)).slice(0, 32)) {
      const parent = path.join(root, folder);
      for (const name of await entries(parent, e => e.isDirectory() && /\.app$/iu.test(e.name), 40)) await recordBundle(path.join(parent, name));
    }
  }
}

function windowsRoots(catalog, name, product, vendor) {
  const { platform: p, path } = catalog;
  const local = p.localAppData ?? path.join(p.home, 'AppData', 'Local');
  const last = product && path.basename(product);
  const parent = product && path.basename(path.dirname(product));
  const parts = [[name], [last], [vendor, last], [parent, last]]
    .filter(items => items.every(value => value && !/[<>:"/\\|?*]/u.test(value) && value !== '.' && value !== '..'));
  const roots = [];
  for (const base of [local, p.appData ?? path.join(p.home, 'AppData', 'Roaming'), p.localLowAppData ?? path.join(p.home, 'AppData', 'LocalLow')]) {
    for (const relative of parts) {
      const data = path.join(base, ...relative);
      roots.push(['data', data], ['cache', path.join(data, 'Cache')], ['cache', path.join(data, 'User Data', 'Default', 'Cache')],
        ['logs', path.join(data, 'Logs')]);
    }
  }
  if (/docker/iu.test(name)) roots.push(['data', path.join(local, 'Docker')], ['data', path.join(p.home, '.docker')]);
  return roots;
}

async function recordWindows(catalog) {
  const { ctx, platform, path, entries, record } = catalog;
  const known = new Set();
  const programRoots = windowsProgramRoots(platform);
  const broad = [platform.home, platform.appData, platform.localAppData, platform.localLowAppData,
    platform.programData, platform.systemRoot, ...programRoots].filter(Boolean).map(root => pathKey(platform, root));
  try {
    const result = await ctx.run('powershell', ['apps'], { timeout: 3500 });
    if (result.code !== 0 || !result.stdout.trim()) { catalog.incomplete(); }
    else {
      const json = JSON.parse(result.stdout.replace(/^\uFEFF/u, ''));
      for (const item of (Array.isArray(json) ? json : [json]).slice(0, 450)) {
        if (catalog.exhausted()) { catalog.incomplete(); break; }
        const install = localPath(platform, item?.InstallLocation);
        const name = cleanLabel(item?.DisplayName);
        if (!install || !name || install === path.parse(install).root || broad.includes(pathKey(platform, install))) continue;
        const product = windowsProduct(platform, path.join(install, 'program.exe')) ?? install;
        known.add(pathKey(platform, product));
        record(pathId(platform, 'product', product), browserName(name) || name,
          [['install', install], ...windowsRoots(catalog, name, product, cleanLabel(item.Publisher))], [pathId(platform, 'product', install)]);
      }
    }
  } catch { catalog.incomplete(); }
  for (const root of programRoots) {
    const vendors = await entries(root, e => e.isDirectory(), 220);
    for (const vendor of vendors) {
      const dir = path.join(root, vendor);
      if (known.has(pathKey(platform, dir))) continue;
      if (/^(?:common files|windowsapps|modifiablewindowsapps|uninstall information)$/iu.test(vendor)) continue;
      const parts = await entries(dir, e => e.isDirectory() || (e.isFile() && /\.exe$/iu.test(e.name)), 90);
      const candidates = parts.some(name => /\.exe$/iu.test(name)) ? [dir] : parts.map(name => path.join(dir, name));
      for (const product of candidates) {
        if (known.has(pathKey(platform, product))) continue;
        const name = cleanLabel(path.basename(product));
        if (name) record(pathId(platform, 'product', product), browserName(name) || name, [['install', product], ...windowsRoots(catalog, name, product, vendor)]);
      }
    }
  }
  const local = platform.localAppData ?? path.join(platform.home, 'AppData', 'Local');
  for (const [vendor, app] of [['Google', 'Chrome'], ['Microsoft', 'Edge'], ['BraveSoftware', 'Brave-Browser'], ['', 'Vivaldi']]) {
    const product = path.join(local, vendor, app);
    const id = pathId(platform, 'product', product);
    if (!known.has(pathKey(platform, product))) record(id, browserName(app) || app,
      [['install', path.join(product, 'Application')], ...windowsRoots(catalog, app, product, vendor)]);
  }
}

function linuxRoots(catalog, names) {
  const { platform: p, path } = catalog;
  const unique = [...new Set(names)].filter(name => /^[\w+.-]{1,150}$/u.test(name) && name !== '.' && name !== '..');
  return unique.flatMap(name => [
    ['data', path.join(p.xdgConfig ?? path.join(p.home, '.config'), name)],
    ['data', path.join(p.xdgData ?? path.join(p.home, '.local', 'share'), name)],
    ['data', path.join(p.xdgState ?? path.join(p.home, '.local', 'state'), name)],
    ['cache', path.join(p.xdgCache ?? path.join(p.home, '.cache'), name)],
  ]);
}

async function recordLinux(catalog) {
  const { ctx, platform, path, entries, record } = catalog;
  const { home, xdgData = path.join(platform.home, '.local', 'share') } = platform;
  const flatData = path.join(home, '.var', 'app');
  const flatpaks = [path.join(xdgData, 'flatpak', 'app'), '/var/lib/flatpak/app'];
  const packageName = /^[a-zA-Z0-9][\w.-]{0,150}$/u;
  for (const root of [...flatpaks, flatData]) for (const app of await entries(root, e => e.isDirectory() && packageName.test(e.name))) {
    const data = path.join(flatData, app);
    record('flatpak:' + app, browserName(app) || app,
      [['install', path.join(root, app)], ['data', data], ['cache', path.join(data, 'cache')]].slice(root === flatData ? 1 : 0));
  }
  const snapData = path.join(home, 'snap');
  const snapArchives = '/var/lib/snapd/snaps';
  const snapFiles = await entries(snapArchives, e => e.isFile() && /^[a-z0-9][a-z0-9_-]*_\d+\.snap$/u.test(e.name));
  const snaps = new Set(await entries(snapData, e => e.isDirectory() && packageName.test(e.name)));
  for (const file of snapFiles) {
    const app = file.replace(/_\d+\.snap$/u, '');
    snaps.add(app);
    record('snap:' + app, browserName(app) || app, [['install', path.join(snapArchives, file)]]);
  }
  for (const app of snaps) record('snap:' + app, browserName(app) || app,
    [['data', path.join(snapData, app)], ['data', '/var/snap/' + app]]);
  const firefoxRoots = [['data', path.join(home, '.mozilla', 'firefox')],
    ['cache', path.join(platform.xdgCache ?? path.join(home, '.cache'), 'mozilla', 'firefox')]];
  let firefox = false;
  const desktops = [path.join(xdgData, 'applications'), '/usr/local/share/applications', '/usr/share/applications', '/var/lib/snapd/desktop/applications'];
  for (const dir of desktops) for (const item of await entries(dir, e => e.isFile() && /\.desktop$/u.test(e.name))) {
    if (catalog.exhausted()) { catalog.incomplete(); break; }
    const text = await ctx.readText(path.join(dir, item), 48 << 10);
    const first = /(?:^|\n)\[Desktop Entry\]\r?\n([^\[]*)/u.exec(text ?? '')?.[1] ?? '';
    if (/^(?:Hidden|NoDisplay)=true\s*$/mu.test(first)) continue;
    const snapInstance = /^X-SnapInstanceName=([a-z0-9_-]+)\s*$/mu.exec(first)?.[1];
    if (snapInstance) continue;
    const app = /^X-Flatpak=([^\r\n]+)$/mu.exec(first)?.[1];
    if (app) continue;
    const executable = /^Exec=(?:"([^"\r\n]+)"|([^\s]+))/mu.exec(first);
    const exec = executable?.[1] ?? executable?.[2];
    if (!exec || /^(?:env|sh|bash|flatpak|snap|python\d*)$/u.test(path.basename(exec))) continue;
    const name = cleanLabel(/^Name=([^\r\n]+)$/mu.exec(first)?.[1]);
    const stem = path.basename(exec);
    const installDir = ['/usr/lib', '/usr/lib64', '/opt'].map(base => path.join(base, stem));
    const appBinaries = [...installDir.map(base => path.join(base, stem)),
      ...(path.isAbsolute(exec) ? [exec] : ['/usr/bin', '/usr/local/bin', path.join(home, '.local', 'bin')].map(base => path.join(base, stem)))];
    if (!name || !packageName.test(stem)) continue;
    let found;
    for (const binary of appBinaries) {
      if ((await inspectPath(ctx, binary)).state === 'present') { found = binary; break; }
    }
    let install = found && installDir.find(base => beneath(platform, base, found));
    if (!install && found?.startsWith('/opt/')) install = '/' + found.split('/').slice(1, 3).join('/');
    const key = found ?? appBinaries[0];
    const agent = AGENTS.find(row => row.executables.includes(stem));
    const browser = browserName(stem, name);
    const id = agent?.id ?? pathId(platform, 'exe', key);
    record(id, agent?.name || browser || name,
      [...(install || found ? [['install', install || found]] : []), ...linuxRoots(catalog, [stem, name, item.slice(0, -8)]),
        ...(browser === 'Firefox' && !firefox ? firefoxRoots : [])],
      appBinaries.map(binary => pathId(platform, 'exe', binary)));
    firefox ||= browser === 'Firefox';
  }
  record('docker-data', 'Docker', [['data', '/var/lib/docker'], ['data', path.join(home, '.docker')], ['data', path.join(xdgData, 'docker')], ...linuxRoots(catalog, ['docker'])]);
  if (!firefox) record('firefox-data', 'Firefox', firefoxRoots);
}

function assignedRoots(platform, roots) {
  const sort = (a, b) => a.path.length - b.path.length || kinds.indexOf(a.kind) - kinds.indexOf(b.kind);
  const sorted = [...roots.values()].sort(sort);
  const top = [];
  for (const root of sorted) {
    const nearest = top.findLast(outer => beneath(platform, outer.path, root.path));
    if (nearest?.kind !== root.kind) top.push({ ...root, skip: new Set() });
  }
  for (const root of top) top.findLast(outer => beneath(platform, outer.path, root.path))?.skip.add(pathKey(platform, root.path));
  return top;
}

// Data, caches and logs usually hold more than the program itself, so they are measured first.
const kindOrder = { data: 0, cache: 1, logs: 2, install: 3 };

async function measureCatalog(catalog, budgetMs = limits.measureMs, at = Date.now()) {
  const { ctx, platform, programs } = catalog;
  const end = performance.now() + budgetMs;
  let remaining = limits.maxEntries;
  // Sizes measured in earlier runs (per folder, kept for a day): each run measures what is still missing, so the
  // full picture builds up over a few runs instead of stopping at whatever fit into the first one.
  const previous = ctx.memo?.get('rootSizes') ?? {};
  const sizes = {};
  const all = [...programs.values()].map(({ roots, aliases, ...program }) => ({
    ...program, aliases: [...aliases], roots: assignedRoots(platform, roots), components: [], partial: false,
  }));
  const work = [];
  for (const program of all) {
    for (const root of program.roots) {
      const key = pathKey(platform, root.path);
      const known = previous[key];
      if (known && at - known.at < day && known.at <= at) {
        sizes[key] = known;
        if (known.missing) continue;
        const { skip, ...component } = root;
        program.components.push({ ...component, bytes: known.bytes, partial: known.partial });
        if (known.partial) program.partial = true;
        continue;
      }
      work.push([program, root, key]);
    }
  }
  // Data, caches and logs of every program before program files; within a kind, every program gets its first
  // unmeasured folder before any program gets a second one.
  const turn = new Map();
  for (const item of work) {
    const n = turn.get(item[0]) ?? 0;
    turn.set(item[0], n + 1);
    item.push(n);
  }
  work.sort((a, b) => kindOrder[a[1].kind] - kindOrder[b[1].kind] || a[3] - b[3]);
  let index = 0, deferred = 0;
  const workers = Array.from({ length: 4 }, async () => {
    while (index < work.length && !ctx.signal?.aborted && performance.now() < end) {
      const [program, root, key] = work[index++];
      const status = await inspectPath(ctx, root.path);
      if (status.state === 'missing') { sizes[key] = { at, missing: true }; continue; }
      if (status.state !== 'present') { program.partial = true; continue; }
      const maxMs = Math.min(limits.folderMs, end - performance.now());
      const limit = Math.min(remaining, limits.eachEntries);
      // Not enough budget left for a full measurement (a scrap would be kept for a day as a meaningless lower bound):
      // the folder stays pending and the next run measures it.
      if (maxMs < 250 || limit < limits.eachEntries) { program.partial = true; deferred++; continue; }
      remaining -= limit;
      const { skip, ...component } = root;
      const out = await ctx.du(root.path, { strict: true, maxMs, maxEntries: limit,
        ...(skip.size ? { skip: path => skip.has(pathKey(platform, path)) } : {}) });
      remaining += Math.max(0, limit - (out.entries ?? (status.directory ? limit : 1)));
      if (out.truncated || out.missing) program.partial = true;
      if (!out.missing) program.components.push({ ...component, bytes: out.bytes, partial: !!out.truncated });
      // A folder that hit its limit keeps its lower bound for the day ("at least"); measuring it again would stop the same way.
      sizes[key] = out.missing ? { at, missing: true } : { at, bytes: out.bytes, partial: !!out.truncated };
    }
  });
  await Promise.all(workers);
  for (let i = index; i < work.length; i++) work[i][0].partial = true;
  catalog.pending = work.length - index + deferred;
  ctx.memo?.set('rootSizes', sizes);
  return all.filter(program => program.components.length || program.partial).map(({ roots, ...program }) => {
    const totals = Object.fromEntries(kinds.map(kind => [kind + 'Bytes', 0]));
    for (const component of program.components) totals[component.kind + 'Bytes'] += component.bytes;
    return { ...program, ...totals, bytes: Object.values(totals).reduce((a, b) => a + b, 0),
      componentsTotal: program.components.length, aliasesTotal: program.aliases.length, aliases: program.aliases.slice(0, 32),
      components: program.components.sort((a, b) => b.bytes - a.bytes || a.path.localeCompare(b.path)).slice(0, 100) };
  }).sort(bySize);
}

async function localDiskUsage(ctx, at) {
  const cached = ctx.memo?.get('localDisk');
  // A picture with every folder measured is kept for a day; one with folders still waiting is continued next run.
  if (cached?.at <= at && at - cached.at < day && !cached.pending) {
    const bounded = boundDiskInventory(cached);
    ctx.memo?.set('localDisk', bounded);
    return bounded;
  }
  const catalog = makeCatalog(ctx);
  recordAgents(catalog);
  if (ctx.platform.os === 'darwin') await recordMac(catalog);
  else if (ctx.platform.os === 'win32') await recordWindows(catalog);
  else await recordLinux(catalog);
  const programs = await measureCatalog(catalog, limits.measureMs, at);
  const local = boundDiskInventory({ at, total: programs.length, partial: catalog.partial() || programs.some(program => program.partial),
    ...(catalog.pending ? { pending: catalog.pending } : {}), measuredTotal: programs.length, pendingTotal: 0, programs });
  ctx.memo?.set('localDisk', local);
  return local;
}

const observedBytes = value => Number.isSafeInteger(value) && value >= 0 ? value : null;

function hubDiskRow(program, measurement, app) {
  const measuring = measurement.measuring === true;
  const size = value => measuring ? null : observedBytes(value);
  const installBytes = app ? size(measurement.installBytes) : null;
  const dataBytes = app ? size(measurement.dataBytes) : null;
  let bytes = null;
  if (!app) bytes = size(measurement.bytes);
  else if (installBytes != null || dataBytes != null) bytes = (installBytes ?? 0) + (dataBytes ?? 0);
  const partial = measurement.partial === true || (!measuring && (bytes == null || app && (installBytes == null || dataBytes == null)));
  const note = measuring ? 'AgentHub is still measuring' : bytes == null ? 'AgentHub has no size for this program.' :
    partial ? 'At least the size shown.' : '';
  const components = app ? [
    { kind: 'install', label: 'app', bytes: installBytes, path: null, partial },
    { kind: 'data', label: 'data', bytes: dataBytes, path: null, partial },
  ] : [];
  const timestamp = measurement.measuredAt;
  const measuredAt = typeof timestamp === 'string' ? Date.parse(timestamp) : timestamp;
  return { ...program, bytes, installBytes, dataBytes, cacheBytes: null, logsBytes: null, partial, measuring, note, components,
    measuredAt: !measuring && Number.isFinite(measuredAt) ? measuredAt : null };
}

export function boundDiskInventory(inventory) {
  if (!Array.isArray(inventory?.programs)) return inventory;
  const measured = inventory.programs.filter(program => program?.bytes != null);
  const pending = inventory.programs.filter(program => program && program.bytes == null);
  let changed = measured.length > 50 || pending.length > 100;
  const programs = [...measured.slice(0, 50), ...pending.slice(0, 100)].map(program => {
    const components = Array.isArray(program.components) ? program.components : [];
    const aliases = Array.isArray(program.aliases) ? program.aliases.filter(alias => typeof alias === 'string') : [];
    const componentsTotal = Math.max(program.componentsTotal ?? 0, components.length);
    const aliasesTotal = Math.max(program.aliasesTotal ?? 0, aliases.length);
    const sanitizeComponents = Object.hasOwn(program, 'components') &&
      (components.length > 100 || program.componentsTotal !== componentsTotal || !Array.isArray(program.components));
    const sanitizeAliases = Object.hasOwn(program, 'aliases') &&
      (aliases.length > 32 || program.aliasesTotal !== aliasesTotal || aliases.length !== program.aliases?.length);
    if (!sanitizeComponents && !sanitizeAliases) return program;
    changed = true;
    return { ...program, ...(sanitizeComponents ? { components: components.slice(0, 100), componentsTotal } : {}),
      ...(sanitizeAliases ? { aliases: aliases.slice(0, 32), aliasesTotal } : {}) };
  });
  const measuredTotal = Math.max(inventory.measuredTotal ?? 0, measured.length);
  const pendingTotal = Math.max(inventory.pendingTotal ?? 0, pending.length);
  const programsTruncated = Math.max(inventory.total ?? 0, measuredTotal + pendingTotal) > programs.length;
  if (!changed && measuredTotal === inventory.measuredTotal && pendingTotal === inventory.pendingTotal &&
      programsTruncated === inventory.programsTruncated) return inventory;
  return { ...inventory, programs, measuredTotal, pendingTotal, programsTruncated };
}

function addHubDiskUsage(local, catalog) {
  if (!catalog) return boundDiskInventory(local);
  const hub = [hubDiskRow(hubProgram, catalog.hub), ...catalog.apps.map(({ app, program }) => hubDiskRow(program, app, true))];
  const ranked = [...local.programs, ...hub].sort(bySize);
  return boundDiskInventory({ at: local.at, total: local.total + (catalog.appsTotal ?? catalog.apps.length) + 1,
    measuredTotal: (local.measuredTotal ?? local.total) + hub.filter(row => row.bytes != null).length,
    pendingTotal: hub.filter(row => row.bytes == null).length,
    partial: local.partial || hub.some(program => program.partial) || catalog.appsTotal > catalog.apps.length, programs: ranked });
}

export default {
  // Every 15 minutes: refresh hub sizes and continue measuring folders not measured yet (cheap once complete).
  id: 'usage-disk', title: 'Disk space by program', every: 15 * 60_000,
  async run(ctx) {
    const [local, { catalog, coverage }] = await Promise.all([localDiskUsage(ctx, Date.now()), readHubUsage(ctx.hub, 'Disk')]);
    const inventory = addHubDiskUsage(local, catalog);
    return { findings: [], inventory, coverage: [
      { area: 'disk', source: 'Space used by programs',
        state: inventory.partial ? 'skipped' : 'ok',
        note: inventory.partial ? 'Some sizes could only be measured in part. Those sizes are at least the amounts shown.' : '' },
      coverage,
    ] };
  },
};
