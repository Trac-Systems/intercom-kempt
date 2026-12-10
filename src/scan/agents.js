// AI agents on this machine: which are installed, which MCP servers and hooks they load, how much they may do unasked.
// Static reads of known config files only. Never starts or connects to a server, never runs a hook.
import { join, basename, dirname } from 'node:path';
import { lstat } from 'node:fs/promises';
import { findingId } from '../findings.js';
import { parseToml } from '../toml.js';
import { secretEntry, redactArgs } from '../secretlike.js';

const RUNNERS = {
  npx: 'npm', bunx: 'npm', 'pnpx': 'npm', uvx: 'PyPI', pipx: 'PyPI', docker: 'docker', podman: 'docker', deno: 'deno',
};

/** Per-OS config locations of each agent. `p` = platform info. */
export function agentDefs(p, env = process.env) {
  const h = p.home, win = p.os === 'win32', mac = p.os === 'darwin';
  const appCfg = name => win ? join(p.appData, name) : mac ? join(p.appSupport, name) : join(p.xdgConfig, name);
  const codeUser = flavour => join(appCfg(flavour), 'User');
  const managedDir = win ? join(p.programFiles?.[0] ?? 'C:\\Program Files', 'ClaudeCode') : mac ? '/Library/Application Support/ClaudeCode' : '/etc/claude-code';
  const codexHome = env.CODEX_HOME || join(h, '.codex');
  return [
    { id: 'claude-code', name: 'Claude Code', marker: [join(h, '.claude')], files: [
      { path: join(h, '.claude.json'), format: 'json', mcp: ['mcpServers', 'projects.*.mcpServers'] },
      { path: join(h, '.claude', 'settings.json'), format: 'json', hooks: 'hooks', perms: 'claude' },
      { path: join(h, '.claude', 'settings.local.json'), format: 'json', hooks: 'hooks', perms: 'claude' },
      { path: join(managedDir, 'managed-settings.json'), format: 'json', hooks: 'hooks', perms: 'claude', managed: true },
      { path: join(managedDir, 'managed-mcp.json'), format: 'json', mcp: ['mcpServers'], managed: true },
    ] },
    { id: 'claude-desktop', name: 'Claude Desktop', marker: [appCfg('Claude')], files: [
      { path: join(appCfg('Claude'), 'claude_desktop_config.json'), format: 'json', mcp: ['mcpServers'] },
    ] },
    { id: 'codex', name: 'Codex', marker: [codexHome], files: [
      { path: join(codexHome, 'config.toml'), format: 'toml', mcp: ['mcp_servers'], perms: 'codex' },
      { path: join(codexHome, 'hooks.json'), format: 'json', hooks: 'hooks' },
    ] },
    { id: 'cursor', name: 'Cursor', marker: [join(h, '.cursor'), appCfg('Cursor')], files: [
      { path: join(h, '.cursor', 'mcp.json'), format: 'json', mcp: ['mcpServers'] },
      { path: join(h, '.cursor', 'hooks.json'), format: 'json', hooks: 'hooks' },
    ] },
    { id: 'windsurf', name: 'Windsurf', marker: [join(h, '.codeium', 'windsurf'), appCfg('Windsurf')], files: [
      { path: join(h, '.codeium', 'windsurf', 'mcp_config.json'), format: 'json', mcp: ['mcpServers'] },
      { path: join(h, '.codeium', 'windsurf', 'hooks.json'), format: 'json', hooks: 'hooks' },
    ] },
    { id: 'gemini', name: 'Gemini CLI', marker: [join(h, '.gemini')], files: [
      { path: join(h, '.gemini', 'settings.json'), format: 'json', mcp: ['mcpServers'], hooks: 'hooks' },
    ] },
    { id: 'copilot', name: 'GitHub Copilot CLI', marker: [env.COPILOT_HOME || join(h, '.copilot')], files: [
      { path: join(env.COPILOT_HOME || join(h, '.copilot'), 'mcp-config.json'), format: 'json', mcp: ['mcpServers'] },
    ] },
    ...['Code', 'Code - Insiders', 'VSCodium'].map(f => ({ id: 'vscode-' + f.toLowerCase().replace(/[^a-z]+/gu, '-'), name: f === 'Code' ? 'VS Code' : f, marker: [codeUser(f)], files: [
      { path: join(codeUser(f), 'mcp.json'), format: 'json', mcp: ['servers'] },
      { path: join(codeUser(f), 'settings.json'), format: 'json', mcp: ['mcp.servers'], perms: 'vscode' },
      { path: join(codeUser(f), 'globalStorage', 'saoudrizwan.claude-dev', 'settings', 'cline_mcp_settings.json'), format: 'json', mcp: ['mcpServers'], via: 'Cline' },
      { path: join(codeUser(f), 'globalStorage', 'rooveterinaryinc.roo-cline', 'settings', 'mcp_settings.json'), format: 'json', mcp: ['mcpServers'], via: 'Roo Code' },
    ] })),
    { id: 'zed', name: 'Zed', marker: [win ? join(p.appData, 'Zed') : join(p.xdgConfig, 'zed')], files: [
      { path: win ? join(p.appData, 'Zed', 'settings.json') : join(mac ? join(h, '.config') : p.xdgConfig, 'zed', 'settings.json'), format: 'json', mcp: ['context_servers'] },
    ] },
    { id: 'opencode', name: 'OpenCode', marker: [join(p.xdgConfig, 'opencode'), join(h, '.config', 'opencode')], files: [
      { path: join(win ? join(h, '.config') : p.xdgConfig, 'opencode', 'opencode.json'), format: 'json', mcp: ['mcp'] },
      { path: join(win ? join(h, '.config') : p.xdgConfig, 'opencode', 'opencode.jsonc'), format: 'json', mcp: ['mcp'] },
    ] },
    { id: 'continue', name: 'Continue', marker: [join(h, '.continue')], files: [
      { path: join(h, '.continue', 'config.json'), format: 'json', mcp: ['experimental.modelContextProtocolServers', 'mcpServers'] },
      { path: join(h, '.continue', 'config.yaml'), format: 'yaml' },
    ] },
    { id: 'goose', name: 'Goose', marker: [win ? join(p.appData, 'Block', 'goose') : join(p.xdgConfig, 'goose')], files: [
      { path: win ? join(p.appData, 'Block', 'goose', 'config', 'config.yaml') : join(p.xdgConfig, 'goose', 'config.yaml'), format: 'yaml' },
    ] },
    { id: 'aider', name: 'Aider', marker: [join(h, '.aider.conf.yml')], files: [] },
  ];
}

/** Project-level config files an agent picks up when it works in that folder. */
export const PROJECT_FILES = [
  { rel: '.mcp.json', agent: 'Claude Code', mcp: ['mcpServers'] },
  { rel: join('.claude', 'settings.json'), agent: 'Claude Code', hooks: 'hooks', perms: 'claude' },
  { rel: join('.claude', 'settings.local.json'), agent: 'Claude Code', hooks: 'hooks', perms: 'claude' },
  { rel: join('.cursor', 'mcp.json'), agent: 'Cursor', mcp: ['mcpServers'] },
  { rel: join('.vscode', 'mcp.json'), agent: 'VS Code', mcp: ['servers'] },
  { rel: join('.gemini', 'settings.json'), agent: 'Gemini CLI', mcp: ['mcpServers'], hooks: 'hooks' },
  { rel: join('.codex', 'config.toml'), agent: 'Codex', mcp: ['mcp_servers'], format: 'toml', perms: 'codex' },
  { rel: 'opencode.json', agent: 'OpenCode', mcp: ['mcp'] },
];

const get = (obj, path) => {
  // 'projects.*.mcpServers' -> list of [prefix, value]
  let items = [['', obj]];
  for (const part of path.split('.')) {
    const next = [];
    for (const [pre, v] of items) {
      if (!v || typeof v !== 'object') continue;
      if (part === '*') for (const [k, x] of Object.entries(v)) next.push([k, x]);
      else if (Object.hasOwn(v, part)) next.push([pre, v[part]]);
    }
    items = next;
  }
  return items;
};

/** Describe one MCP server declaration without its secrets. */
export function describeServer(name, def) {
  if (!def || typeof def !== 'object') return null;
  let command = def.command, args = Array.isArray(def.args) ? def.args : [];
  if (Array.isArray(command)) { args = command.slice(1); command = command[0]; } // OpenCode style
  if (def.command && typeof def.command === 'object' && !Array.isArray(def.command) && def.command.path) { command = def.command.path; args = def.command.args ?? []; } // Zed style
  const url = def.url ?? def.httpUrl ?? def.serverUrl ?? (typeof def.transport === 'object' ? def.transport?.url : undefined);
  const env = def.env ?? def.environment ?? {};
  const headers = def.headers ?? {};
  const out = { name: String(name).slice(0, 100), transport: url ? 'remote' : command ? 'local' : 'unknown', disabled: def.disabled === true || def.enabled === false };
  const secrets = [];
  for (const [k, v] of Object.entries(env && typeof env === 'object' ? env : {})) { const s = secretEntry(k, v); if (s) secrets.push({ where: 'env ' + k, ...s }); }
  for (const [k, v] of Object.entries(headers && typeof headers === 'object' ? headers : {})) { const s = secretEntry(k, String(v).replace(/^Bearer\s+/iu, '')); if (s) secrets.push({ where: 'header ' + k, ...s }); }
  for (const [i, a] of args.entries()) { if (typeof a === 'string') { const s = secretEntry('ARG', a.replace(/^--?[A-Za-z0-9_-]+=/u, '')); if (s && s.type !== 'generic-secret') secrets.push({ where: 'argument ' + (i + 1), ...s }); } }
  out.secrets = secrets;
  if (url) {
    try {
      const u = new URL(String(url));
      out.origin = u.origin;
      out.insecure = u.protocol === 'http:' && !['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname);
      for (const [k, v] of u.searchParams) { const s = secretEntry(k, v); if (s) secrets.push({ where: 'URL parameter ' + k, ...s }); }
    } catch { out.origin = 'invalid URL'; }
    return out;
  }
  if (typeof command !== 'string') return out;
  const base = basename(command.replace(/\\/gu, '/')).replace(/\.(exe|cmd|bat|ps1)$/iu, '').toLowerCase();
  out.command = base;
  out.args = redactArgs(args);
  let runner = RUNNERS[base], rest = args.map(String);
  if ((base === 'pnpm' || base === 'yarn') && rest[0] === 'dlx') { runner = 'npm'; rest = rest.slice(1); }
  if (base === 'npm' && rest[0] === 'exec') { runner = 'npm'; rest = rest.slice(1); }
  if (base === 'pipx' && rest[0] === 'run') rest = rest.slice(1);
  if (base === 'uv' && rest[0] === 'tool' && rest[1] === 'run') { runner = 'PyPI'; rest = rest.slice(2); }
  if (runner === 'docker') { if (rest[0] === 'run') rest = rest.slice(1); else runner = undefined; }
  if (runner) {
    let spec;
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i];
      if (runner === 'npm' && (a === '-p' || a === '--package')) { spec = rest[i + 1]; break; }
      if (runner === 'npm' && a.startsWith('--package=')) { spec = a.slice(10); break; }
      if (runner === 'PyPI' && a === '--from') { spec = rest[i + 1]; break; }
      if (runner === 'docker' && /^(-e|--env|-v|--volume|--name|-p|--publish|--network|--user|-w|--workdir|--entrypoint|--mount|--platform)$/u.test(a)) { i++; continue; }
      if (a.startsWith('-')) continue;
      spec = a; break;
    }
    if (spec) Object.assign(out, parseSpec(runner, spec));
  }
  return out;
}

export function parseSpec(runner, spec) {
  spec = String(spec).slice(0, 300);
  if (runner === 'npm') {
    const m = /^(@[^/@\s]+\/[^@\s]+|[^@\s]+)(?:@(.+))?$/u.exec(spec);
    if (!m) return {};
    const version = m[2];
    return { ecosystem: 'npm', package: m[1], version: version ?? null, pinned: !!version && /^\d+\.\d+\.\d+(?:[-+][\w.-]+)?$/u.test(version) };
  }
  if (runner === 'PyPI') {
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?(?:(==|@)\s*([^\s,;]+))?/u.exec(spec);
    if (!m) return {};
    return { ecosystem: 'PyPI', package: m[1], version: m[3] ?? null, pinned: !!m[3] && /^\d+(\.\d+)*([abrc]+\d+)?(\.post\d+)?(\.dev\d+)?$/u.test(m[3]) };
  }
  if (runner === 'docker') {
    const digest = spec.includes('@sha256:');
    const tag = /:([^/:@]+)$/u.exec(spec.split('@')[0])?.[1];
    return { ecosystem: 'container', package: spec.split('@')[0].replace(/:[^/:]+$/u, ''), version: digest ? spec.split('@')[1] : tag ?? 'latest', pinned: digest };
  }
  if (runner === 'deno') return { ecosystem: 'deno', package: spec, version: null, pinned: /@\d+\.\d+\.\d+/u.test(spec) };
  return {};
}

function hookList(config, key) {
  const hooks = [];
  const v = config?.[key];
  if (!v || typeof v !== 'object') return hooks;
  for (const [event, entries] of Object.entries(v)) {
    for (const e of Array.isArray(entries) ? entries : [entries]) {
      const inner = Array.isArray(e?.hooks) ? e.hooks : [e];
      for (const h of inner) {
        const cmd = typeof h === 'string' ? h : typeof h?.command === 'string' ? h.command : Array.isArray(h?.command) ? h.command.join(' ') : null;
        if (!cmd) continue;
        hooks.push({ event: String(event).slice(0, 60), matcher: typeof e?.matcher === 'string' ? e.matcher.slice(0, 100) : undefined, command: redactArgs(cmd.split(/\s+/u)).join(' ').slice(0, 300), fetches: /\b(curl|wget|iwr|Invoke-WebRequest|irm|Invoke-RestMethod)\b[^|]*\|\s*(sh|bash|zsh|iex|Invoke-Expression|python3?|node)\b/iu.test(cmd) });
      }
    }
  }
  return hooks.slice(0, 100);
}

function permissions(kind, config) {
  if (!config || typeof config !== 'object') return null;
  if (kind === 'claude') {
    const p = config.permissions ?? {};
    const allow = Array.isArray(p.allow) ? p.allow.map(String) : [];
    return { mode: p.defaultMode ?? null, anyCommand: allow.some(a => a === 'Bash' || a === 'Bash(*)' || a === 'Bash(*:*)'), bypass: p.defaultMode === 'bypassPermissions' || config.skipDangerousModePermissionPrompt === true, allowCount: allow.length };
  }
  if (kind === 'codex') {
    return { mode: [config.approval_policy, config.sandbox_mode].filter(Boolean).join(' / ') || null, bypass: config.approval_policy === 'never' && config.sandbox_mode === 'danger-full-access', anyCommand: config.sandbox_mode === 'danger-full-access' };
  }
  if (kind === 'vscode') {
    const auto = config['chat.tools.autoApprove'] === true || config['chat.tools.global.autoApprove'] === true;
    return { mode: auto ? 'auto-approve all tools' : null, bypass: auto, anyCommand: auto };
  }
  return null;
}

async function exists(p) { try { await lstat(p); return true; } catch { return false; } }
const isLoose = st => st && process.platform !== 'win32' && (st.mode & 0o044) !== 0;
const synced = p => /[\\/](Dropbox|OneDrive[^\\/]*|Google Drive|iCloud Drive|Mobile Documents|Box)[\\/]/iu.test(p);

async function readConfig(ctx, path, format) {
  const text = await ctx.readText(path, 8 << 20);
  if (text == null) return { missing: true };
  if (format === 'toml') { const v = parseToml(text); return v ? { value: v } : { error: 'could not read this TOML file' }; }
  if (format === 'yaml') return { unsupported: true };
  const v = await ctx.readJson(path, 8 << 20);
  return v ? { value: v } : { error: 'could not read this JSON file' };
}

/** Find project-level agent configs under the person's roots (bounded). */
async function projectConfigs(ctx) {
  const roots = [ctx.platform.home, ...(ctx.settings.roots ?? [])];
  const skip = new Set(['node_modules', '.git', 'Library', 'AppData', '.cache', '.npm', '.cargo', '.rustup', 'go', '.Trash', 'vendor', 'target', 'dist', 'build', '.venv', 'venv', '__pycache__', '.gradle', '.m2', 'Pictures', 'Movies', 'Music', '.local', 'snap']);
  const found = [], seen = new Set();
  let truncated = false;
  for (const root of roots) {
    const r = await ctx.walk(root, async ({ path, name, dirent, depth }) => {
      if (dirent.isDirectory()) {
        if (skip.has(name) || (ctx.settings.neverTouch ?? []).includes(path)) return 'skip';
        if (name.startsWith('.') && !['.claude', '.cursor', '.vscode', '.gemini', '.codex'].includes(name) && depth > 0) return 'skip';
        return;
      }
      for (const pf of PROJECT_FILES) {
        if (path.endsWith(pf.rel) && path.length > pf.rel.length && /[\\/]$/u.test(path.slice(0, -pf.rel.length)) && !seen.has(path)) {
          const project = path.slice(0, -pf.rel.length - 1);
          if (project === ctx.platform.home && pf.rel !== '.mcp.json') continue; // user-level files are read as user config
          seen.add(path); found.push({ ...pf, path, project });
        }
      }
    }, { maxDepth: root === ctx.platform.home ? 5 : 6, maxEntries: 400_000, maxMs: 45_000 });
    truncated ||= r.truncated;
  }
  return { found, truncated };
}

export default {
  id: 'agents',
  title: 'AI agents',
  every: 6 * 3600_000,
  async run(ctx) {
    const findings = [], coverage = [], agents = [];
    const servers = [];
    const scanFile = async (file, owner, project) => {
      const r = await readConfig(ctx, file.path, file.format ?? 'json');
      if (r.missing) return null;
      if (r.unsupported) { coverage.push({ area: 'agents', source: owner + ': ' + basename(file.path), state: 'unsupported', note: 'This settings format is not read yet' }); return null; }
      if (r.error) { coverage.push({ area: 'agents', source: owner + ': ' + basename(file.path), state: 'skipped', note: r.error }); return null; }
      let st = null; try { st = await lstat(file.path); } catch { /* raced */ }
      const info = { path: file.path, managed: !!file.managed, servers: [], hooks: [], perms: null };
      for (const key of file.mcp ?? []) {
        for (const [pre, block] of get(r.value, key)) {
          if (!block || typeof block !== 'object') continue;
          for (const [name, def] of Object.entries(block)) {
            const s = describeServer(name, def);
            if (!s) continue;
            s.scope = pre ? 'project ' + pre : project ? 'project ' + project : 'user';
            info.servers.push(s); servers.push({ owner: file.via ?? owner, file: file.path, project, loose: isLoose(st), ...s });
          }
        }
      }
      if (file.hooks) info.hooks = hookList(r.value, file.hooks);
      if (file.perms) info.perms = permissions(file.perms, r.value);
      // Findings per file
      for (const h of info.hooks.filter(x => x.fetches)) {
        findings.push({ id: findingId('agents', 'agent-hook', file.path + h.event + h.command), kind: 'agent-hook', level: 'warn',
          title: `${owner} runs a downloaded script on ${h.event}`, detail: 'A hook downloads code and runs it straight away each time. If that address is ever taken over, the new code runs here without a check.',
          expert: { file: file.path, event: h.event, matcher: h.matcher, command: h.command }, paths: [file.path], fix: 'Download the script once, check it, and point the hook at the local copy.' });
      }
      if (project && info.hooks.length) {
        findings.push({ id: findingId('agents', 'agent-hook', file.path), kind: 'agent-hook', level: 'info',
          title: `A project tells ${owner} to run its own commands`, detail: `${basename(project)} has ${info.hooks.length} hook${info.hooks.length > 1 ? 's' : ''} that run whenever an agent works there. Fine for your own projects; check them in projects you downloaded.`,
          expert: { project, file: file.path, hooks: info.hooks }, paths: [file.path] });
      }
      if (info.perms?.bypass) {
        findings.push({ id: findingId('agents', 'agent-permission', file.path), kind: 'agent-permission', level: 'info',
          title: `${owner} may run any command without asking`, detail: 'This is set on purpose by many people. Kempt mentions it because anything the agent reads (a web page, a file) could then steer it to run commands.',
          expert: { file: file.path, ...info.perms }, paths: [file.path] });
      }
      return info;
    };

    for (const def of agentDefs(ctx.platform)) {
      const installed = (await Promise.all(def.marker.map(exists))).some(Boolean);
      const files = [];
      for (const f of def.files) { const info = await scanFile(f, def.name); if (info) files.push(info); }
      if (installed || files.length) agents.push({ id: def.id, name: def.name, installed, files: files.map(f => ({ path: f.path, managed: f.managed, servers: f.servers.length, hooks: f.hooks.length, perms: f.perms })) });
      coverage.push({ area: 'agents', source: def.name, state: installed || files.length ? 'ok' : 'not-found' });
    }

    const proj = await projectConfigs(ctx);
    for (const pf of proj.found) await scanFile({ path: pf.path, format: pf.format, mcp: pf.mcp, hooks: pf.hooks, perms: pf.perms }, pf.agent, pf.project);
    coverage.push({ area: 'agents', source: 'Project settings', state: proj.truncated ? 'skipped' : 'ok', note: proj.truncated ? 'Stopped early: too many folders. Add your project folders in Settings.' : `${proj.found.length} project files read` });

    // Server findings (deduplicated by file + name)
    for (const s of servers) {
      if (s.disabled) continue;
      const key = s.file + '\0' + s.name;
      const where = s.project ? `${basename(s.project)} (project)` : s.owner;
      if (s.secrets.length) {
        const level = synced(s.file) ? 'alarm' : 'warn';
        findings.push({ id: findingId('agents', 'secret', key), kind: 'secret', level,
          title: `${s.secrets[0].provider} key in plain text in ${where} settings`,
          detail: level === 'alarm' ? 'The key sits in a settings file that a sync service copies to the cloud. Treat it as exposed: replace it.' : `The MCP server “${s.name}” gets its key straight from a settings file. Any program running as you can read it${s.loose ? ', and so can other users of this computer' : ''}.`,
          expert: { file: s.file, server: s.name, found: s.secrets.map(x => ({ where: x.where, type: x.type, fingerprint: x.fingerprint })) }, paths: [s.file],
          fix: 'Move the key into your system keychain or an environment variable the agent reads, then replace the key at the provider.' });
      }
      if (s.insecure) {
        findings.push({ id: findingId('agents', 'mcp-server', key + 'http'), kind: 'mcp-server', level: 'warn',
          title: `MCP server “${s.name}” talks over unencrypted HTTP`, detail: 'Anyone on the same network can read or change what this server and your agent send each other.',
          expert: { file: s.file, server: s.name, origin: s.origin }, paths: [s.file], fix: 'Use the https address of this server.' });
      }
      if (s.ecosystem && !s.pinned) {
        findings.push({ id: findingId('agents', 'mcp-server', key + 'pin'), kind: 'mcp-server', level: 'warn',
          title: `MCP server “${s.name}” installs its newest version every start`, detail: `${where} starts it with ${s.command} and no fixed version, so a bad release would run here the next time without anyone checking it.`,
          expert: { file: s.file, server: s.name, command: s.command, args: s.args, package: s.package, version: s.version, ecosystem: s.ecosystem },
          paths: [s.file], fix: s.ecosystem === 'container' ? 'Pin the image by digest (image@sha256:…).' : `Pin an exact version, for example ${s.package}@<version>, in ${basename(s.file)}.` });
      }
      if (ctx.intel && (s.ecosystem === 'npm' || s.ecosystem === 'PyPI') && s.package) {
        const hits = ctx.intel.match(s.ecosystem, s.package, s.pinned ? s.version : null).filter(h => !h.withdrawn);
        const bad = hits.filter(h => h.malicious);
        if (bad.length || (s.pinned && hits.length)) {
          findings.push({ id: findingId('agents', bad.length ? 'malicious-package' : 'advisory', key + (s.version ?? '')), kind: bad.length ? 'malicious-package' : 'advisory', level: bad.length ? 'alarm' : 'warn',
            title: bad.length ? `MCP server “${s.name}” uses a package known to be malicious` : `MCP server “${s.name}” uses a version with known security problems`,
            detail: bad.length ? `The package ${s.package} is on the public list of malicious packages. Turn this server off and check the machine.` : `${s.package} ${s.version} has ${hits.length} published advisor${hits.length > 1 ? 'ies' : 'y'}.`,
            expert: { file: s.file, server: s.name, package: s.package, version: s.version, advisories: hits.slice(0, 20).map(h => ({ id: h.id, severity: h.severity, fixed: h.fixed, summary: h.summary })) },
            paths: [s.file], fix: bad.length ? 'Remove this server from the settings file and stop any running copy.' : `Update to ${hits.flatMap(h => h.fixed ?? []).sort().pop() ?? 'a fixed version'}.` });
        }
      }
    }
    return {
      findings, coverage,
      inventory: { agents, servers: servers.map(s => ({ owner: s.owner, file: s.file, project: s.project, name: s.name, transport: s.transport, command: s.command, origin: s.origin, package: s.package, version: s.version, pinned: s.pinned, ecosystem: s.ecosystem, disabled: s.disabled, secrets: s.secrets.length })), projectFiles: proj.found.length },
    };
  },
};

export const _test = { get, hookList, permissions, dirname };
