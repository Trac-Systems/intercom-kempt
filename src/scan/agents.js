// AI agents on this machine: which are installed, which MCP servers and hooks they load, how much they may do unasked.
// Static reads of known config files only. Never starts or connects to a server, never runs a hook.
import { join, basename, dirname } from 'node:path';
import { homedir } from 'node:os';
import { findingId } from '../findings.js';
import { parseToml } from '../toml.js';
import { secretEntry } from '../secretlike.js';
import { stripJsonComments } from '../walk.js';
import { additionalAgentDefs, editorUserRoots } from './agent-locations.js';
import { commandHook, configSecrets, envSecrets, fileName, findUnknownAgents, makeAgentPaths, safeName, scheduledHooks } from './agent-observations.js';
import { parseAgentYaml } from './agent-yaml.js';
import { ollamaListeners } from './ollama.js';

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
    { id: 'claude-code', name: 'Claude Code', globalRulesFile: join(h, '.claude', 'CLAUDE.md'), hooks: 'claude-session-start', marker: [join(h, '.claude')], files: [
      { path: join(h, '.claude.json'), format: 'json', mcp: ['mcpServers', 'projects.*.mcpServers'] },
      { path: join(h, '.claude', 'settings.json'), format: 'json', hooks: 'hooks', perms: 'claude' },
      { path: join(h, '.claude', 'settings.local.json'), format: 'json', hooks: 'hooks', perms: 'claude' },
      { path: join(managedDir, 'managed-settings.json'), format: 'json', hooks: 'hooks', perms: 'claude', managed: true },
      { path: join(managedDir, 'managed-mcp.json'), format: 'json', mcp: ['mcpServers'], managed: true },
    ] },
    { id: 'claude-desktop', name: 'Claude Desktop', marker: [appCfg('Claude')], files: [
      { path: join(appCfg('Claude'), 'claude_desktop_config.json'), format: 'json', mcp: ['mcpServers'] },
    ] },
    { id: 'codex', name: 'Codex', globalRulesFile: join(codexHome, 'AGENTS.md'), hooks: 'codex-session-start', marker: [codexHome], files: [
      { path: join(codexHome, 'config.toml'), format: 'toml', mcp: ['mcp_servers'], perms: 'codex' },
      { path: join(codexHome, 'hooks.json'), format: 'json', hooks: 'hooks' },
    ] },
    { id: 'cursor', name: 'Cursor', hooks: 'cursor', marker: [join(h, '.cursor'), appCfg('Cursor')], files: [
      { path: join(h, '.cursor', 'mcp.json'), format: 'json', mcp: ['mcpServers'] },
      { path: join(h, '.cursor', 'hooks.json'), format: 'json', hooks: 'hooks' },
    ] },
    { id: 'windsurf', name: 'Windsurf', hooks: 'windsurf', marker: [join(h, '.codeium', 'windsurf'), appCfg('Windsurf')], files: [
      { path: join(h, '.codeium', 'windsurf', 'mcp_config.json'), format: 'json', mcp: ['mcpServers'] },
      { path: join(h, '.codeium', 'windsurf', 'hooks.json'), format: 'json', hooks: 'hooks' },
    ] },
    { id: 'gemini', name: 'Gemini CLI', globalRulesFile: join(h, '.gemini', 'GEMINI.md'), hooks: 'gemini-session-start', marker: [join(h, '.gemini')], files: [
      { path: join(h, '.gemini', 'settings.json'), format: 'json', mcp: ['mcpServers'], hooks: 'hooks' },
    ] },
    { id: 'copilot', name: 'GitHub Copilot CLI', marker: [env.COPILOT_HOME || join(h, '.copilot')], files: [
      { path: join(env.COPILOT_HOME || join(h, '.copilot'), 'mcp-config.json'), format: 'json', mcp: ['mcpServers'] },
    ] },
    ...['Code', 'Code - Insiders', 'VSCodium'].map(f => ({ id: 'vscode-' + f.toLowerCase().replace(/[^a-z]+/gu, '-'), name: f === 'Code' ? 'VS Code' : f, marker: [codeUser(f)], files: [
      { path: join(codeUser(f), 'mcp.json'), format: 'json', mcp: ['servers'] },
      { path: join(codeUser(f), 'settings.json'), format: 'json', mcp: ['mcp.servers'], perms: 'vscode' },
    ] })),
    { id: 'zed', name: 'Zed', marker: [win ? join(p.appData, 'Zed') : join(p.xdgConfig, 'zed')], files: [
      { path: win ? join(p.appData, 'Zed', 'settings.json') : join(mac ? join(h, '.config') : p.xdgConfig, 'zed', 'settings.json'), format: 'json', mcp: ['context_servers'] },
    ] },
    { id: 'opencode', name: 'OpenCode', globalRulesFile: join(p.xdgConfig, 'opencode', 'AGENTS.md'), marker: [join(p.xdgConfig, 'opencode'), join(h, '.config', 'opencode')], files: [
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
    ...additionalAgentDefs(p, env),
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
  { rel: join('.roo', 'mcp.json'), agent: 'Roo Code', mcp: ['mcpServers'], perms: 'common' },
  { rel: join('.kilocode', 'mcp.json'), agent: 'Kilo Code', mcp: ['mcpServers'], perms: 'common' },
  { rel: join('.kiro', 'settings', 'mcp.json'), agent: 'Kiro', mcp: ['mcpServers'], perms: 'common' },
  { rel: join('.junie', 'mcp.json'), agent: 'JetBrains Junie', mcp: ['mcpServers'], perms: 'common' },
  { rel: join('.qwen', 'settings.json'), agent: 'Qwen Code', mcp: ['mcpServers'], hooks: ['hooks'], perms: 'common' },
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
  const url = def.url ?? def.httpUrl ?? def.serverUrl ?? (typeof def.transport === 'object' ? def.transport?.url : undefined) ?? (typeof def.endpoint === 'string' ? def.endpoint : undefined);
  const env = def.env ?? def.environment ?? {};
  const headers = def.headers ?? {};
  if (!Array.isArray(args)) args = [];
  const out = { name: safeName(name), transport: url ? 'remote' : command ? 'local' : 'unknown', disabled: def.disabled === true || def.enabled === false };
  const approvals = def.autoApprove ?? def.alwaysAllow ?? def.allowedTools ?? def.trust;
  if (approvals === true || Array.isArray(approvals) && approvals.length > 0) {
    out.preapproved = approvals === true ? true : approvals.length;
  }
  const secrets = [];
  for (const [k, v] of Object.entries(env && typeof env === 'object' ? env : {})) { const s = secretEntry(k, v); if (s) secrets.push({ where: 'env ' + safeName(k), ...s }); }
  for (const [k, v] of Object.entries(headers && typeof headers === 'object' ? headers : {})) { const s = secretEntry(/^(?:authorization|proxy-authorization)$/iu.test(k) ? 'AUTH' : k, typeof v === 'string' ? v.replace(/^Bearer\s+/iu, '') : v); if (s) secrets.push({ where: 'header ' + safeName(k), ...s }); }
  for (const [i, a] of args.entries()) { if (typeof a === 'string') { const s = secretEntry('ARG', a.replace(/^--?[A-Za-z0-9_-]+=/u, '')); if (s && s.type !== 'generic-secret') secrets.push({ where: 'argument ' + (i + 1), ...s }); } }
  out.secrets = secrets;
  if (url) {
    try {
      const u = new URL(String(url));
      out.origin = ['http:', 'https:'].includes(u.protocol) && safeName(u.hostname) !== '[hidden]' ? u.origin : 'unsupported URL';
      if (u.password) { const s = secretEntry('PASSWORD', u.password); if (s) secrets.push({ where: 'URL password', ...s }); }
      out.insecure = u.protocol === 'http:' && !['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname);
      for (const [k, v] of u.searchParams) { const s = secretEntry(k, v); if (s) secrets.push({ where: 'URL parameter ' + safeName(k), ...s }); }
    } catch { out.origin = 'invalid URL'; }
    return out;
  }
  if (typeof command !== 'string') return out;
  const base = basename(command.replace(/\\/gu, '/')).replace(/\.(exe|cmd|bat|ps1)$/iu, '').toLowerCase();
  out.command = safeName(base);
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
    if (spec && safeName(spec) !== '[hidden]') Object.assign(out, parseSpec(runner, spec));
  }
  return out;
}

export function parseSpec(runner, spec) {
  spec = String(spec).slice(0, 300);
  if (runner === 'npm') {
    const m = /^(@[\w.-]+\/[\w.-]+|[\w.-]+)(?:@([\w.^~*+<>=| -]+))?$/u.exec(spec);
    if (!m) return {};
    const version = m[2];
    return { ecosystem: 'npm', package: m[1], version: version ?? null, pinned: !!version && /^\d+\.\d+\.\d+(?:[-+][\w.-]+)?$/u.test(version) };
  }
  if (runner === 'PyPI') {
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[\w,.-]*\])?(?:==\s*([\w.+!-]+))?/u.exec(spec);
    if (!m) return {};
    return { ecosystem: 'PyPI', package: m[1], version: m[2] ?? null, pinned: !!m[2] && /^\d+(\.\d+)*([abrc]+\d+)?(\.post\d+)?(\.dev\d+)?$/u.test(m[2]) };
  }
  if (runner === 'docker') {
    if (!/^[\w./:-]+(?:@sha256:[a-f0-9]+)?$/iu.test(spec)) return {};
    const digest = spec.includes('@sha256:');
    const tag = /:([^/:@]+)$/u.exec(spec.split('@')[0])?.[1];
    return { ecosystem: 'container', package: spec.split('@')[0].replace(/:[^/:]+$/u, ''), version: digest ? spec.split('@')[1] : tag ?? 'latest', pinned: digest };
  }
  if (runner === 'deno' && /^[\w@./:-]+$/u.test(spec)) {
    const identity = spec.includes('://') ? (() => { try { return new URL(spec).hostname; } catch { return null; } })() : spec;
    if (identity) return { ecosystem: 'deno', package: identity, version: null, pinned: /@\d+\.\d+\.\d+/u.test(spec) };
  }
  return {};
}

function hookList(config, key) {
  const hooks = [];
  const block = config?.[key];
  if (!block || typeof block !== 'object') return hooks;
  for (const [event, entries] of Object.entries(block)) {
    for (const e of Array.isArray(entries) ? entries : [entries]) {
      const inner = Array.isArray(e?.hooks) ? e.hooks : [e];
      for (const h of inner) {
        const hook = commandHook(h?.name ?? event, h?.command ?? h?.then?.command ?? (typeof h === 'string' ? h : null), e?.matcher);
        if (hook) hooks.push(hook);
        if (hooks.length >= 100) return hooks;
      }
    }
  }
  return hooks;
}

function permissions(kind, config) {
  if (!config || typeof config !== 'object') return null;
  if (kind === 'claude') {
    const p = config.permissions ?? {};
    const allow = Array.isArray(p.allow) ? p.allow.map(String) : [];
    return { mode: typeof p.defaultMode === 'string' ? safeName(p.defaultMode) : null, anyCommand: allow.some(a => a === 'Bash' || a === 'Bash(*)' || a === 'Bash(*:*)'), bypass: p.defaultMode === 'bypassPermissions' || config.skipDangerousModePermissionPrompt === true, allowCount: allow.length };
  }
  if (kind === 'codex') {
    return { mode: [config.approval_policy, config.sandbox_mode].filter(x => typeof x === 'string').map(safeName).join(' / ') || null, bypass: config.approval_policy === 'never' && config.sandbox_mode === 'danger-full-access', anyCommand: config.sandbox_mode === 'danger-full-access' };
  }
  if (kind === 'vscode') {
    const auto = config['chat.tools.autoApprove'] === true || config['chat.tools.global.autoApprove'] === true;
    return { mode: auto ? 'auto-approve all tools' : null, bypass: auto, anyCommand: auto };
  }
  const p = config.permissions;
  const approvals = config.approvals;
  const mode = config.approvalMode ?? config.tools?.approvalMode ?? config.approval_mode ?? p?.mode ?? approvals?.mode ??
    config['amp.permissions'] ?? config['amp.dangerouslyAllowAll'];
  const anyCommand = /^(?:bypasspermissions|dangerously-skip-permissions|yolo|auto-approve|never|off|allow|full)$/iu.test(typeof mode === 'string' ? mode : '') ||
    config['amp.dangerouslyAllowAll'] === true || config.dangerouslySkipPermissions === true ||
    approvals?.enabled === false || approvals?.skip === true ||
    kind === 'openclaw' && config.tools?.exec?.security === 'full' && config.tools?.exec?.ask === 'off';
  const automatic = Object.entries(config).some(([k, v]) => /(?:^|[.])(?:autoApprovalEnabled|autoApprove|trustAllTools|skipPermissions|alwaysAllow)$/iu.test(k) &&
    (v === true || Array.isArray(v) && v.length > 0)) ||
    config.autoApproval?.enabled === true || config.autoApprovalSettings?.enabled === true ||
    Array.isArray(config.allowedTools) && config.allowedTools.length > 0 ||
    Array.isArray(p?.allowed_tools) && p.allowed_tools.length > 0 ||
    kind === 'hermes' && (config.security?.approval_mode === 'off' || config.security?.require_approval === false);
  return anyCommand || automatic ? { mode: anyCommand ? 'without asking' : 'some tools are preapproved', bypass: true, anyCommand } : null;
}

const synced = p => /[\/](Dropbox|OneDrive[^\/]*|Google Drive|iCloud Drive|Mobile Documents|Box)[\/]/iu.test(p);

function readConfig(text, format) {
  if (format === 'env' || format === 'script') return {};
  if (format === 'toml') { const value = parseToml(text); return value ? { value } : { error: 'Could not read this TOML file' }; }
  if (format === 'yaml') return parseAgentYaml(text);
  try { return { value: JSON.parse(stripJsonComments(text.replace(/^\uFEFF/u, ''))) }; }
  catch { return { error: 'Could not read this JSON file' }; }
}

/** Find project-level agent configs under the person's roots (bounded). */
async function projectConfigs(ctx, paths) {
  const roots = [ctx.platform.home, ...(ctx.settings.roots ?? [])];
  const skip = new Set(['node_modules', '.git', 'Library', 'AppData', '.cache', '.npm', '.cargo', '.rustup', 'go', '.Trash', 'vendor', 'target', 'dist', 'build', '.venv', 'venv', '__pycache__', '.gradle', '.m2', 'Pictures', 'Movies', 'Music', '.local', 'snap']);
  const found = [], seen = new Set();
  let truncated = false;
  const deadline = performance.now() + 42_000;
  for (const root of roots) {
    const remaining = deadline - performance.now();
    if (remaining <= 0 || found.length >= 300) return { found, truncated: true };
    const r = await paths.walk(root, async ({ path, name, dirent, depth }) => {
      if (dirent.isDirectory()) {
        if (skip.has(name) || (ctx.settings.neverTouch ?? []).includes(path)) return 'skip';
        if (name.startsWith('.') && !['.claude', '.cursor', '.vscode', '.gemini', '.codex', '.roo', '.kilocode', '.kiro', '.junie', '.qwen'].includes(name) && depth > 0) return 'skip';
        return;
      }
      for (const pf of PROJECT_FILES) {
        if (path.endsWith(pf.rel) && path.length > pf.rel.length && /[\\/]$/u.test(path.slice(0, -pf.rel.length)) && !seen.has(path)) {
          const project = path.slice(0, -pf.rel.length - 1);
          if (project === ctx.platform.home && pf.rel !== '.mcp.json') continue; // user-level files are read as user config
          seen.add(path); found.push({ ...pf, path, project });
          if (found.length > 300) return 'stop';
        }
      }
    }, { maxDepth: root === ctx.platform.home ? 5 : 6, maxEntries: 400_000, maxMs: remaining });
    truncated ||= r.truncated;
  }
  return { found, truncated };
}

const maxConfigBytes = 1 << 20;
const displayDate = new Intl.DateTimeFormat('en-US', { dateStyle: 'medium' });
const knownSize = bytes => bytes >= 1024 ** 2 ? (bytes / 1024 ** 2).toFixed(1) + ' MB' :
  bytes >= 1024 ? (bytes / 1024).toFixed(1) + ' KB' : bytes + ' bytes';

export async function scanAgents(ctx, { env = ctx.platform.os === process.platform && ctx.platform.home === homedir() ? process.env : {} } = {}) {
  const findings = [], coverage = [], agents = [], servers = [];
  const paths = makeAgentPaths(ctx);
  const defs = agentDefs(ctx.platform, env);
  const editors = editorUserRoots(ctx.platform);
  const sockets = await ollamaListeners(ctx);
  let historyMs = 7000;
  let directoryMs = 6000;
  const coverageRow = (source, state, note) => coverage.push({ area: 'agents', source, state, note });
  const add = (kind, key, level, title, detail, path, expert, fix) => findings.push({
    id: findingId('agents', kind, key), kind, level, title,
    detail: expert?.modifiedAt > 0 ? detail + ` The settings file is ${knownSize(expert.fileBytes)} and last changed on ${displayDate.format(expert.modifiedAt)}.` : detail,
    expert: { ...expert, ...(path ? { file: path } : {}) }, paths: path ? [path] : [], fix,
  });

  async function scriptHook(file, name) {
    const st = await paths.stat(file);
    if (!st?.isFile()) return null;
    const source = await ctx.readText(file, 64 << 10);
    if (source == null) return null;
    return { ...commandHook(name, source), event: safeName(name), command: fileName(file), scriptFile: file };
  }

  async function scanFile(file, owner, project) {
    const st = await paths.stat(file.path);
    if (!st?.isFile()) return null;
    const name = fileName(file.path);
    const label = owner + ' · ' + name;
    const report = (state, note) => coverageRow(label, state, note);
    if (st.size > maxConfigBytes) { report('skipped', 'This settings file is too large to check'); return { path: file.path, managed: !!file.managed, servers: [], hooks: [], perms: null }; }
    const text = await ctx.readText(file.path, maxConfigBytes);
    if (text == null) { report('no-access', 'This settings file could not be opened'); return null; }
    const r = readConfig(text, file.format);
    if (r.error) { report('skipped', r.error); return { path: file.path, managed: !!file.managed, servers: [], hooks: [], perms: null }; }
    if (r.partial) report('unsupported', 'Some settings use YAML features Kempt cannot read');
    const info = { path: file.path, managed: !!file.managed, servers: [], hooks: [], perms: null };
    const recent = { modifiedAt: st.mtimeMs, fileBytes: st.size, agent: owner };
    const config = file.editorKeys ? Object.fromEntries(Object.entries(r.value ?? {}).filter(([k]) => file.editorKeys.some(prefix => k.startsWith(prefix)))) : r.value;
    for (const key of file.mcp ?? []) {
      const blocks = key.includes('.') && Object.hasOwn(config ?? {}, key) ? [['', config[key]]] : get(config, key);
      for (const [prefix, block] of blocks) {
        if (!block || typeof block !== 'object') continue;
        for (const [name, def] of Object.entries(block).slice(0, 500)) {
          const s = describeServer(name, def);
          if (!s) continue;
          const item = { owner, file: file.path, project: prefix || project, ...recent, ...s };
          info.servers.push(item);
          servers.push(item);
        }
      }
    }
    const hookKeys = typeof file.hooks === 'string' ? [file.hooks] : file.hooks ?? [];
    info.hooks = hookKeys.flatMap(key => hookList(config, key));
    if (file.hookConfig && config?.enabled !== false) {
      const hook = commandHook(config?.name ?? name, config?.then?.command ?? config?.command ?? config?.action?.command);
      if (hook) info.hooks.push(hook);
    }
    if (file.cron) {
      for (const hook of scheduledHooks(config)) {
        const { script, ...facts } = hook;
        const scriptPath = script && /^[\w./-]+$/u.test(script) && !script.split('/').includes('..') && !script.startsWith('/')
          ? join(dirname(dirname(file.path)), 'scripts', script) : null;
        const source = scriptPath ? await scriptHook(scriptPath, facts.event) : null;
        info.hooks.push(source ? { ...facts, ...source } : facts);
      }
    }
    if (file.script) {
      const hook = await scriptHook(file.path, file.script);
      if (hook) info.hooks.push(hook);
    }
    if (file.perms) info.perms = permissions(file.perms, config);
    const secretHits = file.format === 'env' ? envSecrets(text) : file.secrets ? configSecrets(config) : [];
    if (secretHits.length) {
      add('secret', file.path, synced(file.path) ? 'alarm' : 'warn',
        `${owner} stores a key in ${name}`, `${name} holds a key in plain text. Replacing it and moving the replacement to protected storage keeps it out of this file.`,
        file.path, { ...recent, found: secretHits },
        'Replace the exposed credential and configure the application to use its supported protected storage or an environment reference.');
    }
    for (const [index, hook] of info.hooks.entries()) {
      if (!hook.fetches && !file.cron && !file.hookConfig && !file.script && !project && !file.secrets) continue;
      const title = hook.fetches ? `${owner} may download code through “${hook.event}”` : `${owner} runs “${hook.command}” for “${hook.event}”`;
      const detail = `${name} sets up “${hook.command}”. ${hook.fetches ? 'Review the code and where it comes from before letting this run.' : 'Review what it runs and whether you still want it to run automatically.'}`;
      add('agent-hook', [file.path, hook.event, hook.command, index].join('\0'), hook.fetches ? 'warn' : 'info',
        title, detail, file.path, { ...recent, ...hook }, 'Review this entry and disable it or point it at a vetted local copy.');
    }
    if (project && info.hooks.some(hook => hook.fetches)) {
      add('agent-hook', file.path, 'info', `${owner} runs commands from ${fileName(project)}`,
        `${name} applies when ${owner} works in ${fileName(project)}. Review these settings before using the agent in this project.`,
        file.path, { ...recent, project, hooks: info.hooks }, 'Review the project hooks before trusting or opening the project.');
    }
    if (info.perms?.bypass) {
      add('agent-permission', file.path + '\0' + owner, 'info',
        info.perms.anyCommand ? `${owner} may run any command without asking` : `${owner} can use some tools without asking`,
        `${name} lets ${owner} act without checking with you first.`, file.path, { ...recent, ...info.perms },
        'Review the approval settings and require confirmation for tools that can change files or run commands.');
    }
    return info;
  }

  const extensionPaths = [];
  if (defs.some(def => def.extensions)) {
    const roots = ['.vscode', '.vscode-insiders', '.vscode-oss', '.cursor', '.windsurf', '.kiro', '.trae'].map(name => join(ctx.platform.home, name, 'extensions'));
    for (const root of roots) {
      await paths.walk(root, ({ path, name, dirent }) => { if (dirent.isDirectory()) extensionPaths.push({ name, path }); },
        { maxDepth: 0, maxEntries: 1600, maxMs: 350 });
    }
  }

  async function inspectAgent(def) {
    let installed = def.id === 'ollama' && sockets.running;
    for (const path of [...def.marker, ...(def.extraMarkers ?? [])]) {
      if (await paths.stat(path)) installed = true;
    }
    installed ||= extensionPaths.some(entry => def.extensions?.some(id => entry.name.toLowerCase().startsWith(id + '-')));
    const configs = [...(def.files ?? []), ...(def.extraFiles ?? [])];
    if (def.alternateMcp) configs.push(...def.files.map(f => ({ ...f, path: join(dirname(f.path), def.alternateMcp) })));
    if (installed && def.editorSettings) {
      const prefix = { cline: ['cline.', 'claude-dev.'], 'roo-code': ['roo-cline.', 'rooCode.'], 'kilo-code': ['kilocode.', 'kilo-code.'], augment: ['augment.', 'augmentCode.'] }[def.id];
      configs.push(...def.editorSettings.map(path => ({ path, mcp: prefix.map(k => k + 'mcpServers'), perms: 'common', secrets: true, editorKeys: prefix })));
    }
    const historySources = [...(def.history ?? []), ...(def.extraHistory ?? [])];
    const counts = {};
    for (const source of def.directories ?? []) {
      if (directoryMs <= 0) { coverageRow(def.name, 'skipped', 'The folder check reached its time limit'); break; }
      const started = performance.now();
      const r = await paths.walk(source.path, ({ path, name, dirent }) => {
        if (dirent.isDirectory()) {
          if (!(source.directoryName === name || source.directoryPattern?.test(name))) return;
          if (source.installed) installed = true;
          if (source.history) historySources.push({ path });
          return 'skip';
        }
        if (!dirent.isFile() || source.parentName && fileName(dirname(path)).toLowerCase() !== source.parentName) return;
        const matches = source.fileName === name || source.fileNames?.includes(name) || source.extension && name.endsWith(source.extension) ||
          source.hookFiles && !source.fileName && /\.(?:sh|bash|js|py|ps1|cmd|bat)$/iu.test(name);
        if (!matches) return;
        if (source.count) counts[source.count] = (counts[source.count] ?? 0) + 1;
        if (source.hookFiles) configs.push({ path, format: 'script', script: source.fileName ? fileName(dirname(path)) : fileName(path) });
        if (source.hookConfigs) configs.push({ path, hookConfig: true, secrets: true });
        if (source.config && (def.id !== 'jetbrains-ai' || fileName(dirname(path)).toLowerCase() !== 'junie')) configs.push({ path, ...source.config });
      }, { maxDepth: source.depth, maxEntries: 1800, maxMs: Math.min(directoryMs, 500) });
      directoryMs -= performance.now() - started;
      if (r.truncated) coverageRow(def.name + ' · ' + fileName(source.path), 'skipped', 'The folder check stopped early');
    }
    const files = [];
    const checked = new Set();
    for (const config of configs.slice(0, 160)) {
      if (checked.has(config.path)) continue;
      checked.add(config.path);
      const info = await scanFile(config, def.name);
      if (info) files.push({ path: info.path, managed: info.managed, servers: info.servers.length, hooks: info.hooks.length, perms: info.perms });
    }
    if (configs.length > 160) coverageRow(def.name, 'skipped', 'Some settings files could not be checked');
    installed ||= files.some(f => !f.managed && !def.editorSettings?.includes(f.path));
    if (!installed && !files.length) { coverageRow(def.name, 'not-found'); return; }
    coverageRow(def.name, 'ok');

    const history = [];
    for (const { path } of historySources.slice(0, 100)) {
      if (!await paths.stat(path)) continue;
      if (historyMs <= 0) { coverageRow(def.name, 'skipped', 'Session storage sizing stopped early'); break; }
      const started = performance.now();
      const size = await ctx.du(path, { maxEntries: 6000, maxMs: Math.min(800, historyMs) });
      historyMs -= performance.now() - started;
      if (size.missing || !size.files) continue;
      history.push({ path, bytes: size.bytes, files: size.files, newest: size.newest, partial: !!size.truncated });
      if (size.truncated) coverageRow(def.name + ' · ' + fileName(path), 'skipped', 'Only part of this session storage could be measured');
    }
    for (const item of history.filter(x => x.bytes > 0)) {
      const name = fileName(item.path);
      add('agent-history', item.path, 'info', `${def.name} keeps session data in ${name}`,
        `${name} uses ${item.partial ? 'at least ' : ''}${knownSize(item.bytes)}. Its latest change was on ${displayDate.format(item.newest)}. Clearing it can remove chat history or keep a session from resuming.`,
        item.path, { agent: def.name, ...item }, 'Use the agent’s history controls to review or export sessions before clearing them.');
    }

    agents.push({ id: def.id, name: def.name, installed, globalRulesFile: def.globalRulesFile ?? null,
      hooks: { supported: !!def.hooks, kind: def.hooks ?? null }, files, filesTotal: configs.length,
      filesTruncated: configs.length > 160, history, historyTotal: historySources.length,
      historyTruncated: historySources.length > 100, ...counts });
  }

  for (const def of defs) {
    if (ctx.signal?.aborted) break;
    await inspectAgent(def);
  }
  if (!sockets.checked && agents.some(a => a.id === 'ollama')) coverageRow('Ollama network access', 'unsupported', 'Could not check which addresses Ollama is listening on');
  else if (sockets.checked && sockets.running) coverageRow('Ollama network access', 'ok', ctx.platform.os === 'linux' ? 'Checked listeners with visible process owners' : undefined);
  for (const { address, port, pid } of sockets.exposed) {
    const endpoint = address.includes(':') ? '[' + address + ']:' + port : address + ':' + port;
    add('agent-permission', 'ollama:' + endpoint, 'warn', 'Ollama accepts connections beyond this computer',
      `Ollama is listening on ${endpoint}. Other devices may be able to use it. Keeping it on this computer limits who can connect.`,
      null, { agent: 'Ollama', address, port, pid }, 'Set Ollama’s listening address to loopback and restart Ollama.');
  }

  const unknown = await findUnknownAgents(ctx, paths, defs, editors);
  for (const [folder, evidence] of [...unknown.matched].slice(0, 100)) {
    const name = fileName(folder);
    const id = findingId('agents', 'coverage-gap', folder);
    coverageRow(name, 'unsupported', 'Found agent settings Kempt cannot check yet');
    add('coverage-gap', folder, 'info', `Found an agent Kempt does not know yet: ${name}`,
      `Kempt found ${evidence.map(fileName).slice(0, 4).join(', ')} in ${name} and cannot check what they do.`,
      folder, { folder, evidence: evidence.slice(0, 20) });
    agents.push({ id, name, installed: true, known: false, globalRulesFile: null, hooks: { supported: false, kind: null }, files: [], history: [] });
  }
  if (unknown.truncated || unknown.matched.size > 100) coverageRow('Unknown agents', 'skipped', 'The search for unknown agents stopped early');

  const proj = await projectConfigs(ctx, paths);
  for (const pf of proj.found.slice(0, 300)) await scanFile(pf, pf.agent, pf.project);
  const stopped = proj.truncated || proj.found.length > 300;
  coverageRow('Project settings', stopped ? 'skipped' : 'ok', stopped ? 'Some project settings could not be checked' : `${proj.found.length} project files checked`);

  for (const s of servers) {
    if (s.disabled) continue;
    const key = s.file + '\0' + s.name;
    const name = fileName(s.file);
    const location = `${s.owner} starts “${s.name}” from ${name}.`;
    const facts = { agent: s.owner, server: s.name, project: s.project, modifiedAt: s.modifiedAt, fileBytes: s.fileBytes };
    if (s.secrets.length) {
      const level = synced(s.file) ? 'alarm' : 'warn';
      add('secret', key, level, `${s.owner} stores a key for “${s.name}”`,
        `${location} The key is in plain text${level === 'alarm' ? ' in a synced folder' : ''}. Replace it and keep the replacement out of this file.`,
        s.file, { ...facts, foundTotal: s.secrets.length, found: s.secrets.slice(0, 50).map(({ where, type, fingerprint }) => ({ where, type, fingerprint })) },
        'Replace the credential and use a supported environment reference or protected storage.');
    }
    if (s.preapproved) {
      const what = s.preapproved === true ? 'Tools from this server can run without asking you.' :
        `${s.preapproved} ${s.preapproved === 1 ? 'tool can' : 'tools can'} run without asking you.`;
      add('agent-permission', key + 'approval', 'info', `${s.owner} allows tools from “${s.name}” without asking`,
        `${location} ${what}`, s.file, { ...facts, preapproved: s.preapproved },
        'Review the preapproved tools and turn on confirmation for ones that can change files or run commands.');
    }
    if (s.insecure) {
      add('mcp-server', key + 'http', 'warn', `${s.owner} connects to “${s.name}” without encryption`,
        `${location} Other people on the same network may be able to read or change the connection.`,
        s.file, { ...facts, origin: s.origin }, 'Use the HTTPS address of this server.');
    }
    if (s.ecosystem && !s.pinned) {
      add('mcp-server', key + 'pin', 'warn', `Tool server “${s.name}” installs its newest available version`,
        `${location} It can run a new release without review because no exact version is set.`,
        s.file, { ...facts, command: s.command, package: s.package, version: s.version, ecosystem: s.ecosystem },
        s.ecosystem === 'container' ? 'Pin the image by digest.' : 'Set an exact version in this settings file.');
    }
    if (ctx.intel && (s.ecosystem === 'npm' || s.ecosystem === 'PyPI') && s.package) {
      const hits = ctx.intel.match(s.ecosystem, s.package, s.pinned ? s.version : null).filter(h => !h.withdrawn);
      const bad = hits.some(h => h.malicious);
      if (bad || s.pinned && hits.length) {
        const kind = bad ? 'malicious-package' : 'advisory';
        add(kind, key + (s.version ?? ''), bad ? 'alarm' : 'warn',
          bad ? `“${s.name}” uses a package known to be harmful` : `“${s.name}” uses a package with a reported security issue`,
          `${location} A public report names ${s.package}${s.version ? ' ' + s.version : ''}.`,
          s.file, { ...facts, package: s.package, version: s.version, advisoriesTotal: hits.length,
            advisories: hits.slice(0, 20).map(h => ({ id: h.id, severity: h.severity, fixed: h.fixed?.slice(0, 25), fixedTotal: h.fixed?.length ?? 0, summary: h.summary, url: h.url })) },
          bad ? 'Disable this server and review any running copy.' : 'Check the public advisory and update to an affected-version replacement.');
      }
    }
  }
  const perFile = new Map(), retained = [];
  for (const server of servers) {
    if (retained.length >= 2000) break;
    const count = perFile.get(server.file) ?? 0;
    if (count >= 200) continue;
    perFile.set(server.file, count + 1);
    retained.push(server);
  }
  const inventory = { agents, unknownTotal: unknown.matched.size, unknownTruncated: unknown.truncated || unknown.matched.size > 100,
    serversTotal: servers.length, servers: retained.map(({ owner, file, project, name, transport, command, origin, package: pkg, version, pinned, ecosystem, disabled, preapproved, secrets }) =>
    ({ owner, file, project, name, transport, command, origin, package: pkg, version, pinned, ecosystem, disabled, preapproved, secrets: secrets.length })), projectFiles: proj.found.length };
  return { findings, inventory, coverage };
}

export default { id: 'agents', title: 'AI agents', every: 6 * 3600_000, run: scanAgents };

export const _test = { get, hookList, permissions, dirname };
