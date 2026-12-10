import { createHash, randomUUID } from 'node:crypto';
import { closeSync, constants, fstatSync, fsyncSync, ftruncateSync, lstatSync, openSync, readSync, writeSync,
  realpathSync, readdirSync, renameSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { chmodSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { AGENT_RULES } from './workflow-instructions.js';
import { readJsonOr, writeJson } from './files.js';
import { openPrivateRead, sameIdentity, windowsLstat } from './private-file.js';
import { canonicalPathMatches, overlaps, within } from './path-scope.js';

const BACKUPS = 300;
const BACKUPS_PER_AGENT = 10;
const START_GROUPS = 100;
const backupName = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\.json$/u;
const begin = '<!-- kempt:begin -->';
const end = '<!-- kempt:end -->';
const legacyBlock = [
  begin,
  'At the start of each session, call kempt_check_in with your agent name.',
  'Before you add a dependency, call kempt_check_package.',
  'To set aside caches, build output or logs, use kempt_propose so the person can decide.',
  'Check kempt_tasks for work the person has handed to you.',
  end,
].join('\n');
export const CHECK_IN_PROMPT = AGENT_RULES.join('\n');
export const CHECK_IN_RULE = begin + '\n' + CHECK_IN_PROMPT + '\n' + end;

const sevenDays = 7 * 24 * 3600_000;
const maxFile = 1 << 20;
const normalize = name => String(name ?? '').toLowerCase().replace(/[^a-z0-9]/gu, '');
const aliases = { claudecode: 'claude', geminicli: 'gemini', hermesagent: 'hermes', githubcopilotcli: 'copilot' };
const agentKey = name => aliases[normalize(name)] ?? normalize(name);
const fault = (message, code = 'conflict') => Object.assign(new Error(message), { code });
const digest = text => createHash('sha256').update(text).digest('hex');
const replaceThrough = (fd, text) => {
  const data = Buffer.from(text);
  let offset = 0;
  while (offset < data.length) {
    const written = writeSync(fd, data, offset, data.length - offset, offset);
    if (!written) throw fault('Kempt could not finish writing the agent settings.');
    offset += written;
  }
  ftruncateSync(fd, data.length);
  fsyncSync(fd);
};
const isObject = value => value && typeof value === 'object' && !Array.isArray(value);
const loopback = value => /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/u.test(value ?? '') &&
  Number(value.split(':').at(-1)) <= 65535 ? value : null;

function fallback(agent, platform) {
  const name = agentKey(agent.id ?? agent.name);
  const observed = (agent.files ?? []).filter(file => !file.managed).map(file => file.path);
  const source = file => observed.find(path => typeof path === 'string' && path.split(/[\\/]/u).at(-1) === file);
  const underHome = (...pieces) => join(platform.home, ...pieces);
  if (name === 'claude') return { rules: underHome('.claude', 'CLAUDE.md'), hook: source('settings.json') ?? underHome('.claude', 'settings.json'), commandName: 'claude' };
  if (name === 'codex') {
    const dir = source('config.toml') ? dirname(source('config.toml')) : underHome('.codex');
    return { rules: join(dir, 'AGENTS.md'), hook: join(dir, 'hooks.json'), commandName: 'codex' };
  }
  if (name === 'gemini') return { rules: underHome('.gemini', 'GEMINI.md'), hook: source('settings.json') ?? underHome('.gemini', 'settings.json'), commandName: 'gemini' };
  if (name === 'opencode') {
    const config = source('opencode.json') ?? source('opencode.jsonc');
    return { rules: join(config ? dirname(config) : join(platform.xdgConfig, 'opencode'), 'AGENTS.md') };
  }
  return {};
}

// Locate JSON values without serializing the rest of a settings file. JSON.parse verifies the input first.
function jsonLayout(text) {
  const tokens = [...text.matchAll(/"(?:\\.|[^"\\])*"|[{}\[\]:,]|[^{}\[\]:,\s]+/gu)];
  const value = index => tokens[index][0];
  const endOf = index => {
    if (!['{', '['].includes(value(index))) return index + 1;
    let depth = 1;
    for (let next = index + 1; next < tokens.length; next++) {
      if (['{', '['].includes(value(next))) depth++;
      if (['}', ']'].includes(value(next)) && --depth === 0) return next + 1;
    }
    throw fault('The agent settings have incomplete JSON.');
  };
  const member = (index, name) => {
    let found;
    for (let i = index + 1; value(i) !== '}'; ) {
      const field = { key: i, value: i + 2, end: endOf(i + 2) };
      if (JSON.parse(value(i)) === name) {
        if (found) throw fault('The agent settings repeat the same hook setting.');
        found = field;
      }
      i = field.end + (value(field.end) === ',' ? 1 : 0);
    }
    return found;
  };
  const before = index => tokens[index].index;
  const after = index => before(index) + value(index).length;
  return { value, endOf, member, before, after };
}

function newHook(group, parsed, text) {
  const json = jsonLayout(text);
  const hooks = json.member(0, 'hooks');
  const start = hooks && json.member(hooks.value, 'SessionStart');
  if (start) return { offset: json.after(start.value), insert: JSON.stringify(group) + (parsed.hooks.SessionStart.length ? ', ' : '') };
  if (hooks) return { offset: json.after(hooks.value),
    insert: '"SessionStart": ' + JSON.stringify([group]) + (Object.keys(parsed.hooks).length ? ', ' : '') };
  return { offset: json.after(0),
    insert: '\n  "hooks": ' + JSON.stringify({ SessionStart: [group] }) + (Object.keys(parsed).length ? ',' : '') + '\n' };
}

function removeHook(group, parsed, text) {
  const groups = parsed.hooks?.SessionStart ?? [];
  const index = groups.findIndex(entry => JSON.stringify(entry) === JSON.stringify(group));
  if (index < 0) return null;
  const json = jsonLayout(text);
  const start = json.member(json.member(0, 'hooks').value, 'SessionStart');
  let first = start.value + 1;
  for (let i = 0; i < index; i++) first = json.endOf(first) + 1;
  const next = json.endOf(first);
  const hasNext = index + 1 < groups.length;
  const from = index && !hasNext ? first - 1 : first;
  const to = hasNext ? next + 1 : next;
  return { offset: json.before(from), remove: text.slice(json.before(from), json.before(to)) };
}

function settingsJson(text) {
  let parsed;
  try { parsed = JSON.parse(text.replace(/^\uFEFF/u, '')); }
  catch { throw fault('Kempt could not read the agent settings as JSON.'); }
  if (!isObject(parsed) || (Object.hasOwn(parsed, 'hooks') && !isObject(parsed.hooks)) ||
      (Object.hasOwn(parsed.hooks ?? {}, 'SessionStart') && !Array.isArray(parsed.hooks.SessionStart))) {
    throw fault('The agent’s start hooks use a format Kempt cannot edit.');
  }
  return parsed;
}

// The start hook runs a small launcher Kempt keeps in its data folder ({data}/bin), because `kempt` is not on the
// PATH when AgentHub installs it and the app folder changes with every version. Kempt rewrites the launcher at start.
export function launcherPath(dataDir, os) {
  return join(dataDir, 'bin', os === 'win32' ? 'kempt-check-in.cmd' : 'kempt-check-in');
}
export function launcherText({ os, node, entry, dataDir }) {
  const q = value => '"' + String(value).replace(/"/gu, '') + '"';
  return os === 'win32'
    ? '@echo off\r\n' + q(node) + ' ' + q(entry) + ' check-in --data ' + q(dataDir) + ' %*\r\n'
    : '#!/bin/sh\n# Written by Kempt at start; runs `kempt check-in` with the current Kempt version.\nexec ' + q(node) + ' ' + q(entry) + ' check-in --data ' + q(dataDir) + ' "$@"\n';
}

function hookGroup(commandName, launcher) {
  const hook = { type: 'command', command: (launcher ? '"' + launcher + '"' : 'kempt') + (launcher ? '' : ' check-in') + ' --agent ' + commandName };
  if (commandName === 'gemini') hook.name = 'kempt-check-in';
  return { hooks: [hook] };
}

function matchingPatch(text, patch) {
  if (!patch?.insert) return null;
  const at = text.indexOf(patch.insert);
  return at >= 0 && text.indexOf(patch.insert, at + patch.insert.length) < 0 ? { offset: at, remove: patch.insert } : null;
}

function startCommandPresent(parsed, group) {
  const command = group.hooks[0].command;
  return (parsed.hooks?.SessionStart ?? []).some(row =>
    (Array.isArray(row?.hooks) ? row.hooks : [row]).some(entry => entry?.command === command));
}

function statPath(path) {
  try { return process.platform === 'win32' ? windowsLstat(path) : lstatSync(path, { bigint: true }); }
  catch (error) { if (error.code === 'ENOENT') return null; throw error; }
}

function sameFile(a, b) {
  return a === null || b === null ? a === b : sameIdentity(a, b) &&
    a.mode === b.mode && a.size === b.size && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
}

export function createAgentRules({ dataDir, platform, settings, inventory, seen, changed, hubOrigin, liveAgents = () => [], now = Date.now,
  node = process.execPath, entry = fileURLToPath(new URL('../bin/kempt.js', import.meta.url)) }) {
  let launcher = null;
  try {
    const file = launcherPath(dataDir, platform.os);
    mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
    writeFileSync(file, launcherText({ os: platform.os, node, entry, dataDir }), { mode: 0o700 });
    if (platform.os !== 'win32') chmodSync(file, 0o700);
    launcher = file;
  } catch { /* hooks fall back to `kempt` on the PATH */ }
  const registryFile = join(dataDir, 'agent-rules.json');
  const managed = readJsonOr(registryFile, {});
  const backupDir = join(dataDir, 'backups');
  function pruneBackups(reserve, agent) {
    let files;
    try { files = readdirSync(backupDir, { withFileTypes: true }); }
    catch (error) { if (error.code === 'ENOENT') return; throw error; }
    const protectedPaths = new Set(Object.values(managed).map(row => row?.backup));
    const backups = files.filter(entry => entry.isFile() && backupName.test(entry.name)).map(entry => {
      const file = join(backupDir, entry.name);
      let row;
      try { row = readJsonOr(file, null); } catch { /* retain unverifiable files */ }
      return { file, agent: row?.agent, at: row?.at ?? 0, protected: protectedPaths.has(file) || !row };
    }).sort((a, b) => Number(b.protected) - Number(a.protected) || b.at - a.at || b.file.localeCompare(a.file));
    const counts = new Map(reserve ? [[agent, reserve]] : []);
    let retained = reserve;
    for (const backup of backups) {
      const count = counts.get(backup.agent) ?? 0;
      if (backup.protected || retained < BACKUPS && count < BACKUPS_PER_AGENT) {
        retained++;
        counts.set(backup.agent, count + 1);
      } else unlinkSync(backup.file);
    }
    if (reserve && (retained > BACKUPS || counts.get(agent) > BACKUPS_PER_AGENT)) {
      throw fault('The Kempt backup list is full of active records.');
    }
  }
  pruneBackups(0);
  const found = () => inventory().agents ?? [];
  const effective = agent => {
    const defaults = fallback(agent, platform);
    const hook = isObject(agent.hooks) ? agent.hooks : {};
    const supportsHook = agent.hooks !== false && hook.supported !== false && hook.support !== false;
    return {
      rule: Object.hasOwn(agent, 'globalRulesFile') ? agent.globalRulesFile : defaults.rules,
      hook: defaults.commandName && supportsHook ? (hook.file ?? hook.path ?? agent.hookFile ?? defaults.hook) : null,
      commandName: defaults.commandName,
    };
  };

  function fileState(path) {
    if (typeof path !== 'string' || !isAbsolute(path) || path.includes('\0') || overlaps(dataDir, path, platform.os)) {
      throw fault('Kempt could not verify this agent’s global settings file.');
    }
    const root = [platform.home, platform.appData, platform.xdgConfig].find(dir =>
      within(dir, path, platform.os) && relative(dir, path) && !relative(dir, path).startsWith('..'));
    if (!root || settings.neverTouch?.some(dir => overlaps(dir, path, platform.os))) {
      throw fault('The agent settings are outside your allowed folders.');
    }
    const parent = dirname(path);
    const parentStat = statPath(parent);
    if (!parentStat?.isDirectory() || !canonicalPathMatches(parent, realpathSync(parent), platform.os)) {
      throw fault('Kempt could not verify the folder for these agent settings.');
    }
    const st = statPath(path);
    if (!st) return { text: '', st: null, parentStat };
    if (!st.isFile() || st.nlink !== 1n || st.size > BigInt(maxFile) ||
        (process.platform !== 'win32' && Number(st.uid) !== process.getuid?.())) {
      throw fault('Kempt could not safely read these agent settings.');
    }
    const fd = openPrivateRead(path);
    try {
      if (!sameFile(st, fstatSync(fd, { bigint: true }))) throw fault('The agent settings changed while being checked.');
      const buffer = Buffer.alloc(Number(st.size));
      let offset = 0;
      while (offset < buffer.length) {
        const bytes = readSync(fd, buffer, offset, buffer.length - offset, offset);
        if (!bytes) break;
        offset += bytes;
      }
      const text = buffer.toString('utf8');
      if (offset !== buffer.length || !Buffer.from(text).equals(buffer) || !sameFile(st, fstatSync(fd, { bigint: true }))) {
        throw fault('The agent settings changed or are not saved as UTF-8.');
      }
      return { text, st, parentStat };
    } finally { closeSync(fd); }
  }

  function verified(path, before) {
    return sameFile(before.st, statPath(path)) && sameIdentity(before.parentStat, statPath(dirname(path)) ?? {});
  }

  function writeTarget(path, before, next) {
    if (!verified(path, before)) throw fault('The agent settings changed. Preview the change again.');
    if (next === null) { rmSync(path); return; }
    if (platform.os === 'win32' && before.st) {
      // Preserve explicit Windows permissions by keeping the same file.
      const fd = openSync(path, constants.O_RDWR);
      try {
        if (!sameFile(before.st, fstatSync(fd, { bigint: true })) || !verified(path, before)) {
          throw fault('The agent settings changed. Preview the change again.');
        }
        try { replaceThrough(fd, next); }
        catch (error) { replaceThrough(fd, before.text); throw error; }
      } finally { closeSync(fd); }
      return;
    }
    if (!before.st) {
      writeFileSync(path, next, { flag: 'wx', mode: 0o600 });
      return;
    }
    const tmp = join(dirname(path), '.kempt-' + randomUUID() + '.tmp');
    try {
      writeFileSync(tmp, next, { flag: 'wx', mode: Number(before.st.mode & 0o777n) });
      if (!verified(path, before)) throw fault('The agent settings changed. Preview the change again.');
      renameSync(tmp, path);
    } finally { rmSync(tmp, { force: true }); }
  }

  function mutate(agent, kind, add) {
    const config = effective(agent), path = config[kind];
    const label = kind === 'rule' ? 'Kempt rule' : 'start check';
    const id = agent.id ?? agentKey(agent.name);
    const key = id + ':' + kind;
    if (!path || agent.unknown === true || agent.known === false || String(agent.id ?? '').startsWith('unknown')) throw fault('This agent does not have a supported global ' + label + ' file.');
    const before = fileState(path);
    const { text } = before;
    const previous = managed[key]?.file === path ? managed[key] : null;
    const eol = text.includes('\r\n') ? '\r\n' : '\n';
    const block = CHECK_IN_RULE.replaceAll('\n', eol);
    let patch, next, upgraded, replacement;
    if (kind === 'rule') {
      const initial = text.indexOf(begin);
      const closing = text.indexOf(end);
      const present = initial !== -1 || closing !== -1;
      const legacy = legacyBlock.replaceAll('\n', eol);
      const old = present ? text.slice(initial, closing + end.length) : '';
      if (present && (initial === -1 || closing < initial || text.indexOf(begin, initial + begin.length) !== -1 ||
          text.indexOf(end, closing + end.length) !== -1 || ![block, legacy].includes(old))) {
        throw fault('This file has a changed Kempt rule. Review the marked block before editing it.');
      }
      upgraded = add && old === legacy;
      if (upgraded) {
        patch = { offset: initial, remove: old, insert: block };
        replacement = previous?.patch?.insert?.includes(old) ? { ...previous.patch, insert: previous.patch.insert.replace(old, block) }
          : { offset: initial, insert: block + (text.startsWith(eol, closing + end.length) ? eol : '') };
      } else {
        if (present === add) return { ok: true, agent: id, file: path, present };
        if (add) patch = { offset: text.length, insert: (text ? (text.endsWith(eol) ? eol : eol + eol) : '') + block + eol };
        else patch = matchingPatch(text, previous?.patch) ?? { offset: initial, remove: old + (text.startsWith(eol, initial + old.length) ? eol : '') };
      }
    } else {
      const group = hookGroup(config.commandName, launcher);
      const original = text || '{}\n';
      const source = original.replace(/^\uFEFF/u, '');
      const bom = original.length - source.length;
      const parsed = settingsJson(original);
      const present = startCommandPresent(parsed, group);
      if (present === add) return { ok: true, agent: id, file: path, present };
      if (add) {
        if ((parsed.hooks?.SessionStart?.length ?? 0) >= START_GROUPS) {
          throw fault('This agent already has the maximum of 100 session-start groups.');
        }
        patch = newHook(group, parsed, source);
        patch.offset += bom;
        if (!text) patch = { offset: 0, insert: original.slice(0, patch.offset) + patch.insert + original.slice(patch.offset) };
      } else {
        if (!previous) throw fault('This start check was added outside Kempt. Review it in the agent settings.');
        patch = matchingPatch(text, previous.patch) ?? removeHook(group, parsed, source);
        if (!patch) throw fault('The start check changed. Review it in the agent settings.');
        if (patch.remove !== previous.patch.insert) patch.offset += bom;
      }
    }
    next = text.slice(0, patch.offset) + (patch.insert ?? '') + text.slice(patch.offset + (patch.remove?.length ?? 0));
    if (!add && next === '' && previous?.created) next = null;
    if (kind === 'hook' && next !== null) settingsJson(next);
    if (next !== null && Buffer.byteLength(next) > maxFile) throw fault('The agent settings file is too large to update safely.');

    pruneBackups(1, id);
    const backup = join(backupDir, randomUUID() + '.json');
    // Keep an inverse of the Kempt edit only. Existing credentials stay in their original file.
    // The fallback removal can include whitespace or braces belonging to the matching Kempt hook only.
    writeJson(backup, { agent: id, file: path, kind, at: now(), previousHash: digest(text), created: !before.st,
      ...(add ? { patch, priorBackup: upgraded ? previous?.backup : undefined } : { removing: true, priorBackup: previous?.backup }) });
    if (add) {
      managed[key] = { file: path, patch: replacement ?? patch, backup,
        created: upgraded ? Boolean(previous?.created) : !before.st };
      writeJson(registryFile, managed);
    }
    writeTarget(path, before, next);
    if (!add && previous) {
      delete managed[key];
      writeJson(registryFile, managed);
    }
    changed('agents');
    return { ok: true, agent: id, file: path, present: add, backup };
  }

  function getAgent(name) {
    const agent = found().find(agent => agentKey(agent.id) === agentKey(name) || agentKey(agent.name) === agentKey(name));
    if (!agent) throw fault('Run the agents check to find this agent first.', 'not_found');
    return agent;
  }

  function preview(agent) {
    const config = effective(agent);
    let present = false, hookAdded = false, updateAvailable = false;
    const problems = {};
    if (config.rule) try {
      const text = fileState(config.rule).text;
      present = text.includes(begin);
      updateAvailable = text.includes(legacyBlock.replaceAll('\n', text.includes('\r\n') ? '\r\n' : '\n'));
    } catch { problems.rule = 'Kempt could not verify the global rules file.'; }
    const group = config.hook && hookGroup(config.commandName, launcher);
    if (group) try {
      const text = fileState(config.hook).text;
      hookAdded = text ? startCommandPresent(settingsJson(text), group) : false;
    } catch { problems.hook = 'Kempt could not verify the start settings.'; }
    return { agent: agent.id ?? agentKey(agent.name), file: config.rule ?? null, text: CHECK_IN_RULE, prompt: CHECK_IN_PROMPT, present, updateAvailable,
      canAdd: Boolean(config.rule) && !problems.rule,
      hook: group ? { file: config.hook, text: JSON.stringify({ SessionStart: [group] }, null, 2),
        command: group.hooks[0].command, present: hookAdded, canAdd: !problems.hook } : null, problems };
  }

  const operation = (kind, add) => name => {
    try { return mutate(getAgent(name), kind, add); }
    catch (error) {
      if (error.code === 'conflict' || error.code === 'not_found') throw error;
      throw fault('Kempt could not update the agent settings file.');
    }
  };

  return {
    preview: name => preview(getAgent(name)),
    add: operation('rule', true), remove: operation('rule', false),
    addHook: operation('hook', true), removeHook: operation('hook', false),
    list() {
      const checked = Object.values(seen()).sort((a, b) => b.lastSeen - a.lastSeen || a.name.localeCompare(b.name));
      const installed = found().map(agent => {
        const lastSeen = Math.max(0, ...checked.filter(row => [agentKey(agent.id), agentKey(agent.name)].includes(agentKey(row.name)))
          .map(row => row.lastSeen ?? 0)) || null;
        // Connected: AgentHub reports a live session from this agent, or the agent's own MCP config lists AgentHub.
        const first = normalize(String(agent.name ?? '').split(/[\s-]+/u)[0] ?? '');
        const live = first.length >= 3 && liveAgents().some(name => normalize(name).startsWith(first));
        const connected = live || agent.connected === true || agent.connectedToAgentHub === true || (inventory().servers ?? []).some(server =>
          !server.disabled && [agentKey(agent.id), agentKey(agent.name)].includes(agentKey(server.owner)) &&
          ['agenthub', 'intercomagenthub'].includes(normalize(server.name)));
        const unknown = agent.unknown === true || agent.known === false || String(agent.id ?? '').startsWith('unknown');
        const status = unknown ? 'found' : lastSeen && now() - lastSeen <= sevenDays ? 'checking-in' : connected ? 'connected' : 'disconnected';
        const descriptions = { found: 'Found, not checked yet', 'checking-in': 'Checks in with Kempt',
          connected: 'Connected to AgentHub, but does not check in yet', disconnected: 'Not connected to AgentHub' };
        const rule = unknown ? null : preview(agent);
        return { id: agent.id ?? agentKey(agent.name), name: agent.name, installed: Boolean(agent.installed),
          checkedIn: lastSeen, lastSeen, connected, unknown, status, statusText: descriptions[status],
          rule, prompt: CHECK_IN_PROMPT, connect: status === 'disconnected' ? {
            text: 'Open AgentHub and choose Connect for ' + agent.name + '.',
            url: loopback(hubOrigin),
          } : null };
      });
      return { installed, agents: checked, unknownTotal: inventory().unknownTotal ?? installed.filter(row => row.unknown).length,
        unknownTruncated: Boolean(inventory().unknownTruncated) };
    },
  };
}
