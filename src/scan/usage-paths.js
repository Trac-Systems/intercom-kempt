import { lstat, realpath } from 'node:fs/promises';
import { posix, win32 } from 'node:path';
import { short } from '../findings.js';
import { findSecrets } from '../secretlike.js';

export const pathFor = platform => platform.os === 'win32' ? win32 : posix;
export const foldPath = (platform, value) => platform.os === 'linux' ? value : value.toLowerCase();
export const pathKey = (platform, value) => foldPath(platform, pathFor(platform).normalize(value));
export const pathId = (platform, kind, value) => kind + ':' + short(pathKey(platform, value));

export function cleanLabel(value) {
  if (typeof value !== 'string' || findSecrets(value, { max: 1 }).length ||
      /https?:\/\/|(?:token|secret|password|api[-_]?key)\s*[:=]/iu.test(value)) return '';
  return value.replace(/[\x00-\x1f\x7f]/gu, '').trim().slice(0, 100);
}

export function localPath(platform, value) {
  if (typeof value !== 'string' || value.length > 4096 || /[\x00-\x1f\x7f]/u.test(value) ||
      findSecrets(value, { max: 1 }).length) return null;
  if (platform.os === 'win32' ? !/^[a-z]:[\\/]/iu.test(value) : !value.startsWith('/')) return null;
  return pathFor(platform).normalize(value);
}

export function beneath(platform, parent, child) {
  const path = pathFor(platform);
  const relative = path.relative(pathKey(platform, parent), pathKey(platform, child));
  return !!relative && relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative);
}

export async function inspectPath(ctx, value) {
  const { platform } = ctx;
  const path = localPath(platform, value);
  if (!path) return { state: 'inaccessible' };
  const fs = ctx.fs ?? { lstat, realpath };
  try {
    const stat = await fs.lstat(path);
    if ((!stat.isDirectory() && !stat.isFile()) || pathKey(platform, await fs.realpath(path)) !== pathKey(platform, path)) {
      return { state: 'inaccessible' };
    }
    return { state: 'present', directory: stat.isDirectory() };
  } catch (error) {
    return { state: error.code === 'ENOENT' || error.code === 'ENOTDIR' ? 'missing' : 'inaccessible' };
  }
}

export const AGENTS = [
  { id: 'claude-code', name: 'Claude Code', executables: ['claude', 'claude-code'], homes: ['.claude'] },
  { id: 'codex', name: 'Codex', executables: ['codex', 'codex-cli'], homes: ['.codex'] },
  { id: 'gemini', name: 'Gemini CLI', executables: ['gemini', 'gemini-cli'], homes: ['.gemini'] },
  { id: 'hermes', name: 'Hermes Agent', executables: ['hermes', 'hermes-agent', 'hermes_cli'], homes: ['.hermes'] },
  { id: 'cursor-agent', name: 'Cursor Agent', executables: ['cursor-agent'], homes: ['.cursor', '.cursor-agent'] },
  { id: 'copilot', name: 'GitHub Copilot CLI', executables: ['copilot', 'github-copilot-cli'], homes: ['.copilot'] },
  { id: 'opencode', name: 'OpenCode', executables: ['opencode'], homes: ['.opencode'], xdg: ['opencode'] },
  { id: 'goose', name: 'Goose', executables: ['goose'], homes: ['.goose'], xdg: ['goose'] },
  { id: 'aider', name: 'Aider', executables: ['aider'], homes: ['.aider'] },
  { id: 'qwen', name: 'Qwen Code', executables: ['qwen', 'qwen-code'], homes: ['.qwen'] },
  { id: 'amp', name: 'Amp', executables: ['amp'], homes: ['.amp'], xdg: ['amp'] },
  { id: 'kiro', name: 'Kiro CLI', executables: ['kiro-cli'], homes: ['.kiro'] },
].map(agent => ({ ...agent, id: 'agent:' + agent.id }));

export const BROWSERS = [
  ['Chrome', ['google chrome', 'google-chrome', 'chrome', 'chromium', 'org.chromium.chromium', 'com.google.chrome']],
  ['Edge', ['microsoft edge', 'microsoft-edge', 'msedge', 'com.microsoft.edge']],
  ['Brave', ['brave browser', 'brave-browser', 'brave', 'com.brave.browser']],
  ['Arc', ['arc', 'thebrowsercompany.arc', 'company.thebrowser.arc']],
  ['Vivaldi', ['vivaldi', 'vivaldi-bin', 'com.vivaldi.vivaldi']],
  ['Opera', ['opera', 'opera gx', 'com.opera.opera']],
  ['Firefox', ['firefox', 'firefox-bin', 'firefox-esr', 'mozilla firefox', 'org.mozilla.firefox']],
  ['Safari', ['safari', 'safari technology preview', 'com.apple.safari']],
];

export function browserName(...labels) {
  for (const label of labels) {
    const name = label?.toLowerCase().replace(/\.(exe|app)$/u, '');
    const found = BROWSERS.find(([, aliases]) => aliases.some(alias => name === alias ||
      name?.startsWith(alias + ' helper') || /^(?:[ -](?:beta|dev|nightly|stable|canary))(?:$|[ -])/u.test(name?.slice(alias.length) ?? '') &&
      name.startsWith(alias)));
    if (found) return found[0];
  }
}

export function macBundle(executable) {
  return /^(.+?\.app)(?:\/(?:Contents\/|$)|$)/iu.exec(executable ?? '')?.[1];
}

export function windowsProgramRoots(platform) {
  const path = pathFor(platform);
  const drive = path.parse(platform.home).root;
  const local = platform.localAppData ?? path.join(platform.home, 'AppData', 'Local');
  return [...new Set([...(platform.programFiles ?? []), path.join(drive, 'Program Files'),
    path.join(drive, 'Program Files (x86)'), path.join(local, 'Programs')])];
}

const executableSubdir = /^(?:application|app|bin|bin64|current|x64|x86|\d+(?:\.\d+)+)$/iu;

export function windowsProduct(platform, executable) {
  const path = pathFor(platform);
  const local = platform.localAppData ?? path.join(platform.home, 'AppData', 'Local');
  for (const product of ['Google\\Chrome', 'Microsoft\\Edge', 'BraveSoftware\\Brave-Browser', 'Vivaldi']) {
    const dir = path.join(local, product);
    if (beneath(platform, dir, executable)) return dir;
  }
  const root = windowsProgramRoots(platform).find(dir => beneath(platform, dir, executable));
  if (!root) return null;
  const parts = path.relative(root, executable).split(path.sep);
  if (parts.length < 2) return null;
  const depth = parts.length >= 3 && !executableSubdir.test(parts[1]) ? 2 : 1;
  return path.join(root, ...parts.slice(0, depth));
}
