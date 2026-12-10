import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { lstat, realpath } from 'node:fs/promises';
import { canonicalPathMatches, within } from '../path-scope.js';
import { entropy, findSecrets, secretEntry } from '../secretlike.js';

// Names and executable paths are useful facts. Values in commands and settings are never displayed here.
export function safeName(value) {
  const name = String(value).replace(/[\x00-\x1f\x7f]/gu, ' ').trim();
  return findSecrets(name, { max: 1 }).length || /(?:key|token|password|secret|auth)=/iu.test(name) ||
    /^[A-Za-z0-9_+/=-]{32,}$/u.test(name) && entropy(name) > 4 ? '[hidden]' : name.slice(0, 100);
}

export const fileName = path => safeName(basename(path.replace(/\\/gu, '/')));
const location = name => name.split('.').map(safeName).join('.').slice(0, 240);

export function configSecrets(value) {
  const hits = [];
  let remaining = 20_000;
  function visit(item, key, prefix, depth) {
    if (--remaining < 0 || depth > 25 || hits.length >= 50) return;
    if (typeof item === 'string') {
      const match = secretEntry(key, item);
      if (match) hits.push({ where: location(prefix), type: match.type, fingerprint: match.fingerprint });
    } else if (item && typeof item === 'object') {
      for (const [k, child] of Object.entries(item)) {
        if (remaining <= 0 || hits.length >= 50) break;
        // MCP declarations have their own named findings and field-level redaction.
        if (['mcp', 'mcpServers', 'mcp_servers'].includes(k)) continue;
        visit(child, k.replace(/([a-z])([A-Z])/gu, '$1_$2'), prefix ? prefix + '.' + k : k, depth + 1);
      }
    }
  }
  visit(value, '', '', 0);
  return hits;
}

export function envSecrets(text) {
  const hits = [];
  for (const [index, raw] of text.split(/\r?\n/u).entries()) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/u.exec(raw);
    if (!m) continue;
    const value = m[2].trim();
    const plain = /^(['"])(.*?)\1(?:\s*#.*)?$/u.exec(value)?.[2] ?? value.replace(/\s+#.*$/u, '');
    const hit = secretEntry(m[1], plain);
    if (hit) hits.push({ where: safeName(m[1]), line: index + 1, type: hit.type, fingerprint: hit.fingerprint });
    if (hits.length >= 50) break;
  }
  return hits;
}

export function commandHook(event, raw, matcher) {
  const cmd = Array.isArray(raw) ? raw.filter(x => typeof x === 'string').join(' ') : raw;
  if (typeof cmd !== 'string' || !cmd.trim()) return null;
  const first = /^\s*(?:"([^"]+)"|'([^']+)'|([^\s;|&]+))/u.exec(cmd);
  const executable = first && /^[\w ./~\\:-]+$/u.test(first[1] ?? first[2] ?? first[3]) ?
    fileName(first[1] ?? first[2] ?? first[3]) : 'a command';
  return {
    event: safeName(event), matcher: typeof matcher === 'string' ? safeName(matcher) : undefined, command: executable,
    fetches: /\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|requests\s*\.\s*get|urllib\.request|fetch)\b/iu.test(cmd),
  };
}

export function scheduledHooks(config) {
  const jobs = Array.isArray(config) ? config : config?.jobs;
  if (!Array.isArray(jobs)) return [];
  return jobs.slice(0, 200).flatMap((job, i) => {
    if (!job || job.enabled === false || ['paused', 'disabled', 'completed'].includes(job.state)) return [];
    const name = job.name ?? job.id ?? 'Job ' + (i + 1);
    // Job prompts are private conversation content, not executable configuration.
    const hook = commandHook(name, job.script ?? job.command ?? job.payload?.command);
    return hook ? [{ ...hook, script: typeof job.script === 'string' ? job.script : undefined }] : [];
  });
}

export function makeAgentPaths(ctx) {
  const { home, os } = ctx.platform;
  const canonicalHome = realpath(home).catch(() => resolve(home));
  const excluded = path => !isAbsolute(path) || (ctx.settings.neverTouch ?? []).some(root => within(root, path, os));
  async function stat(path) {
    if (ctx.signal?.aborted || excluded(path)) return null;
    try {
      const item = await lstat(path);
      if (item.isSymbolicLink()) return null;
      const canonical = await realpath(path);
      const expected = within(home, path, os) ? join(await canonicalHome, relative(home, path)) : path;
      return canonicalPathMatches(expected, canonical, os) ? item : null;
    } catch { return null; }
  }
  async function walk(root, visit, opts) {
    if (!(await stat(root))?.isDirectory()) return {};
    return ctx.walk(root, entry => {
      if (excluded(entry.path)) return 'skip';
      return visit(entry);
    }, opts);
  }
  return { stat, walk, excluded };
}

const EVIDENCE = /^(?:\.?mcp(?:[-_]?(?:settings|config|servers))?\.(?:jsonc?|ya?ml|toml)|(?:agent[-_])?hooks\.(?:jsonc?|ya?ml|toml)|(?:agents?|rules|agent[-_]rules)\.md)$/iu;

export async function findUnknownAgents(ctx, paths, defs, editorRoots) {
  const home = ctx.platform.home;
  const recognized = defs.flatMap(d => [...d.marker, ...(d.extraMarkers ?? []), ...(d.files ?? []).map(f => dirname(f.path))])
    .filter(p => ![home, ...editorRoots].includes(p));
  const candidates = [
    { root: home, hidden: true },
    ...new Set([ctx.platform.xdgConfig, ctx.platform.appData, ctx.platform.appSupport,
      ...editorRoots.map(root => join(root, 'globalStorage'))].filter(Boolean)),
  ];
  const matched = new Map();
  let truncated = false;
  for (const item of candidates) {
    const root = item.root ?? item;
    const known = path => recognized.some(marker => within(marker, path, ctx.platform.os));
    const r = await paths.walk(root, ({ path, name, depth, dirent }) => {
      if (depth === 0 && (!dirent.isDirectory() || item.hidden && (!name.startsWith('.') || name === '.config'))) return 'skip';
      if (known(path)) return 'skip';
      if (dirent.isDirectory()) return depth === 0 || /^(?:config|settings)$/iu.test(name) ? undefined : 'skip';
      if (!dirent.isFile() || depth < 1 || !EVIDENCE.test(name)) return;
      const folder = depth === 1 ? dirname(path) : dirname(dirname(path));
      const files = matched.get(folder) ?? [];
      files.push(path);
      matched.set(folder, files);
    }, { maxDepth: 2, maxEntries: 2700, maxMs: 1200 });
    truncated ||= Boolean(r.truncated);
  }
  return { matched, truncated };
}
