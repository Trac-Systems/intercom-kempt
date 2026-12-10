// What starts by itself: launch agents (macOS), autostart + systemd user units + cron (Linux), Run keys, Startup
// folder and scheduled tasks (Windows). Read-only. Flags what malware and leftover agent tooling typically look like.
import { join, basename, isAbsolute } from 'node:path';
import { readdir, lstat, readFile } from 'node:fs/promises';
import { findingId } from '../findings.js';
import { bytesLabel, dateLabel, pathLabel } from '../finding-text.js';
import { parsePlist } from '../plist.js';
import { redactArgs } from '../secretlike.js';

const list = async p => { try { return await readdir(p, { withFileTypes: true }); } catch { return []; } };
const stat = async p => { try { return await lstat(p); } catch { return null; } };

const TEMPISH = /(^|[\\/])(tmp|temp|Downloads|\.cache|AppData[\\/]Local[\\/]Temp|Library[\\/]Caches)([\\/]|$)/iu;
const FETCH_RUN = /\b(curl|wget)\b[^|;&]*\|\s*(sh|bash|zsh|python3?|perl|node)\b|\b(iex|Invoke-Expression)\b|DownloadString|-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}|FromBase64String|base64\s+(-d|--decode)[^|]*\|\s*(sh|bash)/iu;
const DEV_TOOL = /\b(node|bun|deno|python3?|npx|tsx|ts-node|nodemon|vite|next|webpack|uvicorn|gunicorn|flask)\b/iu;

/** Look at one start entry and return the problems Kempt can state as facts. */
export async function judge(entry) {
  const problems = [];
  const cmdline = [entry.program, ...(entry.args ?? [])].filter(Boolean).join(' ');
  if (FETCH_RUN.test(cmdline)) problems.push('fetch-run');
  if (entry.program && TEMPISH.test(entry.program)) problems.push('temp-path');
  if (entry.program && isAbsolute(entry.program) && !(await stat(entry.program))) problems.push('missing');
  if (DEV_TOOL.test(basename(entry.program ?? '')) || (entry.args ?? []).some(a => /[\\/](node_modules|htdocs|projects|src|repos?)[\\/]/iu.test(a))) problems.push('dev-tool');
  if (entry.mtime && Date.now() - entry.mtime < 7 * 24 * 3600_000) problems.push('new');
  return problems;
}

async function macEntries(ctx) {
  const out = [];
  const dirs = [[join(ctx.platform.home, 'Library', 'LaunchAgents'), 'user'], ['/Library/LaunchAgents', 'all users'], ['/Library/LaunchDaemons', 'system']];
  for (const [dir, scope] of dirs) {
    for (const e of await list(dir)) {
      if (!e.name.endsWith('.plist') || e.isSymbolicLink()) continue;
      const path = join(dir, e.name);
      let buf; try { buf = await readFile(path); } catch { continue; }
      if (buf.length > 1 << 20) continue;
      const p = parsePlist(buf);
      if (!p || typeof p !== 'object') continue;
      const argv = Array.isArray(p.ProgramArguments) ? p.ProgramArguments.map(String) : [];
      const st = await stat(path);
      out.push({ source: 'Launch agent', scope, file: path, label: String(p.Label ?? e.name).slice(0, 200), program: String(p.Program ?? argv[0] ?? ''), args: argv.slice(p.Program ? 0 : 1),
        runAtLoad: !!p.RunAtLoad, keepAlive: !!p.KeepAlive, disabled: p.Disabled === true, mtime: st?.mtimeMs });
    }
  }
  return out;
}

function desktopEntry(text) {
  const o = {}; let inMain = false;
  for (const line of text.split(/\r?\n/u)) {
    if (/^\[Desktop Entry\]/u.test(line)) { inMain = true; continue; }
    if (/^\[/u.test(line)) { inMain = false; continue; }
    const m = inMain && /^([A-Za-z-]+)=(.*)$/u.exec(line);
    if (m) o[m[1]] = m[2];
  }
  return o;
}
const splitCmd = s => (s.match(/"[^"]*"|'[^']*'|\S+/gu) ?? []).map(x => x.replace(/^["']|["']$/gu, ''));

async function linuxEntries(ctx) {
  const out = [];
  for (const [dir, scope] of [[join(ctx.platform.xdgConfig, 'autostart'), 'user'], ['/etc/xdg/autostart', 'all users']]) {
    for (const e of await list(dir)) {
      if (!e.name.endsWith('.desktop')) continue;
      const path = join(dir, e.name);
      const d = desktopEntry((await ctx.readText(path, 256 << 10)) ?? '');
      if (d.Hidden === 'true' || (scope !== 'user' && d['X-GNOME-Autostart-enabled'] === 'false')) continue;
      const argv = splitCmd(d.Exec ?? '');
      const st = await stat(path);
      out.push({ source: 'Autostart', scope, file: path, label: d.Name ?? e.name, program: argv[0] ?? '', args: argv.slice(1), mtime: st?.mtimeMs });
    }
  }
  const unitDir = join(ctx.platform.xdgConfig, 'systemd', 'user');
  for (const e of await list(unitDir)) {
    if (!/\.(service|timer)$/u.test(e.name) || !e.isFile()) continue;
    const path = join(unitDir, e.name);
    const text = (await ctx.readText(path, 256 << 10)) ?? '';
    const exec = /^ExecStart=[-@+!:]*(.*)$/mu.exec(text)?.[1] ?? '';
    const argv = splitCmd(exec);
    const st = await stat(path);
    out.push({ source: 'systemd user unit', scope: 'user', file: path, label: e.name, program: argv[0] ?? '', args: argv.slice(1), mtime: st?.mtimeMs });
  }
  const cron = await ctx.run('crontab', ['-l'], { timeout: 5000 }).catch(() => null);
  if (cron?.code === 0) {
    for (const [i, line] of cron.stdout.split('\n').entries()) {
      if (!line.trim() || line.trim().startsWith('#') || /^\w+=/u.test(line.trim())) continue;
      const parts = line.trim().startsWith('@') ? line.trim().split(/\s+/u).slice(1) : line.trim().split(/\s+/u).slice(5);
      out.push({ source: 'cron', scope: 'user', file: 'crontab line ' + (i + 1), label: basename(parts[0] ?? '') || 'Line ' + (i + 1), program: parts[0] ?? '', args: parts.slice(1) });
    }
  }
  return out;
}

function parseCsv(text) {
  const rows = []; let row = [], cur = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"' && text[i + 1] === '"') { cur += '"'; i++; } else if (c === '"') q = false; else cur += c; continue; }
    if (c === '"') q = true; else if (c === ',') { row.push(cur); cur = ''; } else if (c === '\n' || c === '\r') { if (c === '\r' && text[i + 1] === '\n') i++; row.push(cur); rows.push(row); row = []; cur = ''; } else cur += c;
  }
  if (cur || row.length) { row.push(cur); rows.push(row); }
  return rows.filter(r => r.length > 1);
}
export const _parseCsv = parseCsv;

/** Split a Windows command line: first token = program (quoted or up to .exe), rest = args. */
export function splitWinCommand(cmd) {
  cmd = String(cmd ?? '').trim();
  let program, rest;
  if (cmd.startsWith('"')) { const end = cmd.indexOf('"', 1); program = cmd.slice(1, end < 0 ? undefined : end); rest = end < 0 ? '' : cmd.slice(end + 1); }
  else { const m = /^(.+?\.(?:exe|cmd|bat|com|vbs|js|ps1|lnk))(\s|$)/iu.exec(cmd); program = m ? m[1] : cmd.split(/\s+/u)[0]; rest = cmd.slice(program.length); }
  return { program: program.replace(/%([^%]+)%/gu, (_, v) => process.env[v] ?? '%' + v + '%'), args: splitCmd(rest.trim()) };
}

async function windowsEntries(ctx) {
  const out = [];
  const keys = [
    ['HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', 'user'], ['HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce', 'user'],
    ['HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', 'all users'], ['HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce', 'all users'],
    ['HKLM\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run', 'all users'],
  ];
  for (const [key, scope] of keys) {
    const r = await ctx.run('reg_query', [key], { timeout: 8000 }).catch(() => null);
    if (r?.code !== 0) continue;
    for (const line of r.stdout.split(/\r?\n/u)) {
      const m = /^\s{4}(.+?)\s{4}REG_(?:EXPAND_)?SZ\s{4}(.*)$/u.exec(line);
      if (!m) continue;
      const { program, args } = splitWinCommand(m[2]);
      out.push({ source: 'Run key', scope, file: key, label: m[1].slice(0, 120), program, args });
    }
  }
  const startupDirs = [[join(ctx.platform.appData, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'), 'user'], [join(ctx.platform.programData ?? 'C:\\ProgramData', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'StartUp'), 'all users']];
  for (const [dir, scope] of startupDirs) {
    for (const e of await list(dir)) {
      if (e.name.toLowerCase() === 'desktop.ini') continue;
      const path = join(dir, e.name);
      const st = await stat(path);
      out.push({ source: 'Startup folder', scope, file: path, label: e.name, program: path, args: [], mtime: st?.mtimeMs });
    }
  }
  const t = await ctx.run('schtasks', ['/query', '/fo', 'csv', '/v'], { timeout: 30_000 }).catch(() => null);
  if (t?.code === 0) {
    const rows = parseCsv(t.stdout);
    const header = rows.find(r => r.includes('TaskName')) ?? rows[0] ?? [];
    const col = n => header.indexOf(n);
    const seen = new Set();
    for (const r of rows) {
      if (r === header || r[col('TaskName')] === 'TaskName') continue;
      const name = r[col('TaskName')] ?? '';
      if (/^\\Microsoft\\/u.test(name) || seen.has(name)) continue;
      seen.add(name);
      const run = r[col('Task To Run')] ?? '';
      if (!run || /^COM handler$/iu.test(run)) continue;
      const { program, args } = splitWinCommand(run);
      const lastRun = Date.parse(r[col('Last Run Time')]);
      out.push({ source: 'Scheduled task', scope: r[col('Run As User')] ?? '', file: name, label: name.replace(/^\\/u, ''), program, args, lastRun, disabled: /disabled/iu.test(r[col('Scheduled Task State')] ?? '') });
    }
  } else out.push({ gap: 'Scheduled tasks could not be listed' });
  return out;
}

const SOURCE_FIX = {
  'Launch agent': e => `Unload and remove it: move ${e.file} out of the folder, then log out and in.`,
  Autostart: e => `Remove ${e.file}, or turn it off in your desktop's startup settings.`,
  'systemd user unit': e => `systemctl --user disable --now ${basename(e.file)}`,
  cron: () => 'Remove the line with crontab -e.',
  'Run key': e => `Remove the “${e.label}” value under ${e.file} (Task Manager → Startup apps can turn it off).`,
  'Startup folder': e => `Delete ${e.file} or turn it off in Task Manager → Startup apps.`,
  'Scheduled task': e => `Open Task Scheduler and disable “${e.label}”.`,
};

export default {
  id: 'startup',
  title: 'Startup items',
  every: 6 * 3600_000,
  async run(ctx) {
    const os = ctx.platform.os;
    const raw = os === 'darwin' ? await macEntries(ctx) : os === 'win32' ? await windowsEntries(ctx) : await linuxEntries(ctx);
    const gaps = raw.filter(e => e.gap), entries = raw.filter(e => !e.gap);
    const findings = [];
    for (const e of entries) {
      if (e.disabled) continue;
      const problems = await judge(e);
      if (!problems.length) continue;
      const key = e.source + e.file + e.label;
      const stat_ = isAbsolute(e.file) ? await stat(e.file) : null;
      const program = redactArgs([e.program])[0];
      const facts = [pathLabel(program, ctx.platform.home), pathLabel(e.file, ctx.platform.home),
        e.mtime && 'changed ' + dateLabel(e.mtime), e.lastRun > 0 && 'last ran ' + dateLabel(e.lastRun), stat_?.isFile() && bytesLabel(stat_.size)].filter(Boolean);
      const location = [...new Set(facts)].join(' · ') + '. ';
      const expert = { source: e.source, scope: e.scope, file: e.file, label: e.label, program,
        args: redactArgs(e.args), argsTotal: e.args?.length ?? 0, problems, modifiedAt: e.mtime, size: stat_?.size };
      const fix = SOURCE_FIX[e.source]?.(e);
      if (problems.includes('fetch-run')) {
        findings.push({ id: findingId('startup', 'startup', key + 'fetch'), kind: 'startup', level: 'warn', title: `“${e.label}” downloads and runs code at every start`,
          detail: location + 'Turn it off if you did not set it up.', expert, paths: [e.file], fix });
      } else if (problems.includes('temp-path')) {
        findings.push({ id: findingId('startup', 'startup', key + 'temp'), kind: 'startup', level: 'warn', title: `“${e.label}” starts a program from a temporary folder`,
          detail: location + 'Turn it off if you do not recognise the program.', expert, paths: [e.file], fix });
      } else if (problems.includes('missing')) {
        findings.push({ id: findingId('startup', 'startup', key + 'missing'), kind: 'startup', level: 'info', title: `“${e.label}” starts a program that no longer exists`,
          detail: location + 'Turning it off removes the attempt to start it.', expert, paths: [e.file], fix });
      } else if (problems.includes('dev-tool')) {
        findings.push({ id: findingId('startup', 'startup', key + 'dev'), kind: 'startup', level: 'info', title: `“${e.label}” starts a script at login`,
          detail: location + 'Turning it off keeps the script from running at login.', expert, paths: [e.file], fix });
      } else if (problems.includes('new')) {
        findings.push({ id: findingId('startup', 'startup', key + 'new'), kind: 'startup', level: 'info', title: `New startup item: “${e.label}”`,
          detail: location + 'Review it if you did not install it.', expert, paths: [e.file] });
      }
    }
    const coverage = [{ area: 'startup', source: os === 'darwin' ? 'Launch agents' : os === 'win32' ? 'Run keys, Startup folder, scheduled tasks' : 'Autostart, systemd user units, cron', state: 'ok', note: entries.length + ' items' },
      ...gaps.map(g => ({ area: 'startup', source: g.gap, state: 'no-access' }))];
    if (os === 'darwin') coverage.push({ area: 'startup', source: 'Login items (System Settings)', state: 'unsupported', note: 'macOS keeps these in a protected database' });
    if (os === 'linux') coverage.push({ area: 'startup', source: 'System services', state: 'unsupported', note: 'Only your own user services are read' });
    return { findings, coverage, inventory: { entriesTotal: entries.length, entries: entries.slice(0, 1000).map(e => ({ source: e.source, scope: e.scope, file: e.file, label: e.label, program: redactArgs([e.program])[0], args: redactArgs(e.args), argsTotal: e.args?.length ?? 0, disabled: !!e.disabled })) } };
  },
};
