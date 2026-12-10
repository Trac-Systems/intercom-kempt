// In-browser fake of every Kempt tool (#mock, ?mock=1 calm machine, ?mock=alarm machine with an alarm, ?mock=first
// first run). Invented data only: names, paths, packages and numbers are made up; no key or seed values anywhere.
import { ApiError, mockMode } from './api.js';

const NOW = Date.now();
const MIN = 60_000, H = 3600_000, D = 24 * H, WEEK = 7 * D;
const GB = 1e9, MB = 1e6;
const HOME = '/Users/mira';
const mode = mockMode === 'alarm' ? 'alarm' : mockMode === 'first' ? 'first' : 'calm';

const settings = {
  roots: ['/Volumes/Work/code'], neverTouch: [HOME + '/Pictures', HOME + '/Documents/Taxes', HOME + '/code/client-portal'],
  quarantineDays: 14, secretsScan: mode === 'alarm', seedScan: false, expertOpen: false, theme: 'auto',
  feeds: ['npm', 'PyPI', 'crates.io', 'Go', 'Maven', 'NuGet', 'RubyGems', 'Packagist'],
};

const q = { id: 'quarantine', label: 'Set aside', safe: true };
const space = (id, kind, title, detail, path, bytes, ageDays, extra = {}) => ({
  id: 'garbage:' + kind + ':' + id, scanner: 'garbage', kind, level: 'info', group: 'space', title, detail,
  paths: [path], bytes, actions: [q], fix: '', since: NOW - ageDays * D,
  expert: { lastUsed: NOW - ageDays * D, madeBy: extra.by ?? null, files: extra.files ?? null, rule: 'garbage.' + kind + '.v1' },
});

let findings = [
  space('a1', 'build-output', 'Old build output in shop-frontend', 'Last used 47 days ago, likely made by Claude Code', HOME + '/code/shop-frontend/.next', 6.4 * GB, 47, { by: 'Claude Code', files: 48211 }),
  space('a2', 'build-output', 'Old build output in invoice-bot', 'Last used 63 days ago, likely made by Codex', HOME + '/code/invoice-bot/target', 4.9 * GB, 63, { by: 'Codex', files: 21876 }),
  space('a3', 'build-output', 'Old build output in client-portal', 'Last used 39 days ago', HOME + '/code/client-portal/dist', 2.3 * GB, 39),
  space('a4', 'build-output', 'Old build output in dex-wt-0143', 'A worktree nobody opened for 41 days', HOME + '/code/dex-wt-0143/node_modules', 3.1 * GB, 41, { by: 'Claude Code', files: 112004 }),
  space('a5', 'build-output', 'Old build output in landing-2025', 'Last used 88 days ago', HOME + '/code/landing-2025/.parcel-cache', 1.2 * GB, 88),
  space('a6', 'build-output', 'Old build output in notes-app', 'Last used 32 days ago', HOME + '/code/notes-app/build', 0.8 * GB, 32),
  space('c1', 'cache', 'npm download cache', 'Downloads again when needed', HOME + '/.npm/_cacache', 5.2 * GB, 30),
  space('c2', 'cache', 'pip download cache', 'Downloads again when needed', HOME + '/Library/Caches/pip', 2.1 * GB, 30),
  space('c3', 'cache', 'Homebrew downloads', 'Downloads again when needed', HOME + '/Library/Caches/Homebrew', 2.5 * GB, 30),
  space('h1', 'agent-history', 'Agent chats older than 90 days', '1,204 chats; newer chats stay', HOME + '/.claude/projects', 2.9 * GB, 90, { by: 'Claude Code', files: 1204 }),
  space('b1', 'backup', 'Project zips from June', '3 zips nobody opened since', HOME + '/Downloads/backups-2025-06', 3.7 * GB, 160),
  space('l1', 'log', 'Large dev-server log', 'Grows while a preview server runs', HOME + '/code/shop-frontend/vite-dev-server.log', 410 * MB, 12),
  { id: 'processes:leftover-process:p1', scanner: 'processes', kind: 'leftover-process', level: 'info', group: 'space', title: 'A preview server Codex started is still running',
    detail: 'Started yesterday at 10:14 in invoice-bot. Uses 640 MB of memory.', paths: [HOME + '/code/invoice-bot'], bytes: 0, actions: [], since: NOW - 22 * H,
    fix: 'Close it in the terminal where it runs, or ask Codex to stop it.', expert: { pid: 48213, command: 'node vite preview --port 4173', parent: 'codex', rss: 640 * MB } },
  { id: 'extensions:extension:e1', scanner: 'extensions', kind: 'extension', level: 'warn', group: 'safety', title: 'A browser extension can now read every website you open',
    detail: '"QuickTab Notes" in Chrome asked for this in yesterday\'s update.', paths: [HOME + '/Library/Application Support/Google/Chrome/Default/Extensions/kqbnaepxjdmgfhoaplcfnmbepohkdlcm'],
    bytes: 0, actions: [], since: NOW - 20 * H, fix: 'Open chrome://extensions and remove QuickTab Notes if you did not expect this change.',
    expert: { browser: 'Chrome', profile: 'Default', extensionId: 'kqbnaepxjdmgfhoaplcfnmbepohkdlcm', version: '3.4.0', previousVersion: '3.3.2', newPermissions: ['<all_urls>', 'scripting'] } },
  { id: 'agents:mcp-server:m1', scanner: 'agents', kind: 'mcp-server', level: 'info', group: 'safety', title: 'notes-sync can read your Documents folder',
    detail: 'An MCP server Cursor starts. It has been there since Dec 2.', paths: [HOME + '/.cursor/mcp.json'], bytes: 0, actions: [], since: NOW - 8 * D, fix: '',
    expert: { client: 'Cursor', server: 'notes-sync', command: 'npx -y notes-sync-mcp', allowedPaths: [HOME + '/Documents'] } },
  { id: 'startup:startup:s1', scanner: 'startup', kind: 'startup', level: 'info', group: 'safety', title: '7 programs start when you log in',
    detail: 'All from known vendors. Nothing new since last week.', paths: [], bytes: 0, actions: [], since: NOW - 30 * D, fix: '',
    expert: { launchAgents: 5, loginItems: 2, newSinceLastWeek: 0 } },
];
if (mode === 'alarm') {
  findings.unshift(
    { id: 'secrets:secret:k1', scanner: 'secrets', kind: 'secret', level: 'alarm', group: 'safety', title: 'An OpenAI key is in a synced text file',
      detail: 'A secret key for OpenAI sits in a text file in iCloud Drive, so every device on your account has a copy. Whoever has this key can use your OpenAI account, and you pay for it.',
      paths: [HOME + '/Library/Mobile Documents/com~apple~CloudDocs/notes/api keys.txt'], bytes: 2400, since: NOW - 12 * MIN,
      actions: [{ id: 'quarantine', label: 'Move the file to quarantine', safe: false }],
      fix: 'Turn the key off at OpenAI (Settings, API keys) and make a new one if you still need it. Then move the file to quarantine here.',
      expert: { detector: 'openai-project-key', rule: 'secret.openai.project-key v3', fingerprint: '3f9a0c21', line: 3, syncedBy: 'iCloud Drive', alsoIn: [HOME + '/.codex/sessions/2026/12/09/rollout-7c1e.jsonl (line 418)'], note: 'Kempt never stores, shows or tests keys.' } },
    { id: 'packages:advisory:v1', scanner: 'packages', kind: 'advisory', level: 'warn', group: 'safety', title: 'A package in 2 projects had a version that steals passwords',
      detail: 'Someone took over "color-stringify" and published 4.2.1. shop-frontend and invoice-bot use that version. Nothing has run it yet.',
      paths: [HOME + '/code/shop-frontend/package-lock.json', HOME + '/code/invoice-bot/package-lock.json'], bytes: 0, actions: [], since: NOW - 2 * H,
      fix: 'Go back to color-stringify 4.2.0 in both projects, then reinstall.',
      expert: { ecosystem: 'npm', package: 'color-stringify', installed: '4.2.1', fixed: ['4.2.0', '4.2.2'], advisory: 'MAL-2026-0412', source: 'osv' } },
  );
}

let quarantine = [
  { id: 'q1', at: NOW - 2 * D, title: 'old-landing/node_modules', paths: [HOME + '/code/old-landing/node_modules'], bytes: 1.9 * GB, expires: NOW + 12 * D, findingId: 'garbage:build-output:z1', kind: 'build-output' },
  { id: 'q2', at: NOW - 5 * D, title: 'Gradle cache', paths: [HOME + '/.gradle/caches'], bytes: 3.2 * GB, expires: NOW + 9 * D, findingId: 'garbage:cache:z2', kind: 'cache' },
  { id: 'q3', at: NOW - 13 * D, title: 'backup-2025-06.zip', paths: [HOME + '/Downloads/backup-2025-06.zip'], bytes: 5.1 * GB, expires: NOW + 0.6 * D, findingId: 'garbage:backup:z3', kind: 'backup' },
];

const agents = {
  'Claude Code': { name: 'Claude Code', client: 'claude-code', pid: 50122, workdir: HOME + '/code/shop-frontend', lastSeen: NOW - 2 * MIN, first: NOW - 40 * D },
  Codex: { name: 'Codex', client: 'codex', pid: 48190, workdir: HOME + '/code/invoice-bot', lastSeen: NOW - 38 * MIN, first: NOW - 21 * D },
  Cursor: { name: 'Cursor', client: 'cursor', workdir: HOME + '/code/notes-app', lastSeen: NOW - 70 * MIN, first: NOW - 60 * D },
  'Gemini CLI': { name: 'Gemini CLI', client: 'gemini-cli', workdir: HOME + '/code/landing-2025', lastSeen: NOW - 9 * D, first: NOW - 30 * D },
};
let proposals = [
  { id: 'p1a2b3c4d5e6', findingId: 'garbage:build-output:a4', action: 'set_aside', by: 'Claude Code', note: 'I made this worktree for a test in October. It is not used by anything now.', at: NOW - 25 * MIN, state: 'open' },
  { id: 'p9f8e7d6c5b4', findingId: 'garbage:log:l1', action: 'set_aside', by: 'Codex', note: '', at: NOW - 3 * D, state: 'declined', decided: NOW - 3 * D + H },
  { id: 'p0a0b0c0d0e0', findingId: 'garbage:cache:zz', action: 'set_aside', by: 'Cursor', note: '', at: NOW - 6 * D, state: 'accepted', decided: NOW - 6 * D + 2 * H },
];

const weekOf = ms => Math.floor((ms + 3 * D) / WEEK);
const freedWeeks = [41, 63, 27, 95, 52, 74, 33, 88, 120, 61, 39, 0].map(g => g * GB);
const issueWeeks = [3, 5, 2, 6, 4, 4, 1, 7, 5, 3, 2, 4];
const stats = {
  all: { freed: 1.2e12, setAside: 0, restored: 4.3 * GB, issues: 213, fixed: 168, alarms: 9 },
  weeks: {},
  since: new Date(new Date(NOW).getFullYear(), 2, 3).getTime(),
};
{
  const w = weekOf(NOW);
  for (let i = 0; i < 12; i++) stats.weeks[w - 11 + i] = { freed: freedWeeks[i], setAside: i === 11 ? 10.2 * GB : 0, restored: 0, issues: issueWeeks[i] + (i === 11 && mode === 'alarm' ? 2 : 0), fixed: issueWeeks[i] - 1, alarms: i === 11 && mode === 'alarm' ? 1 : 0 };
  stats.all.setAside = quarantine.reduce((n, x) => n + x.bytes, 0);
}

const vitals = {
  volumes: [
    { mount: '/', label: 'Macintosh HD', total: 994.7 * GB, free: 212.4 * GB, used: 782.3 * GB, ttfHours: 41 * 24 },
    { mount: '/Volumes/Work', label: 'Work', total: 2000 * GB, free: 1210 * GB, used: 790 * GB, ttfHours: null },
  ],
  memory: { total: 34359738368, available: 15.2 * GB, swapUsed: 1.1 * GB, swapTotal: 2 * GB, pressure: 'normal', pageRate: 0 },
  at: NOW - 40_000,
};

const SCANNERS = ['vitals', 'garbage', 'processes', 'packages', 'agents', 'extensions', 'startup', 'secrets', 'wallets'];
const scans = {};
for (const [i, id] of SCANNERS.entries()) scans[id] = { at: NOW - (id === 'vitals' ? 40_000 : (4 + i) * MIN), ok: true, count: findings.filter(f => f.scanner === id).length };
let scanning = [];

const coverage = [
  ['vitals', 'Disk', 'statfs', 'ok', ''], ['vitals', 'Memory', 'vm_stat + memory_pressure', 'ok', ''],
  ['garbage', 'Build folders', '~/code, /Volumes/Work/code', 'ok', ''], ['garbage', 'Package caches', 'npm, pip, Homebrew, Gradle', 'ok', ''],
  ['garbage', 'Time Machine local snapshots', 'tmutil', 'no-access', 'Needs Full Disk Access for Kempt in System Settings, Privacy & Security.'],
  ['processes', 'Running programs', 'ps', 'ok', ''],
  ['packages', 'npm projects', '14 lockfiles', 'ok', ''], ['packages', 'Python projects', '3 requirements files', 'ok', ''], ['packages', 'Rust projects', '1 Cargo.lock', 'ok', ''],
  ['packages', 'Homebrew', 'Cellar', 'ok', ''],
  ['agents', 'Claude Code', '~/.claude', 'ok', ''], ['agents', 'Codex', '~/.codex', 'ok', ''], ['agents', 'Cursor', '~/.cursor', 'ok', ''], ['agents', 'Windsurf', '', 'not-found', 'Not installed'],
  ['extensions', 'Chrome', '2 profiles', 'ok', ''], ['extensions', 'Firefox', '', 'not-found', 'Not installed'], ['extensions', 'VS Code', '41 extensions', 'ok', ''],
  ['extensions', 'Safari', 'Safari extensions', 'unsupported', 'Safari keeps its extension list where other apps cannot read it.'],
  ['startup', 'Launch agents', '~/Library/LaunchAgents', 'ok', ''], ['startup', 'Login items', 'launchctl', 'ok', ''],
  ['secrets', 'Text files in your folders', 'opt-in', mode === 'alarm' ? 'ok' : 'skipped', mode === 'alarm' ? '' : 'Off in Settings. Kempt only checks agent histories and .env files.'],
  ['secrets', '.env files', '23 files', 'ok', ''],
  ['wallets', 'Browser wallet extensions', 'Chrome', 'ok', ''], ['wallets', 'Seed phrases in text files', 'opt-in', 'skipped', 'Off in Settings.'],
].map(([scanner, area, source, state, note]) => ({ scanner, area, source, state, note }));
const feeds = ['npm', 'PyPI', 'crates.io', 'Go', 'Maven', 'NuGet', 'RubyGems', 'Packagist'].map((name, i) => ({ name, at: NOW - (3 + i) * H, records: [212000, 18400, 2100, 4800, 6100, 1200, 980, 1500][i], bytes: [380, 41, 6, 12, 15, 4, 3, 5][i] * MB, ok: name !== 'NuGet', error: name === 'NuGet' ? 'The feed did not answer in time' : undefined }));

if (mode === 'first') {
  findings = []; quarantine = []; proposals = [];
  for (const k of Object.keys(agents)) delete agents[k];
  for (const k of Object.keys(scans)) delete scans[k];
  scanning = ['garbage'];
  stats.all = { freed: 0, setAside: 0, restored: 0, issues: 0, fixed: 0, alarms: 0 }; stats.weeks = {}; stats.since = NOW - 5 * MIN;
  vitals.volumes = [{ mount: '/', label: 'Macintosh HD', total: 994.7 * GB, free: 212.4 * GB, used: 782.3 * GB }];
}

// ---------- events ----------
const subs = new Set();
let revision = 1;
export function subscribe(fn) { subs.add(fn); return () => subs.delete(fn); }
function emit(...areas) { revision++; setTimeout(() => { for (const fn of subs) fn({ areas, revision }); }, 60); }

// ---------- tools ----------
const fail = (code, message) => { throw new ApiError(code, message); };
const brief = f => ({ id: f.id, level: f.level, group: f.group, kind: f.kind, title: f.title, detail: f.detail, bytes: f.bytes || undefined, fix: f.fix || undefined, since: f.since });
const rank = l => ['alarm', 'warn', 'info', 'ok'].indexOf(l);
const sorted = list => list.slice().sort((a, b) => rank(a.level) - rank(b.level) || (b.bytes || 0) - (a.bytes || 0) || a.title.localeCompare(b.title));
const shown = () => sorted(findings.filter(f => !f.ignored));
function summary() { return { count: quarantine.length, bytes: quarantine.reduce((n, x) => n + x.bytes, 0), oldest: quarantine.length ? Math.min(...quarantine.map(x => x.at)) : null }; }
function addStat(field, n) { if (!(n > 0)) return; const w = weekOf(Date.now()); stats.weeks[w] ??= { freed: 0, setAside: 0, restored: 0, issues: 0, fixed: 0, alarms: 0 }; stats.weeks[w][field] += n; stats.all[field] += n; }
function statsSummary() {
  const w = weekOf(Date.now());
  const empty = { freed: 0, setAside: 0, restored: 0, issues: 0, fixed: 0, alarms: 0 };
  const weeks = [];
  for (let i = 11; i >= 0; i--) weeks.push({ week: w - i, start: (w - i) * WEEK - 3 * D, ...empty, ...(stats.weeks[w - i] ?? {}) });
  return { thisWeek: { ...empty, ...(stats.weeks[w] ?? {}) }, allTime: { ...stats.all }, since: stats.since, weeks };
}
function status() {
  const counts = { alarm: 0, warn: 0, info: 0 };
  let reclaimable = 0;
  for (const f of shown()) { if (counts[f.level] !== undefined) counts[f.level]++; if (f.group === 'space' && f.actions.some(a => a.id === 'quarantine')) reclaimable += f.bytes; }
  return {
    running: true, version: '0.1.0', machine: { name: 'mira-mbp', os: 'darwin', release: '25.6.0', arch: 'arm64', memory: vitals.memory.total, home: HOME },
    counts, reclaimable, verdict: counts.alarm ? 'alarm' : counts.warn ? 'warn' : 'ok', vitals: mode === 'first' ? null : vitals, scans, scanning,
    intel: { feeds, indicators: 1 }, quarantine: summary(), agents: Object.values(agents).map(a => ({ name: a.name, lastSeen: a.lastSeen })),
    proposals: proposals.filter(p => p.state === 'open').length, port: 7461,
  };
}
function setAside(id) {
  const f = findings.find(x => x.id === id);
  if (!f) fail('not_found', 'No such finding (it may be gone already)');
  if (!f.actions.some(a => a.id === 'quarantine')) fail('conflict', 'This item cannot be set aside');
  if (f.paths.some(p => settings.neverTouch.some(n => p === n || p.startsWith(n + '/')))) fail('conflict', 'This is on your never-touch list');
  findings = findings.filter(x => x !== f);
  const item = { id: 'q' + Math.random().toString(36).slice(2, 8), at: Date.now(), title: f.paths[0]?.split('/').slice(-2).join('/') || f.title, paths: f.paths, bytes: f.bytes, expires: Date.now() + settings.quarantineDays * D, findingId: f.id, kind: f.kind, finding: f };
  quarantine.unshift(item);
  addStat('setAside', f.bytes); addStat('fixed', 1);
  return { id: item.id, bytes: f.bytes, sameVolume: true };
}

const TOOLS = {
  status,
  findings: a => { const all = shown().filter(f => (!a.level || f.level === a.level) && (!a.group || f.group === a.group)); return { total: all.length, findings: all.slice(0, a.limit ?? 50).map(brief) }; },
  finding: a => findings.find(f => f.id === a.id) ?? fail('not_found', 'No such finding'),
  all_findings: () => ({ findings: sorted(findings) }),
  check_package: a => ({ package: a, verdict: 'no-known-issues', advisories: [], feed: { at: NOW - 3 * H, ok: true } }),
  check_in: a => { agents[a.name] = { ...agents[a.name], name: a.name, lastSeen: Date.now(), first: agents[a.name]?.first ?? Date.now() }; emit('agents'); return { ok: true, rules: [] }; },
  propose: a => { const p = { id: 'p' + Math.random().toString(16).slice(2, 13), ...a, at: Date.now(), state: 'open' }; proposals.push(p); emit('proposals'); return p; },
  space: () => ({ vitals, items: shown().filter(f => f.group === 'space').slice(0, 30).map(brief), quarantine: summary() }),
  coverage: () => ({ coverage: mode === 'first' ? [] : coverage, intel: { feeds: mode === 'first' ? [] : feeds, indicators: mode === 'first' ? 0 : 1 } }),
  report_indicator: () => fail('conflict', 'Indicators are not available in the preview'),
  scan_now: () => { scanning = SCANNERS.slice(); emit('vitals'); setTimeout(() => { scanning = []; for (const id of SCANNERS) scans[id] = { ...(scans[id] ?? { ok: true, count: 0 }), at: Date.now() }; emit(...SCANNERS); }, 2500); return { started: true }; },
  set_aside: a => { const r = setAside(a.id); emit('quarantine', 'garbage'); return r; },
  set_aside_many: a => { const done = [], failed = []; for (const id of a.ids) { try { done.push({ id, ...setAside(id) }); } catch (e) { failed.push({ id, error: e.message }); } } emit('quarantine', 'garbage'); return { done, failed }; },
  restore: a => {
    const it = quarantine.find(x => x.id === a.id) ?? fail('not_found', 'Nothing with that id is set aside');
    quarantine = quarantine.filter(x => x !== it);
    if (it.finding) findings.push(it.finding);
    addStat('restored', it.bytes); emit('quarantine');
    return { id: it.id, bytes: it.bytes, paths: it.paths };
  },
  empty: a => { const it = quarantine.find(x => x.id === a.id) ?? fail('not_found', 'Nothing with that id is set aside'); quarantine = quarantine.filter(x => x !== it); addStat('freed', it.bytes); emit('quarantine'); return { freed: it.bytes }; },
  quarantine_list: () => ({ items: quarantine.map(({ finding, ...x }) => x), summary: summary() }),
  stop_process: a => { const i = findings.findIndex(x => x.id === a.id && x.actions?.some(y => y.id === 'stop')); if (i < 0) fail('not_found', 'No such process'); findings.splice(i, 1); emit('findings'); return { stopped: true }; },
  ignore: a => { const f = findings.find(x => x.id === a.id) ?? fail('not_found', 'No such finding'); f.ignored = true; emit('findings'); return { ignored: a.id }; },
  unignore: a => { const f = findings.find(x => x.id === a.id); if (f) f.ignored = false; emit('findings'); return { unignored: a.id }; },
  stats: statsSummary,
  agents: () => ({ agents: Object.values(agents), installed: [{ name: 'Gemini CLI', installed: true, checkedIn: null }], proposals: proposals.slice(-200) }),
  decide: a => { const p = proposals.find(x => x.id === a.id && x.state === 'open') ?? fail('not_found', 'No such open proposal'); if (a.accept && p.action === 'set_aside') { setAside(p.findingId); emit('quarantine', 'garbage'); } p.state = a.accept ? 'accepted' : 'declined'; p.decided = Date.now(); emit('proposals'); return p; },
  settings: () => ({ ...settings }),
  settings_set: a => {
    const abs = v => Array.isArray(v) && v.every(p => typeof p === 'string' && /^(\/|[A-Za-z]:[\\/])/.test(p));
    const ok = { roots: abs, neverTouch: abs, quarantineDays: v => [7, 14, 30].includes(v), secretsScan: v => typeof v === 'boolean', seedScan: v => typeof v === 'boolean', expertOpen: v => typeof v === 'boolean', theme: v => ['auto', 'dark', 'light'].includes(v) };
    for (const [k, v] of Object.entries(a.patch ?? {})) { if (!ok[k]) fail('invalid_argument', 'Unknown setting: ' + k); if (!ok[k](v)) fail('invalid_argument', 'Invalid value for ' + k); }
    Object.assign(settings, a.patch); emit('settings'); return { ...settings };
  },
  inventory: a => (a.check === 'vitals' ? vitals : null),
  indicators: () => ({ indicators: [] }),
  feeds_update: () => ({ updated: feeds.map(f => f.name), failed: [] }),
};

export async function tool(name, args = {}) {
  await new Promise(r => setTimeout(r, 40));
  const fn = TOOLS[name];
  if (!fn) throw new ApiError('not_found', 'Unknown tool');
  return structuredClone(fn(args ?? {}));
}
