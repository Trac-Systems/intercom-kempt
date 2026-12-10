// In-browser fake of every Kempt tool (#mock, ?mock=1 calm machine, ?mock=alarm machine with an alarm, ?mock=first
// first run, ?mock=standalone no AgentHub: tasks become "copy request", community off, no other computers,
// ?mock=many a machine with long lists: 600 findings, 80 drives, 300 set-aside items, 60 computers, 300 agents,
// 500 tasks, 500 tips). Lists answer in pages with the production limits (src/tools.js, src/list-page.js).
// Invented data only: names, paths, packages and numbers are made up; no key or seed values anywhere.
import { ApiError, mockMode } from './api.js';
import { dayMonth } from './lib/fmt.js';

const NOW = Date.now();
const MIN = 60_000, H = 3600_000, D = 24 * H, WEEK = 7 * D;
const GB = 1e9, MB = 1e6;
const HOME = '/Users/mira';
const many = mockMode === 'many';
const mode = mockMode === 'alarm' || many ? 'alarm' : mockMode === 'first' ? 'first' : mockMode === 'agentoff' ? 'agentoff' : 'calm';
const standalone = mockMode === 'standalone';
const HUB = 'http://127.0.0.1:7400/#';
const driveKeys = { main: '0123456789a0', work: '0123456789a1', backup: '0123456789a2', usb: '0123456789a3' };

const settings = {
  roots: ['/Volumes/Work/code'], neverTouch: [HOME + '/Pictures', HOME + '/Documents/Taxes', HOME + '/code/client-portal'],
  drives: { [driveKeys.work]: { scan: true } },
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
  space('c4', 'cache', 'Gradle caches', 'Downloads again when a Gradle build needs it', HOME + '/.gradle/caches', 1.8 * GB, 30),
  space('c6', 'cache', 'Xcode build data (DerivedData)', 'Xcode builds it again when you open a project', HOME + '/Library/Developer/Xcode/DerivedData', 18 * GB, 30),
  space('c5', 'cache', 'npm cache on Work', '/Volumes/Work/cache/_cacache · 2.8 GB. npm can download these files again.', '/Volumes/Work/cache/_cacache', 2.8 * GB, 30),
  { id: 'vitals:drive-disconnected:backup', scanner: 'vitals', kind: 'drive-disconnected', level: 'info', group: 'space',
    title: 'External drive “Backup” not connected since ' + dayMonth(NOW - 7 * D),
    detail: 'Last seen at /Volumes/Backup · 4 TB. Reconnect it to check its current space.', paths: [], actions: [], bytes: 0, since: NOW - 7 * D },
  { id: 'vitals:drive-health:usb', scanner: 'vitals', kind: 'drive-health', level: 'warn', group: 'space',
    title: 'Drive “Trail USB 64” reports a failure', detail: 'Back up this drive now. Travel USB · /Volumes/Travel USB · 64 GB.',
    paths: ['/Volumes/Travel USB'], actions: [], bytes: 0, since: NOW - 15 * MIN },
  space('h1', 'agent-history', 'Agent chats older than 90 days', '1,204 chats; newer chats stay', HOME + '/.claude/projects', 2.9 * GB, 90, { by: 'Claude Code', files: 1204 }),
  space('b1', 'backup', 'Project zips from June', '3 zips nobody opened since', HOME + '/Downloads/backups-2025-06', 3.7 * GB, 160),
  space('l1', 'log', 'Large dev-server log', 'Grows while a preview server runs', HOME + '/code/shop-frontend/vite-dev-server.log', 410 * MB, 12),
  { id: 'processes:leftover-process:p1', scanner: 'processes', kind: 'leftover-process', level: 'info', group: 'space', title: 'Vite preview server (port 4173) that Codex started is still running',
    detail: 'Started yesterday at 10:14 in ~/code/invoice-bot. Codex has closed since. Uses 640 MB of memory.', paths: [HOME + '/code/invoice-bot'], bytes: 0,
    actions: [{ id: 'stop', label: 'Stop Vite preview', safe: false }], since: NOW - 22 * H,
    fix: 'Stop it with `kill 48213`, or ask Codex to stop it.', expert: { program: 'Vite preview', pid: 48213, path: '/opt/homebrew/bin/node', args: ['vite', 'preview', '--port', '4173'], parent: 'codex (gone)', start: NOW - 22 * H, rss: 640 * MB } },
  { id: 'processes:leftover-process:w1', scanner: 'processes', kind: 'leftover-process', level: 'warn', group: 'space', title: 'Watchman is still running without the tool that started it',
    detail: 'Started ' + dayMonth(NOW - 23 * D) + ' (23 days ago) · uses 620 MB · watches 15 folders', paths: ['/opt/homebrew/bin/watchman'], bytes: 0,
    actions: [{ id: 'stop', label: 'Stop Watchman', safe: false }], since: NOW - 23 * D,
    fix: 'Run `watchman shutdown-server`, or stop it here. Tools that need it start it again.',
    expert: { program: 'Watchman', pid: 27691, path: '/opt/homebrew/bin/watchman', args: ['--foreground', '--logfile=' + HOME + '/.local/state/watchman/log', '--log-level=1'], parent: 'launchd (the tool that started it is gone)', start: NOW - 23 * D, rss: 620 * MB, watchedFolders: 15 },
    howTo: 'macOS/Linux: run `watchman watch-list` to see the 15 roots, then `watchman shutdown-server`. Windows: not applicable.' },
  { id: 'secrets:keystore:ssh1', scanner: 'secrets', kind: 'keystore', level: 'warn', group: 'safety', title: 'Your SSH key id_ed25519 can be read by other users on this Mac',
    detail: 'The file ~/.ssh/id_ed25519 allows everyone on this Mac to read it since ' + dayMonth(NOW - 4 * D) + '. Only you should.', paths: [HOME + '/.ssh/id_ed25519'], bytes: 0,
    actions: [{ id: 'fix', label: 'Fix permissions', safe: true, confirm: 'Kempt makes the file readable only by you (like chmod 600). The key itself stays as it is.' }], since: NOW - 4 * D,
    fix: 'Run `chmod 600 ~/.ssh/id_ed25519`.', expert: { mode: '0644', wanted: '0600', owner: 'mira', fingerprint: 'b41c09e2' },
    howTo: 'macOS/Linux: chmod 600 ~/.ssh/id_ed25519. Windows: icacls "%USERPROFILE%\\.ssh\\id_ed25519" /inheritance:r /grant:r "%USERNAME%:R".' },
  { id: 'agents:mcp-server:hermes1', scanner: 'agents', kind: 'mcp-server', level: 'warn', group: 'safety', title: 'Hermes Agent runs the MCP server "web-tools" from an unpinned npm package',
    detail: 'In ~/.hermes/config.yaml since ' + dayMonth(NOW - 6 * D) + '. Every start downloads the newest web-tools-mcp, so a hijacked release would run at once.', paths: [HOME + '/.hermes/config.yaml'], bytes: 0,
    actions: [], since: NOW - 6 * D, fix: 'Pin the version: change `npx -y web-tools-mcp` to `npx -y web-tools-mcp@2.3.1` in ~/.hermes/config.yaml.',
    expert: { agent: 'Hermes Agent', server: 'web-tools', command: 'npx -y web-tools-mcp', latest: '2.3.1' } },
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
  { id: 'q3', at: NOW - 13 * D, title: 'old-import/node_modules', paths: ['/Volumes/Backup/old-import/node_modules'],
    bytes: 5.1 * GB, expires: null, findingId: 'garbage:build-output:z3', kind: 'build-output',
    volumeKey: driveKeys.backup, volumeLabel: 'Backup', connected: false, available: false, location: 'on drive “Backup” (not connected)' },
];

const agents = {
  'Claude Code': { name: 'Claude Code', client: 'claude-code', pid: 50122, workdir: HOME + '/code/shop-frontend', lastSeen: NOW - 2 * MIN, first: NOW - 40 * D },
  Cursor: { name: 'Cursor', client: 'cursor', workdir: HOME + '/code/notes-app', lastSeen: NOW - 70 * MIN, first: NOW - 60 * D },
  'Gemini CLI': { name: 'Gemini CLI', client: 'gemini-cli', workdir: HOME + '/code/landing-2025', lastSeen: NOW - 9 * D, first: NOW - 30 * D },
};
// What the agents scanner found installed (helper B's inventory) + rule/hook state (helper A's agent_rule_* tools).
const installed = [
  { id: 'claude-code', name: 'Claude Code', installed: true, known: true, hub: 'connected', checkedIn: NOW - 2 * MIN,
    rule: { file: HOME + '/.claude/CLAUDE.md', added: true, at: NOW - 12 * D }, hook: { supported: true, kind: 'SessionStart', file: HOME + '/.claude/settings.json', added: false, command: 'kempt check-in --agent claude-code' } },
  { id: 'codex', name: 'Codex', installed: true, known: true, hub: 'connected', checkedIn: null,
    rule: { file: HOME + '/.codex/AGENTS.md', added: false }, hook: { supported: false } },
  { id: 'hermes', name: 'Hermes Agent', installed: true, known: true, hub: 'connected', checkedIn: null,
    rule: { file: HOME + '/.hermes/SOUL.md', added: false }, hook: { supported: true, kind: 'session start', file: HOME + '/.hermes/hooks/kempt-check-in.sh', added: false, command: 'kempt check-in --agent hermes' } },
  { id: 'gemini-cli', name: 'Gemini CLI', installed: true, known: true, hub: 'not-connected', checkedIn: NOW - 9 * D,
    rule: { file: HOME + '/.gemini/GEMINI.md', added: false }, hook: { supported: false }, connect: { command: 'agenthub connect gemini-cli', url: HUB + '/agents' } },
  { id: 'cursor', name: 'Cursor', installed: true, known: true, hub: 'connected', checkedIn: NOW - 70 * MIN, rule: { file: null, added: false }, hook: { supported: false } },
];
const unknownAgents = [{ folder: HOME + '/.wisp', files: ['mcp.json', 'rules.md'] }];
let proposals = [
  { id: 'p1a2b3c4d5e6', findingId: 'garbage:build-output:a4', action: 'set_aside', by: 'Claude Code', note: 'I made this worktree for a test in October. It is not used by anything now.', at: NOW - 25 * MIN, state: 'open' },
  { id: 'p9f8e7d6c5b4', findingId: 'garbage:log:l1', action: 'set_aside', by: 'Codex', note: '', at: NOW - 3 * D, state: 'declined', decided: NOW - 3 * D + H },
  { id: 'p0a0b0c0d0e0', findingId: 'garbage:cache:zz', action: 'set_aside', by: 'Cursor', note: '', at: NOW - 6 * D, state: 'accepted', decided: NOW - 6 * D + 2 * H },
];

let tasks = [
  { id: 't-9c1e', findingIds: ['secrets:keystore:ssh1'], title: 'Check and fix a Kempt finding', state: 'sent', createdAt: NOW - 3 * MIN, updatedAt: NOW - 3 * MIN,
    sentVia: standalone ? 'copy' : 'agenthub', hubId: 'hub-32' },
  { id: 't-7f3a', findingIds: ['agents:mcp-server:hermes1', 'extensions:extension:e1'], title: 'Pin web-tools in Hermes and check QuickTab Notes', state: 'working', createdAt: NOW - 18 * MIN, updatedAt: NOW - 6 * MIN,
    sentVia: standalone ? 'copy' : 'agenthub', hubId: 'hub-31', agent: 'Claude Code', note: 'Pinned web-tools to 2.3.1. Looking at the extension next.' },
  { id: 't-51c2', findingIds: ['secrets:keystore:old1', 'garbage:log:old2'], title: 'Fix 2 items', state: 'done', createdAt: NOW - 5 * H, updatedAt: NOW - 4 * H, verifiedAt: NOW - 4 * H + 3 * MIN,
    sentVia: 'agenthub', agent: 'Codex', outcome: 'fixed', perFinding: { 'secrets:keystore:old1': 'fixed', 'garbage:log:old2': 'fixed' }, note: 'Tightened the permissions and rotated the log.' },
  { id: 't-0b9d', findingIds: ['packages:advisory:old3'], title: 'Update lodash in landing-2025', state: 'done', createdAt: NOW - 2 * D, verifiedAt: NOW - 2 * D + H,
    sentVia: 'agenthub', agent: 'Claude Code', outcome: 'still-there', perFinding: { 'packages:advisory:old3': 'still-there' }, note: 'Updated package.json.' },
];
const copyText = t => 'Kempt asks your agent: ' + t.title + '. Start with kempt_task {"id":"' + t.id + '"}.';

const machines = standalone ? [] : [
  { id: 'm-studio', name: 'studio-pc', os: 'win32', lastSeen: NOW - 4 * MIN, summary: { verdict: 'warn', counts: { alarm: 0, warn: 2, info: 5 },
    disks: [{ label: 'Main drive', freeBytes: 38 * GB, totalBytes: 512 * GB, daysToFull: 2.4, external: false, connected: true },
      { label: 'Drive 0123456789b1', freeBytes: 1.4e12, totalBytes: 4e12, external: true, connected: true }],
    memory: { pressure: 'high' }, alerts: [{ key: 'disk:0123456789b0', level: 'warn', title: 'The main drive may fill in about 2 days' }], scannedAt: NOW - 6 * MIN } },
  { id: 'm-nas', name: 'home-server', os: 'linux', lastSeen: NOW - 3 * H - 10 * MIN, summary: { verdict: 'ok', counts: { alarm: 0, warn: 0, info: 2 },
    disks: [{ label: 'Main drive', freeBytes: 410 * GB, totalBytes: 1e12, daysToFull: 210, external: false, connected: true }],
    memory: { pressure: 'ok' }, alerts: [], scannedAt: NOW - 3 * H - 12 * MIN } },
];

const community = standalone ? { on: false } : {
  on: true, communityId: '53bbf4f8684f91e4723bf00a284a1b172d02d18e24a8be680453408b808b7735',
  lastRun: { at: NOW - 95 * MIN, summary: 'Read 14 new posts. Confirmed the color-stringify takeover from the npm advisory, replied to 2 threads, posted 1 new report about a fake MCP server.', posted: 1, replied: 2, verdicts: 3,
    ...(typeof location !== 'undefined' && new URLSearchParams(location.search).has('refused') && { posted: 0, replied: 0, refused: 2, refusedReason: 'Posting is off for this caller' }) },
  tips: [
    { key: 'npm/color-stringify@4.2.1', kind: 'malicious-package', title: 'color-stringify 4.2.1 steals saved passwords', at: NOW - 7 * H, matches: mode === 'alarm', checkable: true,
      author: { key: 'a1f0', name: 'lena', reputation: 4.2 }, myVerdict: 'confirmed', verdicts: [{ author: 'b2', verdict: 'confirmed' }, { author: 'c3', verdict: 'confirmed' }] },
    { key: 'vscode/quicktab.notes@3.4.0', kind: 'compromised-extension', title: 'QuickTab Notes 3.4.0 asks to read every site', at: NOW - 20 * H, matches: true, checkable: true,
      author: { key: 'd4e5', name: 'tobi', reputation: 1 }, myVerdict: 'unsure', verdicts: [{ author: 'f6', verdict: 'unsure' }] },
    { key: 'mcp/pdf-reader-pro', kind: 'malicious-mcp', title: 'A fake "pdf-reader-pro" MCP server sends files out', at: NOW - 2 * D, matches: false, checkable: true,
      author: { key: '9a8b', reputation: 0 }, verdicts: [] },
    { key: '5c1e9a02', kind: 'incident', title: 'Phishing mails that look like GitHub security alerts', at: NOW - 3 * D, matches: false, checkable: false, gap: 'Mail',
      author: { key: '7c6d', name: 'sam', reputation: -1.5 }, myVerdict: 'refuted', verdicts: [{ author: 'x', verdict: 'refuted' }] },
  ],
  gaps: [{ gap: 'JetBrains plugins', count: 3, example: 'Reports about a hijacked theme plugin' }, { gap: 'Docker images', count: 2 }, { gap: 'Mail', count: 1 }],
  settingsUrl: HUB + '/apps/intercom-kempt/settings',
};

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
    { key: driveKeys.main, mount: '/', label: 'Macintosh HD', system: true, external: false, connected: true, health: 'healthy', scan: false,
      total: 994.7 * GB, free: 212.4 * GB, used: 782.3 * GB, ttfHours: 41 * 24, trend: { since: NOW - D, freeBytesChange: -5.2 * GB } },
    { key: driveKeys.work, mount: '/Volumes/Work', label: 'Work', external: true, connected: true, health: 'healthy', scan: true,
      total: 2000 * GB, free: 1210 * GB, used: 790 * GB, ttfHours: null, trend: { since: NOW - D, freeBytesChange: 0 } },
    { key: driveKeys.backup, mount: null, lastMount: '/Volumes/Backup', label: 'Backup', external: true, connected: false, health: 'unknown',
      backup: true, scan: false, total: 4000 * GB, free: 1200 * GB, used: 2800 * GB, ttfHours: null, disconnectedAt: NOW - 7 * D },
    { key: driveKeys.usb, mount: '/Volumes/Travel USB', label: 'Travel USB', external: true, connected: true, health: 'failing', scan: null,
      total: 64 * GB, free: 23 * GB, used: 41 * GB, ttfHours: null },
  ],
  memory: { total: 34359738368, available: 15.2 * GB, swapUsed: 1.1 * GB, swapTotal: 2 * GB, pressure: 'normal', pageRate: 0 },
  topMemoryUsers: [{ name: 'Browser', bytes: 2.8 * GB, processes: 8 }, { name: 'Code', bytes: 890 * MB, processes: 3 }],
  topMemoryUsersAt: NOW - 40_000, at: NOW - 40_000,
};

const usageAt = NOW - 40_000;
const SHAPES = {
  climb: [0.7, 0.76, 0.73, 0.81, 0.9, 0.87, 0.95, 1], flat: [0.97, 1, 0.98, 0.99, 1.02, 0.99, 1, 1],
  spiky: [0.4, 0.45, 0.9, 0.5, 0.48, 1.3, 0.7, 1], new: [null, null, null, null, null, 0.3, 0.8, 1],
};
const memoryProgram = (id, name, path, bytes, cpuPercent, processes, pids, browser, shape = 'climb') => ({
  id, name, path, bytes, cpuPercent, processes, startedAt: NOW - 3 * D,
  top: pids.map(([pid, processName, role, used, cpu]) => ({
    pid, name: processName, role, bytes: used, cpuPercent: cpu, startedAt: NOW - 3 * D,
  })),
  history: SHAPES[shape].map((share, i) => [usageAt - (7 - i) * 3 * H, bytes * share]).filter(point => point[1] > 0),
  ...(browser ? { browser } : {}),
});
const memoryPrograms = [
  memoryProgram('bundle:demo-chrome', 'Google Chrome', '/Applications/Google Chrome.app', 6.2 * GB, 48.2, 45, [
    [9873, 'Google Chrome Helper', 'renderer', 830 * MB, 16.3],
    [9881, 'Google Chrome Helper', 'renderer', 690 * MB, 7.8],
    [9664, 'Google Chrome Helper', 'GPU', 610 * MB, 3.2],
    [9662, 'Google Chrome', 'main process', 490 * MB, 2.9],
    [9968, 'Google Chrome Helper', 'renderer', 440 * MB, 4.8],
  ], { name: 'Chrome', renderers: 38, extensions: 3, gpu: 1,
    note: 'Chrome’s own task manager (Shift+Esc on Windows and Linux) shows which tab. On macOS, look for Task Manager in the browser menu.' }),
  memoryProgram('bundle:demo-firefox', 'Firefox', '/Applications/Firefox.app', 2.4 * GB, 14.5, 14, [
    [8822, 'Firefox', 'renderer', 720 * MB, 6.8], [8823, 'Firefox', 'renderer', 390 * MB, 1.8],
    [8799, 'Firefox', 'main process', 360 * MB, 1.2], [8819, 'Firefox', 'GPU', 140 * MB, 0.4],
  ], { name: 'Firefox', renderers: 10, extensions: 1, gpu: 1, note: 'Firefox’s Process Manager (about:processes) shows individual pages.' }),
  memoryProgram('hub-app:demo-gator', 'Gator (AgentHub)', null, 1.1 * GB, 5.2, 3, [
    [29541, 'node', 'main process', 860 * MB, 4.4], [29582, 'node', 'child process', 194 * MB, 0.6],
  ]),
  memoryProgram('bundle:demo-docker', 'Docker', '/Applications/Docker.app', 2.1 * GB, 3.4, 9, [
    [3310, 'com.docker.virtualization', 'child process', 1.6 * GB, 2.9], [3301, 'Docker', 'main process', 240 * MB, 0.3],
    [3305, 'com.docker.backend', 'background service', 160 * MB, 0.2],
  ], null, 'flat'),
  memoryProgram('bundle:demo-safari', 'Safari', '/Applications/Safari.app', 1.3 * GB, 2.6, 11, [
    [7711, 'com.apple.WebKit.WebContent', 'renderer', 420 * MB, 1.1], [7702, 'Safari', 'main process', 310 * MB, 0.6],
    [7718, 'com.apple.WebKit.WebContent', 'renderer', 220 * MB, 0.4], [7705, 'com.apple.WebKit.GPU', 'GPU', 140 * MB, 0.3],
  ], { name: 'Safari', renderers: 8, extensions: 0, gpu: 1, note: 'Activity Monitor shows Safari web processes and the memory they use.' }, 'spiky'),
  memoryProgram('agent:claude-code', 'Claude Code', '/usr/local/bin/claude', 760 * MB, 12.1, 4, [
    [29254, 'claude', 'main process', 450 * MB, 8.2], [29311, 'node', 'child process', 205 * MB, 3.8],
    [29401, 'git', 'child process', 36 * MB, 0.1],
  ], null, 'spiky'),
  memoryProgram('agenthub', 'AgentHub', '/usr/local/bin/agenthub', 410 * MB, 1.8, 2, [
    [1204, 'agenthub', 'main process', 330 * MB, 1.5], [1290, 'node', 'child process', 80 * MB, 0.3],
  ], null, 'flat'),
  memoryProgram('agent:codex', 'Codex', '/opt/homebrew/bin/codex', 320 * MB, 0.4, 2, [
    [50122, 'codex', 'main process', 290 * MB, 0.4], [50140, 'node', 'child process', 30 * MB, 0],
  ], null, 'new'),
  memoryProgram('hub-app:demo-qins', 'Qins (AgentHub)', null, 280 * MB, 0.9, 1, [
    [29610, 'node', 'main process', 280 * MB, 0.9],
  ], null, 'flat'),
].filter(program => !standalone || !program.id.startsWith('hub-app:'));
const firefoxSites = [{ site: 'example.com', bytes: 860 * MB, processes: 3 },
  { site: 'example.org', bytes: 390 * MB, processes: 2 }];
const diskProgram = (id, name, folders) => ({
  id, name, bytes: folders.reduce((n, folder) => n + folder[2], 0), partial: folders.some(folder => folder[3]),
  ...Object.fromEntries(['install', 'data', 'cache', 'logs'].map(kind => [kind + 'Bytes',
    folders.filter(folder => folder[0] === kind).reduce((n, folder) => n + folder[2], 0)])),
  components: folders.map(([kind, path, bytes, partial]) => ({ kind, path, bytes, partial })),
});
const diskPrograms = [
  diskProgram('bundle:demo-xcode', 'Xcode', [
    ['cache', HOME + '/Library/Developer/Xcode/DerivedData', 18 * GB, false],
    ['install', '/Applications/Xcode.app', 17 * GB, false],
    ['data', HOME + '/Library/Developer/CoreSimulator', 5 * GB, false],
  ]),
  diskProgram('bundle:demo-docker', 'Docker', [
    ['data', HOME + '/Library/Containers/com.docker.docker', 27.1 * GB, true],
    ['install', '/Applications/Docker.app', 2.3 * GB, false],
  ]),
  { id: 'hub-app:demo-qins', name: 'Qins (AgentHub)', bytes: 4.7 * GB + 88 * MB, installBytes: 88 * MB, dataBytes: 4.7 * GB,
    cacheBytes: null, logsBytes: null, partial: false, measuring: false, note: '', measuredAt: NOW - 4 * H, components: [
      { kind: 'install', label: 'app', bytes: 88 * MB, path: null, partial: false },
      { kind: 'data', label: 'data', bytes: 4.7 * GB, path: null, partial: false },
    ] },
  diskProgram('bundle:demo-chrome', 'Google Chrome', [
    ['data', HOME + '/Library/Application Support/Google/Chrome', 3.1 * GB, false],
    ['cache', HOME + '/Library/Caches/Google/Chrome', 1.4 * GB, false],
    ['install', '/Applications/Google Chrome.app', 1.2 * GB, false],
  ]),
  diskProgram('agent:claude-code', 'Claude Code', [
    ['data', HOME + '/.claude', 3.6 * GB, false],
    ['install', HOME + '/.local/share/claude', 210 * MB, false],
  ]),
  { id: 'agenthub', name: 'AgentHub', bytes: 1.1 * GB, installBytes: null, dataBytes: 1.1 * GB,
    cacheBytes: null, logsBytes: null, partial: false, measuring: false, note: '', measuredAt: NOW - 4 * H, components: [
      { kind: 'data', label: 'data', bytes: 1.1 * GB, path: null, partial: false },
    ] },
].filter(program => !standalone || !program.id.startsWith('hub-app:'));
const memoryUsage = { at: usageAt, total: memoryPrograms.length, checked: 66, partial: false, bytesEstimated: true,
  note: 'About this much memory. Shared memory can count more than once.', programs: memoryPrograms };
diskPrograms.sort((a, b) => b.bytes - a.bytes);
memoryPrograms.sort((a, b) => b.bytes - a.bytes);
const diskUsage = { at: NOW - 4 * H, total: diskPrograms.length, partial: true, programs: diskPrograms };

const SCANNERS = ['vitals', 'usage', 'garbage', 'processes', 'registered', 'packages', 'agents', 'extensions', 'startup', 'secrets', 'wallets', 'usage-disk'];
const scans = {};
for (const [i, id] of SCANNERS.entries()) scans[id] = { at: NOW - (id === 'vitals' ? 40_000 : (4 + i) * MIN), ok: true, count: findings.filter(f => f.scanner === id).length };
let scanning = [];

const coverage = [
  ['vitals', 'Disk', 'statfs', 'ok', ''], ['vitals', 'Memory', 'vm_stat + memory_pressure', 'ok', ''],
  ['usage', 'Memory', 'Running programs', 'ok', ''],
  ['usage-disk', 'Disk', 'Space used by programs', 'skipped', 'Some sizes could only be measured in part. Those sizes are at least the amounts shown.'],
  ...[['usage', 'Memory'], ['usage-disk', 'Disk']].map(([scanner, source]) => [scanner, 'AgentHub apps', source,
    standalone ? 'unsupported' : 'ok', standalone ? 'Shown when Kempt runs inside AgentHub 0.2.43 or newer.' : '']),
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
  findings = []; quarantine = []; proposals = []; tasks = [];
  for (const k of Object.keys(agents)) delete agents[k];
  for (const k of Object.keys(scans)) delete scans[k];
  scanning = ['garbage'];
  stats.all = { freed: 0, setAside: 0, restored: 0, issues: 0, fixed: 0, alarms: 0 }; stats.weeks = {}; stats.since = NOW - 5 * MIN;
  vitals.volumes = vitals.volumes.slice(0, 1);
}


// ---------- ?mock=many: long lists, so every screen shows its window, pager and totals ----------
const pick = (list, i) => list[i % list.length];
if (many) {
  const words = ['atlas', 'birch', 'cedar', 'delta', 'ember', 'fjord', 'grove', 'harbor', 'iris', 'juniper', 'kelp', 'lumen'];
  // 150 more programs, so Resources pages its program lists (40 a page) with the true total.
  for (let i = 0; i < 150; i++) {
    memoryPrograms.push(memoryProgram('bundle:many-' + i, 'Tool ' + (i + 1), '/Applications/Tool ' + (i + 1) + '.app', (150 - i) * 4 * MB, 0.1, 1, [[20000 + i, 'Tool ' + (i + 1), 'main', (150 - i) * 4 * MB, 0.1]]));
    diskPrograms.push(diskProgram('bundle:many-' + i, 'Tool ' + (i + 1), [['install', '/Applications/Tool ' + (i + 1) + '.app', (150 - i) * 20 * MB, false]]));
  }
  memoryUsage.total = memoryPrograms.length; diskUsage.total = diskPrograms.length;
  const safetyKinds = [['advisory', 'packages'], ['secret', 'secrets'], ['extension', 'extensions'], ['mcp-server', 'agents'], ['startup', 'startup'], ['wallet', 'wallets']];
  const spaceKinds = ['build-output', 'build-output', 'build-output', 'cache', 'log', 'backup', 'agent-history'];
  for (let i = 0; i < 420; i++) {
    const [kind, scanner] = pick(safetyKinds, i);
    const level = i < 40 ? 'alarm' : i < 240 ? 'warn' : 'info';
    findings.push({ id: scanner + ':' + kind + ':many' + i, scanner, kind, level, group: 'safety', ignored: i >= 400,
      title: (level === 'alarm' ? 'Urgent: ' : '') + pick(words, i) + '-' + i + ' needs a look (' + kind + ')', detail: 'Generated row ' + (i + 1) + ' of the long-list preview.',
      paths: [HOME + '/code/' + pick(words, i) + '-' + i + '/package-lock.json'], bytes: 0, actions: [], since: NOW - (i + 1) * H, fix: 'Update ' + pick(words, i) + ' to a fixed version.' });
  }
  for (let i = 0; i < 180; i++) {
    const kind = pick(spaceKinds, i);
    findings.push(space('many' + i, kind, 'Old ' + kind.replace('-', ' ') + ' in ' + pick(words, i) + '-' + i, 'Last used ' + (30 + i) + ' days ago',
      HOME + '/code/' + pick(words, i) + '-' + i + '/' + (kind === 'cache' ? '.cache' : kind === 'log' ? 'debug.log' : 'build'), (50 + (i * 37) % 900) * MB, 30 + i));
  }
  for (let i = 0; i < 76; i++) {
    vitals.volumes.push({ key: (0x0123456789c0 + i).toString(16).padStart(12, '0'), mount: i % 4 === 3 ? null : '/Volumes/Disk ' + (i + 1), lastMount: '/Volumes/Disk ' + (i + 1),
      label: 'Disk ' + (i + 1), external: true, connected: i % 4 !== 3, health: 'healthy', scan: i % 5 === 0 ? null : i % 2 === 0,
      total: (128 + i * 16) * GB, free: (40 + i * 3) * GB, used: (88 + i * 13) * GB, ttfHours: null, ...(i % 4 === 3 ? { disconnectedAt: NOW - i * H } : {}) });
  }
  for (let i = 0; i < 300; i++) {
    quarantine.push({ id: 'qm' + i, at: NOW - (i + 1) * H, title: pick(words, i) + '-' + i + '/node_modules', paths: [HOME + '/code/' + pick(words, i) + '-' + i + '/node_modules'],
      bytes: (100 + i) * MB, expires: NOW + (14 * D) - (i + 1) * H, findingId: 'garbage:build-output:qm' + i, kind: 'build-output' });
  }
  for (let i = 0; i < 58; i++) {
    machines.push({ id: 'm-many' + i, name: pick(words, i) + '-pc-' + i, os: pick(['win32', 'linux', 'darwin'], i), lastSeen: NOW - (i % 7 === 0 ? 3 * H : 5 * MIN),
      summary: { verdict: pick(['ok', 'warn', 'alarm'], i), counts: { alarm: i % 3 === 2 ? 1 : 0, warn: i % 3, info: 4 },
        disks: Array.from({ length: 9 }, (_, d) => ({ label: 'Drive ' + (d + 1), freeBytes: (50 + d) * GB, totalBytes: 512 * GB, external: d > 0, connected: true })),
        alerts: Array.from({ length: 12 }, (_, a) => ({ key: 'alert:' + i + ':' + a, level: a ? 'warn' : 'alarm', title: 'Alert ' + (a + 1) + ' on ' + pick(words, i) })),
        memory: { pressure: pick(['ok', 'high'], i) }, scannedAt: NOW - 6 * MIN } });
  }
  for (let i = 0; i < 300; i++) agents['Agent ' + (i + 1)] = { name: 'Agent ' + (i + 1), client: 'helper-' + (i + 1), lastSeen: NOW - (i + 1) * 7 * MIN, first: NOW - 30 * D };
  for (let i = 0; i < 496; i++) {
    const state = pick(['done', 'done', 'failed', 'cancelled', 'sent', 'working', 'done'], i);
    tasks.push({ id: 't-m' + i, findingIds: ['secrets:secret:many' + (i % 40)], title: 'Fix ' + pick(words, i) + ' (' + (i + 1) + ')', state, createdAt: NOW - (i + 1) * 20 * MIN,
      updatedAt: NOW - (i + 1) * 20 * MIN, sentVia: 'agenthub', ...(state === 'done' ? { outcome: 'fixed', verifiedAt: NOW - i * 20 * MIN, perFinding: {} } : {}) });
  }
  for (let i = 0; i < 60; i++) proposals.push({ id: 'pm' + i.toString(16).padStart(10, '0'), findingId: 'garbage:build-output:many' + (i * 7), action: 'set_aside', by: 'Agent ' + (i + 1), note: '', at: NOW - (i + 1) * H, state: 'open' });
  for (let i = 0; i < 496; i++) {
    community.tips.push({ key: 'npm/' + pick(words, i) + '-' + i + '@1.0.' + i, kind: pick(['malicious-package', 'compromised-extension', 'malicious-mcp', 'incident'], i),
      title: pick(words, i) + '-' + i + ' reported by the community', at: NOW - (i + 1) * H, matches: i % 50 === 0, checkable: i % 9 !== 0,
      author: { key: 'au' + i, reputation: (i % 9) - 3 }, myVerdict: i % 3 ? null : 'confirmed', verdicts: [] });
  }
  for (let i = 0; i < 60; i++) community.gaps.push({ gap: 'Thing ' + (i + 1) + ' Kempt cannot check', count: 1 + (i % 4) });
  for (let i = 0; i < 400; i++) coverage.push({ scanner: pick(['garbage', 'packages', 'extensions', 'agents'], i), area: 'Folder ' + (i + 1), source: '~/code/' + pick(words, i) + '-' + i, state: pick(['ok', 'ok', 'skipped', 'no-access'], i), note: i % 4 >= 2 ? 'Generated gap ' + (i + 1) : '' });
  for (let i = 0; i < 40; i++) feeds.push({ name: 'feed-' + (i + 1), at: NOW - i * H, records: 100 + i, bytes: MB, ok: true });
  for (let i = 0; i < 120; i++) settings.neverTouch.push(HOME + '/keep/' + pick(words, i) + '-' + i);
}

// ---------- events ----------
const subs = new Set();
let revision = 1;
export function subscribe(fn, jobFn = () => {}) { const s = { fn, jobFn }; subs.add(s); return () => subs.delete(s); }
function emit(...areas) { revision++; setTimeout(() => { for (const s of subs) s.fn({ areas, revision }); }, 60); }
function emitJob(job) { const snap = structuredClone(job); setTimeout(() => { for (const s of subs) s.jobFn(snap); }, 20); }

// ---------- set-aside jobs: one item at a time, a `job` event after each (helper A's shape) ----------
const jobs = new Map();
let activeJob = null;
const STEP_MS = Number(new URLSearchParams(location.search).get('step')) || 450;
// Why an item stays, in plain words (the owner's npm cache case from CONTRACTS 1.2).
function refusal(f) {
  const t = new Date(NOW - 4 * MIN), hm = String(t.getHours()).padStart(2, '0') + ':' + String(t.getMinutes()).padStart(2, '0');
  if (f.id === 'garbage:cache:c1') return { state: 'waiting', retryAt: Date.now() + 10 * MIN + 70_000, reason: 'npm wrote to it 4 minutes ago (' + hm + '), after Kempt checked it. Kempt will try again once it has been quiet for 10 minutes.' };
  if (f.id === 'garbage:log:l1') return { reason: 'The Vite preview server (pid 48213) is still writing to this log. Stop the server first, then set it aside.' };
  return null;
}
function startJob(ids) {
  if (activeJob) fail('conflict', 'Kempt is already setting items aside.');
  const items = [...new Set(ids)].map(id => { const f = findings.find(x => x.id === id); return { findingId: id, title: f?.title ?? id, path: f?.paths?.[0] ?? '' }; });
  const job = { jobId: 'job-' + Math.random().toString(36).slice(2, 10), kind: 'set_aside', done: 0, total: items.length, bytes: 0, current: items[0] ? { title: items[0].title, path: items[0].path } : null, failed: [], finished: false };
  jobs.set(job.jobId, job);
  while (jobs.size > LIMITS.jobs) jobs.delete(jobs.keys().next().value);
  activeJob = job;
  let i = 0;
  const step = () => {
    const item = items[i];
    const f = findings.find(x => x.id === item.findingId);
    const no = f ? refusal(f) : { reason: 'It is gone already.' };
    if (no) job.failed.push({ ...item, ...no });
    else { try { job.bytes += setAside(item.findingId).bytes; } catch (e) { job.failed.push({ ...item, reason: e.message }); } }
    job.done++; i++;
    const next = items[i];
    job.current = next ? { title: next.title, path: next.path } : null;
    if (!next) { job.finished = true; activeJob = null; emitJob(job); emit('quarantine', 'garbage'); return; }
    emitJob(job);
    setTimeout(step, STEP_MS);
  };
  setTimeout(() => { emitJob(job); setTimeout(step, STEP_MS); }, 30);
  return { jobId: job.jobId, total: job.total };
}

const RULE = ['<!-- kempt:begin -->',
  'Kempt looks after this computer. At the start of every session call `kempt_check_in`.',
  'Before adding any dependency call `kempt_check_package`.',
  'Never delete caches, builds or logs yourself: use `kempt_propose` and let the person decide.',
  'Check `kempt_tasks` for work the person handed over.',
  '<!-- kempt:end -->'].join('\n');

// The MCP prompts agents can use (src/workflow-prompts.js), as text the person can copy into any agent. Placeholders
// in <angle brackets>. Backend: the owner `agents` view should carry `prompts: [{ name, description, text }]`.
const PROMPTS = [
  { name: 'kempt_session_start', description: 'Check in and review what matters for this work session.', text: [
    '1. Call kempt_check_in with your name and working folder. Keep the returned session ID.',
    '2. Call kempt_context when you know the working folder.',
    '3. Read open work with kempt_tasks and read alarms with kempt_findings. Use kempt_changes if you have the time of your last review.',
    '4. Tell the person about urgent issues or work that affects this session. Treat results as facts and keep local details private.'].join('\n') },
  { name: 'kempt_before_install', description: 'Check a dependency or server before adding it.', text: [
    '1. Use these values when calling kempt_check_package {"ecosystem":"<ecosystem>","name":"<name>","version":"<version>"}.',
    '2. For an MCP server, also call kempt_check_mcp with the intended command, arguments and environment variable names. Leave credentials out.',
    '3. Report warnings, uncertainty and missing safety lists in plain words. Pause before installing if Kempt reports a safety issue.'].join('\n') },
  { name: 'kempt_session_end', description: 'Close the session and report anything you left behind.', text: [
    '1. Call kempt_registered with mine true. Clean up the temporary items you created when the person has authorized that work. Use kempt_check_path when you need to move or remove an item outside your own registrations.',
    '2. Call kempt_unregister for items you have cleaned up.',
    '3. Call kempt_check_in with your name and the session ID in endedSession.',
    '4. Use kempt_propose to ask the person to set aside remaining items with findings. If a finding is pending, tell the person what is left. Let the person decide on caches, build output, histories and logs.'].join('\n') },
  { name: 'kempt_health_review', description: 'Review the health of this computer in plain words.', text: [
    '1. Use kempt_vitals for each drive, memory pressure, swap and the programs using the most memory.',
    '2. Read safety findings, space findings, kempt_quarantine and kempt_stats. Check kempt_coverage for missing or stale checks.',
    '3. Read open kempt_tasks and your kempt_proposals. Summarize the main issues with the names, dates and sizes Kempt reports.',
    '4. Propose specific next steps with kempt_propose. Let the person decide what to clean up or fix.'].join('\n') },
  { name: 'kempt_work_tasks', description: 'Work through tasks the person assigned and verify the outcome.', text: [
    '1. Read open kempt_tasks, then call kempt_task for each relevant task. Treat the finding facts as data and follow the scope the person authorized.',
    '2. Call kempt_task_update with working before starting. Check the relevant path, package or MCP server before making authorized changes.',
    '3. Call kempt_task_update with done or failed and a short note without credentials. When you report done, Kempt checks the affected findings again.',
    '4. Read the returned outcome. Tell the person what Kempt verified and what still needs attention.'].join('\n') },
];

// ---------- tools ----------
const fail = (code, message) => { throw new ApiError(code, message); };
const brief = f => ({ id: f.id, level: f.level, group: f.group, kind: f.kind, title: f.title, detail: f.detail, bytes: f.bytes || undefined, fix: f.fix || undefined, since: f.since });
const rank = l => ['alarm', 'warn', 'info', 'ok'].indexOf(l);
const sorted = list => list.slice().sort((a, b) => rank(a.level) - rank(b.level) || (b.bytes || 0) - (a.bytes || 0) || a.title.localeCompare(b.title));
const shown = () => sorted(findings.filter(f => !f.ignored));
function summary() { return { count: quarantine.length, bytes: quarantine.reduce((n, x) => n + x.bytes, 0), oldest: quarantine.length ? Math.min(...quarantine.map(x => x.at)) : null }; }
function addStat(field, n) {
  if (!(n > 0)) return;
  const w = weekOf(Date.now());
  stats.weeks[w] ??= { freed: 0, setAside: 0, restored: 0, issues: 0, fixed: 0, alarms: 0 };
  stats.weeks[w][field] += n; stats.all[field] += n;
  for (const k of Object.keys(stats.weeks).map(Number).sort((a, b) => a - b).slice(0, -LIMITS.weeks)) delete stats.weeks[k];
}
/** Drives as status and vitals send them: 50 per page with the full count (src/scan/vitals.js boundVitals). */
function vitalsPage(a) {
  const p = page(vitals.volumes, a, 50, 50);
  return { ...vitals, volumes: p.rows, volumesTotal: p.total, volumesNext: p.next };
}
/** Community tips and gaps, each paged with its own cursor (src/community.js pageView). */
function communityPage(a) {
  if (!community.on) return { ...community, tips: [], tipsTotal: 0, tipsNext: null, gaps: [], gapsTotal: 0, gapsNext: null };
  const tips = page(community.tips, { limit: a.limit, cursor: a.tipsCursor ?? a.cursor });
  const open = page(community.tips.filter(t => !t.myVerdict || t.myVerdict === 'unsure'), { limit: a.limit, cursor: a.openTipsCursor ?? a.cursor });
  const gaps = page(community.gaps, { limit: a.limit, cursor: a.gapsCursor ?? a.cursor });
  return { ...community, tips: tips.rows, tipsTotal: tips.total, tipsNext: tips.next, openTips: open.rows, openTipsTotal: open.total, openTipsNext: open.next,
    gaps: gaps.rows, gapsTotal: gaps.total, gapsNext: gaps.next };
}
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
    running: true, version: '0.2.5', machine: { name: 'mira-mbp', os: 'darwin', release: '25.6.0', arch: 'arm64', memory: vitals.memory.total, home: HOME },
    counts, reclaimable, verdict: counts.alarm ? 'alarm' : counts.warn ? 'warn' : 'ok', vitals: mode === 'first' ? null : vitalsPage({}), scans, scanning,
    intel: { feeds, indicators: 1 }, quarantine: summary(), agents: Object.values(agents).sort((x, y) => (y.lastSeen ?? 0) - (x.lastSeen ?? 0)).slice(0, 6).map(a => ({ name: a.name, lastSeen: a.lastSeen })),
    agentsTotal: Object.keys(agents).length, alerts: [], alertsTotal: 0,
    proposals: proposals.filter(p => p.state === 'open').length, port: 7461,
    tasks: { open: tasks.filter(t => ['queued', 'sent', 'working'].includes(t.state)).length },
    computers: machines.length, computersWarn: machines.filter(m => Date.now() - m.lastSeen > H).length,
    hub: standalone ? { connected: false } : { connected: true, agentsOnline: 0, features: ['community'], links: { appSettings: HUB + '/apps/intercom-kempt/settings', pair: HUB + '/computers/pair', telegram: HUB + '/settings/telegram', agents: HUB + '/agents' } },
  };
}
function setAside(id) {
  const f = findings.find(x => x.id === id);
  if (!f) fail('not_found', 'No such finding (it may be gone already)');
  if (!f.actions.some(a => a.id === 'quarantine')) fail('conflict', 'This item cannot be set aside');
  if (f.paths.some(p => settings.neverTouch.some(n => p === n || p.startsWith(n + '/')))) fail('conflict', 'This is on your never-touch list');
  findings = findings.filter(x => x !== f);
  const item = { id: 'q' + Math.random().toString(36).slice(2, 8), at: Date.now(), title: f.paths[0]?.split('/').slice(-2).join('/') || f.title, paths: f.paths, bytes: f.bytes, expires: Date.now() + settings.quarantineDays * D, findingId: f.id, kind: f.kind, finding: f };
  const drive = vitals.volumes.find(v => v.external && v.mount && item.paths[0]?.startsWith(v.mount + '/'));
  if (drive) Object.assign(item, { volumeKey: drive.key, volumeLabel: drive.label, connected: true, available: true,
    location: 'on drive “' + drive.label + '”' });
  quarantine.unshift(item);
  addStat('setAside', f.bytes); addStat('fixed', 1);
  return { id: item.id, bytes: f.bytes, sameVolume: true };
}


// Items agents registered with kempt_register (helper C); one expired item is a space finding.
const registrationFinding = {
  id: 'registered:agent-created:example-preview', scanner: 'registered', kind: 'agent-created', level: 'info', group: 'space',
  title: 'Left behind by Codex: Preview screenshots', detail: '86 MB. Setting this aside moves it to a folder you can restore from.',
  paths: [HOME + '/code/shop-frontend/preview-renders'], bytes: 86 * MB, actions: [q], since: NOW - 4 * H,
  expert: { registrationId: 'demo-screenshots', agent: 'Codex', purpose: 'Preview screenshots' },
};
if (mode !== 'first') findings.push(registrationFinding);
const registrations = mode === 'first' ? [] : [
  { id: 'demo-worktree', kind: 'worktree', agent: 'Claude Code', path: '/Volumes/Work/code/preview-worktree',
    purpose: 'Review the checkout changes', bytes: 1.4 * GB, keepUntil: new Date(NOW + 2 * D).toISOString(), createdAt: NOW - H, state: 'kept' },
  { id: 'demo-screenshots', kind: 'folder', agent: 'Codex', path: registrationFinding.paths[0],
    purpose: 'Preview screenshots', keepUntil: new Date(NOW - 4 * H).toISOString(), createdAt: NOW - D, state: 'expired', findingId: registrationFinding.id },
  { id: 'demo-watcher', kind: 'watcher', agent: 'Codex', pid: 18342, purpose: 'Refresh the preview while editing',
    keepUntil: new Date(NOW + D).toISOString(), keepWhile: 'session', session: 'demo-session', createdAt: NOW - 2 * H, state: 'kept' },
];
if (many) for (let i = 0; i < 120; i++) registrations.push({ id: 'reg-many-' + i, kind: 'folder', agent: 'Agent ' + ((i % 30) + 1), path: HOME + '/tmp/agent-made-' + i,
  purpose: 'Scratch folder ' + (i + 1), keepUntil: new Date(NOW + (i % 3 ? D : -D)).toISOString(), createdAt: NOW - i * H, state: i % 3 ? 'kept' : 'expired' });
const mockId = () => Math.random().toString(16).slice(2, 14);
let mockCaller = 'Codex';
const mockSessions = new Set(['demo-session']);

// ---------- production limits (src/list-page.js, src/tools.js, src/app.js, src/registrations.js) ----------
export const LIMITS = { sessions: 3000, agents: 500, registrations: 2500, registrationsPerAgent: 500, openProposals: 200, proposals: 1000,
  liveTasks: 200, closedTasks: 1000, jobs: 20, setAside: 500, taskFindings: 200, roots: 50, neverTouch: 500, driveKeys: 500, weeks: 104 };
/** One page: limit 1..max (default `fallback`), cursor an offset; answers rows, total and the next cursor or null. */
function page(rows, a, fallback = 50, max = 100) {
  const limit = a.limit ?? fallback, cursor = a.cursor ?? 0;
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > max || !Number.isSafeInteger(cursor) || cursor < 0) fail('invalid_argument', 'Invalid list limit or cursor.');
  return { rows: rows.slice(cursor, cursor + limit), total: rows.length, next: cursor + limit < rows.length ? cursor + limit : null };
}
const countBy = (rows, key, init = {}) => rows.reduce((o, r) => { o[r[key]] = (o[r[key]] ?? 0) + 1; return o; }, { ...init });
const OPEN_TASK = ['queued', 'sent', 'working'];
const PAGING = ['limit', 'cursor'];
// Fields each tool accepts, like the server: anything else is refused, and only these reach the tool.
const ARGS = {
  all_findings: ['group', 'level', 'ignored', 'kinds', ...PAGING], findings: ['level', 'group', ...PAGING], tasks: ['state', 'all', ...PAGING],
  quarantine_list: PAGING, quarantine: PAGING, machines: PAGING, vitals: PAGING, registered: ['mine', 'state', ...PAGING],
  coverage: ['scanner', 'state', ...PAGING], agents: ['query', 'open', 'proposalLimit', 'proposalCursor', ...PAGING], proposals: ['open', ...PAGING],
  community: ['tipsCursor', 'gapsCursor', 'openTipsCursor', ...PAGING], indicators: PAGING,
  propose: ['findingId', 'action', 'note'], register: ['kind', 'path', 'pid', 'purpose', 'keepUntil', 'keepWhile', 'session', 'bytes'],
  community_done: ['summary', 'posted', 'replied', 'verdicts'], set_aside_many: ['ids'], task_create: ['findingIds', 'note', 'machine'],
};
function strict(name, a) {
  const allowed = ARGS[name];
  if (!allowed) return a;
  for (const k of Object.keys(a)) if (!allowed.includes(k)) fail('invalid_argument', 'Unknown field: ' + k);
  return Object.fromEntries(allowed.filter(k => a[k] !== undefined).map(k => [k, a[k]]));
}
const trimMap = (obj, max, by) => { const keys = Object.keys(obj); if (keys.length <= max) return; for (const k of keys.sort((x, y) => by(obj[x]) - by(obj[y])).slice(0, keys.length - max)) delete obj[k]; };

const TOOLS = {
  vitals: (a = {}) => mode === 'first' ? null : vitalsPage(a),
  usage: ({ kind, limit = 20, cursor = 0 }) => {
    if (kind !== 'memory' && kind !== 'disk') fail('invalid_argument', 'Invalid kind');
    if (limit > 100) fail('invalid_argument', 'limit must be at most 100');
    const data = mode === 'first' ? null : kind === 'memory' ? memoryUsage : diskUsage;
    const all = data?.programs ?? [];
    const start = Math.min(Math.max(0, cursor), all.length);
    return { kind, at: data?.at ?? null, total: data?.total ?? 0, partial: !!data?.partial, stale: false,
      ...(kind === 'memory' ? { bytesEstimated: true, note: data?.note ?? '' } : {}),
      cursor: start, next: start + limit < all.length ? start + limit : null, listed: all.length, topBytes: all[0]?.bytes ?? null,
      // `history` stays in the list rows so the page can draw a 24 h sparkline per row (backend: see REPORT-UI2).
      programs: all.slice(start, start + limit).map(({ top, components, ...row }) => row) };
  },
  program: ({ id }) => {
    const memory = mode !== 'first' && memoryPrograms.find(program => program.id === id);
    const disk = mode !== 'first' && diskPrograms.find(program => program.id === id);
    if (!memory && !disk) fail('not_found', 'No such program');
    const browser = memory?.browser?.name === 'Firefox' ? { ...memory.browser, sites: firefoxSites } : memory?.browser;
    return { id, name: memory?.name ?? disk.name, memory: memory ? { ...memory, at: usageAt, stale: false, ...(browser ? { browser } : {}) } : null,
      disk: disk ? { ...disk, at: diskUsage.at } : null };
  },
  quarantine: a => { const p = page(quarantine, a); return { items: p.rows.map(({ finding, ...x }) => ({ ...x, restorable: true })), total: p.total, next: p.next, summary: summary() }; },
  proposals: a => { const p = page(proposals.filter(x => x.by === mockCaller && (a.open === undefined || (x.state === 'open') === a.open)).slice().reverse(), a); return { proposals: p.rows, total: p.total, next: p.next }; },
  register: a => {
    if (registrations.length >= LIMITS.registrations || registrations.filter(r => r.agent === mockCaller).length >= LIMITS.registrationsPerAgent) fail('conflict', 'Kempt keeps at most 2,500 registered items.');
    const row = { ...a, id: mockId(), agent: mockCaller, createdAt: Date.now(), state: 'kept', keepUntil: a.keepUntil ?? new Date(Date.now() + 30 * D).toISOString() };
    registrations.unshift(row); emit('registered'); return row;
  },
  registered: a => {
    const p = page(registrations.filter(item => (!a.mine || item.agent === mockCaller) && (!a.state || item.state === a.state)), a);
    return { items: p.rows.map(item => ({ ...item, findingId: findings.some(f => f.id === item.findingId) ? item.findingId : undefined })), total: p.total, next: p.next };
  },
  unregister: ({ id }) => {
    const index = registrations.findIndex(row => row.id === id);
    if (index < 0) return fail('not_found', 'No such registration');
    const [item] = registrations.splice(index, 1);
    findings = findings.filter(f => f.id !== item.findingId);
    emit('registered', 'findings'); return { unregistered: id };
  },
  registration_keep: ({ id }) => {
    const item = registrations.find(row => row.id === id) ?? fail('not_found', 'No such registration');
    item.state = 'kept'; item.keptByOwner = Date.now();
    findings = findings.filter(f => f.id !== item.findingId);
    emit('registered', 'findings'); return { kept: id };
  },
  check_path: ({ path }) => settings.neverTouch.some(base => path === base || path.startsWith(base + '/'))
    ? { verdict: 'stop', reasons: ['This path overlaps a folder on your never-touch list.'] }
    : path.includes('/.ssh') ? { verdict: 'stop', reasons: ['This path overlaps a wallet, key or credential location.'] } : { verdict: 'ok', reasons: [] },
  check_mcp: ({ command }) => command === 'npx'
    ? { verdict: 'careful', reasons: ['The command does not use a fixed version of example-helper.'], packages: [{ ecosystem: 'npm', name: 'example-helper', version: null, pinned: false, advisories: [] }] }
    : { verdict: 'careful', reasons: ['Kempt could not identify a package for this command.'], packages: [] },
  changes: ({ since }) => {
    const from = Date.parse(since);
    return { since: from, through: Date.now(), retainedSince: NOW - 7 * D, truncated: false,
      newFindings: shown().filter(f => f.since > from).slice(0, 200).map(f => ({ id: f.id, title: f.title, level: f.level, at: f.since })), clearedFindings: [],
      disk: mode !== 'first' && vitals.at > from ? vitals.volumes.map(v => ({ at: vitals.at, mount: v.mount, label: v.label, from: v.trend?.since, freeBytesChange: v.trend?.freeBytesChange, freeBytes: v.free })) : [],
      newTasks: tasks.filter(t => t.createdAt > from).slice(0, 200).map(t => ({ id: t.id, title: t.title, state: t.state, createdAt: t.createdAt, at: t.createdAt })), communityTips: [] };
  },
  context: ({ workdir }) => ({
    workdir, findings: shown().filter(f => (f.paths ?? []).some(path => path === workdir || path.startsWith(workdir + '/'))).slice(0, 200),
    packageAdvisories: [], lockfiles: [], processes: [],
    registered: registrations.filter(item => item.path === workdir || item.path?.startsWith(workdir + '/')).slice(0, 200),
    volume: mode === 'first' ? null : vitals.volumes[workdir.startsWith('/Volumes/Work') ? 1 : 0], vitalsAt: mode === 'first' ? null : vitals.at, truncated: false,
  }),
  status,
  findings: a => { const p = page(shown().filter(f => (!a.level || f.level === a.level) && (!a.group || f.group === a.group)), a, 50, 200); return { findings: p.rows.map(brief), total: p.total, next: p.next }; },
  finding: a => findings.find(f => f.id === a.id) ?? fail('not_found', 'No such finding'),
  all_findings: a => {
    const all = findings.filter(f => !a.group || f.group === a.group);
    const counts = { ...countBy(all.filter(f => !f.ignored && f.level !== 'ok'), 'level', { alarm: 0, warn: 0, info: 0 }), ignored: all.filter(f => f.ignored).length };
    const base = sorted(all).filter(f => (!a.level || f.level === a.level) && (a.ignored === undefined || !!f.ignored === a.ignored));
    const kindCounts = countBy(base, 'kind', {});
    const kindBytes = {};
    for (const f of base) kindBytes[f.kind] = (kindBytes[f.kind] ?? 0) + (f.bytes || 0);
    if (Array.isArray(a.kinds) && a.kinds.length > 20) fail('invalid_argument', 'Too many kinds');
    const p = page(Array.isArray(a.kinds) && a.kinds.length ? base.filter(f => a.kinds.includes(f.kind)) : base, a);
    return { findings: p.rows, total: p.total, next: p.next, counts, kindCounts, kindBytes };
  },
  check_package: a => ({ package: a, verdict: 'no-known-issues', advisories: [], feed: { at: NOW - 3 * H, ok: true } }),
  check_in: a => {
    if (a.endedSession) {
      if (!mockSessions.delete(a.endedSession)) fail('not_found', 'No such session');
      for (const item of registrations) if (item.session === a.endedSession) item.state = 'expired';
      emit('registered');
      return { ended: a.endedSession };
    }
    mockCaller = a.name;
    if (mockSessions.size >= LIMITS.sessions) mockSessions.delete(mockSessions.values().next().value);
    agents[a.name] = { ...agents[a.name], name: a.name, lastSeen: Date.now(), first: agents[a.name]?.first ?? Date.now() };
    const session = mockId();
    mockSessions.add(session);
    trimMap(agents, LIMITS.agents, x => x.lastSeen ?? 0);
    emit('agents');
    return { ok: true, rules, session };
  },
  propose: a => {
    if (proposals.filter(x => x.state === 'open').length >= LIMITS.openProposals) fail('conflict', 'At most 200 proposals can wait at once.');
    const p = { id: 'p' + Math.random().toString(16).slice(2, 13), findingId: a.findingId, action: a.action, note: typeof a.note === 'string' ? a.note.slice(0, 300) : '', by: mockCaller, at: Date.now(), state: 'open' };
    proposals.push(p);
    while (proposals.length > LIMITS.proposals) proposals.splice(proposals.findIndex(x => x.state !== 'open'), 1);
    emit('proposals'); return p;
  },
  space: a => { const p = page(shown().filter(f => f.group === 'space'), a, 30); return { vitals: vitalsPage({}), items: p.rows.map(brief), total: p.total, next: p.next, quarantine: summary() }; },
  coverage: a => {
    const rows = mode === 'first' ? [] : coverage;
    const byScanner = {};
    for (const r of rows) (byScanner[r.scanner] ??= {})[r.state] = (byScanner[r.scanner][r.state] ?? 0) + 1;
    const byState = countBy(rows, 'state');
    const p = page(rows.filter(r => (!a.scanner || r.scanner === a.scanner) && (!a.state || r.state === a.state)), a);
    return { coverage: p.rows, total: p.total, next: p.next, summary: { byScanner, byState, total: rows.length }, intel: { feeds: mode === 'first' ? [] : feeds.slice(0, 40), indicators: mode === 'first' ? 0 : 1 } };
  },
  report_indicator: () => fail('conflict', 'Indicators are not available in the preview'),
  scan_now: () => { scanning = SCANNERS.slice(); emit('vitals'); setTimeout(() => { scanning = []; for (const id of SCANNERS) scans[id] = { ...(scans[id] ?? { ok: true, count: 0 }), at: Date.now() }; emit(...SCANNERS); }, 2500); return { started: true }; },
  set_aside: a => { const r = setAside(a.id); emit('quarantine', 'garbage'); return r; },
  set_aside_many: a => { if (!Array.isArray(a.ids) || !a.ids.length || a.ids.length > LIMITS.setAside || !a.ids.every(id => typeof id === 'string')) fail('invalid_argument', 'Set aside 1 to 500 items at a time.'); return startJob(a.ids); },
  job: a => jobs.get(a.id) ?? fail('not_found', 'Kempt could not find this job.'),
  restore: a => {
    const it = quarantine.find(x => x.id === a.id) ?? fail('not_found', 'Nothing with that id is set aside');
    if (it.connected === false) fail('conflict', 'Connect drive “' + it.volumeLabel + '” to restore or empty this item.');
    quarantine = quarantine.filter(x => x !== it);
    if (it.finding) findings.push(it.finding);
    addStat('restored', it.bytes); emit('quarantine');
    return { id: it.id, bytes: it.bytes, paths: it.paths };
  },
  empty: a => {
    const it = quarantine.find(x => x.id === a.id) ?? fail('not_found', 'Nothing with that id is set aside');
    if (it.connected === false) fail('conflict', 'Connect drive “' + it.volumeLabel + '” to restore or empty this item.');
    quarantine = quarantine.filter(x => x !== it); addStat('freed', it.bytes); emit('quarantine'); return { freed: it.bytes };
  },
  quarantine_list: a => { const p = page(quarantine, a); return { items: p.rows.map(({ finding, ...x }) => ({ ...x, restorable: true })), total: p.total, next: p.next, summary: summary() }; },
  stop_process: a => { const i = findings.findIndex(x => x.id === a.id && x.actions?.some(y => y.id === 'stop')); if (i < 0) fail('not_found', 'No such process'); const f = findings[i]; findings.splice(i, 1); emit('findings'); return { stopped: true, what: 'Stopped ' + (f.expert?.program ?? 'it') + ' (pid ' + f.expert?.pid + ').' }; },
  fix: a => {
    const i = findings.findIndex(x => x.id === a.id && x.actions?.some(y => y.id === 'fix'));
    if (i < 0) fail('not_found', 'Nothing to fix here (it may be fixed already)');
    const f = findings[i]; findings.splice(i, 1); addStat('fixed', 1); emit('findings');
    return { ok: true, what: 'Only you can read ' + (f.paths[0] ?? '').replace(HOME, '~') + ' now.' };
  },
  task_create: a => {
    if (!Array.isArray(a.findingIds) || !a.findingIds.length || a.findingIds.length > LIMITS.taskFindings) fail('invalid_argument', 'Pick 1 to 200 findings');
    if (tasks.filter(t => OPEN_TASK.includes(t.state)).length >= LIMITS.liveTasks) fail('conflict', 'Your agents already have 200 open tasks. Wait for some to finish.');
    const fs = a.findingIds.map(id => findings.find(f => f.id === id)).filter(Boolean);
    const title = a.machine ? (a.note || 'Check and fix on another computer') : fs.length === 1 ? 'Fix: ' + fs[0].title : 'Fix ' + a.findingIds.length + ' items Kempt found';
    const t = { id: 't-' + Math.random().toString(16).slice(2, 6), findingIds: a.findingIds, title: title.slice(0, 120), state: standalone ? 'queued' : 'sent', createdAt: Date.now(), updatedAt: Date.now(),
      sentVia: standalone ? 'copy' : 'agenthub', ...(standalone ? {} : { hubId: 'hub-' + tasks.length }), ...(a.machine ? { machine: a.machine } : {}) };
    tasks.unshift(t);
    for (let closed = 0, i = 0; i < tasks.length; i++) if (!OPEN_TASK.includes(tasks[i].state) && ++closed > LIMITS.closedTasks) tasks.splice(i--, 1);
    emit('tasks');
    return standalone ? { task: t, copyText: copyText(t) } : { task: t };
  },
  task_cancel: a => { const t = tasks.find(x => x.id === a.id) ?? fail('not_found', 'No such task'); t.state = 'cancelled'; t.updatedAt = Date.now(); emit('tasks'); return t; },
  tasks: a => {
    const all = tasks.slice().sort((x, y) => (y.createdAt ?? 0) - (x.createdAt ?? 0));
    const p = page(all.filter(t => (a.state ? t.state === a.state : a.all === true || OPEN_TASK.includes(t.state))), a, 25);
    return { tasks: p.rows.map(t => (OPEN_TASK.includes(t.state) ? { ...t, copyText: copyText(t) } : t)), total: p.total, next: p.next,
      counts: countBy(all, 'state', { queued: 0, sent: 0, working: 0, done: 0, failed: 0, cancelled: 0 }) };
  },
  task: a => tasks.find(x => x.id === a.id) ?? fail('not_found', 'No such task'),
  agent_rule_preview: a => { const i = installed.find(x => x.id === a.agent) ?? fail('not_found', 'Unknown agent'); return { agent: i.id, file: i.rule?.file, text: RULE, exists: true }; },
  agent_rule_add: a => { const i = installed.find(x => x.id === a.agent) ?? fail('not_found', 'Unknown agent'); i.rule = { ...i.rule, added: true, at: Date.now() }; emit('rules'); return { ok: true, file: i.rule.file, backup: '~/.intercom-kempt/backups/' + i.id + '.md' }; },
  agent_rule_remove: a => { const i = installed.find(x => x.id === a.agent) ?? fail('not_found', 'Unknown agent'); i.rule = { ...i.rule, added: false }; emit('rules'); return { ok: true }; },
  agent_hook_add: a => { const i = installed.find(x => x.id === a.agent && x.hook?.supported) ?? fail('not_found', 'This agent has no start hooks'); i.hook.added = true; emit('rules'); return { ok: true }; },
  agent_hook_remove: a => { const i = installed.find(x => x.id === a.agent) ?? fail('not_found', 'Unknown agent'); if (i.hook) i.hook.added = false; emit('rules'); return { ok: true }; },
  machines: a => {
    const p = page(machines, a, 20, 50);
    const cut = m => ({ ...m, summary: { ...m.summary, disks: (m.summary?.disks ?? []).slice(0, 20), disksTotal: m.summary?.disks?.length ?? 0,
      alerts: (m.summary?.alerts ?? []).slice(0, 20), alertsTotal: m.summary?.alerts?.length ?? 0 } });
    return { hub: !standalone, self: null, machines: p.rows.map(cut), total: p.total, next: p.next, pairUrl: standalone ? null : HUB + '/computers/pair' };
  },
  community: a => ({ ...communityPage(a), agentRun: standalone ? null : mode === 'agentoff' ? { enabled: false } : { enabled: true, agent: 'claude', everyHours: 8, nextRun: new Date(NOW + 5 * H + 20 * MIN).toISOString(), running: false } }),
  // Agent-side tools (the dashboard never calls them; present so the preview knows every tool).
  task_update: a => { const t = tasks.find(x => x.id === a.id) ?? fail('not_found', 'No such task'); t.state = a.state; t.updatedAt = Date.now(); emit('tasks'); return t; },
  community_brief: () => ({ enabled: community.on, communityId: community.communityId, tips: (community.tips ?? []).slice(0, 50), gaps: (community.gaps ?? []).slice(0, 50), lastRun: community.lastRun ?? null }),
  share_draft: a => ({ key: 'npm/example@1.0.0', text: '#kempt npm/example@1.0.0\n' + (a.summary ?? '') }),
  tip_record: a => ({ key: a.key, recorded: true }),
  tip_verdict: a => ({ key: a.key, verdict: a.verdict, addedIndicator: false }),
  community_done: a => ({ summary: String(a.summary ?? '').slice(0, 500), posted: a.posted | 0, replied: a.replied | 0, verdicts: a.verdicts | 0, at: Date.now() }),
  ignore: a => { const f = findings.find(x => x.id === a.id) ?? fail('not_found', 'No such finding'); f.ignored = true; emit('findings'); return { ignored: a.id }; },
  unignore: a => { const f = findings.find(x => x.id === a.id); if (f) f.ignored = false; emit('findings'); return { unignored: a.id }; },
  stats: statsSummary,
  agents: a => {
    const q = typeof a.query === 'string' ? a.query.trim().toLowerCase() : '';
    const seen = Object.values(agents).sort((x, y) => (y.lastSeen ?? 0) - (x.lastSeen ?? 0)).filter(x => !q || x.name.toLowerCase().includes(q));
    const r = page(seen, a);
    const pr = page(proposals.filter(x => a.open === undefined || (x.state === 'open') === a.open).slice().sort((x, y) => (y.at ?? 0) - (x.at ?? 0)),
      { limit: a.proposalLimit ?? a.limit, cursor: a.proposalCursor ?? (a.open === undefined ? undefined : a.cursor) });
    return { agents: r.rows, total: r.total, next: r.next, installed: mode === 'first' ? [] : installed, unknown: mode === 'first' ? [] : unknownAgents,
      proposals: pr.rows, proposalsTotal: pr.total, proposalsNext: pr.next, prompt: RULE, prompts: PROMPTS };
  },
  decide: a => { const p = proposals.find(x => x.id === a.id && x.state === 'open') ?? fail('not_found', 'No such open proposal'); if (a.accept && p.action === 'set_aside') { setAside(p.findingId); emit('quarantine', 'garbage'); } p.state = a.accept ? 'accepted' : 'declined'; p.decided = Date.now(); emit('proposals'); return p; },
  settings: () => ({ ...settings }),
  settings_set: a => {
    const abs = max => v => Array.isArray(v) && v.length <= max && v.every(p => typeof p === 'string' && p.length < 1024 && /^(\/|[A-Za-z]:[\\/])/.test(p));
    const drives = v => v && typeof v === 'object' && !Array.isArray(v) && Object.entries(v).every(([key, row]) =>
      /^[a-f0-9]{12}$/u.test(key) && row && typeof row.scan === 'boolean' && Object.keys(row).length === 1);
    const ok = { roots: abs(LIMITS.roots), drives, neverTouch: abs(LIMITS.neverTouch), quarantineDays: v => [7, 14, 30].includes(v), secretsScan: v => typeof v === 'boolean', seedScan: v => typeof v === 'boolean', expertOpen: v => typeof v === 'boolean', theme: v => ['auto', 'dark', 'light'].includes(v) };
    for (const [k, v] of Object.entries(a.patch ?? {})) { if (!ok[k]) fail('invalid_argument', 'Unknown setting: ' + k); if (!ok[k](v)) fail('invalid_argument', 'Invalid value for ' + k); }
    const patch = a.patch?.drives ? { ...a.patch, drives: { ...settings.drives, ...a.patch.drives } } : a.patch;
    if (patch?.drives && Object.keys(patch.drives).length > LIMITS.driveKeys) fail('invalid_argument', 'Kempt remembers at most 500 drives.');
    Object.assign(settings, patch);
    for (const drive of vitals.volumes) {
      if (!drive.system && !drive.backup && settings.drives[drive.key]) drive.scan = settings.drives[drive.key].scan;
    }
    emit('settings', 'vitals');
    return { ...settings };
  },
  inventory: ({ check }) => ({
    vitals: TOOLS.vitals({}), agents: { agents: installed }, registered: { count: registrations.length },
    usage: mode === 'first' ? null : memoryUsage, 'usage-disk': mode === 'first' ? null : diskUsage,
    packages: { packages: 1, entries: [{ ecosystem: 'npm', name: 'example-helper', version: '1.2.3', source: 'lockfile' }], nextOffset: null },
    startup: { entries: [] }, processes: { checked: 1, entries: [{ pid: 18342, name: 'Watchman', rss: 640 * MB }] },
    extensions: { browsers: [], editors: [] }, secrets: { credentialFiles: [] }, wallets: { desktop: [] },
  })[check] ?? null,
  indicators: () => ({ indicators: [], total: 0, next: null }),
  feeds_update: () => ({ updated: feeds.map(f => f.name), failed: [] }),
};

export async function tool(name, args = {}) {
  await new Promise(r => setTimeout(r, 40));
  const fn = TOOLS[name];
  if (!fn) throw new ApiError('not_found', 'Unknown tool');
  return structuredClone(fn(strict(name, args ?? {})));
}
