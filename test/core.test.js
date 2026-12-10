import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, mkdirSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseToml } from '../src/toml.js';
import { parsePlist } from '../src/plist.js';
import { findSecrets, secretEntry, redactArgs } from '../src/secretlike.js';
import { findSeeds, validMnemonic } from '../src/seed.js';
import { FindingStore, normalise, findingId } from '../src/findings.js';
import { Stats } from '../src/stats.js';
import { callTool } from '../src/tools.js';
import { run, READ_ONLY_COMMANDS } from '../src/platform.js';
import { stripJsonComments } from '../src/walk.js';

// Fake credentials are built at runtime so no committed file looks like a real key.
const fake = (prefix, n, ch = 'Q') => prefix + ch.repeat(n);
const FAKE_GENERIC = ['a8Fk', '2LmQ', '9zXv', '7RtY', '3pWn', '5sJd'].join(''); // invented, built at runtime

test('toml: tables, arrays of tables, inline tables, strings', () => {
  const t = parseToml(`approval_policy = "never"\nsandbox_mode = 'danger-full-access'\n# c\n[mcp_servers.foo]\ncommand = "npx"\nargs = ["-y", "pkg@1.2.3"]\nenv = { API_KEY = "x" }\n[[a.b]]\nn = 1\n[[a.b]]\nn = 2\nmulti = """\nline\n"""`);
  assert.equal(t.approval_policy, 'never');
  assert.equal(t.sandbox_mode, 'danger-full-access');
  assert.deepEqual(t.mcp_servers.foo.args, ['-y', 'pkg@1.2.3']);
  assert.equal(t.mcp_servers.foo.env.API_KEY, 'x');
  assert.deepEqual(t.a.b.map(x => x.n), [1, 2]);
  assert.equal(t.a.b[1].multi, 'line\n');
  assert.equal(parseToml('a = [unclosed'), null);
});

test('plist: xml with attributes and empty dict', () => {
  const xml = '<?xml version="1.0"?><!DOCTYPE plist><plist version="1.0"><dict><key>Label</key><string>a.b</string><key>ProgramArguments</key><array><string>/bin/x</string><string>-y</string></array><key>RunAtLoad</key><true/><key>N</key><integer>3</integer></dict></plist>';
  assert.deepEqual(parsePlist(Buffer.from(xml)), { Label: 'a.b', ProgramArguments: ['/bin/x', '-y'], RunAtLoad: true, N: 3 });
  assert.deepEqual(parsePlist(Buffer.from('<plist version="1.0">\n<dict/>\n</plist>')), {});
  assert.equal(parsePlist(Buffer.from('<plist><dict><key>a</key>')), null);
});

test('secrets: known formats found, placeholders ignored, values never returned', () => {
  const key = fake('ghp_', 36, 'a1');
  const text = `line1\nTOKEN=${key}\nAKIA${'X'.repeat(16)}\n`;
  const hits = findSecrets(text);
  assert.equal(hits.length, 1);
  assert.equal(hits[0].type, 'github-token');
  assert.equal(hits[0].line, 2);
  assert.ok(!JSON.stringify(hits).includes(key));
  assert.equal(secretEntry('PATH', '/usr/bin:/bin:/usr/local/bin'), null);
  assert.equal(secretEntry('API_KEY', '${API_KEY}'), null);
  assert.equal(secretEntry('API_KEY', 'op://vault/item/field'), null);
  assert.equal(secretEntry('OPENAI_API_KEY', FAKE_GENERIC).type, 'generic-secret');
  assert.deepEqual(redactArgs(['--api-key', 'abc', '--token=zzz', 'plain', key]), ['--api-key', '[hidden]', '--token=[hidden]', 'plain', '[hidden]']);
});

test('seeds: only checksum-valid BIP39 runs count', () => {
  const v = ('abandon '.repeat(11) + 'about').split(' '); // public all-zero test vector
  assert.ok(validMnemonic(v));
  assert.ok(!validMnemonic('abandon '.repeat(12).trim().split(' ')));
  const hits = findSeeds('my words:\n' + v.map((w, i) => `${i + 1}. ${w}`).join('\n'));
  assert.equal(hits.length, 1);
  assert.equal(hits[0].words, 12);
  assert.ok(!JSON.stringify(hits).includes('abandon'));
  assert.equal(findSeeds('we abandon ability able about above absent absorb abstract absurd abuse access accident').length, 0);
});

test('findings: normalise rejects contract violations; store keeps first-seen and reports new ids once', () => {
  assert.throws(() => normalise({ id: 'x:y', kind: 'cache', level: 'info' }, 'garbage'));
  assert.throws(() => normalise({ id: 'garbage:x', kind: 'nope', level: 'info' }, 'garbage'));
  const f = normalise({ id: findingId('garbage', 'cache', '/a'), kind: 'cache', level: 'info', title: 't', bytes: 5, actions: [{ id: 'quarantine', label: 'Set aside', safe: true }] }, 'garbage');
  assert.equal(f.group, 'space');
  const s = new FindingStore();
  assert.equal(s.replace('garbage', [f], 1000).added.length, 1);
  assert.equal(s.replace('garbage', [f], 2000).added.length, 0);
  assert.equal(s.get(f.id).since, 1000);
  assert.equal(s.replace('garbage', [], 3000).removed.length, 1);
  assert.equal(s.replace('garbage', [f], 4000).added.length, 0, 're-appearing is not a new issue');
  s.ignore(f.id); assert.equal(s.list().length, 0); assert.equal(s.list({ includeIgnored: true }).length, 1);
  const again = new FindingStore(JSON.parse(JSON.stringify(s)));
  assert.equal(again.list().length, 0);
});

test('stats: weekly buckets and all-time totals', () => {
  const st = new Stats();
  st.add('freed', 100, Date.UTC(2026, 11, 8)); st.add('freed', 50, Date.UTC(2026, 11, 9)); st.add('freed', 7, Date.UTC(2026, 11, 1));
  const sum = st.summary(Date.UTC(2026, 11, 10));
  assert.equal(sum.thisWeek.freed, 150);
  assert.equal(sum.allTime.freed, 157);
  assert.equal(sum.weeks.length, 12);
  st.add('freed', -5); st.add('freed', NaN);
  assert.equal(st.summary().allTime.freed, 157);
});

test('tools: agents cannot call owner tools or send unknown fields', async () => {
  const app = { status: () => ({ ok: 1 }), ignore: () => 'ignored', store: { list: () => [] } };
  assert.deepEqual(await callTool(app, { kind: 'agent' }, 'status', {}), { ok: 1 });
  await assert.rejects(callTool(app, { kind: 'agent' }, 'ignore', { id: 'x' }), e => e.code === 'forbidden');
  await assert.rejects(callTool(app, { kind: 'agent' }, 'status', { x: 1 }), e => e.code === 'invalid_argument');
  await assert.rejects(callTool(app, { kind: 'agent' }, 'findings', { level: 'bad' }), e => e.code === 'invalid_argument');
  assert.equal(await callTool(app, { kind: 'owner' }, 'ignore', { id: 'x' }), 'ignored');
});

test('platform: only whitelisted commands with allowed arguments run', async () => {
  await assert.rejects(run('rm', ['-rf', '/']), e => e.code === 'not_allowed');
  await assert.rejects(run('crontab', ['-r']), e => e.code === 'not_allowed');
  await assert.rejects(run('powershell', ['Remove-Item C:\\']), e => e.code === 'not_allowed');
  assert.equal(READ_ONLY_COMMANDS.reg_query(['HKCU\\Software\\X" & del']), null);
  if (process.platform !== 'win32') { const r = await run('ps', ['-o', 'pid=', '-p', String(process.pid)]); assert.equal(r.stdout.trim(), String(process.pid)); }
});

test('jsonc: comments and trailing commas', () => {
  assert.deepEqual(JSON.parse(stripJsonComments('{ // c\n "a": "x//y", /* b */ "b": [1,2,], }')), { a: 'x//y', b: [1, 2] });
});

export function tempHome() {
  const dir = mkdtempSync(join(tmpdir(), 'kempt-test-'));
  return { dir, done: () => rmSync(dir, { recursive: true, force: true }), file(rel, text, mode) { const p = join(dir, rel); mkdirSync(join(p, '..'), { recursive: true }); writeFileSync(p, text); if (mode) chmodSync(p, mode); return p; } };
}
