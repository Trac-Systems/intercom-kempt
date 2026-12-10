import test from 'node:test';
import assert from 'node:assert/strict';
import { access, mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { startApp } from '../src/app.js';
import { main } from '../src/cli.js';
import { platformInfo } from '../src/platform.js';
import { serve } from '../src/server.js';
import { callTool } from '../src/tools.js';

const owner = { kind: 'owner' };
const agent = { kind: 'agent' };

async function fixture(t, os) {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'kempt-agent-rules-')));
  const home = join(root, 'home');
  const dataDir = join(root, 'data');
  await mkdir(join(home, '.claude'), { recursive: true });
  const app = await startApp({ dataDir, scanners: [], noSchedule: true, hubConfig: null, hubOrigin: 'http://127.0.0.1:8000',
    platform: platformInfo({}, os, home) });
  t.after(async () => { await app.close(); await rm(root, { force: true, recursive: true }); });
  const rules = join(home, '.claude', 'CLAUDE.md');
  const hook = join(home, '.claude', 'settings.json');
  const hermes = join(home, '.hermes', 'fixture-rules.md');
  app.inventory.agents = { agents: [
    { id: 'claude-code', name: 'Claude Code', installed: true, globalRulesFile: rules, hooks: { supported: true, kind: 'claude', file: hook } },
    { id: 'hermes', name: 'Hermes Agent', installed: true, globalRulesFile: hermes, hooks: false },
    { id: 'unknown:fixture', name: 'Fixture Agent', installed: false, unknown: true },
  ], servers: [{ name: 'agent-hub', owner: 'Claude Code' }] };
  return { app, rules, hook, hermes, dataDir };
}

for (const os of ['darwin', 'linux', 'win32']) {
  test(os + ' uses scanner paths and adds and removes rules and hooks reversibly', async t => {
    const { app, rules, hook, hermes } = await fixture(t, os);
    const originalRules = 'Existing instruction\r\n';
    const originalHook = '{\n  "env": { "TEST_FIXTURE_SETTING": "test fixture" },\n  "hooks": { "SessionStart": [{ "hooks": [{"type":"command","command":"example-before"}]}] }\n}\n';
    await writeFile(rules, originalRules);
    await writeFile(hook, originalHook);
    await mkdir(dirname(hermes));
    await assert.rejects(callTool(app, agent, 'agent_rule_add', { agent: 'claude' }), { code: 'forbidden' });
    const spec = await callTool(app, owner, 'agent_rule_preview', { agent: 'Claude Code' });
    assert.equal(spec.file, rules);
    assert.equal(spec.hook.file, hook);
    assert.match(spec.text, /<!-- kempt:begin -->[\s\S]+kempt_tasks[\s\S]+<!-- kempt:end -->/u);
    // The hook runs Kempt's own launcher in its data folder (kempt is not on PATH under AgentHub).
    assert.match(spec.hook.command, /^"[^"]+kempt-check-in(\.cmd)?" --agent claude$/u);
    const launcher = spec.hook.command.slice(1, spec.hook.command.indexOf('"', 1));
    assert.match(await readFile(launcher, 'utf8'), /check-in --data /u);
    const findings = await callTool(app, owner, 'agents', {});
    assert.deepEqual(findings.installed.map(row => row.status), ['connected', 'disconnected']);
    assert.equal(findings.unknown.length, 1);
    assert.equal(findings.installed[0].hub, 'connected');
    assert.equal(findings.installed[1].connect.url, 'http://127.0.0.1:8000');
    assert.equal((await callTool(app, owner, 'agent_rule_preview', { agent: 'hermes' })).file, hermes);
    const added = await callTool(app, owner, 'agent_rule_add', { agent: 'claude' });
    await access(added.backup);
    await callTool(app, owner, 'agent_rule_add', { agent: 'claude' });
    assert.equal((await readFile(rules, 'utf8')).split('<!-- kempt:begin -->').length, 2);
    await callTool(app, owner, 'agent_rule_remove', { agent: 'claude' });
    assert.equal(await readFile(rules, 'utf8'), originalRules);
    await callTool(app, owner, 'agent_rule_add', { agent: 'hermes' });
    await callTool(app, owner, 'agent_rule_remove', { agent: 'hermes' });
    await assert.rejects(access(hermes), { code: 'ENOENT' });

    const hookResult = await callTool(app, owner, 'agent_hook_add', { agent: 'claude' });
    assert.doesNotMatch(await readFile(hookResult.backup, 'utf8'), /TEST_FIXTURE_SETTING|example-before/u);
    const hooks = JSON.parse(await readFile(hook, 'utf8')).hooks.SessionStart;
    assert.equal(hooks.length, 2);
    assert.equal(hooks[1].hooks[0].command, 'example-before');
    await callTool(app, owner, 'agent_hook_remove', { agent: 'claude' });
    assert.equal(await readFile(hook, 'utf8'), originalHook);
  });
}

test('removing the start check preserves other settings changed after installation', async t => {
  const { app, hook } = await fixture(t, 'darwin');
  await callTool(app, owner, 'agent_hook_add', { agent: 'claude' });
  const settings = JSON.parse(await readFile(hook, 'utf8'));
  settings.hooks.SessionStart.push({ hooks: [{ type: 'command', command: 'my-own-start-check' }] });
  await writeFile(hook, JSON.stringify(settings, null, 2));
  await callTool(app, owner, 'agent_hook_remove', { agent: 'claude' });
  const result = JSON.parse(await readFile(hook, 'utf8'));
  assert.deepEqual(result.hooks.SessionStart, [{ hooks: [{ type: 'command', command: 'my-own-start-check' }] }]);
});

test('agent rules refuse links to other files', { skip: process.platform === 'win32' }, async t => {
  const { app, rules, hook } = await fixture(t, 'darwin');
  await writeFile(hook, '{}\n');
  await symlink(hook, rules);
  await assert.rejects(callTool(app, owner, 'agent_rule_add', { agent: 'claude' }), { code: 'conflict' });
  assert.equal(await readFile(hook, 'utf8'), '{}\n');
});

test('check-in CLI records the agent through the live local API and prints five lines', async t => {
  const { app, dataDir } = await fixture(t, process.platform);
  const server = await serve(app, { port: 0, dataDir });
  const output = [];
  t.mock.method(console, 'log', value => { output.push(value); });
  try {
    await main(['check-in', '--agent', 'claude', '--data', dataDir]);
    assert.equal(output[0].split('\n').length, 5);
    assert.match(output[0], /recorded a check-in for claude/u);
    assert.equal((await callTool(app, owner, 'agents', {})).installed[0].status, 'checking-in');
  } finally { await server.close(); }
});

test('the previous check-in block can be upgraded and removed without touching other rules', async t => {
  const { app, rules } = await fixture(t, 'darwin');
  const previous = [
    '<!-- kempt:begin -->',
    'At the start of each session, call kempt_check_in with your agent name.',
    'Before you add a dependency, call kempt_check_package.',
    'To set aside caches, build output or logs, use kempt_propose so the person can decide.',
    'Check kempt_tasks for work the person has handed to you.',
    '<!-- kempt:end -->',
    '',
  ].join('\n');
  await writeFile(rules, 'Keep this rule.\n' + previous);
  const a = { agent: 'claude' };
  const tool = (name, args = a) => callTool(app, owner, name, args);
  assert.equal((await tool('agent_rule_preview')).updateAvailable, true);
  await tool('agent_rule_add');
  const updated = await readFile(rules, 'utf8');
  assert.match(updated, /kempt_register/u);
  assert.match(updated, /kempt_session_end/u);
  assert.equal((await tool('agent_rule_preview')).updateAvailable, false);
  await tool('agent_rule_remove');
  assert.equal(await readFile(rules, 'utf8'), 'Keep this rule.\n');
  await writeFile(rules, 'Keep this rule.\n' + previous);
  await tool('agent_rule_remove');
  assert.equal(await readFile(rules, 'utf8'), 'Keep this rule.\n');
});

test('existing session-start groups block a new hook at 100 and Kempt rotates inverse backups', async t => {
  const { app, rules, hook, dataDir } = await fixture(t, 'darwin');
  const groups = Array.from({ length: 100 }, (_, i) => ({ hooks: [{ type: 'command', command: 'fixture-' + i }] }));
  const original = JSON.stringify({ hooks: { SessionStart: groups } });
  await writeFile(hook, original);
  await assert.rejects(callTool(app, owner, 'agent_hook_add', { agent: 'claude' }), { code: 'conflict' });
  assert.equal(await readFile(hook, 'utf8'), original);
  for (let i = 0; i < 6; i++) {
    await callTool(app, owner, 'agent_rule_add', { agent: 'claude' });
    await callTool(app, owner, 'agent_rule_remove', { agent: 'claude' });
  }
  await assert.rejects(access(rules), { code: 'ENOENT' });
  const { readdir } = await import('node:fs/promises');
  assert.equal((await readdir(join(dataDir, 'backups'))).length, 10);
});
