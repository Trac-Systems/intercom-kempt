import test from 'node:test';
import assert from 'node:assert/strict';
import { chmod, lstat, mkdir, mkdtemp, readFile, realpath, rename, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startApp } from '../src/app.js';
import { callTool } from '../src/tools.js';
import { platformInfo } from '../src/platform.js';

async function fixture(t, os, scanners = ['secrets']) {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'kempt-fixes-')));
  const home = join(root, 'home');
  const dataDir = join(root, 'data');
  await mkdir(home);
  const app = await startApp({ dataDir, scanners, noSchedule: true, hubConfig: null, platform: platformInfo({}, os, home) });
  t.after(async () => { await app.close(); await rm(root, { recursive: true, force: true }); });
  const file = join(home, '.npmrc');
  await writeFile(file, '_authToken=fixture-credential-value');
  await chmod(file, 0o644);
  return { home, dataDir, file, app };
}

const owner = { kind: 'owner' };
const mode = async path => (await lstat(path)).mode & 0o777;

for (const os of ['darwin', 'linux']) {
  test(os + ' makes a credential file private, rechecks it, and journals the result', { skip: process.platform === 'win32' }, async t => {
    const { app, dataDir, file } = await fixture(t, os);
    await app.scan('secrets');
    const finding = app.store.list()[0];
    assert.deepEqual(finding.actions, [{ id: 'fix', label: 'Make private', safe: true }]);
    await assert.rejects(callTool(app, { kind: 'agent' }, 'fix', { id: finding.id }), { code: 'forbidden' });
    assert.equal((await callTool(app, owner, 'fix', { id: finding.id })).ok, true);
    assert.equal(await mode(file), 0o600);
    assert.deepEqual(app.store.get(finding.id).actions, []);
    const journal = (await readFile(join(dataDir, 'fixes.jsonl'), 'utf8')).trim().split('\n').map(line => JSON.parse(line));
    assert.deepEqual(journal.map(row => row.state), ['started', 'done']);
    assert.equal(journal[1].result.before, 0o644);
    assert.doesNotMatch(JSON.stringify(journal), /fixture-credential-value/u);
  });
}

test('permission fixes refuse a replacement link or a newly protected path', { skip: process.platform === 'win32' }, async t => {
  const { app, home, file } = await fixture(t, 'darwin');
  await app.scan('secrets');
  const id = app.store.list()[0].id;
  app.setSettings({ neverTouch: [file] });
  assert.match((await callTool(app, owner, 'fix', { id })).what, /protected/u);
  app.setSettings({ neverTouch: [] });
  const displaced = join(home, 'displaced');
  await rename(file, displaced);
  await symlink(displaced, file);
  assert.match((await callTool(app, owner, 'fix', { id })).what, /changed/u);
  assert.equal(await mode(displaced), 0o644);
});

test('Windows gives the agent option instead of changing POSIX permissions', async t => {
  const { app } = await fixture(t, 'win32');
  await app.scan('secrets');
  const finding = app.store.list()[0];
  assert.equal(finding.actions.length, 0);
  assert.match((await callTool(app, owner, 'fix', { id: finding.id })).what, /Windows file permissions/u);
});

test('the verified directory action sets owner-only mode without touching files inside', { skip: process.platform === 'win32' }, async t => {
  const { app, home } = await fixture(t, 'darwin', []);
  const folder = join(home, 'fixture-keys');
  await mkdir(folder, { mode: 0o755 });
  await chmod(folder, 0o755);
  const item = join(folder, 'example');
  await writeFile(item, 'fixture data', { mode: 0o644 });
  const { permissionFix, privateAction } = await import('../src/act/fixes.js');
  const evidence = permissionFix(await lstat(folder), 'darwin');
  const id = 'wallets:wallet:fixture';
  app.store.replace('wallets', [{ id, scanner: 'wallets', kind: 'wallet', title: 'Fixture keys', paths: [folder],
    expert: { permissionFix: evidence }, actions: privateAction(evidence) }]);
  assert.equal((await callTool(app, owner, 'fix', { id })).ok, true);
  assert.equal(await mode(folder), 0o700);
  assert.equal(await mode(item), 0o644);
});
