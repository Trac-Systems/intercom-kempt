import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { access, link, mkdir, mkdtemp, open, readFile, realpath, rename, rm, symlink, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { createQuarantine } from '../src/act/quarantine.js';
import { startApp } from '../src/app.js';
import { writeJson } from '../src/files.js';
import { platformInfo } from '../src/platform.js';
import { callTool } from '../src/tools.js';
import { du } from '../src/walk.js';

const day = 24 * 3600_000;
const absent = path => assert.rejects(access(path), { code: 'ENOENT' });
// Small files can live inside an NTFS record without allocating data blocks.
const contents = 'fixture data\n'.padEnd(4096, ' ');

async function fixture(t) {
  const dir = await realpath(await mkdtemp(join(tmpdir(), 'kempt-quarantine-')));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const workspace = join(dir, 'workspace');
  const platform = platformInfo(process.env, process.platform, join(dir, 'home'));
  const quarantineDir = join(dir, 'data', 'quarantine');
  await mkdir(workspace);
  const old = new Date(Date.now() - 2 * day);
  return { dir, workspace, quarantineDir, old,
    make: options => createQuarantine({ dir: quarantineDir, roots: () => [workspace], platform, ...options }) };
}

async function oldTree(f, name = 'output') {
  const tree = join(f.workspace, name);
  const nested = join(tree, 'nested');
  const file = join(nested, 'example.txt');
  await mkdir(nested, { recursive: true });
  await writeFile(file, contents);
  for (const path of [file, nested, tree]) await utimes(path, f.old, f.old);
  return { tree, file };
}

async function findingFor(paths) {
  const entries = [];
  for (const path of paths) entries.push({ path, ...await du(path, { strict: true }) });
  return { id: 'garbage:build-output:fixture', title: 'Old build output', kind: 'build-output',
    bytes: entries.reduce((sum, item) => sum + item.bytes, 0), expert: { entries } };
}

test('quarantine and restore round-trip a nested tree through the native open-file check', async t => {
  const fixture_ = await fixture(t);
  const { tree, file } = await oldTree(fixture_, join('project', "build [é]' $output"));
  const quarantine = fixture_.make({ days: () => 7 });
  const result = await quarantine.put({ finding: await findingFor([tree]), paths: [tree] });
  assert.equal(result.sameVolume, true);
  assert.ok(result.bytes > 0);
  await absent(tree);
  assert.equal(quarantine.summary().count, 1);
  assert.deepEqual(quarantine.list()[0].paths, [tree]);
  assert.equal(quarantine.list()[0].expires - quarantine.list()[0].at, 7 * day);
  const payload = join(fixture_.quarantineDir, result.id, 'payload', '0', 'nested', 'example.txt');
  assert.equal(await readFile(payload, 'utf8'), contents);
  const record = JSON.parse(await readFile(join(fixture_.quarantineDir, result.id, 'meta.json'), 'utf8'));
  assert.equal(record.entries[0].state, 'done');
  if (process.platform === 'win32') {
    // Windows rename can allow a shared-delete handle, including during restore.
    const handle = await open(payload, 'r');
    try {
      await assert.rejects(quarantine.restore(result.id), { message: 'This item is in use.' });
      assert.equal(quarantine.summary().count, 1);
    } finally { await handle.close(); }
  }
  await rm(join(fixture_.workspace, 'project'), { recursive: true });
  const restored = await quarantine.restore(result.id);
  assert.deepEqual(restored, { id: result.id, bytes: result.bytes, paths: [tree] });
  assert.equal(await readFile(file, 'utf8'), contents);
  assert.equal(quarantine.summary().count, 0);
});

test('refuses never-touch, out of scope, links and changes too recent for quarantine', async t => {
  const f = await fixture(t);
  const { tree, file } = await oldTree(f);
  const finding = await findingFor([tree]);
  await assert.rejects(f.make({ neverTouch: () => [file] }).put({ finding, paths: [tree] }), /never-touch/u);
  await assert.rejects(f.make().put({ finding, paths: [f.dir] }), /outside/u);
  await assert.rejects(f.make({ roots: () => [f.dir] }).put({ finding, paths: [dirname(f.quarantineDir)] }), /protected/u);
  const alias = join(f.workspace, 'alias');
  await symlink(tree, alias, process.platform === 'win32' ? 'junction' : 'dir');
  await assert.rejects(f.make().put({ finding, paths: [alias] }), /passes through a link/u);
  await writeFile(file, 'changed fixture data\n');
  await assert.rejects(f.make().put({ finding, paths: [tree] }), /changed recently/u);
  assert.equal(await readFile(file, 'utf8'), 'changed fixture data\n');
});

test('refuses open files and failed open-file checks', async t => {
  const f = await fixture(t);
  const { tree, file } = await oldTree(f);
  const finding = await findingFor([tree]);
  const handle = await open(file, 'r');
  try {
    await assert.rejects(f.make().put({ finding, paths: [tree] }), { message: 'This item is in use.' });
    await assert.rejects(f.make().put({ finding: await findingFor([file]), paths: [file] }), { message: 'This item is in use.' });
  } finally { await handle.close(); }
  const timeout = async () => ({ code: -1, stdout: '', stderr: '', error: 'ETIMEDOUT' });
  await assert.rejects(f.make({ run: timeout }).put({ finding, paths: [tree] }), /Could not check/u);
  await access(file);
});

test('startup recovers a moved payload with a pending journal', async t => {
  const f = await fixture(t);
  const { tree, file } = await oldTree(f);
  const untouched = await oldTree(f, 'other');
  const id = randomUUID();
  const entry = join(f.quarantineDir, id);
  const payload = join(entry, 'payload');
  const size = await du(tree);
  await mkdir(payload, { recursive: true, mode: 0o700 });
  writeJson(join(entry, 'meta.json'), { version: 1, id, at: Date.now(), title: 'Old output', findingId: 'finding',
    kind: 'build-output', entries: [{ path: tree, bytes: size.bytes, state: 'pending' }, { path: untouched.tree, bytes: size.bytes, state: 'pending' }] });
  await rename(tree, join(payload, '0'));
  const quarantine = f.make();
  assert.deepEqual(quarantine.list()[0].paths, [tree]);
  const journal = JSON.parse(await readFile(join(entry, 'meta.json'), 'utf8'));
  assert.deepEqual(journal.entries.map(item => item.state), ['done', 'gone']);
  await quarantine.restore(id);
  assert.equal(await readFile(file, 'utf8'), contents);
  await access(untouched.file);
});

test('restore conflict keeps the set-aside copy and expiry only removes due entries', async t => {
  const f = await fixture(t);
  const { tree, file } = await oldTree(f);
  const quarantine = f.make();
  const result = await quarantine.put({ finding: await findingFor([tree]), paths: [tree] });
  const { at } = quarantine.list()[0];
  await mkdir(tree);
  await writeFile(join(tree, 'replacement.txt'), 'keep this\n');
  await assert.rejects(quarantine.restore(result.id), /already exists/u);
  assert.equal(quarantine.summary().count, 1);
  assert.equal(await quarantine.expire(at + 7 * day - 1, 7), 0);
  const freed = await quarantine.expire(at + 7 * day, 7);
  assert.ok(freed >= 0 && freed <= result.bytes);
  assert.equal(quarantine.summary().count, 0);
  await absent(file);
  assert.equal(await readFile(join(tree, 'replacement.txt'), 'utf8'), 'keep this\n');
  await assert.rejects(quarantine.empty('../workspace'), { code: 'not_found' });
});

test('partial move rolls back completed paths when the next path is in use', async t => {
  const f = await fixture(t);
  const clean = await oldTree(f, 'one');
  const busy = await oldTree(f, 'two');
  const finding = await findingFor([clean.tree, busy.tree]);
  const handle = await open(busy.file, 'r');
  try {
    const quarantine = f.make();
    await assert.rejects(quarantine.put({ finding, paths: [clean.tree, busy.tree] }), { message: 'This item is in use.' });
    assert.equal(quarantine.summary().count, 0);
    await access(clean.file);
    await access(busy.file);
  } finally { await handle.close(); }
});

test('purging a link does not count allocated bytes retained by another link', async t => {
  const f = await fixture(t);
  const source = join(f.workspace, 'source.log');
  const retained = join(f.workspace, 'retained');
  await writeFile(source, contents);
  await link(source, retained);
  await utimes(source, f.old, f.old);
  const quarantine = f.make();
  const result = await quarantine.put({ finding: await findingFor([source]), paths: [source] });
  assert.ok(result.bytes > 0);
  assert.equal((await du(retained)).reclaimable, 0);
  assert.equal(await quarantine.empty(result.id), 0);
  assert.equal(await readFile(retained, 'utf8'), contents);
  assert.ok((await du(retained)).reclaimable > 0);
});

test('the owner tool sets aside a finding in a configured root and tracks it as restorable', async t => {
  const f = await fixture(t);
  const { tree, file } = await oldTree(f);
  const app = await startApp({ dataDir: join(f.dir, 'data'), scanners: [], noSchedule: true });
  try {
    const finding = { ...await findingFor([tree]), scanner: 'garbage', paths: [tree], actions: [{ id: 'quarantine' }] };
    app.store.replace('garbage', [finding]);
    await assert.rejects(callTool(app, { kind: 'agent' }, 'set_aside', { id: finding.id }), { code: 'forbidden' });
    app.setSettings({ roots: [f.workspace] });
    const moved = await callTool(app, { kind: 'owner' }, 'set_aside', { id: finding.id });
    assert.equal(app.store.get(finding.id), null);
    assert.equal(app.stats.summary().allTime.setAside, moved.bytes);
    assert.equal(app.stats.summary().allTime.freed, 0);
    await callTool(app, { kind: 'owner' }, 'restore', { id: moved.id });
    await access(file);
  } finally { await app.close(); }
});

test('the Windows path requires a successful file sharing check before rename', async t => {
  const f = await fixture(t);
  const { tree, file } = await oldTree(f);
  let clear = false;
  const paths = [];
  const quarantine = f.make({ platform: { os: 'win32', home: f.workspace }, run: async (name, args) => {
    assert.equal(name, 'windows_open_files');
    paths.push(...args);
    return { code: 0, stdout: clear ? 'clear\r\n' : '', stderr: '' };
  } });
  const finding = await findingFor([tree]);
  await assert.rejects(quarantine.put({ finding, paths: [tree] }), /Could not check/u);
  await access(file);
  clear = true;
  const { id } = await quarantine.put({ finding, paths: [tree] });
  await absent(file);
  await quarantine.restore(id);
  await access(file);
  assert.deepEqual(paths, [tree, tree, join(f.quarantineDir, id, 'payload', '0')]);
});
