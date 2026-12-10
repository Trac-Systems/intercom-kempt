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
    await assert.rejects(f.make().put({ finding, paths: [tree] }), /Old build output .*This item is in use/u);
    await assert.rejects(f.make().put({ finding: await findingFor([file]), paths: [file] }), /Old build output .*This item is in use/u);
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
    await assert.rejects(quarantine.put({ finding, paths: [clean.tree, busy.tree] }), /Old build output .*This item is in use/u);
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

// Creating 251,000 files takes minutes on Windows CI runners; the logic is OS-independent and runs on macOS and Linux.
test('set aside measures a quiet cache with more than 250,000 entries at its current size',
  { timeout: 180_000, skip: process.platform === 'win32' && 'too slow to create 251,000 files on a Windows runner' }, async t => {
  const f = await fixture(t);
  const tree = join(f.workspace, '_cacache');
  const content = join(tree, 'content');
  const tmp = join(tree, 'tmp');
  await mkdir(content, { recursive: true });
  await mkdir(tmp);
  const old = await findingFor([tree]);
  for (let group = 0; group < 251; group++) {
    const folder = join(content, String(group));
    await mkdir(folder);
    for (let entry = 0; entry < 1000; entry += 50) {
      await Promise.all(Array.from({ length: 50 }, async (_, i) => {
        const file = join(folder, String(entry + i));
        await writeFile(file, entry + i === 0 ? contents : '');
        await utimes(file, f.old, f.old);
      }));
    }
    await utimes(folder, f.old, f.old);
  }
  for (const path of [content, tmp, tree]) await utimes(path, f.old, f.old);
  const before = await du(tree, { strict: true, maxEntries: 250_000, maxMs: 30_000 });
  assert.equal(before.reason, 'entries');
  const quarantine = f.make({ run: async (_name, _args) => process.platform === 'win32'
    ? { code: 0, stdout: 'clear', stderr: '' } : { code: 1, stdout: '', stderr: '' } });
  const result = await quarantine.put({ finding: old, paths: [tree] });
  assert.ok(result.bytes > old.bytes);
  await absent(tree);
});

test('a bulk job reports a recent scratch write as waiting and retries after a restart', async t => {
  let app;
  t.after(() => app?.close());
  const f = await fixture(t);
  const { tree, file } = await oldTree(f, '_cacache');
  const dataDir = join(f.dir, 'data');
  const options = { dataDir, scanners: [], noSchedule: true, hubConfig: null };
  app = await startApp(options);
  app.setSettings({ roots: [f.workspace] });
  const finding = { ...await findingFor([tree]), scanner: 'garbage', title: 'npm cache', paths: [tree], actions: [{ id: 'quarantine' }] };
  app.store.replace('garbage', [finding]);
  await writeFile(file, 'recent fixture write');
  const finished = new Promise(resolve => app.on('job', job => { if (job.finished) resolve(job); }));
  await callTool(app, { kind: 'owner' }, 'set_aside_many', { ids: [finding.id] });
  const job = await finished;
  assert.equal(job.failed.length, 0);
  assert.equal(job.waiting[0].findingId, finding.id);
  assert.match(job.waiting[0].reason, /npm cache .*Files changed recently/u);
  await access(tree);
  await app.close();

  t.mock.method(Date, 'now', () => job.waiting[0].retryAt + 1);
  app = await startApp(options);
  let timeout;
  try {
    await new Promise((resolve, reject) => {
      timeout = setTimeout(() => reject(new Error('The saved retry did not finish.')), 5000);
      app.on('change', area => { if (area === 'quarantine') resolve(); });
    });
  } finally { clearTimeout(timeout); }
  await absent(tree);
  assert.equal(app.quarantine.summary().count, 1);
});

// Simulated macOS/Linux drives need POSIX permission bits (private set-aside folder), which a Windows host does not have.
for (const os of process.platform === 'win32' ? ['win32'] : ['darwin', 'linux', 'win32']) {
  test(os + ' journals each drive, pauses expiry, and restores after the mount changes', async t => {
    const f = await fixture(t);
    const a = join(f.dir, 'first drive');
    const b = join(f.dir, 'second drive');
    const unmounted = join(f.dir, 'drive disconnected');
    const reconnected = join(f.dir, 'mounted elsewhere');
    const first = await oldTree({ ...f, workspace: a });
    const second = await oldTree({ ...f, workspace: b });
    const catalogued = (mount, key, label) => ({ mount, top: mount, key, label, scan: true, external: true, privateModes: true });
    const aRow = catalogued(a, 'c0123456789a', 'First SSD');
    const bRow = catalogued(b, 'c0123456789b', 'Second SSD');
    const clean = os === 'win32' ? { code: 0, stdout: 'clear', stderr: '' } : { code: 1, stdout: '', stderr: '' };
    let mountRows = [aRow, bRow];
    const catalog = () => ({ mountRows, excluded: [], complete: true });
    let time = Date.now();
    const make = () => f.make({ platform: platformInfo({}, os, join(f.dir, 'home')),
      readDrives: async () => catalog(), now: () => time, days: () => 7,
      run: async (name, args) => {
        // Simulates the Windows steps: an existing folder counts as private (it moves with its drive); creation makes a new one.
        if (name === 'windows_private_drive_root') {
          const present = await access(args[0]).then(() => true, () => false);
          return present ? { code: 0, stdout: 'private' } : { code: 1, stdout: '' };
        }
        if (name === 'windows_make_private_drive_root') {
          await mkdir(args[0], { mode: 0o700 });
          made.add(args[0]);
          return { code: 0, stdout: 'created' };
        }
        return clean;
      } });
    const made = new Set();
    let quarantine = make();
    const paths = [first.tree, second.tree];
    const result = await quarantine.put({ finding: await findingFor(paths), paths });
    assert.equal(result.ids.length, 2);
    assert.equal(quarantine.summary().count, 2);
    assert.equal(quarantine.summary().bytes, result.bytes);
    const [aId, bId] = result.ids;
    if (os === 'win32') assert.deepEqual([...made].sort(), [join(a, '.kempt-quarantine'), join(b, '.kempt-quarantine')].sort());
    const payloadRelative = join('.kempt-quarantine', aId, 'payload', '0', 'nested', 'example.txt');
    assert.equal(await readFile(join(a, payloadRelative), 'utf8'), contents);
    await absent(first.tree);
    await absent(second.tree);

    time += 60_000;
    await quarantine.syncVolumes(catalog(), time);
    await rename(a, unmounted);
    // A different drive mounted at the old location must not receive the restore.
    await mkdir(a);
    mountRows = [catalogued(a, 'c0123456789c', 'Replacement SSD'), bRow];
    time += 60_000;
    await quarantine.syncVolumes(catalog(), time);
    assert.deepEqual(quarantine.list().find(row => row.id === aId).expires, null);
    assert.match(quarantine.list().find(row => row.id === aId).location, /First SSD.*not connected/u);
    await assert.rejects(quarantine.restore(aId), /Connect drive “First SSD”/u);
    await assert.rejects(quarantine.empty(aId), /Connect drive “First SSD”/u);
    await quarantine.restore(bId);
    assert.equal(await readFile(second.file, 'utf8'), contents);

    time += 30 * day;
    await quarantine.expire(time, 7);
    assert.equal(await readFile(join(unmounted, payloadRelative), 'utf8'), contents);
    quarantine = make();
    assert.equal(quarantine.list().find(row => row.id === aId).connected, false);
    await rename(unmounted, reconnected);
    mountRows = [catalogued(a, 'c0123456789c', 'Replacement SSD'), bRow, catalogued(reconnected, aRow.key, aRow.label)];
    await quarantine.syncVolumes(catalog(), time);
    const row = quarantine.list().find(row => row.id === aId);
    assert.equal(row.connected, true);
    assert.equal(row.expires, time + 7 * day - 60_000);
    assert.deepEqual(row.paths, [join(reconnected, 'output')]);
    await quarantine.expire(time, 7);
    assert.equal(quarantine.summary().count, 1);
    assert.deepEqual((await quarantine.restore(aId)).paths, [join(reconnected, 'output')]);
    assert.equal(await readFile(join(reconnected, 'output', 'nested', 'example.txt'), 'utf8'), contents);
    await absent(first.tree);
    assert.equal(quarantine.summary().count, 0);
  });
}

test('quarantine refuses read-only, backup and unverified private drive roots', async t => {
  const f = await fixture(t);
  const mount = join(f.dir, 'Portable');
  const { tree } = await oldTree({ ...f, workspace: mount });
  const paths = [tree];
  const input = { finding: await findingFor(paths), paths };
  const volume = { mount, top: mount, key: '0123456789ab', label: 'Portable', scan: true };
  const make = properties => f.make({
    readDrives: async () => ({ mountRows: [{ ...volume, ...properties }], excluded: [] }),
    run: async name => name === 'windows_private_drive_root' ? { code: 1, stdout: '' } : { code: 1, stdout: '', stderr: '' },
  });
  await assert.rejects(make({ readOnly: true }).put(input), /Drive “Portable” is read-only/u);
  await assert.rejects(make({ backup: true }).put(input), /Drive “Portable” is used for backups/u);
  await assert.rejects(make({ privateModes: false }).put(input), /private set-aside folder on drive “Portable”/u);
  await absent(join(mount, '.kempt-quarantine'));
  await access(tree);
});

test('owner drive choices merge by key and survive restart', async t => {
  const f = await fixture(t);
  const options = { dataDir: join(f.dir, 'settings'), noSchedule: true, scanners: [], hubConfig: null };
  let app = await startApp(options);
  const patch = drives => ({ patch: { drives } });
  const call = (caller, drives) => callTool(app, { kind: caller }, 'settings_set', patch(drives));
  try {
    await assert.rejects(call('agent', { c0123456789a: { scan: true } }), { code: 'forbidden' });
    await assert.rejects(call('owner', { ['/volumes/invalid']: { scan: true } }), { code: 'invalid_argument' });
    await assert.rejects(call('owner', { c0123456789a: { scan: null } }), { code: 'invalid_argument' });
    await call('owner', { c0123456789a: { scan: true } });
    await call('owner', { c0123456789b: { scan: false } });
  } finally { await app.close(); }
  app = await startApp(options);
  try {
    assert.deepEqual(app.settings.drives, { c0123456789a: { scan: true }, c0123456789b: { scan: false } });
  } finally { await app.close(); }
});

test('drive journals recover interrupted moves and expire after enough connected time', async t => {
  const f = await fixture(t);
  const mount = join(f.dir, 'Portable');
  const { tree } = await oldTree({ ...f, workspace: mount });
  const volume = { mount, top: mount, key: '0123456789ab', label: 'Portable', scan: true, external: true };
  const id = randomUUID();
  const folder = join(mount, '.kempt-quarantine', id);
  const payload = join(folder, 'payload');
  const size = await du(tree);
  let time = Date.now();
  await mkdir(payload, { recursive: true, mode: 0o700 });
  await mkdir(dirname(f.quarantineDir), { mode: 0o700 });
  writeJson(join(folder, 'meta.json'), { version: 2, id, volumeKey: volume.key, at: time, title: 'Old build output',
    findingId: 'finding', kind: 'build-output', entries: [{ path: tree, relativePath: 'output', bytes: size.bytes, state: 'pending' }] });
  writeJson(join(dirname(f.quarantineDir), 'quarantine-index.json'), [{ id, at: time, key: volume.key, label: volume.label,
    mount, paths: [tree], bytes: size.bytes, checkedAt: time, activeMs: 0, connected: true, available: true }]);
  await rename(tree, join(payload, '0'));
  const catalog = { mountRows: [volume], excluded: [], complete: true };
  const quarantine = f.make({ readDrives: async () => catalog, now: () => time, run: async name =>
    name === 'windows_private_drive_root' ? { code: 0, stdout: 'private' } :
      process.platform === 'win32' ? { code: 0, stdout: 'clear', stderr: '' } : { code: 1, stdout: '', stderr: '' } });
  assert.equal(quarantine.list()[0].available, false);
  await quarantine.syncVolumes(catalog, time);
  assert.equal(quarantine.list()[0].available, true);
  time += 60_000;
  await quarantine.expire(time, 90_000 / day);
  await access(join(payload, '0'));
  time += 30_000;
  await quarantine.expire(time, 90_000 / day);
  await absent(folder);
  assert.equal(quarantine.summary().count, 0);
});
