import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { crc32, deflateRawSync } from 'node:zlib';
import { compareVersions, packageName } from '../src/intel/versions.js';
import { readZip } from '../src/intel/zip.js';
import { createIntel } from '../src/intel/index.js';
import { compactRecords, matchAdvisory } from '../src/intel/advisories.js';

const ORDER = {
  npm: ['1.0.0-alpha', '1.0.0-alpha.1', '1.0.0-alpha.beta', '1.0.0-beta.2', '1.0.0-beta.11', '1.0.0-rc.1', '1.0.0', '2.0.0'],
  'crates.io': ['0.1.0-a.2', '0.1.0-a.10', '0.1.0', '0.1.1'],
  Go: ['v0.0.0-20240101010101-aabbcc0', 'v0.0.0-20240202020202-aabbcc1', 'v1.2.3', 'v1.2.4-0.20240202020202-aabbcc2', 'v1.2.4'],
  NuGet: ['1.0-BETA.2', '1.0-beta.12', '1.0', '1.0.0.2', '2.0'],
  PyPI: ['1.0.dev1', '1.0a1.dev1', '1a1', '1.0b1', '1.0rc1', '1.0', '1.0+aaa', '1.0+aaa.2', '1.0+1', '1.0.post1.dev2', '1.0.post1', '1!0.1'],
  Maven: ['1.0-alpha1', '1.0-beta1', '1.0-m1', '1.0-rc1', '1.0-SNAPSHOT', '1.0', '1.0-sp', '1.0-zeta', '1.0-1', '1.0.1'],
  RubyGems: ['1.0.0.a2', '1.0.0.a10', '1.0.0.b', '1.0.0-a', '1.0.0', '1.1.0'],
  Packagist: ['1.0-dev', '1.0-alpha1', '1.0-beta', '1.0-RC1', '1.0', '1.0-p1', '1.0.1'],
};

for (const [ecosystem, versions] of Object.entries(ORDER)) {
  test(ecosystem + ' versions sort in registry order', () => {
    for (const [i, a] of versions.entries()) {
      for (const [j, b] of versions.entries()) assert.equal(compareVersions(ecosystem, a, b), Math.sign(i - j), a + ' vs ' + b);
    }
  });
}

test('version equivalence, invalid inputs, and registry names', () => {
  for (const [ecosystem, a, b] of [
    ['PyPI', 'v1.0-01', '1.post1'], ['PyPI', '1+a-01', '1.0+A.1'],
    ['Maven', '1.0.0.Final', '1'], ['Maven', '1.0m1', '1.0-milestone-1'],
    ['RubyGems', '1.0.a.0', '1.a'], ['Packagist', 'v1.0', '1.0.0.0'],
    ['Go', '1.2.3', 'v1.2.3+incompatible'], ['NuGet', '1.0', '01.0.0.0'],
  ]) assert.equal(compareVersions(ecosystem, a, b), 0, ecosystem + ' ' + a + ' vs ' + b);
  assert.equal(compareVersions('npm', '1.0.0-alpha.01', '1.0.0'), null);
  assert.equal(compareVersions('Packagist', 'dev-main', '1.0.0'), null);
  assert.equal(packageName('PyPI', 'Some._Name'), 'some-name');
  assert.equal(packageName('npm', '@Scope/Name'), '@scope/name');
  assert.equal(packageName('Go', 'example.com/Module'), 'example.com/Module');
  assert.equal(packageName('Maven', 'group:Artifact'), 'group:Artifact');
});

const vulnerable = (id, version = '1.0.0', extras = {}) => ({
  id,
  aliases: ['TEST-ALIAS'],
  summary: 'Example advisory',
  affected: [{ package: { ecosystem: 'npm', name: '@Sample/Widget' }, versions: [version] }],
  ...extras,
});

test('explicit versions, range bounds, fixes, withdrawals and malicious records', () => {
  const advisory = vulnerable('MAL-example', '8.0.0');
  advisory.severity = [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }];
  advisory.affected[0].ranges = [
    { type: 'GIT', events: [{ introduced: '0' }] },
    { type: 'SEMVER', events: [
      { introduced: '0' }, { fixed: '1.1.0' },
      { introduced: '2.0.0' }, { last_affected: '2.1.0' },
      { introduced: '3.0.0' }, { limit: '3.1.0' },
      { introduced: '4.0.0' }, { fixed: '4.5.0' },
    ] },
  ];
  const record = compactRecords('npm', advisory).get('@sample/widget');
  const match = version => matchAdvisory('npm', version, record);
  assert.deepEqual(match('1.0.0').fixed, ['1.1.0']);
  assert.equal(match('1.1.0'), null);
  assert.ok(match('2.1.0'));
  assert.equal(match('2.1.1'), null);
  assert.ok(match('3.0.5'));
  assert.equal(match('3.1.0'), null);
  assert.deepEqual(match('4.0.1').fixed, ['4.5.0']);
  assert.ok(match('8.0.0'));
  assert.equal(match('9.0.0'), null);
  assert.equal(match(null).malicious, true);
  assert.equal(match(null).severity, 'critical');
  assert.equal(matchAdvisory('npm', null, { ...record, withdrawn: true }), null);

  const other = vulnerable('OSV-example', '1.0.0', { database_specific: { severity: 'MODERATE', malicious: true } });
  assert.equal(compactRecords('npm', other).get('@sample/widget').severity, 'medium');
  assert.equal(compactRecords('npm', other).get('@sample/widget').malicious, true);
});

function archive(entries, zip64 = false) {
  const files = [], listing = [];
  let offset = 0;
  for (const { name, contents, method = 0 } of entries) {
    const label = Buffer.from(name), raw = Buffer.from(contents);
    const payload = method === 8 ? deflateRawSync(raw) : raw;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crc32(raw), 14);
    local.writeUInt32LE(payload.length, 18);
    local.writeUInt32LE(raw.length, 22);
    local.writeUInt16LE(label.length, 26);
    files.push(local, label, payload);

    const full = Buffer.alloc(46), extra = Buffer.alloc(zip64 ? 28 : 0);
    full.writeUInt32LE(0x02014b50);
    full.writeUInt16LE(method, 10);
    full.writeUInt32LE(crc32(raw), 16);
    full.writeUInt32LE(zip64 ? 0xffffffff : payload.length, 20);
    full.writeUInt32LE(zip64 ? 0xffffffff : raw.length, 24);
    full.writeUInt16LE(label.length, 28);
    full.writeUInt16LE(extra.length, 30);
    full.writeUInt32LE(zip64 ? 0xffffffff : offset, 42);
    if (zip64) {
      extra.writeUInt16LE(1);
      extra.writeUInt16LE(24, 2);
      extra.writeBigUInt64LE(BigInt(raw.length), 4);
      extra.writeBigUInt64LE(BigInt(payload.length), 12);
      extra.writeBigUInt64LE(BigInt(offset), 20);
    }
    listing.push(full, label, extra);
    offset += local.length + label.length + payload.length;
  }

  const directory = Buffer.concat(listing);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50);
  end.writeUInt16LE(zip64 ? 0xffff : entries.length, 8);
  end.writeUInt16LE(zip64 ? 0xffff : entries.length, 10);
  end.writeUInt32LE(zip64 ? 0xffffffff : directory.length, 12);
  end.writeUInt32LE(zip64 ? 0xffffffff : offset, 16);
  if (!zip64) return Buffer.concat([...files, directory, end]);

  const largeEnd = Buffer.alloc(56), locator = Buffer.alloc(20);
  largeEnd.writeUInt32LE(0x06064b50);
  largeEnd.writeBigUInt64LE(44n, 4);
  largeEnd.writeBigUInt64LE(BigInt(entries.length), 24);
  largeEnd.writeBigUInt64LE(BigInt(entries.length), 32);
  largeEnd.writeBigUInt64LE(BigInt(directory.length), 40);
  largeEnd.writeBigUInt64LE(BigInt(offset), 48);
  locator.writeUInt32LE(0x07064b50);
  locator.writeBigUInt64LE(BigInt(offset + directory.length), 8);
  locator.writeUInt32LE(1, 16);
  return Buffer.concat([...files, directory, largeEnd, locator, end]);
}

async function fixture(t) {
  const dir = await mkdtemp(join(tmpdir(), 'kempt-intel-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

test('reads stored and deflated members, checks integrity, and handles ZIP64', async t => {
  const dir = await fixture(t);
  const path = join(dir, 'fixture.zip');
  const entries = [{ name: '../one.json', contents: 'first' }, { name: 'two.json', contents: 'second', method: 8 }];
  async function unpack() {
    const output = [];
    for await (const { name, bytes } of readZip(path)) output.push([name, bytes.toString()]);
    return output;
  }
  for (const zip64 of [false, true]) {
    const zip = archive(entries, zip64);
    await writeFile(path, zip);
    assert.deepEqual(await unpack(), [['../one.json', 'first'], ['two.json', 'second']]);
    zip[30 + entries[0].name.length] ^= 0xff;
    await writeFile(path, zip);
    await assert.rejects(unpack(), /damaged/u);
  }
  const tooBig = archive([{ name: 'bomb.json', contents: Buffer.alloc(8 * 1024 * 1024 + 1), method: 8 }]);
  await writeFile(path, tooBig);
  await assert.rejects(unpack(), /damaged/u);
});

test('streamed updates switch atomically, keep the previous list and survive a corrupt refresh', async t => {
  const dir = await fixture(t);
  const bodyFor = version => archive([
    { name: 'item.json', contents: JSON.stringify(vulnerable('OSV-fixture', version)), method: 8 },
    { name: 'withdrawn.json', contents: JSON.stringify(vulnerable('MAL-withdrawn', version, { withdrawn: '2024-01-01' })) },
  ]);
  let body = bodyFor('1.0.0');
  let headers = {};
  const server = createServer((_req, response) => {
    response.writeHead(200, headers);
    response.write(body.subarray(0, 29));
    setImmediate(() => response.end(body.subarray(29)));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => { server.closeAllConnections(); return new Promise(resolve => server.close(resolve)); });
  const url = 'http://127.0.0.1:' + server.address().port;
  const options = {
    dir, feeds: () => ['npm'],
    fetch: (address, init) => {
      assert.equal(address, 'https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip');
      assert.equal(init.redirect, 'error');
      assert.ok(init.signal instanceof AbortSignal);
      return fetch(url, init);
    },
  };
  const intel = createIntel(options);
  const match = version => intel.match('npm', '@sample/widget', version).map(a => a.id);
  const pointer = () => readFile(join(dir, 'npm', 'current.json'), 'utf8');
  assert.equal(intel.status().feeds[0].at, null);

  const first = intel.update();
  assert.equal(first, intel.update());
  assert.deepEqual(await first, { updated: ['npm'], failed: [] });
  assert.deepEqual(match('1.0.0'), ['OSV-fixture']);
  assert.deepEqual(match(null), ['OSV-fixture']);
  const old = await pointer();

  body = bodyFor('2.0.0').subarray(0, 100);
  assert.deepEqual(await intel.update(), { updated: [], failed: ['npm'] });
  assert.equal(await pointer(), old);
  assert.equal(intel.status().feeds[0].ok, false);
  assert.deepEqual(match('1.0.0'), ['OSV-fixture']);

  headers = { 'content-length': String(401 * 1024 * 1024) };
  assert.deepEqual(await intel.update(), { updated: [], failed: ['npm'] });
  assert.equal(await pointer(), old);
  headers = {};
  for (const version of ['2.0.0', '3.0.0']) {
    body = bodyFor(version);
    assert.deepEqual(await intel.update(), { updated: ['npm'], failed: [] });
    assert.deepEqual(match(version), ['OSV-fixture']);
  }
  const saved = JSON.parse(await pointer());
  assert.equal((await readdir(join(dir, 'npm'))).length, 3);
  assert.notEqual(saved.previous.id, JSON.parse(old).current.id);
  assert.equal(intel.status().feeds[0].records, 2);
  assert.deepEqual(createIntel(options).match('npm', '@sample/widget', '3.0.0').map(a => a.id), ['OSV-fixture']);

  await writeFile(join(dir, 'npm', saved.current.id, 'index.ndjson.gz'), 'invalid archive');
  const recovered = createIntel(options);
  assert.deepEqual(recovered.match('npm', '@sample/widget', '2.0.0').map(a => a.id), ['OSV-fixture']);
  assert.equal(recovered.status().feeds[0].ok, false);
  assert.deepEqual(await readdir(join(dir, 'tmp')), []);
});

test('local indicators are exact, additive, deduplicated and persist', async t => {
  const dir = await fixture(t);
  const intel = createIntel({ dir });
  const input = {
    ecosystem: 'PyPI', name: 'Sample_Package', versions: ['2.0', '1.0', '1.0'],
    source: 'https://example.test/public-report', note: 'Example public report', by: 'test',
  };
  const first = intel.addIndicator(input);
  assert.deepEqual(first, intel.addIndicator({ ...input, versions: ['1.0', '2.0'] }));
  assert.deepEqual(first.versions, ['1.0', '2.0']);
  assert.equal(intel.status().indicators, 1);
  assert.equal(intel.match('PyPI', 'sample-package', '1.0.0').length, 0);
  assert.equal(intel.match('PyPI', 'sample_package', '1.0')[0].source, 'indicator');
  assert.equal(intel.match('PyPI', 'sample_package', null)[0].malicious, false);
  assert.deepEqual(createIntel({ dir }).indicators(), [first]);
  const extended = intel.addIndicator({ ...input, versions: ['2.0', '3.0'] });
  assert.deepEqual(extended.versions, ['1.0', '2.0', '3.0']);
  assert.equal(intel.match('PyPI', 'sample_package', '2.0').length, 1);
  assert.deepEqual(createIntel({ dir }).indicators(), [extended]);
  assert.throws(() => intel.addIndicator({ ...input, versions: [] }), { code: 'invalid_argument' });
  assert.throws(() => intel.addIndicator({ ...input, source: 'http://example.test/public-report' }), { code: 'invalid_argument' });
});
