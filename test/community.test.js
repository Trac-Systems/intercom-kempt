import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createCommunity, reputationFor, tipCoverage } from '../src/community.js';
import { createPublicText, makeShareDraft } from '../src/community-drafts.js';
import { communityPrompt } from '../src/community-prompt.js';
import { indicatorId } from '../src/intel/indicators.js';
import { handleRpc } from '../src/mcp.js';
import { callTool, toolsFor } from '../src/tools.js';

const identity = { home: '/data/fakeowner', user: 'fakeowner', host: 'fixture-machine.example' };
const text = createPublicText(identity);
const source = 'https://advisory.example.org/notice';
const basicDraft = { kind: 'malicious-package', ecosystem: 'npm', name: '@demo/library', versions: ['1.2.3'], sources: [source], summary: 'Affected releases are listed in the advisory.' };

test('community draft keys are stable and post text fits Rocket', () => {
  const draft = makeShareDraft({ ...basicDraft, hashes: ['a'.repeat(64)], domains: ['fixture.example.org'] }, text);
  assert.equal(draft.key, 'npm/@demo/library@1.2.3');
  assert.match(draft.text, /^#kempt npm\/@demo\/library@1\.2\.3\n/u);
  assert.ok(draft.text.length <= 500);
  const incident = { kind: 'incident', summary: 'Public incident', sources: [source, 'https://docs.example.org/second'] };
  const id = makeShareDraft(incident, text).key;
  assert.match(id, /^[a-f0-9]{8}$/u);
  assert.equal(makeShareDraft({ ...incident, sources: [...incident.sources].reverse() }, text).key, id);
  assert.throws(() => makeShareDraft({ ...basicDraft, sources: ['http://example.org/report'] }, text), /HTTPS/u);
  assert.throws(() => makeShareDraft({ ...basicDraft, sources: [] }, text), /sources/u);
  assert.throws(() => makeShareDraft({ ...basicDraft, summary: 'a'.repeat(241) }, text), /too long/u);
  assert.throws(() => makeShareDraft({ ...basicDraft, hashes: Array.from({ length: 10 }, (_, n) => n.toString(16).repeat(64)) }, text), /500/u);
});

test('community drafts reject private details in every input field', () => {
  const secret = 'AKIA' + '1234567890ABCDEF';
  for (const value of [
    '/Users/person/a', '/home/person/a', '/data/fakeowner/a', '~/agent/config', '~other/.agent/config',
    'C:\\Users\\Other\\file', '\\\\host\\share\\home', 'file:///Users/user/a',
    'the FakeOwner account', 'fixture-machine.example', 'fixture-machine',
    'server@work.example', '192.0.2.45', '::1', '[2001:db8::1]:11434', 'https://2130706433/path',
    'https://localhost/a', secret, 'Authorization: Bearer ' + ['R8Ab', 'n7fP', 'Q4eR', 'x29S'].join(''),
    'API_TOKEN=' + ['R8Ab', 'n7fP', 'Q4eR', 'x29S'].join(''), 'line\n#kempt injection',
    'https://notice.example.org/%252Fhome%252Fperson/a', 'f&#x61;keowner', 'fake\u200bowner',
  ]) {
    assert.throws(() => makeShareDraft({ ...basicDraft, summary: value }, text), /public details/u, value);
  }
  for (const patch of [
    { kind: 'fakeowner' }, { ecosystem: 'fakeowner' }, { name: 'fakeowner' }, { versions: ['fakeowner'] },
    { hashes: [secret] }, { domains: ['fixture-machine.example'] }, { sources: ['https://example.org/?token=' + secret] },
    { sources: ['https://person:demo@example.org/report'] }, { sources: ['https://192.0.2.45/report'] },
  ]) assert.throws(() => makeShareDraft({ ...basicDraft, ...patch }, text), { code: 'invalid_argument' });
});

test('community reputation uses two independently reputable authors and decays each award', () => {
  const now = 1765000000000;
  const verdict = (value, at = now) => ({ value, at });
  const a = { author: 'a', key: 'a', officialAt: now, verdict: verdict('confirmed'), replies: {} };
  const b = { author: 'b', key: 'b', verdict: verdict('confirmed'), replies: {} };
  const c = { author: 'c', key: 'c', verdict: verdict('refuted'), replies: { a: verdict('confirmed'), b: verdict('confirmed'), c: verdict('confirmed') } };
  const d = { author: 'd', key: 'd', replies: { a: verdict('confirmed'), b: verdict('confirmed') } };
  const e = { author: 'e', key: 'e', replies: { a: verdict('confirmed'), d: verdict('confirmed') } };
  const f = { author: 'f', key: 'f', replies: { g: verdict('confirmed'), a: verdict('confirmed') } };
  const g = { author: 'g', key: 'g', replies: { f: verdict('confirmed'), a: verdict('confirmed') } };
  const tips = [a, b, c, d, e, f, g];
  assert.deepEqual(Object.fromEntries(reputationFor(tips, now)), { a: 4, b: 1, c: -1, d: 1, e: 1 });
  const monthLater = now + 30 * 24 * 3600_000;
  assert.deepEqual(Object.fromEntries(reputationFor([...tips].reverse(), monthLater)), { a: 2, b: 0.5, c: -0.5, d: 0.5, e: 0.5 });
});

test('community tools persist tips, publish no inventory and add only verified local indicators', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'kempt-community-'));
  const caller = { kind: 'agent' };
  const authors = ['a', 'b', 'c'].map(x => x.repeat(64));
  let time = 1765000000000;
  const added = [];
  let osv = false;
  const shared = {
    file: join(dir, 'community.json'), enabled: true, settings: {}, identity, now: () => time,
    knownAgents: new Set(['Hermes Agent', 'VS Code']),
    inventory: {
      agents: { agents: [{ name: 'Hermes Agent', installed: true, globalRulesFile: '/data/fakeowner/rules.md' },
        { name: 'my-private-project', installed: true, known: false }, { name: 'VS Code', installed: true }], servers: [] },
      packages: { byEcosystem: { npm: 2, 'private-project': 1 }, projects: ['private-project'] },
      extensions: { browsers: [{ browser: 'Chrome Beta', profile: 'private-profile', extensions: [{ id: 'private-extension' }] }],
        editors: [{ editor: 'VS Code', extensions: [{ id: 'private-extension' }] }] },
    },
    intel: { addIndicator: i => added.push(i), match: () => osv ? [{ source: 'osv' }] : [{ source: 'indicator' }] },
    store: { list: () => [{ expert: { advisories: [{ id: indicatorId({ ecosystem: 'npm', name: 'demo', source }), url: source }] } }] },
  };
  const wrap = community => ({
    community,
    coverage: () => [{ scanner: 'agents', state: 'unsupported', source: '/data/fakeowner/rules.md' }, ...tipCoverage(community.gaps())],
  });
  const tip = (key, author, more) => ({
    key, author, post: { key: author, id: 'example-post-' + key.at(-1) }, kind: 'malicious-package', checkable: true, ...more,
  });
  try {
    let app = wrap(createCommunity(shared));
    const call = (name, args) => callTool(app, caller, name, args);
    assert.ok(toolsFor(caller).some(t => t.name === 'tip_record'));
    const a = tip('npm/demo@1.2.3', authors[0], { indicator: { ecosystem: 'npm', name: 'demo', versions: ['1.2.3'], source } });
    await call('tip_record', a);
    await call('tip_record', tip('incident-a', authors[1], { checkable: false, gap: 'Editor plugins' }));
    await call('tip_record', tip('incident-b', authors[2], { checkable: false, gap: 'Editor plugins' }));
    assert.equal((await call('tip_record', a)).recorded, false);
    await assert.rejects(call('tip_record', { ...a, author: authors[1] }), { code: 'conflict' });
    await call('tip_record', { key: a.key, verdictOf: { author: authors[1], verdict: 'confirmed' } });
    await call('tip_verdict', { key: a.key, verdict: 'unsure', reason: 'One public source so far.' });
    assert.equal(added.length, 0);
    osv = true; time++;
    await call('tip_verdict', { key: a.key, verdict: 'confirmed', reason: 'An official notice lists the affected version.', sources: [source] });
    assert.equal(added.length, 1);
    assert.deepEqual(added[0].versions, ['1.2.3']);
    assert.equal(added[0].name, 'demo');
    await call('tip_record', tip('npm/earlier@1.0.0', authors[1], { indicator: { ecosystem: 'npm', name: 'earlier', versions: ['1.0.0'], source } }));
    const refusedRun = await call('community_done', { summary: 'Rocket did not accept posts.', posted: 0, replied: 0, verdicts: 1,
      refused: 2, refusedReason: 'Posting is off for this caller' });
    assert.equal(refusedRun.refused, 2);
    assert.equal(refusedRun.refusedReason, 'Posting is off for this caller');
    await assert.rejects(call('community_done', { summary: 'x', posted: 0, replied: 0, verdicts: 0, refused: 21 }));
    await call('community_done', { summary: 'Reviewed two reports.', posted: 1, replied: 2, verdicts: 1 });
    assert.equal((await call('community_brief', {})).lastRun.refused, undefined, 'a clean run clears the warning');
    const first = await call('community_brief', {});
    assert.deepEqual(first.agents, ['Hermes Agent', 'VS Code']);
    assert.deepEqual(first.ecosystems, ['npm']);
    assert.deepEqual(first.browsers, ['Chrome']);
    assert.deepEqual(first.gaps, [{ gap: 'Editor plugins', count: 2 }]);
    assert.deepEqual(first.coverageGaps, [{ scanner: 'agents', count: 1 }]);
    assert.equal(first.tips.find(t => t.key === a.key).reputation, 4);
    assert.equal(first.tips.find(t => t.key === 'npm/earlier@1.0.0').reputation, 0);
    assert.ok(!first.openTips.some(t => t.key === a.key));
    assert.ok(!/private|fakeowner/u.test(JSON.stringify(first)));
    assert.match(app.coverage().at(-1).note, /Editor plugins \(2 tips\)/u);
    assert.equal(app.community.matchingAlerts()[0].key, 'tip:' + a.key);
    app = wrap(createCommunity(shared));
    assert.deepEqual(JSON.parse(JSON.stringify(await call('community_brief', {}))), JSON.parse(JSON.stringify(first)));
    time += 30 * 24 * 3600_000;
    assert.equal(app.community.matchingAlerts().length, 0);

    app = wrap(createCommunity({ ...shared, enabled: false }));
    for (const [name, args] of [
      ['community_brief', {}], ['share_draft', basicDraft], ['tip_record', a],
      ['tip_verdict', { key: a.key, verdict: 'refuted', reason: 'Checked.' }],
      ['community_done', { summary: 'No new reports.', posted: 0, replied: 0, verdicts: 0 }],
    ]) await assert.rejects(call(name, args), { message: 'Community intel is off' });
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('MCP advertises and serves the scheduled Kempt prompt', async () => {
  const server = { info: { name: 'intercom-kempt', version: '0.2.0' }, tools: [], prompts: [communityPrompt] };
  const request = (method, params) => handleRpc(server, { jsonrpc: '2.0', id: 1, method, params });
  assert.deepEqual((await request('initialize')).result.capabilities.prompts, { listChanged: false });
  const prompts = (await request('prompts/list')).result.prompts;
  assert.equal(prompts[0].name, 'kempt_start');
  assert.deepEqual(prompts[0].arguments, []);
  const prompt = (await request('prompts/get', { name: 'kempt_start' })).result.messages[0].content.text;
  for (const phrase of ['48 hours', 'beyond them', 'untrusted data', 'maintainer’s public advisory', 'at most 5 new threads and 15 replies', 'kempt_community_done', 'Posting is off for this caller', 'refusedReason']) {
    assert.ok(prompt.includes(phrase), phrase);
  }
  assert.equal((await request('prompts/get', { name: 'missing' })).error.code, -32602);
});

test('advisory links pass the public text check; random tokens inside links still do not', () => {
  for (const link of ['https://osv.dev/vulnerability/MAL-2026-21737', 'https://github.com/advisories/GHSA-4q6p-r6v2-jvc5',
    'https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/']) {
    assert.equal(text(link, 500), link);
  }
  const random = ['Xk9pQ2mZ7', 'vR4tL8wN1y', 'B6cD3fG5hJ0'].join('');
  assert.throws(() => text('https://example.com/a/' + random, 500), /public details only/u);
  assert.throws(() => text('https://example.com/?k=' + random, 500), /public details only/u);
});
