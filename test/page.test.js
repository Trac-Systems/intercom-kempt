// Dashboard (page/): formatting, no HTML injection paths, CSP-safe markup, tool names match src/tools.js, served by
// src/server.js with the right types and CSP.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync, mkdtempSync, rmSync, existsSync } from 'node:fs';
import { join, extname } from 'node:path';
import { tmpdir } from 'node:os';
import { EventEmitter } from 'node:events';
import { fileURLToPath } from 'node:url';
import * as fmt from '../page/lib/fmt.js';
import { TOOLS } from '../src/tools.js';
import { serve } from '../src/server.js';

const PAGE = fileURLToPath(new URL('../page/', import.meta.url));
function files(dir = PAGE) {
  return readdirSync(dir).flatMap(n => {
    const p = join(dir, n);
    if (n === 'shots' || n === 'node_modules') return [];
    return statSync(p).isDirectory() ? files(p) : [p];
  });
}
const sources = files().filter(p => ['.js', '.html', '.css'].includes(extname(p)));
const js = sources.filter(p => p.endsWith('.js'));

test('sizes: GB with one decimal, MB below 0.1 GB, TB from 1000 GB', () => {
  assert.equal(fmt.size(38.04e9), '38.0 GB');
  assert.equal(fmt.size(0.8e9), '0.8 GB');
  assert.equal(fmt.size(42e6), '42 MB');
  assert.equal(fmt.size(1.234e12), '1.2 TB');
  assert.equal(fmt.size(2400), '2 KB');
  assert.equal(fmt.size(0), '0 GB');
  assert.equal(fmt.size(undefined), '–');
  assert.equal(fmt.size(NaN), '–');
  assert.deepEqual(fmt.sizeParts(212.4e9), ['212.4', 'GB']);
});

test('times read like people talk', () => {
  const now = 1_800_000_000_000;
  assert.equal(fmt.ago(now - 10_000, now), 'just now');
  assert.equal(fmt.ago(now - 4 * 60_000, now), '4 min ago');
  assert.equal(fmt.ago(now - 3 * 3600_000, now), '3 h ago');
  assert.equal(fmt.ago(now - 26 * 3600_000, now), 'yesterday');
  assert.equal(fmt.ago(now - 9 * 86400_000, now), '9 days ago');
  assert.equal(fmt.ago(null, now), '');
  assert.equal(fmt.until(now + 0.5 * 86400_000, now), 'tomorrow');
  assert.equal(fmt.until(now + 12 * 86400_000, now), 'in 12 days');
  assert.equal(fmt.until(now - 1000, now), 'today');
  assert.equal(fmt.timeToFull(41 * 24), 'full in about 41 days');
  assert.equal(fmt.timeToFull(5), 'full in about 5 hours');
  assert.equal(fmt.timeToFull(null), null);
  assert.equal(fmt.timeToFull(24 * 365 * 5), 'not filling up');
});

test('machine words and paths for every OS', () => {
  assert.equal(fmt.machineNoun('darwin'), 'Mac');
  assert.equal(fmt.machineNoun('win32'), 'PC');
  assert.equal(fmt.machineNoun('linux'), 'computer');
  assert.equal(fmt.tidyPath('/Users/mira/code/x', '/Users/mira'), '~/code/x');
  assert.equal(fmt.tidyPath('/Users/miranda/code', '/Users/mira'), '/Users/miranda/code');
  assert.equal(fmt.tidyPath('C:\\Users\\mira\\code', 'C:\\Users\\mira'), '~\\code');
  assert.equal(fmt.tidyPath('/home/mira/.cache', undefined), '/home/mira/.cache');
  assert.equal(fmt.mainVolume([{ mount: '/Volumes/Big', total: 9e12 }, { mount: '/', total: 1e12 }]).mount, '/');
  assert.equal(fmt.mainVolume([{ mount: 'D:\\', total: 9e12 }, { mount: 'C:\\', total: 1e12 }]).mount, 'C:\\');
  assert.equal(fmt.mainVolume([{ mount: '/mnt/data', total: 9e12 }, { mount: '/boot', total: 1e9 }]).mount, '/mnt/data');
  assert.equal(fmt.mainVolume(undefined), null);
  assert.equal(fmt.mainVolume([null, 'x']), null);
});

test('memory pressure words, defensive about shape', () => {
  assert.deepEqual(fmt.pressure('normal'), ['Relaxed', 0]);
  assert.deepEqual(fmt.pressure('warn'), ['Busy', 1]);
  assert.deepEqual(fmt.pressure('critical'), ['Strained', 2]);
  assert.deepEqual(fmt.pressure(0.9), ['Strained', 2]);
  assert.deepEqual(fmt.pressure(undefined), [null, -1]);
  assert.deepEqual(fmt.pressure({}), [null, -1]);
});

test('no HTML parsing of data anywhere in the page', () => {
  for (const p of js) {
    const src = readFileSync(p, 'utf8');
    for (const bad of ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'new Function']) {
      assert.ok(!src.includes(bad), p + ' uses ' + bad);
    }
  }
});

test('markup is CSP-safe: no inline scripts or handlers, no outside URLs', () => {
  const html = readFileSync(join(PAGE, 'index.html'), 'utf8');
  for (const m of html.matchAll(/<script\b([^>]*)>/g)) assert.match(m[1], /\ssrc="/, 'inline <script> would be blocked by CSP');
  assert.doesNotMatch(html, /\son[a-z]+=/i);
  for (const p of sources) {
    const src = readFileSync(p, 'utf8');
    assert.doesNotMatch(src, /(?:url\(|src=|href=|import\(|from )\s*["']?https?:\/\//, p + ' loads something from outside');
  }
  assert.ok(existsSync(join(PAGE, 'fonts', 'exo.ttf')), 'Exo is served locally');
});

test('every tool the page calls exists in src/tools.js, and the mock knows every tool', () => {
  const names = new Set(TOOLS.map(t => t.name));
  const called = new Set();
  for (const p of js) for (const m of readFileSync(p, 'utf8').matchAll(/\btool\('([a-z_]+)'/g)) called.add(m[1]);
  assert.ok(called.size >= 15, 'found the tool calls');
  for (const n of called) assert.ok(names.has(n), 'page calls unknown tool ' + n);
  const mock = readFileSync(join(PAGE, 'mock.js'), 'utf8');
  const body = mock.slice(mock.indexOf('const TOOLS = {'));
  for (const n of names) assert.match(body, new RegExp('\\n  ' + n + '(?::|,| *\\()'), 'mock is missing tool ' + n);
});

test('src/server.js serves the dashboard with types and the strict CSP', async () => {
  const data = mkdtempSync(join(tmpdir(), 'kempt-page-'));
  const market = Object.assign(new EventEmitter(), { status: () => ({ running: true }), log: () => {} });
  const http = await serve(market, { port: 0, dataDir: data, stop: () => {} });
  try {
    const base = 'http://127.0.0.1:' + http.port;
    const get = path => fetch(base + path, { signal: AbortSignal.timeout(5000) });
    const index = await get('/');
    assert.equal(index.status, 200);
    assert.match(index.headers.get('content-type'), /text\/html/);
    const csp = index.headers.get('content-security-policy');
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /font-src 'self'/);
    assert.match(await index.text(), /<script type="module" src="app.js">/);
    for (const [path, type] of [['/app.js', /javascript/], ['/app.css', /text\/css/], ['/views/home.js', /javascript/], ['/lib/fmt.js', /javascript/], ['/fonts/exo.ttf', /font\/ttf/], ['/logo.svg', /svg/]]) {
      const r = await get(path);
      assert.equal(r.status, 200, path);
      assert.match(r.headers.get('content-type'), type, path);
      await r.arrayBuffer();
    }
    const status = await get('/api/v1/status');
    assert.equal(status.status, 401, 'no session, no data');
    assert.equal((await status.json()).error.code, 'unauthorized');
  } finally {
    await http.close();
    rmSync(data, { recursive: true, force: true });
  }
});
