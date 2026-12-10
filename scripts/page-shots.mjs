#!/usr/bin/env node
// Screenshots of the dashboard in mock mode with Playwright's chrome-headless-shell (never the person's Chrome).
// Serves page/ with the same CSP as src/server.js, so a CSP violation shows up as a console error here.
// Usage: node scripts/page-shots.mjs [only-substring] [--live URL]
//   PLAYWRIGHT_CORE  path to a playwright-core install (none is added to this repo)
//   KEMPT_SHELL      path to chrome-headless-shell
// Writes page/shots/*.png (gitignored) and copies them to ~/Downloads/kempt-build-shots/.
import { createServer } from 'node:http';
import { readFile, mkdir, copyFile, readdir, rm } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, extname, join, normalize, sep } from 'node:path';
import { homedir } from 'node:os';
import { fileURLToPath } from 'node:url';

const HARD = setTimeout(() => { console.error('page-shots: hard timeout'); process.exit(2); }, 300_000);
const here = dirname(fileURLToPath(import.meta.url));
const pageDir = join(here, '..', 'page');
const out = join(pageDir, 'shots');
const copyTo = join(homedir(), 'Downloads', 'kempt-build-shots');
const args = process.argv.slice(2);
const liveAt = args.indexOf('--live');
const live = liveAt >= 0 ? args.splice(liveAt, 2)[1] : null;
const only = args[0] || '';

const require = createRequire(import.meta.url);
const pwCore = process.env.PLAYWRIGHT_CORE;
if (!pwCore) { console.error('Set PLAYWRIGHT_CORE to a playwright-core folder (and PW_CHROME to a headless shell if needed).'); process.exit(2); }
const { chromium } = require(pwCore);
const shellCandidates = [process.env.KEMPT_SHELL,
  ...['1254', '1243', '1228'].map(r => join(homedir(), 'Library/Caches/ms-playwright/chromium_headless_shell-' + r + '/chrome-headless-shell-mac-arm64/chrome-headless-shell'))].filter(Boolean);
const SHELL = shellCandidates.find(p => existsSync(p));
if (!SHELL) { console.error('page-shots: no chrome-headless-shell found'); process.exit(1); }

const CSP = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.ttf': 'font/ttf', '.png': 'image/png' };
const server = createServer(async (req, res) => {
  const path = new URL(req.url, 'http://x').pathname;
  res.setHeader('content-security-policy', CSP);
  res.setHeader('cache-control', 'no-store');
  if (path.startsWith('/api/')) {
    // No app behind this server: every API call is "not signed in" (shows the reopen screen outside mock mode).
    res.writeHead(401, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ ok: false, error: { code: 'unauthorized', message: 'Local authorization required' } }));
  }
  const file = normalize(join(pageDir, path === '/' ? 'index.html' : path));
  if (!file.startsWith(pageDir + sep) || !TYPES[extname(file)]) { res.writeHead(404); return res.end(); }
  try { const data = await readFile(file); res.writeHead(200, { 'content-type': TYPES[extname(file)] }); res.end(data); }
  catch { res.writeHead(404); res.end(); }
});
await new Promise(r => server.listen(0, '127.0.0.1', r));
const base = 'http://127.0.0.1:' + server.address().port + '/';

const wait = ms => new Promise(r => setTimeout(r, ms));
const DESK = { width: 1280, height: 800 }, PHONE = { width: 390, height: 844 }, FRAME = { width: 960, height: 720 };
const full = true;
const scenarios = [
  ['01-home', DESK, '?mock=1#/home'],
  ['02-home-alarm', DESK, '?mock=alarm#/home'],
  ['03-safety-alarm', DESK, '?mock=alarm#/safety', async p => { await p.click('.k-fcard .k-exp summary'); await wait(150); }],
  ['04-space', DESK, '?mock=1#/space', async p => { await p.click('.k-ghead'); await wait(150); }],
  ['05-agents', DESK, '?mock=1#/agents'],
  ['06-settings', DESK, '?mock=1#/agents', async p => { await p.click('.k-pagehead .k-btn'); await p.waitForSelector('.k-drawer .k-set'); await wait(250); }],
  ['07-stats', DESK, '?mock=1#/stats', async p => { await p.hover('.k-col:nth-child(9)'); await wait(150); }],
  ['08-coverage', DESK, '?mock=1#/coverage'],
  ['09-first-run', DESK, '?mock=first#/home'],
  ['10-home-light', DESK, '?mock=1#/home', null],
  ['11-safety-light', DESK, '?mock=alarm#/safety', null],
  ['12-reopen', DESK, '#ticket=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'],
  ['13-iframe-home', FRAME, '?mock=alarm#/home'],
  ['14-iframe-space', FRAME, '?mock=1#/space'],
  ['20-phone-home', PHONE, '?mock=1#/home', null, full],
  ['21-phone-home-alarm', PHONE, '?mock=alarm#/home', null, full],
  ['22-phone-safety', PHONE, '?mock=alarm#/safety', null, full],
  ['23-phone-space', PHONE, '?mock=1#/space', async p => { await p.click('.k-ghead'); await wait(150); }, full],
  ['24-phone-agents', PHONE, '?mock=1#/agents', null, full],
  ['25-phone-stats', PHONE, '?mock=1#/stats', null, full],
  ['26-phone-settings', PHONE, '?mock=1#/home?settings=1', async p => { await p.waitForSelector('.k-drawer .k-set'); await wait(250); }],
];

if (!live) await rm(out, { recursive: true, force: true });
await mkdir(out, { recursive: true });
const browser = await chromium.launch({ executablePath: SHELL, headless: true, args: ['--mute-audio'] });
let problems = 0;
try {
  if (live) {
    // The ticket works once: one page, then move between screens by hash.
    const ctx = await browser.newContext({ viewport: DESK, deviceScaleFactor: 2, reducedMotion: 'reduce', colorScheme: 'dark' });
    const p = await ctx.newPage();
    const errs = [];
    p.on('console', m => { if (m.type() === 'error' || m.type() === 'warning') errs.push(m.text()); });
    p.on('pageerror', e => errs.push(String(e)));
    await p.goto(live, { waitUntil: 'load' });
    await wait(2500);
    const hashOk = await p.evaluate(() => !/ticket=/.test(location.hash));
    for (const view of ['home', 'space', 'safety', 'agents', 'stats', 'coverage']) {
      await p.evaluate(v => { location.hash = '#/' + v; }, view);
      await wait(900);
      await p.screenshot({ path: join(out, '30-live-' + view + '.png') });
    }
    await p.evaluate(() => { location.hash = '#/home?settings=1'; });
    await wait(900);
    await p.screenshot({ path: join(out, '30-live-settings.png') });
    console.log((errs.length || !hashOk ? '! ' : '✓ ') + 'live' + (hashOk ? '' : '  ticket still in the URL') + (errs.length ? '  errors: ' + errs.join(' | ') : ''));
    if (errs.length || !hashOk) problems++;
    await ctx.close();
  }
  const list = live ? [] : scenarios.filter(s => s[0].includes(only));
  for (const [name, vp, path, act, tall] of list) {
    const ctx = await browser.newContext({ viewport: vp, deviceScaleFactor: 2, reducedMotion: 'reduce', colorScheme: /light/.test(name) ? 'light' : 'dark' });
    const p = await ctx.newPage();
    const errs = [];
    p.on('console', m => { if (m.type() === 'error' || m.type() === 'warning') errs.push(m.text()); });
    p.on('pageerror', e => errs.push(String(e)));
    await p.goto(base + path, { waitUntil: 'networkidle' });
    await p.evaluate(() => document.fonts.ready);
    await wait(400);
    if (act) await act(p);
    await wait(200);
    const spills = await p.evaluate(() => {
      const outl = [];
      const vw = document.documentElement.clientWidth;
      for (const el of document.querySelectorAll('body *')) {
        const r = el.getBoundingClientRect();
        if (r.width && r.right > vw + 1 && getComputedStyle(el).position !== 'fixed' && !el.closest('.k-scrim, .k-bubble, .k-toasts')) outl.push(el.tagName.toLowerCase() + '.' + [...el.classList].join('.') + ' right=' + Math.round(r.right));
      }
      return outl.slice(0, 6);
    });
    if (tall) {
      // phone: capture the whole scroll area by growing the viewport to the content height
      const hgt = await p.evaluate(() => { const s = document.querySelector('.k-scroll'); return s ? s.scrollHeight + (window.innerHeight - s.clientHeight) : document.body.scrollHeight; });
      await p.setViewportSize({ width: vp.width, height: Math.min(4000, Math.max(vp.height, hgt)) });
      await wait(150);
    }
    await p.screenshot({ path: join(out, name + '.png') });
    const bad = errs.filter(e => !/Failed to load resource.*401/.test(e));
    if (bad.length || spills.length) problems++;
    console.log((bad.length || spills.length ? '! ' : '✓ ') + name + (bad.length ? '  errors: ' + bad.join(' | ') : '') + (spills.length ? '  spills: ' + spills.join(' | ') : ''));
    await ctx.close();
  }
} finally {
  await browser.close();
  server.close();
}
await mkdir(copyTo, { recursive: true });
for (const f of await readdir(out)) if (f.endsWith('.png')) await copyFile(join(out, f), join(copyTo, f));
console.log('shots: ' + out + ' (copied to ' + copyTo + ')' + (problems ? ' · ' + problems + ' with problems' : ''));
clearTimeout(HARD);
