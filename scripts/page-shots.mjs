#!/usr/bin/env node
// Screenshots of the dashboard in mock mode with Playwright's chrome-headless-shell (never the person's Chrome).
// Serves page/ with the same CSP as src/server.js, so a CSP violation shows up as a console error here.
// Usage: node scripts/page-shots.mjs [only-substring] [--live URL] [--out DIR]
//   --out DIR       write the shots to DIR instead of page/shots (and do not copy them to Downloads)
//   PLAYWRIGHT_CORE  path to a playwright-core install (none is added to this repo)
//   KEMPT_SHELL      path to chrome-headless-shell
// Writes page/shots/*.png (gitignored), copies them to ~/Downloads/kempt-0.2-shots/ and adds a contact sheet there.
// Every screen is shot on desktop and phone, dark and light (name, name-light, name-phone, name-phone-light).
import { createServer } from 'node:http';
import { readFile, mkdir, copyFile, readdir, rm } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, extname, join, normalize, sep } from 'node:path';
import { homedir } from 'node:os';
import { fileURLToPath } from 'node:url';

const HARD = setTimeout(() => { console.error('page-shots: hard timeout'); process.exit(2); }, 600_000);
const here = dirname(fileURLToPath(import.meta.url));
const pageDir = join(here, '..', 'page');
const args = process.argv.slice(2);
const outAt = args.indexOf('--out');
const outArg = outAt >= 0 ? args.splice(outAt, 2)[1] : null;
const out = outArg ?? join(pageDir, 'shots');
const copyTo = outArg ?? join(homedir(), 'Downloads', 'kempt-0.2-shots');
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
const click = sel => async p => { await p.click(sel); await wait(250); };
const clickText = (text, sel = 'button') => async p => { await p.locator(sel, { hasText: text }).first().click(); await wait(300); };
// Desktop shots show the viewport: bring a part of a long screen into view first.
const scrollTo = sel => async p => { await p.locator(sel).first().evaluate(el => el.scrollIntoView({ block: 'start' })); await wait(250); };
// [name, path, action, variants]  variants: 'all' = desktop+phone x dark+light, 'desk' = desktop dark+light only
const screens = [
  ['01-home', '?mock=1#/home'],
  ['02-home-alarm', '?mock=alarm#/home'],
  ['03-home-job-running', '?mock=1&step=900#/home', async p => { await clickText('safely')(p); await wait(1500); }],
  ['04-home-job-result', '?mock=1&step=60#/home', async p => { await clickText('safely')(p); await p.waitForSelector('.k-job.k-done', { timeout: 15000 }); await wait(300); }],
  ['05-safety', '?mock=alarm#/safety', async p => { await p.click('.k-pickall .k-check'); await wait(200); }],
  ['06-space', '?mock=1#/space', async p => { await p.locator('.k-ghead', { hasText: 'Leftover programs' }).click(); await wait(200); }],
  ['07-space-job-running', '?mock=1&step=900#/space', async p => { await clickText('safely')(p); await wait(1500); }],
  ['08-stop-confirm', '?mock=1#/space', async p => { await p.locator('.k-ghead', { hasText: 'Leftover programs' }).click(); await wait(150); await clickText('Stop Watchman')(p); }],
  ['09-agents', '?mock=1#/agents'],
  ['10-agents-rule-preview', '?mock=1#/agents', clickText('Add Kempt rule')],
  ['11-tasks', '?mock=1#/tasks'],
  ['12-tasks-copy', '?mock=standalone#/safety', async p => { await clickText('Let my agent fix this')(p); await p.waitForSelector('.k-drawer .k-copybox'); await wait(250); }],
  ['13-computers', '?mock=1#/computers'],
  ['14-computers-standalone', '?mock=standalone#/computers'],
  ['15-community', '?mock=1#/community'],
  ['15b-community-agent-off', '?mock=agentoff#/community'],
  ['15c-community-refused', '?mock=1&refused=1#/community', null, 'desk'],
  ['16-community-off', '?mock=standalone#/community'],
  ['17-coverage', '?mock=1#/coverage'],
  ['18-settings', '?mock=1#/home?settings=1', async p => { await p.waitForSelector('.k-drawer .k-set'); await wait(250); }],
  ['19-stats', '?mock=1#/stats', null, 'desk'],
  ['20-first-run', '?mock=first#/home', null, 'desk'],
  ['21-phone-more', '?mock=1#/home', async p => { await p.click('.k-more-tab'); await p.waitForSelector('.k-drawer .k-morelist'); await wait(250); }, 'phone'],
  ['22-reopen', '#ticket=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', null, 'one'],
  ['23-iframe-home', '?mock=alarm#/home', null, 'frame'],
  ['24-iframe-space', '?mock=1#/space', null, 'frame'],
  ['25-resources-memory', '?mock=1#/resources'],
  ['26-resources-disk', '?mock=1#/resources?tab=disk'],
  ['27-program-chrome', '?mock=1#/resources/bundle%3Ademo-chrome?tab=memory'],
  ['28-program-firefox', '?mock=1#/resources/bundle%3Ademo-firefox?tab=memory'],
  ['29-program-xcode-disk', '?mock=1#/resources/bundle%3Ademo-xcode?tab=disk'],
  ['30-home-drives-biggest', '?mock=1#/home', scrollTo('.k-grid3'), 'desk'],
  ['31-settings-drives', '?mock=1#/home?settings=1', async p => { await p.waitForSelector('.k-drawer .k-dsets'); await scrollTo('.k-dsets')(p); }],
  ['32-agents-made-prompts', '?mock=1#/agents', scrollTo('.k-made'), 'desk'],
  ['33-space-unplugged', '?mock=1#/space', scrollTo('.k-qitem.k-away'), 'desk'],
  ['34-iframe-resources', '?mock=1#/resources', null, 'frame'],
  ['35-space-drives', '?mock=1#/space'],
  // Long lists (?mock=many): every screen shows a window with its total and previous/next, never every row.
  ['m01-home', '?mock=many#/home', null, 'dp'],
  ['m02-safety', '?mock=many#/safety', null, 'dp'],
  ['m03-safety-next-page', '?mock=many#/safety', async p => { await p.locator('[aria-label="Next findings"]').first().click(); await wait(400); }, 'dp'],
  ['m04-safety-pick-all-cap', '?mock=many#/safety', async p => {
    for (let i = 0; i < 8; i++) { await p.click('.k-pickall .k-check'); await wait(150); await p.locator('[aria-label="Next findings"]').nth(1).click(); await wait(350); }
    await scrollTo('.k-bulk')(p); }, 'dp'],
  ['m05-safety-hidden-open', '?mock=many#/safety', async p => { await clickText('Hidden by you')(p); await wait(300); await scrollTo('.k-fold >> nth=1')(p); }, 'dp'],
  ['m06-space', '?mock=many#/space', async p => { await p.locator('.k-ghead').first().click(); await wait(250); }, 'dp'],
  ['m07-space-group-page2', '?mock=many#/space', async p => { await p.locator('.k-ghead').first().click(); await wait(200); await p.locator('.k-gitems [aria-label="Next items"]').first().click(); await wait(250); await scrollTo('.k-gitems .k-pager')(p); }, 'dp'],
  ['m08-space-quarantine', '?mock=many#/space', scrollTo('.k-quar'), 'dp'],
  ['m09-space-drives-page2', '?mock=many#/space', async p => { await p.locator('[aria-label="Next drives"]').first().click(); await wait(250); }, 'dp'],
  ['m10-agents', '?mock=many#/agents', null, 'dp'],
  ['m11-agents-search', '?mock=many#/agents', async p => { await p.fill('.k-agentlist .k-search', 'Agent 12'); await wait(900); }, 'dp'],
  ['m12-agents-made', '?mock=many#/agents', scrollTo('.k-made'), 'dp'],
  ['m13-tasks', '?mock=many#/tasks', null, 'dp'],
  ['m14-tasks-failed', '?mock=many#/tasks', async p => { await p.locator('.k-seg button', { hasText: 'Failed' }).click(); await wait(400); await scrollTo('.k-seg')(p); }, 'dp'],
  ['m15-computers', '?mock=many#/computers', null, 'dp'],
  ['m16-computer-alerts', '?mock=many#/computers', async p => { await p.locator('.k-pc-alerts .k-more').first().click(); await p.waitForSelector('.k-drawer .k-row'); await wait(250); }, 'dp'],
  ['m17-community', '?mock=many#/community', null, 'dp'],
  ['m18-coverage', '?mock=many#/coverage', null, 'dp'],
  ['m19-coverage-evidence', '?mock=many#/coverage', async p => { await p.locator('.k-cov .k-more').first().click(); await p.waitForSelector('.k-drawer .k-covrow'); await wait(250); }, 'dp'],
  ['m20-settings', '?mock=many#/home?settings=1', async p => { await p.waitForSelector('.k-drawer .k-set'); await wait(250); }, 'dp'],
  ['m21-settings-drives', '?mock=many#/home?settings=1', async p => { await p.waitForSelector('.k-drawer .k-dsets'); await scrollTo('.k-dsets')(p); }, 'dp'],
  ['m22-resources', '?mock=many#/resources', null, 'dp'],
  ['m23-space-job-result', '?mock=many&step=5#/space', async p => { await clickText('safely')(p); await p.waitForSelector('.k-job.k-done', { timeout: 60000 }); await wait(300); }, 'dp'],
];
const scenarios = [];
for (const [name, path, act, v = 'all'] of screens) {
  // dialogs and drawers are fixed overlays: shoot the viewport, not the whole scroll area
  const overlay = /confirm|preview|copy|settings|more|alerts|evidence/.test(name);
  if (v === 'frame') { scenarios.push([name, FRAME, path, act, false, 'dark']); continue; }
  if (v === 'one') { scenarios.push([name, DESK, path, act, false, 'dark']); continue; }
  if (v === 'dp') { scenarios.push([name, DESK, path, act, false, 'dark'], [name + '-phone', PHONE, path, act, !overlay, 'dark']); continue; }
  if (v !== 'phone') { scenarios.push([name, DESK, path, act, false, 'dark'], [name + '-light', DESK, path, act, false, 'light']); }
  if (v === 'all' || v === 'phone') { scenarios.push([name + '-phone', PHONE, path, act, !overlay, 'dark'], [name + '-phone-light', PHONE, path, act, !overlay, 'light']); }
}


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
    for (const view of ['home', 'space', 'safety', 'resources', 'resources?tab=disk', 'tasks', 'agents', 'community', 'computers', 'stats', 'coverage']) {
      await p.evaluate(v => { location.hash = '#/' + v; }, view);
      await wait(900);
      await p.screenshot({ path: join(out, '30-live-' + view.replace(/[?=]/g, '-') + '.png'), fullPage: true });
    }
    await p.evaluate(() => { location.hash = '#/home?settings=1'; });
    await wait(900);
    await p.screenshot({ path: join(out, '30-live-settings.png') });
    console.log((errs.length || !hashOk ? '! ' : '✓ ') + 'live' + (hashOk ? '' : '  ticket still in the URL') + (errs.length ? '  errors: ' + errs.join(' | ') : ''));
    if (errs.length || !hashOk) problems++;
    await ctx.close();
  }
  const list = live ? [] : scenarios.filter(s => s[0].includes(only));
  for (const [name, vp, path, act, tall, scheme] of list) {
    const ctx = await browser.newContext({ viewport: vp, deviceScaleFactor: 2, reducedMotion: 'reduce', colorScheme: scheme });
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
if (copyTo !== out) for (const f of await readdir(out)) if (f.endsWith('.png')) await copyFile(join(out, f), join(copyTo, f));
if (!live && !only) {
  // Contact sheet: every shot as a labelled thumbnail on one page.
  const names = (await readdir(out)).filter(f => f.endsWith('.png') && f !== 'contact-sheet.png').sort();
  const srv = createServer(async (req, res) => {
    const path = decodeURIComponent(new URL(req.url, 'http://x').pathname);
    if (path === '/') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      return res.end('<!doctype html><meta charset="utf-8"><style>body{margin:0;padding:24px;background:#0b0b0c;color:#e5e7eb;font:13px system-ui}' +
        'h1{font-size:20px;margin:0 0 16px}.g{display:grid;grid-template-columns:repeat(8,220px);gap:14px}figure{margin:0}' +
        'img{width:220px;height:200px;object-fit:cover;object-position:top;border:1px solid #2a2a2e;border-radius:6px;background:#18181b}' +
        'figcaption{font-size:11px;color:#888a8c;margin-top:4px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}</style>' +
        '<h1>Kempt 0.2 dashboard: ' + names.length + ' shots (mock data)</h1><div class="g">' +
        names.map(n => '<figure><img src="/' + n + '"><figcaption>' + n.replace('.png', '') + '</figcaption></figure>').join('') + '</div>');
    }
    try { const d = await readFile(join(out, path.slice(1))); res.writeHead(200, { 'content-type': 'image/png' }); res.end(d); } catch { res.writeHead(404); res.end(); }
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const b2 = await chromium.launch({ executablePath: SHELL, headless: true, args: ['--mute-audio'] });
  try {
    const pg = await (await b2.newContext({ viewport: { width: 1920, height: 1000 } })).newPage();
    await pg.goto('http://127.0.0.1:' + srv.address().port + '/', { waitUntil: 'networkidle' });
    await pg.screenshot({ path: join(copyTo, 'contact-sheet.png'), fullPage: true });
  } finally { await b2.close(); srv.close(); }
  console.log('contact sheet: ' + join(copyTo, 'contact-sheet.png'));
}
console.log('shots: ' + out + ' (copied to ' + copyTo + ')' + (problems ? ' · ' + problems + ' with problems' : ''));
clearTimeout(HARD);
