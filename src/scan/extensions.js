// Editor and browser extensions: what is installed where, wallet look-alikes, sideloaded extensions with wide access.
// Reads manifests and profile preference files only. Never reads extension storage (wallet vaults live there).
import { join, basename, isAbsolute, win32 } from 'node:path';
import { readdir, lstat } from 'node:fs/promises';
import { findingId } from '../findings.js';
import { bytesLabel, dateLabel, pathLabel } from '../finding-text.js';
import { WALLET_EXTENSIONS } from '../wallet-ids.js';

export function chromiumRoots(p) {
  const win = p.os === 'win32', mac = p.os === 'darwin';
  const L = p.localAppData, S = p.appSupport, C = p.xdgConfig;
  const list = [
    ['Chrome', win ? join(L ?? '', 'Google', 'Chrome', 'User Data') : mac ? join(S, 'Google', 'Chrome') : join(C, 'google-chrome')],
    ['Chrome Beta', win ? join(L ?? '', 'Google', 'Chrome Beta', 'User Data') : mac ? join(S, 'Google', 'Chrome Beta') : join(C, 'google-chrome-beta')],
    ['Chrome Canary', win ? join(L ?? '', 'Google', 'Chrome SxS', 'User Data') : mac ? join(S, 'Google', 'Chrome Canary') : null],
    ['Chromium', win ? join(L ?? '', 'Chromium', 'User Data') : mac ? join(S, 'Chromium') : join(C, 'chromium')],
    ['Edge', win ? join(L ?? '', 'Microsoft', 'Edge', 'User Data') : mac ? join(S, 'Microsoft Edge') : join(C, 'microsoft-edge')],
    ['Brave', win ? join(L ?? '', 'BraveSoftware', 'Brave-Browser', 'User Data') : mac ? join(S, 'BraveSoftware', 'Brave-Browser') : join(C, 'BraveSoftware', 'Brave-Browser')],
    ['Opera', win ? join(p.appData ?? '', 'Opera Software', 'Opera Stable') : mac ? join(S, 'com.operasoftware.Opera') : join(C, 'opera')],
    ['Opera GX', win ? join(p.appData ?? '', 'Opera Software', 'Opera GX Stable') : mac ? join(S, 'com.operasoftware.OperaGX') : null],
    ['Vivaldi', win ? join(L ?? '', 'Vivaldi', 'User Data') : mac ? join(S, 'Vivaldi') : join(C, 'vivaldi')],
    ['Arc', mac ? join(S, 'Arc', 'User Data') : null],
  ];
  return list.filter(([, r]) => r).map(([name, root]) => ({ name, root }));
}

export function firefoxRoot(p) {
  return p.os === 'win32' ? join(p.appData, 'Mozilla', 'Firefox') : p.os === 'darwin' ? join(p.appSupport, 'Firefox') : join(p.home, '.mozilla', 'firefox');
}

export function editorRoots(p) {
  const h = p.home;
  return [
    ['VS Code', join(h, '.vscode', 'extensions')], ['VS Code Insiders', join(h, '.vscode-insiders', 'extensions')],
    ['Cursor', join(h, '.cursor', 'extensions')], ['Windsurf', join(h, '.windsurf', 'extensions')], ['VSCodium', join(h, '.vscode-oss', 'extensions')],
    ['Positron', join(h, '.positron', 'extensions')], ['Trae', join(h, '.trae', 'extensions')], ['Kiro', join(h, '.kiro', 'extensions')],
  ].map(([name, root]) => ({ name, root }));
}

const isDir = async p => { try { return (await lstat(p)).isDirectory(); } catch { return false; } };
const list = async p => { try { return await readdir(p, { withFileTypes: true }); } catch { return []; } };

/** Resolve "__MSG_name__" from _locales. */
async function localName(ctx, dir, manifest, field = 'name') {
  const raw = manifest?.[field];
  if (typeof raw !== 'string') return null;
  const m = /^__MSG_(.+)__$/u.exec(raw);
  if (!m) return raw.slice(0, 120);
  for (const loc of [manifest.default_locale, 'en', 'en_US'].filter(Boolean)) {
    const msgs = await ctx.readJson(join(dir, '_locales', loc, 'messages.json'), 1 << 20);
    const hit = msgs && Object.entries(msgs).find(([k]) => k.toLowerCase() === m[1].toLowerCase());
    if (hit && typeof hit[1]?.message === 'string') return hit[1].message.slice(0, 120);
  }
  return raw.slice(0, 120);
}

export function walletLookalike(name, id) {
  if (!name) return null;
  const n = name.toLowerCase().trim();
  for (const w of WALLET_EXTENSIONS) {
    if (!w.match.test(name)) continue;
    if (w.ids.includes(id) || (w.gecko ?? []).includes(id)) return { wallet: w.name, official: true };
    if (n.includes('wallet') || n === w.name.toLowerCase()) return { wallet: w.name, official: false };
  }
  return null;
}

const array = value => Array.isArray(value) ? value : [];
const text = (value, fallback) => typeof value === 'string' ? value.slice(0, 120) : fallback;
const riskyPermissions = perms => RISKY_PERMS.filter(perm => perms.includes(perm));
const reports = hits => ({ reports: hits.slice(0, 25).map(({ id, url, summary }) => ({ id, url, summary })), reportsTotal: hits.length });
const WIDE = /^(<all_urls>|\*:\/\/\*\/\*|https?:\/\/\*\/\*)$/u;
const RISKY_PERMS = ['debugger', 'nativeMessaging', 'proxy', 'webRequestBlocking', 'declarativeNetRequestWithHostAccess', 'cookies', 'clipboardRead', 'management'];

async function chromiumProfiles(ctx, browser) {
  const out = [];
  const local = await ctx.readJson(join(browser.root, 'Local State'), 8 << 20);
  const names = Object.keys(local?.profile?.info_cache ?? {});
  for (const e of await list(browser.root)) if (e.isDirectory() && (e.name === 'Default' || /^Profile \d+$/u.test(e.name)) && !names.includes(e.name)) names.push(e.name);
  for (const name of names.slice(0, 50)) {
    if (!/^[\w .-]{1,60}$/u.test(name)) continue;
    const dir = join(browser.root, name);
    if (!(await isDir(dir))) continue;
    out.push({ name, label: text(local?.profile?.info_cache?.[name]?.name, name), dir });
  }
  return { profiles: out, total: names.length };
}

async function chromiumExtensions(ctx, profile) {
  const prefs = { ...((await ctx.readJson(join(profile.dir, 'Preferences'), 32 << 20))?.extensions?.settings ?? {}), ...((await ctx.readJson(join(profile.dir, 'Secure Preferences'), 32 << 20))?.extensions?.settings ?? {}) };
  const exts = [];
  const seen = new Set();
  for (const e of await list(join(profile.dir, 'Extensions'))) {
    if (!e.isDirectory() || !/^[a-p]{32}$/u.test(e.name)) continue;
    const versions = (await list(join(profile.dir, 'Extensions', e.name))).filter(v => v.isDirectory()).map(v => v.name).sort();
    const v = versions.at(-1);
    if (!v) continue;
    const dir = join(profile.dir, 'Extensions', e.name, v);
    const manifest = await ctx.readJson(join(dir, 'manifest.json'), 1 << 20);
    if (!manifest) continue;
    seen.add(e.name);
    exts.push(await describe(ctx, e.name, dir, manifest, prefs[e.name]));
  }
  // Unpacked (developer) extensions live outside the Extensions folder: their path is in the preferences.
  for (const [id, s] of Object.entries(prefs)) {
    if (seen.has(id) || !/^[a-p]{32}$/u.test(id) || s?.location !== 4 || typeof s.path !== 'string') continue;
    const manifest = await ctx.readJson(join(s.path, 'manifest.json'), 1 << 20);
    if (manifest) exts.push(await describe(ctx, id, s.path, manifest, s));
  }
  return exts;
}

async function describe(ctx, id, dir, manifest, pref) {
  const perms = [...array(manifest.permissions), ...array(manifest.optional_permissions)].filter(x => typeof x === 'string');
  const hosts = [...array(manifest.host_permissions), ...perms.filter(x => x.includes('://') || x === '<all_urls>'), ...array(manifest.content_scripts).flatMap(c => array(c?.matches))].filter(x => typeof x === 'string');
  const location = pref?.location;
  return {
    id, version: String(manifest.version ?? '').slice(0, 40), name: await localName(ctx, dir, manifest), mv: Number.isSafeInteger(manifest.manifest_version) ? manifest.manifest_version : undefined,
    wideAccess: hosts.some(h => WIDE.test(h)), risky: riskyPermissions(perms),
    disabled: pref ? (pref.state === 0 || (Array.isArray(pref.disable_reasons) ? pref.disable_reasons.length > 0 : !!pref.disable_reasons)) : false,
    sideloaded: location === 4 || location === 3 || (pref && pref.from_webstore === false && location !== 5 && location !== 10 && location !== 1),
    unpacked: location === 4, policy: location === 5 || location === 10, dir,
    manifestPath: join(dir, 'manifest.json'),
  };
}

async function firefoxExtensions(ctx, root) {
  const ini = await ctx.readText(join(root, 'profiles.ini'), 1 << 20);
  if (!ini) return { extensions: [], profilesTotal: 0 };
  const profiles = [];
  let cur = null;
  for (const line of ini.split(/\r?\n/u)) {
    if (/^\[Profile\d+\]$/u.test(line)) { cur = {}; profiles.push(cur); continue; }
    if (/^\[/u.test(line)) { cur = null; continue; }
    const m = /^(Path|IsRelative|Name)=(.*)$/u.exec(line);
    if (cur && m) cur[m[1]] = m[2];
  }
  const out = [];
  for (const pr of profiles.slice(0, 30)) {
    if (!pr.Path) continue;
    const dir = pr.IsRelative === '0' ? pr.Path : join(root, ...pr.Path.split('/'));
    const data = await ctx.readJson(join(dir, 'extensions.json'), 32 << 20);
    for (const a of array(data?.addons)) {
      if (a?.type !== 'extension' || /^app-(builtin|system-(defaults|addons))/u.test(String(a.location))) continue;
      const perms = [...array(a.userPermissions?.permissions), ...array(a.optionalPermissions?.permissions)];
      const hosts = [...array(a.userPermissions?.origins)];
      out.push({ profile: text(pr.Name, basename(dir)), id: String(a.id).slice(0, 120), version: String(a.version ?? '').slice(0, 40), name: String(a.defaultLocale?.name ?? a.id).slice(0, 120),
        wideAccess: hosts.some(h => WIDE.test(h)), risky: riskyPermissions(perms), disabled: a.active === false || a.userDisabled === true,
        sideloaded: ['app-system-share', 'app-system-local', 'app-global', 'app-temporary'].includes(a.location) || (typeof a.signedState === 'number' && a.signedState <= 0) || a.temporarilyInstalled === true, unpacked: a.temporarilyInstalled === true,
        dir: typeof a.path === 'string' && (isAbsolute(a.path) || (ctx.platform.os === 'win32' && win32.isAbsolute(a.path))) ? a.path : dir,
        installedAt: Number(a.installDate), updatedAt: Number(a.updateDate) });
    }
  }
  return { extensions: out, profilesTotal: profiles.length };
}

async function editorExtensions(ctx, root) {
  const out = [];
  const index = await ctx.readJson(join(root, 'extensions.json'), 16 << 20);
  const meta = new Map((Array.isArray(index) ? index : []).map(x => [String(x?.identifier?.id ?? '').toLowerCase(), x]));
  for (const e of await list(root)) {
    if (!e.isDirectory() || e.name.startsWith('.')) continue;
    const pkg = await ctx.readJson(join(root, e.name, 'package.json'), 2 << 20);
    if (!pkg?.publisher || !pkg?.name) continue;
    const id = (pkg.publisher + '.' + pkg.name).toLowerCase();
    const m = meta.get(id);
    out.push({ id, version: String(pkg.version ?? '').slice(0, 40), name: String(pkg.displayName ?? pkg.name).slice(0, 120), dir: join(root, e.name),
      source: text(m?.metadata?.source, m?.metadata?.id ? 'gallery' : m ? 'unknown' : 'not-in-index'), sideloaded: m?.metadata?.source === 'vsix' || (m && !m.metadata?.id && m.metadata?.source !== 'gallery'),
      manifestPath: join(root, e.name, 'package.json'),
      installedAt: Number.isFinite(m?.metadata?.installedTimestamp) ? m.metadata.installedTimestamp : undefined,
      main: typeof pkg.main === 'string', activation: Array.isArray(pkg.activationEvents) && pkg.activationEvents.includes('*') ? 'always' : undefined });
  }
  // keep the newest version per id
  const best = new Map();
  for (const x of out) { const b = best.get(x.id); if (!b || x.version.localeCompare(b.version, undefined, { numeric: true }) > 0) best.set(x.id, x); }
  return [...best.values()];
}

async function jetbrains(ctx, p) {
  const base = p.os === 'win32' ? join(p.appData, 'JetBrains') : p.os === 'darwin' ? join(p.appSupport, 'JetBrains') : join(p.xdgData, 'JetBrains');
  const out = [];
  for (const prod of await list(base)) {
    if (!prod.isDirectory()) continue;
    const plugins = p.os === 'linux' ? join(base, prod.name) : join(base, prod.name, 'plugins');
    for (const pl of await list(plugins)) if (pl.isDirectory() && !pl.name.startsWith('.')) out.push({ ide: prod.name, plugin: pl.name });
  }
  return { rows: out.slice(0, 2000), total: out.length };
}

async function extensionFacts(ctx, x) {
  const st = await lstat(x.manifestPath ?? x.dir).catch(() => null);
  const installed = dateLabel(x.installedAt);
  const changed = dateLabel(x.updatedAt || st?.mtimeMs);
  return [x.id + (x.version ? ' · version ' + x.version : ''), pathLabel(x.dir, ctx.platform.home),
    installed && 'installed ' + installed, changed && 'changed ' + changed,
    st?.isFile() && bytesLabel(st.size) + (x.manifestPath ? ' settings file' : '')].filter(Boolean).join(' · ') + '. ';
}

export default {
  id: 'extensions',
  title: 'Extensions',
  every: 6 * 3600_000,
  async run(ctx) {
    const findings = [], coverage = [], inventory = { browsers: [], editors: [], jetbrains: [] };
    const intelHit = (eco, id, version) => (ctx.intel?.match(eco, id, version) ?? []).filter(h => !h.withdrawn);

    const browserExts = [];
    for (const b of chromiumRoots(ctx.platform)) {
      if (!(await isDir(b.root))) { coverage.push({ area: 'extensions', source: b.name, state: 'not-found' }); continue; }
      const { profiles, total } = await chromiumProfiles(ctx, b);
      for (const pr of profiles) {
        const exts = await chromiumExtensions(ctx, pr);
        inventory.browsers.push({ browser: b.name, profile: pr.label, profilesTotal: total, profilesTruncated: total > 50, extensionsTotal: exts.length, extensions: exts.slice(0, 500).map(({ dir, ...x }) => x) });
        for (const x of exts) browserExts.push({ browser: b.name, profile: pr.label, eco: 'Chrome', ...x });
      }
      coverage.push({ area: 'extensions', source: b.name, state: total > 50 ? 'skipped' : 'ok', note: total > 50 ? 'Some profiles could not be checked within the profile limit.' : undefined });
    }
    const ff = firefoxRoot(ctx.platform);
    if (await isDir(ff)) {
      const { extensions: exts, profilesTotal } = await firefoxExtensions(ctx, ff);
      for (const x of exts) browserExts.push({ browser: 'Firefox', eco: 'Firefox', ...x });
      const counts = new Map();
      const retained = exts.filter(extension => {
        const count = (counts.get(extension.profile) ?? 0) + 1;
        counts.set(extension.profile, count);
        return count <= 500;
      });
      inventory.browsers.push({ browser: 'Firefox', profile: '*', profilesTotal, profilesTruncated: profilesTotal > 30,
        extensionsTotal: exts.length, extensions: retained.slice(0, 500).map(({ dir, ...x }) => x) });
      coverage.push({ area: 'extensions', source: 'Firefox', state: profilesTotal > 30 ? 'skipped' : 'ok',
        note: profilesTotal > 30 ? 'Some profiles could not be checked within the profile limit.' : undefined });
    } else coverage.push({ area: 'extensions', source: 'Firefox', state: 'not-found' });
    if (ctx.platform.os === 'darwin') coverage.push({ area: 'extensions', source: 'Safari', state: 'unsupported', note: 'Safari extensions are not listed yet' });

    const walletProfiles = new Set();
    for (const x of browserExts) {
      const where = `${x.browser}${x.profile && x.profile !== '*' ? ' (' + x.profile + ')' : ''}`;
      const look = walletLookalike(x.name, x.id);
      if (look?.official) walletProfiles.add(x.browser + '\0' + x.profile);
      const hits = intelHit(x.eco, x.id, x.version);
      const facts = look && !look.official || hits.length ? await extensionFacts(ctx, x) : '';
      if (look && !look.official && x.unpacked) {
        findings.push({ id: findingId('extensions', 'wallet-extension', x.browser + x.profile + x.id), kind: 'wallet-extension', level: 'info',
          title: `“${x.name}” in ${where} was loaded from a folder`, detail: facts + 'Review who made this copy before using it.',
          expert: { browser: x.browser, profile: x.profile, id: x.id, version: x.version, folder: x.dir }, paths: [x.dir] });
      } else if (look && !look.official) {
        findings.push({ id: findingId('extensions', 'wallet-extension', x.browser + x.profile + x.id), kind: 'wallet-extension', level: 'warn',
          title: `“${x.name}” in ${where} is not the official ${look.wallet}`, detail: facts + `Its store ID differs from the official ${look.wallet}. Removing it stops it from running in this browser.`,
          expert: { browser: x.browser, profile: x.profile, id: x.id, version: x.version, expected: WALLET_EXTENSIONS.find(w => w.name === look.wallet)?.ids, unpacked: x.unpacked },
          paths: [x.dir], fix: `Remove it in ${x.browser} → Extensions. If you ever entered a recovery phrase into it, move your funds to a new wallet from a clean device.` });
      }
      if (hits.length) {
        findings.push({ id: findingId('extensions', 'indicator', x.browser + x.profile + x.id + x.version), kind: 'indicator', level: 'warn',
          title: `${where} extension “${x.name}” appears in a safety report`, detail: facts + 'Review the report before deciding whether to remove it.',
          expert: { browser: x.browser, profile: x.profile, id: x.id, version: x.version, ...reports(hits) }, paths: [x.dir], fix: `Remove it in ${x.browser} → Extensions.` });
      }
    }
    for (const x of browserExts) {
      if (x.disabled || !(x.sideloaded || x.unpacked) || !(x.wideAccess || x.risky.length)) continue;
      if (walletLookalike(x.name, x.id)) continue; // already reported above
      const nearWallet = walletProfiles.has(x.browser + '\0' + x.profile);
      findings.push({ id: findingId('extensions', 'extension', x.browser + x.profile + x.id), kind: 'extension', level: nearWallet ? 'warn' : 'info',
        title: `${x.browser}: “${x.name}” was loaded from outside the store`, detail: (await extensionFacts(ctx, x)) +
          (x.wideAccess ? 'It can access every site. ' : 'It asks for access to sensitive browser features. ') +
          (nearWallet ? 'It shares this profile with a wallet.' : 'Removing it takes away that access.'),
        expert: { browser: x.browser, profile: x.profile, id: x.id, version: x.version, permissions: x.risky, wideAccess: x.wideAccess, unpacked: x.unpacked, folder: x.dir }, paths: [x.dir],
        fix: nearWallet ? 'Move the wallet to its own browser profile, or remove this extension.' : undefined });
    }

    for (const ed of editorRoots(ctx.platform)) {
      if (!(await isDir(ed.root))) { coverage.push({ area: 'extensions', source: ed.name, state: 'not-found' }); continue; }
      const exts = await editorExtensions(ctx, ed.root);
      inventory.editors.push({ editor: ed.name, extensionsTotal: exts.length, extensions: exts.slice(0, 500).map(({ dir, ...x }) => x) });
      coverage.push({ area: 'extensions', source: ed.name, state: 'ok', note: exts.length + ' extensions' });
      for (const x of exts) {
        const hits = intelHit('VSCode', x.id, x.version);
        if (hits.length) {
          findings.push({ id: findingId('extensions', 'indicator', ed.name + x.id + x.version), kind: 'indicator', level: 'warn',
            title: `${ed.name} extension “${x.name}” appears in a safety report`, detail: (await extensionFacts(ctx, x)) + 'Review the report before deciding whether to remove it.',
            expert: { editor: ed.name, id: x.id, version: x.version, ...reports(hits) }, paths: [x.dir], fix: `Uninstall ${x.id} in ${ed.name}.` });
        }
      }
    }
    const plugins = await jetbrains(ctx, ctx.platform);
    inventory.jetbrains = plugins.rows;
    inventory.jetbrainsTotal = plugins.total;
    coverage.push({ area: 'extensions', source: 'JetBrains IDEs', state: inventory.jetbrains.length ? 'ok' : 'not-found' });
    return { findings, coverage, inventory };
  },
};
