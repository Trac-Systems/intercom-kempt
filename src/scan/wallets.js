// Wallets on this machine (local only, never on-chain). Presence and protection of wallet folders, unencrypted key
// files, connected hardware wallets, and (opt-in) recovery phrases saved in text files. Never reads wallet contents
// beyond the few bytes that tell "encrypted or not"; never keeps a word of a recovery phrase.
import { join, basename, extname, normalize } from 'node:path';
import { lstat, open, readdir } from 'node:fs/promises';
import { permissionFix, privateAction } from '../act/fixes.js';
import { findingId } from '../findings.js';
import { fileFacts } from '../finding-text.js';
import { DESKTOP_WALLETS, HARDWARE_WALLETS } from '../wallet-ids.js';
import { findSeeds } from '../seed.js';
import { SYNCED } from './secrets.js';

const stat = async p => { try { return await lstat(p); } catch { return null; } };
const loose = (st, os) => st && os !== 'win32' && (st.mode & 0o077) !== 0;

export function walletDirs(p) {
  const key = p.os === 'win32' ? 'win' : p.os === 'darwin' ? 'mac' : 'linux';
  const fill = s => normalize(s.replace(/\{(\w+)\}/gu, (_, k) => p[k] ?? '\0'));
  return DESKTOP_WALLETS.flatMap(w => (w[key] ?? []).map(t => ({ name: w.name, path: fill(t) })).filter(x => !x.path.includes('\0')));
}

async function head(path, n) {
  let fh; try { fh = await open(path, 'r'); const b = Buffer.alloc(n); const { bytesRead } = await fh.read(b, 0, n, 0); return b.subarray(0, bytesRead); } catch { return null; } finally { await fh?.close(); }
}

/** Unencrypted key material by file shape only (first bytes + size), never parsing the key. */
async function plainKeyFiles(ctx, w) {
  const out = [];
  if (w.name === 'Electrum') {
    let files = []; try { files = await readdir(join(w.path, 'wallets')); } catch { /* none */ }
    for (const f of files.slice(0, 200)) {
      const path = join(w.path, 'wallets', f);
      const st = await stat(path);
      if (!st?.isFile() || st.size > 50 << 20) continue;
      const b = await head(path, 4);
      if (b && b.toString('latin1') !== 'BIE1' && b[0] === 0x7b) out.push({ path, stat: st, why: 'Electrum wallet file without a password' });
    }
  }
  if (w.name === 'Solana CLI keypair') {
    let files = []; try { files = (await readdir(w.path)).filter(f => f.endsWith('.json')); } catch { /* none */ }
    for (const f of files.slice(0, 100)) {
      const path = join(w.path, f);
      const st = await stat(path);
      if (!st?.isFile() || st.size < 120 || st.size > 1024) continue;
      const b = await head(path, 1);
      if (b && b[0] === 0x5b) out.push({ path, stat: st, why: 'Unencrypted Solana key file' });
    }
  }
  return out;
}

async function usbDevices(ctx) {
  const os = ctx.platform.os, out = [];
  if (os === 'linux') {
    let ds = []; try { ds = await readdir('/sys/bus/usb/devices'); } catch { return null; }
    for (const d of ds.slice(0, 500)) {
      const vid = (await ctx.readText(join('/sys/bus/usb/devices', d, 'idVendor'), 16))?.trim();
      const pid = (await ctx.readText(join('/sys/bus/usb/devices', d, 'idProduct'), 16))?.trim();
      if (vid) out.push({ vid: vid.toLowerCase(), pid: pid?.toLowerCase() });
    }
    return out;
  }
  if (os === 'darwin') {
    const r = await ctx.run('ioreg', ['-p', 'IOUSB', '-l', '-w0'], { timeout: 8000 }).catch(() => null);
    if (r?.code !== 0) return null;
    let vid;
    for (const line of r.stdout.split('\n')) {
      const v = /"idVendor" = (\d+)/u.exec(line); if (v) vid = Number(v[1]).toString(16).padStart(4, '0');
      const p = /"idProduct" = (\d+)/u.exec(line); if (p && vid) { out.push({ vid, pid: Number(p[1]).toString(16).padStart(4, '0') }); vid = undefined; }
    }
    return out;
  }
  const r = await ctx.run('powershell', ['usb'], { timeout: 20_000 }).catch(() => null);
  if (r?.code !== 0) return null;
  let list = []; try { list = JSON.parse(r.stdout || '[]'); } catch { return null; }
  for (const d of Array.isArray(list) ? list : [list]) {
    const m = /VID_([0-9A-F]{4})&PID_([0-9A-F]{4})/iu.exec(d?.DeviceID ?? '');
    if (m) out.push({ vid: m[1].toLowerCase(), pid: m[2].toLowerCase() });
  }
  return out;
}

const TEXTISH = new Set(['.txt', '.md', '.rtf', '.csv', '.json', '.log', '.note', '.text', '.html', '.doc', '.yml', '.yaml', '']);

export default {
  id: 'wallets',
  title: 'Wallets',
  every: 12 * 3600_000,
  async run(ctx) {
    const findings = [], coverage = [], inv = { desktop: [], hardware: [], plainKeyFiles: 0 };
    const at = Date.now();
    const { home, os } = ctx.platform;
    const facts = (path, st) => fileFacts(path, st, home, at) + '. ';
    for (const w of walletDirs(ctx.platform)) {
      const st = await stat(w.path);
      if (!st?.isDirectory()) continue;
      inv.desktop.push({ name: w.name, path: w.path });
      if (SYNCED.test(w.path)) findings.push({ id: findingId('wallets', 'wallet', w.path + 'sync'), kind: 'wallet', level: 'warn', title: `${w.name} data sits in a synced folder`,
        detail: facts(w.path, st) + 'A sync service can copy this wallet folder. Review which files the service keeps.', expert: { wallet: w.name, folder: w.path }, paths: [w.path] });
      const permissions = permissionFix(st, os);
      if (loose(st, os)) findings.push({ id: findingId('wallets', 'wallet', w.path + 'perm'), kind: 'wallet', level: 'warn', title: `Other users can open the ${w.name} folder`,
        detail: facts(w.path, st) + 'Making the folder private blocks access from other accounts on this computer.', expert: { wallet: w.name, folder: w.path, mode: (st.mode & 0o777).toString(8), permissionFix: permissions }, paths: [w.path], actions: privateAction(permissions), fix: `chmod 700 "${w.path}"` });
      for (const k of await plainKeyFiles(ctx, w)) {
        inv.plainKeyFiles++;
        const keyPermissions = permissionFix(k.stat, os);
        findings.push({ id: findingId('wallets', 'keystore', k.path), kind: 'keystore', level: SYNCED.test(k.path) ? 'alarm' : 'warn', title: k.why + ' · ' + basename(k.path),
          detail: facts(k.path, k.stat) + (w.name === 'Electrum' ? 'Adding a password protects the stored wallet file.' :
            'A new wallet keeps funds out of reach of anyone who copied this key.'),
          expert: { wallet: w.name, file: k.path, modifiedAt: k.stat.mtimeMs, size: k.stat.size, permissionFix: keyPermissions }, paths: [k.path], actions: privateAction(keyPermissions), fix: w.name === 'Electrum' ? 'In Electrum: Wallet → Password, set a password (also encrypts the file).' : 'Keep only small amounts in this key, or move funds to a hardware wallet.' });
      }
    }
    coverage.push({ area: 'wallets', source: 'Desktop and command-line wallets', state: 'ok', note: inv.desktop.length + ' found' });

    const usb = await usbDevices(ctx);
    if (usb === null) coverage.push({ area: 'wallets', source: 'Hardware wallets (USB)', state: 'no-access' });
    else {
      for (const d of usb) {
        const hw = HARDWARE_WALLETS.find(h => h.vid === d.vid && (!h.pids || h.pids.includes(d.pid)));
        if (hw && !inv.hardware.includes(hw.name)) inv.hardware.push(hw.name);
      }
      coverage.push({ area: 'wallets', source: 'Hardware wallets (USB)', state: 'ok', note: inv.hardware.length ? 'Connected: ' + inv.hardware.join(', ') : 'none connected' });
    }

    if (!ctx.settings.seedScan) {
      coverage.push({ area: 'wallets', source: 'Recovery phrases in files', state: 'skipped', note: 'Turn on “Look for recovery phrases” in Settings' });
      return { findings, coverage, inventory: inv };
    }
    const h = ctx.platform.home;
    const places = ['Desktop', 'Documents', 'Downloads', 'Notes', 'notes', 'iCloud Drive', join('Library', 'Mobile Documents', 'com~apple~CloudDocs'), 'Dropbox', 'OneDrive', 'Google Drive'].map(x => join(h, x));
    let files = 0, truncated = false;
    for (const root of [...places, ...(ctx.settings.roots ?? [])]) {
      const r = await ctx.walk(root, async ({ path, name, dirent }) => {
        if (dirent.isDirectory()) return ['node_modules', '.git', 'vendor', 'target', '.venv'].includes(name) || (ctx.settings.neverTouch ?? []).includes(path) ? 'skip' : undefined;
        if (!dirent.isFile() || !TEXTISH.has(extname(name).toLowerCase()) || /wordlist|bip-?0?39|mnemonic.*\.(js|ts)$/iu.test(name)) return;
        const st = await stat(path);
        if (!st || st.size < 60 || st.size > 2 << 20) return;
        files++;
        const text = await ctx.readText(path, 2 << 20);
        for (const s of findSeeds(text ?? '', { max: 2 })) {
          findings.push({ id: findingId('wallets', 'seed-phrase', path + s.fingerprint), kind: 'seed-phrase', level: SYNCED.test(path) ? 'alarm' : 'warn', title: `A wallet recovery phrase is saved in “${basename(path)}”`,
            detail: facts(path, st) + (SYNCED.test(path) ? `A sync service copies this file with a ${s.words}-word recovery phrase.` :
              `The file holds a ${s.words}-word recovery phrase. Programs running as you can read it.`),
            expert: { file: path, line: s.line, words: s.words, fingerprint: s.fingerprint, synced: SYNCED.test(path) }, paths: [path],
            fix: 'Move funds to a new wallet if the phrase was shared. Keep the new recovery phrase offline.' });
        }
      }, { maxDepth: 6, maxEntries: 150_000, maxMs: 60_000 });
      truncated ||= r.truncated;
    }
    coverage.push({ area: 'wallets', source: 'Recovery phrases in files', state: truncated ? 'skipped' : 'ok', note: `${files} text files checked${truncated ? ', stopped early' : ''}` });
    return { findings, coverage, inventory: inv };
  },
};
