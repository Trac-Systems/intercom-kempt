// Secrets at rest. Values are NEVER kept: findings carry type, place, line and an 8-hex fingerprint only.
// Always on: well-known credential files (is a token stored in plain text, who can read it), SSH keys without a
// passphrase. Opt-in (settings.secretsScan): .env files in projects, shell histories, agent chat histories (incremental).
import { join, basename, sep } from 'node:path';
import { lstat, open, readdir } from 'node:fs/promises';
import { permissionFix, privateAction } from '../act/fixes.js';
import { findingId } from '../findings.js';
import { fileFacts } from '../finding-text.js';
import { findSecrets, fingerprint } from '../secretlike.js';
import { findSeeds } from '../seed.js';

const stat = async p => { try { return await lstat(p); } catch { return null; } };
// Unix permission bits mean nothing on Windows: neither for a Windows machine nor for files read on a Windows host.
const loose = (st, os) => st && os !== 'win32' && process.platform !== 'win32' && (st.mode & 0o077) !== 0;
export const SYNCED = /[\\/](Dropbox|OneDrive[^\\/]*|Google Drive|GoogleDrive[^\\/]*|iCloud Drive|Mobile Documents|Box|Nextcloud|pCloud Drive|Sync)[\\/]/iu;

/** Well-known credential files: [label, path, detector(text) -> provider|null]. Detectors look at key NAMES. */
export function credentialFiles(p) {
  const h = p.home, win = p.os === 'win32';
  const tokenLine = re => t => t.split(/\r?\n/u).some(l => re.test(l) && !/\$\{?[A-Z_][A-Z0-9_]*\}?\s*$/u.test(l));
  return [
    ['npm login token', join(h, '.npmrc'), tokenLine(/(_authToken|_auth|_password)\s*=\s*\S+/u), 'npm'],
    ['PyPI upload token', join(h, '.pypirc'), tokenLine(/^\s*password\s*[=:]\s*\S+/u), 'PyPI'],
    ['Saved logins for servers', join(h, win ? '_netrc' : '.netrc'), tokenLine(/\bpassword\s+\S+/u), 'netrc'],
    ['Git passwords', join(h, '.git-credentials'), t => /^https?:\/\/[^:\s]+:[^@\s]+@/mu.test(t), 'Git'],
    ['AWS keys', join(h, '.aws', 'credentials'), tokenLine(/aws_secret_access_key\s*=\s*\S+/u), 'AWS'],
    ['Docker registry logins', join(h, '.docker', 'config.json'), t => /"auth"\s*:\s*"[A-Za-z0-9+/=]{8,}"/u.test(t), 'Docker'],
    ['GitHub CLI token', join(win ? p.appData ?? join(h, 'AppData', 'Roaming') : p.xdgConfig ?? join(h, '.config'), win ? 'GitHub CLI' : 'gh', 'hosts.yml'), tokenLine(/oauth_token:\s*\S+/u), 'GitHub'],
    ['Cargo registry token', join(h, '.cargo', 'credentials.toml'), tokenLine(/token\s*=\s*"\S+"/u), 'crates.io'],
    ['Composer tokens', join(h, '.composer', 'auth.json'), t => /"(github-oauth|bearer|http-basic)"/u.test(t), 'Composer'],
    ['Kubernetes config', join(h, '.kube', 'config'), tokenLine(/(token|client-key-data|password):\s*\S+/u), 'Kubernetes'],
    ['Hugging Face token', join(h, '.cache', 'huggingface', 'token'), t => /^hf_/u.test(t.trim()), 'Hugging Face'],
    ['Gradle credentials', join(h, '.gradle', 'gradle.properties'), tokenLine(/(password|token|apiKey|secret)\w*\s*=\s*\S+/iu), 'Gradle'],
  ];
}

async function sshKeys(ctx) {
  const dir = join(ctx.platform.home, '.ssh');
  let names = [];
  try { names = (await readdir(dir)).filter(n => !n.endsWith('.pub') && !/^(known_hosts|config|authorized_keys)/u.test(n)); } catch { return []; }
  const out = [];
  for (const n of names.slice(0, 100)) {
    const path = join(dir, n);
    const st = await stat(path);
    if (!st?.isFile() || st.size > 64 << 10) continue;
    const text = await ctx.readText(path, 64 << 10);
    if (!text || !/-----BEGIN [A-Z ]*PRIVATE KEY-----/u.test(text)) continue;
    let encrypted = /ENCRYPTED|Proc-Type: 4,ENCRYPTED/u.test(text);
    if (/BEGIN OPENSSH PRIVATE KEY/u.test(text)) {
      try {
        const b = Buffer.from(text.replace(/-----[^-]+-----|\s/gu, ''), 'base64');
        const magic = 'openssh-key-v1\0';
        if (b.toString('latin1', 0, magic.length) === magic) { const len = b.readUInt32BE(magic.length); encrypted = b.toString('latin1', magic.length + 4, magic.length + 4 + len) !== 'none'; }
      } catch { /* unknown -> treat as encrypted */ encrypted = true; }
    }
    out.push({ path, name: n, encrypted, loose: loose(st, ctx.platform.os), stat: st });
  }
  return out;
}

/** Read a file in chunks from `from`, call onChunk(text, baseLine). Bounded by maxBytes. Returns bytes read. */
async function scanFile(path, from, maxBytes, onChunk) {
  let fh; let read = 0;
  try {
    fh = await open(path, 'r');
    const size = (await fh.stat()).size;
    let pos = Math.min(from, size);
    const buf = Buffer.alloc(4 << 20);
    let carry = '';
    while (pos < size && read < maxBytes) {
      const { bytesRead } = await fh.read(buf, 0, Math.min(buf.length, size - pos), pos);
      if (!bytesRead) break;
      pos += bytesRead; read += bytesRead;
      const text = carry + buf.subarray(0, bytesRead).toString('utf8');
      const cut = text.lastIndexOf('\n');
      const whole = cut >= 0 && pos < size ? text.slice(0, cut + 1) : text;
      carry = cut >= 0 && pos < size ? text.slice(cut + 1).slice(-64 << 10) : '';
      onChunk(whole);
      await new Promise(r => setImmediate(r));
    }
    return { read, end: pos };
  } catch { return { read, end: from }; } finally { await fh?.close(); }
}

const WALLET_PATHS = /(\.electrum[\\/]wallets|wallet\.dat\b|[\\/]keystore[\\/]UTC--|\.config[\\/]solana[\\/]id\.json|Ledger Live[\\/]app\.json|[\\/]Exodus[\\/]exodus\.wallet|Local Extension Settings[\\/](nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|ppbibelpcjmhbdihakflkdcoccbgbkpo|blcaacmeglnfblclocdgaomhopnfobof|idnnbdplmphpflfnlkomgpfbpcgelopg))/iu;

function historySources(p) {
  const h = p.home;
  return [
    { tool: 'Claude Code', root: join(h, '.claude', 'projects'), ext: '.jsonl' },
    { tool: 'Codex', root: join(process.env.CODEX_HOME || join(h, '.codex'), 'sessions'), ext: '.jsonl' },
    { tool: 'Gemini CLI', root: join(h, '.gemini', 'tmp'), ext: '.json' },
    { tool: 'Copilot CLI', root: join(h, '.copilot', 'session-state'), ext: '.jsonl' },
  ];
}

const MAX_HITS = 20_000;
const MAX_FILE_HITS = 100;
const MAX_OFFSETS = 10_000;

function safeMemoHit(row) {
  if (typeof row?.file !== 'string' || row.file.length > 1024 || !/^[a-f0-9]{8}$/u.test(row.fingerprint ?? '') ||
      typeof row.tool !== 'string' || row.tool.length > 40) return null;
  const { fingerprint, file, tool } = row;
  if (row.seed === true && Number.isInteger(row.words)) return { seed: true, words: row.words, fingerprint, file, tool };
  if (/^[a-z][a-z0-9-]{0,39}$/iu.test(row.type ?? '') && /^[a-z][a-z0-9 .&-]{0,39}$/iu.test(row.provider ?? '')) {
    return { type: row.type, provider: row.provider, fingerprint, file, tool };
  }
  return null;
}

export default {
  id: 'secrets',
  title: 'Keys and passwords',
  every: 12 * 3600_000,
  async run(ctx) {
    const findings = [], coverage = [], inv = { credentialFiles: [], sshKeys: 0, scanned: {} };
    const at = Date.now();
    const { home, os } = ctx.platform;
    const facts = (file, st) => fileFacts(file, st, home, at) + '. ';
    // 1. Credential files (always)
    for (const [label, path, detect, provider] of credentialFiles(ctx.platform)) {
      const st = await stat(path);
      if (!st?.isFile()) continue;
      const text = await ctx.readText(path, 1 << 20);
      const has = text != null && detect(text);
      const hit = has ? findSecrets(text, { max: 1 })[0] : null;
      inv.credentialFiles.push({ label, path, token: !!has, loose: loose(st, os), fingerprint: hit?.fingerprint });
      if (!has) continue;
      const exposed = loose(st, os) || SYNCED.test(path);
      const permissions = permissionFix(st, os);
      findings.push({ id: findingId('secrets', 'secret', path), kind: 'secret', level: SYNCED.test(path) ? 'alarm' : loose(st, os) ? 'warn' : 'info',
        title: exposed ? `${label} can be read by others` : `${label} stored in plain text`,
        detail: facts(path, st) + (exposed ? (SYNCED.test(path)
          ? 'A sync service copies this ' + provider + ' credential. Replace it.'
          : 'Other users on this computer can access this ' + provider + ' credential. Making the file private blocks that access.')
          : 'This file holds a ' + provider + ' credential. Review where the tool stores it.'),
        expert: { file: path, provider, readableByOthers: loose(st, os), synced: SYNCED.test(path), modifiedAt: st.mtimeMs, size: st.size, permissionFix: permissions }, paths: [path],
        actions: privateAction(permissions),
        fix: exposed ? (loose(st, os) ? `chmod 600 ${path}, then replace the token at ${provider}.` : `Move it out of the synced folder and replace the token at ${provider}.`) : undefined });
    }
    coverage.push({ area: 'secrets', source: 'Credential files', state: 'ok', note: inv.credentialFiles.length + ' found' });
    // 2. SSH keys (always)
    const keys = await sshKeys(ctx);
    inv.sshKeys = keys.length;
    for (const k of keys) {
      const permissions = permissionFix(k.stat, os);
      if (k.loose) findings.push({ id: findingId('secrets', 'secret', k.path + 'loose'), kind: 'secret', level: 'warn', title: `SSH key “${k.name}” can be read by other users`,
        detail: facts(k.path, k.stat) + 'Making this file private blocks other accounts on this computer from reading it.', expert: { file: k.path, permissionFix: permissions }, paths: [k.path], actions: privateAction(permissions), fix: `chmod 600 ${k.path}` });
      else if (!k.encrypted) findings.push({ id: findingId('secrets', 'secret', k.path + 'nopass'), kind: 'secret', level: 'info', title: `SSH key “${k.name}” has no passphrase`,
        detail: facts(k.path, k.stat) + 'Adding a passphrase requires it the next time the key is used.', expert: { file: k.path }, paths: [k.path], fix: `ssh-keygen -p -f ${k.path}` });
    }
    coverage.push({ area: 'secrets', source: 'SSH keys', state: 'ok', note: keys.length + ' keys' });

    // 3. Opt-in content scans. Group hits by fingerprint so one leaked key = one finding.
    const byKey = new Map();
    const seenPlaces = new Set();
    let placesTruncated = false;
    const note = (hit, place) => {
      const key = JSON.stringify([hit.fingerprint, place.file, place.line ?? null]);
      if (seenPlaces.has(key)) return;
      const k = byKey.get(hit.fingerprint) ?? { ...hit, places: [], files: new Set(), placesTotal: 0, exposed: false };
      if (seenPlaces.size < 300_000) {
        seenPlaces.add(key);
        k.files.add(place.file);
        k.placesTotal++;
      } else {
        placesTruncated = true;
        k.placesTruncated = true;
      }
      k.exposed ||= Boolean(place.synced);
      if (k.places.length < 30) k.places.push(place);
      else if (place.synced && !k.places.some(p => p.synced)) k.places[29] = place;
      byKey.set(hit.fingerprint, k);
    };
    const memoHits = new Map(), fileHits = new Map(), offsets = new Map();
    const savedOffsets = Object.entries(ctx.memo.get('offsets') ?? {}).filter(([file, offset]) =>
      file.length <= 1024 && Number.isSafeInteger(offset) && offset >= 0);
    for (const [file, offset] of savedOffsets.slice(-MAX_OFFSETS)) offsets.set(file, offset);
    let omittedHits = 0, omittedOffsets = Math.max(0, savedOffsets.length - MAX_OFFSETS);
    const forgetHit = key => {
      const row = memoHits.get(key);
      if (!row) return;
      memoHits.delete(key);
      const keys = fileHits.get(row.file);
      keys.delete(key);
      if (!keys.size) fileHits.delete(row.file);
    };
    const rememberHit = row => {
      const key = (row.seed ? 'seed' : '') + row.fingerprint + row.file;
      if (memoHits.has(key)) return;
      if (row.file.length > 1024) { omittedHits++; return; }
      let fileKeys = fileHits.get(row.file);
      if (fileKeys?.size >= MAX_FILE_HITS) {
        offsets.delete(row.file);
        omittedHits++;
        return;
      }
      if (memoHits.size >= MAX_HITS) {
        const oldest = memoHits.keys().next().value;
        offsets.delete(memoHits.get(oldest).file);
        forgetHit(oldest);
        omittedHits++;
      }
      memoHits.set(key, row);
      fileKeys = fileHits.get(row.file) ?? new Set();
      fileKeys.add(key);
      fileHits.set(row.file, fileKeys);
    };
    for (const row of Object.values(ctx.memo.get('hits') ?? {})) {
      const hit = safeMemoHit(row);
      if (hit) rememberHit(hit);
    }
    if (!ctx.settings.secretsScan) {
      coverage.push({ area: 'secrets', source: 'Project .env files, shell history, agent chat histories', state: 'skipped', note: 'Turn on “Look for keys in files” in Settings' });
      ctx.memo.set('offsets', Object.fromEntries(offsets));
      ctx.memo.set('hits', Object.fromEntries(memoHits));
      return { findings, coverage, inventory: inv };
    }

    // 3a. shell histories
    const hist = ctx.platform.os === 'win32'
      ? [join(ctx.platform.appData, 'Microsoft', 'Windows', 'PowerShell', 'PSReadLine', 'ConsoleHost_history.txt')]
      : ['.bash_history', '.zsh_history', '.history', '.python_history', '.node_repl_history', '.psql_history', '.mysql_history'].map(n => join(ctx.platform.home, n));
    for (const path of hist) {
      const text = await ctx.readText(path, 32 << 20);
      if (text == null) continue;
      for (const h of findSecrets(text, { max: 50 })) note(h, { file: path, line: h.line, what: 'shell history' });
    }
    // 3b. .env files in project roots (bounded walk)
    const roots = [ctx.platform.home, ...(ctx.settings.roots ?? [])];
    const skip = new Set(['node_modules', '.git', 'Library', 'AppData', '.cache', '.npm', '.cargo', 'go', '.Trash', 'vendor', 'target', '.venv', 'venv']);
    let envFiles = 0;
    for (const root of roots) {
      await ctx.walk(root, async ({ path, name, dirent }) => {
        if (dirent.isDirectory()) return skip.has(name) || (ctx.settings.neverTouch ?? []).includes(path) ? 'skip' : undefined;
        if (!/^\.env(\.[\w.-]+)?$/u.test(name) || /\.(example|sample|template|dist)$/u.test(name)) return;
        const st = await stat(path);
        if (!st?.isFile() || st.size > 1 << 20) return;
        envFiles++;
        const text = await ctx.readText(path, 1 << 20);
        for (const h of findSecrets(text ?? '', { max: 20 })) note(h, { file: path, line: h.line, what: '.env file', synced: SYNCED.test(path), loose: loose(st, os) });
      }, { maxDepth: root === ctx.platform.home ? 5 : 6, maxEntries: 400_000, maxMs: 45_000 });
    }
    inv.scanned.envFiles = envFiles;
    // 3c. agent histories, incremental: only bytes added since the last run (offsets in memo); old hits kept in memo.
    let budget = 1.5 * 2 ** 30, histBytes = 0;
    const walletReads = new Map(), currentSeeds = new Map();
    for (const src of historySources(ctx.platform)) {
      const files = [];
      await ctx.walk(src.root, async ({ path, dirent }) => { if (dirent.isFile() && path.endsWith(src.ext)) files.push(path); }, { maxDepth: 6, maxEntries: 200_000, maxMs: 20_000 });
      if (!files.length) continue;
      const stats = await Promise.all(files.map(async f => [f, await stat(f)]));
      stats.sort((a, b) => (b[1]?.mtimeMs ?? 0) - (a[1]?.mtimeMs ?? 0));
      for (const [f, st] of stats) {
        if (!st || budget <= 0) break;
        const prev = offsets.get(f) ?? 0;
        const before = omittedHits;
        if (st.size <= prev) continue;
        const r = await scanFile(f, prev, budget, text => {
          for (const { type, provider, fingerprint } of findSecrets(text, { max: 50 })) {
            const hit = { type, provider, fingerprint, file: f, tool: src.tool };
            note(hit, { file: f, what: src.tool + ' chat history' });
            rememberHit(hit);
          }
          if (ctx.settings.seedScan) for (const { words, fingerprint } of findSeeds(text, { max: 5 })) {
            const hit = { seed: true, words, fingerprint, file: f, tool: src.tool };
            currentSeeds.set(fingerprint, hit);
            rememberHit(hit);
          }
          for (const m of text.matchAll(new RegExp(WALLET_PATHS.source, 'giu'))) { const k = src.tool + '\0' + m[1].toLowerCase(); if (!walletReads.has(k)) walletReads.set(k, { tool: src.tool, file: f, what: m[1].slice(0, 80) }); }
        });
        budget -= r.read; histBytes += r.read;
        offsets.delete(f);
        if (before === omittedHits && f.length <= 1024) offsets.set(f, r.end);
        if (offsets.size > MAX_OFFSETS) {
          offsets.delete(offsets.keys().next().value);
          omittedOffsets++;
        }
      }
    }
    for (const f of new Set([...offsets.keys(), ...fileHits.keys()])) if (!(await stat(f))) {
      offsets.delete(f);
      for (const key of fileHits.get(f) ?? []) forgetHit(key);
    }
    ctx.memo.set('offsets', Object.fromEntries(offsets));
    ctx.memo.set('hits', Object.fromEntries(memoHits));
    if (omittedHits || omittedOffsets || placesTruncated) coverage.push({ area: 'secrets', source: 'Chat history retention', state: 'skipped',
      note: 'Partly retained: ' + omittedHits + ' credential locations and ' + omittedOffsets + ' read positions exceeded retention.' +
        (placesTruncated ? ' The distinct location count is partial.' : '') });
    inv.scanned.historyBytes = histBytes;
    const pastWallet = ctx.memo.get('walletReads') ?? {};
    for (const [k, v] of walletReads) pastWallet[k] = v;
    ctx.memo.set('walletReads', pastWallet);
    for (const h of [...memoHits.values()]) {
      if (h.seed) continue;
      note(h, { file: h.file, what: h.tool + ' chat history' });
    }
    // findings
    for (const k of byKey.values()) {
      const exposed = k.exposed;
      const where = [...new Set(k.places.map(p => p.file))];
      const filesTotal = Math.max(k.files.size, where.length);
      const first = (exposed ? k.places.find(p => p.synced) : k.places[0]);
      const firstStats = await stat(first.file);
      const permissions = filesTotal === 1 && !k.placesTruncated && k.places.length === k.placesTotal && first.loose ? permissionFix(firstStats, os) : undefined;
      findings.push({ id: findingId('secrets', 'secret', k.fingerprint), kind: 'secret', level: exposed ? 'alarm' : 'warn',
        title: `${k.provider} key found in ${basename(first.file)}${filesTotal > 1 ? ' and ' + (filesTotal - 1) + ' more' : ''}`,
        detail: facts(first.file, firstStats) + (exposed ? 'A sync service copies this file. Replacing the credential stops use of the old one.' :
          'Programs running as you can read this copy. Replacing the credential stops use of the old one.'),
        expert: { type: k.type, provider: k.provider, fingerprint: k.fingerprint, permissionFix: permissions, placesTotal: Math.max(k.placesTotal, k.places.length), placesTruncated: Boolean(k.placesTruncated || k.placesTotal > k.places.length), places: k.places.map(p => ({ file: p.file, line: p.line, what: p.what })) },
        paths: where.slice(0, 20), pathsTotal: filesTotal, actions: privateAction(permissions), fix: `Replace this ${k.provider} key at the provider, then keep the new one in your keychain or a secrets manager.` });
    }
    for (const hit of memoHits.values()) if (hit.seed && !currentSeeds.has(hit.fingerprint)) currentSeeds.set(hit.fingerprint, hit);
    for (const s of currentSeeds.values()) {
      findings.push({ id: findingId('secrets', 'seed-phrase', s.fingerprint), kind: 'seed-phrase', level: SYNCED.test(s.file) ? 'alarm' : 'warn',
        title: `Wallet recovery phrase in ${s.tool} chat ${basename(s.file)}`,
        detail: facts(s.file, await stat(s.file)) + `This chat contains a ${s.words}-word recovery phrase. Moving funds to a new wallet protects them from anyone with the old phrase.`,
        expert: { file: s.file, words: s.words, fingerprint: s.fingerprint }, paths: [s.file], fix: 'Move the funds to a new wallet from a trusted device.' });
    }
    for (const w of Object.values(pastWallet)) {
      findings.push({ id: findingId('secrets', 'wallet', w.tool + w.what), kind: 'wallet', level: 'warn', title: `${w.tool} chat mentions ${w.what}`,
        detail: facts(w.file, await stat(w.file)) + `The chat mentions ${w.what}. Review the action in the chat without opening the wallet file.`, expert: w, paths: [w.file] });
    }
    coverage.push({ area: 'secrets', source: 'Agent chat histories', state: budget > 0 ? 'ok' : 'skipped', note: budget > 0 ? `${Math.round(histBytes / 2 ** 20)} MB new text read` : 'Partly read: the rest follows on the next run' });
    coverage.push({ area: 'secrets', source: '.env files', state: 'ok', note: envFiles + ' files' });
    return { findings, coverage, inventory: inv };
  },
};

export const _test = { scanFile, sshKeys, fingerprint, sep };
