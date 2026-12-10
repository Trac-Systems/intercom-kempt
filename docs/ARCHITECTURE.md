# Kempt architecture (build v0.1)

Kempt is an AgentHub app (`intercom-kempt`, tool prefix `kempt`) that keeps one machine tidy and safe.
It runs on Windows, macOS and Linux from day one. **Zero npm dependencies**: Node.js built-ins only (>= 22.13; native
Windows needs 22.17+, see `src/private-file.js`). No native modules, no install scripts.

## Hard rules (every module)

1. **Read-only by default.** Scanners never write, never execute project code, never run package managers, build tools,
   hooks, MCP servers or anything a project declares. Allowed external commands are listed in `src/platform.js`
   (`READ_ONLY_COMMANDS`) and always run through `run()` with a hard timeout, no shell, `windowsHide`.
2. **Secrets and wallets: never read out, store or send values.** A detector may read a file to decide "this looks like
   a key/seed", but the finding stores only: kind, path, line number, a short fingerprint
   (`sha256(value).slice(0,8)`), never the value or a masked value with real characters.
3. **Bounded work.** Every walker has depth, entry and time limits (`src/walk.js`). No symlink/junction following.
   One scan must not hog the machine: yield between directories, cap concurrency at 4 fs ops.
4. **Only the owner acts.** Agents (MCP) can read, check, and *propose*. Quarantine, restore, process stop, ignore/
   allow-list, settings: owner only (dashboard session or owner token). Agents can never approve or allow-list.
5. **Reversible.** The only destructive operation is *quarantine*: rename into `{data}/quarantine/<id>/payload` on the
   same volume (or copy+verify+delete across volumes only when the person picked that) with `meta.json`. Restore puts it
   back. Expiry (default 14 days) deletes for real. Re-check "is it in use / changed" right before the move.
6. **Honest counting.** Stats count bytes actually freed (quarantine expired or emptied), and space "set aside"
   (quarantined, still restorable) separately. Issues counted once per stable finding id.
7. **Network**: only the feed hosts in `agenthub.json` `permissions.network`. No telemetry. Inventory never leaves the
   machine.

## Layout

```
bin/kempt.js            CLI entry
src/cli.js              start|stop|status|health|open|mcp|scan|verify|version
src/app.js              the running app: state, scheduler, events
src/server.js           loopback HTTP: page, owner session (ticket), bearer tokens, tools, SSE
src/client.js           CLI/MCP -> running app (proof + bearer)
src/mcp.js              MCP stdio (newline JSON-RPC), no SDK
src/tools.js            tool table: name, who (owner|all), schema, handler
src/files.js            private files, lock
src/private-file.js     Windows ACL-safe private files (from gator net)
src/platform.js         OS facts, home/app-data paths, run(cmd) whitelist + timeout
src/walk.js             bounded directory walker + du
src/findings.js         Finding schema, ids, severity, store (findings.json), history
src/scan/index.js       scanner registry + runner
src/scan/<name>.js      one scanner per area (contract below)
src/intel/              advisory feeds (OSV) download, verify, index, match
src/act/quarantine.js   quarantine / restore / expire
src/stats.js            freed bytes + issues, week + all-time
page/                   dashboard (TAP Wallet design language, see mockups/)
test/                   node --test
```

## Scanner contract

```js
// src/scan/<name>.js
export default {
  id: 'garbage',              // stable, [a-z-]
  title: 'Space',             // shown in coverage view
  every: 6 * 3600_000,        // how often the app runs it (ms); vitals use 60_000
  async run(ctx) { return { findings: [...], inventory: {...}, coverage: [...] } },
}
```

`ctx`:
- `ctx.platform` — `{ os: 'win32'|'darwin'|'linux', home, appData, localAppData, xdgConfig, xdgCache, xdgData }`
- `ctx.run(cmd, args, {timeout})` — whitelisted read-only command, returns `{code, stdout, stderr}`; throws on not allowed
- `ctx.walk(root, opts)` / `ctx.du(path, opts)` — bounded walker / size
- `ctx.readText(path, max)` / `ctx.readJson(path, max)` — bounded reads, `null` if missing
- `ctx.signal` — AbortSignal (app stopping); check it in loops
- `ctx.settings` — the person's settings (roots to scan, never-touch list, opt-ins)
- `ctx.intel` — advisory matcher (`match(ecosystem, name, version) -> Advisory[]`), may be `null` before first feed
- `ctx.history` — `append(series, {..values})`, `read(series, sinceMs)`: bounded time series kept across restarts
- `ctx.memo` — `get(key)`, `set(key, value)`: small per-scanner state saved after a successful run (e.g. read offsets)
- `ctx.quarantined()` — items currently set aside (so scanners do not re-report them)
- `ctx.log(msg)`

`coverage[]` rows: `{ area, source, state: 'ok'|'skipped'|'no-access'|'not-found'|'unsupported', note }` so the
dashboard can show what was and was not checked ("visible coverage").

## Finding

```js
{
  id: 'garbage:build:sha8',   // stable across scans: scanner + kind + hash of the identifying path/key
  scanner: 'garbage',
  kind: 'build-output',       // see KINDS in src/findings.js
  level: 'alarm'|'warn'|'info'|'ok',   // alarm = red, only for real danger (exposed live key, malware match, disk < 2 %)
  title: 'Old build output in intercom-dex-wt-0143',       // plain words, <= 80 chars
  detail: 'Nothing has used it for 41 days. Safe to set aside.',  // plain words, one or two sentences
  expert: { ... },            // raw facts for the expert layer (paths, versions, advisory ids, commands)
  paths: ['/abs/path'],       // what the finding is about
  bytes: 123456,              // reclaimable bytes when relevant
  actions: [ { id: 'quarantine', label: 'Set aside', safe: true } ],  // owner-only actions the app can do
  fix: 'Run `npm i color-stringify@4.2.0` in ...',          // what a person/agent should do when the app cannot do it
  since: 1765300000000,       // first seen (store keeps it)
}
```

Levels: **alarm** (red) only for: exposed/plaintext live credential in a shared or synced place, known-malicious package
installed, disk will be full within 24 h or < 2 % free, memory pressure critical for > 10 min. Everything else is warn or
info. No "Christmas tree".

## Tools (agents + page)

Agents (who: 'all'): `kempt_status`, `kempt_findings`, `kempt_check_package` (ecosystem,name,version -> advisories),
`kempt_check_in` (agent announces itself: name, pid, workdir; Kempt records it), `kempt_propose` (agent proposes an
action on a finding, shows in dashboard for the owner), `kempt_space`, `kempt_coverage`, `kempt_report_indicator`
(agent turns a public supply-chain report into a local indicator: ecosystem, name, versions, source URL; local only,
can only ADD warnings, never suppress).

Owner only: `scan_now`, `quarantine`, `restore`, `empty_expired`, `ignore`, `settings_get/set`, `stop_process`.

## Data dir `{home}/.intercom-kempt`

`settings.json`, `findings.json`, `inventory/<scanner>.json`, `history/vitals.jsonl` (bounded ring), `stats.json`,
`agents.json`, `proposals.json`, `indicators.json`, `intel/<feed>/<snapshot>/` (+ `current` pointer, previous kept),
`quarantine/<id>/{meta.json,payload}`.
