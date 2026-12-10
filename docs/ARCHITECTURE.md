# Kempt architecture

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
4. **Only the owner acts.** Agents can read, check, register items they created, propose actions and report work
   on tasks the owner created. Quarantine, restore, fixes, process stop, settings, task creation and cancellation,
   and agent rule and hook edits require an owner session or owner credential. Registration and proposal tools
   write bounded local records. The owner approves any change to the reported files or processes.
5. **Reversible cleanup.** Quarantine renames within the source drive to `.kempt-quarantine/<id>/payload` and keeps
   `meta.json` for restore. The app can also use its private data-folder quarantine on the system drive. Expiry
   deletes after the configured retention time on a verified, connected drive (14 days by default). Recheck the
   item, its drive and its use before a move. Permission fixes and process stops recheck identity and record the result.
6. **Honest counting.** Stats count bytes actually freed (quarantine expired or emptied), and space "set aside"
   (quarantined, still restorable) separately. Issues counted once per stable finding id.
7. **Network.** Kempt downloads public advisories from the hosts listed in `agenthub.json` and uses AgentHub’s
   authenticated loopback API when available. Alert text and task requests omit machine paths, usernames, hostnames
   and credentials. Inventory stays on the machine. Paired computers receive the compact health summary below.

## Layout

```
bin/kempt.js            CLI entry
src/cli.js              start|stop|status|health|open|mcp|scan|check-in|verify|version
src/app.js              the running app: state, scheduler, events
src/server.js           loopback HTTP: page, owner session (ticket), bearer tokens, tools, SSE
src/client.js           CLI/MCP -> running app (proof + bearer)
src/mcp.js              MCP stdio (newline JSON-RPC), tools and prompts, no SDK
src/community.js        local community tips, verdicts, reputation and coverage
src/machines.js         compact health summaries and paired computers through AgentHub
src/tools.js            tool table: name, who (owner|all), schema, handler
src/files.js            private files, lock
src/private-file.js     Windows ACL-safe private files (from gator net)
src/platform.js         OS facts, home/app-data paths, run(cmd) whitelist + timeout
src/volumes.js          local mounts, stable volume keys, read-only drive health
src/walk.js             bounded directory walker + du
src/findings.js         Finding schema, ids, severity, store (findings.json), history
src/scan/index.js       static scanner registry + runner
src/scan/<name>.js      one scanner per area (contract below)
src/scan/usage*.js      resource measurements and browser process details
src/intel/              advisory feeds (OSV) download, verify, index, match
src/act/quarantine.js   quarantine / restore / expire
src/act/volume-quarantine.js  drive-local quarantine and data-folder index
src/act/set-aside-*.js  progress jobs and saved quiet-period retries
src/act/fixes.js        journalled permissions and process fixes
src/tasks.js            owner tasks and verification
src/registrations.js    local records of work created by agents
src/workflow-checks.js  read-only path, server and folder checks
src/workflow-changes.js bounded change history
src/workflow-prompts.js MCP session, install, review and task prompts
src/alerts.js           local alerts and loopback delivery
src/agent-rules.js      check-in instructions and reversible start hooks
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

### Agent inventory

The agents check reports `inventory.agents.agents` through the inventory tool. Known product entries have
`id`, `name`, `installed`, `globalRulesFile` (absolute path or `null`) and `hooks: {supported, kind}`.
An unknown product is marked `known: false` and also appears as a coverage gap. `files` describes visible settings
and `history` lists measured storage locations and sizes. Session sizes come from file metadata. Agent settings are
parsed as data and credential findings contain only a kind, field or line, and short fingerprint.

## Finding

```js
{
  id: 'garbage:build:sha8',   // stable across scans: scanner + kind + hash of the identifying path/key
  scanner: 'garbage',
  kind: 'build-output',       // see KINDS in src/findings.js
  level: 'alarm'|'warn'|'info'|'ok',   // alarm = red, only for real danger (exposed live key, malware match, disk < 2 %)
  title: 'Old build output in intercom-dex-wt-0143',       // plain words, <= 80 chars
  detail: '~/code/example/build · 2.4 GB · last changed Nov 17 (22 days ago). Set aside moves it to a folder you can restore from.',
  expert: { ... },            // raw facts for the expert layer (paths, versions, advisory ids, commands)
  paths: ['/abs/path'],       // what the finding is about
  bytes: 123456,              // reclaimable bytes when relevant
  actions: [ { id: 'quarantine', label: 'Set aside', safe: true } ],  // owner-only actions the app can do
  howTo: 'Use kempt_propose with action "set_aside" and the finding ID so the owner can approve a reversible move.',
  since: 1765300000000,       // first seen (store keeps it)
}
```

Levels: **alarm** (red) only for: exposed/plaintext live credential in a shared or synced place, known-malicious package
installed, disk will be full within 24 h or < 2 % free, memory pressure critical for > 10 min. Lower-confidence
conditions use warn or info. Local indicators can add warnings. Paths, program names, extension IDs and package
versions are named wherever the scanner has that evidence. Dates and sizes identify the underlying observation.
`since` remains the time Kempt first saw the stable finding. Process arguments keep their plain values and redact
recognized secret values and options.

## Tools (agents + page)

Agents (who: 'all'): `kempt_status`, `kempt_findings`, `kempt_check_package` (ecosystem,name,version -> advisories),
`kempt_check_in` (agent announces itself: name, pid, workdir; Kempt records it), `kempt_propose` (agent proposes an
action on a finding, shows in dashboard for the owner), `kempt_space`, `kempt_coverage`, `kempt_report_indicator`
(agent turns a public supply-chain report into a local indicator: ecosystem, name, versions, source URL; local only,
can only ADD warnings, never suppress).

Agents also use `kempt_tasks {state?}`, `kempt_task {id}`, and `kempt_task_update {id,state,note?}`.
The default task list contains queued, sent and working tasks in newest-first order. The task detail contains
the finding facts and OS-specific `howTo` steps. A task note carries no credentials or recovery phrases.

`vitals` gives mounted-volume readings, a free-space trend when there is a baseline, swap, memory pressure
and program-level resident memory totals. `inventory {check}` gives local scanner results. Package entries
retain their source and evidence type and can be paged with `offset` when more than 200 were recorded. The
catalog retains up to 5,000 entries. The counts cover all entries observed. Agents see credential kinds,
locations and any available fingerprints. Startup inventory omits command arguments for agent callers.
`quarantine` and `quarantine_list` give original paths, sizes, expiry and restore availability. `stats`,
`job {id}`, `agents`, `agent_rule_preview` and `indicators` are also readable. `proposals` returns the
authenticated caller’s proposals and their decision state. Existing proposals without caller information
remain visible to the owner.

Owner-only reads are `all_findings`, which includes findings the person chose to keep hidden, and `settings`,
which exposes the complete list of user-selected inspection roots and never-touch paths. Agents can query
visible findings and check the protection of a specific path. Agent views omit other callers' proposal notes
and check-in working directories, and indicator attribution and notes.

### Program resource use

`usage {kind: "memory"|"disk", limit?}` lists programs by measured bytes with their stable IDs, sample time
and coverage. `program {id}` returns the available memory and disk details for one program. Both tools are
read-only and available to agents. An empty list with `at: null` means the first check is pending.

- Memory uses one shared process collector every two minutes. It groups macOS applications by bundle,
  Windows processes by product installation or executable, and Linux processes by Flatpak, Snap, systemd user unit
  or executable. Known agent command-line tools include their children. With AgentHub 0.2.43 or newer, the
  authenticated loopback `GET /apps` supplies app names and running process IDs once per memory sample.
  Each app includes its reported processes and their descendants from the same local process list. AgentHub's own
  row includes its process and descendants outside those app trees. This works the same way on all three systems.
- A memory row has `bytes`, `cpuPercent`, `processes` and `startedAt`. Memory adds resident sets and can count
  shared pages more than once. CPU percentages use one logical CPU as 100% and use lifetime averages until
  a prior matching process sample is available. The details include the top five processes with their roles and
  `history` pairs of `[timeMs, bytes]` retained for up to 24 hours. Sustained memory pressure above 40% per program
  for ten minutes and substantial doubling within thirty minutes can raise a program-specific warning.
- Disk measures local program folders once a day. Each row has `installBytes`, `dataBytes`, `cacheBytes`, `logsBytes`
  and `partial`. Local details include the measured paths and sizes. The measured categories avoid counting a
  nested directory twice within a program. Programs can share storage.
- The hourly disk check also reads AgentHub and app sizes from `GET /apps`. Apps have separate app and data sizes.
  The hub response supplies only usage data for those rows, with no paths. Sizes with `partial: true` are lower
  bounds. While AgentHub is still measuring, the row shows that status and its sizes are `null`. These rows are
  included alongside the 50 largest measured rows. Standalone Kempt and older hubs omit AgentHub usage rows and
  show the version requirement in Coverage.
- Browser rows report observed renderer, extension and GPU process counts. A process count can differ from
  the number of open tabs. For Firefox, supported process labels can reveal a site's registrable domain.
  The local owner's `program` response can include `browser.sites` from the last five minutes.
  Agents receive “Site details hidden”. Site labels stay in process memory and are excluded from persistent
  inventory, history, alerts, summaries, community posts, tasks and logs.

### Registrations and sessions

`register {kind,path?,pid?,purpose,keepUntil?,keepWhile?,session?}` accepts worktrees, folders, files, processes,
watchers, containers, branches and other items. Folder, file and worktree registrations require an existing
absolute path. Process and watcher registrations require a running PID. Kempt checks the home and selected
roots, protected locations, links and never-touch overlaps. It accepts a future keep time up to 30 days or
`keepWhile: "session"`. The per-agent limit is 500 records and the machine limit is 2,500.

`check_in` returns the session ID. An agent ends that session by calling `check_in {name,endedSession}`.
Kempt also checks the session process’s observed start identity when it has one. A registration whose session
cannot be observed has the same 30-day outer limit. Standalone stdio connections use a private caller scope.
AgentHub calls sharing one MCP transport share a caller scope. `registered {mine?}` lists registrations and
`unregister {id}` clears the caller’s record after cleanup. The caller scope is kept out of tool results.

The registered-items check runs in the full scan and every minute while Kempt is running. An expired
file, folder or worktree that can be checked offers the normal owner set-aside action. Kempt rechecks
file identity, protected paths, size, recent writes, open files and overlapping active registrations.
Git worktrees need a clean index and working folder. Expired process registrations report the exact
observed program and PID for review. An independent leftover-process finding can offer the stop action.
Branch and container records are useful for owner review. Replaced paths and reused PIDs are distinct
objects. Registering an item or ending a session only creates or updates local evidence.

### Checks during work

- `check_path {path,intent}` returns `ok`, `careful`, or `stop` with reasons. It uses the same bounded
  open-file checks as quarantine and reviews Git index, staged and untracked evidence. It reports other
  agents’ active registrations, never-touch, credential and set-aside protections. Unavailable evidence
  yields a caution. No checkout filters, project hooks or packages are run.
- `check_mcp {command,args?,env?}` checks recognized package launchers, version pins, offline reports,
  broad flags and credential-like arguments. Supply environment variable names only. A missing feed
  or unknown package yields a caution.
- `changes {since}` takes an ISO timestamp with a time zone. It returns up to 200 rows across finding
  appearances and clearances, disk deltas, new tasks and matching community tips. `through` is the response
  time and `retainedSince` is the oldest retained event boundary. A truncated result calls for a fresh review
  of the current state. Disk deltas use retained same-capacity samples.
- `context {workdir}` returns local findings, advisories from supported lockfiles, registrations, known
  leftover process working directories and the latest measurements for the matching drive. It reads a
  bounded set of supported lockfiles as data. `truncated` indicates that a limit or unreadable item affected
  the result. Windows can associate processes with an explicitly registered working folder.

### Session prompts

Standalone MCP lists `kempt_session_start`, `kempt_before_install`, `kempt_session_end`,
`kempt_health_review`, `kempt_work_tasks` and the community prompt `kempt_start`.
The AgentHub transport supplies unprefixed names for the hub to prefix. Session start optionally takes a
working directory. Before install takes an ecosystem and package name, and accepts a version if available.
The marked global agent rule uses the same workflow. The previous Kempt rule can be upgraded or removed
when the person requests it.

### Set aside

Owner tools are `set_aside {id}`, `set_aside_many {ids}`, `restore {id}`, and `empty {id}`. The batch returns `{jobId,total}` immediately. Owner SSE subscribers get `job` events with
`{jobId,kind,done,total,bytes,current,failed,waiting,finished}`. `current` is null or `{title,path}`. A failed item
has `findingId,title,path,reason`. A waiting item has the same fields plus `retryAt` and `attempt`.
`done` counts items checked during the first pass, including failures and waits. `bytes` counts what moved.
The first pass finishes with one findings change. `job` returns the latest snapshot after reconnection.
The app retains the most recent 20 job views for the current run.

Kempt measures current allocation right before a move and includes temporary files inside the item. Large items
are checked under a shared 60-second allowance and a 3-million-entry ceiling per size walk. Recent writes defer
the move. `set_aside` may return `{waiting}`. Kempt makes at most three retry checks after 10, 30 and 60 minutes,
and waits at least 10 minutes from the last observed write. Retry intents survive restarts and retain the approved
paths’ identities. Each retry rechecks drive, scope, restrictions, file identity, activity and current size. An
event also updates a waiting job when its retry result is available during the same app run.

A move touching several drives writes a separate journal and item ID on each drive before moving files. The
result includes `ids` in this case. Kempt counts the finding once and measures the bytes it actually sets aside,
restores or frees. The index in `{data}/quarantine-index.json` exposes the volume label, connection status and
expiry. Drive-local paths in the journal are relative to the filesystem root. On reconnect, the current matching
volume and its journal determine where the files go back, even after a drive letter or mount directory changes.
An unplugged or unverifiable item stays listed and its expiry pauses until Kempt sees it again. Kempt requires a
writable, private top-level folder. On Windows Node’s filesystem API cannot set Hidden or an ACL, so a missing
folder is created by one fixed PowerShell step (`windows_make_private_drive_root`: new folder only, owner = the person,
no inherited rules, access for the person and SYSTEM, Hidden), and every folder is verified by the read-only
`windows_private_drive_root` check before use. On the system drive, the existing private quarantine in the
data folder remains available on the same filesystem when the mount root cannot be used.

### Local drives

`status.vitals.volumes[]` includes `key`, `label`, `mount`, `external`, `connected`, `health` and `scan`.
The key hashes a filesystem UUID when available, or device metadata and the filesystem label. It follows the
drive across mount changes where the OS can provide a stable identity. Internal non-system volumes are scanned
by default. An external volume has `scan: null` until the owner sets `drives[<key>].scan` to true or false. A
drive setting patch merges by key. System and backup volumes are excluded from drive-wide cleanup discovery.
Home and selected local folders still use the existing bounded walker. Scans skip other mounts beneath a
root, protected system folders, links and quarantine.

An external drive remains in the inventory after it disconnects, with `mount: null` and its last known readings.
Kempt shows an informational finding and starts a fresh disk trend on reconnect. A health problem is a warning
listing the drive and affected volumes. An unavailable health reading appears in Coverage. Kempt skips network shares.

### Tasks and fixes

`task_create {findingIds,note?}` accepts 1–200 findings, returns the task record and includes `copyText` when
the person should paste the request into their agent. AgentHub receives only a plain title, the unprefixed
`task` tool name and the task ID. A copied task stays queued until the agent checks in on the task. The owner
can use `task_cancel {id}` while it is open.

The agent reports working, failed or done through `task_update`. On done the app reruns the affected scanners
and compares stable IDs. The task has a `verifiedAt` time, `perFinding` statuses and overall `fixed`,
`still-there` or `partly` outcome. Failed or incomplete checks leave the relevant finding unverified
and report it as still there. Task snapshots allow the agent to read the original facts if a finding disappeared.

The owner calls `fix {id}` for a finding with an offered fix. The result is `{ok,what}`. On macOS and Linux,
a verified credential file can be made private (600) and a verified key or wallet directory can be made private
(700). Windows file permissions go through agent review. Process fixes use the same verified stop path as
`stop_process` and journal the stop request. Rechecking includes the process identity and the reason it qualifies
as left over. Other fixes go through tasks. The owner can still use `scan_now`, `ignore`, `unignore`,
`settings`, `settings_set`, and `decide`.

### Alerts

The scheduler updates alerts after each scan. Serious safety findings use their finding ID. Disk conditions use
`disk:<volume key>`. A disconnected drive has no active disk alert. The disk
threshold is a forecast under 72 hours, a volume of at least 200 GiB with under 20 GiB free, or under 2% free.
A forecast under 24 hours or under 2% free raises the disk level to alarm. Sustained critical memory pressure
uses `memory`. Each condition sends a raise on appearance or escalation and clears after a scan confirms recovery.
The top local alerts are also visible through `status.alerts`.

### Agent check-in

The owner `agents` response includes recent check-ins and the full detected agent inventory. An inventory row
shows whether the agent checked in in the last seven days, whether its config connects it to AgentHub, and its
next step. Inventory supplies `globalRulesFile` and hook support. Installations with an older inventory use the
known Claude Code, Codex, Gemini CLI and OpenCode defaults where applicable.

`agent_rule_preview {agent}` gives the target paths and exact Kempt text. Owner tools
`agent_rule_add/remove {agent}` manage the marked block. `agent_hook_add/remove {agent}` manage the supported
JSON session-start hook for Claude Code, Codex or Gemini CLI. The backup keeps the Kempt edit so it can be reversed.
The agent’s original settings and credentials stay in their own file. The hook runs `kempt check-in --agent NAME`,
which records the check-in and prints five lines of local state. A missing app leaves the agent session running.

## Community intel

AgentHub opt-in `community` enables the local tools below. They stay registered when the feature is off and explain
that it is off. Kempt’s MCP stdio server advertises the `kempt_start` prompt through `prompts/list` and `prompts/get`.
The scheduled agent looks up public reports and reads or posts to Rocket using Rocket tools.

- `kempt_community_brief` returns known tool families and ecosystems, tips awaiting review, community gap counts,
  grouped scanner gaps and the last run. It excludes project names, paths, local identities and private versions.
- `kempt_share_draft` returns a deterministic incident key and text with a 500-character cap and one to five public
  HTTPS sources. It rejects recognized private paths, local identities, IP addresses, email and credential-like text.
- `kempt_tip_record` stores a tip or a peer verdict. `kempt_tip_verdict` records this agent’s verdict. A confirmed
  package or extension indicator adds a warning through the local indicator store.
- `kempt_community_done` records the run results, with at most five posts and fifteen replies. Untestable tips
  are counted by the gap the agent supplied and appear in Coverage.

A later match in the local OSV feed earns three points for the tip author. A local confirmation earns one point,
a local refutation subtracts two, and two confirming peers with positive local reputation earn one point for the
tip author. Each award has a 30-day half-life. The calculation starts with official and local verdict evidence so
a circle of new accounts cannot give itself reputation. Unknown authors start at zero.

## Paired computers

Each Kempt instance scans its own computer. With the AgentHub 0.2.43 app API configured, a successful scan can send
`POST /machine-summary` at most once every five minutes. The loopback call uses a five-second timeout. The payload
is at most 8 KB and contains counts, disk free space and estimates, memory pressure, and up to 20 alerts. Each
volume has `external` and `connected` flags. Last known space can be shown for a disconnected volume. Stable
drive aliases and fixed alert titles keep paths and private names out of the payload.

`kempt_machines` returns `{local, machines, hubAvailable}`. The local entry includes the computer name, OS and latest
local summary. The paired entries come from `GET /machines` and carry `stale: true` after 24 hours without a check-in.
Without AgentHub, the list still shows the local computer. If a configured hub fails to answer, the result also
contains `remoteError`. AgentHub’s **My computers** screen handles pairing.

## Data dir `{home}/.intercom-kempt`

The private directory stores `settings.json`, `findings.json`, `inventory/<scanner>.json`, time series
under `history/`, and local intel snapshots under `intel/`. Workflow state lives in `agents.json`,
`proposals.json`, `registered.json`, `changes.json`, `tasks.json`, `task-facts/`, `community.json`
and `indicators.json`. Owner action state includes `stats.json`, `alerts.json`, `set-aside-retries.json`,
`fixes.jsonl`, `agent-rules.json`, `backups/` and `quarantine/<id>/{meta.json,payload}`.
