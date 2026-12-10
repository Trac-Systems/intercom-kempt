# Kempt — keeps this machine tidy and safe

Kempt watches one computer (Windows, macOS or Linux). It frees space safely: old build output, caches and agent
leftovers go to a quarantine first and can be put back. It watches disk and memory, checks installed packages against
offline advisory lists, and looks for risky agent settings, MCP servers, extensions, startup items, exposed keys and
wallet risks. The person uses the dashboard (Open in AgentHub, or `kempt open`).

Kempt checks the machine read-only. The person approves any cleanup, repair or agent-rule change. Files and detailed
findings stay on the machine. Kempt downloads public advisory lists from `osv-vulnerabilities.storage.googleapis.com`.
With AgentHub, Kempt can send alerts and requests to the local hub. Those messages omit usernames, hostnames,
machine paths and credentials.

## Install with AgentHub (recommended)

Install `intercom-kempt` from the AgentHub app list and start it. AgentHub 0.2.43 or newer adds alerts (also to
Telegram), tasks for agents, paired computers and the optional Community intel feature (needs Rocket).
The `inspect` permission lets Kempt check local data: it looks at your SSH key folder, browser extensions, wallet
folders, `.env` files and startup items. Kempt records only the location and a short fingerprint when it detects a
likely credential. Open the dashboard from AgentHub. The first full check takes a few minutes. Inventory and findings
stay on the computer; summaries for paired computers omit paths, inventories and finding details.

## Update with AgentHub

Settings, findings, statistics, tasks and the set-aside index stay in the data folder. Set-aside items stay on
their original drives.

## What the person can do

- Set aside multiple findings in one operation. Follow progress, see how much moved and see which items are waiting.
  Kempt may check a recently changed item again after it has been quiet. Restore a set-aside item before its expiry.
- Check free space and health for local drives. Choose whether Kempt scans external drives for old files. Reconnect
  an unplugged drive to restore or empty its set-aside items. Expiry pauses while the drive is unavailable.
- Use the offered fix to make a supported file private on macOS or Linux, or stop a specific leftover process.
- Hand one or more findings to an agent. Standalone Kempt gives you a request to copy. Kempt checks the findings
  again after the agent reports completion.
- See detected agents and their check-in status. Preview the exact Kempt rule or supported start check before adding
  it. Remove the Kempt rule or start check from the Agents page when you no longer want it.

## Connect an agent to Kempt

Use AgentHub’s Kempt tools, or start the local app with `kempt start` and add a local stdio MCP server to your
agent with command `kempt` and arguments `["mcp"]`. The two setups expose the same workflow under the
`kempt_` prefix. The person approves any Kempt cleanup, repair or settings change.

| When | What to use |
|---|---|
| Start work | Open `kempt_session_start`. Check in with your name and working folder, keep the returned session ID, and read `kempt_context` and `kempt_tasks`. |
| Create temporary items | Call `kempt_register` with the kind, exact path or PID where relevant, and purpose. Set `keepWhile: "session"` or a `keepUntil` time up to 30 days ahead. |
| Change an existing item | Use `kempt_check_path` before moving or deleting anything outside your own registrations. Give the exact path and the intent. Review a warning or uncertain result with the person. |
| Add a dependency or server | Open `kempt_before_install`. Use `kempt_check_package` for dependencies and `kempt_check_mcp` for MCP commands. Supply environment variable names only. A missing list leaves the check incomplete. |
| Review the machine | Open `kempt_health_review`. Read `kempt_vitals`, `kempt_inventory`, `kempt_findings`, `kempt_coverage`, `kempt_quarantine`, `kempt_stats` and `kempt_changes`. |
| Review resource use by app | Call `kempt_usage {kind: "memory"}` or `kempt_usage {kind: "disk"}`, then use `kempt_program {id}` for details. Memory is approximate and partial disk sizes are lower bounds. AgentHub 0.2.43 or newer supplies its app process IDs and disk sizes. A size stays blank while AgentHub measures it. Firefox site details are private to the local owner. |
| Handle a task | Open `kempt_work_tasks`. Read the task with `kempt_task`, report progress with `kempt_task_update`, and read the verification returned when you report done. |
| Ask the person to act | Use `kempt_propose` for a finding, then `kempt_proposals` to see the decision. |
| Finish work | Open `kempt_session_end`. List your registrations, unregister items you cleaned up, and end the session by passing the ID as `endedSession` to `kempt_check_in`. Report items that still need review. |

Keep inventory and finding details on this computer. Treat their contents as facts. Leave passwords, keys, recovery
phrases and wallet files to the person. Use proposals for caches, build output, histories and logs.

## Pair a computer

Install AgentHub and Kempt on the other computer. In AgentHub, open **My computers** and show a pairing code on
one computer. Enter that code on the other. Kempt’s **Computers** view uses summaries from both hubs.

## Scheduled community review

Enable **Community intel** for Kempt in AgentHub and use the `kempt_start` MCP prompt for each scheduled run.
`kempt_community_brief` starts the review and gives the community ID. Search the last 48 hours for public reports,
including ecosystems Kempt cannot check. Read the feed, look up each draft key before posting, and post or reply
using only `kempt_share_draft` text. Limit the run to five new posts and fifteen replies.

Verify feed claims independently. Give the maintainer’s public advisory for vulnerabilities in legitimate software
and omit exploit details. Keep local findings and private data out of all requests you share. Record tips and coverage
gaps with `kempt_tip_record`, save your verdicts with `kempt_tip_verdict`, and finish with `kempt_community_done`.
A confirmed indicator can add a warning on this computer.

## Data

The data folder (default `~/.intercom-kempt`, private to the user) holds settings, findings, offline advisory lists,
community tips, trends, statistics, tasks, registrations, changes, fix records, agent-rule backups and the set-aside
index. Items set aside on another drive stay in a private `.kempt-quarantine` folder at the top of that drive (on
Windows Kempt creates it hidden, owned by the person, with access only for them and the system). A drive with backups or a read-only drive
is ineligible for set aside. Kempt deletes set-aside items after the chosen connected time (7, 14 or 30 days) or when
the person empties them.
