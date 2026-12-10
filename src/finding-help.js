// Technical steps for an agent, derived from local evidence and the operating system.
const argument = (value, os) => os === 'win32'
  ? "'" + String(value).replaceAll("'", "''") + "'"
  : "'" + String(value).replaceAll("'", "'\\''") + "'";

const startup = {
  'Launch agent': (e, os) => e.scope === 'user'
    ? 'For this user’s launch agent, use `launchctl bootout gui/$(id -u) ' + argument(e.file, os) + '` after the owner confirms the job. Preserve the plist outside LaunchAgents so it does not load at the next login.'
    : 'Review the plist and its launchd domain with the administrator. Back up the plist and disable the job in that domain after approval.',
  Autostart: () => 'Use the desktop’s Startup Applications controls to disable the named entry. Preserve the original desktop entry.',
  'systemd user unit': (e, os) => 'Confirm the unit name, then run `systemctl --user disable --now ' + argument(e.label, os) + '`. Preserve the original unit file.',
  cron: e => 'Use `crontab -l` to locate ' + e.file + ', then use `crontab -e` to disable that entry. Preserve a safe copy of the previous schedule without copying credentials.',
  'Run key': e => 'Disable the named item in Task Manager → Startup apps. If it is absent there, confirm the exact registry key and value in the finding before disabling it with the owner’s approval.',
  'Startup folder': () => 'Disable the item in Task Manager → Startup apps, or ask the owner to move the exact shortcut to a private folder for safekeeping.',
  'Scheduled task': (e, os) => 'Confirm the path and use `schtasks /Change /TN ' + argument(e.file, os) + ' /Disable` in PowerShell.',
};

const monitor = {
  darwin: 'Open Activity Monitor → Memory to identify the apps using the most memory.',
  linux: 'Read `free -h` and `ps -eo pid,comm,rss --sort=-rss` to identify memory use.',
  win32: 'Open Task Manager → Processes and sort by Memory.',
};
const disk = {
  darwin: 'Check the drive in System Settings → General → Storage, or use `df -h`.',
  linux: 'Use `df -h` to confirm the affected mount.',
  win32: 'Open Settings → System → Storage to confirm the affected drive.',
};
const propose = 'Use kempt_propose with action "set_aside" and the finding ID so the owner can approve a reversible move.';
const privateFile = 'Do not read, print, copy or move the contents yourself.';

export function findingHelp(finding, os) {
  const { scanner, kind, paths, actions, expert: e } = finding;
  const path = paths[0];
  const target = path && argument(path, os);
  const review = 'Review the named item and the finding’s technical details with the owner.';
  if (actions.some(action => action.id === 'quarantine')) return propose + ' Close any program using the named item first.';

  if (scanner === 'startup') return startup[e.source]?.(e, os) ?? review;
  if (scanner === 'packages' || kind === 'malicious-package' || kind === 'advisory') {
    const fixes = e.fixes?.map(f => f.place + ' — ' + f.fix)
      ?? e.packages?.flatMap(p => p.fixes ?? []).map(f => f.place + ' — ' + f.fix);
    const commands = (fixes?.length ? fixes.slice(0, 10).join('\n') : e.remediation ?? '').slice(0, 1800);
    if (kind === 'malicious-package') {
      return 'Stop using the affected version. Identify the direct dependency or tool that pulled it in. Remove or replace it through the project’s package manager after approval, regenerate its lockfile without running package scripts, then review what the package could access.';
    }
    return 'Inspect the listed version and its dependency chain. Verify the replacement with kempt_check_package. Update the responsible dependency using the existing package manager, regenerate its lockfile and check the change in the project.' +
      (commands ? '\nFor a direct dependency at the named location:\n' + commands : '');
  }

  if (scanner === 'extensions') {
    const page = e.browser === 'Firefox' ? 'about:addons' : e.browser === 'Edge' ? 'edge://extensions' : 'the browser’s Extensions page';
    if (e.editor) return 'In ' + e.editor + ', open Extensions, find the exact ID ' + e.id + ' and compare the reported version. Disable or uninstall it after approval.';
    return 'Open ' + page + ' in ' + (e.browser ?? 'the affected browser') + ' and the named profile. Match extension ID ' +
      (e.id ?? 'from the finding') + '. Review its source and permissions, then disable or remove it after approval.';
  }

  switch (kind) {
    case 'leftover-process':
    case 'watcher':
      return 'Confirm the named program, PID, start time, and whether a project still needs it. ' +
        (actions.some(action => action.id === 'stop') ? 'Ask the owner to use Kempt’s Stop action, which checks the process again before stopping it.'
          : 'Ask the owner to review the running program before stopping it.');
    case 'disk':
      return (disk[os] ?? 'Check free space on the affected drive.') + ' Review Kempt’s space findings for that drive. ' + propose;
    case 'drive-health':
      return 'Help the owner back up the listed volumes now. Verify the backup before recommending replacement of the named drive.';
    case 'drive-disconnected':
      return 'Ask the owner to reconnect the named drive if they want its current space and health checked.';
    case 'memory':
      if (scanner === 'usage') return 'Read this program with kempt_program using the finding’s programId. ' +
        (monitor[os] ?? 'Check the program in the system’s memory monitor.') +
        ' Review its largest processes and recent memory with the owner. Ask them to save their work before closing or restarting the program.';
      return (monitor[os] ?? 'Check which apps are using the most memory.') + ' Ask before closing an app. Give the machine time to settle, then run the memory check again.';
    case 'secret':
      if (scanner === 'agents') return privateFile + ' Have the owner replace the named credential at the provider. Change the named agent or server configuration to use its supported secret store or environment reference.';
      if (e.readableByOthers || e.permissionFix || /chmod 600/u.test(e.remediation ?? '')) {
        const mode = os === 'win32' ? 'Review access in Properties → Security and have the owner restrict it to their account.'
          : 'Ask the owner to make it private in Kempt, or use `chmod 600 ' + target + '` on that exact file after approval.';
        return privateFile + ' ' + mode + (e.provider ? ' Review whether the owner should replace the credential at ' + e.provider + '.' : '');
      }
      if (/ssh-keygen/u.test(e.remediation ?? '')) return privateFile + ' Have the owner run `ssh-keygen -p -f ' + target + '` and enter the new passphrase themselves.';
      return privateFile + ' Have the owner replace the credential at the provider. Change the consumer to use the OS credential store or its supported secret reference. Remove stale copies only through the application or with the owner’s approval.';
    case 'wallet':
      if (e.mode) return privateFile + (os === 'win32' ? ' Review Properties → Security with the owner.'
        : ' Ask the owner to make the named folder private in Kempt, or use `chmod 700 ' + target + '` after approval.');
      return privateFile + ' Have the owner check their wallet and cloud-sync settings. Ask them to review the mentioned chat if one is listed.';
    case 'keystore':
      if (e.permissionFix && os !== 'win32') {
        return privateFile + ' Ask the owner to make the named key file private in Kempt, or use `chmod 600 ' + target + '` after approval. The owner should also review the wallet in its own application.';
      }
      return privateFile + ' The owner should review the wallet in its own application on a trusted device.';
    case 'seed-phrase':
      return privateFile + ' The owner should review the wallet in its own application on a trusted device. They must handle any recovery phrase and approve any wallet changes themselves.';
    case 'mcp-server':
      return 'Inspect the named entry in the exact configuration file using the agent’s supported settings. Check the source, prefer an authenticated HTTPS endpoint, and pin a verified local package version. Ask the owner before changing the entry.';
    case 'agent-hook':
      return 'Review the named hook and event in the named agent configuration without running the hook. Ask the owner before disabling it or changing its command.';
    case 'agent-permission':
      return 'Review the named agent’s approval and tool-access settings. Ask the owner to restore prompts and limit broad permissions to the projects and tools it needs.';
    case 'build-output':
      return e.target ? 'Run `git worktree prune --dry-run --verbose` from the repository root. Confirm it only reports the missing worktree metadata before asking the owner to approve `git worktree prune`.' : review + ' Ask before moving anything.';
    case 'cache':
    case 'log':
    case 'backup':
    case 'agent-history':
    case 'quarantine':
      return 'Check whether the named application still needs the listed paths. Ask the owner before using its cleanup controls. ' + propose;
    case 'extension':
    case 'wallet-extension':
    case 'indicator':
    case 'coverage-gap':
      return review;
    default:
      return review;
  }
}
