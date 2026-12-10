// OS facts and the ONLY way Kempt runs external programs: a fixed list of read-only commands, no shell, hard timeout.
import { execFile } from 'node:child_process';
import { homedir, platform as osPlatform } from 'node:os';
import { join, win32 } from 'node:path';
import { existsSync } from 'node:fs';

export function platformInfo(env = process.env, os = osPlatform(), home = homedir()) {
  const p = { os, home };
  if (os === 'win32') {
    const joinHome = home.startsWith('/') ? join : win32.join;
    p.appData = env.APPDATA || joinHome(home, 'AppData', 'Roaming');
    p.localAppData = env.LOCALAPPDATA || joinHome(home, 'AppData', 'Local');
    p.localLowAppData = joinHome(home, 'AppData', 'LocalLow');
    p.programData = env.ProgramData || 'C:\\ProgramData';
    p.systemRoot = env.SystemRoot || 'C:\\Windows';
    p.programFiles = [env.ProgramFiles, env['ProgramFiles(x86)'], env.ProgramW6432].filter(Boolean);
    p.xdgConfig = p.appData; p.xdgCache = p.localAppData; p.xdgData = p.localAppData; p.xdgState = p.localAppData;
  } else if (os === 'darwin') {
    p.appSupport = join(home, 'Library', 'Application Support');
    p.caches = join(home, 'Library', 'Caches');
    p.xdgConfig = env.XDG_CONFIG_HOME || join(home, '.config');
    p.xdgCache = env.XDG_CACHE_HOME || join(home, '.cache');
    p.xdgData = env.XDG_DATA_HOME || join(home, '.local', 'share');
    p.xdgState = env.XDG_STATE_HOME || join(home, '.local', 'state');
  } else {
    p.xdgConfig = env.XDG_CONFIG_HOME || join(home, '.config');
    p.xdgCache = env.XDG_CACHE_HOME || join(home, '.cache');
    p.xdgData = env.XDG_DATA_HOME || join(home, '.local', 'share');
    p.xdgState = env.XDG_STATE_HOME || join(home, '.local', 'state');
  }
  if (env.CODEX_HOME) p.codexHome = env.CODEX_HOME;
  return p;
}

const sys32 = () => win32.join(process.env.SystemRoot || 'C:\\Windows', 'System32');
const winExe = name => win32.join(sys32(), name);
const absolutePosixPath = value => /^\/[^\0]{1,4095}$/u.test(value);
const ps = () => win32.join(sys32(), 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const smartctlPaths = ['/usr/sbin/smartctl', '/sbin/smartctl', '/usr/bin/smartctl'];

function windowsOpenFiles(args) {
  const [path] = args;
  if (osPlatform() !== 'win32' || args.length !== 1 || typeof path !== 'string' ||
      !/^[A-Za-z]:\\[^<>:"|?*\x00-\x1f]{1,4093}$/u.test(path)) return null;
  // Encode the literal path separately so it cannot change the fixed script.
  const literal = Buffer.from(path, 'utf16le').toString('base64');
  const script = `
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$paths = [Collections.Generic.Stack[string]]::new()
$paths.Push([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('${literal}')))
$count = 1
try {
  while ($paths.Count -gt 0) {
    $item = $paths.Pop()
    $attrs = [IO.File]::GetAttributes($item)
    if ($attrs -band [IO.FileAttributes]::ReparsePoint) { exit 1 }
    if ($attrs -band [IO.FileAttributes]::Directory) {
      foreach ($child in [IO.Directory]::EnumerateFileSystemEntries($item)) {
        if (++$count -gt 3000000) { exit 1 }
        $paths.Push($child)
      }
    } else {
      [IO.File]::Open($item, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None).Dispose()
    }
  }
} catch {
  # Windows sharing and lock violations.
  $code = $_.Exception.GetBaseException().HResult -band 65535
  if ($code -ne 32 -and $code -ne 33) { exit 1 }
  [Console]::WriteLine('busy')
  exit 0
}
[Console]::WriteLine('clear')
`;
  const encoded = Buffer.from(script, 'utf16le').toString('base64');
  return encoded.length < 30_000 ? [ps(), ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded]] : null;
}

const gitQueries = {
  index: ['ls-files', '--cached', '--stage', '--debug', '-z', '--'],
  untracked: ['ls-files', '--others', '--exclude-standard', '-z', '--'],
  staged: ['diff-index', '--cached', '--quiet', '--no-ext-diff', '--no-textconv', '--ignore-submodules=all', 'HEAD', '--'],
};

function gitRead(args) {
  const [dir, query] = args;
  const windows = osPlatform() === 'win32';
  if (args.length !== 2 || typeof dir !== 'string' || (windows ? !/^[A-Za-z]:\\[^\x00-\x1f]*$/u.test(dir) : !absolutePosixPath(dir)) ||
      !Object.hasOwn(gitQueries, query)) return null;
  const file = windows
    ? [process.env.ProgramFiles, process.env['ProgramFiles(x86)'], 'C:\\Program Files'].filter(Boolean)
      .map(root => win32.join(root, 'Git', 'cmd', 'git.exe')).find(existsSync)
    : ['/usr/bin/git', '/opt/homebrew/bin/git', '/usr/local/bin/git'].find(existsSync);
  if (!file) return null;
  // Only list index/untracked metadata or compare the index to HEAD. No checkout, filters, hooks or fetch.
  return [file, ['--no-pager', '--no-optional-locks', '-C', dir, '--work-tree=' + dir, '-c', 'core.fsmonitor=false', '-c', 'core.untrackedCache=false',
    '-c', 'core.hooksPath=' + (windows ? 'NUL' : '/dev/null'), '-c', 'protocol.allow=never', ...gitQueries[query]]];
}

const windowsDriveRootPath = path => typeof path === 'string' && path.length <= 4096 &&
  /^[A-Za-z]:\\(?:[^<>:"|?*\\\x00-\x1f]+\\)*\.kempt-quarantine$/u.test(path) &&
  !path.split('\\').some(part => part === '.' || part === '..');

// Creates exactly one new `<drive top>\.kempt-quarantine` folder: owned by the current user, access only for the user
// and SYSTEM (no inherited rules), Hidden. Refuses when anything already exists there; the read-only check above then
// verifies the result before Kempt moves anything into it.
function windowsMakePrivateDriveRoot(args) {
  const [path] = args;
  if (osPlatform() !== 'win32' || args.length !== 1 || !windowsDriveRootPath(path)) return null;
  const literal = Buffer.from(path, 'utf16le').toString('base64');
  const script = `
$ErrorActionPreference = 'Stop'
$path = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('${literal}'))
if (Test-Path -LiteralPath $path) { exit 3 }
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$security = New-Object Security.AccessControl.DirectorySecurity
$security.SetOwner($sid)
$security.SetAccessRuleProtection($true, $false)
foreach ($who in @($sid, (New-Object Security.Principal.SecurityIdentifier 'S-1-5-18'))) {
  $security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($who, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
}
$item = [IO.Directory]::CreateDirectory($path, $security)
$item.Attributes = $item.Attributes -bor [IO.FileAttributes]::Hidden
[Console]::WriteLine('created')
`;
  return [ps(), ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')]];
}

function windowsPrivateDriveRoot(args) {
  const [path] = args;
  if (osPlatform() !== 'win32' || args.length !== 1 || !windowsDriveRootPath(path)) return null;
  const literal = Buffer.from(path, 'utf16le').toString('base64');
  // Inspect the attributes and ACL without writing. Decode the path as data.
  const script = `
$ErrorActionPreference = 'Stop'
$path = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('${literal}'))
$item = Get-Item -LiteralPath $path -Force
if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    !($item.Attributes -band [IO.FileAttributes]::Hidden)) { exit 1 }
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$acl = Get-Acl -LiteralPath $item.FullName
if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $sid) { exit 1 }
foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
  if ($rule.AccessControlType -eq 'Allow' -and
      $rule.IdentityReference.Value -notin @($sid,'S-1-5-18','S-1-5-32-544')) { exit 1 }
}
[Console]::WriteLine('private')
`;
  return [ps(), ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')]];
}

/**
 * Read-only commands Kempt may run. Key -> resolver(args) returning [file, args] or null when the args are not allowed.
 * Each entry documents why it is read-only. Never add a command that can change state.
 */
export const READ_ONLY_COMMANDS = {
  git_read: gitRead,
  // POSIX process list (ps is read-only).
  ps: args => osPlatform() !== 'win32' && args.every(a => /^[-a-zA-Z0-9,=%:_ ]{1,200}$/u.test(a)) ? ['/bin/ps', args] : null,
  // macOS memory pressure / vm statistics (read-only reporters).
  vm_stat: args => osPlatform() === 'darwin' && args.length === 0 ? ['/usr/bin/vm_stat', []] : null,
  // With no arguments mount only lists the mounted filesystems and their flags.
  mount: args => osPlatform() === 'darwin' && args.length === 0 ? ['/sbin/mount', []] : null,
  // diskutil info (and APFS inventory) only reports disk and filesystem metadata.
  diskutil: args => osPlatform() === 'darwin' && args.length === 3 &&
    (args[0] === 'info' && args[1] === '-plist' && /^\/dev\/disk\d+(?:s\d+){0,3}$/u.test(args[2]) ||
     args[0] === 'apfs' && args[1] === 'list' && args[2] === '-plist') ? ['/usr/sbin/diskutil', args] : null,
  // lsblk reads local kernel/udev block-device metadata using fixed columns.
  lsblk: args => osPlatform() === 'linux' && args.length === 0
    ? ['/usr/bin/lsblk', ['--json', '--list', '--output', 'NAME,PATH,PKNAME,TYPE,MAJ:MIN,UUID,LABEL,MODEL,RM,HOTPLUG,TRAN,RO']] : null,
  // SMART health status only, no tests or write operations. Avoid waking a sleeping drive.
  smartctl: args => {
    if (osPlatform() !== 'linux' || args.length !== 2 || args[0] !== '-H' ||
        !/^\/dev\/(?:sd[a-z]+|nvme\d+n\d+|hd[a-z]+)$/u.test(args[1])) return null;
    const file = smartctlPaths.find(path => existsSync(path));
    return file ? [file, ['-H', '-n', 'standby', args[1]]] : null;
  },
  memory_pressure: args => osPlatform() === 'darwin' && args.length === 0 ? ['/usr/bin/memory_pressure', []] : null,
  sysctl: args => osPlatform() === 'darwin' && args.every(a => /^(-n|[a-z0-9_.]{1,64})$/u.test(a)) ? ['/usr/sbin/sysctl', args] : null,
  // Read open-file records, with fixed queries for cwd, filesystem paths or Ollama TCP listeners.
  lsof: args => osPlatform() !== 'win32' && (
    (osPlatform() === 'darwin' && args.length === 7 && args.join(' ') === '-nP -a -c ollama -iTCP -sTCP:LISTEN -Fpcn') ||
    (args.length === 6 && args[0] === '-a' && args[1] === '-d' && args[2] === 'cwd' && args[3] === '-p' &&
      /^[1-9][0-9]{0,9}$/u.test(args[4]) && args[5] === '-Fn') ||
    (args.length === 4 && args[0] === '-nP' && args[1] === '-Fpc' && args[2] === '+D' && absolutePosixPath(args[3])) ||
    (args.length === 4 && args[0] === '-nP' && args[1] === '-Fpc' && args[2] === '--' && absolutePosixPath(args[3]))
  ) ? [existsSync('/usr/sbin/lsof') ? '/usr/sbin/lsof' : '/usr/bin/lsof', args] : null,
  // ss only lists listening TCP sockets and their visible owners, with numeric addresses.
  ollama_sockets: args => osPlatform() === 'linux' && args.length === 0
    ? [existsSync('/usr/bin/ss') ? '/usr/bin/ss' : '/usr/sbin/ss', ['-H', '-ltnp']] : null,
  // macOS USB device registry (read-only listing; used only for hardware-wallet vendor ids).
  ioreg: args => osPlatform() === 'darwin' && args.join(' ') === '-p IOUSB -l -w0' ? ['/usr/sbin/ioreg', args] : null,
  // Linux user crontab listing; macOS launchctl list (read-only).
  crontab: args => osPlatform() !== 'win32' && args.length === 1 && args[0] === '-l' ? ['/usr/bin/crontab', ['-l']] : null,
  launchctl: args => osPlatform() === 'darwin' && args.length === 1 && args[0] === 'list' ? ['/bin/launchctl', ['list']] : null,
  systemctl_user: args => osPlatform() === 'linux' && args.every(a => /^(list-unit-files|list-units|--user|--no-pager|--plain|--no-legend|--all|--type=(service|timer)|--output=json)$/u.test(a))
    ? ['/usr/bin/systemctl', ['--user', ...args]] : null,
  // Linux distribution package DBs (query only).
  dpkg_query: args => osPlatform() === 'linux' && args.length === 2 && args[0] === '-W' && /^-f=[^\0]{1,200}$/u.test(args[1]) ? ['/usr/bin/dpkg-query', args] : null,
  rpm: args => osPlatform() === 'linux' && args.length === 2 && args[0] === '-qa' && /^--qf=[^\0]{1,200}$/u.test(args[1]) ? ['/usr/bin/rpm', args] : null,
  // Windows: tasklist (CSV), schtasks query, reg query (HKCU/HKLM Run keys and Uninstall), PowerShell with fixed scripts only.
  tasklist: args => osPlatform() === 'win32' && args.every(a => /^(\/fo|csv|\/nh|\/v)$/iu.test(a)) ? [winExe('tasklist.exe'), args] : null,
  schtasks: args => osPlatform() === 'win32' && args.every(a => /^(\/query|\/fo|csv|\/v|\/nh)$/iu.test(a)) ? [winExe('schtasks.exe'), args] : null,
  reg_query: args => osPlatform() === 'win32' && args.length >= 1 && /^(HKCU|HKLM|HKEY_CURRENT_USER|HKEY_LOCAL_MACHINE)\\[^\0"]{1,300}$/u.test(args[0]) &&
    args.slice(1).every(a => /^(\/s|\/v|\/ve|[A-Za-z0-9 ._-]{1,100})$/u.test(a)) ? [winExe('reg.exe'), ['query', ...args]] : null,
  // Checks file sharing by opening files for exclusive read access and closing immediately.
  windows_open_files: windowsOpenFiles,
  windows_private_drive_root: windowsPrivateDriveRoot,
  windows_make_private_drive_root: windowsMakePrivateDriveRoot,
  // Fixed, reviewed PowerShell snippets by name (see PS_SNIPPETS). No caller-provided script text.
  powershell: args => osPlatform() === 'win32' && args.length === 1 && Object.hasOwn(PS_SNIPPETS, args[0])
    ? [ps(), ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', PS_SNIPPETS[args[0]]]] : null,
};

/** Reviewed read-only PowerShell snippets. Each prints JSON. */
export const PS_SNIPPETS = {
  ollama_sockets: "$p=@(Get-Process -Name ollama -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id); if($p.Count){ Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $p -contains $_.OwningProcess } | Select-Object LocalAddress,LocalPort,OwningProcess | ConvertTo-Json -Compress }",
  memory_users: "Get-Process | Select-Object Name,WorkingSet64 | ConvertTo-Json -Compress",
  memory: "$o=Get-CimInstance Win32_OperatingSystem; $p=Get-CimInstance Win32_PageFileUsage; $m=Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory -ErrorAction SilentlyContinue; [pscustomobject]@{total=[int64]$o.TotalVisibleMemorySize*1024; free=[int64]$o.FreePhysicalMemory*1024; commitTotal=[int64]$o.TotalVirtualMemorySize*1024; commitFree=[int64]$o.FreeVirtualMemory*1024; pageFileUsedMB=($p|Measure-Object CurrentUsage -Sum).Sum; pageFileMB=($p|Measure-Object AllocatedBaseSize -Sum).Sum; pagesPerSec=$m.PagesPersec} | ConvertTo-Json -Compress",
  processes: "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,@{n='CreationDate';e={if($_.CreationDate){$_.CreationDate.ToUniversalTime().ToString('o')}}},WorkingSetSize,KernelModeTime,UserModeTime,CommandLine | ConvertTo-Json -Compress -Depth 2",
  volumes: `$partitions=@(Get-Partition -ErrorAction SilentlyContinue)
$disks=@(Get-Disk -ErrorAction SilentlyContinue)
try { $mounted=@(Get-CimInstance Win32_Volume -Filter 'DriveType=2 OR DriveType=3' -ErrorAction Stop) }
catch { $mounted=@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2 OR DriveType=3' -ErrorAction Stop) }
$mounted | ForEach-Object {
  $id=$_.DeviceID; $letter=$_.DriveLetter; $uuid=$id
  if($id -match '^[A-Za-z]:$'){ $letter=$id; $uuid=$null }
  $p=$partitions | Where-Object { $_.AccessPaths -contains $id } | Select-Object -First 1
  if(!$p -and $letter){ $p=$partitions | Where-Object DriveLetter -eq $letter[0] | Select-Object -First 1 }
  $d=$disks | Where-Object Number -eq $p.DiskNumber | Select-Object -First 1
  [pscustomobject]@{DeviceID=$letter; Mounts=@($p.AccessPaths)+@($_.Name); DriveType=$_.DriveType;
    Size=$(if($_.Capacity){$_.Capacity}else{$_.Size}); FreeSpace=$_.FreeSpace;
    VolumeName=$(if($_.Label){$_.Label}else{$_.VolumeName}); VolumeSerialNumber=$(if($_.SerialNumber){$_.SerialNumber}else{$_.VolumeSerialNumber});
    VolumeId=$uuid; SystemVolume=$_.SystemVolume; BootVolume=$_.BootVolume;
    DiskNumber=$p.DiskNumber; PartitionNumber=$p.PartitionNumber; DiskId=$d.UniqueId; Model=$d.FriendlyName; BusType=[string]$d.BusType;
    HealthStatus=[string]$d.HealthStatus; IsReadOnly=($d.IsReadOnly -or $p.IsReadOnly)}
} | ConvertTo-Json -Compress`,
  // Storage subsystem health metadata only.
  physical_disks: `Get-PhysicalDisk -ErrorAction Stop | Select-Object DeviceId,UniqueId,FriendlyName,
    @{n='HealthStatus';e={[string]$_.HealthStatus}}, @{n='OperationalStatus';e={@($_.OperationalStatus | ForEach-Object {[string]$_})}},
    @{n='MediaType';e={[string]$_.MediaType}}, @{n='BusType';e={[string]$_.BusType}} | ConvertTo-Json -Compress`,
  apps: "$k='HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'; Get-ItemProperty $k -ErrorAction SilentlyContinue | Where-Object DisplayName | Select-Object DisplayName,DisplayVersion,Publisher,InstallLocation | ConvertTo-Json -Compress",
  usb: "Get-CimInstance Win32_PnPEntity | Where-Object { $_.DeviceID -like 'USB\\VID_*' } | Select-Object Name,DeviceID | ConvertTo-Json -Compress",
  startup: "Get-CimInstance Win32_StartupCommand | Select-Object Name,Command,Location,User | ConvertTo-Json -Compress",
};

/** Run one whitelisted read-only command. Never throws for a non-zero exit; throws for a command that is not allowed. */
export function run(name, args = [], { timeout = 20_000, maxBuffer = 16 << 20, signal } = {}) {
  const resolve = READ_ONLY_COMMANDS[name];
  const resolved = resolve && resolve(args);
  if (!resolved) return Promise.reject(Object.assign(new Error('Command not allowed: ' + name), { code: 'not_allowed' }));
  const [file, argv] = resolved;
  const env = { ...process.env, LC_ALL: 'C', LANG: 'C' };
  if (name === 'git_read') {
    for (const key of Object.keys(env)) if (/^GIT_/iu.test(key)) delete env[key];
    Object.assign(env, { GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: osPlatform() === 'win32' ? 'NUL' : '/dev/null',
      GIT_NO_LAZY_FETCH: '1', GIT_TERMINAL_PROMPT: '0', GIT_ALLOW_PROTOCOL: '' });
  }
  return new Promise(done => {
    execFile(file, argv, { timeout, maxBuffer, windowsHide: true, signal, encoding: 'utf8', env },
      (error, stdout, stderr) => done({ code: error ? (typeof error.code === 'number' ? error.code : -1) : 0, stdout: stdout ?? '', stderr: stderr ?? '', error: typeof error?.code === 'string' ? error.code : undefined }));
  });
}
