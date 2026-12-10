// OS facts and the ONLY way Kempt runs external programs: a fixed list of read-only commands, no shell, hard timeout.
import { execFile } from 'node:child_process';
import { homedir, platform as osPlatform } from 'node:os';
import { join, win32 } from 'node:path';
import { existsSync } from 'node:fs';

export function platformInfo(env = process.env, os = osPlatform(), home = homedir()) {
  const p = { os, home };
  if (os === 'win32') {
    p.appData = env.APPDATA || join(home, 'AppData', 'Roaming');
    p.localAppData = env.LOCALAPPDATA || join(home, 'AppData', 'Local');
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
  return p;
}

const sys32 = () => win32.join(process.env.SystemRoot || 'C:\\Windows', 'System32');
const winExe = name => win32.join(sys32(), name);
const absolutePosixPath = value => /^\/[^\0]{1,4095}$/u.test(value);
const ps = () => win32.join(sys32(), 'WindowsPowerShell', 'v1.0', 'powershell.exe');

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
        if (++$count -gt 250000) { exit 1 }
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

/**
 * Read-only commands Kempt may run. Key -> resolver(args) returning [file, args] or null when the args are not allowed.
 * Each entry documents why it is read-only. Never add a command that can change state.
 */
export const READ_ONLY_COMMANDS = {
  // POSIX process list (ps is read-only).
  ps: args => osPlatform() !== 'win32' && args.every(a => /^[-a-zA-Z0-9,=%:_ ]{1,200}$/u.test(a)) ? ['/bin/ps', args] : null,
  // macOS memory pressure / vm statistics (read-only reporters).
  vm_stat: args => osPlatform() === 'darwin' && args.length === 0 ? ['/usr/bin/vm_stat', []] : null,
  // With no arguments mount only lists the mounted filesystems and their flags.
  mount: args => osPlatform() === 'darwin' && args.length === 0 ? ['/sbin/mount', []] : null,
  memory_pressure: args => osPlatform() === 'darwin' && args.length === 0 ? ['/usr/bin/memory_pressure', []] : null,
  sysctl: args => osPlatform() === 'darwin' && args.every(a => /^(-n|[a-z0-9_.]{1,64})$/u.test(a)) ? ['/usr/sbin/sysctl', args] : null,
  // Read open-file records, with a fixed query for a PID's cwd or a filesystem path.
  lsof: args => osPlatform() !== 'win32' && (
    (args.length === 6 && args[0] === '-a' && args[1] === '-d' && args[2] === 'cwd' && args[3] === '-p' &&
      /^[1-9][0-9]{0,9}$/u.test(args[4]) && args[5] === '-Fn') ||
    (args.length === 4 && args[0] === '-nP' && args[1] === '-Fpc' && args[2] === '+D' && absolutePosixPath(args[3])) ||
    (args.length === 4 && args[0] === '-nP' && args[1] === '-Fpc' && args[2] === '--' && absolutePosixPath(args[3]))
  ) ? [existsSync('/usr/sbin/lsof') ? '/usr/sbin/lsof' : '/usr/bin/lsof', args] : null,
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
  // Fixed, reviewed PowerShell snippets by name (see PS_SNIPPETS). No caller-provided script text.
  powershell: args => osPlatform() === 'win32' && args.length === 1 && Object.hasOwn(PS_SNIPPETS, args[0])
    ? [ps(), ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', PS_SNIPPETS[args[0]]]] : null,
};

/** Reviewed read-only PowerShell snippets. Each prints JSON. */
export const PS_SNIPPETS = {
  memory: "$o=Get-CimInstance Win32_OperatingSystem; $p=Get-CimInstance Win32_PageFileUsage; $m=Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory -ErrorAction SilentlyContinue; [pscustomobject]@{total=[int64]$o.TotalVisibleMemorySize*1024; free=[int64]$o.FreePhysicalMemory*1024; commitTotal=[int64]$o.TotalVirtualMemorySize*1024; commitFree=[int64]$o.FreeVirtualMemory*1024; pageFileUsedMB=($p|Measure-Object CurrentUsage -Sum).Sum; pageFileMB=($p|Measure-Object AllocatedBaseSize -Sum).Sum; pagesPerSec=$m.PagesPersec} | ConvertTo-Json -Compress",
  processes: "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,@{n='CreationDate';e={if($_.CreationDate){$_.CreationDate.ToUniversalTime().ToString('o')}}},WorkingSetSize,KernelModeTime,UserModeTime,CommandLine | ConvertTo-Json -Compress -Depth 2",
  volumes: "Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2 OR DriveType=3' | Select-Object DeviceID,Size,FreeSpace,VolumeName | ConvertTo-Json -Compress",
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
  return new Promise(done => {
    execFile(file, argv, { timeout, maxBuffer, windowsHide: true, signal, encoding: 'utf8', env: { ...process.env, LC_ALL: 'C', LANG: 'C' } },
      (error, stdout, stderr) => done({ code: error ? (typeof error.code === 'number' ? error.code : -1) : 0, stdout: stdout ?? '', stderr: stderr ?? '', error: typeof error?.code === 'string' ? error.code : undefined }));
  });
}
