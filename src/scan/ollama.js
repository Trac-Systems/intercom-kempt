// Report actual listening endpoints through OS socket tables. No request goes to Ollama.
import { isIP } from 'node:net';

const LISTEN_QUERIES = {
  darwin: ['lsof', ['-nP', '-a', '-c', 'ollama', '-iTCP', '-sTCP:LISTEN', '-Fpcn']],
  linux: ['ollama_sockets', []],
  win32: ['powershell', ['ollama_sockets']],
};

function parseEndpoint(text, pid) {
  const match = /^(.*):(\d{1,5})$/u.exec(text);
  const address = match?.[1].replace(/^\[|\]$/gu, '').toLowerCase();
  if (!address || address !== '*' && !isIP(address) || +match[2] < 1 || +match[2] > 65535) return null;
  const normalized = isIP(address) === 6 && !address.includes('%') ? new URL('http://[' + address + ']/').hostname.slice(1, -1) : address;
  return { address: normalized, port: +match[2], pid: +pid || undefined };
}

function listeners(os, text) {
  const result = [];
  if (os === 'win32') {
    try {
      const rows = JSON.parse(text);
      for (const row of Array.isArray(rows) ? rows : [rows]) {
        if (row && typeof row.LocalAddress === 'string') result.push(parseEndpoint(row.LocalAddress + ':' + row.LocalPort, row.OwningProcess));
      }
    } catch { /* no matching rows or invalid output */ }
  } else if (os === 'darwin') {
    let pid, name;
    for (const line of text.split(/\r?\n/u)) {
      if (line.startsWith('p')) { pid = line.slice(1); name = ''; }
      if (line.startsWith('c')) name = line.slice(1);
      if (line.startsWith('n') && /^ollama(?: app)?$/iu.test(name)) result.push(parseEndpoint(line.slice(1), pid));
    }
  } else {
    for (const line of text.split(/\r?\n/u)) {
      const owner = /"ollama",pid=(\d+)\b/u.exec(line);
      if (owner) result.push(parseEndpoint(line.trim().split(/\s+/u)[3] ?? '', owner[1]));
    }
  }
  return result.filter(Boolean);
}

export async function ollamaListeners(ctx) {
  const [command, args] = LISTEN_QUERIES[ctx.platform.os];
  try {
    const r = await ctx.run(command, args, { timeout: 2500, maxBuffer: 1 << 20 });
    const checked = r.code === 0 || ctx.platform.os === 'darwin' && r.code === 1 && !r.stderr;
    const all = checked ? listeners(ctx.platform.os, r.stdout) : [];
    return {
      checked, running: all.length > 0,
      exposed: all.filter(({ address }) => !/^(?:127\.|::1(?:%|$)|::ffff:(?:127\.|7f[\da-f]{2}:))/u.test(address)),
    };
  } catch { return { checked: false, running: false, exposed: [] }; }
}
