// Scanner registry and runner. Each scanner follows the contract in docs/ARCHITECTURE.md.
import { normalise } from '../findings.js';
import { run } from '../platform.js';
import { walk, du, readText, readJson } from '../walk.js';

/** Scanner module names in src/scan/. Missing modules are skipped (shown as coverage gaps) so parts can land separately. */
export const SCANNERS = ['vitals', 'garbage', 'processes', 'packages', 'agents', 'extensions', 'startup', 'secrets', 'wallets'];

export async function loadScanners(names = SCANNERS) {
  const out = [];
  for (const name of names) {
    try {
      const mod = (await import('./' + name + '.js')).default;
      if (!mod || mod.id !== name || typeof mod.run !== 'function') throw new Error('bad scanner module');
      out.push(mod);
    } catch (error) {
      if (error.code !== 'ERR_MODULE_NOT_FOUND') throw error;
    }
  }
  return out;
}

export function makeContext({ platform, settings, intel, signal, history, log = () => {} }) {
  return {
    platform, settings, intel, signal, log, history,
    run: (cmd, args, opts) => run(cmd, args, { signal, ...opts }),
    walk: (root, visit, opts) => walk(root, visit, { signal, ...opts }),
    du: (path, opts) => du(path, { signal, ...opts }),
    readText, readJson,
  };
}

/** Run one scanner and normalise its output. A scanner crash becomes a coverage row, never takes the app down. */
export async function runScanner(scanner, ctx) {
  const started = Date.now();
  try {
    const r = (await scanner.run(ctx)) ?? {};
    const findings = (r.findings ?? []).map(f => normalise(f, scanner.id));
    const seen = new Set();
    const unique = findings.filter(f => !seen.has(f.id) && seen.add(f.id));
    return { id: scanner.id, ok: true, ms: Date.now() - started, findings: unique, inventory: r.inventory ?? null, coverage: r.coverage ?? [] };
  } catch (error) {
    ctx.log(`scanner ${scanner.id} failed: ${error.stack ?? error.message}`);
    return { id: scanner.id, ok: false, ms: Date.now() - started, error: String(error.message ?? error).slice(0, 300), findings: null, inventory: null,
      coverage: [{ area: scanner.id, source: 'scanner', state: 'skipped', note: 'This check failed: ' + String(error.message ?? error).slice(0, 200) }] };
  }
}
