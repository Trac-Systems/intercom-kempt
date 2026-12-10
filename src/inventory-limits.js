import { listPage } from './list-page.js';
import { boundDiskInventory } from './scan/usage-disk.js';
import { boundVitals } from './scan/vitals.js';

const array = value => Array.isArray(value) ? value : [];
const totalOf = (value, length) => Number.isSafeInteger(value) ? Math.max(value, length) : length;
const scalar = (value, limit) => typeof value === 'string' ? value.slice(0, limit) : undefined;
const number = value => Number.isFinite(value) ? value : undefined;

function windowed(target, key, fraction, next) {
  const count = totalOf(target[key + 'Total'], array(target[key]).length);
  return { ...target, [key]: fraction, [key + 'Total']: count,
    ...(next !== undefined ? { [key + 'Next']: next } : {}) };
}

export function boundExtensions(inventory) {
  let remaining = 5000;
  const section = (rows, max) => array(rows).slice(0, max).filter(row => row && typeof row === 'object').map(row => {
    const extensions = array(row.extensions).slice(0, Math.min(500, remaining)).filter(x => x && typeof x === 'object').map(extension => ({
      ...extension, mv: number(extension.mv), profile: scalar(extension.profile, 120), source: scalar(extension.source, 120),
      installedAt: number(extension.installedAt), ...(extension.risky ? { risky: [...new Set(array(extension.risky).filter(p => typeof p === 'string'))].slice(0, 8) } : {}),
    }));
    remaining -= extensions.length;
    return windowed({ ...row, profile: scalar(row.profile, 120) }, 'extensions', extensions);
  });
  const result = windowed(inventory, 'browsers', section(inventory.browsers, 501));
  const editors = windowed(result, 'editors', section(inventory.editors, 8));
  return windowed(editors, 'jetbrains', array(inventory.jetbrains).slice(0, 2000));
}

function boundAgents(inventory) {
  const byFile = new Map(), servers = [];
  for (const row of array(inventory.servers)) {
    if (servers.length >= 2000) break;
    if (!row || typeof row.file !== 'string') continue;
    const count = byFile.get(row.file) ?? 0;
    if (count >= 200) continue;
    byFile.set(row.file, count + 1);
    servers.push(row);
  }
  let unknown = 0, known = 0;
  const agents = array(inventory.agents).filter(agent => agent && (agent.known === false ? unknown++ < 100 : known++ < 31))
    .map(agent => windowed(windowed(agent, 'files', array(agent.files).slice(0, 160)), 'history', array(agent.history).slice(0, 100)));
  return { ...windowed(inventory, 'servers', servers), agents, unknownTotal: totalOf(inventory.unknownTotal, unknown),
    unknownTruncated: Boolean(inventory.unknownTruncated || unknown > 100) };
}

const entryLimits = {
  startup: [1000, 50],
  processes: [200, 50],
  packages: [5000, 200],
};

// Apply identical retention on a freshly scanned inventory and on its saved predecessor.
export function boundInventory(check, inventory) {
  if (!inventory || typeof inventory !== 'object' || Array.isArray(inventory)) return null;
  if (check === 'vitals') return boundVitals(inventory, { limit: 500 });
  if (check === 'usage-disk') return boundDiskInventory(inventory);
  if (check === 'usage') {
    const programs = array(inventory.programs).slice(0, 116).filter(Boolean).map(row => ({ ...row,
      ...(Array.isArray(row.top) ? { top: row.top.slice(0, 5), topTotal: totalOf(row.topTotal, row.top.length) } : {}),
      ...(Array.isArray(row.history) ? { history: row.history.slice(-289) } : {}),
    }));
    return windowed(inventory, 'programs', programs);
  }
  if (check === 'extensions') return boundExtensions(inventory);
  if (check === 'agents') return boundAgents(inventory);
  if (check === 'wallets') {
    return windowed(windowed(inventory, 'desktop', array(inventory.desktop).slice(0, 15)),
      'hardware', array(inventory.hardware).slice(0, 5));
  }
  if (check === 'secrets') return windowed(inventory, 'credentialFiles', array(inventory.credentialFiles).slice(0, 12));
  const known = Object.hasOwn(entryLimits, check) && entryLimits[check];
  if (!known) return inventory;
  const entries = array(inventory.entries).slice(0, known[0]).map(row => {
    if (check !== 'startup' || !Array.isArray(row?.args)) return row;
    return windowed(row, 'args', row.args.slice(0, 40));
  });
  return windowed(inventory, 'entries', entries);
}

export function inventoryPage(check, inventory, args) {
  if (check === 'vitals') return boundVitals(inventory, { cursor: args.cursor, limit: Math.min(args.limit ?? 50, 50) });
  const entries = Object.hasOwn(entryLimits, check) && entryLimits[check];
  const page = (target, key, fallback = 50, cursor = args.cursor) => {
    const { rows, next } = listPage(array(target[key]), { ...args, cursor }, fallback, Math.max(fallback, 100));
    return windowed(target, key, rows, next);
  };
  if (entries) return page(inventory, 'entries', entries[1]);
  if (check === 'agents') return page(inventory, 'servers');
  if (check === 'usage-disk' || check === 'usage') {
    const result = page(inventory, 'programs');
    return check === 'usage' ? result : { ...result, programs: result.programs.map(row => ({
      ...row, ...windowed(row, 'components', array(row.components).slice(0, 25), row.components?.length > 25 ? 25 : null),
    })) };
  }
  if (check === 'extensions') {
    const result = page(page(page(inventory, 'browsers', 20), 'editors', 8, 0), 'jetbrains');
    return { ...result,
      browsers: result.browsers.map(row => page(row, 'extensions', 50, args.extensionsCursor ?? 0)),
      editors: result.editors.map(row => page(row, 'extensions', 50, args.extensionsCursor ?? 0)) };
  }
  return inventory;
}
