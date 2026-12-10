import { findSecrets, redactArgs } from './secretlike.js';
import { findSeeds } from './seed.js';
import { listPage } from './list-page.js';
import { inventoryPage } from './inventory-limits.js';
import { SCANNERS } from './scan/index.js';

export function hasPrivateText(value) {
  return typeof value === 'string' && (findSecrets(value, { max: 1 }).length > 0 ||
    findSeeds(value, { max: 1 }).length > 0 || /https?:\/\/[^/\s@]+@/iu.test(value) ||
    /(?:^|[^a-z0-9])(?:api[_ -]?key|token|password|passwd|secret|authorization|cookie)\s*[:=]\s*[^\s]+/iu.test(value));
}

// Inventory is scanner output, never a raw settings, manifest, transcript or wallet file.
export function safeInventory(value) {
  if (typeof value === 'string') return hasPrivateText(value) ? '[hidden]' : value;
  if (Array.isArray(value)) return value.map(safeInventory);
  if (!value || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value).flatMap(([key, item]) => {
    if (hasPrivateText(key) || ['args', 'commandLine', 'env', 'headers', 'value', 'contents'].includes(key)) return [];
    return [[key, safeInventory(item)]];
  }));
}

export function readInventory(app, check, offset = 0, owner = false, args = {}) {
  if (!SCANNERS.includes(check)) throw Object.assign(new Error('Choose a known check.'), { code: 'invalid_argument' });
  const result = app.inventory[check] ?? null;
  if (!result) return null;
  const paging = { ...args, cursor: args.cursor ?? offset };
  if (check === 'packages') {
    const page = inventoryPage(check, result, paging);
    return safeInventory({ ...page, nextOffset: page.entriesNext });
  }
  if (owner || check === 'vitals') {
    const page = inventoryPage(check, result, paging);
    return owner && check !== 'vitals' ? page : safeInventory(page);
  }
  if (check === 'secrets') {
    const { credentialFiles, credentialFilesTotal, sshKeys, scanned } = result;
    const credentialLocations = (app.store?.list?.({ scanner: 'secrets' }) ?? []).flatMap(finding =>
      (finding.expert?.places ?? []).map(({ path, file, line }) =>
        ({ kind: finding.expert.type ?? finding.kind, place: path ?? file, line, fingerprint: finding.expert.fingerprint }))
        .filter(location => location.place));
    const { rows, total, next } = listPage(credentialLocations, paging);
    return safeInventory({ credentialFiles: (credentialFiles ?? []).filter(file => file.token).map(({ label, path, fingerprint }) =>
      ({ kind: label, place: path, fingerprint })), credentialFilesTotal, credentialLocations: rows, credentialLocationsTotal: total, credentialLocationsNext: next, sshKeys, scanned });
  }
  if (check === 'wallets') {
    const { desktop, desktopTotal, hardware, hardwareTotal, plainKeyFiles } = result;
    return safeInventory({ desktop: (desktop ?? []).map(({ name, path }) => ({ kind: name, place: path })), desktopTotal, hardware, hardwareTotal, plainKeyFiles });
  }
  return safeInventory(inventoryPage(check, result, paging));
}

export function proposalView(app, caller, args = {}) {
  const all = app.proposals.filter(proposal =>
    (caller.kind === 'owner' || proposal.callerId && caller.id !== 'default' && proposal.callerId === caller.id) &&
    (args.open === undefined || (proposal.state === 'open') === args.open))
    .sort((a, b) => b.at - a.at || b.id.localeCompare(a.id));
  const { rows, total, next } = listPage(all, args);
  return { proposals: rows.map(({ callerId, ...proposal }) => proposal), total, next };
}

export function quarantineView(app, args) {
  const items = app.quarantine.list().sort((a, b) => b.at - a.at || String(a.id).localeCompare(String(b.id), undefined, { numeric: true }));
  const { rows, total, next } = listPage(items, args);
  return { items: safeInventory(rows.map(item => ({ ...item, restorable: true }))), total, next, summary: app.quarantine.summary() };
}

// The read checks only need to know whether a secret would be visible, not what it is.
export function hasSecretArguments(args) {
  const clean = redactArgs(args);
  return args.some(hasPrivateText) || clean.some((arg, index) => arg.includes('[hidden]') && arg !== args[index]);
}
