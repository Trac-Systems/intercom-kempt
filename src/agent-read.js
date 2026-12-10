import { findSecrets, redactArgs } from './secretlike.js';
import { findSeeds } from './seed.js';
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

export function readInventory(app, check, offset = 0, owner = false) {
  if (!SCANNERS.includes(check)) throw Object.assign(new Error('Choose a known check.'), { code: 'invalid_argument' });
  const result = app.inventory[check] ?? null;
  if (!result) return null;
  if (check === 'packages') {
    const { entries, ...counts } = result;
    return safeInventory({ ...counts, entries: (entries ?? []).slice(offset, offset + 200),
      nextOffset: offset + 200 < (entries?.length ?? 0) ? offset + 200 : null });
  }
  if (owner) return result;
  if (check === 'secrets') {
    const { credentialFiles, sshKeys, scanned } = result;
    const credentialLocations = (app.store?.list?.({ scanner: 'secrets' }) ?? []).flatMap(finding =>
      (finding.expert?.places ?? []).map(({ path, file, line }) =>
        ({ kind: finding.expert.type ?? finding.kind, place: path ?? file, line, fingerprint: finding.expert.fingerprint }))
        .filter(location => location.place));
    return safeInventory({ credentialFiles: (credentialFiles ?? []).filter(file => file.token).map(({ label, path, fingerprint }) =>
      ({ kind: label, place: path, fingerprint })), credentialLocations, sshKeys, scanned });
  }
  if (check === 'wallets') {
    const { desktop, hardware, plainKeyFiles } = result;
    return safeInventory({ desktop: (desktop ?? []).map(({ name, path }) => ({ kind: name, place: path })), hardware, plainKeyFiles });
  }
  return safeInventory(result);
}

export function proposalView(app, caller) {
  return { proposals: app.proposals.filter(proposal => caller.kind === 'owner' || proposal.callerId && caller.id !== 'default' && proposal.callerId === caller.id)
    .slice(-200).reverse().map(({ callerId, ...proposal }) => proposal) };
}

export function quarantineView(app) {
  return { items: safeInventory(app.quarantine.list().map(item => ({ ...item, restorable: true }))), summary: app.quarantine.summary() };
}

// The read checks only need to know whether a secret would be visible, not what it is.
export function hasSecretArguments(args) {
  const clean = redactArgs(args);
  return args.some(hasPrivateText) || clean.some((arg, index) => arg.includes('[hidden]') && arg !== args[index]);
}
