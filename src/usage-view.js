import { safeInventory } from './agent-read.js';

const inventories = app => ({ memory: app.inventory.usage, disk: app.inventory['usage-disk'] });

function memoryRow(row, owner) {
  if (owner || row.browser?.name !== 'Firefox') return row;
  return { ...row, browser: { ...row.browser, siteNote: 'Site details hidden' } };
}

/** At most n evenly spaced points of a [time, bytes] series, always keeping the newest one (list sparklines). */
export function downsample(series, n) {
  if (!Array.isArray(series) || series.length <= n) return Array.isArray(series) ? series : [];
  const step = (series.length - 1) / (n - 1);
  return Array.from({ length: n }, (_, i) => series[Math.round(i * step)]);
}

export function usageView(app, { kind, limit = 20 }, caller) {
  const inventory = inventories(app)[kind];
  const programs = (inventory?.programs ?? []).slice(0, limit).map(row => {
    if (kind === 'disk') {
      const { components, aliases, ...summary } = row;
      return summary;
    }
    const { top, history, ...summary } = row;
    return memoryRow({ ...summary, ...(Array.isArray(history) ? { history: downsample(history, 24) } : {}) }, caller.kind === 'owner');
  });
  return safeInventory({ kind, at: inventory?.at ?? null, total: inventory?.total ?? 0,
    partial: !!inventory?.partial, stale: !!inventory?.stale,
    ...(kind === 'memory' ? { bytesEstimated: true, note: inventory?.note ?? '' } : {}),
    programs });
}

export function programView(app, id, caller) {
  const { memory, disk } = inventories(app);
  const stored = disk?.programs?.find(row => row.id === id || row.aliases?.includes(id));
  const live = memory?.programs?.find(row => row.id === id) ??
    (stored && memory?.programs?.find(row => stored.id === row.id || stored.aliases?.includes(row.id)));
  if (!live && !stored) return null;
  const owner = caller.kind === 'owner';
  const diskDetail = stored ? { ...stored, at: Object.hasOwn(stored, 'measuredAt') ? stored.measuredAt : disk.at } : null;
  if (diskDetail) delete diskDetail.aliases;
  const memoryDetail = live ? memoryRow({ ...live, at: memory.at, stale: !!memory.stale }, owner) : null;
  const details = safeInventory({ id, name: live?.name ?? stored?.name, memory: memoryDetail, disk: diskDetail });
  if (owner && details.memory?.browser?.name === 'Firefox') {
    details.memory.browser.sites = app.browserSites?.(live.id) ?? [];
  }
  return details;
}
