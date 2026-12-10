import { listPage } from './list-page.js';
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

export function usageView(app, { kind, limit = 20, cursor = 0 }, caller) {
  const inventory = inventories(app)[kind];
  const all = inventory?.programs ?? [];
  const start = Math.min(Math.max(0, cursor), all.length);
  const programs = all.slice(start, start + limit).map(row => {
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
    // Paging over the kept rows (the store keeps a bounded list); topBytes scales the bars on every page.
    cursor: start, next: start + limit < all.length ? start + limit : null, listed: all.length,
    topBytes: Number.isFinite(all[0]?.bytes) ? all[0].bytes : null,
    programs });
}

export function programView(app, id, caller, componentPage) {
  const { memory, disk } = inventories(app);
  const stored = disk?.programs?.find(row => row.id === id || row.aliases?.includes(id));
  const live = memory?.programs?.find(row => row.id === id) ??
    (stored && memory?.programs?.find(row => stored.id === row.id || stored.aliases?.includes(row.id)));
  if (!live && !stored) return null;
  const owner = caller.kind === 'owner';
  const diskDetail = stored ? { ...stored, at: Object.hasOwn(stored, 'measuredAt') ? stored.measuredAt : disk.at } : null;
  if (diskDetail) {
    delete diskDetail.aliases;
    const { rows, total, next } = listPage(diskDetail.components ?? [], componentPage, 25, 50);
    diskDetail.components = rows;
    diskDetail.componentsTotal = Math.max(diskDetail.componentsTotal ?? 0, total);
    diskDetail.componentsNext = next;
    diskDetail.componentsTruncated = diskDetail.componentsTotal > total;
  }
  const memoryDetail = live ? memoryRow({ ...live, at: memory.at, stale: !!memory.stale }, owner) : null;
  const details = safeInventory({ id, name: live?.name ?? stored?.name, memory: memoryDetail, disk: diskDetail });
  if (owner && details.memory?.browser?.name === 'Firefox') {
    details.memory.browser.sites = app.browserSites?.(live.id) ?? [];
  }
  return details;
}
