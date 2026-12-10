// Findings and task snapshots share limits for evidence copied out of a scanner.
const limits = {
  advisories: 50, affected: 50, aliases: 25, args: 40, capacities: 50, entries: 50,
  fixes: 20, fixed: 25, found: 50, paths: 50, places: 100, reports: 25, versions: 25, watchedFolders: 50,
};

export function boundEvidence(expert, { arrayLimit = 100, byteLimit = 100_000, arrayLimits = limits } = {}) {
  const totals = {};
  let truncated = false;
  let budget = byteLimit;

  function visit(value, depth = 0, path = '') {
    if (value === null || typeof value !== 'object') {
      const length = Buffer.byteLength(JSON.stringify(value) ?? '') + 4;
      budget -= length;
      if (budget >= 0) return value;
      truncated = true;
      return undefined;
    }
    if (depth >= 8) { truncated = true; return undefined; }
    if (Array.isArray(value)) {
      const key = path.split('.').at(-1);
      const maximum = Math.min(arrayLimit, Object.hasOwn(limits, key) ? limits[key] : arrayLimit,
        Object.hasOwn(arrayLimits, key) ? arrayLimits[key] : arrayLimit);
      const rows = [];
      for (const [index, item] of value.slice(0, maximum).entries()) {
        if (budget <= 0) break;
        const row = visit(item, depth + 1, path + '.' + index);
        if (row !== undefined) rows.push(row);
      }
      if (rows.length < value.length) {
        truncated = true;
        if (Object.keys(totals).length < 100) totals[path] = value.length;
      }
      return rows;
    }
    const rows = [];
    for (const [key, item] of Object.entries(value).slice(0, 100)) {
      budget -= Buffer.byteLength(JSON.stringify(key)) + 4;
      if (budget <= 0) { truncated = true; break; }
      const row = visit(item, depth + 1, path ? path + '.' + key : key);
      if (row !== undefined) rows.push([key, row]);
    }
    if (Object.keys(value).length > 100) truncated = true;
    return Object.fromEntries(rows);
  }

  return { expert: visit(expert ?? {}) ?? {}, totals, truncated };
}
