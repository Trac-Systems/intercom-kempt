export function listPage(rows, { limit, cursor = 0 } = {}, fallback = 50, maximum = 100) {
  limit = limit ?? fallback;
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > maximum ||
      !Number.isSafeInteger(cursor) || cursor < 0 || cursor > Number.MAX_SAFE_INTEGER - maximum) {
    throw Object.assign(new Error('Invalid list limit or cursor.'), { code: 'invalid_argument' });
  }
  const end = cursor + limit;
  return { rows: rows.slice(cursor, end), total: rows.length, next: end < rows.length ? end : null };
}

export function namedPage(name, page) {
  return { [name]: page.rows, [name + 'Total']: page.total, [name + 'Next']: page.next };
}

export function countBy(rows, key, initial = {}) {
  const counts = { __proto__: null, ...initial };
  for (const row of rows) {
    const value = row[key];
    counts[value] = (counts[value] ?? 0) + 1;
  }
  return { ...counts };
}
