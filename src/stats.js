// Honest counters: bytes really freed, bytes set aside (restorable), issues found / fixed. Week buckets + all-time.

const WEEK = 7 * 24 * 3600_000;
export const weekOf = ms => Math.floor((ms + 3 * 24 * 3600_000) / WEEK); // weeks start Monday 00:00 UTC

const empty = { freed: 0, setAside: 0, restored: 0, issues: 0, fixed: 0, alarms: 0 };
const counters = row => Object.fromEntries(Object.keys(empty).map(key => [key, Number.isFinite(row?.[key]) ? row[key] : 0]));
const boundedWeeks = weeks => Object.fromEntries(Object.entries(weeks ?? {}).filter(([key]) => /^-?\d+$/u.test(key))
  .sort(([a], [b]) => Number(b) - Number(a)).slice(0, 104).map(([key, row]) => [key, counters(row)]));

export class Stats {
  constructor(saved = {}) {
    this.all = counters(saved.all);
    this.weeks = boundedWeeks(saved.weeks); // week -> same fields
    this.since = saved.since ?? Date.now();
  }
  add(field, amount = 1, now = Date.now()) {
    if (!Number.isFinite(amount) || amount <= 0) return;
    const w = String(weekOf(now));
    this.weeks[w] ??= { ...empty };
    this.weeks[w][field] = (this.weeks[w][field] ?? 0) + amount;
    this.all[field] = (this.all[field] ?? 0) + amount;
    this.weeks = boundedWeeks(this.weeks);
  }
  summary(now = Date.now()) {
    const w = weekOf(now);
    const series = [];
    for (let i = 11; i >= 0; i--) series.push({ week: w - i, start: (w - i) * WEEK - 3 * 24 * 3600_000, ...empty, ...(this.weeks[w - i] ?? {}) });
    return { thisWeek: { ...empty, ...(this.weeks[w] ?? {}) }, allTime: { ...this.all }, since: this.since, weeks: series };
  }
  toJSON() { return { all: this.all, weeks: boundedWeeks(this.weeks), since: this.since }; }
}
