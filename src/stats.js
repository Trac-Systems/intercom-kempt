// Honest counters: bytes really freed, bytes set aside (restorable), issues found / fixed. Week buckets + all-time.

const WEEK = 7 * 24 * 3600_000;
export const weekOf = ms => Math.floor((ms + 3 * 24 * 3600_000) / WEEK); // weeks start Monday 00:00 UTC

export class Stats {
  constructor(saved = {}) {
    this.all = { freed: 0, setAside: 0, restored: 0, issues: 0, fixed: 0, alarms: 0, ...(saved.all ?? {}) };
    this.weeks = saved.weeks ?? {}; // week -> same fields
    this.since = saved.since ?? Date.now();
  }
  add(field, amount = 1, now = Date.now()) {
    if (!Number.isFinite(amount) || amount <= 0) return;
    const w = String(weekOf(now));
    this.weeks[w] ??= { freed: 0, setAside: 0, restored: 0, issues: 0, fixed: 0, alarms: 0 };
    this.weeks[w][field] = (this.weeks[w][field] ?? 0) + amount;
    this.all[field] = (this.all[field] ?? 0) + amount;
    const keys = Object.keys(this.weeks).map(Number).sort((a, b) => a - b);
    for (const k of keys.slice(0, Math.max(0, keys.length - 104))) delete this.weeks[k];
  }
  summary(now = Date.now()) {
    const w = weekOf(now);
    const empty = { freed: 0, setAside: 0, restored: 0, issues: 0, fixed: 0, alarms: 0 };
    const series = [];
    for (let i = 11; i >= 0; i--) series.push({ week: w - i, start: (w - i) * WEEK - 3 * 24 * 3600_000, ...empty, ...(this.weeks[w - i] ?? {}) });
    return { thisWeek: { ...empty, ...(this.weeks[w] ?? {}) }, allTime: { ...this.all }, since: this.since, weeks: series };
  }
  toJSON() { return { all: this.all, weeks: this.weeks, since: this.since }; }
}
