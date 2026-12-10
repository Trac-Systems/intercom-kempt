// Small time series for trends (disk time-to-full, memory pressure).
import { readdirSync, statSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { readJsonOr, writeJson } from './files.js';

const MAX_RESIDENT = 128;
const MAX_DISKS = 700;
const seriesPattern = /^[a-z0-9][a-z0-9._-]{0,80}$/u;
const diskPattern = /^disk-[a-z0-9._-]{1,76}\.json$/u;

export function createHistory(dir, { maxPoints = 2000 } = {}) {
  const cache = new Map(), disks = new Map();
  const fileOf = series => {
    if (!seriesPattern.test(series)) throw new Error('Invalid series name');
    return join(dir, series + '.json');
  };
  function prune() {
    while (disks.size > MAX_DISKS) {
      const oldest = disks.keys().next().value;
      unlinkSync(fileOf(oldest));
      cache.delete(oldest);
      disks.delete(oldest);
    }
  }
  try {
    const saved = readdirSync(dir, { withFileTypes: true }).filter(file => file.isFile() && diskPattern.test(file.name))
      .map(file => [file.name.slice(0, -5), statSync(join(dir, file.name)).mtimeMs])
      .sort((a, b) => a[1] - b[1] || a[0].localeCompare(b[0]));
    for (const [series] of saved) disks.set(series, true);
    prune();
  } catch (error) { if (error.code !== 'ENOENT') throw error; }

  const ceiling = series => series === 'processes' ? Math.min(32, maxPoints) : maxPoints;
  function load(series) {
    let list = cache.get(series);
    if (!list) {
      const saved = readJsonOr(fileOf(series), []);
      list = (Array.isArray(saved) ? saved : []).slice(-ceiling(series));
      if (list.length !== saved.length) writeJson(fileOf(series), list);
    }
    cache.delete(series);
    cache.set(series, list);
    if (cache.size > MAX_RESIDENT) cache.delete(cache.keys().next().value);
    return list;
  }
  return {
    /** Keep recent points and an older sample for long-running trends. */
    append(series, point, { limit = maxPoints } = {}) {
      limit = Math.min(ceiling(series), limit);
      const list = [...load(series), { t: Date.now(), ...point }];
      const half = Math.floor(list.length / 2);
      const sampled = list.length > limit ? [...list.slice(0, half).filter((_, i) => i % 2 === 0), ...list.slice(half)] : list;
      const next = sampled.slice(-limit);
      if (diskPattern.test(series + '.json') && !disks.has(series) && disks.size >= MAX_DISKS) {
        const oldest = disks.keys().next().value;
        unlinkSync(fileOf(oldest));
        cache.delete(oldest);
        disks.delete(oldest);
      }
      writeJson(fileOf(series), next);
      cache.set(series, next);
      if (diskPattern.test(series + '.json')) {
        disks.delete(series);
        disks.set(series, true);
      }
    },
    read(series, since = 0) { return load(series).filter(p => p.t >= since); },
  };
}
