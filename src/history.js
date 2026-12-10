// Small time series for trends (disk time-to-full, memory pressure). One JSON file per series, bounded points.
import { join } from 'node:path';
import { readJsonOr, writeJson } from './files.js';

export function createHistory(dir, { maxPoints = 2000 } = {}) {
  const cache = new Map();
  const fileOf = series => {
    if (!/^[a-z0-9][a-z0-9._-]{0,80}$/u.test(series)) throw new Error('Invalid series name');
    return join(dir, series + '.json');
  };
  const load = series => { if (!cache.has(series)) cache.set(series, readJsonOr(fileOf(series), [])); return cache.get(series); };
  return {
    /** Append { t, ...values }; keeps at most maxPoints, thinning old points (keeps every other point of the older half). */
    append(series, point, { limit = maxPoints } = {}) {
      const list = load(series);
      list.push({ t: Date.now(), ...point });
      if (list.length > limit) {
        const half = Math.floor(list.length / 2);
        const old = list.slice(0, half).filter((_, i) => i % 2 === 0);
        list.splice(0, list.length, ...old, ...list.slice(half));
      }
      writeJson(fileOf(series), list);
    },
    read(series, since = 0) { return load(series).filter(p => p.t >= since); },
  };
}
