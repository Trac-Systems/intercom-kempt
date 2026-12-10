import { randomUUID } from 'node:crypto';
import { setImmediate } from 'node:timers/promises';

const fault = (message, code = 'conflict') => Object.assign(new Error(message), { code });

export function createSetAsideJobs({ store, move, finish, emit, signal }) {
  const jobs = new Map();
  let active;
  const snapshot = job => structuredClone(job);
  return {
    holds: id => active?.ids.has(id) ?? false,
    start(ids) {
      if (active) throw fault('Kempt is already setting items aside.');
      const items = [...new Set(ids)].map(id => ({
        findingId: id, title: store.get(id)?.title ?? id, path: store.get(id)?.paths[0] ?? '',
      }));
      const job = { jobId: randomUUID(), kind: 'set_aside', done: 0, total: items.length, bytes: 0,
        current: null, failed: [], waiting: [], finished: false };
      jobs.set(job.jobId, job);
      while (jobs.size > 20) jobs.delete(jobs.keys().next().value);
      const moved = [];
      const run = async () => {
        await setImmediate();
        try {
          for (const [index, item] of items.entries()) {
            job.current = { title: item.title, path: item.path };
            if (index === 0) emit(snapshot(job));
            try {
              if (signal.aborted) throw fault('Kempt stopped before checking this item.');
              const result = await move(item.findingId, true);
              if (result.waiting) job.waiting.push(result.waiting);
              else {
                moved.push(item.findingId);
                job.bytes += result.bytes;
              }
            } catch (error) {
              job.failed.push({ ...item, reason: ['conflict', 'not_found', 'rate_limited'].includes(error.code)
                ? error.message : 'Kempt could not set this item aside.' });
            }
            job.done++;
            const next = items[index + 1];
            job.current = next ? { title: next.title, path: next.path } : null;
            emit(snapshot(job));
          }
        } finally {
          active = undefined;
          job.current = null;
          job.finished = true;
          finish(moved);
          emit(snapshot(job));
        }
      };
      active = { ids: new Set(items.map(item => item.findingId)), promise: run() };
      return { jobId: job.jobId, total: job.total };
    },
    get(id) {
      const job = jobs.get(id);
      if (!job) throw fault('Kempt could not find this job.', 'not_found');
      return snapshot(job);
    },
    settled(waiting, result, failure) {
      for (const job of jobs.values()) {
        const index = job.waiting.findIndex(item => item.findingId === waiting.findingId);
        if (index < 0) continue;
        if (result || failure) {
          job.waiting.splice(index, 1);
          if (result) job.bytes += result.bytes;
          else job.failed.push({ findingId: waiting.findingId, title: waiting.title, path: waiting.path, reason: failure });
        } else job.waiting[index] = waiting;
        emit(snapshot(job));
      }
    },
    close: () => active?.promise,
  };
}
