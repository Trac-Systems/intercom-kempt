import { randomUUID } from 'node:crypto';
import { createWriteStream, readdirSync, rmdirSync, unlinkSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, rename, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { privateDir, readJsonOr, writeJson } from '../files.js';
import { packageName } from './versions.js';
import { buildSnapshot, bucketFor, loadBucket, packageRecords, snapshotId, validSnapshot } from './snapshot.js';
import { matchAdvisory } from './advisories.js';
import { createIndicators, validFeed } from './indicators.js';

const HOST = 'https://osv-vulnerabilities.storage.googleapis.com';
const MAX_DOWNLOAD = 400 * 1024 * 1024;
const DOWNLOAD_MS = 4 * 60_000;
const CACHE_BYTES = 16 * 1024 * 1024;
const CACHE_BUCKETS = 256;
const MAX_CONFIGURED = 30;
const MAX_ARCHIVED = 10;
const MAX_STATES = 64;
const POINTER_VERSION = 1;

function feedFolder(name) {
  // Encode colons and disambiguate DOS device names, which cannot be folders on Windows.
  const escaped = encodeURIComponent(name).replace(/\.$/u, '%2E');
  return /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/iu.test(escaped) ? '%' + escaped : escaped;
}

async function download(fetch, ecosystem, file, signal) {
  const timeout = AbortSignal.timeout(DOWNLOAD_MS);
  const bounded = signal ? AbortSignal.any([signal, timeout]) : timeout;
  let response;
  try {
    response = await fetch(HOST + '/' + encodeURIComponent(ecosystem) + '/all.zip', {
      signal: bounded, redirect: 'error',
    });
  } catch {
    if (signal?.aborted) throw new Error('The advisory download was stopped');
    throw new Error(timeout.aborted ? 'The advisory download took too long' : 'The advisory list could not be downloaded');
  }
  if (!response.ok || !response.body) {
    await response.body?.cancel().catch(() => {});
    throw new Error('The advisory list could not be downloaded (HTTP ' + response.status + ')');
  }
  const header = response.headers.get('content-length');
  const length = header === null ? null : Number(header);
  if (length !== null && (!Number.isSafeInteger(length) || length <= 0 || length > MAX_DOWNLOAD)) {
    await response.body.cancel().catch(() => {});
    throw new Error('The advisory download has an unsupported size');
  }
  let bytes = 0;
  let tooBig = false;
  const count = new Transform({
    transform(chunk, _encoding, callback) {
      bytes += chunk.length;
      tooBig = bytes > MAX_DOWNLOAD;
      callback(tooBig ? new Error('Download size exceeded') : null, chunk);
    },
  });
  try {
    await pipeline(Readable.fromWeb(response.body), count, createWriteStream(file, { flags: 'wx', mode: 0o600 }), { signal: bounded });
  } catch {
    if (tooBig) throw new Error('The advisory download is too large');
    if (signal?.aborted) throw new Error('The advisory download was stopped');
    throw new Error(timeout.aborted ? 'The advisory download took too long' : 'The advisory download did not finish');
  }
  if (!bytes || (length !== null && !response.headers.get('content-encoding') && bytes !== length)) {
    throw new Error('The advisory download did not finish');
  }
  return bytes;
}

/**
 * Offline advisory service. Lookups are synchronous and load only the gzip
 * bucket that can contain the requested name. Updates never change a live
 * index until the complete replacement is on disk.
 */
export function createIntel({ dir, log = () => {}, fetch = globalThis.fetch, feeds = () => [] } = {}) {
  const feedsDir = name => join(dir, feedFolder(name));
  const indicators = createIndicators(join(dir, 'indicators.json'), log);
  const states = new Map();
  const buckets = new Map();
  let cacheBytes = 0;
  let updating;

  const configuredValues = () => [...new Set(feeds())].slice(0, MAX_CONFIGURED);
  const configured = () => configuredValues().filter(validFeed);
  function savedFeeds() {
    try {
      return readdirSync(dir, { withFileTypes: true }).filter(entry => entry.isDirectory() && entry.name !== 'tmp')
        .flatMap(entry => {
          try {
            const name = decodeURIComponent(entry.name.replace(/^%(?=(con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$))/iu, ''));
            return validFeed(name) && feedFolder(name) === entry.name ? [name] : [];
          } catch { return []; }
        });
    } catch { return []; }
  }

  function pruneFeeds(keep = configured()) {
    const active = new Set(keep);
    const archived = savedFeeds().filter(name => !active.has(name))
      .map(name => ({ name, at: stateFor(name).current?.at ?? 0 }))
      .sort((a, b) => b.at - a.at || a.name.localeCompare(b.name));
    for (const { name } of archived.slice(MAX_ARCHIVED)) {
      const folder = feedsDir(name);
      try {
        const entries = readdirSync(folder, { withFileTypes: true });
        const pointer = entries.find(entry => entry.name === 'current.json' && entry.isFile());
        if (!pointer || readJsonOr(join(folder, pointer.name), null, 128 * 1024)?.version !== POINTER_VERSION ||
            entries.some(entry => entry !== pointer && !(entry.isDirectory() && snapshotId(entry.name)))) continue;
        // These paths contain generated advisory indexes. Ignore unrelated files in the cache tree.
        for (const entry of entries) {
          if (!entry.isDirectory() || !snapshotId(entry.name)) continue;
          const snapshot = join(folder, entry.name);
          const files = readdirSync(snapshot, { withFileTypes: true });
          if (files.length === 1 && files[0].isFile() && files[0].name === 'index.ndjson.gz') {
            unlinkSync(join(snapshot, files[0].name));
            rmdirSync(snapshot);
          }
        }
        unlinkSync(join(folder, pointer.name));
        rmdirSync(folder);
      } catch { log('Could not prune the archived ' + name + ' advisory cache.'); }
      states.delete(name);
    }
  }

  function stateFor(name) {
    if (states.has(name)) {
      const state = states.get(name);
      states.delete(name);
      states.set(name, state);
      return state;
    }
    let current, previous, error = null;
    const directory = feedsDir(name);
    try {
      const pointer = readJsonOr(join(directory, 'current.json'), null, 128 * 1024);
      if (pointer) {
        if (pointer.version !== POINTER_VERSION) throw new Error('Unknown advisory list format');
        if (validSnapshot(directory, pointer.previous)) previous = pointer.previous;
        if (validSnapshot(directory, pointer.current)) current = pointer.current;
        else {
          error = 'The local advisory list is damaged';
          current = previous;
          previous = undefined;
        }
      }
    } catch {
      error = 'The local advisory list could not be read';
    }
    const state = { current, previous, error };
    states.set(name, state);
    if (states.size > MAX_STATES) states.delete(states.keys().next().value);
    return state;
  }

  function deleteCached(key) {
    cacheBytes -= buckets.get(key).length;
    buckets.delete(key);
  }

  function recordsFor(ecosystem, name, snapshot) {
    if (!snapshot) return [];
    const index = bucketFor(name);
    const key = snapshot.id + '/' + index;
    let bucket = buckets.get(key);
    if (bucket) buckets.delete(key);
    else {
      bucket = loadBucket(feedsDir(ecosystem), snapshot, index);
      cacheBytes += bucket.length;
    }
    buckets.set(key, bucket);
    while (cacheBytes > CACHE_BYTES || buckets.size > CACHE_BUCKETS) deleteCached(buckets.keys().next().value);
    return packageRecords(bucket, name);
  }

  async function updateFeed(name, signal) {
    const directory = feedsDir(name);
    const state = stateFor(name);
    const tmp = privateDir(join(dir, 'tmp'));
    const work = await mkdtemp(join(tmp, 'feed-'));
    const stage = join(work, 'snapshot');
    const zip = join(work, 'feed.zip');
    const id = randomUUID();
    let installed = false, switched = false;
    try {
      const bytes = await download(fetch, name, zip, signal);
      await mkdir(stage, { mode: 0o700 });
      const snapshot = { id, at: Date.now(), bytes, ...await buildSnapshot(name, zip, work, stage, signal) };
      signal?.throwIfAborted();
      pruneFeeds([...new Set([...configured(), name])]);
      if (!savedFeeds().includes(name) && savedFeeds().length >= MAX_CONFIGURED + MAX_ARCHIVED) {
        throw new Error('The advisory feed cache is full');
      }
      privateDir(directory);
      await rename(stage, join(directory, id));
      installed = true;
      signal?.throwIfAborted();

      const previous = state.current;
      writeJson(join(directory, 'current.json'), { version: POINTER_VERSION, current: snapshot, previous });
      switched = true;
      Object.assign(stateFor(name), { current: snapshot, previous, error: null });

      for (const key of buckets.keys()) if (key.startsWith(previous?.id + '/')) deleteCached(key);
      try {
        for (const entry of await readdir(directory, { withFileTypes: true })) {
          if (entry.isDirectory() && snapshotId(entry.name) && entry.name !== id && entry.name !== previous?.id) {
            await rm(join(directory, entry.name), { recursive: true, force: true });
          }
        }
      } catch {
        log('Could not remove an older ' + name + ' advisory list');
      }
    } finally {
      if (installed && !switched) await rm(join(directory, id), { recursive: true, force: true }).catch(() => {});
      await rm(work, { recursive: true, force: true }).catch(() => {});
    }
  }

  pruneFeeds();
  function feed(name) {
    if (!validFeed(name)) return undefined;
    const { current, error } = stateFor(name);
    return { name, at: current?.at ?? null, records: current?.records ?? 0, bytes: current?.bytes ?? 0, ok: Boolean(current && !error), error };
  }

  return {
    feed,
    update({ signal } = {}) {
      if (updating) return updating;
      updating = (async () => {
        const updated = [], failed = [];
        pruneFeeds();
        for (const name of configuredValues()) {
          if (signal?.aborted) break;
          if (!validFeed(name)) { failed.push(name); continue; }
          try {
            await updateFeed(name, signal);
            updated.push(name);
          } catch (error) {
            const message = signal?.aborted ? 'The advisory refresh was stopped'
              : /^The advisory /u.test(error?.message ?? '') ? error.message : 'The advisory list could not be refreshed';
            stateFor(name).error = message;
            log(name + ': ' + message);
            failed.push(name);
          }
        }
        pruneFeeds();
        return { updated, failed };
      })().finally(() => { updating = undefined; });
      return updating;
    },
    match(ecosystem, name, version) {
      if (!validFeed(ecosystem) || (version != null && typeof version !== 'string')) return [];
      const normalized = packageName(ecosystem, name);
      if (!normalized || normalized.length > 256) return [];
      const state = stateFor(ecosystem);
      let records = [];
      while (state.current) {
        try {
          records = recordsFor(ecosystem, normalized, state.current);
          break;
        } catch {
          state.error = 'The local advisory list is damaged';
          state.current = state.previous;
          state.previous = undefined;
        }
      }
      return [
        ...records.map(record => matchAdvisory(ecosystem, version, record)).filter(Boolean),
        ...indicators.match(ecosystem, normalized, version),
      ];
    },
    status() {
      // Configured feeds plus feeds still on disk. Lookups for other ecosystems (extension ids, not-downloaded
      // ecosystems) are not feeds and are not listed.
      const names = [...new Set([...configured(), ...savedFeeds()])];
      return {
        feeds: names.slice(0, MAX_CONFIGURED).map(feed),
        feedsTotal: names.length,
        indicators: indicators.count,
      };
    },
    addIndicator: indicators.add,
    indicators: indicators.list,
  };
}
