import { closeSync, openSync, readSync, statSync } from 'node:fs';
import { appendFile, open, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { setImmediate as tick } from 'node:timers/promises';
import { promisify } from 'node:util';
import { gunzipSync, gzip as gzipCallback } from 'node:zlib';
import { readZip } from './zip.js';
import { compactRecords, validateRecordCounts } from './advisories.js';

const gzip = promisify(gzipCallback);
const BUCKETS = 512;
const MAX_BUCKET = 32 * 1024 * 1024;
const MAX_INDEX = 1024 * 1024 * 1024;
const FLUSH_AT = 32 * 1024;
const INDEX_FILE = 'index.ndjson.gz';

export function bucketFor(name) {
  let hash = 2166136261;
  for (let i = 0; i < name.length; i++) hash = Math.imul(hash ^ name.charCodeAt(i), 16777619);
  return ((hash ^ (hash >>> 16)) >>> 0) % BUCKETS;
}

/**
 * Each bucket becomes one gzip member. current.json records offsets, so a
 * single package lookup needs only the matching member of the NDJSON file.
 */
export async function buildSnapshot(ecosystem, zip, work, snapshot, signal) {
  const buffers = Array.from({ length: BUCKETS }, () => ({ lines: [], bytes: 0, total: 0 }));
  const spool = index => join(work, 'bucket-' + index);
  async function flush(index) {
    const buffer = buffers[index];
    if (!buffer.bytes) return;
    await appendFile(spool(index), buffer.lines.join(''), { mode: 0o600 });
    buffer.lines = [];
    buffer.bytes = 0;
  }
  let members = 0, records = 0, rawBytes = 0;
  for await (const { name, bytes } of readZip(zip, { signal })) {
    if (++members % 128 === 0) await tick();
    if (!name.endsWith('.json')) continue;
    let advisory;
    try { advisory = JSON.parse(bytes.toString('utf8')); }
    catch { throw new Error('The advisory archive contains invalid JSON'); }
    const compact = compactRecords(ecosystem, advisory);
    if (compact.size) records++;
    for (const [pkg, record] of compact) {
      const index = bucketFor(pkg);
      const line = JSON.stringify([pkg, record]) + '\n';
      const size = Buffer.byteLength(line);
      const buffer = buffers[index];
      buffer.total += size;
      rawBytes += size;
      if (buffer.total > MAX_BUCKET || rawBytes > MAX_INDEX) throw new Error('The advisory index is too large');
      buffer.lines.push(line);
      buffer.bytes += size;
      if (buffer.bytes >= FLUSH_AT) await flush(index);
    }
  }
  if (!records) throw new Error('The advisory archive contains no records for this list');

  const buckets = Array(BUCKETS).fill(null);
  const indexFile = await open(join(snapshot, INDEX_FILE), 'wx', 0o600);
  try {
    let offset = 0;
    for (const [i, buffer] of buffers.entries()) {
      signal?.throwIfAborted();
      if (!buffer.total) continue;
      await flush(i);
      const raw = await readFile(spool(i));
      if (raw.length !== buffer.total) throw new Error('The advisory index could not be written');
      const compressed = await gzip(raw, { level: 4 });
      let written = 0;
      while (written < compressed.length) {
        const { bytesWritten } = await indexFile.write(compressed, written, compressed.length - written, offset + written);
        if (!bytesWritten) throw new Error('The advisory index could not be written');
        written += bytesWritten;
      }
      buckets[i] = [offset, written, raw.length];
      offset += written;
    }
    await indexFile.sync();
  } finally {
    await indexFile.close();
  }
  return { records, buckets };
}

export const snapshotId = value => typeof value === 'string' && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/u.test(value);

export function validSnapshot(feedDir, snapshot) {
  if (!snapshotId(snapshot?.id) || !Number.isSafeInteger(snapshot.at) || snapshot.at <= 0
    || !Number.isSafeInteger(snapshot.records) || snapshot.records <= 0
    || !Number.isSafeInteger(snapshot.bytes) || snapshot.bytes <= 0
    || !Array.isArray(snapshot.buckets) || snapshot.buckets.length !== BUCKETS) return false;
  let offset = 0;
  for (const bucket of snapshot.buckets) {
    if (bucket === null) continue;
    if (!Array.isArray(bucket) || bucket.length !== 3 || !bucket.every(Number.isSafeInteger)
      || bucket[0] !== offset || bucket[1] <= 0 || bucket[1] > MAX_BUCKET + 65536
      || bucket[2] <= 0 || bucket[2] > MAX_BUCKET) return false;
    offset += bucket[1];
  }
  try {
    const stat = statSync(join(feedDir, snapshot.id, INDEX_FILE));
    return offset > 0 && stat.isFile() && stat.size === offset;
  } catch {
    return false;
  }
}

export function loadBucket(feedDir, snapshot, index) {
  const bucket = snapshot.buckets[index];
  if (!bucket) return Buffer.alloc(0);
  const [offset, size, uncompressed] = bucket;
  const compressed = Buffer.allocUnsafe(size);
  const fd = openSync(join(feedDir, snapshot.id, INDEX_FILE), 'r');
  try {
    let read = 0;
    while (read < size) {
      const bytes = readSync(fd, compressed, read, size - read, offset + read);
      if (!bytes) throw new Error('The local advisory list is damaged');
      read += bytes;
    }
  } finally {
    closeSync(fd);
  }
  const raw = gunzipSync(compressed, { maxOutputLength: uncompressed });
  if (raw.length !== uncompressed) throw new Error('The local advisory list is damaged');
  return raw;
}

/** Find records in the cached bytes. Lookups never decode another package's advisory JSON. */
export function packageRecords(bucket, name) {
  const prefix = Buffer.from('[' + JSON.stringify(name) + ',');
  const records = [];
  let from = 0;
  while (from < bucket.length) {
    const start = bucket.indexOf(prefix, from);
    if (start < 0) break;
    from = bucket.indexOf(10, start);
    if (from < 0 || bucket[from - 1] !== 93) throw new Error('The local advisory list is damaged');
    if (start === 0 || bucket[start - 1] === 10) {
      const record = JSON.parse(bucket.toString('utf8', start + prefix.length, from - 1));
      validateRecordCounts(record);
      records.push(record);
    }
    from++;
  }
  return records;
}
