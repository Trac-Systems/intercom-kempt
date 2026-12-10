import { open } from 'node:fs/promises';
import { crc32, inflateRawSync } from 'node:zlib';

const MAX_MEMBER = 8 * 1024 * 1024;
const MAX_DIRECTORY = 96 * 1024 * 1024;
const MAX_MEMBERS = 700_000;
const MAX_EXPANDED = 4 * 1024 ** 3;
const LIMIT32 = 0xffffffff;
const LIMIT16 = 0xffff;

function requireZip(condition) {
  if (!condition) throw new Error('The advisory archive is damaged or unsupported');
}

function uint64(buffer, offset) {
  requireZip(offset + 8 <= buffer.length);
  const number = buffer.readBigUInt64LE(offset);
  requireZip(number <= BigInt(Number.MAX_SAFE_INTEGER));
  return Number(number);
}

async function read(handle, size, offset) {
  const result = Buffer.allocUnsafe(size);
  let length = 0;
  while (length < size) {
    const { bytesRead } = await handle.read(result, length, size - length, offset + length);
    requireZip(bytesRead > 0);
    length += bytesRead;
  }
  return result;
}

async function centralDirectory(handle, size) {
  const start = Math.max(0, size - 22 - LIMIT16);
  const tail = await read(handle, size - start, start);
  let end = tail.length - 22;
  for (; end >= 0; end--) {
    if (tail.readUInt32LE(end) === 0x06054b50 && end + 22 + tail.readUInt16LE(end + 20) === tail.length) break;
  }
  requireZip(end >= 0 && tail.readUInt32LE(end + 4) === 0);
  let entries = tail.readUInt16LE(end + 10);
  requireZip(tail.readUInt16LE(end + 8) === entries);
  let length = tail.readUInt32LE(end + 12);
  let offset = tail.readUInt32LE(end + 16);
  let directoryEnd = start + end;
  if (entries === LIMIT16 || length === LIMIT32 || offset === LIMIT32) {
    const locatorPosition = directoryEnd - 20;
    const locator = locatorPosition >= 0 ? await read(handle, 20, locatorPosition) : null;
    // Some writers use exactly 65,535 entries without a ZIP64 locator.
    if (locator?.readUInt32LE(0) === 0x07064b50) {
      requireZip(locator.readUInt32LE(4) === 0 && locator.readUInt32LE(16) === 1);
      directoryEnd = uint64(locator, 8);
      requireZip(directoryEnd + 56 <= locatorPosition);
      const full = await read(handle, 56, directoryEnd);
      requireZip(full.readUInt32LE(0) === 0x06064b50 && full.readUInt32LE(16) === 0 && full.readUInt32LE(20) === 0);
      requireZip(directoryEnd + 12 + uint64(full, 4) === locatorPosition);
      entries = uint64(full, 32);
      requireZip(uint64(full, 24) === entries);
      length = uint64(full, 40);
      offset = uint64(full, 48);
    }
  }
  requireZip(entries > 0 && entries <= MAX_MEMBERS && length >= entries * 46 && length <= MAX_DIRECTORY);
  requireZip(offset + length === directoryEnd);
  return { entries, offset, data: await read(handle, length, offset) };
}

function memberSizes(directory, cursor, nameSize, extraSize) {
  const sizes = [directory.readUInt32LE(cursor + 24), directory.readUInt32LE(cursor + 20), directory.readUInt32LE(cursor + 42)];
  if (!sizes.includes(LIMIT32)) return sizes;
  const end = cursor + 46 + nameSize + extraSize;
  let extra = cursor + 46 + nameSize;
  while (extra + 4 <= end) {
    const id = directory.readUInt16LE(extra);
    const length = directory.readUInt16LE(extra + 2);
    extra += 4;
    requireZip(extra + length <= end);
    if (id === 1) {
      const field = directory.subarray(extra, extra + length);
      let offset = 0;
      return sizes.map(size => {
        if (size !== LIMIT32) return size;
        const value = uint64(field, offset);
        offset += 8;
        return value;
      });
    }
    extra += length;
  }
  requireZip(false);
}

/** Yield one checked member at a time. Names are labels only and never used as filesystem paths. */
export async function* readZip(file, { signal } = {}) {
  const handle = await open(file, 'r');
  try {
    const { size } = await handle.stat();
    const { entries, offset, data } = await centralDirectory(handle, size);
    let cursor = 0, expanded = 0;
    let window = Buffer.alloc(0), windowStart = -1;
    async function readMember(length, position) {
      requireZip(position + length <= offset);
      if (length > 512 * 1024) return read(handle, length, position);
      if (position < windowStart || position + length > windowStart + window.length) {
        window = await read(handle, Math.min(512 * 1024, offset - position), position);
        windowStart = position;
      }
      return window.subarray(position - windowStart, position - windowStart + length);
    }
    for (let i = 0; i < entries; i++) {
      signal?.throwIfAborted();
      requireZip(cursor + 46 <= data.length && data.readUInt32LE(cursor) === 0x02014b50);
      const flags = data.readUInt16LE(cursor + 8);
      const method = data.readUInt16LE(cursor + 10);
      const checksum = data.readUInt32LE(cursor + 16);
      const nameSize = data.readUInt16LE(cursor + 28);
      const extraSize = data.readUInt16LE(cursor + 30);
      const next = cursor + 46 + nameSize + extraSize + data.readUInt16LE(cursor + 32);
      requireZip(next <= data.length && data.readUInt16LE(cursor + 34) === 0);
      requireZip((flags & ~0x080e) === 0 && (method === 0 || method === 8) && nameSize > 0 && nameSize <= 4096);
      const nameBytes = data.subarray(cursor + 46, cursor + 46 + nameSize);
      const [length, compressed, position] = memberSizes(data, cursor, nameSize, extraSize);
      expanded += length;
      requireZip(length <= MAX_MEMBER && compressed <= MAX_MEMBER && expanded <= MAX_EXPANDED
        && (method !== 0 || length === compressed));
      const local = await readMember(30, position);
      requireZip(local.readUInt32LE(0) === 0x04034b50 && flags === local.readUInt16LE(6) && method === local.readUInt16LE(8));
      requireZip(local.readUInt16LE(26) === nameSize);
      const contentsAt = position + 30 + nameSize + local.readUInt16LE(28);
      requireZip((await readMember(nameSize, position + 30)).equals(nameBytes));
      const payload = await readMember(compressed, contentsAt);
      const bytes = method === 0 ? Buffer.from(payload) : inflateRawSync(payload, { maxOutputLength: Math.max(length, 1) });
      requireZip(bytes.length === length && crc32(bytes) === checksum);
      cursor = next;
      yield { name: nameBytes.toString('utf8'), bytes };
    }
    requireZip(cursor === data.length);
  } finally {
    await handle.close();
  }
}
