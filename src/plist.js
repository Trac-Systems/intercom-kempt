// Property lists (macOS launch agents): XML and binary (bplist00). Read-only, bounded, returns null on bad input.

export function parsePlist(buf) {
  try {
    if (buf.length >= 8 && buf.toString('latin1', 0, 8) === 'bplist00') return parseBinary(buf);
    return parseXml(buf.toString('utf8'));
  } catch { return null; }
}

function parseBinary(buf) {
  const t = buf.length - 32;
  const offSize = buf[t + 6], refSize = buf[t + 7];
  const numObjects = Number(buf.readBigUInt64BE(t + 8)), top = Number(buf.readBigUInt64BE(t + 16)), tableOff = Number(buf.readBigUInt64BE(t + 24));
  if (numObjects > 100_000 || tableOff >= buf.length) throw new Error('bplist');
  const uint = (pos, size) => { let v = 0; for (let i = 0; i < size; i++) v = v * 256 + buf[pos + i]; return v; };
  const offset = i => uint(tableOff + i * offSize, offSize);
  let budget = 200_000;
  const read = (ref, depth = 0) => {
    if (--budget < 0 || depth > 50) throw new Error('bplist');
    const pos = offset(ref), marker = buf[pos], hi = marker >> 4, lo = marker & 15;
    const len = () => { if (lo !== 15) return [lo, pos + 1]; const s = 1 << (buf[pos + 1] & 15); return [uint(pos + 2, s), pos + 2 + s]; };
    switch (hi) {
      case 0: return lo === 8 ? false : lo === 9 ? true : null;
      case 1: { const s = 1 << lo; return s <= 6 ? uint(pos + 1, s) : Number(buf.readBigInt64BE(pos + 1)); }
      case 2: return lo === 2 ? buf.readFloatBE(pos + 1) : buf.readDoubleBE(pos + 1);
      case 3: return new Date((buf.readDoubleBE(pos + 1) + 978307200) * 1000).toISOString();
      case 4: { const [n, p] = len(); return buf.subarray(p, p + Math.min(n, 4096)).toString('base64'); }
      case 5: { const [n, p] = len(); return buf.toString('latin1', p, p + n); }
      case 6: { const [n, p] = len(); const b = Buffer.from(buf.subarray(p, p + n * 2)); b.swap16(); return b.toString('utf16le'); }
      case 10: { const [n, p] = len(); return Array.from({ length: Math.min(n, 10_000) }, (_, i) => read(uint(p + i * refSize, refSize), depth + 1)); }
      case 13: { const [n, p] = len(); const o = {}; for (let i = 0; i < Math.min(n, 10_000); i++) o[read(uint(p + i * refSize, refSize), depth + 1)] = read(uint(p + (n + i) * refSize, refSize), depth + 1); return o; }
      default: return null;
    }
  };
  return read(top);
}

function parseXml(text) {
  const tokens = text.replace(/<\?xml[^>]*\?>|<!DOCTYPE[^>]*>|<!--[\s\S]*?-->/gu, '').match(/<[^>]+>|[^<]+/gu) ?? [];
  let i = 0;
  const decode = s => s.replace(/&lt;/gu, '<').replace(/&gt;/gu, '>').replace(/&quot;/gu, '"').replace(/&apos;/gu, "'").replace(/&amp;/gu, '&');
  const skipWs = () => { while (i < tokens.length && !tokens[i].startsWith('<') && !tokens[i].trim()) i++; };
  const text_ = close => { let s = ''; while (i < tokens.length && tokens[i] !== close) s += tokens[i++]; i++; return decode(s); };
  const value = () => {
    skipWs();
    const tag = tokens[i++];
    if (!tag) throw new Error('xml');
    if (/^<(true|false)\s*\/>$/u.test(tag)) return tag.includes('true');
    if (/^<(string|data|date)\s*\/>$/u.test(tag)) return '';
    if (/^<(array|dict)\s*\/>$/u.test(tag)) return tag.includes('array') ? [] : {};
    const name = /^<(\w+)(?:\s[^>]*)?>$/u.exec(tag)?.[1];
    if (name === 'string' || name === 'data' || name === 'date') return text_('</' + name + '>');
    if (name === 'integer' || name === 'real') return Number(text_('</' + name + '>'));
    if (name === 'array') { const a = []; for (;;) { skipWs(); if (tokens[i] === '</array>') { i++; return a; } a.push(value()); } }
    if (name === 'dict') {
      const o = {};
      for (;;) { skipWs(); if (tokens[i] === '</dict>') { i++; return o; } if (tokens[i++] !== '<key>') throw new Error('xml'); const k = text_('</key>'); o[k] = value(); }
    }
    if (name === 'plist') { const v = value(); return v; }
    throw new Error('xml tag ' + tag);
  };
  return value();
}
