// Minimal TOML reader for agent config files (Codex config.toml). Supports tables, dotted/quoted keys, strings
// (basic, literal, multi-line), numbers, booleans, arrays and inline tables. Returns null on anything it cannot parse.

export function parseToml(text) {
  try { return new Parser(text).parse(); } catch { return null; }
}

class Parser {
  constructor(text) { this.s = text.replace(/\r\n/gu, '\n'); this.i = 0; }
  parse() {
    const root = {};
    let table = root;
    while (this.i < this.s.length) {
      this.ws(true);
      if (this.i >= this.s.length) break;
      const c = this.s[this.i];
      if (c === '[') {
        const arr = this.s[this.i + 1] === '[';
        this.i += arr ? 2 : 1;
        const keys = this.keyPath();
        this.ws(); this.expect(']'); if (arr) this.expect(']');
        let t = root;
        for (const [n, k] of keys.entries()) {
          const last = n === keys.length - 1;
          if (last && arr) { t[k] ??= []; if (!Array.isArray(t[k])) throw new Error('type'); const o = {}; t[k].push(o); t = o; }
          else { t[k] ??= {}; t = Array.isArray(t[k]) ? t[k][t[k].length - 1] : t[k]; if (typeof t !== 'object') throw new Error('type'); }
        }
        table = t;
      } else {
        const keys = this.keyPath();
        this.ws(); this.expect('='); this.ws();
        const v = this.value();
        let t = table;
        for (const k of keys.slice(0, -1)) { t[k] ??= {}; t = t[k]; }
        t[keys[keys.length - 1]] = v;
      }
      this.ws(); this.comment();
      if (this.i < this.s.length && this.s[this.i] !== '\n') throw new Error('eol');
    }
    return root;
  }
  ws(newlines = false) { for (;;) { const c = this.s[this.i]; if (c === ' ' || c === '\t' || (newlines && c === '\n')) this.i++; else if (newlines && c === '#') this.comment(); else break; } }
  comment() { if (this.s[this.i] === '#') while (this.i < this.s.length && this.s[this.i] !== '\n') this.i++; }
  expect(ch) { if (this.s[this.i] !== ch) throw new Error('expected ' + ch); this.i++; }
  keyPath() {
    const keys = [];
    for (;;) {
      this.ws();
      const c = this.s[this.i];
      if (c === '"' || c === "'") keys.push(this.string());
      else { const m = /^[A-Za-z0-9_-]+/u.exec(this.s.slice(this.i, this.i + 200)); if (!m) throw new Error('key'); keys.push(m[0]); this.i += m[0].length; }
      this.ws();
      if (this.s[this.i] === '.') { this.i++; continue; }
      return keys;
    }
  }
  string() {
    const q = this.s[this.i];
    const multi = this.s.startsWith(q.repeat(3), this.i);
    if (multi) {
      this.i += 3; if (this.s[this.i] === '\n') this.i++;
      const end = this.s.indexOf(q.repeat(3), this.i); if (end < 0) throw new Error('string');
      const raw = this.s.slice(this.i, end); this.i = end + 3;
      return q === '"' ? unescape(raw.replace(/\\\n\s*/gu, '')) : raw;
    }
    this.i++;
    let out = '';
    while (this.i < this.s.length) {
      const c = this.s[this.i];
      if (c === '\n') throw new Error('string');
      if (c === q) { this.i++; return q === '"' ? unescape(out) : out; }
      if (q === '"' && c === '\\') { out += c + this.s[this.i + 1]; this.i += 2; continue; }
      out += c; this.i++;
    }
    throw new Error('string');
  }
  value() {
    const c = this.s[this.i];
    if (c === '"' || c === "'") return this.string();
    if (c === '[') {
      this.i++; const arr = [];
      for (;;) { this.ws(true); if (this.s[this.i] === ']') { this.i++; return arr; } arr.push(this.value()); this.ws(true); if (this.s[this.i] === ',') this.i++; }
    }
    if (c === '{') {
      this.i++; const o = {};
      for (;;) {
        this.ws(); if (this.s[this.i] === '}') { this.i++; return o; }
        const keys = this.keyPath(); this.ws(); this.expect('='); this.ws();
        let t = o; for (const k of keys.slice(0, -1)) { t[k] ??= {}; t = t[k]; }
        t[keys[keys.length - 1]] = this.value(); this.ws();
        if (this.s[this.i] === ',') this.i++;
      }
    }
    const m = /^(true|false|[+-]?(?:inf|nan)|[0-9+\-_.:eExobTZ]+)/u.exec(this.s.slice(this.i, this.i + 64));
    if (!m) throw new Error('value');
    this.i += m[0].length;
    if (m[0] === 'true') return true;
    if (m[0] === 'false') return false;
    const n = Number(m[0].replace(/_/gu, ''));
    return Number.isNaN(n) ? m[0] : n;
  }
}

function unescape(s) {
  return s.replace(/\\(u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|.)/gu, (_, e) => {
    if (e[0] === 'u' || e[0] === 'U') return String.fromCodePoint(parseInt(e.slice(1), 16));
    return { n: '\n', t: '\t', r: '\r', '"': '"', '\\': '\\', b: '\b', f: '\f' }[e] ?? e;
  });
}
