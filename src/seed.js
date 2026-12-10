// Recovery-phrase detection: runs of BIP39 English words with a VALID checksum. The words are never kept;
// callers get { words: 12|15|18|21|24, line, fingerprint } only.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

let WORDS, INDEX;
function load() {
  if (INDEX) return;
  // Normalise line endings first: a Windows checkout may turn LF into CRLF.
  const text = readFileSync(new URL('./bip39-english.txt', import.meta.url), 'utf8').replace(/\r\n/gu, '\n');
  if (createHash('sha256').update(text).digest('hex') !== '2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda') throw new Error('BIP39 word list damaged');
  WORDS = text.trim().split('\n');
  INDEX = new Map(WORDS.map((w, i) => [w, i]));
}

/** True when these words form a valid BIP39 mnemonic (checksum ok). */
export function validMnemonic(words) {
  load();
  if (![12, 15, 18, 21, 24].includes(words.length)) return false;
  const bits = words.map(w => INDEX.get(w)).map(i => (i ?? -1).toString(2).padStart(11, '0')).join('');
  if (bits.includes('-')) return false;
  const csLen = words.length / 3, entLen = bits.length - csLen;
  const ent = Buffer.alloc(entLen / 8);
  for (let i = 0; i < ent.length; i++) ent[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  const hash = createHash('sha256').update(ent).digest();
  const cs = [...hash].map(b => b.toString(2).padStart(8, '0')).join('').slice(0, csLen);
  return cs === bits.slice(entLen);
}

/** Find recovery phrases in text. Tokens may be numbered ("1. abandon", "1) abandon") or separated by commas/newlines. */
export function findSeeds(text, { max = 5 } = {}) {
  load();
  const hits = [];
  if (typeof text !== 'string' || text.length < 40) return hits;
  const re = /[a-z]+/gu;
  let run = [];
  const flush = () => {
    if (run.length >= 12) {
      // try the longest valid window first at each start
      for (let s = 0; s + 12 <= run.length && hits.length < max; s++) {
        for (const n of [24, 21, 18, 15, 12]) {
          if (s + n > run.length) continue;
          const words = run.slice(s, s + n).map(x => x.w);
          if (validMnemonic(words)) {
            hits.push({ words: n, line: lineOf(text, run[s].i), fingerprint: createHash('sha256').update(words.join(' ')).digest('hex').slice(0, 8) });
            s += n - 1; break;
          }
        }
      }
    }
    run = [];
  };
  for (let m; (m = re.exec(text)) && hits.length < max;) {
    const gap = run.length ? text.slice(run[run.length - 1].end, m.index) : '';
    if (run.length && !/^[\s,;.:)\-"'\d]*$/u.test(gap)) flush();
    if (INDEX.has(m[0])) run.push({ w: m[0], i: m.index, end: m.index + m[0].length });
    else flush();
  }
  flush();
  return hits;
}

const lineOf = (text, index) => { let n = 1; for (let i = 0; i < index; i++) if (text.charCodeAt(i) === 10) n++; return n; };
