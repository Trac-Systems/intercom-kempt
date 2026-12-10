// Shared UI pieces: tooltips, toasts, pills, toggles, expert details, drawer.
import { h, icon } from './dom.js';
import { isNum, stamp, size, count } from './fmt.js';
import { rangeText } from './paging.js';

// ---------- tooltips: any element with data-tip (hover, focus, tap on the small "i") ----------
let bubble, bubbleFor;
function showTip(el) {
  const text = el.dataset.tip;
  if (!text) return;
  if (!bubble) { bubble = h('div.k-bubble', { role: 'tooltip' }); document.body.append(bubble); }
  bubble.textContent = text;
  bubble.classList.add('k-on');
  bubbleFor = el;
  const r = el.getBoundingClientRect();
  const bw = bubble.offsetWidth, bh = bubble.offsetHeight, vw = document.documentElement.clientWidth;
  const x = Math.max(8, Math.min(vw - bw - 8, r.left + r.width / 2 - bw / 2));
  let y = r.top - bh - 8;
  if (y < 8) y = r.bottom + 8;
  bubble.style.left = x + 'px';
  bubble.style.top = y + 'px';
}
function hideTip() { bubble?.classList.remove('k-on'); bubbleFor = null; }
export function initTips() {
  const find = t => (t instanceof Element ? t.closest('[data-tip]') : null);
  document.addEventListener('pointerover', e => { if (e.pointerType === 'mouse') { const el = find(e.target); if (el) showTip(el); } });
  document.addEventListener('pointerout', e => { if (e.pointerType === 'mouse' && find(e.target) && !find(e.relatedTarget)) hideTip(); });
  document.addEventListener('focusin', e => { const el = find(e.target); if (el) showTip(el); });
  document.addEventListener('focusout', hideTip);
  document.addEventListener('click', e => {
    const el = find(e.target);
    if (el && el.classList.contains('k-tipdot')) { e.preventDefault(); bubbleFor === el ? hideTip() : showTip(el); }
    else hideTip();
  }, true);
  window.addEventListener('scroll', hideTip, true);
}
export const tipDot = text => h('button.k-tipdot', { type: 'button', tip: text, 'aria-label': 'More about this' }, icon('info', 'k-xs'));

// ---------- toasts: at most three on screen; the same text again only restarts its timer ----------
let toastBox;
const TOASTS = 3;
export function toast(msg, kind = 'ok') {
  if (!toastBox) { toastBox = h('div.k-toasts', { role: 'status', 'aria-live': 'polite' }); document.body.append(toastBox); }
  const text = String(msg).slice(0, 300);
  for (const old of [...toastBox.children]) if (old.dataset.text === kind + ':' + text) { clearTimeout(old.t1); clearTimeout(old.t2); old.remove(); }
  while (toastBox.children.length >= TOASTS) toastBox.firstElementChild.remove();
  const t = h('div.k-toast.k-' + kind, { dataset: { text: kind + ':' + text } }, icon(kind === 'bad' ? 'info' : 'check', 'k-s'), h('span', text));
  toastBox.append(t);
  t.t1 = setTimeout(() => t.classList.add('k-out'), kind === 'bad' ? 6000 : 3500);
  t.t2 = setTimeout(() => t.remove(), kind === 'bad' ? 6400 : 3900);
}
/** Show a tool error calmly. Never a stack: only the message the app sent. */
export function fail(e) { toast(e?.message && typeof e.message === 'string' ? e.message : 'That did not work', 'bad'); }

// ---------- small pieces ----------
const LEVEL = { alarm: ['k-bad', 'Alarm'], warn: ['k-warn', 'Warning'], info: ['k-off', 'Note'], ok: ['k-ok', 'Fine'] };
export const levelClass = l => (LEVEL[l] ?? LEVEL.info)[0];
export function pill(level, text) {
  const [cls, label] = LEVEL[level] ?? LEVEL.info;
  return h('span.k-pill.' + cls, h('span.k-dot'), text ?? label);
}
export const dot = level => h('span.k-dot.' + levelClass(level));

export function sizeEl(bytes, cls = '') {
  return h('b.k-num' + (cls ? '.' + cls : ''), size(bytes));
}

export function toggle(on, onchange, label) {
  const b = h('button.k-toggle', { type: 'button', role: 'switch', 'aria-checked': String(!!on), 'aria-label': label });
  b.classList.toggle('k-on', !!on);
  b.addEventListener('click', () => onchange(!b.classList.contains('k-on')));
  return b;
}

export function check(state, onchange, label) {
  // state: true | false | 'part'
  const b = h('button.k-check', { type: 'button', role: 'checkbox', 'aria-checked': state === 'part' ? 'mixed' : String(!!state), 'aria-label': label });
  if (state === 'part') b.classList.add('k-part'); else if (state) b.classList.add('k-on');
  b.addEventListener('click', e => { e.stopPropagation(); onchange(state !== true); });
  return b;
}

export function seg(options, value, onchange, label) {
  return h('div.k-seg', { role: 'radiogroup', 'aria-label': label },
    options.map(([v, text]) => h('button', { type: 'button', role: 'radio', 'aria-checked': String(v === value), class: v === value ? 'k-on' : '', onclick: () => v !== value && onchange(v) }, text)));
}

/** A button that asks once more before doing something that cannot be undone. */
export function confirmButton(label, sure, run, cls = 'k-btn.k-sm.k-ghost') {
  let armed = false, t;
  const b = h('button.' + cls, { type: 'button' }, label);
  b.addEventListener('click', async () => {
    if (!armed) { armed = true; b.textContent = sure; b.classList.add('k-armed'); t = setTimeout(() => { armed = false; b.textContent = label; b.classList.remove('k-armed'); }, 4000); return; }
    clearTimeout(t); b.disabled = true;
    try { await run(); } finally { b.disabled = false; armed = false; b.textContent = label; b.classList.remove('k-armed'); }
  });
  return b;
}

/** Run an async action from a button: disable while busy, toast errors. */
export async function busy(btn, fn) {
  if (btn) btn.disabled = true;
  try { return await fn(); } catch (e) { fail(e); return undefined; } finally { if (btn) btn.disabled = false; }
}

// ---------- expert details: the raw facts, shown as text ----------
const label = k => String(k).replace(/([a-z])([A-Z])/g, (_, a, b) => a + ' ' + b.toLowerCase()).replace(/[_-]+/g, ' ').replace(/^./, c => c.toUpperCase());
function value(k, v) {
  if (v == null) return h('span.k-r.k-dim', '–');
  if (typeof v === 'boolean') return h('span.k-r', v ? 'yes' : 'no');
  if (typeof v === 'number') {
    if (/bytes|size/i.test(k) && v > 1024) return h('span.k-r', size(v), h('small', String(v) + ' bytes'));
    if (/(^at$|At$|time|since|seen|date)/i.test(k) && v > 1e12 && v < 1e14) return h('span.k-r', stamp(v));
    return h('span.k-r', isNum(v) ? String(v) : '–');
  }
  if (typeof v === 'string') return h('span.k-r', v.length > 2000 ? v.slice(0, 2000) + '…' : v);
  if (Array.isArray(v) && v.every(x => x == null || typeof x !== 'object')) return h('span.k-r', v.slice(0, 50).map(x => h('span.k-line', String(x))), v.length > 50 ? h('small', '+ ' + (v.length - 50) + ' more') : null);
  let text;
  try { text = JSON.stringify(v, null, 2); } catch { text = String(v); }
  return h('pre.k-r.k-json', text.length > 6000 ? text.slice(0, 6000) + '\n…' : text);
}
export function expertTable(obj, extra = []) {
  const rows = [...extra, ...Object.entries(obj && typeof obj === 'object' ? obj : {})].slice(0, 60);
  if (!rows.length) return h('div.k-details', h('div.k-kv', h('span', 'Nothing more is known')));
  return h('div.k-details', rows.map(([k, v]) => h('div.k-kv', h('span', label(k)), value(k, v))));
}
export function expander(title, body, open = false) {
  const d = h('details.k-exp', { open }, h('summary.k-details-h', icon('right', 'k-s k-chev'), title));
  d.append(typeof body === 'function' ? body() : body);
  return d;
}

// ---------- drawer ----------
export function drawer(title, body, onclose) {
  const close = () => { wrap.classList.add('k-out'); setTimeout(() => wrap.remove(), 180); document.removeEventListener('keydown', esc); onclose?.(); };
  const esc = e => { if (e.key === 'Escape') close(); };
  const panel = h('aside.k-drawer', { role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
    h('div.k-drawer-h', h('h2', title), h('button.k-ib', { type: 'button', 'aria-label': 'Close', onclick: close }, icon('x'))),
    h('div.k-drawer-b', body));
  const wrap = h('div.k-scrim', { onclick: e => { if (e.target === wrap) close(); } }, panel);
  document.addEventListener('keydown', esc);
  document.body.append(wrap);
  panel.querySelector('button')?.focus();
  return { close, panel };
}

export function empty(iconName, title, text) {
  return h('div.k-empty', icon(iconName), h('b', title), text ? h('span', text) : null);
}

// ---------- dialogs: a question that names the thing, with an optional body (preview text, steps) ----------
/** ask({ title, text, body, ok, cancel }) -> Promise<boolean>. Escape, Cancel or a click outside = false. */
export function ask({ title, text, body, ok = 'OK', cancel = 'Cancel' }) {
  return new Promise(resolve => {
    let done = false;
    const end = v => { if (done) return; done = true; wrap.classList.add('k-out'); setTimeout(() => wrap.remove(), 160); document.removeEventListener('keydown', esc); resolve(v); };
    const esc = e => { if (e.key === 'Escape') end(false); };
    const yes = h('button.k-btn.k-sec', { type: 'button', onclick: () => end(true) }, ok);
    const box = h('div.k-modal.k-card', { role: 'alertdialog', 'aria-modal': 'true', 'aria-label': title },
      h('h2', title), text ? h('p.k-muted', text) : null, body ?? null,
      h('div.k-modal-b', h('button.k-btn.k-ghost', { type: 'button', onclick: () => end(false) }, cancel), yes));
    const wrap = h('div.k-scrim.k-center', { onclick: e => { if (e.target === wrap) end(false); } }, box);
    document.addEventListener('keydown', esc);
    document.body.append(wrap);
    yes.focus();
  });
}

/** Copy text; when the clipboard is not allowed (some iframes), select it so the person can copy it by hand. */
export async function copy(text, selectEl) {
  try { await navigator.clipboard.writeText(text); toast('Copied'); return true; } catch {
    if (selectEl) { const r = document.createRange(); r.selectNodeContents(selectEl); const s = getSelection(); s.removeAllRanges(); s.addRange(r); }
    toast('Press Cmd+C or Ctrl+C to copy the selected text', 'bad');
    return false;
  }
}
/** A read-only block of text with a Copy button (prompts, requests for an agent, rule previews). */
export function copyBox(text, label = 'Copy') {
  const pre = h('pre.k-copytext', text);
  return h('div.k-copybox', pre, h('button.k-btn.k-sec.k-sm', { type: 'button', onclick: () => copy(text, pre) }, icon('file', 'k-s'), label));
}

// ---------- windows: every list shows a page at a time ----------
/** "26–50 of 600  ‹ ›" under a list, or null when it all fits. go(cursor) moves the window. */
export function pager({ cursor = 0, shown = 0, total = 0, limit = 25, next = null }, go, label = 'items') {
  const text = rangeText(cursor, shown, total);
  if (!text) return null;
  const hasNext = next != null ? true : cursor + limit < total;
  return h('div.k-pager', { role: 'navigation', 'aria-label': 'More ' + label },
    h('small.k-dim.k-num', text.replace(/\d+/g, n => count(Number(n)))),
    h('span.k-sp'),
    h('button.k-btn.k-ghost.k-sm', { type: 'button', disabled: cursor <= 0, 'aria-label': 'Previous ' + label, onclick: () => go(Math.max(0, cursor - limit)) }, icon('left', 'k-s')),
    h('button.k-btn.k-ghost.k-sm', { type: 'button', disabled: !hasNext, 'aria-label': 'Next ' + label, onclick: () => go(next ?? cursor + limit) }, icon('right', 'k-s')));
}
/** A small search field that keeps focus while the list under it repaints. */
export function searchBox(value, oninput, label) {
  const input = h('input.k-input.k-search', { type: 'search', value: value ?? '', placeholder: 'Search', 'aria-label': label, spellcheck: false, autocomplete: 'off', maxLength: 60 });
  let t;
  input.addEventListener('input', () => { clearTimeout(t); t = setTimeout(() => oninput(input.value.trim()), 250); });
  return input;
}
