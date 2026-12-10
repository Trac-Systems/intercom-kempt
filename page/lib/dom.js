// Tiny DOM helpers. h('div.k-card#x', {onclick, tip, style:{…}}, children…) -> Element.
// Every string child becomes a text node: machine data (titles, paths, expert facts) is never parsed as HTML.

const SVGNS = 'http://www.w3.org/2000/svg';

function apply(el, props) {
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'style') Object.assign(el.style, v);
    else if (k === 'class') el.classList.add(...String(v).split(/\s+/).filter(Boolean));
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else if (k === 'tip') el.dataset.tip = v;
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'ref') v(el);
    else if (k in el && !(el instanceof SVGElement) && k !== 'list' && k !== 'form') el[k] = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
}

function add(el, kids) {
  for (const c of kids.flat(Infinity)) {
    if (c == null || c === false || c === true) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
}

function parse(sel) {
  const tag = sel.match(/^[a-z0-9-]*/i)[0] || 'div';
  const cls = [...sel.matchAll(/\.([\w-]+)/g)].map(x => x[1]);
  const id = (sel.match(/#([\w-]+)/) || [])[1];
  return { tag, cls, id };
}

const isProps = p => p && typeof p === 'object' && !(p instanceof Node) && !Array.isArray(p);

export function h(sel, props, ...kids) {
  if (!isProps(props)) { kids.unshift(props); props = null; }
  const { tag, cls, id } = parse(sel);
  const el = document.createElement(tag);
  if (cls.length) el.classList.add(...cls);
  if (id) el.id = id;
  apply(el, props);
  add(el, kids);
  return el;
}

export function s(sel, props, ...kids) {
  if (!isProps(props)) { kids.unshift(props); props = null; }
  const { tag, cls, id } = parse(sel);
  const el = document.createElementNS(SVGNS, tag);
  if (cls.length) el.setAttribute('class', cls.join(' '));
  if (id) el.id = id;
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'tip') el.dataset.tip = v;
    else el.setAttribute(k, v);
  }
  add(el, kids);
  return el;
}

export function mount(el, ...kids) {
  el.replaceChildren();
  add(el, kids);
  return el;
}

// Stroke icons (24 grid), the same set as the mockups. Built from constant shapes, never from data.
const P = {
  home: [['path', 'M3 10.5 12 3l9 7.5'], ['path', 'M5 9.5V21h14V9.5'], ['path', 'M10 21v-6h4v6']],
  shield: [['path', 'M12 3 4.5 6v5.5c0 4.6 3.2 8.3 7.5 9.5 4.3-1.2 7.5-4.9 7.5-9.5V6L12 3z']],
  shieldok: [['path', 'M12 3 4.5 6v5.5c0 4.6 3.2 8.3 7.5 9.5 4.3-1.2 7.5-4.9 7.5-9.5V6L12 3z'], ['path', 'm8.8 12 2.3 2.3 4.2-4.5']],
  shieldalert: [['path', 'M12 3 4.5 6v5.5c0 4.6 3.2 8.3 7.5 9.5 4.3-1.2 7.5-4.9 7.5-9.5V6L12 3z'], ['path', 'M12 8v4.5M12 15.8h.01']],
  broom: [['path', 'M20 3 11.5 11.5'], ['path', 'M8.5 10 14 15.5 11.5 21C8 20.5 4 17 3 13.5z'], ['path', 'M6.5 16.5 9 14M9.5 19l2-2']],
  bot: [['rect', { x: 4, y: 7.5, width: 16, height: 12, rx: 3 }], ['path', 'M12 3.5v4M2 13v2.5M22 13v2.5'], ['path', 'M9 13v1.5M15 13v1.5']],
  chart: [['path', 'M3 21h18'], ['path', 'M6 17v-5M10.5 17V7M15 17v-8M19.5 17V4']],
  sliders: [['path', 'M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1'], ['circle', { cx: 15, cy: 6, r: 2 }], ['circle', { cx: 9, cy: 12, r: 2 }], ['circle', { cx: 17, cy: 18, r: 2 }]],
  laptop: [['rect', { x: 4, y: 5, width: 16, height: 11, rx: 1.5 }], ['path', 'M2 19.5h20']],
  monitor: [['rect', { x: 3, y: 4, width: 18, height: 12, rx: 1.5 }], ['path', 'M8 20.5h8M12 16v4.5']],
  server: [['rect', { x: 3, y: 4, width: 18, height: 7, rx: 1.5 }], ['rect', { x: 3, y: 13, width: 18, height: 7, rx: 1.5 }], ['path', 'M7 7.5h.01M7 16.5h.01']],
  disk: [['path', 'M3 13h18'], ['path', 'M5.5 5h13L21 13v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-5z'], ['path', 'M7 16h.01M10 16h.01']],
  chip: [['rect', { x: 6, y: 6, width: 12, height: 12, rx: 1.5 }], ['path', 'M9 2.5V6M15 2.5V6M9 18v3.5M15 18v3.5M2.5 9H6M2.5 15H6M18 9h3.5M18 15h3.5']],
  right: [['path', 'm9 6 6 6-6 6']],
  left: [['path', 'm15 6-6 6 6 6']],
  down: [['path', 'm6 9 6 6 6-6']],
  up: [['path', 'm6 15 6-6 6 6']],
  ext: [['path', 'M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5']],
  scan: [['path', 'M20 11a8 8 0 1 0-2.3 5.7'], ['path', 'M20 4.5V11h-6.5']],
  key: [['circle', { cx: 7.5, cy: 15.5, r: 4.5 }], ['path', 'm10.7 12.3 9.3-9.3M16 7l3 3M13.5 9.5l2 2']],
  pkg: [['path', 'M21 7.5 12 3 3 7.5v9l9 4.5 9-4.5z'], ['path', 'm3 7.5 9 4.5 9-4.5M12 12v9']],
  undo: [['path', 'M9 14 4 9l5-5'], ['path', 'M4 9h10.5a5.5 5.5 0 0 1 0 11H11']],
  lock: [['rect', { x: 4.5, y: 11, width: 15, height: 10, rx: 2 }], ['path', 'M8 11V7.5a4 4 0 0 1 8 0V11']],
  folder: [['path', 'M3 7a1 1 0 0 1 1-1h5l2 2h9a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z']],
  pulse: [['path', 'M3 12h4l3-7 4 14 3-7h4']],
  chat: [['path', 'M21 15a2 2 0 0 1-2 2H8l-5 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z']],
  archive: [['rect', { x: 3, y: 4, width: 18, height: 5, rx: 1 }], ['path', 'M5 9v10a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V9M10 13h4']],
  box: [['path', 'M3 4h18v4H3z'], ['path', 'M5 8v11a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8'], ['path', 'M12 17v-5M9.5 14.5 12 12l2.5 2.5']],
  check: [['path', 'm5 12.5 4.5 4.5L19 7']],
  x: [['path', 'M6 6l12 12M18 6 6 18']],
  clock: [['circle', { cx: 12, cy: 12, r: 9 }], ['path', 'M12 7v5l3 2']],
  globe: [['circle', { cx: 12, cy: 12, r: 9 }], ['path', 'M3 12h18M12 3c2.5 2.5 3.5 5.5 3.5 9s-1 6.5-3.5 9c-2.5-2.5-3.5-5.5-3.5-9s1-6.5 3.5-9z']],
  info: [['circle', { cx: 12, cy: 12, r: 9 }], ['path', 'M12 11v5M12 8h.01']],
  file: [['path', 'M14 3H6a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8z'], ['path', 'M14 3v5h5']],
  ban: [['circle', { cx: 12, cy: 12, r: 9 }], ['path', 'M5.6 5.6l12.8 12.8']],
  moon: [['path', 'M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z']],
  plug: [['path', 'M9 2.5V7M15 2.5V7M6 7h12v4a6 6 0 0 1-12 0zM12 17v4.5']],
  eye: [['path', 'M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z'], ['circle', { cx: 12, cy: 12, r: 3 }]],
  eyeoff: [['path', 'M3 3l18 18M10.6 5.1A10 10 0 0 1 12 5c6.4 0 10 7 10 7a17 17 0 0 1-3 3.8M6.6 6.6C3.7 8.4 2 12 2 12s3.6 7 10 7a9.7 9.7 0 0 0 5.4-1.6'], ['path', 'M9.9 9.9a3 3 0 0 0 4.2 4.2']],
  plus: [['path', 'M12 5v14M5 12h14']],
  list: [['path', 'M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01']],
  startup: [['path', 'M12 3v9'], ['path', 'M6.3 6.8a8 8 0 1 0 11.4 0']],
  puzzle: [['path', 'M10 3.5a2 2 0 0 1 4 0V5h4a1 1 0 0 1 1 1v4h-1.5a2 2 0 0 0 0 4H19v4a1 1 0 0 1-1 1h-4v-1.5a2 2 0 0 0-4 0V19H6a1 1 0 0 1-1-1v-4h1.5a2 2 0 0 0 0-4H5V6a1 1 0 0 1 1-1h4z']],
  wallet: [['path', 'M3 7h15a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7zm0 0V6a2 2 0 0 1 2-2h11M16 13.5h.01']],
  gauge: [['path', 'M4.5 18a8.5 8.5 0 1 1 15 0'], ['path', 'm12 13.5 4-4.5'], ['circle', { cx: 12, cy: 14, r: 1.3 }]],
  usb: [['rect', { x: 7, y: 9, width: 10, height: 12, rx: 1.5 }], ['path', 'M9 9V3.5h6V9M10.5 6h.01M13.5 6h.01']],
  radar: [['circle', { cx: 12, cy: 12, r: 9 }], ['circle', { cx: 12, cy: 12, r: 4.5 }], ['path', 'M12 12l6-6']],
};

const cache = new Map();
function shape(name) {
  if (!cache.has(name)) cache.set(name, (P[name] || P.info).map(([tag, d]) => typeof d === 'string' ? [tag, { d }] : [tag, d]));
  return cache.get(name);
}

export function icon(name, cls = '') {
  const svg = s('svg.k-ic' + (cls ? '.' + cls.split(' ').join('.') : ''), { viewBox: '0 0 24 24', 'aria-hidden': 'true' });
  for (const [tag, attrs] of shape(name)) svg.append(s(tag, attrs));
  return svg;
}

let logoN = 0;
export function logo() {
  const id = 'kgrad' + (++logoN);
  return s('svg', { viewBox: '0 0 32 32', 'aria-label': 'Kempt', class: 'k-mark' },
    s('defs', s('linearGradient', { id, x1: 3, y1: 4, x2: 29, y2: 28, gradientUnits: 'userSpaceOnUse' },
      s('stop', { offset: 0, 'stop-color': '#c54459' }), s('stop', { offset: 1, 'stop-color': '#f79e6d' }))),
    s('g', { fill: `url(#${id})` },
      s('rect', { x: 4, y: 3.5, width: 6.5, height: 25, rx: 1.6 }),
      s('path', { d: 'M12.6 15.1 20.4 4.2c.3-.45.8-.7 1.3-.7h5.2c.8 0 1.2.9.75 1.5L19.4 15.1z' }),
      s('path', { d: 'M12.6 16.9h6.8l8.25 10.1c.5.6.05 1.5-.75 1.5h-5.2c-.5 0-1-.25-1.3-.7z' }),
      s('circle', { cx: 26.2, cy: 16, r: 2.1 })));
}
