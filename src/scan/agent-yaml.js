// A bounded, static subset of YAML used in agent configuration. No tags, aliases or expansion.
function uncomment(line) {
  let quote = '', escaped = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (escaped) { escaped = false; continue; }
    if (quote === '"' && c === '\\') { escaped = true; continue; }
    if (quote) { if (c === quote) quote = ''; continue; }
    if (c === '"' || c === "'") quote = c;
    else if (c === '#' && (i === 0 || /\s/u.test(line[i - 1]))) return line.slice(0, i);
  }
  return line;
}

function scalar(text, depth = 0) {
  if (depth > 24) throw new Error('Deep YAML value');
  if (text.startsWith('"')) return JSON.parse(text);
  if (text.startsWith("'") && text.endsWith("'")) return text.slice(1, -1).replace(/''/gu, "'");
  if (/^(?:true|false)$/iu.test(text)) return text.toLowerCase() === 'true';
  if (/^(?:null|~)$/iu.test(text)) return null;
  if (text.startsWith('[') || text.startsWith('{')) {
    try { return JSON.parse(text); } catch { /* common YAML flow list with plain names */ }
    if (text.startsWith('[') && text.endsWith(']') && !/["'{}\[\]]/u.test(text.slice(1, -1))) {
      return text.slice(1, -1).split(',').map(x => x.trim()).filter(Boolean).map(x => scalar(x, depth + 1));
    }
    throw new Error('Unsupported flow value');
  }
  if (/^[!&*]/u.test(text)) throw new Error('Unsupported YAML directive');
  return text;
}

const pair = line => /^((?:'[^']+'|"[^"]+"|[^:]+?)):(?:\s+(.*)|\s*)$/u.exec(line);

export function parseAgentYaml(text) {
  const lines = [];
  let partial = false;
  for (const raw of text.replace(/^\uFEFF/u, '').split(/\r?\n/u)) {
    const indent = /^ */u.exec(raw)[0].length;
    if (raw[indent] === '\t') { partial = true; continue; }
    const value = uncomment(raw.slice(indent)).trimEnd();
    if (value && value !== '---' && value !== '...') lines.push({ indent, value });
    if (lines.length > 12_000) { partial = true; break; }
  }

  let index = 0;
  function block(indent, depth, isList = false) {
    if (depth > 24) throw new Error('Deep YAML block');
    const out = isList ? [] : Object.create(null);
    while (index < lines.length && lines[index].indent === indent) {
      const row = lines[index++];
      const item = /^-(?:\s+(.*)|$)/u.exec(row.value);
      if (isList) {
        if (!item) { index--; break; }
        const body = item[1] ?? '';
        if (pair(body)) {
          const childIndent = indent + /^-\s+/u.exec(row.value)[0].length;
          lines[--index] = { indent: childIndent, value: body };
          out.push(block(childIndent, depth + 1));
        } else out.push(valueOf(body, indent, depth, false));
      } else {
        const entry = pair(row.value);
        if (!entry || item) { partial = true; continue; }
        const key = scalar(entry[1].trim());
        const value = valueOf(entry[2] ?? '', indent, depth, true);
        if (typeof key === 'string' && key !== '<<') out[key] = value;
        else partial = true;
      }
    }
    return out;
  }

  function valueOf(body, indent, depth, allowIndentless) {
    const next = lines[index];
    const isList = /^-(?:\s|$)/u.test(next?.value ?? '');
    if (!body && next && (next.indent > indent || allowIndentless && next.indent === indent && isList)) {
      return block(next.indent, depth + 1, isList);
    }
    if (/^[>|][+-]?\d?$/u.test(body)) {
      const values = [];
      while (lines[index]?.indent > indent) values.push(lines[index++].value);
      return values.join(body[0] === '>' ? ' ' : '\n');
    }
    try { return scalar(body); } catch {
      partial = true;
      while (lines[index]?.indent > indent) index++;
      return null;
    }
  }

  const value = Object.create(null);
  try {
    while (index < lines.length) {
      if (lines[index].indent !== 0 || /^-(?:\s|$)/u.test(lines[index].value)) { partial = true; index++; continue; }
      Object.assign(value, block(0, 0));
    }
  } catch { partial = true; }
  return { value, partial };
}
