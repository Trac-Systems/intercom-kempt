import { stripJsonComments } from '../../walk.js';
import { packageName } from '../../intel/versions.js';

const JS_NAME = '(?:@[a-z0-9_][a-z0-9._-]*/)?[a-z0-9_][a-z0-9._-]*';
const JS_SELECTOR = new RegExp('^(' + JS_NAME + ')@(.+)$', 'iu');
const NAME_RULES = {
  npm: new RegExp('^' + JS_NAME + '$', 'iu'),
  PyPI: /^[a-z0-9][a-z0-9._-]*$/iu,
  'crates.io': /^[a-z0-9_][a-z0-9_-]*$/iu,
  Go: /^[a-z0-9][a-z0-9._~+/-]*$/iu,
  RubyGems: /^[a-z0-9_][a-z0-9._-]*$/iu,
  Packagist: /^[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*$/iu,
  NuGet: /^[a-z0-9][a-z0-9._-]*$/iu,
  Maven: /^[a-z0-9_][a-z0-9_.-]*:[a-z0-9_][a-z0-9_.-]*$/iu,
};
const RELEASE = /^[a-z0-9][a-z0-9._!+-]{0,255}$/iu;
const NPM_RELEASE = /^v?[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.-]+)?(?:\+[a-z0-9.-]+)?$/iu;
const ownEntries = value => value && typeof value === 'object' && !Array.isArray(value) ? Object.entries(value) : [];
const lines = text => text.split(/\r?\n/u);

function object(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Unsupported file format');
  return value;
}

function readObject(text, jsonc = false) {
  return object(JSON.parse(jsonc ? stripJsonComments(text) : text));
}

function push(out, ecosystem, name, version, evidence = 'locked') {
  if (typeof name !== 'string' || name.length > 256 || !NAME_RULES[ecosystem].test(name)) return;
  if (version !== null && (typeof version !== 'string' || !RELEASE.test(version))) return;
  const normalized = packageName(ecosystem, name);
  out.push({ ecosystem, name: normalized, version, evidence, displayName: ecosystem === 'crates.io' ? name : normalized });
}

function npmPackage(out, name, version, evidence = 'locked') {
  if (typeof version !== 'string') return;
  const alias = version.startsWith('npm:') ? JS_SELECTOR.exec(version.slice(4)) : null;
  if (alias) [, name, version] = alias;
  if (NPM_RELEASE.test(version)) push(out, 'npm', name, version, evidence);
}

export function parseNpmLock(text) {
  const lock = readObject(text), out = [];
  if (lock.packages && [2, 3].includes(lock.lockfileVersion)) {
    for (const [location, pkg] of Object.entries(object(lock.packages))) {
      const match = /(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)$/u.exec(location);
      if (match && pkg && !pkg.link && !/^(?:git[+:]|file:|link:)/iu.test(pkg.resolved ?? '')) {
        npmPackage(out, pkg.name ?? match[1], pkg.version);
      }
    }
  } else if (lock.lockfileVersion === 1) {
    const pending = [lock.dependencies];
    while (pending.length) {
      for (const [name, pkg] of ownEntries(pending.pop())) {
        if (!pkg || typeof pkg !== 'object') continue;
        npmPackage(out, name, pkg.version);
        if (pkg.dependencies) pending.push(pkg.dependencies);
      }
    }
  } else if (![1, 2, 3].includes(lock.lockfileVersion) || !lock.packages) {
    throw new Error('Unsupported npm lockfile version');
  }
  return out;
}

function scalar(text) {
  const value = text.trim();
  if (value.startsWith('"')) {
    const quoted = /^"(?:[^"\\]|\\.)*"/u.exec(value);
    if (!quoted) return '';
    try { return JSON.parse(quoted[0]); } catch { return ''; }
  }
  if (value.startsWith("'")) return /^'((?:[^']|'')*)'/u.exec(value)?.[1].replaceAll("''", "'") ?? '';
  return value.replace(/\s+#.*$/u, '').trimEnd();
}

export function parsePnpmLock(text) {
  const out = [], snapshots = [];
  let section = '', version, indent = 0, packagesSeen = false;
  for (const line of lines(text)) {
    const top = /^([a-zA-Z]+):\s*(.*?)\s*$/u.exec(line);
    if (top) {
      section = top[1];
      indent = 0;
      if (section === 'lockfileVersion') version = scalar(top[2]);
      if (section === 'packages') packagesSeen = true;
      continue;
    }
    if (section !== 'packages' && section !== 'snapshots') continue;
    const keyed = /^( +)(.*?):(?:\s*\{.*\})?\s*(?:#.*)?$/u.exec(line);
    if (!keyed) continue;
    indent ||= keyed[1].length;
    if (indent !== keyed[1].length) continue;
    const key = scalar(keyed[2]).replace(/^\//u, '');
    const selector = JS_SELECTOR.exec(key) ?? /^((?:@[^/]+\/)?[^/]+)\/([^/]+)$/u.exec(key);
    if (selector) npmPackage(section === 'packages' ? out : snapshots, selector[1], selector[2].split('(')[0]);
  }
  if (!/^[6-9](?:\.[0-9]+)?$/u.test(version ?? '')) throw new Error('Unsupported pnpm lockfile version');
  return packagesSeen ? out : snapshots;
}

function yarnIdentity(selector) {
  const selected = JS_SELECTOR.exec(selector);
  if (!selected) return null;
  let [, name, spec] = selected;
  spec = spec.replace(/^virtual:[^#]+#/u, '');
  if (spec.startsWith('npm:')) {
    spec = spec.slice(4);
    const alias = JS_SELECTOR.exec(spec);
    if (alias) [, name, spec] = alias;
  } else if (spec.startsWith('patch:')) {
    try { return yarnIdentity(decodeURIComponent(spec.slice(6).split('#')[0])); } catch { return null; }
  } else if (/(?:[:/]|^git\+)/u.test(spec)) {
    return null;
  }
  return name;
}

export function parseYarnLock(text) {
  const out = [];
  let selector, version, resolution, berry = false;
  function flush() {
    const selected = berry ? resolution : selector;
    if (selected) npmPackage(out, yarnIdentity(selected), version);
  }
  for (const line of lines(text)) {
    if (/^\S.*:\s*$/u.test(line) && !line.startsWith('#')) {
      flush();
      const header = line.trimEnd().slice(0, -1);
      berry ||= header === '__metadata';
      selector = header.startsWith('"') ? scalar(header) : header.split(/,\s/u)[0];
      version = resolution = undefined;
    } else {
      const field = /^\s+(version|resolution)(?::\s*|\s+)(\S.*)$/u.exec(line);
      if (field?.[1] === 'version') version = scalar(field[2]);
      if (field?.[1] === 'resolution') resolution = scalar(field[2]);
    }
  }
  flush();
  return out;
}

export function parseBunLock(text) {
  const lock = readObject(text, true), out = [];
  for (const [, values] of ownEntries(lock.packages)) {
    if (!Array.isArray(values) || typeof values[0] !== 'string') continue;
    const versioned = JS_SELECTOR.exec(values[0]);
    if (versioned) npmPackage(out, versioned[1], versioned[2]);
  }
  return out;
}

export function parseRequirements(text) {
  const out = [];
  for (const raw of lines(text.replace(/\\\r?\n/gu, ' '))) {
    const line = raw.trim().split(/\s+#|;|\s+--/u)[0].trim();
    const requirement = /^([a-z0-9][a-z0-9._-]*)(?:\[[^\]]+\])?\s*(.*)$/iu.exec(line);
    if (!requirement) continue;
    const spec = requirement[2].replace(/^\(\s*(.*?)\s*\)$/u, '$1');
    if (spec && !/^[<>=!~@]/u.test(spec)) continue;
    const pin = /^==\s*([a-z0-9][a-z0-9._!+-]*)$/iu.exec(spec);
    push(out, 'PyPI', requirement[1], pin?.[1] ?? null, 'declared');
  }
  return out;
}

function parseTomlPackages(text, ecosystem) {
  const out = [];
  let pkg, reading = false;
  function flush() {
    if (!pkg || !pkg.version) return;
    if (ecosystem === 'crates.io' && (pkg.source?.startsWith('git+') || pkg.source?.startsWith('path+'))) return;
    if (ecosystem === 'PyPI' && (pkg.type === 'directory' || pkg.type === 'git' || pkg.type === 'file'
      || /^\{\s*(?:editable|directory|path|git)\s*=/u.test(pkg.source ?? ''))) return;
    push(out, ecosystem, pkg.name, pkg.version);
  }
  for (const line of lines(text)) {
    if (/^\s*\[\[package\]\]\s*(?:#.*)?$/u.test(line)) {
      flush();
      pkg = {};
      reading = true;
    } else if (/^\s*\[/u.test(line)) {
      reading = false;
      if (pkg && /^\s*\[package\.source\]/u.test(line)) reading = 'source';
    } else if (reading) {
      const field = /^\s*(name|version|source|type)\s*=\s*(.*)$/u.exec(line);
      if (field && (reading !== 'source' || field[1] === 'type')) pkg[field[1]] = scalar(field[2]);
    }
  }
  flush();
  return out;
}

export const parsePoetryLock = text => parseTomlPackages(text, 'PyPI');
export const parseUvLock = text => parseTomlPackages(text, 'PyPI');
export const parseCargoLock = text => parseTomlPackages(text, 'crates.io');

export function parsePipfileLock(text) {
  const lock = readObject(text), out = [];
  for (const [category, packages] of Object.entries(lock)) {
    if (category.startsWith('_')) continue;
    for (const [name, entry] of ownEntries(packages)) {
      if (!entry || entry.git || entry.path || entry.file) continue;
      const pin = typeof entry.version === 'string' ? /^==([^*]+)$/u.exec(entry.version) : null;
      push(out, 'PyPI', name, pin?.[1] ?? null, pin ? 'locked' : 'declared');
    }
  }
  return out;
}

export function parseGoMod(text) {
  const out = [], requirements = [], replacements = new Map(), excluded = new Set();
  let block = '';
  for (const raw of lines(text)) {
    const line = raw.replace(/\/\/.*$/u, '').trim();
    if (line === ')') { block = ''; continue; }
    const group = /^(require|replace|exclude)\s*\($/u.exec(line);
    if (group) { block = group[1]; continue; }
    const directive = /^(require|replace|exclude)\s+(.+)$/u.exec(line);
    const kind = directive?.[1] ?? block;
    const rest = directive?.[2] ?? line;
    if (kind === 'replace') {
      const parts = rest.split(/\s*=>\s*/u);
      if (parts.length !== 2) continue;
      const [old, chosen] = parts.map(part => part.trim().split(/\s+/u).map(scalar));
      replacements.set(old.join(' '), chosen);
    } else if (kind === 'require' || kind === 'exclude') {
      const [name, version] = rest.split(/\s+/u).map(scalar);
      if (!/^v[0-9]/u.test(version ?? '')) continue;
      if (kind === 'require') requirements.push([name, version]);
      else excluded.add(name + ' ' + version);
    }
  }
  for (const [name, version] of requirements) {
    const key = name + ' ' + version;
    const replacement = replacements.get(key) ?? replacements.get(name);
    if (replacement) {
      if (replacement[1]) push(out, 'Go', replacement[0], replacement[1]);
    } else if (!excluded.has(key)) {
      push(out, 'Go', name, version);
    }
  }
  return out;
}

export function parseGoSum(text) {
  const out = [];
  for (const line of lines(text)) {
    const [name, version, digest] = line.trim().split(/\s+/u);
    if (/^v[0-9]/u.test(version ?? '') && /^h[0-9]+:/u.test(digest ?? '')) {
      push(out, 'Go', name, version.replace(/\/go\.mod$/u, ''), 'checksum');
    }
  }
  return out;
}

export function parseGemfileLock(text) {
  const out = [];
  let gems = false, specs = false;
  for (const line of lines(text)) {
    if (/^\S/u.test(line)) { gems = line === 'GEM'; specs = false; }
    if (!gems) continue;
    if (/^  \S/u.test(line)) specs = line.trim() === 'specs:';
    const match = specs && /^ {4}(\S+) \(([^ )]+)\)$/u.exec(line);
    if (match) {
      const version = match[2].replace(/-(?:ruby|java|(?:x64|x86|x86_64|arm64|aarch64|universal|arm|powerpc|riscv64)-[a-z0-9_.-]+)$/iu, '');
      push(out, 'RubyGems', match[1], version);
    }
  }
  return out;
}

export function parseComposerLock(text) {
  const lock = readObject(text), out = [];
  for (const packages of [lock.packages, lock['packages-dev']]) {
    if (!Array.isArray(packages)) continue;
    for (const pkg of packages) if (pkg && !/^dev-/u.test(pkg.version ?? '')) push(out, 'Packagist', pkg.name, pkg.version);
  }
  return out;
}

export function parseNuGetLock(text) {
  const lock = readObject(text), out = [];
  for (const [, framework] of ownEntries(lock.dependencies)) {
    for (const [name, pkg] of ownEntries(framework)) {
      if (pkg && pkg.type !== 'Project') push(out, 'NuGet', name, pkg.resolved);
    }
  }
  return out;
}

export function parseGradleLock(text) {
  const out = [];
  for (const line of lines(text)) {
    const item = /^([^#:=\s]+):([^:=\s]+):([^=:\s]+)=/u.exec(line);
    if (item) push(out, 'Maven', item[1] + ':' + item[2], item[3]);
  }
  return out;
}

export function parseNpmManifest(text) {
  const pkg = readObject(text), out = [];
  npmPackage(out, pkg.name, pkg.version, 'installed');
  return out;
}

export function parsePythonMetadata(text) {
  const headers = text.split(/\r?\n\r?\n/u, 1)[0], out = [];
  const name = /^Name:[ \t]*(\S+)[ \t]*\r?$/imu.exec(headers);
  const version = /^Version:[ \t]*(\S+)[ \t]*\r?$/imu.exec(headers);
  if (name && version) push(out, 'PyPI', name[1], version[1], 'installed');
  return out;
}

export function parseCargoInstalls(text) {
  const cargo = readObject(text), out = [];
  for (const [key] of ownEntries(cargo.installs)) {
    const pkg = /^(\S+) (\S+) \(registry\+/u.exec(key);
    if (pkg) push(out, 'crates.io', pkg[1], pkg[2], 'installed');
  }
  return out;
}

const PARSERS = new Map([
  ['package-lock.json', parseNpmLock], ['npm-shrinkwrap.json', parseNpmLock],
  ['pnpm-lock.yaml', parsePnpmLock], ['yarn.lock', parseYarnLock], ['bun.lock', parseBunLock],
  ['poetry.lock', parsePoetryLock], ['uv.lock', parseUvLock], ['Pipfile.lock', parsePipfileLock],
  ['Cargo.lock', parseCargoLock], ['go.mod', parseGoMod], ['go.sum', parseGoSum],
  ['Gemfile.lock', parseGemfileLock], ['composer.lock', parseComposerLock],
  ['packages.lock.json', parseNuGetLock], ['gradle.lockfile', parseGradleLock],
]);

export function lockParser(name) {
  return PARSERS.get(name) ?? (/^requirements[^/]*\.txt$/iu.test(name) ? parseRequirements : undefined);
}
