/** Package names use the registry's identity rules. Go and Maven preserve case. */
export function packageName(ecosystem, name) {
  if (typeof name !== 'string') return '';
  const trimmed = name.trim();
  if (ecosystem === 'PyPI') return trimmed.toLowerCase().replace(/[-_.]+/gu, '-');
  if (ecosystem === 'crates.io') return trimmed.toLowerCase().replaceAll('_', '-');
  if (['npm', 'NuGet', 'Packagist'].includes(ecosystem)) return trimmed.toLowerCase();
  return trimmed;
}

const order = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const number = value => String(value ?? '0').replace(/^0+(?=[0-9])/u, '');
const numeric = (a, b) => order(a.length, b.length) || order(a, b);
const digits = value => /^[0-9]+$/u.test(value);

function sequence(a, b, compare, missing) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if (a[i] === b[i]) continue;
    const result = compare(a[i] ?? missing, b[i] ?? missing);
    if (result) return result;
  }
  return 0;
}

function identifier(a, b) {
  if (digits(a)) return digits(b) ? numeric(number(a), number(b)) : -1;
  return digits(b) ? 1 : order(a, b);
}

const SEMVER = /^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9a-z-]+(?:\.[0-9a-z-]+)*))?(?:\+[0-9a-z-]+(?:\.[0-9a-z-]+)*)?$/iu;
const NUGET = /^([0-9]+(?:\.[0-9]+){0,3})(?:-([0-9a-z-]+(?:\.[0-9a-z-]+)*))?(?:\+[0-9a-z-]+(?:\.[0-9a-z-]+)*)?$/iu;

function semver(value, ecosystem) {
  if (ecosystem === 'NuGet') {
    const parts = NUGET.exec(value);
    return parts && [parts[1].split('.').map(number), parts[2]?.toLowerCase().split('.') ?? []];
  }
  const parts = SEMVER.exec(value);
  if (!parts || (value.startsWith('V')) || (ecosystem === 'crates.io' && value.startsWith('v'))) return null;
  const prerelease = parts[4]?.split('.') ?? [];
  if (prerelease.some(part => /^0[0-9]+$/u.test(part))) return null;
  return [parts.slice(1, 4), prerelease];
}

function compareSemver(a, b) {
  const release = sequence(a[0], b[0], numeric, '0');
  if (release) return release;
  if (!a[1].length || !b[1].length) return order(!a[1].length, !b[1].length);
  for (let i = 0; i < Math.min(a[1].length, b[1].length); i++) {
    const result = identifier(a[1][i], b[1][i]);
    if (result) return result;
  }
  return order(a[1].length, b[1].length);
}

const PEP440 = /^v?(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+)*)(?:[-_.]?(alpha|beta|preview|pre|rc|a|b|c)[-_.]?([0-9]+)?)?(?:(?:-([0-9]+))|(?:[-_.]?(post|rev|r)[-_.]?([0-9]+)?))?(?:[-_.]?(dev)[-_.]?([0-9]+)?)?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$/iu;

function python(value) {
  const parts = PEP440.exec(value);
  if (!parts) return null;
  const [, epoch, release, pre, preN, implicitPost, post, postN, dev, devN, local] = parts;
  const label = pre?.toLowerCase();
  const preRank = label ? { a: 0, alpha: 0, b: 1, beta: 1, c: 2, rc: 2, pre: 2, preview: 2 }[label] : dev && !post && !implicitPost ? -1 : 3;
  return {
    epoch: number(epoch), release: release.split('.').map(number), preRank, pre: number(preN),
    post: post || implicitPost ? number(implicitPost ?? postN) : null,
    dev: dev ? number(devN) : null,
    local: local?.toLowerCase().split(/[-_.]/u) ?? [],
  };
}

function comparePython(a, b) {
  return numeric(a.epoch, b.epoch) || sequence(a.release, b.release, numeric, '0')
    || order(a.preRank, b.preRank) || numeric(a.pre, b.pre)
    || order(a.post !== null, b.post !== null) || numeric(a.post ?? '0', b.post ?? '0')
    || order(a.dev === null, b.dev === null) || numeric(a.dev ?? '0', b.dev ?? '0')
    || sequence(a.local, b.local, (x, y) => {
      if (!x || !y) return order(Boolean(x), Boolean(y));
      if (digits(x) !== digits(y)) return order(digits(x), digits(y));
      return identifier(x, y);
    }, '');
}

const MAVEN_LABELS = ['alpha', 'beta', 'milestone', 'rc', 'snapshot', '', 'sp'];
const MAVEN_ALIAS = new Map([['ga', ''], ['final', ''], ['release', ''], ['cr', 'rc']]);

function mavenLabel(label, beforeDigit) {
  if (beforeDigit) label = new Map([['a', 'alpha'], ['b', 'beta'], ['m', 'milestone']]).get(label) ?? label;
  return MAVEN_ALIAS.get(label) ?? label;
}

function compareMavenItem(a, b) {
  if (Array.isArray(a)) {
    if (Array.isArray(b) || b === null) return sequence(a, b ?? [], compareMavenItem, null);
    return typeof b === 'string' ? 1 : -1;
  }
  if (Array.isArray(b)) return -compareMavenItem(b, a);
  if (a === null) return -compareMavenItem(b, null);
  if (typeof a === 'bigint') return typeof b === 'string' ? 1 : order(a, b ?? 0n);
  if (typeof b === 'bigint') return -1;
  const qualifier = s => {
    const rank = MAVEN_LABELS.indexOf(s);
    return rank < 0 ? '7-' + s : String(rank);
  };
  return order(qualifier(a), qualifier(b ?? ''));
}

function maven(value) {
  if (!/^[a-z0-9][a-z0-9_.+-]*$/iu.test(value)) return null;
  const version = value.toLowerCase();
  const root = [];
  let list = root;
  const lists = [root];
  const nest = () => {
    const next = [];
    list.push(next);
    lists.push(next);
    list = next;
  };
  let start = 0, isNumber = false;
  const append = end => {
    list.push(start === end ? 0n : isNumber ? BigInt(version.slice(start, end)) : mavenLabel(version.slice(start, end), false));
  };
  for (let i = 0; i < version.length; i++) {
    const c = version[i];
    if (c === '.' || c === '-') {
      append(i);
      start = i + 1;
      if (c === '-') nest();
    } else if (digits(c)) {
      if (!isNumber && i > start) {
        if (list.length) nest();
        list.push(mavenLabel(version.slice(start, i), true));
        start = i;
        nest();
      }
      isNumber = true;
    } else {
      if (isNumber && i > start) {
        append(i);
        start = i;
        nest();
      }
      isNumber = false;
    }
  }
  if (start < version.length) {
    if (!isNumber && list.length) nest();
    append(version.length);
  }
  for (const items of lists.reverse()) {
    for (let i = items.length - 1; i >= 0; i--) {
      if (compareMavenItem(items[i], null) === 0) items.splice(i, 1);
      else if (!Array.isArray(items[i])) break;
    }
  }
  return root;
}

function ruby(value) {
  if (!/^[0-9]+(?:\.[a-z0-9]+)*(?:-[a-z0-9-]+(?:\.[a-z0-9-]+)*)?$/iu.test(value)) return null;
  const parts = value.replaceAll('-', '.pre.').match(/[0-9]+|[a-z]+/giu);
  const pre = parts.findIndex(part => !digits(part));
  const trim = sequence_ => {
    while (sequence_.length && number(sequence_.at(-1)) === '0') sequence_.pop();
    return sequence_;
  };
  return pre < 0 ? trim(parts) : [...trim(parts.slice(0, pre)), ...trim(parts.slice(pre))];
}

function compareRuby(a, b) {
  return sequence(a, b, (x, y) => {
    if (digits(x) !== digits(y)) return order(digits(x), digits(y));
    return identifier(x, y);
  }, '0');
}

const COMPOSER_LABELS = { dev: 0, alpha: 1, a: 1, beta: 2, b: 2, rc: 3, stable: 4, patch: 5, pl: 5, p: 5 };

function composer(value) {
  const parts = /^v?([0-9]+(?:\.[0-9]+){0,3})(?:[-_.]?(dev|alpha|a|beta|b|rc|stable|patch|pl|p)(?:[-_.]?([0-9]+))?(?:[-_.]?(dev))?)?(?:\+[a-z0-9.-]+)?$/iu.exec(value);
  return parts && [
    parts[1].split('.').map(number),
    COMPOSER_LABELS[parts[2]?.toLowerCase() ?? 'stable'],
    number(parts[3]),
    Boolean(parts[4]),
  ];
}

const comparators = new Map([
  ...['npm', 'crates.io', 'Go', 'NuGet'].map(ecosystem => [ecosystem, [v => semver(v, ecosystem), compareSemver]]),
  ['PyPI', [python, comparePython]],
  ['Maven', [maven, compareMavenItem]],
  ['RubyGems', [ruby, compareRuby]],
  ['Packagist', [composer, (a, b) => sequence(a[0], b[0], numeric, '0')
    || order(a[1], b[1]) || numeric(a[2], b[2]) || order(b[3], a[3])]],
]);

/** Returns null when either input cannot be ordered. SEMVER ranges use SemVer on any ecosystem. */
export function compareVersions(ecosystem, left, right, type = 'ECOSYSTEM') {
  if (typeof left !== 'string' || typeof right !== 'string' || left.length > 256 || right.length > 256) return null;
  const comparator = type === 'SEMVER' && !['npm', 'crates.io', 'Go', 'NuGet'].includes(ecosystem)
    ? comparators.get('npm') : comparators.get(ecosystem);
  if (!comparator) return null;
  const [parse, compare] = comparator;
  const a = parse(left.trim()), b = parse(right.trim());
  return a && b ? Math.sign(compare(a, b)) : null;
}

export function sameVersion(ecosystem, left, right) {
  if (left === right) return true;
  if (ecosystem === 'Go' || ecosystem === 'npm') return left.replace(/^v/u, '') === right.replace(/^v/u, '');
  if (['PyPI', 'NuGet'].includes(ecosystem)) return compareVersions(ecosystem, left, right) === 0;
  return false;
}
