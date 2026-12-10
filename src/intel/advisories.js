import { compareVersions, packageName, sameVersion } from './versions.js';

const LEVELS = new Map([
  ['critical', 'critical'], ['high', 'high'], ['moderate', 'medium'], ['medium', 'medium'], ['low', 'low'],
]);
const RANK = ['unknown', 'low', 'medium', 'high', 'critical'];
const array = value => Array.isArray(value) ? value : [];
const strings = value => array(value).filter(s => typeof s === 'string' && s.length > 0 && s.length <= 256);
const unique = values => [...new Set(values)];

function cvssV3(fields) {
  const scope = fields.get('S');
  const changed = scope === 'C';
  const pick = (name, values) => values[fields.get(name)];
  const av = pick('AV', { N: .85, A: .62, L: .55, P: .2 });
  const ac = pick('AC', { L: .77, H: .44 });
  const pr = pick('PR', { N: .85, L: changed ? .68 : .62, H: changed ? .5 : .27 });
  const ui = pick('UI', { N: .85, R: .62 });
  const effect = name => pick(name, { H: .56, L: .22, N: 0 });
  if (!['C', 'U'].includes(scope) || [av, ac, pr, ui, ...['C', 'I', 'A'].map(effect)].some(x => !Number.isFinite(x))) return null;
  const base = 1 - (1 - effect('C')) * (1 - effect('I')) * (1 - effect('A'));
  const impact = changed ? 7.52 * (base - .029) - 3.25 * (base - .02) ** 15 : 6.42 * base;
  if (impact <= 0) return 0;
  const score = Math.min(10, (changed ? 1.08 : 1) * (impact + 8.22 * av * ac * pr * ui));
  return Math.ceil(score * 10 - 1e-10) / 10;
}

function cvssV2(fields) {
  const pick = (name, values) => values[fields.get(name)];
  const av = pick('AV', { L: .395, A: .646, N: 1 });
  const ac = pick('AC', { H: .35, M: .61, L: .71 });
  const auth = pick('Au', { M: .45, S: .56, N: .704 });
  const effect = name => pick(name, { N: 0, P: .275, C: .66 });
  const impact = 10.41 * (1 - (1 - effect('C')) * (1 - effect('I')) * (1 - effect('A')));
  if (![av, ac, auth, impact].every(Number.isFinite)) return null;
  if (impact === 0) return 0;
  return Math.round(10 * ((.6 * impact) + (.4 * 20 * av * ac * auth) - 1.5) * 1.176) / 10;
}

function cvssSeverity(entry) {
  if (typeof entry?.score !== 'string' || entry.score.length > 600) return 'unknown';
  const vector = entry.score.split('/');
  const fields = new Map(vector.filter(part => part.includes(':')).map(part => part.split(':')));
  const score = /^CVSS:3\.[01]$/u.test(vector[0]) ? cvssV3(fields)
    : entry.type === 'CVSS_V2' || vector[0] === 'CVSS:2.0' ? cvssV2(fields) : null;
  if (score === null) return 'unknown';
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  return 'low';
}

function databaseSeverity(specific) {
  return typeof specific?.severity === 'string' ? LEVELS.get(specific.severity.trim().toLowerCase()) : undefined;
}

function severity(advisory, affected) {
  const explicit = databaseSeverity(affected.database_specific) ?? databaseSeverity(advisory.database_specific);
  if (explicit) return explicit;
  return [...array(advisory.severity), ...array(affected.severity)].reduce((best, entry) => {
    const level = cvssSeverity(entry);
    return RANK.indexOf(level) > RANK.indexOf(best) ? level : best;
  }, 'unknown');
}

function isMalicious(specific) {
  if (!specific || typeof specific !== 'object') return false;
  return [specific.malicious, specific.is_malicious, specific.malware].some(value => value === true || value === 'true')
    || ['type', 'category', 'classification', 'severity'].some(key =>
      typeof specific[key] === 'string' && /^(?:malicious(?:[ -]package)?|malware)$/iu.test(specific[key]))
    || Object.hasOwn(specific, 'malicious-packages-origins');
}

function rangesOf(value) {
  const ranges = [];
  for (const range of array(value)) {
    if (!['SEMVER', 'ECOSYSTEM'].includes(range?.type)) continue;
    const events = [];
    for (const event of array(range.events)) {
      if (!event || Object.keys(event).length !== 1) continue;
      const [key, version] = Object.entries(event)[0];
      if (['introduced', 'fixed', 'last_affected', 'limit'].includes(key) && typeof version === 'string' && version.length && version.length <= 256) {
        events.push({ [key]: version });
      }
    }
    if (events.length) ranges.push({ type: range.type, events });
  }
  return ranges;
}

/** One compact record per affected package, with only the fields used for offline matching. */
export function compactRecords(ecosystem, advisory) {
  if (!advisory || typeof advisory.id !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,255}$/iu.test(advisory.id)) {
    throw new Error('The advisory archive contains an invalid entry');
  }
  const packages = new Map();
  for (const affected of array(advisory.affected)) {
    if (affected?.package?.ecosystem !== ecosystem) continue;
    const name = packageName(ecosystem, affected.package.name);
    if (!name || name.length > 256) continue;
    const ranges = rangesOf(affected.ranges);
    const fixed = ranges.flatMap(range => range.events.flatMap(event => event.fixed ?? []));
    const level = severity(advisory, affected);
    const malicious = advisory.id.startsWith('MAL-') || isMalicious(advisory.database_specific) || isMalicious(affected.database_specific);
    const existing = packages.get(name);
    if (existing) {
      existing.versions = unique([...existing.versions, ...strings(affected.versions)]);
      existing.ranges.push(...ranges);
      existing.fixed = unique([...existing.fixed, ...fixed]);
      if (RANK.indexOf(level) > RANK.indexOf(existing.severity)) existing.severity = level;
      existing.malicious ||= malicious;
      continue;
    }
    packages.set(name, {
      id: advisory.id,
      aliases: strings(advisory.aliases),
      summary: typeof advisory.summary === 'string' ? advisory.summary.replace(/\s+/gu, ' ').trim().slice(0, 200) : '',
      severity: level,
      malicious,
      withdrawn: Boolean(advisory.withdrawn),
      ranges,
      versions: unique(strings(affected.versions)),
      fixed: unique(fixed),
    });
  }
  return packages;
}

function atLeast(comparison) {
  return comparison !== null && comparison >= 0;
}

function matchedRanges(ecosystem, version, ranges) {
  let matches = false;
  const fixes = [];
  for (const { type, events } of ranges) {
    let introduced;
    for (const event of events) {
      if (event.introduced !== undefined) {
        introduced = event.introduced;
        continue;
      }
      const [end, until] = Object.entries(event)[0];
      const lower = introduced === '0' || (introduced !== undefined && atLeast(compareVersions(ecosystem, version, introduced, type)));
      if (lower) {
        const upper = end === 'limit' && until === '*' ? -1 : compareVersions(ecosystem, version, until, type);
        if (upper !== null && (upper < 0 || (upper === 0 && end === 'last_affected'))) {
          matches = true;
          if (end === 'fixed') fixes.push(until);
        }
      }
      introduced = undefined;
    }
    if (introduced === '0' || (introduced !== undefined && atLeast(compareVersions(ecosystem, version, introduced, type)))) matches = true;
  }
  return { matches, fixes: unique(fixes) };
}

export function matchAdvisory(ecosystem, version, record) {
  if (record.withdrawn) return null;
  let fixed = record.fixed;
  if (version != null) {
    const explicit = record.versions.some(entry => sameVersion(ecosystem, entry, version));
    const ranges = matchedRanges(ecosystem, version, record.ranges);
    if (!explicit && !ranges.matches) return null;
    fixed = ranges.matches ? ranges.fixes : fixed.filter(target => compareVersions(ecosystem, version, target) === -1);
  }
  return {
    id: record.id, aliases: [...record.aliases], summary: record.summary,
    severity: record.severity, malicious: record.malicious, withdrawn: record.withdrawn,
    fixed: [...fixed], url: 'https://osv.dev/vulnerability/' + encodeURIComponent(record.id), source: 'osv',
  };
}
