import { bytesLabel, dateLabel, pathLabel } from '../../finding-text.js';
import { findingId } from '../../findings.js';
import { advisoryEvidence } from '../../intel/advisories.js';
import { compareVersions } from '../../intel/versions.js';

function clipped(title) {
  return title.length <= 80 ? title : title.slice(0, 79) + '…';
}

function fixCommand(ecosystem, name, version, observation, os) {
  const file = observation.preferredPath.split(/[\\/]/u).at(-1);
  switch (ecosystem) {
    case 'npm':
      if (observation.source === 'global') return 'Run `npm install --global ' + name + '@' + version + '`.';
      if (file === 'pnpm-lock.yaml' || file === 'lock.yaml') return 'Run `pnpm add ' + name + '@' + version + '` in this project.';
      if (file === 'yarn.lock') return 'Run `yarn add ' + name + '@' + version + '` in this project.';
      if (file === 'bun.lock') return 'Run `bun add ' + name + '@' + version + '` in this project.';
      return 'Run `npm install ' + name + '@' + version + '` in this project.';
    case 'PyPI': {
      const pin = name + '==' + version;
      const argument = version.includes('!') && os !== 'win32' ? "'" + pin + "'" : pin;
      if (file === 'poetry.lock') return 'Run `poetry add ' + argument + '` in this project.';
      if (file === 'uv.lock') return 'Run `uv add ' + argument + '` in this project.';
      if (file === 'Pipfile.lock') return 'Run `pipenv install ' + argument + '` in this project.';
      if (file && /^requirements[a-z0-9._-]*\.txt$/iu.test(file)) {
        return 'Set `' + pin + '` in the requirements file, then run `python -m pip install -r ' + file + '`.';
      }
      return 'Run `python -m pip install ' + argument + '` in this Python environment.';
    }
    case 'crates.io':
      return observation.source === 'global' ? 'Run `cargo install ' + name + ' --version ' + version + '`.'
        : 'Run `cargo update -p ' + name + ' --precise ' + version + '` in this project.';
    case 'Go':
      return 'Run `go get ' + name + '@' + (version.startsWith('v') ? version : 'v' + version) + '` in this project.';
    case 'RubyGems':
      return 'Set `' + name + '` to `' + version + '` in the Gemfile, then run `bundle update ' + name + '`.';
    case 'Packagist':
      return 'Run `composer require ' + name + ':' + version + '` in this project.';
    case 'NuGet':
      return 'Run `dotnet add package ' + name + ' --version ' + version + '` in this project.';
    case 'Maven':
      return 'Set `' + name + ':' + version + '` in the build file, then run `gradle dependencies --update-locks ' + name + '`.';
    default:
      return '';
  }
}

function exactFix(group, issues, lookup, shouldStop, os) {
  const { ecosystem, name } = group;
  const versions = [...group.observations.values()].filter(item => item.evidence !== 'checksum').map(item => item.version).filter(Boolean);
  for (const { advisory, observation } of issues.values()) {
    if (observation.evidence === 'checksum') continue;
    for (const target of advisory.fixed ?? []) {
      if (shouldStop()) return null;
      if (typeof target !== 'string' || !/^[a-z0-9][a-z0-9._!+-]{0,255}$/iu.test(target)) continue;
      if (!versions.some(version => compareVersions(ecosystem, version, target) === -1)
        || versions.some(version => compareVersions(ecosystem, version, target) === 1)) continue;
      if (!lookup(ecosystem, name, target).some(hit => !hit.withdrawn)) {
        return { version: target, command: fixCommand(ecosystem, group.displayName, target, observation, os) };
      }
    }
  }
  return null;
}

function recordHit(issues, advisory, observation) {
  if (!issues.has(advisory.id)) issues.set(advisory.id, { advisory, observation, versions: new Set(), paths: new Set(), evidence: new Set() });
  const result = issues.get(advisory.id);
  result.versions.add(observation.version);
  result.evidence.add(observation.evidence);
  if (result.observation.evidence === 'checksum' && observation.evidence !== 'checksum') result.observation = observation;
  for (const path of observation.paths) result.paths.add(path);
  // A later matching interval can carry a different fixed version.
  if (result.advisory !== advisory && advisory.fixed?.length) {
    result.advisory = { ...result.advisory, fixed: [...new Set([...(result.advisory.fixed ?? []), ...advisory.fixed])] };
  }
}

export function packageFindings(group, now, lookup, shouldStop, { os, home }) {
  const { scope, ecosystem, name, displayName } = group;
  const hits = { 'malicious-package': new Map(), advisory: new Map(), indicator: new Map() };
  let alarm = false;
  for (const observation of group.observations.values()) {
    if (shouldStop()) break;
    if (!observation.version) continue;
    for (const advisory of lookup(ecosystem, name, observation.version)) {
      if (advisory.withdrawn) continue;
      const kind = advisory.source === 'indicator' ? 'indicator' : advisory.malicious ? 'malicious-package' : 'advisory';
      if (kind === 'malicious-package' && observation.evidence === 'installed') alarm = true;
      recordHit(hits[kind], advisory, observation);
    }
  }

  return Object.entries(hits).flatMap(([kind, issues]) => {
    if (!issues.size) return [];
    const entries = [...issues.values()];
    const high = entries.some(({ advisory }) => ['critical', 'high'].includes(advisory.severity));
    const level = kind === 'malicious-package' && alarm ? 'alarm' : kind !== 'advisory' || high ? 'warn' : 'info';
    const versions = [...new Set(entries.flatMap(entry => [...entry.versions]))].sort();
    const versioned = displayName + '@' + versions[0] + (versions.length > 1 ? ' and ' + (versions.length - 1) + ' more' : '');
    const title = kind === 'malicious-package' ? versioned + ' is known to be malicious'
      : kind === 'indicator' ? versioned + ' appears in a package report' : 'Known issues in ' + versioned;
    const observed = entries[0].observation;
    const changed = dateLabel(observed.modifiedAt, now);
    const location = [pathLabel(scope, home), changed && 'package record changed ' + changed,
      Number.isFinite(observed.size) && bytesLabel(observed.size) + ' package record'].filter(Boolean).join(' · ');
    const evidence = new Set(entries.flatMap(entry => [...entry.evidence]));
    const detail = kind === 'malicious-package' ? (evidence.has('installed') ? 'A known malicious version is installed.'
      : evidence.has('locked') ? 'A project lists a known malicious version.'
        : 'A known malicious version appears in a project file.')
      : kind === 'indicator' ? 'A local report names a version found on this machine.'
        : issues.size === 1 ? 'A report describes an issue in a version found on this machine.'
          : issues.size + ' reports describe issues in versions found on this machine.';
    const fix = kind === 'indicator' ? null : exactFix(group, issues, lookup, shouldStop, os);
    return [{
      id: findingId('packages', kind, JSON.stringify([group.scopeKey, ecosystem, name])),
      kind, level, title: clipped(title), detail: location + '. ' + detail,
      paths: [...new Set(entries.flatMap(entry => [...entry.paths]))].slice(0, 50),
      expert: {
        ecosystem, name, displayName, scope, versions: versions.slice(0, 25), versionsTotal: versions.length,
        advisoriesTotal: entries.length, modifiedAt: observed.modifiedAt, size: observed.size, fixed: fix?.version,
        advisories: (kind === 'advisory' ? entries : entries.slice(0, 50)).map(({ advisory, versions, evidence }) =>
          advisoryEvidence({ ...advisory, versions: [...versions].sort(), evidence: [...evidence].slice(0, 4) })),
      },
      fix: fix?.command ?? '',
    }];
  });
}
