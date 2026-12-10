import { listPage, namedPage } from './list-page.js';
import { indicatorId } from './intel/indicators.js';
import { packageName } from './intel/versions.js';
import { readJsonOr, writeJson } from './files.js';
import { COMMUNITY_ID, TIP_KINDS, VERDICTS, communityError, createPublicText, makeShareDraft, publicSources, publicVersions } from './community-drafts.js';

const HALF_LIFE = 30 * 24 * 3600_000;
const LIMIT = 500;
const MAX_REPLIES = 40;
const MAX_BYTES = 4 << 20;
const authorKey = /^[a-f0-9]{64}$/iu;
const tipKey = /^[a-z0-9@._:/#%+-]{1,160}$/iu;
const verdictIn = verdict => VERDICTS.includes(verdict);
const decay = (points, at, now) => points * 2 ** (-Math.max(now - at, 0) / HALF_LIFE);

export function reputationFor(tips, now) {
  const scores = new Map(), pending = new Map(), watch = new Map();
  const add = (author, points) => scores.set(author, (scores.get(author) ?? 0) + points);
  for (const tip of tips) {
    if (tip.officialAt != null) add(tip.author, decay(3, tip.officialAt, now));
    if (tip.verdict?.value === 'confirmed') add(tip.author, decay(1, tip.verdict.at, now));
    if (tip.verdict?.value === 'refuted') add(tip.author, decay(-2, tip.verdict.at, now));
    const peers = Object.entries(tip.replies).filter(([key, r]) => key !== tip.author && r.value === 'confirmed');
    if (peers.length < 2) continue;
    pending.set(tip.key, { tip, at: [] });
    for (const [peer, r] of peers) {
      if (!watch.has(peer)) watch.set(peer, []);
      watch.get(peer).push({ key: tip.key, at: r.at });
    }
  }
  // Start with independently earned positive scores. Evaluate newly positive authors in rounds.
  // This prevents circular endorsements from creating reputation and keeps awards independent of input order.
  let positive = [...scores.keys()].filter(author => scores.get(author) > 0);
  const known = new Set(positive);
  while (positive.length) {
    const ready = new Set(), next = new Set();
    for (const author of positive) {
      for (const { key, at } of watch.get(author) ?? []) {
        const match = pending.get(key);
        if (!match) continue;
        match.at.push(at);
        if (match.at.length >= 2) ready.add(key);
      }
    }
    for (const key of [...ready].sort()) {
      const match = pending.get(key);
      const awardAt = match.at.sort((a, b) => a - b)[1];
      add(match.tip.author, decay(1, awardAt, now));
      pending.delete(key);
      if (scores.get(match.tip.author) > 0 && !known.has(match.tip.author)) next.add(match.tip.author);
    }
    for (const author of next) known.add(author);
    positive = [...next];
  }
  return scores;
}

const browserFamily = new Map([
  ['Chrome', 'Chrome'], ['Chrome Beta', 'Chrome'], ['Chrome Canary', 'Chrome'], ['Chromium', 'Chromium'], ['Edge', 'Edge'],
  ['Brave', 'Brave'], ['Opera', 'Opera'], ['Opera GX', 'Opera'], ['Vivaldi', 'Vivaldi'], ['Arc', 'Arc'], ['Firefox', 'Firefox'], ['Safari', 'Safari'],
]);
const editorFamily = new Map([
  ['VS Code', 'VS Code'], ['VS Code Insiders', 'VS Code'], ['Code - Insiders', 'VS Code'], ['Cursor', 'Cursor'],
  ['Windsurf', 'Windsurf'], ['VSCodium', 'VSCodium'], ['Positron', 'Positron'], ['Trae', 'Trae'], ['Kiro', 'Kiro'], ['Zed', 'Zed'],
  ['JetBrains AI Assistant', 'JetBrains'], ['JetBrains Junie', 'JetBrains'],
]);
const ecosystems = new Set(['npm', 'PyPI', 'crates.io', 'Go', 'Maven', 'NuGet', 'RubyGems', 'Packagist', 'Hex', 'Pub', 'Hackage', 'CRAN', 'SwiftURL', 'GitHub Actions', 'VSCode', 'Chrome', 'Firefox']);
const unique = values => [...new Set(values.filter(Boolean))].sort();
const VERBATIM_POST_KEY = /^[\w.:~-]{1,160}$/u;

function coarseInventory(inventory, knownAgents) {
  const agents = (inventory.agents?.agents ?? []).filter(a => a.installed && knownAgents.has(a.name)).map(a => a.name);
  return {
    ecosystems: unique([
      ...Object.entries(inventory.packages?.byEcosystem ?? {}).filter(([name, count]) => count > 0 && ecosystems.has(name)).map(([name]) => name),
      ...(inventory.agents?.servers ?? []).filter(s => !s.disabled && ecosystems.has(s.ecosystem)).map(s => s.ecosystem),
    ]),
    editors: unique([...(inventory.extensions?.editors ?? []).map(e => editorFamily.get(e.editor)), ...agents.map(name => editorFamily.get(name)),
      inventory.extensions?.jetbrains?.length ? 'JetBrains' : undefined]),
    browsers: unique((inventory.extensions?.browsers ?? []).map(b => browserFamily.get(b.browser))),
    agents: unique(agents),
  };
}

export function tipCoverage(gaps) {
  return gaps.map(({ gap, count }) => ({
    scanner: 'community', area: 'community', source: gap, state: 'unsupported',
    note: `Asked about by the community, Kempt cannot check yet: ${gap} (${count} ${count === 1 ? 'tip' : 'tips'})`,
  }));
}

function communityPage(name, rows, args) {
  return namedPage(name, listPage(rows, { limit: args.limit, cursor: args[name + 'Cursor'] ?? args.cursor }));
}

function boundTip(tip) {
  const sources = field => Array.isArray(field) ? field.filter(item => typeof item === 'string').slice(0, 5) : undefined;
  const { indicator, verdict, replies, ...fields } = tip;
  return { ...fields,
    replies: Object.fromEntries(Object.entries(replies ?? {}).filter(([key, reply]) => authorKey.test(key) && verdictIn(reply?.value))
      .sort((a, b) => b[1].at - a[1].at).slice(0, MAX_REPLIES).map(([key, { value, at }]) => [key, { value, at }])),
    ...(indicator ? { indicator: { ...indicator, sources: sources(indicator.sources) ?? [],
      versions: (Array.isArray(indicator.versions) ? indicator.versions : []).filter(v => typeof v === 'string').slice(0, 20) } } : {}),
    ...(verdict ? { verdict: { ...verdict, sources: sources(verdict.sources) } } : {}),
  };
}

export function createCommunity({ file, enabled, settings, inventory, knownAgents, intel, store, identity, changed = () => {}, log = () => {}, now = Date.now }) {
  const text = createPublicText(identity);
  let snapshot, damaged = false;
  try {
    snapshot = enabled ? readJsonOr(file, { tips: [], lastRun: null }, 24 << 20) : { tips: [], lastRun: null };
    if (!Array.isArray(snapshot.tips)) throw new Error('Invalid community data');
    let size = Buffer.byteLength(JSON.stringify(snapshot.lastRun ?? null)) + 40;
    const bounded = [];
    for (const tip of snapshot.tips.slice(-LIMIT).reverse()) {
      if (!tip || typeof tip.key !== 'string') continue;
      const row = boundTip(tip);
      const bytes = Buffer.byteLength(JSON.stringify(row)) + 1;
      if (size + bytes > MAX_BYTES) break;
      bounded.push(row);
      size += bytes;
    }
    bounded.reverse();
    if (JSON.stringify(bounded) !== JSON.stringify(snapshot.tips)) {
      log('Kempt normalized saved community tips to its retention limits.');
      writeJson(file, { tips: bounded, lastRun: snapshot.lastRun });
    }
    snapshot.tips = bounded;
  } catch {
    damaged = true;
    snapshot = { tips: [], lastRun: null };
  }
  const tips = new Map(snapshot.tips.map(tip => [tip.key, tip]));
  let lastRun = snapshot.lastRun;
  function gate() {
    if (!enabled) communityError('Community intel is off', 'conflict');
    if (damaged) communityError('Kempt could not read saved community tips', 'conflict');
  }
  function save(next = tips, run = lastRun) {
    const snapshot = { tips: [...next.values()], lastRun: run };
    if (snapshot.tips.length > LIMIT || Buffer.byteLength(JSON.stringify(snapshot)) >= MAX_BYTES) {
      communityError('The community tip store is full', 'rate_limited');
    }
    writeJson(file, snapshot);
    if (next !== tips) {
      tips.clear();
      for (const [key, tip] of next) tips.set(key, tip);
    }
    lastRun = run;
    changed('community');
  }
  function put(tip) {
    const next = new Map(tips);
    if (!next.has(tip.key) && next.size >= LIMIT) communityError('The community tip list is full', 'rate_limited');
    next.set(tip.key, tip);
    save(next);
  }
  function inputKey(value) {
    if (!tipKey.test(value ?? '')) communityError('Use the incident key from its Kempt draft');
    return text(value, 160);
  }
  function inputAuthor(value) {
    if (typeof value !== 'string' || !authorKey.test(value)) communityError('Use the author’s public community key');
    return value.toLowerCase();
  }
  function inputPost(post) {
    if (!post || !['key', 'id'].every(k => typeof post[k] === 'string' && VERBATIM_POST_KEY.test(post[k]))) {
      communityError('Provide the public post key and id');
    }
    return { key: text(post.key, 160), id: text(post.id, 160) };
  }
  function inputIndicator(indicator) {
    if (!indicator || typeof indicator !== 'object' || Array.isArray(indicator)) communityError('Provide a package or extension indicator');
    const ecosystem = text(indicator.ecosystem, 40);
    if (!ecosystems.has(ecosystem)) communityError('Choose a supported package or extension list');
    const rawName = text(indicator.name, 214);
    const name = packageName(ecosystem, rawName);
    if (!name || !/^@?[\w.-]+(?:[/:][\w.-]+)*$/u.test(name)) communityError('Use a public package or extension identifier');
    const versions = publicVersions(indicator.versions, text, 20);
    if (versions.some(version => !/^[\w.][\w.+!-]*$/u.test(version))) communityError('Use exact affected versions for this indicator');
    const sources = publicSources(indicator.sources ?? (indicator.source === undefined ? [] : [indicator.source]), text);
    return { ecosystem, name, versions, sources };
  }
  function views() {
    const scores = reputationFor(tips.values(), now());
    return [...tips.values()].sort((a, b) => b.at - a.at || a.key.localeCompare(b.key)).map(({ replies, ...tip }) =>
      ({ ...tip, reputation: scores.get(tip.author) ?? 0, replies: Object.keys(replies).length }));
  }

  function gaps() {
    if (!enabled || damaged) return [];
    const counts = new Map();
    for (const tip of tips.values()) if (!tip.checkable && tip.gap) counts.set(tip.gap, 1 + (counts.get(tip.gap) ?? 0));
    return [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([gap, count]) => ({ gap, count }));
  }

  function matchingIsPartial() {
    const { packages, agents, extensions } = inventory;
    return Boolean(packages?.entriesTruncated || (agents?.serversTotal ?? 0) > (agents?.servers?.length ?? 0) ||
      [...(extensions?.browsers ?? []), ...(extensions?.editors ?? [])].some(row =>
        row.profilesTruncated || (row.extensionsTotal ?? 0) > (row.extensions?.length ?? 0)));
  }

  function isInOfficialFeed(indicator) {
    const { ecosystem, name, versions } = indicator;
    return versions.some(version => intel.match(ecosystem, name, version).some(hit => hit.source === 'osv' && !hit.withdrawn));
  }

  function checkOfficial() {
    if (!enabled || damaged) return;
    const at = now();
    const next = new Map(tips);
    let observed = false;
    for (const tip of tips.values()) {
      if (tip.officialAt != null || tip.officialAtRecord || !tip.indicator || !isInOfficialFeed(tip.indicator)) continue;
      next.set(tip.key, { ...tip, officialAt: at });
      observed = true;
    }
    if (observed) save(next);
  }

  function matchingTips() {
    if (!enabled || damaged || !store || !tips.size) return [];
    const reports = new Set();
    for (const finding of store.list()) {
      for (const hit of [...(finding.expert.advisories ?? []), ...(finding.expert.reports ?? [])]) {
        if (hit.id) reports.add(hit.id);
      }
    }
    const installed = new Set();
    const add = (ecosystem, name, version) => {
      if (ecosystem && name && version) installed.add(JSON.stringify([ecosystem, packageName(ecosystem, name), version]));
    };
    for (const row of inventory.packages?.entries ?? []) add(row.ecosystem, row.name, row.version);
    for (const row of inventory.agents?.servers ?? []) if (!row.disabled) add(row.ecosystem, row.package, row.version);
    for (const profile of inventory.extensions?.browsers ?? []) {
      for (const extension of profile.extensions ?? []) add(profile.browser === 'Firefox' ? 'Firefox' : 'Chrome', extension.id, extension.version);
    }
    for (const editor of inventory.extensions?.editors ?? []) {
      for (const extension of editor.extensions ?? []) add('VSCode', extension.id, extension.version);
    }
    return views().filter(tip => tip.indicator && (
      tip.indicator.versions.some(version => installed.has(JSON.stringify([tip.indicator.ecosystem, tip.indicator.name, version]))) ||
      (tip.verdict?.sources ?? tip.indicator.sources).some(source => reports.has(indicatorId({ ...tip.indicator, source })))
    )).map(({ key, kind, indicator, reputation, verdict }) => ({ key, kind, ecosystem: indicator.ecosystem, name: indicator.name,
      reputation, verdict: verdict?.value }));
  }

  return {
    enabled, checkOfficial, gaps,
    brief(coverage, args = {}, summary) {
      gate();
      checkOfficial();
      const incomplete = new Map();
      for (const row of coverage) if (row.scanner !== 'community' && row.state !== 'ok' && row.state !== 'not-found' && /^[a-z-]+$/u.test(row.scanner ?? '')) {
        incomplete.set(row.scanner, (incomplete.get(row.scanner) ?? 0) + 1);
      }
      if (summary) {
        for (const [scanner, counts] of Object.entries(summary.byScanner)) {
          if (scanner === 'community') continue;
          const missing = Object.entries(counts).filter(([state]) => state !== 'ok' && state !== 'not-found')
            .reduce((sum, [, count]) => sum + count, 0);
          if (missing) incomplete.set(scanner, missing);
        }
      }
      const list = views();
      return {
        enabled, communityId: settings.communityId ?? COMMUNITY_ID, matchingPartial: matchingIsPartial(), ...coarseInventory(inventory, knownAgents),
        ...communityPage('openTips', list.filter(tip => !tip.verdict || tip.verdict.value === 'unsure'), args),
        ...communityPage('tips', list, args), ...communityPage('gaps', gaps(), args), coverageGaps: [...incomplete].sort().map(([scanner, count]) => ({ scanner, count })), lastRun,
      };
    },
    shareDraft(args) { gate(); return makeShareDraft(args, text); },
    record(args) {
      gate();
      const key = inputKey(args.key);
      const old = tips.get(key);
      if (args.verdictOf !== undefined) {
        if (!old) communityError('Record the tip before its replies', 'not_found');
        const author = inputAuthor(args.verdictOf?.author);
        const value = args.verdictOf?.verdict;
        if (!verdictIn(value) || author === old.author) communityError('Choose a verdict from another author');
        const earlier = old.replies[author];
        if (earlier?.value === value) return { key, recorded: false };
        if (!earlier && Object.keys(old.replies).length >= MAX_REPLIES) communityError('This tip has reached its reply limit', 'rate_limited');
        put({ ...old, replies: { ...old.replies, [author]: { value, at: now() } } });
        return { key, recorded: true };
      }
      const author = inputAuthor(args.author);
      const post = inputPost(args.post);
      if (!TIP_KINDS.includes(args.kind) || typeof args.checkable !== 'boolean') communityError('Choose a tip type and whether Kempt can check it');
      const indicator = args.indicator === undefined ? undefined : inputIndicator(args.indicator);
      const gap = args.gap === undefined ? undefined : text(args.gap, 80);
      const title = args.title === undefined ? undefined : text(args.title, 120);
      if (!args.checkable && !gap) communityError('Name what Kempt cannot check');
      if (old && (old.author !== author || old.post.key !== post.key || old.post.id !== post.id)) {
        communityError('This incident already has a recorded thread', 'conflict');
      }
      // A repeated feed read can fill in missing facts, but cannot rewrite a tip that has already been reviewed.
      if (old?.verdict) return { key, recorded: false };
      if (old && JSON.stringify([old.kind, old.checkable, old.gap, old.indicator]) === JSON.stringify([args.kind, args.checkable, gap, indicator ?? old.indicator])) {
        return { key, recorded: false };
      }
      const officialAtRecord = indicator && !old?.indicator ? isInOfficialFeed(indicator) : old?.officialAtRecord;
      put({ ...old, key, author, post, kind: args.kind, checkable: args.checkable, gap, title: title ?? old?.title, indicator: indicator ?? old?.indicator,
        officialAtRecord, at: old?.at ?? now(), replies: old?.replies ?? {} });
      return { key, recorded: true };
    },
    verdict(args) {
      gate();
      const key = inputKey(args.key);
      const old = tips.get(key);
      if (!old) communityError('No such community tip', 'not_found');
      if (!verdictIn(args.verdict)) communityError('Choose a verdict');
      const reason = text(args.reason, 300);
      const sources = args.sources === undefined ? undefined : publicSources(args.sources, text);
      if (old.verdict?.value === args.verdict && old.verdict.reason === reason &&
        JSON.stringify(old.verdict.sources) === JSON.stringify(sources)) return { key, verdict: args.verdict, addedIndicator: false };
      let addedIndicator = false;
      if (args.verdict === 'confirmed' && old.indicator) {
        const { ecosystem, name, versions, sources: reported } = old.indicator;
        intel.addIndicator({ ecosystem, name, versions, source: (sources ?? reported)[0], note: reason, by: 'Kempt community' });
        addedIndicator = true;
      }
      put({ ...old, verdict: { value: args.verdict, reason, sources, at: old.verdict?.value === args.verdict ? old.verdict.at : now() } });
      return { key, verdict: args.verdict, addedIndicator };
    },
    done(args) {
      gate();
      const summary = text(args.summary, 500);
      const { posted, replied, verdicts } = args;
      if (![posted, replied, verdicts].every(v => Number.isSafeInteger(v) && v >= 0) || posted > 5 || replied > 15 || verdicts > LIMIT) {
        communityError('Check the number of posts, replies and verdicts');
      }
      const refused = args.refused ?? 0;
      if (!Number.isSafeInteger(refused) || refused < 0 || refused > 20) communityError('Check the number of refused posts');
      // Rocket refused the agent's posts or replies (for example posting is off for agents): the page says so.
      const run = { at: now(), summary, posted, replied, verdicts,
        ...(refused > 0 && { refused, refusedReason: text(args.refusedReason ?? '', 200) || null }) };
      save(tips, run);
      return run;
    },
    // The person's view (dashboard): every tip with a plain title, the author's reputation, my verdict, others'
    // verdicts and whether it matches something on this computer.
    pageView(args = {}) {
      if (!enabled || damaged) return { on: false, ...communityPage('tips', [], args),
        ...communityPage('openTips', [], args), ...communityPage('gaps', [], args) };
      const matching = new Set(matchingTips().map(t => t.key));
      const raw = new Map([...tips.values()].map(t => [t.key, t]));
      const label = t => t.title ?? (t.indicator ? `${t.indicator.name} ${t.indicator.versions.join(', ')} (${t.indicator.ecosystem})` : t.key);
      const list = views().sort((a, b) => Number(matching.has(b.key)) - Number(matching.has(a.key)));
      const decorate = t => ({
          key: t.key, kind: t.kind, title: label(t), at: t.at, checkable: t.checkable, gap: t.gap,
          matches: matching.has(t.key),
          author: { key: t.author, reputation: t.reputation }, myVerdict: t.verdict?.value ?? null,
          verdicts: Object.entries(raw.get(t.key)?.replies ?? {}).map(([author, r]) => ({ author, verdict: r.value })),
      });
      const tipPage = communityPage('tips', list, args);
      const openPage = communityPage('openTips', list.filter(tip => !tip.verdict || tip.verdict.value === 'unsure'), args);
      return {
        on: true, communityId: settings.communityId ?? COMMUNITY_ID, lastRun, matchingPartial: matchingIsPartial(), ...communityPage('gaps', gaps(), args),
        ...tipPage, tips: tipPage.tips.map(decorate), ...openPage, openTips: openPage.openTips.map(decorate),
      };
    },
    matchingTips,
    matchingAlerts() {
      return matchingTips().filter(tip => tip.key.length <= 76 && tip.reputation >= 3 && tip.verdict === 'confirmed')
        .map(tip => ({ key: 'tip:' + tip.key, level: 'warn', title: 'A community report matches this computer' }));
    },
  };
}
