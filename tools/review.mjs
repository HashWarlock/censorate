// Design review uses the same reviewed Markdown and standards as Hashstack.
// No proposal is persisted. Only --changed inspects selected implementation files.
import {isDeepStrictEqual} from 'node:util';
import {existsSync} from 'node:fs';
import {join} from 'node:path';
import {ask, catalog, changed, impact, read, refPath, root} from './ask.mjs';
import {queryGraph} from './hashstack.mjs';
import {effectNames, inspectChanges, proposalSignals} from './review-checks.mjs';

const usage = `node tools/review.mjs [--graph] [--json] [--strict] "proposal" [--path file] [--effect name]
node tools/review.mjs [--graph] [--json] [--strict] --changed [base-commit]
Effects: ` + effectNames.join(', ');
const idOf = link => /^\[\[([^\]]+)\]\]$/.exec(link)?.[1];
const document = path => 'document:' + path;
const load = file => JSON.parse(read(file));

export function policy(product = load('product.json'), standards = load('standards.json'),
                       config = load('docs/design-review.json')) {
  const trait = standards.traits['design-review'];
  const vendor = standards.traits['vendor-neutrality'];
  if (!product.traits.includes('vendor-neutrality') || !product.traits.includes('evidence-provider') ||
      !['vendor-isolation', 'versioned-contracts', 'capability-validation', 'evidence-provider',
        'independent-verification', 'reversible-control', 'adapter-conformance'].every(name =>
          vendor?.rules.includes(name) && standards.rules[name]?.statement))
    throw Error('Incomplete or inactive vendor-neutrality policy.');
  if (!product.traits.includes('design-review') || !trait?.rules.includes('design-review') ||
      !product.documents.other.includes('docs/design-review.json') ||
      config.schema !== 'censorate.design-review.v1' || idOf(config.trait) !== 'trait:design-review' ||
      idOf(config.rule) !== 'rule:design-review' || idOf(config.principles) !== 'philosophy:design' ||
      !isDeepStrictEqual(Object.keys(config.effects).sort(), [...effectNames].sort()))
    throw Error('Incomplete or inactive design-review policy.');
  const active = new Set([...standards.apply, ...product.traits.flatMap(t => standards.traits[t].rules)]);
  const rules = Object.fromEntries([...active].map(name => ['rule:' + name, standards.rules[name].statement]));
  const entries = catalog();
  const maps = entries.filter(e => e.change);
  const effects = {};
  for (const [name, item] of Object.entries(config.effects)) {
    const areas = [item.area, ...(item.also ?? [])].map(link => maps.find(e => document(e.path) === idOf(link)));
    const rule = idOf(item.rule), decision = idOf(item.decision);
    if (areas.some(a => !a) || !rules[rule] || !areas[0].refs.includes(rule) ||
        !areas[0].refs.includes(decision) || !item.action)
      throw Error('Unlinked design check ' + name);
    effects[name] = {areas, rule, decision, action: item.action};
  }
  for (const map of maps)
    if (map.refs.some(id => id.startsWith('rule:') && !rules[id])) throw Error('Inactive rule in ' + map.path);
  return {rules, effects, maps, entries, standards, trait, config, product};
}

// Use the same MCP calls as an agent. The server rejects drift between the index and checkout.
async function verifyGraph(p, areas) {
  const get = id => ['memory_get', {id}];
  const neighbors = id => ['memory_neighbors', {id}];
  const [product, philosophy, checks, ...links] = await queryGraph([
    neighbors('product:censorate'), get('philosophy:design'), get('document:docs/design-review.json'),
    ...p.product.traits.map(name => neighbors('trait:' + name)), ...areas.map(e => neighbors(document(e.path)))
  ]);
  const traits = links.splice(0, p.product.traits.length);
  const has = (edges, relation, id) => edges.some(e => e.relation === relation && e.direction === 'out' && e.node.id === id);
  if (!p.product.traits.every((name, i) => has(product, 'hasTrait', 'trait:' + name) &&
        p.standards.traits[name].rules.every(rule => has(traits[i], 'activates', 'rule:' + rule))) ||
      !Object.keys(p.rules).every(id => has(product, 'applies', id) &&
        product.some(edge => edge.node.id === id && edge.node.title === p.rules[id])) ||
      !isDeepStrictEqual(philosophy.data, p.standards.philosophy) ||
      !isDeepStrictEqual(JSON.parse(checks.data.content), p.config))
    throw Error('The indexed policy differs from this checkout. Review and sync Hashstack.');
  for (const [i, area] of areas.entries())
    if (!area.refs.every(id => has(links[i], 'references', id))) throw Error('Incomplete graph for ' + area.path);
  return p.product.meta.digest;
}

export async function assess({proposal = '', paths = [], effects = [], diff = false, graph = false,
                              strict = false, cwd = root}, p = policy()) {
  const {matches, unmapped} = impact(p.entries, paths);
  const areas = new Map();
  const add = map => areas.set(map.path, map);
  for (const match of matches) {
    if (match.change) add(match);
    else p.maps.filter(e => match.refs.includes(document(e.path))).forEach(add);
  }
  const {issues, inspected, skipped} = diff ? inspectChanges(paths, cwd) : {issues: [], inspected: [], skipped: []};
  const deleted = diff ? paths.filter(path => !existsSync(join(cwd, path))) : [];
  for (const effect of new Set([...effects, ...proposalSignals(proposal)])) {
    if (!Object.hasOwn(p.effects, effect)) throw Error('Unknown effect. See --help.');
    issues.push({effect, reason: effects.includes(effect) ? 'Declared effect.' : 'Possible conflict in proposal wording. Confirm intent.'});
  }
  const findings = issues.map(({effect, ...source}) => {
    const {areas: affected, rule, decision, action} = p.effects[effect];
    for (const map of affected) if (!areas.has(map.path)) add(map);
    return {effect, ...source, rule, decision, action};
  });
  if (!areas.size && proposal) {
    const top = ask(p.maps, proposal).matches[0];
    if (top?.change) add(top);
    if (top?.principles) add(p.maps.find(e => e.files.includes('standards.json')));
  }
  const scope = [...areas.values()];
  const graphDigest = graph ? await verifyGraph(p, scope) : null;
  const empty = diff && !paths.length;
  const unknown = unmapped.length || skipped.length || (!empty && !scope.length);
  const policyChange = paths.some(f => /^(?:product\.json|standards\.json|AGENTS\.md|tools\/|docs\/(?:design-review\.|areas\/))/.test(f));
  const docsOnly = !policyChange && !deleted.length && paths.length && paths.every(f => f.endsWith('.md'));
  const sensitive = !docsOnly && scope.some(e => e.refs.some(r =>
    ['rule:reversible-control', 'rule:trusted-identity', 'rule:capture-isolation'].includes(r)));
  const risk = findings.length || sensitive || policyChange ? 'high' : unknown || (!docsOnly && !empty) ? 'medium' : 'low';
  const status = empty ? 'empty' : findings.length ? 'blocked' : unknown || !docsOnly ? 'review' : 'low-risk';
  const rules = new Set(['rule:design-review', ...scope.flatMap(e => e.refs.filter(r => r.startsWith('rule:')))]);
  const related = new Set();
  if (scope.some(e => e.refs.includes('trait:vendor-neutrality')) ||
      /\b(?:vendors?|third[- ]party|adapters?)\b/i.test(proposal)) {
    for (const name of p.standards.traits['vendor-neutrality'].rules) rules.add('rule:' + name);
    const guide = 'docs/areas/integrations.md';
    if (!areas.has(guide)) related.add(guide);
  }
  const maps = scope.map(e => {
    for (const other of p.maps) {
      if (!areas.has(other.path) && (e.refs.includes(document(other.path)) || other.refs.includes(document(e.path))))
        related.add(other.path);
    }
    return {path: e.path, title: e.title, affected: e.affected ?? [], change: e.change, preserve: e.preserve,
      verify: e.verify, decisions: e.refs.filter(id => /^(adr|ddr):/.test(id)),
      history: p.entries.filter(m => m.summary && m.refs.includes(document(e.path))).map(m => m.path)};
  });
  return {
    schema: 'censorate.design-review.v1', mode: diff ? 'diff' : 'proposal', status, risk,
    exitCode: findings.length ? 1 : strict && status === 'review' ? 3 : 0,
    graphDigest, paths, inspected, deleted, skipped, unmapped, findings, policyChange,
    pillars: [...new Set(scope.map(m => m.title.split(' · ')[0]))],
    rules: Object.fromEntries([...rules].map(id => [id, p.rules[id]])), maps, related: [...related],
    next: empty ? 'No changed paths.' : findings.length ? 'Resolve the flagged effects and rerun the review.' :
      unknown ? 'Confirm the scope, inspect uncovered paths and update the maps.' :
      'Confirm callers and constraints in the source. Run the listed checks before merge.'
  };
}

function show(r) {
  console.log(r.status.toUpperCase() + ' · ' + r.risk + ' risk · ' + (r.graphDigest ? 'Hashstack MCP verified' : 'local catalog'));
  if (r.status === 'empty') return console.log(r.next);
  console.log('Scope    ' + (r.pillars.join(', ') || 'Unresolved'));
  if (r.policyChange) console.log('Policy   Inspect the rule and code map changes independently.');
  for (const f of r.findings) {
    console.log('Conflict ' + f.effect + '  ' + f.rule + '  ' + f.decision + (f.path ? '  ' + JSON.stringify(f.path) : ''));
    console.log('         ' + f.reason + ' ' + f.action);
  }
  for (const map of r.maps) {
    console.log('\n' + map.title + '  [' + map.path + ']');
    if (map.affected.length) console.log('Paths    ' + JSON.stringify(map.affected));
    if (r.maps.length <= 3) console.log('Change   ' + map.change);
    console.log('Preserve ' + map.preserve + '\nVerify   ' + map.verify);
    console.log('Review   ' + map.decisions.map(refPath).join('  ') + '\nHistory  ' + map.history.join('  '));
  }
  if (r.related.length) console.log('\nRelated  ' + r.related.join('  '));
  for (const [key, rule] of Object.entries(r.rules)) console.log(key + '  ' + rule);
  if (r.unmapped.length) console.log('Unmapped ' + JSON.stringify(r.unmapped));
  if (r.mode === 'diff') console.log('Content checks  ' + JSON.stringify(r.inspected));
  if (r.deleted.length) console.log('Deleted  ' + JSON.stringify(r.deleted));
  if (r.skipped.length) console.log('Skipped  ' + JSON.stringify(r.skipped));
  console.log(r.next + ' This assessment runs no product tests and grants no approval.');
}

export async function evaluate(args) {
  const options = {paths: [], effects: []};
  let json = false, base;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--json') json = true;
    else if (arg === '--strict') options.strict = true;
    else if (arg === '--graph') options.graph = true;
    else if (arg === '--changed') {
      if (options.diff) throw Error(usage);
      options.diff = true;
      if (args[i+1] && !args[i+1].startsWith('-')) base = args[++i];
    } else if (arg === '--effect' || arg === '--path') {
      const value = args[++i];
      if (!value?.trim() || value.startsWith('-')) throw Error(usage);
      if (arg === '--effect') options.effects.push(value);
      else options.paths.push(value.replace(/^\.\//, ''));
    } else if (!arg.startsWith('-') && !options.proposal && arg.trim()) options.proposal = arg;
    else throw Error(usage);
  }
  const plan = Boolean(options.proposal || options.effects.length || options.paths.length);
  if (plan === Boolean(options.diff)) throw Error(usage);
  if (options.diff) options.paths = await changed(base);
  return {report: await assess(options), json};
}

if (import.meta.main) {
  if (process.argv[2] === '--help') console.log(usage);
  else try {
    const {report, json} = await evaluate(process.argv.slice(2));
    if (json) console.log(JSON.stringify(report, null, 2));
    else show(report);
    process.exitCode = report.exitCode;
  } catch (error) {
    console.error(error.code === 'ENOENT' && error.syscall?.startsWith('spawn hashstack')
      ? 'Install the Hashstack CLI or set HASHSTACK to its executable path. See docs/design-review.md.'
      : error.message);
    process.exitCode = 2;
  }
}
