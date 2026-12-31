// Development checks only. Use the real local Hashstack stdio server and a disposable Git repo.
import assert from 'node:assert/strict';
import test from 'node:test';
import {execFile} from 'node:child_process';
import {queryGraph} from '../tools/hashstack.mjs';
import {mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {promisify} from 'node:util';
import {ask, catalog, changed, impact, links, review} from '../tools/ask.mjs';

const read = file => readFileSync(file, 'utf8');
const product = JSON.parse(read('product.json'));
const standards = JSON.parse(read('standards.json'));
const entries = catalog();
const maps = entries.filter(e => e.change);
const milestones = entries.filter(e => e.summary);
const index = read('docs/CHANGELOG.md');
const guide = read('docs/agent.md');

test('operator READMEs leave release tracking and plans to the project docs', () => {
  for (const file of ['README.md', 'native/README.md']) {
    const text = read(file);
    assert.doesNotMatch(text, /(?<![\w.])v?\d+\.\d+\.\d+(?!\.\d|\w)/i, file);
    assert.doesNotMatch(text, /\b(?:roadmap|upcoming release|next milestone|unreleased)\b/i, file);
  }
});

test('reviewed catalog covers every code map, milestone, component and decision', () => {
  assert.deepEqual(product.quality, {warnings: [], missingMustFields: []});
  for (const dir of ['areas', 'changes']) {
    const files = readdirSync('docs/' + dir).filter(f => f.endsWith('.md')).map(f => 'docs/' + dir + '/' + f);
    assert.deepEqual(entries.map(e => e.path).filter(f => f.startsWith('docs/' + dir + '/')).sort(), files.sort());
  }
  for (const e of maps) {
    assert.ok(guide.includes('](' + e.path.slice(5) + ')'), e.path);
    assert.ok(e.refs.includes('philosophy:design'), e.path);
    assert.ok(e.refs.some(id => id.startsWith('rule:')), e.path);
    assert.ok(e.refs.some(id => /^(adr|ddr):/.test(id)), e.path);
    assert.match(e.verify, /`make [a-z-]+/, e.path);
    assert.ok(milestones.some(m => m.refs.includes('document:' + e.path)), e.path);
  }
  for (const c of product.components)
    assert.ok(maps.some(e => e.refs.includes('component:' + c.name)), c.name);
  for (const name of readdirSync(product.decisions.location).filter(f => /^(ADR|DDR)-.*\.md$/.test(f))) {
    const id = name.slice(0, 3).toLowerCase() + ':' + name.slice(4, -3);
    assert.ok(milestones.some(e => e.refs.includes(id)), id);
  }
  for (const e of milestones) {
    assert.ok(index.includes('](' + e.path.slice(5) + ')') && index.includes('[[document:' + e.path + ']]'), e.path);
    assert.ok(e.refs.some(id => /^(adr|ddr):/.test(id)), e.path);
    const areas = e.refs.filter(id => id.startsWith('document:docs/areas/')).map(id => id.slice(9));
    assert.ok(areas.length && areas.every(path => e.files.includes(path)), e.path);
    if (!e.path.endsWith('/unreleased.md')) assert.match(read(e.path), /\/commit\/[a-f0-9]{40}\)/, e.path);
  }
  const version = read('native/debian.control').match(/^Version: ([\d.]+)/m)[1];
  assert.ok(milestones.some(m => m.path === 'docs/changes/' + version + '.md'));
});

test('review links resolve in the checkout and cover the native sources', () => {
  const docs = ['README.md', 'AGENTS.md', 'docs/CHANGELOG.md', 'docs/agent.md',
    'docs/identity-adapter.md', 'docs/decisions/ADR-0034-authenticated-accounting.md',
    'docs/remediation-adapter.md', 'docs/remediation-v1.json', 'docs/decisions/ADR-0037-independent-remediation.md',
    'docs/inventory-adapter.md', 'docs/inventory-v1.json', 'docs/decisions/ADR-0036-inventory-posture.md',
    'docs/readback-adapter.md', 'docs/readback-trust-v1.json', 'docs/decisions/ADR-0035-independent-readback.md',
    'docs/integrations.md', 'docs/decisions/ADR-0033-vendor-neutrality.md',
    'docs/wazuh.md', 'docs/decisions/ADR-0032-wazuh.md',
    'docs/design-review.md', 'docs/evidence-provider.md', 'docs/decisions/ADR-0031-evidence-provider.md',
    'docs/decisions/ADR-0023-code-memory.md',
    'docs/decisions/ADR-0024-design-review.md', ...entries.map(e => e.path)];
  for (const doc of docs) {
    for (const path of links(doc, read(doc))) {
      assert.ok(!path.startsWith('../') && statSync(path, {throwIfNoEntry: false})?.isFile(), doc + ' -> ' + path);
    }
  }
  const sources = ['native', 'controller', 'plugin', 'local', 'viewer', 'providers', 'adapters'].flatMap(dir =>
    readdirSync(dir, {recursive: ['providers','adapters'].includes(dir)}).filter(f => /\.(cpp|hpp|inc|js|html|css)$/.test(f))
      .map(f => dir + '/' + f.replaceAll('\\', '/')));
  assert.deepEqual(impact(entries, sources).unmapped, []);
});

test('questions point to the relevant history, source, constraint and checks', () => {
  const first = q => ask(entries, q).matches[0];
  for (const [query, area] of [
    ['Where do I add a DNS decoder?', 'decoder'],
    ['How do I integrate a third-party vendor?', 'integrations'],
    ['Where are the adapter conformance checks?', 'integrations'],
    ['Where would I add a new vendor profile?', 'controllers'],
    ['How do we verify signed sessions?', 'identity'],
    ['How do I implement a new evidence provider?', 'providers'],
    ['How do I add an endpoint security provider?', 'providers'],
    ['What can a Wazuh adapter publish?', 'providers'],
    ['Where do we verify ClamAV signed endpoint reports?', 'identity'],
    ['Where does YARA sign endpoint reports?', 'identity'],
    ['Where does endpoint telemetry match a socket?', 'identity'],
    ['Where do we validate signed switch readback?', 'identity'],
    ['What happens if the recovery worker crashes?', 'recovery'],
    ['Why does a 200 on /health leave a failed receipt request unresolved?', 'incidents'],
    ['Which tests for missing HTTP responses?', 'segmentation'],
    ['Where do we validate a remediation receipt?', 'segmentation']
  ]) assert.equal(first(query)?.path, 'docs/areas/' + area + '.md', query);
  const receipt = first('Why does a late receipt block restore?');
  assert.match(receipt.change, /controller\/services.hpp/);
  assert.match(receipt.preserve, /separate approval/);
  assert.match(receipt.verify, /make segmentation-test/);
  const assessment = review(entries, ask(entries, 'controller/services.hpp'));
  assert.equal(assessment.guidance['rule:mcp-contract'], standards.rules['mcp-contract'].statement);
  assert.ok(assessment.matches[0].history.includes('docs/changes/0.13.0.md'));
  assert.deepEqual(first('What is our design philosophy?').principles, standards.philosophy);
  assert.equal(first('What changed in 0.14.3?').path, 'docs/changes/0.14.3.md');
  const approval=first('Where do we validate signed approvals for rollback?');
  assert.equal(approval.path, 'docs/areas/recovery.md');
  assert.match(approval.change, /controller\/approval.hpp/);
  assert.match(approval.verify, /make approval-check/);
  assert(approval.refs.includes('adr:0027-supervised-approval'));
  assert.equal(first('What changed in 0.15.0?').path, 'docs/changes/0.15.0.md');
  assert.equal(first('What changed in 0.15.1?').path, 'docs/changes/0.15.1.md');
  assert.equal(first('What changed in 0.15.2?').path, 'docs/changes/0.15.2.md');
  assert.equal(first('What changed in 0.15.3?').path, 'docs/changes/0.15.3.md');
  assert.equal(first('What changed in 0.15.4?').path, 'docs/changes/0.15.4.md');
  const repair=first('Where do we verify a repair independently before rollback?');
  assert.equal(repair.path,'docs/areas/recovery.md');
  assert.match(repair.verify,/make remediation-test/);
  for(const file of ['native/remediation.hpp','lab/remediation.hpp','adapters/remediation/main.cpp','lab/managed/remediation.mjs','tests/remediation.mjs'])
    assert.equal(first(file).path,'docs/areas/recovery.md');
  assert.equal(first('Where do we reconcile inventory and device posture?').path,'docs/areas/inventory.md');
  for(const file of ['native/inventory.hpp','adapters/inventory/main.cpp','tests/inventory.mjs'])
    assert.equal(first(file).path,'docs/areas/inventory.md');
  const readback=first('Where do we verify independent controller readback?');
  assert.equal(readback.path,'docs/areas/controllers.md');
  assert.match(readback.change,/adapters\/readback\/main.cpp/);
  assert.match(readback.verify,/make readback-lab/);
  assert(readback.refs.includes('adr:0035-independent-readback'));
  const identity=first('Where do we verify signed authentication and accounting?');
  assert.equal(identity.path,'docs/areas/identity.md');
  assert.match(identity.change,/adapters\/identity\/main.cpp/);
  assert.match(identity.verify,/make identity-lab/);
  assert(identity.refs.includes('adr:0034-authenticated-accounting'));
  assert.equal(first('What changed in 0.14.2?').path, 'docs/changes/0.14.2.md');
  assert.equal(first('Where do we handle certificate revocation and session movement?').path, 'docs/areas/identity.md');
  assert.equal(first('What changed in 0.14.1?').path, 'docs/changes/0.14.1.md');
  assert.equal(first('What changed in 0.13?').path, 'docs/changes/0.13.0.md');
  assert.equal(first('When did HTTP retry matching change?').path, 'docs/changes/0.9.1.md');
  assert.equal(first('FTLC 0.5.9').path, 'docs/changes/0.15.4.md');
  assert.equal(first('FTLC 0.5.3').path, 'docs/changes/0.11.0.md');
  assert.equal(first('v0.5.0').path, 'docs/changes/0.5.0.md');
  assert.deepEqual(ask(entries, '0.12').matches.map(e => e.path), ['0.12.2','0.12.1','0.12.0'].map(v => 'docs/changes/' + v + '.md'));
  assert.equal(first('0.1'), undefined);
  assert.equal(first('FTLC 0.5.30'), undefined);
  assert.equal(first('unknownxyz'), undefined);
  assert.equal(first('native/unknown.hpp'), undefined);
  assert.ok(ask(entries, 'native/mcp.cpp').matches.some(e => e.path === 'docs/areas/packet-graph.md'));
  assert.ok(first('docs/mcp-tools.json').refs.includes('rule:mcp-contract'));
});

test('vendor-neutrality connects all seven rules to the adapter catalog and onboarding guide', async () => {
  const trait = 'trait:vendor-neutrality', area = 'document:docs/areas/integrations.md';
  const guide = 'document:docs/integrations.md';
  const [edges, links, doc] = await queryGraph([
    ['memory_neighbors', {id: trait}], ['memory_neighbors', {id: area}], ['memory_get', {id: guide}]
  ]);
  const active = edges.filter(e => e.relation === 'activates').map(e => e.node.id).sort();
  assert.deepEqual(active, standards.traits['vendor-neutrality'].rules.map(n => 'rule:' + n).sort());
  assert.equal(active.length, 7);
  assert.ok(edges.some(e => e.relation === 'hasTrait' && e.node.id === 'product:censorate'));
  for (const id of [...active, trait, guide, 'component:Adapter catalog', 'adr:0033-vendor-neutrality', 'document:docs/adapter-v1.json',
       'document:docs/areas/recovery.md', 'adr:0037-independent-remediation', 'data:Remediation evidence',
       'document:docs/areas/inventory.md', 'adr:0036-inventory-posture',
       'document:docs/areas/providers.md', 'document:docs/areas/controllers.md', 'document:docs/areas/identity.md'])
    assert.ok(links.some(e => e.direction === 'out' && e.node.id === id), id);
  assert.equal(doc.data.content, read('docs/integrations.md'));
  const result = review(entries, ask(entries, 'adapters/catalog.v1.json'));
  assert.match(result.matches[0].verify, /make adapter-conformance/);
  for (const path of ['providers/main.cpp', 'profiles/filter-id.v1.json', 'native/export.cpp']) {
    const guidance = review(entries, ask(entries, path)).guidance;
    for (const rule of active) assert.ok(result.guidance[rule] && guidance[rule], path);
  }
});

test('the provider trait leads to the rule, implementation, decision and conformance tests', async () => {
  const trait = 'trait:evidence-provider', rule = 'rule:evidence-provider';
  const area = 'document:docs/areas/providers.md', blueprint = 'document:docs/evidence-provider.md';
  const [links, active, guide, results, edges] = await queryGraph([
    ['memory_neighbors', {id: trait}], ['memory_get', {id: rule}],
    ['memory_get', {id: blueprint}], ['memory_search', {query: 'evidence provider adapter', kind: 'document', limit: 10}],
    ['memory_neighbors', {id: area}]
  ]);
  assert.ok(links.some(e => e.relation === 'hasTrait' && e.node.id === 'product:censorate'));
  assert.ok(links.some(e => e.relation === 'activates' && e.node.id === rule));
  assert.deepEqual(active.data, standards.rules['evidence-provider']);
  assert.equal(guide.data.content, read('docs/evidence-provider.md'));
  for (const id of [area, blueprint]) assert.ok(results.some(r => r.id === id), id);
  for (const id of [trait, rule, blueprint, 'adr:0031-evidence-provider', 'adr:0032-wazuh',
      'document:docs/wazuh.md', 'component:Evidence publisher',
      'data:Endpoint telemetry', 'document:docs/endpoint-report-v1.json', 'document:docs/areas/recovery.md'])
    assert.ok(edges.some(e => e.direction === 'out' && e.node.id === id), id);
  const planned = ask(entries, 'providers/future/adapter.cpp');
  assert.deepEqual(planned.unmapped, ['providers/future/adapter.cpp']);
  assert.equal(planned.matches[0].path, 'docs/areas/providers.md');
  const r = review(entries, ask(entries, 'providers/evidence.hpp'));
  assert.equal(r.guidance[rule], active.data.statement);
  assert.match(r.matches[0].verify, /make provider-contract-test/);
});

test('diff uses paths across staged, unstaged, deleted and new files and flags unmapped changes', async t => {
  const cwd = mkdtempSync(join(tmpdir(), 'censorate-catalog-'));
  t.after(() => rmSync(cwd, {recursive: true, force: true}));
  const git = (...args) => promisify(execFile)('git', args, {cwd});
  const write = (file, text) => writeFileSync(join(cwd, file), text);
  await git('init', '-q');
  write('.gitignore', '*.pcap\n');
  write('wire.censorate', 'first');
  write('censorate.hpp', 'first');
  await git('add', '.');
  await git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'baseline');
  assert.deepEqual(await changed('HEAD', cwd), []);
  write('censorate.hpp', 'edited');
  rmSync(join(cwd, 'wire.censorate'));
  write('analyzer.cpp', 'staged');
  await git('add', 'analyzer.cpp');
  write('new file.hpp', 'untracked');
  write('private.pcap', 'ignored');
  const paths = await changed('HEAD', cwd);
  assert.deepEqual(paths.sort(), ['analyzer.cpp', 'censorate.hpp', 'new file.hpp', 'wire.censorate']);
  const result = impact(entries, paths);
  assert.deepEqual(result.unmapped, ['new file.hpp']);
  assert.ok(result.matches.some(e => e.path === 'docs/areas/decoder.md' && e.affected.length === 3));
  await assert.rejects(changed('--help', cwd));
});

test('read-only Hashstack MCP connects a milestone to source, decisions and design rules', async () => {
  const release = 'document:docs/changes/0.13.0.md', area = 'document:docs/areas/segmentation.md';
  const calls = [
    ['memory_search', {query: 'remediation receipt', kind: 'document', limit: 10}],
    ['memory_get', {id: release}], ['memory_neighbors', {id: release}],
    ['memory_get', {id: area}], ['memory_neighbors', {id: area}],
    ['memory_get', {id: 'philosophy:design'}], ['memory_get', {id: 'rule:mcp-contract'}],
    ['memory_neighbors', {id: 'document:docs/CHANGELOG.md'}],
    ['memory_search', {query: 'native segmentation hpp', kind: 'document', limit: 10}]
  ];
  const [hits, milestone, related, map, edges, philosophy, rule, log, byFile] = await queryGraph(calls);
  assert.ok(hits.some(hit => hit.id === area) && byFile.some(hit => hit.id === area));
  assert.equal(milestone.data.content, read(milestone.source));
  assert.equal(map.data.content, read(map.source));
  const peers = (links, direction) => links.filter(e => e.direction === direction && e.relation === 'references').map(e => e.node.id);
  for (const id of [area, 'adr:0021-application-evidence', 'adr:0022-segmentation-review'])
    assert.ok(peers(related, 'out').includes(id), id);
  for (const id of ['philosophy:design', 'rule:mcp-contract', 'component:Service fixtures'])
    assert.ok(peers(edges, 'out').includes(id), id);
  assert.ok(peers(edges, 'in').includes(release));
  assert.deepEqual(philosophy.data, standards.philosophy);
  assert.deepEqual(rule.data, standards.rules['mcp-contract']);
  for (const e of milestones) assert.ok(peers(log, 'out').includes('document:' + e.path), e.path);
});
