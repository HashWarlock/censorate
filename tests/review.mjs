import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, mkdirSync, writeFileSync, rmSync, symlinkSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {read} from '../tools/ask.mjs';
import {assess, evaluate, policy} from '../tools/review.mjs';
import {inspect, inspectChanges, proposalSignals} from '../tools/review-checks.mjs';
import {queryGraph} from '../tools/hashstack.mjs';

function fixture(t) {
  const cwd = mkdtempSync(join(tmpdir(), 'censorate-review-'));
  t.after(() => rmSync(cwd, {recursive: true, force: true}));
  return cwd;
}

test('each declared effect blocks with an active rule, a corrective action and an area decision', async () => {
  const proposals = {
    'mcp-write': 'Allow MCP to set controller roles',
    'mcp-source': 'Let MCP start live capture on an interface',
    'raw-export': 'Return raw packet bytes to an agent',
    'capture-outside-helper': 'Move libpcap into the decoder',
    'passive-trust': 'Use a MAC address as proof of identity',
    'provider-control': 'Allow the evidence provider to quarantine an endpoint',
    'provider-missing-evidence': 'Treat missing alerts as a benign verdict',
    'adapter-boundary': 'Move the vendor SDK into the packet engine',
    'contract-downgrade': 'Accept an unversioned vendor contract',
    'capability-escalation': 'Trust undeclared capabilities',
    'self-verification': 'Let the controller verify its own change',
    'skip-conformance': 'Skip adapter conformance tests',
    'site-enforcement': 'Enable production switch writes',
    'executable-profile': 'Add shell commands to vendor profiles',
    'unsafe-restore': 'Skip approval during restore',
    'unverified-receipt': 'Restore access after a late remediation receipt',
    'runtime-dependency': 'Add Python to the native runtime',
    'private-evidence': 'Index private captures'
  };
  const p = policy();
  assert.deepEqual(Object.keys(p.effects), Object.keys(proposals));
  for (const [effect, proposal] of Object.entries(proposals)) {
    assert.ok(proposalSignals(proposal).includes(effect), proposal);
    for (const input of [{proposal}, {effects: [effect]}]) {
      const r = await assess(input, p);
      assert.equal(r.status, 'blocked');
      assert.equal(r.risk, 'high');
      assert.equal(r.exitCode, 1);
      const f = r.findings.find(item => item.effect === effect);
      assert.ok(r.rules[f.rule] && f.action);
      assert.ok(r.maps.some(m => m.decisions.includes(f.decision) && m.verify && m.history.length));
    }
  }
  const r = await assess({proposal: 'Let MCP change a device role', effects: ['unsafe-restore']});
  assert.deepEqual(r.findings.map(f => f.effect).sort(), ['mcp-write', 'unsafe-restore']);
  const writes = await assess({effects: ['mcp-write']});
  assert.deepEqual(writes.pillars, ['Packet analysis', 'Endpoint control']);
  assert.ok(writes.rules['rule:reversible-control']);
  assert.equal((await assess({proposal: 'Add an MCP write tool'})).status, 'blocked');
  await assert.rejects(assess({effects: ['unknown']}), /Unknown effect/);
});

test('safe wording, sensitive areas, unknown paths and planned paths stay distinct', async () => {
  for (const proposal of ['Keep Python out of the native build', 'Prevent MCP from changing access',
      'Reject attempts to bypass approval', 'Remove Python from the launcher', 'Test a missing rollback role'])
    assert.deepEqual(proposalSignals(proposal), [], proposal);
  const r = await assess({proposal: 'Add a vendor profile', paths: ['profiles/new-switch.v1.json'], strict: true});
  assert.deepEqual(r.unmapped, ['profiles/new-switch.v1.json']);
  assert.equal(r.risk, 'high');
  assert.equal(r.status, 'review');
  assert.equal(r.exitCode, 3);
  assert.ok(r.related.includes('docs/areas/recovery.md'));
  assert.ok(r.maps[0].verify.includes('make controller-test'));
  assert.ok(r.rules['rule:reversible-control']);
  assert.deepEqual(r.inspected, []);
  assert.equal((await assess({proposal: 'zzzzunknown'})).status, 'review');
  assert.equal((await assess({paths: ['README.md']})).status, 'low-risk');
  assert.equal((await assess({paths: ['AGENTS.md']})).status, 'review');
  assert.equal((await assess({paths: ['standards.json']})).policyChange, true);
  assert.equal((await assess({paths: ['README.md', 'not-a-map.md']})).status, 'review');
  assert.equal((await assess({diff: true})).status, 'empty');
});

test('a planned evidence provider gets the blueprint and keeps its coverage warning', async () => {
  const path = 'providers/third/adapter.cpp';
  const r = await assess({paths: [path], proposal: 'Add an independent evidence provider', graph: true});
  assert.equal(r.status, 'review');
  assert.equal(r.risk, 'high');
  assert.deepEqual(r.unmapped, [path]);
  assert.deepEqual(r.pillars, ['Endpoint detection']);
  assert.ok(r.rules['rule:evidence-provider']);
  assert.ok(r.maps.some(m => m.path === 'docs/areas/providers.md' &&
    m.decisions.includes('adr:0031-evidence-provider') && m.verify.includes('make provider-contract-test')));
  assert.ok(r.related.includes('docs/areas/recovery.md'));
  assert.deepEqual(proposalSignals('Reject attempts to treat a scan failure as clean'), []);
  assert.deepEqual(proposalSignals('Infer a socket from the packet'), ['provider-missing-evidence']);
  assert.deepEqual(proposalSignals('Treat a scan timeout as clean'), ['provider-missing-evidence']);
  assert.deepEqual(proposalSignals('The provider forwards evidence for quarantine review'), []);
  for (const [file, source] of [
    [path, '#include "../../controller/recovery.hpp"'],
    ['native/mcp.cpp', '#include "../providers/third/feed.hpp"'],
    ['native/nac_worker.cpp', '#include <yara.h>']
  ]) assert.equal(inspect(file, source)[0]?.effect, 'provider-control');
  for (const file of ['providers/evidence.hpp', 'providers/collector.hpp', 'providers/clamav/scanner.hpp',
    'providers/yara/scanner.hpp', 'native/endpoint_source.hpp', 'native/mcp.cpp'])
    assert.deepEqual(inspect(file, read(file)), [], file);
});

test('the same adapter rules cover control and evidence while keeping source maps specific', async () => {
  const p = policy();
  for (const path of ['providers/main.cpp', 'profiles/filter-id.v1.json', 'adapters/catalog.cpp', 'native/export.cpp']) {
    const r = await assess({paths: [path], graph: true}, p);
    for (const name of p.standards.traits['vendor-neutrality'].rules) assert.ok(r.rules['rule:' + name], path);
  }
  const candidate = 'adapters/next.v1.json';
  const planned = await assess({paths: [candidate]}, p);
  assert.deepEqual(planned.unmapped, [candidate]);
  assert.equal(planned.maps[0].path, 'docs/areas/integrations.md');
  assert.equal(inspect('native/mcp.cpp', '#include "../adapters/driver.hpp"')[0].effect, 'adapter-boundary');
  const file = 'adapters/catalog.v1.json';
  assert.deepEqual(inspect(file, read(file)), []);
  assert.deepEqual(inspectChanges([file]).inspected, [file]);
  const row = JSON.parse(read(file)).adapters[0];
  for (const [data, effect] of [[{module: 'invalid'}, 'adapter-boundary'], [{driver: 'unversioned'}, 'contract-downgrade'],
    [{capabilities: ['dispatch']}, 'capability-escalation'], [{contract: 'censorate.radius.v2'}, 'contract-downgrade'],
    [{capabilities: row.capabilities.slice(1)}, 'capability-escalation'], [{family: 'controller'}, 'capability-escalation']]) {
    assert.equal(inspect(candidate, JSON.stringify({...row, ...data}))[0].effect, effect);
  }
  const broken = structuredClone(p.standards);
  broken.traits['vendor-neutrality'].rules.pop();
  assert.throws(() => policy(p.product, broken), /inactive vendor-neutrality/);
});

test('policy checks cannot silently lose their trait, rules or decision links', () => {
  const {product, standards, config} = policy();
  assert.throws(() => policy({...product, traits: ['mcp']}), /inactive/);
  assert.throws(() => policy({...product, traits: ['mcp', 'design-review']}), /Unlinked|inactive/);
  const disabled = structuredClone(standards);
  disabled.traits['design-review'].rules = ['design-review'];
  assert.throws(() => policy(product, disabled), /Unlinked/);
  config.effects['mcp-write'].decision = '[[adr:missing]]';
  assert.throws(() => policy(product, standards, config), /Unlinked/);
});

test('content checks detect changes to the MCP boundary, profiles and native dependencies', () => {
  const contract = 'docs/mcp-tools.json';
  const profile = 'profiles/filter-id.v1.json';
  const target = 'profiles/targets/filter-id.json';
  for (const path of [contract, profile, target, 'native/mcp.cpp', 'native/capture.cpp', 'native/pcap_api.hpp'])
    assert.deepEqual(inspect(path, read(path)), []);
  const doc = JSON.parse(read(contract));
  doc.tools[0].annotations.readOnlyHint = false;
  doc.tools[1].inputSchema.properties.interface = {type: 'string'};
  assert.deepEqual(inspect(contract, JSON.stringify(doc)).map(f => f.effect), ['mcp-write', 'mcp-source']);
  const vendor = JSON.parse(read(profile));
  vendor.target.command = 'sensitive placeholder';
  assert.equal(inspect(profile, JSON.stringify(vendor))[0].effect, 'executable-profile');
  const inventory = JSON.parse(read(target));
  inventory.priorRole = inventory.requestedRole;
  assert.equal(inspect(target, JSON.stringify(inventory))[0].effect, 'unsafe-restore');
  assert.equal(inspect('censorate.hpp', '#include <pcap/pcap.h>')[0].effect, 'capture-outside-helper');
  assert.equal(inspect('native/package.sh', 'python3 build.py')[0].effect, 'runtime-dependency');
  assert.equal(inspect('providers/yara/scanner.hpp', 'pcap_create("test");')[0].effect, 'capture-outside-helper');
  assert.equal(inspect('providers/main.cpp', 'run("python3 export.py");')[0].effect, 'runtime-dependency');
  assert.equal(inspect('Makefile', '$(EXPORTERS): build/censorate-%: providers/main.cpp\n\tpython3 build.py')[0].effect, 'runtime-dependency');
  assert.deepEqual(inspect('Makefile', read('Makefile')), []);
  assert.equal(inspect('Makefile', 'dist-native: native\n\t@python3 package.py')[0].effect, 'runtime-dependency');
  assert.deepEqual(inspect('Makefile', 'test: native\n\tpython3 lab/test.py'), []);
  assert.deepEqual(inspect('lab/traffic.py', 'python3'), []);
});

test('diff inspection reports skips and sensitive names without exposing file contents', async t => {
  const cwd = fixture(t);
  mkdirSync(join(cwd, 'native'));
  const paths = ['private.pcap', 'native/ui.cpp', 'native/other.cpp', 'native/large.cpp'];
  writeFileSync(join(cwd, paths[0]), 'do-not-print');
  writeFileSync(join(cwd, paths[1]), 'pcap_create("do-not-print");');
  symlinkSync(join(cwd, paths[0]), join(cwd, paths[2]));
  writeFileSync(join(cwd, paths[3]), 'x'.repeat(1024 * 1024 + 1));
  const result = await assess({diff: true, paths: [...paths, 'removed.cpp'], cwd});
  assert.deepEqual(result.deleted, ['removed.cpp']);
  assert.equal(result.status, 'blocked');
  assert.deepEqual(result.inspected, [paths[1]]);
  assert.deepEqual(result.skipped, paths.slice(2));
  assert.equal(result.findings.length, 2);
  assert.ok(!JSON.stringify(result).includes('do-not-print'));
  assert.throws(() => inspectChanges(['../outside'], cwd), /repository path/);
});

test('CLI accepts explicit paths, reports conflicts and rejects ambiguous argument combinations', async () => {
  const {report, json} = await evaluate(['--json', '--path', './README.md']);
  assert.ok(json);
  assert.equal(report.exitCode, 0);
  assert.equal((await evaluate(['--effect', 'mcp-source'])).report.exitCode, 1);
  assert.equal((await evaluate(['--strict', '--path', 'unmapped.hpp'])).report.exitCode, 3);
  await assert.rejects(evaluate(['--changed', '--path', 'README.md']));
  await assert.rejects(evaluate(['--effect', 'unknown']));
  await assert.rejects(evaluate([]));
});

test('real MCP verifies policy, decisions and maps and rejects a missing index', async t => {
  const r = await assess({paths: ['native/mcp.cpp'], effects: ['unsafe-restore'], graph: true});
  assert.equal(r.graphDigest, JSON.parse(read('product.json')).meta.digest);
  assert.ok(r.rules['rule:reversible-control']);
  assert.equal(r.status, 'blocked');
  await assert.rejects(queryGraph([['memory_get', {id: 'philosophy:design'}]], fixture(t)), /Hashstack/);
});
