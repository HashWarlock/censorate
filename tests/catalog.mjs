// Development checks only. Use the real local Hashstack stdio server and a disposable Git repo.
import assert from 'node:assert/strict';
import test from 'node:test';
import {execFile, spawn} from 'node:child_process';
import {once} from 'node:events';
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
    'docs/decisions/ADR-0023-code-memory.md', ...entries.map(e => e.path)];
  for (const doc of docs) {
    for (const path of links(doc, read(doc))) {
      assert.ok(!path.startsWith('../') && statSync(path, {throwIfNoEntry: false})?.isFile(), doc + ' -> ' + path);
    }
  }
  const sources = ['native', 'controller', 'plugin', 'local', 'viewer'].flatMap(dir =>
    readdirSync(dir).filter(f => /\.(cpp|hpp|inc|js|html|css)$/.test(f)).map(f => dir + '/' + f));
  assert.deepEqual(impact(entries, sources).unmapped, []);
});

test('questions point to the relevant history, source, constraint and checks', () => {
  const first = q => ask(entries, q).matches[0];
  for (const [query, area] of [
    ['Where do I add a DNS decoder?', 'decoder'],
    ['Where would I add a new vendor profile?', 'controllers'],
    ['How do we verify signed sessions?', 'identity'],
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
  assert.equal(first('What changed in 0.13?').path, 'docs/changes/0.13.0.md');
  assert.equal(first('When did HTTP retry matching change?').path, 'docs/changes/0.9.1.md');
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
  const messages = [
    {method: 'initialize', id: 0, params: {protocolVersion: '2025-11-25', capabilities: {},
      clientInfo: {name: 'censorate-test', version: '1'}}},
    {method: 'notifications/initialized'}, {method: 'tools/list', id: 1},
    ...calls.map(([name, args], i) => ({method: 'tools/call', id: i + 2, params: {name, arguments: args}}))
  ];
  const child = spawn(process.env.HASHSTACK || 'hashstack', ['mcp', '--root', process.cwd()], {timeout: 30000});
  const complete = once(child, 'close');
  let output = '', errors = '';
  child.stdout.setEncoding('utf8').on('data', chunk => { output += chunk; });
  child.stderr.setEncoding('utf8').on('data', chunk => { errors += chunk; });
  child.stdin.end(messages.map(m => JSON.stringify({jsonrpc: '2.0', ...m}) + '\n').join(''));
  assert.equal((await complete)[0], 0, errors);
  assert.ok(output.trim(), 'No reply from Hashstack MCP. Check the executable and stdio access. ' + errors);
  const replies = output.trim().split('\n').map(line => JSON.parse(line));
  assert.equal(replies.length, calls.length + 2);
  const [hello, list, ...results] = replies.map((r, i) => {
    assert.equal(r.id, i);
    assert.ok(!r.error && !r.result.isError, JSON.stringify(r));
    return r.result;
  });
  assert.equal(hello.serverInfo.name, 'hashstack');
  assert.deepEqual(list.tools.map(t => t.name).sort(), ['memory_get', 'memory_neighbors', 'memory_search']);
  assert.ok(list.tools.every(t => t.annotations.readOnlyHint));
  const [hits, milestone, related, map, edges, philosophy, rule, log, byFile] =
    results.map(r => JSON.parse(r.content[0].text));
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
