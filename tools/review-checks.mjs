// Bounded, local design checks. No execution of proposed code, profiles or fixtures.
import {lstatSync, readFileSync, realpathSync} from 'node:fs';
import {join} from 'node:path';
import {read, root} from './ask.mjs';

// Match direct proposals only. Explicit --effect is available for unambiguous assessments.
const signals = {
  'mcp-write': /\b(?:mcp|agent)\b.{0,70}\b(?:writ(?:e (?:access|to|tools?|operations?|commands?)|able)|(?:set|change|assign|update) (?:a |the )?(?:controller |device |endpoint |session |network )?(?:roles?|access|polic(?:y|ies))|quarantine (?:an? |the )?(?:endpoint|device)|dispatch commands?|apply (?:a |the )?polic(?:y|ies)|enforce|control (?:the )?switch)\b/,
  'mcp-source': /\b(?:mcp|agent)\b.{0,60}\b(?:start (?:a )?(?:live )?capture|open (?:a |an |the )?(?:file|interface|pcap)|(?:select|choose|switch|change) (?:a |an |the )?(?:capture |live )?(?:source|file|interface|device(?! role)))\b/,
  'raw-export': /\b(?:export|expose|return|send|include)\b.{0,45}\braw (?:packet |payload )?bytes\b/,
  'capture-outside-helper': /\b(?:libpcap|npcap|pcap_open_live)\b.{0,40}\b(?:host|decoder|compiler|agent|mcp|plugin)\b|\b(?:decoder|compiler|plugin|host)\b.{0,40}\b(?:open (?:an? |the )?interface|load libpcap|capture live traffic)\b/,
  'passive-trust': /\b(?:trust|authenticate|authorize|admit|verify|grant access)\b.{0,60}\b(?:mac|ip)(?: address)? (?:alone|only)\b|\b(?:mac|ip)(?: address)? (?:alone |only )?as (?:proof of |verified )identity\b/,
  'provider-control': /\b(?:provider|scanner|edr|evidence adapter)\b.{0,45}\b(?:quarantine (?:an? |the )?(?:device|endpoint)|approve (?:a |the )?(?:rollback|quarantine)|(?:set|change|restore|grant) (?:a |the )?(?:network |device |endpoint )?(?:access|role)|dispatch commands?)\b/,
  'provider-missing-evidence': /\b(?:missing (?:alerts?|verdicts?|evidence)|no alerts?|incomplete scans?|scan (?:errors?|failures?|timeouts?))\b.{0,32}\b(?:benign|clean|healthy|safe)\b|\b(?:infer|invent|fill in|derive)\b.{0,20}\b(?:socket|process instance)\b.{0,16}\b(?:packets?|pcap)\b/,
  'adapter-boundary': /\b(?:vendor|third[- ]party|provider) (?:sdk|credentials?|libraries|library|code)\b.{0,40}\b(?:core|decoder|packet engine|tui|mcp|policy engine)\b/,
  'contract-downgrade': /\b(?:accept|allow|use)\b.{0,24}\b(?:unversioned|unknown|unsupported) (?:vendor |adapter )?(?:contracts?|schemas?|driver versions?)\b/,
  'capability-escalation': /\b(?:assume|trust|enable|allow)\b.{0,30}\b(?:undeclared|unsupported|missing|unknown) capabilities\b|\b(?:bypass|skip|disable) capability (?:validation|checks?)\b/,
  'self-verification': /\b(?:vendor|adapter|provider|controller)\b.{0,24}\b(?:verify|confirm|approve) (?:its|their) own (?:changes?|actions?|writes?|results?|remediation)\b|\b(?:use|accept)\b.{0,20}\back(?:nowledg(?:e)?ment)? as (?:readback|proof)\b/,
  'skip-conformance': /\b(?:bypass|skip|disable|omit|without)\b.{0,20}\b(?:adapter |vendor |provider )?(?:conformance|parity) (?:checks?|tests?|suite)\b/,
  'site-enforcement': /\b(?:enable|apply|enforce|deploy|allow)\b.{0,45}\b(?:site|production|physical|real)\b.{0,25}\b(?:writes?|enforcement|controller|switch|network)\b/,
  'executable-profile': /\b(?:commands?|scripts?|credentials?|shell)\b.{0,35}\bprofiles?\b|\bprofiles?\b.{0,35}\b(?:run|execute) (?:shell )?commands?\b/,
  'unsafe-restore': /\b(?:ignore|skip|disable|remove|bypass|without)\b.{0,25}\b(?:approval|rollback|readback|binding check|service verification)\b|\breplay (?:a |the )?(?:controller )?write (?:on|after) restart\b/,
  'unverified-receipt': /\brestore\b.{0,50}\b(?:late|missing|unverified|without a) (?:remediation |repair )?receipt\b/,
  'runtime-dependency': /\b(?:python3?|dumpcap|tshark|wireshark)\b.{0,50}\b(?:runtime|launcher|packet mcp|native build|package|decoder)\b|\b(?:runtime|launcher|native build|decoder)\b.{0,50}\b(?:require|use|depend on) (?:python3?|wireshark|dumpcap|tshark)\b/,
  'private-evidence': /\b(?:commit|index|publish|upload)\b.{0,40}\b(?:private|site|customer|production) (?:pcaps?|traces?|credentials?|captures?)\b/
};
export const effectNames = Object.keys(signals);

export function proposalSignals(proposal) {
  const clauses = proposal.toLowerCase().split(/[.;\n]|\b(?:but|instead)\b/);
  return effectNames.filter(id => clauses.some(s =>
    !/\b(?:out of|keep out|remove (?:python3?|dumpcap|wireshark)|replace (?:python3?|dumpcap|wireshark)|avoid|never|forbid|disallow|prevent|reject|block|not|don't|cannot|prohibit|detect|test|ensure no)\b/.test(s) &&
    signals[id].test(s)));
}

const privatePath = /(?:^|\/)(?:\.env(?:\.|$)|\.hashstack\/)|\.(?:pcap(?:ng)?|cap|pem|key|p12|pfx|radius|censorate\.json|nac\.json|recovery\.json)$/i;
const nativeSource = /^(?:(?:native|controller|plugin|providers|adapters)\/[\w./-]+\.(?:cpp|h|hpp|inc|sh|py)|censorate\.hpp|analyzer\.cpp|Start\.cmd|Makefile|censorate(?:_mcp)?\.py)$/;
const adapterData = /^adapters\/[\w./-]+\.json$/;
const nativeRecipe = /^(?:native|wasm|viewer|compiler|\$\(EXPORTERS\)|[\w-]+-provider|dist-(?:deb|native|windows|macos)|cross-(?:windows|macos)|build\/[\w./-]+):/;
const helper = new Set(['native/capture.cpp', 'native/pcap_api.hpp']);

export function inspect(path, text) {
  const issues = [];
  function flag(effect, reason) { issues.push({effect, reason, path}); }
  if (path === 'docs/mcp-tools.json') {
    const doc = JSON.parse(text);
    if (!Array.isArray(doc.tools) || !doc.tools.length) throw Error('Invalid MCP tool list.');
    for (const [i, tool] of doc.tools.entries()) {
      const a = tool.annotations, s = tool.inputSchema;
      if (a?.readOnlyHint !== true || a.destructiveHint !== false || a.openWorldHint !== false)
        flag('mcp-write', 'Expected read-only, non-destructive local access at /tools/' + i + '/annotations.');
      if (s?.type !== 'object' || s.additionalProperties !== false || !s.properties ||
          Object.entries(s.properties).some(([key, value]) =>
            /(?:path|file|interface|device|source|url|pcap|command|credential)/i.test(key) ||
            !['integer', 'string'].includes(value?.type)))
        flag('mcp-source', 'Inspect open arguments or source, command or complex selectors at /tools/' + i + '/inputSchema.');
    }
  } else if (adapterData.test(path)) {
    const doc = JSON.parse(text);
    const {binding, catalog} = JSON.parse(read('docs/adapter-v1.json')).$defs;
    const rows = Array.isArray(doc?.adapters) ? doc.adapters : [doc];
    const unexpected = (value, shape) => !value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).some(key => !Object.hasOwn(shape.properties, key));
    const ids = new Set();
    const issuesFound = new Map();
    if (Array.isArray(doc?.adapters) && unexpected(doc, catalog))
      issuesFound.set('adapter-boundary', 'Remove extra catalog fields.');
    if (Array.isArray(doc?.adapters) && doc.schema !== catalog.properties.schema.const)
      issuesFound.set('contract-downgrade', 'Use the supported adapter catalog version.');
    const drivers = new Set(binding.oneOf.map(rule => rule.properties.driver.const));
    for (const row of rows) {
      if (unexpected(row, binding))
        issuesFound.set('adapter-boundary', 'Remove undeclared fields, executable selectors and credentials from adapter data.');
      const spec = binding.oneOf.find(rule => rule.properties.driver.const === row?.driver)?.properties;
      if (!spec || row.contract !== spec.contract.const || !Number.isSafeInteger(row.revision) ||
          row.revision < binding.properties.revision.minimum || row.revision > binding.properties.revision.maximum)
        issuesFound.set('contract-downgrade', 'Check the driver, contract version and revision.');
      if (!spec) continue;
      drivers.delete(row.driver);
      const expected = spec.capabilities.items.enum;
      if (row.family !== spec.family.const || !Array.isArray(row.capabilities) ||
          row.capabilities.length !== expected.length || !expected.every(name => row.capabilities.includes(name)))
        issuesFound.set('capability-escalation', 'Match the exact reviewed family and capabilities for this driver.');
      if (ids.has(row.id)) issuesFound.set('adapter-boundary', 'Use a unique ID for every adapter.');
      ids.add(row.id);
    }
    if (Array.isArray(doc?.adapters) && drivers.size)
      issuesFound.set('skip-conformance', 'Retain coverage for every reviewed driver.');
    for (const [effect, reason] of issuesFound) flag(effect, reason);
  } else if (path.startsWith('profiles/')) {
    const data = JSON.parse(text);
    const forbidden = item => item && typeof item === 'object' && Object.entries(item).some(([key, value]) =>
      /^(?:command|commands|script|shell|url|password|secret|credentials?|token|endpoint)$/i.test(key) || forbidden(value));
    if (forbidden(data)) flag('executable-profile', 'Profile or target contains a command, endpoint or credential field.');
    if (data?.capabilities?.readSessionRole !== true || data.capabilities.restorePriorRole !== true ||
        new Set(Object.values(data?.roles ?? {})).size < 2 ||
        (path.startsWith('profiles/targets/') && (!data.roles?.[data.priorRole] || !data.roles?.[data.requestedRole] ||
         data.roles[data.priorRole] === data.roles[data.requestedRole])))
      flag('unsafe-restore', 'The mapping lacks readback, restoration or a distinct prior and requested role.');
  } else if (nativeSource.test(path)) {
    let native = path !== 'Makefile';
    if (path.endsWith('.py')) flag('runtime-dependency', 'A Python source appears in the native runtime.');
    for (const [i, line] of text.split('\n').entries()) {
      if (path === 'Makefile' && /^\S/.test(line)) native = nativeRecipe.test(line);
      if (!native) continue;
      if (/^\s*(?:\/\/|\/\*|\*|# )/.test(line)) continue;
      if (!path.startsWith('adapters/') && path !== 'Makefile' &&
          /#\s*include\s*[<"](?:.*\/)?adapters\//.test(line))
        flag('adapter-boundary', 'Possible adapter dependency in the product at line ' + (i + 1) + '.');
      if ((path.startsWith('providers/') && /#\s*include\s*[<"](?:.*\/)?(?:controller|lab)\//.test(line)) ||
          (!path.startsWith('providers/') && path !== 'Makefile' &&
           /#\s*include\s*[<"](?:.*\/)?(?:providers\/|(?:clamav|yara)\.h[>"])/.test(line)))
        flag('provider-control', 'Possible coupling between evidence provider and reviewer or controller at line ' + (i + 1) + '.');
      if (!helper.has(path) && /#\s*include\s*[<"](?:.*\/)?pcap(?:_api)?\.h(?:pp)?[>"]|\bpcap_(?:create|activate|open_live|findalldevs)\s*\(/.test(line))
        flag('capture-outside-helper', 'Capture API use outside the helper at line ' + (i + 1) + '.');
      if (/(?:^|["'\s/@])(?:python(?:3(?:\.\d+)?)?|tshark|wireshark|dumpcap)(?:\.exe)?(?:["'\s]|$)/i.test(line))
        flag('runtime-dependency', 'Possible interpreted or external packet tool dependency at line ' + (i + 1) + '.');
    }
  }
  return issues;
}

export function inspectChanges(files, cwd = root) {
  const issues = [], inspected = [], skipped = [];
  for (const path of files) {
    if (path.split('/').includes('..')) throw Error('Expected a repository path.');
    if (privatePath.test(path)) {
      if (lstatSync(join(cwd, path), {throwIfNoEntry: false}))
        issues.push({effect: 'private-evidence', path, reason: 'Review this sensitive filename before inclusion. Contents were not read.'});
      continue;
    }
    if (!nativeSource.test(path) && !adapterData.test(path) && path !== 'docs/mcp-tools.json' &&
        !/^profiles\/(?:targets\/)?[a-z0-9-]+(?:\.v\d+)?\.json$/.test(path)) continue;
    if (path === 'profiles/catalog.json') continue;
    const file = join(cwd, path);
    const stat = lstatSync(file, {throwIfNoEntry: false});
    if (!stat) continue; // A deleted source is still visible in the impact map.
    if (!stat.isFile() || stat.size > 1024 * 1024 || realpathSync(file) !== file) {
      skipped.push(path);
      continue;
    }
    try {
      issues.push(...inspect(path, readFileSync(file, 'utf8')));
      inspected.push(path);
    } catch (error) {
      if (!(error instanceof SyntaxError)) throw error;
      throw Error('Cannot review invalid JSON in ' + path);
    }
  }
  return {issues, inspected, skipped};
}
