// Local lookup over the same Markdown that Hashstack indexes. No second database.
import {readFileSync, realpathSync} from 'node:fs';
import {dirname, join, posix} from 'node:path';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {fileURLToPath} from 'node:url';

export const root = dirname(dirname(fileURLToPath(import.meta.url)));
export function read(path) {
  const file = join(root, path);
  if (realpathSync(file) !== file) throw Error('Unexpected catalog symlink at ' + path);
  return readFileSync(file, 'utf8');
}
const usage = `node tools/ask.mjs [--json] "question or repo/path"
node tools/ask.mjs [--json] --changed [base-commit]`;

export function links(file, text) {
  return [...text.matchAll(/\]\(([^)#\s]+)(?:#[^)]*)?\)/g)]
    .map(m => m[1]).filter(url => !url.includes('://'))
    .map(path => posix.join(posix.dirname(file), path));
}

const plain = text => text.replace(/\[([^\]]+)\]\([^)]+\)/g, '$1').replace(/\[\[.*?\]\]/g, '').trim();
export const refPath = ref => ref.replace(/^document:/, '').replace(/^(adr|ddr):(.+)$/, (_, type, name) =>
  'docs/decisions/' + type.toUpperCase() + '-' + name + '.md');

export function catalog() {
  const paths = JSON.parse(read('product.json')).documents.other;
  return paths.filter(path => /^docs\/(areas|changes)\/[\w.-]+\.md$/.test(path)).map(path => {
    const text = read(path);
    const refs = [...text.matchAll(/\[\[([^\]]+)\]\]/g)].map(m => m[1]);
    const [heading, body] = text.replaceAll('\r\n', '\n').split(/\n\n(.*)/s);
    if (!heading.startsWith('# ') || !body?.trim()) throw Error('Missing title or body in ' + path);
    const entry = {path, title: heading.slice(2), refs, files: links(path, text)};
    if (path.startsWith('docs/changes/')) {
      const commits = [...text.matchAll(/\/commit\/([a-f0-9]{40})\)/g)].map(m => m[1]);
      return {...entry, summary: plain(body.split('\n\n')[0]), commits};
    }
    const [, change, preserve, verify] = body.match(/^## Change\n(.*?)\n## Preserve\n(.*?)\n## Verify\n(.*?)\n## Graph\n/s) ?? [];
    if (![change, preserve, verify].every(s => s?.trim())) throw Error('Incomplete code map in ' + path);
    return {...entry, change: plain(change), preserve: plain(preserve), verify: plain(verify)};
  });
}

export async function changed(base = 'HEAD', cwd = root) {
  const git = async (...args) => (await promisify(execFile)('git', args, {cwd})).stdout;
  const commit = await git('rev-parse', '--verify', '--end-of-options', base + '^{commit}');
  const tracked = await git('diff', '--no-ext-diff', '--no-textconv', '--no-renames',
    '--name-only', '-z', commit.trim(), '--');
  const added = await git('ls-files', '--others', '--exclude-standard', '-z');
  return [...new Set((tracked + added).split('\0').filter(Boolean))];
}

export function impact(entries, files) {
  const matched = new Map(), unmapped = [];
  for (const path of files) {
    const hits = entries.filter(e => e.path === path || (!e.summary &&
      (e.files.includes(path) || e.refs.some(ref => /^(adr|ddr):/.test(ref) && refPath(ref) === path))));
    if (!hits.length) {
      unmapped.push(path);
      // Guide new adapters to the blueprint without hiding the coverage gap.
      const guide = path.startsWith('providers/') ? 'providers' :
        path.startsWith('adapters/') ? 'integrations' : null;
      if (guide) {
        const area = entries.find(e => e.path === 'docs/areas/' + guide + '.md');
        if (area) hits.push(area);
      }
    }
    for (const hit of hits) {
      if (!matched.has(hit)) matched.set(hit, {...hit, affected: []});
      matched.get(hit).affected.push(path);
    }
  }
  return {matches: [...matched.values()], unmapped};
}

// Rank exact words, giving headings and uncommon terms more weight than shared vocabulary.
const words = s => new Set(s.toLowerCase().match(/\d+(?:\.\d+)+|[a-z0-9_]+/g));
const filler = words('a add an and are at be can change changes changed code could did do does for from happens have how i if in is it me new of on or our should test tests the to we what when where which why with would');
export function ask(entries, question) {
  const query = question.trim().replace(/^\.\//, '');
  if (/\b(philosophy|design principles)\b/i.test(query))
    return {matches: [{path: 'standards.json', title: 'Design philosophy',
      principles: JSON.parse(read('standards.json')).philosophy, refs: ['philosophy:design']}], unmapped: []};
  if (/^[\w./-]+$/.test(query) && (query.includes('/') || /\.[a-z]+$/i.test(query) || query === 'Makefile'))
    return impact(entries, [query]);
  const releases = entries.filter(e => e.summary);
  const versions = [...query.matchAll(/\b[vV]?(\d+\.\d+(?:\.\d+)?)\b/g)].map(m => m[1]);
  if (versions.length) {
    if (/\bftlc\b/i.test(query)) return {matches: releases.filter(e =>
      [...(e.title + ' ' + e.summary).matchAll(/FTLC (\d+\.\d+\.\d+)/g)]
        .some(([, pin]) => versions.some(v => pin === v || pin.startsWith(v + '.')))), unmapped: []};
    const matches = releases.filter(e => versions.some(v => {
      const base = posix.basename(e.path, '.md');
      const name = base === 'unreleased' ? e.title.match(/Unreleased .*?(\d+\.\d+\.\d+)/)?.[1] ?? base : base;
      return name === v || name.startsWith(v + '.') || name + '.0' === v;
    }));
    matches.sort((a, b) => b.path.localeCompare(a.path, 'en', {numeric: true}));
    return {matches, unmapped: []};
  }
  const terms = [...words(query)].filter(word => !filler.has(word));
  const rows = entries.map(e => ({entry: e, title: words(e.title),
    text: words([e.title, e.change, e.preserve, e.summary, ...e.files,
      ...e.refs.filter(id => id.startsWith('component:'))].join(' ')), score: 0}));
  for (const term of terms) {
    const found = rows.filter(r => r.text.has(term));
    const weight = 1 + Math.log(rows.length / (found.length || 1));
    for (const r of found) r.score += weight * (r.title.has(term) ? 2 : 1);
  }
  const history = /\b(changed|changelog|introduced|when|history|version|release|milestone)\b/i.test(query);
  const ranked = rows.filter(r => r.score).sort((a, b) => b.score - a.score);
  const best = ranked.filter(r => Boolean(r.entry.summary) === history);
  const hits = best.length ? best : ranked;
  return {matches: hits.filter(r => r.score >= hits[0].score / 2).slice(0, 3).map(r => r.entry), unmapped: []};
}

export function review(entries, result) {
  const {rules, traits} = JSON.parse(read('standards.json'));
  const refs = result.matches.flatMap(e => e.refs);
  const ids = new Set(refs.filter(id => id.startsWith('rule:')));
  if (refs.includes('trait:vendor-neutrality'))
    for (const name of traits['vendor-neutrality'].rules) ids.add('rule:' + name);
  const guidance = Object.fromEntries([...ids].map(id => [id, rules[id.slice(5)].statement]));
  const matches = result.matches.map(e => e.change ? {...e,
    history: entries.filter(m => m.summary && m.refs.includes('document:' + e.path)).map(m => m.path)
  } : e);
  return {...result, matches, guidance};
}

function render({matches, unmapped, guidance}, diff) {
  const brief = diff && matches.length > 3;
  for (const e of matches) {
    if (brief) {
      console.log(e.path + '  ' + e.affected.join(', '));
      if (e.preserve) console.log('  ' + e.preserve + '\n  ' + e.verify);
      continue;
    }
    console.log('# ' + e.title + '  [' + e.path + ']');
    if (e.principles) {
      for (const line of e.principles) console.log('- ' + line);
      continue;
    }
    if (e.summary) {
      console.log(e.summary);
      if (e.commits.length) console.log('Commits  ' + e.commits.map(c => c.slice(0, 7)).join('  '));
      console.log('Maps     ' + e.files.filter(f => f.startsWith('docs/areas/')).join('  '));
    } else {
      if (e.affected) console.log('Paths    ' + e.affected.join(', '));
      console.log('Change   ' + e.change + '\nPreserve ' + e.preserve + '\nVerify   ' + e.verify);
      console.log('History  ' + e.history.join('  '));
    }
    console.log('Review   ' + e.refs.filter(r => /^(adr|ddr):/.test(r)).map(refPath).join('  ') + '\n');
  }
  if (brief) console.log('Look up a path above for implementation details and decisions.');
  for (const [id, rule] of Object.entries(guidance)) console.log(id + '  ' + rule);
  if (unmapped.length) console.log('Review unmapped paths manually\n' + unmapped.map(p => JSON.stringify(p)).join('\n'));
  if (!matches.length && !unmapped.length) console.log('No match. Try a shorter term, a version or a repository path.');
}

async function main(args) {
  const json = args[0] === '--json';
  if (json) args.shift();
  if (args[0] === '--help') return console.log(usage);
  const diff = args[0] === '--changed';
  if (!args.length || (diff ? args.length > 2 : args[0].startsWith('--'))) throw Error(usage);
  const entries = catalog();
  const files = diff ? await changed(args[1]) : undefined;
  const result = review(entries, diff ? impact(entries, files) : ask(entries, args.join(' ')));
  if (json) console.log(JSON.stringify({files, ...result}, null, 2));
  else if (files?.length === 0) console.log('No changed paths.');
  else render(result, diff);
  if (!result.matches.length && files?.length !== 0) process.exitCode = 1;
}

if (import.meta.main) main(process.argv.slice(2)).catch(error => {
  console.error(error.message);
  process.exitCode = 2;
});
