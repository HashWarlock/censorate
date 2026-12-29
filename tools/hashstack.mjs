// Only the read-only development catalog is addressed here. Never send a proposal or diff.
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {root} from './ask.mjs';

export async function queryGraph(calls, cwd = root) {
  const child = spawn(process.env.HASHSTACK || 'hashstack', ['mcp', '--root', cwd], {timeout: 30000});
  const complete = once(child, 'close');
  const response = createInterface({input: child.stdout, crlfDelay: Infinity})[Symbol.asyncIterator]();
  child.stderr.resume();
  child.stdin.on('error', () => child.kill());
  let id = 0;
  async function request(method, params) {
    child.stdin.write(JSON.stringify({jsonrpc: '2.0', id, method, params}) + '\n');
    const line = await response.next();
    if (line.done) throw Error('No Hashstack reply. Check the executable and stdio access.');
    const reply = JSON.parse(line.value);
    if (reply.id !== id++ || reply.error) throw Error(reply.error?.message || 'Unexpected Hashstack response.');
    if (reply.result.isError) throw Error('Hashstack lookup failed. ' + reply.result.content[0].text);
    return reply.result;
  }
  try {
    await once(child, 'spawn');
    const hello = await request('initialize', {protocolVersion: '2025-11-25', capabilities: {},
      clientInfo: {name: 'censorate-review', version: '1'}});
    if (hello.serverInfo?.name !== 'hashstack') throw Error('Expected the Hashstack code server.');
    child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
    const {tools} = await request('tools/list', {});
    const names = tools.map(t => t.name).sort().join(',');
    if (names !== 'memory_get,memory_neighbors,memory_search' || !tools.every(t => t.annotations?.readOnlyHint))
      throw Error('Expected only read-only Hashstack lookup tools.');
    const results = [];
    for (const [name, args] of calls) {
      if (!tools.some(t => t.name === name)) throw Error('Unknown Hashstack tool.');
      const result = await request('tools/call', {name, arguments: args});
      results.push(JSON.parse(result.content[0].text));
    }
    return results;
  } finally {
    child.stdin.end();
    await complete.catch(() => {});
  }
}
