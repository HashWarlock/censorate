// Black-box checks of both installed entry points. Use only fresh lab captures.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawn,spawnSync} from 'node:child_process';
import {readFileSync,writeFileSync,copyFileSync,mkdtempSync,symlinkSync} from 'node:fs';
import {join,resolve} from 'node:path';

const root=resolve(process.argv[2]);
const exe=process.argv[3]||'build/censorate';
const read=(d,name)=>readFileSync(join(d,name));
const sha=data=>createHash('sha256').update(data).digest('hex');
const cli=(dir,code)=>{
  const r=spawnSync(exe,['controllers','segmentation',dir],{timeout:8000,encoding:'utf8'});
  assert.equal(r.status,code,r.stderr);
  if(code!==1)return JSON.parse(r.stdout);
  assert.equal(r.stdout,'');
};
const query=async(dir,requests)=>{
  const messages=[
    {method:'initialize',params:{protocolVersion:'2025-11-25'},id:0},
    {method:'notifications/initialized'},
    {method:'tools/list',id:1},
    ...requests.map(([name,args],i)=>({method:'tools/call',id:2+i,params:{name,arguments:args}}))
  ];
  const input=messages.map(x=>JSON.stringify({jsonrpc:'2.0',...x})).join('\n')+'\n';
  const child=spawn(exe,['mcp','--segmentation',dir],{timeout:15000});
  const r={stdout:'',stderr:''};
  for(const channel of ['stdout','stderr']){
    child[channel].setEncoding('utf8').on('data',b=>{r[channel]+=b;});
  }
  const done=new Promise(resolve=>child.on('close',resolve));
  child.stdin.end(input);
  assert.equal(await done,0,r.stderr);
  assert(!r.stdout.includes('"hex":'));
  const replies=r.stdout.trim().split('\n').map(x=>JSON.parse(x));
  assert.equal(replies.length,requests.length+2);
  const tools=replies[1].result.tools;
  assert(tools.every(t=>t.annotations.readOnlyHint && !t.annotations.destructiveHint));
  assert.deepEqual(tools.map(t=>t.name).sort(),['capture_summary','diagnose_flow','flow_timeline',
    'memory_get','memory_neighbors','memory_search','recovery_get','segmentation_get']);
  return replies.slice(2);
};
const results={
  restored:['restored','restoration_verified',4],
  rejected:['retry_required','still_quarantined',4],
  outage:['held','service_unavailable',2],
  missing:['held','missing_reply',2],
  late:['held','late_reply',2],
  interrupted:['inconclusive','interrupted',1]
};
let total=0,checks=0,probes=0,blocked=0;
for(const [name,[state,reason,stages]] of Object.entries(results)){
  const dir=join(root,name);
  const report=JSON.parse(read(dir,'result.json'));
  const journal=JSON.parse(read(dir,'transaction.json'));
  const pcap=read(dir,'services.pcap');
  const decoded=spawnSync(exe,['analyze',join(dir,'services.pcap')],{encoding:'utf8',maxBuffer:8<<20});
  assert.equal(decoded.status,0);
  const packets=decoded.stdout.trim().split('\n').map(x=>JSON.parse(x));
  assert.deepEqual(packets,read(dir,'events.jsonl').toString().trim().split('\n').map(x=>JSON.parse(x)));
  assert.deepEqual(cli(dir,name==='restored'?0:2),report);
  assert.equal(report.frames,packets.length);
  const checkpoint=cli(name==='interrupted'?dir:join(dir,'checkpoint'),2);
  assert.equal(checkpoint.state,'inconclusive');
  assert.equal(checkpoint.phases.length,1);
  assert.equal(checkpoint.dispatches.length,1);
  assert.deepEqual(checkpoint.transitions[0],report.transitions[0]);
  assert.equal(checkpoint.frames,report.transitions[0].reset);
  assert.equal(report.captureSha256,sha(pcap));
  assert.equal(report.journal,journal.sha256);
  assert(report.labOnly && !report.hardwareVerified && !report.siteEnforcement);
  assert.deepEqual([report.state,report.reason,report.phases.length],[state,reason,stages]);
  assert.equal(report.attention,state!=='restored');
  assert.equal(report.dispatches.length,stages===4?2:1);
  assert.equal(report.join.guest,'Access-Reject');
  assert.equal(report.observed,name==='restored'?'Print only':'Quarantine');
  const calls=[['segmentation_get',{}],['capture_summary',{}],['recovery_get',{}]];
  const refs=[];
  for(const phase of report.phases) {
    assert.equal(phase.rows.length,5);
    assert.equal(phase.rows[2].result,'drop');
    assert.equal(phase.rows[3].result,'invoice-42 open');
    for(const row of phase.rows) {
      const {counter,syn,request,reply}=row;
      assert.equal(counter.after,counter.before+1);
      assert.equal(packets[syn-1].op,'TCP_SYN');
      assert.equal(counter.action,request?'output:20':'drop');
      if(reply)assert.equal(packets[reply-1].related,request);
      if(row.result==='drop')blocked++;
      checks++;
      refs.push(row);
    }
  }
  if(name==='outage')assert.equal(report.phases[1].rows[4].status,'HTTP/1.1 503 Service Unavailable');
  if(name==='late')assert(report.phases[1].rows[4].elapsedUs>report.deadlineUs);
  if(name==='missing'){
    const row=report.phases[1].rows[4];
    assert(!row.reply && row.request && row.waitUs>=report.deadlineUs && row.result==='missing');
  }
  if(name==='rejected')assert.equal(report.dispatches[1].result,'CoA-NAK');
  if(name==='interrupted')assert.equal(journal.journal.events.at(-1).kind,'readback');
  for(const change of report.transitions) {
    assert(change.closedRounds>=2 && change.masks.every(m=>[8,9,24].includes(m)));
    assert.equal(packets[change.reset-1].op,'TCP_RESET');
    assert.equal(packets[change.syn-1].flow,packets[change.request-1].flow);
    assert.equal(change.counter.action,'drop');
    assert.deepEqual(change.before.map(n=>n+change.masks.length),change.after);
    refs.push(change);
    probes+=change.probes;
  }
  for(const r of refs){
    const frame=r.reply||r.request||r.syn;
    assert.deepEqual(r.packets,[r.syn,r.request,r.reply,r.reset].filter(Boolean).map(n=>'packet:'+n));
    calls.push(['segmentation_get',{frame}],['memory_get',{id:r.packets.find(id=>id==='packet:'+frame)}],
               ['flow_timeline',{id:r.flowId}]);
  }
  calls.push(['segmentation_get',{path:'services.pcap'}],['segmentation_get',{frame:0}],
             ['segmentation_get',{frame:1025}],['policy_simulate',{}],['segmentation_get',{frame:1024}]);
  const responses=await query(dir,calls);
  const get=()=>responses.shift().result.structuredContent;
  assert.deepEqual(get(),report);
  assert.equal(get().decoded,packets.length);
  assert.deepEqual(get().events,journal.journal.events);
  for(const r of refs) {
    const match=get(),packet=get(),timeline=get();
    assert.deepEqual(match.packet,packet);
    assert.equal(packet.op,packets[packet.frame-1].op);
    assert.equal(timeline.flow,r.flowId);
    assert(timeline.items.some(p=>p.frame===packet.frame));
    assert.deepEqual(match.phases[0]?.rows[0]||match.transitions[0],r);
  }
  for(const response of responses.slice(0,4))assert.equal(response.error.code,-32602);
  assert(responses[4].result.isError);
  total+=packets.length;
}

const bad=mkdtempSync('build/invalid-segmentation-');
const original=join(root,'restored');
const copy=(file,dir=original)=>copyFileSync(join(dir,file),join(bad,file));
for(const name of ['services.pcap','transaction.json','result.json'])copy(name);
writeFileSync(join(bad,'events.jsonl'),'ignored stale cache');
cli(bad,0);
copy('services.pcap',join(root,'rejected'));
cli(bad,1);
copy('services.pcap');
copy('transaction.json',join(root,'outage'));
cli(bad,1);
copy('transaction.json');
const save=doc=>{
  delete doc.sha256;
  const sorted=JSON.stringify(doc,(_,v)=>v && typeof v==='object' && !Array.isArray(v)?Object.fromEntries(Object.entries(v).sort(([a],[b])=>a<b?-1:a>b?1:0)):v);
  doc.sha256=sha(sorted);
  writeFileSync(join(bad,'result.json'),JSON.stringify(doc));
};
const fresh=()=>JSON.parse(read(original,'result.json'));
save(fresh());cli(bad,0);
for(const mutate of [
  r=>r.state='held',r=>r.approval.binding.port++,r=>r.phases[0].rows[0].reply++,
  r=>r.transitions[0].masks[2]=25,r=>r.transitions[0].counter.after++,
  r=>r.phases[0].rows[2].counter.before++,r=>r.phases[1].rows[4].result='forged',
  r=>{r.transitions[0].before[1]++;r.transitions[0].after[1]++;},
  r=>r.dispatches.pop(),r=>r.extra='unexpected'
]){
  const report=fresh();mutate(report);save(report);cli(bad,1);
}
const raw=read(original,'services.pcap');
const pos=raw.indexOf('job-1 queued');
assert(pos>0);
raw[pos+4]=57;
writeFileSync(join(bad,'services.pcap'),raw);
const altered=fresh();altered.captureSha256=sha(raw);save(altered);
cli(bad,1);
assert.equal(spawnSync(exe,['mcp','--segmentation',bad],{input:''}).status,1);
copy('services.pcap');
writeFileSync(join(bad,'result.json'),read(original,'result.json').toString().replace('{','{"state":"held",'));
cli(bad,1);
const linked=mkdtempSync('build/linked-segmentation-');
for(const name of ['services.pcap','transaction.json','result.json'])symlinkSync(join(original,name),join(linked,name));
cli(linked,1);
console.log('PASS CLI and MCP ·',total,'frames ·',checks,'trials ·',blocked,'denied ·',probes,
            'transition probes · tampering, mixed captures and invalid tool arguments rejected');
