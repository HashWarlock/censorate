// Re-read the private synthetic run using the native replay path. Input is
// limited to this supervisor's own case names and the fixed evidence files.
import assert from 'node:assert/strict';
import {readFileSync,existsSync,mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync,execFileSync} from 'node:child_process';
import {sha,save,json,prior,restricted} from './approval_sources.mjs';
import {correlate} from './endpoint.mjs';

const read=file=>readFileSync(file);
function decode(raw){
  assert(raw.length<=262144);
  const records=execFileSync('build/analyze',['-'],{input:raw,encoding:'utf8',timeout:10000,maxBuffer:4*1024*1024}).trim().split('\n').map(JSON.parse);
  let pos=24;
  for(const row of records) {
    const n=raw.readUInt32LE(pos+8);
    assert.equal(row.size,n);
    row.hex=raw.subarray(pos+16,pos+16+n).toString('hex');
    pos+=16+n;
  }
  assert.equal(pos,raw.length);
  return records;
}
export function review(snapshot,pcap,expect,enrollment,trustBytes){
  // Copy only known lab files. Replay even drifted cases against the original
  // reviewed profile. No active session or input channel can be supplied.
  const tmp=mkdtempSync('build/approval-replay-');
  try {
    const file=n=>join(tmp,n);
    save(file('mapping.json'),read('lab/recovery-switch.v1.json'));
    save(file('inventory.json'),read('lab/recovery-target.json'));
    if(trustBytes)save(file('repair-trust.json'),trustBytes);
    const pins=trustBytes?[enrollment??sha('synthetic PR-01 enrollment'),sha(trustBytes)]:enrollment?[enrollment]:[];
    const run=(doc,bytes,ok,extra=pins)=>{
      save(file('adapter.json'),doc);
      if(bytes)save(file('services.pcap'),bytes);
      const r=spawnSync('build/lab-adapter',['resume',tmp,...snapshot.journal.pins,...extra],
        {stdio:['ignore','pipe','pipe'],encoding:'utf8',timeout:10000});
      assert.equal(r.status,ok?0:1,r.stderr);
      if(!ok){assert.equal(r.stdout,'');return}
      const status=JSON.parse(r.stdout);
      assert.equal(status.change,null);
      assert.equal(status.state,expect.state);
      assert.equal(status.released,expect.sent.length);
      if(!['approval_mismatch','invalid_signature'].includes(expect.reason))assert.equal(status.reason,expect.reason);
    };
    run(snapshot,pcap,true);
    if(expect.name==='restored'){
      // Reseal edited files to exercise semantic checks beyond the checksum.
      for(const edit of [
        ...(trustBytes?[e=>delete e[4].repair,e=>e[4].repair.report+=' ',e=>e[4].repair.claim+=' ',
          e=>e[4].repair.report=e[4].repair.claim,e=>e[4].repair.verified=true,
          e=>delete e[4].verifiedUs,e=>e[4].verifiedUs+=1000000,e=>e[5].verifiedUs=e[4].verifiedUs-1]:[]),
        e=>e[0].source.aaaRecord+=' ',e=>e[1].source.switchRecord+=' ',
        e=>e[0].approval+=' ',e=>e[4].approval=e[0].approval,
        e=>e[4].proof.rows[4].reply--,e=>e[4].proof.rows[4].result='wrong receipt',
        e=>e[0].proof.probes[0].after++,e=>e[1].at+=31,e=>e.splice(3,1)
      ]){
        const altered=structuredClone(snapshot);
        edit(altered.journal.events);
        altered.sha256=sha(JSON.stringify(altered.journal));
        run(altered,pcap,false);
      }
      const bytes=Buffer.from(pcap);
      const mark=bytes.indexOf('verified PR-01');
      assert(mark>0);
      bytes[mark]=88;
      const altered=structuredClone(snapshot);
      for(const e of altered.journal.events)if(e.proof)e.proof.sha256=sha(bytes.subarray(0,e.proof.bytes));
      altered.sha256=sha(JSON.stringify(altered.journal));
      run(altered,bytes,false);
      if(trustBytes){
        run(snapshot,pcap,false,pins.slice(0,1));
        run(snapshot,pcap,false,[pins[0],sha('different repair pin')]);
      }
      console.log('PASS Rejected modified records, capture and invalid trust configuration');
    }
  } finally {rmSync(tmp,{force:true,recursive:true})}
}

export function report(root) {
  const index=json(join(root,'index.json'));
  const totals={cases:0,restored:0,quarantined:0,unchanged:0,dispatches:0,restarts:0,
    approvals:0,checks:0,frames:0,controlReplies:0,guestDrops:0};
  const records=index.results.map(outcome=>{
    const {name,reason,state,final,sent,restarts}=outcome;
    assert.match(name,/^[a-z-]+$/);
    const path=n=>join(root,name,n);
    assert.deepEqual(json(path('outcome.json')),outcome);
    const rules=json(path('rules.json'));
    if(name==='restored')assert.equal(outcome.log.at(-1).reason,'duplicate_refused');
    for(const {actions} of rules) {
      assert.equal(actions[102],'drop');
      assert.equal(actions[103],'drop');
      assert.equal(actions[104],'output:20');
      assert(actions[101]==='drop'||actions[105]==='drop');
    }
    assert.equal(rules.at(-1).role,final.role);
    assert.equal(rules.filter(r=>r.phase==='dispatch').length,sent.length);
    const sealed=json(path('adapter.json'));
    assert.equal(sha(JSON.stringify(sealed.journal)),sealed.sha256);
    const bytes=existsSync(path('services.pcap'))?read(path('services.pcap')):null;
    review(sealed,bytes,outcome);
    const packets=bytes?decode(bytes):[];
    let endpoint=null;
    if(['restored','declined','ambiguous','replaced','manual'].includes(name)){
      const saved=json(path('correlation.json'));
      assert.deepEqual(saved.binding,sealed.journal.binding);
      // Replay only the original decision window. Later repair attempts
      // can run beyond the correlation lifetime and reuse a socket.
      const first=sealed.journal.events[0];
      const window=first.proof?bytes.subarray(0,first.proof.bytes):bytes;
      const tmp=mkdtempSync('build/endpoint-window-');
      let result;
      try{
        const baseline=join(tmp,'baseline.pcap');
        save(baseline,window);
        result=correlate(path,baseline);
      }finally{rmSync(tmp,{force:true,recursive:true})}
      assert.equal(saved.simulatedVerdict,true);
      assert.equal(result.reviewCount,saved.review.reviewCount);
      assert.equal(result.site,saved.review.site);
      assert.equal(result.source,saved.review.source);
      const normalized=report=>report.items.map(({citation,device,...other})=>other);
      assert.deepEqual(normalized(result),normalized(saved.review));
      endpoint=saved.review.items[1];
      assert.equal(endpoint.reason,name==='ambiguous'?'ambiguous_socket':'review_quarantine');
      if(endpoint.frame){
        assert.equal(endpoint.citation,saved.review.captureId+'#'+endpoint.frame);
        assert.equal(endpoint.mac,saved.binding.mac);
        assert.equal(endpoint.verdict,'malicious');
        assert.equal(packets[endpoint.frame-1].dst,endpoint.remote);
        assert.equal(packets[endpoint.frame-1].src,endpoint.local);
        assert.equal(packets[endpoint.frame-1].op,'TCP_SYN');
      }
      if(sealed.journal.events[0].approval){
        const approved=JSON.parse(sealed.journal.events[0].approval.slice(129));
        assert.equal(approved.id,saved.proposal);
        assert.equal(endpoint.frame,sealed.journal.events[0].proof.rows[1].syn);
      }
    }
    const stages=[];
    let approval,ordinal=0;
    const ids=new Set();
    for(const e of sealed.journal.events){
      if(e.approval) {
        const a=JSON.parse(e.approval.slice(129));
        assert.equal(a.transaction,sealed.journal.id);
        assert(!ids.has(a.id));
        ids.add(a.id);
        approval={op:a.operation,actor:a.actor,issued:a.issued,until:a.until,id:a.id.slice(0,10),from:a.from,to:a.to};
        totals.approvals++;
      }
      if(e.kind==='release'){
        assert.equal(sent[ordinal].operation,approval.op);
        approval.reply=sent[ordinal++].result;
        approval.recorded=false;
      }
      if(e.kind==='reply'){
        assert.equal(approval.reply,e.result);
        approval.recorded=true;
      }
      if(e.proof){
        const {stage,rows}=e.proof;
        assert.equal(rows[2].result,'drop');assert.equal(rows[1].result,'drop');
        assert.equal(rows[3].result,'invoice-42 open');
        assert(rows[3].reply && rows[2].counter.action==='drop');
        totals.controlReplies++;totals.guestDrops++;
        totals.checks+=rows.length;
        stages.push({kind:e.kind,stage,role:e.source.role,approval,rows});
      }
    }
    assert.equal(ordinal,sent.length);
    totals.cases++;totals.dispatches+=sent.length;totals.restarts+=restarts.length;totals.frames+=packets.length;
    if(state==='restored'){assert.equal(final.role,prior);totals.restored++}
    else if(final.role===restricted)totals.quarantined++;
    else totals.unchanged++;
    return {name,reason,state,endpoint,finalRole:final.role,session:final.session,dispatches:sent.length,restarts,
      approvals:ids.size,frames:packets.length,checks:stages.length*5,sha256:sealed.sha256,
      captureSha256:bytes?sha(bytes):null,stages,packets};
  });
  const summary={version:'0.14.3',labOnly:true,hardwareVerified:false,siteEnforcement:false,totals,
    results:records.map(({packets,stages,...summary})=>({...summary,steps:stages.map(({approval,role,stage})=>({approval,role,stage}))}))};
  save(join(root,'validation.json'),summary);
  const viewer=execFileSync('build/censorate',['viewer'],{encoding:'utf8',maxBuffer:6000000});
  const data=JSON.stringify({totals,records}).replaceAll('<','\\u003c');
  const html=read('lab/approval.html').toString().replace('/* EVIDENCE */',()=>data);
  save(join(root,'Approvals.html'),viewer.replace('Censorate // PCAP terminal','Censorate // Supervised access')
    .replace('</body>',()=>html+'</body>'));
  console.log('PASS Native replay',totals);
  console.log('Offline review',join(root,'Approvals.html'));
}
