// Replay only the fixed disposable guest evidence. The two lab authorities
// report controlled registration and management claims, independent of YARA,
// RADIUS and the forwarding outcome. They cannot dispatch a change.
import assert from 'node:assert/strict';
import {execFileSync,spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
import {once} from 'node:events';
import {generateKeyPairSync} from 'node:crypto';
import {mkdtempSync,rmSync,readFileSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {json,now,save,sha} from './approval_sources.mjs';

export function fixture(registry=json('sample/printer.nac.json')){
  const root=mkdtempSync(resolve('build/inventory-fixture-')),file=name=>join(root,name);
  const close=()=>rmSync(root,{recursive:true,force:true});
  const {id,mac}=registry.assets[0];
  const trust={schema:'censorate.inventory-trust.v1',site:registry.site};
  save(file('registry'),registry);
  for(const kind of ['inventory','posture']){
    const {privateKey,publicKey}=generateKeyPairSync('ed25519');
    save(file(kind+'.pem'),privateKey.export({format:'pem',type:'pkcs8'}));
    trust[kind]={source:kind==='inventory'?'Asset register':'Device manager',
      issuer:publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('hex')};
  }
  save(file('trust'),trust);
  const args=['--registry',file('registry'),'--inventory',file('inventory'),
    '--posture',file('posture'),'--inventory-trust',file('trust')];
  function doc(kind,sequence=1,changes={}){
    const issued=now()-1;
    const facts=kind==='inventory'?{lifecycle:'active'}:{management:'managed',compliance:'compliant'};
    return {schema:'censorate.'+kind+'.v1',source:trust[kind].source,site:registry.site,
      sequence,issued,expires:issued+300,assets:[{id,mac,...facts}],...changes};
  }
  function publish(kind,body=doc(kind)){
    save(file(kind+'.json'),body);
    execFileSync('build/censorate-inventory',[kind,file(kind+'.pem'),file(kind+'.json'),file(kind)],
      {timeout:5000,stdio:'pipe'});
    return readFileSync(file(kind),'utf8');
  }
  return {file,trust,doc,publish,args,close};
}

// All scenarios use the same printer and immutable manual registration.
function publishCase(x,name,sequence=1){
  const registration=x.doc('inventory',sequence),status=x.doc('posture',sequence);
  if(name==='noncompliant')status.assets[0].compliance='noncompliant';
  else if(name==='retired')registration.assets[0].lifecycle='retired';
  else if(name==='mismatch')status.assets[0].mac='02:00:00:00:00:22';
  else if(name==='withdraw')status.assets=[];
  else assert.equal(name,'compliant');
  const inventory=x.publish('inventory',registration),posture=x.publish('posture',status);
  return {inventory,posture};
}

async function demo(){
  const x=fixture();
  const choices=['compliant','noncompliant','retired','mismatch','withdraw'];
  let seq=0;
  const publish=name=>{
    publishCase(x,name,++seq);
    console.log('Published',name,'sequence',seq,'· Refresh Posture to compare');
  };
  let ui,commands;
  const stop=()=>{commands?.close();ui?.kill()};
  try{
    publish(choices[0]);
    console.log('Open sample/printer.pcap in the viewer, then Devices → Posture.');
    console.log('Type a scenario and press Enter ·',choices.join(' · '),'· quit');
    ui=spawn('build/censorate',['ui',...x.args],{stdio:['ignore','inherit','inherit']});
    const closed=once(ui,'close');
    commands=createInterface({input:process.stdin});
    for(const signal of ['SIGINT','SIGTERM'])process.once(signal,stop);
    commands.on('SIGINT',stop);
    commands.on('line',line=>{
      const name=line.trim();
      if(name==='quit')return stop();
      if(!choices.includes(name)){console.log('Choose',choices.join(' · '),'· quit');return}
      try{publish(name)}catch{console.error('Could not publish this scenario. Restart the demo.');stop();process.exitCode=1}
    });
    commands.once('close',()=>ui.kill());
    const [code,signal]=await closed;
    if(code && !['SIGINT','SIGTERM'].includes(signal))throw Error('Local inventory viewer failed');
  }finally{
    stop();
    for(const signal of ['SIGINT','SIGTERM'])process.off(signal,stop);
    x.close();
  }
}

function replay(dir){
  const base=resolve(dir);
  assert.equal(resolve(base,'..'),resolve('build/approval-lab'));
  assert.match(base.split('/').at(-1),/^readback-[A-Za-z0-9]+$/);
  const run=json(join(base,'validation.json'));
  assert(run.labOnly && run.syntheticPolicy && run.syntheticApprovals && !run.siteEnforcement);
  assert.equal(run.readback,'signed-switch');
  const cases=['restored','ack-quarantine','ack-rollback','ack-drift'];
  assert.deepEqual(run.results.map(r=>r.name),cases);
  const catalog=JSON.parse(execFileSync('build/censorate-adapters',['check']));
  for(const id of ['asset-register','device-posture'])assert(catalog.adapters.some(a=>a.id===id &&
    a.revision===1 && a.driver===id+'.v1' && a.scope==='reference-exporter'));
  const dst=mkdtempSync('build/inventory-lab-');
  const results=[];
  const totals={sessions:0,signedReports:0,changes:0,verifiedServiceChecks:0,observations:0,applied:0,unapplied:0};
  for(const r of run.results){
    // The independent guest audit (tests/managed.mjs) verifies these records.
    // Keep the original outcomes alongside, and separate from, posture.
    assert.equal(r.final.role,r.observations.at(-1).role);
    assert.equal(r.final.accounting,r.identity.records.at(-1).role);
    const changes=r.sent.map(({sequence,operation,result,requested,effective})=>{
      assert.equal(result,'CoA-ACK');
      assert.equal(r.observations.find(o=>o.sequence===sequence)?.role,effective);
      const applied=effective===requested;
      totals[applied?'applied':'unapplied']++;
      return {sequence,operation,result,requested,effective,applied};
    });
    totals.sessions++;
    totals.observations+=r.observations.length;
    totals.changes+=changes.length;
    const file=name=>join(base,r.name,name);
    const x=fixture();
    try{
      const scenario={restored:'compliant','ack-quarantine':'noncompliant',
        'ack-rollback':'retired','ack-drift':'mismatch'}[r.name];
      const {inventory,posture}=publishCase(x,scenario);
      const checks=[];
      for(const [i,c] of r.checks.entries()){
        const stage=['initial','after-quarantine','recheck','after-rollback'][i];
        assert.equal(c.stage,stage);
        const capture=file(stage+'.pcap'),report=file(stage+'.signed');
        assert.equal(sha(readFileSync(report)),c.reportSha256);
        const input=[{method:'initialize',id:1,params:{protocolVersion:'2025-11-25'}},
          {method:'notifications/initialized'},...['inventory_review','endpoint_review','device_list']
            .map((name,index)=>({method:'tools/call',id:2+index,params:{name,arguments:{}}}))]
          .map(m=>JSON.stringify({jsonrpc:'2.0',...m})+'\n').join('');
        const data=execFileSync('build/censorate',['mcp','--pcap',capture,...x.args,
          '--telemetry',report,'--endpoint-trust',file('trust.json')],{input,encoding:'utf8',timeout:10000});
        const [,review,endpoint,devices]=data.trim().split('\n').map(s=>JSON.parse(s).result.structuredContent);
        assert(!review.enforced && !review.identityVerified && !endpoint.enforced && !endpoint.identityVerified);
        assert.equal(review.sources.inventory.status,'ready');
        assert.equal(review.sources.posture.status,'ready');
        assert(endpoint.sourceVerified && endpoint.items.length===1);
        assert.equal(endpoint.items[0].frame,c.frame);
        assert.equal(endpoint.items[0].reason,c.reason);
        const [row]=review.items;
        assert.equal(row.asset,c.asset);
        const expected=r.name==='ack-drift'?'binding_conflict':r.name==='ack-rollback'?'lifecycle_conflict':'matched';
        assert.equal(row.binding,expected);
        assert.equal(row.compliance,expected==='matched'?scenario:'unknown');
        const sender=devices.items.find(d=>d.asset===row.asset && d.identity==='candidate');
        assert(sender && sender.decision.reason==='session_required');
        assert.equal(row.citation,expected==='matched'?sender.citation:null);
        totals.signedReports++;
        totals.verifiedServiceChecks+=c.services?.length??0;
        checks.push({stage,captureSha256:sha(readFileSync(capture)),binding:row.binding,
          compliance:row.compliance,sender:row.citation,endpoint:endpoint.items[0].citation,
          detection:c.reason,endpointSourceVerified:endpoint.sourceVerified,sessionDecision:sender.decision.reason,
          serviceChecks:c.services?.length??0,identityVerified:review.identityVerified,enforced:review.enforced});
      }
      save(join(dst,r.name+'.json'),{trust:x.trust,inventory,posture});
      const readback={state:r.state,reason:r.reason,role:r.final.role,accounting:r.final.accounting,
        observations:r.observations.length,changes};
      results.push({name:r.name,readback,checks});
      console.log('PASS',r.name,checks.length,'guest captures',checks[0].binding,checks[0].compliance);
    }finally{x.close()}
  }
  assert.deepEqual(totals,run.totals);
  assert.deepEqual([totals.signedReports,totals.applied,totals.unapplied],[12,3,3]);
  save(join(dst,'validation.json'),{schema:'censorate.inventory-lab.v1',labOnly:true,syntheticInventory:true,
    syntheticManagement:true,hardwareVerified:false,siteEnforcement:false,
    guestValidationSha256:sha(readFileSync(join(base,'validation.json'))),totals,results});
  console.log('Verified',join(dst,'validation.json'));
}

if(import.meta.url===pathToFileURL(process.argv[1]).href){
  process.umask(0o077);
  assert(process.argv[2],'Use make inventory-lab RUN=build/approval-lab/readback-XXXXXX after make readback-lab');
  if(process.argv[2]==='--demo')await demo();
  else replay(process.argv[2]);
}
