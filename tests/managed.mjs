// Replay an isolated managed-lab run in a new offline tab per report.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {resolve,join} from 'node:path';
import {readFileSync,readdirSync,existsSync} from 'node:fs';
import {createHash,createPublicKey,verify} from 'node:crypto';

import {behavior} from '../lab/managed/compare.mjs';
import {effectiveRole} from '../lab/readback/flows.mjs';
import {loadProfiles,scanners} from '../lab/managed/drivers.mjs';

assert([3,4].includes(process.argv.length),'Usage: node tests/managed.mjs RUN [SECOND_REMEDIATION_RUN]');
const root=resolve(process.argv[2]);
const profiles=loadProfiles();
const comparison=join(root,'comparison.json');
const ids=existsSync(comparison)?JSON.parse(readFileSync(comparison)).providers.map(p=>p.id):[''];
if(existsSync(comparison)){
  const local=Object.keys(scanners(profiles));
  assert.deepEqual(ids,ids.length===local.length?local:Object.keys(profiles));
}
const require=createRequire(import.meta.url);
let chromium;
try{({chromium}=require('playwright'))}
catch(error){
  if(error.code!=='MODULE_NOT_FOUND')throw error;
  const lib='build/checks/lib',py=readdirSync(lib).find(s=>s.startsWith('python'));
  ({chromium}=require(resolve(lib,py,'site-packages/playwright/driver/package')));
}
function signedBody(bytes,pin){
  const key=createPublicKey({format:'jwk',key:{kty:'OKP',crv:'Ed25519',x:Buffer.from(pin,'hex').toString('base64url')}});
  assert.match(bytes,/^[0-9a-f]{128}\n/);
  const body=Buffer.from(bytes.slice(129));
  assert(verify(null,body,key,Buffer.from(bytes.slice(0,128),'hex')));
  return JSON.parse(body);
}
function verifyCollections(read,name,{issuerPins,records,enrollment}){
  const pairs=JSON.parse(read(join(name,'projections.json')));
  const journal=JSON.parse(read(join(name,'adapter.json'))).journal;
  assert.equal(journal.enrollment,enrollment);
  assert.equal(journal.pins[0],issuerPins.publisher);
  assert.equal(new Set([...journal.pins,issuerPins.authentication,issuerPins.accounting]).size,5);
  assert.equal(pairs.length,records.length);
  for(const [i,{authentication,accounting,published}] of pairs.entries()){
    const auth=signedBody(authentication,issuerPins.authentication);
    const acct=signedBody(accounting,issuerPins.accounting);
    const out=signedBody(published,issuerPins.publisher);
    assert.deepEqual([auth.schema,acct.schema,out.schema],['censorate.auth.v1','censorate.accounting.v1','censorate.radius.v2']);
    const {session,sequence,issued,type,port,role,status,managed}=records[i];
    for(const doc of [auth,acct,out]){
      assert.equal(doc.sessions.length,1);
      for(const field of ['site','interface','NAS-Identifier'])assert.equal(doc[field],issuerPins[field]);
      assert.equal(doc.issued,issued);
      assert.equal(doc.sequence,sequence);
    }
    const [entry]=out.sessions;
    assert.equal(auth.sessions[0].id,session);
    assert.equal(auth.sessions[0].fingerprint,status==='revoked'?null:enrollment);
    assert.equal(acct.sessions[0]['NAS-Port-Id'],'Port '+port);
    assert.equal(acct.sessions[0]['Acct-Status-Type'],type);
    assert.equal(acct.sessions[0]['Acct-Session-Id'],session);
    assert.equal(acct.sessions[0]['Filter-Id'],role);
    for(const [key,value] of Object.entries(acct.sessions[0]))assert.equal(entry[key],value);
    assert.equal(entry['Auth-Status'],status);
    assert.equal(entry['Cert-SHA256'],status==='verified'?enrollment:null);
    assert.equal(entry.Managed,managed);
  }
  const publications=new Set(pairs.map(p=>p.published));
  for(const source of [journal.initial,...journal.events.map(e=>e.source).filter(Boolean)])
    assert(publications.has(source.aaaRecord));
}
function verifyReadback(read,result){
  const {name,identity,checks,state,reason,final,sent}=result;
  const file=n=>read(join(name,n));
  const {trust,readings}=JSON.parse(file('readings.json'));
  const journal=JSON.parse(file('adapter.json')).journal;
  const {binding:b,events,pins}=journal;
  const inventory=JSON.parse(file('inventory.json'));
  assert.equal(trust.targetSha256,createHash('sha256').update(file('inventory.json')).digest('hex'));
  assert.equal(trust.targetSha256,b.targetSha256);
  assert.equal(trust.identity,pins[0]);
  assert.equal(trust.publisher,pins[1]);
  assert.equal(new Set([...pins,trust.observer,identity.issuerPins.authentication,identity.issuerPins.accounting]).size,6);
  const replies=events.filter(e=>e.kind==='reply');
  assert.equal(replies.length,sent.length);
  assert(replies.every(e=>e.result==='CoA-ACK'));
  assert.equal(events.filter(e=>e.kind==='release').length,replies.length);
  const sources=[journal.initial,...events.map(e=>e.source).filter(Boolean)];
  const extra={unrepaired:1,'replayed-repair':1,'withdrawn-report':2};
  assert.equal(readings.length,1+3*sent.length+(extra[name]??0));
  assert.equal(sources.length,readings.length-(['ack-drift','withdrawn-report'].includes(name)?1:0));
  if(name==='restored'){
    const {dump}=readings[0],lines=dump.trim().split('\n');
    assert.throws(()=>effectiveRole(lines.slice(0,-1).join('\n')));
    assert.throws(()=>effectiveRole(dump+lines[1]));
    assert.throws(()=>effectiveRole(dump.replace('tp_dst=9030 actions=drop','tp_dst=9030 actions=output:20')));
    assert.throws(()=>effectiveRole(dump.replace('tp_dst=9010','tp_dst=9999')));
    assert.throws(()=>effectiveRole(dump.replace('actions=FLOOD','actions=drop')));
  }
  const roles=[];
  for(const [i,{dump,signed,published}] of readings.entries()){
    const observed=signedBody(signed,trust.observer),out=signedBody(published,trust.publisher);
    assert.equal(observed.schema,'censorate.switch.v1');
    for(const k of ['site','interface','NAS-Identifier'])assert.equal(observed[k],trust[k]);
    assert.deepEqual(observed.target,inventory.target);
    assert.deepEqual(out,{...observed,schema:'censorate.readback.v1',targetSha256:trust.targetSha256});
    const role=effectiveRole(dump);
    assert.deepEqual(result.observations[i],{issued:out.issued,sequence:out.sequence,role});
    roles.push(role);
    assert.deepEqual(out.sessions,[{id:b.session,start:b.start,mac:b.mac,port:'Port '+b.port,
      segment:b.segment,roleValue:inventory.roles[role]}]);
    assert.equal(out.sequence,1001+i);
    const account=identity.records[i+1]; // initial signed Start precedes the first read
    assert(account.issued<=out.issued && out.issued-account.issued<10);
    if(i<sources.length){
      assert.equal(sources[i].switchRecord,published);
      assert.equal(sources[i].accounting,account.sequence);
      assert.equal(sources[i].role,role);
      assert.equal(account.role,role);
    }else assert.deepEqual([account.role,role],['Quarantine',name==='ack-drift'?'Print only':'Quarantine']);
  }
  const expected={
    restored:['restored','restoration_verified','Print only',[0,1,2,3]],
    'ack-quarantine':['closed','quarantine_absent','Print only',[0,3]],
    'ack-rollback':['retry_required','still_quarantined','Quarantine',[0,1,2,2]],
    'ack-drift':['held','role_disagreement','Print only',[0]],
    unrepaired:['held','repair_unverified','Quarantine',[0,1,2]],
    'replayed-repair':['held','repair_unverified','Quarantine',[0,1,2]],
    'withdrawn-report':['held','repair_unverified','Quarantine',[0,1,2]]
  };
  const proofs=events.filter(e=>e.proof).map(e=>e.proof);
  assert.deepEqual([state,reason,final.role,proofs.map(p=>p.stage)],expected[name]);
  for(const [i,entry] of sent.entries()){
    assert.equal(entry.requested,i===0?'Quarantine':'Print only');
    assert.equal(entry.value,inventory.roles[entry.requested]);
    const after=result.observations[3*(i+1)];
    assert.equal(entry.sequence,after.sequence);
    assert.equal(entry.effective,after.role);
  }
  assert.equal(roles.at(-1),final.role);
  assert.equal(final.accounting,identity.records.at(-1).role);
  if(name==='ack-quarantine')assert.equal(events.at(-2).reason,'source_unavailable');
  if(name==='ack-drift')assert.equal(events.at(-1).reason,reason);
  for(const [i,proof] of proofs.entries()){
    assert.equal(proof.sha256,createHash('sha256').update(file(checks[i].stage+'.pcap')).digest('hex'));
    const {stage,rows}=proof;
    const print=['job-1 queued','drop','drop','job-2 queued'][stage];
    const fix=['drop','completed PR-01/LAB-01/fix-01','verified PR-01/LAB-01/fix-01','drop'][stage];
    assert.deepEqual(rows.map(r=>r.result),[print,'drop','drop','invoice-42 open',fix]);
    assert.equal(rows[1].syn,checks[i].frame);
    assert.deepEqual(checks[i].services,rows.map(({client,service,result,syn,reply})=>
      ({client,service,result,syn,...(reply && {reply})})));
  }
  console.log('PASS',name,readings.length,'independent observations',reason);
}
// Independent verification from the archived public pins, original signed
// bytes and guest observations. Never infer success from the receipt alone.
function verifyRepair(read,{name,checks,identity,decisions,sent,repair}){
  const file=n=>read(join(name,n)),doc=n=>JSON.parse(file(n));
  const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
  const trust=doc('repair-trust.json'),request=doc('repair-request.json'),images=doc('images.json');
  const journal=doc('adapter.json').journal;
  const {events,pins,binding:b}=journal;
  assert.equal(journal.schema,'censorate.supervised.v2');
  assert.equal(journal.repairTrust,hash(file('repair-trust.json')));
  assert.deepEqual(trust.endpoint,doc('trust.json'));
  assert.equal(trust.approvedSha256,images.clean);
  assert.equal(trust.policySha256,images.policy);
  assert.equal(new Set([...pins,trust.issuer,trust.endpoint.issuer,doc('readings.json').trust.observer,
    identity.issuerPins.authentication,identity.issuerPins.accounting]).size,8);
  const claimBytes=file('completion.signed').toString();
  const claim=signedBody(claimBytes,trust.issuer);
  const approvals=events.filter(e=>e.approval).map(e=>signedBody(e.approval,pins[2]));
  assert.equal(approvals.length,['unrepaired','replayed-repair'].includes(name)?1:2);
  for(const [i,a] of approvals.entries()){
    assert.equal(a.schema,'censorate.lab-approval.v2');
    assert.equal(a.repairTrust,journal.repairTrust);
    assert.equal(a.transaction,journal.id);
    assert.equal(a.id,decisions[i].id);
    assert.deepEqual(a.binding,b);
  }
  assert.equal(claim.schema,'censorate.repair-claim.v1');
  assert.equal(claim.status,'completed');
  assert.equal(claim.service,trust.service);
  assert.equal(claim.receipt,'PR-01/LAB-01/fix-01');
  assert.equal(claim.quarantine,approvals[0].id);
  assert.equal(claim.transaction,journal.id);
  assert.equal(claim.asset,trust.endpoint.asset);
  for(const key of ['site','session','start','mac'])assert.equal(claim[key],b[key]);
  for(const key of ['session','start','receipt','quarantine','transaction'])assert.equal(request[key],claim[key]);
  assert.equal(request.challenge,decisions[1].id);
  const current=file('recheck.signed').toString(),scan=signedBody(current,trust.endpoint.issuer);
  assert.equal(scan.challenge,request.challenge);
  assert.equal(scan.policySha256,images.policy);
  assert.equal(scan.sequence,3);
  assert.equal(scan.sequence,request.sequence);
  assert.equal(scan.asset,claim.asset);
  assert.equal(scan.batch.connections[0].process,trust.process);
  assert.equal(scan.batch.detections[0].instance,scan.batch.connections[0].instance);
  assert(claim.completedUs<scan.batch.connections[0].us && claim.completedUs<scan.batch.detections[0].us);
  assert.equal(scan.batch.detections[0].verdict,name==='unrepaired'?'malicious':'benign');
  assert.equal(scan.imageSha256,name==='unrepaired'?images.marked:images.clean);
  const {rollbackDispatched,...saved}=repair;
  assert.deepEqual(saved,doc('repair-review.json'));
  assert.equal(rollbackDispatched,sent.length===2);
  assert.equal(rollbackDispatched,['restored','ack-rollback'].includes(name));
  assert.equal(saved.verified,approvals.length===2);
  if(name==='replayed-repair'){
    assert.equal(saved.reason,'invalid_evidence');
    assert.equal(file('endpoint.signed').toString(),file('after-quarantine.signed').toString());
    assert.notEqual(signedBody(file('endpoint.signed').toString(),trust.endpoint.issuer).challenge,request.challenge);
  }else{
    assert.equal(saved.claimSha256,hash(claimBytes));
    assert.equal(saved.reportSha256,hash(current));
    assert.equal(saved.reason,name==='unrepaired'?'detection_persists':'replacement_verified');
  }
  if(approvals.length===2){
    assert.deepEqual(events[4].repair,{claim:claimBytes,report:current});
    assert.equal(approvals[1].claimSha256,hash(claimBytes));
    assert.equal(approvals[1].reportSha256,hash(current));
    let clock=scan.issuedUs;
    for(const e of events.slice(4).filter(e=>['intent','release'].includes(e.kind))){
      assert.equal(Math.floor(e.verifiedUs/1000000),e.at);
      assert(e.verifiedUs>=clock && e.verifiedUs-scan.issuedUs<10000000);
      clock=e.verifiedUs;
    }
  }
  if(name==='withdrawn-report')assert.equal(events.at(-1).reason,'repair_unverified');
  else if(approvals.length===1)assert.equal(events.at(-1).kind,'repair_hold');
  const completed=checks[1].services[4],lookup=checks[2].services[4];
  assert.equal(completed.result,'completed '+claim.receipt);
  assert.equal(lookup.result,'verified '+claim.receipt);
  assert(completed.reply<checks[2].frame && checks[2].frame<lookup.syn);
  console.log('PASS',name,'repair receipt #'+completed.reply,'endpoint #'+checks[2].frame,
    'lookup #'+lookup.reply,saved.reason,'dispatches',sent.length);
}
const browser=await chromium.launch({executablePath:process.env.CHROMIUM||'/usr/bin/chromium'});
async function replay(id,folder=root) {
  const read=name=>readFileSync(join(folder,id,name));
  const results=JSON.parse(read('validation.json'));
  assert.equal(results.schema,'censorate.managed-lab.v1');
  if(id)assert.equal(results.provider,id);
  const identity=results.results.some(r=>r.identity);
  const independent=results.readback==='signed-switch',remediation=results.remediation==='repair-check';
  if(remediation)assert(independent);
  if(independent){
    assert(identity);
    assert.deepEqual(results.totals,remediation?
      {sessions:5,signedReports:17,changes:7,verifiedServiceChecks:85,observations:30,applied:6,unapplied:1}:
      {sessions:4,signedReports:12,changes:6,verifiedServiceChecks:55,
      observations:22,applied:3,unapplied:3});
    for(const result of results.results){
      verifyReadback(read,result);
      if(remediation)verifyRepair(read,result);
    }
  }
  const expected=remediation?[['restored',4],['unrepaired',3],['replayed-repair',3],['withdrawn-report',3],['ack-rollback',4]]:
    independent?[['restored',4],['ack-quarantine',2],['ack-rollback',4],['ack-drift',2]]:[['restored',4],['unrepaired',3],['replayed',1]];
  if(identity){
    assert(!id && Object.hasOwn(scanners(profiles),results.provider));
    if(!independent)expected.push(['stopped',1],['revoked',3],['moved',1],['gap',1]);
    for(const {name,identity:session,final,sent,reason} of results.results){
      verifyCollections(read,name,session);
      const {adapter,revision,method,supplicant,results:replies,records}=session;
      assert.deepEqual([adapter,revision,method,supplicant],['signed-radius',1,'EAP-TLS','guest']);
      const attempts=['Access-Reject','Access-Accept'];
      if(name==='stopped')attempts.push('Access-Accept');
      assert.deepEqual(replies,attempts);
      assert.equal(records[0].type,'Start');
      assert.equal(records[0].status,'verified');
      const last=records.at(-1);
      if(['stopped','revoked','moved','gap'].includes(name)){
        assert.equal(reason,'identity_unverified');
        assert.equal(sent.length,name==='revoked'?1:0);
        assert.equal(final.role,name==='revoked'?'Quarantine':'Print only');
        if(name==='stopped'){
          assert.equal(records.at(-2).type,'Stop');
          assert.equal(records.at(-2).status,'unknown');
          assert.deepEqual([last.type,last.status,last.session,final.session],['Start','verified','LAB-02','LAB-02']);
        }else assert.equal(last.status,name==='revoked'?'revoked':'unknown');
        if(name==='moved')assert.equal(last.port,9);
        if(name==='gap')assert.equal(last.sequence-records.at(-2).sequence,2);
      }
    }
  }
  assert.deepEqual(results.results.map(r=>[r.name,r.checks.length]).sort(),expected.sort());
  const body=readFileSync('Censorate.html'),registry=readFileSync('sample/printer.nac.json');
  for(const {name,checks} of results.results)for(const {stage,frame,reportSha256,engine,rule,reason} of checks){
    assert((independent?['initial','after-quarantine','recheck','after-rollback']:['initial','contained','recheck','restored']).includes(stage));
    const page=await browser.newPage({offline:true,viewport:{width:1440,height:960}});
    const errors=[],url='https://censorate.test/';
    page.on('pageerror',e=>errors.push(e.message));
    page.on('dialog',d=>d.accept());
    await page.route(url,r=>r.fulfill({contentType:'text/html',body}));
    await page.goto(url);
    const load=async(target,name,buffer)=>{
      await page.setInputFiles(target,{name,mimeType:'application/octet-stream',buffer});
      await page.waitForFunction(()=>!nacState.busy);
    };
    const file=ext=>read(join(name,stage+'.'+ext));
    const signed=file('signed');
    assert.equal(createHash('sha256').update(signed).digest('hex'),reportSha256);
    await load('#file',stage+'.pcap',file('pcap'));
    await page.waitForFunction(filename=>capture?.name===filename,stage+'.pcap');
    await page.click('#devices');
    await page.waitForFunction(()=>!nacState.busy);
    await load('#nacImportFile','printer.nac.json',registry);
    if(id && stage==='initial'){
      const other=ids.find(value=>value!==id);
      await load('#endpointTrustFile','trust.json',readFileSync(join(root,other,name,'trust.json')));
      await load('#endpointFile',stage+'.signed',signed);
      assert.match(await page.innerText('#nacNotice'),/Invalid endpoint signature/);
      assert.equal(await page.locator('#endpointReview').count(),0);
      await page.click('#endpointTrust');
      await page.waitForFunction(()=>!nacState.busy);
      console.log('PASS rejected cross-provider pin',id,name);
    }
    await load('#endpointTrustFile','trust.json',read(join(name,'trust.json')));
    await load('#endpointFile',stage+'.signed',signed);
    const detail=await page.innerText('#nacDetail');
    assert.match(detail,/Signature verified/,await page.innerText('#nacNotice'));
    assert(detail.includes(engine) && detail.includes(rule),detail);
    assert.match(detail,reason==='review_quarantine'?/Review quarantine/:/Reported benign/);
    if(process.env.MANAGED_SCREENSHOTS)await page.screenshot({path:join(process.env.MANAGED_SCREENSHOTS,[id || (process.argv[3]?results.provider:''),name,stage].filter(Boolean).join('-')+'.png')});
    await page.click('[data-syn="'+frame+'"]');
    assert.equal(await page.evaluate(()=>current.id),frame);
    assert.deepEqual(errors,[]);
    console.log('PASS',name,stage,engine,reason,'#'+frame);
    await page.close();
  }
  return results;
}
try{
  if(process.argv[3]){
    assert.deepEqual(ids,['']);
    const first=await replay(''),second=await replay('',resolve(process.argv[3]));
    const runs=[first,second];
    assert(runs.every(r=>r.remediation==='repair-check'));
    assert.notEqual(first.provider,second.provider);
    assert.deepEqual(first.totals,second.totals);
    const common=r=>r.results.map(item=>({
      ...behavior(item),repair:item.repair.reason,rollbackDispatched:item.repair.rollbackDispatched
    }));
    assert.deepEqual(common(first),common(second));
    const sessions=runs.flatMap(r=>r.results);
    assert.equal(new Set(sessions.map(s=>s.guest.boot)).size,sessions.length);
    assert.equal(new Set(sessions.flatMap(s=>s.checks.map(c=>c.policySha256))).size,2);
    assert.notEqual(first.results[0].checks[0].policySha256,second.results[0].checks[0].policySha256);
    console.log('PASS',first.provider,second.provider,'same repair, approval, role and service outcomes on distinct guests');
  }else for(const id of ids)await replay(id);
}finally{await browser.close()}
