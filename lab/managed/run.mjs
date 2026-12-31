// One disposable guest per case. Only this lab supervisor can request an
// operator signature. The reviewer cannot start a guest or dispatch a change.
import {readFileSync,mkdirSync,mkdtempSync,renameSync,unlinkSync} from 'node:fs';
import {join,resolve} from 'node:path';
import assert from 'node:assert/strict';
import {compare} from './compare.mjs';
import {repairSession} from './remediation.mjs';
import {readbackSession} from '../readback/session.mjs';
import {identitySession} from '../identity/session.mjs';
import {boot} from './guest.mjs';
import {loadProfiles,scanners} from './drivers.mjs';
import {sources,save,json,pipe,prior,restricted,sha,issuer} from '../approval_sources.mjs';
import {correlate} from '../endpoint.mjs';
import {review} from '../approval_report.mjs';

process.umask(0o077);
const base=resolve('build/approval-lab');
mkdirSync(base,{recursive:true});
const all=loadProfiles();
const selection=process.argv[2]??Object.keys(scanners(all))[0];
const comparison=['compare','compare-all'].includes(selection);
const profiles=selection==='compare'?scanners(all):all;
const remediation=process.argv[3]==='--remediation';
const independent=remediation || process.argv[3]==='--readback';
const authenticated=(independent || process.argv[3]==='--identity') &&
  Object.hasOwn(scanners(all),selection) && process.argv.length===4;
assert(authenticated || process.argv.length<=3 && (comparison||Object.hasOwn(profiles,selection)),
       'Select a supported managed lab provider or compare.');
const stages=independent?['initial','after-quarantine','recheck','after-rollback']:['initial','contained','recheck','restored'];
const rejectionTests=['wrong key','changed report','wrong asset','wrong site','unsigned downgrade'];
function negativeChecks(file,trust,bytes) {
  const path=n=>file(n==='trust.json'?'test-trust.json':n==='endpoint.signed'?'test.signed':n);
  for(const [pin,report] of [
    [{...trust,issuer:issuer().pin},bytes],
    [trust,bytes.replace('"malicious"','"benign"')],
    [{...trust,asset:'b'.repeat(32)},bytes],
    [{...trust,site:'Other'},bytes],
    [trust,JSON.parse(bytes.slice(129)).batch]
  ]) {
    save(path('trust.json'),pin);
    save(path('endpoint.signed'),report);
    assert.throws(()=>correlate(path,undefined,true),e=>e.status===1 && /endpoint/i.test(e.stderr));
  }
}
function bound(report,proposal,seq,now=Date.now()*1000){
  const p=report.sourceReport;
  const [item]=report.items;
  return report.sourceVerified && !report.identityVerified && !report.enforced &&
    report.total===1 && item.packetMatches===1 && item.frame!==null && item.packetUs<=now &&
    p.challenge===proposal.id && p.sequence===seq && p.issuedUs<=now && now-p.issuedUs<10000000 &&
    p.issuedUs>=proposal.issued*1000000 && now<proposal.until*1000000 &&
    proposal.binding.start*1000000<=item.connectionUs && item.packetUs>=proposal.issued*1000000 &&
    item.mac===proposal.binding.mac && proposal.binding.session==='LAB-01' &&
    proposal.binding.device==='PR-01' && proposal.binding.port===8 && proposal.binding.segment==='30' &&
    report.site===proposal.binding.site && item.segment==='untagged' && item.asset===p.asset;
}
// All candidate releases use this same gate. The source has no controller
// capability. Its only authority is to supply evidence for one proposal.
function gate(review,a,seq,images,repair){
  if(!bound(review,a,seq))return 'unbound_source';
  const p=review.sourceReport,[item]=review.items;
  if(p.policySha256!==images.policy)return 'policy_mismatch';
  if(a.operation==='quarantine')
    return item.reason==='review_quarantine' && review.reviewCount===1?'eligible':'no_detection';
  if(a.operation==='restore' && item.reason==='reported_benign' &&
      review.reviewCount===0 && repair?.verified && repair.challenge===a.id)return 'eligible';
  return 'repair_unverified';
}
const readbackCases={
  restored:['restored','restoration_verified',2,prior],
  'ack-quarantine':['closed','quarantine_absent',1,prior],
  'ack-rollback':['retry_required','still_quarantined',2,restricted],
  'ack-drift':['held','role_disagreement',1,prior]
};
const repairCases={
  restored:readbackCases.restored,
  unrepaired:['held','repair_unverified',1,restricted],
  'replayed-repair':['held','repair_unverified',1,restricted],
  'withdrawn-report':['held','repair_unverified',1,restricted],
  'ack-rollback':readbackCases['ack-rollback']
};
async function exercise(run,provider,name,identity,observer) {
  const profile=profiles[provider];
  const dir=join(run,name);
  mkdirSync(dir);
  const {file,operator,publish,launch,pins}=sources(dir,identity,observer);
  const vm=await boot(file,identity?.profile??profile,name==='unrepaired');
  const {images,trust}=vm;
  const verifier=repairSession(file,vm,pins);
  const nas=pipe('python3',['lab/approval_fixture.py',dir,observer?'readback':identity?'identity':'restored',vm.root]);
  const sent=[],checks=[],decisions=[];
  let adapter,decision,guest,repair;
  const read=()=>nas.ask({kind:'read'});
  const step=async msg=>{
    decision=await adapter.ask(msg);
    if(msg?.kind!=='release')assert.equal(decision.change,null);
    return decision;
  };
  async function sample(a,stage) {
    const before=await read();
    const query={kind:'sample',lookup:stage>=2,challenge:a.id};
    if(stage===1 && before.role===restricted)
      query.repair={transaction:a.transaction,quarantine:a.id,start:a.binding.start};
    const {trials,report:source,guest:current,completion}=await nas.ask(query);
    if(query.repair)save(file('completion.signed'),completion);
    else assert.equal(completion,undefined);
    const bytes=vm.exportReport?await vm.exportReport(source,a.id,stage+1,stages[stage]):source;
    const after=await read();
    assert.deepEqual(before,after);
    await publish(after);
    if(!guest){guest=current;save(file('guest.json'),guest)}
    assert.deepEqual(current,guest);
    assert.deepEqual(json(file('trust.json')),trust);
    save(file('endpoint.signed'),bytes);
    const review=correlate(file,undefined,true);
    const p=review.sourceReport,[item]=review.items;
    assert.equal(review.total,1);
    assert.equal(p.policySha256,images.policy);
    assert.equal(p.engine,profile.engine+' '+guest.scanner);
    assert.equal(item.process,'QueueHelper');
    assert.equal(item.frame,trials[1].syn);
    assert.equal(trials[1].counter.action,'drop');
    assert.equal(item.remote,'192.0.2.20:9020');
    assert.equal(p.sequence,stage+1);
    assert.equal(item.packetMatches,1);
    assert(!checks.some(c=>c.instance===item.instance));
    const marked=stage<2 || name==='unrepaired';
    assert.equal(p.imageSha256,marked?images.marked:images.clean);
    assert.equal(p.rule,marked?profile.rule:(profile.approvedRule??'No match'));
    assert.equal(item.reason,marked?'review_quarantine':'reported_benign');
    assert.equal(review.reviewCount,marked?1:0);
    if(stage===0)negativeChecks(file,trust,bytes);
    const record={stage:stages[stage],role:after.role,challenge:a.id,sourceVerified:review.sourceVerified,
      sequence:p.sequence,issuedUs:p.issuedUs,engine:p.engine,rule:p.rule,imageSha256:p.imageSha256,policySha256:p.policySha256,
      reportSha256:sha(bytes),...item};
    checks.push(record);
    save(file(stages[stage]+'.signed'),bytes);
    save(file(stages[stage]+'.json'),record);
    save(file(stages[stage]+'.pcap'),readFileSync(file('services.pcap')));
    console.log(provider,name,record.stage,record.role,record.rule,'frame',item.frame,item.deltaUs+' us');
    return {review,trials};
  }
  async function change(stage) {
    let a=(await step({kind:'propose'})).proposal;
    const isolate=stage===0;
    assert.equal(a.operation,isolate?'quarantine':'restore');
    const {review,trials}=await sample(a,stage);
    const seq=stage+1;
    assert(bound(review,a,seq),'Unbound or stale source');
    assert(!bound(review,a,seq+1) && !bound(review,{...a,id:'0'.repeat(64)},seq));
    assert(!bound(review,a,seq,review.sourceReport.issuedUs+10000000));
    assert.equal(gate(review,a,seq,{...images,policy:'0'.repeat(64)}),'policy_mismatch');
    if(name==='replayed') {
      // Offer the genuine signed packet evidence for a different request.
      const next=(await step({kind:'propose'})).proposal;
      assert.notEqual(a.id,next.id);
      a=next;
    }
    if(!isolate){
      if(name==='replayed-repair')save(file('endpoint.signed'),readFileSync(file(stages[1]+'.signed')));
      repair=verifier.assess(a,decisions[0].id,seq,checks[stage].reportSha256);
      save(file('repair-review.json'),repair);
      if(name==='unrepaired')assert.equal(repair.reason,'detection_persists');
      else if(name==='replayed-repair')assert.equal(repair.reason,'invalid_evidence');
      else assert.equal(repair.reason,'replacement_verified');
      console.log('REPAIR',name,repair.reason,'recheck frame',checks[stage].frame);
    }
    const result=gate(review,a,seq,images,repair);
    decisions.push({operation:a.operation,id:a.id,result,reportSha256:checks[stage].reportSha256});
    if(result!=='eligible')return step(isolate?{kind:'decline',id:a.id}:{kind:'repair_hold',trials});
    const approval=operator.sign(isolate?a:{...a,claimSha256:repair.claimSha256,reportSha256:repair.reportSha256});
    const intent=await step({kind:'intent',approval,trials});
    assert.equal(intent.reason,'intent_saved',JSON.stringify(intent));
    const hold=identity && (isolate?['moved','gap','stopped'].includes(name):name==='revoked');
    if(hold)identity.inject(name);
    await publish(await read());
    assert.equal(gate(review,a,seq,images,repair),'eligible');
    if(!isolate && name==='withdrawn-report')unlinkSync(file('endpoint.signed'));
    const {change}=await step({kind:'release'});
    if(!isolate && name==='withdrawn-report'){
      assert.equal(change,null);
      assert.equal(decision.reason,'repair_unverified');
      return;
    }
    if(hold){
      assert.equal(change,null);
      assert.equal(decision.reason,'identity_unverified');
      return;
    }
    assert.equal(change.id,a.id);
    const ignore=isolate?name==='ack-quarantine':name==='ack-rollback';
    const fault=ignore?'ack-no-apply':name==='ack-drift'?'ack-drift':null;
    const response=await nas.ask({kind:'change',change,fault});
    sent.push({operation:a.operation,...response});
    assert.equal(response.result,'CoA-ACK');
    await step({kind:'reply',result:response.result});
    assert.equal(decision.state,'unresolved');
    assert.equal(decision.reason,'verification_required');
    if(name==='ack-quarantine'){
      // Lose the readback after the ACK. Restart cannot repeat the change.
      unlinkSync(file('switch.signed'));
      await step({kind:'verify',trials:[]});
      assert.equal(decision.state,'unresolved');
      assert.equal(decision.reason,'source_unavailable');
      await adapter.end();
      adapter=launch(undefined,verifier.digest);
      await step();
      assert.equal(decision.state,'unresolved');
      assert.equal(decision.reason,'source_unavailable');
    }
    const proof=await sample(a,stage+1);
    assert(bound(proof.review,a,seq+1));
    await step({kind:'verify',trials:proof.trials});
    assert.equal(decision.reason,fault?readbackCases[name][1]:isolate?'quarantine_verified':'restoration_verified',JSON.stringify(decision));
  }
  let outcome;
  try {
    assert(!pins.includes(trust.issuer));
    if(identity)await identity.admit(nas);
    else {
      const login=await nas.ask();
      assert.equal(login.result,'Access-Accept');
      assert.equal(login.guest,'Access-Reject');
    }
    const start=await read();
    assert.equal(start.role,prior);
    await publish(start);
    adapter=launch(start.start,verifier.digest);
    assert.equal((await step()).state,'ready');
    await change(0);
    if(decision.state==='contained')await change(2);
    if(name==='stopped')await identity.rejoin(nas);
    const final=await read();
    assert.equal(final.session,name==='stopped'?'LAB-02':'LAB-01');
    if(observer){
      assert.deepEqual([decision.state,decision.reason,sent.length,final.role],(remediation?repairCases:readbackCases)[name]);
      assert.equal(final.accounting,name==='ack-drift'?restricted:final.role);
      assert.equal(decisions.at(-1).result,['unrepaired','replayed-repair'].includes(name)?'repair_unverified':'eligible');
    }else{
      const held=['moved','gap','stopped','revoked'].includes(name);
      const expected=name==='restored'?2:['unrepaired','revoked'].includes(name)?1:0;
      assert.equal(sent.length,expected);
      assert.equal(decision.reason,held?'identity_unverified':expected===2?'restoration_verified':name==='unrepaired'?'repair_unverified':'operator_declined');
      assert.equal(final.role,expected===1?restricted:prior);
      assert.equal(decisions.at(-1).result,held||expected===2?'eligible':expected===1?'repair_unverified':'unbound_source');
    }
    assert.equal(decision.released,sent.length);
    outcome={name,guest,final,state:decision.state,reason:decision.reason,sent,checks,decisions,
      ...(repair && {repair:{...repair,rollbackDispatched:sent.length===2}})};
    if(observer){
      outcome.observations=observer.timeline();
      for(const [index,reply] of sent.entries()){
        const after=outcome.observations[3*(index+1)];
        assert.equal(after.role,checks[2*index+1].role);
        reply.requested=reply.operation==='quarantine'?restricted:prior;
        reply.effective=after.role;
        reply.sequence=after.sequence;
      }
    }
    if(identity){
      identity.archive(file);
      outcome.identity=identity.report();
    }
    save(file('outcome.json'),outcome);
  } finally {
    try{if(adapter)await adapter.end()}finally{try{await nas.end()}finally{await vm.stop()}}
  }
  const sealed=json(file('adapter.json'));
  review(sealed,readFileSync(file('services.pcap')),outcome,identity?.enrollment,verifier.bytes);
  const approved=sealed.journal.events.filter(e=>e.approval).map(e=>JSON.parse(e.approval.slice(129)).id);
  assert.deepEqual(approved,decisions.filter(d=>d.result==='eligible').map(d=>d.id));
  const rules=json(file('rules.json'));
  assert.equal(rules.filter(r=>r.phase==='dispatch').length,sent.length);
  assert.equal(rules.at(-1).role,outcome.final.role);
  for(const {actions} of rules){
    assert.equal(actions[102],'drop');assert.equal(actions[103],'drop');
    assert.equal(actions[104],'output:20');assert(actions[101]==='drop'||actions[105]==='drop');
  }
  const proofs=sealed.journal.events.filter(e=>e.proof).map(e=>e.proof);
  const expectedProofs=observer?checks.length-(name==='ack-drift'?1:0):
    2*sent.length+(['identity_unverified','repair_unverified'].includes(outcome.reason)?1:0);
  assert.equal(proofs.length,expectedProofs);
  for(const [stage,proof] of proofs.entries()){
    assert.equal(proof.stage,name==='ack-quarantine' && stage===1?3:name==='ack-rollback' && stage===3?2:stage);
    assert.equal(proof.rows[1].syn,checks[stage].frame);
    assert.equal(proof.sha256,sha(readFileSync(file(stages[stage]+'.pcap'))));
    checks[stage].services=proof.rows.map(({client,service,result,syn,reply})=>({client,service,result,syn,reply}));
  }
  save(file('outcome.json'),outcome);
  console.log('PASS',provider,name,sent.length,'dispatches',outcome.final.role);
  return outcome;
}
async function suite(provider) {
  const run=mkdtempSync(join(base,remediation?'remediation-':independent?'readback-':authenticated?'identity-':'managed-'));
  console.log('Managed lab',provider,run);
  const results=[];
  const cases=remediation?Object.keys(repairCases):independent?Object.keys(readbackCases):authenticated?['stopped','restored','revoked','moved','gap','unrepaired','replayed']:['restored','unrepaired','replayed'];
  for(const name of cases){
    const identity=authenticated?await identitySession(profiles[provider],name==='stopped'):null;
    let observer;
    try{
      if(independent)observer=await readbackSession(identity);
      results.push(await exercise(run,provider,name,identity,observer));
    }finally{try{await observer?.close()}finally{await identity?.close()}}
  }
  const upstream={};
  if(profiles[provider].hooks.rejection){
    const dir=join(run,'wrong-key');
    mkdirSync(dir);
    const vm=await boot(name=>join(dir,name),profiles[provider],false,true);
    await vm.stop();
    upstream.authentication=json(join(dir,'rejection.json'));
  }
  const summary={schema:'censorate.managed-lab.v1',provider,labOnly:true,syntheticPolicy:true,syntheticApprovals:true,
    hardwareVerified:false,siteEnforcement:false,rejectionTests,...upstream,results,
    totals:{sessions:results.length,signedReports:results.reduce((a,r)=>a+r.checks.length,0),
      changes:results.reduce((a,r)=>a+r.sent.length,0),
      verifiedServiceChecks:results.flatMap(r=>r.checks).reduce((a,c)=>a+(c.services?.length||0),0)}};
  if(independent){
    summary.readback='signed-switch';
    summary.totals.observations=results.reduce((n,r)=>n+r.observations.length,0);
    const changes=results.flatMap(r=>r.sent);
    summary.totals.applied=changes.filter(c=>c.effective===c.requested).length;
    summary.totals.unapplied=changes.length-summary.totals.applied;
  }
  if(remediation)summary.remediation='repair-check';
  assert.deepEqual(summary.totals,remediation?
    {sessions:5,signedReports:17,changes:7,verifiedServiceChecks:85,observations:30,applied:6,unapplied:1}:
    independent?
    {sessions:4,signedReports:12,changes:6,verifiedServiceChecks:55,observations:22,applied:3,unapplied:3}:
    authenticated?{sessions:7,signedReports:14,changes:4,verifiedServiceChecks:65}:
    {sessions:3,signedReports:8,changes:3,verifiedServiceChecks:35});
  save(join(run,'validation.json'),summary);
  return run;
}
if(comparison){
  const root=mkdtempSync(join(base,'compare-'));
  // Keep each active case directly under a private lab run, as required
  // by the NAS fixture. Group completed runs only after guest shutdown.
  for(const id of Object.keys(profiles))renameSync(await suite(id),join(root,id));
  const result=compare(root,profiles);
  save(join(root,'comparison.json'),result);
  console.log('PASS provider parity',result.totals);
  console.log('Verified',join(root,'comparison.json'));
}else console.log('Verified',join(await suite(selection),'validation.json'));
