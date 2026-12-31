// Black-box tests of the native adapter. No network or switch required.
import assert from 'node:assert/strict';
import {mkdtempSync,readFileSync,chmodSync,rmSync,symlinkSync,renameSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {sources,printer,issuer,save,json,restricted,prior} from '../lab/approval_sources.mjs';

process.umask(0o077);
let checked=0;
const base=mkdtempSync('build/approval-test-');
const setup=async()=>{
  const root=mkdtempSync(join(base,'session-'));
  const s=sources(root),row=printer();
  s.publish(row);
  const adapter=s.launch(row.start);
  const initial=await adapter.ask();
  assert.equal(initial.state,'ready');
  assert.equal(initial.change,null);
  const {proposal}=await adapter.ask({kind:'propose'});
  assert.equal(proposal.operation,'quarantine');
  assert.equal(proposal.from,prior);
  assert.equal(proposal.to,restricted);
  assert.equal(proposal.until-proposal.issued,30);
  return {...s,adapter,root,row,proposal};
};
const intent=approval=>({kind:'intent',approval,trials:[]});
try {
  // Exercise different source timestamps without a scheduling dependency.
  for(const [age,lag,accepted] of [[3,2,true],[2,3,false],[11,1,false]]){
    const s=sources(mkdtempSync(join(base,'timing-'))),sample=printer(),stamp=sample.start;
    sample.start-=30;
    s.publish(sample,(radius,sw)=>{
      radius.issued=radius.sessions[0]['Event-Timestamp']=stamp-age;
      sw.issued=stamp-lag;
    });
    const start=s.launch(sample.start);
    if(accepted){
      assert.equal((await start.ask()).state,'ready');
      await start.end();
      const resumed=s.launch();
      assert.equal((await resumed.ask()).state,'ready');
      await resumed.end();
    }else{
      await start.end({reject:/stale_source/});
      checked++;
    }
  }
  const {root,file,adapter,operator,proposal,pins,launch,row}=await setup();
  const check=(args,re)=>{
    const r=spawnSync('build/lab-adapter',args,{encoding:'utf8',timeout:3000});
    assert.equal(r.status,1,r.stderr);assert.match(r.stderr,re);assert.equal(r.stdout,'');checked++;
  };
  const resume=['resume',root,...pins];
  check(resume,/journal_busy/);
  check([...resume,'invalid'],/invalid_enrollment/);
  const old=operator.sign(proposal);
  await adapter.end({msg:{kind:'release'},reject:/release_blocked/});
  const before=readFileSync(file('adapter.json'));
  const reject=async(build,re)=>{
    const p=launch();
    assert.equal((await p.ask()).change,null);
    const {proposal:a}=await p.ask({kind:'propose'});
    await p.end({msg:build(a),reject:re});
    assert.deepEqual(readFileSync(file('adapter.json')),before);
    checked++;
  };
  await reject(()=>intent(old),/approval_mismatch/);
  await reject(a=>intent(issuer().sign(a)),/invalid_signature/);
  await reject(a=>intent(operator.sign(a)+' '),/invalid_signature/);
  await reject(a=>intent(operator.sign(JSON.stringify(a).replace('{','{"actor":"other",'))),/invalid_signature/);
  await reject(()=>intent(''),/invalid_signature/);
  await reject(()=>({kind:'verify',trials:[]}),/verification_blocked/);
  await reject(()=>({kind:'reply',result:'CoA-ACK'}),/reply_blocked/);
  await reject(()=>({kind:'change',to:restricted}),/Invalid request|Invalid NAC/);
  for(const edit of [
    a=>a.binding.session='LAB-02',a=>a.binding.port++,a=>a.binding.device='Other',
    a=>a.binding.mac='02:00:00:00:00:22',a=>a.binding.segment='40',a=>a.binding.user='guest',
    a=>a.binding.site='Site',a=>a.binding.nas='Other',a=>a.binding.version++,a=>a.binding.revision++,
    a=>a.binding.profile='aruba',a=>a.binding.start++,a=>a.binding.sessionUntil++,
    a=>a.binding.sha256='1'.repeat(64),a=>a.binding.targetSha256='2'.repeat(64),
    a=>a.transaction='3'.repeat(64),a=>a.actor='other',a=>a.operation='restore',a=>a.id='reused',
    a=>a.to=prior,a=>a.from=restricted,a=>a.receipt='forged',a=>a.issued++,a=>a.until++,
    a=>a.until=a.issued,a=>a.schema='other',a=>a.address='example.invalid',a=>delete a.binding
  ])await reject(a=>{edit(a);return intent(operator.sign(a))},/approval_mismatch/);
  check(['create',root,...pins,String(row.start)],/journal_exists/);
  check([...resume,'ab'.repeat(32)],/invalid_journal/);
  check(['resume',root,pins[0],pins[0],pins[2]],/distinct_issuers/);
  check(['resume',root,pins[0],pins[1],issuer().pin],/invalid_journal/);
  chmodSync(root,0o755);check(resume,/private/);chmodSync(root,0o700);
  const journal=file('adapter.json');
  chmodSync(journal,0o644);check(resume,/private/);chmodSync(journal,0o600);
  renameSync(journal,file('old'));
  symlinkSync('old',journal);check(resume,/Cannot open/);
  save(journal,before.toString().replace('LAB-01','LAB-02'));check(resume,/damaged_journal/);
  save(journal,before);
  const resumed=launch();
  await resumed.ask();
  const answer=await resumed.ask({kind:'propose'});
  assert.notEqual(answer.proposal.id,proposal.id);
  const decline=await resumed.ask({kind:'decline',id:answer.proposal.id});
  assert.equal(decline.reason,'operator_declined');assert.equal(decline.change,null);
  await resumed.end({msg:{kind:'propose'},reject:/operation_blocked/});
  for(const [why,alter,change] of [
    ['ambiguous_session',(_,s)=>s.sessions.push(s.sessions[0])],
    ['ambiguous_session',r=>r.sessions.push(r.sessions[0])],
    ['session_changed',(_,s)=>s.sessions[0].port='Port 9'],
    ['session_changed',r=>r.sessions[0]['Expires-At']++],
    ['role_disagreement',(_,s)=>s.sessions[0].roleValue='deny'],
    ['role_changed', (r,s)=>{r.sessions[0]['Filter-Id']=restricted;s.sessions[0].roleValue='remediate-only'}],
    ['identity_unverified',r=>r.sessions[0]['Acct-Status-Type']='Stop'],
    ['identity_unverified',r=>r.sessions[0]['Cert-SHA256']='b'.repeat(64)],
    ['source_invalid',(_,s)=>s.targetSha256='b'.repeat(64)],
    ['source_invalid',undefined,s=>save(s.file('aaa.signed'),'garbage')],
    ['stale_source',(r,s)=>{r.sequence--;s.sequence--}],
    ['profile_changed',undefined,s=>save(s.file('mapping.json'),'{}')],
    ['target_changed',undefined,s=>save(s.file('inventory.json'),'{}')],
    ['policy_changed',undefined,s=>save(s.file('policy.json'),'{}')],
    ['service_unverified']
  ]){
    const s=await setup();
    s.publish(s.row,alter);
    change?.(s);
    const held=await s.adapter.ask(intent(s.operator.sign(s.proposal)));
    assert.equal(held.reason,why);
    assert.equal(held.state,'held');
    assert.equal(held.change,null);assert.equal(held.intents,0);
    assert.equal(json(s.file('adapter.json')).journal.events[0].reason,why);
    await s.adapter.end();checked++;
  }
  console.log('PASS',checked,'adapter refusals · signatures, replay, binding, scope, drift, evidence and storage');
} finally {
  rmSync(base,{recursive:true,force:true});
}
