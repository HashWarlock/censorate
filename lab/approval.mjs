// Operator exercise and fault injection for the private software switch.
// This is the lab owner, never a callable viewer or MCP operation.
import assert from 'node:assert/strict';
import {createInterface} from 'node:readline/promises';
import {execFileSync} from 'node:child_process';
import {setTimeout as wait} from 'node:timers/promises';
import {readFileSync,writeFileSync,mkdirSync,mkdtempSync,unlinkSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {report} from './approval_report.mjs';
import {detection} from './endpoint.mjs';
import {sources,save,json,pipe,flush,prior,restricted,issuer} from './approval_sources.mjs';

const interactive=process.argv[2]==='--interactive';
const browser=process.argv[2]==='--browser';
assert.deepEqual(process.argv.slice(2),interactive?['--interactive']:browser?['--browser']:[]);
process.umask(0o077);
const root=resolve('build/approval-lab');
mkdirSync(root,{recursive:true});
const run=mkdtempSync(join(root,'run-'));
flush(root);
console.log('Evidence directory',run);
const prompt=interactive?createInterface({input:process.stdin,output:process.stdout}):null;
const cases={
  restored:['restoration_verified',2,prior],
  declined:['operator_declined',0,prior],
  ambiguous:['operator_declined',0,prior],
  unsigned:['invalid_signature',0,prior],
  expired:['approval_expired',0,prior],
  replaced:['session_changed',0,prior],
  revoked:['identity_unverified',0,prior],
  drift:['profile_changed',0,prior],
  'before-send':['quarantine_absent',0,prior],
  'lost-request':['quarantine_absent',1,prior],
  'lost-quarantine':['restoration_verified',2,prior],
  'lost-restore':['restoration_verified',2,prior],
  'restart-quarantine':['restoration_verified',2,prior],
  'restart-restore':['restoration_verified',2,prior],
  'readback-recovered':['restoration_verified',2,prior],
  'no-readback':['source_unavailable',1,restricted],
  'repair-outage':['service_unverified',1,restricted],
  'wrong-receipt':['approval_mismatch',1,restricted],
  'declined-restore':['operator_declined',1,restricted],
  'rejected':['still_quarantined',2,restricted],
  'retry':['restoration_verified',3,prior]
};

async function exercise(name){
  const dir=join(run,name);
  mkdirSync(dir,{mode:0o700});
  flush(run);
  const {file,publish,launch,operator}=sources(dir);
  const nas=pipe('python3',['lab/approval_fixture.py',dir,name==='repair-outage'?'outage':'restored']);
  let adapter,decision,refusal,joinResult,initialChange;
  const sent=[],log=[],restarts=[];
  const journal=()=>json(file('adapter.json')).journal;
  const read=()=>nas.ask({kind:'read'});
  const step=async(msg)=>{
    const result=await adapter.ask(msg);
    const kind=msg?.kind||'start';
    if(kind!=='release')assert.equal(result.change,null);
    log.push({kind,state:result.state,reason:result.reason,observed:result.observed});
    decision=result;
    return result;
  };
  const restart=async point=>{
    const path=file('adapter.json');
    const snapshot=readFileSync(path);
    assert.equal(decision.state,'unresolved');
    await adapter.end({kill:true});
    save(file('at-crash.json'),snapshot);
    restarts.push({point,dispatches:sent.length});
    adapter=launch();
    assert.equal((await step()).state,'unresolved');
    assert.deepEqual(readFileSync(path),snapshot);
    // The persisted intent must never be usable by another process.
    const outsider=launch();
    await outsider.end({reject:/journal_busy/});
    assert.equal(decision.change,null);
  };
  const sample=async lookup=>{
    const first=await read();
    const trials=await nas.ask({kind:'sample',lookup});
    const last=await read();
    assert.deepEqual(last,first);
    publish(last);
    return trials;
  };
  const ask=async a=>{
    if(!interactive)return !(name==='declined'||(name==='declined-restore'&&a.operation==='restore'));
    const b=a.binding;
    console.log('\nPrivate lab ·',a.actor,'·',a.operation.toUpperCase(),'\n',
      b.device,b.mac,'·',b.nas,'port',b.port,'·',b.session,'· policy',b.version,
      '\n',a.from,'→',a.to,'·',b.profile,'rev',b.revision,
      '\n  Profile',b.sha256,'\n  Target ',b.targetSha256,
      '\n  Receipt',a.receipt||'none','· expires',new Date(1000*a.until).toISOString());
    const text='approve '+a.operation;
    const limit=AbortSignal.timeout(Math.max(1,a.until*1000-Date.now()));
    try {return await prompt.question('Type "'+text+'" to authorize this lab action. Enter declines. ',{signal:limit})===text}
    catch(e){if(e.name==='AbortError')return false;throw e}
  };
  async function change(op){
    const q=op==='quarantine';
    const a=(await step({kind:'propose'})).proposal;
    assert.equal(a.operation,op);
    // Hold the unsigned proposal until the operator has seen packet and
    // socket evidence. No external record is sent to the lab adapter.
    let baseline;
    if(q && ['restored','declined','ambiguous','replaced','manual'].includes(name)) {
      baseline=await sample(false);
      const record=detection(file,a,baseline.trials,name==='ambiguous');
      if(!record.review.reviewCount){
        await step({kind:'decline',id:a.id});
        return;
      }
      if(interactive)console.log('Simulated endpoint verdict. Check the signed session separately.');
    }
    if(!await ask(a)) {
      await step({kind:'decline',id:a.id});
      return;
    }
    // An interactive decision may outlast the source freshness window.
    // Re-read the signed attachment while keeping the original packet proof.
    if(baseline && interactive)publish(await read());
    const badReceipt=!q && name==='wrong-receipt';
    const signed=name==='unsigned'?issuer().sign(a):operator.sign(badReceipt?{...a,receipt:'PR-01/LAB-02/fix-01'}:a);
    const trials=baseline||await sample(!q);
    const intent={kind:'intent',approval:signed,...trials};
    if(name==='unsigned'||badReceipt){
      const before=readFileSync(file('adapter.json'));
      refusal=badReceipt?'approval_mismatch':'invalid_signature';
      await adapter.end({msg:intent,reject:new RegExp(refusal)});
      adapter=null;
      assert.deepEqual(readFileSync(file('adapter.json')),before);
      return;
    }
    const committed=await step(intent);
    if(interactive && committed.state==='held')return;
    assert.equal(committed.reason,'intent_saved');
    const durable=journal().events.at(-1);
    assert.equal(durable.kind,'intent');
    assert.equal(durable.approval,signed);
    if(name==='before-send'){
      await restart(name);
      // Explicit replay after a pre-dispatch restart cannot produce a send.
      await adapter.end({msg:{kind:'release'},reject:/release_blocked/});
      adapter=launch();
      await step();
    } else {
      if(name==='expired')await wait(Math.max(0,1000*a.until-Date.now()+20));
      if(name==='replaced')await nas.ask({kind:'replace'});
      if(name==='drift')writeFileSync(file('mapping.json'),'\n',{flag:'a'});
      publish(await read(),radius=>{
        if(name==='revoked')Object.assign(radius.sessions[0],{'Auth-Status':'revoked','Cert-Verified':false,
          'EAP-Type':'Unknown','Cert-SHA256':null,Managed:false});
      });
      const release=await step({kind:'release'});
      if(!release.change)return;
      assert.equal(journal().events.at(-1).kind,'release');
      assert.equal(release.released,sent.length+1);
      const change=release.change;
      assert.equal(change.from,a.from);assert.equal(change.to,a.to);assert.equal(change.id,a.id);
      if(q)initialChange=change;
      const lose=name===(q?'lost-quarantine':'lost-restore');
      const reject=op==='restore' && ['rejected','retry'].includes(name);
      const lostRequest=q&&name==='lost-request';
      const fault=lostRequest?'lose-request':lose?'lose-ack':reject?'reject-restore':null;
      const result=await nas.ask({kind:'change',change,fault});
      sent.push({operation:op,...result});
      assert.equal(result.result,lose||lostRequest?'unknown':reject?'CoA-NAK':'CoA-ACK');
      if(name===(q?'restart-quarantine':'restart-restore'))await restart('after-'+op);
      else {
        const response=await step({kind:'reply',result:result.result});
        assert.equal(response.state,'unresolved');
        if(lose)await restart('lost-'+op);
      }
    }
    if(q && name==='readback-recovered'){
      unlinkSync(file('switch.signed'));
      const missing=await step({kind:'verify',trials:[]});
      assert.equal(missing.state,'unresolved');
      assert.equal(missing.reason,'source_unavailable');
      await restart('missing-readback');
    }
    const proof=await sample(!q);
    if(name==='no-readback')unlinkSync(file('switch.signed'));
    const verified=await step({kind:'verify',...proof});
    if(interactive)console.log('\n',verified.reason,'· switch',verified.observed,'·',sent.length,'change(s)');
  }
  try {
    joinResult=await nas.ask();
    assert.equal(joinResult.result,'Access-Accept');assert.equal(joinResult.guest,'Access-Reject');
    const initial=await read();
    publish(initial);
    adapter=launch(initial.start);
    assert.equal((await step()).state,'ready');
    await change('quarantine');
    if(decision.state==='contained')await change('restore');
    if(name==='retry'){
      assert.equal(decision.state,'retry_required');
      await change('retry_restore');
    }
    if(name==='restored'){
      const duplicate=await nas.ask({kind:'change',change:initialChange,fault:null});
      assert.equal(duplicate.result,'duplicate_refused');
      log.push({kind:'duplicate',reason:duplicate.result});
    }
    const final=await read();
    const reason=refusal||decision.reason;
    if(!interactive)assert.deepEqual([reason,sent.length,final.role],cases[name],name);
    assert.equal(decision.released,sent.length);
    assert.equal(sent.filter(s=>s.operation==='quarantine').length,Math.min(sent.length,1));
    const outcome={name,reason,state:decision.state,final,join:joinResult,sent,restarts,log};
    save(file('outcome.json'),outcome);
    console.log(interactive?'END':'PASS',name,'·',reason,'·',sent.length,'dispatches ·',final.role);
    return outcome;
  } finally {
    try {if(adapter)await adapter.end()} finally {await nas.end()}
  }
}

try {
  const names=interactive?['manual']:Object.keys(cases);
  // Overlap the real approval-expiry timer with independent private switches.
  const results=interactive?[await exercise('manual')]:await Promise.all([
    exercise('expired'),(async()=>{const list=[];for(const n of names)if(n!=='expired')list.push(await exercise(n));return list})()
  ]).then(([expired,others])=>names.map(n=>n==='expired'?expired:others.find(x=>x.name===n)));
  save(join(run,'index.json'),{schema:'censorate.approval-run.v1',labOnly:true,hardwareVerified:false,siteEnforcement:false,results});
  console.log('Recorded',results.length,'private scenarios in',run);
  report(run);
  if(browser)execFileSync(process.execPath,['tests/approval_browser.mjs',run],{stdio:'inherit'});
} finally {prompt?.close()}
