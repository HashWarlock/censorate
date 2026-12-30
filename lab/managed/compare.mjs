// Compare outcomes across independent clocks, ephemeral ports and captures.
// This runs after the guests and the isolated controller have shut down.
import assert from 'node:assert/strict';
import {join} from 'node:path';
import {json} from '../approval_sources.mjs';
import {correlate} from '../endpoint.mjs';

export function behavior({name,final,state,reason,sent,decisions,checks}){
  return {name,role:final.role,accounting:final.accounting,state,reason,sent,
    decisions:decisions.map(({operation,result})=>({operation,result})),
    checks:checks.map(({stage,role,sourceVerified,asset,mac,segment,process,remote,packetMatches,
                        verdict,reason,imageSha256,services})=>({
      stage,role,sourceVerified,asset,mac,segment,process,remote,packetMatches,verdict,reason,imageSha256,
      ...(services && {services:services.map(({client,service,result})=>({client,service,result}))})
    }))};
}
export function compare(root,profiles){
  const ids=Object.keys(profiles);
  assert(ids.length>=2);
  const runs=ids.map(id=>json(join(root,id,'validation.json')));
  const baseline=runs[0].results.map(behavior);
  const keys=new Set(),boots=new Set(),policies=new Set();
  const totals={sessions:0,signedReports:0,changes:0,verifiedServiceChecks:0};
  const providers=[];
  let rejected=0;
  for(const [index,run] of runs.entries()){
    const id=ids[index];
    assert.equal(run.provider,id);
    assert.deepEqual(run.results.map(behavior),baseline);
    const checks=run.results.flatMap(r=>r.checks);
    const {engine,policySha256}=checks[0];
    assert(engine.startsWith(profiles[id].engine+' '));
    assert(checks.every(c=>c.engine===engine && c.policySha256===policySha256));
    assert(!policies.has(policySha256));
    policies.add(policySha256);
    providers.push({id,engine,policySha256,rule:profiles[id].rule,
      maxPacketDeltaUs:Math.max(...checks.map(c=>Math.abs(c.deltaUs)))});
    for(const k of Object.keys(totals))totals[k]+=run.totals[k];
    for(const {name,guest,checks:[initial]} of run.results){
      const from=join(root,id,name);
      const {issuer}=json(join(from,'trust.json'));
      assert(!keys.has(issuer) && !boots.has(guest.boot));
      keys.add(issuer);boots.add(guest.boot);
      // Check the exact same report with the correct key before exchanging
      // pins so damaged evidence cannot satisfy the negative control.
      const replay=source=>correlate(n=>n==='trust.json'?join(root,source,name,n):join(from,'initial.signed'),
                                    join(from,'initial.pcap'),true);
      const own=replay(id);
      assert.equal(own.sourceReport.challenge,initial.challenge);
      assert.equal(own.items[0].frame,initial.frame);
      for(const other of ids)if(other!==id){
        assert.throws(()=>replay(other),
          e=>e.status===1 && /Invalid endpoint signature or envelope/.test(e.stderr));
        rejected++;
      }
    }
  }
  return {schema:'censorate.provider-comparison.v1',labOnly:true,hardwareVerified:false,
    siteEnforcement:false,syntheticPolicy:true,syntheticApprovals:true,
    providers,totals,wrongProviderPinsRejected:rejected,commonOutcomes:baseline};
}
