// Exercise the public contract with ephemeral keys and no guest or network.
import assert from 'node:assert/strict';
import test from 'node:test';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,chmodSync,readFileSync,symlinkSync} from 'node:fs';
import {join} from 'node:path';
import {issuer,now,save,sha,json} from '../lab/approval_sources.mjs';

function setup(t){
  const dir=mkdtempSync('build/repair-test-'),file=name=>join(dir,name);
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const service=issuer(),agent=issuer(),time=now(),us=time*1000000;
  const site='Lab',mac='02:00:00:00:00:11',asset='a'.repeat(32),segment='untagged',source='Independent observer';
  const scope={site,mac,asset};
  const trust={schema:'censorate.remediation-trust.v1',service:'Local service',issuer:service.pin,
    endpoint:{schema:'censorate.endpoint-trust.v1',issuer:agent.pin,...scope,segment,source},
    process:'Fixture',policySha256:sha('policy'),approvedSha256:sha('replacement')};
  const binding={transaction:sha('tx'),quarantine:sha('isolate'),session:'Session 1',start:time-40,receipt:'ticket/1'};
  const request={schema:'censorate.remediation-request.v1',...binding,challenge:sha('rollback'),issued:time-5,until:time+20,sequence:3};
  const claim={schema:'censorate.repair-claim.v1',service:trust.service,...scope,...binding,completedUs:us-6000000,status:'completed'};
  const processFields={mac,segment,instance:'new-1',process:trust.process};
  const report={schema:'censorate.endpoint-report.v1',asset,sequence:3,challenge:request.challenge,issuedUs:us-1000000,
    imageSha256:trust.approvedSha256,policySha256:trust.policySha256,rule:'No match',engine:'Local reference',
    batch:{schema:'censorate.endpoint.v1',site,source,
      connections:[{...processFields,id:'socket',us:us-3000000,transport:'TCP',local:'192.0.2.41:30000',remote:'192.0.2.20:9020'}],
      detections:[{...processFields,id:'verdict',us:us-2000000,verdict:'benign'}]}};
  const names=['trust','request','claim','report'];
  function run(status=0,args=names.map(file)){
    const r=spawnSync('build/censorate-remediation',args,{encoding:'utf8',timeout:5000,env:{PATH:'/no-programs'}});
    assert.equal(r.status,status,r.stderr+r.stdout);
    if(status===1 || status===2){
      assert(!r.stdout && !r.stderr.includes(mac) && !r.stderr.includes('secret-example'));
      return;
    }
    const review=JSON.parse(r.stdout);
    assert.equal(review.enforced,false);
    assert.equal(review.verified,status===0);
    assert.equal(review.claimSha256,sha(readFileSync(file('claim'))));
    assert.equal(review.reportSha256,sha(readFileSync(file('report'))));
    const schema=json('docs/remediation-v1.json').$defs.review;
    assert.deepEqual(Object.keys(review).sort(),schema.required.sort());
    assert.equal(review.schema,schema.properties.schema.const);
    assert(schema.properties.reason.enum.includes(review.reason));
    return review;
  }
  function publish(change=()=>{},status=1){
    const v=structuredClone({trust,request,claim,report});
    change(v);
    save(file('trust'),v.trust);save(file('request'),v.request);
    save(file('claim'),service.sign(v.claim));save(file('report'),agent.sign(v.report));
    return run(status);
  }
  return {file,run,publish,service,agent,trust,request,claim,report,us,time};
}

test('authenticated jobs require affirmative rechecks of the exact approved image',t=>{
  const {publish,request}=setup(t);
  const verified=publish(undefined,0);
  assert.equal(verified.challenge,request.challenge);
  assert.equal(verified.reason,'replacement_verified');
  for(const [verdict,reason] of [['malicious','detection_persists'],['suspicious','inconclusive_verdict']])
    assert.equal(publish(x=>x.report.batch.detections[0].verdict=verdict,3).reason,reason);
  assert.equal(publish(x=>x.report.imageSha256=sha('other benign'),3).reason,'unexpected_image');
  for(const change of [
    x=>x.report.policySha256=sha('new policy'),x=>x.report.sequence=1,x=>x.report.challenge=sha('old'),
    x=>x.report.batch.detections=[],x=>x.report.batch.connections.push(x.report.batch.connections[0]),
    x=>x.report.batch.connections[0].instance='new-2',x=>x.report.batch.site='Other',
    x=>x.report.batch.source='Other',x=>x.trust.process='Background',x=>x.report.asset='b'.repeat(32),
    x=>x.report.batch.connections[0].segment='1',x=>x.report.batch.connections[0].mac='02:00:00:00:00:22',
    x=>x.claim.verified=true,x=>x.claim.status='failed',x=>x.claim.service='Other',x=>x.claim.site='Other',
    x=>x.claim.mac='02:00:00:00:00:22',x=>x.claim.asset='b'.repeat(32),
    x=>x.claim.transaction=sha('other'),x=>x.claim.quarantine=sha('other'),
    x=>x.claim.start++,x=>x.claim.session='Other',x=>x.claim.receipt='other',
    x=>x.request.challenge=x.request.quarantine,x=>x.request.command='secret-example',
    x=>x.request.schema='censorate.remediation-request.v2',x=>x.trust.endpoint.issuer=x.trust.issuer,
    x=>x.trust.issuer=issuer().pin,x=>x.trust.endpoint.issuer=issuer().pin
  ])publish(change);
});

test('stale, future, pre-completion and out-of-session observations fail closed',t=>{
  const {publish,time,us}=setup(t);
  for(const change of [
    x=>x.claim.completedUs=us-1000000,x=>x.claim.completedUs=us-2500000,x=>x.claim.completedUs=us-30000000,
    x=>x.claim.completedUs=us+1000,x=>x.request.until=time,x=>x.request.until=time+29,x=>x.request.issued=time+1,
    x=>x.report.issuedUs=us+20000000,x=>x.report.batch.detections[0].us=us-6000000,
    x=>x.report.batch.connections[0].us=us-5000001,
    x=>{x.request.start=x.claim.start=time-5},
    x=>{x.claim.completedUs=us-18000000;x.request.issued=time-15;x.request.until=time+5;
        x.report.issuedUs=us-11000000;x.report.batch.connections[0].us=x.report.batch.detections[0].us=us-12000000}
  ])publish(change);
});

test('closed schemas, detached pins, signatures and private input paths',t=>{
  const {file,publish,run,agent,service,report,claim}=setup(t);
  publish(undefined,0);
  run(2,[]);
  for(const [name,value] of [
    ['claim',JSON.stringify(claim)],['claim',agent.sign(claim)],['report',service.sign(report)],
    ['report',agent.sign(report)+' '],['claim',service.sign(claim).replace('completed','wrong')],
    ['report',agent.sign('{"asset":"fake",'+JSON.stringify(report).slice(1))],
    ['report',agent.sign(report.batch)],['report',agent.sign({...report,padding:'x'.repeat(8500)})],
    ['request','{"schema":"duplicate","schema":"secret-example"}']
  ]){
    const original=readFileSync(file(name));save(file(name),value);run(1);save(file(name),original);
  }
  for(const name of ['trust','request','claim','report']){
    chmodSync(file(name),0o644);run(1);chmodSync(file(name),0o600);
  }
  rmSync(file('report'));run(1);
  symlinkSync('claim',file('report'));run(1);
});
