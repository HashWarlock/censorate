// A manager signature alone is insufficient. Re-sign each conflicting
// upstream assertion to prove the checks happen after authentication too.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {generateKeyPairSync,verify} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {issuer,save,sha} from '../lab/approval_sources.mjs';

const root=mkdtempSync('build/wazuh-test-'),file=name=>join(root,name);
const {privateKey,publicKey}=generateKeyPairSync('ed25519');
const pin={schema:'censorate.endpoint-trust.v1',site:'Lab',source:'Managed Linux',
  issuer:publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('hex'),
  asset:'a'.repeat(32),mac:'02:00:00:00:00:11',segment:'untagged'};
const manager=issuer(),witness=issuer(),other=issuer();
const binding={schema:'censorate.wazuh-binding.v1',agent:{id:'001',name:'PR-01',ip:'198.51.100.2'},
  enrollment:pin,managerPin:manager.pin,witnessPin:witness.pin,manager:'cs-manager',
  marked:sha('indicator'),approved:sha('replacement'),policySha256:sha('rules')};
const challenge=sha('request');
const now=Date.now()-500;
function request({benign=false,when=now,socket={},cfg={},sequence=1,nonce=challenge,
                  edit=()=>{},signer=manager,owner=witness,alter=s=>s,missing=false}={}){
  const us=when*1000;
  const w={schema:'censorate.wazuh-socket.v1',site:pin.site,source:pin.source,asset:pin.asset,mac:pin.mac,
    segment:pin.segment,instance:'launch-1',process:'QueueHelper',us,inspectedUs:us+1,transport:'TCP',
    local:'192.0.2.41:40123',remote:'192.0.2.20:9020',sequence:1,challenge,
    imageSha256:benign?binding.approved:binding.marked,...socket};
  const bytes=owner.sign(w);
  const data={image_sha256:w.imageSha256,instance:w.instance,kind:'censorate-image-v1',
    observed_us:String(w.us),witness_sha256:sha(bytes)};
  const alert={timestamp:new Date(when).toISOString().replace('Z','+0000'),id:Math.floor(when/1000)+'.0',
    agent:{...binding.agent},manager:{name:binding.manager},decoder:{name:'json'},location:'/var/log/censorate.json',
    data,full_log:JSON.stringify(data),rule:{id:benign?'110202':'110201',level:benign?3:12,
      firedtimes:1,mail:!benign,description:'Lab policy',groups:['censorate']}};
  const doc={schema:'censorate.wazuh-alert.v1',version:'4.14.12',policySha256:binding.policySha256,alert};
  edit(alert,doc);
  save(file('binding'),{...binding,...cfg});
  save(file('socket'),bytes);
  save(file('alert'),missing?'':signer.sign(alter(JSON.stringify(doc))));
  const result=spawnSync('build/censorate-wazuh',[...['key','trust','binding','socket','alert'].map(file),
    String(sequence),nonce],{encoding:'utf8',timeout:3000});
  if(result.error)throw result.error;
  return result;
}
try {
  save(file('key'),privateKey.export({type:'pkcs8',format:'pem'}));
  save(file('trust'),pin);
  for(const benign of [false,true]){
    const {stdout,status,stderr}=request({benign});
    assert.equal(status,0,stderr);
    const body=stdout.slice(129);
    assert(verify(null,Buffer.from(body),publicKey,Buffer.from(stdout.slice(0,128),'hex')));
    const report=JSON.parse(body);
    assert.equal(report.engine,'Wazuh 4.14.12');
    assert.equal(report.rule,benign?'110202':'110201');
    assert.equal(report.batch.detections[0].verdict,benign?'benign':'malicious');
    assert.equal(report.batch.detections[0].us,now*1000);
    assert.equal(report.batch.detections[0].instance,report.batch.connections[0].instance);
    for(const raw of ['full_log','description','manager','/var/log','witness_sha256'])assert(!body.includes(raw));
  }
  const invalid=[
    {missing:true},{signer:other},{owner:other},{sequence:2},{nonce:sha('old')},{nonce:'0'.repeat(64)},
    {cfg:{witnessPin:manager.pin},owner:manager},{cfg:{managerPin:pin.issuer}},
    {cfg:{enrollment:{...pin,site:'Elsewhere'}}},{cfg:{approved:binding.marked}},
    {cfg:{policySha256:sha('wrong')}},{when:now-35000},{when:now+60000},
    {socket:{source:'Elsewhere'}},{socket:{asset:'b'.repeat(32)}},{socket:{mac:'02:00:00:00:00:22'}},
    {socket:{segment:'31'}},{socket:{transport:'UDP'}},{socket:{us:now*1000+100}},
    {socket:{us:now*1000-9000000,inspectedUs:now*1000-9000000}},
    {socket:{imageSha256:binding.approved}},{benign:true,socket:{imageSha256:binding.marked}},
    {benign:true,socket:{imageSha256:sha('unknown')}},{socket:{operation:'restore'}},
    {alter:s=>s.replace('{"schema"', '{"schema":null,"schema"')},
    ...[
      a=>a.agent.id='002',a=>a.agent.ip='198.51.100.3',a=>a.agent.name='Other',a=>a.manager.name='Other',
      a=>a.decoder.name='syslog',a=>a.location='elsewhere',a=>a.rule.id='unknown',a=>a.rule.level=3,
      a=>a.rule.groups=['other'],a=>a.rule.firedtimes=0,a=>a.id='invalid',a=>a.timestamp='invalid',
      a=>a.timestamp=a.timestamp.replace('+0000','+0400'),a=>a.full_log+=' ',a=>delete a.data,
      a=>a.data.image_sha256=binding.approved,a=>a.data.instance='other',a=>a.data.observed_us='0',
      a=>{a.data.witness_sha256=sha('another witness');a.full_log=JSON.stringify(a.data)},
      (a,d)=>d.version='next',(a,d)=>d.schema='unknown'
    ].map(edit=>({edit}))
  ];
  for(const [index,params] of invalid.entries()){
    const r=request(params);
    assert.equal(r.status,1,'invalid case '+index);
    assert.equal(r.stdout,'');
  }
  console.log('PASS Wazuh adapter, two explicit verdicts and',invalid.length,'refusals');
}finally{rmSync(root,{recursive:true,force:true})}
