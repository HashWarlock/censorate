// Each invocation starts from disk. A refusal must preserve the last good publication.
import assert from 'node:assert/strict';
import test from 'node:test';
import {generateKeyPairSync,verify} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,readFileSync,chmodSync,statSync,existsSync,symlinkSync} from 'node:fs';
import {join} from 'node:path';
import {issuer,now,save,sha} from '../lab/approval_sources.mjs';

const scope={site:'Lab',interface:'lo','NAS-Identifier':'Lab-SW'};
function fixture(t,name='filter-id'){
  const root=mkdtempSync('build/readback-test-'),file=n=>join(root,n);
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const observer=issuer(),identity=issuer(),{privateKey,publicKey}=generateKeyPairSync('ed25519');
  const publisher=publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('hex');
  const target=readFileSync('profiles/targets/'+name+'.json');
  const inventory=JSON.parse(target);
  const trust={schema:'censorate.readback-trust.v1',...scope,targetSha256:sha(target),
    observer:observer.pin,publisher,identity:identity.pin};
  save(file('key'),privateKey.export({format:'pem',type:'pkcs8'}));
  save(file('trust'),trust);
  save(file('profile'),readFileSync('profiles/'+name+'.v1.json'));
  save(file('target'),target);
  const row={id:'LAB-01',port:'Port 8',mac:'02:00:00:00:00:11',segment:'30',start:now()-90,
    roleValue:inventory.roles['Print only']};
  const base={schema:'censorate.switch.v1',...scope,target:inventory.target,issued:now()-4,sequence:1,sessions:[row]};
  const input=(changes={},key=observer)=>save(file('input'),key.sign({...base,...changes}));
  function run(ok=true){
    const last=existsSync(file('out'))?readFileSync(file('out')):null;
    const r=spawnSync('build/censorate-readback',['key','trust','profile','target','input','out'].map(file),
      {encoding:'utf8',timeout:5000,env:{...process.env,PATH:'/no-programs'}});
    assert.equal(r.status,ok?0:1,r.stderr+r.stdout);
    if(!ok){
      assert.equal(r.stdout,'');
      assert(!r.stderr.includes(row.mac) && !r.stderr.includes('sensitive-example'));
      if(last)assert.deepEqual(readFileSync(file('out')),last);
      else assert(!existsSync(file('out')));
      return;
    }
    assert.equal(statSync(file('out')).mode&0o777,0o600);
    const signed=readFileSync(file('out'),'utf8');
    assert(verify(null,Buffer.from(signed.slice(129)),publicKey,Buffer.from(signed.slice(0,128),'hex')));
    return JSON.parse(signed.slice(129));
  }
  return {file,trust,observer,identity,row,base,input,run};
}

test('one driver matches reference bytes across the three reviewed mappings',t=>{
  for(const name of ['aruba-cx-6200','filter-id','example-32473']){
    const {file,trust,base,input,run}=fixture(t,name);
    input();
    assert.deepEqual(run(),{...base,schema:'censorate.readback.v1',targetSha256:trust.targetSha256});
    save(file('plain'),base);
    const ref=spawnSync('build/censorate-export',['readback',...['key','plain','target','reference'].map(file)]);
    assert.equal(ref.status,0,ref.stderr.toString());
    assert.deepEqual(readFileSync(file('reference')),readFileSync(file('out')));
  }
});

test('no unsigned, cross-signed, altered, reused-key or controller-reply input',t=>{
  const {file,trust,observer,identity,base,input,run}=fixture(t);
  input({},identity);run(false);
  input({},issuer());run(false);
  for(const bytes of [JSON.stringify(base),observer.sign(base)+' ',observer.sign({result:'CoA-ACK'}),
    observer.sign('{"sequence":1,'+JSON.stringify(base).slice(1)),observer.sign(base).replace('LAB-01','LAB-02')]){
    save(file('input'),bytes);run(false);
  }
  input();
  for(const change of [{observer:trust.publisher},{identity:trust.publisher},{identity:trust.observer},
    {identity:'0'.repeat(64)},{publisher:issuer().pin},{secret:'sensitive-example'},{targetSha256:'a'.repeat(64)}]){
    save(file('trust'),{...trust,...change});run(false);
  }
  save(file('trust'),trust);
  for(const key of ['key','input','trust']){
    chmodSync(file(key),0o644);run(false);chmodSync(file(key),0o600);
  }
  symlinkSync('input',file('out'));run(false);
});

test('scope, time, exact inventory, session uniqueness and installed role checks',t=>{
  const {file,base,row,input,run}=fixture(t);
  const other={...row,id:'LAB-02',port:'Port 9',mac:'02:00:00:00:00:22'};
  for(const change of [{site:'Other'},{interface:'eth1'},{'NAS-Identifier':'Other'},
    {target:{...base.target,software:'other'}},{result:'CoA-ACK'},{issued:now()+60},{issued:now()-30},
    {sequence:0},{sessions:Array(129).fill(row)},
    ...['id','port','mac'].map(k=>({sessions:[row,{...other,[k]:row[k]}]})),
    ...[{roleValue:'unknown'},{start:now()+60},{start:0},{segment:'4095'},{reply:'CoA-ACK'}]
      .map(edit=>({sessions:[{...row,...edit}]}))]){
    input(change);run(false);
  }
  input({sessions:[row,other]});run();
  input({sequence:2});
  const target=readFileSync(file('target'),'utf8');
  save(file('target'),target+' ');run(false);
  save(file('target'),target);
  save(file('profile'),readFileSync('profiles/example-32473.v1.json'));run(false);
});

test('the signed destination guards sequence, time and scope across restarts including withdrawal',t=>{
  const {file,base,trust,input,run}=fixture(t);
  input({sequence:2});run();run(false);
  input();run(false);
  input({sequence:3,issued:base.issued-1});run(false);
  input({sequence:3,sessions:[]});assert.deepEqual(run().sessions,[]);
  save(file('trust'),{...trust,site:'Elsewhere'});
  input({site:'Elsewhere',sequence:4});run(false);
  save(file('trust'),trust);
  const target=readFileSync(file('target'),'utf8');
  save(file('target'),target+' ');
  save(file('trust'),{...trust,targetSha256:sha(target+' ')});
  input({sequence:4});run(false);
  save(file('target'),target);save(file('trust'),trust);
  save(file('out'),readFileSync(file('out'),'utf8')+' ');run(false);
});
