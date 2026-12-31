// Deterministic source-side checks. Every invocation restarts the publisher.
import assert from 'node:assert/strict';
import test from 'node:test';
import {generateKeyPairSync,verify} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,readFileSync,chmodSync,statSync,existsSync,symlinkSync} from 'node:fs';
import {join} from 'node:path';
import {issuer,now,save} from '../lab/approval_sources.mjs';

const scope={site:'Lab',interface:'lo','NAS-Identifier':'Lab-SW'};
const fingerprint='ad'.repeat(32);
const revoked={status:'revoked',managed:false,fingerprint:null};
function fixture(t){
  const root=mkdtempSync('build/identity-test-'),file=n=>join(root,n);
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const a=issuer(),b=issuer(),{privateKey,publicKey}=generateKeyPairSync('ed25519');
  const publisher=publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('hex');
  const trust={schema:'censorate.identity-trust.v1',...scope,authentication:a.pin,accounting:b.pin,publisher};
  save(file('key'),privateKey.export({format:'pem',type:'pkcs8'}));
  save(file('trust'),trust);
  const base=now()-12;
  function pair(sequence=1,{start=base,issued=base+sequence-1,type=sequence===1?'Start':'Interim-Update',
                            claim={},row={}}={}){
    const common={...scope,sequence,issued},id='LAB-01',port='Port 8',mac='02:00:00:00:00:11',segment='30';
    const auth={schema:'censorate.auth.v1',...common,sessions:[
      {id,port,mac,segment,start,status:'verified',fingerprint,managed:true,expires:start+90,...claim}]};
    const acct={schema:'censorate.accounting.v1',...common,sessions:[
      {'Acct-Session-Id':id,'NAS-Port-Id':port,'Calling-Station-Id':mac,'Tunnel-Private-Group-Id':segment,
        'Start-Time':start,'Event-Timestamp':issued,'Expires-At':start+120,
        'Acct-Status-Type':type,'Filter-Id':'Print only',...row}]};
    return {auth,acct};
  }
  function run(ok=true){
    const last=existsSync(file('out'))?readFileSync(file('out')):null;
    const r=spawnSync('build/censorate-identity',['key','trust','auth','acct','out'].map(file),
      {encoding:'utf8',timeout:5000,env:{...process.env,PATH:'/no-programs'}});
    assert.equal(r.status,ok?0:1,r.stderr+r.stdout);
    if(!ok){
      assert.equal(r.stdout,'');
      assert(!r.stderr.includes(fingerprint) && !r.stderr.includes('sensitive-example'));
      if(last)assert.deepEqual(readFileSync(file('out')),last);
      else assert(!existsSync(file('out')));
      return;
    }
    assert.equal(statSync(file('out')).mode&0o777,0o600);
    const signed=readFileSync(file('out'),'utf8');
    assert(verify(null,Buffer.from(signed.slice(129)),publicKey,Buffer.from(signed.slice(0,128),'hex')));
    const doc=JSON.parse(signed.slice(129));
    assert.equal(doc.schema,'censorate.radius.v2');
    return doc.sessions[0];
  }
  function stage({auth,acct}){
    save(file('auth'),a.sign(auth));save(file('acct'),b.sign(acct));
  }
  function send(n,changes){stage(pair(n,changes));return run()}
  return {file,base,pair,a,b,trust,run,stage,send};
}
function unknown(row,status='unknown'){
  assert.equal(row['Auth-Status'],status);
  assert.equal(row['Cert-SHA256'],null);
  assert.equal(row['Cert-Verified'],false);
  assert.equal(row['EAP-Type'],'Unknown');
  assert.equal(row.Managed,false);
}

test('verified Start matches the reference envelope and caps expiry, including a role refresh',t=>{
  const {base,file,pair,send}=fixture(t);
  const {auth,acct}=pair();
  save(file('plain-auth'),auth);save(file('plain-acct'),acct);
  assert.equal(spawnSync('build/censorate-export',['radius',...['key','plain-auth','plain-acct','ref'].map(file)]).status,0);
  const row=send(1);
  assert.equal(row['Auth-Status'],'verified');
  assert.equal(row['Expires-At'],base+90);
  assert.deepEqual(readFileSync(file('out')),readFileSync(file('ref')));
  const next=send(2,{row:{'Filter-Id':'Quarantine'}});
  assert.equal(next['Filter-Id'],'Quarantine');
  assert.equal(next['Cert-SHA256'],fingerprint);
});

test('complete snapshots can repeat an unchanged fresh Start but cannot renew or change it',t=>{
  const {send,base}=fixture(t);
  const repeat={type:'Start',row:{'Event-Timestamp':base}};
  assert.deepEqual(send(1),send(2,repeat));
  unknown(send(3,{...repeat,claim:{expires:base+400}}));
  unknown(send(4,repeat));
  unknown(send(5));
});

test('old events and a regressing event clock break continuity',t=>{
  const {send,base}=fixture(t);
  const start=base-31;
  unknown(send(1,{start,row:{'Event-Timestamp':start}}));
  assert.equal(send(2,{type:'Start',start:base+1})['Auth-Status'],'verified');
  assert.equal(send(3,{start:base+1})['Auth-Status'],'verified');
  unknown(send(4,{start:base+1,row:{'Event-Timestamp':base+1}}));
});

test('independent sessions can share a collection and one revocation leaves the other verified',t=>{
  const {pair,stage,run,file}=fixture(t);
  for(const n of [1,2]){
    const docs=pair(n);
    const other={id:'LAB-02',mac:'02:00:00:00:00:22',port:'Port 9',fingerprint:'ab'.repeat(32)};
    docs.auth.sessions.unshift({...docs.auth.sessions[0],...other,...(n===2?revoked:{})});
    docs.acct.sessions.push({...docs.acct.sessions[0],'Acct-Session-Id':other.id,
      'NAS-Port-Id':other.port,'Calling-Station-Id':other.mac});
    stage(docs);
    assert.equal(run()['Cert-SHA256'],fingerprint);
    const second=JSON.parse(readFileSync(file('out'),'utf8').slice(129)).sessions[1];
    if(n===1)assert.equal(second['Cert-SHA256'],other.fingerprint);
    else unknown(second,'revoked');
  }
});

test('pinned sources, publisher and private storage are mandatory, even on restart',t=>{
  const {a,b,trust,file,pair,stage,run,send}=fixture(t);
  stage(pair(2));run(false);
  send(1);run(false);
  const docs=pair(2);
  for(const change of [{publisher:issuer().pin},{authentication:b.pin},{accounting:a.pin},
    {accounting:trust.publisher},{authentication:trust.publisher},{site:'Other'},
    {command:'sensitive-example'},{authentication:b.pin,accounting:a.pin}]){
    stage(docs);save(file('trust'),{...trust,...change});run(false);
  }
  save(file('trust'),trust);
  for(const [name,data] of [['auth',docs.auth],['auth',b.sign(docs.auth)],['acct',a.sign(docs.acct)],
      ['acct',b.sign(docs.acct)+' '],['auth',a.sign(docs.auth).replace('verified','revoked')],
      ['auth',a.sign(JSON.stringify(docs.auth).replace('{','{"site":"Lab",'))]]){
    stage(docs);save(file(name),data);run(false);
  }
  stage(docs);
  for(const name of ['key','trust','auth','acct','out']){
    chmodSync(file(name),0o644);run(false);chmodSync(file(name),0o600);
  }
  rmSync(file('auth'));symlinkSync('acct',file('auth'));run(false);
  stage(docs);save(file('out'),a.sign(docs.auth));run(false);
});

test('reject invalid or mixed collections without renewing the last publication',t=>{
  const {stage,send,pair,run,base}=fixture(t);
  send(1);
  for(const edit of [
    ({auth})=>auth.sequence++,({acct})=>acct.issued++,({acct})=>acct.interface='eth0',
    ({auth,acct})=>auth['NAS-Identifier']=acct['NAS-Identifier']='Other',
    ({auth})=>auth.sessions.push(auth.sessions[0]),({acct})=>acct.sessions.push(acct.sessions[0]),
    ({acct})=>acct.sessions[0].Managed=true,({acct})=>acct.sessions[0]['Event-Timestamp']++,
    ({auth})=>auth.sessions[0].password='sensitive-example',({auth})=>auth.sessions[0].status='revoked',
    ({auth,acct})=>auth.issued=acct.issued=now()+60,({auth,acct})=>auth.issued=acct.issued=now()-30,
    ({auth,acct})=>auth.sequence=acct.sequence=Number.MAX_SAFE_INTEGER+1,
    ({acct})=>acct.sessions[0]['Acct-Status-Type']='Update',
    ({auth})=>auth.sessions=Array(129).fill(auth.sessions[0]),
    ({acct})=>acct.sessions.push({...acct.sessions[0],'Acct-Session-Id':'other'}),
    ({acct})=>acct.sessions.push({...acct.sessions[0],'Acct-Session-Id':'other','NAS-Port-Id':'Port 9'}),
    ({auth,acct})=>{
      auth.sessions.push({...auth.sessions[0],id:'other',port:'Port 9',mac:'02:00:00:00:00:22'});
      acct.sessions.push({...acct.sessions[0],'Acct-Session-Id':'other','NAS-Port-Id':'Port 9',
        'Calling-Station-Id':'02:00:00:00:00:22'});
    }
  ]){
    const docs=pair(2);edit(docs);stage(docs);run(false);
  }
  send(3,{type:'Start',start:base+2});
  stage(pair(2));run(false);
  stage(pair(4,{issued:base+1}));run(false);
});

test('absence or disagreement never creates identity and an interim cannot establish trust',t=>{
  const {send,run,pair,stage,base}=fixture(t);
  unknown(send(1,{type:'Interim-Update'}));
  for(const [i,claim] of [{id:'other'},{port:'Port 9'},{segment:'31'},{mac:'02:00:00:00:00:22'},
      {start:base},{expires:base+1}].entries()){
    const n=i+2;
    const docs=pair(n,{type:'Start',start:base+n-1,claim});
    if(claim.expires){
      docs.auth.sessions[0].start=base;
      docs.acct.sessions[0]['Start-Time']=base;
      docs.acct.sessions[0]['Event-Timestamp']=base;
    }
    stage(docs);unknown(run());
  }
  const docs=pair(8,{type:'Start',start:base+7});
  docs.auth.sessions=[];stage(docs);unknown(run());
});

for(const [name,fault] of Object.entries({
  lost:{skip:true},moved:{claim:{port:'Port 9'},row:{'NAS-Port-Id':'Port 9'}},
  segment:{claim:{segment:'31'},row:{'Tunnel-Private-Group-Id':'31'}},
  replaced:{claim:{fingerprint:'ef'.repeat(32)}},revoked:{claim:revoked},
  stopped:{type:'Stop'},missing:{empty:true},expired:{expire:true}
})){
  test(name+' blocks delayed updates until a new signed login',t=>{
    const {send,base,stage,pair,run}=fixture(t);
    assert.equal(send(1,fault.expire?{claim:{expires:base+1}}:{})['Cert-Verified'],true);
    const n=fault.skip?3:2;
    if(fault.empty){
      const docs=pair(n);docs.auth.sessions=[];docs.acct.sessions=[];stage(docs);assert.equal(run(),undefined);
    }else unknown(send(n,fault),name==='revoked'?'revoked':'unknown');
    unknown(send(n+1));
    unknown(send(n+2,{type:'Start',row:{'Event-Timestamp':base}}));
    assert.equal(send(n+3,{type:'Start',start:base+n+2})['Auth-Status'],'verified');
    assert.equal(send(n+4,{start:base+n+2})['Cert-Verified'],true);
  });
}
