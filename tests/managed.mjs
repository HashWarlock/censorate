// Replay an isolated managed-lab run in a new offline tab per report.
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {resolve,join} from 'node:path';
import {readFileSync,readdirSync,existsSync} from 'node:fs';
import {createHash,createPublicKey,verify} from 'node:crypto';

import {loadProfiles,scanners} from '../lab/managed/drivers.mjs';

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
const browser=await chromium.launch({executablePath:process.env.CHROMIUM||'/usr/bin/chromium'});
async function replay(id) {
  const read=name=>readFileSync(join(root,id,name));
  const results=JSON.parse(read('validation.json'));
  assert.equal(results.schema,'censorate.managed-lab.v1');
  if(id)assert.equal(results.provider,id);
  const identity=results.results.some(r=>r.identity);
  const expected=[['restored',4],['unrepaired',3],['replayed',1]];
  if(identity){
    assert(!id && results.provider==='yara');
    expected.push(['stopped',1],['revoked',3],['moved',1],['gap',1]);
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
    assert(['initial','contained','recheck','restored'].includes(stage));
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
    if(process.env.MANAGED_SCREENSHOTS)await page.screenshot({path:join(process.env.MANAGED_SCREENSHOTS,[id,name,stage].filter(Boolean).join('-')+'.png')});
    await page.click('[data-syn="'+frame+'"]');
    assert.equal(await page.evaluate(()=>current.id),frame);
    assert.deepEqual(errors,[]);
    console.log('PASS',name,stage,engine,reason,'#'+frame);
    await page.close();
  }
}
try{for(const id of ids)await replay(id)}finally{await browser.close()}
