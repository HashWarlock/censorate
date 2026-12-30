// Only the isolated two-host trace is used, including by the live test helper.
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {copyFileSync,mkdirSync,mkdtempSync,readFileSync,readdirSync,renameSync,rmSync,symlinkSync,writeFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {resolve,join} from 'node:path';
import {once} from 'node:events';
import {issuer} from '../lab/approval_sources.mjs';
import {createInterface} from 'node:readline';
import {setTimeout as wait} from 'node:timers/promises';

const dir=mkdtempSync(resolve('build/telemetry-')), file=name=>join(dir,name);
const registry=JSON.parse(readFileSync('sample/example-workstation.json'));
const events=JSON.parse(readFileSync('sample/traffic.endpoint.json'));
const pcap=readFileSync('sample/traffic.pcap');
const socket=events.connections[0],alert=events.detections[0];
const conflict={...events,connections:[socket,{...socket,id:'other',process:'Other',instance:'other-1'}]};
const asText=doc=>typeof doc==='string'?doc:JSON.stringify(doc);
const init={method:'initialize',params:{protocolVersion:'2025-11-25'},id:1};
const ready={method:'notifications/initialized'};
const call=(name='endpoint_review',args={})=>({method:'tools/call',params:{name,arguments:args},id:2});
const rpc=req=>JSON.stringify({jsonrpc:'2.0',...req})+'\n';
const source=['--registry',file('devices.json'),'--telemetry',file('events.json')];
function run(doc=events,cfg=registry,bytes=pcap,args=['--pcap',file('sample.pcap'),...source]){
  writeFileSync(file('events.json'),asText(doc),{mode:0o600});
  writeFileSync(file('devices.json'),asText(cfg),{mode:0o600});
  writeFileSync(file('sample.pcap'),bytes);
  const input=[init,ready,call(),call('endpoint_review',{limit:1}),call('device_list'),
    call('endpoint_review',{file:'another.json'}),call('endpoint_review',{limit:0})].map(rpc).join('');
  const result=spawnSync('build/censorate',['mcp',...args],{input,encoding:'utf8',timeout:10000});
  if(result.error)throw result.error;
  return result;
}
function report(...args){
  const proc=run(...args);
  assert.equal(proc.status,0,proc.stderr);
  const [,reply,page,devices,path,zero]=proc.stdout.trim().split('\n').map(JSON.parse);
  assert.equal(path.error.code,-32602);
  assert.equal(zero.error.code,-32602);
  const data=reply.result.structuredContent;
  assert.equal(data.schema,'censorate.correlation.v1');
  assert(!data.enforced && !data.sourceVerified && !data.identityVerified);
  assert.equal(data.reviewCount,data.items.filter(x=>x.reason==='review_quarantine').length);
  assert.deepEqual(page.result.structuredContent.items,data.items.slice(0,1));
  assert.equal(page.result.structuredContent.nextOffset,data.total>1?1:null);
  for(const item of data.items)if(item.frame){
    assert.equal(item.citation,data.captureId+'#'+item.frame);
    assert(devices.result.structuredContent.items.some(x=>x.id===item.device && x.asset===item.asset));
  }
  return data.items[0];
}
function changed(connection={},detection={}){
  return {...events,connections:[{...socket,...connection}],detections:[{...alert,...detection}]};
}
const publisher=issuer(),profile={schema:'censorate.endpoint-trust.v1',site:events.site,source:events.source,
  asset:registry.assets[0].id,mac:socket.mac,segment:socket.segment,issuer:publisher.pin};
const signedArgs=['--endpoint-trust',file('trust.json')];
const signedDoc=(batch=events,overrides={})=>({schema:'censorate.endpoint-report.v1',asset:profile.asset,
  issuedUs:batch.detections[0].us+5000,challenge:'1'.repeat(64),sequence:2,engine:'Independent sensor 2',
  rule:'Example rule',imageSha256:'a'.repeat(64),policySha256:'b'.repeat(64),batch,...overrides});
function authenticated(){
  if(process.platform!=='linux')return;
  const doc=signedDoc(),valid=publisher.sign(doc);
  const check=(data,pin=profile,cfg=registry)=>{
    writeFileSync(file('trust.json'),asText(pin));
    return run(data,cfg,pcap,['--pcap',file('sample.pcap'),...source,...signedArgs]);
  };
  const ok=check(valid);
  assert.equal(ok.status,0,ok.stderr);
  const result=JSON.parse(ok.stdout.trim().split('\n')[1]).result.structuredContent;
  assert(result.sourceVerified && !result.identityVerified && !result.enforced);
  assert.equal(result.items[0].frame,25);
  assert.equal(result.sourceReport.engine,doc.engine);
  for(const input of [events,valid+' ',issuer().sign(doc),publisher.sign({...doc,extra:1}),
      publisher.sign(asText(doc).replace('{"schema"','{"asset":"x","schema"')),
      ...[{sequence:0},{issuedUs:socket.us-1},{issuedUs:socket.us+30000000},{rule:'<html>'},
        {batch:changed({},{instance:'unrelated'})},{batch:conflict},{challenge:'short'}].map(fields=>publisher.sign({...doc,...fields}))])
    assert.equal(check(input).status,1);
  for(const fields of [{source:'Other'},{asset:'f'.repeat(32)},{issuer:issuer().pin},{segment:'9'},
    {site:'Other'},{mac:'02:00:00:00:00:ff'}])assert.equal(check(valid,{...profile,...fields}).status,1);
  for(const assets of [[],[{...registry.assets[0],retired:true}],[{...registry.assets[0],site:"Other"}],
    [...registry.assets,{...registry.assets[0],id:'c'.repeat(32)}]])assert.equal(check(valid,profile,{...registry,assets}).status,1);
  assert.equal(run(valid).status,1);
  assert.equal(run(events,registry,pcap,['--pcap',file('sample.pcap'),...source.slice(0,2),...signedArgs]).status,1);
  console.log('PASS independent source · signature, scope, delegation, downgrade, schema and retired enrollment');
}
function tests(){
  const match=report();
  assert.equal(match.frame,25);
  assert.equal(match.flow,'flow:7');
  assert.equal(match.deltaUs,20);
  assert.equal(match.detection,alert.id);
  assert.equal(match.reason,'review_quarantine');
  assert.equal(report({...events,source:'Another sensor'}).reason,match.reason);
  assert.equal(report({...events,detections:[]}).reason,'no_verdict');
  assert.equal(report({...events,site:'Elsewhere'}).reason,'site_mismatch');
  assert.equal(report(events,{...registry,assets:[]}).reason,'registration_required');
  assert.equal(report(conflict).reason,'ambiguous_socket');
  assert.equal(report(conflict).frame,null);
  assert.equal(report({...events,detections:[alert,{...alert,id:'second'}]}).reason,'ambiguous_verdict');
  assert.equal(report(changed({us:match.packetUs+250000})).reason,match.reason);
  for(const change of [{segment:'17'},{mac:'02:00:00:00:00:bb'},{local:'192.0.2.10:58312'},
    {remote:'192.0.2.20:80'},{local:socket.remote,remote:socket.local},{us:match.packetUs+250001}])
    assert.equal(report(changed(change)).reason,'no_packet');
  for(const [verdict,reason] of [[{verdict:'benign'},'reported_benign'],[{verdict:'suspicious'},'reported_suspicious'],
    [{us:socket.us+30000001},'stale_verdict'],[{instance:'another'},'no_verdict'],[{process:'Different'},'instance_conflict']])
    assert.equal(report(changed({},verdict)).reason,reason);
  // Locate frame 25 in the fixture and exercise ambiguous, stale and conflicting observations.
  let at=24;
  const next=i=>i+16+pcap.readUInt32LE(i+8);
  for(let id=1;id<25;id++)at=next(at);
  const prefix=pcap.subarray(0,next(at)),again=pcap.subarray(at,next(at));
  assert.equal(report(events,registry,Buffer.concat([prefix,again])).reason,'ambiguous_socket');
  const other=Buffer.from(again);
  other[16+11]=0x33;
  assert.equal(report(events,registry,Buffer.concat([prefix,other])).reason,'address_conflict');
  for(const [diff,reason] of [[-1,'clock_uncertain'],[61,'stale_connection']]){
    other.writeUInt32LE(again.readUInt32LE()+diff,0);
    assert.equal(report(events,registry,Buffer.concat([prefix,other])).reason,reason);
  }
  for(const doc of [asText(events).replace('{"schema"','{"site":"Lab","schema"'),{...events,extra:1},
    changed({us:-1}),changed({id:alert.id}),changed({segment:'4095'}),changed({local:'010.1.2.3:80'}),
    changed({transport:'UDP'}),changed({remote:'host:443'}),changed({process:'<script>'}),
    changed({},{verdict:'block'}),{...events,connections:Array(129).fill(socket)},asText(events)+' '.repeat(262144)])
    assert.equal(run(doc).status,1);
  for(const args of [source,['--pcap',file('sample.pcap'),...source.slice(2)],['--snapshot',file('sample.pcap'),...source]])
    assert.equal(run(events,registry,pcap,args).status,1);
  console.log('PASS endpoint MCP · matching, paging, evidence conflicts, time bounds and strict input');
}

function fixture(loss){
  if(process.platform!=='linux')return;
  const lab=mkdtempSync(file('live-'));
  mkdirSync(join(lab,'bin'));
  for(const path of ['local','viewer','docs','sample','profiles'])symlinkSync(resolve(path),join(lab,path));
  for(const name of ['censorate','analyze','censorate-capture'])
    copyFileSync('build/'+(name==='censorate-capture'?'capture-fixture':name),join(lab,'bin',name));
  const bytes=Buffer.from(pcap),delta=Math.floor((Date.now()-5000-socket.us/1000)/1000);
  for(let at=24;at<bytes.length;at+=16+bytes.readUInt32LE(at+8))bytes.writeUInt32LE(bytes.readUInt32LE(at)+delta,at);
  writeFileSync(join(lab,'lab.pcap'),bytes);
  const fresh=changed({us:socket.us+delta*1e6},{us:alert.us+delta*1e6});
  function publish(doc,target='events.json'){
    writeFileSync(file('new'),asText(doc),{mode:0o600});
    renameSync(file('new'),file(target));
  }
  publish(fresh);publish(registry,'devices.json');
  const options={cwd:lab,env:{...process.env,CENSORATE_FIXTURE_IDLE:'1'}};
  if(loss)options.env.CENSORATE_FIXTURE_STATS='1';
  else delete options.env.CENSORATE_FIXTURE_STATS;
  return {binary:join(lab,'bin/censorate'),options,publish,fresh};
}
async function live(loss,signed=false){
  if(process.platform!=='linux')return;
  const {binary,options,publish,fresh}=fixture(loss);
  const doc=signedDoc(fresh);
  if(signed){publish(profile,'trust.json');publish(publisher.sign(doc))}
  const proc=spawn(binary,['mcp','--live','lo',...source,...(signed?signedArgs:[])],{...options,timeout:15000});
  const done=once(proc,'close'),lines=createInterface({input:proc.stdout})[Symbol.asyncIterator]();
  async function ask(msg=call()){
    proc.stdin.write(rpc(msg));
    return JSON.parse((await lines.next()).value).result;
  }
  try{
    await ask(init);
    proc.stdin.write(rpc(ready));
    for(let k=0;k<200;k++){
      if((await ask(call('capture_summary'))).structuredContent.decoded===48)break;
      await wait(10);
    }
    const result=(await ask()).structuredContent;
    assert.equal(result.mode,'live');
    assert.equal(result.items[0].reason,loss?'coverage_incomplete':'review_quarantine');
    if(signed){
      assert(result.sourceVerified);
      for(const value of [fresh,issuer().sign(doc),publisher.sign({...doc,sequence:1}),
          publisher.sign(JSON.stringify(doc)+' '),publisher.sign({...doc,rule:'equivocation'}),
          publisher.sign({...doc,issuedUs:doc.issuedUs-1,sequence:3}),
          publisher.sign({...doc,issuedUs:Date.now()*1000+1000000,sequence:3}),
          publisher.sign(signedDoc(changed(),{sequence:3}))]){
        publish(value);
        assert((await ask()).isError);
      }
      publish(publisher.sign({...doc,sequence:3}));
      assert.equal((await ask()).structuredContent.sourceReport.sequence,3);
      return;
    }
    if(!loss){
      assert(result.lossCountersUnknown);
      const cited=(await ask(call('memory_get',{id:result.items[0].citation}))).structuredContent;
      assert.equal(cited.frame,25);
      publish({...fresh,detections:[]});
      assert.equal((await ask()).structuredContent.items[0].reason,'no_verdict');
      publish('{}');
      assert((await ask()).isError);
      publish(fresh);
      publish({...registry,version:2},'devices.json');
      assert((await ask()).isError);
    }
  }finally{proc.stdin.end();assert.equal((await done)[0],0)}
}
async function liveViewer(browser,loss){
  const {binary,options,fresh}=fixture(loss);
  const proc=spawn(binary,['ui','--registry',file('devices.json')],{...options,timeout:90000});
  const done=once(proc,'close'),lines=createInterface({input:proc.stdout})[Symbol.asyncIterator]();
  const page=await browser.newPage({viewport:{width:1360,height:900}});
  const errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  try{
    assert.match((await lines.next()).value,/private/i);
    const url=(await lines.next()).value.trim();
    assert.equal(new URL(url).hostname,'127.0.0.1');
    await page.goto(url);
    await page.waitForFunction(()=>!$('refresh').disabled);
    const key=await page.evaluate(()=>[...$('device').options].find(e=>e.text.split(' ')[0]==='lo').value);
    await page.selectOption('#device',key);
    await page.click('#toggle');
    await page.waitForFunction(()=>active?.total===48 && active.stats?.delivered===48);
    await page.click('#devices');
    await page.waitForFunction(()=>!nacState.busy);
    await page.setInputFiles('#endpointFile',{name:'test.endpoint.json',mimeType:'application/json',buffer:Buffer.from(asText(fresh))});
    await page.waitForFunction(()=>!nacState.busy);
    assert.match(await page.innerText('#nacDetail'),loss?/Live coverage incomplete/:/1 connection for quarantine review/);
    if(!loss){
      assert.match(await page.innerText('#nacDetail'),/counters are unavailable/);
      const load=async (doc,target='#endpointFile')=>{
        await page.setInputFiles(target,{name:'report.signed',mimeType:'application/octet-stream',buffer:Buffer.from(asText(doc))});
        await page.waitForFunction(()=>!nacState.busy);
      };
      const doc=signedDoc(fresh);
      await load(profile,'#endpointTrustFile');
      await load(publisher.sign(doc));
      assert.match(await page.innerText('#nacDetail'),/Signature verified/);
      for(const value of [publisher.sign(asText(doc)+' '),publisher.sign({...doc,sequence:1})]){
        await load(value);
        assert.match(await page.innerText('#nacNotice'),/sequence rollback/);
        assert.equal(await page.locator('#endpointReview').count(),0);
      }
      await load(publisher.sign({...doc,sequence:3}));
      assert.match(await page.innerText('#nacDetail'),/Signature verified/);
      await page.click('[data-syn="25"]');
      assert.equal(await page.evaluate(()=>current.id),25);
    }else{
      assert.equal(await page.locator('[data-plan]').count(),0);
      await page.click('#closeNac');
    }
    await page.click('#toggle');
    await page.waitForFunction(()=>!active);
    assert.deepEqual(errors,[]);
  }finally{await page.close();proc.kill();await done}
}
async function viewer(){
  const require=createRequire(import.meta.url);
  let chromium;
  try{({chromium}=require('playwright'))}
  catch(error){
    if(error.code!=='MODULE_NOT_FOUND')throw error;
    const lib='build/checks/lib',py=readdirSync(lib).find(s=>s.startsWith('python'));
    ({chromium}=require(resolve(lib,py,'site-packages/playwright/driver/package')));
  }
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM||'/usr/bin/chromium'});
  try{
    const page=await browser.newPage({offline:true,viewport:{width:1360,height:900}});
    page.setDefaultTimeout(15000);
    const errors=[];
    page.on('pageerror',e=>errors.push(e.message));
    // WebCrypto needs a secure context. Supply the single document from
    // memory with networking disabled, including on managed browsers.
    const url='https://censorate.test/';
    await page.route(url,r=>r.fulfill({contentType:'text/html',body:readFileSync('Censorate.html')}));
    page.on('request',r=>{if(/^https?:/.test(r.url()) && r.url()!==url)errors.push(r.url())});
    page.on('dialog',d=>d.accept());
    await page.goto(url,{timeout:60000});
    await page.setInputFiles('#file',{name:'isolated.pcap',mimeType:'application/octet-stream',buffer:pcap});
    await page.waitForFunction(()=>capture?.name==='isolated.pcap');
    await page.click('#devices');
    const idle=()=>page.waitForFunction(()=>!nacState.busy);
    await idle();
    const load=async (doc,target='#endpointFile')=>{
      await page.setInputFiles(target,{name:'input.json',mimeType:'application/json',buffer:Buffer.from(asText(doc))});
      await idle();
    };
    await load(registry,'#nacImportFile');
    await load(events);
    const detail=()=>page.innerText('#nacDetail');
    assert.match(await detail(),/1 connection for quarantine review/,await page.innerText('#nacNotice'));
    assert.match(await detail(),/WS-10 .*client-17/);
    assert.match(await detail(),/20 µs apart/);
    await page.click('[data-plan]');
    assert.match(await detail(),/0 network changes/);
    await page.click('#releasePlan');
    await page.click('#zoneBack');
    await load(conflict);
    assert.equal(await page.locator('[data-plan],[data-syn]').count(),0);
    assert.match(await detail(),/Competing socket records/);
    await load(events);
    await load(asText(events).replace('{"schema"','{"source":"other","schema"'));
    assert.match(await page.innerText('#nacNotice'),/duplicate key/);
    assert.equal(await page.locator('#endpointReview').count(),0);
    const signed=publisher.sign(signedDoc());
    await load(signed);
    assert.match(await page.innerText('#nacNotice'),/Pin source/);
    await load(profile,'#endpointTrustFile');
    await load(signed);
    assert.match(await detail(),/Signature verified .* Independent sensor 2 .* Example rule/);
    assert.match(await detail(),/Historical replay/);
    for(const invalid of [events,signed+' ',issuer().sign(signedDoc()),publisher.sign(signedDoc(events,{asset:'0'.repeat(32)}))]){
      await load(invalid);
      assert.equal(await page.locator('#endpointReview').count(),0);
      assert.match(await page.innerText('#nacNotice'),/signature|out-of-scope/);
    }
    await load(signed);
    assert.match(await detail(),/Signature verified/);
    for(const width of [390,720,1360]){
      await page.setViewportSize({width,height:900});
      assert(await page.evaluate(()=>$('nac').scrollWidth<=$('nac').clientWidth && $('nacDetail').scrollWidth<=$('nacDetail').clientWidth),String(width));
    }
    await page.click('[data-syn="25"]');
    assert.equal(await page.evaluate(()=>current.id),25);
    assert.deepEqual(errors,[]);
    console.log('PASS offline TUI · registry, WASI match, conflict, preview, invalidation and packet citation');
    if(process.platform==='linux'){
      await liveViewer(browser,false);await liveViewer(browser,true);
      console.log('PASS local TUI · private live sources with unknown counters and reported loss');
    }
  }finally{await browser.close()}
}
try{
  tests();
  authenticated();
  await live(false,true);
  await live(false);
  await live(true);
  if(process.platform==='linux')console.log('PASS private live fixture · rotation, packet citation, registry change and loss');
  await viewer();
}finally{rmSync(dir,{recursive:true,force:true})}
