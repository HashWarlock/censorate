// Only the test helper can read these fixtures. No switch URLs, credentials or NICs.
import {publisher,watchCases,watchView} from './watch.mjs';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {spawn,spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {chmodSync,copyFileSync,mkdirSync,mkdtempSync,readFileSync,renameSync,rmSync,symlinkSync,writeFileSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {setTimeout as wait} from 'node:timers/promises';
import {createRequire} from 'node:module';

const read=path=>readFileSync(path);
const json=path=>JSON.parse(read(path));
const sha=data=>createHash('sha256').update(data).digest('hex');
const now=()=>Math.floor(Date.now()/1000);
const issuer=()=>{
  const {privateKey,publicKey}=generateKeyPairSync('ed25519');
  return {pem:privateKey.export({format:'pem',type:'pkcs8'}),pin:publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('hex'),
    envelope:body=>sign(null,Buffer.from(body),privateKey).toString('hex')+'\n'+body};
};
const aaa=issuer(),sw=issuer(),cert='ab'.repeat(32);
const lab=mkdtempSync(resolve('build/pilot-'));
const file=name=>join(lab,name);
const publish=(path,data)=>{
  writeFileSync(file('next'),data,{mode:0o600});
  renameSync(file('next'),file(path));
};
const registry=json('sample/printer.nac.json');
registry.assets[0].fingerprint=cert;
const mac=registry.assets[0].mac;
const root=resolve(process.env.CENSORATE_TEST_ROOT||'.');
const runtime=process.env.CENSORATE_TEST_ROOT?'bin':'build';
for(const name of ['docs','sample','profiles','local','viewer'])symlinkSync(join(root,name),file(name));
mkdirSync(file('bin'));
for(const name of ['analyze','censorate','censorate-export'])copyFileSync(join(root,runtime,name),file('bin/'+name));
copyFileSync('build/capture-fixture',file('bin/censorate-capture'));
const app=file('bin/censorate');
const options=['--registry','devices.nac.json','--radius','aaa.radius','--issuer',aaa.pin,
  '--controller','mapping.json','--target','target.json','--readback','switch.readback','--readback-issuer',sw.pin];
const env={...process.env,PATH:'/no-programs',CENSORATE_FIXTURE_IDLE:'1'};
const profileName='aruba-cx-6200';
const scope={site:'Lab',interface:'lo','NAS-Identifier':'Lab-SW'};
let seq=0,version=0,active,reported,template,packetCount;
function prepare(name=profileName,segment='30',id='LAB-01',packet=read('sample/printer.pcap')) {
  publish('devices.nac.json',JSON.stringify(registry));
  publish('mapping.json',read(file('profiles/'+name+'.v1.json')));
  const inventory=read(file('profiles/targets/'+name+'.json'));
  publish('target.json',inventory);
  const {target,roles}=JSON.parse(inventory);
  const start=now()-110;
  active={id,port:'Port 8',mac,segment,start,roleValue:roles['Print only']};
  reported={'Acct-Session-Id':id,'NAS-Port-Id':active.port,'Calling-Station-Id':mac,
    'Tunnel-Private-Group-Id':segment,'Acct-Status-Type':'Interim-Update','Filter-Id':'Print only',
    'EAP-Type':'TLS','Cert-Verified':true,'Cert-SHA256':cert,Managed:true,
    'Start-Time':start,'Event-Timestamp':now()-5,'Expires-At':now()+120};
  template={schema:'censorate.readback.v1',...scope,target,targetSha256:sha(inventory)};
  // Rebase only isolated test packets to the synthetic authentication window.
  const bytes=Buffer.from(packet);
  packetCount=0;
  for(let i=24;i<bytes.length;i+=16+bytes.readUInt32LE(i+8)){
    bytes.writeUInt32LE(now()-2,i);
    packetCount++;
  }
  publish('lab.pcap',bytes);
  accounting();
  observe();
}
function accounting(rows=[reported]) {
  const doc={schema:'censorate.radius.v1',...scope,issued:now(),sequence:++seq,sessions:rows};
  publish('aaa.radius',aaa.envelope(JSON.stringify(doc)));
}
function observe(changes={},signer=sw) {
  const doc={...template,issued:now(),sequence:++version,sessions:[active],...changes};
  publish('switch.readback',signer.envelope(JSON.stringify(doc)));
  return doc;
}
const sources=publisher({file,publish,aaa,sw,scope,env,now,inputs:()=>({active,reported,template})});
async function run(action,{ui=false,loss=false,watch=false}={}) {
  const argv=ui?['ui']:['mcp','--live','lo'];
  const flags=watch?[...options.map(x=>x==='aaa.radius'?'trusted.radius':x==='switch.readback'?'observed.readback':x),'--watch']:options;
  const p=spawn(app,[...argv,...flags],{cwd:lab,env:loss?{...env,CENSORATE_FIXTURE_STATS:'1'}:env,
    stdio:['pipe','pipe','inherit'],timeout:90000});
  p.stdin.on('error',error=>{if(error.code!=='EPIPE')throw error});
  const closed=once(p,'close');
  const lines=createInterface({input:p.stdout})[Symbol.asyncIterator]();
  const line=async()=>{const {done,value}=await lines.next();assert(!done,'Unexpected end of output');return value};
  try {
    if(ui){
      assert.match(await line(),/private/);
      return await action(await line());
    }
    let id=0;
    const send=async(method,params={})=>{
      p.stdin.write(JSON.stringify({jsonrpc:'2.0',method,params,id:++id})+'\n');
      return JSON.parse(await line());
    };
    assert.equal((await send('initialize',{protocolVersion:'2025-11-25'})).result.serverInfo.version,'0.15.4');
    p.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
    const call=(name,args={})=>send('tools/call',{name,arguments:args});
    const review=async(args={})=>{
      const {result}=await call('identity_review',args);
      assert(!result.isError,result.content[0].text);
      const data=result.structuredContent;
      assert(!data.enforced && !data.pilot.enforced && !data.pilot.hardwareVerified);
      for(const value of [aaa.pin,sw.pin,cert,active.roleValue,'"plan":','"roleValue":','"targetSha256":'])
        assert(!JSON.stringify(data).includes(value),'Sensitive evidence escaped');
      return data;
    };
    for(let i=0;i<250;i++){
      if((await call('capture_summary')).result.structuredContent.decoded===packetCount)return await action(review,call);
      await wait(10);
    }
    assert.fail('No packets decoded');
  } finally {
    p.stdin.end();
    if(ui)p.kill();
    assert.equal((await closed)[0],0);
  }
}

async function cases(){
  prepare();
  for(const args of [options.slice(0,-2),[...options.slice(0,-1),aaa.pin],
      [...options,'--target','other'],options.slice(6),[...options,'--pcap','lab.pcap']]){
    const r=spawnSync(app,['mcp','--live','lo',...args],{cwd:lab,env,timeout:2500});
    assert.equal(r.status,1);
  }
  assert.equal(spawnSync(app,['mcp','--pcap','lab.pcap',...options],{cwd:lab,env}).status,1);
  await run(async(review,call)=>{
    const data=await review({limit:1}),item=data.items[0];
    assert.equal(data.pilot.status,'aligned',JSON.stringify(data));
    assert.equal(item.controller.role,'Print only');
    assert.equal(item.proposed,'Print only');
    assert.equal(data.nextOffset,1);
    assert.equal((await call('memory_get',{id:item.citation})).result.structuredContent.frame,2);
    const page=await review({offset:1});
    assert.deepEqual(page.pilot,data.pilot);
    assert.equal(page.items[0].reason,'no_session');
    assert(!page.items[0].controller);
    for(const key of ['readback','issuer','controller','path','enforce','role','session'])
      assert.equal((await call('identity_review',{[key]:'other'})).error.code,-32602);
    const blocked=async reason=>{
      const result=await review(),row=result.items[0];
      assert.equal(result.pilot.status,'review',reason);
      assert.equal(row.controller.reason,reason,JSON.stringify(result));
      assert.equal(row.proposed,null);
      assert.equal(row.comparison,'review');
    };
    const original=read(file('switch.readback'));
    const prior={...active,roleValue:'lab-onboarding'};
    observe({sessions:[prior]});
    await blocked('role_mismatch');
    accounting([{...reported,'Filter-Id':'Onboarding'}]);
    const drift=await review();
    assert.equal(drift.pilot.status,'policy_drift');
    assert.equal(drift.pilot.policyDifferences,1);
    assert.equal(drift.items[0].proposed,'Print only');
    accounting();
    publish('switch.readback',original);
    await blocked('rollback');
    observe({sequence:version,sessions:[]});
    await blocked('rollback');
    for(const [changes,reason] of [
      [{issued:now()-30},'feed_stale'],[{issued:now()+60},'feed_stale'],
      [{site:'Other'},'wrong_scope'],
      [{interface:'eth1'},'wrong_scope'],[{'NAS-Identifier':'Other'},'wrong_switch'],
      [{target:{...template.target,software:'9.9'}},'target_mismatch'],[{targetSha256:'c'.repeat(64)},'target_mismatch'],
      [{extra:'forbidden'},'invalid_feed'],[{schema:'censorate.radius.v1'},'invalid_feed'],
      [{sessions:Array(129).fill(active)},'invalid_feed'],[{sessions:[]},'switch_missing'],
      [{sessions:[active,active]},'switch_conflict'],[{sessions:[active,{...active,id:'other',mac:'02:00:00:00:00:33'}]},'switch_conflict']
    ]){
      observe(changes);
      await blocked(reason);
    }
    for(const [key,value] of Object.entries({start:active.start+1,segment:'31',id:'new',port:'Port 9',mac:'02:00:00:00:00:22'})){
      observe({sessions:[{...active,[key]:value}]});
      await blocked('attachment_mismatch');
    }
    for(const [changes,reason] of [[{roleValue:'unknown'},'unmapped_role'],[{start:0},'invalid_feed'],
        [{segment:'4095'},'invalid_feed'],[{extra:'x'},'invalid_feed'],[{roleValue:'a b'},'invalid_feed']]){
      observe({sessions:[{...active,...changes}]});
      await blocked(reason);
    }
    observe({},aaa);
    await blocked('invalid_signature');
    const valid=observe();
    publish('switch.readback',sw.envelope('{"sequence":1,'+JSON.stringify(valid).slice(1)));
    await blocked('invalid_feed');
    publish('switch.readback',sw.envelope(JSON.stringify(valid)+'\0trailing'));
    await blocked('invalid_feed');
    observe();
    chmodSync(file('switch.readback'),0o644);
    await blocked('unavailable');
    rmSync(file('switch.readback'));
    await blocked('unavailable');
    symlinkSync(file('aaa.radius'),file('switch.readback'));
    await blocked('unavailable');
    observe();
    assert.equal((await review()).pilot.status,'aligned');
    accounting([{...reported,'Cert-SHA256':'dc'.repeat(32)}]);
    await blocked('identity_unverified');
    accounting([reported,reported]);
    await blocked('identity_unverified');
    accounting([]);
    const none=await review();
    assert.equal(none.pilot.status,'review');
    assert.equal(none.pilot.unmatchedSwitch,1);
    publish('aaa.radius','bad');
    const missing=await review();
    assert.equal(missing.status,'invalid_signature');
    assert.equal(missing.pilot.status,'review');
    assert.deepEqual(missing.items,[]);
    accounting();
    publish('mapping.json',read(file('mapping.json'))+' ');
    await blocked('profile_changed');
    publish('target.json','{}');
    await blocked('profile_unavailable');
  });
  prepare();
  observe({sessions:[active,{...active,id:'second',port:'Port 11',mac:'02:00:00:00:00:33'}]});
  await run(async review=>{
    const {items,pilot}=await review();
    assert.equal(pilot.status,'review');
    assert.equal(pilot.unmatchedSwitch,1);
    assert.equal(items[0].controller.status,'matched');
  });
  prepare();
  publish('devices.nac.json',JSON.stringify({...registry,rules:[{...registry.rules[0],role:'Office'}]}));
  await run(async review=>{
    const row=(await review()).items[0];
    assert.equal(row.controller.reason,'outside_profile');
    assert.equal(row.proposed,null);
  });
  prepare();
  observe({issued:now()-10});
  await run(async review=>assert.equal((await review()).items[0].controller.reason,'before_accounting'));
  prepare();
  const doc=json(file('target.json'));
  doc.capabilities.restorePriorRole=false;
  publish('target.json',JSON.stringify(doc));
  await run(async review=>{
    const {pilot,items}=await review();
    assert.equal(pilot.compatibility,'blocked');
    assert.equal(items[0].controller.reason,'profile_blocked');
    assert.equal(pilot.issues[0].field,'restorePriorRole');
    assert.equal(items[0].proposed,null);
  });
  prepare();
  await run(async review=>{
    const result=await review();
    assert.equal(result.pilot.status,'review');
    assert.equal(result.items[0].reason,'packet_loss');
  },{loss:true});
  console.log('PASS  Independent pins, expiry, rollback, scope, profile drift, role and attachment conflicts, privacy, loss, citations and pagination');
}
// Reconcile the switch's independently sampled OpenFlow actions to actual
// packet bytes. Identity, export times and keys remain synthetic throughout.
async function switchLab(){
  const records=[];
  for(const [name,fixture] of Object.entries(json('lab/controllers.json'))){
    const dir=join('build/controller-lab',name);
    const result=json(join(dir,'results.json'));
    const rules=json(join(dir,'rules.json'));
    const pcap=read(join(dir,'services.pcap'));
    assert.equal(result.mode,'private-ovs');
    assert(!result.hardwareVerified && !result.siteEnforcement);
    const packets=[];
    for(let i=24;i<pcap.length;){
      const end=i+16+pcap.readUInt32LE(i+8);
      packets.push(pcap.subarray(i,end));
      i=end;
    }
    assert.equal(packets.length,result.frames);
    // Model the last acknowledged role independently of the switch. Lost
    // replies and rejected restores must leave this side unchanged.
    const sessions=new Map(),checkpoints=new Map();
    let withdrawn=false;
    for(const e of result.transactions){
      if(e.action==='withdraw')withdrawn=true;
      if((e.action==='authentication' && e.result==='Access-Accept') ||
         (e.action==='authorization' && e.result==='CoA-ACK')){
        assert.equal(e.attribute,fixture.attribute);
        const role=fixture.provisioned[e.value];
        assert(role);
        sessions.set(e.session,role);
      }
      if(e.action==='readback')
        checkpoints.set(e.phase,{id:e.session,accounted:sessions.get(e.session),withdrawn});
    }
    const stages=result.trials.filter(t=>t.switch.cookie===101);
    assert.equal(stages.length,10);
    for(const stage of stages){
      const rows=rules.filter(r=>r.phase===stage.phase);
      assert(rows.length);
      assert(['output:20','drop'].includes(stage.switch.action));
      const actual=stage.switch.action==='output:20'?'Print only':'Onboarding';
      assert(rows.every(r=>r.actions[101]===stage.switch.action && r.role===actual));
      assert.equal(stage.switch.after,stage.switch.before+1);
      const checkpoint=checkpoints.get(stage.phase);
      assert.equal(checkpoint.id,stage.session);
      assert.equal(checkpoint.withdrawn,['withdrawn','complete'].includes(stage.phase));
      prepare(name,'untagged',stage.session,Buffer.concat([pcap.subarray(0,24),packets[stage.frame-1]]));
      if(checkpoint.withdrawn)
        publish('devices.nac.json',JSON.stringify({...registry,version:2,rules:[]}));
      const value=Object.keys(fixture.provisioned).find(k=>fixture.provisioned[k]===actual);
      sources.send({accounting:{'Filter-Id':checkpoint.accounted},sw:{roleValue:value}});
      await run(async(review,call)=>{
        const data=await review(),row=data.items[0];
        const conflict=['lost-reply','rollback-alert'].includes(stage.phase);
        const expected=conflict||checkpoint.withdrawn?'review':actual==='Print only'?'aligned':'policy_drift';
        assert.equal(data.pilot.status,expected,JSON.stringify(data));
        assert.equal(row.controller.reason,conflict?'role_mismatch':checkpoint.withdrawn?'policy_unresolved':'role_confirmed');
        assert.equal(row.controller.role,actual);
        assert.equal(row.current,checkpoint.accounted);
        assert.equal(row.proposed,expected==='review'?null:'Print only');
        assert.equal(row.session,stage.session);
        const packet=(await call('memory_get',{id:row.citation})).result.structuredContent;
        assert.equal(packet.frame,1);
        records.push({profile:name,phase:stage.phase,sourceFrame:stage.frame,session:stage.session,
          accounting:row.current,readback:row.controller.role,policy:row.proposed,status:data.pilot.status,
          reason:row.controller.reason});
      },{watch:true});
    }
    console.log('PASS  '+name+' · 10 switch stages · 3 aligned, 3 policy differences, 2 role conflicts, 2 withdrawn-policy reviews');
  }
  writeFileSync('build/pilot-review.json',JSON.stringify({schema:'censorate.pilot-lab.v1',
    source:'Private Open vSwitch recordings with synthetic identity and rebased timestamps',
    accounting:'Synthetic last acknowledged role from Access-Accept or CoA-ACK, independent of switch state',
    policy:'Print only until the lab withdraws the rule',
    hardwareVerified:false,enforced:false,records},null,2)+'\n');
}

async function browser(){
  const require=createRequire(import.meta.url);
  // Reuse an installed Playwright or the driver in the pinned test environment.
  let chromium;
  try{({chromium}=require('playwright'))}
  catch(error){
    if(error.code!=='MODULE_NOT_FOUND')throw error;
    const {readdirSync}=require('node:fs');
    const lib='build/checks/lib',py=readdirSync(lib).find(s=>s.startsWith('python'));
    ({chromium}=require(resolve(lib,py,'site-packages/playwright/driver/package')));
  }
  const instance=await chromium.launch({executablePath:process.env.CHROMIUM||'/usr/bin/chromium'});
  const page=await instance.newPage({viewport:{width:1380,height:980}});
  page.setDefaultTimeout(15000);
  const errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  prepare();
  try {
    await run(async review=>{
      await run(async url=>{
        await page.goto(url);
        await page.waitForFunction(()=>!document.querySelector('#refresh').disabled);
        const label=await page.locator('#device').evaluate(e=>[...e.options].find(o=>o.text.split(' ')[0]==='lo').text);
        await page.selectOption('#device',{label});
        await page.click('#toggle');
        await page.waitForFunction(()=>active?.total===3);
        const ready=()=>page.waitForFunction(()=>!nacState.busy && nacState.report!==null);
        accounting();
        observe();
        await page.click('#devices');
        await ready();
        await page.click('[data-pane=sessions]');
        await ready();
        const check=async(expected,name)=>{
          const data=await review();
          const ui=await page.evaluate(()=>nacState.report.review);
          assert.deepEqual(ui.pilot,data.pilot);
          assert.deepEqual(ui.items[0].controller,data.items[0].controller);
          assert.equal(ui.items[0].proposed,data.items[0].proposed);
          assert((await page.innerText('#pilotStatus')).includes(expected));
          assert.equal(await page.locator('#nacDetail').evaluate(d=>d.scrollWidth>d.clientWidth),false);
          if(name)await page.screenshot({path:'build/pilot-'+name+'.png'});
        };
        const refresh=async()=>{await page.click('#nacRefresh');await ready()};
        await check('Evidence aligned','aligned');
        observe({sessions:[{...active,roleValue:'lab-onboarding'}]});
        await refresh();
        await check('switch and RADIUS disagree','conflict');
        accounting([{...reported,'Filter-Id':'Onboarding'}]);
        await refresh();
        await check('Policy differs','drift');
        await page.setViewportSize({width:390,height:840});
        await check('Policy differs','mobile');
        observe({issued:now()-31});
        await refresh();
        await check('expired or is dated','stale');
        const old=now()-12;
        accounting([{...reported,'Event-Timestamp':old-1}]);
        observe({issued:old});
        await refresh();
        // Within one process an older issued time is itself a rollback.
        await check('sequence went backwards');
        accounting();
        observe();
        await refresh();
        await check('Evidence aligned');
        await page.click('#nacList button:nth-child(2)');
        assert(!(await page.innerText('#pilotStatus')).includes('Evidence aligned'));
        assert.deepEqual(errors,[]);
      },{ui:true});
    });
    // The switch reading expires first even though accounting is still fresh.
    prepare();
    await run(async url=>{
      await page.goto(url);
      await page.waitForFunction(()=>!document.querySelector('#refresh').disabled);
      const label=await page.locator('#device').evaluate(e=>[...e.options].find(o=>o.text.split(' ')[0]==='lo').text);
      await page.selectOption('#device',{label});
      await page.click('#toggle');
      await page.waitForFunction(()=>active?.total===3);
      const old=now()-22;
      accounting([{...reported,'Event-Timestamp':old-2}]);
      observe({issued:old});
      await page.click('#devices');
      await page.waitForFunction(()=>!nacState.busy && nacState.report!==null);
      await page.click('[data-pane=sessions]');
      await page.waitForSelector('#pilotStatus');
      assert.equal(await page.evaluate(()=>nacState.validUntil),(old+30)*1000);
      await page.waitForFunction(()=>!nacState.report.review && !document.querySelector('#pilotStatus'));
      assert.match(await page.innerText('#nacNotice'),/expired/);
    },{ui:true});
    prepare();
    await watchView({page,run,sources});
    assert.deepEqual(errors,[]);
  } finally {await instance.close()}
  console.log('PASS  Native MCP and WASI session report parity, signed refresh, stale and conflicting state, desktop and mobile');
}

async function identityAdapter(){
  prepare();
  const auth=issuer(),accountingSource=issuer();
  publish('trust',JSON.stringify({schema:'censorate.identity-trust.v1',...scope,
    authentication:auth.pin,accounting:accountingSource.pin,publisher:aaa.pin}));
  // Start a clean v2 stream. The fixture normally seeds a legacy v1 publication.
  rmSync(file('aaa.radius'));
  active.start=now()-7;
  const project=revoked=>{
    const docs=sources.stage({
      auth:revoked?{status:'revoked',managed:false,fingerprint:null}:{},
      accounting:{'Acct-Status-Type':revoked?'Interim-Update':'Start','Start-Time':active.start,
        'Event-Timestamp':revoked?now():active.start}
    });
    publish('auth',auth.envelope(JSON.stringify(docs.auth)));
    publish('accounting',accountingSource.envelope(JSON.stringify(docs.accounting)));
    const r=spawnSync(resolve('build/censorate-identity'),['radius.pem','trust','auth','accounting','aaa.radius'],
      {cwd:lab,env,timeout:5000});
    assert.equal(r.status,0,r.stderr.toString());
    observe();
  };
  project(false);
  await run(async review=>{
    const item=(await review()).items[0];
    assert(item.verified && item.reason==='role_matches' && item.proposed==='Print only',JSON.stringify(item));
    project(true);
    const blocked=(await review()).items[0];
    assert(!blocked.verified && blocked.reason==='certificate_revoked' && blocked.proposed===null,JSON.stringify(blocked));
  });
  console.log('PASS  Authenticated publisher to packet MCP, controller readback, credential redaction and revocation');
}
async function readbackAdapter(){
  prepare();
  rmSync(file('switch.readback'));
  const observer=issuer();
  publish('trust',JSON.stringify({schema:'censorate.readback-trust.v1',...scope,
    observer:observer.pin,identity:aaa.pin,publisher:sw.pin,targetSha256:template.targetSha256}));
  const project=(sessions,issued=now())=>{
    const observation={schema:'censorate.switch.v1',...scope,issued,sequence:++version,target:template.target,sessions};
    publish('observation',observer.envelope(JSON.stringify(observation)));
    const r=spawnSync(resolve('build/censorate-readback'),['switch.pem','trust','mapping.json','target.json',
      'observation','switch.readback'],{cwd:lab,env,timeout:5000});
    assert.equal(r.status,0,r.stderr.toString());
  };
  project([active],now()-10);
  await run(async review=>{
    for(const [sessions,reason] of [
      [null,'before_accounting'],[[],'switch_missing'],[[{...active,port:'Port 9'}],'attachment_mismatch'],
      [[{...active,start:active.start+1}],'attachment_mismatch'],
      [[{...active,roleValue:'lab-onboarding'}],'role_mismatch'],[[active],'role_confirmed']
    ]){
      if(sessions)project(sessions);
      const data=await review(),row=data.items[0];
      assert.equal(row.controller.reason,reason,JSON.stringify(row));
      assert.equal(row.proposed,reason==='role_confirmed'?'Print only':null);
      assert.equal(data.pilot.status,reason==='role_confirmed'?'aligned':'review');
    }
  });
  console.log('PASS  Independent readback to packet MCP, older, missing, moved and conflicting observations withhold proposals');
}
try {
  if(process.argv.includes('--readback'))await readbackAdapter();
  else if(process.argv.includes('--identity'))await identityAdapter();
  else {
    await cases();
    prepare();
    await watchCases({sources,run,now,file,publish,cert});
    if(process.argv.includes('--lab'))await switchLab();
    if(process.argv.includes('--browser'))await browser();
  }
} finally {
  rmSync(lab,{recursive:true,force:true});
}
