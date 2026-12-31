// Synthetic source keys and isolated local inputs only. Never use a host NIC.
import assert from 'node:assert/strict';
import test from 'node:test';
import {spawnSync,spawn} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {createRequire} from 'node:module';
import {createPrivateKey,createPublicKey,sign,verify} from 'node:crypto';
import {readFileSync,statSync,chmodSync,rmSync,symlinkSync,readdirSync,mkdirSync,copyFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {fixture} from '../lab/inventory.mjs';
import {now,save,json} from '../lab/approval_sources.mjs';

process.umask(0o077);
const read=file=>readFileSync(file,'utf8');
const registry=json('sample/printer.nac.json');
const [asset]=registry.assets;
const other={id:'b'.repeat(32),mac:'02:00:00:00:00:22'};
function setup(t,reg=registry){
  const x=fixture(reg);
  t.after(x.close);
  const envelope=(kind,doc)=>{
    const body=typeof doc==='string'?doc:JSON.stringify(doc);
    const key=createPrivateKey(read(x.file(kind+'.pem')));
    return sign(null,Buffer.from(body),key).toString('hex')+'\n'+body;
  };
  x.publish('inventory');x.publish('posture');
  return {...x,envelope};
}
const mcp=['mcp','--pcap','sample/printer.pcap'];
const start={id:1,method:'initialize',params:{protocolVersion:'2025-11-25'}};
const initialized={method:'notifications/initialized'};
const rpc=msg=>JSON.stringify({jsonrpc:'2.0',...msg})+'\n';
async function withSession(x,action,live=false){
  const root=x.file('.');
  if(live){
    mkdirSync(x.file('bin'));
    for(const dir of ['local','viewer','sample','docs','profiles'])symlinkSync(resolve(dir),x.file(dir));
    for(const tool of ['analyze','censorate'])copyFileSync('build/'+tool,x.file('bin/'+tool));
    // Only this fixture opens lab.pcap. There is no production capture helper here.
    copyFileSync('build/capture-fixture',x.file('bin/censorate-capture'));
    copyFileSync('sample/printer.pcap',x.file('lab.pcap'));
  }
  const args=live?['mcp','--live','lo']:mcp;
  const proc=spawn(live?'bin/censorate':'build/censorate',[...args,...x.args],{
    timeout:30000,cwd:live?root:undefined,env:{...process.env,PATH:'/no-programs',CENSORATE_FIXTURE_IDLE:'1'}});
  const closed=once(proc,'close'),lines=createInterface({input:proc.stdout})[Symbol.asyncIterator]();
  let id=1;
  try{
    proc.stdin.write(rpc(start)+rpc(initialized));
    assert.equal(JSON.parse((await lines.next()).value).id,1);
    const call=async(name,args={})=>{
      proc.stdin.write(rpc({method:'tools/call',id:++id,params:{name,arguments:args}}));
      const reply=JSON.parse((await lines.next()).value);
      assert.equal(reply.id,id);
      return reply;
    };
    const review=async(args={})=>{
      const {result}=await call('inventory_review',args);
      assert(result.structuredContent,JSON.stringify(result));
      const data=result.structuredContent;
      assert.equal(data.identityVerified,false);
      assert.equal(data.enforced,false);
      assert(!JSON.stringify(data).includes(x.trust.inventory.issuer));
      return data;
    };
    await action(review,call);
  }finally{proc.stdin.end();assert.equal((await closed)[0],0)}
}

test('standalone publisher checks both closed contracts and preserves the signed output across restarts',t=>{
  const {file,trust,doc,publish}=setup(t);
  for(const kind of ['inventory','posture']){
    const output=file(kind),before=read(output);
    assert.equal(statSync(output).mode&0o777,0o600);
    const key=createPublicKey({format:'jwk',key:{kty:'OKP',crv:'Ed25519',
      x:Buffer.from(trust[kind].issuer,'hex').toString('base64url')}});
    assert(verify(null,Buffer.from(before.slice(129)),key,Buffer.from(before.slice(0,128),'hex')));
    const valid=doc(kind,2),[row]=valid.assets;
    const reject=body=>{
      assert.throws(()=>publish(kind,body),e=>e.status===1 && !e.stdout.length &&
        !e.stderr.toString().includes('sensitive-example'));
      assert.equal(read(output),before);
    };
    for(const bad of [{sequence:0},{sequence:1,assets:[]},{sequence:1.5},{issued:now()+20},
      {issued:now()-10,expires:now()},{expires:now()+86401},{source:'Other'},{site:'Other'},
      {schema:'other'},{credentials:'sensitive-example'},{assets:Array(513).fill(row)},
      {assets:[row,{...row,mac:other.mac}]},{assets:[row,{...row,id:other.id}]},
      ...[{id:'123'},{mac:'ff:ff:ff:ff:ff:ff'},{verified:true},{role:'Permit'},
        ...(kind==='inventory'?[{lifecycle:'deleted'}]:[{compliance:'ok'},{management:'unmanaged'}])]
        .map(change=>({assets:[{...row,...change}]}))])reject({...valid,...bad});
    reject('{"sequence":2,'+JSON.stringify(valid).slice(1));
    reject(doc(kind==='inventory'?'posture':'inventory',2));
    chmodSync(file(kind+'.pem'),0o644);reject(valid);chmodSync(file(kind+'.pem'),0o600);
    assert.deepEqual(JSON.parse(publish(kind,{...valid,assets:[]}).slice(129)).assets,[]);
    save(output,read(output)+' ');
    assert.throws(()=>publish(kind,doc(kind,3)));
  }
});

test('packet MCP preserves manual ownership, registration and login boundaries',async t=>{
  const x=setup(t);
  const initial=read(x.file('registry'));
  await withSession(x,async(review,call)=>{
    const data=await review(),[row]=data.items;
    assert.deepEqual([row.binding,row.management,row.compliance],['matched','managed','compliant']);
    assert.equal(row.citation,data.captureId+'#2');
    assert.equal((await call('memory_get',{id:row.citation})).result.structuredContent.frame,2);
    assert((await call('identity_review')).result.isError);
    const sender=(await call('device_list')).result.structuredContent.items[0];
    assert.equal(sender.decision.reason,'session_required');
    for(const arg of [{file:'path'},{limit:101},{issuer:other.id},{role:'grant'},{approve:true},{offset:-1}])
      assert.equal((await call('inventory_review',arg)).error.code,-32602);
    const posture=x.doc('posture',2),[report]=posture.assets;
    const replace=(seq,change)=>x.publish('posture',x.doc('posture',seq,{assets:[{...report,...change}]}));
    replace(2,{compliance:'noncompliant'});
    assert.equal((await review()).items[0].compliance,'noncompliant');
    replace(3,{management:'unmanaged',compliance:'unknown'});
    assert.equal((await review()).items[0].management,'unmanaged');
    replace(4,{mac:other.mac});
    const conflict=(await review()).items[0];
    assert.deepEqual([conflict.binding,conflict.compliance,conflict.citation],['binding_conflict','unknown',null]);
    replace(5,{id:other.id});
    const swapped=await review();
    assert.equal(swapped.total,2);
    assert(swapped.items.every(r=>r.binding==='binding_conflict' && r.compliance==='unknown'));
    replace(6,{});
    const registered=x.doc('inventory',2).assets[0];
    x.publish('inventory',x.doc('inventory',2,{assets:[{...registered,lifecycle:'retired'}]}));
    assert.equal((await review()).items[0].binding,'lifecycle_conflict');
    x.publish('inventory',x.doc('inventory',3,{assets:[{...other,lifecycle:'active'}]}));
    const page=await review({limit:1});
    assert.equal(page.total,2);
    assert.equal(page.nextOffset,1);
    assert.equal(page.items[0].binding,'inventory_missing');
    assert.equal((await review({offset:1})).items[0].binding,'unregistered');
    assert.equal(read(x.file('registry')),initial);
    save(x.file('registry'),{...registry,version:2});
    assert((await call('inventory_review')).result.isError);
  });
});

test('live-mode packet fixture refreshes posture while the same sender stays in the window',async t=>{
  const x=setup(t);
  await withSession(x,async review=>{
    let data=await review();
    for(let i=0;i<80 && !data.items[0].citation;i++){
      await new Promise(resolve=>setTimeout(resolve,50));
      data=await review();
    }
    assert.equal(data.source,'live');
    assert.equal(data.items[0].citation,data.captureId+'#2');
    assert.equal(data.items[0].compliance,'compliant');
    const next=x.doc('posture',2);
    next.assets[0].compliance='noncompliant';
    x.publish('posture',next);
    const [row]=(await review()).items;
    assert.equal(row.citation,data.items[0].citation);
    assert.equal(row.compliance,'noncompliant');
  },true);
});

test('withdrawal, signature, expiry, scope and sequence failures remove posture without inventing a verdict',async t=>{
  const x=setup(t),path=x.file('posture');
  const original=read(path);
  await withSession(x,async review=>{
    const check=async status=>{
      const data=await review();
      assert.equal(data.sources.posture.status,status,JSON.stringify(data));
      if(status!=='ready')assert.equal(data.items[0].compliance,'unknown');
    };
    await check('ready');
    for(const input of [original+' ',read(x.file('inventory')),original.slice(129)]){
      save(path,input);await check('invalid_signature');
    }
    const send=(seq,change)=>save(path,x.envelope('posture',x.doc('posture',seq,change)));
    send(2,{extra:true});await check('invalid_feed');
    send(2,{source:'Wrong'});await check('wrong_scope');
    send(2,{site:'Other'});await check('wrong_scope');
    send(2,{issued:now()+5});await check('future');
    send(2,{assets:[]});await check('ready');
    assert.equal((await review()).items[0].postureReported,false);
    send(2,{});await check('rollback');
    save(path,original);await check('rollback');
    send(3,{});await check('ready');
    send(4,{issued:now()-1,expires:now()});await check('expired');
    send(3,{});await check('rollback');
    rmSync(path);await check('unavailable');
    symlinkSync('inventory',path);await check('unavailable');
  });
});

test('separate source pins, explicit files and unambiguous registrations are mandatory',async t=>{
  const x=setup(t);
  const refuse=args=>assert.equal(spawnSync('build/censorate',args,{timeout:5000,encoding:'utf8'}).status,1);
  refuse([...mcp,...x.args.slice(0,-2)]);
  refuse(['mcp',...x.args]);
  refuse([...mcp,...x.args,...x.args.slice(-2)]);
  refuse(['ui',...x.args,'--radius',x.file('inventory'),'--issuer',x.trust.inventory.issuer]);
  save(x.file('trust'),{...x.trust,inventory:x.trust.posture});
  refuse([...mcp,...x.args]);
  save(x.file('trust'),x.trust);
  for(const [assets,expected] of [
    [[{...asset,retired:true}],'lifecycle_conflict'],
    [[asset,{...asset,id:other.id}],'binding_conflict'],
    [[{...asset,site:'Other'}],'unregistered']]){
    save(x.file('registry'),{...registry,assets});
    await withSession(x,async review=>{
      const row=(await review()).items[0];
      assert.deepEqual([row.binding,row.compliance,row.citation],[expected,'unknown',null]);
    });
  }
});

test('interactive lab switches observations without changing registration',async()=>{
  const demo=spawn(process.execPath,['lab/inventory.mjs','--demo'],{timeout:30000});
  const closed=once(demo,'close'),lines=createInterface({input:demo.stdout})[Symbol.asyncIterator]();
  const next=async()=>{const line=await lines.next();assert(!line.done);return line.value};
  try{
    let line;
    do{line=await next()}while(!line.startsWith('http://'));
    const url=new URL(line);
    assert.equal(url.hostname,'127.0.0.1');
    const read=async()=>await (await fetch(url.origin+'/inventory',{method:'POST',
      headers:{Origin:url.origin,'X-Censorate-Key':url.hash.slice(1)}})).json();
    const initial=await read();
    assert.equal(initial.items[0].compliance,'compliant');
    for(const [scenario,binding,compliance] of [
      ['noncompliant','matched','noncompliant'],['retired','lifecycle_conflict','unknown'],
      ['mismatch','binding_conflict','unknown'],['withdraw','matched','unknown'],['compliant','matched','compliant']]){
      demo.stdin.write(scenario+'\n');
      assert((await next()).startsWith('Published '+scenario+' '));
      const {items:[row],version}=await read();
      assert.equal(initial.version,version);
      assert.equal(row.manual,'active');
      assert.deepEqual([row.binding,row.compliance],[binding,compliance]);
    }
  }finally{demo.stdin.end('quit\n');assert.equal((await closed)[0],0)}
});

test('private TUI agrees with MCP, follows the cited sender and clears expired evidence',async t=>{
  const x=setup(t),require=createRequire(import.meta.url);
  let chromium;
  try{({chromium}=require('playwright'))}
  catch(error){
    if(error.code!=='MODULE_NOT_FOUND')throw error;
    const lib='build/checks/lib',py=readdirSync(lib).find(s=>s.startsWith('python'));
    ({chromium}=require(resolve(lib,py,'site-packages/playwright/driver/package')));
  }
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM||'/usr/bin/chromium'});
  const proc=spawn('build/censorate',['ui',...x.args],{timeout:90000});
  const done=once(proc,'close'),lines=createInterface({input:proc.stdout})[Symbol.asyncIterator]();
  const page=await browser.newPage({viewport:{width:1360,height:920}});
  const errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  try{
    await lines.next();
    const url=new URL((await lines.next()).value.trim());
    assert.equal(url.hostname,'127.0.0.1');
    const request={method:'POST',headers:{Origin:url.origin,'X-Censorate-Key':url.hash.slice(1)}};
    const route=url.origin+'/inventory';
    assert.equal((await fetch(route,{method:'POST'})).status,403);
    assert.equal((await fetch(route,{...request,body:'{}'})).status,400);
    const direct=await (await fetch(route,request)).json();
    await withSession(x,async review=>{
      const data=await review();
      assert.deepEqual(data.sources,direct.sources);
      assert.deepEqual(data.items.map(({citation,...r})=>r),direct.items);
    });
    await page.goto(url.href);
    await page.waitForFunction(()=>!$('refresh').disabled);
    await page.setInputFiles('#file','sample/printer.pcap');
    await page.waitForFunction(()=>capture?.name==='printer.pcap');
    const click=async id=>{await page.click('#'+id);await page.waitForFunction(()=>!nacState.busy)};
    await click('devices');await click('postureTab');
    const detail=()=>page.innerText('#nacDetail');
    assert.match(await detail(),/compliant/);
    assert.match(await detail(),/Device manager/i);
    for(const id of ['nacAdd','changeSite','nacImport','nacExport'])
      assert.equal(await page.isVisible('#'+id),false);
    assert.match(await detail(),/Sender packet #2/);
    if(process.env.INVENTORY_SCREENSHOTS)await page.screenshot({path:process.env.INVENTORY_SCREENSHOTS+'/matched.png'});
    await page.click('#postureFrame');
    assert.equal(await page.evaluate(()=>current.id),2);
    const doc=x.doc('posture',2);doc.assets[0].mac=other.mac;
    x.publish('posture',doc);
    await click('devices');await click('postureTab');
    assert.match(await detail(),/conflicts/);
    assert.equal(await page.locator('#postureFrame').count(),0);
    if(process.env.INVENTORY_SCREENSHOTS)await page.screenshot({path:process.env.INVENTORY_SCREENSHOTS+'/conflict.png'});
    await page.setViewportSize({width:390,height:860});
    assert(await page.evaluate(()=>$('nac').scrollWidth<=$('nac').clientWidth+1));
    x.publish('posture',x.doc('posture',3,{expires:now()+5}));
    await click('nacRefresh');
    assert.match(await detail(),/compliant/);
    await page.waitForFunction(()=>!nacState.posture && $('nacNotice').textContent.includes('expired'));
    assert(!/compliant/.test(await detail()));
    await click('nacRefresh');
    assert.match(await detail(),/expired/);
    assert.deepEqual(errors,[]);
  }finally{proc.kill();await done;await browser.close()}
});
