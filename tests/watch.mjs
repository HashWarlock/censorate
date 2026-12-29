// Generated keys, a synthetic admission record and a private fixture helper.
// Exercise the actual Linux publishers, including the installed payload.
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {chmodSync,readFileSync,statSync,writeFileSync,symlinkSync,rmSync} from 'node:fs';
import {once} from 'node:events';
import {setTimeout as wait} from 'node:timers/promises';

const read=f=>readFileSync(f,'utf8');
const revoked={status:'revoked',fingerprint:null,managed:false};
const events=data=>data.watch.events.map(e=>e.kind);
export function publisher({file,publish,aaa,sw,scope,env,now,inputs}){
  const options={cwd:file('.'),env,encoding:'utf8'};
  const exe=file('bin/censorate-export');
  const radius=['radius','radius.pem','lab.auth.json','lab.accounting.json','trusted.radius'];
  const readback=['readback','switch.pem','lab.switch.json','target.json','observed.readback'];
  const cli=(args,success=true)=>{
    const r=spawnSync(exe,args,{...options,timeout:5000});
    assert.equal(r.status,success?0:1,args[0]+' '+r.stderr);
    return r.stdout.trim();
  };
  for(const [name,key] of [['radius.pem',aaa],['switch.pem',sw]]){
    publish(name,key.pem);
    assert.equal(cli(['pin',name]),key.pin);
  }
  let sequence=0;
  function stage({auth={},accounting={},sw={},issued=now(),empty=false,noClaim=false}={}){
    const {active,reported,template}=inputs();
    const {id,port,mac,segment,start}=active;
    const {Managed,'EAP-Type':eap,'Cert-SHA256':fingerprint,'Cert-Verified':verified,...row}=reported;
    assert.equal(eap,'TLS');
    assert(verified);
    const base={...scope,sequence:++sequence,issued};
    const claim={id,port,mac,segment,start,status:'verified',managed:Managed,fingerprint,expires:issued+75,...auth};
    const records={
      auth:{schema:'censorate.auth.v1',...base,sessions:empty||noClaim?[]:[claim]},
      accounting:{schema:'censorate.accounting.v1',...base,sessions:empty?[]:[{...row,...accounting}]},
      switch:{schema:'censorate.switch.v1',...base,target:{...template.target},sessions:empty?[]:[{...active,...sw}]}
    };
    for(const [name,doc] of Object.entries(records))publish('lab.'+name+'.json',JSON.stringify(doc));
    return records;
  }
  function send(args){
    const docs=stage(args);
    cli(radius);
    cli(readback);
    return docs;
  }
  async function watch(action){
    const children=[radius,readback].map(args=>spawn(exe,[...args,'--watch'],{...options,stdio:'ignore'}));
    const done=children.map(child=>once(child,'close'));
    try{await action()}
    finally{
      for(const child of children)child.kill();
      for(const result of await Promise.all(done))assert.equal(result[1],'SIGTERM');
    }
  }
  const latest=name=>JSON.parse(read(file(name)).slice(129));
  return {send,stage,cli,watch,radius,readback,latest};
}

export async function watchCases({sources,run,now,file,publish,cert}){
  const {send,stage,cli,radius,readback,latest}=sources;
  const doc=send(),signed=()=>read(file('trusted.radius'));
  const first=signed();
  assert.equal(latest('trusted.radius').schema,'censorate.radius.v2');
  assert.equal(latest('trusted.radius').sessions[0]['Expires-At'],doc.auth.sessions[0].expires);
  assert.equal(statSync(file('trusted.radius')).mode&0o777,0o600);
  assert.equal(statSync(file('observed.readback')).mode&0o777,0o600);
  cli(radius);
  assert.equal(first,signed());
  for(const kind of ['scope','duplicate','unknown','spoof','mixed','corrupt','permissions','stale','future','reused','certificate','oversize']){
    const d=stage();
    const write=(name,data)=>publish('lab.'+name+'.json',JSON.stringify(data));
    switch(kind){
      case 'scope': write('auth',{...d.auth,site:'Elsewhere'});break;
      case 'duplicate': write('auth',{...d.auth,sessions:d.auth.sessions.concat(d.auth.sessions)});break;
      case 'unknown': write('auth',{...d.auth,secret:'x'});break;
      case 'spoof': d.accounting.sessions[0]['Cert-Verified']=true;write('accounting',d.accounting);break;
      case 'mixed': write('accounting',{...d.accounting,sequence:42});break;
      case 'corrupt': publish('lab.auth.json','{"site":"Lab",'+JSON.stringify(d.auth).slice(1));break;
      case 'permissions': chmodSync(file('lab.auth.json'),0o644);break;
      case 'stale': stage({issued:now()-30,accounting:{'Event-Timestamp':now()-33}});break;
      case 'future': stage({issued:now()+60});break;
      case 'reused':
        write('auth',doc.auth);doc.accounting.sessions[0]['Filter-Id']='Onboarding';write('accounting',doc.accounting);break;
      case 'certificate': d.auth.sessions[0].status='revoked';write('auth',d.auth);break;
      case 'oversize': publish('lab.auth.json',' '.repeat(262145));break;
    }
    cli(radius,false);
    assert.equal(first,signed(),kind);
  }
  let bad=stage();
  bad.switch.target.software='other';
  publish('lab.switch.json',JSON.stringify(bad.switch));
  cli(readback,false);
  stage();
  chmodSync(file('radius.pem'),0o640);
  cli(radius,false);
  chmodSync(file('radius.pem'),0o600);
  cli(['radius','switch.pem',...radius.slice(2)],false);
  symlinkSync('trusted.radius',file('alias'));
  cli([...radius.slice(0,-1),'alias'],false);
  rmSync(file('alias'));
  assert.equal(first,signed());
  console.log('PASS  Exporter permissions, distinct scoped sources, atomic replacement, duplicate fields, stale and mixed collections, signing and output protection');

  send();
  await run(async(review,call)=>{
    const records=[];
    const check=async(name,reason,allowed=false)=>{
      const r=await review(),row=r.items[0];
      assert.equal(row.reason,reason,name+' '+JSON.stringify(r));
      assert.equal(row.proposed,allowed?'Print only':null);
      assert.equal(r.pilot.status,allowed?'aligned':'review');
      assert(!JSON.stringify(r).includes(cert));
      records.push({name,session:row.session,reason,sequence:r.sequence,readback:r.pilot.readback,
        proposed:row.proposed,verified:row.verified,frame:row.frame,status:r.pilot.status});
      return r;
    };
    const start=await check('Active','role_matches',true);
    assert.equal(start.watch.intervalSeconds,1);
    assert.equal((await call('identity_review',{watch:true})).error.code,-32602);
    send({auth:{expires:now()+110},accounting:{'Event-Timestamp':now()}});
    let renewed=await check('Renewed','role_matches',true);
    assert(events(renewed).includes('renewed'));
    const same=await review();
    assert.deepEqual(same.watch.events,renewed.watch.events);
    assert(same.watch.samples>renewed.watch.samples);
    send({sw:{roleValue:'lab-onboarding'}});
    assert(events(await check('Switch role changed','readback_required')).includes('role_mismatch'));
    send({noClaim:true});
    await check('No authentication','unverified_auth');
    for(const auth of [{port:'Port 7'},{start:now()-100},{mac:'02:00:00:00:00:44'},{segment:'31'},{id:'other'}]){
      send({auth});
      await check('Unmatched '+Object.keys(auth)[0],'unverified_auth');
    }
    send({auth:{expires:now()-1}});
    await check('Expired authentication','session_expired');
    send({accounting:{'Event-Timestamp':now()-93}});
    await check('Stale accounting','session_stale');
    send();
    await check('Sources current','role_matches',true);
    // Neither the MCP client nor the viewer issues a query during revocation.
    send({auth:revoked});
    assert(!signed().includes(cert));
    await wait(2300);
    send();
    const blocked=await check('Revocation between calls','certificate_revoked');
    assert(events(blocked).includes('certificate_revoked'));
    assert(blocked.watch.samples>=same.watch.samples+2);
    const newStart=now()-20;
    const join={accounting:{'Start-Time':newStart},sw:{start:newStart},auth:{start:newStart}};
    send(join);
    await check('New session','role_matches',true);
    const port='Port 19';
    const moved={accounting:{...join.accounting,'NAS-Port-Id':port},auth:{...join.auth,port},sw:{...join.sw,port}};
    send(moved);
    assert(events(await check('Port changed in place','session_moved')).includes('session_moved'));
    send({empty:true});
    const empty=await review();
    assert(events(empty).includes('session_absent'));
    assert(empty.items.every(x=>!x.verified && x.proposed===null));
    send(join);
    await check('Old binding returns','session_moved');
    const fresh={auth:{start:newStart+2,port},accounting:{'Start-Time':newStart+2,'NAS-Port-Id':port},sw:{start:newStart+2,port}};
    send(fresh);
    await check('Fresh join on new port','role_matches',true);
    send({...fresh,accounting:{...fresh.accounting,'Acct-Status-Type':'Stop'}});
    await check('Stopped','session_stopped');
    send(fresh);
    await check('Late update after stop','session_stopped');
    send();
    await check('Earlier start','session_rollback');
    writeFileSync('build/watch-review.json',JSON.stringify({schema:'censorate.watch-lab.v1',
      source:'Private Linux fixture, synthetic admission and rebased FTLC packet times',enforced:false,
      hardwareVerified:false,records},null,2)+'\n');
  },{watch:true});

  send();
  await run(async review=>{
    assert.equal((await review()).pilot.status,'aligned');
    await sources.watch(async()=>{
      const until=async predicate=>{
        for(let i=0;i<45;i++){const data=await review();if(predicate(data))return data;await wait(100)}
        assert.fail('Export did not update');
      };
      stage({auth:revoked});
      const r=await until(r=>r.items[0]?.reason==='certificate_revoked');
      assert.equal(r.items[0].proposed,null);
      const id='LAB-next';
      stage({auth:{id},accounting:{'Acct-Session-Id':id},sw:{id}});
      await until(r=>r.items[0]?.session===id && r.pilot.status==='aligned');
    });
    publish('observed.readback','broken');
    const missing=await review();
    assert.equal(missing.pilot.readback,'invalid_signature');
    assert.equal(missing.items[0].proposed,null);
    rmSync(file('observed.readback'));
    send();
    assert.equal((await review()).pilot.readback,'ready');
  },{watch:true});
  send();
  await run(async review=>{
    const r=await review();
    assert(events(r).includes('packet_loss'));
    assert.equal(r.items[0].reason,'packet_loss');
    assert.equal(r.items[0].proposed,null);
  },{watch:true,loss:true});
  console.log('PASS  Renewal, revocation while MCP is idle, independent publishers, missing and expired proof, port move, old starts, stop, gaps, recovery and loss');
}

export async function watchView({page,run,sources}){
  const {send}=sources;
  send();
  await run(async url=>{
    await page.setViewportSize({width:1380,height:980});
    await page.goto(url);
    await page.waitForFunction(()=>!document.querySelector('#refresh').disabled);
    const label=await page.locator('#device').evaluate(e=>[...e.options].find(o=>o.text.split(' ')[0]==='lo').text);
    await page.selectOption('#device',{label});
    await page.click('#toggle');
    await page.waitForFunction(()=>active?.total===3);
    await page.click('#devices');
    await page.click('[data-pane=sessions]');
    await page.waitForSelector('#watchLog:visible');
    const waitFor=reason=>page.waitForFunction(reason=>nacState.report?.review?.items[0]?.reason===reason,reason);
    await waitFor('role_matches');
    assert.match(await page.evaluate(()=>nacState.watch.selected),/LAB-01/);
    await page.fill('#nacSearch','LAB');
    send({auth:revoked});
    await waitFor('certificate_revoked');
    assert.equal(await page.locator('#nacSearch').inputValue(),'LAB');
    assert.match(await page.innerText('#watchLog'),/Certificate revoked/);
    assert.equal(await page.evaluate(()=>nacState.report.review.items[0].proposed),null);
    await page.screenshot({path:'build/watch-revoked.png'});
    await page.setViewportSize({width:390,height:840});
    assert(await page.locator('#nac').evaluate(d=>d.scrollWidth<=d.clientWidth));
    const id='LAB-02';
    send({auth:{id},accounting:{'Acct-Session-Id':id},sw:{id}});
    await page.waitForFunction(()=>nacState.report?.review?.items[0]?.session==='LAB-02');
    await waitFor('role_matches');
    const selection=await page.evaluate(()=>({key:nacState.watch?.selected,index:nacState.selected}));
    assert.equal(selection.index,-1,JSON.stringify(selection));
    assert.match(await page.innerText('#nacDetail'),/Previous session unavailable/);
    await page.click('#nacList button');
    await page.setViewportSize({width:1380,height:980});
    await page.screenshot({path:'build/watch-recovered.png'});
    // A stalled response must clear the last proposal. A delayed result
    // cannot reinstall a review after the operator leaves Sessions.
    await page.evaluate(()=>{
      const requestNow=request;
      const pending=new Promise(resolve=>{window.resumeSession=resolve});
      request=async(...args)=>{
        const response=await requestNow(...args);
        if(args[0]==='sessions'){
          window.sessionPending=true;
          await pending;
          window.sessionReleased=true;
        }
        return response;
      };
    });
    try{
      await page.waitForFunction(()=>window.sessionPending);
      await page.waitForFunction(()=>!nacState.report?.review && !document.querySelector('#pilotStatus'));
      assert.match(await page.innerText('#nacNotice'),/expired/);
      await page.click('[data-pane=observed]');
      assert(await page.evaluate(()=>!nacState.watch && nacState.pane==='observed'));
    }finally{
      await page.evaluate(()=>window.resumeSession());
    }
    await page.waitForFunction(()=>window.sessionReleased);
    assert(await page.evaluate(()=>nacState.pane==='observed' && !nacState.report.review));
    await page.click('#closeNac');
    await page.waitForFunction(()=>!nacState.watch && !nacState.report);
  },{ui:true,watch:true});
  console.log('PASS  Watch refresh without clicks, revocation, fresh admission, filter retention, mobile layout, stalled response, pane change and teardown');
}
