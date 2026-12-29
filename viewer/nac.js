// The packet viewer and the registry have separate lifetimes. Each simulation
// runs against a frozen observation window. Test proofs never enter storage.
const printerFile=new File([Uint8Array.from(atob(printerPcap),c=>c.charCodeAt(0))],'printer.pcap');
const emptyRegistry=()=>({schema:'censorate.nac.v1',version:1,site:'Lab',assets:[],rules:[]});
function printerRegistry(){
  return {...emptyRegistry(),assets:[{id:'a'.repeat(32),name:'PR-01',site:'Lab',owner:'Facilities',
    group:'Printers',mac:'02:00:00:00:00:11',retired:false}],
    rules:[{site:'Lab',group:'Printers',proof:'certificate',service:'Print service',role:'Print only'}]};
}
const nacState={registry:emptyRegistry(),lab:null,persistent:false,pane:'observed',selected:0,
  report:null,busy:false,observations:'',source:null};
const nacDialog=$('nac');
const configuration=()=>nacState.lab||nacState.registry;
const reasons={
  session_required:'Registration is a hint. Select a hypothetical session to test the rule.',
  unknown_device:'No registered asset matches this sender at this site. Keep the site onboarding policy.',
  conflicting_evidence:'Inconsistent packet evidence, multiple claims, multiple active segments or an incomplete inventory require review.',
  retired_asset:'The matching registration is retired. No role is proposed.',
  stale_observation:'The last observation expired or capture timing is uncertain. Refresh the evidence.',
  expired_session:'The test session has expired. A fresh session is required.',
  session_mismatch:'The test identity conflicts with the registration. Review both records.',
  no_matching_rule:'No policy matches this site and group. Leave the role unchanged.',
  conflicting_rules:'More than one rule matches the site and group. Resolve the conflict first.',
  insufficient_proof:'The test session does not meet the required proof.',
  simulated_match:'The hypothetical session meets the rule. No credential was verified and no access was changed.'
};
function nacNotice(message=''){
  $('nacNotice').hidden=!message;
  $('nacNotice').textContent=message;
}
async function nacAction(action){
  if(nacState.busy)return;
  nacState.busy=true;
  nacNotice();
  $('nacBody').inert=$('nacTabs').inert=$('nacLab').disabled=$('closeNac').disabled=true;
  try{await action()}
  catch(error){
    nacNotice(error.message);
    if(!nacState.report)$('nacDetail').textContent='Could not load the inventory. Refresh to try again.';
  }
  finally{
    $('nacBody').inert=$('nacTabs').inert=nacState.busy=false;
    $('nacLab').disabled=$('open').disabled;
    $('closeNac').disabled=false;
    for(const id of ['nacAdd','nacSearch','changeSite','nacExport','nacImport'])$(id).disabled=!nacState.report;
  }
}
async function registryFile(value){
  // The desktop host only enables durable writes with an explicit --registry.
  if(!document.body.hasAttribute('data-native-host'))return null;
  const resp=await fetch('/registry',{method:'POST',headers:{'X-Censorate-Key':key},
    body:value?JSON.stringify(value):undefined});
  const result=await resp.json();
  if(!resp.ok)throw Error(result.error||'Cannot read the local registry.');
  return result;
}
function nacWindow(){
  const c=capture,packets=c.stream?.packets||rows;
  nacState.source={id:c.captureId,name:c.name,live:!!c.stream,stamp:c.stream?.arrival,
    first:packets[0]?.id,last:packets.at(-1)?.id};
  nacState.observations=c.snapshot?'':packets.map(p=>
    JSON.stringify([p.id,p.us,p.observation||null,p.op,!!p.untimed])+'\n').join('');
}
function nacEvaluate(registry,session={}){
  const {source,observations}=nacState;
  const idleUs=source.live?Math.max(0,Math.round(1000*(performance.now()-source.stamp))):0;
  const payload=JSON.stringify({registry,session,idleUs})+'\n'+observations;
  const buffer=new TextEncoder().encode(payload).buffer;
  return new Promise((resolve,reject)=>{
    const url=URL.createObjectURL(new Blob([$('decoder').textContent],{type:'text/javascript'}));
    const worker=new Worker(url);
    URL.revokeObjectURL(url);
    const stop=()=>{clearTimeout(timer);worker.terminate()};
    const timer=setTimeout(()=>{stop();reject(Error('Simulation timed out. Try a smaller capture.'))},25000);
    worker.onmessage=({data})=>{stop();if(data.error)reject(Error(data.error));else resolve(data)};
    worker.onerror=()=>{stop();reject(Error('Cannot start the local policy worker.'))};
    worker.postMessage({nac:true,wasm:nacWasm,buffer},[buffer]);
  });
}
async function nacSave(next,pane,index){
  const s=nacState;
  next.version=configuration().version+1;
  const report=await nacEvaluate(next);
  if(s.lab)s.lab=next;
  else s.registry=s.persistent?await registryFile(next):next;
  s.report=report;
  nacPane(pane,index);
}
function nacPane(pane,index=0){
  nacState.pane=pane;
  nacState.selected=index;
  $('nacSearch').value='';
  nacRender();
}
function nacRows(){
  const s=nacState;
  return s.pane==='observed'?s.report.items:configuration()[s.pane];
}
function nacAsset(row){return configuration().assets.find(a=>a.id===row.asset)}
function nacList(){
  const s=nacState,items=nacRows(),q=$('nacSearch').value.trim().toLowerCase();
  let html='';
  for(const [i,r] of items.entries()){
    let title,sub,state;
    if(s.pane==='observed'){
      title=nacAsset(r)?.name||r.address||r.mac;
      state=r.identity;sub=r.mac+' · '+r.frames+' pkt';
    }else if(s.pane==='assets'){
      title=r.name;state=r.retired?'retired':'registered';sub=r.group+' / '+r.site;
    }else{
      title=r.group;state='rule '+(i+1);sub=r.site+' → '+r.role;
    }
    if(q && ![title,sub,state,r.name,r.owner,r.mac,r.service,r.address,...Object.keys(r.addresses||{})]
        .join(' ').toLowerCase().includes(q))continue;
    html+='<button data-index="'+i+'" aria-pressed="'+(s.selected===i)+'"><span class="nacHead"><b>'+
      esc(title)+'</b><span class="state '+(state==='candidate'?'yes':state==='conflict'?'bad':'')+'">'+
      esc(state)+'</span></span><span class="sub">'+esc(sub)+'</span></button>';
  }
  $('nacList').innerHTML=html||'<div class="empty">'+(q?'No matches.':'No entries yet.')+'</div>';
}
function nacRender(){
  const s=nacState,reg=configuration(),src=s.source,items=nacRows();
  $('nacStory').hidden=!s.lab;
  $('nacStorage').textContent=(s.lab?'Isolated lab':s.persistent?'Private file':'Tab only')+' · v'+reg.version;
  $('nacSite').value=reg.site;
  $('nacLab').textContent=s.lab?'Reset printer lab':'Try printer lab →';
  $('nacSource').textContent=(src.live?'LIVE · frozen window':capture.snapshot?'Snapshot':'Replay')+
    ' / '+clip(src.name,32)+' / '+pad(src.first)+'–'+pad(src.last);
  $('nacHint').textContent=s.lab?'Training data only. Close and choose Demo to leave.':
    s.persistent?'Private file · edits saved locally':'Tab only · save the registry to keep registrations and rules.';
  $('nacImport').hidden=!!s.lab;
  $('nacHeading').textContent=({observed:'Observed senders',assets:'Registered assets',rules:'Access policies'})[s.pane]+'  /  '+items.length;
  $('nacAdd').textContent=s.pane==='rules'?'+ Add policy':'+ Register device';
  for(const b of $('nacTabs').children)b.setAttribute('aria-pressed',b.dataset.pane===s.pane);
  nacList();
  if(s.report.omittedFrames)nacNotice(s.report.omittedFrames+' sender observations exceed capacity. Proposals suspended.');
  if(s.pane==='observed')nacDevice(items[s.selected]);
  else nacEditor(items[s.selected]);
}
function nacField(key,label,value='',required=true){
  return '<label>'+label+'<input name="'+key+'" maxlength="48" autocomplete="off" value="'+esc(value)+'"'+
    (required?' required':'')+'></label>';
}
function nacEditor(row,prefill=''){
  const s=nacState,reg=configuration(),asset=s.pane==='assets',index=s.selected;
  const r=row||(asset?{site:reg.site,mac:prefill}:{site:reg.site,proof:'certificate'});
  const text=(k,l)=>nacField(k,l,r[k]);
  const fields=asset?
    text('name','Device name')+text('owner','Owner')+text('site','Site')+text('group','Group')+text('mac','MAC address')+
    '<label>Lifecycle<select name="state"><option>Active</option><option'+(r.retired?' selected':'')+'>Retired</option></select></label>':
    text('site','Site')+text('group','Group')+text('service','Destination service')+text('role','Proposed role')+
    '<label>Required proof<select name="proof"><option value="certificate">Device certificate</option>'+
    '<option value="managed"'+(r.proof==='managed'?' selected':'')+'>Managed + certificate</option></select></label>';
  $('nacDetail').innerHTML='<h2>'+(asset?(row?'Edit registration':'Register device'):(row?'Edit policy':'Add policy'))+'</h2><p>'+
    (asset?'Register before connection or select a sender. Registration alone grants no access.':
    'Match site and group exactly. Overlapping rules go to review. Roles and services are labels for this preview.')+
    '</p><form id="nacEdit"><div class="fields">'+fields+'</div><div class="nacLine"><button class="primary">'+
    (asset?'Save registration':'Save policy')+'</button><button type="button" id="nacCancel">Cancel</button>'+
    (!asset&&row?'<button type="button" id="nacRemove">Remove policy</button>':'')+'</div></form>'+
    (asset&&row?'<div class="fine sub">ASSET ID / '+esc(row.id)+'<br>'+
      (s.report.items.some(d=>d.asset===row.id)?'Candidate in current view':'No unique match in this view')+'</div>':'');
  $('nacCancel').onclick=()=>nacPane('observed');
  $('nacEdit').onsubmit=e=>{
    e.preventDefault();
    const input=Object.fromEntries(new FormData(e.target));
    const entry=Object.fromEntries(Object.entries(input).map(([k,v])=>[k,v.trim()]));
    if(asset){
      entry.id=r.id||newCaptureId();entry.retired=entry.state==='Retired';delete entry.state;
      entry.mac=entry.mac.toLowerCase().replaceAll('-',':');
    }
    const next=structuredClone(reg);
    const i=row?index:next[s.pane].length;
    next[s.pane][i]=entry;
    nacAction(()=>nacSave(next,s.pane,i));
  };
  if($('nacRemove'))$('nacRemove').onclick=()=>{
    if(!confirm('Remove this simulation rule?'))return;
    const next=structuredClone(reg);next.rules.splice(index,1);
    nacAction(()=>nacSave(next,'rules',0));
  };
}
function nacDevice(row){
  const s=nacState,reg=configuration(),detail=$('nacDetail');
  if(!row){
    detail.innerHTML='<div class="empty">'+(capture.snapshot?'Snapshots cannot seed discovery.':
      'No usable Ethernet senders. Open an Ethernet capture or try the printer lab.')+
      ' You can register an offline device at any time.</div>';
    return;
  }
  const asset=nacAsset(row),rule=row.rule,proposal=row.proposed;
  const button=(i,label)=>'<button data-frame="'+i+'">'+esc(label||pad(i))+'</button>';
  const fact=(name,body)=>'<div><span>'+name+'</span><b>'+body+'</b></div>';
  const addresses=Object.entries(row.addresses).sort((a,b)=>a[1]-b[1]).map(([ip,id])=>button(id,ip)).join(' → ');
  const reason=row.decision.reason,matched=row.identity==='candidate';
  const explain=row.mismatch?'ARP sender and Ethernet sender differ. Review the packet.':reasons[reason];
  detail.innerHTML='<div class="nacHead"><div><div class="cap">'+(matched?'Registration candidate':'Passive observation')+
    '</div><h2>'+esc(asset?.name||row.mac)+'</h2></div><div class="nacLine">'+
    '<button id="linkDevice">'+(asset?'View registration':'Register sender')+'</button></div></div>'+
    '<div class="sub">'+esc(asset?[asset.owner,asset.group,row.mac].join('  /  '):'Unauthenticated · '+row.claims+' active registrations')+'</div>'+
    '<div class="facts">'+fact('Observed IPs · click for evidence',addresses||'Unavailable')+
    fact('Input / VLAN / signals',esc(row.source+' / '+row.segment+' / '+row.signals.join(' + ')))+
    fact('First → last packet',button(row.firstFrame)+' → '+button(row.lastFrame)+' · '+row.frames+' total')+
    fact('Matching rule · v'+reg.version,rule?esc(rule.group+' → '+rule.service):row.inputs.matches>1?'Conflict':'None')+'</div>'+
    '<div class="cap fine">Hypothetical access session</div>'+
    '<div class="fields"><label>Test proof<select id="nacProof" '+(!matched?'disabled':'')+'>'+
    [['none','No session'],['certificate','Device certificate'],['managed','Managed + certificate'],['expired','Expired session'],['conflict','Identity mismatch']]
      .map(([k,v])=>'<option value="'+k+'"'+(row.inputs.proof===k?' selected':'')+'>'+v+'</option>').join('')+
    '</select></label><label>Starting role<input id="nacCurrent" maxlength="48" value="'+esc(row.current||'Onboarding')+
    '" '+(!matched?'disabled':'')+'></label></div>'+
    '<div class="decision'+(proposal?' good':'')+'"><strong>'+esc(proposal?(row.current+' → '+proposal):
      reason==='no_matching_rule'?'Keep existing role':'Review · no role change')+'</strong><p>'+esc(explain)+'</p>'+
    '<div class="sub">'+(rule?'Service / '+esc(rule.service)+' · Proof / '+(rule.proof==='managed'?'managed + certificate':'certificate')+' · ':'')+
    '0 network changes</div></div>'+
    '<div class="nacLine"><button id="nacSim" class="primary" '+(!matched?'disabled':'')+'>Simulate</button>'+
    '<button id="nacSaveDecision">Save redacted decision</button>'+
    '<button id="nacRule">'+(rule?'View policy':'Add policy')+'</button></div>';
  $('linkDevice').onclick=()=>{
    if(asset)nacPane('assets',reg.assets.indexOf(asset));
    else {nacPane('assets',-1);nacEditor(null,row.mac)}
  };
  $('nacRule').onclick=()=>{
    const i=reg.rules.findIndex(r=>r.site===reg.site && r.group===asset?.group);
    nacPane('rules',rule?i:-1);
    if(!rule && asset)$('nacEdit').elements.group.value=asset.group;
  };
  $('nacSim').onclick=()=>nacAction(async()=>{
    const session={device:row.id,asset:row.asset,proof:$('nacProof').value,current:$('nacCurrent').value.trim()};
    s.report=await nacEvaluate(reg,session);
    nacRender();
  });
  const changed=()=>{
    $('nacSaveDecision').disabled=true;
    detail.querySelector('.decision').innerHTML='<strong>Preview pending</strong><p>Run the simulation to check these inputs.</p>';
  };
  $('nacProof').onchange=$('nacCurrent').oninput=changed;
  $('nacSaveDecision').onclick=()=>{
    const doc={schema:'censorate.decision.v1',mode:'simulation',source:s.source.live?'live':'replay',
      captureId:s.source.id,version:reg.version,firstFrame:row.firstFrame,lastFrame:row.lastFrame,
      inputs:row.inputs,decision:row.decision};
    saveFile(new Blob([JSON.stringify(doc)+'\n'],{type:'application/json'}),'review.decision.json');
  };
  for(const jump of detail.querySelectorAll('[data-frame]'))jump.onclick=()=>{
    const id=Number(jump.dataset.frame);
    if(capture.stream?.following)capture.stream.toggle();
    if(!lookup(id)){nacNotice('Frame outside the displayed window. Refresh or follow the current stream.');return}
    nacDialog.close();if(timelineOpen)setTimeline(false);choose(id);
  };
}

async function openDevices(){
  const s=nacState;
  stop();
  if(!nacDialog.open)nacDialog.showModal();
  s.report=null;
  $('nacHeading').textContent='Reading inventory';
  $('nacDetail').textContent='Reading sender evidence locally…';
  $('nacList').replaceChildren();
  nacWindow();
  s.lab=capture.printerLab?(s.lab||printerRegistry()):null;
  if(!s.lab){
    const saved=await registryFile();
    s.persistent=!!saved;
    if(saved)s.registry=saved;
  }
  s.report=await nacEvaluate(configuration());
  nacPane('observed');
}
$('devices').onclick=()=>nacAction(openDevices);
$('nacRefresh').onclick=()=>nacAction(openDevices);
$('closeNac').onclick=()=>{if(!nacState.busy)nacDialog.close()};
nacDialog.addEventListener('cancel',e=>{if(nacState.busy)e.preventDefault()});
nacDialog.addEventListener('close',()=>{
  if(nacDialog.open)return;
  nacState.observations='';nacState.source=null;nacState.report=null;
  $('nacDetail').replaceChildren();$('nacList').replaceChildren();
});
$('nacLab').onclick=async()=>{
  if(capture.stream||$('open').disabled)return;
  if(!lab && !capture.printerLab && !confirm('Replace the displayed packets with the printer lab? Your registry stays separate.'))return;
  nacDialog.close();
  nacState.lab=printerRegistry();
  await openCapture(printerFile);
};
document.addEventListener('captureloaded',()=>{
  if(capture.printerLab)nacAction(openDevices);
  else {nacState.lab=null;if(nacDialog.open)nacDialog.close()}
});
$('nacTabs').onclick=e=>{
  if(e.target.dataset.pane && nacState.report){nacNotice();nacPane(e.target.dataset.pane)}
};
$('nacList').onclick=e=>{
  const button=e.target.closest('[data-index]');
  if(!button)return;
  nacNotice();nacState.selected=Number(button.dataset.index);nacRender();
};
$('nacSearch').oninput=nacList;
$('nacAdd').onclick=()=>nacPane(nacState.pane==='rules'?'rules':'assets',-1);
$('changeSite').onclick=()=>{
  const next=structuredClone(configuration());
  next.site=$('nacSite').value.trim();
  nacAction(()=>nacSave(next,'observed',0));
};
$('nacExport').onclick=()=>{
  const body=JSON.stringify(configuration())+'\n';
  saveFile(new Blob([body],{type:'application/json'}),'inventory.nac.json');
};
$('nacImport').onclick=()=>$('nacImportFile').click();
$('nacImportFile').onchange=e=>{
  const file=e.target.files[0];e.target.value='';
  if(!file || nacState.lab)return;
  nacAction(async()=>{
    if(file.size>262144)throw Error('The registry limit is 256 KiB.');
    const next=JSON.parse(await file.text());
    const report=await nacEvaluate(next);
    if(!confirm('Replace the current registry and policies with '+next.assets.length+' assets and '+next.rules.length+' rules?'))return;
    if(nacState.persistent)return nacSave(next,'observed',0);
    nacState.registry=next;nacState.report=report;nacPane('observed');
  });
};
