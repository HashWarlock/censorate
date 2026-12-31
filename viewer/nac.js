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
  $('nacBody').inert=$('nacTabs').inert=$('admissionLab').disabled=$('quarantineLab').disabled=$('nacLab').disabled=$('closeNac').disabled=true;
  try{await action()}
  catch(error){
    nacNotice(error.message);
    if(!nacState.report)$('nacDetail').textContent='Could not load the inventory. Refresh to try again.';
  }
  finally{
    $('nacBody').inert=$('nacTabs').inert=nacState.busy=false;
    $('admissionLab').disabled=$('quarantineLab').disabled=$('nacLab').disabled=!!capture.stream || $('open').disabled;
    $('closeNac').disabled=false;
    for(const id of ['nacAdd','nacSearch','changeSite','nacExport','nacImport','endpointOpen','endpointTrust'])$(id).disabled=!nacState.report;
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
function nacWindow(state=nacState){
  const c=capture,packets=c.stream?.packets||rows;
  state.source={id:c.captureId,session:c.stream?.id,name:c.name,live:!!c.stream,stamp:c.stream?.arrival,
    first:packets[0]?.id,last:packets.at(-1)?.id};
  state.observations=c.snapshot?'':packets.map(p=>
    JSON.stringify([p.id,p.us,p.observation||null,p.op,!!p.untimed,p.related||0])+'\n').join('');
}
function nacEvaluate(registry,session={},state=nacState){
  const {source,observations,feed}=state;
  const idleUs=source.live?Math.max(0,Math.round(1000*(performance.now()-source.stamp))):0;
  const payload=JSON.stringify({registry,session,idleUs,feed})+'\n'+observations;
  return nacWorker(payload);
}
function nacWorker(payload){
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
  s.feed=null;
  delete report.review;
  s.report=report;
  clearTimeout(s.expiry);
  nacPane(pane,index);
}
function clearEndpointExpiry(){
  clearTimeout(nacState.endpointExpiry);
  nacState.endpointExpiry=null;
}
// Only the native host can select, authenticate and compare these sources.
// The offline viewer and training exercises never import current site data.
async function readPosture(){
  const s=nacState;
  const response=await fetch('/inventory',{method:'POST',headers:{'X-Censorate-Key':key}});
  const report=await response.json();
  if(!response.ok || !report || report.version!==s.registry.version || report.site!==s.registry.site)
    throw Error(report?.error||'Inventory changed. Refresh Devices.');
  s.posture=report;
  const deadlines=Object.values(report.sources).filter(v=>v.status==='ready').map(v=>v.expires);
  if(deadlines.length){
    const expire=()=>{
      if(!nacDialog.open || s.posture!==report)return;
      s.posture=null;
      if(s.pane==='posture'){
        nacRender();
        nacNotice('Inventory evidence expired. Refresh to compare current sources.');
      }
    };
    const delay=Math.min(...deadlines)*1000-Date.now();
    if(delay<=0){s.posture=null;return}
    s.postureTimer=setTimeout(expire,delay);
  }
}
function clearPosture(){
  clearTimeout(nacState.postureTimer);
  nacState.posture=null;
}
function postureAsset(row){
  const reg=configuration();
  return reg.assets.find(a=>a.site===reg.site && a.id===row.asset);
}
function postureDetail(row){
  const s=nacState,report=s.posture,detail=$('nacDetail');
  if(!report){detail.textContent='Refresh to check current registration and management evidence.';return}
  const text=value=>esc(value.replaceAll('_',' '));
  const stamp=value=>new Date(value*1000).toISOString().replace('T',' ').slice(0,19)+' UTC';
  const sources=Object.entries(report.sources).map(([kind,source])=>
    '<div class="decision '+(source.status==='ready'?'good':'alarm')+'"><div class="cap">'+esc(kind)+' · '+esc(source.source)+'</div>'+
    '<strong>'+text(source.status)+'</strong>'+
    (source.issued?'<div class="sub">Sequence '+source.sequence+' · Issued '+stamp(source.issued)+
      '<br>Expires '+stamp(source.expires)+'</div>':'')+'</div>').join('');
  const heading='<div class="cap">Signed source comparison · '+esc(report.site)+'</div>';
  if(!row){detail.innerHTML=heading+'<p>No records for this site.</p>'+sources;return}
  const local=postureAsset(row);
  const observed=row.binding==='matched' && s.report.items.find(d=>d.identity==='candidate' && d.asset===row.asset);
  const fact=(k,v)=>'<div><span>'+k+'</span><b>'+text(v)+'</b></div>';
  const reason={binding_conflict:'The asset ID or MAC conflicts with another claim. Check both identifiers.',
    lifecycle_conflict:'Inventory and the manual registry disagree on retirement.',
    retired:'Retired in the manual registry.',unregistered:'No manual registration at this site.',
    inventory_missing:'No current inventory binding. Check the source status below.',
    matched:row.postureReported?'The asset ID and MAC agree. Management status is reported separately.':
      'Registration matches. No current posture report is available.'};
  detail.innerHTML=heading+'<h2>'+esc(local?.name||'Unregistered asset')+'</h2>'+
    '<div class="sub">ASSET ID / '+esc(row.asset)+'</div><p>'+esc(reason[row.binding])+'</p>'+
    '<div class="facts">'+fact('Manual registry',row.manual)+fact('Inventory',row.inventory)+
      fact('Management',row.management)+fact('Compliance',row.compliance)+'</div>'+
    (observed?'<button id="postureFrame">Sender packet #'+observed.lastFrame+' →</button>':'')+
    '<p>Current reports only. A sender packet cannot establish posture at capture time or verify a login. No access changes.</p>'+sources;
  if(observed)$('postureFrame').onclick=()=>nacJump(observed.lastFrame);
}
function nacPane(pane,index=0){
  if(pane!=='posture')clearPosture();
  clearEndpointExpiry();
  if(pane!=='sessions')stopWatch();
  nacState.pane=pane;
  nacState.selected=index;
  if(nacState.watch)rememberSession();
  $('nacSearch').value='';
  nacRender();
}
function nacRows(){
  const s=nacState;
  if(s.pane==='posture')return s.posture?.items||[];
  if(s.pane==='sessions')return s.report.review?.items||[];
  return s.pane==='observed'?s.report.items:configuration()[s.pane];
}
function nacAsset(row){return configuration().assets.find(a=>a.id===row.asset)}
function nacList(){
  const s=nacState,items=nacRows(),q=$('nacSearch').value.trim().toLowerCase();
  let html='';
  for(const [i,r] of items.entries()){
    let title,sub,state;
    if(s.pane==='posture'){
      title=postureAsset(r)?.name||'Unregistered asset';
      state=r.binding==='matched'?r.compliance:r.binding.replaceAll('_',' ');
      sub=r.management+' / '+r.asset.slice(0,8);
    }else if(s.pane==='sessions'){
      title=nacAsset(r)?.name||r.session||'Unregistered';
      sub=r.session?r.port+' / '+r.session:'No session';
      state=r.comparison;
    }else if(s.pane==='observed'){
      title=nacAsset(r)?.name||r.address||r.mac;
      state=r.alert?'DNS alert':r.identity;sub=r.mac+' · '+r.frames+' pkt';
    }else if(s.pane==='assets'){
      title=r.name;state=r.retired?'retired':'registered';sub=r.group+' / '+r.site;
    }else{
      title=r.group;state='rule '+(i+1);sub=r.site+' → '+r.role;
    }
    if(q && ![title,sub,state,r.asset,r.name,r.owner,r.mac,r.service,r.address,...Object.keys(r.addresses||{})]
        .join(' ').toLowerCase().includes(q))continue;
    html+='<button data-index="'+i+'" aria-pressed="'+(s.selected===i)+'"><span class="nacHead"><b>'+
      esc(title)+'</b><span class="state '+(['candidate','agree','compliant'].includes(state)?'yes':['DNS alert','differ','conflict','binding conflict','lifecycle conflict','noncompliant'].includes(state)?'bad':'')+'">'+
      esc(state)+'</span></span><span class="sub">'+esc(sub)+'</span></button>';
  }
  $('nacList').innerHTML=html||'<div class="empty">'+(q?'No matches.':'No entries yet.')+'</div>';
}
function nacRender(){
  const s=nacState,reg=configuration(),src=s.source,items=nacRows();
  $('nacStory').hidden=!s.lab;
  if(s.lab)$('nacStory').innerHTML=capture.quarantineLab?
    '<b>QUARANTINE LAB</b><br>WS-14 has a burst of failed lookups. Inspect the queries, compare the session and preview a restricted zone.':
    '<b>PRINTER LAB</b><br>PR-01 moved to .41. A guest now uses .10. Try a device certificate for PR-01, then compare the guest.';
  const sessions=s.pane==='sessions',posture=s.pane==='posture';
  $('postureTab').hidden=!!s.lab || !document.body.hasAttribute('data-inventory');
  const watching=sessions && s.report.review?.watch;
  $('watchLog').hidden=!watching;
  if(watching)renderWatch(watching);
  else $('watchLog').replaceChildren();
  $('nacMode').textContent=sessions||posture?(s.lab?'TRAINING ONLY':'READ ONLY'):'SIMULATION ONLY';
  $('nacAdd').hidden=sessions||posture;
  $('quarantineLab').textContent=capture.quarantineLab?'Reset quarantine lab':'Quarantine lab';
  $('nacStorage').textContent=(s.lab?'Isolated lab':s.persistent?'Private file':'Tab only')+' · v'+reg.version;
  $('nacSite').value=reg.site;
  $('nacSite').readOnly=$('changeSite').hidden=posture;
  $('nacSearch').placeholder=posture?'Filter by name, ID or status':'Filter devices or addresses';
  $('nacLab').textContent=capture.printerLab?'Reset printer lab':'Try printer lab →';
  $('nacSource').textContent=(src.live?(watching?'WATCH · 1 s':'LIVE · frozen window'):capture.snapshot?'Snapshot':'Replay')+
    ' / '+clip(src.name,32)+' / '+pad(src.first)+'–'+pad(src.last);
  $('nacHint').textContent=s.lab?'Training data only. Close and choose Demo to leave.':
    s.persistent?'Private file · edits saved locally':'Tab only · save the registry to keep registrations and rules.';
  if(posture)$('nacHint').textContent='Refresh to check both sources. Manual registrations stay unchanged.';
  $('nacImport').hidden=!!s.lab || posture;
  $('nacExport').hidden=posture;
  if(s.pin?.captureId!==capture.captureId)s.pin=null;
  $('endpointTrust').textContent=s.pin?'Clear pin':'Pin source';
  $('endpointTrust').hidden=$('endpointOpen').hidden=posture || !!s.lab || !!capture.snapshot || !!capture.admissionLab;
  $('nacHeading').textContent=({observed:'Observed senders',assets:'Registered assets',posture:'Device posture',rules:'Access policies',sessions:'Session review'})[s.pane]+'  /  '+items.length;
  $('nacAdd').textContent=s.pane==='rules'?'+ Add policy':'+ Register device';
  for(const b of $('nacTabs').children)b.setAttribute('aria-pressed',b.dataset.pane===s.pane);
  nacList();
  if(s.report.omittedFrames)nacNotice(s.report.omittedFrames+' sender observations exceed capacity. Proposals suspended.');
  if(s.pane==='observed')nacDevice(items[s.selected]);
  else if(posture)postureDetail(items[s.selected]);
  else if(sessions)nacSession(items[s.selected]);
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
    '<label>Device certificate SHA-256 (optional)<input autocomplete="off" name="fingerprint" maxlength="95" placeholder="64 hex digits" value="'+esc(r.fingerprint||'')+'"></label>'+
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
      entry.fingerprint=entry.fingerprint.toLowerCase().replaceAll(':','');
      if(!entry.fingerprint)delete entry.fingerprint;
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
    (row.alert?'<div class="alertbar"><span class="signal">'+row.alert.pairs.length+' NXDOMAIN pairs / 60 s</span> · Check for misconfiguration <button id="inspectAlert">Inspect burst →</button></div>':'')+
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
  if(row.alert)$('inspectAlert').onclick=()=>nacAlert(row);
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
    if(s.source.live && (!s.feed || Date.now()>=s.validUntil))delete s.report.review;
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
    nacJump(Number(jump.dataset.frame));
  };
}

async function openDevices(pane="observed"){
  clearPosture();
  stopWatch();
  clearEndpointExpiry();
  if(capture.admissionLab)return admissionOpen();
  const s=nacState;
  stop();
  if(!nacDialog.open)nacDialog.showModal();
  s.report=null;
  $('endpointTrust').hidden=$('endpointOpen').hidden=true;
  $('nacHeading').textContent='Reading inventory';
  $('nacDetail').textContent='Reading sender evidence locally…';
  $('nacList').replaceChildren();
  nacWindow();
  s.lab=capture.quarantineLab?(s.lab||quarantineRegistry()):capture.printerLab?(s.lab||printerRegistry()):null;
  s.feed=null;
  s.validUntil=0;
  clearTimeout(s.expiry);
  if(!s.lab){
    const saved=await registryFile();
    s.persistent=!!saved;
    if(saved)s.registry=saved;
  }
  await nacReadFeed();
  s.report=await nacEvaluate(configuration());
  if(s.source.live){
    const live=capture.stream,review=s.report.review;
    if(!s.feed || !live || live.id!==s.source.session)nacInvalidate();
    else scheduleExpiry(review);
  }
  if(pane==='posture' && !s.lab && document.body.hasAttribute('data-inventory')){
    try{await readPosture()}catch(e){nacNotice(e.message)}
  }
  const alert=s.report.items.findIndex(d=>d.alert);
  nacPane(pane,pane==='observed'?Math.max(0,alert):0);
  if(pane==='sessions' && s.report.review?.watch)startWatch();
}
$('devices').onclick=()=>nacAction(openDevices);
$('nacRefresh').onclick=()=>nacAction(()=>openDevices(['sessions','posture'].includes(nacState.pane)?nacState.pane:'observed'));
$('closeNac').onclick=()=>{if(!nacState.busy)nacDialog.close()};
nacDialog.addEventListener('cancel',e=>{if(nacState.busy)e.preventDefault()});
nacDialog.addEventListener('close',()=>{
  if(nacDialog.open)return;
  stopWatch();
  $('watchLog').replaceChildren();
  clearTimeout(nacState.expiry);clearEndpointExpiry();clearPosture();nacState.feed=null;
  nacState.observations='';nacState.source=null;nacState.report=null;
  $('nacDetail').replaceChildren();$('nacList').replaceChildren();
});
$('nacLab').onclick=async()=>{
  if(capture.stream||$('open').disabled)return;
  if(!lab && !capture.printerLab && !capture.quarantineLab && !confirm('Replace the displayed packets with the printer lab? Your registry stays separate.'))return;
  nacDialog.close();
  nacState.lab=printerRegistry();
  await openCapture(printerFile);
};
document.addEventListener('captureloaded',()=>{
  if(capture.admissionLab)return;
  if(capture.printerLab || capture.quarantineLab)nacAction(openDevices);
  else {nacState.lab=null;if(nacDialog.open)nacDialog.close()}
});
$('nacTabs').onclick=e=>{
  if(['sessions','posture'].includes(e.target.dataset.pane) && nacState.report){
    nacAction(()=>openDevices(e.target.dataset.pane));return;
  }
  if(e.target.dataset.pane && nacState.report){nacNotice();nacPane(e.target.dataset.pane)}
};
$('nacList').onclick=e=>{
  const button=e.target.closest('[data-index]');
  if(!button)return;
  nacNotice();
  nacState.selected=Number(button.dataset.index);
  if(nacState.watch)rememberSession();
  nacRender();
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
    nacState.registry=next;nacState.feed=null;delete report.review;nacState.report=report;nacPane('observed');
  });
};

const quarantineFile=new File([Uint8Array.from(atob(quarantinePcap),c=>c.charCodeAt(0))],'quarantine.pcap');
const quarantineRegistry=()=>({...emptyRegistry(),assets:[{id:'b'.repeat(32),name:'WS-14',site:'Lab',owner:'Operations',
  group:'Workstations',mac:'02:00:00:00:00:55',fingerprint:'1'.repeat(64),retired:false}],
  rules:[{site:'Lab',group:'Workstations',proof:'managed',service:'Business apps',role:'Office'}]});
$('quarantineLab').onclick=async()=>{
  if(capture.stream||$('open').disabled)return;
  if(!lab && !capture.printerLab && !capture.quarantineLab && !confirm('Replace the displayed packets with the quarantine lab? Your registry stays separate.'))return;
  nacDialog.close();
  nacState.lab=quarantineRegistry();
  await openCapture(quarantineFile);
};
const reviewReasons={
  unavailable:'No readable private session feed. Check the exporter, file owner and mode.',
  wrong_scope:'The signed site or interface differs from the current observation.',
  clock_error:'The local clock moved backwards. Check time synchronisation.',
  invalid_signature:'The pinned public key could not verify the export.',
  invalid_feed:'The signed RADIUS data is incomplete or malformed.',
  feed_stale:'The signed export is expired or dated in the future.',
  rollback:'An older or inconsistent export was presented.',
  duplicate_session:'A session identifier appears more than once.',
  session_stopped:'The access system reported a stop.',
  session_expired:'The reported session has expired.',
  session_stale:'The last accounting update is too old.',
  session_conflict:'Active sessions share a port, identity or MAC. Resolve the competing claims.',
  certificate_revoked:'The authentication source revoked this certificate. Require a fresh session and valid proof.',
  session_moved:'The port, sender or VLAN changed within this session. Require a fresh authentication.',
  session_rollback:'An earlier session start reappeared. Check the accounting source.',
  watch_capacity:'Session history is full. Start a new capture after reviewing the sources.',
  certificate_unknown:'The certificate has no matching registration.',
  certificate_mismatch:'The observed MAC and enrolled certificate do not match the same active asset.',
  registration_conflict:'Multiple registrations claim the certificate or MAC.',
  unverified_auth:'The source did not attest a verified EAP-TLS client certificate.',
  segment_mismatch:'The packet and session belong to different network segments.',
  no_observation:'No matching sender was retained on this sensor.',
  packet_stale:'Packet time is missing, stale or inconsistent.',
  before_session:'The last observation predates this session.',
  observation_conflict:'The retained observations cannot identify one sender.',
  packet_loss:'Drops were reported. Review coverage before drawing a conclusion.',
  readback_required:'The controller evidence needs review. The local proposal is withheld.',
  management_required:'This policy also requires evidence of device management.',
  role_matches:'The reported role agrees with the local rule.',
  role_differs:'The access system reports a different role from the local rule. Review the policy with the site administrator.',
  no_session:'No session matches this sender. Traffic alone cannot establish identity.',
  no_matching_rule:reasons.no_matching_rule,conflicting_rules:reasons.conflicting_rules
};
function scheduleExpiry(review){
  const s=nacState;
  clearTimeout(s.expiry);
  if(!review)return;
  // A stalled poll must not leave an apparently current watch on screen.
  const deadlines=[review.issued+30,review.pilot?.issued+30,...review.items.flatMap(r=>[r.updated+90,r.expires,r.lastSeen+90,r.roleChange?.until])]
    .filter(t=>Number.isFinite(t) && t>review.now);
  if(review.watch)deadlines.push(review.now+5);
  if(!deadlines.length)return;
  s.validUntil=Math.min(...deadlines)*1000;
  if(Date.now()>=s.validUntil)nacInvalidate();
  else s.expiry=setTimeout(nacInvalidate,s.validUntil-Date.now());
}
function renderWatch(watch){
  const log=$('watchLog'),scroll=log.querySelector('ol')?.scrollTop||0;
  const text=watch.events.slice().reverse().map(e=>{
    const name=e.kind.replaceAll('_',' ');
    const time=new Date(e.at*1000).toISOString().slice(11,19);
    const ok=['session_seen','renewed','role_confirmed','binding_matched','feeds_recovered','new_session'].includes(e.kind);
    return '<li><b class="'+(ok?'yes':'warn')+'">'+esc(name[0].toUpperCase()+name.slice(1))+'</b><span class="sub">'+time+' UTC'+
      (e.session?' · '+esc(e.session):'')+(e.sequence?' · #'+e.sequence:'')+'</span></li>';
  }).join('');
  log.innerHTML='<div class="cap">Source changes · 5 min</div><span class="sub">'+watch.samples+
    ' checks'+(watch.discarded?' · '+watch.discarded+' older events removed':'')+'</span><ol>'+text+'</ol>';
  log.querySelector('ol').scrollTop=scroll;
}
function stopWatch(){
  clearTimeout(nacState.watch?.timer);
  nacState.watch=null;
}
function sessionKey(row){
  return JSON.stringify([nacState.report.review.nas,row.session,row.start,row.session?null:row.device]);
}
function rememberSession(){
  const row=nacRows()[nacState.selected];
  if(row)nacState.watch.selected=sessionKey(row);
}
function startWatch(){
  const s=nacState,watch=s.watch={};
  rememberSession();
  const active=()=>s.watch===watch && nacDialog.open && s.pane==='sessions' &&
    capture.stream && capture.stream.id===s.source?.session;
  const tick=async()=>{
    if(!active())return;
    try{
      if(s.busy || $('alertSession') || $('zoneBack'))return;
      const reg=configuration(),snapshot={};
      snapshot.feed=await request('sessions',{'X-Censorate-Session':s.source.session});
      if(!active() || s.busy)return;
      if(!snapshot.feed?.watch || snapshot.feed.version!==reg.version)throw Error('Registry changed. Refresh Devices.');
      nacWindow(snapshot);
      snapshot.report=await nacEvaluate(reg,{},snapshot);
      if(!active() || s.busy || $('alertSession') || $('zoneBack'))return;
      if(configuration()!==reg)throw Error('Registry changed. Refresh Devices.');
      const live=capture.stream;
      if(!snapshot.feed.coverage.loss && (live.dropped || live.stats?.captureDrops || live.stats?.interfaceDrops))
        throw Error('Capture loss. Refreshing the evidence.');
      // Preserve the selected binding across reordering. Do not silently
      // follow the same list index to another session.
      Object.assign(s,snapshot);
      s.selected=watch.selected?nacRows().findIndex(r=>sessionKey(r)===watch.selected):0;
      if(!watch.selected)rememberSession();
      const y=$('nacList').scrollTop,site=$('nacSite').value;
      nacNotice();
      nacRender();
      $('nacSite').value=site;
      $('nacList').scrollTop=y;
      scheduleExpiry(s.report.review);
    }catch(e){
      if(active() && !s.busy){nacInvalidate();nacNotice(e.message)}
    }finally{
      if(active())watch.timer=setTimeout(tick,1000);
    }
  };
  watch.timer=setTimeout(tick,1000);
}
function nacInvalidate(){
  clearEndpointExpiry();
  const s=nacState;
  if(!s.source?.live)return;
  if(!capture.stream || capture.stream.id!==s.source.session)stopWatch();
  s.feed=null;
  if(s.report)delete s.report.review;
  clearTimeout(s.expiry);
  if(nacDialog.open && (s.pane==='sessions' || $('zoneBack') || $('endpointReview')) && s.report){
    if(s.watch)nacRender();
    else nacPane('sessions');
    nacNotice('Review expired or capture ended. Refresh Devices for a new comparison.');
  }
}
async function nacReadFeed(){
  const s=nacState;
  if(s.lab){
    const q=capture.quarantineLab,reg=configuration(),asset=q?quarantineRegistry().assets[0]:printerRegistry().assets[0];
    const now=q?12:5;
    const match=reg.assets.find(a=>a.id===asset.id && a.site==='Lab' && !a.retired && a.mac===asset.mac && a.fingerprint===asset.fingerprint);
    s.feed={mode:'training',now,issued:now,sequence:1,nas:'Lab switch',status:reg.site==='Lab'?'ready':'wrong_scope',
      coverage:{loss:false,scope:'fixture',interface:'Ethernet',queueDrops:null,captureDrops:null,interfaceDrops:null},
      sessions:[{id:q?'LAB-14':'LAB-01',port:q?'Port 14':'Port 8',mac:asset.mac,segment:'30',
        state:'active',role:q?'Office':'Onboarding',start:1,updated:now,expires:now+120,managed:q,
        asset:match?asset.id:null,binding:match?'matched':'certificate_mismatch'}]};
  }else if(s.source.live && s.persistent){
    try{
      const f=await request('sessions',{'X-Censorate-Session':s.source.session});
      if(!f)return;
      if(f.version!==configuration().version)throw Error('Registry changed. Refresh Devices.');
      s.feed=f;
    }catch(e){nacNotice(e.message)}
  }
}
function nacJump(frame){
  if(capture.stream?.following)capture.stream.toggle();
  if(!lookup(frame)){nacNotice('Frame outside this view. Refresh or follow the current stream.');return}
  nacDialog.close();if(timelineOpen)setTimeline(false);choose(frame);
}
function pilotStatus(pilot,row){
  if(!pilot)return '';
  const reason=row?.controller?.reason||pilot.readback;
  const why={
    role_confirmed:'Switch and RADIUS report the same role for this attachment.',
    role_mismatch:'The switch and RADIUS disagree. Check the effective role on the switch.',
    attachment_mismatch:'Attachment changed. Check session start, port, VLAN and sender.',
    before_accounting:'Refresh switch state after the latest accounting update.',
    switch_conflict:'Several switch records claim this session, port or sender.',
    switch_missing:'The switch did not report this session.',
    identity_unverified:'Resolve the identity evidence before comparing switch state.',
    policy_unresolved:'No single eligible policy for this session.',
    outside_profile:'Review the policy and the approved role pair.',
    unmapped_role:'Switch role is absent from this profile.',
    identity_unavailable:'Refresh the signed accounting feed.',
    profile_blocked:'Profile check failed. '+pilot.issues.map(i=>i.code+' / '+i.field).join(', '),
    profile_changed:'Profile or inventory changed. Check both and restart the review.',
    profile_unavailable:'Check the local profile and inventory files.',
    target_mismatch:'Switch model, software or inventory digest differs.',
    wrong_switch:'The two sources report different switches.',
    wrong_scope:'Check the switch export site and sensor.',
    invalid_signature:'Switch export signature failed. Check the pinned issuer.',
    invalid_feed:'Switch export format is invalid.',
    feed_stale:'Switch export expired or is dated in the future.',
    rollback:'The switch sequence went backwards or was reused with different data.',
    clock_error:'The local clock moved backwards.',
    unavailable:'Check the switch export, owner and file permissions.',
    ready:'No signed identity for this sender.'
  };
  const aligned=row?.controller?.status==='matched';
  const identityIssue=reason==='identity_unverified' && reviewReasons[row?.reason];
  const label=aligned?(row.comparison==='agree'?'Evidence aligned':'Policy differs'):'Review required';
  const count=pilot.sessions==null?'':pilot.matched+'/'+pilot.sessions+' roles confirmed'+
    (pilot.unmatchedSwitch?' · '+pilot.unmatchedSwitch+' unpaired on switch':'');
  return '<section id="pilotStatus" class="decision'+(aligned && row.comparison==='agree'?' good':'')+'">'+
    '<div class="cap">Controller pilot · '+esc(pilot.model)+' / '+esc(pilot.software)+'</div>'+
    '<strong>'+label+'</strong><p>'+esc(identityIssue||why[reason]||'Check the switch evidence.')+'</p>'+
    '<div class="sub">'+esc(pilot.profile)+' v'+pilot.revision+(pilot.sequence?' · readback #'+pilot.sequence:'')+
    (count?'<br>'+count:'')+' · Read only · Hardware unverified</div></section>';
}
function nacSession(row){
  const s=nacState,r=s.report.review,el=$('nacDetail');
  if(r?.status==='ready' && !row && s.watch?.selected){
    el.innerHTML='<div class="cap">Session changed</div><h2>Previous session unavailable</h2>'+
      '<p>The selected binding is no longer in the current evidence. Select a current session to inspect it.</p>';
    return;
  }
  if(!r || r.status!=='ready' || !row){
    el.innerHTML=pilotStatus(r?.pilot,row)+'<h2>Session review</h2><p>'+esc(r?reviewReasons[r.status]||'No current sessions or observations.':
      s.source.live?'Refresh an active Linux sensor with a private registry and a pinned RADIUS source.':
      'Live identity requires an active Linux sensor and a signed RADIUS export. A saved capture cannot establish trust. Open either lab for a training comparison.')+'</p>';
    return;
  }
  const d=s.report.items.find(a=>a.id===row.device),training=r.mode==='training';
  const facts=(k,v)=>'<div><span>'+k+'</span><b>'+esc(String(v??'—'))+'</b></div>';
  const loss=r.coverage,count=n=>n??'—';
  const status=training?'Training example':row.verified?'Source attested · EAP-TLS':'Binding needs review';
  const age=v=>v==null?'—':Math.max(0,r.now-v)+' s ago';
  el.innerHTML='<div class="cap">'+status+'</div><h2>'+esc(nacAsset(row)?.name||d?.address||(row.session?'Session '+row.session:'Unknown device'))+'</h2>'+
    '<div class="sub">'+esc(r.nas)+' / '+esc(row.port||'—')+' / VLAN '+esc(row.segment)+' / '+esc(row.session||'No session')+'</div>'+
    pilotStatus(r.pilot,row)+
    '<div class="facts">'+facts(r.pilot?'RADIUS role':'Reported role',row.current)+
    (r.pilot?facts('Effective switch role',row.controller?.role):'')+facts('Local rule · v'+r.version,row.proposed)+
    (r.pilot?facts('Switch readback',age(r.pilot.issued)):'')+
    facts('Accounting update',age(row.updated))+facts('Last packet',age(row.lastSeen))+
    facts('Sensor / scope',loss.interface+' / '+loss.scope)+facts('Drops · capture / interface / queue',
      [loss.captureDrops,loss.interfaceDrops,loss.queueDrops].map(count).join(' / '))+'</div>'+
    (r.pilot?'<p>'+esc(row.controller?.reason==='identity_unverified'?'No proposal until the identity and attachment are verified.':
      reviewReasons[row.reason]||'Review the evidence.')+'</p>':
      '<div class="decision'+(row.comparison==='agree'?' good':'')+'"><strong>'+
      (row.comparison==='agree'?'Roles agree':row.comparison==='differ'?'Roles differ':'Review required')+'</strong><p>'+
      esc(reviewReasons[row.reason]||'Review the evidence.')+'</p></div>')+
    '<div class="sub">'+(training?'Synthetic session · no credential verified':'Signed export #'+r.sequence+' · '+age(r.issued))+
    ' · 0 network changes</div>'+
    (row.roleChange?'<div class="alertbar" id="roleChange"><b>Reported role change · exports #'+row.roleChange.previousSequence+
      ' → #'+r.sequence+'</b><br>'+esc(row.roleChange.from)+' → '+esc(row.roleChange.to)+
      ' · Same session and port. Service access remains untested.</div>':'')+
    '<div class="sub">As of '+(training?'replay time':new Date(r.now*1000).toISOString())+' · — means unreported</div>'+
    '<div class="evidence">'+(row.frame?'<button id="sessionPacket">Frame '+pad(row.frame)+'</button>':'')+
    (d?.alert?'<button class="signal" id="sessionAlert">Inspect DNS alert →</button>':'')+'</div>';
  if(row.frame)$('sessionPacket').onclick=()=>nacJump(row.frame);
  if(d?.alert)$('sessionAlert').onclick=()=>nacAlert(d);
}
function nacAlert(row){
  const el=$('nacDetail'),pairs=row.alert.pairs;
  const links=pairs.map(h=>'<button data-nx="'+h.response+'">'+pad(h.query)+' → '+pad(h.response)+'</button>').join('');
  el.innerHTML='<div class="cap signal">Suspicious activity · investigate</div><h2>'+esc(nacAsset(row)?.name||row.address||row.mac)+'</h2>'+
    '<div class="sub">'+esc(row.mac)+' / VLAN '+esc(row.segment)+' / '+esc(row.address)+'</div>'+
    '<div class="decision"><strong>'+pairs.length+' failed DNS lookups</strong><p>At least 5 matched NXDOMAIN replies in 60 seconds. A broken configuration can also cause this pattern.</p></div>'+
    '<div class="cap">Query → reply · select to inspect</div><div class="evidence">'+links+'</div>'+
    '<p>Confirm the device and session. Check the resolver, recent configuration changes and endpoint telemetry before containment.</p>'+
    '<div class="nacLine"><button id="alertSession">Check session</button><button id="previewZone" class="primary">Preview quarantine</button></div>';
  for(const b of el.querySelectorAll('[data-nx]'))b.onclick=()=>nacJump(Number(b.dataset.nx));
  $('alertSession').onclick=()=>nacAction(async()=>{
    await openDevices('sessions');
    const i=nacState.report.review?.items.findIndex(x=>x.device===row.id);
    if(i>=0)nacPane('sessions',i);
  });
  $('previewZone').onclick=()=>nacZone(row,false);
}
function nacZone(row,release,back=()=>nacAlert(row)){
  const s=nacState,el=$('nacDetail');
  const session=s.report.review?.items.find(r=>r.device===row.id && (r.verified || s.lab));
  const asset=nacAsset(row)?.name||row.address||row.mac;
  const role=session?.current||'Unconfirmed role';
  $('nacMode').textContent='SIMULATION ONLY';
  el.innerHTML='<div class="cap">Quarantine zone · exercise only</div><h2>'+esc(asset)+'</h2>'+
    '<div class="sub">One endpoint · '+esc(session?.port||'Port unconfirmed')+' · '+esc(session?.session||'Session unconfirmed')+'</div>'+
    (release?
      '<div class="decision"><strong>Return to service · pending review</strong><p>Restore '+esc(role)+' only after independent checks and approval.</p></div>'+
      '<p>1. Investigate the evidence. Repair the configuration or remediate the endpoint, then verify its health.</p>'+
      '<p>2. Reauthenticate the device. Confirm the new session, owner, port and current policy.</p>'+
      '<p>3. Obtain approval, verify the restored role on the controller and test both permitted and restricted services.</p>':
      '<div class="decision"><strong>'+esc(role)+' → Quarantine</strong><p>Proposed scope for investigation. A network administrator must confirm the session and approve any change separately.</p></div>'+
      '<div class="zone"><div><b>KEEP AVAILABLE</b>Approved DNS and DHCP<br>Remediation server</div><div><b>RESTRICT</b>Business applications<br>Peer devices and Internet</div></div>'+
      '<p>Verify the role on the controller. Test remediation access and business restrictions independently.</p>')+
    '<div class="sub">No controller connected · 0 network changes</div><div class="evidence"><button id="zoneBack">Back to evidence</button>'+
    (release?'':'<button id="releasePlan">Review release criteria →</button>')+'</div>';
  $('zoneBack').onclick=back;
  if(!release)$('releasePlan').onclick=()=>nacZone(row,true,back);
}

// The operator chooses a batch for this window. Re-evaluate the current
// packets in the same C++ worker as MCP. Nothing enters the registry or PCAP.
$('endpointTrust').onclick=()=>{
  if(!nacState.pin)return $('endpointTrustFile').click();
  nacState.pin=null;
  nacAction(async()=>{await openDevices();nacNotice('Pin cleared. Unsigned imports are unverified.')});
};
$('endpointTrustFile').onchange=e=>{
  const file=e.target.files[0],origin=capture;e.target.value='';
  if(!file || capture.snapshot || nacState.lab || capture.admissionLab)return;
  nacAction(async()=>{
    await openDevices();
    if(!crypto.subtle)throw Error('Open the viewer locally in a browser with Ed25519 support.');
    if(file.size>262144)throw Error('Enrollment file exceeds 256 KiB.');
    const raw=new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer());
    const {issuer}=JSON.parse(raw);
    if(typeof issuer!=='string'||!/^[0-9a-f]{64}$/.test(issuer))throw Error('Invalid public key.');
    const key=await crypto.subtle.importKey('raw',endpointHex(issuer),'Ed25519',false,['verify']);
    if(origin!==capture)throw Error('Capture changed.');
    nacState.pin={captureId:origin.captureId,key,raw};
    $('endpointTrust').textContent='Clear pin';
    nacNotice('Pinned '+issuer.slice(0,16)+'… for this capture. Choose a signed file under Endpoint telemetry.');
  });
};
function endpointHex(text){return Uint8Array.from(text.match(/../g),x=>parseInt(x,16))}
$('endpointOpen').onclick=()=>$('endpointFile').click();
$('endpointFile').onchange=e=>{
  const file=e.target.files[0];e.target.value='';
  if(!file || capture.snapshot || nacState.lab || capture.admissionLab)return;
  nacAction(async()=>{
    const origin=capture,live=origin.stream;
    if(nacState.report)nacPane('observed');
    if(file.size>262144)throw Error('Endpoint telemetry exceeds 256 KiB.');
    const pin=nacState.pin?.captureId===origin.captureId?nacState.pin:null;
    let data=new Uint8Array(await file.arrayBuffer());
    const decode=bytes=>new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);
    let signature;
    if(pin){
      signature=decode(data.subarray(0,128));
      data=data.subarray(128);
      if(data[0]!==10 || !/^[a-f0-9]{128}$/.test(signature) ||
        !await crypto.subtle.verify('Ed25519',pin.key,endpointHex(signature),data.subarray(1)))
        throw Error('Invalid endpoint signature. This capture requires a signed report.');
      data=data.subarray(1);
    }else if(data[128]===10 && /^[a-f0-9]{128}$/.test(decode(data.subarray(0,128)))){
      throw Error('Choose Pin source and select the independent enrollment file first.');
    }
    const raw=decode(data);
    if(origin!==capture || live!==origin.stream)throw Error('Capture changed. Select the file again.');
    await openDevices();
    const s=nacState,packets=live?.packets||rows;
    if(origin!==capture || live!==origin.stream || s.source.id!==origin.captureId)throw Error('Capture changed.');
    const loss=()=>!!live && (!!live.dropped || live.stats?.captureDrops>0 ||
      live.stats?.interfaceDrops>0 || live.stopping || origin.stream!==live);
    const input={endpoint:raw,...(pin?{trust:pin.raw}:{}),registry:configuration(),liveNow:live?Date.now()*1000:0,loss:!!loss(),
      unknownLoss:!!live && (live.stats?.captureDrops==null || live.stats?.interfaceDrops==null)};
    const first=packets[0]?.id;
    const batch=packets.map(p=>JSON.stringify([p.id,p.us,p.observation||null,p.op,!!p.untimed,p.flow,p.src,p.dst])+'\n').join('');
    const report=await nacWorker(JSON.stringify(input)+'\n'+batch);
    if(origin!==capture || live && (live!==origin.stream || live.packets[0]?.id!==first || (!input.loss && loss())))
      throw Error('Capture changed. Refresh the comparison.');
    if(pin && live){
      const {sequence,issuedUs}=report.sourceReport;
      if(pin.last && (sequence<pin.last.sequence || issuedUs<pin.last.issuedUs ||
         (sequence===pin.last.sequence && signature!==pin.last.signature)))throw Error('Endpoint sequence rollback.');
      pin.last={sequence,issuedUs,signature};
    }
    endpointView(report);
  });
};
function endpointView(report){
  const s=nacState,el=$('nacDetail');
  const label={site_mismatch:'Site differs',clock_uncertain:'Packet times uncertain',no_packet:'No matching SYN',
    coverage_incomplete:'Live coverage incomplete',ambiguous_socket:'Competing socket records',
    address_conflict:'Address ownership conflict',registration_required:'Check registration and sender',
    stale_connection:'Connection outside time window',instance_conflict:'Process identity conflict',
    ambiguous_verdict:'Multiple verdicts',no_verdict:'No matching detection',stale_verdict:'Detection outside time window',
    reported_benign:'Reported benign',reported_suspicious:'Investigate',review_quarantine:'Review quarantine'};
  const first=report.items.find(item=>item.reason==='review_quarantine')||report.items.find(item=>item.device);
  const focus=first && s.report.items.findIndex(row=>row.id===first.device);
  if(first && focus>=0)nacPane('observed',focus);
  if(s.source.live && (report.reviewCount || report.sourceVerified)){
    const valid=report.items.filter(r=>r.reason==='review_quarantine');
    const until=Math.min(Math.min(...valid.map(r=>Math.min(r.packetUs,r.detectionUs)))+report.freshnessUs,
      report.sourceVerified?report.sourceReport.issuedUs+report.alertWindowUs:Infinity);
    if(until<=Date.now()*1000){nacPane('observed');nacNotice('Endpoint evidence expired. Select fresh events.');return}
    s.endpointExpiry=setTimeout(nacInvalidate,Math.ceil(until/1000)-Date.now());
  }
  $('nacMode').textContent='EVIDENCE ONLY';
  const cards=report.items.map((r,i)=>{
    const hit=r.reason==='review_quarantine';
    return '<div class="hit'+(hit?' flag':'')+'"><div class="line"><strong>'+esc(r.process)+'</strong>'+
      '<span class="reason">'+esc(label[r.reason]||r.reason)+'</span></div>'+
      '<p>'+esc(nacAsset(r)?.name||r.mac)+' · '+esc(r.instance)+' · TCP '+esc(r.local)+' → '+esc(r.remote)+'</p>'+
      '<div class="line"><span class="sub">'+esc(r.connection)+(r.frame?' · '+r.deltaUs+' µs apart':'')+
      (r.detection?'<br>'+esc(r.detection)+' · External verdict · '+esc(r.verdict):'')+'</span>'+
      (r.frame?'<button data-syn="'+r.frame+'">'+pad(r.frame)+' / '+esc(r.flow)+' ↗</button>':'')+'</div>'+
      (hit?'<div class="nacLine"><button data-bind="'+i+'">Check session</button>'+
        '<button data-plan="'+i+'">Preview quarantine</button></div>':'')+'</div>';
  });
  el.innerHTML='<section id="endpointReview"><div class="cap">Endpoint telemetry · '+esc(report.site)+'</div>'+
    '<h2>'+report.reviewCount+' connection'+(report.reviewCount===1?'':'s')+' for quarantine review</h2>'+
    '<div class="sub">'+esc(report.source)+(report.sourceVerified?' · Signature verified · '+esc(report.sourceReport.engine)+
      ' · '+esc(report.sourceReport.rule)+' · '+(s.source.live?'Frozen window':'Historical replay'):' · Unverified import · Frozen window')+
      ' · 0 network changes</div>'+
    (report.lossCountersUnknown?'<p>Some live drop counters are unavailable. Coverage is uncertain.</p>':'')+
    '<p>Only a unique socket and process match can support a review. Confirm the active session and obtain independent approval.</p>'+
    cards.join('')+'</section>';
  el.scrollTop=0;
  for(const b of el.querySelectorAll('[data-syn]'))b.onclick=()=>nacJump(Number(b.dataset.syn));
  for(const b of el.querySelectorAll('[data-bind],[data-plan]')){
    const match=report.items[Number(b.dataset.bind??b.dataset.plan)];
    const device=s.report.items.find(d=>d.id===match.device && d.asset===match.asset);
    if(!device){b.disabled=true;continue}
    if(b.hasAttribute('data-plan'))b.onclick=()=>nacZone(device,false,()=>endpointView(report));
    else b.onclick=()=>nacAction(async()=>{
      await openDevices('sessions');
      const index=s.report.review?.items.findIndex(r=>r.device===device.id && r.asset===device.asset);
      if(index>=0)nacPane('sessions',index);
      else if(s.report.review)nacNotice('No current matching device session. Verify the attachment independently.');
    });
  }
}
