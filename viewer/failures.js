// Independent of the manual pin. Keep only serialized, redacted observations
// and a small index. Never retain source rows, bytes or fields through a closure.
const failureLimits=flowSpec.retention;
function newHistory(captureId=null,source=''){
  return {captureId,source,incidents:new IncidentIndex(captureId),items:[],bytes:0,evicted:0,unverified:0,oversize:0};
}
let failures=newHistory(),failureLive=false,failureFocus=null;
function observeExchange(anchor,find){
  const {incidents:index}=failures;
  index.tick(anchor);
  const rule=flowRule(anchor),failure=rule.status==='failure';
  if(!failure && (rule.status!=='success' || !index.watching(rule.layer)))return false;
  const {finding,evidence,peer}=verifyExchange(anchor,find);
  if(finding.status!==rule.status){if(failure)failures.unverified++;return failure}
  if(evidence.size>snapshotSpec.maxFrames){if(failure)failures.oversize++;return failure}
  const packets=[...evidence].sort((a,b)=>a-b).map(find);
  const file=projectSnapshot(packets,failures,anchor.id,true);
  for(const row of file.frames){
    if(row.op==='TCP_SYN'){row.related=0;row.additionalFrames=[]}
  }
  const body=JSON.stringify(file)+'\n',bytes=snapshotEncoder.encode(body).length;
  if(bytes>Math.min(failureLimits.maxBytes,snapshotSpec.maxBytes)){
    if(failure)failures.oversize++;
    return failure;
  }
  try{readSnapshot(file)}catch{if(failure)failures.unverified++;return failure}
  const free=()=>failureLimits.maxBytes-failures.bytes-index.retryBytes;
  while(failure && failures.items.length && (failures.items.length>=failureLimits.maxCases || bytes>free())){
    const old=failures.items.pop();
    index.evict(old.focus);
    failures.bytes-=old.bytes;
    failures.evicted++;
  }
  const request=anchor.op==='TCP_OPEN'?find(peer.related):peer;
  const changed=index.observe(anchor,request,rule,packets,body,bytes,free());
  if(failure){
    failures.bytes+=bytes;
    failures.items.unshift({focus:anchor.id,op:anchor.op,count:packets.length,body,bytes});
  }
  return changed;
}
function replaceHistory(action='Scanning this capture'){
  return !failures.items.length || confirm(action+' clears the current failure history. Save any cases you need first. Your manual pin is separate.');
}
function beginFailureSession(captureId,enabled){
  failureLive=true;
  failures=newHistory(enabled?captureId:null,enabled?'Live capture':'');
  failureFocus=incidentFocus=null;
  refreshFailures();
}
function endFailureSession(){
  failureLive=false;
  failures.incidents.previous=null;
  if(failures.source==='Live capture')failures.source='Stopped capture';
  refreshFailures();
}
function chosenFailure(){
  return failures.items.find(item=>item.focus===failureFocus);
}
function refreshFailures(){
  const f=failures,n=f.items.length;
  const trigger=$('failures'),dialog=$('failureDialog');
  trigger.textContent='Failures'+(f.captureId?' · '+n:'');
  trigger.classList.toggle('keeping',!!f.captureId);
  if(!dialog.open)return;
  const locked=failureLive || $('open').disabled;
  const scan=!locked && !capture.snapshot && !capture.header;
  $('scanFailures').hidden=!scan;
  $('failureMode').textContent=f.captureId?
    (f.source+'  /  '+f.captureId.slice(0,8)+(capture.captureId!==f.captureId?'  /  other session':'')):
    (locked?'Live retention is off':'No cases retained');
  $('failureHelp').textContent=locked?
    (f.captureId?'Watching for linked HTTP errors, DNS NXDOMAIN and TCP refusals across the live window.':'Select Keep failures before starting a capture to preserve verified failures automatically.'):
    scan?'Scan all decoded frames for linked HTTP errors, DNS NXDOMAIN and TCP refusals, including hidden rows.':
    capture.snapshot?'Imported snapshots are reported evidence. Scan the original capture to find other failures.':
    'Only verified failures preserved during capture appear here. Choose Keep failures before starting the next session.';
  for(const [id,count] of Object.entries({failureKept:n,failureEvicted:f.evicted,failureSkipped:f.unverified,failureLarge:f.oversize})){
    $(id).textContent=integer(count);
  }
  $('failurePolicy').textContent=integer(f.bytes+f.incidents.retryBytes)+' B / 1 MiB · Up to '+failureLimits.maxCases+' cases · Redacted, in memory only. '+(f.incidents.skippedRetries?integer(f.incidents.skippedRetries)+' retries over budget. ':'')+'Save before closing.';
  $('byCase').setAttribute('aria-pressed',String(!incidentMode));
  $('byIncident').setAttribute('aria-pressed',String(incidentMode));
  $('byIncident').textContent='Incidents · '+f.incidents.groups.length;
  $('casePane').hidden=$('openFailure').hidden=$('saveFailure').hidden=incidentMode;
  $('incidentPane').hidden=$('saveIncident').hidden=!incidentMode;
  $('showRetry').hidden=true;
  if(incidentMode){
    $('failureHelp').textContent='Grouped within '+(flowSpec.incidents.windowUs/1000000)+' s of the first failure. Select a row for its linked frames.';
    renderIncidents(locked);
  }
  const list=$('failureRows');
  const scroll=list.scrollTop,focused=list.contains(document.activeElement)?document.activeElement.dataset.focus:null;
  list.replaceChildren();
  if(failureFocus===null && n)failureFocus=f.items[0].focus;
  for(const item of f.items){
    const b=document.createElement('button');
    b.dataset.focus=String(item.focus);
    b.setAttribute('aria-pressed',String(failureFocus===item.focus));
    for(const text of [pad(item.focus),ruleIndex.get(item.op).title,item.count+' frames']){
      const span=document.createElement('span');span.textContent=text;b.append(span);
    }
    list.append(b);
  }
  if(!n)list.textContent=f.captureId?'No verified failures retained.':'No saved exchanges here yet.';
  list.scrollTop=scroll;
  if(focused)list.querySelector('[data-focus="'+focused+'"]')?.focus({preventScroll:true});
  const item=chosenFailure();
  $('failureDetail').hidden=failureFocus===null;
  $('openFailure').disabled=!item||locked;
  $('openFailure').textContent=locked?'Stop capture to open':'Open timeline';
  $('saveFailure').disabled=!item;
  $('clearFailures').disabled=!n&&!f.evicted&&!f.unverified&&!f.oversize;
  $('failureEvidence').replaceChildren();
  $('failureUnknown').textContent=$('failureCitation').textContent='';
  if(!item){
    $('failureName').textContent='Selected case rotated out';
    $('failureObserved').textContent='Choose a retained response to inspect it.';
    return;
  }
  const rule=ruleIndex.get(item.op);
  $('failureName').textContent=rule.title;
  $('failureObserved').textContent=rule.observed;
  $('failureUnknown').textContent=rule.unknown;
  $('failureCitation').textContent=f.captureId+'#'+item.focus;
  for(const r of JSON.parse(item.body).frames){
    const chip=document.createElement('span');
    chip.textContent=pad(r.id)+' '+r.op;
    $('failureEvidence').append(chip);
  }
}
function setupFailures(){
  setupIncidents();
  const d=$('failureDialog');
  $('failures').onclick=()=>{
    stop();
    failureFocus=incidentFocus=null;
    incidentMode=false;
    d.showModal();refreshFailures();$('failureRows').scrollTop=0;
  };
  $('failureRows').onclick=e=>{
    const b=e.target.closest('button[data-focus]');
    if(b){failureFocus=Number(b.dataset.focus);refreshFailures()}
  };
  d.onclose=()=>{
    if(d.open)return;
    failureFocus=incidentFocus=null;
    $('incidentSteps').replaceChildren();
    $('incidentSelect').replaceChildren();
    $('incidentId').textContent=$('retryDetail').textContent='';
    $('failureRows').replaceChildren();
    $('failureEvidence').replaceChildren();
    $('failureCitation').textContent=$('failureMode').textContent='';
  };
  $('closeFailures').onclick=()=>d.close();
  $('scanFailures').onclick=()=>{
    if(failureLive || $('open').disabled || capture.snapshot || capture.header || !replaceHistory())return;
    failures=newHistory(capture.captureId,lab?'Demo':'File scan');
    for(const p of rows)observeExchange(p,lookup);
    failures.incidents.previous=null;
    failureFocus=incidentFocus=null;refreshFailures();$('failureRows').scrollTop=0;
  };
  $('clearFailures').onclick=()=>{
    if(!confirm('Clear the redacted history and counts in this tab? Live retention, a manual pin and downloaded files stay unchanged.'))return;
    failures=failureLive?newHistory(failures.captureId,failures.source):newHistory();
    failureFocus=incidentFocus=null;refreshFailures();
  };
  $('openFailure').onclick=()=>{
    const item=chosenFailure();
    if(!item || $('open').disabled || failureLive)return;
    const snapshot=readSnapshot(JSON.parse(item.body));
    d.close();dismiss();loadCapture(snapshot);setTimeline(true);
  };
  $('saveFailure').onclick=()=>{
    const item=chosenFailure();
    if(item)saveFile(new Blob([item.body],{type:'application/json'}),
      failures.captureId+'-'+item.focus+'-redacted.censorate.json');
  };
  document.addEventListener('captureloaded',refreshFailures);
}
