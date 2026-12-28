// Only session-local equality tags survive projection. Endpoint and request
// strings never enter the case index or an incident report.
class IncidentIndex {
  constructor(captureId){
    this.captureId=captureId;
    this.salt=crypto.getRandomValues(new Uint32Array(2));
    this.groups=[];
    this.previous=null;
    this.clockStart=0;
    this.elapsed=0;
    this.retryBytes=0;
    this.skippedRetries=0;
  }
  tick(p){
    if(p.untimed || p.us<this.previous){
      for(const group of this.groups)group.active=false;
      this.elapsed=0;
      this.clockStart=p.untimed?p.id+1:p.id;
    }else if(this.previous!==null)this.elapsed+=p.us-this.previous;
    this.previous=p.untimed?null:p.us;
  }
  watching(layer){
    return this.groups.some(g=>g.active && g.layer===layer && this.elapsed-g.start<=flowSpec.incidents.windowUs);
  }
  tag(p){
    let value=p.src.slice(0,p.src.lastIndexOf(':'))+'|'+p.dst+'|'+p.op+'|';
    if(p.op.startsWith('HTTP_'))value+=p.httpTarget;
    if(p.op.startsWith('DNS_'))value+=(p.layers.some(l=>l.name==='UDP')?'udp|':'tcp|')+p.evidence.slice(p.evidence.indexOf(' / '));
    // Two independent 32-bit accumulators. Never used as a public identifier.
    let [a,b]=this.salt;
    for(let i=0;i<value.length;i++){
      a=Math.imul(a^value.charCodeAt(i),16777619);
      b=Math.imul(b^value.charCodeAt(i),0x5bd1e995);
    }
    return a+'/'+b;
  }
  evict(frame){
    const i=this.groups.findIndex(g=>g.hits[0].frame===frame);
    if(i<0)return;
    const g=this.groups[i];
    g.hits.shift();
    g.partial=true;
    if(!g.hits.length){
      this.retryBytes-=g.retry?.bytes||0;
      this.groups.splice(i,1);
    }
  }
  observe(p,request,rule,packets,body,bytes,available){
    const timed=packets[0].id>=this.clockStart;
    const tag=this.tag(request),layer=rule.layer;
    const comparable=layer!=='HTTP' || !!request.httpTarget;
    const i=this.groups.findIndex(g=>comparable && timed && g.active && g.layer===layer && g.tag===tag &&
      this.elapsed-g.start<=flowSpec.incidents.windowUs);
    const success=rule.status==='success';
    if(success && (i<0 || packets[0].id<=this.groups[i].last))return false;
    if(success && bytes>available){this.skippedRetries++;return true}
    const g=i<0?{id:this.captureId+'#i'+p.id,layer,tag,start:this.elapsed,hits:[],
      timed,active:timed && comparable,partial:false}:this.groups.splice(i,1)[0];
    g.last=p.id;
    if(success){
      g.active=false;
      g.retry={at:this.elapsed,body,bytes};
      this.retryBytes+=bytes;
    }else g.hits.push({frame:p.id,flow:p.flow,op:p.op,at:this.elapsed});
    this.groups.push(g);
    return true;
  }
  summary(g,detail=false){
    const start=g.hits[0],end=g.hits.at(-1);
    const gap=at=>g.timed?at-start.at:null;
    const result={id:g.id,layer:g.layer,ops:[...new Set(g.hits.map(h=>h.op))],failures:g.hits.length,
      flowCount:new Set(g.hits.map(h=>h.flow)).size,partial:g.partial,firstFrame:start.frame,
      lastFrame:g.last,spanUs:gap(end.at),status:!g.retry?'no_success_observed':g.layer==='HTTP'?'possible_retry':'retry_succeeded'};
    if(detail){
      result.events=g.hits.map(h=>({id:this.captureId+'#'+h.frame,op:h.op,flow:h.flow,elapsedUs:gap(h.at)}));
      result.recovery=g.retry?{elapsedUs:gap(g.retry.at),snapshot:JSON.parse(g.retry.body)}:null;
    }
    return result;
  }
  list(){
    return {enabled:true,windowUs:flowSpec.incidents.windowUs,retryBytes:this.retryBytes,
      skippedRetries:this.skippedRetries,items:this.groups.map(g=>this.summary(g)).reverse()};
  }
  get(id){
    const g=this.groups.find(r=>r.id===id);
    return g?this.summary(g,true):null;
  }
}

let incidentMode=false,incidentFocus=null;
function shortInterval(us){
  if(us===null)return 'No clock';
  if(us===0)return '0 s';
  if(us<1000)return us+' µs';
  if(us<1000000)return Number((us/1000).toFixed(1))+' ms';
  return Number((us/1000000).toFixed(2))+' s';
}
function selectedIncident(){
  return failures.incidents.get(incidentFocus);
}
function renderIncidents(locked){
  const index=failures.incidents,items=index.list().items;
  const select=$('incidentSelect');
  if(incidentFocus===null && items.length)incidentFocus=items[0].id;
  const current=selectedIncident();
  select.replaceChildren();
  if(!current)select.add(new Option(items.length?'Selection rotated out':'No incidents',''));
  for(const item of items){
    const label='#'+item.firstFrame+'  ·  '+item.layer+'  /  '+item.failures+
      (item.failures===1?' failure':' failures')+(item.status==='possible_retry'?'  /  Possible retry':item.status==='retry_succeeded'?'  /  Retry succeeded':'');
    select.add(new Option(label,item.id,false,item.id===incidentFocus));
  }
  select.disabled=!items.length;
  $('incidentBody').hidden=!current;
  $('saveIncident').disabled=!current;
  $('showRetry').hidden=!current?.recovery;
  $('showRetry').disabled=locked;
  $('showRetry').textContent=locked?'Stop to open retry':'Open retry';
  const steps=$('incidentSteps');
  const scroll=steps.scrollTop,focus=steps.contains(document.activeElement)?document.activeElement.dataset.case:null;
  steps.replaceChildren();
  if(!current){
    $('incidentId').textContent=$('retryDetail').textContent='';
    return;
  }
  const {layer,failures:count,flowCount,spanUs,partial,events,recovery}=current;
  $('incidentState').textContent=!recovery?'No success observed':layer==='HTTP'?'2xx · Possible retry':'✓ Retry succeeded';
  $('incidentState').classList.toggle('confirmed',!!recovery);
  $('incidentLayer').textContent=layer+'  /  '+current.ops.map(o=>o.split('_').slice(1).join(' ')).join(' + ');
  $('incidentCount').textContent=count;
  $('incidentFlows').textContent=flowCount;
  $('incidentSpan').textContent=shortInterval(spanUs);
  $('incidentRetry').textContent=recovery?shortInterval(recovery.elapsedUs):'—';
  $('incidentCaution').textContent=(failures.source==='Imported report'?
    'Reported grouping. Redaction prevents rechecking the original target. ':'')+(partial?'Earlier failures rotated out. ':'')+
    (spanUs===null?'Timing unavailable. This observation stands alone. ':
    layer==='HTTP'?'New matches require a complete Host and identical method, target and query. ':
    layer==='DNS'?'Same client, resolver, transport and decoded question. ':'Same client and destination socket. ')+
    (recovery?'Check the application result separately.':'A later matching request must succeed to show a retry.');
  $('incidentId').textContent=current.id;
  for(const ev of events){
    const id=Number(ev.id.split('#')[1]);
    const item=failures.items.find(r=>r.focus===id);
    const row=document.createElement('button');
    row.dataset.case=id;
    for(const value of [ev.elapsedUs===null?'—':'+'+shortInterval(ev.elapsedUs),'Flow '+ev.flow,ev.op,
          JSON.parse(item.body).frames.map(r=>pad(r.id)).join(' → '),'View ›']){
      const cell=document.createElement('span');cell.textContent=value;row.append(cell);
    }
    steps.append(row);
  }
  $('retryDetail').textContent=$('retryDetail').title='';
  if(recovery){
    const {frames,focus}=recovery.snapshot;
    $('retryDetail').textContent='✓  '+frames.at(-1).op+'    /    Flow '+frames.at(-1).flow+
      '    /    '+frames.map(r=>pad(r.id)).join(' → ');
    $('retryDetail').title='Matched successful response '+pad(focus);
  }
  $('retryDetail').hidden=!recovery;
  steps.scrollTop=scroll;
  if(focus)steps.querySelector('[data-case="'+focus+'"]')?.focus({preventScroll:true});
}
function setupIncidents(){
  $('byCase').onclick=()=>{incidentMode=false;refreshFailures()};
  $('byIncident').onclick=()=>{incidentMode=true;refreshFailures()};
  $('incidentSelect').onchange=e=>{incidentFocus=e.target.value||null;refreshFailures();$('incidentSteps').scrollTop=0};
  $('incidentSteps').onclick=e=>{
    const b=e.target.closest('button[data-case]');
    if(!b)return;
    failureFocus=Number(b.dataset.case);
    incidentMode=false;refreshFailures();
    $('failureRows').querySelector('[aria-pressed=true]')?.focus();
  };
  $('showRetry').onclick=()=>{
    const retry=selectedIncident()?.recovery;
    if(!retry || failureLive || $('open').disabled)return;
    $('failureDialog').close();dismiss();loadCapture(readSnapshot(retry.snapshot));setTimeline(true);
  };
  $('saveIncident').onclick=()=>{
    const item=selectedIncident();
    if(!item)return;
    const cases=item.events.map(e=>JSON.parse(failures.items.find(row=>e.id===failures.captureId+'#'+row.focus).body));
    const report={schema:'censorate.incident.v1',windowUs:flowSpec.incidents.windowUs,incident:item,cases};
    saveFile(new Blob([JSON.stringify(report)+'\n'],{type:'application/json'}),
      failures.captureId+'-'+item.firstFrame+'-incident.json');
  };
}

// A report asserts the relationship between independently redacted cases.
// Check each exchange again. No report is fed to the live matching logic.
const incidentMaxBytes=flowSpec.retention.maxBytes+16384; // room for the bounded index
function readIncident(doc){
  const ok=checkSnapshot,span=flowSpec.incidents.windowUs;
  const exact=(obj,names)=>ok(obj && typeof obj==='object' && !Array.isArray(obj) &&
    Object.keys(obj).length===names.length && names.every(k=>Object.hasOwn(obj,k)));
  exact(doc,['schema','windowUs','incident','cases']);
  const {incident:i,cases}=doc;
  ok(doc.schema==='censorate.incident.v1' && doc.windowUs===span && Array.isArray(cases) &&
    cases.length>0 && cases.length<=failureLimits.maxCases);
  exact(i,['id','layer','ops','failures','flowCount','partial','firstFrame','lastFrame','spanUs','status','events','recovery']);
  const cid=cases[0].captureId;
  const timed=i.spanUs!==null;
  ok(Array.isArray(i.events) && i.events.length===cases.length && typeof i.partial==='boolean' &&
    (timed || (cases.length===1 && !i.partial && !i.recovery)) && typeof i.id==='string' &&
    /^[a-f0-9]{32}#i[1-9][0-9]{0,9}$/.test(i.id) && i.id.startsWith(cid+'#i'));
  const result=newHistory(cid,'Imported report');
  const group={id:i.id,layer:i.layer,active:false,timed,partial:i.partial,hits:[],last:0};
  const origin=Number(i.id.split('#i')[1]);
  ok(i.partial?origin<cases[0].focus:origin===cases[0].focus);
  function verified(file,status){
    const view=readSnapshot(file);
    ok(view.decoder===cases[0].decoder && view.ftlc===cases[0].ftlc);
    ok(view.snapshot==='redacted' && view.captureId===cid && !view.missingFrames.length);
    const map=new Map(view.rows.map(r=>[r.id,r])),p=map.get(file.focus);
    const {finding,evidence}=verifyExchange(p,id=>map.get(id));
    ok(finding.status===status && finding.layer===i.layer && p.id>group.last && evidence.size===view.rows.length);
    const body=JSON.stringify(file)+'\n',bytes=snapshotEncoder.encode(body).length;
    return {p,body,bytes};
  }
  for(let n=0;n<cases.length;n++){
    const {p,body,bytes}=verified(cases[n],'failure');
    const e=i.events[n],at=e.elapsedUs;
    exact(e,['id','op','flow','elapsedUs']);
    ok(e.id===cid+'#'+p.id && e.op===p.op && e.flow===p.flow);
    ok(timed?Number.isSafeInteger(at) && (n?at>=group.hits.at(-1).at:at===0) && at<=span:at===null);
    result.items.unshift({focus:p.id,op:p.op,count:cases[n].frames.length,body,bytes});
    result.bytes+=bytes;
    group.hits.push({frame:p.id,flow:p.flow,op:p.op,at});
    group.last=p.id;
  }
  if(i.recovery!==null){
    exact(i.recovery,['elapsedUs','snapshot']);
    const {snapshot,elapsedUs:at}=i.recovery;
    const {p,body,bytes}=verified(snapshot,'success');
    ok(timed && Number.isSafeInteger(at) && at>=group.hits.at(-1).at && at<=span &&
      snapshot.frames[0].id>group.last);
    group.last=p.id;
    group.retry={at,body,bytes};
    result.incidents.retryBytes=bytes;
  }
  ok(result.bytes+result.incidents.retryBytes<=failureLimits.maxBytes);
  const expected=result.incidents.summary(group);
  ok(Array.isArray(i.ops) && i.ops.length===expected.ops.length &&
    i.ops.every((op,n)=>op===expected.ops[n]));
  // Older reports lacked Host and query checks. Import them only as reported possibilities.
  for(const [key,value] of Object.entries(expected)){
    if(key==='ops' || (key==='status' && value==='possible_retry' && i.status==='retry_succeeded'))continue;
    ok(i[key]===value);
  }
  result.incidents.groups.push(group);
  return result;
}
function openIncident(doc){
  const next=readIncident(doc);
  dismiss();
  if(failureLive || $('open').disabled || !replaceHistory('Opening this incident'))return;
  failures=next;
  failureFocus=incidentFocus=null;
  const view=readSnapshot(doc.cases[0]);
  loadCapture(view);
  setTimeline(true);
  $('failures').click();
  $('byIncident').click();
}
