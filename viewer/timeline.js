// Report only the operations, references and relative times that the decoder
// supplied. No packet text is interpreted as a rule, a command or markup.
const ruleIndex=new Map(flowSpec.rules.flatMap(r=>r.ops.map(op=>[op,r])));
const flowRule=p=>ruleIndex.get(p.op)||flowSpec.fallback;
const flowSummaries=new WeakMap();
function summarizeFlow(flow){
  if(flowSummaries.has(flow))return flowSummaries.get(flow);
  let best=flow[0],possibleDns=null,clock='relative',last=0;
  const replies=new Map();
  for(const p of flow){
    const rule=flowRule(p);
    if((rule.rank||0)>=(flowRule(best).rank||0))best=p;
    const peer=lookup(p.related),prev=replies.get(p.related);
    if(peer && rule.matches?.includes(peer.op) && (!prev || rule.rank>=flowRule(prev).rank))replies.set(p.related,p);
    if(p.untimed)clock='unavailable';
    else if(last>p.us && clock==='relative')clock='nonmonotonic';
    last=p.us;
    if(!possibleDns && p.op==='TCP_SYN' && p.related && (!peer || ['DNS_ANSWER','DNS_IPV6'].includes(peer.op)))
      possibleDns={kind:'possible_dns_match',from:flowCitation(p.id),to:flowCitation(p.related),available:!!peer};
  }
  const summary={best,replies,clock,possibleDns};
  flowSummaries.set(flow,summary);
  return summary;
}
function flowCitation(id){
  return (capture.snapshot?capture.captureId+'#':'packet:')+id;
}
// Shared by the displayed timeline and ingestion. A held display or a
// display filter must never supply the evidence for a new live response.
function verifyExchange(anchor,find){
  const rule=flowRule(anchor),peer=find(anchor.related);
  const layer=p=>p.layers.some(l=>l.name===rule.layer && l.n>0);
  let match=rule.matches && anchor.flow && peer && peer.flow===anchor.flow && rule.matches.includes(peer.op)
    && anchor.src && anchor.dst && anchor.src!==anchor.dst && peer.src===anchor.dst && peer.dst===anchor.src
    && layer(peer) && layer(anchor);
  if(match && anchor.op==='TCP_OPEN'){
    const syn=find(peer.related);
    match=syn && syn.op==='TCP_SYN' && syn.src===anchor.src && syn.dst===anchor.dst && layer(syn);
  }
  const todo=[anchor.id],evidence=new Set(),missing=new Set();
  let conflict=false;
  while(todo.length){
    const id=todo.pop(),p=find(id);
    if(!p){missing.add(id);continue}
    if(p.flow!==anchor.flow){conflict=true;continue}
    if(evidence.has(id))continue;
    evidence.add(id);
    if(p.op!=='TCP_SYN')todo.push(...references(p));
  }
  const finding=missing.size?flowSpec.gap:conflict || (rule.matches && !match)?flowSpec.unpaired:rule;
  return {rule,peer,match,missing,finding,evidence,conflict};
}
function flowReport(selected,offset=0,limit=20,whole=false){
  const flow=selected.flow?byFlow.get(selected.flow):[selected],first=flow[0];
  const {best,replies,clock,possibleDns}=summarizeFlow(flow);
  const anchor=whole?best:replies.get(selected.id)||(flowRule(selected).ops?selected:best);
  const {rule,peer,match,missing,finding,evidence,conflict}=verifyExchange(anchor,lookup);
  const {status,title,observed,unknown}=finding;
  const ids=set=>Array.from(set).sort((a,b)=>a-b);
  const elapsed=(p,base=first)=>clock==='relative'?p.us-base.us:null;
  const diagnosis={status,layer:rule.layer,title,observed,unknown,anchor:flowCitation(anchor.id),
    citations:ids(evidence).map(flowCitation),missingFrames:ids(missing),
    responseUs:match && !missing.size && !conflict?elapsed(anchor,peer):null};
  const items=flow.slice(offset,offset+limit).map(p=>{
    let direction='unknown';
    if(first.src && first.dst && first.src!==first.dst){
      if(p.src===first.src && p.dst===first.dst)direction='A>B';
      if(p.src===first.dst && p.dst===first.src)direction='B>A';
    }
    return {frame:p.id,citation:flowCitation(p.id),op:p.op,relativeUs:elapsed(p),bytes:p.size,direction,
      related:p.related?flowCitation(p.related):null};
  });
  return {flow:selected.flow?'flow:'+selected.flow:null,scope:capture.snapshot?'snapshot':rows[0]?.id>1?'retained':'capture',
    total:flow.length,clock,durationUs:elapsed(flow.at(-1)),possibleDns,diagnosis,items,
    nextOffset:offset+limit<flow.length?offset+limit:null};
}

// The SVG also backs the PNG export. Page by frame position, never by
// timestamp, so a snapshot or a clock adjustment cannot reorder evidence.
let timelineOpen=false;
const pageRows=9;
const timelineStarts=new WeakMap();
const refId=ref=>Number(ref.split(/[:#]/).at(-1));
const millis=us=>us===null?'—':(us/1000).toFixed(3);
const timing=r=>r.clock==='relative'?millis(r.durationUs)+' ms':r.clock==='nonmonotonic'?'Clock out of order':'No timestamps';
const outcomeColor=status=>({failure:'#ff9986',success:mint,incomplete:'#ffc471',unknown:'#8bc5fa'})[status];
function flowView(p){
  const group=p.flow?byFlow.get(p.flow):[p],slot=p.slot||0;
  // Center a new selection and keep nearby rows stationary as they are
  // inspected. The final window overlaps instead of hiding an earlier request.
  const middle=Math.floor(pageRows/2);
  let start=timelineStarts.get(group);
  if(start===undefined || slot<start || slot>=start+pageRows){
    start=Math.max(0,Math.min(slot-middle,group.length-pageRows));
    timelineStarts.set(group,start);
  }
  const report=flowReport(p,start,pageRows),d=report.diagnosis;
  const shadeForResult=outcomeColor(d.status),proof=d.citations.map(refId),anchor=refId(d.anchor);
  const scope=report.scope==='snapshot'?'REPORTED SNAPSHOT':report.scope==='retained'?'RETAINED WINDOW':'CAPTURE';
  const flowLabel=p.flow?'FLOW '+p.flow:'UNASSIGNED FRAME';
  const end=start+report.items.length;
  const pageLabel=(start+1)+'–'+end+' / '+report.total;
  const source=group[0].src||'Unknown',destination=group[0].dst||'Unknown';
  const site=flowLabel+'   /   '+report.total+' frame'+(report.total===1?'':'s')+'   /   '+timing(report);
  const badge='[ '+d.status.toUpperCase()+' · '+d.layer.toUpperCase()+' ]';
  const response=d.responseUs===null?'':millis(d.responseUs)+' ms to reply';
  const dns=report.possibleDns;
  const note=d.missingFrames.length?'Unavailable '+d.missingFrames.map(pad).join('  '):dns?
    'Possible DNS match '+pad(refId(dns.to))+' → '+pad(refId(dns.from))+(dns.available?'':' · unavailable'):'';
  let s=box(0,0,1280,720,bg)+txt(20,31,site,16,white,600)+txt(1260,31,scope,15,muted,600,mono,'end');
  s+=txt(18,79,'> '+d.title,32,shadeForResult,700,mono,'start',-1)+txt(1260,76,badge,19,shadeForResult,700,mono,'end');
  for(const [i,key] of ['observed','unknown'].entries()){
    const y=116+28*i;
    s+=txt(20,y,key.toUpperCase(),15,i?'#ffc471':mint,600)+txt(144,y,d[key],18,white);
  }
  s+=txt(20,183,'EVIDENCE',15,muted,600);
  let x=143;
  const count=proof.some(n=>n>99999)?3:4;
  for(const id of proof.slice(linksPage*count,linksPage*count+count)){
    const w=Math.max(69,22+pad(id).length*10),shade=id===anchor?shadeForResult:mint;
    s+=action('jump',id,'Select evidence frame '+id,box(x,160,w,32,shade+'15',2,shade+'80')+
      txt(x+w/2,182,pad(id),17,shade,700,mono,'middle'));
    x+=w+8;
  }
  if(proof.length>count){
    const next=(linksPage+1)*count<proof.length?linksPage+1:0;
    s+=action('links',next,'More evidence',box(x,160,74,32,'#1b2b32')+txt(x+37,182,next?'More →':'First',15,mint,600,mono,'middle'));
    x+=82;
  }
  s+=txt(x+7,182,response,16,white);
  const info=txt(1258,182,clip(note,49),16,d.missingFrames.length?'#ffc471':muted,500,mono,'end');
  s+=dns?.available && !d.missingFrames.length?action('jump',refId(dns.to),'Inspect possible DNS match',info):info;
  s+=frame(16,216,1248,440,'CAPTURE ORDER');
  const a=346,b=515;
  for(const [left,label,align] of [[37,'FRAME'],[250,'FROM START / MS','end'],[a,'PEER A','middle'],[b,'PEER B','middle'],
                                  [598,'PROTOCOL'],[729,'OPERATION'],[1126,'BYTES','end'],[1239,'LINK','end']]){
    s+=txt(left,251,label,14,muted,600,mono,align);
  }
  s+=path('M32 264H1246',line);
  const bottom=286+42*(report.items.length-1);
  s+=path('M'+a+' 264V'+(bottom+16)+' M'+b+' 264V'+(bottom+16),'#48606b',1.25,'none','stroke-dasharray="3 5"');
  const controls=[];
  for(const [i,item] of report.items.entries()){
    const r=lookup(item.frame),active=r.id===p.id,inProof=proof.includes(r.id),y=286+42*i;
    const c=r.id===anchor?shadeForResult:inProof?mint:active?white:'#9fb2c1';
    const protocol=tag(r),arrow=item.direction==='A>B'?'A → B':item.direction==='B>A'?'B → A':'—';
    const label=brief(r);
    let g=box(25,y-19,1230,38,active?'#20363c':inProof?'#142527':'transparent',2);
    if(active)g+=box(25,y-19,4,38,c);
    g+=txt(38,y+6,pad(r.id),17,c,600)+txt(250,y+6,clip(millis(item.relativeUs),14),16,muted,400,mono,'end');
    if(item.direction==='unknown')g+=txt((a+b)/2,y+6,'?',17,muted,500,mono,'middle');
    else{
      const [u,v]=item.direction==='A>B'?[a,b]:[b,a],tip=u<v?-10:10;
      g+=circle(u,y,4,c)+path('M'+u+' '+y+'H'+v+'l'+tip+' -6M'+v+' '+y+'l'+tip+' 6',c,inProof?2.6:1.6);
    }
    g+=txt(598,y+6,protocol,16,color(protocol),700)+txt(729,y+6,clip(label,32),17,inProof?c:white,inProof?700:400);
    g+=txt(1126,y+6,integer(item.bytes),16,muted,400,mono,'end');
    s+=action('jump',r.id,'Select timeline frame '+r.id,g);
    const linked=item.related && lookup(r.related);
    const ref=txt(1239,y+6,item.related?pad(r.related):'—',16,linked?mint:muted,500,mono,'end');
    s+=linked?action('jump',r.related,'Follow link to frame '+r.related,
      box(1135,y-18,112,36,'transparent')+ref):ref;
    controls.push('<button class="flow-step'+(active?' picked':'')+'" data-action="jump" data-i="'+r.id+'"><b style="color:'+c+'">'+pad(r.id)+'</b>'+
      '<span>'+arrow+'</span><strong>'+esc(clip(label,34))+'</strong><small>'+(item.relativeUs===null?'':millis(item.relativeUs)+' ms')+'</small></button>');
  }
  const peers='A '+clip(source,25)+'   /   B '+clip(destination,25);
  s+=txt(18,694,peers,15,muted);
  let nav='';
  if(report.total>pageRows){
    s+=txt(915,694,pageLabel,pageLabel.length>13?10:13,muted,500,mono,'middle');
    const prev=start>0?Math.max(0,start-pageRows+middle):-1;
    const next=end<report.total?Math.min(report.total-1,end+middle):-1;
    for(const [at,index,title] of [[769,prev,'← Prev'],[985,next,'Next →']]){
      const id=group[index]?.id;
      if(!id)continue;
      s+=action('jump',id,title,box(at,670,82,34,card,0,line)+txt(at+41,693,title,15,mint,600,mono,'middle'));
      nav+='<button data-action="jump" data-i="'+id+'">'+title+'</button>';
    }
  }
  const inspect='Inspect '+pad(p.id);
  s+=action('pinFinding',anchor,'Pin diagnosis evidence',box(606,670,154,34,card,0,'#42685e')+txt(683,693,'Pin diagnosis',16,mint,600,mono,'middle'));
  s+=action('packet',p.id,inspect,box(1080,670,184,34,'#183b33',0,'#42685e')+txt(1172,693,inspect,16,mint,600,mono,'middle'));
  const citations=proof.map(id=>'<button data-action="jump" data-i="'+id+'">'+pad(id)+'</button>').join('');
  const context=dns?.available && !d.missingFrames.length?'<button data-action="jump" data-i="'+refId(dns.to)+'">'+esc(note)+'</button>':esc(note);
  $('art').innerHTML='<svg id="screen" viewBox="0 0 1280 720" xmlns="http://www.w3.org/2000/svg" aria-label="Flow timeline for frame '+p.id+'">'+s+'</svg>';
  $('narrow').innerHTML='<div class="mobile-flow"><small>'+scope+' · '+site+'</small><h1 style="color:'+shadeForResult+'">&gt; '+d.title+'</h1><b style="color:'+shadeForResult+'">'+badge+'</b>'+
    '<p><b>OBSERVED</b> '+d.observed+'</p><p><b>UNKNOWN</b> '+d.unknown+'</p><div class="flow-links">'+citations+'</div>'+
    '<p>'+response+'</p><div class="flow-note">'+context+'</div><p>'+esc(peers)+'</p>'+controls.join('')+
    '<div class="flow-links">'+nav+'<button data-action="pinFinding" data-i="'+anchor+'">Pin diagnosis</button><button data-action="packet"  data-i="'+p.id+'">'+inspect+'</button></div></div>';
}
function setTimeline(open){
  if(open && capture?.stream?.following)capture.stream.toggle();
  stop();
  timelineOpen=open;linksPage=0;
  $('timeline').setAttribute('aria-pressed',String(open));
  $('timeline').innerHTML=(open?'Packet':'Timeline')+' <span>[T]</span>';
  $('viewTitle').textContent=open?'FLOW TIMELINE':'PACKET INSPECTOR';
  $('save').title=open?'Export the timeline page':'Export the selected packet view';
  draw();
}
