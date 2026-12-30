// Packet data stays in memory. The held view is a snapshot of the rolling window.
const maxFrames=4096,maxRecordBytes=16*1024*1024;
const key=location.hash.slice(1)||sessionStorage.getItem('censorate')||'';
if(key){
  sessionStorage.setItem('censorate',key);
  history.replaceState(null,'',location.pathname);
}
let active=null;
async function request(path,headers={},keepalive=false){
  const resp=await fetch('/'+path,{method:'POST',headers:{'X-Censorate-Key':key,...headers},keepalive});
  if(resp.status===204)return;
  const body=await resp.json();
  if(!resp.ok)throw new Error(body.error||'Local capture failed.');
  return body;
}
const halt=(s,keep=false)=>request('stop',{'X-Censorate-Session':s.id},keep);
function controls(){
  const busy=!!active;
  $('toggle').disabled=busy?(!active.id||active.stopping):!$('device').value;
  $('toggle').classList.toggle('running',busy);
  $('toggle').textContent=busy?(active.stopping?'Stopping…':'■ Stop capture'):'▶ Start capture';
  $('refresh').disabled=$('scope').disabled=$('open').disabled=$('keepFailures').disabled=busy;
  $('device').disabled=busy || $('device').options.length<2;
  if($('snapshotDialog').open && !busy){
    $('reviewPin').disabled=false;
    $('reviewPin').title='';
    $('reviewPin').textContent='Open in viewer';
  }
  document.body.classList.toggle('acquiring',busy);
  $('waiting').hidden=!busy||active.started;
  document.body.classList.toggle('starting',!$('waiting').hidden);
  $('download').hidden=!capture.header;
  $('spaceAction').textContent=busy?'Hold / Follow':'Play';
}
async function refresh(){
  if(active)return;
  if(!pending)dismiss();
  const prior=$('device').selectedOptions[0]?.text;
  $('refresh').disabled=$('device').disabled=$('toggle').disabled=true;
  $('device').replaceChildren(new Option('Finding interfaces…',''));
  try{
    const adapters=await request('interfaces');
    $('device').replaceChildren(new Option('Choose an interface…',''));
    for(const {id,label} of adapters)$('device').add(new Option(label,id,false,label===prior));
  }catch(e){
    $('device').replaceChildren(new Option('No interfaces available',''));
    if(!pending)notify(e.message,true);
  }finally{controls()}
}
function counters(s){
  const stats=s.stats;
  $('captureStats').hidden=!stats;
  if(stats){
    for(const name of ['received','delivered','captureDrops','interfaceDrops','queueDrops']){
      const n=name==='queueDrops'?s.dropped:stats[name];
      $(name).textContent=n==null?'—':integer(n);
      $(name).classList.toggle('loss',name.endsWith('Drops') && n>0);
    }
  }
  $('totals').classList.toggle('loss',!!(s.dropped||stats?.captureDrops||stats?.interfaceDrops));
  $('totals').textContent=(s.rate===undefined?'':integer(s.rate)+' pkt/s  ·  ')+integer(s.total)+' decoded'+(!stats&&s.dropped?' · '+integer(s.dropped)+' queue drops':'');
  $('totals').title='The latest capture counters include the entire session. A dash means unreported. Counters can overlap. The view retains up to 4,096 packets or 16 MiB.';
}
function update(s,force=false){
  if(!s.total || active!==s || (!s.following && !force))return;
  s.last=performance.now();
  const snapshot=s.packets.slice();
  if(!s.started){
    s.started=true;
    loadCapture({captureId:s.captureId,name:s.name,startUs:s.startUs,format:'LIVE',link:s.link,header:s.header,rows:snapshot,stream:s});
    controls();
  }else{
    capture.rows=snapshot;
    indexRows();
    filter();
  }
  $('play').disabled=false;
  $('foot').textContent='FTLC '+snapshotSpec.compilerVersion(snapshotSpec.ftlc)+' / WASM  ·  '+integer(rows.length)+' retained  ·  '+integer(byFlow.size)+' flows  ·  '+integer(s.evicted)+' rotated out';
}
function hold(){
  const s=active;
  if(!s?.started || !s.following)return;
  s.following=false;
  clearTimeout(s.timer);s.timer=null;
  stop();
}
function ingest(s,data){
  s.startUs??=data.rows[0].us;
  s.arrival=performance.now();
  s.dropped=data.dropped;s.header=data.header;s.link=data.link;
  // Inspect the actual arrival window, even when the display is held.
  // Evict in order so a later packet in this batch cannot erase evidence
  // that was still available when its response arrived.
  let cut=0,changed=false;
  const find=id=>{
    const row=s.packets[id-s.packets[0].id];
    return row && row.id===id && id>=s.packets[cut].id?row:undefined;
  };
  for(const p of data.rows){
    s.total++;
    s.bytes+=p.record.length;
    s.packets.push(p);
    while(s.packets.length-cut>maxFrames || s.bytes>maxRecordBytes)
      s.bytes-=s.packets[cut++].record.length;
    if(s.keep && observeExchange(p,find))changed=true;
  }
  if(changed)refreshFailures();
  if(cut){s.evicted+=cut;s.packets.splice(0,cut)}
  counters(s);
  if(!s.following || s.timer)return;
  const wait=250-(performance.now()-s.last);
  if(!s.started||wait<=0)update(s);
  else s.timer=setTimeout(()=>{s.timer=null;update(s)},wait);
}
function finish(s,error){
  if(s!==active)return;
  clearTimeout(s.timer);clearTimeout(s.deadline);clearInterval(s.sample);
  delete s.rate;
  s.worker?.terminate();
  if(error && s.id)halt(s).catch(()=>{});
  if(s.total){
    const rotated=!s.following && current.id<s.packets[0].id;
    if(s.packets.at(-1).id!==rows.at(-1).id)update(s,true);
    delete capture.stream;
    nacInvalidate();
    capture.format='STOPPED';
    $('mark').textContent='[STOPPED]';
    if(rotated && !error)notify('The held packet rotated out of the live window. Showing the retained packets.');
    counters(s);
  }
  if(!s.total)$('captureStats').hidden=true;
  active=null;
  if(s.id)$('keepFailures').checked=false;
  $('state').textContent='○ IDLE';
  $('state').classList.remove('active');
  stop();controls();endFailureSession();
  $('play').disabled=!visible.length;
  if(error)notify(error,true);
  else if(!s.total)notify('Capture stopped before the first matching packet. The previous view is unchanged.');
  else if(!s.stopping)notify('Capture ended. The retained packets are ready for review.');
}
async function begin(){
  if(active || !$('device').value || !replaceHistory('Starting a capture'))return;
  dismiss();stop();$('stats').close();
  const s=active={following:true,started:false,id:null,stopping:false,packets:[],
    bytes:0,total:0,evicted:0,dropped:0,last:0,
    captureId:newCaptureId(),keep:$('keepFailures').checked,
    toggle(){
      if(this.following)hold();
      else{this.following=true;update(this,true)}
    }};
  controls();counters(s);
  $('state').textContent='○ STARTING';
  $('waitname').textContent=$('device').selectedOptions[0].text+'  /  '+$('scope').selectedOptions[0].text;
  try{
    const info=await request('start',{'X-Censorate-Device':$('device').value,'X-Censorate-Scope':$('scope').value});
    s.id=info.session;s.name=info.name;
    beginFailureSession(s.captureId,s.keep);
    let last=performance.now(),prev=0;
    s.sample=setInterval(()=>{
      const now=performance.now();
      s.rate=Math.round(1000*(s.total-prev)/(now-last));
      prev=s.total;last=now;
      counters(s);
    },1000);
    $('state').textContent='● LIVE';
    $('state').classList.add('active');
    controls();
    const url=URL.createObjectURL(new Blob([$('decoder').textContent,'\n',$('stream').textContent],{type:'text/javascript'}));
    const worker=s.worker=new Worker(url);
    URL.revokeObjectURL(url);
    worker.onerror=e=>finish(s,e.message||'The live decoder could not start.');
    worker.onmessage=({data})=>{
      if(s!==active)return;
      if(data.stats)s.stats=data.stats;
      if((nacState.endpointExpiry || (nacState.feed?.mode==='radius' && !nacState.feed.coverage.loss)) &&
         (data.dropped || data.stats?.captureDrops || data.stats?.interfaceDrops))nacInvalidate();
      if(data.heartbeat){s.dropped=data.dropped;counters(s);return}
      if(data.rows)ingest(s,data);
      else if(data.done || data.error){
        s.dropped=data.dropped??s.dropped;
        finish(s,data.error);
      }
    };
    worker.postMessage({origin:location.origin,key,session:s.id,wasm});
  }catch(e){finish(s,e.message)}
}
async function end(){
  const s=active;
  if(!s?.id||s.stopping)return;
  s.stopping=true;controls();
  s.deadline=setTimeout(()=>finish(s,'Timed out waiting for the capture helper. Check the launcher.'),10000);
  try{await halt(s)}catch(e){finish(s,e.message)}
}
$('refresh').onclick=refresh;
$('device').onchange=controls;
$('toggle').onclick=()=>active?end():begin();
$('download').onclick=()=>{
  if(!capture.header)return;
  hold();
  const blob=new Blob([capture.header,...rows.map(r=>r.record)],{type:'application/vnd.tcpdump.pcap'});
  const dialog=$('rawDialog');
  $('rawScope').textContent=integer(rows.length)+' packets · '+integer(blob.size)+' bytes';
  $('rawHidden').textContent=integer(rows.length-visible.length)+' hidden by the current filter or packet list.';
  $('confirmRaw').onclick=()=>{
    saveFile(blob,'censorate-'+new Date().toISOString().replaceAll(':','-')+'.pcap');
    dialog.close();
  };
  dialog.showModal();
};
$('cancelRaw').onclick=()=>$('rawDialog').close();
$('rawDialog').onclose=()=>{$('confirmRaw').onclick=null};
document.addEventListener('captureloaded',()=>{
  if(active)return;
  $('captureStats').hidden=true;
  $('totals').textContent='';
  $('totals').classList.remove('loss');
  controls();
});
document.addEventListener('pointerdown',e=>{
  if(e.target.closest('#list,#flow,#art [data-action],#narrow [data-action],#summary,#save,#first,#prev,#next,#scrub'))hold();
},true);
$('list').addEventListener('wheel',hold,{passive:true});
document.addEventListener('keydown',e=>{
  if(e.ctrlKey||e.altKey||e.metaKey||e.target.matches('input[type=text],select'))return;
  if(!active || document.querySelector('dialog[open]') || e.target.closest('#capturebar,#failures'))return;
  if(!active.started){
    if(!e.target.closest('#capturebar'))e.stopImmediatePropagation();
    return;
  }
  if(['h','f','j','k','i','s','home','end','arrowup','arrowdown','arrowleft','arrowright','enter'].includes(e.key.toLowerCase()))hold();
},true);
window.addEventListener('pagehide',()=>{
  if(active?.id){
    const s=active;
    s.stopping=true;
    halt(s,true).catch(()=>{});
    finish(s);
  }
});
refresh();
