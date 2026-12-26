'use strict';
const $=id=>document.getElementById(id);
const esc=s=>String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
const colors={Ethernet:'#69bafe',IPv4:'#bd9cfc',TCP:'#ffc778',UDP:'#ffc778',DNS:'#65efbf',HTTP:'#65efbf',TLS:'#65efbf',ARP:'#6bdfed'};
const errOps=['DNS_NX','HTTP_404','TCP_REFUSED'];
const stages=['Lookup','Connect','HTTP 200','HTTP 404','TLS','DNS error','Refused'];
const names={ARP_ANNOUNCE:'Announce',ARP_WHO:'Who has?',ARP_REPLY:'MAC reply',DNS_A:'A query',DNS_ANSWER:'A response',DNS_NX:'NXDOMAIN',TCP_SYN:'SYN',TCP_SYNACK:'SYN + ACK',TCP_OPEN:'Handshake ACK',TCP_ACK:'ACK',TCP_FIN:'FIN + ACK',TCP_REFUSED:'RST · refused',TCP_RESET:'Reset',HTTP_2XX:'200 OK',HTTP_404:'404 Not Found',TLS_PART:'Partial record',TLS_CLIENT:'ClientHello',TLS_SERVER:'ServerHello',TLS_PROTECTED:'Protected data'};
const fmt=n=>n.toLocaleString('en-US');
const pad=n=>String(n).padStart(3,'0');
const proto=p=>p.op.split('_')[0];
const brief=p=>p.op==='HTTP_GET'?p.evidence.split(' ').slice(0,2).join(' '):names[p.op]||p.title;
const rows=[],targets=[];
let focus=null,chosen=0,held=false,keysOnly=false,hex=false,selected=-1,session='',running=false,starting=false;
let elapsed=0,firstAt=0,pollTimer=0,polling=false,captured=0,retries=0;

function explain(p){
  const question=p.evidence.split(' / ')[2]?.slice(2);
  const earlier=rows[p.related-1];
  const detail=p.context||p.evidence;
  const service=p.dst.split(':')[1];
  switch(p.op){
    case 'ARP_ANNOUNCE':return ['A host joins the link',p.src+' broadcasts its IPv4 address and hardware address to the local network.'];
    case 'ARP_WHO':return ['Find the server on Ethernet','The client needs the hardware address for '+p.dst+' before it can send an IP packet.'];
    case 'ARP_REPLY':return ['The server identifies itself',p.evidence+'. The client can now address Ethernet frames to this host.'];
    case 'DNS_A':return ['Look up '+question,'The client asks the resolver for an IPv4 address. Transaction '+p.evidence.split(' ')[1]+' will identify the matching reply.'];
    case 'DNS_ANSWER':return ['The name resolves to '+p.evidence.split(' / ').at(-1),'The transaction ID and name match query #'+pad(p.related)+' for '+question+'. The client now has a destination IP.'];
    case 'TCP_SYN':return ['Open a TCP connection','The client sends a SYN to port '+service+'. The port indicates a possible service, but the application is still unknown.'];
    case 'TCP_SYNACK':return ['The server accepts the SYN','The acknowledgment matches frame #'+pad(p.related)+'. The server also sends its own starting sequence number.'];
    case 'TCP_OPEN':return ['TCP connection established',p.context+'. The final ACK confirms both sequence numbers. The connection is ready for data.'];
    case 'TCP_ACK':return ['Acknowledge received bytes','This acknowledgment carries no application data. The ACK number tells the sender which byte the receiver expects next.'];
    case 'TCP_FIN':return ['Close one side of the connection','The sender has finished sending data. The other endpoint can still send its remaining bytes.'];
    case 'HTTP_GET':return ['GET '+p.evidence.split(' ')[1],'The request line exposes the method and resource path. The server has not sent its HTTP status yet.'];
    case 'HTTP_2XX':return ['HTTP 200 · Request succeeded','The server returned 200 OK for '+brief(earlier)+' in frame #'+pad(p.related)+'. The client reached the application.'];
    case 'HTTP_404':return ['HTTP 404 · Resource not found','The server answered '+brief(earlier)+' from frame #'+pad(p.related)+'. TCP worked. The application could not provide the requested resource.'];
    case 'TLS_PART':return ['Wait for the rest of the record',p.evidence+' arrived. The decoder needs more TCP bytes before it can read this TLS handshake message.'];
    case 'TLS_CLIENT':return ['TLS · ClientHello', (earlier?'This segment completes the record started in #'+pad(earlier.id)+'. ':'')+'The visible server name is '+(p.evidence.split('SNI ')[1]||'unavailable')+'.'];
    case 'TLS_SERVER':return ['TLS · ServerHello','The server selects handshake parameters. Protected records may already follow in this same segment.'];
    case 'TLS_PROTECTED':return ['TLS · Contents protected','The record type and size are visible. The encrypted bytes do not reveal an HTTP path, status code or user action.'];
    case 'DNS_NX':return ['DNS · Name does not exist','The resolver returned NXDOMAIN for '+question+'. This lookup failed before the client could open a TCP connection.'];
    case 'TCP_REFUSED':return ['TCP · Connection refused','The reset answers SYN #'+pad(p.related)+' on port '+p.src.split(':')[1]+'. No connection was established and no HTTP request was sent.'];
    default:return [p.title,detail];
  }
}

// The inspector selects meaningful transitions. Every frame stays in the stream.
function classify(r){
  const last=rows.at(-1);
  r.stage=last?.stage||0;
  if(r.op==='TCP_SYN'){
    const port=r.dst.split(':')[1];
    r.stage=port==='9000'?6:port==='443'?4:r.stage===2?3:1;
  }
  if(r.op==='HTTP_GET')r.stage=r.evidence.startsWith('GET /health ')?2:3;
  if(r.op==='DNS_A' && r.evidence.includes('absent.'))r.stage=5;
  if(r.op==='TLS_CLIENT')r.stage=4;
  r.key=!['ARP_ANNOUNCE','TCP_ACK','TCP_FIN'].includes(r.op);
  const firstTLSData=r.op==='TLS_PROTECTED' && rows.some(x=>x.op==='TLS_CLIENT') &&
    rows.some(x=>x.op==='TLS_PROTECTED' && r.us-x.us>1000000);
  r.feature=['DNS_A','DNS_ANSWER','HTTP_GET','HTTP_2XX','HTTP_404','TLS_CLIENT','DNS_NX','TCP_REFUSED'].includes(r.op)||
    (r.stage===1 && r.op==='TCP_OPEN') || (firstTLSData && targets[4]?.op!=='TLS_PROTECTED');
  if(!last || r.feature || (r.stage===0 && r.op==='ARP_REPLY' && !targets[0]?.op.startsWith('DNS'))){
    targets[r.stage]=r;
    focus=r;
  }
  if(!last||r.feature)r.key=true;
}

function stageBar(){
  $('steps').innerHTML=stages.map((label,i)=>{
    const t=targets[i];
    return '<button data-stage="'+i+'" '+(t?'':'disabled')+' class="'+(t?'done ':'')+(chosen && rows[chosen-1].stage===i?'current ':'')+(t && errOps.includes(t.op)?'problem':'')+'"><small>'+String(i+1).padStart(2,'0')+'</small>'+label+'</button>';
  }).join('');
}

function displayTime(){
  const seconds=Math.round(Math.max(0,(elapsed+(running && firstAt?performance.now()-firstAt:0))/1000)*10)/10;
  $('clock').textContent=String(Math.floor(seconds/60)).padStart(2,'0')+':'+(seconds%60).toFixed(1).padStart(4,'0');
}
setInterval(displayTime,100);
function renderRows(scroll){
  const list=$('list');
  const shown=rows.filter(p=>!keysOnly || p.key || p.id===chosen);
  const old=list.scrollTop;
  list.innerHTML=shown.map(p=>'<button data-frame="'+p.id+'" class="list-row '+(chosen===p.id?'chosen ':'')+(errOps.includes(p.op)?'neg':'')+'" title="'+esc(p.evidence)+'"><span>'+pad(p.id)+'</span><strong style="color:'+colors[proto(p)]+'">'+proto(p)+'</strong><span>'+esc(brief(p))+'</span><span>'+p.size+'</span></button>').join('');
  list.scrollTop=old;
  if(scroll && chosen){
    const active=list.querySelector('.chosen');
    if(active && (active.offsetTop<list.scrollTop+8 || active.offsetTop+active.offsetHeight>list.scrollTop+list.clientHeight-5))
      list.scrollTop=active.offsetTop-list.clientHeight*.56;
    if(!held)list.scrollTop=list.scrollHeight;
  }
  const max=Math.max(1,...rows.map(p=>p.size));
  $('timeline').innerHTML=rows.map(p=>'<button data-frame="'+p.id+'" title="#'+pad(p.id)+' · '+esc(brief(p))+' · '+p.size+' B" class="'+(chosen===p.id?'chosen':'')+'"><i style="background:'+colors[proto(p)]+';height:'+(14+86*Math.sqrt(p.size/max))+'%"></i></button>').join('');
  $('position').textContent=chosen?pad(chosen)+' / '+pad(rows.length):'— / —';
  $('totals').textContent=rows.length+' packets  ·  '+fmt(captured)+' B';
}
function svgText(x,y,value,color,size=17,bold=false){
  return '<text x="'+x+'" y="'+y+'" text-anchor="middle" font-family="Consolas, Liberation Mono, monospace" font-weight="'+(bold?700:400)+'" font-size="'+size+'" fill="'+color+'">'+esc(value)+'</text>';
}
function terminal(x,addr,isServer,active,broadcast){
  const c=active?'#83f5c9':'#c4d6dd';
  const [ip,port]=addr.split(':');
  const path=isServer?'M-30 -22h60v17h-60zM-30 5h60v17h-60zM-23 -14h3m6 0h3m18 0h15M-23 13h3m6 0h3m18 0h15':
    'M-29 -22h58v36h-58zM-10 22h20M0 15v7M-19 -13l8 8-8 8M-3 4h16';
  return svgText(x,34,broadcast?'BROADCAST':isServer?'SERVER':'CLIENT','#9ab1bc',16,true)+
    '<path d="'+path+'" transform="translate('+x+' 79)" stroke="'+c+'" stroke-width="3.5" fill="none"/>'+
    svgText(x,139,broadcast?'All hosts':ip,'#f0f8f9',18,true)+svgText(x,165,port?'port '+port:'Ethernet','#a6bac5',16);
}
function wire(p,animate){
  const left=p.src.startsWith('192.0.2.10');
  const broadcast=['ARP_ANNOUNCE','ARP_WHO'].includes(p.op);
  const source=left?p.src:p.dst,dest=left?p.dst:p.src;
  let s=terminal(108,source,false,left,broadcast&&!left)+terminal(952,dest,true,!left,broadcast&&left);
  const col=errOps.includes(p.op)?'#ff927f':'#68efbd';
  const arrow=left?'CLIENT → SERVER':'SERVER → CLIENT';
  s+=svgText(530,32,broadcast?'LOCAL BROADCAST':arrow,col,16,true);
  const caption=fmt(p.size)+' bytes';
  s+='<g transform="translate('+(left?218:842)+' 26) scale('+(left?1:-1)+' 1)"><path d="M0 0H226 M397 0H624l-8 -6m8 6-8 6" stroke="'+col+'" stroke-width="1.5" fill="none"/>';
  if(animate)s+='<g class="moving"><rect y="-3.5" width="10" height="7" fill="'+col+'"/><rect x="397" y="-3.5" width="10" height="7" fill="'+col+'"/></g>';
  s+='</g>';
  const width=632,x0=214,slot=width/p.layers.length;
  let start=0;
  p.layers.forEach((l,i)=>{
    const c=colors[l.name]||'#adc6d9', x=x0+slot*i, mid=x+slot/2, bx=x0+width*start/p.size, n=width*l.n/p.size;
    const to=bx+n/2,edge=122+(to<mid?i:p.layers.length-i)*5;
    s+='<g data-layer="'+i+'" tabindex="0" role="button" aria-label="Show '+l.name+' bytes" opacity="'+(selected<0||selected===i?1:.38)+'"><title>'+l.name+' · bytes '+start+'–'+(start+l.n-1)+'</title>';
    s+='<rect x="'+(x+4)+'" y="52" width="'+(slot-8)+'" height="61" fill="'+c+'" fill-opacity=".07" stroke="'+c+'" stroke-opacity=".55"/>';
    s+=svgText(mid,77,l.name,c,19,true)+svgText(mid,100,fmt(l.n)+' B','#d7e5e9',16);
    s+='<path d="M'+mid+' 113V'+edge+'H'+to+'V150" fill="none" stroke="'+c+'" stroke-width="1.5"/>';
    s+='<rect x="'+bx+'" y="150" width="'+Math.max(.6,n-1.5)+'" height="16" fill="'+c+'"/></g>';
    start+=l.n;
  });
  s+=svgText(530,192,'FRAME LENGTH  '+caption,'#a4bdc6',15);
  const phone='<div class="mobile-wire"><div class="mobile-endpoints"><span>'+esc(broadcast&&!left?'Broadcast':source)+'</span><b>'+(left?'→':'←')+'</b><span>'+esc(broadcast&&left?'Broadcast':dest)+'</span></div><div class="mobile-layers">'+
    p.layers.map((l,i)=>'<button data-layer="'+i+'" style="color:'+colors[l.name]+'">'+l.name+'<small>'+l.n+' B</small></button>').join('')+'</div><div class="mobile-bar">'+
    p.layers.map(l=>'<i style="background:'+colors[l.name]+';flex:'+l.n+'"></i>').join('')+'</div></div>';
  $('wire').innerHTML=phone+'<svg viewBox="0 0 1060 206" role="group" aria-label="Packet direction and byte layout">'+s+'</svg>';
}
function renderData(p){
  $('fields').classList.toggle('active',!hex);
  $('hex').classList.toggle('active',hex);
  $('tabletitle').textContent=hex?(selected>=0?p.layers[selected].name.toUpperCase()+' BYTES':'FRAME BYTES'):'PROTOCOL LAYERS';
  let start=0;
  const layers=p.layers.map(l=>{const q={...l,start};start+=l.n;return q});
  const box=$('data');
  if(!hex){
    box.innerHTML='<div class="layer names"><span>LAYER</span><span>RANGE</span><span>BYTES</span><span>DECODED FIELDS</span></div>'+
      layers.map((l,i)=>'<button class="layer" data-layer="'+i+'"><strong style="color:'+(colors[l.name]||'#adc6d9')+'"><i></i>'+esc(l.name)+'</strong><span>'+l.start+'–'+(l.start+l.n-1)+'</span><span>'+l.n+'</span><span>'+esc(l.detail.replaceAll(' > ',' → '))+'</span></button>').join('');
    box.scrollTop=0;
  } else {
    const block=selected<0?{start:0,n:p.size}:layers[selected];
    let out='';
    for(let j=block.start;j<block.start+block.n;j+=16){
      let values='',ascii='';
      for(let k=j;k<Math.min(j+16,block.start+block.n);k++){
        const l=layers.find(a=>k<a.start+a.n),v=p.hex.slice(k*2,k*2+2),b=parseInt(v,16);
        values+='<i style="color:'+colors[l.name]+'">'+v+'</i> ';
        ascii+=b>=32 && b<127?String.fromCharCode(b):'.';
      }
      out+='<div class="bytes"><span class="prefix">'+j.toString(16).padStart(4,'0')+'</span><span>'+values+'</span><span class="ascii">'+esc(ascii)+'</span></div>';
    }
    box.innerHTML=out;box.scrollTop=0;
  }
}
function controls(){
  $('follow').disabled=!rows.length;
  $('prev').disabled=chosen<2;$('next').disabled=chosen>=rows.length;
  $('follow').textContent=!running?(chosen===1?'Last frame':'First frame'):held?'▶ Follow live':'II Hold view';
  $('follow').classList.toggle('resume',held||!running);
  $('focus').textContent=!running?'INSPECT':held?'HELD · STILL CAPTURING':'AUTO FOCUS';
  $('focus').classList.toggle('hold',held&&running);
  $('shortcut').textContent=(running?'[Space] '+(held?'Follow live':'Hold view'):'[Space] Jump')+'   [← →] Step   [H] Hex';
}
function show(id,manual){
  const p=rows[id-1];if(!p)return;
  if(manual)held=true;
  const changed=chosen!==id;
  chosen=id;
  if(changed){selected=-1;hex=false}
  $('frame').textContent='FRAME #'+pad(p.id);
  $('stamp').textContent='+'+((p.us-rows[0].us)/1000000).toFixed(3)+' s   /   '+p.size+' B';
  const [title,text]=explain(p);
  $('story').innerHTML='<h1 class="'+(errOps.includes(p.op)?'negative':'')+'">'+esc(title)+'</h1><p>'+esc(text)+'</p>';
  wire(p,changed);renderData(p);renderRows(true);stageBar();controls();
}
function inspect(layer,raw){
  if(!chosen)return;
  held=true;selected=layer;hex=raw;
  wire(rows[chosen-1],false);renderData(rows[chosen-1]);controls();
}
function ingest(entries){
  for(const row of entries){
    if(row.id!==rows.length+1)throw new Error('Unexpected sequence. Start a new run.');
    classify(row);rows.push(row);captured+=row.size;
    if(!firstAt){firstAt=performance.now();elapsed=0}
    if(row.op==='DNS_A' && row.stage===0)$('session').textContent='DNS ID '+row.evidence.split(' ')[1]+' · run '+session.slice(0,6);
  }
  if(entries.length){
    if(!held && focus?.id!==chosen)show(focus.id,false);
    else {renderRows(!held);stageBar();controls()}
  }
}
async function api(path,method='GET'){
  const response=await fetch('/api/'+path,{method,cache:'no-store',headers:{'X-Packet-Lens':'lab'},signal:AbortSignal.timeout(10000)});
  const data=await response.json();
  if(!response.ok)throw new Error(data.error||'Lab session is unavailable.');
  return data;
}
function finish(state){
  running=false;starting=false;clearTimeout(pollTimer);
  if(firstAt)elapsed=performance.now()-firstAt;
  firstAt=0;displayTime();
  $('state').className='';
  $('state').textContent=state.toUpperCase();
  $('run').textContent='↻ New run';$('run').disabled=false;$('run').classList.remove('stop');
  $('get').hidden=!rows.length;$('get').href='/api/'+session+'/capture.pcap';
  if(state==='error'){$('notice').hidden=false;$('notice').textContent='The link stopped. Start a new run to reconnect.'}
  controls();
}
async function poll(){
  if(!running || polling)return;
  polling=true;
  try{
    const data=await api(session+'/events/'+rows.length);
    ingest(data.rows);retries=0;
    if(data.state!=='running'){finish(data.state);return}
    if(running)pollTimer=setTimeout(poll,145);
  }catch(e){
    if(retries++<3 && running)pollTimer=setTimeout(poll,450);
    else finish('error');
  }finally{polling=false}
}
async function start(){
  if(running||starting)return;
  starting=true;clearTimeout(pollTimer);
  rows.length=0;targets.length=0;chosen=0;focus=null;elapsed=0;firstAt=0;
  held=keysOnly=hex=false;selected=-1;captured=retries=0;
  $('get').hidden=true;$('notice').hidden=true;$('run').disabled=true;$('run').textContent='Starting…';
  $('session').textContent='Opening virtual link';$('frame').textContent='FRAME —';
  $('scope').textContent='All frames ▾';
  $('stamp').textContent='';$('wire').innerHTML='';$('data').innerHTML='';
  $('state').textContent='STARTING';
  $('tabletitle').textContent='PROTOCOL LAYERS'; $('fields').classList.add('active'); $('hex').classList.remove('active');
  $('story').innerHTML='<h1>Starting the lab…</h1><p>Two network stacks are opening a fresh Ethernet link.</p>';
  renderRows(false);stageBar();controls();
  try{
    session=(await api('start','POST')).id;
    running=true;starting=false;
    $('state').textContent='LIVE';$('state').className='live';
    $('run').classList.add('stop');$('run').textContent='■ Stop';$('run').disabled=false;
    $('session').textContent='Run '+session.slice(0,6);
    controls();poll();
  }catch(e){
    finish('error');$('notice').textContent=e.message;
  }
}
function hold(){
  if(!rows.length)return;
  if(!running){show(chosen===1?rows.length:1,true);return}
  held=!held;
  if(!held)show(focus.id,false);
  else controls();
}
$('run').onclick=async()=>{
  if(!running){start();return}
  $('run').disabled=true;
  try{await api(session+'/stop','POST')}
  catch(e){$('run').disabled=false;$('notice').hidden=false;$('notice').textContent=e.message}
};
$('follow').onclick=hold;
$('next').onclick=()=>show(chosen+1,true);$('prev').onclick=()=>show(chosen-1,true);
$('scope').onclick=()=>{
  keysOnly=!keysOnly;$('scope').textContent=keysOnly?'Key frames ▾':'All frames ▾';renderRows(true);
};
$('fields').onclick=()=>inspect(-1,false);
$('hex').onclick=()=>inspect(-1,true);
document.addEventListener('click',e=>{
  const btn=e.target.closest('[data-frame],[data-stage],[data-layer]');
  if(!btn)return;
  if(btn.dataset.frame)show(+btn.dataset.frame,true);
  if(btn.dataset.stage)show(targets[+btn.dataset.stage].id,true);
  if(btn.dataset.layer)inspect(+btn.dataset.layer,true);
});
document.addEventListener('keydown',e=>{
  if(e.metaKey||e.ctrlKey||e.altKey)return;
  if(e.key===' '){e.preventDefault();hold()}
  if(e.key==='ArrowLeft'){e.preventDefault();show(chosen-1,true)}
  if(e.key==='ArrowRight'){e.preventDefault();show(chosen+1,true)}
  if(e.key.toLowerCase()==='h')inspect(-1,!hex);
  if(e.key==='Escape' && held && running)hold();
  if(e.key==='Enter' && e.target.dataset.layer)inspect(+e.target.dataset.layer,true);
});
window.addEventListener('pagehide',()=>{
  if(running)fetch('/api/'+session+'/stop',{method:'POST',keepalive:true,headers:{'X-Packet-Lens':'lab'}}).catch(()=>{});
});
window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()});
start();
