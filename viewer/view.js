const $ = id=>document.getElementById(id);
let rows=[],capture,lab=false,visible=[],highlights=[],current,selected=-1,hexMode=false,page=0,linksPage=0,tab='all',flowId=0,idx=0,timer=null;
const byFlow=new Map(), order=new Map();

const esc = x=>String(x).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
const mono="Consolas, 'Liberation Mono', monospace", sans=mono;
const bg='#0a1014', card='#0e161b', line='#354952', white='#f2f6fc', muted='#98aeb6', mint='#6bf2b9';
const colors={Ethernet:'#64baff',IPv4:'#b69afa',IPv6:'#b69afa',UDP:'#ffc471',ICMP:'#ef9bf3',ICMPv6:'#ef9bf3',TCP:'#ffc471',DNS:mint,HTTP:mint,TLS:mint,QUIC:'#71e1f5',ARP:'#6de0ed',SSH:'#72d7ed',DHCP:'#9bb9ff',NTP:'#e1a6ff',Payload:'#fd9a87'};
const color=name=>colors[name]||'#a6b3c2';
const tag=p=>p.op==='INCOMPLETE'?'SHORT':p.op.split('_')[0], pad=n=>'#'+String(n).padStart(3,'0');
const time=p=>p.untimed?'n/a':((p.us-(capture.startUs??rows[0].us))/1000).toFixed(2);
const integer=n=>n.toLocaleString('en-US');
const clip=(s,n)=>s.length>n?s.slice(0,n-1)+'…':s;
const frameIndex=new Map();
const lookup=id=>frameIndex.get(id);
const first=op=>rows.find(r=>r.op===op);
const short={HTTP_4XX:"4xx client error",HTTP_5XX:"5xx server error",QUIC_INITIAL:'Initial',QUIC_HANDSHAKE:'Handshake',QUIC_RETRY:'Retry',QUIC_0RTT:'Early data',TCP_GAP:'Sequence gap',TCP_PART:'Partial message',TCP_REPEAT:'Repeated range',TCP_CONFLICT:'Conflicting overlap',TCP_LIMIT:'Reassembly limit',SSH_BANNER:'SSH identification',NTP_REQUEST:'Time request',NTP_REPLY:'Time response',DHCP_DISCOVER:'Find DHCP server',DHCP_OFFER:'Lease offer',DHCP_REQUEST:'Lease request',DHCP_ACK:'Lease confirmed',DHCP_NAK:'Lease rejected',DNS_AAAA:'AAAA query',DNS_IPV6:'AAAA response',ARP_ANNOUNCE:'Announcement',ARP_WHO:'Address query',ARP_REPLY:'Address reply',DNS_A:'A query',DNS_ANSWER:'A response',DNS_NX:'NXDOMAIN',TCP_SYN:'SYN',TCP_SYNACK:'SYN + ACK',TCP_OPEN:'Handshake ACK',TCP_ACK:'ACK',TCP_FIN:'FIN + ACK',TCP_REFUSED:'RST · refused',TCP_RESET:'Reset',HTTP_GET:'GET',HTTP_2XX:'Success',HTTP_404:'404 Not Found',TLS_PART:'Partial record',TLS_CLIENT:'ClientHello',TLS_SERVER:'ServerHello',TLS_PROTECTED:'Protected record',UDP_DATA:'Unknown payload'};
function brief(p) {
  if(capture.snapshot==='redacted')return short[p.op]||p.title;
  if(['HTTP_GET','HTTP_POST','HTTP_METHOD'].includes(p.op))return p.evidence.split(' ').slice(0,2).join(' ');
  if(['HTTP_2XX','HTTP_4XX','HTTP_5XX','HTTP_STATUS'].includes(p.op))
    return p.evidence.slice(9)||short[p.op]||p.title;
  if(p.op==='TCP_FIN' && !p.evidence.includes('FIN+ACK'))return 'FIN';
  return short[p.op]||p.title;
}
const width=(s,sz,font)=>{measure.font=sz+'px '+font;return measure.measureText(s).width};
const measure=document.createElement('canvas').getContext('2d');
function wrap(s,limit,size,font=mono){
  let lines=[],buf='';
  for(let w of s.split(' ')){
    if(width(buf+' '+w,size,font)>limit && buf){lines.push(buf);buf=''}
    while(width(w,size,font)>limit){
      let take=Math.max(1,Math.floor(w.length*limit/width(w,size,font)));
      lines.push(w.slice(0,take));w=w.slice(take);
    }
    buf+=(buf?' ':'')+w;
  }
  return [...lines,buf];
}
function txt(x,y,s,size=16,fill=white,weight=400,font=sans,anchor='start',spacing=0){
  return '<text x="'+x+'" y="'+y+'" font-size="'+size+'" fill="'+fill+'" font-weight="'+weight+'" font-family="'+font+'" text-anchor="'+anchor+'" letter-spacing="'+spacing+'">'+esc(s)+'</text>';
}
function box(x,y,w,h,fill,r=0,stroke='none'){
  return '<rect x="'+x+'" y="'+y+'" width="'+w+'" height="'+h+'" rx="'+r+'" fill="'+fill+'" stroke="'+stroke+'"/>';
}
function path(d,stroke,w=1,fill='none',extra=''){
  return '<path d="'+d+'" fill="'+fill+'" stroke="'+stroke+'" stroke-width="'+w+'" stroke-linejoin="round" stroke-linecap="round" '+extra+'/>';
}
function circle(x,y,r,fill){return '<circle cx="'+x+'" cy="'+y+'" r="'+r+'" fill="'+fill+'"/>'}
function action(type,i,label,content){
  if(capture.snapshot && type==='layer')return '<g><title>'+esc(label)+'</title>'+content+'</g>';
  return '<g data-action="'+type+'" data-i="'+i+'" style="cursor:pointer" role="button" tabindex="0" aria-label="'+esc(label)+'"><title>'+esc(label)+'</title>'+content+'</g>';
}
function endpoint(x,addr,label){
  // Bitmap symbols keep the same weight as the surrounding terminal text.
  const parts=addr.match(/^(\[.*\]|[0-9.]+):(\d+)$/),ip=parts?parts[1]:addr;
  const server=lab && ip==='192.0.2.20';
  const pixels=server?
    ['11111111111111','10000000000001','10101000001101','10000000000001','11111111111111','00000000000000','11111111111111','10000000000001','10101000001101','10000000000001','11111111111111']:
    ['01111111111110','01000000000010','01010000000010','01001000000010','01010011100010','01000000000010','01111111111110','00000011000000','00001111110000','00000000000000','11111111111111'];
  let s=txt(x,191,label,15,muted,600,mono,'middle',1.2);
  let d='';
  pixels.forEach((row,j)=>[...row].forEach((bit,i)=>{if(bit==='1')d+='M'+(x-31.5+i*4.5)+' '+(209+j*4.5)+'h4.6v4.6h-4.6z'}));
  s+=path(d,'none',0,'#c9e3e6');
  const lines=wrap(ip||'Unknown',245,17);
  lines.slice(0,3).forEach((l,i)=>s+=txt(x,286+i*20,l,17,white,600,mono,'middle'));
  if(parts)s+=txt(x,296+lines.length*20,'port '+parts[2],16,muted,400,mono,'middle');
  return s;
}
function frame(x,y,w,h,name){
  return box(x,y,w,h,card,0,line)+box(x+14,y-3,name.length*10+31,6,bg)+txt(x+20,y+5,'┤ '+name+' ├',15,mint,600,mono);
}
function diagram(p){
  let s=frame(16,152,1248,227,'WIRE LAYOUT');
  const broadcast=p.op==='ARP_ANNOUNCE'||p.op==='ARP_WHO';
  const primary=!lab && p.flow?byFlow.get(p.flow)[0].src:null;
  s+=endpoint(157,p.src,primary?'SOURCE / '+(primary===p.src?'A':'B'):'SOURCE')+endpoint(1123,broadcast?'Broadcast':p.dst,primary&&!broadcast?'DESTINATION / '+(primary===p.dst?'A':'B'):'DESTINATION');
  s+=txt(239,242,'···▶',19,mint,500,mono,'middle')+txt(1041,242,'···▶',19,mint,500,mono,'middle');
  const x=290,w=700,slot=w/p.layers.length;
  let off=0;
  if(!p.layers.length)return s+txt(640,262,'[ No captured bytes ]',19,muted,500,mono,'middle');
  for(const [i,l] of p.layers.entries()){
    const col=color(l.name),mid=x+(i+.5)*slot,start=x+w*off/p.size,len=w*l.n/p.size,to=start+len/2;
    const label=clip(l.name,Math.floor((slot-8)/11));
    let g=box(mid-slot/2+4,181,slot-8,64,col+'0e',0,col+'95');
    g+=txt(mid,207,label,19,col,700,mono,'middle')+txt(mid,231,l.n+' B',16,white,500,mono,'middle');
    const elbow=251+((to<mid?i:p.layers.length-1-i)+1)*5;
    g+=path('M'+mid+' 245V'+elbow+'H'+to+'V288',col,1.6)+box(to-3,286,6,6,col);
    g+=box(start,298,Math.max(.7,len-1.5),30,col);
    if(len>=49)g+=txt(start+len/2,319,Math.round(1000*l.n/p.size)/10+'%',len<65?13:16,'#07131c',700,mono,'middle');
    if(selected!==-1 && selected!==i)g='<g opacity=".45">'+g+'</g>';
    s+=action('layer',i,'Inspect '+l.name+' bytes '+off+'–'+(off+l.n-1),g);
    off+=l.n;
  }
  s+=txt(x,354,'0',15,muted,400,mono)+txt(640,354,'BYTE OFFSETS',14,muted,500,mono,'middle',1);
  return s+txt(x+w,354,p.size-1,15,muted,400,mono,'end');
}
function hexByte(p,i){
  if(p.record)return p.record[16+i].toString(16).padStart(2,'0');
  return p.hex?p.hex.slice(i*2,i*2+2):capture.bytes[p.offset+i].toString(16).padStart(2,'0');
}
function fieldPanel(p){
  let s=frame(16,407,760,296,'PACKET DATA');
  s+=txt(40,448,hexMode?'OFFSET':'LAYER',14,muted,600);
  s+=txt(hexMode?105:162,448,hexMode?'HEX BYTES':'RANGE',14,muted,600);
  if(!hexMode)s+=txt(265,448,'DECODED FIELDS',14,muted,600);
  if(capture.snapshot)s+=txt(745,448,'NO RAW BYTES',14,muted,500,mono,'end');
  else for(const [i,title] of ['Fields','Hex'].entries()){
    let x=590+82*i;
    s+=action('mode',i,title,box(x,426,81,30,Number(hexMode)===i?'#244737':'#0a1014',0)+txt(x+40,446,title,16,Number(hexMode)===i?mint:muted,600,sans,'middle'));
  }
  if(!hexMode){
    const size=Math.min(74,218/Math.max(p.layers.length,1));
    let offset=0;
    for(const [i,l] of p.layers.entries()){
      let y=464+size*i,col=color(l.name);
      let g=box(31,y,730,size,selected===i?col+'12':'transparent',6);
      g+=path('M41 '+y+'h710',line);
      g+=box(42,y+size/2-9,4,18,col,2);
      g+=txt(58,y+size/2+6,clip(l.name,10),16,col,600);
      g+=txt(162,y+size/2+6,offset+'–'+(offset+l.n-1),offset+l.n>9999?12:15,muted,500,mono);
      let parts=wrap(l.detail.replaceAll(' > ',' → '),470,16);
      const multi=parts.length>1;
      if(multi && l.name==='DNS' && l.detail.includes(' / A ')){
        const at=l.detail.indexOf(' / A ');
        if(l.detail.length-at<48)parts=[l.detail.slice(0,at),l.detail.slice(at+3)];
      }
      if(parts.length>2)parts=[parts[0],parts[1].slice(0,46)+'…'];
      parts.forEach((part,j)=>g+=txt(265,y+size/2+5+(multi?j*17-8:0),part,16,'#dae4f0',400,mono));
      s+=action('layer',i,l.detail,g);
      offset+=l.n;
    }
  } else {
    const from=page*96;
    for(let j=from;j<Math.min(p.size,from+96);j+=16){
      let y=490+(j-from)/16*30;
      s+=txt(40,y,j.toString(16).padStart(4,'0'),16,muted,400,mono);
      let ascii='';
      for(let k=0;k<16 && j+k<p.size;k++){
        const byte=hexByte(p,j+k),value=parseInt(byte,16);
        let end=0,layer=p.layers.findIndex(l=>(end+=l.n)>j+k);
        const col=selected===-1||selected===layer?color(p.layers[layer].name):'#728093';
        s+=txt(105+k*29+(k>=8?10:0),y,byte,17,col,500,mono);
        ascii+=value>=32&&value<127?String.fromCharCode(value):'.';
      }
      s+=txt(597,y,ascii.replaceAll(' ','·'),15,muted,400,mono);
    }
    if(p.size>96){
      s+=action('page',-1,'Earlier bytes',txt(43,681,'← Previous',16,page>0?mint:muted,600));
      s+=txt(397,681,'Page '+(page+1)+' / '+Math.ceil(p.size/96),15,muted,400,mono,'middle');
      s+=action('page',1,'Later bytes',txt(750,681,'Next →',16,(page+1)*96<p.size?mint:muted,600,sans,'end'));
    }
  }
  return s;
}
function exchange(p){
  let s=frame(794,407,470,296,'EXCHANGE')+txt(818,445,p.flow?'FLOW '+p.flow:'NO FLOW',15,muted,600);
  let flow=p.flow?byFlow.get(p.flow):[p],idx=p.flow?p.slot:0;
  let from=Math.min(Math.max(0,idx-2),Math.max(0,flow.length-5)),shown=flow.slice(from,from+5);
  s+=txt(1240,445,(idx+1)+' of '+flow.length+(flow.length===1?' packet':' packets'),15,muted,400,mono,'end');
  const origin=flow[0].src, remote=flow[0].dst;
  const host=str=>str.split(':')[0];
  const label=str=>lab && host(str)==='192.0.2.10'?'Client':lab && host(str)==='192.0.2.20'?'Server':str===origin?'Peer A':'Peer B';
  const x1=913,x2=1022;
  const broadcast=p.op.startsWith('ARP_')&&origin===remote;
  s+=txt(x1,482,label(origin),14,muted,500,sans,'middle')+txt(x2,482,broadcast?'All hosts':label(remote),14,muted,500,sans,'middle');
  const rowHeight=32,top=502+(5-shown.length)*14,bottom=top+rowHeight*(shown.length-1);
  s+=path('M913 490V644 M1022 490V644','#485971',1.3,'none','stroke-dasharray="3 5"');
  for(const [i,r] of shown.entries()){
    const active=r.id===p.id, y=top+i*rowHeight, forward=r.src===origin;
    const a=forward?x1:x2, b=forward?x2:x1, d=forward?-8:8,c=active?mint:'#9aabbf';
    let g=box(808,y-15,441,30,active?'#1a393b':'transparent',6);
    g+=txt(818,y+5,pad(r.id),15,c,500,mono);
    g+=circle(a,y,3.5,c)+path('M'+a+' '+y+'H'+b+'l'+d+' -5M'+b+' '+y+'l'+d+' 5',c,active?2.6:1.8);
    let text=clip(brief(r),19);
    if(text.length>21)text=text.slice(0,20)+'…';
    g+=txt(1051,y+5,text,15.5,active?mint:'#d5deeb',active?700:400,sans);
    s+=action('jump',r.id,'Go to packet '+r.id,g);
  }
  s+=path('M818 650H1240',line);
  const linked=p.related && lookup(p.related);
  let note=p.context||clip(origin,19)+' ↔ '+clip(remote,19);
  if(!p.flow) note=p.evidence||'No flow assigned';
  if(broadcast) note='Local broadcast from '+origin;
  if(p.additionalFrames?.length){
    // Keep provenance separate from the byte ranges of the selected frame.
    const ids=[p.related,...p.additionalFrames], start=linksPage*4;
    if(note.startsWith('Joins stream bytes')||note.startsWith('Continues TLS record'))note='Earlier TCP segments · '+ids.length;
    s+=txt(818,670,clip(note,46),15,muted);
    for(const [i,id] of ids.slice(start,start+4).entries()){
      const x=818+84*i, present=lookup(id);
      const link=box(x,675,80,24,present?'#193535':'#18242a',3)+
        txt(x+40,692,pad(id),15,present?mint:muted,600,mono,'middle');
      s+=present?action('jump',id,'Go to evidence frame '+id,link):link;
    }
    if(ids.length>4){
      const more=start+4<ids.length;
      s+=action('links',more?linksPage+1:0,'Show more evidence frames',
        box(1154,675,86,24,'#1b2b32',3)+txt(1197,692,more?'More →':'← First',15,mint,600,mono,'middle'));
    }
    return s;
  }
  const parts=wrap(clip(note,88),422,15,sans);
  let msg=box(808,652,440,47,'transparent',1);
  parts.slice(0,2).forEach((part,i)=>msg+=txt(818,parts.length>1?671+18*i:681,part,15,linked?mint:muted));
  s+=linked?action('jump',p.related,'Go to related packet '+p.related,msg):msg;
  return s;
}
function phone(p) {
  let html='<div class="bands">',offset=0,fields='',hex='';
  for(const [i,l] of p.layers.entries()) {
    let c=color(l.name),act=capture.snapshot?' disabled':' data-action="layer" data-i="'+i+'"';
    html+='<button'+act+' style="background:'+c+';flex:'+l.n+';" aria-label="'+esc(l.name)+'"></button>';
    fields+='<button'+act+'><strong style="color:'+c+'">'+esc(l.name)+'</strong><span>Bytes '+offset+'–'+(offset+l.n-1)+' · '+l.n+' B</span><code>'+esc(l.detail)+'</code></button>';
    offset+=l.n;
  }
  if(capture.snapshot)return html+'</div><div class="fields">'+fields+'</div>';
  html+='</div><div class="views"><button data-action="mode" data-i="0">Decoded fields</button><button data-action="mode" data-i="1">Hex</button></div>';
  if(!hexMode)return html+'<div class="fields">'+fields+'</div>';
  for(let i=page*96;i<Math.min(p.size,page*96+96);i++){
    let end=0,j=p.layers.findIndex(l=>(end+=l.n)>i);
    if(i%8===0)hex+='<br>'+i.toString(16).padStart(4,'0')+' ';
    let c=selected===-1||selected===j?color(p.layers[j].name):'#748194';
    hex+='<span style="color:'+c+'">'+hexByte(p,i)+'</span> ';
  }
  return html+'<code class="phonehex">'+hex+'</code>'+(p.size>96?'<div class="views"><button data-action="page" data-i="-1">← Previous</button><button data-action="page" data-i="1">Next →</button></div>':'');
}

function interpret(p){
  if(capture.snapshot){
    if(p.missingFrame)return 'Incomplete evidence. Frame '+pad(p.missingFrame)+' is unavailable. The reported operation cannot be verified here.';
    if(capture.snapshot==='details')return clip(p.evidence||p.op,108);
    const links=references(p);
    if(p.op==='HTTP_404' && lookup(p.related)?.op==='HTTP_GET')return 'The 404 response links to GET '+pad(p.related)+'. The path is redacted.';
    return 'Reported '+p.op.replaceAll('_',' ')+(links.length?' · '+(p.op==='TCP_SYN'?'Possible DNS match ':'Earlier evidence ')+clip(links.map(pad).join(', '),64):'')+'.';
  }
  let meaning=p.meaning;
  const evidence=p.evidence.split(' / ');
  const safeText=str=>str.length<115;
  const query=evidence[2]?.replace(/^AAAA |^A /,'');
  if(p.op==='DNS_AAAA' && query) meaning='The client asks the resolver for the IPv6 address of '+query+'.';
  if(p.op==='DNS_A' && query) meaning='The client asks the resolver for the IPv4 address of '+query+'.';
  if(p.op==='DNS_ANSWER' && query) meaning='The resolver returned '+evidence[3]+' as the IPv4 address for '+query+'.';
  if(p.op==='DNS_NX' && query) meaning='The resolver reports that '+query+' does not exist. The lookup failed at the DNS layer.';
  if(p.op==='HTTP_GET') meaning='The client asks for '+p.evidence.split(' ')[1]+'. The HTTP method and path are visible in the request line.';
  if(p.op==='HTTP_GET' && p.related)meaning='This frame completes GET '+p.evidence.split(' ')[1]+' across '+(2+(p.additionalFrames?.length||0))+' TCP segments. The byte ranges below belong to this frame.';
  if(p.op==='HTTP_404' && ['HTTP_GET','HTTP_POST','HTTP_METHOD'].includes(lookup(p.related)?.op)) meaning='The server received the request for '+lookup(p.related).evidence.split(' ')[1]+' and returned 404. The connection worked.';
  if(p.op==='TLS_CLIENT' && p.related && p.evidence.includes('SNI')) meaning='The ClientHello spans TCP segments. This frame completes the record and reveals the server name.';
  if(p.op==='TCP_GAP')meaning=p.evidence+'. The stream may still arrive out of order.';
  if(p.op==='TCP_REPEAT')meaning='This range was already observed. It may be a retransmission or a duplicate capture.';
  if(p.op==='TCP_REFUSED') meaning='A reset answers the opening SYN on port '+p.src.split(':').at(-1)+'. The connection failed before an application request could be sent.';
  if(p.op==='UDP_DATA' && p.dst.endsWith(':443')) meaning='Port 443 is common for QUIC, but these bytes do not establish the application protocol.';
  if(!safeText(meaning)) meaning=p.meaning;
  return meaning;
}
function draw(){
  if(!visible.length)return;
  if(capture.snapshot)$('citation').textContent=capture.captureId+'#'+current.id;
  if(timelineOpen)flowView(current);
  else drawPacket(current);
  updatePosition(current);
}
function drawPacket(p){
  const title=tag(p),status=p.confidence==='High'?mint:'#ffc471';
  let top=txt(19,34,'FRAME '+pad(p.id),16,white,600);
  const span=p.wire>p.size?p.size+' of '+p.wire:p.size;
  top+=txt(181,34,title+'  /  '+(p.untimed?'untimed':time(p)+' ms')+'  /  '+span+' bytes',16,muted);
  top+=txt(1263,34,'[ '+p.confidence.toUpperCase()+' CONFIDENCE ]',15,status,600,mono,'end');
  top+=txt(16,82,'> '+p.title,36,mint,700,mono,'start',-1);
  const meaning=interpret(p),desc=wrap(meaning,1230,18);
  desc.forEach((l,i)=>top+=txt(19,desc.length===1?119:109+i*21,l,18,'#c7d7dd'));
  const flow=exchange(p);
  $('art').innerHTML='<svg id="screen" viewBox="0 0 1280 720" xmlns="http://www.w3.org/2000/svg" aria-label="Frame '+p.id+' analysis">'+box(0,0,1280,720,bg)+top+diagram(p)+fieldPanel(p)+flow+'</svg>';
  $('narrow').innerHTML='<p>'+esc(pad(p.id)+' · '+title+' · '+p.size+' B · '+p.confidence+' confidence')+'</p><h1>&gt; '+esc(p.title)+'</h1><p>'+esc(meaning)+'</p><p>'+esc(p.src+' → '+p.dst)+'</p>'+phone(p)+'<svg viewBox="788 388 482 322">'+flow+'</svg>';
}
function updatePosition(p){
  $('scrub').value=idx;
  $('position').textContent=!visible.length?'0 matches':integer(idx+1)+' / '+integer(visible.length);
  $('duration').textContent=p.untimed?'No timestamp':time(p)+' ms';
  $('flow').disabled=!p.flow;
  const list=$('list'), pos=idx*30;
  if(pos<list.scrollTop || pos+30>list.scrollTop+list.clientHeight)
    list.scrollTop=Math.max(0,pos-list.clientHeight/2);
  renderList();paint();
}
function renderList(){
  const list=$('list'),start=Math.max(0,Math.floor(list.scrollTop/30)-3),end=Math.min(visible.length,start+Math.ceil(list.clientHeight/30)+8);
  let s='';
  for(let k=start;k<end;k++){
    const r=visible[k],protocol=tag(r);
    s+='<button data-id="'+r.id+'" class="item'+(k===idx?' sel':'')+'" style="top:'+(k*30)+'px" title="'+esc(r.src+' → '+r.dst+' · '+brief(r))+'"><span class="dim">'+String(r.id).padStart(3,'0')+'</span><strong style="color:'+color(protocol)+'">'+esc(protocol)+'</strong><span>'+esc(brief(r))+'</span><span class="dim">'+r.size+'</span></button>';
  }
  $('spacer').innerHTML=s||'<div class="empty">No matching packets.<br>Press Esc to clear filters.</div>';
}
$('list').onscroll=renderList;
let bins=[],maxSize=0;
function binsForPlot(){
  const n=Math.min(visible.length,Math.max(1,Math.floor($('plot').clientWidth/4)));
  bins=Array(n);maxSize=0;
  visible.forEach((r,i)=>{
    let b=Math.min(n-1,Math.floor(i*n/visible.length));
    if(!bins[b] || r.size>bins[b].size)bins[b]=r;
    maxSize=Math.max(maxSize,r.size);
  });
  paint();
}
function paint(){
  const canvas=$('bars'),w=canvas.clientWidth,h=canvas.clientHeight;
  if(!w || !bins.length)return;
  const ratio=devicePixelRatio||1;
  canvas.width=w*ratio;canvas.height=h*ratio;
  const ctx=canvas.getContext('2d');ctx.scale(ratio,ratio);
  const slot=w/bins.length, focus=Math.floor(idx*bins.length/visible.length);
  bins.forEach((r,i)=>{
    const v=4+Math.sqrt(r.size/Math.max(maxSize,1))*(h-12);
    ctx.fillStyle=color(tag(r));ctx.globalAlpha=i===focus?1:i<focus?.78:.42;
    ctx.fillRect(Math.floor(i*slot),h-4-v,Math.max(2,Math.floor(slot)-2),v);
  });
  ctx.globalAlpha=1;ctx.fillStyle=white;
  ctx.fillRect(Math.floor((focus+.5)*slot),0,2,h);
}
function pick(i){
  if(!visible.length)return;
  idx=Math.max(0,Math.min(i,visible.length-1));
  current=visible[idx]; selected=-1;page=0;linksPage=0;
  draw();
}
function applyList(items,preferred){
  document.body.classList.toggle('no-match',!items.length);
  visible=items;order.clear();
  $('timeline').disabled=$('pin').disabled=!items.length;
  items.forEach((r,k)=>order.set(r.id,k));
  $('spacer').style.height=(items.length*30)+'px';
  $('scrub').max=Math.max(0,items.length-1);
  $('count').textContent=integer(items.length);
  for(const k of ['all','keys','errors','flow'])$(k).classList.toggle('on',k===tab);
  for(const k of ['scrub','next','prev','first','play'])$(k).disabled=!items.length;
  if(capture.stream)$('play').disabled=false;
  $('clear').hidden=!$('filter').value;
  if(!items.length){
    $('list').scrollTop=0;renderList();$('position').textContent='0 matches';$('duration').textContent='';$('bars').width=0;bins=[];return;
  }
  binsForPlot();pick(preferred===null?items.length-1:order.get(preferred)||0);
}
function filter(next=tab,preferred=current?.id){
  stop();
  if(next==='flow' && tab!=='flow'){
    if(!visible.length || !current.flow)return;
    flowId=current.flow;
  }
  tab=next;
  const base=tab==='flow'?(byFlow.get(flowId)||[]):tab==='keys'?highlights:tab==='errors'?rows.filter(r=>flowRule(r).status==='failure'):rows;
  const query=$('filter').value.trim().toLowerCase();
  const items=!query?base:base.filter(p=>{
    if(/^#\d+$/.test(query))return p.id===Number(query.slice(1));
    if(query.startsWith('proto:'))return tag(p).toLowerCase()===query.slice(6);
    if(query.startsWith('view:'))return visibility(p)===query.slice(5);
    const value=[p.op,p.title,brief(p),p.src,p.dst,p.evidence,p.context,...p.layers.map(l=>l.name+' '+l.detail)].join(' ').toLowerCase();
    return value.includes(query);
  });
  applyList(items,capture.stream?.following?null:preferred);
}
function choose(id){
  stop();
  if(order.has(id))pick(order.get(id));
  else { $('filter').value='';filter('all',id) }
}
function loadCapture(next){
  capture=next;lab=next===demo;hexMode=false;
  next.captureId??=newCaptureId();
  $('snapshotBanner').hidden=!next.snapshot;
  $('hexHelp').hidden=!!next.snapshot;
  for(const option of $('speed').options){
    if(option.value.startsWith('x'))option.disabled=!!next.snapshot;
  }
  if(next.snapshot && $('speed').value.startsWith('x'))$('speed').value='1500';
  if(next.snapshot){
    $('snapshotKind').textContent='SNAPSHOT / '+next.format;
    $('snapshotGap').textContent=next.missingFrames.length?'Unavailable · '+clip(next.missingFrames.map(pad).join(', '),84):'';
    $('focusPin').textContent='Go to '+pad(next.focus);
  }
  stop();
  $('filter').value='';$('filename').textContent=next.name;$('filename').title=next.name;
  $('reset').hidden=lab;
  $('list').scrollTop=0;
  indexRows();
  filter('all',lab?first('DNS_ANSWER')?.id:(next.focus||1));
  document.dispatchEvent(new Event('captureloaded'));
}
function indexRows(){
  const next=capture;
  rows=next.rows;
  byFlow.clear();frameIndex.clear();highlights=[];
  const seen=new Set();
  for(const p of rows){
    frameIndex.set(p.id,p);
    if(p.flow){
      if(!byFlow.has(p.flow))byFlow.set(p.flow,[]);
      p.slot=byFlow.get(p.flow).push(p)-1;
    }
    if(!seen.has(p.op)||!['TCP_ACK','TCP_SYN','TCP_SYNACK','TCP_OPEN','TCP_FIN','TLS_PROTECTED','TCP_DATA','UDP_DATA','OTHER'].includes(p.op))highlights.push(p);
    seen.add(p.op);
  }
  $('mark').textContent=lab?'[DEMO]':'['+next.format+']';
  $('meta').textContent=(next.link||'Ethernet')+' / '+integer(rows.reduce((a,r)=>a+r.size,0))+' B';
  const compiler='FTLC '+snapshotSpec.compilerVersion(next.ftlc??snapshotSpec.ftlc);
  $('foot').textContent=next.snapshot?'Snapshot v1  ·  '+rows.length+' frames  ·  Original IDs  ·  '+compiler:compiler+' / WASM  ·  '+integer(rows.length)+' packets  ·  '+integer(byFlow.size)+' flows  ·  '+time(rows.at(-1))+' ms';
}
function step(delta){
  stop();
  if(visible.length)pick((idx+delta+visible.length)%visible.length);
}
function stop(){
  if(timer!==null)cancelAnimationFrame(timer);
  timer=null;
  if(capture?.stream){
    const follow=capture.stream.following;
    $('mode').textContent=follow?'▶ FOLLOW':'|| HELD';
    $('mode').classList.toggle('playing',follow);
    $('play').textContent=follow?'|| Hold':'▶ Follow';
    $('play').setAttribute('aria-label',follow?'Hold view':'Follow live');
    return;
  }
  $('mode').textContent='|| PAUSED';$('mode').classList.remove('playing');
  $('play').textContent='▶ Play';$('play').setAttribute('aria-label','Play');
}
function play(){
  if(capture?.stream){capture.stream.toggle();return}
  if(timer!==null){stop();return}
  if(!visible.length)return;
  if(idx===visible.length-1)pick(0);
  if(visible.length===1)return;
  $('play').textContent='|| Pause';$('play').setAttribute('aria-label','Pause');$('mode').textContent='▶ REPLAY';$('mode').classList.add('playing');
  const speed=$('speed').value, real=speed.startsWith('x'), t0=performance.now(),start=idx,stamp=current.us;
  const tick=now=>{
    let target=idx;
    if(real) {
      const stopAt=stamp+(now-t0)*1000*Number(speed.slice(1));
      while(target+1<visible.length && visible[target+1].us<=stopAt)target++;
    } else target=Math.min(visible.length-1,start+Math.floor((now-t0)/Number(speed)));
    if(target!==idx)pick(target);
    if(idx===visible.length-1)stop();
    else timer=requestAnimationFrame(tick);
  };
  timer=requestAnimationFrame(tick);
}
function activate(el){
  stop();
  const n=Number(el.dataset.i);
  if(capture.snapshot && ['mode','layer','page'].includes(el.dataset.action))return;
  if(timelineOpen && !['jump','packet','links','pinFinding'].includes(el.dataset.action))return;
  switch(el.dataset.action){
    case 'pinFinding':
      if(capture.stream?.following)capture.stream.toggle();
      choose(n);$('pin').click();return;
    case 'packet':setTimeline(false);return;
    case 'jump': choose(n);return;
    case 'links':linksPage=n;break;
    case 'page':page=Math.max(0,Math.min(Math.ceil(current.size/96)-1,page+n));break;
    case 'mode':hexMode=!!n;selected=-1;page=0;break;
    case 'layer':selected=selected===n?-1:n;hexMode=selected!==-1;
      page=Math.floor(current.layers.slice(0,Math.max(0,selected)).reduce((a,b)=>a+b.n,0)/96);break;
  }
  draw();
}
let pending=null;
function dismiss(){
  if(pending){pending.worker?.terminate();clearTimeout(pending.timeout);pending=null}
  $('notice').hidden=true;
}
function notify(text,error=false){
  $('notice').hidden=false;$('message').textContent=text;
  $('notice').classList.toggle('error',error);$('dismiss').textContent=pending?'Cancel':'Close';
}
async function openCapture(file){
  if(!file || $('open').disabled || $('nac').open)return;
  $('stats').close();
  dismiss();stop();
  if(file.size>64*1024*1024){notify('64 MiB file limit. Export a smaller capture or time range.',true);return}
  const snapshot=/\.json$/i.test(file.name);
  if(snapshot && file.size>incidentMaxBytes){notify('File exceeds the snapshot or incident report limit.',true);return}
  const job={};pending=job;
  const fail=reason=>{if(job===pending){dismiss();notify(reason,true)}};
  notify('Reading '+file.name+' locally…');
  try{
    const buffer=await file.arrayBuffer();
    if(pending!==job)return;
    if(snapshot){
      const doc=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(buffer));
      if(doc?.schema==='censorate.incident.v1'){openIncident(doc);return}
      if(file.size>snapshotSpec.maxBytes){fail('Snapshot exceeds 1 MiB.');return}
      const view=readSnapshot(doc);
      dismiss();loadCapture(view);return;
    }
    const url=URL.createObjectURL(new Blob([$('decoder').textContent],{type:'text/javascript'}));
    const worker=job.worker=new Worker(url);URL.revokeObjectURL(url);
    job.timeout=setTimeout(()=>fail('Decoder timed out. Try a smaller capture.'),60000);
    worker.onerror=e=>fail(e.message||'The local decoder could not start. Try an up-to-date browser.');
    worker.onmessage=({data})=>{
      if(pending!==job)return;
      if(data.error)fail(data.error);
      else if(data.result) {
        dismiss();
        loadCapture({...data.result,name:file.name,printerLab:file===printerFile,quarantineLab:file===quarantineFile,admissionLab:file===admissionFile});
        if(rows.some(p=>p.untimed))notify('Some PCAPNG packets have no timestamp. Use the per-packet playback speed.');
      } else notify('Decoding locally · '+integer(data.done)+' / '+integer(data.total)+' packets');
    };
    worker.postMessage({buffer,wasm},[buffer]);
  }catch(e){fail(snapshot?'Invalid or unsupported Censorate snapshot or incident report.':'Could not read the file. '+e.message)}
}
$('dismiss').onclick=dismiss;
$('open').onclick=()=>{stop();$('file').click()};
$('file').onchange=e=>{openCapture(e.target.files[0]);e.target.value=''};
$('reset').onclick=()=>{dismiss();loadCapture(demo)};
let drag=0;
document.addEventListener('dragenter',e=>{e.preventDefault();drag++;$('drop').hidden=false});
document.addEventListener('dragleave',()=>{if(--drag<=0){drag=0;$('drop').hidden=true}});
document.addEventListener('dragover',e=>e.preventDefault());
document.addEventListener('drop',e=>{e.preventDefault();drag=0;$('drop').hidden=true;openCapture(e.dataTransfer.files[0])});
$('prev').onclick=()=>step(-1);$('next').onclick=()=>step(1);
$('first').onclick=()=>{stop();pick(0)};
$('play').onclick=play;
$('speed').onchange=()=>{if(timer!==null){stop();play()}};
$('scrub').oninput=e=>{stop();pick(Number(e.target.value))};
$('filter').oninput=()=>filter();
$('clear').onclick=()=>{$('filter').value='';filter()};
$('timeline').onclick=()=>setTimeline(!timelineOpen);
$('errors').onclick=()=>{
  if(capture.stream?.following)capture.stream.toggle();
  $('filter').value='';
  filter('errors');
  setTimeline(true);
};
$('flow').onclick=()=>filter(tab==='flow'?'all':'flow');
$('all').onclick=()=>filter('all');$('keys').onclick=()=>filter('keys');
document.addEventListener('click',e=>{
  const item=e.target.closest('[data-id]'),control=e.target.closest('[data-action]');
  if(item)choose(Number(item.dataset.id));
  if(control)activate(control);
});
document.addEventListener('keydown',e=>{
  if(e.ctrlKey||e.altKey||e.metaKey||document.querySelector('dialog[open]'))return;
  if(e.key==='Escape'){
    if(!$('notice').hidden){dismiss();return}
    $('filter').value='';$('filter').blur();filter('all');return;
  }
  if(e.target===$('filter')){if(e.key==='Enter')e.target.blur();return}
  if(e.target.tagName==='SELECT' || (e.key===' ' && e.target.matches('button,input[type=checkbox]')))return;
  const key=e.key.toLowerCase();
  if(e.target.closest('[data-action]') && key==='enter'){e.preventDefault();activate(e.target.closest('[data-action]'));return}
  switch(key){
    case 'd':$('devices').click();break;
    case 'i':summary();break;
    case 'o':$('open').click();break;
    case 's':$('save').click();break;
    case 'p':$('pin').click();break;
    case 't':$('timeline').click();break;
    case 'h':if(capture.snapshot)break;if(timelineOpen)setTimeline(false);stop();page=0;selected=-1;hexMode=!hexMode;draw();break;
    case 'f':$('flow').click();break;
    case '/':stop();$('filter').focus();break;
    case 'arrowup':case 'arrowleft':case 'k':step(-1);break;
    case 'arrowdown':case 'arrowright':case 'j':step(1);break;
    case 'home':stop();pick(0);break;
    case 'end':stop();pick(visible.length-1);break;
    case ' ':play();break;
    default:return;
  }
  e.preventDefault();
});
new ResizeObserver(()=>{renderList();binsForPlot()}).observe($('plot'));
async function raster(w=1920){
  const original=$('screen').cloneNode(true); original.setAttribute('width',w); original.setAttribute('height',w*9/16);
  const svg=new XMLSerializer().serializeToString(original);
  const blob=new Blob([svg],{type:'image/svg+xml;charset=utf-8'});
  const url=URL.createObjectURL(blob),img=new Image();
  img.src=url;await img.decode();
  const c=document.createElement('canvas');c.width=w;c.height=w*9/16;
  c.getContext('2d').drawImage(img,0,0,c.width,c.height);
  URL.revokeObjectURL(url);return c.toDataURL('image/png');
}
$('save').onclick=async()=>{
  if(!visible.length)return;
  stop();
  const a=document.createElement('a');
  a.download=(timelineOpen?'flow-'+current.flow+'-':'packet-')+current.id+'-'+current.op+(hexMode&&!timelineOpen?'-hex':'')+'.png';
  a.href=await raster();a.click();
};
setupSnapshots();
setupFailures();
$('focusPin').onclick=()=>choose(capture.focus);
loadCapture(demo);

// Count each packet once by its primary operation. A protected TLS record
// is an identified record type, but does not reveal its inner operation.
function visibility(p) {
  if(p.op==='TLS_PROTECTED'||['QUIC_INITIAL','QUIC_HANDSHAKE','QUIC_0RTT'].includes(p.op))return 'protected';
  return p.confidence==='High'?'specific':'limited';
}
function summary(){
  stop();
  const counts=new Map(),categories=new Map();
  for(const p of rows){
    const t=tag(p),kind=visibility(p);
    if(!counts.has(t))counts.set(t,{frames:0,bytes:0});
    const stat=counts.get(t);
    stat.frames++; stat.bytes+=p.size;
    categories.set(kind,1+(categories.get(kind)||0));
  }
  $('stats-name').textContent=capture.name+' / '+integer(rows.length)+' packets / '+integer(byFlow.size)+' flows';
  const total=rows.length;
  const meter=(query,name,n,bytes,c)=>{
    const pc=100*n/total;
    return '<button data-match="'+esc(query)+'" '+(n?'':'disabled')+'><strong style="color:'+c+'">'+esc(name)+'</strong><span class="meter"><i style="background:'+c+';width:'+pc+'%"></i></span><span>'+integer(n)+'</span><span>'+pc.toFixed(1)+'%</span>'+(bytes===null?'':'<span>'+integer(bytes)+'</span>')+'</button>';
  };
  $('coverage').innerHTML=[['specific','Specific operation',mint],['protected','Protected data',colors.IPv4],['limited','Limited or unknown',colors.UDP]].map(([k,v,c])=>meter('view:'+k,v,categories.get(k)||0,null,c)).join('');
  $('protocols').innerHTML=[...counts.entries()].sort(([,a],[,b])=>b.frames-a.frames).map(([key,val])=>meter('proto:'+key,key,val.frames,val.bytes,color(key))).join('');
  $('stats').showModal();
}
$('summary').onclick=summary;
$('close-stats').onclick=()=>$('stats').close();
$('stats').onclick=e=>{
  const item=e.target.closest('[data-match]');
  if(!item)return;
  $('stats').close();
  $('filter').value=item.dataset.match;
  filter('all',-1);
};
