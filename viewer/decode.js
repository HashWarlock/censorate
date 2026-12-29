// Isolated Web Worker. Normalize supported link headers for the Ethernet decoder,
// then report byte offsets in the original capture, never in the temporary buffer.
const MAX_RECORDS = 50000, MAX_FRAME = 262144;
const linkTypes = new Map([[1,'Ethernet'],[0,'Loopback'],[108,'Loopback'],[101,'Raw IP'],
  [228,'IPv4'],[229,'IPv6'],[113,'Linux SLL'],[276,'Linux SLL2']]);
function check(ok, problem) { if (!ok) throw new Error(problem); }

function parseFile(bytes) {
  const dv=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength), end=bytes.length;
  const frames=[], links=new Set();
  let le=true, normalized=24, inputs=0;
  const u16=i=>dv.getUint16(i,le), u32=i=>dv.getUint32(i,le);
  const supported=l=>check(linkTypes.has(l),'Unsupported link type '+l+'. Use Ethernet, raw IP, loopback or Linux cooked capture.');
  function add(at,n,wire,us,link) {
    check(n<=MAX_FRAME && n<=wire && at+n<=end,'Invalid or truncated frame #'+(frames.length+1)+'.');
    check(Number.isSafeInteger(us) && us>=0 && us<4294967296e6,'Unsupported capture timestamp.');
    check(frames.length<MAX_RECORDS,'This capture exceeds 50,000 packets. Export a shorter time range or a single flow.');
    supported(link); links.add(linkTypes.get(link));
    let skip=0, type=0;
    if(link!==1) {
      skip=link===113?16:link===276?20:link===0||link===108?4:0;
      check(n>=skip,'Truncated '+linkTypes.get(link)+' header.');
      if(link===113 || link===276)type=dv.getUint16(at+(link===113?14:0));
      else {
        const version=n>skip?bytes[at+skip]>>4:0;
        type=version===4?0x800:version===6?0x86dd:0;
      }
    }
    const delta=link===1?0:14-skip;
    check(n+delta<=MAX_FRAME && wire+delta<=0xffffffff,'Oversize frame in capture.');
    frames.push({at,n,wire,us,link,skip,type,delta});
    normalized+=16+n+delta;
  }
  check(end>=12,'Empty or incomplete capture. Choose a PCAP or PCAPNG file.');
  const magic=dv.getUint32(0);
  const ng=magic===0x0a0d0d0a;
  if(!ng) {
    le=magic===0xd4c3b2a1 || magic===0x4d3cb2a1;
    const nano=magic===0x4d3cb2a1 || magic===0xa1b23c4d;
    check(le||nano||magic===0xa1b2c3d4,'Unrecognized file. Choose an uncompressed PCAP or PCAPNG capture.');
    check(end>=24 && u16(4)===2 && u16(6)===4,'Incomplete or unsupported PCAP header.');
    const link=u32(20)&65535;
    supported(link);
    for(let i=24;i<end;) {
      check(i+16<=end,'Truncated PCAP record header at byte '+i+'.');
      const n=u32(i+8),frac=u32(i+4);
      check(frac<(nano?1e9:1e6),'Invalid PCAP timestamp.');
      add(i+16,n,u32(i+12),u32(i)*1e6+Math.floor(frac/(nano?1000:1)),link);
      i+=16+n;
    }
  } else {
    let interfaces=[];
    for(let i=0;i<end;) {
      check(i+12<=end,'Truncated PCAPNG block header.');
      if(dv.getUint32(i)===magic) {
        const order=dv.getUint32(i+8);
        check(order===0x1a2b3c4d || order===0x4d3c2b1a,'Invalid PCAPNG byte order.');
        le=order===0x4d3c2b1a; interfaces=[];
      }
      const block=u32(i),len=u32(i+4),limit=i+len-4;
      check(len>=12 && !(len%4) && i+len<=end && u32(limit)===len,'Invalid PCAPNG block at byte '+i+'.');
      if(block===magic) check(len>=28 && u16(i+12)===1,'Unsupported PCAPNG section.');
      if(block===1) {
        check(len>=20,'Short PCAPNG interface descriptor.');
        const iface={source:++inputs,link:u16(i+8),unit:1000000n,offset:0n,snap:u32(i+12)};
        for(let j=i+16;j+4<=limit;) {
          const opt=u16(j),n=u16(j+2);
          if(!opt)break;
          check(j+4+n<=limit,'Invalid PCAPNG interface option.');
          if(opt===9 && n===1){
            const r=bytes[j+4];
            iface.unit=(r&128?2n:10n)**BigInt(r&127);
          }
          if(opt===14 && n===8)iface.offset=dv.getBigInt64(j+4,le);
          j+=4+Math.ceil(n/4)*4;
        }
        interfaces.push(iface);
      }
      if(block===6 || block===2) {
        check(len>=32,'Short PCAPNG packet block.');
        const iface=interfaces[block===6?u32(i+8):u16(i+8)];
        check(iface,'Missing PCAPNG interface.');
        const stamp=(BigInt(u32(i+12))<<32n)+BigInt(u32(i+16));
        const us=Number(stamp*1000000n/iface.unit+iface.offset*1000000n);
        const n=u32(i+20);
        check(i+28+n<=limit,'Truncated PCAPNG packet.');
        add(i+28,n,u32(i+24),us,iface.link);
        frames.at(-1).source=iface.source;
      }
      if(block===3) {
        const iface=interfaces[0];
        check(iface && len>=16,'Invalid PCAPNG simple packet.');
        const wire=u32(i+8),n=Math.min(wire,iface.snap||wire);
        check(i+12+n<=limit,'Truncated PCAPNG simple packet.');
        add(i+12,n,wire,frames.at(-1)?.us||0,iface.link);
        frames.at(-1).source=iface.source;
        frames.at(-1).untimed=true;
      }
      i+=len;
    }
  }
  check(frames.length,'This capture contains no packets.');
  const pcap=new Uint8Array(normalized),out=new DataView(pcap.buffer);
  out.setUint32(0,0xa1b2c3d4,true);out.setUint16(4,2,true);out.setUint16(6,4,true);
  out.setUint32(16,MAX_FRAME,true);out.setUint32(20,1,true);
  let pos=24;
  for(const f of frames) {
    out.setUint32(pos,Math.floor(f.us/1e6),true);out.setUint32(pos+4,f.us%1e6,true);
    out.setUint32(pos+8,f.n+f.delta,true);out.setUint32(pos+12,f.wire+f.delta,true);pos+=16;
    if(f.link!==1){out.setUint16(pos+12,f.type);pos+=14}
    pcap.set(bytes.subarray(f.at+f.skip,f.at+f.n),pos);
    pos+=f.n-f.skip;
  }
  return {frames,pcap,format:ng?'PCAPNG':'PCAP',link:[...links].join(', ')};
}

// Minimal WASI preview 1 host. Only in-memory descriptors 0, 1 and 2 exist.
async function decode(encoded,input,onRow) {
  const binary=Uint8Array.from(atob(encoded),c=>c.charCodeAt(0));
  const module=await WebAssembly.compile(binary);
  let output='',at=0,mem,err='',status=0;
  const end={},view=()=>new DataView(mem.buffer),decoder=new TextDecoder();
  const put=(a,n)=>view().setUint32(a,n,true);
  function io(fd,iov,count,result,write){
    let total=0;
    if(write?fd!==1 && fd!==2:fd!==0)return 8;
    const v=view();
    for(let k=0;k<count;k++){
      const ptr=v.getUint32(iov+8*k,true), size=v.getUint32(iov+8*k+4,true);
      const bytes=new Uint8Array(mem.buffer,ptr,size);
      if(write){
        if(fd===2){err+=decoder.decode(bytes);total+=size;continue}
        output+=decoder.decode(bytes);
        let match;
        while((match=output.indexOf('\n'))>=0){
          onRow(JSON.parse(output.slice(0,match)));output=output.slice(match+1);
        }
        total+=size;
      } else if(typeof input==='function'){
        // A live read ends at a batch boundary so stdio can emit its last row.
        if(!size)continue;
        const n=input(bytes);
        total+=n;
        if(n<size || input.exhausted())break;
      } else {
        const n=Math.min(size,input.length-at);
        bytes.set(input.subarray(at,at+n));at+=n;total+=n;
        if(n<size)break;
      }
    }
    put(result,total);return 0;
  }
  const host={
    // Ask for capture-local HTTP target ordinals for the incident index.
    args_sizes_get:(n,l)=>{put(n,3);put(l,7);return 0},
    args_get:(a,b)=>{put(a,b);put(a+4,b+2);put(a+8,b+5);
      new Uint8Array(mem.buffer,b,7).set([97,0,45,105,0,45,0]);return 0},
    environ_sizes_get:(n,l)=>{put(n,0);put(l,0);return 0},environ_get:()=>0,
    fd_write:(...args)=>io(...args,true), fd_read:(...args)=>io(...args,false),
    fd_fdstat_get:(fd,p)=>{if(fd>2)return 8;new Uint8Array(mem.buffer,p,24).fill(0);view().setUint8(p,2);return 0},
    fd_seek:()=>70,fd_prestat_get:()=>8,fd_close:()=>0,fd_sync:()=>0,
    clock_time_get:(id,prec,p)=>{view().setBigUint64(p,BigInt(Date.now())*1000000n,true);return 0},
    random_get:(p,n)=>{crypto.getRandomValues(new Uint8Array(mem.buffer,p,n));return 0},
    proc_exit:n=>{status=n;throw end}
  };
  for(const {name} of WebAssembly.Module.imports(module)) if(!host[name])host[name]=()=>52;
  const instance=await WebAssembly.instantiate(module,{wasi_snapshot_preview1:host});
  mem=instance.exports.memory;
  try {instance.exports._start()}catch(e){if(e!==end)throw e}
  check(!status && !output,err||'Decoder could not read the capture.');
}

function mapFrame(r,f){
  check(f && r.size===f.n+f.delta,'Decoder returned inconsistent frame data.');
  if(f.source>1 && r.observation)r.observation.source=f.source;
  if(f.link!==1){
    delete r.observation;
    if(f.n<f.wire)r.layers=f.n?[{name:'Other',n:f.n,detail:'Truncated frame'}]:[];
    else {
      r.layers.shift();
      if(f.skip)r.layers.unshift({name:linkTypes.get(f.link),n:f.skip,detail:'Capture link header'});
      if(r.src==='00:00:00:00:00:00')r.src=r.dst='';
    }
  }
  check(r.layers.reduce((total,l)=>total+l.n,0)===f.n,'Layer lengths do not match captured bytes.');
  r.size=f.n;r.wire=f.wire;r.offset=f.at;r.untimed=!!f.untimed;
  return r;
}

async function analyze(bytes,encoded,progress) {
  const {frames,pcap,format,link}=parseFile(bytes), rows=[];
  progress(0,frames.length);
  await decode(encoded,pcap,r=>{
    check(r.id===rows.length+1,'Decoder returned inconsistent frame numbering.');
    mapFrame(r,frames[rows.length]);
    rows.push(r);
    if(rows.length%2000===0)progress(rows.length,frames.length);
  });
  check(rows.length===frames.length,'Decoder stopped before the end of the file.');
  return {format,link,rows,bytes};
}
self.onmessage=async ({data})=>{
  try {
    if(data.nac){
      let report;
      await decode(data.wasm,new Uint8Array(data.buffer),row=>{report=row});
      check(report,'No decision returned.');
      postMessage(report);
      return;
    }
    const result=await analyze(new Uint8Array(data.buffer),data.wasm,(done,total)=>postMessage({done,total}));
    postMessage({result},[result.bytes.buffer]);
  }catch(e){postMessage({error:e.message||'Could not read the capture.'})}
};
