// One pin per tab. Keep only an explicit projection of linked events, never
// references to the rolling window, packet buffers, source name or URL.
function snapshotRules(schema){
  const {properties:p,$defs:d}=schema;
  return {schema:p.schema.const,decoder:p.decoder.default,versions:p.decoder.enum,ftlc:p.ftlc.default,compilers:p.ftlc.enum,
    compilerVersion:revision=>schema['x-ftlcVersions'][revision],
    maxBytes:schema['x-maxBytes'],maxFrames:p.frames.maxItems,layers:d.layerName.enum,
    titles:Object.fromEntries(d.operation.oneOf.map(item=>[item.const,item.title]))};
}
let pinned=null;
const snapshotEncoder=new TextEncoder();
function newCaptureId(){
  return Array.from(crypto.getRandomValues(new Uint8Array(16)),x=>x.toString(16).padStart(2,'0')).join('');
}
function references(p){
  return p.related?[p.related,...(p.additionalFrames||[])]:[];
}
function checkSnapshot(ok){
  if(!ok)throw Error('Invalid or unsupported Censorate snapshot.');
}
function readSnapshot(file){
  const spec=snapshotSpec;
  const shape=(v,n)=>checkSnapshot(v && typeof v==='object' && !Array.isArray(v) && Object.keys(v).length===n);
  const number=(x,max=0xffffffff)=>Number.isInteger(x)&&x>=0&&x<=max;
  function field(v){
    checkSnapshot(typeof v==='string' && !/[\x00-\x1f\x7f]/.test(v) && snapshotEncoder.encode(v).length<=4096);
    return v;
  }
  shape(file,7);
  const {captureId,mode,focus,frames}=file;
  const safe=mode==='redacted';
  checkSnapshot(file.schema===spec.schema && spec.versions.includes(file.decoder) && spec.compilers.includes(file.ftlc) &&
    (safe||mode==='details') && typeof captureId==='string' && /^[0-9a-f]{32}$/.test(captureId) &&
    number(focus) && Array.isArray(frames) && frames.length && frames.length<=spec.maxFrames);
  const included=new Map();
  let previous=0;
  const peer=v=>{
    if(!safe)return field(v);
    checkSnapshot(number(v,256));
    return v?'Peer '+v:'';
  };
  const records=frames.map(r=>{
    shape(r,safe?9:10);
    const {id,op,flow,size,related,additionalFrames:extra}=r;
    checkSnapshot(number(id) && id>previous && id<=focus && number(flow) && number(size,262144) &&
      typeof op==='string' && Object.hasOwn(spec.titles,op) && number(related) &&
      Array.isArray(extra) && extra.length<=32 && (related||!extra.length) &&
      Array.isArray(r.layers) && r.layers.length<=64);
    previous=id;
    checkSnapshot(file.decoder!=='0.5.0'||!['HTTP_4XX','HTTP_5XX'].includes(op));
    const refs=references(r);
    checkSnapshot(new Set(refs).size===refs.length && refs.every(k=>number(k)&&k>0&&k<id));
    const missingFrame=refs.map(k=>included.has(k)?included.get(k).missingFrame:k).find(Boolean);
    const layers=r.layers.map(l=>{
      shape(l,safe?2:3);
      checkSnapshot(spec.layers.includes(l.name)&&number(l.n,size));
      return {name:l.name,n:l.n,detail:safe?'Redacted':field(l.detail)};
    });
    checkSnapshot(layers.reduce((n,l)=>n+l.n,0)===size);
    const p={id,op,flow,size,related,additionalFrames:extra,layers,missingFrame,
      src:peer(r.src),dst:peer(r.dst),title:spec.titles[op],confidence:'Limited',
      evidence:safe?op:field(r.evidence),untimed:true,us:0};
    p.context=related?(included.has(related)?
      (op==='TCP_SYN'?'Possible DNS match':'Related frame')+' · '+pad(related):
      'Unavailable frame · '+pad(related)):'';
    if(extra.length)p.context='Earlier evidence · '+refs.length;
    included.set(id,p);
    return p;
  });
  const needed=new Set([focus]);
  for(let i=records.length-1;i>=0;i--){
    checkSnapshot(needed.delete(records[i].id));
    for(const ref of references(records[i]))needed.add(ref);
  }
  return {captureId,focus,decoder:file.decoder,ftlc:file.ftlc,snapshot:mode,rows:records,missingFrames:[...needed].sort((a,b)=>a-b),
    name:'Snapshot '+pad(focus),format:mode.toUpperCase(),link:'Metadata'};
}

function projectSnapshot(packets,source,focus,safe){
  const aliases=new Map();
  function alias(s){
    if(!safe)return s;
    if(!s)return 0;
    if(!aliases.has(s))aliases.set(s,aliases.size+1);
    return aliases.get(s);
  }
  const frames=packets.map(p=>{
    const row={id:p.id,op:p.op,flow:p.flow,size:p.size,related:p.related,additionalFrames:[...(p.additionalFrames||[])],
      src:alias(p.src),dst:alias(p.dst),layers:p.layers.map(({name,n,detail})=>safe?{name,n}:{name,n,detail})};
    if(!safe)row.evidence=p.evidence;
    return row;
  });
  const {schema,decoder,ftlc}=snapshotSpec;
  const file={schema,decoder:source.decoder??decoder,ftlc:source.ftlc??ftlc,captureId:source.captureId,focus,mode:safe?'redacted':'details',frames};
  return file;
}

function makePin(){
  const selected=new Map(), todo=[current.id];
  while(todo.length){
    const id=todo.pop(),p=lookup(id);
    if(!p||selected.has(id))continue;
    if(selected.size>=snapshotSpec.maxFrames)throw Error('More than 128 linked frames. Pin an earlier event instead.');
    selected.set(id,p);
    todo.push(...references(p));
  }
  const packets=[...selected.values()].sort((a,b)=>a.id-b.id);
  const hidden=packets.filter(p=>!order.has(p.id)).length;
  function project(safe){
    const file=projectSnapshot(packets,capture,current.id,safe);
    const bytes=new Blob([JSON.stringify(file)+'\n'],{type:'application/json'});
    if(bytes.size>snapshotSpec.maxBytes)return null;
    return {view:readSnapshot(file),bytes};
  }
  const redacted=project(true);
  if(!redacted)throw Error('Snapshot exceeds 1 MiB.');
  return {hidden,redacted,details:capture.snapshot==='redacted'?null:project(false)};
}

function saveFile(blob,name){
  const a=document.createElement('a');
  a.href=URL.createObjectURL(blob);a.download=name;
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),30000);
}
function showPin(){
  if(!pinned)return;
  const d=$('snapshotDialog'),toggle=$('includeDetails');
  toggle.checked=false;
  toggle.disabled=!pinned.details;
  $('reviewPin').disabled=$('open').disabled;
  $('reviewPin').title=$('open').disabled?'Stop capture before opening the pinned snapshot.':'';
  $('reviewPin').textContent=$('open').disabled?'Stop capture to open':'Open in viewer';
  function preview(){
    const {view,bytes}=toggle.checked?pinned.details:pinned.redacted;
    const missing=view.missingFrames;
    $('pinId').textContent=view.captureId+'#'+view.focus;
    $('pinCount').textContent=view.rows.length+' linked frame'+(view.rows.length===1?'':'s')+' · '+pinned.hidden+
      ' hidden by filter at pin · '+integer(bytes.size)+' B';
    $('pinList').replaceChildren(...view.rows.map(r=>{
      const item=document.createElement('div');
      if(r.id===view.focus)item.className='pinFocus';
      for(const text of [pad(r.id),r.op,r.related?'↳ '+references(r).map(pad).join('  '):'—']){
        const field=document.createElement('span');
        field.textContent=text;item.append(field);
      }
      return item;
    }));
    $('pinWarning').hidden=!missing.length;
    $('pinWarning').textContent='Incomplete evidence. Unavailable frames '+missing.map(pad).join(', ')+'.';
    $('pinPrivacy').textContent=toggle.checked?
      'Sensitive metadata includes addresses, names, paths and decoded fields. No raw frames or timestamps.':
      'Redacted · Keeps frame links, operation labels, sizes and layer ranges. No addresses, names, paths, timestamps or raw bytes.';
    $('pinPrivacy').classList.toggle('sensitive',toggle.checked);
    $('savePin').textContent=toggle.checked?'Save details':'Save redacted';
  }
  toggle.onchange=preview;
  preview();d.showModal();
}
function setupSnapshots(){
  const d=$('snapshotDialog');
  $('pin').onclick=()=>{
    if(!visible.length)return;
    if(capture.stream?.following)capture.stream.toggle();
    stop();
    try{
      const candidate=makePin();
      if(pinned && !confirm('Replace the pinned snapshot in this tab? Save it first if you need a copy.'))return;
      pinned=candidate;
      $('pinned').textContent='Pinned '+pad(current.id);
      $('pinned').hidden=false;
      showPin();
    }catch(e){notify(e.message,true)}
  };
  $('pinned').onclick=showPin;
  $('closePin').onclick=()=>d.close();
  $('clearPin').onclick=()=>{
    pinned=null;$('pinned').hidden=true;d.close();
    $('pinList').replaceChildren();$('pinId').textContent='';
  };
  const chosen=()=>$('includeDetails').checked?pinned.details:pinned.redacted;
  $('savePin').onclick=()=>{
    const {view,bytes}=chosen();
    saveFile(bytes,view.captureId+'-'+view.focus+'-'+view.snapshot+'.censorate.json');
    d.close();
  };
  $('reviewPin').onclick=()=>{
    if($('open').disabled)return;
    const {view}=chosen();
    d.close();dismiss();loadCapture(view);
  };
}
