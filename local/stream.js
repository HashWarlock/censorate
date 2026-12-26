// Each worker owns one WASM instance. Feed its blocking WASI fd_read from
// whole PCAP batches, keeping the analyzer's flow state across every poll.
self.onmessage=async ({data:{origin,key,session,wasm}})=>{
  let chunk,normalized,frames,cursor=0,used=0,seen=0,link,header,dropped=0,stats=null;
  let rows=[];
  const empty={};
  function emit(){
    if(!rows.length)return;
    postMessage({rows,header,link,dropped,stats},rows.map(r=>r.record.buffer));
    rows=[];
  }
  function receive(){
    for(;;){
      // Synchronous requests are confined to this dedicated worker.
      const req=new XMLHttpRequest();
      req.open('POST',origin+'/next',false);
      req.responseType='arraybuffer';
      req.setRequestHeader('X-Censorate-Key',key);
      req.setRequestHeader('X-Censorate-Session',session);
      req.send();
      dropped=Number(req.getResponseHeader('X-Censorate-Dropped'));
      const metrics=req.getResponseHeader('X-Censorate-Stats');
      if(metrics)stats=JSON.parse(metrics);
      if(req.status===202){emit();if(stats)postMessage({heartbeat:true,stats,dropped});continue}
      if(req.status===204)return false;
      if(req.status!==200){
        const message=new TextDecoder().decode(req.response);
        throw new Error(JSON.parse(message).error||'Capture failed.');
      }
      chunk=new Uint8Array(req.response);
      const batch=parseFile(chunk);
      frames=batch.frames;link=batch.link;used=0;
      normalized=batch.pcap;
      cursor=header?24:0;
      header??=chunk.slice(0,24);
      return true;
    }
  }
  function read(dest){
    if(read.exhausted()){
      check(!frames || used===frames.length,'Decoder lost synchronization with the capture.');
      emit();
      if(!receive()){
        if(!header)throw empty;
        return 0;
      }
    }
    const n=Math.min(normalized.length-cursor,dest.length);
    dest.set(normalized.subarray(cursor,cursor+n));cursor+=n;
    return n;
  }
  read.exhausted=()=>!normalized||cursor===normalized.length;
  try {
    await decode(wasm,read,row=>{
      check(row.id===++seen,'Inconsistent frame numbering.');
      const f=frames[used++];
      mapFrame(row,f);
      row.record=chunk.slice(f.at-16,f.at+f.n);
      rows.push(row);
    });
    emit();
    postMessage({done:true,dropped,stats});
  }catch(e){
    if(e===empty){postMessage({done:true,dropped,stats});return}
    emit();
    postMessage({stats,dropped,error:e.message||'The local capture connection closed.'});
  }
};
