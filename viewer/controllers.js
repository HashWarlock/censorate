// A disposable local review. Only the shared WASI implementation decides compatibility.
const openController=(()=>{
  const dialog=$('controllers'),examples=$('ctrlExample'),scenario=$('ctrlCase');
  const capabilities={authorizeJoin:'Admit',changeSession:'Change',readSessionRole:'Read back',restorePriorRole:'Restore'};
  let raw=null,target=null,report=null,epoch=0;
  for(const pair of controllerExamples)examples.add(new Option(pair.id,pair.id));
  examples.add(new Option('Local files','local',false,false));
  examples.lastElementChild.disabled=true;
  function status(state,message){
    $('ctrlState').dataset.state=state;
    $('ctrlState').textContent=state.toUpperCase();
    $('ctrlSummary').textContent=message;
  }
  function reset(){
    ++epoch;
    report=null;
    $('ctrlResult').replaceChildren();
    $('ctrlSave').disabled=$('ctrlSaveProfile').disabled=$('ctrlSaveTarget').disabled=$('ctrlInventory').disabled=true;
    status('checking','Comparing local records…');
    dialog.scrollTop=0;
    return epoch;
  }
  function showError(e){
    status('invalid',e.message||'Cannot read the supplied JSON.');
    $('ctrlInventory').disabled=!raw;
    $('ctrlSaveProfile').disabled=!raw;
  }
  function attribute(a){
    return a==='Filter-Id'?a:'VSA '+a.enterprise+' / '+a.type;
  }
  function inspect(r){
    const p=r.profile,t=r.target,plan=r.plan;
    const row=(name,left,right)=>'<dt>'+esc(name)+'</dt><dd>'+left+'</dd><dd class="'+
      (t && left!==right?'ctrlNo':'')+'">'+(t?right:'—')+'</dd>';
    const flag=b=>b?'<span class="ctrlYes">Yes</span>':'<span class="ctrlNo">No</span>';
    const facts='<dt>Compare</dt><dd>Profile</dd><dd>'+(t?'Target':'—')+'</dd>'+
      (t && p.id!==t.profile.id?row('Profile ID',esc(p.id),esc(t.profile.id)):'')+
      row('Revision',esc(p.revision),esc(t?.profile.revision))+
      ['subtype','vendor','model','software'].map(k=>row(k[0].toUpperCase()+k.slice(1),esc(p.target[k]),esc(t?.target[k]))).join('')+
      row('Attribute',attribute(p.roleAttribute),t?attribute(t.roleAttribute):'')+
      Object.entries(capabilities).map(([k,label])=>row(label,flag(p.capabilities[k]),flag(t?.capabilities[k]))).join('');
    let details='';
    if(plan){
      status('compatible','All declarations match. Both the requested role and its rollback are mapped.');
      const step=(name,role,value)=>'<div class="ctrlStep"><small>'+name+'</small><b>'+esc(role)+'</b>'+
        esc(attribute(plan.roleAttribute))+' = '+esc(value)+'</div>';
      details='<h3>02 / REVERSIBLE LAB PLAN</h3>'+esc(p.target.subtype)+' · '+esc(p.driver)+
        step('01   CHANGE   /   CoA-Request',plan.requestedRole,plan.assignValue)+
        step('02   RESTORE   /   Prior role',plan.priorRole,plan.restoreValue)+
        '<small>Session selectors</small>'+plan.selectors.map(esc).join(' · ');
    }else{
      status(r.status,t?'Compatibility check failed. No plan generated.':'Load an independently reviewed target to check this profile.');
      details='<h3>02 / '+(t?'BLOCKING ISSUES':'PROFILE ONLY')+'</h3>'+
        r.issues.map(i=>'<div class="ctrlIssue"><b>'+esc(i.field)+'</b> · '+esc(i.code)+'<br>'+esc(i.message)+'</div>').join('');
      if(!t)details+='<small>Declared RADIUS mappings</small>'+Object.entries(p.roles).map(([k,v])=>esc(k)+' → '+esc(v)).join('<br>');
    }
    $('ctrlResult').innerHTML='<div class="ctrlGrid"><section class="ctrlBox"><h3>01 / '+esc(p.id)+' · REV '+p.revision+
      '</h3><dl>'+facts+'</dl><details><summary>SHA-256 · '+(t?(r.sha256===t.profile.sha256?'pin matches':'pin differs'):'profile')+
      '</summary>Profile · '+esc(r.sha256)+(t?'<br>Expected · '+esc(t.profile.sha256)+'<br>Target · '+esc(r.targetSha256):'')+
      '</details></section><section class="ctrlBox">'+details+'</section></div>';
    $('ctrlSave').disabled=$('ctrlSaveProfile').disabled=$('ctrlInventory').disabled=false;
    $('ctrlSaveTarget').disabled=!t;
  }
  async function review(ticket){
    try{
      const result=await nacWorker(JSON.stringify({controller:raw,target})+'\n');
      if(epoch!==ticket)return;
      inspect(result);
      report=result;
    }catch(e){
      if(epoch!==ticket)return;
      if(target===null)raw=null;
      target=null;
      showError(e);
    }
  }
  function example(){
    const ticket=reset();
    const pair=controllerExamples.find(p=>p.id===examples.value);
    raw=target=null;
    scenario.disabled=!pair;
    if(!pair)scenario.value='local';
    $('ctrlSource').textContent=pair?'EXAMPLE  /  Synthetic inventory':'LOCAL FILES  /  In memory';
    if(!pair)return status('empty','Load a profile JSON file to begin.');
    try{
      raw=pair.raw;
      const t=JSON.parse(pair.expected);
      switch(scenario.value){
        case 'firmware': t.target.software+='.1';break;
        case 'readback': t.capabilities.readSessionRole=false;break;
        case 'restore': delete t.roles[t.priorRole];break;
        case 'edit': {
          const p=JSON.parse(raw);
          p.roles[t.requestedRole]='unreviewed-role';
          raw=JSON.stringify(p,null,2)+'\n';
          break;
        }
      }
      target=['match','edit'].includes(scenario.value)?pair.expected:JSON.stringify(t,null,2)+'\n';
      review(ticket);
    }catch(e){raw=target=null;showError(e)}
  }
  async function loadFile(input,isTarget){
    const file=input.files[0];
    input.value='';
    if(!file)return;
    const ticket=reset();
    examples.value='local';
    scenario.disabled=true;
    scenario.value='local';
    $('ctrlSource').textContent='LOCAL FILES  /  In memory';
    target=null;
    if(!isTarget)raw=null;
    try{
      if(!file.size||file.size>16384)throw Error('Choose a JSON file between 1 and 16,384 bytes.');
      // Preserve an optional UTF-8 BOM. Pins cover the exact bytes on disk.
      const data=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(await file.arrayBuffer());
      if(epoch!==ticket)return;
      if(isTarget)target=data;
      else raw=data;
      review(ticket);
    }catch(e){if(epoch===ticket)showError(e)}
  }
  function save(kind,bytes){
    if(!report||!bytes)return;
    const a=document.createElement('a');
    a.href=URL.createObjectURL(new Blob([bytes],{type:'application/json'}));
    a.download=report.profile.id+'.'+kind+'.json';
    a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href),1000);
  }
  $('ctrlSaveProfile').onclick=()=>save('profile',raw);
  $('ctrlSaveTarget').onclick=()=>save('target',target);
  $('ctrlSave').onclick=()=>save('compatibility',JSON.stringify(report,null,2)+'\n');
  $('ctrlLoad').onclick=()=>$('ctrlProfileFile').click();
  $('ctrlInventory').onclick=()=>$('ctrlTargetFile').click();
  $('ctrlProfileFile').onchange=e=>loadFile(e.target,false);
  $('ctrlTargetFile').onchange=e=>loadFile(e.target,true);
  examples.onchange=()=>{scenario.value='match';example()};
  scenario.onchange=example;
  $('ctrlClose').onclick=()=>dialog.close();
  dialog.addEventListener('close',()=>{if(!dialog.open){reset();raw=target=null}});
  function open(name){
    examples.value=name||controllerExamples[0]?.id||'local';
    scenario.value='match';
    dialog.showModal();
    example();
  }
  $('controllerOpen').onclick=()=>open();
  if(location.hash==='#controllers')open();
  return open;
})();
