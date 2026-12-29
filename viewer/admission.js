// Only this exact embedded File can open the controller exercise. A replay
// uploaded under the same name has the ordinary read-only packet workflow.
const admissionFile=new File([Uint8Array.from(atob(admissionPcap),c=>c.charCodeAt(0))],'admission.pcap');
const labPanel=$('admissionPanel');
let admissionReport=null;

const labActions={
  approve:'Approve this session',apply:'Apply lab role',read:'Read back role',restore:'Restore Onboarding',
  reconcile:'Reconcile state',approve_join:'Approve one fresh join',join:'Connect PR-01',withdraw:'Withdraw policy',
  reconnect:'Reconnect without policy',expire:'Advance to approval expiry',expire_session:'Expire the session',
  move:'Move printer to port 12',conflict:'Duplicate identity',loss:'Report packet loss',policy_change:'Change policy',
  role_drift:'External role change',timeout:'Lose write response',mismatch:'Unexpected readback',
  replace_before_restore:'Replace session before restore',wrong_port:'Join on another port',
  fail_restore:'Fail restoration',wrong_cert:'Present another certificate'
};
const labResults={
  role_differs:['Review one connection','The printer moved to .41. A guest took .10. The training session and the printer rule agree on the device, but the switch still reports Onboarding.'],
  session_approved:['Approval recorded','On apply, recheck the attachment, evidence, role, policy version and time limit. Approval covers this session only.'],
  write_sent:['Readback required','The controller accepted the request. Read the current role independently before you rely on it.'],
  response_lost:['Write outcome unknown','The reply was lost. All writes are suspended. Reconcile the current session before taking further action.'],
  role_verified:['Print only confirmed','The controller reports the requested role. The guest retains Onboarding. Verify reversal before testing a fresh connection.'],
  rollback_sent:['Check the restored role','The restore request was accepted. Confirm that the printer is back on its original role.'],
  rollback_failed:['Rollback failed','Do not assume access was restored. Reconcile the assigned role before considering another request.'],
  rollback_needed:['Printer still has Print only','Readback confirms the original session still holds the restricted role. Review the port and restore the prior role.'],
  rollback_verified:['Original role restored','Changing an existing session does not test admission. Approve a separate policy for one authentication on port 8.'],
  policy_approved:['Ready for a fresh join','The next authentication must present the enrolled printer identity. The lab selects the role before its first packet.'],
  admitted_at_join:['Print only at connection time','A fresh identity check selected the initial role for LAB-02. The next packet came from .52. Withdraw the policy and reconnect to check the fallback.'],
  port_mismatch:['Other port held','This policy covers port 8 only. The fresh connection on port 12 received Onboarding.'],
  credential_mismatch:['Unknown certificate held','The fresh connection received Onboarding. Its MAC address alone cannot inherit the printer role. Withdraw the policy before reconnecting.'],
  policy_withdrawn:['Admission policy withdrawn','The prior session keeps its assigned role. Reconnect to check the site’s default for a new session.'],
  fallback_verified:['Onboarding restored on reconnect','The new connection started with the site default. Check the guest and export the audit to review this run.'],
  approval_expired:['Approval expired','No role was applied. Review current evidence and obtain a new approval.'],
  session_expired:['Session expired','The approved session is no longer active. A fresh connection needs a new review.'],
  attachment_changed:['Printer moved','The current port or session differs from the approval. No change was applied to the replacement connection.'],
  policy_changed:['Policy changed','The approved version has been replaced. Review the updated rule before approving a new change.'],
  conflicting_identity:['Two identity claims','The subject of the approval is ambiguous. Resolve both claims before starting a new review.'],
  packet_loss:['Evidence is incomplete','Loss in the observation window prevents a reliable comparison. The change was cancelled.'],
  role_changed:['Current role changed','Another operator changed the role. The approval no longer describes the current session.'],
  unexpected_role:['Unexpected controller state','Stop writes. An operator must investigate the difference and verify the current session directly.'],
  scope_changed:['Session no longer matches','Stop writes and verify both attachments independently.'],
  audit_limit:['Audit limit reached','Stop writes. Save this record and review the last known role before starting another exercise.']
};
function labFrame(n){
  return '<button data-lab-frame="'+n+'" title="Inspect original ARP packet">'+pad(n)+'</button>';
}
function admissionRender(){
  const r=admissionReport,last=r.events.at(-1),a=last.approval;
  const critical=['blocked','uncertain','rollback_alert','halted','retry','denied'].includes(last.stage);
  const [heading,detail]=labResults[last.reason]||['Review required','Review the audit before continuing.'];
  const phases=['Review','Assign','Restore','Fresh join','Withdraw'];
  const phase=r.events.some(e=>e.step==='withdraw')?4:r.events.some(e=>e.stage==='restored')?3:
    r.events.some(e=>e.stage==='active')?2:r.events.some(e=>e.step==='approve')?1:0;
  const steps=phases.map((name,i)=>'<li class="'+(i<phase||last.stage==='complete'?'done':i===phase?'current':'')+'">'+
      '<span>0'+(i+1)+'</span> '+name+'</li>').join('');
  const history=r.events.slice().reverse().map(e=>'<li><time>+'+e.time+'s</time><div><b>'+
      esc(labResults[e.reason][0])+'</b><div class="sub">'+esc(e.session)+' · v'+e.version+' · '+esc(e.observed??'Awaiting readback')+
      '</div></div>'+labFrame(e.frame)+'</li>').join('');
  const primary=r.next[0],others=r.next.slice(1).filter(op=>op!=='withdraw');
  const status=last.stage==='complete'?(r.events.some(e=>e.stage==='denied')?'Fallback checked · identity rejected':'Exercise complete'):critical?'Operator review':last.stage==='checking'||last.stage==='restoring'?'Unverified':'Lab controller';
  const evidence=lookup(last.frame);
  const assets='<div class="admEndpoints"><div><div class="cap">PR-01 · '+esc(last.port)+'</div><b>'+
      esc(last.observed??'Unknown')+'</b><span>'+esc(last.session)+' · VLAN 30</span><div>'+labFrame(last.frame)+' '+
      esc(evidence?.observation?.address||'Last observation')+'</div></div>'+
      '<div><div class="cap">Guest · Port 9</div><b>'+esc(last.guest)+'</b><span>GUEST-09 · Unchanged</span><div>'+
      labFrame(r.guestFrame)+' 192.0.2.10</div></div></div>';
  labPanel.innerHTML='<ol class="admSteps">'+steps+'</ol><div class="admGrid"><section class="admMain">'+
    '<div class="admHead"><span class="cap">Lab switch / VLAN 30</span><span>Policy v'+last.version+' · +'+last.time+'s</span></div>'+
    '<h2>PR-01 <span>Onboarding → Print only</span></h2>'+assets+
    '<div role="status" class="decision '+(critical?'alarm':last.observed!==null?'good':'')+'"><div class="cap">'+status+'</div><strong>'+
    esc(heading)+'</strong><p>'+esc(detail)+'</p></div>'+
    (a?'<div class="admGrant">'+esc(a.actor)+' · '+esc(a.session)+' · '+esc(a.port)+' · v'+a.version+' · expires at +'+a.until+'s of lab time</div>':'')+
    '<div class="nacLine">'+(primary?'<button class="primary" id="labNext" data-step="'+primary+'">'+labActions[primary]+' →</button>':'')+
    (others.length?'<label class="admFault"><select aria-label="Test a different outcome" id="labFault"><option value="">Test a failure…</option>'+
       others.map(o=>'<option value="'+o+'">'+labActions[o]+'</option>').join('')+'</select></label><button id="labRunFault" disabled>Run test</button>':'')+
    (last.stage==='armed'?'<button id="labCancel" data-step="withdraw">Withdraw policy</button>':'')+
    (!primary?'<button class="primary" id="labRestart">New exercise</button>':'')+'</div></section>'+
    '<aside><div class="admHead"><b class="cap">Audit trail</b><span>'+r.events.length+' '+(r.events.length===1?'event':'events')+'</span></div><ol class="admHistory">'+history+
    '</ol><button id="labExport">Save lab audit ↓</button></aside></div>'+
    '<div class="admFoot"><span>Simulated roles · 0 network changes · Printer before the move '+labFrame(r.firstFrame)+'</span>'+
    '<button id="labLeave">Leave lab</button></div>';
  if($('labFault'))$('labFault').onchange=()=>$('labRunFault').disabled=!$('labFault').value;
  $('labExport').onclick=()=>saveFile(new Blob([JSON.stringify(r,null,2)+'\n'],{type:'application/json'}),'printer.admission.json');
  $('labLeave').onclick=()=>{nacDialog.close();loadCapture(demo)};
}
async function admissionOpen(step){
  if(!capture.admissionLab || capture.stream || capture.snapshot)return;
  stop();
  if(!nacDialog.open)nacDialog.showModal();
  nacDialog.classList.add('admissionOpen');
  $('nacMode').textContent='TRAINING ONLY';
  $('nacTitle').textContent='ADMISSION LAB';
  labPanel.hidden=false;
  if(!admissionReport)labPanel.textContent='Comparing the printer and guest with the training sessions…';
  nacWindow();
  const id=capture.captureId;
  const actions=admissionReport?.events.slice(1).map(e=>e.step)||[];
  if(step)actions.push(step);
  const input=JSON.stringify({exercise:actions,captureId:id})+'\n'+nacState.observations;
  labPanel.inert=true;
  try{
    const report=await nacWorker(input);
    if(capture.admissionLab && capture.captureId===id && nacDialog.open){
      admissionReport=report;
      admissionRender();
      nacDialog.scrollTop=0;
    }
  }finally{labPanel.inert=false}
}
function admissionReset(){
  admissionReport=null;
  labPanel.replaceChildren();
  labPanel.hidden=true;
  nacDialog.classList.remove('admissionOpen');
  $('nacTitle').textContent='NETWORK ACCESS';
}
function newExercise(){
  if(capture.stream || $('open').disabled || nacState.busy)return;
  if(!lab && !capture.admissionLab && !capture.printerLab && !capture.quarantineLab &&
      !confirm('Replace the displayed capture with the admission lab? Your registry stays separate.'))return;
  if(admissionReport?.events.length>1 && !confirm('Start over? Save the audit first if you need this run.'))return;
  nacDialog.close();
  nacState.lab=null;
  openCapture(admissionFile);
}
$('admissionLab').onclick=newExercise;
labPanel.onclick=e=>{
  const button=e.target.closest('button');
  if(!button || nacState.busy || !capture.admissionLab)return;
  if(button.dataset.labFrame){nacJump(Number(button.dataset.labFrame));return}
  if(button.id==='labRestart'){newExercise();return}
  const op=button.id==='labRunFault'?$('labFault').value:button.dataset.step;
  if(op)nacAction(()=>admissionOpen(op));
};
document.addEventListener('captureloaded',()=>{
  admissionReset();
  if(capture.admissionLab)nacAction(()=>admissionOpen());
});
