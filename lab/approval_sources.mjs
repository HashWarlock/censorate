// Private lab inputs. The optional EAP fixture replaces the synthetic AAA
// source. No site inputs or persistent credentials.
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {readFileSync,writeFileSync,renameSync,openSync,closeSync,fsyncSync} from 'node:fs';
import {join} from 'node:path';
import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
import {once} from 'node:events';
import assert from 'node:assert/strict';

export const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
export const now=()=>Math.floor(Date.now()/1000);
export const json=file=>JSON.parse(readFileSync(file));
export const save=(file,value)=>{
  writeFileSync(file+'.next',typeof value==='string'||Buffer.isBuffer(value)?value:JSON.stringify(value)+'\n',{mode:0o600});
  renameSync(file+'.next',file);
};
export function flush(directory) {
  const fd=openSync(directory,'r');
  try {fsyncSync(fd)} finally {closeSync(fd)}
}
export function issuer(){
  const {privateKey,publicKey}=generateKeyPairSync('ed25519');
  return {pin:publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('hex'),
    sign(doc){
      const body=typeof doc==='string'?doc:JSON.stringify(doc);
      return sign(null,Buffer.from(body),privateKey).toString('hex')+'\n'+body;
    }};
}
export const prior='Print only',restricted='Quarantine';
const inventory=json('lab/recovery-target.json');
export const printer=()=>({session:'LAB-01',start:now(),accounting:prior,role:prior});
export function sources(root,identity,observer){
  const file=name=>join(root,name);
  const auth=identity??issuer(),sw=observer??issuer(),operator=issuer();
  const pins=[auth.pin,sw.pin,operator.pin];
  let sequence=0;
  save(file('mapping.json'),readFileSync('lab/recovery-switch.v1.json'));
  save(file('inventory.json'),readFileSync('lab/recovery-target.json'));
  save(file('policy.json'),{version:1,site:'Lab',device:'PR-01',role:prior});
  function publish({session,start,accounting,role},alter=()=>{}){
    const common={site:'Lab',interface:'dummy8','NAS-Identifier':'Lab-SW',issued:now(),sequence:++sequence};
    if(observer){
      save(file('aaa.signed'),identity.publish({session,start,accounting},common));
      return observer.publish(file);
    }
    const row={id:session,port:'Port 8',mac:'02:00:00:00:00:11',segment:'30',start,roleValue:inventory.roles[role]};
    const radius=identity?null:{schema:'censorate.radius.v2',...common,sessions:[{
      'Acct-Session-Id':session,'NAS-Port-Id':row.port,'Calling-Station-Id':row.mac,
      'Tunnel-Private-Group-Id':row.segment,'Acct-Status-Type':'Interim-Update','Filter-Id':accounting,
      'EAP-Type':'TLS','Auth-Status':'verified','Cert-Verified':true,
      'Cert-SHA256':sha('synthetic PR-01 enrollment'),Managed:true,
      'Start-Time':start,'Event-Timestamp':common.issued,'Expires-At':start+300
    }]};
    const readback={schema:'censorate.readback.v1',...common,target:inventory.target,
      targetSha256:sha(readFileSync('lab/recovery-target.json')),sessions:[row]};
    alter(radius,readback);
    save(file('aaa.signed'),identity?identity.publish({session,start,accounting},common):auth.sign(radius));
    save(file('switch.signed'),sw.sign(readback));
  }
  return {file,operator,pins,publish,launch:(start,repairPin)=>pipe('build/lab-adapter',
    [start?'create':'resume',root,...pins,...(start?[String(start)]:[]),...(repairPin?[identity?.enrollment??sha('synthetic PR-01 enrollment'),repairPin]:identity?[identity.enrollment]:[])])};
}
export function pipe(exe,args) {
  const child=spawn(exe,args,{stdio:['pipe','pipe','pipe'],timeout:120000});
  const done=once(child,'close');
  let errors='';
  child.stderr.setEncoding('utf8').on('data',s=>{errors+=s});
  const lines=createInterface({input:child.stdout})[Symbol.asyncIterator]();
  const send=msg=>child.stdin.write(JSON.stringify(msg)+'\n');
  return {
    async ask(msg){
      if(msg)send(msg);
      const line=await lines.next();
      if(line.done){await done;throw new Error(exe+' stopped. '+errors)}
      return JSON.parse(line.value);
    },
    async end({kill=false,reject,msg}={}){
      if(msg)send(msg);
      if(kill)child.kill('SIGKILL');
      child.stdin.end();
      const [code,signal]=await done;
      assert.equal(signal,kill?'SIGKILL':null,errors);
      assert.equal(code,kill?null:reject?1:0,errors);
      if(reject){
        assert.match(errors,reject);
        assert((await lines.next()).done,'Unexpected command after refusal');
      }
    }
  };
}
