// The private lab supervisor owns sequence and proposal state. No Wazuh
// credential, log or alert enters the packet reviewer or controller.
import {randomBytes} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {readFileSync,existsSync,statSync,rmSync} from 'node:fs';
import {setTimeout as wait} from 'node:timers/promises';
import assert from 'node:assert/strict';
import {save,sha} from '../../approval_sources.mjs';

const read=path=>readFileSync(path,'utf8');
export function enroll(p,trust,key){
  const witnessPin=key('witness.pem'),managerPin=key('manager.pem');
  save(p('witness.json'),{...trust,issuer:witnessPin});
  const agent={id:'001',name:'PR-01',ip:'198.51.100.2'};
  const provision=()=>save(p('client.keys'),[agent.id,agent.name,agent.ip,randomBytes(32).toString('hex')].join(' ')+'\n');
  provision();
  return {witnessPin,managerPin,agent,provision};
}
export function prepare({p,file,trust,keys,images,badKey}){
  const {witnessPin,managerPin,agent,provision}=keys;
  if(badKey)provision(); // endpoint image was sealed with a different enrollment
  assert.equal(images.clean,sha(readFileSync('build/managed-client')));
  const policy=read('lab/managed/wazuh/rules.xml').replace('@MARKED@',images.marked).replace('@APPROVED@',images.clean);
  images.policy=sha(policy);
  save(p('policy.xml'),policy);
  save(file('policy.xml'),policy);
  execFileSync('sh',['lab/managed/image.sh',p(''),'repair','wazuh-manager','rules.xml'],{timeout:20000});
  assert.equal(sha(readFileSync(p('manager/var/ossec/etc/rules/censorate.xml'))),images.policy);
  for(const name of ['manager','manager.pem','witness.pem','client.keys'])rmSync(p(name),{recursive:true});
  const binding={schema:'censorate.wazuh-binding.v1',enrollment:trust,managerPin,witnessPin,
    manager:'cs-manager',agent,policySha256:images.policy,marked:images.marked,approved:images.clean};
  save(p('binding.json'),binding);
  save(file('binding.json'),binding);
}
const link=(p,manager)=>['-netdev','stream,id=secure,server='+(manager?'on':'off')+',addr.type=unix,addr.path='+p('lan'),
  '-device','virtio-net-pci,netdev=secure,mac=02:00:00:01:00:0'+(manager?'1':'2')+',romfile='];

function log(path){
  if(!existsSync(path))return '';
  assert(statSync(path).size<=256*1024,'Wazuh channel exceeded limit');
  return read(path);
}
async function ready(file,child){
  for(let n=0;n<400;n++){
    const text=log(file('manager.log'));
    if(text.includes('1514/TCP (secure)') && text.includes("Total rules enabled: '10'"))return;
    assert.equal(child.exitCode,null,'Wazuh manager exited');
    await wait(100);
  }
  assert.fail('Wazuh manager failed to start');
}
export async function rejection(p,file){
  for(let n=0;n<300;n++){
    const error=log(file('manager.log')).split('\n').find(s=>s.includes("wazuh-remoted: WARNING: (1404): Authentication error.") &&
      s.includes("agent '001' at '198.51.100.2'"));
    if(error){
      assert(!log(file('guest.log')).includes('Connected to the server'));
      assert.equal(log(p('alerts')),'');
      save(file('rejection.json'),{wrongAgentKeyRejected:true,managerMessage:error.trim(),signedAlerts:0});
      console.log('PASS Wazuh rejected incorrect agent key');
      return;
    }
    await wait(100);
  }
  assert.fail('Expected explicit Wazuh authentication error');
}
function bridge(p,file){
  let next=1;
  const seen=new Set();
  return async (socket,challenge,sequence,stage)=>{
    assert.equal(sequence,next);
    const start=Date.now();
    while(Date.now()-start<8000){
      const rows=log(p('alerts')).split('\n');
      assert(rows.length<=sequence+1,'Unexpected extra manager alert');
      if(rows.length===sequence+1 && rows.at(-1)===''){
        const alert=JSON.parse(rows[sequence-1]);
        save(file(stage+'.witness.signed'),socket);
        save(file(stage+'.manager.signed'),alert);
        const invoke=(w,a,s=sequence,c=challenge)=>{
          save(p('socket'),w);
          save(p('alert'),a);
          return execFileSync('build/censorate-wazuh',[p('key.pem'),p('trust.json'),p('binding.json'),
              p('socket'),p('alert'),String(s),c],{encoding:'utf8',stdio:'pipe',timeout:3000});
        };
        const report=invoke(socket,alert);
        const id=JSON.parse(report.slice(129)).batch.detections[0].id;
        assert(!seen.has(id),'Reused Wazuh alert ID');
        seen.add(id);
        if(sequence===1){
          const refused=e=>e.status===1 && !e.stdout && /Wazuh evidence/.test(e.stderr);
          assert.throws(()=>invoke(socket,alert+' '),refused);
          assert.throws(()=>invoke(socket+' ',alert),refused);
          assert.throws(()=>invoke(socket,alert,sequence+1),refused);
          assert.throws(()=>invoke(socket,alert,sequence,sha(challenge)),refused);
        } else {
          assert.throws(()=>invoke(socket,read(file('initial.manager.signed'))),e=>e.status===1 && !e.stdout);
        }
        next++;
        return report;
      }
      await wait(50);
    }
    assert.fail('Missing or incomplete Wazuh alert');
  };
}

export async function start({p,file,launch}){
  const manager=launch('manager','manager.img','768M',[
    '-chardev','file,id=signed,path='+p('alerts'),'-device','virtconsole,chardev=signed',...link(p,true)]);
  await ready(file,manager);
  return {ram:'512M',devices:link(p,false),exportReport:bridge(p,file)};
}
