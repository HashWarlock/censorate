// Provision one disposable endpoint with an optional isolated manager.
// The simulated NICs have only Unix socket backends.
import {generateKeyPairSync} from 'node:crypto';
import {execFileSync,spawn} from 'node:child_process';
import {once} from 'node:events';
import {readFileSync,writeFileSync,rmSync,readdirSync,mkdtempSync,existsSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {setTimeout as wait} from 'node:timers/promises';
import assert from 'node:assert/strict';
import {sha,save} from '../approval_sources.mjs';
import * as wz from './wazuh/bridge.mjs';

export async function boot(file,provider,policy,hold=false,badKey=false) {
  const remote=provider==='wazuh';
  assert(!badKey || remote);
  const root=mkdtempSync(resolve('build/vm-')),p=name=>join(root,name);
  const base=resolve('build/provider/root'),usr=join(base,'usr');
  const children=[];
  const key=name=>{
    const {privateKey,publicKey}=generateKeyPairSync('ed25519');
    writeFileSync(p(name),privateKey.export({format:'pem',type:'pkcs8'}),{mode:0o600});
    return publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('hex');
  };
  const stop=async()=>{
    try{await Promise.all(children.map(async({child,done})=>{child.kill();await done}))}
    finally{rmSync(root,{recursive:true,force:true})}
  };
  try {
    const trust={schema:'censorate.endpoint-trust.v1',issuer:key('key.pem'),site:'Lab',source:'Managed Linux',
      asset:'a'.repeat(32),mac:'02:00:00:00:00:11',segment:'untagged'};
    const keys=remote && wz.enroll(p,trust,key);
    save(p('trust.json'),trust);
    save(file('trust.json'),trust);
    execFileSync('sh',['lab/managed/image.sh',root,hold?'hold':'repair',provider,policy],{timeout:20000});
    const hash=name=>sha(readFileSync(p('ram/'+name)));
    const images={clean:hash('app/replacement'),marked:hash('app/QueueHelper')};
    if(remote)wz.managerImage(p,file,trust,keys,images,badKey);
    else{
      images.policy=hash('policy.'+policy.split('.').at(-1));
      assert.equal(images.policy,sha(readFileSync(join('lab/managed',policy))));
      rmSync(p('key.pem'));
    }
    assert.notEqual(images.clean,images.marked);
    save(file('images.json'),images);
    rmSync(p('ram'),{recursive:true});
    const kernels=readdirSync(base+'/boot').filter(s=>s.startsWith('vmlinuz-'));
    assert.equal(kernels.length,1);
    const start=(name,image,ram,args)=>{
      const common=['-no-user-config','-nodefaults','-no-reboot','-nographic','-machine','pc,accel=tcg',
      '-cpu','max','-m',ram,'-smp','1','-L',usr+'/share/qemu','-bios',usr+'/share/seabios/bios-256k.bin',
      '-kernel',base+'/boot/'+kernels[0],'-initrd',p(image),'-append',
      'console=ttyS0 panic=1 ipv6.disable=1 quiet net.ifnames=0',
      '-serial','file:'+file(name+'.log'),'-monitor','none','-device','virtio-serial-pci'];
      const child=spawn(usr+'/bin/qemu-system-x86_64',[...common,...args],{stdio:['ignore','ignore','inherit'],timeout:120000,
        env:{...process.env,LD_LIBRARY_PATH:usr+'/lib/x86_64-linux-gnu'}});
      const done=once(child,'close');
      done.catch(()=>{});
      children.push({child,done});
      return child;
    };
    if(remote){
      const manager=start('manager','manager.img','768M',[
        '-chardev','file,id=signed,path='+p('alerts'),'-device','virtconsole,chardev=signed',...wz.link(p,true)]);
      await wz.ready(file,manager);
    }
    const guest=start('guest','initrd',remote?'512M':'384M',[
      '-chardev','socket,id=mgmt,path='+p('mgmt')+',server=on,wait='+(badKey?'off':'on'),
      '-device','virtconsole,chardev=mgmt','-netdev','stream,id=isolated,server=on,addr.type=unix,addr.path='+p('wire'),
      '-device','virtio-net-pci,netdev=isolated,mac='+trust.mac+',romfile=,csum=off,guest_csum=off,gso=off,host_tso4=off,host_tso6=off,host_ufo=off',
      ...(remote?wz.link(p,false):[])]);
    if(badKey)await wz.rejection(p,file);
    for(let i=0;i<300 && !existsSync(p('mgmt'));i++){
      assert.equal(guest.exitCode,null,'Guest exited during startup');
      await wait(10);
    }
    assert(existsSync(p('mgmt')));
    return {root,stop,images,trust,exportReport:remote?wz.bridge(p,file):null};
  }catch(e){await stop();throw e}
}
