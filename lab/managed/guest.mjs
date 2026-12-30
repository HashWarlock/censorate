// Provision one disposable endpoint. Only Unix sockets connect the simulated
// NIC and the separate management console. There is no host network backend.
import {generateKeyPairSync} from 'node:crypto';
import {execFileSync,spawn} from 'node:child_process';
import {once} from 'node:events';
import {readFileSync,writeFileSync,rmSync,readdirSync,mkdtempSync,existsSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {setTimeout as wait} from 'node:timers/promises';
import assert from 'node:assert/strict';
import {sha,save} from '../approval_sources.mjs';

export async function boot(file,provider,policy,hold=false) {
  const {privateKey,publicKey}=generateKeyPairSync('ed25519');
  const issuer=publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('hex');
  const trust={schema:'censorate.endpoint-trust.v1',issuer,site:'Lab',source:'Managed Linux',
    asset:'a'.repeat(32),mac:'02:00:00:00:00:11',segment:'untagged'};
  const root=mkdtempSync(resolve('build/vm-')),p=name=>join(root,name);
  const base=resolve('build/provider/root'),usr=join(base,'usr');
  let guest,done;
  const stop=async()=>{
    try{if(guest){guest.kill();await done}}
    finally{rmSync(root,{recursive:true,force:true})}
  };
  try {
    writeFileSync(p('key.pem'),privateKey.export({format:'pem',type:'pkcs8'}),{mode:0o600});
    save(p('trust.json'),trust);
    save(file('trust.json'),trust);
    execFileSync('sh',['lab/managed/image.sh',root,hold?'hold':'repair',provider,policy],{timeout:20000});
    const hash=name=>sha(readFileSync(p('ram/'+name)));
    const images={clean:hash('app/replacement'),marked:hash('app/QueueHelper'),policy:hash('policy.'+policy.split('.').at(-1))};
    assert.equal(images.policy,sha(readFileSync(join('lab/managed',policy))));
    assert.notEqual(images.clean,images.marked);
    save(file('images.json'),images);
    rmSync(p('key.pem'));rmSync(p('ram'),{recursive:true});
    const kernels=readdirSync(base+'/boot').filter(s=>s.startsWith('vmlinuz-'));
    assert.equal(kernels.length,1);
    const args=['-no-user-config','-nodefaults','-no-reboot','-nographic','-machine','pc,accel=tcg',
      '-cpu','max','-m','384M','-smp','1','-L',usr+'/share/qemu','-bios',usr+'/share/seabios/bios-256k.bin',
      '-kernel',base+'/boot/'+kernels[0],'-initrd',p('initrd'),'-append',
      'console=ttyS0 panic=1 ipv6.disable=1 quiet net.ifnames=0',
      '-serial','file:'+file('guest.log'),'-monitor','none',
      '-device','virtio-serial-pci','-chardev','socket,id=mgmt,path='+p('mgmt')+',server=on,wait=on',
      '-device','virtconsole,chardev=mgmt','-netdev','stream,id=isolated,server=on,addr.type=unix,addr.path='+p('wire'),
      '-device','virtio-net-pci,netdev=isolated,mac='+trust.mac+',romfile=,csum=off,guest_csum=off,gso=off,host_tso4=off,host_tso6=off,host_ufo=off'];
    guest=spawn(usr+'/bin/qemu-system-x86_64',args,{stdio:['ignore','ignore','inherit'],timeout:90000,
      env:{...process.env,LD_LIBRARY_PATH:usr+'/lib/x86_64-linux-gnu'}});
    done=once(guest,'close');
    done.catch(()=>{});
    for(let i=0;i<300 && !existsSync(p('mgmt'));i++){
      assert.equal(guest.exitCode,null,'Guest exited during startup');
      await wait(10);
    }
    assert(existsSync(p('mgmt')));
    return {root,stop,images,trust};
  }catch(e){await stop();throw e}
}
