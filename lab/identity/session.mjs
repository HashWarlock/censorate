// Test projections from two independently signed sources. The scope, role
// translation and provisioning are private to this lab, never site inputs.
import {createServer} from 'node:net';
import {createSocket} from 'node:dgram';
import {copyFileSync,readFileSync} from 'node:fs';
import {generateKeyPairSync,verify} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {once} from 'node:events';
import {setTimeout as wait} from 'node:timers/promises';
import assert from 'node:assert/strict';
import {issuer,json,now,save,prior} from '../approval_sources.mjs';
import {server} from './radius.mjs';

const inventory=json('lab/recovery-target.json');
const scope={site:'Lab',interface:'dummy8','NAS-Identifier':'Lab-SW'};

// QEMU connects to this per-boot Unix socket. Forward only the guest's
// bounded Access-Request exchange to our own loopback authentication port.
async function bridge({auth,p}){
  const udp=createSocket('udp4');
  const listener=createServer();
  let link,frames=0,rejoining=false,completed=false;
  const replies=[];
  const fail=()=>link?.destroy();
  udp.on('error',fail);
  udp.on('message',data=>{
    if(data.length<20 || data.length>4096 || data.readUInt16BE(2)!==data.length || ![2,3,11].includes(data[0]))return fail();
    if(data[0]!==11)replies.push(data[0]===2?'Access-Accept':'Access-Reject');
    link?.write(data);
  });
  listener.on('connection',socket=>{
    if(link)return socket.destroy();
    link=socket;
    let pending=Buffer.alloc(0);
    socket.on('error',fail);
    socket.on('data',data=>{
      if(rejoining && !pending.length && data.length===1 && data[0]===83){
        completed=true;
        return;
      }
      pending=Buffer.concat([pending,data]);
      if(pending.length<4)return;
      const len=pending.readUInt16BE(2);
      if(pending[0]!==1 || len<20 || len>4096 || pending.length>len)return fail();
      if(pending.length===len){
        if(++frames>32)return fail();
        udp.send(pending);
        pending=Buffer.alloc(0);
      }
    });
  });
  try{
    udp.connect(auth,'127.0.0.1');
    await once(udp,'connect');
    listener.listen(p('link'));
    await once(listener,'listening');
  }catch(e){listener.close();udp.close();throw e}
  return {count:()=>frames,replies,
    async rejoin(){
      assert(!rejoining);
      rejoining=true;
      link.write('R');
      for(let i=0;i<300 && !completed;i++)await wait(50);
      assert(completed,'Guest reauthentication failed');
    },
    close(){fail();listener.close();udp.close()}};
}

export async function identitySession(profile,rejoinTest){
  const catalog=JSON.parse(execFileSync('build/censorate-adapters',['check']));
  assert(catalog.adapters.some(a=>a.id==='signed-radius' && a.driver==='signed-auth-accounting.v1' &&
    a.revision===1 && a.scope==='authenticated-publisher'));
  const radius=await server();
  const {p,serial,enrollment}=radius;
  let connection;
  const close=async()=>{connection?.close();await radius.close()};
  try{
    connection=await bridge(radius);
    const hooks={...profile.hooks,
      enroll(file){
        for(const name of ['printer.crt','printer.key','visitor.crt','visitor.key','ca.crt','secret'])copyFileSync(p(name),file(name));
        for(const name of ['visitor','printer'])save(file(name+'.conf'),radius.client(name));
        if(rejoinTest)save(file('rejoin'),'1');
      },
      async start(args){
        const settings=await profile.hooks.start(args);
        settings.devices.push('-chardev','socket,id=aaa,path='+p('link'),'-device','virtconsole,chardev=aaa');
        return settings;
      }
    };
    const auth=issuer(),acct=issuer();
    const {publicKey,privateKey}=generateKeyPairSync('ed25519');
    const pin=publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('hex');
    const trust={schema:'censorate.identity-trust.v1',...scope,authentication:auth.pin,accounting:acct.pin,publisher:pin};
    save(p('publisher.pem'),privateKey.export({format:'pem',type:'pkcs8'}));
    save(p('trust.json'),trust);
    let claim,fault,sequence=0;
    const records=[];
    const projections=[];
    function publish({session,start,accounting},{issued}){
      assert(claim && claim.id===session && claim.start===start);
      const status=records.at(-1)?.session!==session?'Start':fault==='stopped'?'Stop':'Interim-Update';
      const event=radius.account({session,issued,start,role:inventory.roles[accounting],status,port:fault==='moved'?9:8});
      const [mac,port,nas,id,vlan,role,type,timestamp,elapsed]=event;
      sequence+=fault==='gap'?2:1;
      const common={...scope,issued,sequence};
      const assertion=fault==='revoked'?{...claim,status:'revoked',managed:false,fingerprint:null}:claim;
      const row={'Acct-Session-Id':id,'NAS-Port-Id':'Port '+port,'Calling-Station-Id':mac,
        'Tunnel-Private-Group-Id':vlan,'Start-Time':Number(timestamp)-Number(elapsed),
        'Event-Timestamp':Number(timestamp),'Acct-Status-Type':type,'Expires-At':start+300,
        'Filter-Id':Object.keys(inventory.roles).find(k=>inventory.roles[k]===role)};
      const a=auth.sign({schema:'censorate.auth.v1',...common,sessions:[assertion]});
      const b=acct.sign({schema:'censorate.accounting.v1',...common,'NAS-Identifier':nas,sessions:[row]});
      save(p('auth'),a);save(p('accounting'),b);
      execFileSync('build/censorate-identity',['publisher.pem','trust.json','auth','accounting','out'].map(p),
        {timeout:3000,stdio:'pipe'});
      const signed=readFileSync(p('out'),'utf8');
      assert(verify(null,Buffer.from(signed.slice(129)),publicKey,Buffer.from(signed.slice(0,128),'hex')));
      const doc=JSON.parse(signed.slice(129)),[s]=doc.sessions;
      assert.equal(doc.sequence,sequence);
      assert.equal(s['Auth-Status'],fault==='revoked'?'revoked':fault?'unknown':'verified');
      assert.equal(s['Cert-SHA256'],fault?null:enrollment);
      assert.equal(s.Managed,!fault);
      records.push({session,sequence,issued,type,port:Number(port),role:s['Filter-Id'],status:s['Auth-Status'],managed:s.Managed});
      projections.push({authentication:a,accounting:b,published:signed});
      return signed;
    }
    async function login(nas,start,session){
      const first=session==='LAB-01';
      const receipts=radius.accepted();
      assert.deepEqual(connection.replies,first?['Access-Reject','Access-Accept']:
        ['Access-Reject','Access-Accept','Access-Accept']);
      assert.equal(receipts.length,first?1:2);
      const [user,address,port,switchId,id,certId,cn,role]=receipts.at(-1).split('|');
      assert.deepEqual([user,address,port,switchId,id,certId,cn,role],
        ['lab-printer','02-00-00-00-00-11','8','Lab-SW',session,serial,'PR-01','printer-filter']);
      claim={id,port:'Port '+port,mac:address.replaceAll('-',':'),segment:'30',start,
        status:'verified',managed:true,fingerprint:enrollment,expires:start+300};
      // A valid Start is required while the switch is still closed.
      publish({session:id,start,accounting:prior},{issued:start});
      const response=await nas.ask({kind:'admit',session:id,role,...(first?{}:{start})});
      assert.equal(response.state,prior);
    }
    async function admit(nas){
      const {state,start}=await nas.ask();
      assert.equal(state,'Onboarding');
      await login(nas,start,'LAB-01');
    }
    async function rejoin(nas){
      assert(rejoinTest && fault==='stopped' && records.at(-1).type==='Stop');
      assert.equal((await nas.ask({kind:'rejoin'})).state,'Onboarding');
      await connection.rejoin();
      while(now()<=records.at(-1).issued)await wait(50);
      fault=null;
      await login(nas,now(),'LAB-02');
    }
    return {pin,enrollment,profile:{...profile,hooks},close,admit,publish,rejoin,
      inject(value){fault=value},
      archive(file){save(file('projections.json'),projections)},
      report:()=>({adapter:'signed-radius',revision:1,method:'EAP-TLS',supplicant:'guest',issuerPins:trust,
        enrollment,results:connection.replies,accessRequests:connection.count(),records})};
  }catch(e){await close();throw e}
}
