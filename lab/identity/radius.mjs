// Private FreeRADIUS server. Only disposable test identities and loopback
// listeners. Keep credentials, raw EAP transcripts and TLS keys out of reports.
import {X509Certificate,randomBytes} from 'node:crypto';
import {execFileSync,spawn,spawnSync} from 'node:child_process';
import {createSocket} from 'node:dgram';
import {once} from 'node:events';
import {mkdtempSync,readFileSync,rmSync,existsSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {setTimeout as wait} from 'node:timers/promises';
import assert from 'node:assert/strict';
import {sha,save} from '../approval_sources.mjs';

const local='127.0.0.1',mac='02:00:00:00:00:11';
const dictionary=process.env.RAD_DICTIONARY??'/usr/share/freeradius';
const modules=process.env.RAD_LIB??'/usr/lib/freeradius';
async function ports(){
  const sockets=[createSocket('udp4'),createSocket('udp4')];
  try{
    for(const s of sockets){s.bind(0,local);await once(s,'listening')}
    return sockets.map(s=>s.address().port);
  }finally{for(const s of sockets)s.close()}
}
function certificates(root,p){
  const ssl=(...args)=>execFileSync('openssl',args,{cwd:root,stdio:'pipe',timeout:8000});
  const key=['-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes'];
  ssl('req','-x509',...key,'-days','1','-subj','/CN=LabCA','-keyout','ca.key','-out','ca.crt');
  for(const [id,cn] of [['server','radius.lab.test'],['printer','PR-01'],['visitor','Visitor']]){
    ssl('req','-new',...key,'-subj','/CN='+cn,'-keyout',id+'.key','-out',id+'.csr');
    save(p('ext'),'basicConstraints=CA:FALSE\nextendedKeyUsage='+
      (id==='server'?'serverAuth\nsubjectAltName=DNS:'+cn:'clientAuth')+'\n');
    ssl('x509','-req','-in',id+'.csr','-days','1','-CA','ca.crt','-CAkey','ca.key',
        '-CAcreateserial','-extfile','ext','-out',id+'.crt');
  }
  rmSync(p('ca.key'));
  return new X509Certificate(readFileSync(p('printer.crt')));
}
function config(root,secret,auth,acct,serial){
  return `name = radiusd
raddbdir = ${root}
run_dir = ${root}
logdir = ${root}
libdir = ${modules}
db_dir = ${root}
pidfile = ${root}/rad.pid
log {
    destination = stdout
    auth = no
}
security {
    allow_core_dumps = no
    reject_delay = 0
}
client loopback {
    ipaddr = 127.0.0.1
    secret = ${secret}
    require_message_authenticator = yes
}
modules {
    always reject {
        rcode = reject
    }
    eap {
        default_eap_type = tls
        tls-config tls-common {
            private_key_file = ${root}/server.key
            certificate_file = ${root}/server.crt
            ca_file = ${root}/ca.crt
            tls_min_version = "1.2"
            tls_max_version = "1.2"
        }
        tls {
            tls = tls-common
        }
    }
    linelog accepted {
        filename = ${root}/access
        format = "%{User-Name}|%{Calling-Station-Id}|%{NAS-Port}|%{NAS-Identifier}|%{Acct-Session-Id}|%{TLS-Client-Cert-Serial}|%{TLS-Client-Cert-Common-Name}|%{reply:Filter-Id}"
    }
    linelog accounted {
        filename = ${root}/events
        format = "%{Calling-Station-Id}|%{NAS-Port}|%{NAS-Identifier}|%{Acct-Session-Id}|%{Tunnel-Private-Group-Id:0}|%{Filter-Id}|%{Acct-Status-Type}|%{integer:Event-Timestamp}|%{Acct-Session-Time}"
    }
}
server lab {
    listen {
        type = auth
        ipaddr = 127.0.0.1
        port = ${auth}
    }
    listen {
        type = acct
        ipaddr = 127.0.0.1
        port = ${acct}
    }
    authorize {
        eap {
            ok = return
        }
    }
    authenticate {
        eap
    }
    post-auth {
        if (&User-Name != "lab-printer" || &NAS-Port != 8 || &NAS-Identifier != "Lab-SW" || (&Acct-Session-Id != "LAB-01" && &Acct-Session-Id != "LAB-02") || &Calling-Station-Id != "02-00-00-00-00-11" || !&TLS-Client-Cert-Common-Name || &TLS-Client-Cert-Common-Name != "PR-01" || !&TLS-Client-Cert-Serial || &TLS-Client-Cert-Serial != "${serial}") {
            reject
        }
        update reply {
            Filter-Id := "printer-filter"
        }
        accepted
    }
    accounting {
        accounted
    }
}
`;
}
export async function server(){
  const root=mkdtempSync(resolve('build/aaa-')),p=n=>join(root,n);
  let child,done;
  const close=async()=>{
    try{if(child){child.kill();await done}}finally{rmSync(root,{recursive:true,force:true})}
  };
  try{
    const [auth,acct]=await ports(),secret=randomBytes(30).toString('hex');
    const cert=certificates(root,p),serial=cert.serialNumber.toLowerCase();
    save(p('secret'),secret+'\n');
    save(p('dictionary'),'');
    save(p('radiusd.conf'),config(root,secret,auth,acct,serial));
    child=spawn('freeradius',['-ft','-l','stdout','-d',root,'-D',dictionary],
      {stdio:['ignore','pipe','pipe'],timeout:120000});
    done=once(child,'close');
    let log='';
    for(const s of [child.stdout,child.stderr])s.on('data',d=>{log=(log+d).slice(-8192)});
    for(let i=0;i<200 && child.exitCode===null && !log.includes('Ready to process requests');i++)await wait(25);
    if(!log.includes('Ready to process requests'))throw Error('Private FreeRADIUS server unavailable');
    const client=id=>`network={
    key_mgmt=WPA-EAP
    eap=TLS
    identity="lab-printer"
    ca_cert="/ca.crt"
    client_cert="/${id}.crt"
    private_key="/${id}.key"
    domain_suffix_match="radius.lab.test"
}
`;
    let count=0;
    function account({session,issued,start,role,status,port=8}){
      const attrs={'User-Name':'lab-printer','Calling-Station-Id':mac,'NAS-Port':port,'NAS-Identifier':'Lab-SW',
        'Acct-Session-Id':session,'Tunnel-Private-Group-Id:0':'30','Filter-Id':role,'Acct-Status-Type':status,
        'Event-Timestamp':issued,'Acct-Session-Time':issued-start};
      const input=Object.entries(attrs).map(([k,v])=>k+' = '+JSON.stringify(v)).join('\n')+'\nMessage-Authenticator = 0x00\n';
      const r=spawnSync('radclient',['-x','-d',root,'-D',dictionary,'-S',p('secret'),'-r','1','-t','3',
        local+':'+acct,'acct'],{input,encoding:'utf8',timeout:5000});
      assert.equal(r.status,0,r.stderr);
      assert.match(r.stdout,/Received Accounting-Response/);
      const lines=readFileSync(p('events'),'utf8').trim().split('\n');
      assert.equal(lines.length,++count);
      const event=lines.at(-1).split('|');
      assert.deepEqual(event,[mac,''+port,'Lab-SW',session,'30',role,status,''+issued,''+(issued-start)]);
      return event;
    }
    return {p,auth,client,account,close,serial,enrollment:sha(cert.raw),
      accepted:()=>existsSync(p('access'))?readFileSync(p('access'),'utf8').trim().split('\n'):[]};
  }catch(e){await close();throw e}
}
