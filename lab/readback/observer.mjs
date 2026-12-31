// An independent reader with its own key. Its only request is a sample
// trigger. No change parameters, RADIUS packets or accounting view.
import {execFileSync} from 'node:child_process';
import {createInterface} from 'node:readline';
import {lstatSync,realpathSync} from 'node:fs';
import {resolve} from 'node:path';
import assert from 'node:assert/strict';
import {issuer,json,now} from '../approval_sources.mjs';
import {effectiveRole} from './flows.mjs';

const key=issuer(),inventory=json('lab/recovery-target.json');
let sequence=1000,directory;
console.log(JSON.stringify({pin:key.pin}));
for await(const line of createInterface({input:process.stdin})){
  const request=JSON.parse(line);
  assert.deepEqual(request,{kind:'sample',directory:request.directory});
  assert.match(request.directory,/^readback-ovs-[a-z0-9_]{8}$/);
  directory??=request.directory;
  assert.equal(directory,request.directory);
  const dir=resolve('build',directory);
  assert.equal(realpathSync(dir),dir);
  const st=lstatSync(dir);
  assert(st.isDirectory() && st.uid===process.getuid() && !(st.mode&0o077));
  for(const socket of ['db.sock','lab.mgmt'])assert(lstatSync(dir+'/'+socket).isSocket());
  const options={encoding:'utf8',timeout:5000,maxBuffer:32768};
  const binding=()=>execFileSync('ovs-vsctl',['--timeout=4','--db=unix:'+dir+'/db.sock',
    'get','Interface','port8','ofport','external_ids:session','external_ids:start',
    'external_ids:station','external_ids:segment'],options).trim().split('\n').map(v=>v.startsWith('"')?JSON.parse(v):v);
  const before=binding();
  const dump=execFileSync('ovs-ofctl',['-O','OpenFlow13','dump-flows','unix:'+dir+'/lab.mgmt'],options);
  assert.deepEqual(binding(),before);
  const [port,id,start,mac,segment]=before;
  assert.equal(port,'8');
  assert.equal(mac,'02:00:00:00:00:11');
  const role=effectiveRole(dump);
  const signed=key.sign({schema:'censorate.switch.v1',site:'Lab',interface:'dummy8','NAS-Identifier':'Lab-SW',
    target:inventory.target,issued:now(),sequence:++sequence,
    sessions:[{id,start:Number(start),port:'Port '+port,mac,segment,roleValue:inventory.roles[role]}]});
  console.log(JSON.stringify({dump,signed}));
}
