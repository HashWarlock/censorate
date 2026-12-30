// Only reviewed code binds a catalog driver to a lab implementation. No
// catalog field is used as an import, command, policy path or network target.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {readFileSync,rmSync} from 'node:fs';
import {json,sha} from '../approval_sources.mjs';
import * as manager from './wazuh/bridge.mjs';

const scanner={
  prepare({p,policy,hash,images}){
    images.policy=hash('policy.'+policy.split('.').at(-1));
    assert.equal(images.policy,sha(readFileSync('lab/managed/'+policy)));
    rmSync(p('key.pem'));
  },
  async start(){return {ram:'384M',devices:[],exportReport:null}}
};
const drivers=new Map([
  ['linux-scanner.v1',{hooks:scanner,profiles:json('lab/managed/providers.v1.json')}],
  ['managed-alert.v1',{hooks:manager,profiles:json('lab/managed/wazuh/profile.v1.json')}]
]);

export function managedProfiles(report){
  assert.equal(report.schema,'censorate.adapter-review.v1');
  assert.equal(report.enforced,false);
  assert.equal(report.hardwareVerified,false);
  const available=new Map();
  for(const [driver,{profiles,hooks}] of drivers){
    for(const [id,profile] of Object.entries(profiles)){
      assert(!available.has(id),'Ambiguous managed profile');
      available.set(id,{...profile,id,driver,hooks});
    }
  }
  const selected=Object.create(null);
  for(const row of report.adapters){
    if(row.family!=='endpoint')continue;
    const profile=available.get(row.id);
    assert(profile && profile.driver===row.driver && row.revision===1 && row.scope==='lab',
           'Unregistered managed adapter or revision');
    selected[row.id]=profile;
    available.delete(row.id);
  }
  assert.equal(available.size,0,'Missing managed adapter');
  return selected;
}
export function loadProfiles(){
  return managedProfiles(JSON.parse(execFileSync('build/censorate-adapters',['check'],{timeout:5000})));
}
export function scanners(profiles){
  return Object.fromEntries(Object.entries(profiles).filter(([,p])=>p.hooks===scanner));
}
