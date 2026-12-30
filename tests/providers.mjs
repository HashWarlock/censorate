// Test real rule compilation, binary input, error handling and repeat scans.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,rmSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {behavior} from '../lab/managed/compare.mjs';
import {sha,json} from '../lab/approval_sources.mjs';

const root=mkdtempSync('build/scan-');
const marker='Censorate-Managed-Endpoint-Test-Only-A7231';
const profiles=json('lab/managed/providers.v1.json');
try {
  const scan=(id,policy,bytes,expected)=>{
    const input=join(root,'image');
    writeFileSync(input,bytes);
    const r=spawnSync('build/scanner-test-'+id,[policy,input],{encoding:'utf8',timeout:10000});
    if(expected===null){
      assert.equal(r.status,1,r.stderr+' '+r.stdout);
      assert.equal(r.stdout,'');
      return;
    }
    assert.equal(r.status,0,r.stderr);
    const result=JSON.parse(r.stdout);
    assert(result.engine.startsWith(profiles[id].engine+' '));
    assert.equal(result.policy,sha(readFileSync(policy)));
    assert.equal(result.rule,expected);
  };
  const image=Buffer.from('\x7fELF\0\0'+marker);
  for(const [id,{policy,rule}] of Object.entries(profiles)){
    const path=join('lab/managed',policy);
    scan(id,path,image,rule);
    scan(id,path,image.subarray(0,-1),'No match');
    scan(id,path,marker,id==='clamav'?rule:'No match');
    scan(id,path+'.absent',marker,null);
    console.log('PASS',id,'binary match, truncated marker, non-ELF input, missing policy');
  }
  const policy=join(root,'test.yar');
  const other=join(root,'other.yar');
  const rule='rule A { condition: uint8(0) == 0x7f }';
  writeFileSync(other,rule);
  for(const bad of ['','// No rules','rule broken {',rule+'\0junk',
    'include "'+other+'"\nrule B { condition: false }',
    'private '+rule,'global '+rule,'rule '+ 'x'.repeat(49)+' { condition: false }',
    'import "math" rule R { condition: math.mean(0,filesize) > 0 }',
    Array.from({length:257},(_,i)=>'rule R'+i+' {condition: false}').join('\n'),
    rule+' '.repeat(256*1024)]){
    writeFileSync(policy,bad);
    scan('yara',policy,image,null);
  }
  writeFileSync(policy,rule.replace('rule A','rule Z')+'\n'+rule);
  scan('yara',policy,image,'A');
  console.log('PASS YARA policy limits, include isolation, scan errors and stable multi-match label');
  const outcome={name:'restored',final:{role:'Print only',accounting:'Print only'},state:'restored',
    reason:'restoration_verified',sent:[{operation:'restore',result:'CoA-ACK'}],
    decisions:[{operation:'restore',result:'eligible'}],
    checks:[{stage:'restored',engine:'engine A',rule:'No match',frame:82,sourceVerified:true,
      verdict:'benign',imageSha256:'approved',packetMatches:1,reason:'reported_benign',
      services:[{client:'PR-01',service:'Finance',result:'drop',syn:82}]}]};
  const otherRun=structuredClone(outcome);
  Object.assign(otherRun.checks[0],{engine:'engine B',frame:94,deltaUs:8400});
  otherRun.checks[0].services[0].syn=94;
  assert.deepEqual(behavior(outcome),behavior(otherRun));
  for(const edit of [
    r=>r.final.role='Quarantine',r=>r.sent.pop(),r=>r.decisions[0].result='repair_unverified',
    r=>r.checks[0].sourceVerified=false,r=>r.checks[0].verdict='malicious',
    r=>r.checks[0].imageSha256='other',r=>r.checks[0].packetMatches=2,
    r=>r.checks[0].services[0].result='accepted'
  ]){
    const changed=structuredClone(otherRun);
    edit(changed);
    assert.notDeepEqual(behavior(outcome),behavior(changed));
  }
  console.log('PASS comparison preserves material differences across separate captures');
}finally{rmSync(root,{recursive:true,force:true})}
