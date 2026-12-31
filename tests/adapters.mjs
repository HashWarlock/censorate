// Exercise the real planner and compiled capability boundary with local files.
// No driver or vendor SDK is loaded by the catalog.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {generateKeyPairSync,verify} from 'node:crypto';
import {mkdtempSync,rmSync,writeFileSync,symlinkSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import test from 'node:test';
import {json,sha} from '../lab/approval_sources.mjs';
import {managedProfiles,scanners} from '../lab/managed/drivers.mjs';

const manifest=json('adapters/catalog.v1.json');
const command='build/censorate-adapters';
function run(binary,args,status=0){
  const r=spawnSync(binary,args,{encoding:'utf8',timeout:5000});
  assert.equal(r.status,status,r.stderr||r.stdout);
  if(status){
    assert.equal(r.stdout,'');
    assert(r.stderr && !r.stderr.includes('sensitive-example'));
    return;
  }
  const value=JSON.parse(r.stdout);
  assert.equal(value.enforced,false);
  assert.equal(value.hardwareVerified,false);
  return value;
}
function fixture(t){
  const dir=mkdtempSync('build/adapters-');
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  return (value,name='binding')=>{
    const path=join(dir,name);
    writeFileSync(path,typeof value==='string'?value:JSON.stringify(value));
    return path;
  };
}

test('check every registered binding, driver scope and independently pinned controller',()=>{
  const report=run(command,['check']);
  assert.equal(report.schema,'censorate.adapter-review.v1');
  assert.deepEqual(report.adapters.map(({scope,...row})=>row),manifest.adapters);
  const {binding,catalog}=json('docs/adapter-v1.json').$defs;
  assert.equal(catalog.properties.schema.const,manifest.schema);
  const specs=binding.oneOf.map(r=>r.properties);
  assert.deepEqual(specs.map(s=>s.driver.const).sort(),[...new Set(report.adapters.map(r=>r.driver))].sort());
  for(const row of manifest.adapters){
    assert.deepEqual(Object.keys(row).sort(),[...binding.required].sort());
    const spec=specs.find(s=>s.driver.const===row.driver);
    assert.equal(spec.contract.const,row.contract);
    assert.equal(spec.family.const,row.family);
    assert.equal(spec.capabilities.minItems,row.capabilities.length);
    assert.equal(spec.capabilities.maxItems,row.capabilities.length);
    assert.deepEqual([...spec.capabilities.items.enum].sort(),[...row.capabilities].sort());
  }
  const groups={endpoint:'lab',identity:'reference-exporter',readback:'reference-exporter',
    remediation:'local-verifier',inventory:'reference-exporter',management:'reference-exporter',controller:'offline-planner'};
  assert.deepEqual(new Set(report.adapters.map(r=>r.family)),new Set(Object.keys(groups)));
  for(const row of report.adapters)assert.equal(row.scope,
    ['signed-auth-accounting.v1','signed-switch-snapshot.v1'].includes(row.driver)?'authenticated-publisher':groups[row.family]);
  const profiles=managedProfiles(report);
  for(const item of report.adapters){
    if(item.family==='endpoint')
      assert.equal(item.contract,json('docs/endpoint-report-v1.json').properties.schema.const);
    if(item.family==='remediation')
      assert.equal(item.contract,json('docs/remediation-v1.json').$defs.review.properties.schema.const);
    if(item.family==='inventory' || item.family==='management'){
      const contract=item.family==='inventory'?'inventory':'posture';
      assert.equal(item.contract,json('docs/inventory-v1.json').$defs[contract].properties.schema.const);
    }
    if(item.family==='controller')
      assert(report.plans.every(plan=>plan.schema===item.contract && plan.driver===item.driver));
  }
  assert.deepEqual(Object.keys(scanners(profiles)),Object.keys(json('lab/managed/providers.v1.json')));
  assert.deepEqual(Object.keys(profiles),[...Object.keys(scanners(profiles)),...Object.keys(json('lab/managed/wazuh/profile.v1.json'))]);
  assert.deepEqual(report.plans.map(p=>p.profile),json('profiles/catalog.json'));
  for(const plan of report.plans){
    const id=plan.profile;
    const checked=run('build/censorate',['controllers','check','profiles/'+id+'.v1.json','profiles/targets/'+id+'.json']);
    assert.deepEqual(plan,checked.plan);
    assert(plan.labOnly && plan.assignValue!==plan.restoreValue);
  }
});

test('reference exporters sign each declared contract under separate pins',t=>{
  const dir=mkdtempSync('build/reference-');
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const file=name=>join(dir,name);
  const save=(name,value)=>writeFileSync(file(name),value,{mode:0o600});
  const target='profiles/targets/filter-id.json';
  const scope={site:'Lab',interface:'lo','NAS-Identifier':'Lab-SW',sequence:1,
    issued:Math.floor(Date.now()/1000),sessions:[]};
  for(const schema of ['auth','accounting','switch']){
    save(schema,JSON.stringify({...scope,schema:'censorate.'+schema+'.v1',
      ...(schema==='switch' && {target:json(target).target})}));
  }
  const keys={};
  for(const mode of ['inventory','posture']){
    save(mode,JSON.stringify({schema:'censorate.'+mode+'.v1',source:'Lab',site:'Lab',sequence:1,
      issued:scope.issued,expires:scope.issued+60,assets:[]}));
  }
  for(const name of ['identity','readback','inventory','management']){
    const {publicKey,privateKey}=generateKeyPairSync('ed25519');
    keys[name]=publicKey;
    save(name+'.pem',privateKey.export({type:'pkcs8',format:'pem'}));
  }
  const references=run(command,['check']).adapters.filter(row=>row.scope==='reference-exporter');
  const cases={
    'radius-export':['identity','radius',file('auth'),file('accounting')],
    'switch-export':['readback','readback',file('switch'),target],
    'asset-register':['inventory','inventory',file('inventory')],
    'device-posture':['management','posture',file('posture')]
  };
  assert.deepEqual(references.map(r=>r.id).sort(),Object.keys(cases).sort());
  for(const {id,family,contract,revision} of references){
    const [expected,mode,source,second]=cases[id];
    assert.equal(family,expected);
    assert.equal(revision,1);
    const binary=second?'build/censorate-export':'build/censorate-inventory';
    const publish=input=>spawnSync(binary,[mode,file(family+'.pem'),input,...(second?[second]:[]),file(id)],
      {encoding:'utf8',timeout:5000});
    const r=publish(source);
    assert.equal(r.status,0,r.stderr);
    const bytes=readFileSync(file(id));
    const signature=Buffer.from(bytes.subarray(0,128).toString(),'hex');
    const body=bytes.subarray(129);
    assert.equal(JSON.parse(body).schema,contract);
    for(const [name,key] of Object.entries(keys))
      assert.equal(verify(null,body,key,signature),name===family);
    assert.equal(publish(file(mode==='radius'?'switch':'auth')).status,1);
    assert.deepEqual(readFileSync(file(id)),bytes);
  }
});

test('data alone cannot create a lab implementation, substitute a driver or omit a fixture',t=>{
  const write=fixture(t);
  const rows=manifest.adapters;
  const extra={...rows[0],id:'example-scanner',revision:2};
  const candidate=run(command,['inspect',write(extra)]);
  assert.equal(candidate.candidate.scope,'lab');
  for(const change of [
    [...rows,extra], rows.slice(1), [{...rows[0],revision:2},...rows.slice(1)],
    [{...rows[0],id:'unexpected'},...rows.slice(1)],
    rows.map(r=>r.driver==='managed-alert.v1'?{...r,id:rows[0].id}:
      r===rows[0]?{...r,id:rows.find(x=>x.driver==='managed-alert.v1').id}:r)
  ]){
    const checked=run(command,['check',write({...manifest,adapters:change})]);
    assert.throws(()=>managedProfiles(checked),/managed adapter/);
  }
});

test('closed version, capability and field sets for every family',t=>{
  const write=fixture(t);
  for(const row of manifest.adapters){
    for(const bad of [{contract:'censorate.endpoint.v0'},{driver:'unreviewed.v1'},{revision:0},
        {revision:1.5},{revision:'1'},{id:'../escape'},{id:'a/b'},{id:'constructor()'},
        {family:row.family==='identity'?'readback':'identity'},{scope:'site'},{hardwareVerified:true},
        {capabilities:{}},{capabilities:[...row.capabilities,'dispatch']},{capabilities:[...row.capabilities,row.capabilities[0]]},
        ...row.capabilities.map((_,i)=>({capabilities:row.capabilities.filter((_,n)=>n!==i)})),
        ...['url','path','command','secret','credential','module','token'].map(key=>({[key]:'sensitive-example'}))]){
      run(command,['inspect',write({...row,...bad})],1);
    }
    const reversed={...row,capabilities:[...row.capabilities].reverse()};
    assert.equal(run(command,['inspect',write(reversed)]).candidate.id,row.id);
  }
  const {adapters:rows}=manifest;
  for(const data of [{...manifest,schema:'censorate.adapters.v2'},{...manifest,override:true},
      {...manifest,adapters:[...rows,rows[0]]},{...manifest,adapters:rows.slice(0,-1)},
      {...manifest,adapters:[]},'{"schema":"sensitive-example",'+JSON.stringify(manifest).slice(1),
      JSON.stringify(manifest).replace('"id":','"id":"duplicate","id":'),
      '{"id":"sensitive-example"', ' '.repeat(16385), '[[[[[[{}]]]]]]','{}\0']){
    run(command,['check',write(data)],1);
  }
  const file=write(rows[0]);
  symlinkSync('binding',file+'.link');
  run(command,['inspect',file+'.link'],1);
});

test('a fourth compatible mapping needs only data and an independent target, with no rebuild',t=>{
  const write=fixture(t);
  const profile=json('profiles/example-32473.v1.json');
  Object.assign(profile,{id:'example-edge',revision:2});
  profile.target.model='Synthetic Edge';
  profile.roles['Print only']='limited-queue';
  const path=write(profile,'mapping');
  const target=json('profiles/targets/example-32473.json');
  target.target.model='Synthetic Edge';
  target.roles['Print only']='limited-queue';
  target.profile={id:'example-edge',revision:2,sha256:sha(readFileSync(path))};
  const inventory=write(target,'inventory');
  const {plan}=run(command,['inspect',path,inventory]);
  assert.deepEqual(plan,run('build/censorate',['controllers','check',path,inventory]).plan);
  assert.equal(plan.assignValue,'limited-queue');
  assert.equal(plan.restoreValue,'restricted');
  for(const bad of [{priorRole:'Print only'},{priorRole:'Missing'},{target:{...target.target,software:'3.0'}},
      {profile:{...target.profile,sha256:'0'.repeat(64)}},{profile:{...target.profile,revision:1}},
      {capabilities:{...target.capabilities,readSessionRole:false}},
      {capabilities:{...target.capabilities,restorePriorRole:false}}]){
    run(command,['inspect',path,write({...target,...bad})],1);
  }
  for(const bad of [{driver:'radius-role.v2'},{command:'sensitive-example'},{roles:{...profile.roles,'Print only':'other'}}]){
    run(command,['inspect',write({...profile,...bad}),inventory],1);
  }
});
