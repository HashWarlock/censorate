import {execFileSync} from 'node:child_process';
import {generateKeyPairSync} from 'node:crypto';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import assert from 'node:assert/strict';
import {effectiveRole} from './flows.mjs';
import {pipe,save,sha} from '../approval_sources.mjs';

export async function readbackSession(identity){
  const catalog=JSON.parse(execFileSync('build/censorate-adapters',['check']));
  assert(catalog.adapters.some(a=>a.id==='signed-switch' && a.driver==='signed-switch-snapshot.v1' &&
    a.revision===1 && a.scope==='authenticated-publisher'));
  const reader=pipe('node',['lab/readback/observer.mjs']);
  const dir=mkdtempSync('build/readback-keys-'),p=name=>join(dir,name);
  const close=async()=>{
    try{await reader.end()}finally{rmSync(dir,{recursive:true,force:true})}
  };
  try{
    const {pin:observer}=await reader.ask();
    const {publicKey,privateKey}=generateKeyPairSync('ed25519');
    const pin=publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('hex');
    const trust={schema:'censorate.readback-trust.v1',site:'Lab',interface:'dummy8','NAS-Identifier':'Lab-SW',
      targetSha256:sha(readFileSync('lab/recovery-target.json')),observer,publisher:pin,identity:identity.pin};
    save(p('publisher.pem'),privateKey.export({format:'pem',type:'pkcs8'}));
    save(p('trust'),trust);
    const readings=[];
    function timeline(){
      return readings.map(({dump,published})=>{
        const {issued,sequence}=JSON.parse(published.slice(129));
        return {issued,sequence,role:effectiveRole(dump)};
      });
    }
    return {pin,close,timeline,async publish(file){
      const directory=readFileSync(file('observer-dir'),'utf8');
      const {dump,signed}=await reader.ask({kind:'sample',directory});
      save(p('input'),signed);
      execFileSync('build/censorate-readback',[p('publisher.pem'),p('trust'),file('mapping.json'),
        file('inventory.json'),p('input'),p('out')],{timeout:4000});
      const published=readFileSync(p('out'),'utf8');
      save(file('switch.signed'),published);
      readings.push({dump,signed,published});
      save(file('readings.json'),{trust,readings});
    }};
  }catch(error){await close();throw error}
}
