// Round-trip the independent producer through the unmodified native MCP reader.
// Temporary test pins never enter the repository or the code graph.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {generateKeyPairSync,randomBytes,verify} from 'node:crypto';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {json,save,sha} from '../lab/approval_sources.mjs';
import {correlate} from '../lab/endpoint.mjs';

const dir=mkdtempSync('build/provider-test-'), file=name=>join(dir,name);
try {
  const {privateKey,publicKey}=generateKeyPairSync('ed25519');
  const issuer=publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('hex');
  const events=json('sample/traffic.endpoint.json'), [socket]=events.connections;
  const registry='sample/example-workstation.json';
  const pin={schema:'censorate.endpoint-trust.v1',issuer,site:events.site,source:events.source,
    asset:json(registry).assets[0].id,mac:socket.mac,segment:socket.segment};
  const challenge=randomBytes(32).toString('hex');
  save(file('key.pem'),privateKey.export({type:'pkcs8',format:'pem'}));
  const run=(key,request)=>{
    save(file('trust.json'),{...pin,issuer:key});
    const result=spawnSync('build/provider-contract-test',[file('key.pem'),file('trust.json'),request],
      {encoding:'utf8',timeout:10000});
    if(result.error)throw result.error;
    return result;
  };
  for(const failure of [run('f'.repeat(64),challenge),run(issuer,'0'.repeat(64)),run(issuer,'short')]){
    assert.equal(failure.status,1);
    assert.equal(failure.stdout,'');
  }
  const result=run(issuer,challenge);
  assert.equal(result.status,0,result.stderr);
  const envelopes=JSON.parse(result.stdout);
  assert.equal(envelopes.length,3);
  const cases=[['malicious','review_quarantine'],['suspicious','reported_suspicious'],['benign','reported_benign']];
  for(const [index,[verdict,reason]] of cases.entries()){
    const envelope=envelopes[index];
    const payload=envelope.slice(129);
    assert(verify(null,Buffer.from(payload),publicKey,Buffer.from(envelope.slice(0,128),'hex')));
    const doc=JSON.parse(payload);
    const delta=doc.batch.connections[0].us-socket.us;
    const batch=structuredClone(events);
    batch.connections[0].us+=delta;
    batch.detections[0].us+=delta;
    batch.detections[0].verdict=verdict;
    assert.deepEqual(doc,{schema:'censorate.endpoint-report.v1',asset:pin.asset,challenge,sequence:index+1,
      issuedUs:doc.issuedUs,engine:'Example engine 1',rule:index===2?'No match':'Lab marker',batch,
      imageSha256:sha('synthetic executable'),policySha256:sha('synthetic policy')});
    // Translate only the test capture clock. The adapter has no access to it.
    const bytes=readFileSync('sample/traffic.pcap');
    for(let i=24;i<bytes.length;i+=16+bytes.readUInt32LE(i+8)){
      const us=bytes.readUInt32LE(i)*1e6+bytes.readUInt32LE(i+4)+delta;
      bytes.writeUInt32LE(Math.floor(us/1e6),i);
      bytes.writeUInt32LE(us%1e6,i+4);
    }
    save(file('sample.pcap'),bytes);
    save(file('endpoint.signed'),envelope);
    const review=correlate(file,file('sample.pcap'),true,registry);
    const [item]=review.items;
    assert.equal(review.sourceReport.sequence,index+1);
    assert.equal(item.reason,reason);
    assert.equal(item.frame,25);
    assert.equal(item.deltaUs,20);
    assert.equal(review.reviewCount,index===0?1:0);
    console.log('PASS independent adapter',verdict,reason,'frame',item.frame);
  }
  console.log('PASS v1 signature, scope, provenance, ordering, missing facts and time bounds');
} finally {rmSync(dir,{recursive:true,force:true})}
