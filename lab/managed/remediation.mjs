// No guest can substitute the independently provisioned replacement or
// scanner policy. This driver owns no signing key or switch connection.
import assert from 'node:assert/strict';
import {execFileSync,spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {save,sha} from '../approval_sources.mjs';

export function repairSession(file,vm,pins){
  const {adapters}=JSON.parse(execFileSync('build/censorate-adapters',['check'],{timeout:4000}));
  const family=adapters.filter(a=>a.family==='remediation');
  assert(family.some(a=>a.id==='repair-check' && a.revision===1 &&
    a.driver==='signed-remediation.v1' && a.scope==='local-verifier'));
  const trust={schema:'censorate.remediation-trust.v1',service:'Lab repair',issuer:vm.repairIssuer,
    endpoint:vm.trust,process:'QueueHelper',policySha256:vm.images.policy,approvedSha256:vm.images.clean};
  assert.equal(new Set([...pins,trust.issuer,vm.trust.issuer]).size,pins.length+2);
  save(file('repair-trust.json'),trust);
  const bytes=readFileSync(file('repair-trust.json'));
  const digest=sha(bytes);
  function assess(offer,quarantine,sequence,reportSha256){
    assert.equal(offer.repairTrust,digest);
    assert.equal(offer.operation,'restore');
    const request={schema:'censorate.remediation-request.v1',transaction:offer.transaction,
      quarantine,challenge:offer.id,session:offer.binding.session,start:offer.binding.start,
      receipt:offer.receipt,issued:offer.issued,until:offer.until,sequence};
    save(file('repair-request.json'),request);
    const command=spawnSync('build/censorate-remediation',
      ['repair-trust.json','repair-request.json','completion.signed','endpoint.signed'].map(file),
      {encoding:'utf8',timeout:5000});
    if(command.status===1){
      assert(!command.stdout);
      return {verified:false,reason:'invalid_evidence'};
    }
    assert([0,3].includes(command.status),command.stderr);
    const result=JSON.parse(command.stdout);
    assert.equal(result.schema,'censorate.remediation-review.v1');
    assert.equal(result.enforced,false);
    assert.equal(result.challenge,offer.id);
    assert.equal(result.reportSha256,reportSha256);
    assert.equal(result.claimSha256,sha(readFileSync(file('completion.signed'))));
    assert.equal(result.verified,command.status===0);
    return result;
  }
  return {bytes,digest,assess};
}
