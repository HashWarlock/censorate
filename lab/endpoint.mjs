// Independent socket observation from the private lwIP stack. The process
// labels and detection are synthetic. No packet bytes enter this projection.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {json,save} from './approval_sources.mjs';

export function telemetry(sockets,conflict=false) {
  const connections=sockets.filter(row=>row.station===17).map(row=>{
    const label={9010:'Spooler',9020:'QueueHelper',9030:'ServiceCheck'}[row.service];
    assert(label && row.ip===41);
    return {id:'socket-'+row.localPort,us:row.us,mac:'02:00:00:00:00:11',segment:'untagged',
      process:label,instance:label+'-01',transport:'TCP',local:'192.0.2.41:'+row.localPort,
      remote:'192.0.2.20:'+row.service};
  });
  assert.equal(connections.length,3);
  const {mac,segment,process,instance,us}=connections[1];
  if(conflict)connections.push({...connections[1],id:'another-owner',process:'OtherClient',instance:'other-02'});
  return {schema:'censorate.endpoint.v1',source:'Lab endpoint simulator',site:'Lab',connections,
    detections:[{id:'lab-alert-1',us:us+1000,mac,segment,process,instance,verdict:'malicious'}]};
}

// Exercise the installed, read-only MCP surface against the selected PCAP.
// Every run has a new capture ID, so save the evidence with its actual scope.
export function correlate(file,capture=file('services.pcap'),signed=false,registry='sample/printer.nac.json') {
  const input=[
    {method:'initialize',id:1,params:{protocolVersion:'2025-11-25'}},
    {method:'notifications/initialized'},
    {method:'tools/call',id:2,params:{name:'endpoint_review',arguments:{}}}
  ].map(m=>JSON.stringify({jsonrpc:'2.0',...m})+'\n').join('');
  const result=execFileSync('build/censorate',['mcp','--pcap',capture,'--registry',
    registry,'--telemetry',file(signed?'endpoint.signed':'endpoint.json'),
    ...(signed?['--endpoint-trust',file('trust.json')]:[])],{input,encoding:'utf8',timeout:10000,stdio:['pipe','pipe','pipe']});
  const reply=JSON.parse(result.trim().split('\n').at(-1));
  assert.equal(reply.id,2);
  const review=reply.result.structuredContent;
  assert.equal(review.enforced,false);
  assert.equal(review.identityVerified,false);
  assert.equal(review.sourceVerified,signed);
  return review;
}
export function detection(file,proposal,trials,conflict) {
  const sockets=json(file('sockets.json'));
  const doc=telemetry(sockets,conflict);
  save(file('endpoint.json'),doc);
  const review=correlate(file);
  const [normal,alarm,service]=review.items;
  assert.equal(normal.reason,'no_verdict');
  assert.equal(service.reason,'no_verdict');
  assert.equal(normal.frame,trials[0].syn);
  assert.equal(service.frame,trials[4].syn);
  assert.equal(alarm.mac,proposal.binding.mac);
  assert.equal(alarm.segment,'untagged');
  assert.equal(proposal.binding.segment,'30');
  assert.equal(proposal.binding.port,8);
  assert.equal(alarm.connectionUs<proposal.binding.sessionUntil*1e6,true);
  assert.equal(proposal.binding.device,'PR-01');
  assert.equal(proposal.binding.site,review.site);
  assert.equal(alarm.connectionUs>=proposal.binding.start*1e6,true);
  assert.equal(review.reviewCount,conflict?0:1);
  if(conflict){
    assert.equal(alarm.reason,'ambiguous_socket');
    assert.equal(alarm.frame,null);
    assert.equal(review.items.at(-1).reason,'ambiguous_socket');
  }else{
    assert.equal(alarm.reason,'review_quarantine');
    assert.equal(alarm.frame,trials[1].syn);
    assert.equal(alarm.asset,json('sample/printer.nac.json').assets[0].id);
    assert.equal(alarm.detection,doc.detections[0].id);
    assert.equal(trials[1].counter.action,'drop');
  }
  const record={simulatedVerdict:true,binding:proposal.binding,proposal:proposal.id,review};
  save(file('correlation.json'),record);
  console.log('EVIDENCE',proposal.binding.device,alarm.process,alarm.reason,alarm.frame?'frame '+alarm.frame:'no attribution');
  if(alarm.frame)console.log('  TCP',alarm.local,'→',alarm.remote,'·',alarm.deltaUs,'µs apart · simulated verdict',alarm.verdict);
  return record;
}
