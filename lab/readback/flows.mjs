// Deliberately limited to the ten OpenFlow 1.3 rules in this private lab.
// A changed match, overlap or incomplete table is not a known role.
import assert from 'node:assert/strict';

export function effectiveRole(dump){
  const expected=new Map();
  for(const [cookie,port,station,service] of [
    [101,8,11,9010],[102,8,11,9020],[103,9,22,9010],[104,10,23,9020],[105,8,11,9030]
  ])expected.set('priority=300,tcp,in_port='+port+',dl_src=02:00:00:00:00:'+station+
    ',nw_dst=192.0.2.20,tp_dst='+service,[cookie,null]);
  for(const [port,station] of [[8,11],[9,22],[10,23]])
    expected.set('priority=200,tcp,in_port=20,dl_dst=02:00:00:00:00:'+station,[0,'output:'+port]);
  expected.set('priority=100,arp',[0,'FLOOD']);
  expected.set('priority=0',[0,'drop']);
  const actions={};
  const [header,...rows]=dump.trim().split('\n');
  assert.match(header,/^OFPST_FLOW reply \(OF1\.3\) \(xid=0x[0-9a-f]+\):$/);
  for(const line of rows){
    const fields=/^cookie=0x([0-9a-f]+), duration=[\d.]+s, table=0, n_packets=\d+, n_bytes=\d+, (priority=\S+) actions=(\S+)$/.exec(line.trim());
    assert(fields,'Unknown OpenFlow row');
    const [,id,match,action]=fields;
    assert(expected.has(match),'Unexpected or duplicate rule');
    const [cookie,fixed]=expected.get(match);
    assert.equal(parseInt(id,16),cookie);
    if(fixed)assert.equal(action,fixed);
    else actions[cookie]=action;
    expected.delete(match);
  }
  assert.equal(expected.size,0);
  assert.deepEqual([actions[102],actions[103],actions[104]],['drop','drop','output:20']);
  const paths=[actions[101],actions[105]].join('/');
  if(paths==='output:20/drop')return 'Print only';
  if(paths==='drop/output:20')return 'Quarantine';
  assert.equal(paths,'drop/drop');
  return 'Onboarding';
}
