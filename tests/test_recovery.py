"""Native crash, storage, scope and report checks without any network services."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from test_graph import rpc

WORKER='build/recovery-worker'
APP='build/censorate'
PRIOR='Print only'
ZONE='Quarantine'


def hashes(filename):
    return hashlib.sha256(Path('lab',filename).read_bytes()).hexdigest()


def binding(**changes):
    values=dict(site='Lab',nas='Lab-SW',port=8,device='PR-01',mac='02:00:00:00:00:11',
                user='lab-printer',session='LAB-01',segment='30',version=1,start=90,sessionUntil=400,
                profile='recovery-switch',revision=1,sha256=hashes('recovery-switch.v1.json'),
                targetSha256=hashes('recovery-target.json'))
    return dict(values,**changes)


def approval():
    return dict(id='Q-01',actor='Lab operator',binding=binding(),previous=PRIOR,requested=ZONE,issued=100,until=160)


def proof(n,role,**changes):
    probes=[]
    for i in range(5):
        frame=n*20+1+i*2
        permit=i==3 or (i==0 and role==PRIOR) or (i==4 and role==ZONE)
        probes.append(dict(cookie=101+i,before=n,after=n+1,action='output:20' if permit else 'drop',
                           frame=frame,reply=frame+1 if permit else 0))
    return dict(binding=binding(**changes),role=role,probes=probes)


def intent(n=0,op='quarantine',ident='Q-01',**changes):
    return dict(kind='intent',at=101+n,evidence=proof(n,PRIOR if op=='quarantine' else ZONE,**changes),
                actor='Lab operator',operation=op,id=ident)


def verify(n=1,role=ZONE,**changes):
    return dict(kind='verify',at=101+n,evidence=proof(n,role,**changes))


def run_process(cmd,*records):
    return subprocess.run(cmd,input=''.join(json.dumps(r)+'\n' for r in records),text=True,
                          capture_output=True,timeout=6)


class Recovery(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir='build')
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.path=self.root/'transaction.json'

    def create(self,*inputs):
        r=run_process([WORKER,'create',self.root],approval(),*inputs)
        self.assertEqual(r.returncode,0,r.stderr)
        return list(map(json.loads,r.stdout.splitlines()))

    def resume(self,*inputs,ok=True):
        raw=self.path.read_bytes()
        r=run_process([WORKER,'resume',self.root],*inputs)
        self.assertEqual(r.returncode,0 if ok else 1,r.stderr)
        if not ok:
            self.assertEqual(self.path.read_bytes(),raw)
        rows=list(map(json.loads,r.stdout.splitlines()))
        if rows:self.assertIsNone(rows[0]['send'])
        return rows

    def cli(self,code):
        r=run_process([APP,'controllers','recovery',self.path])
        self.assertEqual(r.returncode,code,r.stderr)
        if code==1:
            self.assertFalse(r.stdout)
            return
        result=json.loads(r.stdout)
        self.assertFalse(result['enforced'] or result['hardwareVerified'])
        self.assertTrue(result['labOnly'])
        return result

    def test_kill_exclusive_lock_and_no_repeat(self):
        with subprocess.Popen([WORKER,'create',self.root],text=True,stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
            try:
                for record,send in [(approval(),None),(intent(),ZONE)]:
                    proc.stdin.write(json.dumps(record)+'\n')
                    proc.stdin.flush()
                    self.assertEqual(json.loads(proc.stdout.readline())['send'],send)
                self.assertEqual(self.path.stat().st_mode & 0o777,0o600)
                self.assertEqual(self.resume(ok=False),[])
            finally:
                proc.kill()
        self.assertLess(proc.returncode,0)
        self.assertEqual(self.cli(2)['state'],'unresolved')
        self.resume(intent(),ok=False)
        self.resume(dict(kind='response',result='CoA-ACK',at=102),ok=False)
        rows=self.resume(verify())
        self.assertEqual(rows[-1]['state'],'contained')
        self.assertTrue(all(r['send'] is None for r in rows))
        self.assertEqual(self.cli(0)['intents'],1)
        self.assertEqual(run_process([WORKER,'create',self.root],approval()).returncode,1)

    def test_abandoned_staging_and_missing_snapshot(self):
        # An interrupted save cannot turn staging bytes into dispatch permission.
        abandoned=self.root/'.pending.11111'
        abandoned.write_bytes(b'{"journal":')
        r=run_process([WORKER,'resume',self.root])
        self.assertEqual(r.returncode,1)
        self.assertFalse(r.stdout)
        self.create(intent())
        saved=self.path.read_bytes()
        self.assertEqual(self.resume()[0]['state'],'unresolved')
        self.assertEqual(self.path.read_bytes(),saved)
        self.assertEqual(abandoned.read_bytes(),b'{"journal":')
        self.assertEqual(self.resume(verify())[-1]['state'],'contained')

    def test_ack_without_readback_and_probes_never_completes(self):
        self.create(intent(),dict(kind='response',at=102,result='CoA-ACK'))
        self.assertEqual(self.cli(2)['reason'],'verify_required')
        self.resume(intent(3,'restore','R-01'),ok=False)
        incomplete=verify(4)
        incomplete['evidence']['probes']=[]
        self.assertEqual(self.resume(incomplete)[-1]['state'],'held')
        self.assertEqual(self.cli(2)['reason'],'service_unverified')
        self.assertEqual(self.resume(verify(5))[-1]['state'],'contained')

    def test_before_send_is_never_replayed(self):
        self.create(intent())
        rows=self.resume(verify(1,PRIOR))
        self.assertEqual(rows[-1]['reason'],'quarantine_absent')
        self.assertTrue(self.cli(2)['attention'])
        self.resume(intent(),ok=False)

    def test_session_and_digest_drift_latch(self):
        self.create(intent())
        original=self.path.read_bytes()
        for field,value,reason in [
            ('session','LAB-02','session_changed'),('start',91,'session_changed'),('nas','Other','session_changed'),
            ('site','New','session_changed'),('port',9,'session_changed'),('user','new','session_changed'),
            ('segment','40','session_changed'),('mac','02:00:00:00:00:22','session_changed'),
            ('device','PR-02','session_changed'),('version',2,'policy_changed'),('revision',2,'profile_changed'),
            ('sha256','1'*64,'profile_changed'),('targetSha256','2'*64,'target_changed')]:
            with self.subTest(field=field):
                self.path.write_bytes(original)
                rows=self.resume(verify(1,**{field:value}),verify(2))
                self.assertEqual([r['reason'] for r in rows[-2:]],[reason,reason])
                self.assertEqual(self.cli(2)['state'],'held')

    def test_changed_binding_at_readback_stays_held(self):
        bad=dict(kind='readback',at=102,evidence=dict(binding=binding(port=12),role=ZONE,probes=[]))
        self.create(intent(),bad)
        self.assertEqual(self.resume(verify(2))[-1]['reason'],'session_changed')

    def test_approval_session_and_clock(self):
        self.create(intent())
        raw=self.path.read_bytes()
        self.resume(dict(verify(),at=99),ok=False)
        for at,reason in [(160,'approval_expired'),(400,'session_expired')]:
            self.path.write_bytes(raw)
            self.assertEqual(self.resume(dict(verify(),at=at))[-1]['reason'],reason)

    def test_readback_and_path_checks(self):
        self.create(intent())
        before=self.path.read_bytes()
        for role,reason in [('unavailable','readback_unavailable'),('Onboarding','unexpected_role')]:
            self.path.write_bytes(before)
            self.assertEqual(self.resume(verify(role=role))[-1]['reason'],reason)
        for key,value in [('reply',22),('action','output:20'),('cookie',104),('after',1),('before',10)]:
            self.path.write_bytes(before)
            missing=verify()
            missing['evidence']['probes'][0][key]=value
            self.assertEqual(self.resume(missing)[-1]['reason'],'service_unverified')
        self.path.write_bytes(before)
        short=verify()
        short['evidence']['probes'].pop()
        self.assertEqual(self.resume(short,verify(2))[-1]['state'],'contained')
        rolled=verify(3)
        rolled['evidence']['probes'][0].update(before=0,after=1)
        self.assertEqual(self.resume(rolled)[-1]['state'],'held')

    def test_duplicate_and_stale_evidence(self):
        self.create(intent(),verify())
        self.resume(intent(2,'restore','R-01'),ok=False)
        self.resume(verify(),ok=False)
        self.resume(verify(0),ok=False)
        for bad in [intent(3,'restore','Q-01'),intent(3,'retry_restore','R-01'),intent(3,'quarantine','Q-02'),
                    intent(3,'restore','R-01',port=9),dict(intent(3,'restore','R-01'),actor='Unknown')]:
            previous=self.path.read_bytes()
            rows=run_process([WORKER,'resume',self.root],verify(2),bad)
            self.assertEqual(rows.returncode,1)
            self.assertTrue(all(not row['send'] for row in map(json.loads,rows.stdout.splitlines())))
            self.path.write_bytes(previous)

    def test_rollback_rejected_requires_operator_action(self):
        self.create(intent(),verify(),intent(2,'restore','R-01'),dict(kind='response',result='CoA-NAK',at=104))
        self.assertEqual(self.cli(2)['state'],'unresolved')
        rows=self.resume(verify(4),intent(5,'retry_restore','R-02'),verify(6,PRIOR))
        self.assertEqual([row['send'] for row in rows],[None,None,PRIOR,None])
        self.assertEqual(rows[1]['state'],'retry_required')
        self.assertEqual(self.cli(0)['state'],'restored')
        self.resume(verify(7),ok=False)

    def test_damaged_input_and_unsafe_storage(self):
        self.create(intent())
        raw=self.path.read_bytes()
        for broken in (b'',b'[',b'\xff',raw[:-3],raw+b'\0',b' '*262145,raw.replace(b'Lab-SW',b'Other'),
                       b'{"journal":{},'+raw[1:],b'['*50+b']'*50):
            self.path.write_bytes(broken)
            self.cli(1)
            self.resume(ok=False)
        self.path.write_bytes(raw)
        self.path.chmod(0o644)
        self.resume(ok=False)
        self.path.chmod(0o600)
        os.link(self.path,self.root/'extra')
        self.resume(ok=False)
        self.path.unlink()
        self.path.symlink_to('extra')
        self.resume(ok=False)
        self.cli(1)

    def test_semantic_validation_even_with_recomputed_checksum(self):
        self.create(intent(),verify())
        doc=json.loads(self.path.read_bytes())
        data=doc['journal']
        for bad in [dict(data,events=data['events'][::-1]),dict(data,events=data['events']*25),
                    dict(data,events=[dict(intent(),operation='execute')]),
                    dict(data,approval=dict(data['approval'],issued=True)),
                    dict(data,approval=dict(data['approval'],previous='Other')),
                    dict(data,approved=True)]:
            signature=hashlib.sha256(json.dumps(bad,sort_keys=True,separators=(',',':')).encode()).hexdigest()
            self.path.write_text(json.dumps(dict(journal=bad,sha256=signature)))
            self.cli(1)

    def test_report_only_mcp(self):
        self.create(intent(),verify())
        before=self.path.read_bytes()
        msgs=[rpc('initialize',0,protocolVersion='2025-11-25'),
              '{"jsonrpc":"2.0","method":"notifications/initialized"}',rpc('tools/list',1),
              rpc('tools/call',2,name='recovery_get',arguments={}),
              rpc('tools/call',3,name='recovery_get',arguments={'file':'x'}),
              rpc('tools/call',4,name='retry_restore',arguments={}),
              rpc('tools/call',5,name='controller_get',arguments={})]
        output=subprocess.check_output([APP,'mcp','--recovery',self.path],input='\n'.join(msgs)+'\n',
                                       text=True,timeout=5)
        _,listing,actual,*denied=map(json.loads,output.splitlines())
        tool,=listing['result']['tools']
        self.assertEqual(tool['name'],'recovery_get')
        self.assertTrue(tool['annotations']['readOnlyHint'])
        self.assertEqual(actual['result']['structuredContent'],self.cli(0))
        self.assertEqual([r['error']['code'] for r in denied],[-32602]*3)
        self.assertEqual(self.path.read_bytes(),before)
