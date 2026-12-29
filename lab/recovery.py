"""Crash the private controller worker while the OVS switch and NAS stay alive.

Only this harness can deliver a role over loopback. An exported journal or MCP
call cannot start it or select an address, role, session, command or credential.
"""
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory, mkdtemp

import admission as traffic
from radius_fixture import LabRadius, binding
from virtual_switch import FALLBACK, GRANT, QUARANTINE, Switch

ROOT = Path('build/recovery-lab')
PROFILE = Path('lab/recovery-switch.v1.json')
TARGET = Path('lab/recovery-target.json')
WORKER = 'build/recovery-worker'
# Every run uses its own simulated switch, session and one approval.
# Expected final state, actual CoA dispatches, observed endpoint role.
CASES = {
    'rejected': ('retry_required', 2, QUARANTINE),
    'retry': ('restored', 3, GRANT),
    'before-send': ('closed', 0, GRANT),
    'after-send': ('restored', 2, GRANT),
    'after-readback': ('restored', 2, GRANT),
    'rollback': ('restored', 2, GRANT),
    'timeout': ('restored', 2, GRANT),
    'duplicate': ('contained', 1, QUARANTINE),
    'profile-drift': ('held', 1, QUARANTINE),
    'target-drift': ('held', 1, QUARANTINE),
    'expired': ('held', 1, QUARANTINE),
    'policy-drift': ('held', 1, QUARANTINE),
    'outage': ('held', 1, QUARANTINE),
    'missing-proof': ('held', 1, QUARANTINE),
    'replaced': ('held', 1, GRANT),
}
PROVISIONED = {'deny': FALLBACK, 'printer-filter': GRANT, 'remediate-only': QUARANTINE}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def plan():
    result = json.loads(subprocess.check_output(['build/censorate','controllers','check',PROFILE,TARGET]))
    p = result['plan']
    assert (result['status']=='compatible' and p['labOnly'] and not result['enforced']
            and p['profile']=='recovery-switch' and p['revision']==1 and p['roleAttribute']=='Filter-Id'
            and p['target']==dict(vendor='Censorate',model='Recovery NAS',software='1.0',subtype='wired-access-switch')
            and p['priorRole']==GRANT and p['requestedRole']==QUARANTINE
            and p['sha256']==digest(PROFILE) and p['targetSha256']==digest(TARGET)
            and {v['value']:k for k,v in p['mappings'].items()}==PROVISIONED)
    return p


class Run:
    def __init__(self, name, directory, temp, radius):
        self.name, self.root, self.temp, self.radius = name,directory,temp,radius
        self.switch = radius.switch
        self.proc = None
        self.clock = 100  # monotonic test seconds, independent of machine speed
        self.version = 1
        self.trace = []
        self.sent = []
        self.restarter = None
        self.profile, self.target = temp/'mapping',temp/'inventory'
        self.profile.write_bytes(PROFILE.read_bytes())
        self.target.write_bytes(TARGET.read_bytes())

    def identity(self):
        nas = binding(self.radius.session)
        return dict(site='Lab', nas=nas['NAS-Identifier'], port=nas['NAS-Port'], device='PR-01',
                    mac=nas['Calling-Station-Id'], user=nas['User-Name'], segment='30',
                    session=nas['Acct-Session-Id'], start=90 if self.radius.session=='LAB-01' else 103,
                    sessionUntil=400, version=self.version, profile=self.radius.plan['profile'],
                    revision=self.radius.plan['revision'], sha256=digest(self.profile),
                    targetSha256=digest(self.target))

    def exchange(self, message=None):
        if message is not None:
            self.proc.stdin.write(json.dumps(message)+'\n')
            self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError(self.proc.stderr.read())
        return json.loads(line)

    def start(self, approval=None):
        mode = 'create' if approval is not None else 'resume'
        self.proc = subprocess.Popen([WORKER,mode,self.root],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE,text=True)
        row = self.exchange(approval)
        assert row['send'] is None
        self.trace.append(dict(step=mode,**row))
        return row

    def stop(self, kill=False):
        if self.proc is None:
            return
        if kill:
            self.proc.kill()
        self.proc.stdin.close()
        code = self.proc.wait(timeout=4)
        err = self.proc.stderr.read()
        self.proc.stdout.close()
        self.proc.stderr.close()
        self.proc = None
        assert code==(-signal.SIGKILL if kill else 0), (code,err)

    def restart(self, point):
        killed = self.proc.pid
        self.stop(kill=True)
        path = self.root/'transaction.json'
        before = path.read_bytes()
        (self.root/'at-crash.json').write_bytes(before)
        self.trace.append(dict(step='crash',point=point))
        self.restarter = dict(point=point,signal='SIGKILL',sentBefore=len(self.sent))
        if self.name=='replaced':
            # A genuinely new RADIUS join on the same port and MAC.
            self.radius.join('LAB-02',GRANT)
            traffic.connect(str(self.temp),traffic.PRINTER,52)
        if self.name=='expired':
            self.clock=160
        if self.name=='policy-drift':
            self.version+=1
        if self.name in ('profile-drift','target-drift'):
            source=self.profile if self.name=='profile-drift' else self.target
            with source.open('ab') as out:
                out.write(b'\n')
        row = self.start()
        assert self.proc.pid!=killed and path.read_bytes()==before and row['state']=='unresolved'
        return self.verify()

    def evidence(self, step, read_only=False):
        label = f'{self.name}-{len(self.trace)}-{step}'
        role = self.switch.read(label)
        current = self.identity()
        probes = []
        if not read_only:
            traffic.states[label] = dict(session=self.radius.session,guest=FALLBACK,observed=role)
            traffic.roles[traffic.PRINTER]=role
            for sender,service,allow in [
                (traffic.PRINTER,traffic.PRINT,role==GRANT),
                (traffic.PRINTER,traffic.FINANCE,False),
                (traffic.GUEST,traffic.PRINT,False),
                (traffic.CONTROL,traffic.FINANCE,True),
                (traffic.PRINTER,traffic.REMEDIATION,role==QUARANTINE),
            ]:
                traffic.probe(label,sender,service,allow)
                r=traffic.records[-1]
                probes.append(dict(**r['switch'],frame=r['frame'],reply=r.get('ackFrame',0)))
        assert current==self.identity() and role==self.switch.read(label+'-after')
        # The fixture can still check the datapath when the controller's
        # readback is unavailable. The worker gets no role in this case.
        if self.name=='outage' and self.restarter:
            role='unavailable'
        if self.name=='missing-proof' and self.restarter and probes:
            # The supervisor captures the remediation reply, while the worker
            # receives an incomplete set and must keep the transaction held.
            probes.pop()
        return dict(binding=current,role=role,probes=probes)

    def step(self, kind, **fields):
        self.clock+=1
        event=dict(kind=kind,at=self.clock,**fields)
        result=self.exchange(event)
        assert (result['send'] is not None)==(kind=='intent')
        self.trace.append(dict(step=kind,event=event,**result))
        return result

    def dispatch(self, operation, fault=None, stop_at=None):
        evidence=self.evidence(operation)
        row=self.step('intent',evidence=evidence,operation=operation,id=self.name+'-'+operation,
                      actor='Lab operator')
        if stop_at=='before-send':
            return self.restart(stop_at)
        # Allow no profile value or saved record to select a destination.
        role=QUARANTINE if operation=='quarantine' else GRANT
        assert row['send']==role and evidence['binding']==self.identity()
        assert evidence['role']==self.switch.read('before-dispatch')
        result=self.radius.change(self.radius.session,role,fault)
        self.sent.append(dict(operation=operation,**result))
        assert result['result']=={None:'CoA-ACK','lose-ack':'unknown','reject-restore':'CoA-NAK'}[fault]
        if stop_at in ('after-send','rollback'):
            return self.restart(stop_at)
        self.step('response',result=result['result'])
        if stop_at in ('timeout','rejected'):
            return self.restart(stop_at)
        self.step('readback',evidence=self.evidence('role',read_only=True))
        if stop_at=='after-readback':
            return self.restart(stop_at)
        return self.verify()

    def verify(self):
        return self.step('verify',evidence=self.evidence('verify'))

    def exercise(self):
        self.radius.join('LAB-01',GRANT)
        assert self.switch.read('initial-session')==GRANT
        approval=dict(id=self.name+'-quarantine',actor='Lab operator',binding=self.identity(),
                      previous=GRANT,requested=QUARANTINE,issued=self.clock,until=self.clock+60)
        self.start(approval)
        if self.name in ('rollback','retry','rejected'):
            assert self.dispatch('quarantine')['state']=='contained'
            if self.name=='rollback':
                return self.dispatch('restore',stop_at='rollback')
            check=self.dispatch('restore','reject-restore','rejected')
            assert check['state']=='retry_required'
            if self.name=='retry':
                self.trace.append(dict(step='operator',decision='Approved one restore retry'))
                return self.dispatch('retry_restore')
            return check
        point=self.name if self.name in ('before-send','after-readback','timeout') else 'after-send'
        check=self.dispatch('quarantine','lose-ack' if point=='timeout' else None,point)
        if self.name in ('after-send','timeout','after-readback'):
            assert check['state']=='contained'
            self.trace.append(dict(step='operator',decision='Approved restoration'))
            return self.dispatch('restore')
        if self.name=='duplicate':
            original=(self.root/'transaction.json').read_bytes()
            duplicate=dict(kind='intent',operation='restore',id=approval['id'],actor=approval['actor'],
                           evidence=self.evidence('duplicate'),at=self.clock+1)
            out,err=self.proc.communicate(json.dumps(duplicate)+'\n',timeout=4)
            assert self.proc.returncode==1 and not out and 'Duplicate request' in err
            self.proc=None
            assert (self.root/'transaction.json').read_bytes()==original
            self.trace.append(dict(step='duplicate',decision='Request ID already consumed'))
        return check


def sync_directory(path):
    parent=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def run(name):
    expected,count,role=CASES[name]
    root=ROOT/name
    # Never reopen a previous run as new authority. Runs use distinct,
    # operator-private directories created exclusively by the supervisor.
    root.mkdir(mode=0o700)
    sync_directory(ROOT)
    with TemporaryDirectory(dir='build') as tmp:
        path=Path(tmp).resolve()
        with Switch(path,remediation=True).running() as switch:
            radius=LabRadius(path,plan(),switch,dict(attribute='Filter-Id',provisioned=PROVISIONED))
            test=Run(name,root,path,radius)
            traffic.start(tmp,switch,remediation=True)
            try:
                result=test.exercise()
                assert result['state']==expected and len(test.sent)==count
                assert switch.read('final')==role
                assert test.restarter is not None and result['send'] is None
                expected_after={'retry':['retry_restore'],'after-send':['restore'],
                                'after-readback':['restore'],'timeout':['restore']}
                later=test.sent[test.restarter['sentBefore']:]
                assert [item['operation'] for item in later]==expected_after.get(name,[])
                save(root/'rules.json',switch.history)
            finally:
                test.stop()
                traffic.stop()
    events=traffic.verify(root)
    (root/'events.jsonl').write_text(''.join(json.dumps(e,separators=(',',':'))+'\n' for e in events))
    checked=subprocess.run(['build/censorate','controllers','recovery',root/'transaction.json'],
                           capture_output=True,check=False)
    assert checked.returncode==(2 if result['attention'] else 0), checked.stderr
    review=json.loads(checked.stdout)
    assert review['state']==expected and review['reason']==result['reason']
    assert [t['event'] for t in test.trace if 'event' in t]==review['events']
    assert all(r['switch']['after']==r['switch']['before']+1 for r in traffic.records)
    save(root/'result.json',dict(case=name,labOnly=True,siteEnforcement=False,hardwareVerified=False,
                                restart=test.restarter,trace=test.trace,dispatches=test.sent,
                                state=result['state'],action=result['action'],reason=result['reason'],
                                attention=result['attention'],frames=len(events),trials=traffic.records))
    print(f'PASS  {name} · {expected} · {count} dispatches · {len(traffic.records)} probes · {len(events)} frames',
          flush=True)


if __name__=='__main__':
    os.umask(0o077)
    if len(sys.argv) not in (1,3):
        raise SystemExit('Run the complete lab with make recovery-lab.')
    if len(sys.argv)==3:
        directory=Path(sys.argv[2])
        assert directory.parent.resolve()==ROOT.resolve() and directory.name.startswith('run-') and not directory.is_symlink()
        ROOT=directory
        run(sys.argv[1])
    else:
        from concurrent.futures import ThreadPoolExecutor
        ROOT.mkdir(parents=True,exist_ok=True)
        sync_directory(ROOT.parent)
        directory=Path(mkdtemp(prefix='run-',dir=ROOT))
        sync_directory(ROOT)
        def execute(case):
            subprocess.run([sys.executable,__file__,case,str(directory)],check=True)
        with ThreadPoolExecutor(max_workers=2) as team:
            list(team.map(execute,CASES))
        save(directory/'index.json',dict(cases=list(CASES),labOnly=True,hardwareVerified=False))
        print('Evidence directory',directory,flush=True)
        subprocess.run([sys.executable,'-m','lab.recovery_report',str(directory)],check=True)
