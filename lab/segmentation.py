"""Private RADIUS and Open vSwitch bridge for the native service lab."""
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory, mkdtemp
import time

from radius_fixture import LabRadius
from recovery import Run, plan, PROVISIONED, save, sync_directory
from virtual_switch import GRANT, QUARANTINE, FALLBACK, Switch

ROOT = Path('build/segmentation-lab')
CASES = dict(restored='restored', outage='held', missing='held', late='held',
             rejected='retry_required', interrupted='inconclusive')


class Segment(Run):
    approval = None

    def relay(self, message):
        while True:
            self.service.stdin.write(json.dumps(message)+'\n')
            self.service.stdin.flush()
            row = json.loads(self.service.stdout.readline() or 'null')
            if row is None:
                raise RuntimeError('Native service fixture stopped.')
            if 'station' not in row:
                return row
            actual, counter = self.switch.transmit(row['station'], bytes(row['bytes']))
            message = dict(egress=list(actual), counter=counter)

    def evidence(self, step, read_only=False):
        current = super().evidence(step, True)
        if not read_only:
            proof = self.relay(dict(kind='check', approval=self.approval, **current))
            assert current == super().evidence(step+'-after', True)
            current['probes'] = proof['probes']
        return current

    def observe(self, point, role):
        # During the two updates the fixture exclusively owns the dummy ports.
        # Counters can lag behind egress while OVS folds datapath statistics.
        def counts():
            rules = self.switch.rules()
            return [rules[i][0] for i in range(101,106)]

        if point == 'start':
            assert self.relay(dict(kind='transition', restore=role == GRANT))['ready']
            self.before = counts()
            assert self.relay(self.before)['close']
        elif point == 'closed':
            assert self.switch.read('both-closed') == FALLBACK
            assert self.relay(dict(closed=True))['open']
        else:
            assert point == 'opened' and self.switch.read('new-role') == role
            rounds = self.relay(dict(opened=True))['rounds']
            end = time.monotonic()+3
            expected = [n+rounds for n in self.before]
            while counts() != expected:
                assert time.monotonic() < end, ('Unconfirmed transition counters', counts(), expected)
                time.sleep(.02)
            assert self.relay(expected)['transition'] == 5*rounds

    def step(self, kind, **fields):
        result = super().step(kind, **fields)
        if kind == 'readback' and len(self.sent) == 1:
            # Publish an independently replayable partial result before
            # starting verification, even if the worker never comes back.
            saved = self.relay(dict(kind='checkpoint', join=self.join, dispatches=self.sent, approval=None))
            assert saved['state'] == 'inconclusive'
        return result

    def restart(self, point):
        assert point == 'after-readback' and self.scenario == 'interrupted'
        self.stop(kill=True)
        return dict(state='inconclusive')

    def exercise(self):
        self.join, initial = self.begin()
        self.switch.observer = self.observe
        stop = 'after-readback' if self.scenario == 'interrupted' else None
        final = self.dispatch('quarantine', stop_at=stop)
        assert self.switch.read('after-change') == QUARANTINE
        if final['state'] == 'contained':
            assert self.scenario in ('restored', 'rejected')
            self.approval = dict(id=self.name+'-restore', actor=initial['actor'],
                                 binding=initial['binding'], receipt='PR-01/LAB-01/fix-01')
            final = self.dispatch('restore', 'reject-restore' if self.scenario == 'rejected' else None)
        assert self.switch.read('final') == (GRANT if self.scenario == 'restored' else QUARANTINE)
        if self.scenario == 'interrupted':
            result = self.relay(dict(kind='interrupted'))
        else:
            result = self.relay(dict(kind='finish', join=self.join, dispatches=self.sent, approval=self.approval))
        assert result['state'] == final['state'] == CASES[self.scenario]
        print('PASS', self.scenario, result['state'], result['reason'], flush=True)


def run(root, name):
    root.mkdir(mode=0o700)
    sync_directory(root.parent)
    with TemporaryDirectory(dir='build') as tmp:
        path = Path(tmp).resolve()
        with Switch(path, remediation=True, tcp=True).running() as switch:
            radius = LabRadius(path, plan(), switch, dict(attribute='Filter-Id', provisioned=PROVISIONED))
            test = Segment('segmentation', root, path, radius)
            test.scenario = name
            ports = {n:s.fileno() for n,s in switch.ports.items()}
            with subprocess.Popen(['build/services',root,path,name], pass_fds=tuple(ports.values()),
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as worker:
                test.service = worker
                assert test.relay(ports)['started']
                try:
                    test.exercise()
                finally:
                    test.stop()
            assert worker.returncode == 0
            save(root/'rules.json', switch.history)


if __name__ == '__main__':
    if sys.argv[1:] not in ([], ['--test']):
        raise SystemExit('Use make segmentation-lab or make segmentation-test.')
    os.umask(0o077)
    ROOT.mkdir(parents=True, exist_ok=True)
    root = Path(mkdtemp(prefix='run-', dir=ROOT))
    sync_directory(ROOT)
    print('Evidence directory', root, flush=True)
    for case in CASES:
        run(root/case, case)
    with subprocess.Popen(['build/censorate','viewer'], stdout=subprocess.PIPE) as viewer:
        subprocess.run(['build/services','--replay',root], stdin=viewer.stdout, check=True)
    assert viewer.returncode == 0
    print('Offline review', root/'Segmentation.html', flush=True)
    if sys.argv[1:] == ['--test']:
        subprocess.run(['node', 'tests/segmentation.mjs', root.resolve()], check=True)
        subprocess.run([sys.executable, 'tests/segmentation_browser.py', root], check=True)
