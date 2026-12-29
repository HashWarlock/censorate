"""Repeatable cloud controller test. Only the packaged fixtures are inputs."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

import admission as traffic
from radius_fixture import LabRadius
from virtual_switch import FALLBACK, GRANT, Switch


def save(path, obj):
    path.write_text(json.dumps(obj, indent=2) + '\n')


def compile_profile(name, fixture):
    path = Path('profiles') / f'{name}.v1.json'
    raw = path.read_bytes()
    plan = json.loads(subprocess.check_output(['build/censorate-plan', path, *fixture['inventory']]))
    assert path.read_bytes() == raw
    assert plan['profile'] == name and plan['revision'] == fixture['revision']
    if 'enterprise' in fixture:
        assert plan['roleAttribute'] == dict(enterprise=fixture['enterprise'], type=fixture['type'])
    else:
        assert plan['roleAttribute'] == fixture['attribute'] == 'Filter-Id'
    assert all(plan['mappings'][canonical]['value'] == value
               for value, canonical in fixture['provisioned'].items())
    plan['sha256'] = hashlib.sha256(raw).hexdigest()
    return plan


class Scenario:
    def __init__(self, radius, log):
        self.radius = radius
        self.switch = radius.switch
        self.log = log
        self.pending = None
        self.events = []
        self.prior = None
        self.approved_session = None

    def record(self, action, **fields):
        entry = dict(sequence=len(self.events) + 1, action=action, **fields)
        self.log.write(json.dumps(entry) + '\n')
        self.log.flush()
        os.fsync(self.log.fileno())
        self.events.append(entry)

    def begin(self, action, session, target, **metadata):
        if self.pending:
            raise RuntimeError('Reconcile the previous operation before another write')
        self.record('intent', operation=action, session=session, role=target, **metadata)
        self.pending = session

    def read(self, phase, event, *, fresh=None):
        # Require fresh switch state independently of ACK, NAK or timeout.
        role = self.switch.read(phase)
        session = self.radius.session
        assert session == event['session'] and role == event['observed']
        self.record('readback', phase=phase, session=session, role=role, reason=event['reason'])
        self.pending = None
        traffic.states[phase] = event
        traffic.phase(phase, role == GRANT, fresh=fresh)

    def join(self, phase, event, policy, fresh=None):
        session = event['session']
        self.begin('authenticate', session, policy, policyVersion=event['version'])
        reply = self.radius.join(session, policy)
        self.record('authentication', session=session, **reply)
        self.read(phase, event, fresh=fresh)

    def apply(self, approval, event, phase, fault=None):
        a = approval['approval']
        assert a['scope'] == 'active_session' and a['port'] == 'Port 8'
        assert a['session'] == self.radius.session and a['device'] == 'PR-01'
        assert a['version'] == event['version'] and event['time'] < a['until']
        self.approved_session = a['session']
        self.prior = self.switch.read('precondition')
        assert self.prior == a['previous'] and self.prior != a['target']
        self.change(phase, event, a['target'], fault)

    def change(self, phase, event, target, fault=None):
        restoring = target == self.prior
        session = self.radius.session
        assert session == self.approved_session == event['session']
        assert self.switch.read('pre-write') == (GRANT if restoring else self.prior)
        self.begin('restore' if restoring else 'assign', session, target, previous=GRANT if restoring else self.prior)
        result = self.radius.change(session, target, fault)
        self.record('authorization', session=session, **result)
        expected = {'lose-ack': 'unknown', 'reject-restore': 'CoA-NAK', None: 'CoA-ACK'}
        assert result['result'] == expected[fault]
        if fault:
            self.record('suspended', reason='rollback_failed' if restoring else 'unknown_outcome')
            try:
                self.begin('blocked', session, target)
            except RuntimeError:
                pass
            else:
                raise AssertionError('Second write allowed before reconciliation')
        self.read(phase, event)

    def exercise(self, states, recovery):
        self.join('review', states['review'], FALLBACK)
        self.apply(states['approved'], states['active'], 'active')
        self.change('restored', states['restored'], self.prior)

        # A second approval exercises both faults on the same attachment.
        self.apply(recovery['approved'], recovery['active'], 'lost-reply', 'lose-ack')
        self.change('rollback-alert', recovery['retry'], self.prior, 'reject-restore')
        self.record('lab-operator-retry', session=self.radius.session)
        self.change('recovered', recovery['restored'], self.prior)

        a = states['armed']['approval']
        assert a['scope'] == 'one_join' and a['session'] == self.radius.session
        assert states['joined']['time'] < a['until'] and states['joined']['version'] == a['version']
        assert self.switch.read('prior-to-join') == a['previous']
        self.join('joined', states['joined'], a['target'], 52)

        # Inject an obsolete request directly at the emulated NAS. It has the
        # same port, station and username. Only the session id is different.
        self.begin('negative-test', a['session'], self.prior)
        result = self.radius.change(a['session'], self.prior)
        assert result['result'] == 'CoA-NAK'
        self.record('stale-session-rejected', session=a['session'], **result)
        self.read('stale-session', states['joined'])

        withdrawn = states['withdrawn']
        assert not withdrawn['policy'] and withdrawn['version'] > a['version']
        self.record('withdraw', policyVersion=withdrawn['version'])
        self.read('withdrawn', withdrawn)
        self.join('complete', states['complete'], FALLBACK, 53)
        assert self.switch.read('final') == self.switch.initial and self.pending is None


def run(name, fixture):
    root = Path('build/controller-lab') / name
    root.mkdir(parents=True, exist_ok=True)
    # A failed run must never leave a previous successful report alongside
    # its incomplete journal.
    for artifact in ('results.json', 'plan.json', 'services.pcap', 'rules.json'):
        (root/artifact).unlink(missing_ok=True)
    plan = compile_profile(name, fixture)
    states = {row['stage']: row for row in traffic.fixture()['events']}
    trace = subprocess.check_output(['build/analyze', 'sample/admission.pcap'])
    recovery = json.loads(subprocess.check_output(['build/admission-driver', '--recovery'], input=trace))
    with TemporaryDirectory(dir='build') as tmp, (root/'journal.jsonl').open('w') as log:
        path = Path(tmp).resolve()
        with Switch(path).running() as switch:
            radius = LabRadius(path, plan, switch, fixture)
            run = Scenario(radius, log)
            run.record('profile', profile=name, revision=plan['revision'], sha256=plan['sha256'])
            traffic.start(tmp, switch)
            try:
                run.exercise(states, {row['stage']: row for row in recovery['events']})
                save(root/'rules.json', switch.history)
            finally:
                traffic.stop()
    events = traffic.verify(root)
    trials = traffic.records
    assert len(trials) == 40
    assert sum(t['decision'] == 'forward' for t in trials) == 16
    assert all(t['switch']['after'] == t['switch']['before'] + 1 for t in trials)
    assert len([t for t in trials if t['attachment'] == traffic.CONTROL and 'ackFrame' in t]) == 10
    assert len([t for t in trials if t['attachment'] == traffic.GUEST and 'ackFrame' not in t]) == 10
    save(root/'plan.json', plan)
    save(root/'results.json', dict(mode='private-ovs', siteEnforcement=False, hardwareVerified=False,
                                   profile=name, revision=plan['revision'], frames=len(events),
                                   transactions=run.events, trials=trials))
    print(f'PASS  {name} · {len(events)} frames · 40 checks · 16 replies · 24 counted drops')
    print('PASS  Active change, restore, lost ACK, rejected restore, verified retry, fresh join, '
          'stale session, withdrawal and reconnect')


if __name__ == '__main__':
    fixtures = json.loads(Path('lab/controllers.json').read_text())
    if len(sys.argv) == 1:
        report = Path('build/controller-lab/Replay.html')
        report.unlink(missing_ok=True)
        for name in fixtures:
            subprocess.run([sys.executable, __file__, name], check=True)
    else:
        run(sys.argv[1], fixtures[sys.argv[1]])
