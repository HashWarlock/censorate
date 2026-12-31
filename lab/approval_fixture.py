"""Pipe bridge to a disposable NAS, Open vSwitch and the fixed HTTP clients."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from tempfile import TemporaryDirectory

from radius_fixture import LabRadius
from recovery import plan, PROVISIONED, save
from segmentation import Segment
from virtual_switch import FALLBACK, GRANT, QUARANTINE, Switch


def serve(root, test):
    nas, switch = test.radius, test.switch
    if sys.argv[2] in ('identity', 'readback'):
        assert switch.read('before-identity') == FALLBACK
        started = int(time.time())
        print(json.dumps(dict(state=FALLBACK, start=started)), flush=True)
        # Only the private supervisor can admit the one fixed EAP session.
        assert json.loads(sys.stdin.readline()) == dict(kind='admit', session='LAB-01', role='printer-filter')
        nas.session = 'LAB-01'
        switch.write_printer(GRANT)
        if sys.argv[2] == 'readback':
            # Bind the session on admission. The role is only in OpenFlow.
            switch._db('set', 'Interface', 'port8', 'external_ids:session=LAB-01',
                       f'external_ids:start={started}', 'external_ids:station=02:00:00:00:00:11',
                       'external_ids:segment=30')
        join = dict(state=switch.read('admitted'))
    else:
        join = nas.join('LAB-01', GRANT)
        started = int(time.time())
    nas.role = GRANT
    consumed = set()
    print(json.dumps(join), flush=True)
    for line in sys.stdin:
        msg = json.loads(line)
        kind = msg['kind']
        if kind == 'read':
            row = dict(session=nas.session, start=started, accounting=nas.role, role=switch.read('readback'))
        elif kind == 'sample':
            row = test.relay(msg)
        elif kind == 'rejoin' and sys.argv[2] == 'identity':
            assert nas.session == 'LAB-01'
            nas.session = None
            switch.write_printer(FALLBACK)
            print(json.dumps(dict(state=switch.read('stopped'))), flush=True)
            request = json.loads(sys.stdin.readline())
            started = request['start']
            assert request == dict(kind='admit', session='LAB-02', role='printer-filter', start=started)
            assert 0 <= int(time.time()) - started < 10
            nas.session = 'LAB-02'
            switch.write_printer(GRANT)
            nas.role = GRANT
            row = dict(state=switch.read('readmitted'))
        elif kind == 'replace' and sys.argv[2] not in ('identity', 'readback'):
            row = nas.join('LAB-02', GRANT)
            started = int(time.time())
            nas.role = GRANT
        elif kind == 'change':
            change, fault = msg['change'], msg['fault']
            if sys.argv[2] == 'readback':
                assert fault in (None, 'ack-no-apply', 'ack-drift')
            else:
                assert fault in (None, 'lose-ack', 'lose-request', 'reject-restore')
            assert change['to'] in (GRANT, QUARANTINE)
            # Reject a replay even if rollback has returned the original role.
            if change['id'] in consumed:
                row = dict(result='duplicate_refused')
            else:
                consumed.add(change['id'])
                row = nas.change(nas.session, change['to'], fault, approved=change)
        else:
            raise ValueError('Unsupported fixture operation')
        print(json.dumps(row), flush=True)
    save(root/'rules.json', switch.history)
    test.service.stdin.write('{"kind":"stop"}\n')
    test.service.stdin.flush()


if __name__ == '__main__':
    os.umask(0o077)
    if not __debug__ or len(sys.argv) not in (3, 4) or sys.argv[2] not in ('restored', 'outage', 'identity', 'readback'):
        raise SystemExit('Use make approval-lab.')
    identity = sys.argv[2] in ('identity', 'readback')
    if identity and len(sys.argv) != 4:
        raise SystemExit('Use make identity-lab.')
    scenario = 'restored' if identity else sys.argv[2]
    root = Path(sys.argv[1]).resolve()
    assert root.parent.parent == Path('build/approval-lab').resolve()
    readback = sys.argv[2] == 'readback'
    with TemporaryDirectory(dir='build', prefix='readback-ovs-' if readback else 'tmp') as tmp:
        path = Path(tmp).resolve()
        if readback:
            (root/'observer-dir').write_text(path.name)
        with Switch(path, remediation=True, tcp=True, managed=len(sys.argv) == 4).running() as switch:
            radius = LabRadius(path, plan(), switch, dict(attribute='Filter-Id', provisioned=PROVISIONED))
            test = Segment('supervised', root, path, radius)
            ports = {n: s.fileno() for n, s in switch.ports.items()}
            with subprocess.Popen(['build/services', root, path, scenario, *sys.argv[3:]], pass_fds=tuple(ports.values()),
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as worker:
                test.service = worker
                assert test.relay(ports)['started']
                serve(root, test)
            assert worker.returncode == 0
