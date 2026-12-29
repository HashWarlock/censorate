"""Connect the native application checks to the existing isolated test network."""
from contextlib import contextmanager, ExitStack
import ctypes
import errno
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
from tempfile import TemporaryDirectory, mkdtemp
import time

import admission as wire
from compatibility import packet_rows
from radius_fixture import LabRadius
from recovery import Run, plan, PROVISIONED, save, sync_directory
from virtual_switch import GRANT, QUARANTINE, Switch

ROOT = Path('build/segmentation-lab')


@contextmanager
def socket(stack):
    fd = stack.open_fd(0)
    assert fd >= 0
    try:
        assert stack.nonblocking(fd) == 0
        yield fd
    finally:
        assert stack.lwip_close(fd) == 0


def receive(stack, fd, size):
    data = bytearray()
    buf = ctypes.create_string_buffer(1024)

    def complete():
        n = stack.receive_data(fd, buf, len(buf))
        if n < 0:
            assert ctypes.get_errno() in (errno.EAGAIN, errno.EWOULDBLOCK)
            return False
        assert n and len(data) + n <= size
        data.extend(buf.raw[:n])
        return len(data) == size

    wire.pump(complete)
    return data.decode('ascii')


def drain():
    # Complete FIN/ACKs before attributing the next SYN to a service trial.
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        try:
            wire.packet(*wire.WIRE.get(timeout=.06))
        except queue.Empty:
            return
    raise RuntimeError('Virtual wire did not settle.')


class Segment(Run):
    approval = None

    def app(self, kind, **fields):
        self.service.stdin.write(json.dumps(dict(kind=kind, **fields)) + '\n')
        self.service.stdin.flush()
        line = self.service.stdout.readline()
        if not line:
            raise RuntimeError('Inconclusive application evidence. Stop the exercise.')
        return json.loads(line)

    def transfer(self, station, port, request):
        client, server = wire.endpoints[station], wire.server
        start = len(wire.records)
        listener = self.listeners[port]
        with socket(client) as fd:
            assert client.address_fd(fd, port, 0) == -1 and ctypes.get_errno() == errno.EINPROGRESS
            wire.pump(lambda: len(wire.records) > start)
            syn = wire.records[start]
            assert syn['service'] == port and syn['attachment'] == station
            if syn['decision'] == 'drop':
                assert server.lwip_accept(listener, None, None) < 0
                assert ctypes.get_errno() in (errno.EAGAIN, errno.EWOULDBLOCK)
                return syn, ''
            peer = -1

            def accepted():
                nonlocal peer
                peer = server.lwip_accept(listener, None, None)
                return peer >= 0

            wire.pump(accepted)
            try:
                assert server.nonblocking(peer) == 0
                assert client.lwip_send(fd, request.encode(), len(request), 0) == len(request)
                data = receive(server, peer, len(request))
                reply = self.app('serve', port=port, bytes=data)
                assert server.lwip_send(peer, reply.encode(), len(reply), 0) == len(reply)
                return syn, receive(client, fd, len(reply))
            finally:
                assert server.lwip_close(peer) == 0

    def evidence(self, step, read_only=False):
        if read_only:
            return super().evidence(step, True)
        role = self.switch.read(step)
        binding = self.identity()
        wire.roles[wire.PRINTER] = role
        trials = []
        for job in self.app('requests'):
            syn, received = self.transfer(**job)
            drain()
            trials.append(dict(counter=syn['switch'], syn=syn['frame'], received=received))
        # Decode before the worker can authorize a change. Only the five
        # newly observed flows may support this particular checkpoint.
        wire.capture(self.root)
        self.packets = packet_rows(self.root/'services.pcap', self.root/'events.jsonl')
        for t in trials:
            t['syn'] = self.packets[t['syn']-1]
            flow = [p for p in self.packets if p['flow'] == t['syn']['flow']]
            t['segments'] = len(flow)
            t['http'] = [p for p in flow if p['op'].startswith('HTTP_')]
        assert binding == self.identity() and role == self.switch.read(step+'-after')
        check = self.app('check', binding=binding, role=role, trials=trials, approval=self.approval)
        self.phases.append(dict(role=role, rows=check['rows'], step=step))
        print('Verified', step, role, len(self.packets), 'frames so far', flush=True)
        return dict(binding=binding, role=role, probes=check['probes'])

    def exercise(self):
        self.phases = []
        join, initial = self.begin()
        assert self.dispatch('quarantine')['state'] == 'contained'
        assert self.switch.read('before-approval') == QUARANTINE
        # The lab operator is scripted. Require a distinct restore intent
        # after the POST, then independently read the receipt before dispatch.
        self.approval = dict(id=self.name+'-restore', actor=initial['actor'],
                             binding=initial['binding'], receipt='PR-01/LAB-01/fix-01')
        assert self.dispatch('restore')['state'] == 'restored'
        assert self.switch.read('final') == GRANT
        return join


def run():
    ROOT.mkdir(parents=True, exist_ok=True)
    root = Path(mkdtemp(prefix='run-', dir=ROOT))
    sync_directory(ROOT)
    print('Evidence directory', root, flush=True)
    with TemporaryDirectory(dir='build') as tmp:
        path = Path(tmp).resolve()
        with Switch(path, remediation=True, tcp=True).running() as switch:
            radius = LabRadius(path, plan(), switch, dict(attribute='Filter-Id', provisioned=PROVISIONED))
            test = Segment('segmentation', root, path, radius)
            wire.stations(tmp, switch)
            drain()
            with ExitStack() as sockets, subprocess.Popen(
                ['build/services'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
            ) as worker:
                test.service = worker
                test.listeners = {}
                for port in (wire.PRINT, wire.FINANCE, wire.REMEDIATION):
                    listener = sockets.enter_context(socket(wire.server))
                    assert wire.server.address_fd(listener, port, 1) == 0
                    assert wire.server.lwip_listen(listener, 1) == 0
                    test.listeners[port] = listener
                try:
                    join = test.exercise()
                finally:
                    test.stop()
            assert worker.returncode == 0
            save(root/'rules.json', switch.history)
    review = json.loads(subprocess.check_output(['build/censorate', 'controllers', 'recovery', root/'transaction.json']))
    assert review['state'] == 'restored' and not review['attention']
    assert [t['event'] for t in test.trace if 'event' in t] == review['events']
    checkpoints = [e for e in review['events'] if e['kind'] in ('intent','verify')]
    assert len(checkpoints) == len(test.phases) == 4
    for phase, event in zip(test.phases, checkpoints):
        assert phase['role'] == event['evidence']['role']
        assert event['evidence']['probes'] == [dict(**r['counter'], frame=r['syn'], reply=r.get('reply', 0))
                                               for r in phase['rows']]
    assert checkpoints[2]['id'] == test.approval['id'] and checkpoints[2]['actor'] == test.approval['actor']
    report = dict(schema='censorate.segmentation.v1', labOnly=True, siteEnforcement=False,
                  hardwareVerified=False, frames=len(test.packets), phases=test.phases, join=join,
                  dispatches=test.sent, approval=test.approval, journal=review['sha256'], state=review['state'])
    save(root/'result.json', report)
    html = subprocess.check_output(['build/censorate','viewer'], text=True)
    panel = Path('lab/segmentation.html').read_text()
    data = json.dumps(dict(report=report, rows=test.packets), separators=(',', ':')).replace('<', '\\u003c')
    assert panel.count('/* SESSION */') == html.count('</body>') == 1
    page = html.replace('</body>', panel.replace('/* SESSION */', data)+'</body>')
    (root/'Segmentation.html').write_text(page.replace('Censorate // PCAP terminal','Censorate // Service segmentation'))
    rows = [row for phase in test.phases for row in phase['rows']]
    replies = sum('reply' in row for row in rows)
    print(f'PASS  {len(rows)} checks · {replies} HTTP exchanges · {len(rows)-replies} confirmed drops ·',
          len(test.packets), 'frames')
    print('Offline review', root/'Segmentation.html', flush=True)
    if sys.argv[1:] == ['--test']:
        subprocess.run([sys.executable, 'tests/segmentation_browser.py', root], check=True)


if __name__ == '__main__':
    if sys.argv[1:] not in ([], ['--test']):
        raise SystemExit('Use make segmentation-lab or make segmentation-test.')
    os.umask(0o077)
    run()
