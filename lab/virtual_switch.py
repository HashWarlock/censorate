"""Private OVS test datapath. All endpoints use length-prefixed Ethernet over
Unix sockets. No system database, kernel bridge, host NIC or remote controller.
"""
from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import re
import select
import socket
import struct
import subprocess
import time

from admission import SERVER, PRINTER, GUEST, CONTROL, PRINT, FINANCE, REMEDIATION

PORT = {PRINTER: 8, GUEST: 9, SERVER: 20, CONTROL: 10}
CHECKS = {(PRINTER, PRINT): 101, (PRINTER, FINANCE): 102,
          (GUEST, PRINT): 103, (CONTROL, FINANCE): 104}
ALLOW = 'output:20'
FALLBACK = 'Onboarding'
GRANT = 'Print only'
QUARANTINE = 'Quarantine'


def match(station, service, protocol="udp"):
    return (f'priority=300,{protocol},in_port={PORT[station]},dl_src=02:00:00:00:00:{station:02x},'
            f'nw_dst=192.0.2.20,tp_dst={service}')


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def receive(sock):
    head = sock.recv(2, socket.MSG_WAITALL)
    assert len(head) == 2, 'Disconnected virtual port'
    size, = struct.unpack('!H', head)
    assert 14 <= size <= 1600
    frame = sock.recv(size, socket.MSG_WAITALL)
    assert len(frame) == size
    return frame


class Switch:
    def __init__(self, directory, *, remediation=False, tcp=False, managed=False):
        self.managed = managed
        self.protocol = 'tcp' if tcp else 'udp'
        self.checks = dict(CHECKS)
        if remediation:
            self.checks[PRINTER, REMEDIATION] = 105
        self.root = directory
        self.env = dict(os.environ, OVS_RUNDIR=str(directory), OVS_DBDIR=str(directory),
                        OVS_LOGDIR=str(directory), OVS_SYSCONFDIR=str(directory))
        self.ports = {}
        self.history = []
        self.observer = None

    def _run(self, *args):
        return subprocess.check_output(args, env=self.env, text=True, timeout=6).strip()

    def _db(self, *args):
        return self._run('ovs-vsctl', '--timeout=4', f'--db=unix:{self.root}/db.sock', *args)

    def _of(self, command, *args):
        flags = ['--strict'] if command == 'mod-flows' else []
        return self._run('ovs-ofctl', '-O', 'OpenFlow13', *flags, command,
                         f'unix:{self.root}/lab.mgmt', *args)

    def _start(self, stack, path, binary, *args):
        proc = subprocess.Popen([binary, '-vconsole:err', *args], env=self.env)
        stack.callback(stop, proc)
        deadline = time.monotonic() + 4
        while not (self.root/path).is_socket():
            if proc.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError('Unable to start private ' + binary)
            time.sleep(.01)

    @contextmanager
    def running(self):
        with ExitStack() as stack:
            db = self.root/'conf.db'
            schema = Path(os.environ.get('OVS_PKGDATADIR', '/usr/share/openvswitch'))/'vswitch.ovsschema'
            self._run('ovsdb-tool', 'create', db, schema)
            self._start(stack, 'db.sock', 'ovsdb-server', f'--remote=punix:{self.root}/db.sock',
                        f'--unixctl={self.root}/db.ctl', db)
            self._db('--no-wait', 'init')
            self._start(stack, 'switch.ctl', 'ovs-vswitchd', '--enable-dummy',
                        f'--unixctl={self.root}/switch.ctl', f'unix:{self.root}/db.sock')
            self._db('add-br', 'lab', '--', 'set', 'Bridge', 'lab', 'datapath_type=dummy',
                     'fail_mode=secure', 'protocols=OpenFlow13')
            for station, number in PORT.items():
                name = f'port{number}'
                self._db('add-port', 'lab', name, '--', 'set', 'Interface', name,
                         'type=dummy', f'ofport_request={number}',
                         f'options:pstream=punix:{self.root}/{name}')
                sock = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
                sock.settimeout(2)
                sock.connect(str(self.root/name))
                self.ports[station] = sock

            self._of('add-flow', 'priority=0,actions=drop')
            self._of('add-flow', 'priority=100,arp,actions=flood')
            for station in (PRINTER, GUEST, CONTROL):
                self._of('add-flow', f'priority=200,{self.protocol},in_port=20,dl_dst=02:00:00:00:00:{station:02x},'
                         f'actions=output:{PORT[station]}')
            for (station, service), cookie in self.checks.items():
                action = ALLOW if station == CONTROL else 'drop'
                self._of('add-flow', f'cookie={cookie},' + match(station, service, self.protocol) + ',actions=' + action)
            self.initial = self.read('initial')
            assert self.initial == FALLBACK
            yield self

    def rules(self):
        results = {}
        for line in self._of('dump-flows').splitlines():
            row = re.search(r'cookie=(0x[0-9a-f]+), .*?n_packets=(\d+), .*? (priority=.*) actions=(\S+)', line)
            if row:
                cookie = int(row[1], 16)
                if cookie:
                    assert cookie not in results
                    results[cookie] = (int(row[2]), row[3], row[4])
        assert set(results) == set(self.checks.values()), 'Missing or unexpected rule'
        for key, cookie in self.checks.items():
            assert results[cookie][1] == match(*key, self.protocol), results
        return results

    def read(self, phase):
        rules = self.rules()
        actions = {cookie: rule[2] for cookie, rule in rules.items()}
        assert (actions[102], actions[103], actions[104]) == ('drop', 'drop', ALLOW)
        # Read the effective pair of rules, independent of the RADIUS response.
        role = {('drop','drop'): FALLBACK, (ALLOW,'drop'): GRANT,
                ('drop',ALLOW): QUARANTINE}[actions[101],actions.get(105,'drop')]
        self.history.append(dict(phase=phase, role=role, actions=actions))
        return role

    def write_printer(self, role):
        if (PRINTER, REMEDIATION) in self.checks:
            assert role in (GRANT, FALLBACK, QUARANTINE)
            if self.observer:
                self.observer('start', role)
            # Close the old path first. An interruption can deny both, never open both.
            for service in ([REMEDIATION, PRINT] if role == GRANT else [PRINT, REMEDIATION]):
                cookie = self.checks[PRINTER, service]
                permit = (role,service) in ((GRANT,PRINT),(QUARANTINE,REMEDIATION))
                self._of('mod-flows', f'cookie={cookie}/-1,' + match(PRINTER,service, self.protocol) +
                         ',actions=' + (ALLOW if permit else 'drop'))
                if self.observer:
                    self.observer('opened' if permit else 'closed', role)
        else:
            action = {FALLBACK: 'drop', GRANT: ALLOW}[role]
            self._of('mod-flows', 'cookie=101/-1,' + match(PRINTER, PRINT, self.protocol) + ',actions=' + action)

    def transmit(self, station, data):
        """Read the actual egress frames. A denial requires a switch counter
        increase on the exact drop rule, even when the destination is silent.
        """
        check = None
        if data[12:14] == b'\x08\x06':
            expected = set(PORT) - {station}
        elif station == SERVER:
            expected = {data[5]}
        else:
            if self.managed and station == PRINTER and len(data) >= 54 and data[14] == 0x45 and data[23] == 6 and not (data[47] & 2):
                # The guest TCP stack retransmits if we stall a forwarded ACK
                # for a datapath statistics refresh. Require real egress for
                # every continuation. The adapter reconciles all frame counts
                # at the next SYN. Always wait for every SYN and every deny.
                expected = {SERVER}
            else:
                check = self.checks[station, int.from_bytes(data[36:38], 'big')]
                before, _, action = self.rules()[check]
                assert action in ('drop', ALLOW)
                expected = {SERVER} if action == ALLOW else set()
        self.ports[station].sendall(struct.pack('!H', len(data)) + data)
        if check:
            deadline = time.monotonic() + 3
            while True:
                count, _, after = self.rules()[check]
                assert after == action
                if count == before + 1:
                    break
                if count > before + 1 or time.monotonic() >= deadline:
                    raise RuntimeError('Unconfirmed packet counter on private switch')
                time.sleep(.01)

        actual = {}
        deadline = time.monotonic() + 2
        while True:
            waiting = len(actual) < len(expected)
            timeout = max(0, deadline - time.monotonic()) if waiting else (.01 if not expected else 0)
            ready, _, _ = select.select(list(self.ports.values()), [], [], timeout)
            if not ready:
                break
            for target, sock in self.ports.items():
                if sock in ready:
                    assert target not in actual
                    frame = receive(sock)
                    assert frame[:len(data)] == data and not any(frame[len(data):])
                    actual[target] = frame
        assert set(actual) == expected, (station, expected, set(actual))
        detail = dict(cookie=check, before=before, after=count, action=action) if check else {}
        return actual, detail
