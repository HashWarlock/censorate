"""Loopback-only RADIUS exchange for the disposable switch. The real
FreeRADIUS server handles access requests. PyRAD emulates a NAS receiving CoA.
Never accept an external destination, credential or change request.
"""
from io import StringIO
import os
import re
import secrets
import socket
import subprocess
import time

from pyrad import dictionary, packet
from virtual_switch import FALLBACK, GRANT, stop

BASE_DICTIONARY = """ATTRIBUTE User-Name 1 string
ATTRIBUTE NAS-Port 5 integer
ATTRIBUTE Filter-Id 11 string
ATTRIBUTE Calling-Station-Id 31 string
ATTRIBUTE NAS-Identifier 32 string
ATTRIBUTE Acct-Session-Id 44 string
ATTRIBUTE Event-Timestamp 55 integer
ATTRIBUTE Message-Authenticator 80 octets
ATTRIBUTE Error-Cause 101 integer
"""


def vendor_dictionary(pen, code, attribute):
    return (f'VENDOR LabV{pen} {pen}\nBEGIN-VENDOR LabV{pen}\n'
            f'ATTRIBUTE {attribute} {code} string\nEND-VENDOR LabV{pen}\n')


PRINTER = '02:00:00:00:00:11'
GUEST = '02:00:00:00:00:22'
LOOPBACK = '127.0.0.1'


def binding(session):
    return {'NAS-Identifier': 'Lab-SW', 'User-Name': 'lab-printer',
            'Acct-Session-Id': session, 'NAS-Port': 8, 'Calling-Station-Id': PRINTER}


def request(values):
    return ''.join(f'{key} = "{val}"\n' for key, val in values.items()) + 'Message-Authenticator = 0x00\n'


class LabRadius:
    def __init__(self, root, plan, switch, fixture):
        self.root = root
        self.switch = switch
        self.plan = plan
        self.attribute = fixture['attribute']
        self.provisioned = fixture['provisioned']
        self.session = None
        self.shared = secrets.token_hex(30)
        self.password = secrets.token_hex(16)
        self.secret_file = root/'secret'
        self.secret_file.write_text(self.shared + '\n')
        nas_dict = BASE_DICTIONARY
        if 'enterprise' in fixture:
            nas_dict += vendor_dictionary(fixture['enterprise'], fixture['type'], self.attribute)
        self.dictionary = dictionary.Dictionary(StringIO(nas_dict))
        attr = plan['roleAttribute']
        alias = plan['mappings'][GRANT]['attribute']
        extra = vendor_dictionary(attr['enterprise'], attr['type'], alias) if alias.startswith('LabV') else ''
        (root/'dictionary').write_text(extra)
        self.config = ['-d', root, '-D', os.getenv('RAD_DICTIONARY', '/usr/share/freeradius')]
        assert self.plan['selectors'] == list(binding('LAB-01'))
        assert plan['labOnly'] and plan['driver'] == 'radius-role.v1'

    def client(self, port, mode, *, supervised=False):
        # Allow for a busy CI host during login. Keep single-shot CoA and
        # its intentional lost-ACK timeout unchanged.
        timeout = '3' if mode == 'auth' or supervised else ('15' if self.switch.observer else '1')
        return ['radclient', *self.config, '-S', self.secret_file, '-r', '1', '-t', timeout,
                '-x', *(['-b'] if mode == 'auth' else []), f'{LOOPBACK}:{port}', mode]

    def join(self, session, policy):
        # A new session always starts closed. One short-lived server per policy
        # revision keeps the exercise independent of any system AAA installation.
        self.switch.write_printer(FALLBACK)
        assert self.switch.read('before-' + session) == FALLBACK
        self.session = None
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((LOOPBACK, 0))
            port = sock.getsockname()[1]
        mapping = self.plan['mappings'][policy]
        modules = os.getenv('RAD_LIB', '/usr/lib/freeradius')
        (self.root/'radiusd.conf').write_text(f"""
name = radiusd
raddbdir = {self.root}
run_dir = {self.root}
logdir = {self.root}
libdir = {modules}
db_dir = {self.root}
pidfile = {self.root}/rad.pid
log {{
    destination = stdout
    auth = no
}}
security {{
    allow_core_dumps = no
    reject_delay = 0
}}
client loopback {{
    ipaddr = 127.0.0.1
    secret = {self.shared}
    require_message_authenticator = yes
}}
modules {{
    always reject {{
        rcode = reject
    }}
    pap {{
    }}
}}
server lab {{
    listen {{
        type = auth
        ipaddr = 127.0.0.1
        port = {port}
    }}
    authorize {{
        if (&User-Name != "lab-printer" || &NAS-Port != 8 || &NAS-Identifier != "Lab-SW" || &Calling-Station-Id != "{PRINTER}") {{
            reject
        }}
        update control {{
            Cleartext-Password := "{self.password}"
        }}
        update reply {{
            {mapping['attribute']} := "{mapping['value']}"
        }}
        pap
    }}
    authenticate {{
        Auth-Type PAP {{
            pap
        }}
    }}
}}
""")
        # Debug output can contain temporary credentials. Never export it.
        with (self.root/'server.log').open('w') as log:
            server = subprocess.Popen(['freeradius', '-ft', '-l', 'stdout', *self.config],
                                      stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 4
                while 'Ready to process requests' not in (self.root/'server.log').read_text():
                    if server.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError('Private FreeRADIUS server failed to start')
                    time.sleep(.02)
                for station in (GUEST, PRINTER):
                    values = binding(session)
                    values['Calling-Station-Id'] = station
                    values['User-Password'] = self.password
                    result = subprocess.run(self.client(port, 'auth'), input=request(values),
                                            text=True, capture_output=True, timeout=4)
                    received = result.stdout.partition('Received ')[2]
                    if not received:
                        raise RuntimeError(f'Inconclusive RADIUS login, no response recorded (exit {result.returncode}).')
                    if station == GUEST:
                        assert received.startswith('Access-Reject '), 'Unexpected guest login response.'
                        assert self.switch.read('guest-rejected') == FALLBACK
                        continue
                    assert result.returncode == 0 and received.startswith('Access-Accept ')
                    attrs = re.findall(r'^\s*([a-zA-Z0-9-]+) = "([^"]+)"', received, re.M)
                    assert len(attrs) == 1 and attrs[0][0] == mapping['attribute'], attrs
                    role = self.provisioned[attrs[0][1]]
                    self.session = session
                    self.switch.write_printer(role)
                    return dict(result='Access-Accept', attribute=self.attribute, value=attrs[0][1],
                                guest='Access-Reject')
            finally:
                stop(server)

    def _receive(self, data, fault):
        req = packet.CoAPacket(packet=data, dict=self.dictionary, secret=self.shared.encode())
        assert req.code == packet.CoARequest and req.VerifyCoARequest()
        assert req.verify_message_authenticator()
        expected = binding(self.session)
        assert set(req.keys()) == {*expected, 'Event-Timestamp', 'Message-Authenticator', self.attribute}
        assert all(len(req[key]) == 1 for key in req.keys())
        assert abs(int(time.time()) - req['Event-Timestamp'][0]) < 10
        reply = req.CreateReply()
        if any(req[key] != [val] for key, val in expected.items()):
            reply.code = packet.CoANAK
            reply['Error-Cause'] = 503  # session context not found
        elif fault == 'reject-restore':
            reply.code = packet.CoANAK
            reply['Error-Cause'] = 506  # resources unavailable
        elif fault != 'ack-no-apply':
            self.role = self.provisioned[req[self.attribute][0]]
            # Return the normal authenticated ACK but omit the switch write.
            # In the drift case only the accounting view advances.
            if fault != 'ack-drift':
                self.switch.write_printer(self.role)
        return reply.ReplyPacket()

    def change(self, session, target, fault=None, *, approved=None):
        mapping = self.plan['mappings'][target]
        values = binding(session)
        values['Event-Timestamp'] = int(time.time())
        values[mapping['attribute']] = mapping['value']
        if approved is not None:
            # The adapter supplies every selector and the mapped role. This
            # independent fixture checks them against its active session.
            if (approved['attributes'] != {**binding(self.session), self.attribute: mapping['value']}
                    or self.switch.read('dispatch') != approved['from'] or int(time.time()) >= approved['until']):
                raise RuntimeError('Stale or inconsistent lab dispatch.')
            values = dict(approved['attributes'], **{'Event-Timestamp': int(time.time())})
        # One datagram from our own client only. There is no standing listener.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((LOOPBACK, 0))
            sock.settimeout(3)
            supervised = approved is not None and fault not in ('lose-ack', 'lose-request')
            client = subprocess.Popen(self.client(sock.getsockname()[1], 'coa', supervised=supervised), text=True,
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                client.stdin.write(request(values))
                client.stdin.close()
                client.stdin = None
                data, source = sock.recvfrom(4096)
                assert source[0] == LOOPBACK
                if fault != 'lose-request':
                    reply = self._receive(data, fault)
                    if fault != 'lose-ack':
                        sock.sendto(reply, source)
                output, err = client.communicate(timeout=4)
                received = output.partition('Received ')[2]
                if fault in ('lose-ack', 'lose-request'):
                    assert client.returncode != 0 and not received and 'No reply' in output + err
                    outcome = 'unknown'
                elif received.startswith('CoA-NAK '):
                    outcome = 'CoA-NAK'
                else:
                    assert client.returncode == 0 and received.startswith('CoA-ACK ')
                    outcome = 'CoA-ACK'
                return dict(result=outcome, attribute=self.attribute, value=mapping['value'])
            finally:
                stop(client)
