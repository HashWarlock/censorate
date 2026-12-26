#!/usr/bin/env python3
"""Censorate local launcher. Only dumpcap needs permission to read the device."""
import argparse
import json
import os
import re
import secrets
import signal
import struct
import subprocess
import threading
import time
import webbrowser
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from viewer.build import render

ROOT = Path(__file__).resolve().parent
SCOPES = {'all': '', 'tcp': 'tcp', 'udp': 'udp', 'dns': 'port 53', 'icmp': '(icmp or icmp6)'}
QUEUE_BYTES = 4 * 1024 * 1024
QUEUE_LIMIT = 8192
TIMEOUT = 20
NO_HELPER = ('Wireshark’s dumpcap was not found. Install Wireshark with packet capture support, '
             'then refresh the interface list. You can still open a PCAP.')
NO_DEVICE = ('No local network interfaces available. Check your capture permissions and '
             'Wireshark installation, then refresh.')
HINT = ('Check Wireshark capture permissions for your account. See the setup guide for '
        'Npcap on Windows, ChmodBPF on macOS or the wireshark group on Linux.')


def local_page():
    source = render(ROOT / 'sample/traffic.pcap', ROOT / 'sample/events.jsonl')
    def asset(name):
        return (ROOT / 'local' / name).read_text(encoding='utf-8')
    return (source.replace('PCAP terminal', 'Local capture')
            .replace("connect-src 'none'", "connect-src 'self'")
            .replace('</style>', asset('capture.css') + '</style>', 1)
            .replace('</header>', '</header>\n' + asset('controls.html'), 1)
            .replace('</body>', '<script id="stream" type="text/plain">' + asset('stream.js')
                     + '</script><script>' + asset('capture.js') + '</script></body>')
            .encode('utf-8'))


def find_dumpcap():
    if os.name == 'nt':
        candidates = [Path(os.environ[k]) / 'Wireshark/dumpcap.exe'
                      for k in ('ProgramFiles', 'ProgramW6432', 'ProgramFiles(x86)') if k in os.environ]
    else:
        candidates = [Path('/Applications/Wireshark.app/Contents/MacOS/dumpcap'),
                      Path('/usr/bin/dumpcap'), Path('/usr/sbin/dumpcap')]
    for path in candidates:
        if path.is_file():
            return str(path)
    # Ignore the working directory, including Windows' implicit current-directory lookup.
    for folder in os.get_exec_path():
        if not os.path.isabs(folder) or Path(folder).resolve() == Path.cwd():
            continue
        path = Path(folder) / ('dumpcap.exe' if os.name == 'nt' else 'dumpcap')
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
    raise ValueError(NO_HELPER)


def parse_devices(output):
    # Modern dumpcap -D -M returns JSON. Older builds return tab-delimited rows.
    try:
        entries = json.loads(output)
    except ValueError:
        entries = []
        for row in output.splitlines():
            match = re.match(r'^\s*\d+\.\s+([^\t ]+)(.*)$', row)
            if match:
                suffix = match[2].strip(' ()')
                label = suffix.split('\t')[0] if suffix else ''
                entries.append({match[1]: {'friendly_name': label}})
    devices = {}
    for item in entries:
        for name, info in item.items():
            if (not name or name.startswith(('-', '/', 'TCP@', 'rpcap:', '\\\\.\\pipe\\'))
                    or name.startswith(('usbmon', 'bluetooth-', 'dbus-'))
                    or name in ('nflog', 'nfqueue', 'any', 'pktap') or info.get('extcap')):
                continue
            alias = info.get('friendly_name') or info.get('vendor_description')
            label = f'{alias} ({name})' if alias and alias != name else name
            ip = next((v for v in info.get('addrs') or [] if '.' in v), None)
            if ip:
                label += '  ·  ' + ip
            devices[name] = label
    return devices


def list_devices():
    helper = find_dumpcap()
    def run(*args):
        return subprocess.run([helper, *args], timeout=8, stdin=subprocess.DEVNULL,
                              capture_output=True, encoding='utf-8', errors='replace')
    result = run('-D', '-M')
    if result.returncode:
        raise ValueError((result.stderr.strip()[-400:] or NO_DEVICE) + ' ' + HINT)
    devices = parse_devices(result.stdout)
    if not devices:
        raise ValueError(NO_DEVICE)
    version = re.search(r'(\d+)\.(\d+)', run('-v').stdout)
    new_format = version and tuple(map(int, version.groups())) >= (4, 4)
    fmt = ['-F', 'pcap'] if new_format else ['-P']
    return helper, fmt, devices


def command(helper, fmt, name, scope, port=None):
    # Avoid a feedback loop when the selected adapter is loopback.
    filters = [SCOPES[scope]]
    if port is not None:
        filters.append(f'not (host 127.0.0.1 and tcp port {port})')
    expression = ' and '.join(f for f in filters if f)
    options = ['-f', expression] if expression else []
    return [helper, '-i', name, '-p', '-q', *fmt, '-s', '65535', *options, '-w', '-']


class Capture:
    """Consume classic PCAP in one thread. Keep whole records and bound memory."""
    def __init__(self, argv):
        self.key = secrets.token_urlsafe(24)
        self.changed = threading.Condition()
        self.last_poll = time.monotonic()
        self.queue = deque()
        self.size = self.dropped = 0
        self.header = b''
        self.error = self.diagnostic = ''
        self.done = self.stopping = False
        self.proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE)
        self.errors = threading.Thread(target=self.read_errors, daemon=True)
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.errors.start()
        self.reader.start()

    def read_errors(self):
        with self.proc.stderr as error:
            for chunk in iter(lambda: error.read1(2048), b''):
                self.diagnostic = (self.diagnostic + chunk.decode('utf-8', 'replace'))[-2048:]

    def read(self):
        try:
            with self.proc.stdout as pipe:
                header = pipe.read(24)
                if len(header) != 24:
                    raise ValueError('Capture did not start.')
                magic = header[:4].hex()
                if magic not in ('d4c3b2a1', '4d3cb2a1', 'a1b2c3d4', 'a1b23c4d'):
                    raise ValueError('Expected classic PCAP. Check the dumpcap version.')
                order = '<' if magic in ('d4c3b2a1', '4d3cb2a1') else '>'
                link = struct.unpack_from(order+'I', header, 20)[0] & 65535
                if link not in (0, 1, 101, 108, 113, 228, 229, 276):
                    raise ValueError(f'Unsupported link type {link}. Choose Ethernet, Wi-Fi, loopback or IP.')
                self.header = header
                while record := pipe.read(16):
                    if len(record) != 16:
                        raise ValueError('Incomplete record header.')
                    n, wire = struct.unpack_from(order+'II', record, 8)
                    if n > 262144 or n > wire:
                        raise ValueError('Invalid packet length.')
                    payload = pipe.read(n)
                    if len(payload) != n:
                        raise ValueError('Incomplete captured packet.')
                    with self.changed:
                        while self.size + 16 + n > QUEUE_BYTES or len(self.queue) >= QUEUE_LIMIT:
                            self.size -= len(self.queue.popleft())
                            self.dropped += 1
                        self.queue.append(record + payload)
                        self.size += 16 + n
                        self.changed.notify()
        except (OSError, ValueError) as e:
            self.error = str(e)
        finally:
            if self.proc.poll() is None:
                try:
                    self.proc.wait(timeout=0.35)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
            code = self.proc.wait()
            self.errors.join(1)
            with self.changed:
                if self.stopping:
                    self.error = ''
                elif code or self.error:
                    msg = ' '.join(self.diagnostic.split())[-400:]
                    self.error = ' '.join([self.error or 'Capture failed.', msg, HINT if not self.header else '']).strip()
                self.done = True
                self.changed.notify_all()

    def next(self):
        # Short polling window also doubles as a heartbeat on a quiet interface.
        with self.changed:
            self.last_poll = time.monotonic()
            self.changed.wait_for(lambda: self.queue or self.done, timeout=0.7)
            if not self.queue:
                if self.done and self.error:
                    raise ValueError(self.error)
                return (204 if self.done else 202), b'', self.dropped
            # Coalesce short bursts before returning across the loopback socket.
            self.changed.wait_for(lambda: self.done or self.size >= 512*1024 or len(self.queue) >= 1024, timeout=0.06)
            chunks = [self.header]
            size = 0
            while self.queue and size < 512*1024 and len(chunks) <= 1024:
                chunks.append(self.queue.popleft())
                size += len(chunks[-1])
            self.size -= size
            return 200, b''.join(chunks), self.dropped

    def shutdown(self):
        if self.done:
            return
        self.stopping = True
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.reader.join(3)


class Censorate(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        self.page = local_page()
        self.key = secrets.token_urlsafe(32)
        self.lock = threading.RLock()
        self.active = None
        self.closing = False
        self.adapters = {}
        super().__init__(('127.0.0.1', 0), Handler)
        self.host = f'127.0.0.1:{self.server_port}'
        self.origin = 'http://' + self.host

    def scan(self):
        helper, fmt, devices = list_devices()
        adapters = {secrets.token_hex(12): (helper, fmt, name, label) for name, label in devices.items()}
        with self.lock:
            self.adapters = adapters
        return [{'id': key, 'label': item[3]} for key, item in adapters.items()]

    def start(self, device, scope):
        with self.lock:
            if self.closing or device not in self.adapters or scope not in SCOPES:
                raise ValueError('Choose an interface and a capture filter. Refresh if the list has changed.')
            if self.active and not self.active.done:
                raise ValueError('Capture is already running. Stop it in the original tab first.')
            helper, fmt, name, label = self.adapters[device]
            self.active = Capture(command(helper, fmt, name, scope, self.server_port))
            return {'session': self.active.key, 'name': label}

    def service_actions(self):
        with self.lock:
            if self.active and time.monotonic() - self.active.last_poll > TIMEOUT:
                self.active.shutdown()
                self.active = None

    def server_close(self):
        with self.lock:
            self.closing = True
            if self.active:
                self.active.shutdown()
                self.active = None
        super().server_close()


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    timeout = 12

    def log_message(self, *args):
        pass

    def send(self, status, payload=b'', content='application/json', dropped=0):
        if not isinstance(payload, bytes):
            payload = json.dumps(payload).encode()
        self.send_response(status)
        if status != 204:
            self.send_header('Content-Length', str(len(payload)))
        self.send_header('Content-Type', content)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "frame-ancestors 'none'")
        self.send_header('Cross-Origin-Resource-Policy', 'same-origin')
        self.send_header('X-Censorate-Dropped', str(dropped))
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    def do_GET(self):
        if self.headers.get('Host') != self.server.host or self.path != '/':
            return self.send(404)
        self.send(200, self.server.page, 'text/html; charset=utf-8')

    def do_POST(self):
        app = self.server
        if self.headers.get('Content-Length', '0') != '0' or self.headers.get('Transfer-Encoding'):
            self.close_connection = True
            return self.send(400)
        if (self.headers.get('Host') != app.host or self.headers.get('Origin') != app.origin
                or not secrets.compare_digest(self.headers.get('X-Censorate-Key', '').encode(), app.key.encode())):
            return self.send(403, {'error': 'Open the private link printed by the local launcher.'})
        try:
            if self.path == '/interfaces':
                return self.send(200, app.scan())
            if self.path == '/start':
                return self.send(200, app.start(self.headers.get('X-Censorate-Device'), self.headers.get('X-Censorate-Scope')))
            session = app.active
            if not session or self.headers.get('X-Censorate-Session') != session.key:
                return self.send(409, {'error': 'This capture has ended. Start a new capture.'})
            if self.path == '/stop':
                session.shutdown()
                return self.send(204)
            if self.path == '/next':
                status, body, dropped = session.next()
                return self.send(status, body, 'application/vnd.tcpdump.pcap', dropped)
            self.send(404)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            self.send(400, {'error': str(exc)})


def main():
    cli = argparse.ArgumentParser(description='Run Censorate on this computer only.')
    cli.add_argument('--no-browser', action='store_true', help='Print the private link without opening it.')
    args = cli.parse_args()
    def interrupt(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupt)
    with Censorate() as app:
        url = app.origin + '/#' + app.key
        print('Open this private local link in your browser\n' + url, flush=True)
        print('Select an interface and start capture in the viewer. Ctrl+C stops the app.', flush=True)
        if not args.no_browser:
            threading.Thread(target=webbrowser.open, args=(url,), daemon=True).start()
        try:
            app.serve_forever()
        except KeyboardInterrupt:
            print('\nStopping Censorate.')


if __name__ == '__main__':
    main()
