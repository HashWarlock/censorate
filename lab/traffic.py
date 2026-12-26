"""Generate a PCAP on stdout from two actual lwIP hosts joined by a virtual wire."""
import ctypes as c
import errno
import os
import queue
import secrets
import shutil
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

# Presentation delays are in the applications, before the next request or
# reply. Captured frames always go straight to stdout and the peer stack.
presenting = '--present' in sys.argv
txid = 1000 + secrets.randbelow(64000) if presenting else 101
def dwell(seconds):
    if presenting:
        time.sleep(seconds)


wire = queue.Queue()
tx = c.CFUNCTYPE(None, c.c_void_p, c.c_int)
callbacks = []
hosts = []
now = time.monotonic_ns
start = now()
epoch = time.time_ns()


def capture():
    while True:
        msg = wire.get()
        if msg is None:
            return
        index, data = msg
        time.sleep(0.035 if presenting else 0.004)  # short, deliberate per-frame delay
        us = (epoch + now() - start) // 1000
        hdr = struct.pack('<IIII', us // 1000000, us % 1000000, len(data), len(data))
        sys.stdout.buffer.write(hdr + data)
        sys.stdout.buffer.flush()
        if hosts[1 - index].deliver(data, len(data)):
            raise RuntimeError("Frame dropped by virtual interface")


def check(n):
    if n < 0:
        raise OSError(c.get_errno(), os.strerror(c.get_errno()))
    return n


def open_socket(host, port, server=False, udp=False):
    fd = check(host.open_fd(int(udp)))
    try:
        check(host.address_fd(fd, port, int(server)))
        return fd
    except Exception:
        host.lwip_close(fd)
        raise


def send(host, fd, data):
    if check(host.lwip_send(fd, data, len(data), 0)) != len(data):
        raise RuntimeError("Short write")


def recv(host, fd):
    buf = c.create_string_buffer(8192)
    n = check(host.receive_data(fd, buf, len(buf)))
    return buf.raw[:n]


def dns(name, ident, missing=False):
    listener = open_socket(server, 53, True, True)
    sock = open_socket(client, 53, False, True)
    question = b''.join(bytes([len(s)]) + s.encode() for s in name.split('.')) + b'\0\0\1\0\1'
    query = struct.pack('!6H', ident, 0x0100, 1, 0, 0, 0) + question
    send(client, sock, query)
    assert recv(server, listener) == query
    response = struct.pack('!6H', ident, 0x8183 if missing else 0x8180, 1, int(not missing), 0, 0) + question
    if not missing:
        response += bytes.fromhex('c00c 0001 0001 0000003c 0004 c0000214')
    dwell(2.65)
    check(server.reply_dns(listener, response, len(response)))
    assert recv(client, sock) == response
    client.lwip_close(sock)
    server.lwip_close(listener)
    print('DNS', name, 'NXDOMAIN' if missing else '192.0.2.20', file=sys.stderr)


class TLS:
    def __init__(self, context, host, fd):
        self.host, self.fd = host, fd
        self.rx, self.tx = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.bio = context.wrap_bio(self.rx, self.tx, server_side=host == server,
                                    server_hostname=None if host == server else "api.example.test")
        self.run(self.bio.do_handshake)

    def flush(self):
        if self.tx.pending:
            send(self.host, self.fd, self.tx.read())

    def run(self, fn, *args):
        while True:
            try:
                result = fn(*args)
                self.flush()
                return result
            except ssl.SSLWantReadError:
                self.flush()
                data = recv(self.host, self.fd)
                if not data:
                    raise EOFError()
                self.rx.write(data)

    def write(self, data):
        return self.run(self.bio.write, data)

    def read(self):
        return self.run(self.bio.read, 4096)


def http(path, status, secure=False, listener=None):
    port = 443 if secure else 80
    if listener is None:
        listener = open_socket(server, port, True)
        check(server.lwip_listen(listener, 1))
    request = f'GET {path} HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n'.encode()
    if presenting:
        request = request[:-2] + f'X-Lab-Run: {txid}\r\n\r\n'.encode()
    response = f'HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK'.encode()

    def serve():
        fd = check(server.lwip_accept(listener, None, None))
        try:
            if secure:
                stream = TLS(server_ctx, server, fd)
                assert stream.read() == request
                stream.write(response)
                stream.run(stream.bio.unwrap)
            else:
                assert recv(server, fd) == request
                dwell(2.7)
                send(server, fd, response)
        finally:
            server.lwip_close(fd)
    worker = threading.Thread(target=serve)
    worker.start()
    fd = open_socket(client, port)
    if secure:
        stream = TLS(client_ctx, client, fd)
        dwell(2.7)
        stream.write(request)
        assert stream.read() == response
        stream.run(stream.bio.unwrap)
    else:
        if path == '/health':
            dwell(2.65)
        assert recv_after_send(fd, request) == response
    client.lwip_close(fd)
    worker.join()
    if secure:
        server.lwip_close(listener)
    print('HTTPS' if secure else 'HTTP', path, status, file=sys.stderr)
    time.sleep(.06)


def recv_after_send(fd, request):
    send(client, fd, request)
    return recv(client, fd)


with tempfile.TemporaryDirectory(dir="build") as tmp:
    key, cert = tmp + '/key.pem', tmp + '/cert.pem'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
                    'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1', '-keyout', key,
                    '-out', cert, '-subj', '/CN=api.example.test', '-addext',
                    'subjectAltName=DNS:api.example.test'], check=True, stderr=subprocess.PIPE)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert, key)
    server_ctx.num_tickets = 0
    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.load_verify_locations(cert)
    client_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    for index, last in enumerate((10, 20)):
        image = shutil.copyfile('build/host.so', f'{tmp}/host{index}.so')
        hosts.append(c.CDLL(image, use_errno=True))
        callbacks.append(tx(lambda buf, n, i=index: wire.put((i, c.string_at(buf, n)))))
        hosts[-1].start_host(last, callbacks[-1])
    client, server = hosts
    sys.stdout.buffer.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    link = threading.Thread(target=capture, daemon=True)
    link.start()
    dwell(1.4)
    dns('api.example.test', txid)
    dwell(3.3)
    web = open_socket(server, 80, True)
    check(server.lwip_listen(web, 1))
    http("/health", "200 OK", listener=web)
    dwell(3.7)
    http("/missing", "404 Not Found", listener=web)
    server.lwip_close(web)
    dwell(4.1)
    http('/private', '200 OK', True)
    dwell(3.7)
    dns('absent.example.test', txid + 1, True)
    dwell(3.9)
    try:
        open_socket(client, 9000)
        raise AssertionError('Unexpected listener')
    except (ConnectionResetError, ConnectionRefusedError) as err:
        assert err.errno in (errno.ECONNREFUSED, errno.ECONNRESET)
        print('TCP 9000 refused', file=sys.stderr)
    if presenting:
        dwell(2.8)
    else:
        listener = open_socket(server, 443, True, True)
        sock = open_socket(client, 443, False, True)
        send(client, sock, b'unknown-test-datagram')
        assert recv(server, listener) == b'unknown-test-datagram'
        print('UDP 443 opaque test', file=sys.stderr)
        client.lwip_close(sock)
        server.lwip_close(listener)
    time.sleep(.15)
    wire.put(None)
    link.join()
