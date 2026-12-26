"""One live lwIP capture and a native streaming decoder. Never reads a saved PCAP."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[1]


def generate(on_packet, on_end, cancel):
    # Each invocation gets two new independent stacks and an ephemeral test cert.
    command = [sys.executable, '-u', 'lab/traffic.py', '--present']
    procs = []
    timeout = threading.Timer(70, cancel.set)
    timeout.daemon = True
    timeout.start()
    def interrupt():
        cancel.wait()
        for proc in procs:
            if proc.poll() is None:
                proc.kill()
    threading.Thread(target=interrupt, daemon=True).start()
    try:
        hosts = subprocess.Popen(command,cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        procs.append(hosts)
        decoder = subprocess.Popen(['build/analyze','-'], cwd=ROOT,stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        procs.append(decoder)
        header = hosts.stdout.read(24)
        if len(header)!=24:
            raise ValueError('Host initialization failed')
        decoder.stdin.write(header)
        number = 0
        while not cancel.is_set():
            record = hosts.stdout.read(16)
            if not record:
                break
            size = struct.unpack_from('<I', record, 8)[0]
            if not 0<size<=1600:
                raise ValueError('Link frame has invalid length')
            frame = hosts.stdout.read(size)
            if len(frame)!=size:
                raise ValueError('Short frame on link')
            started=time.perf_counter_ns()
            decoder.stdin.write(record+frame)
            decoder.stdin.flush()
            message=decoder.stdout.readline()
            elapsed=(time.perf_counter_ns()-started)/1000000
            event=json.loads(message)
            number+=1
            if event['id']!=number or event['size']!=size:
                raise ValueError('Out-of-sync decoder')
            event.update(hex=frame.hex(),decode_ms=round(elapsed,3))
            on_packet(event,(header if number==1 else b'')+record+frame)
        decoder.stdin.close()
        client_log=hosts.stderr.read().decode()
        if hosts.wait() or decoder.wait() or number==0:
            raise RuntimeError('Lab error: '+client_log[-500:])
        if cancel.is_set():
            raise RuntimeError('Capture interrupted')
        on_end(client_log)
    finally:
        timeout.cancel()
        cancel.set()
        for proc in procs:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            for pipe in (proc.stdout,proc.stdin,proc.stderr):
                if pipe:
                    pipe.close()


if __name__=='__main__':
    # Standalone end-to-end smoke run. No web server needed.
    with open(ROOT/'build/live-test.pcap','wb') as out:
        def write(row,data):
            out.write(data)
            print(row['id'],row['op'],row['evidence'],flush=True)
        generate(write,print,threading.Event())
