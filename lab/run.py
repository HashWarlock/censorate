"""Live tee from virtual wire into the analyzer, recording both sides."""
import json
import os
from pathlib import Path
import statistics
import struct
import subprocess
import sys
import threading
import time

out = Path('sample')
out.mkdir(exist_ok=True)
analyzer = os.getenv('ANALYZER', 'build/analyze')
with (out / 'clients.log').open('w') as log:
    child = subprocess.Popen([sys.executable, 'lab/traffic.py'], stdout=subprocess.PIPE, stderr=log)
    decoder = subprocess.Popen([analyzer, '-'], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    sent, received, events = [], [], []

    def receive():
        with (out / 'events.jsonl').open('wb') as file:
            for line in decoder.stdout:
                received.append(time.perf_counter_ns())
                events.append(json.loads(line))
                file.write(line)

    reader = threading.Thread(target=receive)
    reader.start()
    with (out / 'traffic.pcap').open('wb') as trace:
        def transfer(data):
            trace.write(data)
            decoder.stdin.write(data)
            decoder.stdin.flush()
        transfer(child.stdout.read(24))
        while header := child.stdout.read(16):
            n = struct.unpack_from('<I', header, 8)[0]
            data = child.stdout.read(n)
            sent.append(time.perf_counter_ns())
            transfer(header + data)
    last = time.perf_counter_ns()
    decoder.stdin.close()
    reader.join()
    if child.wait() or decoder.wait() or len(events) != len(sent) or not events:
        raise SystemExit('Check sample/clients.log and decoder output')

latency = sorted((r-s)/1e6 for s, r in zip(sent, received))
metrics = dict(analyzer=analyzer, packets=len(events), captured_bytes=sum(e['size'] for e in events),
               span_ms=(events[-1]['us']-events[0]['us'])/1e3,
               events_before_eof=sum(r < last for r in received),
               median_pipe_ms=round(statistics.median(latency),3),
               p95_pipe_ms=round(latency[int(.95*len(latency))],3))
print((out/'clients.log').read_text(), json.dumps(metrics,indent=2))
assert metrics['events_before_eof'] > 0, 'Analyzer did not stream before EOF'
(out/'run.json').write_text(json.dumps(metrics,indent=2)+'\n')
