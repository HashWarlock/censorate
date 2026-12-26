"""Warm-file microbenchmark. Includes JSON output and process startup, excludes capture."""
from pathlib import Path
import statistics
import subprocess
import time
import json
p=Path('sample/traffic.pcap').read_bytes()
many=Path('build/repeated.pcap')
n=1000
many.write_bytes(p[:24]+p[24:]*n)
programs=['build/analyze','build/portable']
timings={e: [] for e in programs}
for i in range(6):
    for exe in programs[::1 if i%2 else -1]:
        t=time.perf_counter()
        subprocess.run([exe,many],stdout=subprocess.DEVNULL,check=True)
        dt=time.perf_counter()-t
        if i: timings[exe].append(round(dt,5))
count=n*len(Path('sample/events.jsonl').read_bytes().splitlines())
result=dict(frames=count,seconds=timings,median_frames_per_sec={e:round(count/statistics.median(times)) for e,times in timings.items()})
print(json.dumps(result,indent=2))
Path('sample/benchmark.json').write_text(json.dumps(result,indent=2)+'\n')
many.unlink()
