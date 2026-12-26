"""Profile the isolated production decoder path using 48,000 lab frames per run."""
from pathlib import Path
import json
import os
import shutil
from statistics import median
import subprocess
import tempfile

sample=Path('sample/traffic.pcap').read_bytes()
with tempfile.TemporaryDirectory(dir='build') as folder:
    work=Path(folder).resolve()
    for name in ('censorate','analyze'):
        shutil.copy('build/'+name,work/name)
    # This separate, unprivileged test binary only opens lab.pcap.
    shutil.copy('build/capture-fixture',work/'censorate-capture')
    (work/'lab.pcap').write_bytes(sample[:24]+sample[24:]*1000)
    reports=[]
    for _ in range(5):
        raw=subprocess.check_output([work/'censorate','profile','--live','lo','--seconds','30'],
                                    env={**os.environ,'PATH':'/no-programs'},cwd=work,timeout=35)
        data=json.loads(raw)
        assert data['decoded']==data['captureStats']['delivered']==48000
        assert data['bytes']==6614000 and data['captureStats']['captureDrops'] is None
        reports.append(data)
    print(json.dumps(dict(source='libpcap offline fixture', runs=reports,
                          medianPacketsPerSecond=median(x['packetsPerSecond'] for x in reports)),indent=2))
