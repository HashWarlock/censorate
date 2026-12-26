"""Package the checked trace, its walkthrough and all recording assets."""
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED
from struct import unpack
frames=sorted(Path('build/frames').glob('*.png'))
extras=sorted(Path('build').glob('layer?.png'))+[Path('build/request-hex.png')]
assert len(frames)==48 and len(extras)==5
with ZipFile('Packet-Lens-PoC.zip','w',compression=ZIP_DEFLATED) as z:
    for name in ['README.md','packet_lens.py','Start.cmd','Makefile','analyzer.cpp','intents.csv','Packet-Lens.html','Packet-Lens.mp4','package.py']:
        z.write(name,'Packet-Lens/'+name)
    # Keep unrelated captures and exports out of the demonstration archive.
    for folder in ['lab','viewer','live','local','docs']:
        for file in sorted(Path(folder).iterdir()):
            if file.is_file() and file.suffix in {'.py','.md','.c','.h','.js','.sh','.css'}:
                z.write(file, 'Packet-Lens/'+file.as_posix())
    for name in [
        'viewer/analyze.wasm','viewer/index.html','local/controls.html','docs/packet-lens.png',
        'live/lwIP-LICENSE.txt','live/index.html','sample/traffic.pcap','sample/events.jsonl',
        'sample/clients.log','sample/benchmark.json','sample/run.json',
        'live-demo/Packet-Lens-Live.mp4','live-demo/live-run.pcap','live-demo/events.jsonl',
        'live-demo/HTTP_404.png','live-demo/TCP_REFUSED.png','live-demo/DNS_ANSWER.png','live-demo/TLS_CLIENT.png'
    ]:
        z.write(name, 'Packet-Lens/'+name)
    for binary in ['build/host.so','build/analyze']:
        z.write(binary, 'Packet-Lens/'+binary)
    for image in frames+extras:
        assert unpack('>II',image.read_bytes()[16:24])==(1920,1080)
        path='diagrams/' if image in frames else 'close-ups/'
        z.write(image,'Packet-Lens/'+path+image.name)
with ZipFile('Packet-Lens-PoC.zip') as z:
    assert z.testzip() is None
    print(len(z.namelist()),'files verified,',Path('Packet-Lens-PoC.zip').stat().st_size,'bytes')
