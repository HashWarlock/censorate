"""Package the checked trace, its walkthrough and all recording assets."""
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED
from struct import unpack
frames=sorted(Path('build/frames').glob('*.png'))
extras=sorted(Path('build').glob('layer?.png'))+[Path('build/request-hex.png')]
assert len(frames)==48 and len(extras)==5
with ZipFile('Censorate-PoC.zip','w',compression=ZIP_DEFLATED) as z:
    for name in ['README.md','AGENTS.md','censorate.py','censorate.hpp','censorate_mcp.py','standards.json','product.json','wire.censorate','Start.cmd','Makefile','analyzer.cpp','intents.csv','Censorate.html','Censorate.mp4','package.py']:
        z.write(name,'Censorate/'+name)
    # Keep unrelated captures and exports out of the demonstration archive.
    for folder in ['lab','controller','viewer','live','local','docs','docs/decisions','tests','plugin','native']:
        for file in sorted(Path(folder).iterdir()):
            if file.is_file() and file.suffix in {'.py','.md','.c','.h','.js','.sh','.css','.cpp','.hpp'}:
                z.write(file, 'Censorate/'+file.as_posix())
    for name in [
        'docs/controller-v1.json', 'lab/report.html', 'lab/recovery.html', 'lab/recovery-switch.v1.json', 'lab/recovery-target.json', 'lab/controller-debs.sha256', 'lab/controllers.json', 'profiles/aruba-cx-6200.v1.json', 'profiles/catalog.json', 'profiles/example-32473.v1.json', 'profiles/filter-id.v1.json', 'profiles/targets/aruba-cx-6200.json', 'profiles/targets/example-32473.json', 'profiles/targets/filter-id.json',
        'native/NOTICE','plugin/ftlc.rev','plugin/ftlc_plugins.inc','docs/mcp-tools.json','docs/snapshot-v1.json','docs/flow-rules.json','viewer/analyze.wasm','viewer/nac.wasm','sample/printer.pcap','sample/quarantine.pcap','sample/admission.pcap','sample/admission-example.json','sample/recovery-rejected.json','sample/recovery-restored.json','sample/printer.nac.json','viewer/index.html','local/controls.html','docs/censorate.png',
        'live/lwIP-LICENSE.txt','live/index.html','sample/traffic.pcap','sample/streams.pcap','sample/native-profile.json','sample/events.jsonl',
        'sample/clients.log','sample/benchmark.json','sample/run.json',
        'live-demo/Censorate-Live.mp4','live-demo/live-run.pcap','live-demo/events.jsonl',
        'live-demo/HTTP_404.png','live-demo/TCP_REFUSED.png','live-demo/DNS_ANSWER.png','live-demo/TLS_CLIENT.png'
    ]:
        z.write(name, 'Censorate/'+name)
    for binary in ['build/host.so','build/analyze']:
        z.write(binary, 'Censorate/'+binary)
    for image in frames+extras:
        assert unpack('>II',image.read_bytes()[16:24])==(1920,1080)
        path='diagrams/' if image in frames else 'close-ups/'
        z.write(image,'Censorate/'+path+image.name)
with ZipFile('Censorate-PoC.zip') as z:
    assert z.testzip() is None
    print(len(z.namelist()),'files verified,',Path('Censorate-PoC.zip').stat().st_size,'bytes')
