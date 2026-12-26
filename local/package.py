"""Build the portable archive without any host-specific binaries or private traces."""
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

base = Path(__file__).resolve().parents[1]
archive = base / 'Packet-Lens-Local.zip'
files = (
    'packet_lens.py', 'Start.cmd', 'analyzer.cpp', 'intents.csv', 'Makefile',
    'viewer/__init__.py', 'viewer/build.py', 'viewer/index.html', 'viewer/analyze.wasm',
    'viewer/decode.js', 'viewer/view.js', 'local/controls.html', 'local/capture.css',
    'local/capture.js', 'local/stream.js', 'sample/traffic.pcap', 'sample/events.jsonl'
)
with ZipFile(archive, 'w', ZIP_DEFLATED) as bundle:
    bundle.write(base/'local/README.md', 'Packet-Lens-Local/README.md')
    for path in files:
        bundle.write(base/path, 'Packet-Lens-Local/'+path)
with ZipFile(archive) as bundle:
    assert not bundle.testzip()
    print(archive.name, len(bundle.namelist()), 'files verified,', archive.stat().st_size, 'bytes')
