"""Build the compatibility launcher or delegate the Linux build to Make."""
import argparse
from pathlib import Path
import subprocess
from zipfile import ZipFile, ZIP_DEFLATED

base = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument('--native', action='store_true', help='Build the Linux runtime with make dist-native')
args = parser.parse_args()
if args.native:
    subprocess.run(['make','dist-native'],cwd=base,check=True)
    raise SystemExit(0)
else:
    archive = base/'Censorate-Local.zip'
    files = (
        'censorate.py', 'Start.cmd', 'viewer/__init__.py', 'viewer/build.py',
        'viewer/index.html', 'viewer/nac.js','viewer/admission.js','viewer/controllers.js',
        'profiles/aruba-cx-6200.v1.json', 'profiles/catalog.json', 'profiles/example-32473.v1.json', 'profiles/filter-id.v1.json', 'profiles/targets/aruba-cx-6200.json', 'profiles/targets/example-32473.json', 'profiles/targets/filter-id.json',
        'viewer/nac.wasm', 'sample/printer.pcap','sample/quarantine.pcap','sample/admission.pcap', 'viewer/analyze.wasm', 'viewer/decode.js', 'viewer/view.js', 'viewer/snapshot.js', 'viewer/timeline.js', 'viewer/incidents.js', 'viewer/failures.js',
        'docs/snapshot-v1.json','docs/flow-rules.json',
        'local/controls.html', 'local/capture.css', 'local/capture.js', 'local/stream.js',
        'sample/traffic.pcap', 'sample/events.jsonl'
    )
    with ZipFile(archive, 'w', ZIP_DEFLATED) as bundle:
        bundle.write(base/'local/README.md', 'Censorate-Local/README.md')
        for path in files:
            bundle.write(base/path, 'Censorate-Local/'+path)

with ZipFile(archive) as bundle:
    assert not bundle.testzip()
    print(archive.name, len(bundle.namelist()), 'files verified,', archive.stat().st_size, 'bytes')
