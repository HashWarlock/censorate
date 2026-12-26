"""Build the browser distribution or a self-contained Linux analyzer and MCP bundle."""
import argparse
from pathlib import Path
import platform
import subprocess
from zipfile import ZipFile, ZIP_DEFLATED

base = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument('--native', action='store_true', help='Include the current Git revision and native Linux decoder')
args = parser.parse_args()
if args.native:
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        parser.error('Use the Linux x86-64 build for this package')
    binary = base/'build/analyze'
    if not binary.is_file():
        parser.error('Build the native executable with make first')
    subprocess.run(['git','diff','--quiet','HEAD','--'], cwd=base, check=True)
    archive = base/'Censorate-Linux-x86_64.zip'
    subprocess.run(['git','archive','--format=zip','--prefix=censorate/','-o',archive,'HEAD'],
                   cwd=base,check=True)
    with ZipFile(archive, 'a', ZIP_DEFLATED) as bundle:
        bundle.write(binary, 'censorate/build/analyze')
else:
    archive = base/'Censorate-Local.zip'
    files = (
        'censorate.py', 'Start.cmd', 'viewer/__init__.py', 'viewer/build.py',
        'viewer/index.html', 'viewer/analyze.wasm', 'viewer/decode.js', 'viewer/view.js',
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
