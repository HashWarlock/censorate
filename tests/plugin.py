"""Compile valid and invalid native plugin inputs against the pinned compiler."""
import json
from pathlib import Path
import subprocess
import tempfile

compiler = 'build/ftlc-censorate'
listing = subprocess.check_output([compiler, '--plugins'], text=True)
assert 'censorate' in listing and '.censorate' in listing and '.csv' in listing

with tempfile.TemporaryDirectory(dir='build') as tmp:
    base = Path(tmp)
    layout = base / 'test.censorate'
    source = base / 'probe.cpp'
    binary = base / 'probe'
    layout.write_text('Probe 7 a 0 1 b 1 2 c 3 4\n')
    source.write_text(r'''
#include "censorate.hpp"
__import("test.censorate");
int main() {
    WireProbe row{};
    std::string_view data = "\x12\x34\x56\xff\x02\x03\x04";
    if(WireProbe::read(data.substr(0,6),row) || !WireProbe::read(data,row)) return 1;
    if(row.f_a!=18 || row.f_b!=0x3456 || row.f_c!=0xff020304u) return 2;
    censorate::Decoder a,b;
    if(a.frame(data,0,7).op!="INCOMPLETE") return 3;
    if(a.frame(data,1,7).id!=2 || b.frame(data,1,7).id!=1) return 4;
    return 0;
}
''')
    cmd = [compiler, '-std=c++23','-I.', '--diagnostics-format=json', source, '-o', binary]
    subprocess.run(cmd, check=True)
    subprocess.run([binary], check=True)
    for row, problem in [('Bad 2 field 1 2', 'exceeds'), ('Bad 4 x 0 3', 'width'),
                         ('Bad 1 x 0 1 x 0 1', 'duplicate'), ('Probe 4 y 1 1', 'duplicate'),
                         ('Bad; 1 y 0 1', 'invalid')]:
        layout.write_text('Probe 1 x 0 1\n'+row+'\n')
        check = subprocess.run(cmd, capture_output=True, text=True)
        assert check.returncode == 1, check
        first = json.loads(check.stderr.splitlines()[0])
        assert problem in first['message'] and first['line'] == 2 and first['file'].endswith('test.censorate'), first

print('Native FTLC provider, byte order, short header, independent streams and diagnostic locations passed.')
