"""Bundle a recorded Ethernet capture and analyzer JSONL into an offline viewer."""
from pathlib import Path
import base64
import json
import re
import struct
import sys

base = Path(__file__).resolve().parent


def packet_rows(pcap, events):
    rows = list(map(json.loads, events.read_text(encoding='utf-8').splitlines()))
    data = pcap.read_bytes()
    fmt = '<' if data[0] in (0xd4, 0x4d) else '>'
    i = 24
    for n, row in enumerate(rows, 1):
        size = struct.unpack_from(fmt+'I', data, i+8)[0]
        assert row['size'] == size and row['id'] == n and sum(l['n'] for l in row['layers']) == size
        row['hex'] = data[i+16:i+16+size].hex()
        i += size+16
    assert rows and i == len(data)
    return rows


def render(pcap, events):
    rows = packet_rows(pcap, events)
    source = (base/'index.html').read_text(encoding='utf-8')
    contract = (base.parent/'docs/snapshot-v1.json').read_text(encoding='utf-8')
    source = source.replace('/* CONTRACT */', contract.replace('<', '\\u003c'))
    rules = (base.parent/'docs/flow-rules.json').read_text(encoding='utf-8')
    source = source.replace('/* FLOW_RULES */', rules.replace('<', '\\u003c'))
    source = source.replace('/* BUNDLE */', '\n'.join((base/f).read_text(encoding='utf-8')
                            for f in ('snapshot.js','timeline.js','incidents.js','failures.js','view.js','nac.js','admission.js','controllers.js')))
    source = source.replace('/* WORKER */', (base/'decode.js').read_text(encoding='utf-8'))
    source = source.replace('/* WASM */', base64.b64encode((base/'analyze.wasm').read_bytes()).decode('ascii'))
    source = source.replace('/* NAC_WASM */', base64.b64encode((base/'nac.wasm').read_bytes()).decode('ascii'))
    source = source.replace('/* QUARANTINE_LAB */', base64.b64encode((base.parent/'sample/quarantine.pcap').read_bytes()).decode('ascii'))
    source = source.replace('/* ADMISSION_LAB */', base64.b64encode((base.parent/'sample/admission.pcap').read_bytes()).decode('ascii'))
    source = source.replace('/* NAC_LAB */', base64.b64encode((base.parent/'sample/printer.pcap').read_bytes()).decode('ascii'))
    pack = json.dumps(dict(name=pcap.name, rows=rows), separators=(',', ':')).replace('<', '\\u003c')
    profiles = base.parent/'profiles'
    examples = []
    for name in json.loads((profiles/'catalog.json').read_bytes()):
        if not re.fullmatch('[a-z0-9][a-z0-9-]{0,47}', name):
            raise ValueError('Invalid example ID')
        examples.append(dict(id=name, raw=(profiles/f'{name}.v1.json').read_bytes().decode(),
                             expected=(profiles/'targets'/f'{name}.json').read_bytes().decode()))
    source = source.replace('/* CONTROLLERS */', json.dumps(examples).replace('<', '\\u003c'))
    return source.replace('/* DATA */', pack)


if __name__ == '__main__':
    pcap, events, output = map(Path, sys.argv[1:] or ['sample/traffic.pcap', 'sample/events.jsonl', 'Censorate.html'])
    output.write_text(render(pcap, events), encoding='utf-8')
    print(output, output.stat().st_size, 'bytes')
