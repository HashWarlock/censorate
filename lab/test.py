"""End-to-end replay and format checks, including independent Scapy comparisons when installed."""
from pathlib import Path
import json
import struct
import subprocess
from collections import Counter

pcap = Path('sample/traffic.pcap').read_bytes()
events = Path('sample/events.jsonl').read_bytes()
frames = []
i = 24
while i < len(pcap):
    size = struct.unpack_from('<I', pcap, i+8)[0]
    frames.append(pcap[i+16:i+16+size])
    i += 16 + size
for exe in ('build/analyze', 'build/portable'):
    assert subprocess.check_output([exe,'-'],input=pcap) == events
    assert subprocess.check_output([exe,'sample/traffic.pcap']) == events
packets = list(map(json.loads,events.splitlines()))
assert len(frames)==len(packets)
for i,(pkt,frame) in enumerate(zip(packets,frames),1):
    assert pkt['id']==i and pkt['size']==len(frame)==sum(l['n'] for l in pkt['layers'])
    assert pkt['related'] < i and pkt['meaning']
    assert b'/private' not in frame
    assert pkt['op'] not in {'OTHER','INCOMPLETE','TCP_DATA'}


def one(op):
    matches = [p for p in packets if p['op']==op]
    assert len(matches)==1, (op, matches)
    return matches[0]


def previous(event):
    assert event['related']
    return packets[event['related']-1]


for op, name in [('DNS_ANSWER','api.example.test'),('DNS_NX','absent.example.test')]:
    p=one(op)
    assert name in p['evidence'] and name in previous(p)['evidence'] and previous(p)['op']=='DNS_A'
assert '192.0.2.20' in one('DNS_ANSWER')['evidence']
assert '/health' in previous(one('HTTP_2XX'))['evidence']
assert '/missing' in previous(one('HTTP_404'))['evidence']
assert previous(one('TCP_REFUSED'))['op']=='TCP_SYN'
assert one('UDP_DATA')['dst'].endswith(':443')
assert one('UDP_DATA')['confidence']=='Limited'
assert 'api.example.test' in one('TLS_CLIENT')['evidence']
if one('TLS_CLIENT')['related']:
    assert previous(one('TLS_CLIENT'))['op']=='TLS_PART'
assert any(p['op']=='TLS_PROTECTED' for p in packets) and b'/private' not in events
assert sum(p['op']=='TCP_OPEN' for p in packets)==3
print(len(frames),'frames, two compilers, 7 scenarios passed.', Counter(p['op'] for p in packets))


def encode(seq, endian='<', nano=False):
    magic=0xa1b23c4d if nano else 0xa1b2c3d4
    return struct.pack(endian+'IHHIIII',magic,2,4,0,0,65535,1)+b''.join(
        struct.pack(endian+'IIII',1,1000,len(b),len(b))+b for b in seq)


def replay(seq, **kw):
    b=encode(seq, **kw)
    out=subprocess.check_output(['build/analyze'],input=b)
    assert out==subprocess.check_output(['build/portable'],input=b)
    return list(map(json.loads,out.splitlines()))


for endian in ['<','>']:
    for nano in [True,False]:
        result=replay(frames,endian=endian,nano=nano)
        assert result[0]['us']==(1000001 if nano else 1001000)
        assert [r['op'] for r in result]==[p['op'] for p in packets]
for b in (b'',pcap[:-1],pcap[:20]+struct.pack('<I',9999),pcap[:32]+b'\xff'*8):
    assert subprocess.run(['build/analyze'], input=b, capture_output=True).returncode==2
cuts=[b[:n] for b in frames for n in range(len(b))]
assert all(p['op'] in ('INCOMPLETE','OTHER') for p in replay(cuts))
q=frames[one('DNS_ANSWER')['id']-1]
assert not replay([q])[0]['related']
assert replay([frames[one('TCP_REFUSED')['id']-1]])[0]['op']=='TCP_RESET'
print('Endian, timestamp, missing context, invalid container and',len(cuts),'short frame checks passed.')

try:
    from scapy.layers.l2 import Ether,ARP
    from scapy.layers.inet import IP,UDP,TCP
    from scapy.layers.dns import DNS
    from scapy.utils import rdpcap
except ModuleNotFoundError:
    print('Scapy unavailable, skipping independent decoding.')
else:
    wire=rdpcap('sample/traffic.pcap')
    assert len(wire)==len(packets)
    for p,r in zip(wire,packets):
        assert len(p)==r['size'] and Ether in p
        if ARP in p:
            assert (p.psrc,p.pdst)==(r['src'],r['dst']) and r['op'].startswith('ARP')
        else:
            transport=p[TCP] if TCP in p else p[UDP]
            assert f'{p[IP].src}:{transport.sport}'==r['src']
            assert f'{p[IP].dst}:{transport.dport}'==r['dst']
            assert r['layers'][2]['name']==('TCP' if TCP in p else 'UDP')
            assert r['layers'][2]['n']==(4*p[TCP].dataofs if TCP in p else 8)
            if DNS in p:
                assert p[DNS].qd[0].qname.decode().rstrip('.') in r['evidence']
                assert (p[DNS].rcode==3)==(r['op']=='DNS_NX')
            if TCP in p:
                assert ('S' in str(transport.flags))==(r['op'] in {'TCP_SYN','TCP_SYNACK'})
                assert ('R' in str(transport.flags))==(r['op']=='TCP_REFUSED')
    print('Scapy confirmed frame lengths, endpoint pairs, transport headers, SYN/RST flags and DNS questions/results.')
