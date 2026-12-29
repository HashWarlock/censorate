"""Synthetic, isolated policy review. No network operations."""
from pathlib import Path
import json,struct,subprocess,tempfile,unittest
from test_graph import native
from test_stream import packet,encode
from test_nac import LAB,ASSET,announce

def scenario(count=6,mixed=False):
    rows=[]
    for i in range(count):
        for reply in (False,True):
            wire=struct.pack('!6H',400+i,0x8183 if reply else 0x100,1,0,0,0)
            wire+=b'\x06sync-'+bytes([48+i])+b'\x04test\0\0\1\0\1'
            raw=packet(wire,port=53,udp=True,reverse=reply)
            a=bytes.fromhex('020000000055')
            b=bytes.fromhex('020000000053')
            vlan=40 if mixed and reply else 30
            rows.append((a+b if reply else b+a)+struct.pack('!HH',0x8100,vlan)+raw[12:])
    return encode(rows,1000000)

class Review(unittest.TestCase):
    def test_only_the_query_sender(self):
        path='sample/quarantine.pcap'
        self.assertEqual(Path(path).read_bytes(),scenario())
        d=native([('device_list',{}),('identity_review',{})],'--pcap',path)
        resolver,laptop=d[0]['structuredContent']['items']
        self.assertEqual(laptop['mac'],'02:00:00:00:00:55')
        self.assertEqual([(p['query'],p['response']) for p in laptop['alert']['pairs']],
                         [(1,2),(3,4),(5,6),(7,8),(9,10),(11,12)])
        self.assertNotIn('alert',resolver)
        self.assertTrue(d[1]['isError'])
        self.assertNotIn('sync-',json.dumps(laptop))
    def test_weak_or_stale_evidence(self):
        with tempfile.TemporaryDirectory(dir='build') as tmp:
            f=Path(tmp)/'test.pcap'
            for data in [scenario(4),scenario(mixed=True),scenario()+encode([announce()],1)[24:],
                        scenario()+struct.pack('<IIII',150,0,len(announce()),len(announce()))+announce()]:
                f.write_bytes(data)
                devices=native([('device_list',{})],'--pcap',str(f))[0]['structuredContent']['items']
                self.assertFalse(any('alert' in d for d in devices))
    def test_no_replay_or_unpinned_source(self):
        for args in [['mcp','--registry','sample/printer.nac.json','--radius','sample/printer.pcap','--issuer','d'*64],
                     ['ui','--registry','sample/printer.nac.json','--radius','x'],
                     ['ui','--registry','sample/printer.nac.json','--issuer','d'*64],
                     ['mcp','--pcap','sample/printer.pcap','--registry','sample/printer.nac.json','--radius','x','--issuer','d'*64]]:
            p=subprocess.run(['build/censorate',*args],capture_output=True,timeout=3)
            self.assertEqual(p.returncode,1)
        with tempfile.TemporaryDirectory(dir='build') as tmp:
            path=Path(tmp)/'r'
            path.write_text(json.dumps(dict(LAB,assets=[dict(ASSET,fingerprint='z'*64)])))
            p=subprocess.run(['build/censorate','mcp','--registry',path],capture_output=True,timeout=3)
            self.assertEqual(p.returncode,1)
