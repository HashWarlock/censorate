"""Deterministic, local synthetic transport cases. No sockets."""
from pathlib import Path
import json
import struct
import sys
import subprocess
import unittest

pack = struct.pack
CLIENT = bytes([192,0,2,1])
SERVER = bytes([192,0,2,2])


def packet(data, seq=100, port=80, reverse=False, flags=24, udp=False, client=50100):
    src,dst,sp,dp = (SERVER,CLIENT,port,client) if reverse else (CLIENT,SERVER,client,port)
    if udp:
        transport = pack('!4H',sp,dp,len(data)+8,0)
    else:
        transport = pack('!HHIIBBHHH',sp,dp,seq & 0xffffffff,0,80,flags,8192,0,0)
    ip = pack('!BBHHHBBH',69,0,len(data)+20+len(transport),1,0,64,17 if udp else 6,0)
    return bytes(12)+b'\x08\x00'+ip+src+dst+transport+data


def encode(packets, spacing_us=1):
    return pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)+b''.join(
        pack('<IIII',1+i*spacing_us//1000000,i*spacing_us%1000000,len(p),len(p))+p for i,p in enumerate(packets))


def decode(*packets):
    data = encode(packets)
    result = subprocess.check_output(['build/analyze'],input=data)
    if Path('build/portable').exists():
        assert result == subprocess.check_output(['build/portable'],input=data)
    rows = list(map(json.loads,result.splitlines()))
    assert len(rows)==len(packets)
    for r,p in zip(rows,packets):
        assert sum(l['n'] for l in r['layers']) == r['size'] == len(p)
        assert r['title'] and r['meaning'] and r['related'] < r['id']
    return rows


def protocols():
    q = bytes.fromhex('000901000001000000000000')+b'\x03lab\x04test\0\0\1\0\1'
    dns = pack('!H',len(q))+q
    ntp = b'\x23'+bytes(39)+pack('!Q',1234)
    reply = b'\x24\x02'+bytes(22)+pack('!Q',1234)+bytes(8)+pack('!Q',1357)
    dhcp = b'\x01\x01\x06\0'+pack('!I',42)+bytes(228)+bytes.fromhex('63825363350101ff')
    return [packet(b'PO'),packet(b'ST /api?secret=123 HTTP/1.1\r\n\r\n',102),
            packet(b'HTTP/1.1 200 OK\r\n',300,reverse=True),
            packet(b'SSH-2.0-Test\r\n',port=22),packet(dns[:1],port=53),packet(dns[1:],101,53),
            packet(ntp,port=123,udp=True),packet(reply,port=123,udp=True,reverse=True),
            packet(dhcp,port=67,client=68,udp=True)]


def sample():
    # Documentation addresses and synthetic messages only. Include a sequence
    # gap that is filled by frame 12 so the viewer can link all three frames.
    return encode(protocols()+[packet(b'GET /',900,port=8080),
        packet(b' HTTP/1.1\r\n',910,port=8080),packet(b'order',905,port=8080)],250000)


class StreamTest(unittest.TestCase):
    def test_sample(self):
        self.assertEqual(Path('sample/streams.pcap').read_bytes(),sample())

    def test_protocols(self):
        rows = decode(*protocols())
        self.assertEqual([r['op'] for r in rows],['TCP_PART','HTTP_POST','HTTP_2XX','SSH_BANNER',
                         'TCP_PART','DNS_A','NTP_REQUEST','NTP_REPLY','DHCP_DISCOVER'])
        self.assertEqual([r['related'] for r in rows], [0,1,2,0,0,5,0,7,0])
        self.assertNotIn('secret',json.dumps(rows))
        self.assertIn('POST /api',rows[2]['context'])

    def test_wrap_gap_repeat_and_overlap(self):
        data=b'GET /health HTTP/1.1\r\n'
        start=0xfffffffc
        rows=decode(packet(b'',start-1,flags=2), packet(data[10:],start+10),
            packet(data[:4],start), packet(data[:4],start), packet(data[2:12],start+2),
            packet(data,start))
        self.assertEqual([r['op'] for r in rows],['TCP_SYN','TCP_GAP','TCP_GAP','TCP_REPEAT','HTTP_GET','TCP_REPEAT'])
        self.assertEqual(rows[4]['related'],2)
        self.assertEqual(rows[4]['additionalFrames'],[3])
        self.assertIn('/health',rows[4]['evidence'])
        self.assertEqual(rows[4]['layers'][-1]['n'],10)
        self.assertEqual(decode(packet(b'GET /a'),packet(b'b HTTP/1.1\r\n',105))[1]['op'],'TCP_CONFLICT')
        self.assertEqual(decode(packet(b'GET /a'),packet(b' HTTP/1.1\r\n',50000))[1]['op'],'TCP_LIMIT')

    def test_limits_resets_and_partial_status(self):
        partial=decode(packet(b'GET /'),*[packet(b'x',105+i) for i in range(32)])
        self.assertEqual(partial[-1]['op'],'TCP_LIMIT')
        pending=decode(*[packet(b'GET /',client=2000+i) for i in range(129)])
        self.assertEqual(pending[-1]['op'],'TCP_LIMIT')
        data=decode(packet(b'GET /'),packet(b'',105,flags=4),packet(b'path HTTP/1.1\r\n',105))
        self.assertEqual(data[-1]['op'],'TCP_DATA')
        self.assertNotEqual(data[0]['flow'],data[-1]['flow'])
        data=decode(packet(b'HEAD /health HTTP/1.1\r\n'),packet(b'HTTP/1.',reverse=True),
                    packet(b'1 404 Not Found\r\n',107,reverse=True))
        self.assertEqual(data[-1]['related'],1)
        self.assertIn('HEAD /health',data[-1]['context'])

    def test_stale_pending_stream(self):
        data=bytearray(encode([packet(b'GET /'),packet(b'GET /new HTTP/1.1\r\n',105)]))
        struct.pack_into('<I',data,24+16+59,32)
        row=json.loads(subprocess.check_output(['build/analyze'],input=data).splitlines()[1])
        self.assertEqual((row['op'],row['related']),('HTTP_GET',0))
        self.assertEqual(row['evidence'],'GET /new HTTP/1.1')

    def test_split_tls(self):
        raw=Path('sample/traffic.pcap').read_bytes()
        pos=24
        messages=[]
        for i in range(1,31):
            n=struct.unpack_from('<I',raw,pos+8)[0]
            if i in (28,30):
                messages.append(raw[pos+16+54:pos+16+n])
            pos+=16+n
        tls=b''.join(messages)
        rows=decode(packet(tls[:2]),packet(tls[27:],127),packet(tls[2:27],102))
        self.assertEqual([r['op'] for r in rows],['TCP_PART','TCP_GAP','TLS_CLIENT'])
        self.assertIn('api.example.test',rows[2]['evidence'])
        self.assertEqual(rows[2]['layers'][-1]['n'],25)

    def test_bad_or_misleading_input(self):
        good=protocols()
        cases=[packet(b'noise\r\n',port=22),packet(b'SSH-2.0-\r\n',port=22),
               packet(b'SSH-2.0-a\0b\r\n',port=22),packet(b'GET /a b HTTP/1.1\r\n'),
               packet(b'HTTP/1.1 000 bad\r\n'),packet(bytes(48),port=123,udp=True),
               packet(b'\x23'+bytes(45),port=123,udp=True)]
        for body in (good[-1][42:-1],good[-1][42:-3]+b'\x05\x01\xff',bytes(244)):
            cases.append(packet(body,port=67,client=68,udp=True))
        for case in cases:
            self.assertIn(decode(case)[0]['op'],('TCP_DATA','UDP_DATA'))
        self.assertEqual(decode(packet(b'SSH-2.0-x',port=22))[0]['op'],'TCP_PART')
        self.assertEqual(decode(packet(b'\0\1?',port=53))[0]['op'],'TCP_DATA')


if __name__=='__main__':
    if sys.argv[1:]==['--write-sample']:
        Path('sample/streams.pcap').write_bytes(sample())
    else:
        unittest.main()
