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


def quic_samples():
    # No protected data or keys. Only the visible fields and opaque padding.
    for version in (1,0x6b3343cf):
        for kind in range(4):
            flag=0xc0|(((kind+(version!=1))%4)<<4)
            header=pack('!BI',flag,version)+b'\x04abcd\x02xy'
            if kind==0:
                header+=b'\x05token'
            yield header+(b'opaque'+bytes(16) if kind==3 else b'\x40\x18'+bytes(24))


def client_hello():
    raw=Path('sample/traffic.pcap').read_bytes()
    pos=24
    messages=[]
    for i in range(1,31):
        n=struct.unpack_from('<I',raw,pos+8)[0]
        if i in (28,30):
            messages.append(raw[pos+16+54:pos+16+n])
        pos+=16+n
    return b''.join(messages)


def multi_record():
    # Divide the same lab ClientHello, including its three-byte length field.
    body=client_hello()[5:]
    records=[pack('!BHH',22,0x303,len(b))+b for b in [body[:2],body[2:83],body[83:]]]
    return [packet(records[0]),packet(records[1]+records[2][:4],100+len(records[0])),
            packet(records[2][4:],104+len(records[0])+len(records[1]))]


def pipeline():
    rows=[]
    for reverse,messages in [(False,['GET /first HTTP/1.1','GET /second HTTP/1.1']),
                             (True,['HTTP/1.1 103 Early Hints','HTTP/1.1 200 OK','HTTP/1.1 404 Not Found'])]:
        seq=100
        for msg in messages:
            data=(msg+'\r\n\r\n').encode()
            rows.append(packet(data,seq,reverse=reverse,port=8080))
            seq+=len(data)
    return rows


def sample():
    # Documentation addresses and synthetic messages only. Include a sequence
    # gap that is filled by frame 12 so the viewer can link all three frames.
    return encode(protocols()+[packet(b'GET /',900,port=8080),
        packet(b' HTTP/1.1\r\n',910,port=8080),packet(b'order',905,port=8080)],250000)


class StreamTest(unittest.TestCase):
    def test_sample(self):
        self.assertEqual(Path('sample/streams.pcap').read_bytes(),sample())

    def test_quic_visible_headers(self):
        data=list(quic_samples())
        frames=decode(*(packet(x,port=10443,udp=True) for x in data))
        self.assertEqual([e['op'] for e in frames],
            ['QUIC_INITIAL','QUIC_0RTT','QUIC_HANDSHAKE','QUIC_RETRY']*2)
        for i,row in enumerate(frames):
            self.assertIn('v1 ' if i<4 else 'v2 ',row['evidence'])
            self.assertIn('DCID 4 B / SCID 2 B',row['evidence'])
            self.assertEqual(row['layers'][-2]['name'],'QUIC')
            self.assertNotIn('abcd',json.dumps(row))
            self.assertNotIn('token',row['evidence'])
        extra=decode(packet(data[0]+data[1],port=443,udp=True))[0]
        self.assertEqual(extra['layers'][-1]['n'],len(data[1]))
        self.assertEqual(extra['op'],'QUIC_INITIAL')

    def test_invalid_quic_headers(self):
        first=next(quic_samples())
        cases=[first[:i] for i in range(len(first))]
        cases.extend([bytes([0x80])+first[1:],first[:1]+pack('!I',0)+first[5:],
                      first[:1]+pack('!I',17)+first[5:],first[:5]+b'\x15'+first[6:],
                      first[:10]+b'\x15'+first[11:],first[:13]+b'\xff'*8+first,
                      first[:19]+b'\xff'*8+first,first[:19]+b'\x13'+bytes(19),
                      b'\xf0'+first[1:13]+bytes(16)])
        self.assertEqual({e['op'] for e in decode(*(packet(x,port=443,udp=True) for x in cases))},{'UDP_DATA'})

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
        tls=client_hello()
        rows=decode(packet(tls[:2]),packet(tls[27:],127),packet(tls[2:27],102))
        self.assertEqual([r['op'] for r in rows],['TCP_PART','TCP_GAP','TLS_CLIENT'])
        self.assertIn('api.example.test',rows[2]['evidence'])
        self.assertEqual(rows[2]['layers'][-1]['n'],25)

    def test_split_handshake_records(self):
        pieces=multi_record()
        rows=decode(*pieces)
        self.assertEqual([r['op'] for r in rows],['TCP_PART','TCP_PART','TLS_CLIENT'])
        self.assertIn('api.example.test / 3 records',rows[-1]['evidence'])
        self.assertEqual(rows[-1]['additionalFrames'],[2])
        broken=pieces[1][:54]+b'\x17'+pieces[1][55:]
        self.assertEqual(decode(pieces[0],broken)[1]['op'],'TCP_DATA')
        too_many=b''.join(pack('!BHHB',22,0x303,1,n) for n in client_hello()[5:38])
        self.assertEqual(decode(packet(too_many))[0]['op'],'TCP_DATA')

    def test_http_pipeline_and_limit(self):
        rows=decode(*pipeline())
        self.assertEqual([r['related'] for r in rows],[0,0,1,1,2])
        self.assertIn('/first',rows[3]['context'])
        self.assertIn('/second',rows[4]['context'])
        get=b'GET /resource HTTP/1.1\r\n\r\n'
        answer=packet(b'HTTP/1.1 404 Not Found\r\n',reverse=True)
        requests=[packet(get,100+i*len(get)) for i in range(9)]
        self.assertEqual(decode(*requests[:8],answer)[-1]['related'],1)
        self.assertEqual(decode(*requests,answer)[-1]['related'],0)
        self.assertEqual(decode(requests[0],packet(b'GET /p',100+len(get)),
                                packet(b'x',101+len(get)),answer)[-1]['related'],0)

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
