"""Session-local correlation, freshness, retention and disclosure boundaries."""
import json
import struct
import tempfile
import unittest
from pathlib import Path

from test_failures import session,exchange
from test_graph import native
from test_stream import encode,packet


def pair(port,code,path='/receipt',method='GET',server=80,fields='Host: tickets.test\r\n\r\n'):
    return [packet(f'{method} {path} HTTP/1.1\r\n{fields}'.encode(),client=port,port=server),
            packet(f'HTTP/1.1 {code} Lab\r\n'.encode(),reverse=True,client=port,port=server)]


def dns(tx,name,port,nx):
    q=b''.join(bytes([len(s)])+s.encode() for s in name.split('.'))+b'\x00\x00\x01\x00\x01'
    query=struct.pack('!6H',tx,0x0100,1,0,0,0)+q
    res=struct.pack('!6H',tx,0x8183 if nx else 0x8180,1,int(not nx),0,0)+q
    if not nx:
        res+=bytes.fromhex('c00c000100010000003c0004c0000202')
    return [packet(query,udp=True,port=53,client=port),packet(res,udp=True,port=53,client=port,reverse=True)]


def tcp(port,ok):
    def seg(flags,seq,ack,rev=False):
        buf=bytearray(packet(b'',seq=seq,port=9000,client=port,flags=flags,reverse=rev))
        struct.pack_into('!I',buf,42,ack)
        return bytes(buf)
    syn=seg(2,101,0)
    return [syn,seg(18,230,102,True),seg(16,102,231)] if ok else [syn,seg(20,0,102,True)]


def receipt_cases():
    target='/receipt?order=1042'
    for name,path,host in [('same',target,'a.test'),('health','/health','a.test'),
                           ('order','/receipt?order=1043','a.test'),('host',target,'b.test')]:
        yield (name,pair(51001,503,target,fields='Host: a.test\r\n\r\n')+
               pair(51002,200,path,fields='Host: '+host+'\r\n\r\n'),
               'possible_retry' if name=='same' else 'no_success_observed')


def scenarios():
    return (exchange(503,50001)+exchange(503,50002)+pair(50003,200,'/health')+
            exchange(200,50004)+dns(1,'ticket.test',50100,True)+dns(2,'other.test',50101,False)+
            dns(3,'ticket.test',50102,False)+tcp(50201,False)+tcp(50202,True))


class Incidents(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(dir='build')
        self.addCleanup(temp.cleanup)
        self.path=Path(temp.name)/'lab.pcap'

    def source(self,frames,spacing=1000):
        self.path.write_bytes(encode(frames,spacing))
        return '--pcap',str(self.path)

    def reports(self,frames,spacing=1000):
        with session(*self.source(frames,spacing)) as call:
            listing=call('incident_list')['result']['structuredContent']
            self.assertEqual(listing['windowUs'],60_000_000)
            cases=call('failure_list')['result']['structuredContent']
            self.assertLessEqual(listing['retryBytes']+cases['bytes'],1048576)
            results=[]
            for item in listing['items']:
                detail=call('incident_get',id=item['id'])['result']['structuredContent']
                self.assertEqual(item,{k:v for k,v in detail.items() if k not in ('events','recovery')})
                for entry in detail['events']:
                    case=call('failure_get',id=entry['id'])['result']['structuredContent']
                    self.assertEqual(entry['id'],case['timeline']['diagnosis']['anchor'])
                results.append(detail)
            return results

    def test_independent_layers(self):
        groups=self.reports(scenarios())
        self.assertEqual([g['layer'] for g in groups],['TCP','DNS','HTTP'])
        for g,ops in zip(groups,[['TCP_SYN','TCP_SYNACK','TCP_OPEN'],['DNS_A','DNS_ANSWER'],
                                 ['TCP_PART','TCP_PART','HTTP_GET','HTTP_2XX']]):
            self.assertEqual(g['status'],'possible_retry' if g['layer']=='HTTP' else 'retry_succeeded')
            doc=g['recovery']['snapshot']
            self.assertEqual([r['op'] for r in doc['frames']],ops)
            replay=self.path.with_suffix('.json')
            replay.write_text(json.dumps(doc))
            result=native([('diagnose_flow',dict(id=doc['captureId']+'#'+str(doc['focus'])))],
                          '--snapshot',str(replay))[0]['structuredContent']
            self.assertEqual(result['diagnosis']['status'],'success')
        http=groups[-1]
        self.assertEqual((http['failures'],http['flowCount'],http['spanUs']),(2,2,4000))
        self.assertEqual(http['recovery']['elapsedUs'],10000)
        for secret in ['ticket.test','192.0.2.','receipts','1042 HTTP','"us"','"detail"','"tag"']:
            self.assertNotIn(secret,json.dumps(groups))

    def test_private_request_target(self):
        bad=['\r\n','Host: tickets.test\r\n','Host: \r\n\r\n',
             'Host: tickets.test\r\nHost: tickets.test\r\n\r\n',' Host: tickets.test\r\n\r\n']
        for headers in bad:
            group,=self.reports(pair(50001,503,fields=headers)+pair(50002,200,fields=headers))
            self.assertEqual(group['status'],'no_success_observed')
        for label,frames,expected in receipt_cases():
            with self.subTest(label=label):
                group,=self.reports(frames)
                self.assertEqual(group['status'],expected)
                request=native([('memory_get',{'id':'packet:1'})],'--pcap',str(self.path),'--keep-failures')
                for sensitive in ['order=1042','httpTarget','a.test','b.test']:
                    self.assertNotIn(sensitive,json.dumps([group,request]))
        # One packet with a complete header block can follow split start-line bytes.
        group,=self.reports(exchange(503)+pair(50002,200,'/v1/receipts/1042',fields='hOsT:\tTICKETS.TEST \r\n\r\n'))
        self.assertEqual(group['status'],'possible_retry')

    def test_controls_and_recurrence(self):
        fail=pair(51001,503)
        control=(pair(51002,200,'/health')+pair(51003,200,method='POST')+
                 pair(51004,200,server=8080)+pair(51005,302)+[pair(51006,200)[-1]])
        earlier=pair(51007,200)
        group,=self.reports([earlier[0]]+fail+[earlier[1]]+control)
        self.assertEqual(group['status'],'no_success_observed')
        self.assertIsNone(group['recovery'])
        new,old=self.reports(fail+pair(51002,403)+pair(51003,200)+pair(51004,503))
        self.assertEqual(new['status'],'no_success_observed')
        self.assertEqual(old['ops'],['HTTP_5XX','HTTP_4XX'])
        self.assertEqual(old['status'],'possible_retry')

    def test_clock_and_retained_only(self):
        frames=pair(52001,503)+pair(52002,503)
        self.assertEqual(len(self.reports(frames,30_000_000)),1)
        self.assertEqual(len(self.reports(frames,30_000_001)),2)
        self.assertEqual(len(self.reports(frames+pair(52003,503),20_000_000)),2)
        # Two internally ordered exchanges separated by a backwards jump.
        self.path.write_bytes(encode(frames[:2])+encode(frames[2:])[24:])
        rows=native([('incident_list',{})],'--pcap',str(self.path),'--keep-failures')[0]['structuredContent']
        self.assertEqual(len(rows['items']),2)
        # A clock change inside an exchange makes that failure a standalone observation.
        request,response=pair(52001,503)
        trace=bytearray(encode([request,packet(b'x',udp=True),response]+pair(52002,200)))
        struct.pack_into('<I',trace,24+16+len(request),4000000000)
        self.path.write_bytes(trace)
        result=native([('incident_list',{})],'--pcap',str(self.path),'--keep-failures')[0]['structuredContent']
        item,=result['items']
        self.assertIsNone(item['spanUs'])
        self.assertEqual(item['status'],'no_success_observed')
        record,=self.reports(frames+[packet(b'x',udp=True)]*4600+pair(52003,200))
        self.assertEqual((record['status'],record['flowCount']),('possible_retry',2))
        group,=self.reports([p for i in range(39) for p in pair(53000+i,503)])
        self.assertTrue(group['partial'])
        self.assertEqual((group['firstFrame'],group['failures'],group['flowCount']),(16,32,32))
        self.assertEqual(group['events'][0]['elapsedUs'],0)

    def test_tool_boundaries_and_expiry(self):
        listing,blocked=native([('incident_list',{}),('incident_get',{'id':'packet:20'})])
        self.assertEqual(listing['structuredContent'],{'enabled':False,'items':[]})
        self.assertTrue(blocked['isError'])
        with session() as call:
            key=call('incident_list')['result']['structuredContent']['items'][0]['id']
            self.assertEqual(call('incident_list',live='eth0')['error']['code'],-32602)
            self.assertEqual(call('incident_get',id=key,path='foo')['error']['code'],-32602)
            self.assertTrue(call('incident_get',id=key.replace('#i','#'))['result']['isError'])
            self.assertTrue(call('failure_get',id=key)['result']['isError'])
        with session() as call:
            self.assertTrue(call('incident_get',id=key)['result']['isError'])
        frames=[p for i in range(33) for p in pair(54000+i,503,'/item/'+str(i))]
        with session(*self.source(frames)) as call:
            items=call('incident_list')['result']['structuredContent']['items']
            self.assertEqual(len(items),32)
            old=items[-1]['id'].split('#')[0]+'#i2'
            self.assertTrue(call('incident_get',id=old)['result']['isError'])
