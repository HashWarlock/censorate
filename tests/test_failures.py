"""Read-only failure history over isolated fixtures. No capture permissions."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from contextlib import contextmanager

from test_graph import native, rpc
from test_stream import encode, packet, pipeline, quic_samples


@contextmanager
def session(*args):
    """One real stdio session, so the random case IDs remain valid."""
    with subprocess.Popen(['build/censorate','mcp','--keep-failures',*args],
                          text=True,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as proc:
        def request(method,**params):
            proc.stdin.write(rpc(method,1,**params)+'\n')
            proc.stdin.flush()
            return json.loads(proc.stdout.readline())

        def call(name,**kwargs):
            return request('tools/call',name=name,arguments=kwargs)

        try:
            assert request('initialize',protocolVersion='2025-11-25')['result']['serverInfo']['version'].startswith('0.10.')
            proc.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
            yield call
        finally:
            proc.stdin.close()
            assert proc.wait(timeout=5)==0


def exchange(code=404,port=51000):
    request=[b'GET /v1/',b'receipts/',b'1042 HTTP/1.1\r\nHost: tickets.test\r\n\r\n']
    frames=[]
    seq=100
    for segment in request:
        frames.append(packet(segment,seq=seq,client=port))
        seq+=len(segment)
    return frames+[packet(f'HTTP/1.1 {code} Test\r\n'.encode(),reverse=True,client=port)]


class Retention(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir='build')
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)

    def source(self,packets):
        trace=self.root/'trace.pcap'
        trace.write_bytes(encode(packets))
        return ('--pcap',str(trace))

    def test_opt_in_and_scope(self):
        listing,disabled=native([('failure_list',{}),('failure_get',{'id':'packet:20'})])
        self.assertEqual(listing['structuredContent'],dict(enabled=False,items=[]))
        self.assertTrue(disabled['isError'])
        for args in [('mcp','--snapshot','test'),('mcp','--keep-failures'),('profile',),('capture',)]:
            rc=subprocess.run(['build/censorate',*args,'--keep-failures'],stdin=subprocess.DEVNULL,
                              capture_output=True,timeout=5)
            self.assertNotEqual(rc.returncode,0)
            self.assertIn(b'--keep-failures',rc.stderr)
        with session() as call:
            self.assertEqual(call('failure_list',path='another')['error']['code'],-32602)
            self.assertEqual(call('failure_get',id='bad',live='lo')['error']['code'],-32602)
            self.assertEqual(call('failure_get')['error']['code'],-32602)
            cases=call('failure_list')['result']['structuredContent']
            self.assertEqual([x['op'] for x in cases['items']],['TCP_REFUSED','DNS_NX','HTTP_404'])
            self.assertEqual(cases['limits'],{'maxCases':32,'maxBytes':1048576})
            self.assertEqual(cases['bytes'],sum(x['bytes'] for x in cases['items']))
            key=cases['items'][0]['id']
            self.assertRegex(key,'^[a-f0-9]{32}#47$')
            refusal=call('failure_get',id=key)['result']['structuredContent']
            self.assertEqual([p['id'] for p in refusal['snapshot']['frames']],[46,47])
            self.assertEqual(refusal['snapshot']['frames'][0]['related'],0)
            self.assertIsNone(refusal['timeline']['possibleDns'])
            for invalid in ['packet:47',key[:-2]+'46',key[:-2]+'047','flow:9']:
                self.assertTrue(call('failure_get',id=invalid)['result']['isError'])
        with session() as call:
            self.assertTrue(call('failure_get',id=key)['result']['isError'])

    def test_after_rotation_and_export(self):
        with session(*self.source(exchange()+[packet(b'x',udp=True)]*4800)) as call:
            summary=call('capture_summary')['result']['structuredContent']
            self.assertGreater(summary['first'],4)
            self.assertTrue(call('memory_get',id='packet:4')['result']['isError'])
            summary=call('failure_list')['result']['structuredContent']
            self.assertEqual(summary['retained'],1)
            item=summary['items'][0]
            saved=call('failure_get',id=item['id'])['result']['structuredContent']
        doc=saved['snapshot']
        self.assertEqual([p['id'] for p in doc['frames']],[1,2,3,4])
        self.assertEqual(doc['frames'][2]['additionalFrames'],[2])
        self.assertEqual(doc['mode'],'redacted')
        for row in doc['frames']:
            self.assertEqual({row['src'],row['dst']},{1,2})
        for original in ['/v1/', 'receipt', '1042 HTTP', '192.0.2.', '"evidence"', '"detail"', '"us"']:
            self.assertNotIn(original,json.dumps(saved))
        self.assertIsNone(saved['timeline']['durationUs'])
        target=self.root/'case.censorate.json'
        target.write_text(json.dumps(doc))
        verified=native([('flow_timeline',{'id':item['id']})],'--snapshot',str(target))
        self.assertEqual(saved['timeline'],verified[0]['structuredContent'])
        self.assertEqual(saved['timeline']['diagnosis']['status'],'failure')

    def test_unverified_and_incomplete(self):
        # The old GET precedes the rolling window when its response arrives.
        parts=exchange()
        missing=parts[:-1]+[packet(b'x',udp=True)]*4096+parts[-1:]
        for packets in [missing,parts[-1:]]:
            cases=native([('failure_list',{})],'--keep-failures',*self.source(packets))[0]['structuredContent']
            self.assertEqual((cases['retained'],cases['unverified']),(0,1))
        packets=exchange(200)+list(quic_samples())+[packet(b'GE',client=54000)]
        cases=native([('failure_list',{})],*self.source(packets),'--keep-failures')[0]['structuredContent']
        self.assertEqual((cases['retained'],cases['unverified']),(0,0))

    def test_oldest_first(self):
        packets=[]
        for i in range(36):
            packets.extend(exchange(403 if i%2 else 503,51000+i))
        with session(*self.source(packets)) as call:
            cases=call('failure_list')['result']['structuredContent']
            self.assertEqual((cases['retained'],cases['evicted']),(32,4))
            self.assertLessEqual(cases['bytes'],cases['limits']['maxBytes'])
            ids=[k['id'] for k in cases['items']]
            prefix=ids[0].split('#')[0]+'#'
            self.assertEqual(ids,[prefix+str(i) for i in range(144,16,-4)])
            self.assertTrue(call('failure_get',id=prefix+'16')['result']['isError'])
            self.assertEqual([k['op'] for k in cases['items'][:2]],['HTTP_4XX','HTTP_5XX'])

    def test_pipeline_and_long_chain(self):
        with session(*self.source(pipeline())) as call:
            item=call('failure_list')['result']['structuredContent']['items'][0]
            doc=call('failure_get',id=item['id'])['result']['structuredContent']['snapshot']
            self.assertEqual([r['id'] for r in doc['frames']],[2,5])
        data=b'GET /a-very-long-request-path HTTP/1.1\r\n\r\n'
        packets=[packet(data[i:i+1],100+i) for i in range(23)]+[
            packet(data[23:],123),packet(b'HTTP/1.1 500 Err\r\n',reverse=True)]
        with session(*self.source(packets)) as call:
            case=call('failure_list')['result']['structuredContent']['items'][0]
            result=call('failure_get',id=case['id'])['result']['structuredContent']
            self.assertEqual(len(result['timeline']['items']),25)
            self.assertIsNone(result['timeline']['nextOffset'])
            self.assertEqual(len(result['snapshot']['frames']),25)
