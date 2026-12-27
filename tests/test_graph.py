import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from reference_graph import Window

EVENTS = [json.loads(line) for line in Path('sample/events.jsonl').read_text().splitlines()]
TOOLS = json.loads(Path('docs/mcp-tools.json').read_text())['tools']


def rpc(method, ident, **params):
    return json.dumps(dict(jsonrpc='2.0',id=ident,method=method,params=params))


def native(queries, *args):
    messages = [rpc('initialize',0,protocolVersion='2025-11-25'),
                '{"jsonrpc":"2.0","method":"notifications/initialized"}']
    messages += [rpc('tools/call',i+1,name=name,arguments=values)
                 for i,(name,values) in enumerate(queries)]
    out = subprocess.check_output(['build/censorate','mcp',*args],
               input='\n'.join(messages)+'\n',text=True,timeout=15)
    replies = [json.loads(row)['result'] for row in out.splitlines()[1:]]
    assert len(queries) == len(replies)
    return replies


class GraphTest(unittest.TestCase):
    def setUp(self):
        self.graph = Window()
        for event in EVENTS:
            self.graph.add(event, len(json.dumps(event)))
        self.graph.set_status('complete')

    def test_native_parity(self):
        queries = [('capture_summary',{})]
        refs = ['packet:'+str(i) for i in range(1,49)]
        refs += ['flow:6','operation:TCP_SYN','endpoint:192.0.2.10','protocol:HTTP']
        queries += [(name,{'id':ref}) for ref in refs for name in ('memory_get','memory_neighbors')]
        queries += [('memory_search',{'query':q}) for q in ('TCP','HTTP_404','get /missing','192.0.2.20','flow','tls')]
        for (name,args),reply in zip(queries,native(queries)):
            self.assertEqual(reply['structuredContent'],self.graph.query(name,args))
            self.assertEqual(json.loads(reply['content'][0]['text']),reply['structuredContent'])

    def test_evidence_and_neighbors(self):
        replies = native([
            ('memory_get',{'id':'packet:20'}), ('memory_neighbors',{'id':'packet:20'}),
            ('memory_neighbors',{'id':'packet:6'}), ('memory_search',{'query':'HTTP_404','kind':'packet'}),
            ('memory_neighbors',{'id':'flow:6','limit':2})])
        event,neighbors,dns,search,first = (r['structuredContent'] for r in replies)
        self.assertEqual(event['op'], 'HTTP_404')
        self.assertEqual(event['related'], 19)
        self.assertEqual([l['offset'] for l in event['layers']], [0,14,34,54])
        self.assertNotIn('hex', event)
        links = neighbors['items']
        pairs = {(x['relation'], x['peer']['id']) for x in links}
        self.assertIn(('related_to','packet:19'), pairs)
        self.assertIn(('in_flow','flow:6'), pairs)
        self.assertIn(('has_layer','protocol:HTTP'), pairs)
        self.assertIn(('from','endpoint:192.0.2.20:80'), pairs)
        dns_links = dns['items']
        self.assertTrue(any(e['relation']=='possible_dns_match' and e['direction']=='in' for e in dns_links))
        self.assertEqual(search['items'][0]['id'], 'packet:20')
        self.assertEqual(first['nextOffset'], 2)
        self.assertEqual(first['total'], 9)

    def test_eviction(self):
        pcap = Path('sample/traffic.pcap').read_bytes()
        n = 24 + sum(16+event['size'] for event in EVENTS[:35])
        # Exactly 4,115 frames. The first retained packet has an evicted peer.
        with tempfile.NamedTemporaryFile(dir='build') as f:
            f.write(pcap[:24]+pcap[24:]*85+pcap[24:n])
            f.flush()
            info,event,edges,gone = native([
                ('capture_summary',{}),('memory_get',{'id':'packet:20'}),
                ('memory_neighbors',{'id':'packet:20'}),('memory_get',{'id':'packet:1'})],
                '--pcap',f.name)
        self.assertEqual(info['structuredContent']['evicted'],19)
        self.assertFalse(event['structuredContent']['related_retained'])
        self.assertFalse(any(e['peer']['id']=='packet:19' for e in edges['structuredContent']['items']))
        self.assertTrue(gone['isError'])

    def test_stdio(self):
        def call(i, method, **params):
            return json.dumps(dict(jsonrpc='2.0', id=i, method=method, params=params))
        requests = [
            call(0,'tools/list'),
            call(1,'initialize',protocolVersion='2025-11-25',capabilities={},clientInfo={'name':'test','version':'1'}),
            '{"jsonrpc":"2.0","method":"notifications/initialized"}',
            call(2,'tools/list'),
            call(3,'tools/call',name='capture_summary'),
            call(4,'tools/call',name='memory_get',arguments={'id':'packet:20'}),
            call(5,'tools/call',name='memory_get',arguments={'id':'packet:99'}),
            call(6,'tools/call',name='capture_summary',arguments={'path':'somewhere'}),
            call(7,'tools/call',name='memory_search',arguments={'query':'a','limit':True}),
            'invalid', call(8,'ping'),
            call(9,'tools/call',name='flow_timeline',arguments={'id':'flow:1','limit':101}),
            call(10,'tools/call',name='diagnose_flow',arguments={'id':'packet:20','path':'x'}),
            call(11,'tools/call',name='flow_timeline',arguments={'id':'flow:6','offset':-1})]
        data = subprocess.check_output(['build/censorate','mcp'], text=True,
                                       input='\n'.join(requests)+'\n', timeout=10)
        replies = {x['id']:x for x in map(json.loads,data.splitlines())}
        self.assertEqual(replies[0]['error']['code'], -32002)
        self.assertEqual(replies[1]['result']['serverInfo']['name'], 'censorate')
        self.assertEqual(replies[2]['result']['tools'], TOOLS)
        self.assertTrue(all(t['annotations']['readOnlyHint'] for t in TOOLS))
        self.assertEqual(replies[3]['result']['structuredContent']['decoded'], 48)
        self.assertEqual(replies[4]['result']['structuredContent']['op'], 'HTTP_404')
        self.assertTrue(replies[5]['result']['isError'])
        self.assertEqual(replies[6]['error']['code'], -32602)
        self.assertEqual(replies[7]['error']['code'], -32602)
        self.assertEqual(replies[None]['error']['code'], -32700)
        self.assertEqual(replies[8]['result'], {})
        for i in (9,10,11):
            self.assertEqual(replies[i]['error']['code'],-32602)

    def test_reassembly_links(self):
        node,edges=native([('memory_get',{'id':'packet:12'}),
                           ('memory_neighbors',{'id':'packet:12'})],'--pcap','sample/streams.pcap')
        self.assertEqual(node['structuredContent']['evidence'],'GET /order HTTP/1.1')
        links={(x['relation'],x['peer']['id']) for x in edges['structuredContent']['items']}
        self.assertIn(('related_to','packet:10'),links)
        self.assertIn(('reassembled_from','packet:11'),links)

    def test_bounded_requests(self):
        lines = ['['*100+']'*100, 'x'*70000, rpc('ping','ok')]
        out = subprocess.check_output(['build/censorate','mcp'],text=True,
                                      input='\n'.join(lines)+'\n',timeout=5)
        a,b,pong = map(json.loads,out.splitlines())
        self.assertEqual([a['error']['code'],b['error']['code']],[-32700,-32700])
        self.assertEqual(pong,{'id':'ok','jsonrpc':'2.0','result':{}})


class LinkTest(unittest.TestCase):
    def decode(self, data, link):
        file = struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,link)
        file += struct.pack('<IIII', 12, 0, len(data), len(data))+data
        native = subprocess.check_output(['build/analyze'],input=file)
        # make test builds both implementations. The native ZIP ships only FTLC.
        if Path('build/portable').is_file():
            self.assertEqual(native,subprocess.check_output(['build/portable'],input=file))
        e = json.loads(native)
        self.assertEqual(sum(l['n'] for l in e['layers']),len(data))
        return e

    def test_ipv6_and_vlan(self):
        echo = bytes.fromhex('8000000000010002')
        ip = bytes.fromhex('6000000000100040') + bytes(32)
        ip += bytes([58,0])+bytes(6)+echo
        for link, header in [(101,b''),(229,b''),(0,bytes(4)),(108,bytes(4)),
                             (113,bytes(14)+b'\x86\xdd'),(276,b'\x86\xdd'+bytes(18)),
                             (1,bytes(12)+bytes.fromhex('88a800018100000286dd'))]:
            e = self.decode(header+ip,link)
            self.assertEqual(e['op'],'ICMP_REQUEST')
            self.assertEqual(e['layers'][-2]['name'],'IPv6 ext')
        self.assertEqual(self.decode(ip[:-1],101)['op'],'INCOMPLETE')
        self.assertEqual(self.decode(ip[:6]+b'\x2c'+ip[7:43]+b'\x01'+ip[44:],101)['op'],'OTHER')
