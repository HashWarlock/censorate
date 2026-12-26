import json
from pathlib import Path
import struct
import subprocess
import sys
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import censorate_mcp as mcp
from memory import Window

EVENTS = [json.loads(line) for line in Path('sample/events.jsonl').read_text().splitlines()]


class GraphTest(unittest.TestCase):
    def setUp(self):
        self.graph = Window()
        for event in EVENTS:
            self.graph.add(event, len(json.dumps(event)))

    def test_evidence_and_neighbors(self):
        event = self.graph.query('memory_get', {'id':'packet:20'})
        self.assertEqual(event['op'], 'HTTP_404')
        self.assertEqual(event['related'], 19)
        self.assertEqual([l['offset'] for l in event['layers']], [0,14,34,54])
        self.assertNotIn('hex', event)
        links = self.graph.query('memory_neighbors', {'id':'packet:20'})['items']
        pairs = {(x['relation'], x['peer']['id']) for x in links}
        self.assertIn(('related_to','packet:19'), pairs)
        self.assertIn(('in_flow','flow:6'), pairs)
        self.assertIn(('has_layer','protocol:HTTP'), pairs)
        self.assertIn(('from','endpoint:192.0.2.20:80'), pairs)
        dns_links = self.graph.query('memory_neighbors', {'id':'packet:6'})['items']
        self.assertTrue(any(e['relation']=='possible_dns_match' and e['direction']=='in' for e in dns_links))
        self.assertEqual(self.graph.query('memory_search', {'query':'HTTP_404','kind':'packet'})['items'][0]['id'], 'packet:20')
        first = self.graph.query('memory_neighbors', {'id':'flow:6','limit':2})
        self.assertEqual(first['nextOffset'], 2)
        self.assertEqual(first['total'], 9)

    def test_eviction(self):
        graph = Window(capacity=2, byte_limit=300)
        for e in EVENTS[:20]:
            graph.add(e, 200)
        self.assertEqual(graph.query('capture_summary', {})['evicted'], 19)
        self.assertFalse(graph.query('memory_get', {'id':'packet:20'})['related_retained'])
        self.assertFalse(any(e['peer']['id']=='packet:19' for e in graph.query('memory_neighbors', {'id':'packet:20'})['items']))
        with self.assertRaises(ValueError):
            graph.query('memory_get', {'id':'packet:1'})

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
            'invalid', call(8,'ping')]
        data = subprocess.check_output([sys.executable, 'censorate_mcp.py'], text=True,
                                       input='\n'.join(requests)+'\n', timeout=10)
        replies = {x['id']:x for x in map(json.loads,data.splitlines())}
        self.assertEqual(replies[0]['error']['code'], -32002)
        self.assertEqual(replies[1]['result']['serverInfo']['name'], 'censorate')
        self.assertEqual(replies[2]['result']['tools'], mcp.TOOLS)
        self.assertTrue(all(t['annotations']['readOnlyHint'] for t in mcp.TOOLS))
        self.assertEqual(replies[3]['result']['structuredContent']['decoded'], 48)
        self.assertEqual(replies[4]['result']['structuredContent']['op'], 'HTTP_404')
        self.assertTrue(replies[5]['result']['isError'])
        self.assertEqual(replies[6]['error']['code'], -32602)
        self.assertEqual(replies[7]['error']['code'], -32602)
        self.assertEqual(replies[None]['error']['code'], -32700)
        self.assertEqual(replies[8]['result'], {})

    def test_live_stream_before_close(self):
        # Test the live subprocess boundary without requiring a local NIC.
        command = [sys.executable, '-c',
                   'import sys,time;sys.stdout.buffer.write(open("sample/traffic.pcap","rb").read());sys.stdout.flush();time.sleep(20)']
        with patch.object(mcp.censorate,'list_devices',return_value=('dumpcap',[],{'test0':'lab'})), \
             patch.object(mcp.censorate,'command',return_value=command), \
             mcp.source(SimpleNamespace(live='test0', scope='all')) as graph:
            for _ in range(100):
                summary = graph.query('capture_summary',{})
                if summary['decoded']==48:
                    break
                time.sleep(.03)
            self.assertEqual((summary['decoded'],summary['status']),(48,'live'))
            self.assertEqual(graph.query('memory_get',{'id':'packet:20'})['related'],19)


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
