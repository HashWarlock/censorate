"""Compare reported outcomes against known exchanges and inconclusive controls."""
import json
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_graph import native, EVENTS
from test_snapshot import example, CAPTURE
from test_stream import encode, packet, pipeline, quic_samples


def messages(ids, *source, tool='flow_timeline', **params):
    requests=[(tool,dict(id=i if isinstance(i,str) else 'packet:'+str(i),**params)) for i in ids]
    return [r.get('structuredContent') for r in native(requests,*source)]


def http_chain():
    doc=example()
    req,res=doc['frames'][-2:]
    for row in [req,res]:
        row['size']+=12
        row['layers'].append(dict(name='HTTP',n=12))
    res['src'],res['dst']=req['dst'],req['src']
    return doc


class Timeline(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir='build')
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)

    def source(self,data):
        file=self.root/'case.pcap'
        file.write_bytes(data)
        return '--pcap',str(file)

    def snapshot(self,doc):
        file=self.root/'case.censorate.json'
        file.write_text(json.dumps(doc))
        return '--snapshot',str(file)

    def test_observations_and_limits(self):
        rows=messages([20,45,47,36,48,11,'flow:6',19])
        for report,(status,layer,ids) in zip(rows,[
            ('failure','HTTP',[19,20]),('failure','DNS',[44,45]),('failure','TCP',[46,47]),
            ('unknown','TLS',[36]),('unknown','Flow',[48]),('success','HTTP',[10,11])]):
            d=report['diagnosis']
            self.assertEqual((d['status'],d['layer']),(status,layer))
            self.assertEqual(d['citations'],['packet:'+str(i) for i in ids])
            self.assertTrue(d['unknown'] and d['observed'])
            self.assertNotIn('192.0.',json.dumps(report))
            self.assertNotIn('/missing',json.dumps(report))
        self.assertEqual(rows[0],rows[-1])
        self.assertEqual(rows[0],rows[-2])
        self.assertEqual(rows[2]['possibleDns'],dict(kind='possible_dns_match',available=True,
                                                       **{'from':'packet:46','to':'packet:6'}))
        self.assertEqual([item['frame'] for item in rows[2]['items']],[46,47])
        self.assertEqual(rows[0]['diagnosis']['responseUs'],EVENTS[19]['us']-EVENTS[18]['us'])
        self.assertEqual(rows[0]['durationUs'],33681)
        self.assertEqual(rows[0]['items'][4]['direction'],'B>A')
        self.assertEqual(rows[0]['items'][3]['direction'],'A>B')

    def test_pages_and_compact_query(self):
        report=messages(['flow:6'])[0]
        pages=[messages([20],offset=i,limit=4)[0] for i in [0,4,8]]
        self.assertEqual([r['nextOffset'] for r in pages],[4,8,None])
        self.assertEqual([e for r in pages for e in r['items']],report['items'])
        self.assertTrue(all(r['diagnosis']==report['diagnosis'] for r in pages))
        small=messages(['flow:6'],tool='diagnose_flow')[0]
        self.assertEqual(small,{k:v for k,v in report.items() if k not in ('items','nextOffset')})
        self.assertEqual(messages(['endpoint:abc','flow:0','packet:0','packet:02','flow:9999','packet:4294967296']),[None]*6)

    def test_pipeline_and_unpaired(self):
        source=self.source(encode(pipeline()))
        rows=messages([1,2,3,4,5,'flow:1'],*source)
        self.assertEqual([r['diagnosis']['status'] for r in rows],
                         ['success','failure','unknown','success','failure','failure'])
        self.assertEqual(rows[0]['diagnosis']['citations'],['packet:1','packet:4'])
        self.assertEqual(rows[1]['diagnosis']['citations'],['packet:2','packet:5'])
        for code in [403,404,500,503]:
            req=packet(b'POST /synthetic HTTP/1.1\r\n')
            res=packet(f'HTTP/1.1 {code} Example\r\n'.encode(),reverse=True)
            doc=messages([1],*self.source(encode([req,res])))[0]
            self.assertEqual(doc['diagnosis']['status'],'failure')
            self.assertEqual(doc['items'][1]['op'],'HTTP_404' if code==404 else f'HTTP_{code//100}XX')
            self.assertEqual(messages([1],*self.source(encode([res])))[0]['diagnosis']['status'],'unknown')
        quic=packet(next(quic_samples()),port=443,udp=True)
        self.assertEqual(messages([1],*self.source(encode([quic])))[0]['diagnosis']['status'],'unknown')
        self.assertEqual(messages([1],*self.source(encode([packet(b'GE')])))[0]['diagnosis']['status'],'incomplete')

    def test_snapshots_and_unsupported_links(self):
        for version in ['0.5.0','0.6.0']:
            case=http_chain()
            case['decoder']=version
            source=self.snapshot(case)
            report,foreign=messages([CAPTURE+'#5008','0'*32+'#5008'],*source)
            self.assertIsNone(foreign)
            self.assertEqual(report['scope'],'snapshot')
            self.assertEqual(report['diagnosis']['status'],'failure')
            self.assertEqual(report['diagnosis']['citations'],[CAPTURE+'#'+str(i) for i in (5001,5003,5005,5008)])
            self.assertTrue(all(e['relativeUs'] is None for e in report['items']))
            self.assertIsNone(report['durationUs'])
            self.assertIsNone(report['diagnosis']['responseUs'])
            del case['frames'][1]
            d=messages([5008],*self.snapshot(case))[0]['diagnosis']
            self.assertEqual(d['missingFrames'],[5003])
            self.assertEqual(d['status'],'incomplete')
            self.assertNotIn(CAPTURE+'#5003',d['citations'])
        for field,value in [('flow',42),('op','TCP_SYN'),('dst',2)]:
            case=http_chain()
            case['frames'][-2][field]=value
            self.assertEqual(messages([5008],*self.snapshot(case))[0]['diagnosis']['status'],'unknown')
        case=http_chain()
        case['decoder']='0.5.0'
        case['frames'][-1]['op']='HTTP_5XX'
        reject=subprocess.run(['build/censorate','mcp',*self.snapshot(case)],
                              capture_output=True,input=b'',timeout=5)
        self.assertNotEqual(reject.returncode,0)

    def test_window_and_clocks(self):
        base=Path('sample/traffic.pcap').read_bytes()
        n=24+sum(16+r['size'] for r in EVENTS[:35])
        doc=messages([20],*self.source(base[:24]+base[24:]*85+base[24:n]))[0]
        self.assertEqual(doc['scope'],'retained')
        self.assertEqual(doc['diagnosis']['missingFrames'],[19])
        self.assertEqual(doc['diagnosis']['status'],'incomplete')
        wire=bytearray(encode(pipeline()))
        struct.pack_into('<I',wire,24,4)
        doc=messages([1],*self.source(wire))[0]
        # The decoder starts a new flow on clock reversal. No attribution
        # or response interval may cross that boundary.
        self.assertEqual(doc['diagnosis']['status'],'unknown')
        self.assertIsNone(doc['diagnosis']['responseUs'])
        self.assertEqual([i['frame'] for i in doc['items']],[1])
        report=messages([1],*self.source(encode([b'x',b'y'])))[0]
        self.assertIsNone(report['flow'])
        self.assertEqual(report['total'],1)
