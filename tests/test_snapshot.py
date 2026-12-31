"""Snapshot contract, graph identity and input limits. Only synthetic evidence."""
import copy
import csv
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from test_graph import native

SPEC=json.loads(Path('docs/snapshot-v1.json').read_text())
CAPTURE='9b3d2c0f'*4


def observation(frame,op,related=0,extra=None):
    return dict(id=frame,flow=8,op=op,related=related,additionalFrames=extra or [],
                size=54,src=2,dst=1,layers=[dict(name='Ethernet',n=14),
                dict(name='IPv4',n=20),dict(name='TCP',n=20)])


def example():
    data=dict(schema=SPEC['properties']['schema']['const'],ftlc=SPEC['properties']['ftlc']['default'])
    data['decoder']=SPEC['properties']['decoder']['default']
    data.update(mode='redacted',captureId=CAPTURE,focus=5008,frames=[
        observation(5001,'TCP_PART'),observation(5003,'TCP_PART',5001),
        observation(5005,'HTTP_GET',5001,[5003]),observation(5008,'HTTP_404',5005)])
    return data


class Snapshots(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir='build')
        self.addCleanup(tmp.cleanup)
        self.file=Path(tmp.name)/'test.censorate.json'

    def read(self,doc,*queries):
        self.file.write_text(json.dumps(doc))
        return [r.get('structuredContent') for r in native(queries,'--snapshot',str(self.file))]

    def reject(self,data,*flags):
        self.file.write_bytes(data if isinstance(data,bytes) else json.dumps(data).encode())
        out=subprocess.run(['build/censorate','mcp','--snapshot',self.file,*flags],
                           stdin=subprocess.DEVNULL,capture_output=True,timeout=5)
        self.assertNotEqual(out.returncode,0)
        self.assertFalse(out.stdout)

    def test_contract_matches_compiler_and_operations(self):
        self.assertEqual(SPEC['properties']['ftlc']['default'],Path('plugin/ftlc.rev').read_text().strip())
        self.assertEqual(set(SPEC['x-ftlcVersions']),set(SPEC['properties']['ftlc']['enum']))
        self.assertEqual(SPEC['x-ftlcVersions'][SPEC['properties']['ftlc']['default']],'0.5.9')
        self.assertEqual({r['const']:r['title'] for r in SPEC['$defs']['operation']['oneOf']},
                         {r['op']:r['title'] for r in csv.DictReader(Path('intents.csv').read_text().splitlines())})
        self.assertEqual(SPEC['properties']['frames']['maxItems'],128)
        self.assertEqual(SPEC['x-maxBytes'],1048576)

    def test_read_previous_compiler_snapshot(self):
        for revision in ('2233c5577e30965c7735b2ea15bb3e5c34c0a0a5',
                         'cc98f0da2cf7b166fa86f9a00ac3aade85117304',
                         '48c7655ab593d9dcc4db158b709341d89e688f54'):
            with self.subTest(ftlc=revision):
                doc=dict(example(),ftlc=revision)
                summary,=self.read(doc,('capture_summary',{}))
                self.assertEqual(summary['snapshot']['focusCitation'],CAPTURE+'#5008')
                self.assertEqual(summary['snapshot']['ftlc'],revision)
        self.reject(dict(example(),ftlc='0'*40))

    def test_export_schema(self):
        try:
            from jsonschema import Draft202012Validator
        except ImportError:
            self.skipTest('Install jsonschema for the independent contract check')
        Draft202012Validator.check_schema(SPEC)
        validator=Draft202012Validator(SPEC)
        doc=example()
        validator.validate(doc)
        doc['frames'][0]['evidence']='unexpected metadata'
        self.assertFalse(validator.is_valid(doc))

    def test_focus_and_sparse_references(self):
        summary,get,neighbors,wrong,search=self.read(example(),
            ('capture_summary',{}),('memory_get',{'id':CAPTURE+'#5008'}),
            ('memory_neighbors',{'id':CAPTURE+'#5005'}),
            ('memory_get',{'id':'0'*32+'#5008'}),('memory_search',{'query':'HTTP_404','kind':'packet'}))
        self.assertEqual(summary['snapshot']['missingFrames'],[])
        self.assertEqual(summary['snapshot']['focusCitation'],CAPTURE+'#5008')
        self.assertEqual((summary['first'],summary['last'],summary['retained']),(5001,5008,4))
        self.assertEqual(get['citation'],search['items'][0]['citation'])
        self.assertEqual([l['offset'] for l in get['layers']],[0,14,34])
        self.assertEqual(get['src'],'Peer 2')
        self.assertEqual({e['peer']['id']
            for e in neighbors['items'] if e['peer']['kind']=='packet'},
            {'packet:5001','packet:5003','packet:5008'})
        self.assertIsNone(wrong)

    def test_missing_reference_propagates_without_renumbering(self):
        doc=example()
        del doc['frames'][1]
        summary,response,missing,request=self.read(doc,('capture_summary',{}),
            ('memory_get',{'id':'packet:5008'}),('memory_get',{'id':'packet:5003'}),
            ('memory_get',{'id':'packet:5005'}))
        self.assertEqual(summary['snapshot']['missingFrames'],[5003])
        self.assertEqual(request['missingFrame'],5003)
        self.assertEqual(response['missingFrame'],5003)
        self.assertEqual(response['confidence'],'Limited')
        self.assertIsNone(missing)

    def test_no_other_sources(self):
        for flags in [('--live','lo'),('--pcap','sample/traffic.pcap'),
                      ('--scope','all'),('--snapshot','any')]:
            self.reject(example(),*flags)
        for data in [b'{}', b'['*4096+b']'*4096,b' '*1048577, b'{"schema":',b'\xff']:
            self.reject(data)

    def test_rejects_hidden_data_and_invalid_graphs(self):
        valid=example()
        for key,value in [('schema','v2'),('captureId','filename'),('focus',1),
                          ('ftlc','unknown'),('decoder','unknown'),('mode','raw'),('hex','aabb')]:
            self.reject({**valid,key:value})
        for key,value in [('op','UNRECOGNIZED'),('id',-42),('flow',2**32),('related',5008),
                          ('src','192.0.2.1'),('size',55),('layers',[dict(name='Other',n=54,detail='private')]),
                          ('additionalFrames',[5005]),('additionalFrames',[4]*33),
                          ('context','private'),('evidence','private'),('hex','aabb')]:
            with self.subTest(field=key):
                doc=copy.deepcopy(valid)
                doc['frames'][-1][key]=value
                self.reject(doc)
        for earlier in [observation(3,'UDP_DATA'),valid['frames'][0]]:
            self.reject({**valid,'frames':[earlier,*valid['frames']]})
        self.reject({**valid,'frames':[observation(i,'TCP_PART',i-1) for i in range(1,130)],'focus':129})
