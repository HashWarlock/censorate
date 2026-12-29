"""Exercise the packaged FTLC decoder and the read-only admission report loader."""
import copy
import json
from pathlib import Path
import subprocess as sp
import tempfile
import unittest

from test_graph import rpc, native
from test_nac import announce, GUEST, encode

TRACE='sample/admission.pcap'
REPORT='sample/admission-example.json'


def packets():
    return encode([announce(),announce(address=41),announce(GUEST)]+
                  [announce(address=ip) for ip in [41,41,52,53]],2_000_000)


class Admission(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir='build')
        self.addCleanup(tmp.cleanup)
        self.report=Path(tmp.name)/'run.admission.json'
        self.doc=json.loads(Path(REPORT).read_text())

    def reject(self,raw,*extra):
        self.report.write_bytes(raw if isinstance(raw,bytes) else json.dumps(raw).encode())
        p=sp.run(['build/censorate','mcp','--admission',self.report,*extra],
                 capture_output=True,stdin=sp.DEVNULL,timeout=6)
        self.assertNotEqual(0,p.returncode)
        self.assertEqual(b'',p.stdout)

    def test_trace_and_guest(self):
        self.assertEqual(Path(TRACE).read_bytes(),packets())
        items,other=native([('device_list',{}),('admission_get',{})],'--pcap',TRACE)
        self.assertTrue(other['isError'])
        printer,guest=items['structuredContent']['items']
        self.assertEqual(printer['frames'],6)
        self.assertEqual(guest['addresses'],{'192.0.2.10':3})
        self.assertEqual(printer['addresses']['192.0.2.10'],1)
        self.assertEqual(printer['addresses']['192.0.2.53'],7)
        self.assertTrue(all(r['asset'] is None for r in [printer,guest]))

    def test_separate_approvals_and_readbacks(self):
        r,=native([('admission_get',{})],'--admission',REPORT)
        d=r['structuredContent']
        self.assertEqual(d,dict(simulationOnly=True,reported=True,enforced=False,report=self.doc))
        rows=self.doc['events']
        self.assertEqual([r['observed'] for r in rows],
                         ['Onboarding','Onboarding',None,'Print only',None,'Onboarding',
                          'Onboarding','Print only','Print only','Onboarding'])
        self.assertEqual([r['frame'] for r in rows],[2,2,2,4,4,5,5,6,6,7])
        self.assertEqual([r['session'] for r in rows],['LAB-01']*7+['LAB-02']*2+['LAB-03'])
        self.assertEqual([r['approval']['scope'] for r in rows if 'approval' in r],['active_session','one_join'])
        self.assertEqual(rows[-1]['stage'],'complete')
        self.assertTrue(all(row['guest']=='Onboarding' for row in rows))

    def test_reject_tampering_and_other_sources(self):
        for patch in [dict(mode='live'),dict(enforced=True),dict(next=['apply']),dict(token='private'),
                      dict(captureId='unknown'),dict(events=[]),dict(events=self.doc['events']*3)]:
            self.reject({**self.doc,**patch})
        for i,patch in [(1,dict(step='apply')),(1,dict(approval={})),(2,dict(observed='Print only')),
                        (3,dict(port='Port 9')),(4,dict(guest='Print only')),(6,dict(version=2)),
                        (7,dict(frame=2)),(9,dict(reason='forged'))]:
            doc=copy.deepcopy(self.doc)
            doc['events'][i].update(patch)
            self.reject(doc)
        self.reject(b'{"enforced":true,'+json.dumps(self.doc).encode()[1:])
        self.reject(b' '*262145)
        for args in [('--live','lo'),('--decision',REPORT),('--registry','sample/printer.nac.json'),
                     ('--pcap',TRACE),('--keep-failures',)]:
            self.reject(self.doc,*args)

    def test_mcp_disallows_action_arguments(self):
        calls=[rpc('initialize',0,protocolVersion='2025-11-25'),
               '{"jsonrpc":"2.0","method":"notifications/initialized"}',rpc('tools/list',1)]
        for i,(name,args) in enumerate([('admission_get',{'step':'apply'}),('admission_get',{'path':TRACE}),
                                        ('identity_review',{}),('device_list',{}),('approve',{})]):
            calls.append(rpc('tools/call',i+2,name=name,arguments=args))
        rows=sp.check_output(['build/censorate','mcp','--admission',REPORT],
            text=True,input='\n'.join(calls)+'\n',timeout=6).splitlines()
        replies=list(map(json.loads,rows))
        tool,=replies[1]['result']['tools']
        self.assertEqual('admission_get',tool['name'])
        self.assertTrue(tool['annotations']['readOnlyHint'])
        self.assertEqual(len(replies),7)
        for r in replies[2:]:
            self.assertEqual(-32602,r['error']['code'])
