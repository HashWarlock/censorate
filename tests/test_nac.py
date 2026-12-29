"""Authorized, deterministic offline lab. No probes, device handles or network traffic."""
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from test_failures import session
from test_graph import native
from test_stream import encode, packet

PRINTER='02:00:00:00:00:11'
GUEST='02:00:00:00:00:22'
ID='a'*32
ASSET=dict(id=ID,name='PR-01',site='Lab',owner='Facilities',group='Printers',mac=PRINTER,retired=False)
RULE=dict(site='Lab',group='Printers',proof='certificate',service='Print service',role='Print only')
LAB=dict(schema='censorate.nac.v1',version=1,site='Lab',assets=[ASSET],rules=[RULE])


def announce(mac=PRINTER,address=10,vlan=30,sender=None):
    def raw(s):
        return bytes.fromhex(s.replace(':',''))
    src=raw(mac)
    ip=bytes([192,0,2,address])
    return (b'\xff'*6+src+struct.pack('!3H',0x8100,vlan,0x0806)+
            struct.pack('!HHBBH',1,0x0800,6,4,1)+raw(sender or mac)+ip+bytes(6)+ip+bytes(14))


def pilot():
    return encode([announce(),announce(address=41),announce(GUEST,10)],2_000_000)


def report():
    return dict(schema='censorate.decision.v1',mode='simulation',captureId='c'*32,source='replay',
                firstFrame=1,lastFrame=2,version=1,
                inputs=dict(identity='candidate',proof='certificate',matches=1,required='certificate'),
                decision=dict(result='propose',reason='simulated_match'))


class NetworkAccess(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir='build')
        self.addCleanup(tmp.cleanup)
        self.cfg=Path(tmp.name)/'devices.nac.json'
        self.file=Path(tmp.name)/'example.pcap'

    def source(self,data=None,**changes):
        self.file.write_bytes(pilot() if data is None else data)
        self.cfg.write_text(json.dumps(dict(LAB,**changes)))
        return ['--registry',str(self.cfg),'--pcap',str(self.file)]

    def test_reuse(self):
        self.assertEqual(Path('sample/printer.pcap').read_bytes(),pilot())
        self.assertEqual(json.loads(Path('sample/printer.nac.json').read_text()),LAB)
        with session(*self.source()) as call:
            def query(name,**args):
                return call(name,**args)['result']['structuredContent']
            data=query('device_list')
            self.assertFalse(data['enforced'])
            self.assertEqual(data['source'],'replay')
            p,g=data['items']
            self.assertEqual(p['addresses'],{'192.0.2.10':1,'192.0.2.41':2})
            self.assertEqual([p['firstFrame'],p['lastFrame'],p['frames'],p['asset'],p['segment']],[1,2,2,ID,'30'])
            self.assertEqual(query('memory_get',id=p['citation'])['frame'],2)
            self.assertEqual(g['address'],'192.0.2.10')
            self.assertIsNone(g['asset'])
            self.assertEqual(p['decision']['reason'],'session_required')
            self.assertEqual(query('device_list',limit=1)['nextOffset'],1)
            self.assertEqual(query('device_list',offset=1)['items'],[g])
            for row,asset,proof,expect in [
                (p,ID,'certificate','simulated_match'),(p,ID,'managed','simulated_match'),
                (p,ID,'expired','expired_session'),(p,'b'*32,'certificate','session_mismatch'),
                (g,ID,'certificate','unknown_device'),(p,ID,'none','session_required')]:
                result=query('policy_simulate',id=row['id'],proof=proof,asset=asset,current='Onboarding')
                self.assertFalse(result['enforced'])
                item,=result['items']
                self.assertEqual(item['decision']['reason'],expect)
                self.assertEqual(item['proposed'],'Print only' if expect=='simulated_match' else None)
            self.assertEqual(query('device_list'),data)
            for forbidden in ('apply','path','live','registry','role'):
                self.assertEqual(call('policy_simulate',id=p['id'],**{forbidden:'x'})['error']['code'],-32602)
            self.assertEqual(call('policy_simulate',id=p['id'],proof='verified')['error']['code'],-32602)
            self.assertTrue(call('decision_get')['result']['isError'])
        with session(*self.source()) as other:
            self.assertTrue(other('policy_simulate',id=p['id'])['result']['isError'])

    def test_holds(self):
        for case,why in [
            (dict(assets=[ASSET,dict(ASSET,id='b'*32)]),'conflicting_evidence'),
            (dict(assets=[dict(ASSET,retired=True)]),'retired_asset'),
            (dict(site='Elsewhere'),'unknown_device'),
            (dict(rules=[]),'no_matching_rule'),
            (dict(rules=[RULE,dict(RULE,role='Guest')]),'conflicting_rules'),
            (dict(rules=[dict(RULE,proof='managed')]),'insufficient_proof'),
            (dict(data=encode([announce(),announce(GUEST)],300_000_000)),'stale_observation'),
            (dict(data=encode([announce(),announce(vlan=40)])),'conflicting_evidence'),
            (dict(data=encode([announce(sender=GUEST)])),'conflicting_evidence')]:
            with self.subTest(why=why),session(*self.source(**case)) as call:
                rows=call('device_list')['result']['structuredContent']['items']
                row=call('policy_simulate',id=rows[0]['id'],proof='certificate',asset=ID)['result']['structuredContent']['items'][0]
                self.assertEqual(row['decision']['reason'],why)
                self.assertIsNone(row['proposed'])

    def test_source_only(self):
        unicast=packet(b'test',udp=True)
        unicast=unicast[:6]+bytes.fromhex('020000000011')+unicast[12:]
        trace=encode([announce()[:32],announce('ff:ff:ff:ff:ff:ff'),announce('01:00:00:00:00:01'),
                      announce('00:00:00:00:00:00'),unicast])
        data=native([('device_list',{})],*self.source(trace))[0]['structuredContent']
        self.assertEqual(data['total'],1)
        row,=data['items']
        self.assertEqual([row['frames'],row['signals'],row['segment'],row['address']],[1,['IPv4'],'untagged','192.0.2.1'])

    def test_age_capacity_and_signal_limits(self):
        # Retain the latest eight address citations without importing the destination.
        rows=native([('device_list',{})],*self.source(encode([announce(address=i) for i in range(1,11)])))
        row,=rows[0]['structuredContent']['items']
        self.assertEqual(len(row['addresses']),8)
        self.assertEqual(row['addresses']['192.0.2.10'],10)
        trace=encode([announce()])+encode([announce(GUEST)])[24:]
        # Backward time cannot support authorizing a prior observation.
        data=bytearray(trace)
        struct.pack_into('<I',data,24,2)
        row=native([('device_list',{})],*self.source(data))[0]['structuredContent']['items'][0]
        self.assertEqual(row['decision']['reason'],'stale_observation')
        trace=encode([announce('02:11:22:33:%02x:%02x'%(i//256,i%256)) for i in range(1025)])
        rows=native([('device_list',dict(limit=1))],*self.source(trace))[0]['structuredContent']
        self.assertEqual((rows['total'],rows['omittedFrames']),(1024,1))
        self.assertEqual(rows['items'][0]['identity'],'conflict')

    def test_discovery_dhcp_ipv6_and_qinq(self):
        dhcp=b'\x01\x01\x06\0'+struct.pack('!I',42)+bytes(228)+bytes.fromhex('63825363350101ff')
        datagram=bytearray(packet(dhcp,client=68,port=67,udp=True))
        datagram[6:12]=bytes.fromhex('020000000011')
        datagram[26:30]=bytes(4)
        ip=bytes.fromhex('6000000000083a40')+bytes.fromhex('20010db8000000000000000000000001')+bytes(16)
        frame=bytes(6)+bytes.fromhex('02000000002288a800018100000286dd')+ip+bytes.fromhex('8000000000010002')
        result=native([('device_list',{})],*self.source(encode([bytes(datagram),frame])))[0]['structuredContent']
        rows={row['mac']:row for row in result['items']}
        self.assertEqual(rows[PRINTER]['signals'],['DHCP'])
        self.assertEqual(rows[PRINTER]['address'],'')
        self.assertEqual(rows[GUEST]['signals'],['IPv6'])
        self.assertEqual(rows[GUEST]['segment'],'1/2')

    def test_report_and_rejection(self):
        doc=report()
        self.cfg.write_text(json.dumps(doc))
        value=native([('decision_get',{})],'--decision',str(self.cfg))[0]['structuredContent']
        self.assertTrue(value['reported'])
        self.assertEqual(value['report'],doc)
        for bad in [dict(doc,inputs=dict(doc['inputs'],required='managed')),dict(doc,private='oops'),dict(doc,decision=dict(result='allow')),dict(doc,version=0),
                    dict(doc,inputs=dict(doc['inputs'],proof='expired')),dict(doc,lastFrame=0)]:
            self.cfg.write_text(json.dumps(bad))
            self.reject('--decision',str(self.cfg))
        for changes in [dict(assets=[ASSET]*2),dict(assets=[dict(ASSET,mac='ff:ff:ff:ff:ff:ff')]),
                        dict(rules=[RULE]*65),dict(secret='x'),dict(site='<script>')]:
            self.reject(*self.source(**changes))
        self.reject('--decision',str(self.cfg),'--live','lo')
        self.reject('--snapshot',str(self.cfg),'--registry',str(self.cfg))

    def reject(self,*args):
        proc=subprocess.run(['build/censorate','mcp',*args],input=b'',capture_output=True,timeout=5)
        self.assertEqual(proc.returncode,1,proc)
        self.assertFalse(proc.stdout)
