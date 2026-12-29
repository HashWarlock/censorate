"""Build the offline operator queue from one recorded private lab run."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from viewer.build import packet_rows, render


def check(path):
    result=subprocess.run(['build/censorate','controllers','recovery',path],capture_output=True)
    if result.returncode not in (0,2):
        raise ValueError(f'Invalid lab journal {path.name}')
    return json.loads(result.stdout)


def collect(directory):
    if not __debug__:
        raise RuntimeError('Enable assertions for the lab evidence checks.')
    cases=json.loads((directory/'index.json').read_bytes())['cases']
    assert cases and len(set(cases))==len(cases)<=32
    rows=[]
    for name in cases:
        assert re.fullmatch('[a-z][a-z-]{0,31}',name)
        d=directory/name
        report=json.loads((d/'result.json').read_bytes())
        raw=(d/'transaction.json').read_text()
        final=check(d/'transaction.json')
        initial=check(d/'at-crash.json')
        assert initial['state']=='unresolved' and initial['approval']==final['approval']
        assert initial['events']==final['events'][:len(initial['events'])]
        assert len(initial['events'])<len(final['events']) and final['events'][len(initial['events'])]['kind']=='verify'
        assert report['case']==name and report['siteEnforcement'] is False
        assert report['restart']['signal']=='SIGKILL'
        assert all(report[k]==final[k] for k in ('state','reason','action','attention'))
        assert [t['event'] for t in report['trace'] if 'event' in t]==final['events']
        first=next(i for i,t in enumerate(report['trace']) if t['step']=='crash')
        assert len([t for t in report['trace'][:first] if 'event' in t])==len(initial['events'])
        assert report['trace'][first+1]['step']=='resume' and report['trace'][first+1]['send'] is None
        assert report['trace'][first+2]['step']=='verify'
        assert not any(t['send'] for t in report['trace'] if 'send' in t and t['step']!='intent')
        pins=final['approval']['binding']
        for key,path in [('sha256','lab/recovery-switch.v1.json'),('targetSha256','lab/recovery-target.json')]:
            assert pins[key]==hashlib.sha256(Path(path).read_bytes()).hexdigest()
        pcap=d/'services.pcap'
        decoded=d/'events.jsonl'
        packets=packet_rows(pcap,decoded)
        assert [json.loads(l) for l in subprocess.check_output(['build/analyze',pcap]).splitlines()]==[
            json.loads(l) for l in decoded.read_bytes().splitlines()]
        assert len(packets)==report['frames']
        by_frame={t['frame']:t for t in report['trials']}
        assert len(by_frame)==len(report['trials'])
        for t in report['trials']:
            packet=packets[t['frame']-1]
            assert packet['op']=='UDP_DATA' and packet['dst']=='192.0.2.20:'+str(t['service'])
            assert packet['observation']['mac']==f'02:00:00:00:00:{t["attachment"]:02x}'
            assert t['switch']['after']==t['switch']['before']+1
            if t['decision']=='forward':
                reply=packets[t['ackFrame']-1]
                assert t['switch']['action']=='output:20' and reply['op']=='UDP_DATA'
                assert reply['src']==packet['dst'] and reply['dst']==packet['src']
            else:
                assert t['decision']=='drop' and 'ackFrame' not in t and t['switch']['action']=='drop'
        for event in final['events']:
            for probe in event.get('evidence',{}).get('probes',[]):
                trial=by_frame[probe['frame']]
                assert probe==dict(**trial['switch'],frame=trial['frame'],reply=trial.get('ackFrame',0))
                assert packets[trial['frame']-1]['op']=='UDP_DATA'
        rows.append(dict(name=name,point=report['restart']['point'],raw=raw,review=final,
                         dispatches=report['dispatches'],cut=len(initial['events']),packets=packets,
                         probes=len(report['trials']),replies=sum('ackFrame' in t for t in report['trials'])))
    return rows


def build(directory):
    rows=collect(directory)
    first=directory/rows[0]['name']
    html=render(first/'services.pcap',first/'events.jsonl')
    del rows[0]['packets']
    queue=dict(schema='censorate.recovery-queue.v1',labOnly=True,hardwareVerified=False,enforced=False,
               cases=[dict(case=r['name'],point=r['point'],dispatches=len(r['dispatches']),
                           journal=r['name']+'/transaction.json',**{k:r['review'][k] for k in
                           ('state','reason','action','attention','sha256')}) for r in rows])
    (directory/'queue.json').write_text(json.dumps(queue,indent=2)+'\n')
    panel=Path('lab/recovery.html').read_text().replace('/* RECORDINGS */',
        json.dumps(rows,separators=(',',':')).replace('<','\\u003c'))
    page=html.replace('</body>',panel+'</body>').replace('Censorate // PCAP terminal','Censorate // Quarantine recovery')
    (directory/'Recovery.html').write_text(page)
    print('PASS ',len(rows),'restarts,',sum(r['probes'] for r in rows),'probes,',
          sum(r['replies'] for r in rows),'replies,',sum(r['review']['attention'] for r in rows),'flagged cases')
    print('Offline review',directory/'Recovery.html')


if __name__=='__main__':
    build(Path(sys.argv[1]))
