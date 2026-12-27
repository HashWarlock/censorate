"""Bounded, inbound UDP lab on a fresh --internal bridge per trial.
Only aggregate counters leave each sensor. No mounts, published ports or traces.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import argparse
import hashlib
import json
from pathlib import Path
import select
import subprocess as sp
import time
from zipfile import ZipFile

from device import APP, CLI, ENV, PEER, docker, lab


def utc():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds')


def observe(proc, timeout):
    if not select.select([proc.stderr],[],[],timeout)[0]:
        raise TimeoutError('No live capture telemetry')
    row=proc.stderr.readline()
    if not row:
        return None
    return json.loads(row)


def counts(sent,received,report):
    stats=report['captureStats']
    # Socket and capture have independent receive paths.
    seen=stats['received']
    return dict(sentMinusSocket=sent-received,
                sentMinusPcap=None if seen is None else sent-seen,
                pcapMinusDelivered=None if seen is None else seen-stats['delivered'],
                deliveredMinusDecoded=stats['delivered']-report['decoded'])


def trial(args,mode):
    with ZipFile(args.bundle) as z:
        binaries={name:hashlib.sha256(z.read('censorate/bin/'+name)).hexdigest()
                  for name in ('censorate','censorate-capture','analyze')}
    result=dict(started=utc(),topology='private Linux veth, inbound UDP',
                mode=mode,concurrentTrials=args.mode=='both',binaries=binaries,
                targetSeconds=args.seconds,packetsPerSecond=4000,payloadBytes=512,
                batchPackets=4 if mode=='steady' else 200,progress=[])
    out=args.out/(mode+'.json')
    def save():
        tmp=out.with_suffix('.tmp')
        tmp.write_text(json.dumps(result,indent=2)+'\n')
        tmp.replace(out)
    with lab(args.bundle,inbound=True) as (sensor,addr,tx):
        result['preflight']=json.loads(docker('exec',sensor,APP,'doctor'))
        cmd=[*CLI,'exec',sensor,APP,'profile','--live','eth0','--scope','udp',
             '--seconds',str(args.seconds+10),'--progress']
        # Each trial uses one persistent helper and decoder. Start the source
        # after a real pcap sample, then leave time for the ring and pipes.
        observer=sp.Popen(cmd,env=ENV,stdout=sp.PIPE,stderr=sp.PIPE,bufsize=0)
        sender=None
        try:
            ready=observe(observer,6)
            if not ready or ready['event']!='ready' or ready['elapsed']>=4:
                raise RuntimeError('Sensor not ready within the drain budget')
            result['progress'].append(ready)
            result['trafficStarted']=utc()
            save()
            print(mode,'ready',result['trafficStarted'],flush=True)
            started=time.monotonic()
            sender=sp.Popen([*CLI,'exec',tx,PEER,mode,addr,str(args.seconds)],env=ENV,stdout=sp.PIPE)
            while True:
                sample=observe(observer,42)
                if sample is None:
                    break
                if time.monotonic()-started>args.seconds+20:
                    raise TimeoutError('Capture exceeded its deadline')
                result['progress'].append(sample)
                save()
                print(mode,round(sample['elapsed']),sample['decoded'],flush=True)
            data=observer.communicate(timeout=6)[0]
            sent,seconds=sender.communicate(timeout=5)[0].split()
            if sender.returncode or observer.returncode:
                raise RuntimeError('Capture or traffic source failed')
            sent=int(sent)
            seconds=float(seconds)
            profile=json.loads(data)
            received,gaps=map(int,docker('exec',tx,PEER,'counts',addr).split())
            result.update(finished=utc(),sent=sent,loadSeconds=seconds,
                          actualPacketsPerSecond=sent/seconds,payloadMbps=8*512*sent/seconds/1e6,
                          receiverPackets=received,receiverSequenceDiscontinuities=gaps,profile=profile,
                          differences=counts(sent,received,profile))
            stats=profile['captureStats']
            result['complete']=(sent==4000*args.seconds and args.seconds<=seconds<args.seconds+3
                                and profile['seconds']>=args.seconds+10
                                and profile['netdev']['kind']=='virtual'
                                and profile['bytes']==profile['decoded']*554)
            result['matched']=(result['complete'] and not gaps and stats['captureDrops']==0
                               and all(x==0 for x in result['differences'].values()))
            save()
            print(mode,result['differences'],'matched',result['matched'],flush=True)
            return result['matched']
        finally:
            for proc in (sender,observer):
                if proc and proc.poll() is None:
                    proc.kill()
                    proc.wait()
                if proc:
                    proc.stdout.close()
                    if proc.stderr:
                        proc.stderr.close()


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bundle',type=Path,default=Path('Censorate-Linux-x86_64.zip'))
    p.add_argument('--seconds',type=int,default=5)
    p.add_argument('--out',type=Path,default=Path('build/soak'))
    p.add_argument('--mode',choices=['both','steady','bursts'],default='both')
    args=p.parse_args()
    if not 1<=args.seconds<=3600:
        p.error('choose 1 through 3600 seconds')
    args.out.mkdir(parents=True,exist_ok=True)
    modes=['steady','bursts'] if args.mode=='both' else [args.mode]
    with ThreadPoolExecutor(max_workers=len(modes)) as pool:
        results=list(pool.map(lambda mode:trial(args,mode),modes))
    if not all(results):
        raise SystemExit('One or more stages diverged. Inspect the reports.')
