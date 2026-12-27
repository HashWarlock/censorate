"""Measure the TUI and MCP independently of the decoder-only endurance test.
Each pass sends ordinary UDP from the sensor to the isolated test sink.
"""
import argparse
from contextlib import contextmanager
import json
import math
from pathlib import Path
from urllib.parse import urlsplit
import shutil
import subprocess as sp
import time

from device import APP, CLI, ENV, PEER, browser_relay, docker, lab, line


def distribution(samples):
    values=sorted(samples)
    if not values:
        raise ValueError('No measurements')
    def pct(fraction):
        return round(values[math.ceil(fraction*len(values))-1],3)
    return dict(n=len(values),p50=pct(.5),p95=pct(.95),maximum=pct(1))


@contextmanager
def workload(sensor,addr,seconds,report):
    cmd=[*CLI,'exec',sensor,PEER,'steady',addr,str(seconds)]
    with sp.Popen(cmd,env=ENV,stdout=sp.PIPE) as p:
        yield p
        sent,elapsed=p.communicate(timeout=5)[0].split()
        assert not p.returncode and int(sent)==4000*seconds
    time.sleep(.25)
    received,gaps=map(int,docker('exec',sensor,PEER,'counts',addr).split())
    report.update(sent=int(sent),loadSeconds=float(elapsed),receiverPackets=received,
                  receiverSequenceDiscontinuities=gaps)


@contextmanager
def polls(sensor,url,slow):
    relay=browser_relay(sensor,url)
    if slow:
        yield relay
        return
    port=urlsplit(url).port
    origin='http://127.0.0.1:'+str(port)
    cmd=[*CLI,'exec','-i',sensor,'/bin/ui-poll',str(port)]
    with sp.Popen(cmd,env=ENV,stdin=sp.PIPE,stdout=sp.PIPE) as proc:
        def route_request(route):
            req=route.request
            if req.url!=origin+'/next' or req.method!='POST':
                return relay(route)
            h=req.all_headers()
            assert h['origin']==origin and not req.post_data
            proc.stdin.write((h['x-censorate-key']+' '+h['x-censorate-session']+'\n').encode())
            proc.stdin.flush()
            status,size=map(int,line(proc).split())
            assert 0<=size<=1024*1024
            headers={'x-censorate-dropped':proc.stdout.readline().decode().strip(),
                     'x-censorate-stats':proc.stdout.readline().decode().strip()}
            body=proc.stdout.read(size)
            assert len(body)==size
            route.fulfill(status=status,headers=headers,body=body)
        yield route_request
        proc.stdin.close()
        assert proc.wait(timeout=8)==0


def tui(sensor,addr,url,seconds,slow):
    from playwright.sync_api import sync_playwright
    result={}
    with polls(sensor,url,slow) as relay,sync_playwright() as pw:
        chromium=pw.chromium.launch(executable_path=shutil.which('chromium'))
        page=chromium.new_page(viewport={'width':1440,'height':900})
        errors=[]
        page.on('pageerror',lambda err:errors.append(str(err)))
        page.route('**/*',relay)
        page.goto(url)
        def wait(predicate,timeout=20):
            end=time.monotonic()+timeout
            while not page.evaluate(predicate):
                if time.monotonic()>end:
                    raise RuntimeError((predicate,errors,page.text_content('#message')))
                page.wait_for_timeout(35)
        wait("Array.from($('device').options).some(o=>o.text.startsWith('eth0 '))")
        page.select_option('#device',label=page.evaluate("[...$('device').options].find(o=>o.text.startsWith('eth0 ')).text"))
        page.select_option('#scope','udp')
        page.click('#toggle')
        wait('active?.stats?.received!=null')
        # Same machine clock for kernel timestamps and browser. Observe frame
        # selection before paint, without replacing production update code.
        page.evaluate("""()=>{
            window.run=active;
            window.samples=[];
            let last=0;
            function observe(){
                if(active!==run)return;
                if(active.started && active.following && !active.stopping && current.id!==last){
                    last=current.id;
                    samples.push([performance.now(),Date.now()-current.us/1000]);
                }
                requestAnimationFrame(observe);
            }
            requestAnimationFrame(observe);
        }""")
        with workload(sensor,addr,seconds,result) as sender:
            while sender.poll() is None:
                page.wait_for_timeout(50)
        wait('run.stats.delivered>0 && run.stats.delivered===run.total+run.dropped && current.id===run.total')
        page.click('#toggle')
        wait('!active')
        assert not errors,errors
        data=page.evaluate("""()=>({decoded:run.total,queueDrops:run.dropped,retained:rows.length,
                            evicted:run.evicted,captureStats:run.stats,first:rows[0].id,last:current.id})""")
        samples=page.evaluate('samples')
        assert len(samples)>=2 and min(age for t,age in samples)>=-1
        result.update(data,latestPacketAgeMs=distribution([age for t,age in samples]),
                      updateIntervalMs=distribution([b[0]-a[0] for a,b in zip(samples,samples[1:])]))
        assert result['decoded']==result['retained']+result['evicted']
        assert result['retained']<=4096 and result['last']==result['decoded']
        chromium.close()
    return result


def mcp(sensor,addr,seconds):
    result={}
    times={name:[] for name in ['capture_summary','diagnose_flow','flow_timeline','memory_search']}
    cmd=[*CLI,'exec','-i',sensor,APP,'mcp','--live','eth0','--scope','udp']
    with sp.Popen(cmd,env=ENV,stdin=sp.PIPE,stdout=sp.PIPE) as proc:
        seq=0
        def send(method,**params):
            nonlocal seq
            msg=dict(jsonrpc='2.0',method=method,params=params)
            if method!='notifications/initialized':
                seq+=1
                msg['id']=seq
            proc.stdin.write(json.dumps(msg).encode()+b'\n')
            proc.stdin.flush()
            if 'id' in msg:
                reply=json.loads(line(proc))
                assert reply['id']==seq
                return reply['result']
        def query(name,**kwargs):
            return send('tools/call',name=name,arguments=kwargs)['structuredContent']
        send('initialize',protocolVersion='2025-11-25')
        send('notifications/initialized')
        for _ in range(50):
            if query('capture_summary')['captureStats']['received'] is not None:
                break
            time.sleep(.05)
        else:
            raise TimeoutError('No capture telemetry')
        with workload(sensor,addr,seconds,result) as sender:
            # Warm up until the rolling window fills. Time one sequential
            # client and omit calls that finish after the sender exits.
            while sender.poll() is None and query('capture_summary')['retained']<4096:
                time.sleep(.05)
            while sender.poll() is None:
                tick=time.monotonic()
                for name in times:
                    args={} if name=='capture_summary' else {'id':'flow:1'}
                    if name=='memory_search':
                        args=dict(kind='packet',query='UDP_DATA',limit=1)
                    start=time.perf_counter()
                    value=query(name,**args)
                    dt=1000*(time.perf_counter()-start)
                    if sender.poll() is not None:
                        break
                    if name=='capture_summary':
                        assert value['status']=='live' and value['retained']==4096 and value['flows']==1
                    elif name=='memory_search':
                        assert len(value['items'])==1
                    else:
                        assert value['diagnosis']['status']=='unknown'
                    times[name].append(dt)
                time.sleep(max(0,tick+.25-time.monotonic()))
        for _ in range(40):
            final=query('capture_summary')
            if final['captureStats']['delivered']==final['decoded']==result['sent']:
                break
            time.sleep(.05)
        expired=send('tools/call',name='diagnose_flow',arguments={'id':'packet:1'})
        assert expired['isError'] and 'retained window' in expired['content'][0]['text']
        result.update({k:final[k] for k in ('decoded','retained','evicted','first','last','captureStats')})
        result.update(expiredFrameRejected=True,roundTripMs={k:distribution(v) for k,v in times.items()})
        proc.stdin.close()
        assert proc.wait(timeout=5)==0
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--seconds',type=int,default=15)
    p.add_argument('--slow-relay',action='store_true',help='Start a separate Docker exec and curl for every UI poll')
    args=p.parse_args()
    if not 5<=args.seconds<=60:
        p.error('choose 5 to 60 seconds')
    path=Path('build/latency-slow.json' if args.slow_relay else 'build/latency.json')
    data=dict(target='isolated Linux virtual Ethernet, outbound UDP',packetsPerSecond=4000,
              payloadBytes=512,tuiTransport=('Docker exec and curl per request' if args.slow_relay else 'persistent Docker exec to loopback for /next'),
              mcpTransport='stdio over Docker exec, including JSON serialization and parsing',
              statistic='nearest rank, milliseconds')
    with lab(poller=not args.slow_relay) as (sensor,addr,url):
        for name,fn in [('tui',lambda:tui(sensor,addr,url,args.seconds,args.slow_relay)),('mcp',lambda:mcp(sensor,addr,args.seconds))]:
            data[name]=fn()
            path.write_text(json.dumps(data,indent=2)+'\n')
            print(name,data[name],flush=True)
    for r in [data['tui'],data['mcp']]:
        assert r['sent']==r['receiverPackets']==r['decoded']==r['captureStats']['delivered'],r
        assert not r.get('queueDrops',0) and not r['receiverSequenceDiscontinuities']
        assert r['captureStats']['captureDrops']==0
