"""Exercise the release binaries against real Linux veth traffic in Docker.
Only creates an internal bridge and two non-root containers. No published ports,
host mounts, fixture helper or external registry. Exports only private lab data.
"""
from contextlib import contextmanager, ExitStack
from pathlib import Path
import argparse
import base64
import ipaddress
import json
import os
import secrets
import select
import shutil
import subprocess as sp
import tempfile
import time
from urllib.parse import urlsplit
from zipfile import ZipFile

CLI = ['docker','--host=unix:///var/run/docker.sock']
ENV = {k:v for k,v in os.environ.items() if k not in
       {'DOCKER_HOST','DOCKER_CONTEXT','DOCKER_TLS','DOCKER_TLS_VERIFY','DOCKER_CERT_PATH'}}
APP = '/app/bin/censorate'
CURL = '/bin/curl'
PEER = '/bin/net-peer'
OUT = Path('build/device')


def docker(*args, data=None, timeout=20):
    return sp.check_output([*CLI,*args],env=ENV,input=data,timeout=timeout)


def line(proc, timeout=10):
    if not select.select([proc.stdout],[],[],timeout)[0]:
        raise TimeoutError('No response from test container')
    row=proc.stdout.readline()
    if not row:
        raise RuntimeError('Test process stopped early')
    return row.decode().strip()


def stage(folder,bundle,*,poller=False):
    # Use the release ZIP or a freshly unpacked Debian /usr tree, never
    # the build directory's copy of the sensor or capture helper.
    root=folder/'layer'
    if Path(bundle).is_dir():
        shutil.copytree(Path(bundle)/'usr',root/'usr',symlinks=True)
        app,bindir='/usr/bin/censorate','usr/lib/censorate/bin'
    else:
        app,bindir=APP,'app/bin'
        with ZipFile(bundle) as archive:
            for name in archive.namelist():
                if name.endswith('/'):
                    continue
                rel=Path(name).relative_to('censorate')
                assert '..' not in rel.parts
                dest=root/'app'/rel
                dest.parent.mkdir(parents=True,exist_ok=True)
                dest.write_bytes(archive.read(name))
                dest.chmod(0o755 if rel.parts[0]=='bin' else 0o644)
    ca=Path('/etc/ssl/certs/ca-certificates.crt')
    (root/'etc/ssl/certs').mkdir(parents=True)
    shutil.copy(ca,root/'etc/ssl/certs')
    (root/'bin').mkdir()
    tools=['/usr/sbin/setcap','/usr/bin/curl','build/net-peer']
    if poller:
        tools.append('build/ui-poll')
    for src in tools:
        dest=root/'bin'/Path(src).name
        shutil.copyfile(src,dest)
        dest.chmod(0o755)
    for binary in ['bin/curl','bin/setcap',bindir+'/censorate',bindir+'/censorate-capture']:
        deps=sp.check_output(['ldd',root/binary],text=True)
        if 'not found' in deps:
            raise RuntimeError(deps)
        for row in deps.splitlines():
            fields=row.split()
            if '=>' in fields:
                name,src=fields[0],Path(fields[2])
                dest=root/'lib/x86_64-linux-gnu'/name
            elif fields and fields[0].startswith('/'):
                src=Path(fields[0])
                dest=root/src.relative_to('/')
            else:
                continue
            dest.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(src,dest)
            dest.chmod(0o755)
    for path in [root,*root.rglob('*')]:
        if path.is_dir():
            path.chmod(0o755)
    helper='/'+bindir+'/censorate-capture'
    (folder/'Dockerfile').write_text(f"""FROM scratch
COPY layer /
COPY --chown=0:10001 --chmod=0750 layer{helper} {helper}
RUN ["/bin/setcap","cap_net_raw=ep","{helper}"]
USER 10001:10001
""")
    return app


@contextmanager
def lab(bundle='Censorate-Linux-x86_64.zip',*,inbound=False,poller=False):
    tag='censorate-check-'+secrets.token_hex(6)
    sensor,peer=tag+'-sensor',tag+'-peer'
    def cleanup(*args):
        sp.run([*CLI,*args],env=ENV,stdout=sp.DEVNULL,timeout=15,check=False)
    with ExitStack() as stack:
        folder=Path(stack.enter_context(tempfile.TemporaryDirectory(dir='build')))
        app=stage(folder,bundle,poller=poller)
        docker('build','--network=none','--quiet','-t',tag,str(folder),timeout=90)
        stack.callback(cleanup,'image','rm',tag)
        docker('network','create','--internal',tag)
        stack.callback(cleanup,'network','rm',tag)
        def start(name,*args):
            proc=sp.Popen([*CLI,'run','--rm','--name',name,'--network',tag,'--read-only',
                           '--log-driver=none','--cap-drop=ALL','--pids-limit=64',*args],
                          env=ENV,stdout=sp.PIPE,bufsize=0)
            stack.callback(proc.wait,timeout=10)
            stack.callback(cleanup,'stop','-t','2',name)
            return proc
        other=start(peer,tag,PEER,'serve')
        assert line(other)=='ready'
        addr=docker('inspect','--format','{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',peer).decode().strip()
        assert ipaddress.IPv4Address(addr).is_private
        if inbound:
            sink=start(sensor,'--cap-add=NET_RAW',tag,PEER,'serve')
            assert line(sink)=='ready'
            addr=docker('inspect','--format','{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',sensor).decode().strip()
            assert ipaddress.IPv4Address(addr).is_private
            yield sensor,addr,peer
            return
        host=start(sensor,'--cap-add=NET_RAW',tag,app,'ui')
        assert 'private link' in line(host)
        url=line(host)
        assert urlsplit(url).hostname=='127.0.0.1'
        assert b'eth0' in docker('exec',sensor,app,'interfaces').split()
        yield sensor,addr,url


def profile(sensor,addr,quick,burst=False):
    duration='5' if quick else '35'
    cmd=[*CLI,'exec',sensor,APP,'profile','--live','eth0','--scope','udp','--seconds',duration]
    with sp.Popen(cmd,env=ENV,stdout=sp.PIPE) as observer:
        time.sleep(1)
        assert observer.poll() is None
        sent,seconds=docker('exec',sensor,PEER,'burst' if burst else 'smoke' if quick else 'load',addr,timeout=45).split()
        time.sleep(.25)
        received,gaps=map(int,docker('exec',sensor,PEER,'counts',addr).split())
        report=json.loads(observer.communicate(timeout=10)[0])
        assert observer.returncode==0
    return dict(sent=int(sent),loadSeconds=float(seconds),payloadBytes=512,
                receiverPackets=received,receiverSequenceDiscontinuities=gaps,profile=report)


def mcp(sensor,addr,app=APP):
    cmd=[*CLI,'exec','-i',sensor,app,'mcp','--live','eth0','--scope','tcp']
    with sp.Popen(cmd,env=ENV,stdin=sp.PIPE,stdout=sp.PIPE,bufsize=0) as proc:
        def send(method,**params):
            msg=dict(jsonrpc='2.0',method=method,params=params)
            if not method.startswith('notifications/'):
                msg['id']=1
            proc.stdin.write(json.dumps(msg).encode()+b'\n')
            if 'id' in msg:
                return json.loads(line(proc))['result']
        def query(name,**args):
            return send('tools/call',name=name,arguments=args)['structuredContent']
        send('initialize',protocolVersion='2025-11-25')
        send('notifications/initialized')
        for _ in range(100):
            if query('capture_summary')['captureStats']['received'] is not None:
                break
            time.sleep(.05)
        docker('exec',sensor,PEER,'http',addr)
        for _ in range(100):
            counts=query('capture_summary')
            if counts['operations'].get('HTTP_404') and counts['captureStats']['delivered']==counts['decoded']:
                break
            time.sleep(.05)
        assert counts['status']=='live' and counts['operations'].get('HTTP_404')==1
        hit=query('memory_search',kind='packet',query='HTTP_404')['items'][0]
        response=query('memory_get',id=hit['id'])
        request=query('memory_get',id='packet:'+str(response['related']))
        assert request['op']=='HTTP_GET' and request['evidence']=='GET /missing HTTP/1.1'
        assert len(request['additionalFrames'])==1
        timeline=query('flow_timeline',id=response['id'])
        finding=query('diagnose_flow',id=request['id'])['diagnosis']
        assert timeline['diagnosis']==finding and finding['status']=='failure'
        assert finding['responseUs'] is not None and finding['layer']=='HTTP'
        assert len(finding['citations'])==4 and not finding['missingFrames']
        links=query('memory_neighbors',id=request['id'])['items']
        refs={(e['relation'],e['peer']['id']) for e in links}
        assert ('related_to','packet:'+str(request['related'])) in refs
        assert ('reassembled_from','packet:'+str(request['additionalFrames'][0])) in refs
        assert counts['captureStats']['captureDrops']==0
        proc.stdin.close()
        assert proc.wait(timeout=5)==0
        return dict(decoded=counts['decoded'],response=response['id'],request=request['id'],
                    contributors=[request['related'],*request['additionalFrames']],
                    captureStats=counts['captureStats'])


def browser_relay(sensor,url):
    origin='http://'+urlsplit(url).netloc
    def relay(route):
        # Keep the private server inside the sensor. Forward only the test
        # browser's requests for Censorate endpoints to container loopback.
        req=route.request
        if not req.url.startswith(origin+'/') or urlsplit(req.url).path not in (
            '/','/interfaces','/start','/next','/stop') or req.method not in ('GET','POST'):
            route.abort()
            return
        headers=''.join(k+': '+v+'\n' for k,v in req.all_headers().items()
                        if k=='origin' or k.startswith('x-censorate-'))
        raw=docker('exec','-i',sensor,CURL,'-qsSi','--max-time','5','--noproxy','*',
                   '-X',req.method,'-H','@-',req.url,data=headers.encode())
        head,body=raw.split(b'\r\n\r\n',1)
        status,*lines=head.decode('ascii').split('\r\n')
        response={k.strip().lower():v.strip() for k,v in (x.split(':',1) for x in lines)}
        route.fulfill(status=int(status.split()[1]),headers=response,body=body)
    return relay


def browser(sensor,addr,url):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as pw:
        chromium=pw.chromium.launch(executable_path=shutil.which('chromium'))
        page=chromium.new_page(viewport={'width':1440,'height':900})
        page.set_default_timeout(15000)
        page.route('**/*',browser_relay(sensor,url))
        def until(predicate,arg=None):
            for _ in range(160):
                if page.evaluate(predicate,arg):
                    return
                page.wait_for_timeout(45)
            raise TimeoutError((predicate,page.locator('#message').text_content()))
        page.goto(url)
        until("Array.from($('device').options).some(o=>o.text.startsWith('eth0 '))")
        page.select_option('#device',label=page.evaluate("[...$('device').options].find(o=>o.text.startsWith('eth0 ')).text"))
        page.click('#toggle')
        until("active?.stats?.received!=null")
        docker('exec',sensor,PEER,'http',addr)
        until("!lab && rows.some(p=>p.op==='HTTP_404')")
        # The peer is a UDP sink, so a real curl QUIC handshake starts and
        # times out. No response, TLS completion or HTTP/3 success is implied.
        attempt=sp.run([*CLI,'exec',sensor,CURL,'-qsS','--http3-only','--max-time','0.6',
                        '--noproxy','*','https://'+addr+':18443/'],env=ENV,timeout=5,stderr=sp.PIPE)
        assert attempt.returncode==28,attempt.stderr
        until("rows.some(p=>p.op==='QUIC_INITIAL')")
        until("active.stats.delivered===active.total && active.stats.captureDrops===0")
        for key,name in [('HTTP_GET','split'),('QUIC_INITIAL','quic')]:
            pid=page.evaluate("op=>rows.find(r=>r.op===op).id",key)
            page.locator(f'[data-id="{pid}"]').click()
            until("op=>current.op===op && !active.following",arg=key)
            page.screenshot(path=OUT/(name+'.png'),full_page=True)
        page.click('#toggle')
        until('!active')
        # Frames can arrive while the operator holds a snapshot. The final
        # counters and exported bytes are sampled after the producer stops.
        def count(key):
            value=page.locator('#'+key).text_content()
            return None if value=='—' else int(value.replace(',',''))
        stats={k:count(k) for k in ('delivered','received','captureDrops','interfaceDrops')}
        live=dict(stats=stats,decoded=page.evaluate('rows.length'),queueDrops=count('queueDrops'))
        assert live['queueDrops']==stats['captureDrops']==0 and live['decoded']==stats['delivered']
        with page.expect_download() as event:
            page.click('#download')
            page.click('#confirmRaw')
        event.value.save_as(OUT/'cloud.pcap')
        events=list(map(json.loads,sp.check_output(['build/analyze',OUT/'cloud.pcap']).splitlines()))
        assert events==page.evaluate('rows.map(({slot,offset,wire,untimed,httpTarget,record,...p})=>p)')
        assert len(events)==live['decoded']
        live['quicInitials']=sum(e['op']=='QUIC_INITIAL' for e in events)
        live['exportMatchesNative']=True
        # Save the same linked evidence that the operator sees, with the
        # source selected by the launcher rather than an MCP tool.
        response=next(e for e in events if e['op']=='HTTP_404')
        request=events[response['related']-1]
        contributors=[request['related'],*request['additionalFrames']]
        assert len(contributors)==2
        page.fill('#filter','#'+str(response['id']))
        page.click('#timeline')
        from test_graph import native
        report=native([('flow_timeline',{'id':'packet:'+str(response['id'])})],
                      '--pcap',str(OUT/'cloud.pcap'))[0]['structuredContent']
        assert page.evaluate('flowReport(current)')==report
        assert report['diagnosis']['responseUs'] is not None
        page.screenshot(path=OUT/'flow.png',full_page=True)
        live['flowMcpParity']=True
        page.click('#timeline')
        page.click('#pin')
        assert page.locator('#pinList>div').count()==4
        page.screenshot(path=OUT/'pin.png',full_page=True)
        case=OUT/'response.censorate.json'
        with page.expect_download() as event:
            page.click('#savePin')
        event.value.save_as(case)
        assert '/missing' not in case.read_text() and addr not in case.read_text()
        summary,reply,links=[r['structuredContent'] for r in native([
            ('capture_summary',{}),('memory_get',{'id':'packet:'+str(response['id'])}),
            ('memory_neighbors',{'id':'packet:'+str(request['id'])})],'--snapshot',str(case))]
        assert summary['snapshot']['focusCitation']==reply['citation']
        assert summary['retained']==4 and not summary['snapshot']['missingFrames']
        assert reply['related']==request['id']
        assert {'packet:'+str(i) for i in contributors}<={e['peer']['id'] for e in links['items']}
        page.locator('#file').set_input_files(str(case))
        until("!pending && capture.snapshot==='redacted' && current.op==='HTTP_404'")
        assert page.inner_text('#citation')==reply['citation']
        page.locator('#screen [aria-label^="Go to related packet"]').first.click()
        assert page.evaluate('current.id')==request['id']
        page.screenshot(path=OUT/'snapshot.png',full_page=True)
        page.click('#timeline')
        report=native([('flow_timeline',{'id':reply['citation']})],'--snapshot',str(case))[0]['structuredContent']
        assert page.evaluate('flowReport(current)')==report
        assert report['diagnosis']['status']=='failure' and len(report['diagnosis']['citations'])==4
        assert report['durationUs'] is None
        page.screenshot(path=OUT/'timeline.png',full_page=True)
        live['timelineMcpParity']=True
        live['snapshotMcpParity']=True
        page.close()
        # Open only this lab's locally exported PCAP via the regular viewer
        # import path. The downloadable replay has no server, key or network.
        html=sp.check_output(['build/censorate','viewer'],text=True)
        data=base64.b64encode((OUT/'cloud.pcap').read_bytes()).decode()
        load="""<script>
document.addEventListener('captureloaded',()=>choose(first('QUIC_INITIAL').id),{once:true});
openCapture(new File([Uint8Array.from(atob('%s'),c=>c.charCodeAt(0))],'cloud-lab.pcap'));
</script>"""%data
        (OUT/'replay.html').write_text(html.replace('</body>',load+'</body>'))
        page=chromium.new_page()
        requests=[]
        page.on('request',lambda r: requests.append(r.url) if r.url.startswith('http') else None)
        page.set_content((OUT/'replay.html').read_text())
        until("!pending && current.op==='QUIC_INITIAL'")
        assert not requests and events==page.evaluate('rows.map(({slot,offset,wire,untimed,httpTarget,...p})=>p)')
        live['offlineReplayVerified']=True
        chromium.close()
        return live


def main():
    parser=argparse.ArgumentParser()
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument('--quick',action='store_true',help='Use a two-second steady workload only')
    mode.add_argument('--burst',action='store_true',help='Only send bursts of 200 packets every 50 ms')
    args=parser.parse_args()
    OUT.mkdir(parents=True,exist_ok=True)
    if b'HTTP3' not in sp.check_output(['/usr/bin/curl','--version']):
        raise SystemExit('The device suite needs an HTTP/3-capable /usr/bin/curl for QUIC.')
    with lab() as (sensor,addr,url):
        result=dict(target='Linux Docker veth on an internal bridge',physicalAdapter=False)
        result['mcp']=mcp(sensor,addr)
        print(result['mcp'],flush=True)
        result['viewer']=browser(sensor,addr,url)
        print(result['viewer'],flush=True)
        def measure(quick,burst):
            run=profile(sensor,addr,quick,burst)
            if burst:
                result.setdefault('bursts',[]).append(run)
            else:
                result['steady']=run
            print('burst' if burst else 'steady',run,flush=True)
            (OUT/'report.json').write_text(json.dumps(result,indent=2)+'\n')
            stats=run['profile']['captureStats']
            assert run['sent']==run['receiverPackets']==run['profile']['decoded']==stats['delivered']
            assert not run['receiverSequenceDiscontinuities'] and stats['captureDrops']==0
            assert run['profile']['bytes']==run['sent']*(512+42)
            assert run['profile']['netdev']['kind']=='virtual'
        if not args.burst:
            measure(args.quick,False)
        if not args.quick:
            for _ in range(3):
                measure(True,True)


if __name__=='__main__':
    main()
