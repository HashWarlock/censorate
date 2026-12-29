"""Linux runtime checks. Only the separately built fixture helper reads the lab.
Run make native-test, or make native-live for fresh lwIP traffic and Chromium.
No capture permissions or physical adapter access are used.
"""
from contextlib import contextmanager
from pathlib import Path
import http.client
import json
import os
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

ROOT = Path.cwd()
SAMPLE = (ROOT/'sample/traffic.pcap').read_bytes()
ENV = {**os.environ, 'PATH':'/no-programs', 'PYTHONPATH':''}


@contextmanager
def process(cmd, directory):
    proc = subprocess.Popen(cmd, cwd=directory, env={**ENV,'CENSORATE_FIXTURE_STATS':'1'}, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        yield proc
    finally:
        proc.stdin.close()
        if cmd[1] == 'ui':
            proc.terminate()
        try:
            assert proc.wait(timeout=5) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            proc.stdout.close()


def line(proc):
    if not select.select([proc.stdout], [], [], 8)[0]:
        raise TimeoutError('Timed out reading native process')
    return proc.stdout.readline().decode()


def mcp_stream(app, work, trace):
    pipe = work/'lab.pcap'
    os.mkfifo(pipe)
    with process([app,'mcp','--live','lo'],work) as proc, pipe.open('wb', buffering=0) as feed:
        def send(method, **params):
            msg = dict(jsonrpc='2.0', method=method, params=params)
            if not method.startswith('notifications/'):
                msg['id'] = 1
            proc.stdin.write(json.dumps(msg).encode()+b'\n')
            proc.stdin.flush()
            if 'id' in msg:
                return json.loads(line(proc))['result']

        def query(name, **args):
            return send('tools/call', name=name, arguments=args)['structuredContent']

        send('initialize',protocolVersion='2025-11-25')
        send('notifications/initialized')
        feed.write(trace)
        for _ in range(120):
            counts = query('capture_summary')
            if counts['decoded'] == 48:
                break
            time.sleep(.025)
        assert counts['status'] == 'live' and counts['decoded'] == 48, counts
        assert counts['captureStats']['captureDrops']==7 and counts['captureStats']['interfaceDrops']==2
        observed=query('device_list')
        assert observed['source']=='live' and observed['enforced'] is False
        assert observed['total']==2 and sum(d['frames'] for d in observed['items'])==48
        assert all(d['identity']=='unknown' for d in observed['items'])
        assert query('policy_simulate',id=observed['items'][0]['id'])['items'][0]['proposed'] is None
        hit = query('memory_search',kind='packet',query='HTTP_404')['items'][0]
        node = query('memory_get',id=hit['id'])
        assert '/missing' in query('memory_get',id='packet:'+str(node['related']))['evidence']
        report=query('flow_timeline',id=hit['id'])
        assert report['diagnosis']['status']=='failure' and report['total']==9
        assert query('diagnose_flow',id='flow:6')['diagnosis']==report['diagnosis']
        # Leave both the device and the decoder idle and open at client EOF.
        proc.stdin.close()
        assert proc.wait(timeout=3) == 0
        print('PASS  Live metadata, HTTP request link and shutdown while the input is still open')
    pipe.unlink()


def filters(app, work):
    (work/'lab.pcap').write_bytes(SAMPLE)
    def run(*args, data=None):
        return subprocess.check_output([app,*args], cwd=work, env=ENV, input=data, timeout=5)
    assert b'lo' in run('interfaces').split()
    assert run('analyze','-',data=SAMPLE) == Path('sample/events.jsonl').read_bytes()
    assert b'/* BUNDLE */' not in run('viewer')
    for scope,count in [('all',48),('tcp',39),('udp',5),('dns',4),('icmp',0)]:
        out = run('capture','--live','lo','--scope',scope)
        if scope == 'all':
            assert out == SAMPLE
        assert len(run('analyze','-',data=out).splitlines()) == count,scope
    report=json.loads(run('profile','--live','lo','--seconds','1'))
    assert report['decoded']==48 and report['bytes']==6614 and report['packetsPerSecond']>0
    assert report['captureStats']==dict(received=None,captureDrops=None,interfaceDrops=None,delivered=48)
    assert '192.0.2.' not in json.dumps(report) and '/missing' not in json.dumps(report)
    idle=json.loads(subprocess.check_output([app,'profile','--live','lo','--seconds','1'],
        cwd=work,env={**ENV,'CENSORATE_FIXTURE_IDLE':'1'},timeout=4))
    assert 1<=idle['seconds']<3 and idle['decoded']==48 and idle['captureStats']['delivered']==48
    for group in ['host','children']:
        assert idle[group]['peakRssKiB']>0 and idle[group]['userSeconds']>=0 and idle[group]['systemSeconds']>=0
    progress=subprocess.run([app,'profile','--progress','--live','lo','--seconds','1'],
        cwd=work,env={**ENV,'CENSORATE_FIXTURE_IDLE':'1','CENSORATE_FIXTURE_STATS':'1'},
        timeout=4,capture_output=True,check=True)
    ready=json.loads(progress.stderr)
    assert ready['event']=='ready' and ready['captureStats']['received']==55 and ready['elapsed']<1
    assert json.loads(progress.stdout)['decoded']==48
    assert b'192.0.2.' not in progress.stderr
    print('PASS  Profile separates readiness, resource usage and the drained decoder report')
    for args in [('profile','--live','lo','--seconds','0'),('profile','--live','lo','--seconds','3661'),('profile','--live','lo','--progress','--progress'),
                 ('mcp','--live','lo','--progress'),('profile','--live','lo','--seconds','1.5'),
                 ('capture','--live','any'),('capture','--live','lab.pcap'),('capture','--live','lo','--scope','port 80'),
                 ('mcp','--pcap','lab.pcap','--live','lo'),('mcp','--pcap','lab.pcap','--scope','dns')]:
        result = subprocess.run([app,*args],cwd=work,env=ENV,stdin=subprocess.DEVNULL,capture_output=True,timeout=5)
        assert result.returncode and not result.stdout, args
    (work/'lab.pcap').unlink()
    print('PASS  Five libpcap filters, exact packet bytes, offline viewer and invalid sources with empty PATH')


def bridge(app, work, fresh):
    with process([app,'ui'],work) as proc:
        assert 'private' in proc.stdout.readline().decode()
        url = urlsplit(proc.stdout.readline().decode().strip())
        host, origin, key = url.netloc, 'http://'+url.netloc, url.fragment
        assert url.hostname == '127.0.0.1' and len(key) == 64

        def post(path, status, **values):
            headers = {'Origin':origin,'X-Censorate-Key':key, **values}
            conn = http.client.HTTPConnection(host,timeout=4)
            conn.request('POST','/'+path,headers=headers)
            resp = conn.getresponse()
            body = resp.read()
            post.drops = resp.getheader('X-Censorate-Dropped')
            conn.close()
            assert resp.status == status, (path,resp.status,body[:150])
            return body

        for headers in [{'Origin':'https://example.test'},{'Host':'example.test'},{'X-Censorate-Key':'wrong'}]:
            post('interfaces',403,**headers)
        post('registry',403,**{'X-Censorate-Key':'wrong'})
        assert post('registry',200)==b'null'
        device = next(row['id'] for row in json.loads(post('interfaces',200)) if row['label'].split()[0] == 'lo')
        def start(id, scope, code):
            return post('start',code,**{'X-Censorate-Device':id,'X-Censorate-Scope':scope})
        start('lo','all',400)
        start(device,'shell',400)
        post('next',409)
        # A lab file is absent. Failure must surface without losing the viewer.
        sid = json.loads(start(device,'all',200))['session']
        auth = {'X-Censorate-Session':sid}
        post('next',400,**auth)
        # Allow the reader to finish before polling a deliberately overfull queue.
        path = work/'lab.pcap'
        path.write_bytes(SAMPLE[:24]+SAMPLE[24:]*200)
        sid = json.loads(start(device,'all',200))['session']
        auth = {'X-Censorate-Session':sid}
        time.sleep(.6)
        chunks=[post('next',200,**auth)[24:] for _ in range(8)]
        post('next',204,**auth)
        assert int(post.drops)==9600-8192
        raw=SAMPLE[:24]+b''.join(chunks)
        parsed=subprocess.check_output([app,'analyze','-'],env=ENV,input=raw)
        assert len(parsed.splitlines())==8192
        print('PASS  1,408 whole-record queue drops, independent of simulated driver counters')
        path.unlink()
        os.mkfifo(work/'lab.pcap')
        with (work/'lab.pcap').open('r+b',buffering=0) as feed:
            new = json.loads(start(device,'all',200))['session']
            post('next',409,**auth)
            start(device,'all',400)
            auth = {'X-Censorate-Session':new}
            feed.write(SAMPLE[:24])
            post('next',202,**auth)
            post('stop',204,**auth)
            post('next',204,**auth)
        print('PASS  Private UI, session and adapter validation, helper failure, idle stop and restart')
        if fresh:
            browser(origin+'/#'+key,work)
        (work/'lab.pcap').unlink()


def browser(url,work):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as pw, (work/'lab.pcap').open('r+b',buffering=0) as feed:
        chrome = pw.chromium.launch(executable_path=shutil.which('chromium'))
        page = chrome.new_page(viewport={'width':1440,'height':900},accept_downloads=True)
        errors = []
        page.on('pageerror',lambda e:errors.append(str(e)))
        page.on('request',lambda r:errors.append(r.url) if r.url.startswith('http') and
                not r.url.startswith(url.split('#')[0]) else None)
        page.set_default_timeout(8000)
        def until(script):
            for _ in range(160):
                if page.evaluate(script):
                    return
                page.wait_for_timeout(50)
            raise AssertionError((script,page.locator('#message').text_content(),errors))
        page.goto(url)
        until("!$('refresh').disabled && !location.hash")
        page.select_option('#device',label=page.evaluate("[...$('device').options].find(x=>x.text.split(' ')[0]==='lo').text"))
        page.click('#toggle')
        until("!!active?.id")
        lab = subprocess.Popen([sys.executable,'lab/traffic.py'], stdout=subprocess.PIPE)
        try:
            trace = lab.stdout.read(24)
            feed.write(trace)
            for i in range(48):
                head = lab.stdout.read(16)
                frame = head + lab.stdout.read(struct.unpack_from('<I',head,8)[0])
                feed.write(frame)
                trace += frame
                if i == 10:
                    until('active?.total===11 && current.id===11')
                    page.locator('[data-id="10"]').click()
                    assert page.evaluate('!active.following && current.id===10')
            assert lab.wait(timeout=5) == 0
        finally:
            if lab.poll() is None:
                lab.terminate()
                lab.wait(timeout=5)
            lab.stdout.close()
        until('active?.total===48')
        assert page.evaluate('rows.length===11 && current.id===10')
        page.click('#devices')
        until("!nacState.busy && !!nacState.report")
        assert page.evaluate('nacState.source.live && nacState.report.items.length===2')
        assert page.evaluate('nacState.report.items.reduce((n,d)=>n+d.frames,0)===48 && rows.length===11')
        assert page.is_disabled('#nacLab')
        page.click('#closeNac')
        print('PASS  Live sender inventory includes new packets while the packet display is held')
        page.click('#play')
        until('rows.length===48 && current.id===48')
        page.keyboard.press('/')
        page.keyboard.type('#20')
        page.keyboard.press('Enter')
        until('current.id===20 && current.op==="HTTP_404"')
        page.click('#play')
        page.keyboard.press('Escape')
        until("current.id===20 && !active.following")
        until("$('captureDrops').textContent==='7' && $('interfaceDrops').textContent==='2'")
        assert page.evaluate("$('queueDrops').textContent==='0' && !$('captureStats').hidden")
        page.screenshot(path='build/loss-ui.png',full_page=True)
        for w,h in [(1280,720),(390,844),(320,720)]:
            page.set_viewport_size({'width':w,'height':h})
            assert page.evaluate('document.documentElement.scrollWidth')<=w
        page.set_viewport_size({'width':1440,'height':900})
        page.keyboard.press('h')
        assert page.evaluate('hexMode')
        page.keyboard.press('h')
        page.click('#toggle')
        until('!active && rows.length===48')
        page.fill('#filter','#20')
        page.click('#download')
        assert page.inner_text('#rawScope').startswith('48 packets')
        assert page.inner_text('#rawHidden').startswith('47 hidden')
        page.click('#cancelRaw')
        with page.expect_download() as download:
            page.click('#download')
            page.click('#confirmRaw')
        out = work/'export.pcap'
        download.value.save_as(str(out))
        assert out.read_bytes() == trace
        expected = list(map(json.loads,subprocess.check_output(['build/analyze',out]).splitlines()))
        assert page.evaluate('rows.map(({slot,offset,wire,untimed,httpTarget,record,...p})=>p)') == expected
        private=list(map(json.loads,subprocess.check_output(['build/analyze','-i','-'],input=trace).splitlines()))
        assert page.evaluate('rows.map(({slot,offset,wire,untimed,record,...p})=>p)') == private
        page.locator('#file').set_input_files(str(out))
        until('!pending && current.id===1')
        assert page.evaluate("$('captureStats').hidden")
        assert page.evaluate('rows.map(({slot,offset,wire,untimed,httpTarget,...p})=>p)') == expected
        print('PASS  Fresh lwIP → libpcap → TUI hold, follow, hex, stop, export and FTLC parity')
        assert page.evaluate('!failures.captureId && !failures.items.length')
        page.check('#keepFailures')
        page.click('#toggle')
        until('!!active?.id')
        feed.write(trace)
        until("active?.total===48 && current.id===48")
        page.fill('#filter','#20')
        page.press('#filter','Enter')
        page.click('#timeline')
        assert page.evaluate("timelineOpen && !active.following && flowReport(current).diagnosis.status==='failure'")
        page.locator('#screen [data-action=pinFinding]').click()
        assert '1 hidden' in page.inner_text('#pinCount') and page.is_disabled('#reviewPin')
        capture_id=page.evaluate('capture.captureId')
        page.click('#closePin')
        page.click('#timeline')
        page.keyboard.press('Escape')
        page.click('#failures')
        assert page.is_disabled('#openFailure') and page.is_enabled('#saveFailure')
        assert page.evaluate('failures.items.map(x=>x.focus)')==[47,45,20]
        page.click('#failureRows [data-focus="20"]')
        feed.write(trace[24:]*93)
        until('active.total===4512')
        assert page.evaluate('!active.following && current.id===20 && failures.items.length===32 && failures.evicted>0')
        assert page.is_disabled('#saveFailure') and 'rotated out' in page.inner_text('#failureName')
        page.click('#closeFailures')
        page.click('#play')
        until('active.following')
        until('active?.total===4512 && rows.length===4096 && current.id===4512')
        page.click('#toggle')
        until('!active')
        assert page.evaluate('rows[0].id===417')
        assert not page.is_checked('#keepFailures')
        page.once('dialog',lambda d:d.dismiss())
        page.click('#toggle')
        assert page.evaluate('!active && failures.items.length===32')
        print('PASS  Held display, independent retention, expiry, restart consent and opt-in reset')
        page.click('#pinned')
        page.screenshot(path='build/v05-after-rotation.png',full_page=True)
        pinned=work/'held.censorate.json'
        with page.expect_download() as download:
            page.click('#savePin')
        download.value.save_as(pinned)
        doc=json.loads(pinned.read_text())
        assert doc['captureId']==capture_id and doc['mode']=='redacted'
        assert [r['id'] for r in doc['frames']]==[19,20]
        assert '/missing' not in pinned.read_text() and '192.0.2.' not in pinned.read_text()
        page.locator('#file').set_input_files(str(pinned))
        until('!pending && current.id===20 && capture.snapshot==="redacted"')
        assert page.inner_text('#citation')==capture_id+'#20'
        page.locator('#screen [aria-label="Go to related packet 19"]').click()
        assert page.evaluate("current.id===19 && current.op==='HTTP_GET'")
        from test_graph import native
        queries=[('capture_summary',{}),('memory_get',{'id':capture_id+'#20'}),
                 ('memory_neighbors',{'id':'packet:20'}),('memory_get',{'id':'packet:19'})]
        result=[r['structuredContent'] for r in native(queries,'--snapshot',str(pinned))]
        summary,response,links,request=result
        assert summary['snapshot']['focusCitation']==capture_id+'#20'
        assert response['op']=='HTTP_404' and response['related']==19 and request['op']=='HTTP_GET'
        assert any(e['peer'].get('citation')==capture_id+'#19' for e in links['items'])
        assert '/missing' not in json.dumps(result)
        page.click('#timeline')
        report=native([('flow_timeline',{'id':capture_id+'#20'})],'--snapshot',str(pinned))[0]['structuredContent']
        assert page.evaluate('flowReport(current)')==report
        assert report['diagnosis']['status']=='failure' and report['durationUs'] is None
        print('PASS  Pin a filtered 404, rotate 4,464 frames, reopen and cite its request through MCP')
        page.close()
        chrome.close()
        assert not errors,errors
        print('PASS  Rolling limit, stable numbering and no external page requests')


def main():
    fresh = '--fresh' in sys.argv
    with tempfile.TemporaryDirectory(dir='build') as temp:
        work = Path(temp).resolve()
        (work/'bin').mkdir()
        for folder in ('local','viewer','sample','docs','profiles'):
            (work/folder).symlink_to(ROOT/folder)
        app = work/'bin/censorate'
        shutil.copy('build/censorate', app)
        shutil.copy('build/analyze',work/'bin/analyze')
        shutil.copy('build/capture-fixture',work/'bin/censorate-capture')
        filters(app,work)
        trace = subprocess.check_output([sys.executable,'lab/traffic.py']) if fresh else SAMPLE
        mcp_stream(app,work,trace)
        bridge(app,work,fresh)


if __name__ == '__main__':
    main()
