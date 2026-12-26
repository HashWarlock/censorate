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
    proc = subprocess.Popen(cmd, cwd=directory, env=ENV, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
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
        hit = query('memory_search',kind='packet',query='HTTP_404')['items'][0]
        node = query('memory_get',id=hit['id'])
        assert '/missing' in query('memory_get',id='packet:'+str(node['related']))['evidence']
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
    for args in [('capture','--live','any'),('capture','--live','lab.pcap'),('capture','--live','lo','--scope','port 80'),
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
            conn.close()
            assert resp.status == status, (path,resp.status,body[:150])
            return body

        for headers in [{'Origin':'https://example.test'},{'Host':'example.test'},{'X-Censorate-Key':'wrong'}]:
            post('interfaces',403,**headers)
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
        page.click('#play')
        until('rows.length===48 && current.id===48')
        page.keyboard.press('/')
        page.keyboard.type('#20')
        page.keyboard.press('Enter')
        until('current.id===20 && current.op==="HTTP_404"')
        page.keyboard.press('Escape')
        page.keyboard.press('h')
        assert page.evaluate('hexMode')
        page.keyboard.press('h')
        page.click('#toggle')
        until('!active && rows.length===48')
        with page.expect_download() as download:
            page.click('#download')
        out = work/'export.pcap'
        download.value.save_as(str(out))
        assert out.read_bytes() == trace
        expected = list(map(json.loads,subprocess.check_output(['build/analyze',out]).splitlines()))
        assert page.evaluate('rows.map(({slot,offset,wire,untimed,record,...p})=>p)') == expected
        page.locator('#file').set_input_files(str(out))
        until('!pending && current.id===1')
        assert page.evaluate('rows.map(({slot,offset,wire,untimed,...p})=>p)') == expected
        print('PASS  Fresh lwIP → libpcap → TUI hold, follow, hex, stop, export and FTLC parity')
        page.click('#toggle')
        until('!!active?.id')
        feed.write(trace[:24]+trace[24:]*94)
        until('active?.total===4512 && rows.length===4096 && current.id===4512')
        page.click('#toggle')
        until('!active')
        assert page.evaluate('rows[0].id===417')
        page.close()
        chrome.close()
        assert not errors,errors
        print('PASS  Rolling limit, stable numbering and no external page requests')


def main():
    fresh = '--fresh' in sys.argv
    with tempfile.TemporaryDirectory(dir='build') as temp:
        work = Path(temp).resolve()
        (work/'bin').mkdir()
        for folder in ('local','viewer','sample','docs'):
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
