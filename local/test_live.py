"""Linux integration test. Feed the real dumpcap via a test-only FIFO, never a NIC.

From the PoC directory run python3 -m local.test_live with dumpcap, Chromium,
Playwright and the lab's host.so and native analyze builds available.
"""
import http.client
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from playwright.sync_api import sync_playwright
import censorate
import censorate_mcp

def check_auth(server):
    def post(path, origin=None, key=None, host=None, headers=None):
        c=http.client.HTTPConnection(server.host, timeout=4)
        c.request('POST',path,headers={'Origin':origin or server.origin, 'X-Censorate-Key':key or server.key,
                                      'Host':host or server.host, **(headers or {})})
        response=c.getresponse()
        response.read()
        c.close()
        return response.status
    assert post('/interfaces',key='bogus')==403
    assert post('/interfaces',host='example.test')==403
    assert post('/interfaces',origin='https://example.test')==403
    assert post('/start',headers={'X-Censorate-Device':'eth0','X-Censorate-Scope':'all'})==400
    assert post('/next')==409
    assert not server.active
    print('PASS  Host, origin, private key, interface allowlist and capture session validation')

def exercise(server, page, helper, fmt, temp):
    failures=[]; external=[]
    page.on('pageerror',lambda e:failures.append(str(e)))
    page.on('request',lambda req:external.append(req.url) if req.url.startswith('http') and not req.url.startswith(server.origin+'/') else None)
    page.set_default_timeout(5000)
    def until(script):
        for _ in range(180):
            if page.evaluate(script):
                return
            page.wait_for_timeout(50)
        raise AssertionError((script,page.locator('#message').text_content(),failures,
                              server.active and server.active.diagnostic))
    def snapshot(name):
        page.screenshot(path='build/'+name+'.png',full_page=True)
    with patch.object(censorate,'find_dumpcap',side_effect=ValueError(censorate.NO_HELPER)):
        page.goto(server.origin+'/#'+server.key)
        until("!$('refresh').disabled")
        assert 'not found' in page.locator('#message').text_content()
        assert page.evaluate("lab && !$('open').disabled && $('toggle').disabled")
        print('PASS  Missing helper reports setup instructions and preserves offline mode')
    page.click('#refresh')
    until("!$('refresh').disabled")
    assert page.evaluate("lab && $('device').options.length>1 && $('toggle').disabled && !location.hash")
    assert not server.active
    print('PASS  Real interface enumeration without starting capture')
    fifo=Path(temp).resolve()/'lab.fifo'
    os.mkfifo(fifo)
    feed=os.open(fifo,os.O_RDWR)
    def write(data):
        while data:
            data=data[os.write(feed,data):]
    # Device is injected only by the test harness. No user-provided paths are accepted by the app.
    adapter=(helper,fmt,{str(fifo):'lab0  ·  Isolated lab'})
    with patch.object(censorate,'list_devices',return_value=adapter):
        page.click('#refresh')
        until("$('device').options[1]?.text.includes('lab0')")
        page.select_option('#device',index=1)
        with patch.object(censorate,'command',return_value=[sys.executable,'-c',
             'import sys; sys.stderr.write("Permission denied"); sys.exit(1)']):
            page.click('#toggle')
            until("!active && !$('notice').hidden")
            assert 'Permission denied' in page.locator('#message').text_content()
            assert page.evaluate("lab && !$('toggle').disabled")
        page.select_option('#scope','dns')
        page.click('#toggle')
        until("active?.id && !$('waiting').hidden")
        assert server.active.proc.args[-3].startswith('port 53 and not ')
        write(Path('sample/traffic.pcap').read_bytes()[:24])
        page.click('#toggle')
        until("!active")
        assert 'before the first' in page.locator('#message').text_content()
        assert page.evaluate("lab && !$('toggle').disabled")
        print('PASS  Permission failure, preset capture filter, stop on idle link and clean recovery')
        page.select_option('#scope','all')
        page.click('#toggle')
        until("active?.id && !$('waiting').hidden")
        assert server.active.proc.args==censorate.command(helper,fmt,str(fifo),'all',server.server_port)
        assert '-p' in server.active.proc.args and '127.0.0.1' in server.active.proc.args[-3]
        source=bytearray()
        with subprocess.Popen([sys.executable,'lab/traffic.py'],stdout=subprocess.PIPE) as lab:
            header=lab.stdout.read(24)
            write(header);source.extend(header)
            for i in range(48):
                record=lab.stdout.read(16)
                frame=record+lab.stdout.read(struct.unpack_from('<I',record,8)[0])
                write(frame);source.extend(frame)
                if i==10:
                    until('active?.total===11 && current.id===11')
                    assert server.active.proc.poll() is None
                    page.locator('[data-id="10"]').click()
                    assert page.evaluate("!active.following && current.id===10 && current.op==='HTTP_GET'")
            assert lab.wait(timeout=5)==0
        until('active?.total===48')
        assert page.evaluate('rows.length===11 && current.id===10')
        page.click('#play')
        until('rows.length===48 && current.id===48')
        page.keyboard.press('/')
        page.keyboard.type('#20')
        page.keyboard.press('Enter')
        until('current.id===20 && current.op==="HTTP_404"')
        page.click('#play')
        page.keyboard.press('Escape')
        assert page.evaluate('current.id===20 && !active.following')
        snapshot('local-live')
        page.keyboard.press('h')
        assert page.evaluate('hexMode')
        page.keyboard.press('h')
        for w,h in [(1280,720),(390,844),(320,720)]:
            page.set_viewport_size({'width':w,'height':h})
            assert page.evaluate('document.documentElement.scrollWidth')<=w
            snapshot('local-live'+str(w))
        page.set_viewport_size({'width':1440,'height':900})
        page.click('#summary')
        assert page.locator('#stats').is_visible()
        page.click('#close-stats')
        page.click('#toggle')
        until('!active')
        assert server.active.proc.poll() is not None
        assert page.evaluate('rows.length===48 && current.id===20 && !capture.stream')
        print('PASS  Fresh lwIP → dumpcap → rolling FTLC decoder, hold, follow, search, hex, stats, stop')
        with page.expect_download() as download:
            page.click('#download')
        out=Path('build/local-live.pcap')
        download.value.save_as(str(out))
        assert out.read_bytes()==bytes(source)
        expected=[json.loads(line) for line in subprocess.check_output(['build/analyze',str(out)]).splitlines()]
        assert page.evaluate('rows.map(({slot,offset,wire,untimed,record,...p})=>p)')==expected
        assert page.evaluate('rows.every(p=>p.layers.reduce((a,l)=>a+l.n,0)===p.size)')
        page.locator('#file').set_input_files(str(out))
        until('!pending && current.id===1')
        assert page.evaluate('rows.map(({slot,offset,wire,untimed,...p})=>p)')==expected
        assert page.locator('#download').is_hidden()
        print('PASS  All 48 events match native FTLC, exact original bytes exported and replayed')
        page.click('#toggle')
        until('active?.id')
        write(source[:24]+source[24:]*94)
        until('active?.total===4512 && rows.length===4096 && current.id===4512')
        page.click('#play')
        page.keyboard.press('Home')
        assert page.evaluate('current.id===417')
        page.keyboard.press('End')
        assert page.evaluate('current.id===4512')
        page.click('#toggle')
        until('!active')
        assert page.evaluate('rows.length===4096')
        print('PASS  Rolling retention, stable packet numbers, stepping and clean restart')
        page.click('#toggle')
        until('active?.id')
        write(source[:24])
        page.close()
        for _ in range(75):
            if server.active.done:break
            time.sleep(.1)
        assert server.active.done
        assert not external and not failures, (external,failures)
        print('PASS  Tab close releases capture. No external HTTP requests or page errors.')
    os.close(feed)

    # Exercise the independent native MCP stream through real dumpcap as well.
    with patch.object(censorate,'list_devices',return_value=adapter):
        fd=os.open(fifo,os.O_RDWR)
        try:
            with censorate_mcp.source(SimpleNamespace(live=str(fifo),scope='all')) as graph:
                with os.fdopen(os.dup(fd), 'wb') as pipe:
                    pipe.write(source)
                for _ in range(100):
                    counts=graph.query('capture_summary',{})
                    if counts['decoded']==len(expected):
                        break
                    time.sleep(.05)
                assert counts['status']=='live' and counts['decoded']==len(expected),counts
                hit=graph.query('memory_search',{'query':'HTTP_404','kind':'packet'})['items'][0]
                node=graph.query('memory_get',{'id':hit['id']})
                original=graph.query('memory_get',{'id':'packet:'+str(node['related'])})
                assert original['op']=='HTTP_GET' and '/missing' in original['evidence']
                print('PASS  Native MCP graph connected a 404 to GET /missing before dumpcap closed')
        finally:
            os.close(fd)

def main():
    helper,fmt,_=censorate.list_devices()
    with censorate.Censorate() as server, tempfile.TemporaryDirectory(dir='build') as temp, sync_playwright() as pw:
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            check_auth(server)
            browser=pw.chromium.launch(executable_path=shutil.which('chromium'))
            page=browser.new_page(viewport={'width':1440,'height':900},accept_downloads=True)
            exercise(server,page,helper,fmt,temp)
            browser.close()
        finally:
            server.shutdown()
            thread.join()

if __name__=='__main__':
    main()
