from pathlib import Path
from playwright.sync_api import sync_playwright
import shutil
import sys
import time
import subprocess
import json

out=Path('build')
out.mkdir(exist_ok=True)
url=sys.argv[1] if len(sys.argv)>1 else 'http://127.0.0.1:3960/live/'
with sync_playwright() as pw:
    b=pw.chromium.launch(executable_path=shutil.which('chromium'))
    p=b.new_page(viewport={'width':1440,'height':900},accept_downloads=True)
    errors=[]
    p.on('pageerror',lambda e: errors.append(str(e)))
    p.on('console',lambda m:print(m.text[:140],flush=True) if m.type=='error' else None)
    p.goto(url,wait_until='domcontentloaded')
    p.set_default_timeout(5000)
    first=None
    used=set()
    start=time.monotonic()
    tested=False
    while time.monotonic()-start<65:
        r=p.evaluate('[running,starting,rows.length,chosen,rows[chosen-1]?.op,session,document.body.scrollHeight,document.body.scrollWidth]')
        run,wait,n,i,op,sid,h,w=r
        if op and op not in used:
            used.add(op)
            print(round(time.monotonic()-start,2),r,errors,flush=True)
            p.screenshot(path=out/(op+'.png'),full_page=True)
            if op=='DNS_ANSWER':
                for width,height in [(1280,720),(390,844),(1920,1080)]:
                    p.set_viewport_size(dict(width=width,height=height))
                    p.screenshot(path=out/f'lab{width}.png',full_page=True)
                    print('layout',width,p.evaluate('[document.body.scrollWidth,document.body.scrollHeight]'),flush=True)
                p.set_viewport_size(dict(width=1440,height=900))
            if op=='HTTP_GET' and not tested:
                tested=True
                p.locator('#wire [data-layer="3"] rect').first.click()
                assert p.evaluate('hex && held && selected===3')
                p.screenshot(path=out/'labhex.png')
                p.keyboard.press('h')
                p.keyboard.press('ArrowLeft')
                assert p.evaluate('held && chosen')==i-1
                p.keyboard.press('Space')
                assert p.evaluate('!held && chosen===focus.id')
        if not run and not wait:
            break
        p.wait_for_timeout(120)
    print('DONE',r,errors,p.locator('#notice').text_content(),flush=True)
    assert p.evaluate('$("state").textContent')=='COMPLETE'
    assert not errors and tested
    assert {'DNS_ANSWER','HTTP_GET','HTTP_2XX','HTTP_404','TLS_CLIENT','TLS_PROTECTED','DNS_NX','TCP_REFUSED'}<=used
    with p.expect_download() as pc:
        p.locator('#get').click()
    pc.value.save_as(out/'test.pcap')
    events=p.evaluate('rows')
    raw=subprocess.check_output(['build/analyze','build/test.pcap'])
    assert [json.loads(line) for line in raw.splitlines()]==[{k:v for k,v in ev.items() if k not in ('key','stage','feature','decode_ms','hex')} for ev in events]
    p.locator('[data-stage="3"]').click()
    assert p.evaluate('rows[chosen-1].op')=='HTTP_404'
    p.locator('#run').click()
    p.wait_for_timeout(2100)
    assert p.evaluate('session')!=sid and p.evaluate('running && rows.length>1')
    p.locator('#run').click()
    p.wait_for_timeout(800)
    assert p.evaluate('!running') and p.evaluate('$("state").textContent')=='STOPPED'
    print('Passed live follow, hold, hex, jump, PCAP equality, fresh session and stop checks.',flush=True)
    b.close()
