"""Record real TUI updates at their wall-clock offsets and export that exact PCAP."""
from pathlib import Path
import json
import shutil
import time
import subprocess
import sys
from playwright.sync_api import sync_playwright

url=sys.argv[1] if len(sys.argv)>1 else 'http://127.0.0.1:3000/live/'
out=Path('live-demo')
out.mkdir(exist_ok=True)
work=Path('build/recording')
work.mkdir(parents=True,exist_ok=True)
shots=[]
chapters=[]
seen=set()
with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=shutil.which('chromium'))
    page=browser.new_page(viewport={'width':1920,'height':1080},accept_downloads=True)
    errors=[]
    page.on('pageerror',lambda e: errors.append(str(e)))
    page.goto(url,wait_until='domcontentloaded')
    page.set_default_timeout(7000)
    started=None
    finished=None
    last=0
    while True:
        status,index,op,stage,n,h,w,subject=page.evaluate('''[
        $("state").textContent,chosen,rows[chosen-1]?.op,rows[chosen-1]?.stage,rows.length,
        document.documentElement.scrollHeight,document.documentElement.scrollWidth,
        document.querySelector("h1").textContent]''')
        assert status not in ('ERROR','STOPPED') and not errors,(status,errors)
        now=time.monotonic()
        if started is None:
            if not n:
                page.wait_for_timeout(40)
                continue
            started=now
        if status=='COMPLETE' and finished is None:
            finished=now
        if finished and now-finished>2:
            break
        assert now-started<65 and h==1080 and w==1920,(w,h)
        if index!=last:
            last=index
            print(round(now-started,2),index,op,subject,flush=True)
            seen.add(op)
            if op in ('DNS_A','TCP_OPEN','HTTP_2XX','HTTP_404','TLS_CLIENT','TLS_PROTECTED','DNS_NX','TCP_REFUSED'):
                chapters.append((int((now-started)*1000),subject))
            if op in ('DNS_ANSWER','HTTP_404','TLS_CLIENT','TCP_REFUSED'):
                page.screenshot(path=out/(op+'.png'))
        path=work/f'{len(shots):05}.png'
        page.screenshot(path=path)
        when=time.monotonic()-started
        shots.append((path,when))
        wait=1/10-(time.monotonic()-now)
        if wait>0:
            page.wait_for_timeout(wait*1000)
    assert {'DNS_A','DNS_ANSWER','TCP_OPEN','HTTP_2XX','HTTP_404','TLS_CLIENT','TLS_PROTECTED','DNS_NX','TCP_REFUSED'}<=seen
    with page.expect_download() as capture:
        page.locator('#get').click()
    capture.value.save_as(out/'live-run.pcap')
    events=page.evaluate('rows')
    session=page.evaluate('session.slice(0,6)')
    browser.close()

raw=subprocess.check_output(['build/analyze',out/'live-run.pcap'])
expected=[{k:v for k,v in r.items() if k not in ('key','stage','feature','decode_ms','hex')} for r in events]
assert list(map(json.loads,raw.splitlines()))==expected
(out/'events.jsonl').write_bytes(raw)
print('Verified packet equivalence',len(events),session,len(shots),flush=True)
total=shots[-1][1]
manifest='ffconcat version 1.0\n'
for (path,t),(_,u) in zip(shots,shots[1:]):
    manifest+="file '"+path.name+"'\nduration %.6f\n"%(u-t)
manifest+="file '"+shots[-1][0].name+"'\n"
(work/'timeline.txt').write_text(manifest)
chapters[0]=(0,chapters[0][1])
markers=';FFMETADATA1\ntitle=Packet Lens | Live lab '+session+'\n'
for (t,name),(u,_) in zip(chapters,chapters[1:]+[(round(total*1000),'')]):
    markers+=f'[CHAPTER]\nTIMEBASE=1/1000\nSTART={t}\nEND={u}\ntitle={name}\n'
(work/'chapters.txt').write_text(markers)
subprocess.run(['ffmpeg','-loglevel','error','-y','-f','concat','-i',work/'timeline.txt',
                '-i',work/'chapters.txt','-map','0:v:0','-map_metadata','1','-map_chapters','1',
                '-vf','fps=25,format=yuv420p','-c:v','libx264','-threads','4','-crf','14',
                '-preset','veryfast','-movflags','+faststart','-an',out/'Packet-Lens-Live.mp4'],check=True)
print('Saved',out/'Packet-Lens-Live.mp4')
