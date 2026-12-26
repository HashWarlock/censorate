"""Exercise the offline UI, and export the frame diagrams in capture order."""
import base64
import json
from pathlib import Path
from playwright.sync_api import sync_playwright
from shutil import which

out=Path('build/frames')
out.mkdir(exist_ok=True,parents=True)
with sync_playwright() as pw:
    b=pw.chromium.launch(executable_path=which('chromium'))
    p=b.new_page(viewport={'width':1440,'height':850},accept_downloads=True)
    errors=[]
    p.on('pageerror',lambda err: errors.append(str(err)))
    p.set_content(Path('Packet-Lens.html').read_text())
    p.add_script_tag(content=Path('viewer/tour.js').read_text())
    p.screenshot(path='build/viewer.png',full_page=True)
    p.set_default_timeout(4000)
    p.locator('#screen [data-action="layer"] rect').first.click()
    assert p.evaluate('hexMode')
    with p.expect_download() as event:
        p.locator('#save').click()
    event.value.save_as('build/hex.png')
    p.locator('#screen [data-action=mode]').first.click()
    assert not p.evaluate('hexMode')
    p.locator('#all').click()
    assert p.evaluate('visible.length===rows.length')
    p.locator('#speed').select_option('500')
    initial=p.evaluate('current.id')
    p.locator('#play').click()
    p.wait_for_timeout(650)
    assert p.evaluate('current.id')!=initial
    p.locator('#play').click()
    p.locator('#prev').click()
    assert p.evaluate('current.id')==initial
    p.evaluate('choose(first("TLS_PART")?.id || first("TLS_CLIENT").id)')
    p.locator('#screen [data-action=mode]').last.click()
    if p.evaluate('current.size>96'):
        p.locator('#screen [data-action=page]').last.click()
        assert p.evaluate('page')==1
    p.evaluate('choose(first("HTTP_404").id)')
    p.locator('#screen [data-action=jump]').last.click()
    assert p.evaluate('current.op')=='HTTP_GET'
    p.set_viewport_size({'width':390,'height':844})
    p.evaluate('i=>choose(i)',initial)
    p.screenshot(path='build/mobile.png',full_page=True)
    assert p.evaluate('document.documentElement.scrollWidth')<=390
    p.set_viewport_size({'width':1440,'height':850})
    recordings=[]
    for row in p.evaluate('rows.map(p=>[p.id,p.op])'):
        i,op=row
        p.evaluate('i=>{hexMode=false;choose(i)}',i)
        assert p.evaluate('current.id')==i
        png=p.evaluate('raster()')
        path=out/f'{i:03}-{op}.png'
        path.write_bytes(base64.b64decode(png.split(',')[1]))
        assert len(path.read_bytes())>20000
        if op=='DNS_ANSWER':
            for idx in range(4):
                png=p.evaluate('index=>closeup(index)',idx)
                Path(f'build/layer{idx}.png').write_bytes(base64.b64decode(png.split(',')[1]))
        if op=='HTTP_GET' and i==p.evaluate('first("HTTP_GET").id'):
            p.evaluate("selected=3;hexMode=true;draw()")
            Path('build/request-hex.png').write_bytes(base64.b64decode(p.evaluate('raster()').split(',')[1]))
        recordings.append(str(path))
    assert not errors,errors
    print(len(recordings),'PNG frames. Playback, link navigation, download, hex, paging, desktop and phone checks passed.')
    b.close()
