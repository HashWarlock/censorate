"""Review every recorded case and compare journal imports to the native result."""
from pathlib import Path
import json
import shutil
import subprocess
import sys
from playwright.sync_api import sync_playwright
from test_graph import native as ask_mcp


def check(page,root):
    errors=[]
    page.set_default_timeout(6500)
    page.on('pageerror',lambda e: errors.append(str(e)))
    page.on('request',lambda r: errors.append(r.url) if r.url.startswith('http') else None)
    page.set_content((root/'Recovery.html').read_text())
    page.wait_for_selector('#recoveries[open]')
    queue=json.loads((root/'queue.json').read_bytes())['cases']
    assert len(queue)==15 and page.locator('#rcList button').count()==len(queue)
    assert page.inner_text('#rcCounts').split()==['9','flagged','15','restarts','225','probes']
    page.screenshot(path='build/recovery.png')
    with page.expect_download() as info:
        page.click('#rcSave')
    assert info.value.path().read_bytes()==(root/'rejected/transaction.json').read_bytes()
    page.click('#rcFlagged')
    assert page.locator('#rcList button').count()==sum(c['attention'] for c in queue)
    page.click('#rcAll')
    for width in (1360,900,710,390,320):
        page.set_viewport_size(dict(width=width,height=875))
        assert page.eval_on_selector('#recoveries','e=>e.scrollWidth<=e.clientWidth'),width
        if width==390:page.screenshot(path='build/recovery-mobile.png')
    page.set_viewport_size(dict(width=1360,height=875))
    for c in queue:
        name=c['case']
        page.click(f'#rcList [data-case="{name}"]')
        assert c['action'] in page.inner_text('#rcDecision')
        if name=='missing-proof':
            assert 'UNKNOWN' in page.inner_text('#rcProof')
        for point in range(page.locator('#rcTimeline button').count()):
            page.locator('#rcTimeline button').nth(point).click()
            item=page.locator('#rcProof button').first
            frame=int(item.get_attribute('data-frame'))
            item.click()
            assert page.evaluate('current.id')==frame
            assert page.evaluate('current.op')=='UDP_DATA'
            assert page.inner_text('#filename')==name+'.pcap'
            page.click('#recoveryBack')
    page.click('#rcClose')
    page.click('#devices')
    page.click('#journalLaunch')
    for case in queue:
        path=root/case['journal']
        result=subprocess.run(['build/censorate','controllers','recovery',path],capture_output=True)
        assert result.returncode==(2 if case['attention'] else 0)
        native=json.loads(result.stdout)
        reply,=ask_mcp([('recovery_get',{})],'--recovery',path)
        assert reply['structuredContent']==native
        page.set_input_files('#journalFile',path)
        page.wait_for_selector('#journalSave:enabled')
        assert native['action'] in page.inner_text('#journalStatus')
        if case['case']=='rejected':
            page.screenshot(path='build/recovery-journal.png')
            with page.expect_download() as saved:
                page.click('#journalSave')
            assert json.loads(saved.value.path().read_bytes())==native
        raw=path.read_text()
        assert page.evaluate("async raw=>nacWorker(JSON.stringify({recovery:raw})+'\\n')",raw)==native
    for bad in [b'{}',b'\xff',b' '*262145,b'{"journal":{},"journal":{}}',
                raw.replace('PR-01','PR-02').encode()]:
        page.set_input_files('#journalFile',dict(name='bad.json',mimeType='application/json',buffer=bad))
        page.locator('#journalStatus').filter(has_text='Cannot validate').wait_for()
        assert page.is_disabled('#journalSave') and not page.inner_text('#journalResult')
    page.click('#journalClose')
    assert page.is_visible('#nac')
    assert not errors,errors
    print('PASS 15 recorded cases, checkpoint links, five widths, offline journal round trip, MCP/native/WASI parity')


if __name__=='__main__':
    with sync_playwright() as pw:
        with pw.chromium.launch(executable_path=shutil.which('chromium')) as browser:
            check(browser.new_page(viewport=dict(width=1360,height=875),offline=True),Path(sys.argv[1]))
