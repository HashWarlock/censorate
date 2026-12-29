"""End-to-end registry persistence, offline simulation and read-only MCP handoff."""
from contextlib import contextmanager
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
from playwright.sync_api import sync_playwright

from test_nac import ID,LAB
from test_graph import native
from test_failures import session


@contextmanager
def ui(page,registry):
    with subprocess.Popen(['build/censorate','ui','--registry',registry],stdout=subprocess.PIPE,text=True) as host:
        try:
            assert 'private' in host.stdout.readline()
            page.goto(host.stdout.readline().strip())
            until(page,"!$('refresh').disabled")
            page.click('#devices')
            ready(page)
            assert 'Private file' in page.inner_text('#nacStorage')
            yield
        finally:
            host.terminate()
            assert host.wait(timeout=5)==0


def until(page,condition):
    for _ in range(200):
        if page.evaluate(condition):
            return
        page.wait_for_timeout(30)
    raise AssertionError(condition)


def ready(page):
    until(page,"!nacState.busy && nacState.report!==null")
    assert page.is_hidden('#nacNotice'),page.inner_text('#nacNotice')


def submit(page,**fields):
    for key,value in fields.items():
        page.fill('#nacEdit input[name="'+key+'"]',value)
    page.click('#nacEdit button.primary')
    ready(page)


def persisted(page,root):
    registry=root/'pilot.nac.json'
    with ui(page,registry):
        assert registry.stat().st_mode&0o777==0o600
        page.click('#nacAdd')
        submit(page,name='Unseen',owner='Lab',group='New',mac='02:00:00:00:00:09')
        assert 'No unique match' in page.inner_text('#nacDetail')
        page.click('[data-pane=observed]')
        page.click('#linkDevice')
        submit(page,name='PC-01',owner='Operations',group='Workstations')
        page.click('[data-pane=rules]')
        submit(page,group='Workstations',service='Files',role='Office')
        saved=json.loads(registry.read_text())
        assert saved['version']==4 and len(saved['rules'])==1
        assert saved['assets'][1]['mac']=='02:00:00:00:00:0a'
        assert '192.0.2.' not in registry.read_text()
        prior=registry.read_bytes()
        page.click('#nacLab')
        until(page,'capture.printerLab && !!nacState.lab && !nacState.busy')
        page.click('#linkDevice')
        submit(page,name='Edited lab copy')
        assert registry.read_bytes()==prior
    with ui(page,registry):
        assert page.evaluate("configuration()")==saved
        page.click('#linkDevice')
        submit(page,owner='Updated')
        page.select_option('#nacEdit select[name=state]',label='Retired')
        submit(page)
        assert json.loads(registry.read_text())['assets'][1]==dict(saved['assets'][1],retired=True,owner='Updated')
        page.click('[data-pane=observed]')
        assert page.evaluate('nacState.report.items[0].identity')=='retired'
        # Another operator updated the file before this tab submitted.
        changed=dict(saved,version=19)
        registry.write_text(json.dumps(changed))
        page.fill('#nacSite','Stale')
        page.click('#changeSite')
        page.wait_for_selector('#nacNotice')
        assert 'Registry changed' in page.inner_text('#nacNotice')
        assert json.loads(registry.read_text())==changed
        page.click('#nacRefresh')
        ready(page)
        assert page.evaluate('configuration().version')==19
    registry.chmod(0o644)
    bad=subprocess.run(['build/censorate','ui','--registry',registry],capture_output=True,timeout=5)
    assert bad.returncode==1 and b'private registry' in bad.stderr
    print('PASS  Registration before observation, candidate, role edit, retirement, restart, file permissions and stale writer')


def replay(page,root):
    page.set_content(Path('Censorate.html').read_text())
    page.keyboard.press('d')
    ready(page)
    assert page.evaluate('nacState.report.items.map(x=>x.frames)')==[26,22]
    page.click('#nacLab')
    until(page,'capture.printerLab && nacState.lab!==null')
    ready(page)
    assert page.evaluate('configuration()')==LAB
    assert page.evaluate('nacState.report.items[0].decision.reason')=='session_required'
    with session('--pcap','sample/printer.pcap','--registry','sample/printer.nac.json') as call:
        item=call('device_list')['result']['structuredContent']['items'][0]
        for proof in ['expired','conflict','certificate']:
            page.select_option('#nacProof',proof)
            assert page.is_disabled('#nacSaveDecision')
            page.click('#nacSim')
            ready(page)
            expected=call('policy_simulate',id=item['id'],asset=ID,proof=proof)['result']['structuredContent']['items'][0]
            expected['id']=expected['id'].split('#')[1]
            del expected['citation']
            assert page.evaluate('nacState.report.items[0]')==expected
    page.screenshot(path='build/nac-printer.png')
    with page.expect_download() as event:
        page.click('#nacSaveDecision')
    file=root/'review.decision.json'
    event.value.save_as(file)
    for secret in ['Facilities',ID,'192.0.2.','02:00:','PR-01','Print only','printer.pcap','"us"']:
        assert secret not in file.read_text()
    checked=native([('decision_get',{})],'--decision',str(file))[0]['structuredContent']
    assert checked['reported'] and checked['report']['decision']['reason']=='simulated_match'
    Path('build/decision-example.json').write_bytes(file.read_bytes())
    page.click('#nacList button:nth-child(2)')
    assert page.is_disabled('#nacSim') and 'No registered asset' in page.inner_text('#nacDetail')
    page.screenshot(path='build/nac-guest.png')
    for width in [1280,390,320]:
        page.set_viewport_size(dict(width=width,height=720))
        assert page.evaluate("$('nac').scrollWidth<=$('nac').clientWidth && document.documentElement.scrollWidth<=innerWidth")
    page.set_viewport_size(dict(width=1320,height=890))
    page.click('button[data-frame="3"]')
    assert page.evaluate("current.id===3 && current.op==='ARP_ANNOUNCE'")
    page.click('#reset')
    page.click('#devices')
    ready(page)
    assert page.evaluate('configuration().assets.length')==0
    page.once('dialog',lambda d:d.accept())
    page.set_input_files('#nacImportFile','sample/printer.nac.json')
    ready(page)
    until(page,'configuration().assets.length===1')
    assert page.evaluate('configuration()')==LAB
    with page.expect_download() as event:
        page.click('#nacExport')
    assert json.loads(event.value.path().read_text())==LAB
    page.set_input_files('#nacImportFile',dict(name='bad.json',mimeType='application/json',buffer=b'{"schema":"bad"}'))
    page.wait_for_selector('#nacNotice')
    assert page.evaluate('configuration()')==LAB
    print('PASS  Shared policy evaluation, address reuse, scoped evidence, redacted MCP review, registry import/export and mobile layout')


if __name__=='__main__':
    with tempfile.TemporaryDirectory(dir='build') as tmp,sync_playwright() as pw:
        browser=pw.chromium.launch(executable_path=shutil.which('chromium'))
        errors=[]
        for check in [replay,persisted]:
            page=browser.new_page(viewport=dict(width=1320,height=890),accept_downloads=True)
            page.set_default_timeout(6500)
            page.on('pageerror',lambda error:errors.append(str(error)))
            if check==replay:
                page.on('request',lambda req:errors.append(req.url) if req.url.startswith('http') else None)
            try:
                check(page,Path(tmp))
            except Exception:
                print(errors,page.inner_text('#nac')[:1400])
                raise
            page.close()
        browser.close()
        assert not errors,errors
