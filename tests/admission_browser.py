"""Cross-check every deterministic lab outcome in WASI and native audit review."""
import json
from pathlib import Path
import shutil
import tempfile
from playwright.sync_api import sync_playwright
from test_graph import native
from nac_browser import ready,until

PATH=['approve','apply','read','restore','read','approve_join','join','withdraw','reconnect']


def check(page):
    p=page
    p.set_default_timeout(8000)
    errors=[]
    p.on('dialog',lambda d:d.accept())
    p.on('pageerror',lambda e:errors.append(str(e)))
    p.on('request',lambda req: errors.append(req.url) if req.url.startswith('http') else None)
    p.set_content(Path('Censorate.html').read_text())
    p.click('#devices')
    ready(p)
    baseline=p.evaluate('nacState.registry')
    p.click('#admissionLab')
    until(p,'!!admissionReport && !nacState.busy')
    assert p.inner_text('#nacMode')=='TRAINING ONLY'
    assert p.is_hidden('#nacBody')
    p.click('[data-lab-frame="3"]')
    assert p.evaluate('current.id===3 && current.observation.address==="192.0.2.10"')
    p.click('#devices')
    until(p,'!nacState.busy && nacDialog.open')
    assert p.evaluate('admissionReport.events.length===1')

    def step(action):
        count=p.evaluate('admissionReport.events.length')
        if p.get_attribute('#labNext','data-step')==action:p.click('#labNext')
        else:
            p.select_option('#labFault',action)
            p.click('#labRunFault')
        until(p,f'!nacState.busy && admissionReport.events.length==={count+1}')
        r=p.evaluate('admissionReport.events.at(-1)')
        assert r['step']==action and r['guest']=='Onboarding',r
        assert '##' not in p.inner_text('#admissionPanel')
        return r

    def save(path):
        with p.expect_download() as export:p.click('#labExport')
        export.value.save_as(path)
        audit=json.loads(path.read_text())
        assert audit==p.evaluate('admissionReport')
        for value in ['02:00:', '192.0.2.', 'fingerprint', 'Facilities', 'admission.pcap']:
            assert value not in path.read_text()
        result,=native([('admission_get',{})],'--admission',str(path))
        assert result['structuredContent']['report']==audit
        return audit

    for i,op in enumerate(PATH):
        current=step(op)
        if i in (0,2,6):p.screenshot(path=f'build/admission-{current["stage"]}.png')
        if i==2:
            p.click('[data-lab-frame="4"]')
            assert p.evaluate('current.id===4')
            p.keyboard.press('d')
            until(p,'!nacState.busy && nacDialog.open')
            assert p.evaluate('admissionReport.events.at(-1).stage==="active"')
    audit=save(Path('build/complete.admission.json'))
    assert audit['events'][-1]['stage']=='complete'
    assert {**audit,'captureId':'a'*32}==json.loads(Path('sample/admission-example.json').read_text())
    p.screenshot(path='build/admission-complete.png')
    for width in (390,320,1270):
        p.set_viewport_size(dict(width=width,height=830))
        assert p.evaluate("$('nac').scrollWidth<=$('nac').clientWidth && document.documentElement.scrollWidth<=innerWidth")
    p.click('#labRestart')
    until(p,"!!admissionReport && !nacState.busy && admissionReport.events.length===1")
    step('approve')
    assert step('timeout')['observed'] is None
    assert p.evaluate('admissionReport.next')==['reconcile']
    assert step('reconcile')['observed']=='Print only'
    assert step('fail_restore')['stage']=='rollback_alert'
    assert p.evaluate('admissionReport.next')==['reconcile']
    p.screenshot(path='build/admission-alert.png')
    save(Path('build/rollback-alert.admission.json'))
    assert step('reconcile')['stage']=='retry'
    step('restore')
    assert step('read')['stage']=='restored'
    save(Path('build/reconciled.admission.json'))

    # Replay each adverse path in the actual WebAssembly worker. Every
    # valid result must also pass native reconstruction using the fixture.
    def run(ops):
        return p.evaluate("""async ops=>{
            const payload=JSON.stringify({exercise:ops,captureId:capture.captureId})+'\\n'+nacState.observations;
            try{return await nacWorker(payload)}catch(e){return {error:e.message}}
        }""",ops)
    cases=[
        (['approve',name],reason) for name,reason in
        [('expire','approval_expired'),('expire_session','session_expired'),('move','attachment_changed'),
         ('conflict','conflicting_identity'),('loss','packet_loss'),('policy_change','policy_changed'),
         ('role_drift','role_changed')]]
    cases+=[(PATH[:2]+['mismatch'],'unexpected_role'),
            (PATH[:3]+['replace_before_restore'],'scope_changed'),
            (PATH[:6]+['wrong_cert'],'credential_mismatch'),
            (PATH[:6]+['wrong_port'],'port_mismatch'),
            (PATH[:6]+['expire'],'approval_expired'),
            (PATH[:6]+['withdraw','reconnect'],'fallback_verified'),
            (PATH[:3]+['fail_restore','reconcile']*10+['fail_restore'],'audit_limit')]
    with tempfile.TemporaryDirectory(dir='build') as tmp:
        path=Path(tmp)/'audit.json'
        for ops,reason in cases:
            result=run(ops)
            assert 'events' in result,(ops,result)
            row=result['events'][-1]
            assert row['reason']==reason and row['guest']=='Onboarding',(ops,row)
            if reason in ('port_mismatch','credential_mismatch'):assert row['observed']=='Onboarding'
            if row['stage'] in ('blocked','halted'):assert not result['next']
            path.write_text(json.dumps(result))
            reviewed,=native([('admission_get',{})],'--admission',str(path))
            assert reviewed['structuredContent']['report']==result
    for ops in [['apply'],['join'],['approve','apply','apply'],['approve','timeout','restore'],
                PATH[:3]+['fail_restore','restore'],PATH+['approve'],['approve']*25]:
        assert 'error' in run(ops),ops
    p.click('#labLeave')
    until(p,'!nacDialog.open && lab && !admissionReport')
    assert p.evaluate('nacState.registry')==baseline
    p.locator('#file').set_input_files('sample/admission.pcap')
    until(p,"!pending && capture.name==='admission.pcap'")
    p.click('#devices')
    ready(p)
    assert p.is_hidden('#admissionPanel') and not p.evaluate('capture.admissionLab')
    assert not errors,errors
    print("PASS  Admission, rollback, fresh joins, neighbor isolation, 14 alternate paths, offline replay and read-only MCP audits")


if __name__=='__main__':
    with sync_playwright() as pw:
        with pw.chromium.launch(executable_path=shutil.which('chromium')) as browser:
            check(browser.new_page(viewport=dict(width=1360,height=880),offline=True,accept_downloads=True))
