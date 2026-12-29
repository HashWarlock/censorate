"""Real Ed25519 signatures and synthetic Ethernet frames through the fixture only."""
from contextlib import contextmanager
from pathlib import Path
import json,shutil,struct,subprocess as sp,tempfile,time
from playwright.sync_api import sync_playwright
from native import ENV,ROOT,line
from nac_browser import until,ready
from test_nac import LAB,ASSET,PRINTER,GUEST,ID,announce
from test_stream import encode
from test_graph import rpc

CERT="a1"*32

def sign(payload,key):
    # openssl pkeyutl requires an input with a known length for Ed25519.
    p=key.parent/'payload'
    p.write_bytes(payload)
    return sp.check_output(['openssl','pkeyutl','-sign','-inkey',key,'-rawin','-in',p]).hex().encode()+b'\n'+payload

class Lab:
    def __init__(self,tmp):
        self.root=tmp
        for name in ['local','viewer','docs','sample','profiles']:(tmp/name).symlink_to(ROOT/name)
        (tmp/'bin').mkdir()
        self.bin=tmp/'bin/censorate'
        for name,src in [('censorate','censorate'),('analyze','analyze'),('censorate-capture','capture-fixture')]:
            shutil.copy(ROOT/'build'/src,tmp/'bin'/name)
        self.registry=tmp/'devices.nac.json'
        self.registry.write_text(json.dumps(dict(LAB,assets=[dict(ASSET,fingerprint=CERT)])))
        self.registry.chmod(0o600)
        self.key=tmp/'ephemeral.pem'
        sp.check_call(['openssl','genpkey','-algorithm','ED25519','-out',self.key])
        self.pin=sp.check_output(['openssl','pkey','-in',self.key,'-pubout','-outform','DER'])[-32:].hex()
        self.file=tmp/'pilot.radius'
        self.seq=0
        self.start=int(time.time())-160

    def session(self,**kw):
        now=int(time.time())
        return {'Acct-Session-Id':'session-1','NAS-Port-Id':'Port 14','Calling-Station-Id':PRINTER,
            'Tunnel-Private-Group-Id':'30','Acct-Status-Type':'Interim-Update','Filter-Id':'Onboarding',
            'EAP-Type':'TLS','Cert-Verified':True,'Cert-SHA256':CERT,'Managed':False,
            'Start-Time':self.start,'Event-Timestamp':now-3,'Expires-At':now+120,**kw}

    def publish(self,rows=None,**kw):
        self.seq+=1
        payload=json.dumps({'schema':'censorate.radius.v1','site':'Lab','interface':'lo','sequence':self.seq,
            'NAS-Identifier':'Lab-switch','issued':int(time.time()),'sessions':[self.session()] if rows is None else rows,**kw}).encode()
        doc=sign(payload,self.key)
        new=self.root/'new'
        new.write_bytes(doc)
        new.chmod(0o600)
        new.replace(self.file)
        return doc

    @contextmanager
    def run(self,ui=False,loss=False,wrong=False,stale=False):
        args=['ui'] if ui else ['mcp','--live','lo']
        args+=['--registry',self.registry,'--radius',self.file,'--issuer',('7'*64 if wrong else self.pin)]
        # Only the test helper in the private folder reads lab.pcap.
        data=bytearray(encode([announce(),announce(address=41),announce(GUEST)]))
        t=int(time.time())-(100 if stale else 4)
        for i in range(3):struct.pack_into('<I',data,24+76*i,t+i)
        (self.root/'lab.pcap').write_bytes(data)
        self.publish()
        env={**ENV,'CENSORATE_FIXTURE_IDLE':'1'}
        if loss:env['CENSORATE_FIXTURE_STATS']='1'
        with sp.Popen([self.bin,*args],env=env,cwd=self.root,stdin=sp.PIPE,stdout=sp.PIPE) as p:
            try:
                if ui:
                    assert 'private' in line(p)
                    yield p.stdout.readline().decode().strip()
                    return
                def send(method,**params):
                    p.stdin.write((rpc(method,1,**params)+'\n').encode())
                    p.stdin.flush()
                    return json.loads(line(p))
                def tool(name='identity_review',**args):
                    return send('tools/call',name=name,arguments=args)
                send('initialize',protocolVersion='2025-11-25')
                p.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
                for _ in range(200):
                    if tool('capture_summary')['result']['structuredContent']['decoded']==3:break
                    time.sleep(.01)
                else:raise AssertionError("Frame fixture was not decoded")
                yield tool
            finally:
                p.stdin.close()
                if ui:p.terminate()
                try:assert p.wait(timeout=6)==0
                except sp.TimeoutExpired:
                    p.kill()
                    raise

def review(lab):
    with lab.run() as tool:
        def check(**args):
            data=tool(**args)['result']['structuredContent']
            assert not data['enforced'] and CERT not in json.dumps(data) and lab.pin not in json.dumps(data)
            return data
        page=check(limit=1)
        assert page['nextOffset']==1 and page['total']==2,page
        first=page['items'][0]
        assert first['verified'] and first['asset']==ID and first['comparison']=='differ',first
        assert first['current']=='Onboarding' and first['proposed']=='Print only'
        assert tool('memory_get',id=first['citation'])['result']['structuredContent']['frame']==2
        guest=check(offset=1)['items'][0]
        assert guest['reason']=='no_session' and guest['proposed'] is None
        for key in ['file','path','issuer','proof','current','asset','session','enforce']:
            assert tool(**{key:'x'})['error']['code']==-32602
        # No change may be inferred from a repeated sequence, an older
        # update, another attachment or a gap in valid signed evidence.
        assert 'roleChange' not in first
        t=int(time.time())
        def update(role,age,**kw):
            lab.publish([lab.session(**{'Filter-Id':role,'Event-Timestamp':t-age,**kw})])
            return check()['items'][0]
        update('Onboarding',18)
        seq=lab.seq
        changed=update('Print only',17)
        assert changed['roleChange']=={'from':'Onboarding','to':'Print only','previousSequence':seq,
            'updated':t-18,'until':t-18+90},changed
        assert check()['items'][0]['roleChange']==changed['roleChange']
        restored=update('Onboarding',16)
        assert restored['roleChange']['from']=='Print only' and restored['comparison']=='differ'
        assert 'roleChange' not in update('Print only',16)
        assert 'roleChange' not in update('Onboarding',15,**{'NAS-Port-Id':'Port 19'})
        assert 'roleChange' not in update('Print only',14)
        assert 'roleChange' not in update('Onboarding',13,**{'Start-Time':lab.start+1})
        assert 'roleChange' not in update('Print only',12)
        lab.file.write_bytes(b'bad')
        assert check()['status']=='invalid_signature'
        assert 'roleChange' not in update('Onboarding',11)
        lab.publish([lab.session(**{'Filter-Id':'Print only','Event-Timestamp':t-10})],**{'NAS-Identifier':'Switch-two'})
        assert 'roleChange' not in check()['items'][0]
        update('Onboarding',9)
        original=lab.file.read_bytes()
        lab.publish([lab.session(**{'Filter-Id':'Print only','NAS-Port-Id':'Port 24','Acct-Session-Id':'session-2'})])
        moved=check()['items'][0]
        assert 'roleChange' not in moved
        assert moved['verified'] and moved['asset']==ID and moved['comparison']=='agree' and moved['port']=='Port 24'
        lab.file.write_bytes(original)
        assert check()['status']=='rollback'
        now=int(time.time())
        for changes,why in [
            ({'Acct-Status-Type':'Stop'},'session_stopped'),({'Expires-At':now-2},'session_expired'),
            ({'Event-Timestamp':now-100},'session_stale'),({'Cert-Verified':False},'unverified_auth'),
            ({'EAP-Type':'PEAP'},'unverified_auth'),({'Cert-SHA256':'b'*64},'certificate_mismatch'),
            ({'Calling-Station-Id':GUEST},'certificate_mismatch'),({'Tunnel-Private-Group-Id':'17'},'segment_mismatch'),
            ({'Start-Time':now,'Event-Timestamp':now},'before_session')]:
            lab.publish([lab.session(**changes)])
            item=check()['items'][0]
            assert item['reason']==why and item['proposed'] is None and not item['verified'],item
        lab.publish([lab.session(),lab.session(**{'Acct-Session-Id':'other','NAS-Port-Id':'Port 17','Calling-Station-Id':GUEST})])
        assert all(r['reason']=='session_conflict' for r in check()['items'])
        lab.publish([lab.session()]*2)
        assert all(r['reason']=='duplicate_session' for r in check()['items'][:2])
        lab.publish([lab.session(),lab.session(**{'Acct-Session-Id':'duplicate'})])
        assert all(r['reason']=='session_conflict' for r in check()['items'][:2])
        for change,expected in [(dict(issued=now-31),'feed_stale'),(dict(issued=now+100),'feed_stale'),
                                (dict(site='Other'),'wrong_scope'),(dict(interface='wrong'),'wrong_scope'),
                                (dict(extra=True),'invalid_feed'),(dict(sessions=[lab.session()]*129),'invalid_feed')]:
            lab.publish(**change)
            result=check()
            assert result['status']==expected and result['items']==[],result
        lab.publish([])
        assert all(r['reason']=='no_session' for r in check()['items'])
        valid=lab.publish()
        assert check()['items'][0]['verified']
        lab.file.write_bytes(valid.replace(b'Onboarding',b'Office'))
        assert check()['status']=='invalid_signature'
        lab.file.write_bytes(sign(valid[129:].replace(b'"site":',b'"site":"Other", "site":'),lab.key))
        assert check()['status']=='invalid_feed'
        lab.file.chmod(0o644)
        assert check()['status']=='unavailable'
        lab.file.unlink()
        assert check()['status']=='unavailable'
        lab.file.symlink_to(lab.registry)
        assert check()['status']=='unavailable'
        lab.publish()
        assert check()['items'][0]['verified']
        prior=lab.registry.read_bytes()
        lab.registry.write_text(json.dumps(LAB))
        assert tool()['result']['isError']
        lab.registry.write_bytes(prior)
    for flag,reason in [('loss','packet_loss'),('stale','packet_stale'),('wrong','invalid_signature')]:
        with lab.run(**{flag:True}) as tool:
            data=tool()['result']['structuredContent']
            if flag=='wrong':assert data['status']==reason and not data['items']
            else:assert data['items'][0]['reason']==reason and not data['items'][0]['verified'],data
    print("PASS  Signed live accounting refresh, role match, drift, loss, stale packets, missing and conflicting evidence, pin and file checks")

def browser(lab):
    with sync_playwright() as pw:
        b=pw.chromium.launch(executable_path=shutil.which('chromium'))
        p=b.new_page(viewport=dict(width=1320,height=910))
        errors=[]
        p.set_default_timeout(6000)
        p.on('pageerror',lambda e:errors.append(str(e)))
        with lab.run(ui=True) as url:
            p.goto(url)
            until(p,"!$('refresh').disabled")
            p.select_option('#device',label=p.evaluate("[...$('device').options].find(x=>x.text.split(' ')[0]==='lo').text"))
            p.click('#toggle')
            until(p,'active?.total===3')
            p.click('#devices')
            ready(p)
            p.click('[data-pane=sessions]')
            ready(p)
            assert 'Roles differ' in p.inner_text('#nacDetail'),p.inner_text('#nacDetail')
            p.screenshot(path='build/011-signed.png')
            lab.publish([lab.session(**{'Filter-Id':'Print only','Event-Timestamp':int(time.time())-1})])
            p.click('#nacRefresh')
            ready(p)
            assert 'Roles agree' in p.inner_text('#nacDetail')
            assert 'Onboarding → Print only' in p.inner_text('#roleChange')
            p.screenshot(path='build/admission-reported.png')
            assert not p.is_visible('#admissionPanel') and p.is_disabled('#admissionLab')
            p.click('#nacRefresh')
            ready(p)
            assert 'Onboarding → Print only' in p.inner_text('#roleChange')
            lab.file.write_bytes(b'bad')
            p.click('#nacRefresh')
            ready(p)
            assert 'could not verify' in p.inner_text('#nacDetail')
            assert not p.is_visible('#roleChange')
            p.click('#closeNac')
            p.click('#toggle')
            until(p,'!active')
        p=b.new_page(viewport=dict(width=1250,height=920))
        p.on('pageerror',lambda e:errors.append(str(e)))
        p.set_content(Path('Censorate.html').read_text())
        p.click('#devices')
        ready(p)
        p.click('#quarantineLab')
        until(p,'!!capture.quarantineLab')
        ready(p)
        assert p.evaluate('nacState.report.items[nacState.selected].alert.pairs.length===6')
        p.click('#inspectAlert')
        p.click('[data-nx="12"]')
        assert p.evaluate("current.op==='DNS_NX' && current.related===11")
        p.click('#devices')
        ready(p)
        p.click('#inspectAlert')
        p.click('#alertSession')
        ready(p)
        assert 'Roles agree' in p.inner_text('#nacDetail')
        assert p.evaluate('!nacState.report.review.items[0].verified')
        p.click('#sessionAlert')
        p.click('#previewZone')
        assert 'Office → Quarantine' in p.inner_text('#nacDetail')
        p.click('#releasePlan')
        assert 'Reauthenticate' in p.inner_text('#nacDetail')
        for w in [390,320]:
            p.set_viewport_size(dict(width=w,height=690))
            assert p.evaluate("$('nac').scrollWidth<=$('nac').clientWidth")
        assert not errors,errors
        b.close()
        print("PASS  Signed role comparison in native viewer, update, rejection, quarantine drill, packet citations and mobile layout")

if __name__=='__main__':
    with tempfile.TemporaryDirectory(dir='build') as tmp:
        lab=Lab(Path(tmp).resolve())
        review(lab)
        browser(lab)
