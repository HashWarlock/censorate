"""Live receipt retries on the internal veth lab. No operator interfaces."""
import argparse
import base64
import json
import shutil
import subprocess as sp
import time
from pathlib import Path

from device import APP, CLI, ENV, PEER, docker, lab, line
from latency import polls
from test_graph import rpc
from test_failures import session


def capture(sensor,addr,url,out,record):
    from playwright.sync_api import sync_playwright
    def save(name,value):
        (out/(name+'.json')).write_text(json.dumps(value,indent=2)+'\n')

    cmd=[*CLI,'exec','-i',sensor,APP,'mcp','--live','eth0','--keep-failures']
    with sp.Popen(cmd,env=ENV,stdin=sp.PIPE,stdout=sp.PIPE,bufsize=0) as proc, \
            polls(sensor,url,False) as relay,sync_playwright() as pw:
        def send(method,**args):
            proc.stdin.write((rpc(method,1,**args)+'\n').encode())
            return json.loads(line(proc))['result']
        def query(name,**args):
            return send('tools/call',name=name,arguments=args)['structuredContent']

        send('initialize',protocolVersion='2025-11-25')
        proc.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        browser=pw.chromium.launch(executable_path=shutil.which('chromium'))
        p=browser.new_page(viewport={'width':1440,'height':900})
        p.set_default_timeout(10000)
        p.route('**/*',relay)
        errors=[]
        p.on('pageerror',lambda e:errors.append(str(e)))
        def wait(expr):
            for _ in range(170):
                if p.evaluate(expr): return
                p.wait_for_timeout(60)
            raise AssertionError((expr,errors,p.text_content('#message')))
        p.goto(url)
        wait("Array.from($('device').options).some(o=>o.text.startsWith('eth0 '))")
        p.select_option('#device',label=p.evaluate("[...$('device').options].find(o=>o.text.startsWith('eth0 ')).text"))
        assert not p.is_checked('#keepFailures')
        t0=time.monotonic()
        def now():
            return round(time.monotonic()-t0,4)
        frames=[];marks={};boxes={};client=[]
        if record:
            (out/'stream').mkdir(exist_ok=True)
            cdp=p.context.new_cdp_session(p)
            def frame(data):
                name=out/'stream'/f'{len(frames):05d}.png'
                frames.append(now())
                cdp.send('Page.screencastFrameAck',{'sessionId':data['sessionId']})
                name.write_bytes(base64.b64decode(data['data']))
            cdp.on('Page.screencastFrame',frame)
            cdp.send('Page.startScreencast',dict(format='png',maxWidth=1440,maxHeight=900,everyNthFrame=1))
        def still(key):
            if record:
                p.mouse.move(3,3)
                p.wait_for_timeout(260)
                p.screenshot(path=out/(key+'.png'))
                marks[key]=now()
        def click(key,selector):
            if record:
                loc=p.locator(selector).first
                b=loc.bounding_box()
                x,y,w,h=boxes[key]=[round(b[t],1) for t in ('x','y','width','height')]
                p.mouse.move(x+w/2,y+h/2,steps=6)
                p.wait_for_timeout(170)
                marks[key+'Click']=now()
            p.locator(selector).first.click()
        def request(mode,key,status):
            marks[key+'Start']=now()
            result=docker('exec',sensor,PEER,mode,addr).decode().splitlines()
            assert result[0].startswith('HTTP/1.1 '+str(status)),result
            client.append(dict(mode=mode,status=status,body=json.loads(result[1]) if result[1] else None))
            wait("!lab && rows.filter(p=>['HTTP_2XX','HTTP_5XX'].includes(p.op)).length==="+str(len(client)))
            still(key)
            print(key,result[0],flush=True)

        still('start')
        click('keep','#keepFailures')
        still('checked')
        click('startCapture','#toggle')
        wait('active?.stats?.received!=null')
        assert query('capture_summary')['captureStats']['received'] is not None
        assert not query('incident_list')['items']
        still('armed')
        request('health','healthy',200)
        for i in range(1,4):
            request('receipt','failure'+str(i),503)
        wait('failures.items.length===3')
        click('failures','#failures')
        still('three')
        click('incident','#byIncident')
        still('group')
        assert p.inner_text('#incidentFlows')==p.inner_text('#incidentCount')=='3'
        assert p.is_hidden('#showRetry')
        assert p.locator('#incidentSteps button').count()==3
        click('first','#incidentSteps button')
        still('evidence')
        assert p.locator('#failureEvidence span').count()==4
        click('back','#byIncident')
        before=p.evaluate('selectedIncident()')
        assert before['status']=='no_success_observed'
        request('health','control',200)
        assert p.evaluate('selectedIncident()')==before
        for _ in range(100):
            if query('capture_summary')['operations'].get('HTTP_2XX')==2: break
            time.sleep(.05)
        else: raise AssertionError('MCP did not see the health check')
        group,=query('incident_list')['items']
        control=query('incident_get',id=group['id'])
        assert control['status']=='no_success_observed' and control['flowCount']==3
        assert control['failures']==3 and not control['recovery']
        request('receipt','retry',200)
        assert client[-1]['body']=={'order':'1042','receipt':'issued'}
        wait("selectedIncident()?.status==='retry_succeeded'")
        assert p.is_disabled('#showRetry')
        click('close','#closeFailures')
        still('finalLive')
        click('stop','#toggle')
        wait('!active')
        still('stopped')
        with p.expect_download() as download:
            p.click('#download')
            p.click('#confirmRaw')
        trace=out/'Incident.pcap'
        download.value.save_as(trace)
        click('review','#failures')
        click('again','#byIncident')
        still('recovered')
        with p.expect_download() as download:
            click('save','#saveIncident')
        path=out/'Incident.json'
        download.value.save_as(path)
        report=json.loads(path.read_text())
        ui=report['incident']
        assert [r['focus'] for r in report['cases']]==[int(e['id'].split('#')[1]) for e in ui['events']]
        assert ui==p.evaluate('selectedIncident()')
        assert not any(s in path.read_text() for s in [addr,'receipts','tickets.test','"evidence"','"us"'])
        click('open','#showRetry')
        wait("capture.snapshot==='redacted' && timelineOpen")
        assert p.evaluate("flowReport(current).diagnosis.status==='success'")
        still('timeline')
        if record:
            cdp.send('Page.stopScreencast')
            save('timing',dict(frames=frames,marks=marks,boxes=boxes))
        assert not errors,errors
        browser.close()
        groups=query('incident_list')
        summary,=groups['items']
        assert summary['id']==group['id']
        case=query('incident_get',id=group['id'])
        assert case['status']=='retry_succeeded' and case['id']!=ui['id']
        evidence=[query('failure_get',id=ev['id']) for ev in case['events']]
        assert all(len(item['snapshot']['frames'])==4 for item in evidence)
        assert send('tools/call',name='incident_get',arguments={'id':ui['id']})['isError']
        assert [a['op'] for a in case['events']]==[a['op'] for a in ui['events']]==['HTTP_5XX']*3
        assert [a['op'] for a in case['recovery']['snapshot']['frames']]==['TCP_PART','TCP_PART','HTTP_GET','HTTP_2XX']
        save('Agent',dict(afterHealthCheck=control,incident_list=groups,incident_get=case,failure_get=evidence))
        proc.stdin.close()
        assert proc.wait(timeout=8)==0
        # Re-read the exact exported capture. Compare every field except random session IDs.
        with session('--pcap',str(trace)) as call:
            groups=call('incident_list')['result']['structuredContent']
            item,=groups['items']
            replay=call('incident_get',id=item['id'])['result']['structuredContent']
            assert json.loads(json.dumps(replay).replace(item['id'].split('#')[0],ui['id'].split('#')[0]))==ui
        save('Checks',dict(client=client,privateVirtualEthernet=True,healthCheckLeftIncidentOpen=True,
            independentSessionRejected=True,exportMatchesNative=True,verifiedOrder=client[-1]['body']['order']))
        print('PASS  Three failed flows, unrelated health success, linked retry, order check and MCP replay')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--record',action='store_true')
    parser.add_argument('--out',type=Path,default=Path('build/incidents'))
    opt=parser.parse_args()
    opt.out.mkdir(exist_ok=True,parents=True)
    with lab(poller=True) as hosts:
        capture(*hosts,opt.out,opt.record)
