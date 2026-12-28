"""Live delayed review on private virtual Ethernet. No host adapter or external traffic."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess as sp
import time

from device import APP, CLI, ENV, PEER, docker, lab, line
from latency import polls, workload
from test_graph import native, rpc


def run(sensor,addr,url,seconds,out):
    from playwright.sync_api import sync_playwright
    cmd=[*CLI,'exec','-i',sensor,APP,'mcp','--live','eth0','--keep-failures']
    with sp.Popen(cmd,env=ENV,stdin=sp.PIPE,stdout=sp.PIPE,bufsize=0) as proc, \
            polls(sensor,url,False) as relay,sync_playwright() as pw:
        def send(method,**params):
            proc.stdin.write((rpc(method,1,**params)+'\n').encode())
            return json.loads(line(proc))['result']

        def query(name,**args):
            return send('tools/call',name=name,arguments=args)['structuredContent']

        send('initialize',protocolVersion='2025-11-25')
        proc.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        browser=pw.chromium.launch(executable_path=shutil.which('chromium'))
        page=browser.new_page(viewport={'width':1440,'height':920})
        page.set_default_timeout(14000)
        page.route('**/*',relay)
        errors=[]
        page.on('pageerror',lambda e:errors.append(str(e)))
        def wait(expr):
            for _ in range(160):
                if page.evaluate(expr):
                    return
                page.wait_for_timeout(55)
            raise AssertionError((expr,errors,page.text_content('#message')))
        def shot(name):
            page.mouse.move(3,3)
            page.screenshot(path=out/(name+'.png'),full_page=True)
        page.goto(url)
        wait("Array.from($('device').options).some(o=>o.text.startsWith('eth0 '))")
        page.select_option('#device',label=page.evaluate("[...$('device').options].find(o=>o.text.startsWith('eth0 ')).text"))
        assert not page.is_checked('#keepFailures')
        page.check('#keepFailures')
        page.click('#toggle')
        wait('active?.stats?.received!=null')
        assert page.is_disabled('#keepFailures')
        assert query('capture_summary')['captureStats']['received'] is not None
        assert query('failure_list')['items']==[]
        # No selecting, filtering or manual pinning when the error happens.
        docker('exec',sensor,PEER,'http',addr)
        wait("!lab && rows.some(p=>p.op==='HTTP_404') && active.following")
        page.evaluate("window.testSession=active")
        assert page.evaluate('pinned===null')
        start=time.monotonic()
        shot('01-live')
        result=dict(target='One isolated Linux veth, independent TUI and MCP readers',
                    seconds=seconds,packetsPerSecond=4000,manualPin=False)
        print('Response received. Starting load.',flush=True)
        with workload(sensor,addr,seconds,result) as sender:
            next_check=30
            while sender.poll() is None:
                if time.monotonic()-start>=next_check:
                    print(next_check,'s',page.evaluate('active.total'),'decoded in TUI',flush=True)
                    next_check+=30
                page.wait_for_timeout(100)
        wait('active.total>='+str(result['sent'])+' && active.total+active.dropped===active.stats.delivered')
        assert page.evaluate('pinned===null && active.following')
        page.click('#toggle')
        wait('!active')
        result['reviewDelaySeconds']=round(time.monotonic()-start,3)
        view=page.evaluate("""({decoded:testSession.total,retained:rows.length,evicted:testSession.evicted,
            first:rows[0].id,last:rows.at(-1).id,queueDrops:testSession.dropped,captureStats:testSession.stats})""")
        result['viewer']=view
        assert view['retained']==4096 and view['first']>1 and view['last']==view['decoded']
        assert not page.evaluate("rows.some(p=>p.op==='HTTP_404')")
        shot('02-window')
        page.click('#failures')
        assert page.text_content('#failureKept')=='1'
        assert page.text_content('#failureSkipped')=='0'
        assert page.locator('#failureEvidence span').count()==4
        assert 'HTTP 404' in page.inner_text('#failureName')
        shot('03-history')
        with page.expect_download() as event:
            page.click('#saveFailure')
        path=out/'Recovered.censorate.json'
        event.value.save_as(path)
        file=json.loads(path.read_text())
        original=[r['id'] for r in file['frames']]
        assert max(original)<view['first'] and file['mode']=='redacted'
        assert '/missing' not in path.read_text() and addr not in path.read_text()
        page.click('#openFailure')
        wait("capture.snapshot==='redacted' && timelineOpen")
        report=page.evaluate("flowReport(current)")
        shot('04-recovered')
        focus=report['diagnosis']['anchor']
        assert report['diagnosis']['status']=='failure' and report['durationUs'] is None
        saved=native([('flow_timeline',{'id':focus})],'--snapshot',str(path))[0]['structuredContent']
        assert report==saved
        result['viewer'].update(citations=original,snapshotMcpParity=True)
        (out/'Timeline.json').write_text(json.dumps(saved,indent=2)+'\n')
        # A live MCP session has independent numbering. Compare the operation
        # chain rather than assuming the same packet IDs across two sources.
        summary=query('capture_summary')
        listing=query('failure_list')
        assert listing['retained']==1 and listing['unverified']==0
        key=listing['items'][0]['id']
        case=query('failure_get',id=key)
        ids=[r['id'] for r in case['snapshot']['frames']]
        assert summary['first']>max(ids) and summary['retained']==4096
        assert case['timeline']['diagnosis']['status']=='failure'
        assert [p['op'] for p in case['snapshot']['frames']]==[p['op'] for p in file['frames']]
        assert key!=focus and '/missing' not in json.dumps(case)
        assert send('tools/call',name='failure_get',arguments={'id':focus})['isError']
        assert send('tools/call',name='memory_get',arguments={'id':'packet:'+str(ids[-1])})['isError']
        result['mcp']={k:summary[k] for k in ['first','last','decoded','evicted','retained','captureStats']}
        result['mcp'].update(citations=ids,expiredRejected=True,foreignRejected=True)
        (out/'Agent.json').write_text(json.dumps(dict(failure_list=listing,failure_get=case),indent=2)+'\n')
        proc.stdin.close()
        assert proc.wait(timeout=6)==0
        browser.close()
        assert not errors,errors
        return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seconds',type=int,default=5)
    parser.add_argument('--out',type=Path,default=Path('build/retention'))
    args=parser.parse_args()
    if not 2<=args.seconds<=180:
        parser.error('choose 2 to 180 seconds')
    args.out.mkdir(exist_ok=True,parents=True)
    with lab(poller=True) as hosts:
        report=run(*hosts,args.seconds,args.out)
    (args.out/'Measurement.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))
    assert report['sent']==report['receiverPackets']==4000*args.seconds
    assert not report['receiverSequenceDiscontinuities']
    assert report['reviewDelaySeconds']>=args.seconds
    for v in [report['viewer'],report['mcp']]:
        assert v['decoded']==v['captureStats']['delivered'] and v['decoded']>=report['sent']+4
        assert not v.get('queueDrops',0) and v['captureStats']['captureDrops']==0
    print('PASS  Recovered a four-frame failure after rotation in the TUI and live MCP')
