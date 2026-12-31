"""Chromium end-to-end checks for importing captures without sending any requests."""
from pathlib import Path
from shutil import which
from struct import pack, unpack_from
from playwright.sync_api import sync_playwright
import json
import sys
import subprocess

source=Path('sample/traffic.pcap').read_bytes()
frames=[]
i=24
while i<len(source):
    sec,sub,n,original=unpack_from('<4I',source,i)
    frames.append((sec*1000000+sub,source[i+16:i+16+n]))
    i+=16+n

def ng(order):
    def block(code,data):
        length=len(data)+12
        return pack(order+'II',code,length)+data+pack(order+'I',length)
    header=block(0x0a0d0d0a,pack(order+'IHHq',0x1a2b3c4d,1,0,-1))
    iface=block(1,pack(order+'HHIHHB3xI',1,0,65535,9,1,9,0))
    packets=[]
    for us,data in frames:
        ts=us*1000
        packets.append(block(6,pack(order+'5I',0,ts>>32,ts&0xffffffff,len(data),len(data))+data+b'\0'*(-len(data)%4)))
    return header+iface+b''.join(packets)

def classic(link,frames):
    return pack('>IHHIIII',0xa1b23c4d,2,4,0,0,65535,link)+b''.join(
        pack('>4I',11,i*100000,len(b),len(b))+b for i,b in enumerate(frames))

def browser_test(p):
    expected=[json.loads(line) for line in Path('sample/events.jsonl').read_text().splitlines()]
    p.set_default_timeout(15000)
    def until(predicate):
        for _ in range(600):
            if p.evaluate(predicate):
                return
            p.wait_for_timeout(30)
        raise AssertionError((predicate,p.locator('#message').text_content()))
    def load(name,data,success=True):
        p.locator('#file').set_input_files(dict(name=name,mimeType='application/octet-stream',buffer=data))
        until('pending===null')
        if success:
            assert p.evaluate('capture.name')==name, p.locator('#message').text_content()
            assert p.evaluate('current.id===1 && !lab && !hexMode')
        else:
            assert p.locator('#notice.error').is_visible()
    def compare():
        assert p.evaluate('rows.map(({slot,offset,wire,untimed,httpTarget,...r})=>r)')==expected
        assert p.evaluate('rows.map(r=>Array.from({length:r.size},(_,i)=>hexByte(r,i)).join(""))')==[f.hex() for _,f in frames]
    assert p.evaluate('lab && current.id===6')
    assert 'FTLC 0.5.9' in p.inner_text('#foot')
    p.screenshot(path='build/tui.png',full_page=True)
    with p.expect_file_chooser() as dialog:
        p.locator('#open').click()
    dialog.value.set_files('sample/traffic.pcap')
    until('pending===null && !lab')
    compare()
    print('File chooser, native vs WASM comparison and byte offsets OK')
    p.keyboard.press('i')
    p.screenshot(path='build/stats.png',full_page=True)
    p.locator('[data-match="view:protected"]').click()
    assert p.evaluate("visible.length===6 && visible.every(p=>p.op==='TLS_PROTECTED')")
    p.keyboard.press('Escape')
    p.keyboard.press('/')
    p.keyboard.type('404')
    p.keyboard.press('Enter')
    assert p.evaluate("visible.length===1 && current.op==='HTTP_404'")
    p.keyboard.press('Escape')
    p.keyboard.press('f')
    assert p.evaluate("visible.length===9 && visible.every(r=>r.flow===current.flow)")
    p.locator('#screen [data-action=jump]').last.click()
    assert p.evaluate("current.op==='HTTP_GET'")
    p.keyboard.press('h')
    assert p.evaluate('hexMode')
    with p.expect_download() as export:
        p.locator('#save').click()
    export.value.save_as('build/imported-hex.png')
    p.keyboard.press('Escape')
    p.locator('#filter').fill('no-such-host-in-sample')
    assert p.evaluate('visible.length===0')
    p.keyboard.press('Escape')
    p.locator('#speed').select_option('x1')
    p.locator('#first').click()
    p.locator('#play').click()
    until('timer===null && current.id===48')
    p.locator('#speed').select_option('500')
    p.locator('#play').click()
    until('current.id===2')
    p.locator('#play').click()
    assert p.evaluate('timer===null')
    print('Filtering, flow navigation, hex, PNG, timed and stepped playback OK')
    load('sample-le.pcapng',ng('<'));compare()
    load('sample-be.pcapng',ng('>'));compare()
    load('broken.pcapng',ng('<')[:-4],False)
    assert p.evaluate("capture.name==='sample-be.pcapng'")
    load('not-a-trace.txt',b'Not a capture file',False)
    load('incomplete.pcap',source[:-1],False)
    load('wireless.pcap',classic(127,[b'abcd']),False)
    print('PCAPNG (both byte orders), malformed inputs and unsupported link type OK')
    pkt=frames[3][1][14:]
    for typ,head in [(101,b''),(228,b''),(0,b'\2\0\0\0'),(108,b'\0\0\0\2'),(113,b'\0'*14+b'\x08\0'),(276,b'\x08\0'+b'\0'*18)]:
        load('link-'+str(typ)+'.pcap',classic(typ,[head+pkt]))
        assert p.evaluate("current.op==='DNS_A' && current.layers.at(-1).name==='DNS'")
        assert p.evaluate('current.layers.reduce((a,b)=>a+b.n,0)')==len(head+pkt)
    print('Raw IP, loopback, SLL and SLL2 link normalization OK')
    q=bytearray(frames[3][1])
    q[-3]=28
    a=bytearray(frames[5][1])
    a[-19]=a[-13]=28
    a[-5]=16
    a[-4:]=bytes.fromhex('20010db8000000000000000000000001')
    for byte in (17,39):a[byte]+=12
    dst=bytes.fromhex('20010db8000000000000000000000001')
    src=bytes.fromhex('20010db8000000000000000000000002')
    def echo(t):
        return bytes(12)+b'\x86\xdd\x60\0\0\0\0\x08\x3a\x40'+(src+dst if t==128 else dst+src)+bytes([t,0,0,0,0,1,0,1])
    load('v6.pcap',classic(1,[q,a,echo(128),echo(129)]))
    assert p.evaluate('rows.map(p=>p.op)')==['DNS_AAAA','DNS_IPV6','ICMP_REQUEST','ICMP_REPLY']
    assert p.evaluate('rows[3].related')==3
    p.keyboard.press('End')
    p.screenshot(path='build/ipv6.png',full_page=True)
    # Verify that packet text remains inert even when rendered in SVG and HTML.
    header=bytearray(frames[9][1][:54])
    payload=b'GET /<svg/onload=alert(1)> HTTP/1.1\r\n\r\n'
    header[16:18]=pack('>H',40+len(payload))
    load('literal-<svg>.pcap',classic(1,[header+payload]))
    assert p.evaluate("current.op==='HTTP_GET' && document.querySelectorAll('[onload]').length===0")
    print('IPv6 Echo correlation, AAAA resolution, literal handling OK')
    sys.path.insert(0,str(Path('tests').resolve()))
    from test_stream import encode,packet,quic_samples,decode,pipeline,multi_record
    sample=Path('sample/streams.pcap').read_bytes()
    events=subprocess.check_output(['build/analyze'],input=sample)
    load('streams.pcap',sample)
    assert p.evaluate('rows.map(({slot,offset,wire,untimed,httpTarget,...r})=>r)')==list(map(json.loads,events.splitlines()))
    assert p.evaluate("rows.at(-1).op==='HTTP_GET' && rows.at(-2).op==='TCP_GAP'")
    p.keyboard.press('End')
    p.screenshot(path='build/streams-ui.png',full_page=True)
    for n in (10,11):
        p.locator(f'#screen [aria-label="Go to evidence frame {n}"]').click()
        assert p.evaluate('current.id')==n
        p.keyboard.press('End')
    load('many.pcap',encode([packet(bytes([c]),100+i) for i,c in enumerate(b'GET / HTTP/1.1\r\n')]))
    p.keyboard.press('End')
    p.locator('#screen [data-action=links]').click()
    p.locator('#screen [aria-label="Go to evidence frame 5"]').click()
    assert p.evaluate('current.id===5')
    print('Reordered TCP, partial DNS, HTTP, NTP, DHCP and SSH match the native decoder')

    from test_graph import native
    def export(path):
        with p.expect_download() as item:
            p.click('#savePin')
        item.value.save_as(path)
        return json.loads(path.read_text())

    # Generate the four blinded operator cases through the normal viewer
    # controls. Confirm each citation also opens in the native graph.
    load('traffic.pcap',source)
    def compare_timeline(*args):
        browser_reports=p.evaluate('rows.map(r=>flowReport(r))')
        reports=native([('flow_timeline',{'id':'packet:'+str(i)})
                        for i in p.evaluate('rows.map(r=>r.id)')],*args)
        assert [r['structuredContent'] for r in reports]==browser_reports
    compare_timeline()
    p.click('#errors')
    assert p.evaluate("timelineOpen && visible.map(r=>r.id).join(',')==='20,45,47'")
    assert '4.322 ms to reply' in p.inner_text('#art')
    p.screenshot(path='build/v06-timeline.png',full_page=True)
    with p.expect_download() as item:
        p.click('#save')
    item.value.save_as('build/v06-page.png')
    assert Path('build/v06-page.png').read_bytes()[:8]==bytes.fromhex('89504e470d0a1a0a')
    for width,height in [(1280,720),(980,700),(390,844),(320,720)]:
        p.set_viewport_size(dict(width=width,height=height))
        assert p.evaluate('document.documentElement.scrollWidth')<=width
    p.set_viewport_size(dict(width=1440,height=900))
    p.locator('#screen [aria-label="Follow link to frame 19"]').click()
    assert p.evaluate("current.id===19 && flowReport(current).diagnosis.anchor==='packet:20'")
    p.locator('#screen [data-action=pinFinding]').click()
    assert p.evaluate("current.id===20 && pinned.redacted.view.focus===20")
    p.click('#clearPin')
    p.locator('#screen [data-action=packet]').click()
    assert p.evaluate("!timelineOpen && current.id===20")
    p.keyboard.press('t')
    p.evaluate('choose(36)')
    assert 'Protected TLS' in p.inner_text('#art')
    p.locator('#screen [aria-label="Next →"]').click()
    assert p.evaluate('current.slot===18')
    p.locator('#screen [aria-label="← Prev"]').click()
    assert p.evaluate('current.slot<10 && current.slot>=0')
    p.keyboard.press('t')
    print('All demo timelines match native MCP, with error filtering, paging, pinning and PNG export')
    # The SYN also points to a possible earlier DNS match at 6 and query 4.
    cases=Path('build/operator-cases')
    cases.mkdir(exist_ok=True)
    session=p.evaluate('capture.captureId')
    for key,focus,op,ids in [('A',45,'DNS_NX',[44,45]),('B',36,'TLS_PROTECTED',[36]),
                             ('C',20,'HTTP_404',[19,20]),('D',47,'TCP_REFUSED',[4,6,46,47])]:
        p.fill('#filter','#'+str(focus))
        p.press('#filter','Enter')
        p.click('#pin')
        path=cases/f'{key}.censorate.json'
        doc=export(path)
        assert doc['captureId']==session and doc['focus']==focus and doc['mode']=='redacted'
        assert [r['id'] for r in doc['frames']]==ids
        citation=session+'#'+str(focus)
        summary,packet_result=native([('capture_summary',{}),('memory_get',{'id':citation})],
                                     '--snapshot',str(path))
        assert summary['structuredContent']['snapshot']['focusCitation']==citation
        assert packet_result['structuredContent']['op']==op
        p.click('#pinned')
        p.click('#clearPin')
    for path in sorted(cases.glob('[ABCD].censorate.json')):
        doc=json.loads(path.read_text())
        p.locator('#file').set_input_files(path)
        until('pending===null')
        assert p.inner_text('#citation')==session+'#'+str(doc['focus'])
        assert p.evaluate('current.op')==doc['frames'][-1]['op']
        compare_timeline('--snapshot',str(path))
        assert p.evaluate('flowReport(current).durationUs===null')
    print('Operator cases for DNS, protected TLS, HTTP and TCP agree in the viewer and MCP')

    # The 404 arrived after three out-of-order segments. Leave unrelated
    # traffic between them to check original IDs and sparse selection.
    traffic=[packet(b'GET /',900),packet(b'anything',port=12345,udp=True),
             packet(b' HTTP/1.1\r\n',910),packet(b'order',905),
             packet(b'HTTP/1.1 404 Not Found\r\n',100,reverse=True)]
    load('private-name.pcap',encode(traffic))
    p.keyboard.press('End')
    p.keyboard.press('p')
    assert p.locator('#snapshotDialog').is_visible()
    assert p.locator('#pinList>div').count()==4
    p.screenshot(path='build/v05-pin.png',full_page=True)
    safe_path=Path('build/redacted.censorate.json')
    safe=export(safe_path)
    assert [e['id'] for e in safe['frames']]==[1,3,4,5]
    assert not any(s in safe_path.read_text() for s in ['order','192.0.2','50100','private-name','evidence','detail','"us"','hex'])
    p.click('#pinned')
    p.check('#includeDetails')
    details_path=Path('build/details.censorate.json')
    details=export(details_path)
    assert details['mode']=='details' and details['captureId']==safe['captureId']
    assert details['frames'][2]['evidence']=='GET /order HTTP/1.1'
    assert 'anything' not in details_path.read_text()
    assert not ({'hex','wire','record','context','us','offset'} & set(details['frames'][2]))
    results=native([('memory_get',{'id':safe['captureId']+'#4'}),
                    ('memory_neighbors',{'id':'packet:4'})],'--snapshot',str(details_path))
    assert results[0]['structuredContent']['evidence']=='GET /order HTTP/1.1'
    assert {e['peer']['id'] for e in results[1]['structuredContent']['items'] if e['peer']['kind']=='packet'}=={'packet:1','packet:3','packet:5'}
    p.click('#pinned')
    assert not p.is_checked('#includeDetails')
    p.click('#reviewPin')
    assert p.evaluate("capture.snapshot==='redacted' && current.id===5 && lookup(2)===undefined")
    p.keyboard.press('h')
    assert p.evaluate('!hexMode')
    assert '/order' not in p.inner_text('body')
    p.click('#screen [aria-label="Go to related packet 4"]')
    p.click('#screen [aria-label="Go to evidence frame 3"]')
    assert p.inner_text('#citation')==safe['captureId']+'#3'
    p.click('#focusPin')
    assert p.evaluate('current.id===5')
    p.click('#pinned')
    p.click('#clearPin')
    p.click('#pin')
    assert p.is_disabled('#includeDetails')
    p.click('#clearPin')
    def imported(obj):
        p.locator('#file').set_input_files(dict(name='case.censorate.json',mimeType='application/json',
                                                 buffer=json.dumps(obj).encode()))
        until('pending===null')
    imported(details)
    assert p.evaluate("capture.snapshot==='details' && lookup(4).evidence.includes('/order')")
    p.screenshot(path='build/v05-snapshot.png',full_page=True)
    for width,height in [(320,720),(390,844),(1280,720)]:
        p.set_viewport_size(dict(width=width,height=height))
        assert p.evaluate('document.documentElement.scrollWidth')<=width
    p.set_viewport_size(dict(width=1440,height=900))
    missing={**safe,'frames':[safe['frames'][i] for i in [0,2,3]]}
    imported(missing)
    assert p.evaluate("current.missingFrame===3 && capture.missingFrames[0]===3")
    assert 'Incomplete evidence' in p.inner_text('#art')
    p.click('#timeline')
    assert 'Unavailable #003' in p.inner_text('#art')
    assert p.evaluate("flowReport(current).diagnosis.status==='incomplete'")
    assert safe['ftlc']==Path('plugin/ftlc.rev').read_text().strip()
    for version,revision in [('0.5.3','48c7655ab593d9dcc4db158b709341d89e688f54'),
                             ('0.5.0','cc98f0da2cf7b166fa86f9a00ac3aade85117304')]:
        imported({**safe,'ftlc':revision})
        assert 'FTLC '+version in p.inner_text('#foot')
        assert p.evaluate("makePin().redacted.view.ftlc")==revision
    old={**safe,'decoder':'0.5.0','ftlc':'2233c5577e30965c7735b2ea15bb3e5c34c0a0a5'}
    old_compiler=old['ftlc']
    imported(old)
    assert p.evaluate("current.id===5 && flowReport(current).diagnosis.status==='failure'")
    assert p.evaluate("makePin().redacted.view.decoder==='0.5.0'")
    assert p.evaluate("makePin().redacted.view.ftlc")==old['ftlc']
    assert 'FTLC 0.4.24' in p.inner_text('#foot')
    p.click('#timeline')
    imported(missing)
    for item in [{**safe,'ftlc':'0'*40},{**safe,'schema':'v9'},{**safe,'frames':list(reversed(safe['frames']))},
                 {**safe,'name':'bad'},{**safe,'mode':'details'},{**safe,'focus':4}]:
        imported(item)
        assert p.locator('#notice.error').is_visible()
        assert p.evaluate("capture.missingFrames[0]===3")
    details['frames'][-1]['evidence']='<svg onload=alert(1)>'
    imported(details)
    p.click('#timeline')
    assert p.evaluate('document.querySelectorAll("[onload]").length===0')
    p.click('#timeline')
    print('Snapshot privacy, citations, native agreement, sparse references, missing evidence and import validation OK')

    messages=multi_record()+pipeline()
    load('lines.pcap',encode(messages))
    assert p.evaluate('rows.map(({slot,offset,wire,untimed,httpTarget,...r})=>r)')==decode(*messages)
    assert p.evaluate("rows[2].op==='TLS_CLIENT' && rows.at(-1).related===5")
    # The first nine rows used to hide the GET on a page boundary.
    fake=[packet(b'',flags=16) for _ in range(8)]
    fake += [packet(b'GET /test HTTP/1.1\r\n'),packet(b'HTTP/1.1 404 Nope\r\n',reverse=True)]
    load('boundary.pcap',encode(fake))
    p.click('#errors')
    assert p.evaluate('current.slot===9')
    assert p.locator('#screen [aria-label="Select timeline frame 9"]').count()==1
    assert p.locator('#screen [aria-label="Select timeline frame 10"]').count()==1
    p.click('#timeline')
    for status in (403,502):
        wire=encode([packet(b'GET /test HTTP/1.1\r\n'),
                     packet(f'HTTP/1.1 {status} Example\r\n'.encode(),reverse=True)])
        tmp=Path('build/v06-response.pcap')
        tmp.write_bytes(wire)
        load('error.pcap',wire)
        compare_timeline('--pcap',str(tmp))
        assert p.evaluate("flowReport(current).diagnosis.status==='failure'")
    quic=[packet(b,port=18443,udp=True) for b in quic_samples()]
    load('quic.pcap',encode(quic))
    assert p.evaluate('rows.map(({slot,offset,wire,untimed,httpTarget,...r})=>r)')==decode(*quic)
    assert p.evaluate("rows.filter(r=>visibility(r)==='protected').length===6")
    print('QUIC v1 and v2 metadata, byte coverage and protected visibility match')
    load('large.pcap',source[:24]+source[24:]*1000)
    assert p.evaluate('rows.length===48000')
    p.keyboard.press('End')
    assert p.evaluate('current.id===48000 && $("spacer").childElementCount<80')
    p.keyboard.press('Home')
    assert p.evaluate('current.id===1')
    p.locator('#reset').click()
    assert p.evaluate('lab && rows.length===48')
    print('48,000 packet capture, list virtualization and demo reset OK')

    # Use the visible controls, including the consent and download paths.
    from test_failures import exchange, session as failure_session
    p.fill('#filter','#20')
    p.click('#failures')
    assert p.evaluate('!failures.captureId && !failures.items.length')
    p.evaluate('window.beforeScan=pinned')
    p.click('#scanFailures')
    assert p.evaluate('failures.items.map(x=>x.focus)')==[47,45,20]
    assert p.evaluate('pinned===window.beforeScan')
    with failure_session() as call:
        listing=call('failure_list')['result']['structuredContent']
        for row in listing['items']:
            case=call('failure_get',id=row['id'])['result']['structuredContent']['snapshot']
            p.click(f'#failureRows [data-focus="{case["focus"]}"]')
            actual=p.evaluate('JSON.parse(chosenFailure().body)')
            assert actual==dict(case,captureId=actual['captureId'])
            assert p.inner_text('#failureCitation')==actual['captureId']+'#'+str(actual['focus'])
    for width in (320,390,1280):
        p.set_viewport_size(dict(width=width,height=720))
        assert p.evaluate("$('failureDialog').scrollWidth<=$('failureDialog').clientWidth")
    with p.expect_download() as event:
        p.click('#saveFailure')
    assert json.loads(event.value.path().read_text())==actual
    p.click('#openFailure')
    assert p.evaluate("capture.snapshot==='redacted' && current.id===20 && timelineOpen")
    p.click('#failures')
    assert p.is_hidden('#scanFailures')
    p.click('#closeFailures')
    p.click('#timeline')
    packets=[packet(b'HTTP/1.1 404 Unknown\r\n',client=57000,reverse=True)]
    for i in range(34):
        packets.extend(exchange(503,53000+i))
    load('errors.pcap',encode(packets))
    p.click('#failures')
    assert 'other session' in p.inner_text('#failureMode')
    p.once('dialog',lambda d:d.dismiss())
    p.click('#scanFailures')
    assert p.evaluate('failures.items.length===3')
    p.on('dialog',lambda d:d.accept())
    p.click('#scanFailures')
    assert p.evaluate('[failures.items.length,failures.evicted,failures.unverified]')==[32,2,1]
    assert p.evaluate('failures.items.map(x=>x.focus)')==list(range(137,9,-4))
    # Force the same retention policy to rotate by serialized bytes alone.
    p.evaluate('failureLimits.maxBytes=2200')
    p.click('#scanFailures')
    assert p.evaluate('failures.bytes<=2200 && failures.items.length===2 && failures.evicted===32')
    p.evaluate('failureLimits.maxBytes=1')
    p.click('#scanFailures')
    assert p.evaluate('!failures.bytes && failures.oversize===34')
    p.evaluate('failureLimits.maxBytes=1048576')
    p.click('#clearFailures')
    assert p.evaluate('!failures.captureId && !failures.items.length && !failures.oversize')
    p.click('#closeFailures')
    p.click('#reset')
    print('Opt-in scan, native parity, snapshot export, consent and both retention bounds OK')

    from test_incidents import scenarios,pair,receipt_cases
    for label,frames_in_case,expected_status in receipt_cases():
        load(label+'.pcap',encode(frames_in_case))
        p.click('#failures')
        p.click('#scanFailures')
        p.click('#byIncident')
        assert p.evaluate('selectedIncident().status')==expected_status
        assert ('Possible retry' in p.inner_text('#incidentState'))==(label=='same')
        p.click('#clearFailures')
        p.click('#closeFailures')
    print('Same-target 2xx, host, query and health controls OK')
    initial=pair(52001,503)+pair(52002,503)
    discontinuity=bytearray(encode([initial[0],packet(b'x',udp=True),*initial[1:]],1000))
    at=24+16+len(initial[0])
    discontinuity[at:at+4]=pack('<I',4000000000)
    load('discontinuity.pcap',bytes(discontinuity))
    p.click('#failures')
    p.click('#scanFailures')
    assert p.evaluate('failures.incidents.list().items.map(g=>g.spanUs)')==[0,None]
    p.click('#clearFailures')
    p.click('#closeFailures')
    content=encode(scenarios(),1000)
    tmp=Path('build/incidents-test.pcap')
    tmp.write_bytes(content)
    load('incidents.pcap',content)
    p.click('#failures')
    p.click('#scanFailures')
    p.click('#byIncident')
    assert p.inner_text('#incidentLayer').startswith('TCP')
    with failure_session('--pcap',str(tmp)) as call:
        native_list=call('incident_list')['result']['structuredContent']
        ui_list=p.evaluate('failures.incidents.list()')
        old=native_list['items'][0]['id'].split('#')[0]
        new=ui_list['items'][0]['id'].split('#')[0]
        assert json.loads(json.dumps(native_list).replace(old,new))==ui_list
        for group in native_list['items']:
            p.select_option('#incidentSelect',value=group['id'].replace(old,new))
            want=call('incident_get',id=group['id'])['result']['structuredContent']
            assert p.evaluate('selectedIncident()')==json.loads(json.dumps(want).replace(old,new))
    for width in (320,390,1180):
        p.set_viewport_size(dict(width=width,height=720))
        assert p.evaluate("$('failureDialog').scrollWidth<=$('failureDialog').clientWidth")
    assert p.locator('#incidentSteps button').count()==2
    p.locator('#incidentSteps button').first.click()
    assert p.evaluate('chosenFailure().focus===4')
    p.click('#byIncident')
    with p.expect_download() as dl:
        p.click('#saveIncident')
    doc=json.loads(dl.value.path().read_text())
    assert [c['focus'] for c in doc['cases']]==[4,8]
    assert doc['incident']['recovery']['snapshot']['focus']==14
    assert not any(secret in json.dumps(doc) for secret in ['192.0.2.', 'receipts', '1042 HTTP','ticket.test'])
    p.click('#showRetry')
    assert p.evaluate("current.id===14 && capture.snapshot==='redacted' && flowReport(current).diagnosis.status==='success'")
    for corrupt in [dict(status='no_success_observed'),dict(flowCount=15),dict(spanUs=42)]:
        bad=dict(doc,incident=dict(doc['incident'],**corrupt))
        load('invalid-incident.json',json.dumps(bad).encode(),False)
        assert p.evaluate("current.id===14 && failures.source==='File scan'")
    broken=json.loads(json.dumps(doc))
    broken['cases'][0]['ftlc']=old_compiler
    load('invalid-provenance.json',json.dumps(broken).encode(),False)
    broken=json.loads(json.dumps(doc))
    broken['cases'][0]['frames'][0]['src']='private'
    load('invalid-case.json',json.dumps(broken).encode(),False)
    p.locator('#file').set_input_files(dict(name='saved-incident.json',mimeType='application/json',
                                           buffer=json.dumps(doc).encode()))
    until("!pending && $('failureDialog').open && incidentMode")
    assert p.evaluate('selectedIncident()')==doc['incident']
    assert 'Reported grouping' in p.inner_text('#incidentCaution')
    p.click('#showRetry')
    assert p.evaluate("current.id===14 && capture.snapshot==='redacted'")
    p.click('#timeline')
    p.click('#reset')
    p.click('#failures')
    p.click('#clearFailures')
    assert p.evaluate('!failures.incidents.groups.length')
    p.click('#closeFailures')
    print('All three incident layers agree with native MCP, with linked retries, report, selection and clear OK')
    for width,height in [(1280,720),(390,844),(320,720)]:
        p.set_viewport_size(dict(width=width,height=height))
        assert p.evaluate('document.documentElement.scrollWidth')<=width
        p.screenshot(path=f'build/tui{width}.png',full_page=True)
    print('Layout checks OK')

if __name__=='__main__':
    Path('build').mkdir(exist_ok=True)
    with sync_playwright() as pw:
        browser=pw.chromium.launch(executable_path=which('chromium'))
        page=browser.new_page(viewport={'width':1440,'height':900},accept_downloads=True)
        errors=[];requests=[]
        page.on('pageerror',lambda err:errors.append(str(err)))
        page.on('request',lambda req:requests.append(req.url) if req.url.startswith('http') else None)
        if len(sys.argv)>1:
            page.goto(sys.argv[1])
            requests.clear()
        else:
            page.set_content(Path('Censorate.html').read_text())
        browser_test(page)
        assert not errors and not requests,(errors,requests)
        print('No page errors or outbound HTTP(S) requests during imports')
        browser.close()
