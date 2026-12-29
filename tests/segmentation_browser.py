"""Check every recorded application, transition and packet link offline."""
import json
from pathlib import Path
import shutil
import sys

from playwright.sync_api import sync_playwright


def check(page, root):
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.on('request', lambda r: errors.append(r.url) if r.url.startswith('http') else None)
    page.set_default_timeout(6000)
    page.set_content((root/'Segmentation.html').read_text())
    page.wait_for_selector('#seg[open]')
    outcomes = dict(restored='regains print-only', outage='503', missing='unanswered',
                    late='too late', rejected='refused', interrupted='stopped')
    links = 0
    for n,(name,title) in enumerate(outcomes.items()):
        case = root/name
        packets = list(map(json.loads, (case/'events.jsonl').read_bytes().splitlines()))
        report = json.loads((case/'result.json').read_bytes())
        page.select_option('#sgCase', str(n))
        stages = page.locator('#sgPhases button')
        assert stages.count() == len(report['phases']) + int(name=='interrupted')
        stages.last.click()
        assert title in page.inner_text('#sgTitle')
        if name=='interrupted':
            assert not page.inner_text('#sgTrials') and 'Inconclusive' in page.inner_text('#sgHint')
        if name=='missing':
            assert 'No reply' in page.inner_text('#sgTrials')
        if name=='late':
            assert 'Late' in page.inner_text('#sgTrials')
        if not n:
            assert page.inner_text('#sgTotal').split()==[str(len(packets)),'FRAMES','/','8','EXCHANGES','/','12','DROPS']
            stages.nth(1).click()
            assert 'completed PR-01/LAB-01/fix-01' in page.inner_text('#sgTrials')
        for width in (1360,960,710,390,320):
            page.set_viewport_size(dict(width=width,height=900))
            if width==1360 or (not n and width==390):
                page.screenshot(path=f'build/segmentation-{name}-{width}.png')
            assert page.evaluate("""$('seg').scrollWidth<=$('seg').clientWidth &&
                                 document.documentElement.scrollWidth<=innerWidth"""), (name,width)
        page.set_viewport_size(dict(width=1360,height=900))
        for i in range(stages.count()):
            stages.nth(i).click()
            ids = set()
            if i<len(report['phases']):
                phase = report['phases'][i]
                assert phase['role'] in page.inner_text('#sgRead') and len(phase['rows'])==5
                for t in phase['rows']:
                    ids.update([t['request']] if 'request' in t else [t['syn']])
                    if 'reply' in t:
                        ids.add(t['reply'])
            if i in (1,3) and (i==1 or name=='restored'):
                change=report['transitions'][i//2]
                ids.update((change['syn'],change['request']))
                assert str(change['probes'])+' probes' in page.inner_text('#sgChange')
            assert len(ids)==page.locator('#seg [data-frame]').count()
            for frame in sorted(ids):
                page.click(f'#seg [data-frame="{frame}"]')
                assert page.evaluate('current.id')==frame
                assert page.evaluate('current.op')==packets[frame-1]['op']
                assert page.evaluate('current.us')==packets[frame-1]['us']
                assert page.evaluate('capture.name')=='services.pcap'
                page.click('#segEntry')
                links+=1
        page.click('#sgNext')
        assert page.is_disabled('#sgBack')
    assert not errors, errors
    print('PASS 6 scenarios,',links,'packet links, 5 widths, disconnected browser')


if __name__ == '__main__':
    with sync_playwright() as pw:
        with pw.chromium.launch(executable_path=shutil.which('chromium')) as browser:
            check(browser.new_page(viewport=dict(width=1360,height=900),offline=True),Path(sys.argv[1]))
