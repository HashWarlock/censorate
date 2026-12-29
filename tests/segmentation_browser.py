"""Inspect the recorded application evidence in a disconnected browser."""
import json
from pathlib import Path
import shutil
import subprocess
import sys

from playwright.sync_api import sync_playwright


def check(page, root):
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.on('request', lambda r: errors.append(r.url) if r.url.startswith('http') else None)
    page.set_default_timeout(6000)
    report = json.loads((root/'result.json').read_bytes())
    assert report['labOnly'] and not report['hardwareVerified'] and not report['siteEnforcement']
    assert report['state'] == 'restored' and report['join']['guest'] == 'Access-Reject'
    assert [r['operation'] for r in report['dispatches']] == ['quarantine','restore']
    decoded = subprocess.check_output(['build/analyze',root/'services.pcap'])
    assert decoded == (root/'events.jsonl').read_bytes()
    packets = list(map(json.loads, decoded.splitlines()))
    assert len(packets) == report['frames']
    page.set_content((root/'Segmentation.html').read_text())
    page.wait_for_selector('#seg[open]')
    assert page.inner_text('#sgTotal').split() == [str(len(packets)),'FRAMES','/','8','EXCHANGES','/','12','DROPS']
    page.click('#sgNext')
    assert 'completed PR-01/LAB-01/fix-01' in page.inner_text('#sgTrials')
    for width in (1360, 960, 710, 390, 320):
        page.set_viewport_size(dict(width=width,height=875))
        if width in (1360,390):
            page.screenshot(path=f'build/segmentation-{width}.png')
        assert page.evaluate("""$('seg').scrollWidth<=$('seg').clientWidth &&
                             document.documentElement.scrollWidth<=innerWidth"""), width
    page.set_viewport_size(dict(width=1360,height=875))
    for i, phase in enumerate(report['phases']):
        page.locator('#sgPhases button').nth(i).click()
        assert phase['role'] in page.inner_text('#sgRead')
        assert len(phase['rows']) == 5
        ids = set()
        expected = {101,104} if i in (0,3) else {104,105}
        for t in phase['rows']:
            c = t['counter']
            assert c['after'] == c['before']+1 and packets[t['syn']-1]['op'] == 'TCP_SYN'
            if c['cookie'] in expected:
                assert c['action'] == 'output:20'
                assert packets[t['reply']-1]['related'] == t['request']
                ids.update((t['reply'], t['request']))
            else:
                assert c['action'] == 'drop' and t['result'] == 'drop' and 'reply' not in t
                ids.add(t['syn'])
        assert len(ids) == page.locator('#sgTrials [data-frame]').count() == 7
        for frame in sorted(ids):
            page.click(f'#sgTrials [data-frame="{frame}"]')
            assert page.evaluate('current.id') == frame
            assert page.evaluate('current.op') == packets[frame-1]['op']
            assert page.evaluate('capture.name') == 'services.pcap'
            page.click('#segEntry')
    page.click('#sgNext')
    assert page.is_disabled('#sgBack')
    assert not errors, errors
    print('PASS 4 stages, 28 packet links, 5 widths, offline PCAP and HTTP evidence')


if __name__ == '__main__':
    with sync_playwright() as pw:
        with pw.chromium.launch(executable_path=shutil.which('chromium')) as browser:
            check(browser.new_page(viewport=dict(width=1360,height=875),offline=True), Path(sys.argv[1]))
