"""Exercise the same versioned inputs in the offline WASI worker and native CLI."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
from playwright.sync_api import sync_playwright


def check(page):
    errors = []
    page.set_default_timeout(7000)
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.on('request', lambda r: errors.append(r.url) if r.url.startswith('http') else None)
    page.set_content(Path('Censorate.html').read_text())
    page.click('#devices')
    page.click('#controllerOpen')

    def state(value):
        page.wait_for_function("v=>document.querySelector('#ctrlState').dataset.state===v", arg=value)

    def save(button):
        if page.evaluate('Boolean(window.testExport)'):
            page.click(button)
            return page.evaluate('window.testExport.text()').encode()
        with page.expect_download() as info:
            page.click(button)
        return info.value.path().read_bytes()

    state('compatible')
    page.screenshot(path='build/profile-match.png')
    with tempfile.TemporaryDirectory(dir='build') as root:
        profile = Path(root)/'profile.json'
        target = Path(root)/'target.json'
        for name in json.loads(Path('profiles/catalog.json').read_bytes()):
            page.select_option('#ctrlExample', name)
            for mode, issue in [('match', None), ('firmware', 'target_mismatch'), ('readback', 'target_capability'),
                                ('restore', 'role_missing'), ('edit', 'digest_mismatch')]:
                page.select_option('#ctrlCase', mode)
                state('blocked' if issue else 'compatible')
                profile.write_bytes(save('#ctrlSaveProfile'))
                target.write_bytes(save('#ctrlSaveTarget'))
                report = json.loads(save('#ctrlSave'))
                result = subprocess.run(['build/censorate', 'controllers', 'check', profile, target],
                                        capture_output=True)
                assert result.returncode == (2 if issue else 0), result.stderr
                assert report == json.loads(result.stdout)
                assert report['profile']['id'] == name and not report['enforced']
                if issue:
                    assert not report['plan'] and issue in page.inner_text('#ctrlResult')
                else:
                    assert report['plan'] and 'Onboarding' in page.inner_text('#ctrlResult')
                    assert profile.read_bytes() == Path(f'profiles/{name}.v1.json').read_bytes()
                    assert target.read_bytes() == Path(f'profiles/targets/{name}.json').read_bytes()
            if name == 'filter-id':
                # After 15 real downloads, inspect the generated Blobs directly.
                # Chromium rate-limits repeated downloads from one tab.
                page.evaluate("""()=>{
                    window.testExport=true;
                    const original=URL.createObjectURL;
                    URL.createObjectURL=blob=>{
                        if(blob.type==='application/json')window.testExport=blob;
                        return original.call(URL,blob);
                    };
                    HTMLAnchorElement.prototype.click=()=>{};
                }""")
            if name == 'aruba-cx-6200':
                page.screenshot(path='build/profile-blocked.png')
    page.set_input_files('#ctrlProfileFile', 'profiles/filter-id.v1.json')
    state('unchecked')
    assert page.is_disabled('#ctrlSaveTarget') and json.loads(save('#ctrlSave'))['plan'] is None
    page.set_input_files('#ctrlTargetFile', 'profiles/targets/filter-id.json')
    state('compatible')
    for width in (1360, 900, 710, 390, 320):
        page.set_viewport_size(dict(width=width, height=875))
        assert page.eval_on_selector('#controllers', 'e=>e.scrollWidth<=e.clientWidth'), width
        if width == 390:
            assert page.eval_on_selector('#ctrlCase','e=>e.clientWidth>200')
            page.screenshot(path='build/profile-mobile.png')
    page.set_viewport_size(dict(width=1360, height=875))
    for bad in [b'{"schema":0,"schema":0}', b'\xff', b'<script>', b' '*16385, b'']:
        page.set_input_files('#ctrlTargetFile', dict(name='bad.json', mimeType='application/json', buffer=bad))
        state('invalid')
        assert page.is_disabled('#ctrlSave') and not page.inner_text('#ctrlResult')
        assert page.is_enabled('#ctrlInventory')
    page.set_input_files('#ctrlProfileFile', dict(name='bad.json', mimeType='application/json', buffer=b'{}'))
    state('invalid')
    assert page.is_disabled('#ctrlInventory') and page.is_disabled('#ctrlSave')
    page.click('#ctrlClose')
    assert page.is_visible('#nac')
    page.click('#controllerOpen')
    state('compatible')
    page.select_option('#ctrlCase', 'edit')
    state('blocked')
    page.click('#ctrlClose')
    page.click('#controllerOpen')
    state('compatible')
    assert page.input_value('#ctrlCase') == 'match'
    assert not errors, errors
    print('PASS  15 WASI/native report comparisons, offline file import/export, reset and five widths')


if __name__ == '__main__':
    with sync_playwright() as pw:
        with pw.chromium.launch(executable_path=shutil.which('chromium')) as browser:
            check(browser.new_page(viewport=dict(width=1360, height=875), offline=True))
