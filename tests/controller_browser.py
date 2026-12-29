"""Validate every recorded lab state and the packet navigation offline."""
from pathlib import Path
import shutil
from playwright.sync_api import sync_playwright


def check(page):
    page.set_default_timeout(5000)
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.on('request', lambda r: errors.append(r.url) if r.url.startswith('http') else None)
    page.set_content(Path('build/controller-lab/Replay.html').read_text())
    page.wait_for_selector('#runs[open]')
    assert page.inner_text('#totals').split() == ['120','probes','48','replies','72','drops']
    for width in (1360, 900, 710, 390, 320):
        page.set_viewport_size(dict(width=width, height=875))
        page.locator('#phases button').nth(4).click()
        assert 'CoA-NAK' in page.inner_text('#rDetail')
        assert page.evaluate("[...$('phases').children].every(b=>b.scrollWidth<=b.clientWidth)")
        page.screenshot(path=f'build/lab-{width}.png')
        assert page.evaluate("$('runs').scrollWidth <= $('runs').clientWidth && document.documentElement.scrollWidth<=innerWidth"), width
    page.set_viewport_size(dict(width=1360, height=875))
    for profile in range(3):
        page.locator('#profiles button').nth(profile).click()
        page.click('#rProfile')
        page.wait_for_selector('#ctrlState[data-state=compatible]')
        assert page.input_value('#ctrlExample') == page.evaluate('controllerExamples[%d].id' % profile)
        page.click('#ctrlClose')
        assert page.is_visible('#runs')
        for stage in range(10):
            page.locator('#phases button').nth(stage).click()
            frame = page.locator('#rDetail [data-frame]').first
            selected = int(frame.get_attribute('data-frame'))
            expected = page.inner_text('#profiles [aria-pressed=true]')
            assert expected in page.inner_text('#rDetail .r-footer')
            frame.click()
            assert page.evaluate('current.id') == selected
            assert page.evaluate('current.op') == 'UDP_DATA'
            assert page.evaluate('rows.length') == 72
            assert page.evaluate('current.dst') == '192.0.2.20:9010'
            page.click('#runsBtn')
    page.click('#rNext')
    assert page.locator('#phases button').first.get_attribute('aria-pressed') == 'true'
    page.click('#rNext')
    page.click('[data-frame="17"]')
    assert page.evaluate('current.id===17 && current.src==="192.0.2.20:9010"')
    assert not errors, errors
    print('PASS  Three offline profiles, 30 states, 5 widths, packet and reply links')


if __name__ == '__main__':
    with sync_playwright() as pw:
        with pw.chromium.launch(executable_path=shutil.which('chromium')) as browser:
            check(browser.new_page(viewport=dict(width=1360, height=875), offline=True))
