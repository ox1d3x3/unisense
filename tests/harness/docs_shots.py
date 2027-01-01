#!/usr/bin/env python3
"""Regenerate the README screenshots in docs/screenshots/.

Usage: docs_shots.py --core /path/to/core [--chrome /usr/bin/google-chrome]
"""
import argparse
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

import server
from server import Handler, demo_aps, serve

HERE = Path(__file__).resolve().parent
OUT = HERE.parents[1] / 'docs/screenshots'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--core', required=True)
    ap.add_argument('--chrome', default=None)
    ap.add_argument('--port', type=int, default=8780)
    ap.add_argument('--only', default='', help='write just the screenshots whose name contains this')
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    httpd = serve(a.core, HERE / 'site/pages', a.port)
    base = f'http://127.0.0.1:{a.port}/pages'

    def shot(b, name, page, mode='dark', size=(1440, 900), init='', action=None, wait=1200, clip=None, mobile=False):
        if a.only not in name:
            return
        ctx = b.new_context(viewport={'width': size[0], 'height': size[1]},
                            device_scale_factor=2 if mobile else 1, is_mobile=mobile, has_touch=mobile)
        ctx.add_init_script(f"localStorage.setItem('unisense.mode', '{mode}');" + init)
        pg = ctx.new_page()
        page, _, frag = page.partition('#')
        pg.goto(f'{base}/{page}.html' + ('#' + frag if frag else ''))
        pg.wait_for_timeout(wait)
        # never publish an empty page: wait for what each page is about, and stop if it never came
        must = {'dashboard': '.grid-stack-item', 'networkmap': '.usn-n-fw',
                'trafficmap': 'svg path', 'shield': '.utm-stat-value'}.get(page)
        if must and frag not in ('privacy', 'requests', 'profiles'):
            try:
                pg.wait_for_selector(must, timeout=15000)
            except Exception:
                raise SystemExit(f'{name}: the page stayed empty ({must} never appeared); not writing it')
        if action:
            action(pg)
        pg.mouse.move(size[0] - 5, size[1] - 5) if not action else None
        pg.screenshot(path=str(OUT / f'{name}.png'), clip=clip)
        ctx.close()
        print('wrote', name)

    def aps(pg):
        """the access point with its devices, close up"""
        pg.locator('[data-usn="filters"] button', has_text='LAN').click(); pg.wait_for_timeout(600)
        pg.click('[data-usn-zoom="in"]'); pg.wait_for_timeout(400)
        box = pg.locator('.usn-tile[data-mac="b4:fb:e4:12:34:56"]').bounding_box()
        pg.mouse.move(420, 1000); pg.mouse.down()
        pg.mouse.move(420 + 480 - box['x'], 1000 + 640 - box['y'], steps=12); pg.mouse.up()
        pg.mouse.move(1435, 1295); pg.wait_for_timeout(900)

    def flyout(pg):
        pg.hover('#mainmenu > div > a[href="#System"]'); pg.wait_for_timeout(400)
        pg.hover('#System > a[href="#System_Settings"]'); pg.wait_for_timeout(500)

    def dialog(pg):
        pg.evaluate("() => $('.modal[id^=dialog]').first().modal('show')"); pg.wait_for_timeout(600)

    def appearance(pg):
        pg.click('.us-appearance-btn'); pg.wait_for_timeout(250)

    def drawer(pg):
        pg.click('.navbar-toggle'); pg.wait_for_timeout(600)

    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=a.chrome)
        shot(b, 'dashboard-dark', 'dashboard', 'dark', wait=4500)
        shot(b, 'dashboard-light', 'dashboard', 'light', wait=4500)
        server.Handler.DASH_SAVED = {'options': {}, 'widgets': [
            {'id': 'unisenseinternet', 'x': 0, 'y': 0, 'w': 12, 'widget': {'parts': ['system', 'internet', 'netmap', 'info', 'interfaces', 'gateways', 'services', 'firewall'], 'density': 'expanded', 'graph': 'spikes'}},
            {'id': 'unisenseshield', 'x': 0, 'y': 3000, 'w': 12}]}
        server.big_box(True)
        shot(b, 'dashboard-card-dark', 'dashboard', 'dark', size=(3072, 1500), wait=70000)
        server.big_box(False)
        server.Handler.DASH_SAVED = None
        shot(b, 'grid-light', 'cron', 'light')
        shot(b, 'trafficmap-dark', 'trafficmap', 'dark', wait=6000)
        shot(b, 'trafficmap-light', 'trafficmap', 'light', size=(1440, 1400), wait=6000)
        shot(b, 'shield-dark', 'shield', 'dark', size=(1440, 1200), wait=3500)
        shot(b, 'privacy-dark', 'shield#privacy', 'dark', size=(1440, 1200), wait=3500)

        def query_log(pg):
            card = pg.locator('[data-upv="log-card"]')
            card.scroll_into_view_if_needed()
            pg.click('[data-upv-filter="blocked"]')
            pg.click('[data-upv-live]')
            pg.wait_for_selector('[data-upv="log"] tbody tr.is-new', timeout=10000)
            pg.click('[data-upv-live]')
            pg.locator('[data-upv="log"] tbody tr.is-blocked .upv-dom-btn', has_text='www.tiktok.com').first.click()
            pg.wait_for_selector('.upv-why-box:has-text("it matches")', timeout=8000)
            pg.evaluate("document.querySelector('.upv-log-wrap').scrollTop = 0")
            pg.mouse.move(5, 5)
            pg.wait_for_timeout(400)
            box = card.bounding_box()
            pg.screenshot(path=str(OUT / 'querylog-dark.png'), clip={'x': box['x'] - 8, 'y': box['y'] - 8,
                                                                    'width': box['width'] + 16, 'height': min(box['height'], 620) + 16})

        shot(b, 'querylog-scratch', 'shield#privacy', 'dark', size=(1440, 2000), wait=3500, action=query_log)
        def addons_cards(pg):
            pg.click('[data-ush-tab="settings"]')
            pg.wait_for_timeout(400)
            pg.evaluate("document.querySelectorAll('.ush-sec').forEach(function (c) { c.classList.remove('is-open'); });"
                        "['addons-card', 'keys-card'].forEach(function (n) { document.querySelector('[data-ush=\"' + n + '\"]').classList.add('is-open'); });"
                        "document.querySelectorAll('.ush-sec').forEach(function (c) { c.style.position = 'static'; });")
            pg.wait_for_selector('[data-ush="addons"] li', timeout=10000)
            a = pg.locator('[data-ush="addons-card"]')
            a.scroll_into_view_if_needed()
            pg.mouse.move(5, 5)
            pg.wait_for_timeout(500)
            b1, b2 = a.bounding_box(), pg.locator('[data-ush="keys-card"]').bounding_box()
            top = min(b1['y'], b2['y'])
            bottom = max(b1['y'] + b1['height'], b2['y'] + b2['height'])
            pg.screenshot(path=str(OUT / 'shield-addons-dark.png'), clip={'x': b1['x'] - 8, 'y': top - 8, 'width': b1['width'] + 16,
                                                                          'height': bottom - top + 16})

        shot(b, 'addons-scratch', 'shield', 'dark', size=(1440, 1600), wait=3500, action=addons_cards)

        def forget_panel(pg):
            pg.locator('[data-mac="9a:00:00:00:00:30"]').dispatch_event('click')
            pg.wait_for_selector('.usn-panel.is-open', timeout=5000)
            pg.click('[data-usn-act="forget"]')
            pg.wait_for_timeout(600)
            pg.mouse.move(5, 5)
        shot(b, 'networkmap-forget', 'networkmap', 'dark', wait=4000, action=forget_panel)

        def arrange(pg):
            pg.click('[data-usn="arrange"]')
            pg.wait_for_timeout(400)
            bb = pg.locator('.usn-tile[data-mac="b4:fb:e4:12:34:56"]').bounding_box()
            sx, sy = bb['x'] + 30, bb['y'] + bb['height'] / 2
            pg.mouse.move(sx, sy)
            pg.mouse.down()
            pg.mouse.move(sx + 70, sy + 25, steps=8)
            pg.mouse.up()
            pg.wait_for_timeout(300)
            pg.click('[data-usn-zoom="fit"]')
            pg.wait_for_timeout(600)
            pg.evaluate("document.querySelectorAll('.usn-toast').forEach(function (t) { t.classList.remove('is-on'); })")
            pg.mouse.move(5, 5)
            pg.wait_for_timeout(600)
        shot(b, 'networkmap-arrange', 'networkmap', 'dark', size=(1440, 1500), wait=4000, action=arrange)
        shot(b, 'requests-dark', 'shield#requests', 'dark', size=(1440, 700), wait=2500)
        shot(b, 'profiles-dark', 'shield#profiles', 'dark', size=(1440, 760), wait=2500)

        def block_panel(pg):
            pg.click('.utm-row[data-cc="NL"]'); pg.wait_for_timeout(400)
            pg.click('[data-utm-conns="NL"]'); pg.wait_for_timeout(1500)
            pg.evaluate("document.querySelector('[data-utm=conns]').scrollIntoView({block: 'start'}); window.scrollBy(0, -76)")
            pg.wait_for_timeout(400)
            pg.mouse.move(1435, 895)
        shot(b, 'trafficmap-block', 'trafficmap', 'light', wait=3500, action=block_panel)
        shot(b, 'networkmap-dark', 'networkmap', 'dark', wait=7000)
        demo_aps()                      # a connected OpenWrt access point
        shot(b, 'networkmap-aps', 'networkmap', 'dark', size=(1440, 1300), wait=5000, action=aps,
             clip={'x': 280, 'y': 505, 'width': 690, 'height': 248})
        Handler.APS.update(aps=[], wifi={})
        shot(b, 'networkmap-light', 'networkmap', 'light', wait=7000)
        shot(b, 'port-history', 'networkmap', 'dark', size=(1440, 1250), wait=5000, clip={'x': 330, 'y': 70, 'width': 800, 'height': 920}, action=lambda pg: (
            pg.click('[data-usn-port="igc2"] .usn-port-hole'), pg.click('[data-usn-pop=history]'), pg.wait_for_selector('.upo-row'), pg.wait_for_timeout(900)))
        shot(b, 'networkmap-port', 'networkmap', 'dark', size=(1440, 1250), wait=7000, action=lambda pg: (pg.click('[data-usn-port="igc1"] .usn-port-hole'), pg.wait_for_timeout(900)))
        server.INTERNET['ping'] = 'lots'
        shot(b, 'ping-dark', 'networkmap#ping', 'dark', size=(1000, 1120), wait=5000, clip={'x': 200, 'y': 82, 'width': 600, 'height': 982})
        server.INTERNET['ping'] = None
        server.ACTIVITY['watch'] = 'here'
        shot(b, 'activity-dark', 'activity', 'dark', size=(1440, 1000), wait=2500)
        server.ACTIVITY['watch'] = ''
        L = server.LINE
        L['last'] = [49400, 16700]
        L['tests'] = [server.line_result(time.time() - 86400 * 2), server.line_result(time.time() - 700)]
        L['low'] = L['last']
        L['tests'] = [server.line_result(time.time() - 600)] + L['tests'][::-1]
        shot(b, 'linetest-dark', 'linetest', 'dark', size=(1660, 1090), wait=2500)
        shot(b, 'wifi-networks', 'wifi', 'dark', size=(1660, 1640), wait=8000)

        def wifi_guest(pg):
            pg.click('[data-uwf="guest"]')
            pg.wait_for_selector('.uwf-long')
            pg.wait_for_timeout(500)
            pg.click('label:has(input[name="uwf-long"][value="8"])')
            pg.select_option('.uwf-modal [data-f="rate"]', '20')
            pg.evaluate('document.activeElement.blur()')
            pg.wait_for_timeout(300)
        shot(b, 'wifi-guest', 'wifi', 'dark', size=(1440, 760), wait=6000, action=wifi_guest)

        def wifi_device(pg):
            pg.wait_for_selector('.uwf-dev', timeout=15000)
            pg.click('[data-uwf-dev="48:e1:5c:00:00:21"]')
            pg.wait_for_selector('.uwf-chart svg', timeout=15000)
            pg.click('[data-uwf-why]')
            pg.wait_for_selector('.uwf-why ul', timeout=20000)
            pg.wait_for_timeout(500)
        shot(b, 'wifi-devices', 'wifi#devices', 'dark', size=(1440, 900), wait=5000, action=wifi_device)
        shot(b, 'networkmap-device', 'networkmap', 'light', wait=2500,
             action=lambda pg: (pg.locator('[data-mac="3c:5a:b4:77:88:99"]').dispatch_event('click'), pg.wait_for_timeout(700)))
        shot(b, 'sidebar-collapsed', 'cron', 'dark', init="localStorage.setItem('toggle_sidebar_preset','1');", action=flyout)
        shot(b, 'dialog-light', 'cron', 'light', action=dialog)
        shot(b, 'legacy-dark', 'legacy', 'dark')
        shot(b, 'appearance', 'legacy', 'light', action=appearance, clip={'x': 480, 'y': 0, 'width': 960, 'height': 560})
        shot(b, 'login-dark', 'login', 'dark', size=(1200, 800))
        shot(b, 'login-light', 'login', 'light', size=(1200, 800))
        shot(b, 'mobile-dashboard', 'dashboard', 'dark', size=(390, 844), wait=3500, mobile=True)
        def devlog_demo(pg):
            pg.evaluate("fetch('/__devlogdemo', {method: 'POST'})")
            pg.wait_for_timeout(1500)
            pg.reload()
            pg.wait_for_selector('#udl .udl-problems li', timeout=15000)
            pg.wait_for_selector('.us-devlog-pill', timeout=15000)
            pg.mouse.move(1435, 895)
            pg.wait_for_timeout(600)

        shot(b, 'devlogs-dark', 'devlogs', 'dark', action=devlog_demo)
        shot(b, 'mobile-menu', 'cron', 'light', size=(390, 844), action=drawer, mobile=True)
        shot(b, 'mobile-networkmap', 'networkmap', 'dark', size=(390, 844), wait=4000, mobile=True)
        b.close()
    httpd.shutdown()


if __name__ == '__main__':
    main()
