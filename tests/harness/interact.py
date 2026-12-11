#!/usr/bin/env python3
"""Interaction checks for UniSense: appearance menu, accent colours, chart
recolouring, bootstrap-select, status dialog, tooltips, mobile drawer,
tablet width. Asserts behaviour and writes screenshots to shots/.

Usage: interact.py --core /path/to/core [--chrome /usr/bin/google-chrome]
"""
import argparse
import json
import os
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

from server import serve

HERE = Path(__file__).resolve().parent
failures = []


def check(cond, msg, detail=None):
    print(('  ok   ' if cond else '  FAIL ') + msg + ('' if cond or detail is None else '  -> ' + repr(detail)[:300]))
    if not cond:
        failures.append(msg)


def watch(page, errs):
    page.on('console', lambda m: errs.append(f'console.{m.type}: {m.text}') if m.type == 'error' else None)
    page.on('pageerror', lambda e: errs.append(f'pageerror: {e}'))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--core', required=True)
    ap.add_argument('--chrome', default=None)
    ap.add_argument('--port', type=int, default=8770)
    a = ap.parse_args()
    out = HERE / 'shots'
    out.mkdir(exist_ok=True)
    httpd = serve(a.core, HERE / 'site/pages', a.port)
    base = f'http://127.0.0.1:{a.port}/pages'

    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=a.chrome)

        # ---------------------------------------------------- appearance menu
        print('appearance menu')
        ctx = b.new_context(viewport={'width': 1440, 'height': 900}, color_scheme='light')
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/dashboard.html'); pg.wait_for_timeout(2500)
        pg.wait_for_selector('.uss-widget .uss-today:not(:empty)', timeout=8000)
        check(pg.inner_text('.uss-widget .uss-today') not in ('', '–') and 'Protected' in pg.inner_text('.uss-widget')
              and pg.locator('.uss-widget .us-alert-badge').count() == 0, 'Shield widget on the dashboard: today, alerts, requests')
        check(pg.evaluate("document.documentElement.getAttribute('data-us-theme')") is None, 'default mode is auto (no attribute)')
        bg_light = pg.evaluate("getComputedStyle(document.body).backgroundColor")
        pg.click('.us-appearance-btn')
        check(pg.is_visible('.us-appearance-menu'), 'menu opens')
        pg.click('[data-us-mode="dark"]'); pg.wait_for_timeout(300)
        check(pg.evaluate("document.documentElement.getAttribute('data-us-theme')") == 'dark', 'dark mode applied')
        check(pg.evaluate("localStorage.getItem('unisense.mode')") == 'dark', 'dark mode persisted')
        bg_dark = pg.evaluate("getComputedStyle(document.body).backgroundColor")
        check(bg_light != bg_dark, f'body colour changes ({bg_light} -> {bg_dark})')
        check(pg.evaluate("Chart.defaults.color") != '', 'Chart.js default colour set')
        before = pg.evaluate("JSON.stringify(Object.values(Chart.instances).map(c => c.data.datasets.map(d => d.backgroundColor)))")
        pg.click('[data-us-accent="#7b5cff"]'); pg.wait_for_timeout(400)
        check(pg.evaluate("getComputedStyle(document.documentElement).getPropertyValue('--us-accent').trim()") == '#7b5cff', 'accent applied')
        after = pg.evaluate("JSON.stringify(Object.values(Chart.instances).map(c => c.data.datasets.map(d => d.backgroundColor)))")
        check('123, 92, 255' in after and before != after, 'gauge charts follow the accent colour')
        pg.wait_for_function("document.querySelector('.us-cpu-val') && /^\\d+$/.test(document.querySelector('.us-cpu-val').textContent)", timeout=8000)
        cpu = pg.evaluate("""(() => { const q = s => document.querySelector(s);
            return { user: q('[data-us-cpu="user"]').textContent, temp: q('[data-us-cpu="temp"]').textContent,
                     h: q('#cpu-usage-total').getBoundingClientRect().height }; })()""")
        check(cpu['user'].endswith('%') and cpu['temp'].endswith('°C') and cpu['h'] >= 120, f'CPU widget: load, breakdown, temperature, taller graph ({cpu})')
        pg.wait_for_timeout(6000)
        scroll = pg.evaluate("[...document.querySelectorAll('.us-meter canvas')].map(c => c.getAnimations().map(a => a.playState + ':' + a.effect.getTiming().easing).join())")
        check(any('running:linear' in x for x in scroll), f'meters scroll continuously ({scroll})')
        pg.screenshot(path=str(out / 'interact-dashboard-purple-dark.png'))
        pg.keyboard.press('Escape')
        check(not pg.is_visible('.us-appearance-menu'), 'Escape closes the menu')
        pg.click('.us-appearance-btn'); pg.click('[data-us-mode="auto"]'); pg.wait_for_timeout(200)
        check(pg.evaluate("localStorage.getItem('unisense.mode')") is None, 'auto mode clears the stored preference')
        pg.click('[data-us-accent="#006fff"]'); pg.mouse.click(700, 500)
        check(not pg.is_visible('.us-appearance-menu'), 'outside click closes the menu')
        check(pg.evaluate("localStorage.getItem('unisense.accent')") is None, 'default accent clears the stored preference')
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()

        # ------------------------------------------------- Internet light
        print('Internet light in the top bar')
        import json as _json
        for vw, where in ((1440, '.navbar-right'), (390, '.navbar-header')):
            ctx = b.new_context(viewport={'width': vw, 'height': 860})
            pg = ctx.new_page(); errs = []; watch(pg, errs)
            pg.goto(f'{base}/dashboard.html'); pg.wait_for_selector('.us-net.is-up', timeout=8000)
            st = pg.evaluate(f"""(() => {{ const a = document.querySelector('.us-net'); const d = a.querySelector('.us-net-dot');
                const r = a.getBoundingClientRect();
                return {{ inBar: !!a.closest('{where}'), w: Math.round(r.width), bg: getComputedStyle(d).backgroundColor,
                         ok: getComputedStyle(document.documentElement).getPropertyValue('--us-ok').trim(), title: a.title }}; }})()""")
            check(st['inBar'] and st['w'] == 34 and 'WAN_DHCP' in st['title'], f'{vw}px: a green light in the top bar, gateways in its tooltip ({st})')
            check(not errs, 'no console errors: ' + '; '.join(errs))
            ctx.close()
        ctx = b.new_context(viewport={'width': 1440, 'height': 860})
        pg = ctx.new_page()
        down = {'status': 'ok', 'items': [{'name': 'WAN_PPPOE', 'status': 'down', 'status_translated': 'Offline', 'loss': '100.0 %', 'delay': '~'}]}
        pg.route('**/api/routes/gateway/status', lambda r: r.fulfill(status=200, content_type='application/json', body=_json.dumps(down)))
        pg.goto(f'{base}/dashboard.html'); pg.wait_for_selector('.us-net-item', state='attached', timeout=8000); pg.wait_for_timeout(800)
        check(pg.locator('.us-net.is-down').count() == 1, 'red when no gateway is up')
        warn = {'status': 'ok', 'items': [{'name': 'WAN_PPPOE', 'status': 'loss', 'status_translated': 'Packetloss', 'loss': '25.0 %', 'delay': '30 ms'}]}
        pg.unroute('**/api/routes/gateway/status')
        pg.route('**/api/routes/gateway/status', lambda r: r.fulfill(status=200, content_type='application/json', body=_json.dumps(warn)))
        pg.reload(); pg.wait_for_selector('.us-net-item', state='attached', timeout=8000); pg.wait_for_timeout(800)
        check(pg.locator('.us-net.is-warn').count() == 1, 'amber when it loses packets')
        pg.unroute('**/api/routes/gateway/status')
        pg.route('**/api/routes/gateway/status', lambda r: r.fulfill(status=403, content_type='application/json', body='{}'))
        pg.reload(); pg.wait_for_timeout(1500)
        check(pg.locator('.us-net-item').count() == 0 or not pg.is_visible('.us-net-item'), 'hidden for a user who may not see gateways')
        ctx.close()

        # ------------------------------------------------- keep menus open
        print('keep all menu sections open')
        ctx = b.new_context(viewport={'width': 1440, 'height': 900})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/cron.html'); pg.wait_for_timeout(1200)
        opened = "document.querySelectorAll('#mainmenu .collapse.in').length"
        total = pg.evaluate("document.querySelectorAll('#mainmenu .collapse').length")
        before = pg.evaluate(opened)
        pg.click('.us-appearance-btn')
        sw = pg.locator('[data-us-menu="expanded"]')
        check(sw.get_attribute('aria-checked') == 'false', 'the option is off by default')
        sw.click(); pg.wait_for_timeout(300)
        check(sw.get_attribute('aria-checked') == 'true', 'the switch turns on')
        check(pg.evaluate(opened) == total and total > before, f'every section opens ({before} -> {pg.evaluate(opened)} of {total})')
        pg.keyboard.press('Escape')
        # a click on another section header must not close the others
        hdr = pg.locator('#mainmenu a[href="#System"], #mainmenu a[data-target="#System"]').first
        if hdr.count():
            hdr.click(); pg.wait_for_timeout(400)
        check(pg.evaluate(opened) >= total - 1, 'opening one section does not close the others')
        pg.reload(); pg.wait_for_timeout(1200)
        check(pg.evaluate(opened) == total, 'stays open after a reload')
        check(pg.evaluate("localStorage.getItem('unisense.menu')") == 'expanded', 'preference stored')
        pg.click('.us-appearance-btn'); pg.locator('[data-us-menu="expanded"]').click(); pg.wait_for_timeout(300)
        check(pg.evaluate(opened) <= before + 1, f'turning it off goes back to the current section only ({pg.evaluate(opened)})')
        check(pg.evaluate("localStorage.getItem('unisense.menu')") is None, 'preference cleared')
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()

        # ------------------------------------------- system preference (auto)
        print('auto mode follows the OS')
        ctx = b.new_context(viewport={'width': 1200, 'height': 800}, color_scheme='dark')
        pg = ctx.new_page(); pg.goto(f'{base}/cron.html'); pg.wait_for_timeout(800)
        check(pg.evaluate("getComputedStyle(document.body).backgroundColor") == 'rgb(19, 20, 22)', 'OS dark -> dark tokens')
        ctx.close()
        ctx = b.new_context(viewport={'width': 1200, 'height': 800}, color_scheme='dark', java_script_enabled=False)
        pg = ctx.new_page(); pg.goto(f'{base}/legacy.html'); pg.wait_for_timeout(500)
        check(pg.evaluate is not None, 'page loads without JavaScript')
        pg.screenshot(path=str(out / 'interact-nojs-dark.png'))
        ctx.close()

        # ---------------------------------------- bootstrap-select + tooltips
        for mode in ('light', 'dark'):
            print(f'widgets ({mode})')
            ctx = b.new_context(viewport={'width': 1440, 'height': 900})
            ctx.add_init_script(f"localStorage.setItem('unisense.mode', '{mode}')")
            pg = ctx.new_page(); errs = []; watch(pg, errs)
            pg.goto(f'{base}/legacy.html'); pg.wait_for_timeout(1000)
            pg.click('button[data-id="timezone"]'); pg.wait_for_timeout(300)
            check(pg.is_visible('.bootstrap-select.open .dropdown-menu'), 'selectpicker opens')
            pg.screenshot(path=str(out / f'interact-select-{mode}.png'), clip={'x': 248, 'y': 380, 'width': 900, 'height': 420})
            pg.keyboard.press('Escape')
            pg.hover('.menu-favorite-star'); pg.wait_for_timeout(400)
            check(pg.is_visible('.tooltip'), 'tooltip shows')
            pg.screenshot(path=str(out / f'interact-tooltip-{mode}.png'), clip={'x': 248, 'y': 56, 'width': 700, 'height': 120})
            pg.click('#system_status'); pg.wait_for_timeout(700)
            check(pg.is_visible('.bootstrap-dialog'), 'status dialog opens')
            pg.screenshot(path=str(out / f'interact-status-{mode}.png'))
            check(not errs, 'no console errors: ' + '; '.join(errs))
            ctx.close()

        # --------------------------------------------------------- network map
        print('network map')
        os.environ['UNISENSE_HARNESS_XSS'] = '1'   # a lease with an HTML hostname
        ctx = b.new_context(viewport={'width': 1440, 'height': 1000})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/networkmap.html'); pg.wait_for_selector('.usn-tile', timeout=15000)
        tiles = pg.locator('.usn-tile').count()
        check(tiles == 11, f'all devices shown ({tiles})')
        check(pg.locator('#usn img').count() == 0 and 'onerror' in pg.inner_text('#usn'), 'hostnames are escaped (no HTML injection)')
        check(pg.locator('[data-mac="00:0d:b9:aa:00:01"]').count() == 0, "the firewall's own interfaces are not listed")
        check(pg.locator('[data-mac="de:ad:be:ef:00:07"]').count() == 0, 'expired ARP entries are ignored')
        check(pg.locator('.usn-tile.is-offline').count() == 2, 'lease-only devices are shown as offline')
        pg.wait_for_function("document.querySelectorAll('.usn-tile-rate .usn-rate').length > 0", timeout=15000)
        check(True, 'live per-device traffic appears')
        heights = set()
        for _ in range(3):
            heights |= set(pg.evaluate("[...document.querySelectorAll('.usn-tile:not(.is-offline)')].map(t => Math.round(t.getBoundingClientRect().height))"))
            pg.wait_for_timeout(4300)
        check(len(heights) == 1, f'tiles keep one height while traffic comes and goes ({sorted(heights)})')
        check(pg.locator('.usn-n', has_text='Loopback').count() == 0 and pg.locator('button[data-filter="lo0"]').count() == 0,
              'loopback is not shown')
        # the mock's traffic is random and can be idle for a poll: wait for a busy one
        lanes = ripples = 0
        for _ in range(8):
            lanes = pg.evaluate("[...document.querySelectorAll('.usn-link-flow.is-on')].filter(l => l.__usnAnim && l.__usnAnim.playState === 'running').length")
            ripples = pg.locator('.usn-tile.is-active .usn-ripple').count()
            if lanes >= 4 and ripples >= 1:
                break
            pg.wait_for_timeout(1500)
        check(lanes >= 4, f'live data flow runs on the links ({lanes} strings)')
        check(ripples >= 1, 'busy devices ripple')
        check(pg.evaluate("""[...document.querySelectorAll('.usn-tile')].every(t => {
            const n = t.querySelector('.usn-tile-name'); const i = n && n.querySelector('.usn-live-ind');
            return i && i.previousElementSibling && i.previousElementSibling.classList.contains('usn-tile-label');
        })"""), 'the live indicator sits right after each device name')
        # ---- the map: one chain left to right, every device its own wire
        geo = pg.evaluate("""(() => {
            const r = e => e.getBoundingClientRect();
            const q = s => document.querySelector(s);
            const inet = r(q('[data-usn-node="internet"]')), fw = r(q('[data-usn-node="fw"]'));
            const tiles = [...document.querySelectorAll('.usn-tile')];
            const links = [...document.querySelectorAll('.usn-link')];
            const ap = r(q('[data-mac="b4:fb:e4:12:34:56"]')), px = r(q('[data-mac="3c:5a:b4:77:88:99"]')), ds = r(q('[data-mac="00:11:32:aa:bb:cc"]'));
            return { chain: inet.right < fw.left && tiles.every(t => r(t).left > fw.right),
                     links: links.length, tiles: tiles.length, boxes: document.querySelectorAll('.usn-n').length,
                     heads: [...document.querySelectorAll('.usn-group-head b')].map(b => b.textContent),
                     inet: q('[data-usn-node="internet"]').textContent, fwText: q('[data-usn-node="fw"]').textContent,
                     devWires: tiles.every(t => q(`[data-usn-wire="dev:${t.dataset.mac}"]`)),
                     lanes: links.every(l => l.querySelectorAll('.usn-link-dl, .usn-link-ul').length === 2),
                     apRight: px.left > ap.right + 40 && Math.abs(ap.left - ds.left) < 2,
                     wifi: q('[data-usn-wire="dev:3c:5a:b4:77:88:99"]').classList.contains('is-wifi'),
                     net: q('[data-usn-wire="dev:00:11:32:aa:bb:cc"]').classList.contains('is-net'),
                     legend: document.querySelectorAll('.usn-legend span').length,
                     grid: getComputedStyle(q('[data-usn="topo"]')).backgroundImage,
                     inView: tiles.every(t => { const a = r(t), c = r(q('[data-usn="topo"]'));
                        return a.left >= c.left && a.right <= c.right && a.top >= c.top && a.bottom <= c.bottom; }) };
        })()""")
        check(geo['chain'] and geo['boxes'] == 2, f'Internet, then the firewall, then the devices: no box per network {geo["boxes"]}')
        check('100.64.12.34' in geo['inet'] and '192.168.1.1/24' in geo['fwText'] and '100.64.12.34' not in geo['fwText'],
              'Internet shows the WAN address; the firewall shows the networks it is the gateway of')
        check(geo['heads'] == ['LAN', 'IOT', 'GUEST', 'Upstream'], f'devices of more than one network come in groups, each under a small heading {geo["heads"]}')
        check(geo['links'] == 1 + geo['tiles'] and geo['devWires'] and geo['lanes'],
              f"a wire for every device, each with a download and an upload lane ({geo['links']})")
        check(geo['apRight'], 'devices connected through the access point hang off it, to its right')
        check(geo['wifi'] and geo['net'] and geo['legend'] == 3, 'wires drawn by kind: Wi-Fi under the access point, dotted otherwise; a key')
        check('radial-gradient' in geo['grid'] and geo['inView'], 'a dotted canvas; the first view shows everything')
        clear = pg.evaluate("""(() => { const z = document.querySelector('[data-usn="zoom"]').getBoundingClientRect();
            const f = document.querySelector('.page-foot'); const c = document.querySelector('[data-usn="topo"]').getBoundingClientRect();
            const fixed = f && /fixed|sticky/.test(getComputedStyle(f).position);
            return { ok: (!fixed || (z.bottom <= f.getBoundingClientRect().top && c.bottom <= f.getBoundingClientRect().top)) && c.bottom <= innerHeight, fixed: fixed }; })()""")
        check(clear['ok'], f'the canvas and its zoom buttons end above the page bottom bar {clear}')
        pg.uncheck('[data-usn="group"]'); pg.wait_for_timeout(300)
        flat = pg.evaluate("""(() => ({ heads: document.querySelectorAll('.usn-group-head').length,
            shelly: document.querySelector('[data-mac="24:62:ab:00:00:01"] .usn-tile-meta').textContent,
            fw: document.querySelector('[data-usn-node="fw"]').textContent }))()""")
        check(flat['heads'] == 0 and flat['shelly'].startswith('IOT') and '192.168.20.1/24' in flat['fw'],
              f'one list instead of groups: each card says its network {flat}')
        pg.reload(); pg.wait_for_selector('.usn-tile', timeout=15000); pg.wait_for_timeout(500)
        check(pg.locator('.usn-group-head').count() == 0 and not pg.is_checked('[data-usn="group"]'), 'the choice is remembered')
        pg.check('[data-usn="group"]'); pg.wait_for_timeout(300)
        check(pg.locator('.usn-group-head').count() == 4, 'and groups come back')
        # pan, zoom, fit, remembered
        tf = lambda: pg.evaluate("document.querySelector('[data-usn=world]').style.transform")
        t0 = tf()
        cb = pg.locator('[data-usn="topo"]').bounding_box()
        pg.mouse.move(cb['x'] + 60, cb['y'] + 40); pg.mouse.down(); pg.mouse.move(cb['x'] + 200, cb['y'] + 120, steps=6); pg.mouse.up()
        pg.wait_for_timeout(100)
        check(tf() != t0 and pg.locator('.usn-panel.is-open').count() == 0, 'drag the empty canvas to move the map (no click)')
        k0 = pg.evaluate("UniSenseNetworkMap.state.view.k")
        pg.mouse.move(cb['x'] + cb['width'] / 2, cb['y'] + cb['height'] / 2); pg.mouse.wheel(0, -200); pg.wait_for_timeout(150)
        k1 = pg.evaluate("UniSenseNetworkMap.state.view.k")
        check(k1 > k0 * 1.2, f'scroll zooms ({k0:.2f} -> {k1:.2f})')
        pg.click('[data-usn-zoom="in"]'); pg.wait_for_timeout(400)
        check(pg.evaluate("UniSenseNetworkMap.state.view.k") > k1, 'the + button zooms in')
        pg.wait_for_timeout(500)
        saved = pg.evaluate("JSON.parse(localStorage.getItem('unisense.netmap.view2'))")
        pg.reload(); pg.wait_for_selector('.usn-tile', timeout=15000); pg.wait_for_timeout(600)
        check(abs(pg.evaluate("UniSenseNetworkMap.state.view.k") - saved['k']) < 0.001, 'the view is remembered')
        pg.click('[data-usn-zoom="fit"]'); pg.wait_for_timeout(500)
        check(pg.evaluate("""(() => { const c = document.querySelector('[data-usn="topo"]').getBoundingClientRect();
            return [...document.querySelectorAll('.usn-tile')].every(t => { const a = t.getBoundingClientRect();
                return a.left >= c.left && a.right <= c.right && a.top >= c.top && a.bottom <= c.bottom; }); })()"""), 'the centre button shows everything again')
        # fold
        pg.click('[data-usn-fold="dev:b4:fb:e4:12:34:56"]'); pg.wait_for_timeout(300)
        check(pg.locator('[data-mac="3c:5a:b4:77:88:99"]').count() == 0 and '2' in pg.inner_text('[data-usn-fold="dev:b4:fb:e4:12:34:56"]'),
              'the dot folds what is connected through it away, and says how many')
        pg.click('[data-usn-fold="dev:b4:fb:e4:12:34:56"]'); pg.wait_for_timeout(300)
        check(pg.locator('[data-mac="3c:5a:b4:77:88:99"]').count() == 1, 'and opens it again')
        pg.uncheck('[data-usn="live"]'); pg.wait_for_timeout(200)
        lanes = pg.evaluate("[...document.querySelectorAll('.usn-link-flow')].filter(l => l.__usnAnim && l.__usnAnim.playState === 'running').length")
        check(lanes == 0 and pg.locator('.usn-link-flow.is-on').count() == 0, 'data flow stops with live traffic off')
        pg.check('[data-usn="live"]'); pg.wait_for_timeout(4500)
        check(pg.locator('#mainmenu a[href="/ui/unisense/networkmap"].active').count() == 1, 'menu entry is highlighted')
        pg.fill('[data-usn="query"]', 'pixel'); pg.wait_for_timeout(150)
        check(pg.locator('.usn-tile').count() == 1, 'search narrows the map')
        pg.fill('[data-usn="query"]', ''); pg.wait_for_timeout(150)
        pg.click('button[data-filter="opt1"]'); pg.wait_for_timeout(150)
        check(pg.locator('.usn-group-head').count() == 0 and pg.locator('.usn-tile').count() == 2, 'network filter: one network, no heading needed')
        pg.click('button[data-filter="all"]'); pg.uncheck('[data-usn="offline"]'); pg.wait_for_timeout(150)
        check(pg.locator('.usn-tile.is-offline').count() == 0, 'offline devices can be hidden')
        pg.check('[data-usn="offline"]'); pg.wait_for_timeout(200)
        # ---- the device panel
        open_dev = lambda mac: (pg.locator(f'[data-mac="{mac}"]').dispatch_event('click'), pg.wait_for_selector('.usn-panel.is-open', timeout=5000), pg.wait_for_timeout(350))
        open_dev('7c:2e:0d:de:ad:01')
        check('7c:2e:0d:de:ad:01' in pg.inner_text('.usn-panel') and pg.locator('[data-mac="7c:2e:0d:de:ad:01"].is-selected').count() == 1,
              'click a device: its panel, and it is highlighted on the map')
        pg.screenshot(path=str(out / 'interact-netmap-panel.png'))
        pg.click('[data-usn-tab="settings"]'); pg.wait_for_timeout(200)
        pg.fill('#usn-name', '<b>bad'); pg.click('[data-usn-act="save"]'); pg.wait_for_timeout(200)
        check('64 characters' in pg.inner_text('.usn-panel .usn-dialog-msg'), 'invalid names are rejected')
        pg.fill('#usn-name', 'Living room PS5'); pg.click('.usn-panel .usn-icon-opt[data-icon="tv"]'); pg.click('[data-usn-act="save"]')
        pg.wait_for_timeout(700)
        check('Living room PS5' in pg.inner_text('[data-mac="7c:2e:0d:de:ad:01"]') and 'Saved' in pg.inner_text('.usn-panel'),
              'rename shows on the map; the panel stays open and says Saved')
        check(pg.locator('[data-mac="7c:2e:0d:de:ad:01"] .fa-tv').count() == 1, 'custom icon shows on the map')
        pg.keyboard.press('Escape'); pg.wait_for_timeout(350)
        check(pg.locator('.usn-panel.is-open').count() == 0, 'Escape closes the panel')
        pg.reload(); pg.wait_for_selector('.usn-tile', timeout=15000)
        check('Living room PS5' in pg.inner_text('[data-mac="7c:2e:0d:de:ad:01"]'), 'label is stored server-side')
        open_dev('7c:2e:0d:de:ad:01'); pg.click('[data-usn-tab="settings"]'); pg.wait_for_timeout(200)
        pg.click('[data-usn-act="reset"]'); pg.wait_for_timeout(700)
        check('ps5' in pg.inner_text('[data-mac="7c:2e:0d:de:ad:01"]'), 'reset restores the detected name')
        # connected via + link type
        opts = pg.eval_on_selector_all('#usn-via option', 'o => o.map(x => x.textContent)')
        check(opts[0].startswith('Directly to LAN') and opts[1].startswith('u6-lite') and not any('shelly' in o for o in opts),
              f'Connected via: the network, then access points first, only this network {opts[:3]}')
        pg.select_option('#usn-via', 'b4:fb:e4:12:34:56'); pg.click('.usn-seg-opt:has(input[value="cable"])')
        pg.click('[data-usn-act="save"]'); pg.wait_for_timeout(800)
        check(pg.get_attribute('[data-mac="7c:2e:0d:de:ad:01"]', 'data-usn-up') == 'b4:fb:e4:12:34:56',
              'saved: the device moves under the access point')
        check(pg.locator('[data-usn-wire="dev:7c:2e:0d:de:ad:01"].is-cable').count() == 1, 'with its own wire from there, drawn as a cable as chosen')
        check('ps5' in pg.inner_text('[data-mac="7c:2e:0d:de:ad:01"]'), 'its name and icon are untouched')
        pg.click('[data-usn-tab="overview"]'); pg.wait_for_timeout(200)
        check('u6-lite' in pg.inner_text('.usn-panel .usn-info') and 'Cable' in pg.inner_text('.usn-panel'), 'the overview says what it connects through, and how')
        pg.click('.usn-panel [data-usn-goto]'); pg.wait_for_timeout(300)
        check('b4:fb:e4:12:34:56' in pg.inner_text('.usn-panel'), 'and jumps to it')
        pg.click('[data-usn-tab="manage"]'); pg.wait_for_timeout(200)
        acts = pg.eval_on_selector_all('.usn-act', 'a => a.map(x => [x.querySelector("b").textContent, x.getAttribute("href"), x.target])')
        check(any(h == '/ui/diagnostics/interface/arp' for _, h, _ in acts) and all(tg == '_blank' for _, _, tg in acts),
              f'Manage: the right OPNsense pages, in a new tab {[a[0] for a in acts]}')
        check(not any('wol' in h for _, h, _ in acts) or pg.locator('#mainmenu a[href^="/ui/wol"]').count() == 1, 'only what this GUI has (no Wake on LAN without the plugin)')
        pg.context.grant_permissions(['clipboard-read', 'clipboard-write'])
        pg.evaluate("document.querySelectorAll('.usn-act').forEach(a => a.addEventListener('click', e => e.preventDefault()))")
        pg.click('.usn-act[href="/ui/diagnostics/interface/arp"]'); pg.wait_for_timeout(400)
        check('copied' in pg.inner_text('.usn-toast') and 'b4:fb:e4:12:34:56' in pg.inner_text('.usn-toast'), 'what the page needs is copied first, and it says so')
        pg.click('[data-usn-tab="settings"]'); pg.wait_for_timeout(200)
        checked = pg.eval_on_selector_all('.usn-through input:checked', 'i => i.map(x => x.value)')
        check(pg.get_attribute('.usn-panel .usn-through', 'open') is not None and sorted(checked) == sorted(['3c:5a:b4:77:88:99', 'a4:83:e7:11:22:33', '7c:2e:0d:de:ad:01']),
              f'an access point lists what is connected through it {checked}')
        pg.uncheck('.usn-through input[value="7c:2e:0d:de:ad:01"]'); pg.check('.usn-through input[value="00:11:32:aa:bb:cc"]')
        pg.click('[data-usn-act="save"]'); pg.wait_for_timeout(1200)
        check(pg.get_attribute('[data-mac="7c:2e:0d:de:ad:01"]', 'data-usn-up') == '' and
              pg.get_attribute('[data-mac="00:11:32:aa:bb:cc"]', 'data-usn-up') == 'b4:fb:e4:12:34:56',
              'many at once from the access point: one back to the network, one under it')
        opts = pg.eval_on_selector_all('#usn-via option', 'o => o.map(x => x.value)')
        check('3c:5a:b4:77:88:99' not in opts and '00:11:32:aa:bb:cc' not in opts, 'no loops: a device cannot be connected through its own clients')
        pg.click('[data-usn-act="close"]'); pg.wait_for_timeout(350)
        pg.reload(); pg.wait_for_selector('.usn-tile', timeout=15000); pg.wait_for_timeout(500)
        check(pg.get_attribute('[data-mac="00:11:32:aa:bb:cc"]', 'data-usn-up') == 'b4:fb:e4:12:34:56', 'links are stored server-side')
        pg.fill('[data-usn="query"]', 'diskstation'); pg.wait_for_timeout(300)
        check(pg.get_attribute('[data-mac="00:11:32:aa:bb:cc"]', 'data-usn-up') == '' and pg.locator('[data-usn-wire="dev:00:11:32:aa:bb:cc"]').count() == 1,
              'search: a device whose access point is hidden wires straight to the network')
        pg.fill('[data-usn="query"]', ''); pg.wait_for_timeout(300)
        # ---- block / allow
        bposts = []
        pg.on('request', lambda r: bposts.append(json.loads(r.post_data or '{}')) if r.url.endswith('/profiles/block') else None)
        cam = '[data-mac="ec:71:db:00:00:02"]'
        check(pg.locator(cam + '.is-blocked').count() == 1 and 'Blocked' in pg.inner_text(cam), 'a blocked device shows as blocked')
        check(pg.locator('button[data-filter="blocked"]').count() == 1 and '1 blocked' in pg.inner_text('[data-usn="stats"]'),
              'a Blocked filter and a count in the stats')
        check(pg.locator('[data-mac="a4:83:e7:11:22:33"] .usn-lock[disabled]').count() == 1, 'the device you are on cannot be blocked')
        ps5 = '[data-mac="7c:2e:0d:de:ad:01"]'
        check(pg.evaluate(f"getComputedStyle(document.querySelector('{ps5} .usn-lock')).opacity") == '0', 'the lock stays out of the way until hover')
        pg.hover(ps5); pg.wait_for_timeout(250)
        check(pg.evaluate(f"getComputedStyle(document.querySelector('{ps5} .usn-lock')).opacity") == '1', 'the lock shows on hover')
        pg.click(ps5 + ' .usn-lock'); pg.wait_for_timeout(120)
        check(pg.locator(ps5 + '.is-blocked.is-cutting').count() == 1 and pg.locator('.usn-panel.is-open').count() == 0,
              'block: at once, with the cut animation (no panel)')
        check(pg.evaluate(f"document.querySelector('{ps5}').getAnimations({{subtree: true}}).length") >= 3, 'the animation runs')
        pg.wait_for_timeout(250)
        pg.screenshot(path=str(out / 'interact-netmap-cutting.png'))
        pg.wait_for_timeout(1700)
        check(bposts and bposts[-1] == {'mac': '7c:2e:0d:de:ad:01', 'on': '1'}, f'saved: {bposts[-1:]}')
        check(pg.locator(ps5 + '.is-blocked').count() == 1 and pg.locator(ps5 + '.is-cutting').count() == 0, 'stays blocked, animation done')
        check(pg.is_visible('.usn-toast.is-on') and 'is blocked' in pg.inner_text('.usn-toast'), 'a note says so, with Undo')
        check('2 blocked' in pg.inner_text('[data-usn="stats"]'), 'the count follows')
        pg.click('button[data-filter="blocked"]'); pg.wait_for_timeout(200)
        check(pg.locator('.usn-tile').count() == 2 and pg.locator('.usn-tile:not(.is-blocked)').count() == 0, 'the Blocked filter shows just those')
        pg.click('button[data-filter="all"]'); pg.wait_for_timeout(200)
        pg.click('.usn-toast [data-usn-undo]'); pg.wait_for_timeout(120)
        check(pg.locator(ps5 + '.is-joining').count() == 1 and pg.locator(ps5 + '.is-blocked').count() == 0, 'Undo: allowed at once, with the reconnect animation')
        pg.wait_for_timeout(350)
        pg.screenshot(path=str(out / 'interact-netmap-joining.png'))
        pg.wait_for_timeout(1500)
        check(bposts[-1] == {'mac': '7c:2e:0d:de:ad:01', 'on': '0'} and 'allowed again' in pg.inner_text('.usn-toast'), 'allowed and saved')
        open_dev('ec:71:db:00:00:02'); pg.click('[data-usn-tab="rules"]'); pg.wait_for_timeout(600)
        check(pg.locator('.usn-panel [data-usn-act="block"].btn-success').count() == 1 and 'Blocked' in pg.inner_text('.usn-panel .usn-p-card.is-blocked'),
              'the Rules tab says Blocked and offers Allow')
        check('Profiles' in pg.inner_text('.usn-panel') and pg.locator('.usn-panel a[href="/ui/unisense/shield#profiles"]').count() == 1,
              'and shows its profiles, with a way to Shield')
        pg.click('.usn-panel [data-usn-act="block"]'); pg.wait_for_timeout(2200)
        check(pg.locator(cam + '.is-blocked').count() == 0 and pg.locator('button[data-filter="blocked"]').count() == 0,
              'allowed from the panel; the Blocked filter goes when none are left')
        check(pg.locator('.usn-panel [data-usn-act="block"].btn-danger').count() == 1, 'the panel follows (Block device now)')
        pg.click('[data-usn-act="close"]'); pg.wait_for_timeout(350)
        pg.evaluate("UniSenseNetworkMap.state.self = null")
        os.environ['MOCK_BLOCK_DELAY'] = '0'
        pg.route('**/api/unisense/profiles/block', lambda r: r.fulfill(status=200, content_type='application/json',
                 body=json.dumps({'result': 'failed', 'error': 'testing blocked website: could not save'})))
        pg.hover(ps5); pg.click(ps5 + ' .usn-lock'); pg.wait_for_timeout(800)
        check(pg.locator(ps5 + '.is-blocked').count() == 0 and 'could not save' in pg.inner_text('.usn-toast'), 'a failed save puts it back and says why')
        pg.unroute('**/api/unisense/profiles/block')
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()
        ctx = b.new_context(viewport={'width': 1440, 'height': 1000}, reduced_motion='reduce')
        pg = ctx.new_page()
        pg.goto(f'{base}/networkmap.html'); pg.wait_for_selector('.usn-tile', timeout=15000)
        pg.hover(ps5); pg.click(ps5 + ' .usn-lock'); pg.wait_for_timeout(100)
        check(pg.evaluate(f"document.querySelector('{ps5}').getAnimations({{subtree: true}}).filter(a => a.animationName && a.animationName.startsWith('usn-cut')).length") == 0,
              'reduce motion: no animation, just the blocked look')
        pg.wait_for_timeout(1000)
        pg.click(ps5 + ' .usn-lock'); pg.wait_for_timeout(1000)
        ctx.close()

        # ------------------------------------------------- phone: the network map's own view
        print('network map on a phone')
        ctx = b.new_context(viewport={'width': 390, 'height': 844}, device_scale_factor=2, is_mobile=True, has_touch=True)
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/networkmap.html'); pg.wait_for_selector('.usn-tile', timeout=15000); pg.wait_for_timeout(800)
        mob = pg.evaluate("""(() => {
            const r = e => e.getBoundingClientRect();
            const tiles = [...document.querySelectorAll('.usn-tile')];
            const ap = r(document.querySelector('[data-mac="b4:fb:e4:12:34:56"]')), px = r(document.querySelector('[data-mac="3c:5a:b4:77:88:99"]'));
            return { mobile: !!document.querySelector('.usn-topo.is-mobile .usn-mlist'), wires: document.querySelectorAll('.usn-link').length,
                     wide: tiles.every(t => r(t).width > 250), indent: px.left > ap.left + 10 && px.top > ap.top,
                     fit: document.documentElement.scrollWidth <= 390, locks: tiles.every(t => !t.querySelector('.usn-lock:not([disabled])') || getComputedStyle(t.querySelector('.usn-lock')).opacity === '1') };
        })()""")
        check(mob['mobile'] and mob['wires'] == 0, 'a phone gets its own view: a vertical tree')
        check(mob['wide'] and mob['indent'], 'full-width cards, indented under what they connect through')
        check(mob['fit'] and mob['locks'], f'nothing sideways; the lock is always there {mob}')
        pg.tap('[data-mac="7c:2e:0d:de:ad:01"]'); pg.wait_for_timeout(500)
        sheet = pg.locator('.usn-panel').bounding_box()
        check(pg.locator('.usn-panel.is-open').count() == 1 and sheet['width'] >= 389 and sheet['y'] > 100, 'tap a device: a sheet from the bottom')
        pg.screenshot(path=str(out / 'interact-netmap-phone.png'))
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()

        # ------------------------------------------------- phone: menu drawer
        print('phone drawer')
        ctx = b.new_context(viewport={'width': 390, 'height': 844}, device_scale_factor=2, is_mobile=True, has_touch=True)
        ctx.add_init_script("localStorage.setItem('unisense.mode', 'dark')")
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/cron.html'); pg.wait_for_timeout(1000)
        check(pg.is_visible('.navbar-header .us-appearance-btn'), 'appearance button moves into the phone bar')
        pg.click('.navbar-toggle'); pg.wait_for_timeout(600)
        check(pg.is_visible('#navigation'), 'drawer opens')
        pg.screenshot(path=str(out / 'interact-drawer-dark.png'))
        pg.click('.navbar-header .us-appearance-btn'); pg.wait_for_timeout(200)
        box = pg.locator('.us-appearance-menu').bounding_box()
        check(box is not None and box['x'] >= 0 and box['x'] + box['width'] <= 390, 'menu fits the phone screen')
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()

        # -------------------------------------------------------- traffic map
        print('traffic map')
        ctx = b.new_context(viewport={'width': 1440, 'height': 1000})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        posts = []
        pg.on('request', lambda r: r.method == 'POST' and posts.append((r.url, r.headers.get('x-csrftoken'))))
        pg.goto(f'{base}/trafficmap.html'); pg.wait_for_timeout(5000)
        check(pg.locator('.utm-row').count() == 16, f'top countries listed ({pg.locator(".utm-row").count()})')
        check(pg.locator('.utm-svg path[data-cc]').count() > 200, 'world map drawn')
        check(pg.locator('.utm-svg path[data-cc="US"]').get_attribute('data-l') not in (None, '0'), 'countries with traffic are shaded')
        check(pg.locator('.utm-svg path.is-home[data-cc="AU"]').count() == 1, 'home country marked')
        check(pg.evaluate("Object.keys(window.UniSenseTrafficMap.state.flows).length") >= 10, 'arcs to the busiest countries')
        # count what was actually painted (1.1.0 kept the flows in state but never drew them)
        painted = pg.evaluate("""[...document.querySelectorAll('.utm-canvas')].map(c => {
            const d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data; let n = 0;
            for (let i = 3; i < d.length; i += 16) if (d[i] > 8) n++; return n; })""")
        check(painted[0] > 1500, f'arcs are painted ({painted[0]} px sampled)')
        check(painted[1] > 150, f'moving streaks are painted ({painted[1]} px sampled)')
        rowref = pg.evaluate("window.__usRow = document.querySelector('.utm-row[data-cc=\"US\"]'), 1")
        pg.wait_for_timeout(3500)
        check(pg.evaluate("document.querySelector('.utm-row[data-cc=\"US\"]') === window.__usRow"), 'table rows are updated in place, not rebuilt')
        check(pg.evaluate("!!document.querySelector('.utm-spark path.utm-spark-line').getAttribute('d')"), 'live throughput sparklines')
        # the connections behind a country
        pg.click('.utm-row[data-cc="US"]'); pg.wait_for_selector('.utm-conns-btn', timeout=4000)
        pg.click('.utm-conns-btn'); pg.wait_for_selector('.utm-conn', timeout=8000)
        check(pg.is_visible('[data-utm="conns"]') and 'United States' in pg.inner_text('[data-utm="conns-title"]'), 'a country opens its connections')
        pg.wait_for_function("document.querySelector('[data-utm=\"conns-body\"]').innerText.includes('mahabubs-macbook')", timeout=8000)
        check(True, 'connections show device names, not just addresses')
        n_c = pg.locator('.utm-conn').count()
        pg.fill('[data-utm="conns-search"]', 'NTP'); pg.wait_for_timeout(300)
        n_f = pg.locator('.utm-conn').count()
        check(0 < n_f < n_c, f'connections can be filtered ({n_c} -> {n_f})')
        pg.click('[data-utm-action="close-conns"]')
        check(pg.is_hidden('[data-utm="conns"]'), 'connections panel closes')
        pg.click('[data-utm-stat="cn"]'); pg.wait_for_selector('.utm-conn', timeout=8000)
        check('All connections' in pg.inner_text('[data-utm="conns-title"]') and pg.locator('.utm-conn-table th', has_text='Country').count() == 1,
              'the Connections card lists every connection, with their countries')
        pg.click('[data-utm-action="close-conns"]'); pg.click('.utm-row[data-cc="US"]')

        # every country ever seen: the history behind the "All countries" tab
        pg.click('[data-utm-view="all"]')
        pg.wait_for_selector('.utm-hist-row', timeout=8000)
        n_all = pg.locator('.utm-hist-row').count()
        check(n_all > 16 and pg.is_hidden('[data-utm="table"]'), f'All countries lists every country recorded ({n_all})')
        check(pg.locator('.utm-hist-row[data-cc="CN"] .utm-c-now', has_text='—').count() == 1 and
              'ago' in pg.inner_text('.utm-hist-row[data-cc="CN"] .utm-c-last'), 'countries seen earlier show when, and no live rate')
        check(pg.locator('.utm-hist-row[data-cc="US"].is-live').count() == 1, 'countries talking right now are marked live')
        check(pg.inner_text('[data-utm="all-count"]').strip() == str(n_all), 'tab shows how many countries')
        pg.click('.utm-hist th[data-utm-sort="name"]'); pg.wait_for_timeout(100)
        names = pg.evaluate("[...document.querySelectorAll('.utm-hist-row td:nth-child(2)')].map(t => t.innerText.trim())")
        check(names == sorted(names, key=str.lower), 'sortable by country name')
        pg.fill('[data-utm="search"]', 'zeal'); pg.wait_for_timeout(300)
        check(pg.locator('.utm-hist-row').count() == 1 and pg.locator('.utm-hist-row[data-cc="NZ"]').count() == 1, 'search narrows the list')
        pg.fill('[data-utm="search"]', ''); pg.click('[data-utm-view="top"]'); pg.wait_for_timeout(100)
        check(pg.is_visible('[data-utm="table"]') and pg.is_hidden('[data-utm="search-wrap"]'), 'back to the top 20')
        check(pg.locator('img.utm-flag').count() >= 14 and pg.locator('img.utm-flag.is-missing').count() == 0, 'flags load')
        check('Unknown' in pg.inner_text('.utm-table') and 'AS0' not in pg.inner_text('.utm-table'), 'unknown country without a fake network')
        box = pg.locator('[data-utm="mapbox"]').bounding_box()
        # the country's anchor point (mainland centroid) on screen
        pt = pg.evaluate("""() => { const svg = document.querySelector('.utm-svg');
            const c = window.UniSenseTrafficMap.state.world.byCc.US.c;
            const p = new DOMPoint(c[0], c[1]).matrixTransform(svg.getScreenCTM()); return [p.x, p.y]; }""")
        pg.mouse.move(pt[0], pt[1]); pg.wait_for_timeout(200)
        check(pg.is_visible('[data-utm="tip"]') and 'United States' in pg.inner_text('[data-utm="tip"]'), 'tooltip on hover')
        tip = pg.locator('[data-utm="tip"]').bounding_box() or {'x': -1, 'width': 0}
        check(tip['x'] >= box['x'] and tip['x'] + tip['width'] <= box['x'] + box['width'] + 1, 'tooltip stays inside the map')
        check(pg.locator('.utm-row.is-hover[data-cc="US"]').count() == 1, 'hovering the map highlights the table row')
        pg.mouse.move(5, 5)
        pg.click('.utm-row[data-cc="SG"]'); pg.wait_for_timeout(150)
        check(pg.locator('.utm-detail .utm-net').count() >= 1 and 'AMAZON-02' in pg.inner_text('.utm-detail'), 'a row opens its networks')
        pg.wait_for_timeout(3500)
        check(pg.locator('.utm-detail').count() == 1, 'the open row survives a refresh')
        pg.click('[data-utm="pause"]'); pg.wait_for_timeout(100)
        check('Paused' in pg.inner_text('[data-utm="status"]'), 'pause')
        n = pg.evaluate("performance.getEntriesByType('resource').filter(e => e.name.includes('/trafficmap/flows')).length")
        pg.wait_for_timeout(4000)
        n2 = pg.evaluate("performance.getEntriesByType('resource').filter(e => e.name.includes('/trafficmap/flows')).length")
        check(n2 == n, f'no polling while paused ({n} -> {n2})')
        pg.click('[data-utm="pause"]'); pg.wait_for_timeout(1500)
        check('Live' in pg.inner_text('[data-utm="status"]'), 'resume')
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()

        os.environ['UNISENSE_HARNESS_NODB'] = '1'
        ctx = b.new_context(viewport={'width': 1440, 'height': 1000})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        posts = []
        pg.on('request', lambda r: r.method == 'POST' and posts.append((r.url, r.headers.get('x-csrftoken'))))
        pg.goto(f'{base}/trafficmap.html'); pg.wait_for_timeout(2500)
        check(pg.is_visible('[data-utm="banner"]') and 'not been downloaded' in pg.inner_text('[data-utm="banner"]'), 'missing database explained')
        pg.click('[data-utm="banner"] [data-utm-action="update"]'); pg.wait_for_timeout(400)
        check(any(u.endswith('/api/unisense/trafficmap/update') and tok for u, tok in posts), f'download starts (POST with CSRF token) {posts}')
        check('Downloading' in pg.inner_text('[data-utm="banner"]'), 'download progress shown')
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()
        del os.environ['UNISENSE_HARNESS_NODB']

        # --------------------------------------------- footer credit + rail
        print('footer credit and collapsed rail')
        version = (HERE.parents[1] / 'misc/theme-unisense/src/opnsense/www/themes/unisense/VERSION').read_text().strip()
        ctx = b.new_context(viewport={'width': 1600, 'height': 900})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/dashboard.html'); pg.wait_for_timeout(1500)
        credit = pg.locator('.page-foot .us-credit')
        check(credit.count() == 1 and credit.inner_text().strip() == f'Author Ox1d3x3 × UniSense v{version}',
              f'credit reads "Author Ox1d3x3 × UniSense v{version}"')
        box = credit.bounding_box()
        check(box is not None and 1500 < box['x'] + box['width'] <= 1600, 'credit sits at the bottom right, on screen')
        foot = pg.locator('.page-foot').bounding_box()
        check(foot is not None and foot['x'] + foot['width'] <= 1600, 'footer stays inside the viewport')
        pg.click('.toggle-sidebar'); pg.wait_for_timeout(500)
        check(pg.evaluate("document.documentElement.classList.contains('us-rail-collapsed')"), 'collapsed rail mirrored on <html>')
        hw = pg.evaluate("document.querySelector('.page-head .navbar-header').getBoundingClientRect().width")
        check(abs(hw - 70) < 1, f'top bar brand follows the collapsed rail ({hw}px)')
        fx = pg.locator('.page-foot').bounding_box()['x']
        check(abs(fx - 70) < 1, f'footer follows the collapsed rail ({fx}px)')
        pg.click('.toggle-sidebar'); pg.wait_for_timeout(500)
        check(not pg.evaluate("document.documentElement.classList.contains('us-rail-collapsed')"), 'expanding clears the mirror class')
        check(not pg.evaluate("document.documentElement.classList.contains('us-loading')"), 'loading phase ends after load')
        check(pg.evaluate("[...document.styleSheets].some(s => s.href && /unisense\\/build\\/css\\/main\\.css/.test(s.href) && [...s.cssRules].some(r => r.selectorText === ':root' && r.style.getPropertyValue('--us-accent')))"),
              'design tokens (:root) load from main.css')
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()

        # ------------------------------------------------------ sign-in page
        print('sign-in page')
        ctx = b.new_context(viewport={'width': 1280, 'height': 800})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/login.html'); pg.wait_for_timeout(800)
        check(pg.is_visible('.us-login-brand .us-login-icon') and 'UniSense' in pg.inner_text('.us-login-title'), 'brand block shown')
        check('Sign in to' in pg.inner_text('.us-login-sub'), 'shows the host being signed in to')
        check(not pg.is_visible('.login-modal-head'), 'wordmark header replaced')
        check(not pg.is_visible('#inputerrors'), 'empty error line hidden')
        pg.fill('#passwordfld', 'hunter2')
        pg.click('.us-pwd-toggle')
        check(pg.get_attribute('#passwordfld', 'type') == 'text', 'show password')
        pg.click('.us-pwd-toggle')
        check(pg.get_attribute('#passwordfld', 'type') == 'password', 'hide password again')
        pg.evaluate("document.getElementById('passwordfld').dispatchEvent(new KeyboardEvent('keydown', {key: 'A', modifierCapsLock: true}))")
        check(pg.is_visible('.us-caps'), 'Caps Lock hint')
        pg.evaluate("document.getElementById('passwordfld').dispatchEvent(new KeyboardEvent('keyup', {key: 'a'}))")
        check(not pg.is_visible('.us-caps'), 'Caps Lock hint goes away')
        pg.fill('#usernamefld', 'root')
        sent = pg.evaluate("""() => new Promise(res => {
            const f = document.getElementById('iform');
            f.addEventListener('submit', e => { e.preventDefault();
              const d = new FormData(f, e.submitter);
              res({ login: d.get('login'), busy: e.submitter.classList.contains('us-busy'), disabled: e.submitter.disabled }); });
            f.querySelector('button[type=submit]').click(); })""")
        check(sent['login'] == '1' and sent['busy'] and not sent['disabled'],
              f'submit shows busy and still posts login=1 ({sent})')
        credit = pg.locator('.us-credit-fixed')
        check(credit.count() == 1 and f'UniSense v{version}' in credit.inner_text(), 'credit in the corner')
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()

        # ------------------------------------------------ nothing cut off in grids
        print('grid controls fully visible')
        ctx = b.new_context(viewport={'width': 1440, 'height': 900})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        cut_js = """(sel) => [...document.querySelectorAll(sel)].filter(e => e.offsetParent).map(e => {
            const r = e.getBoundingClientRect(); let l = r.left, rt = r.right, t = r.top, bt = r.bottom;
            for (let p = e.parentElement; p && p !== document.body; p = p.parentElement) {
                const cs = getComputedStyle(p); if (/auto|scroll/.test(cs.overflowX + cs.overflowY)) break;
                const pr = p.getBoundingClientRect();
                if (/hidden|clip/.test(cs.overflowX)) { l = Math.max(l, pr.left); rt = Math.min(rt, pr.right); }
                if (/hidden|clip/.test(cs.overflowY)) { t = Math.max(t, pr.top); bt = Math.min(bt, pr.bottom); }
            }
            const pct = Math.round(Math.min((rt - l) / r.width, (bt - t) / r.height) * 100);
            return pct < 97 ? `${e.className.split(' ').pop()} ${Math.round(r.width)}x${Math.round(r.height)} ${pct}% in ${Math.round(e.parentElement.getBoundingClientRect().width)}` : null;
        }).filter(Boolean)"""
        pg.goto(f'{base}/cron.html'); pg.wait_for_timeout(1200)
        cut = pg.evaluate(cut_js, '.tabulator input[type=checkbox]')
        check(cut == [], 'row and "select all" checkboxes are not clipped' + (f': {cut[:4]}' if cut else ''))
        pg.goto(f'{base}/monit.html'); pg.wait_for_timeout(1000)
        pg.click('.nav-tabs a >> nth=2'); pg.wait_for_timeout(1500)
        cut = pg.evaluate(cut_js, '.tabulator-cell .btn')
        check(cut == [], 'row command buttons are not clipped' + (f': {cut[:4]}' if cut else ''))
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()

        # --------------------------------------------------------- Shield
        print('Lobby: Shield')
        from server import Handler as _H
        _H.SH.update({'enabled': True, 'countries': ['RU', 'KP'], 'feeds': ['spamhaus', 'feodo', 'et', 'cins', 'dshield'],
                      'allowlist': ['203.0.113.7'], 'vtkey': True, 'abuseipdbkey': False, 'ack': 0, 'allows': {}})
        ctx = b.new_context(viewport={'width': 1440, 'height': 1000})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        posts = []
        pg.on('request', lambda r: r.method == 'POST' and posts.append((r.url, r.headers.get('x-csrftoken'), r.post_data)))
        pg.on('dialog', lambda d: d.accept())
        pg.goto(f'{base}/shield.html'); pg.wait_for_timeout(3500)
        check('Protected' in pg.inner_text('#ush-top') and 'blocked today' in pg.inner_text('#ush-top') and
              pg.locator('[data-ush-preset]').count() == 4, 'status card: state, today, four presets')
        check(pg.is_hidden('[data-ush="lists-card"]') and pg.is_visible('[data-ush="alerts-card"]'), 'Overview shows activity, not settings')
        check(pg.locator('.ush-stat').count() == 4, 'four counters')
        check(pg.is_visible('[data-ush="alerts-card"]') and pg.locator('[data-ush="alerts"] tbody tr').count() == 2, 'device alerts listed')
        badge = pg.locator('#mainmenu a[href="/ui/unisense/shield"] .us-alert-badge')
        check(badge.count() == 1, 'unseen alerts counted on the Shield menu entry')
        check(pg.locator('[data-ush="recent"] tbody tr').count() > 10, 'recent blocks listed')
        pg.click('[data-ush-filter="out"]'); pg.wait_for_timeout(200)
        rows = pg.locator('[data-ush="recent"] tbody tr').count()
        check(0 < rows < 5, f'filter: only your devices ({rows})')
        pg.click('[data-ush-tab="settings"]'); pg.wait_for_timeout(400)
        check(pg.is_hidden('[data-ush="alerts-card"]') and pg.is_visible('[data-ush="lists-card"]') and
              pg.is_hidden('[data-ush="lists"]') and pg.inner_text('[data-ush="countries-sum"]') == '2 blocked',
              'Settings: folded sections that say how they are set')
        pg.click('[data-ush="lists-card"] .utm-card-head b'); pg.wait_for_timeout(300)
        check(pg.is_visible('[data-ush="lists"]') and pg.get_attribute('[data-ush="lists-card"] .utm-card-head', 'aria-expanded') == 'true',
              'a section opens in place')
        pg.evaluate("document.querySelectorAll('.ush-sec').forEach(function (c) { c.classList.add('is-open'); })")
        check(pg.locator('.ush-feed').count() == 7 and pg.locator('.ush-feed.is-on').count() == 5, 'threat lists with their switches')
        check(pg.locator('#ush .ush-chip').count() == 2, 'blocked countries as chips')
        pg.fill('[data-ush="add-cc"]', 'China (CN)')
        pg.click('[data-ush="add-form"] button'); pg.wait_for_timeout(800)
        check(any(u.endswith('/api/unisense/shield/block/CN') and tok for u, tok, _ in posts), 'block a country (POST with CSRF token)')
        check(pg.locator('#ush .ush-chip').count() == 3 and 'blocked' in pg.inner_text('[data-ush="add-msg"]'), 'chip added, ended connections reported')
        pg.click('[data-ush-unblock="KP"]'); pg.wait_for_timeout(800)
        check(any(u.endswith('/api/unisense/shield/unblock/KP') for u, _, _ in posts) and pg.locator('#ush .ush-chip').count() == 2, 'unblock from the chip')
        pg.click('.ush-feed:not(.is-on) .ush-switch'); pg.wait_for_timeout(800)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/shield/set')]
        check(sent and 'blocklistde' in sent[-1]['shield']['feeds'], f'switching a list on saves it ({sent[-1:] })')
        pg.click('[data-ush="vpn-card"] .ush-switch'); pg.wait_for_timeout(800)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/shield/set')]
        check(sent and 'vpn' in sent[-1]['shield']['feeds'], 'VPN apps switch saves the VPN list')
        pg.click('[data-ush-tab="overview"]'); pg.wait_for_timeout(400)
        pg.click('[data-ush-preset="gaming"]'); pg.wait_for_timeout(800)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/privacy/set')]
        check(sent and sent[-1]['privacy']['level'] == 'light' and sent[-1]['privacy']['gaming'] == '1' and
              pg.get_attribute('[data-ush-preset="gaming"]', 'aria-checked') == 'true', 'a preset sets Privacy and shows as chosen', sent[-1:])
        pg.fill('[data-ush="check-ip"]', '50.16.16.211')
        pg.click('[data-ush="check-form"] button'); pg.wait_for_timeout(800)
        res = pg.inner_text('[data-ush="check-result"]')
        check('Blocked by Shield' in res and 'Feodo' in res and '9 malicious' in res, 'address check: lists and VirusTotal')
        check(badge.count() == 1 and badge.first.inner_text() == '4', 'menu badge: unseen alerts + waiting requests')
        pg.evaluate("fetch('/__many', {method: 'POST', body: '1'})"); pg.wait_for_timeout(100)
        pg.evaluate("window.UniSense.shieldRefresh()"); pg.wait_for_timeout(1500)
        box = pg.locator('[data-ush="alerts"] .ush-alerts-wrap').first
        bb = box.bounding_box()
        check(pg.locator('[data-ush="alerts"] tbody tr').count() >= 60 and bb and bb['height'] <= 425,
              '60 alerts stay in a fixed-height box that scrolls', bb)
        box.evaluate("el => el.scrollTop = 600"); pg.wait_for_timeout(100)
        pg.evaluate("window.UniSense.shieldRefresh()"); pg.wait_for_timeout(1500)
        check(box.evaluate("el => el.scrollTop") >= 550, 'a refresh keeps the scroll position', box.evaluate("el => el.scrollTop"))
        sticky = box.evaluate("el => el.querySelector('thead th').getBoundingClientRect().top - el.getBoundingClientRect().top")
        check(abs(sticky) < 3, 'the column titles stay in view while scrolling', sticky)
        pg.evaluate("fetch('/__many', {method: 'POST', body: '0'})"); pg.wait_for_timeout(100)
        pg.evaluate("window.UniSense.shieldRefresh()"); pg.wait_for_timeout(1500)
        pg.click('[data-ush-action="ack"]'); pg.wait_for_timeout(800)
        check(any(u.endswith('/api/unisense/shield/ack') for u, _, _ in posts), 'mark as seen posted')
        check(pg.locator('details.ush-earlier').count() == 1 and 'Earlier alerts (2)' in pg.inner_text('details.ush-earlier summary')
              and not pg.is_visible('[data-ush-action="ack"]') and 'Nothing new' in pg.inner_text('[data-ush="alerts"]'),
              'mark as seen: alerts fold into "Earlier alerts", the button goes',
              [pg.locator('details.ush-earlier').count(), pg.inner_text('[data-ush="alerts"]')[:200], pg.is_visible('[data-ush-action="ack"]')])
        pg.click('details.ush-earlier summary'); pg.wait_for_timeout(200)
        pg.click('[data-ush-action="dismiss"][data-remote="1.10.16.9"]'); pg.wait_for_timeout(600)
        check(any(u.endswith('/api/unisense/shield/dismiss') for u, _, _ in posts) and 'Earlier alerts (1)' in pg.inner_text('details.ush-earlier summary'),
              'dismiss hides one alert at once')
        check('&gt;' not in pg.inner_text('[data-ush="checkup"]') and 'Services > Unbound DNS' in pg.inner_text('[data-ush="checkup"]'),
              'text the API escaped is shown once-escaped (no "&gt;")')
        check('1 country' in pg.inner_text('[data-ush="stats"]') or ' countries' in pg.inner_text('[data-ush="stats"]'), 'country count worded')
        pg.click('[data-ush="alerts"] [data-ush-allow="50.16.16.211"]'); pg.wait_for_timeout(300)
        check(pg.locator('.ush-menu [data-ush-dur]').count() == 6, 'Allow opens the six durations')
        pg.keyboard.press('Escape'); pg.wait_for_timeout(150)
        check(pg.locator('.ush-menu').count() == 0, 'Escape closes the menu')
        pg.click('[data-ush="alerts"] [data-ush-allow="50.16.16.211"]'); pg.wait_for_timeout(200)
        pg.evaluate("fetch('/__slow', {method: 'POST', body: '1'})"); pg.wait_for_timeout(100)
        t0 = time.time()
        pg.click('.ush-menu [data-ush-dur="24h"]')
        pg.wait_for_function("document.querySelector('[data-ush=alerts]').innerText.includes('h left')", timeout=2000)
        check(time.time() - t0 < 0.6, 'Allow shows at once on a slow firewall', round(time.time() - t0, 2))
        pg.wait_for_timeout(2800)
        pg.evaluate("fetch('/__slow', {method: 'POST', body: '0'})")
        try:
            pg.wait_for_function("document.querySelectorAll('[data-ush=allows] li').length === 1", timeout=5000)
        except Exception:
            pass
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/shield/allow')]
        check(sent and sent[-1] == {'address': '50.16.16.211', 'duration': '24h'}, f'allow posted ({sent[-1:]})')
        check('h left' in pg.inner_text('[data-ush="alerts"]') and pg.locator('[data-ush="allows"] li').count() == 1,
              'alert shows the time left; listed under Allowed addresses')
        pg.click('[data-ush-tab="settings"]'); pg.wait_for_timeout(300)
        pg.click('[data-ush="allows"] [data-ush-unallow]')
        try:
            pg.wait_for_function("document.querySelectorAll('[data-ush=allows] li').length === 0 && "
                                 "!!document.querySelector('[data-ush=alerts] [data-ush-allow=\"50.16.16.211\"]')", timeout=5000)
        except Exception:
            pass
        check(any(u.endswith('/shield/unallow') for u, _, _ in posts) and pg.locator('[data-ush="allows"] li').count() == 0
              and pg.locator('[data-ush="alerts"] [data-ush-allow="50.16.16.211"]').count() == 1, 'block again')
        pg.click('[data-ush-tab="overview"]'); pg.wait_for_timeout(300)
        sw = pg.evaluate("document.documentElement.scrollWidth")
        check(sw <= 1440, f'no horizontal overflow ({sw})')
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()
        ctx = b.new_context(viewport={'width': 390, 'height': 900})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/shield.html'); pg.wait_for_timeout(2500)
        sw = pg.evaluate("document.documentElement.scrollWidth")
        check(sw <= 390, f'phone: no horizontal overflow ({sw})')
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()

        print('Traffic Map: block a country, flagged connections')
        ctx = b.new_context(viewport={'width': 1440, 'height': 1000})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        posts = []
        pg.on('request', lambda r: r.method == 'POST' and posts.append(r.url))
        msgs = []
        pg.on('dialog', lambda d: (msgs.append(d.message), d.accept()))
        pg.goto(f'{base}/trafficmap.html'); pg.wait_for_timeout(3000)
        check(pg.locator('.utm-svg path.is-blocked').count() >= 1 and pg.is_visible('[data-utm="legend-blocked"]'), 'blocked countries shaded, legend shown')
        pg.click('.utm-row[data-cc="NL"]'); pg.wait_for_timeout(400)
        pg.click('[data-utm-conns="NL"]'); pg.wait_for_timeout(1500)
        check(pg.locator('.utm-conn.is-flagged .utm-flag-tag.is-threat').count() >= 1, 'listed address flagged in the connections')
        check(pg.locator('.utm-conn .utm-check-link').count() > 0, 'every connection links to the Shield address check')
        pg.click('[data-utm="block-btn"]'); pg.wait_for_timeout(1500)
        check(msgs and 'look like games or voice' in msgs[0], 'warns before cutting live game/voice connections')
        check(any(u.endswith('/api/unisense/shield/block/NL') for u in posts), 'block posted')
        check(pg.locator('.utm-row[data-cc="NL"] .utm-blocked-tag').count() == 1 and 'Unblock' in pg.inner_text('[data-utm="block-btn"]'),
              'country tagged, button turns into Unblock')
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()

        # -------------------------------------------------------- Privacy
        print('Lobby: Privacy')
        from server import Handler as _H2
        _H2.PV.update({'provider': 'unbound', 'level': 'balanced', 'extras': ['scams'], 'gaming': True, 'allow': ['gigabyte.com'],
                       'block': ['tiktok.com'], 'agh_url': '', 'agh_user': '', 'agh_pass': False, 'redirect': True, 'dot': False,
                       'interfaces': ['lan'], 'protection': True})
        ctx = b.new_context(viewport={'width': 1440, 'height': 1000})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        posts = []
        pg.on('request', lambda r: r.method == 'POST' and posts.append((r.url, r.headers.get('x-csrftoken'), r.post_data)))
        pg.on('dialog', lambda d: d.accept())
        pg.goto(f'{base}/shield.html#privacy'); pg.wait_for_timeout(3000)
        check(pg.get_attribute('[data-ush-tab="privacy"]', 'aria-selected') == 'true' and pg.is_hidden('[data-ush-pane="overview"]'),
              'Privacy is a tab of Shield (#privacy opens it)')
        check(pg.locator('#mainmenu a[href="/ui/unisense/privacy"]').count() == 0, 'no separate Privacy menu entry')
        check('Blocking ads' in pg.inner_text('[data-upv="state"]') and pg.locator('[data-upv="stats"] .utm-stat').count() == 4,
              'state and four counters')
        check(pg.locator('.upv-bars > span').count() == 144, '24 h chart (10-minute bars)')
        check(pg.locator('[data-upv="top-blocked"] li').count() == 6 and pg.locator('[data-upv="top-domains"] li').count() == 6, 'top lists')
        check(pg.locator('[data-upv="log"] tbody tr').count() > 20, 'query log')
        pg.click('[data-upv="top-blocked"] [data-upv-act="allow"] >> nth=0'); pg.wait_for_timeout(900)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/privacy/domain')]
        check(sent and sent[-1] == {'domain': 'app-measurement.com', 'action': 'allow'} and
              any(u.endswith('/privacy/domain') and tok for u, tok, _ in posts), f'Allow from the top list (POST with CSRF) {sent[-1:]}')
        check(pg.locator('.upv-chip.is-allow').count() == 2, 'the allow shows under Your rules')
        pg.click('.upv-chip.is-block [data-upv-act="remove"]'); pg.wait_for_timeout(900)
        check(pg.locator('.upv-chip.is-block').count() == 0, 'remove a rule')
        pg.fill('[data-upv-form="rule"] input', 'doubleclick.net')
        pg.click('[data-upv-form="rule"] [data-upv-act="block"]'); pg.wait_for_timeout(900)
        check(pg.locator('.upv-chip.is-block').count() == 1, 'block a typed domain')
        pg.click('[data-upv-level="strict"]'); pg.wait_for_timeout(900)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/privacy/set')]
        check(sent and sent[-1] == {'privacy': {'level': 'strict'}} and 'Strict' in pg.inner_text('[data-upv="state"]'), 'level saved')
        pg.click('[data-upv-set="extra:gambling"] + span'); pg.wait_for_timeout(900)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/privacy/set')]
        check(sent and sorted(sent[-1]['privacy']['extras']) == ['gambling', 'scams'], 'extra list switched on')
        pg.click('[data-upv-filter="blocked"]'); pg.wait_for_timeout(200)
        rows = pg.locator('[data-upv="log"] tbody tr')
        check(rows.count() > 0 and rows.count() == pg.locator('[data-upv="log"] tbody tr.is-blocked').count(), 'log: blocked only')
        pg.fill('[data-upv="search"]', 'dropbox'); pg.wait_for_timeout(200)
        check(all('dropbox' in x for x in pg.locator('[data-upv="log"] .upv-domain').all_inner_texts()), 'log: search')
        check(pg.evaluate("document.querySelector('.upv-log-wrap').scrollWidth <= document.querySelector('.upv-log-wrap').clientWidth"),
              'log fits its card')
        check(pg.locator('[data-upv="agh-link"]').is_hidden(), 'no AdGuard Home link when built in')
        check(pg.is_visible('.upv-bp') and pg.locator('[data-upv-ca] option').count() == 2 and 'running' in pg.inner_text('.upv-bp'),
              'block page card: address, CA choice, running')
        pg.select_option('[data-upv-ca]', '6a1b2c3d4e5f6'); pg.wait_for_timeout(1500)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/privacy/set')]
        check(sent and sent[-1] == {'privacy': {'bp_ca': '6a1b2c3d4e5f6'}} and 'HTTP and HTTPS' in pg.inner_text('.upv-bp'), 'CA chosen: HTTPS too')
        pg.click('[data-upv-provider="adguard"]'); pg.wait_for_timeout(500)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/privacy/set')]
        check(sent[-1] == {'privacy': {'bp_ca': '6a1b2c3d4e5f6'}} and pg.is_visible('[data-upv="settings"] [data-upv-form="agh"]'),
              'AdGuard Home with no address: asks for it, does not switch')
        # a busy firewall answers saves slowly: the page must still react at once
        slow = lambda on: pg.evaluate("on => fetch('/__slow', {method: 'POST', body: on ? '1' : '0'})", on)  # noqa: E731
        slow(True)
        btn = pg.locator('[data-upv="top-domains"] [data-upv-act="block"]').first
        dom = btn.get_attribute('data-upv-domain')
        t0 = time.time(); btn.click()
        pg.wait_for_selector('[data-upv="top-domains"] .upv-done.is-block', timeout=2000)
        check(time.time() - t0 < 0.6 and dom in pg.inner_text('[data-upv="rules"]'),
              'Block shows at once (chip and button), before the slow save answers', round(time.time() - t0, 2))
        pg.wait_for_timeout(3000)
        slow(False)
        pg.click('[data-ush-tab="requests"]'); pg.wait_for_timeout(1200)
        check(pg.locator('[data-usr-req]').count() == 3 and pg.inner_text('[data-ush-req-badge]') == '2', 'Requests tab: list and count')
        check('<b>urgent</b>' in pg.inner_text('#usr') and pg.locator('#usr b:text("urgent")').count() == 0, 'request text shown as text, never as markup')
        slow(True)
        pg.click('[data-usr-decline="b1b2c3d4e5f6"]')
        t0 = time.time()
        pg.wait_for_function("document.querySelector('[data-usr-req=\"b1b2c3d4e5f6\"]').innerText.includes('declined')", timeout=2000)
        check(time.time() - t0 < 0.6, 'Decline shows at once on a slow firewall', round(time.time() - t0, 2))
        pg.wait_for_timeout(3000)
        slow(False)
        pg.click('[data-usr-menu="a1b2c3d4e5f6"]'); pg.wait_for_timeout(200)
        check(pg.locator('[data-usr-approve="a1b2c3d4e5f6"]').count() == 4, 'Approve offers 1 hour, 24 hours, 1 month, always')
        pg.click('[data-usr-approve="a1b2c3d4e5f6"][data-dur="24h"]'); pg.wait_for_timeout(1200)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/shield/request')]
        check(sent and sent[-1] == {'id': 'a1b2c3d4e5f6', 'action': 'approve', 'duration': '24h'} and
              'left' in pg.inner_text('[data-usr-req="a1b2c3d4e5f6"]'), 'approve for 24 hours')
        check('declined' in pg.inner_text('[data-usr-req="b1b2c3d4e5f6"]') and pg.is_hidden('[data-ush-req-badge]'), 'decline; nothing waiting')
        check(pg.evaluate("location.hash") == '#requests', 'the tab is kept in the address')
        sw = pg.evaluate("document.documentElement.scrollWidth")
        check(sw <= 1440, f'no horizontal overflow ({sw})')
        # ---- profiles, new devices, notifications
        pg.click('[data-ush-tab="overview"]'); pg.wait_for_timeout(800)
        check(pg.is_visible('#upr-new') and pg.locator('#upr-new .upr-line').count() == 2, 'Overview: the New devices card lists both')
        check(pg.is_hidden('#upr-notify'), 'notifications are not on Overview')
        pg.click('[data-upr-ack="7c:2e:0d:de:ad:01"]'); pg.wait_for_timeout(600)
        check(pg.locator('#upr-new .upr-line').count() == 1 and any(u.endswith('/profiles/ack') and json.loads(d or '{}') == {'mac': '7c:2e:0d:de:ad:01'} for u, _, d in posts),
              "It's mine takes it off the list")
        pg.click('[data-upr-q="de:ad:be:ef:00:42"]'); pg.wait_for_timeout(800)
        check(pg.is_hidden('#upr-new') and _H2.PR['quarantine'] == ['de:ad:be:ef:00:42'], 'Quarantine: saved, the card goes away')
        pg.click('[data-ush-tab="profiles"]'); pg.wait_for_timeout(800)
        check(pg.evaluate("location.hash") == '#profiles' and pg.is_hidden('#upr-new'), 'Profiles tab in the address; no new-device card there')
        txt = pg.inner_text('#upr')
        check('Kids' in txt and 'pixel-9' in txt and 'Rehenomas-iPad' in txt, 'profile with device names from the Network Map', txt[:300])
        check('Quarantined devices' in txt and 'Let back on' in txt, 'quarantined device listed with a way back')
        pg.click('.upr-prof [data-upr-menu]'); pg.wait_for_timeout(200)
        check(pg.locator('.upr-prof [data-upr-pause]').count() == 3, 'Pause offers 1 hour, until tomorrow, until I resume')
        pg.click('.upr-prof [data-upr-pause="1h"]'); pg.wait_for_timeout(900)
        check('Paused until' in pg.inner_text('.upr-prof') and pg.locator('.upr-prof [data-upr-pause="resume"]').count() == 1, 'paused for an hour; Resume offered')
        pg.click('.upr-prof [data-upr-pause="resume"]'); pg.wait_for_timeout(900)
        check('Online' in pg.inner_text('.upr-prof'), 'resumed')
        pg.click('[data-upr="new"]'); pg.wait_for_timeout(300)
        check(pg.locator('[data-upr-dev]').count() >= 5, 'device picker lists the network', pg.locator('[data-upr-dev]').count())
        pg.click('[data-upr="save"]'); pg.wait_for_timeout(300)
        check('name' in pg.inner_text('[data-upr="edit-msg"]'), 'a profile needs a name')
        pg.fill('[data-upr-f="name"]', 'Gaming PC')
        pg.fill('[data-upr="filter"]', 'macbook'); pg.wait_for_timeout(200)
        check(pg.locator('[data-upr-dev]').count() == 1, 'search narrows the device list')
        pg.check('[data-upr-dev="a4:83:e7:11:22:33"]')
        pg.uncheck('[data-upr-f="strict"]')
        pg.check('[data-upr-f="bedtime"]'); pg.wait_for_timeout(100)
        check(pg.is_visible('.upr-times'), 'bedtime shows school-night and weekend times')
        pg.fill('[data-upr-f="wd_from"]', '22:00')
        pg.click('[data-upr="save"]'); pg.wait_for_timeout(900)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/profiles/save')]
        p = sent[-1]['profile'] if sent else {}
        check(p.get('name') == 'Gaming PC' and p.get('devices') == ['a4:83:e7:11:22:33'] and p.get('bedtime') is True and
              p.get('strict') is False and p.get('wd_from') == '22:00', f'new profile saved {p}')
        check(pg.locator('.upr-prof').count() == 2 and pg.locator('[data-upr="editor"]').count() == 0, 'listed; the form closes')
        last = pg.locator('.upr-prof').nth(1)
        last.locator('[data-upr-del]').click(); pg.wait_for_timeout(200)
        check(pg.locator('.upr-prof').count() == 2 and 'for good' in last.inner_text(), 'delete asks once more')
        last.locator('[data-upr-del]').click(); pg.wait_for_timeout(900)
        check(pg.locator('.upr-prof').count() == 1, 'deleted')
        pg.click('[data-ush-tab="settings"]'); pg.wait_for_timeout(600)
        check(pg.is_visible('#upr-notify') and 'ntfy' in pg.inner_text('#upr-notify .ush-sec-sum'), 'Settings: Notifications, a section that says ntfy is on',
              pg.inner_text('#upr-notify'))
        if not pg.evaluate("document.querySelector('.upr-notify').classList.contains('is-open')"):
            pg.click('#upr-notify .utm-card-head'); pg.wait_for_timeout(200)
        pg.fill('[data-upr-n="smtp_host"]', 'smtp.example.com')
        pg.fill('[data-upr-n="smtp_pass"]', 'app-pass')
        pg.click('[data-upr="nsave"]'); pg.wait_for_timeout(700)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/profiles/notify')]
        n = sent[-1]['notify'] if sent else {}
        check(n.get('smtp_host') == 'smtp.example.com' and n.get('smtp_pass') == 'app-pass' and n.get('ntfy_token') == '' and
              n.get('ev_devices') is True, f'notification settings saved; an empty token keeps the saved one {n}')
        check(pg.get_attribute('[data-upr-n="smtp_pass"]', 'value') in ('', None) and 'saved' in pg.get_attribute('[data-upr-n="smtp_pass"]', 'placeholder'),
              'the password is not kept in the page')
        pg.click('[data-upr="ntest"]'); pg.wait_for_timeout(600)
        check('ntfy: sent' in pg.inner_text('[data-upr="nmsg"]'), 'Send test reports each channel')
        sw = pg.evaluate("document.documentElement.scrollWidth")
        check(sw <= 1440, f'profiles: no horizontal overflow ({sw})')
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()
        _H2.PV['provider'] = 'off'
        ctx = b.new_context(viewport={'width': 390, 'height': 900})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        posts = []
        pg.on('request', lambda r: r.method == 'POST' and posts.append((r.url, r.headers.get('x-csrftoken'), r.post_data)))
        pg.goto(f'{base}/shield.html#privacy'); pg.wait_for_timeout(2500)
        check(pg.locator('.upv-choice').count() == 2 and pg.is_hidden('[data-upv="dash"]'), 'off: the two ways to switch it on')
        pg.fill('[data-upv-form="agh"] [name="agh_url"]', 'http://192.168.1.5:3000')
        pg.fill('[data-upv-form="agh"] [name="agh_user"]', 'admin')
        pg.fill('[data-upv-form="agh"] [name="agh_pass"]', 'pw')
        pg.click('[data-upv-form="agh"] button[type="submit"]')
        for _ in range(50):          # the save and the connection test, however slow the machine
            if any(u.endswith('/privacy/set') for u, _, _ in posts) and 'AdGuard' in pg.inner_text('[data-upv="state"]'):
                break
            pg.wait_for_timeout(100)
        pg.wait_for_timeout(300)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/privacy/set')]
        check(sent and sent[0]['privacy'] == {'provider': 'adguard', 'agh_url': 'http://192.168.1.5:3000', 'agh_user': 'admin', 'agh_pass': 'pw'},
              f'connect AdGuard Home {sent[:1]}')
        check('AdGuard' in pg.inner_text('[data-upv="state"]') and pg.is_visible('[data-upv="agh-link"]'), 'dashboard for AdGuard Home, with a link to it')
        sw = pg.evaluate("document.documentElement.scrollWidth")
        check(sw <= 390, f'phone: no horizontal overflow ({sw})')
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()

        # ------------------------------------------------------ tablet widths
        for w in (800, 1024):
            print(f'tablet {w}px')
            ctx = b.new_context(viewport={'width': w, 'height': 900})
            pg = ctx.new_page(); errs = []; watch(pg, errs)
            pg.goto(f'{base}/syslog.html'); pg.wait_for_timeout(1000)
            sw = pg.evaluate("document.documentElement.scrollWidth")
            check(sw <= w, f'no horizontal overflow at {w}px (scrollWidth {sw})')
            pg.screenshot(path=str(out / f'interact-tablet-{w}.png'))
            check(not errs, 'no console errors: ' + '; '.join(errs))
            ctx.close()
        b.close()
    httpd.shutdown()
    print(f'\n{len(failures)} failure(s)')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
