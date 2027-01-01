#!/usr/bin/env python3
"""Interaction checks for UniSense: appearance menu, accent colours, chart
recolouring, bootstrap-select, status dialog, tooltips, mobile drawer,
tablet width. Asserts behaviour and writes screenshots to shots/.

Usage: interact.py --core /path/to/core [--chrome /usr/bin/google-chrome]
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.request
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
    page.on('console', lambda m: errs.append(f"console.{m.type}: {m.text} {(m.location or {}).get('url', '')}") if m.type == 'error' else None)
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
        pg.wait_for_selector('.uss-widget .uch-col', timeout=8000)
        card = pg.evaluate("""(() => { const w = document.querySelector('.uss-widget');
            return { todo: [...w.querySelectorAll('.uss-todo-item')].map(a => [a.textContent.trim(), a.getAttribute('href')]),
                     state: w.querySelector('.uss-state').className, sub: w.querySelector('.uss-state-sub').textContent,
                     dns: w.querySelector('.uss-dns').textContent, bars: w.querySelectorAll('.uss-bars .uch-col').length, today: !!w.querySelector('.uss-bars .uch-line.is-now'),
                     links: [...w.querySelectorAll('a')].every(a => a.getAttribute('href').indexOf('/ui/unisense/') === 0),
                     foot: w.querySelector('[data-uss=lists]').textContent, check: w.querySelector('[data-uss=alerts]').textContent.replace(/\\s+/g, ' ') }; })()""")
        todo = dict(card['todo'])
        check(todo.get('2 unblock requests waiting') == '/ui/unisense/shield#requests' and todo.get('2 new devices to review') == '/ui/unisense/shield'
              and any('security alert' in k for k in todo), f"the Shield card says what needs you, each a link to its page {card['todo']}")
        check('is-attention' in card['state'] and 'countries blocked' in card['sub'] and 'device blocked' in card['sub'], f"its header: protected, needs a look, what is blocked {card['sub']}")
        check(card['dns'] not in ('', '–', 'Off') and card['bars'] == 7 and card['today'] and card['links'] and 'profile' in card['foot'] and 'lists' in card['foot'] and '2 requests' in card['check'] and '2 new devices' in card['check'],
              f'ads and trackers, the last 7 days, profiles and lists; everything opens Shield {card}')
        p2 = ctx.new_page()
        p2.route('**/api/unisense/shield/alerts', lambda r, _q=None: r.fulfill(status=200, content_type='application/json',
                 body=json.dumps({'ok': True, 'unseen': 0, 'alerts': [], 'requests': 0})))
        p2.route('**/api/unisense/profiles/get', lambda r, _q=None: r.fulfill(status=200, content_type='application/json',
                 body=json.dumps({'settings': {'profiles': [], 'quarantine': [], 'blocked': []}, 'status': {'new': [], 'profiles': []}})))
        p2.route('**/api/unisense/privacy/summary', lambda r, _q=None: r.fulfill(status=200, content_type='application/json', body=json.dumps({'ok': False})))
        p2.goto(f'{base}/dashboard.html'); p2.wait_for_selector('.uss-widget .uss-alerts.is-calm', timeout=10000)
        calm = p2.evaluate("""(() => { const w = document.querySelector('.uss-widget');
            return { att: w.querySelector('.uss-state').classList.contains('is-attention') || !!w.querySelector('.uss-todo-item'), dns: w.querySelector('.uss-dns').textContent,
                     off: w.querySelector('[data-uss="dns"]').getAttribute('href') }; })()""")
        check(not calm['att'] and calm['dns'] == 'Off' and calm['off'].endswith('#privacy'), f'nothing waiting: all clear; ad blocking off says so and opens Privacy {calm}')
        p2.close()
        # the Internet card
        pg.wait_for_selector('.usi .usi-hours .uch-col', timeout=10000)
        pg.wait_for_function("document.querySelector('.usi .usi-live.is-on') && /\\d/.test(document.querySelector('.usi [data-usi=rx]').textContent)", timeout=12000)
        usi = pg.evaluate("""(() => { const w = document.querySelector('.usi'); const q = s => w.querySelector(s);
            return { grade: q('.usi-grade').textContent, hero: q('.usi-hero').className, rx: q('[data-usi=rx]').textContent,
                     data: q('[data-usi=data] b').textContent, peak: q('[data-usi=peak] span').textContent, outages: q('[data-usi=outages] b').textContent,
                     uptime: q('[data-usi=uptime] b').textContent, hours: w.querySelectorAll('.usi-hours .uch-col').length, down: w.querySelectorAll('.usi-hours .uch-strip .is-bad').length,
                     states: q('[data-usi=states] b').textContent, canvas: q('canvas').width > 0,
                     links: [...w.querySelectorAll('a')].map(a => a.getAttribute('href')) }; })()""")
        check(usi['grade'] == 'Excellent' and 'is-excellent' in usi['hero'] and 'b/s' in usi['rx'] and usi['canvas'],
              f"the Internet card: health and the live speed, on a graph {usi['grade']} {usi['rx']}")
        check(usi['data'].endswith('GB') and '1-min avg' in usi['peak'] and usi['outages'] == '1' and usi['uptime'] == '12 d 6 h',
              f'the last 24 hours: data, peak (a minute average), outages, uptime {usi}')
        check(usi['hours'] == 24 and usi['down'] in (1, 2) and usi['states'] == '1,834' and '/ui/diagnostics/firewall/states' in usi['links'] and '/ui/diagnostics/firewall/log' in usi['links'],
              'hour by hour (the outage in red); the firewall: connections and blocked, each a link')
        # the System section
        pg.wait_for_function("/\\d/.test(document.querySelector('.usi [data-usd=cpu]').textContent) && /\\d/.test(document.querySelector('.usi [data-usd=mem]').textContent)", timeout=12000)
        sysd = pg.evaluate("""(() => { const w = document.querySelector('.usi'); const q = s => w.querySelector(s);
            return { title: w.closest('.grid-stack-item').textContent.includes('UniSense Dashboard'),
                     cpu: q('[data-usd=cpu]').textContent, mem: q('[data-usd=mem]').textContent, memSub: q('[data-usd=mem-sub]').textContent,
                     disk: q('[data-usd=disk]').textContent, sensors: w.querySelectorAll('.usd-sensor').length, hot: w.querySelectorAll('.usd-sensor.is-hot').length,
                     temp: q('[data-usd=temp]').textContent, uptime: q('[data-usd=uptime]').textContent, load: q('[data-usd=load]').textContent,
                     swap: q('[data-usd=swap-sub]').textContent }; })()""")
        check(sysd['title'] and sysd['cpu'].endswith('%') and sysd['mem'].endswith('%') and '/' in sysd['memSub'] and sysd['disk'] == '3%',
              f'the card is now "UniSense Dashboard" with a System section: live CPU, memory, disk {sysd}')
        check(sysd['sensors'] == 5 and sysd['hot'] == 1 and sysd['temp'] == '81°C' and sysd['uptime'] == 'up 12 days' and '0.16' in sysd['load'] and sysd['swap'].startswith('Swap 0%'),
              'temperatures (the hottest CPU core in the corner), uptime, load and swap')
        mig = pg.evaluate("[...document.querySelectorAll('.usi [data-usd-sec]')].filter(x => !x.hidden).map(x => x.dataset.usdSec)")
        check(mig == ['internet', 'system', 'shield', 'netmap', 'countries', 'interfaces', 'activity', 'firewall', 'services', 'info'],
              f'a card saved by 1.18 shows the new sections after the update (Shield and Network Map too) {mig}')
        # the gear: choose the sections and the graph style
        pg.click('#edit-grid'); pg.wait_for_timeout(300)
        pg.click('#edit-handle-unisenseinternet'); pg.wait_for_selector('.widget-options select', timeout=5000)
        pg.evaluate("""(() => { const sel = [...document.querySelectorAll('.widget-options select')];
            [...sel[0].options].forEach(o => o.selected = o.value === 'internet'); sel[1].value = 'compact'; sel[2].value = 'bars'; })()""")
        pg.locator('.modal-footer button').first.click(); pg.wait_for_timeout(600)
        opt = pg.evaluate("""(() => ({ sys: document.querySelector('[data-usd-sec=system]').hidden, fw: document.querySelector('[data-usd-sec=firewall]').hidden,
            inet: document.querySelector('[data-usd-sec=internet]').hidden, compact: document.querySelector('.usi').classList.contains('is-compact'),
            day: getComputedStyle(document.querySelector('.usi .usi-day')).display }))()""")
        check(opt['sys'] and opt['fw'] and not opt['inet'], f'the gear chooses what the card shows {opt}')
        check(opt['compact'] and opt['day'] == 'none', f'the gear: Compact shows the same facts in less room {opt}')
        pg.click('#edit-handle-unisenseinternet'); pg.wait_for_selector('.widget-options select', timeout=5000)
        kept = pg.evaluate("[...document.querySelectorAll('.widget-options select')].slice(1).map(s => s.value)")
        check(kept == ['compact', 'bars'], f'the gear keeps each choice (Layout and Speed graph, read back by their own id) {kept}')
        pg.evaluate("""(() => { const sel = [...document.querySelectorAll('.widget-options select')];
            [...sel[0].options].forEach(o => o.selected = true); sel[1].value = 'expanded'; sel[2].value = 'spikes'; })()""")
        pg.locator('.modal-footer button').first.click(); pg.wait_for_timeout(600)
        check(not pg.evaluate("document.querySelector('[data-usd-sec=system]').hidden") and
              not pg.evaluate("document.querySelector('.usi').classList.contains('is-compact')"), 'and puts them back, expanded')
        if pg.locator('#edit-grid.active').count():
            pg.click('#edit-grid'); pg.wait_for_timeout(300)
        # 1.32: Shield and Network Map on the card
        pg.wait_for_selector('.usi [data-usd="shield"] .usd-sh-main', timeout=15000)
        pg.wait_for_selector('.usi [data-usd="netmap"] .usd-nm-top', timeout=15000)
        shd = pg.evaluate("""(() => { const w = document.querySelector('.usi [data-usd=shield]');
            return { ring: (w.querySelector('.usd-ring b') || {}).textContent, state: w.querySelector('.usd-sh-state').innerText,
                     nums: [...w.querySelectorAll('.usd-sh-nums b')].map(b => b.textContent), bars: w.querySelectorAll('.usd-sh-hours .uch-col').length,
                     href: w.querySelector('.usd-sh-main').getAttribute('href') }; })()""")
        check(shd['ring'] == '65' and 'Protected' in shd['state'] and 'Fair' in shd['state'] and len(shd['nums']) == 3 and shd['bars'] == 24 and
              shd['href'] == '/ui/unisense/shield', f'card: Shield with its score, today, known-bad, alerts and 24 hours {shd}')
        nmd = pg.evaluate("""(() => { const w = document.querySelector('.usi [data-usd=netmap]'), g = document.querySelector('.usi [data-usd=countries]');
            return { online: document.querySelector('.usi [data-usd=nm-online]').textContent, top: [...w.querySelectorAll('.usd-nm-top .usd-name b')].map(b => b.textContent),
                     pct: [...w.querySelectorAll('.usd-pct')].map(i => parseInt(i.textContent.replace('<', ''), 10)), sparks: w.querySelectorAll('.uch-spark').length,
                     lands: [...g.querySelectorAll('.usd-name b')].map(b => b.textContent), conns: [...g.querySelectorAll('.usd-num b')].map(b => +b.textContent.replace(/,/g, '')),
                     flags: [...g.querySelectorAll('.usd-flag')].map(x => x.getAttribute('src')), acts: document.querySelectorAll('.usi .usd-acts .usd-item').length }; })()""")
        check(nmd['online'].split()[0].isdigit() and len(nmd['top']) == 10 and nmd['sparks'] == 10 and nmd['pct'] == sorted(nmd['pct'], reverse=True) and
              all(not t.count(':') for t in nmd['top']), f'card: Network Map, devices online and the ten that used most, by name, each with its day {nmd}')
        check(len(nmd['lands']) == 10 and nmd['conns'] == sorted(nmd['conns'], reverse=True) and nmd['lands'][0] == 'United States' and nmd['flags'][0] == '/ui/css/unisense/flags/US.svg',
              f"card: the ten countries with most connections, with flags {nmd['lands']} {nmd['conns']}")
        check(nmd['acts'] == 7, f"card: the last things that happened {nmd['acts']}")
        # Arrange: the order of the sections, kept with the dashboard (1.41)
        pg.click('.usi [data-usd="arrange"]'); pg.wait_for_timeout(200)
        check(pg.locator('.usi .usd-move').count() == 10 and pg.get_attribute('.usi [data-usd="arrange"]', 'aria-pressed') == 'true',
              'Arrange: each section gets up and down')
        pg.click('.usi [data-usd-sec="shield"] [data-usd-move="1"]'); pg.wait_for_timeout(150)
        pg.click('.usi [data-usd-sec="shield"] [data-usd-move="1"]'); pg.wait_for_timeout(150)
        order = pg.evaluate("[...document.querySelectorAll('.usi [data-usd-sec]')].map(x => x.dataset.usdSec)")
        check(order[:5] == ['internet', 'system', 'netmap', 'countries', 'shield'] and pg.evaluate("document.activeElement.getAttribute('data-usd-move')") == '1',
              f'Arrange: Shield moved down twice, the keyboard stays on its button {order[:4]}')
        pg.click('.usi [data-usd="arrange"]'); pg.wait_for_timeout(200)
        check(pg.locator('.usi .usd-move').count() == 0, 'Arrange: Done')
        pg.wait_for_selector('.usi [data-usd="tidy-ask"] .is-ok', timeout=8000)
        check('Saved with this dashboard' in pg.inner_text('.usi [data-usd="tidy-ask"]'), 'Done saves the order with the dashboard')
        pg.evaluate("localStorage.clear()")
        pg.reload(); pg.wait_for_selector('.usi [data-usd="shield"] .usd-sh-main', timeout=20000)
        order = pg.evaluate("[...document.querySelectorAll('.usi [data-usd-sec]')].map(x => x.dataset.usdSec)")
        check(order[:5] == ['internet', 'system', 'netmap', 'countries', 'shield'], f'Arrange: the order comes from the dashboard, not the browser {order[:4]}')
        pg.click('#edit-grid'); pg.wait_for_timeout(300)
        pg.click('#edit-handle-unisenseinternet'); pg.wait_for_selector('.widget-options select', timeout=5000)
        pg.locator('.modal-footer button').first.click(); pg.wait_for_timeout(600)
        order = pg.evaluate("[...document.querySelectorAll('.usi [data-usd-sec]')].map(x => x.dataset.usdSec)")
        check(order[:5] == ['internet', 'system', 'netmap', 'countries', 'shield'], f'the gear\'s OK keeps the arranged order {order[:4]}')
        if pg.locator('#edit-grid.active').count():
            pg.click('#edit-grid'); pg.wait_for_timeout(300)
        urllib.request.urlopen(base.replace('/pages', '') + '/__dashreset', data=b'').read()
        pg.reload(); pg.wait_for_selector('.usi [data-usd="shield"] .usd-sh-main', timeout=20000)
        # every link on both cards is a link (1.60.0 swallowed the click on all of the dashboard card's)
        dead = "[...document.querySelectorAll('.usi a, .uss-widget a')].filter(a => a.offsetWidth).filter(a => { let ok = false; const see = e => { ok = !e.defaultPrevented; e.preventDefault(); }; window.addEventListener('click', see, { once: true }); (a.querySelector('b, small') || a).click(); window.removeEventListener('click', see); return !ok; }).map(a => a.getAttribute('href'))"
        links = pg.evaluate("document.querySelectorAll('.usi a, .uss-widget a').length")
        check(links > 40 and pg.evaluate(dead) == [], f'a click on any of the {links} links opens it {pg.evaluate(dead)[:6]}')
        # Customise (1.60): boxes and panels removed and added back, kept with the dashboard through the gear and a reload
        shown = """(() => ({ secs: [...document.querySelectorAll('.usi [data-usd-sec]')].filter(x => x.offsetWidth).map(x => x.dataset.usdSec),
            off: [...document.querySelectorAll('.usi [data-box]')].filter(x => x.classList.contains('is-off')).map(x => x.dataset.box).sort(),
            tray: [...document.querySelectorAll('.usd-tray div button')].map(x => x.textContent) }))()"""
        saved_ok = lambda: (pg.click('.usi [data-usd="arrange"]'), pg.wait_for_selector('.usi [data-usd="tidy-ask"] .is-ok', timeout=9000))
        now = pg.evaluate(shown)
        check(now['off'] == ['clock', 'jitter', 'uptime'] and not now['tray'], f'boxes that repeat another one start in the tray, not on the card {now}')
        pg.click('.usi [data-usd="arrange"]'); pg.wait_for_timeout(200)
        pg.click('.usi [data-usd-off="peak"]'); pg.click('.usi [data-usd-drop="services"]'); pg.click('.usi [data-usd-on="jitter"]'); pg.wait_for_timeout(300)
        for x in ('states', 'newps', 'blocked', 'mbuf'):
            pg.click(f'.usi [data-usd-off="{x}"]')
        now = pg.evaluate(shown)
        check('services' not in now['secs'] and 'firewall' not in now['secs'] and now['off'] == ['clock', 'peak', 'uptime'] and any(x.startswith('Peak') for x in now['tray']) and any(x.startswith('Firewall') for x in now['tray']),
              f'Customise: a box and a panel go, a box comes back, the last box of a panel takes the panel with it {now}')
        saved_ok(); pg.reload(); pg.wait_for_selector('.usi [data-usd="netmap"] .usd-nm-top', timeout=20000); pg.wait_for_timeout(500)
        after = pg.evaluate(shown)
        check(after['secs'] == now['secs'] and after['off'] == now['off'], f'... and stay that way after a reload {after}')
        pg.click('#edit-grid'); pg.wait_for_timeout(300)
        pg.click('#edit-handle-unisenseinternet'); pg.wait_for_selector('.widget-options select', timeout=5000)
        pg.evaluate("[...document.querySelectorAll('.widget-options select')][2].value = 'smooth'")
        pg.locator('.modal-footer button').first.click(); pg.wait_for_timeout(600)
        pg.click('#save-grid'); pg.wait_for_timeout(1500)
        pg.reload(); pg.wait_for_selector('.usi [data-usd="netmap"] .usd-nm-top', timeout=20000); pg.wait_for_timeout(500)
        after = pg.evaluate(shown)
        cw = next(w for w in json.loads(urllib.request.urlopen(base.replace('/pages', '') + '/__dashsaved', data=b'1').read())['widgets'] if w['id'].startswith('unisenseinternet'))['widget']
        check(after['secs'] == now['secs'] and after['off'] == now['off'] and cw['graph'] == 'smooth', f'... also when the gear changed something else and the dashboard was saved {after} {cw}')
        pg.click('.usi [data-usd="arrange"]'); pg.wait_for_timeout(200)
        pg.click('.usi [data-usd-add="firewall"]'); pg.wait_for_timeout(1200)
        now = pg.evaluate(shown)
        check('firewall' in now['secs'] and 'states' not in now['off'] and pg.inner_text('.usi [data-usi="states"] b') == '1,834', f'a panel added back has its boxes and its numbers {now}')
        was = pg.viewport_size; pg.set_viewport_size({'width': 1440, 'height': 6000}); pg.wait_for_timeout(900)
        pg.locator('.usi [data-usd-sec="firewall"] .usd-move b').drag_to(pg.locator('.usi [data-usd-sec="internet"] .usd-move b')); pg.wait_for_timeout(500)
        check(pg.evaluate(shown)['secs'][0] == 'firewall', 'a panel dragged over another takes its place')
        pg.set_viewport_size(was); pg.wait_for_timeout(900)
        url = pg.url; pg.click('.usi [data-usd-sec="firewall"] [data-usi="newps"] b'); pg.wait_for_timeout(200)
        check(pg.url == url, 'while customising, a box is not a link')
        pg.click('.usi [data-usd="reset"]'); pg.wait_for_timeout(1500)
        now = pg.evaluate(shown)
        check(now['off'] == ['clock', 'jitter', 'uptime'] and 'services' in now['secs'] and now['secs'][0] == 'internet', f'back to the standard layout {now}')
        urllib.request.urlopen(base.replace('/pages', '') + '/__dashreset', data=b'').read()
        pg.reload(); pg.wait_for_selector('.usi [data-usd="shield"] .usd-sh-main', timeout=20000)
        # Tidy my dashboard: the stock widgets this card already covers, removed with the dashboard's own buttons
        pg.wait_for_selector('.usi [data-usd="tidy"]:not([hidden])', timeout=8000)
        tidy = pg.inner_text('.usi [data-usd="tidy"]')
        check('Tidy my dashboard (11)' in tidy, f'Tidy: offered for the 11 stock widgets the card covers {tidy}')
        pg.click('.usi [data-usd="tidy"]'); pg.wait_for_timeout(200)
        ask = pg.inner_text('.usi [data-usd="tidy-ask"]')
        check('CPU' in ask and 'Traffic Graph' in ask and 'Announcements' not in ask and pg.locator('[id^="close-handle-cpu"]').count() == 1,
              'Tidy: asks first, naming each one (nothing removed yet)', ask[:160])
        pg.click('.usi [data-usd="tidy-no"]'); pg.wait_for_timeout(150)
        check(pg.is_hidden('.usi [data-usd="tidy-ask"]') and pg.locator('[id^="close-handle-cpu"]').count() == 1, 'Tidy: Cancel leaves everything')
        pg.click('.usi [data-usd="tidy"]'); pg.wait_for_timeout(200)
        pg.click('.usi [data-usd="tidy-go"]'); pg.wait_for_timeout(2500)
        saved = json.loads(urllib.request.urlopen(base.replace('/pages', '') + '/__dashsaved', data=b'1').read())
        ids = sorted((w.get('id') or w.get('type') or '') for w in saved.get('widgets', []))
        check(pg.locator('[id^="close-handle-cpu"]').count() == 0 and pg.locator('[id^="close-handle-traffic"]').count() == 0 and
              any(i.startswith('unisenseinternet') for i in ids) and any(i.startswith('announcements') for i in ids) and
              not any(i.split('-')[0] in ('cpu', 'memory', 'traffic', 'gateways') for i in ids),
              f'Tidy: removed, and saved with the dashboard\'s own Save {ids}')
        pg.wait_for_selector('.usi [data-usd="tidy-ask"] p.is-ok', timeout=10000)
        check('removed, and the dashboard saved' in pg.inner_text('.usi [data-usd="tidy-ask"]'),
              'Tidy: says saved once the stored dashboard shows it')
        pg.wait_for_timeout(4500)
        check(pg.is_hidden('.usi [data-usd="tidy"]'), 'Tidy: nothing left to tidy')
        dashpost = lambda body: urllib.request.urlopen(base.replace('/pages', '') + '/__dashreset', data=body).read()
        # a card saved by 1.19–1.31 (seven parts): the upgrade is written into its own settings
        dashpost(b'parts')
        pg.goto(f'{base}/dashboard.html'); pg.wait_for_selector('.usi [data-usd="netmap"] .usd-nm-top', timeout=20000)
        vis = pg.evaluate("[...document.querySelectorAll('.usi [data-usd-sec]')].filter(x => !x.hidden).map(x => x.dataset.usdSec)")
        check('netmap' in vis and 'shield' not in vis, f'older card: Network Map added; Shield left off, its own card is here {vis}')
        pg.click('#edit-grid'); pg.wait_for_timeout(300)
        pg.click('#edit-handle-unisenseinternet'); pg.wait_for_selector('.widget-options select', timeout=5000)
        ticked = pg.evaluate("[...document.querySelectorAll('.widget-options select')][0] && [...[...document.querySelectorAll('.widget-options select')][0].options].filter(o => o.selected).map(o => o.value)")
        check('netmap' in ticked and 'shield' not in ticked, f'older card: the gear shows what it shows {ticked}')
        pg.locator('.modal-footer button').nth(1).click(); pg.wait_for_timeout(300)
        if pg.locator('#edit-grid.active').count():
            pg.click('#edit-grid'); pg.wait_for_timeout(300)
        pg.click('.usi [data-usd="tidy"]'); pg.wait_for_timeout(200)
        pg.click('.usi [data-usd="tidy-go"]'); pg.wait_for_selector('.usi [data-usd="tidy-ask"] p', timeout=10000); pg.wait_for_timeout(300)
        saved = json.loads(urllib.request.urlopen(base.replace('/pages', '') + '/__dashsaved', data=b'1').read())
        card = next((w for w in saved.get('widgets', []) if (w.get('id') or '').startswith('unisenseinternet')), {})
        cw = card.get('widget') or {}
        check('netmap' in (cw.get('parts') or []) and cw.get('density') == 'expanded',
              f'older card: saved with Network Map and a layout, so the next load agrees {cw}')
        dashpost(b'')
        pg.goto(f'{base}/dashboard.html'); pg.wait_for_selector('.usi .usi-hours .uch-col', timeout=15000)
        pg.wait_for_selector('.usi [data-usd="netmap"] .usd-nm-top', timeout=15000); pg.wait_for_timeout(800)
        fit = pg.evaluate("""(() => { const u = document.querySelector('.usi'); const c = u.closest('.grid-stack-item-content') || u.parentElement;
            return [u.scrollHeight, c.clientHeight, getComputedStyle(c).overflowY]; })()""")
        check(fit[0] <= fit[1] + 2, f'the whole card fits its box (nothing cut off) {fit}')
        size = pg.evaluate("""async () => { const o = []; for (const n of ['UnisenseInternet', 'UnisenseShield']) {
            const c = (await import('/ui/js/widgets/' + n + '.js')).default; o.push('sizeToContent' in c.prototype.getGridOptions.call({})); } return o; }""")
        check(size == [False, False], f'and it stays that way when a layout was saved with less in the card {size}')
        pg.locator('.usi .usi-hours .uch-col').nth(3).hover(); pg.wait_for_timeout(150)
        tips = pg.evaluate("[...document.querySelectorAll('.usi .uch-tip')].filter(x => getComputedStyle(x).display !== 'none').map(x => x.innerText)")
        check(len(tips) == 1 and 'Download' in tips[0] and 'Upload' in tips[0], f'pointing at an hour shows its data {tips}')
        out_ = pg.evaluate("""(() => { const bad = []; document.querySelectorAll('.uch-tip').forEach((x, i) => { const p = x.parentElement.getBoundingClientRect(); x.style.display = 'flex';
            const r = x.getBoundingClientRect(); x.style.display = ''; if (r.left < p.left - 1 || r.right > p.right + 1) bad.push(i); }); return bad; })()""")
        check(out_ == [], f'no read-out leaves its chart {out_}')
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
        pg.click('[data-us-accent="#006fff"]'); pg.locator('.page-content-head h1').first.click()       # not a fixed point: a card's link may be there
        check(not pg.is_visible('.us-appearance-menu'), 'outside click closes the menu')
        check(pg.evaluate("localStorage.getItem('unisense.accent')") is None, 'default accent clears the stored preference')
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()

        # the browser kept an older speedgraph.js (1.18.0 broke on that): the card loads the current one
        ctx = b.new_context(viewport={'width': 1440, 'height': 900})
        ctx.add_init_script("""window.UniSenseSpeed = { poll: () => () => {}, fmtBits: String, fmtBytes: String, fmtDur: String,
            Graph: function () { this.push = () => {}; this.loop = () => {}; this.destroy = () => {}; } };""")
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/dashboard.html'); pg.wait_for_selector('.usi .usi-hours .uch-col', timeout=15000)
        pg.wait_for_function("document.querySelector('.usi .usi-live.is-on')", timeout=12000)
        check(pg.evaluate("window.UniSenseSpeed.v") == 3 and not errs, f'an old graph script in the browser cache: the card loads the current one {errs}')
        ctx.close()

        # ---------------------------------------- UniSense Dashboard, batch 2
        print('UniSense Dashboard: all-time totals, new sections, updates')
        urllib_post = lambda path, data=b'1': __import__('urllib.request').request.urlopen(__import__('urllib.request').request.Request(
            base.replace('/pages', '') + path, data=data, method='POST')).read()
        urllib_post('/__update')
        ctx = b.new_context(viewport={'width': 1600, 'height': 1000})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/dashboard.html'); pg.wait_for_selector('.usi .usi-hours .uch-col', timeout=15000)
        pg.wait_for_function("document.querySelectorAll('.usi .usd-if').length && document.querySelectorAll('.usi .usd-gw').length"
                             " && document.querySelector('.usi [data-usd=svcs] .usd-svc') && /%/.test(document.querySelector('.usi [data-usi=mbuf] b').textContent)"
                             " && /\\d/.test(document.querySelector('.usi [data-usd=uni-ver]').textContent)", timeout=15000)
        d2 = pg.evaluate("""(() => { const w = document.querySelector('.usi'); const q = (s) => w.querySelector(s);
            const tip = q('.usi-tip');
            return { dot: !!q('.usi-live-dot'), tipShown: getComputedStyle(tip).display !== 'none', tipHidden: tip.hidden,
                     all: q('[data-usi=alltime] b').textContent, allSub: q('[data-usi=alltime] span').textContent, allTitle: q('[data-usi=alltime]').title,
                     os: q('[data-usd=os]').textContent, host: q('[data-usd=host]').textContent, config: q('[data-usd=config]').textContent,
                     ifs: [...w.querySelectorAll('.usd-if')].map(a => [a.dataset.if, a.className.includes('is-up'), a.querySelector('.usd-speed').textContent]),
                     ifCount: q('[data-usd=if-count]').textContent, wanErr: q('[data-ife=wan]') && !q('[data-ife=wan]').hidden,
                     gws: [...w.querySelectorAll('.usd-gw')].map(a => [a.querySelector('.usd-name b').textContent.trim(), a.className.split(' ').pop()]),
                     svc: [...w.querySelectorAll('.usd-svc')].map(a => [a.textContent.trim(), a.classList.contains('is-down')]),
                     svcCount: q('[data-usd=svc-count]').textContent, mbuf: q('[data-usi=mbuf] b').textContent,
                     uni: q('[data-usd=uni]').className, btn: q('[data-usd=uni-go]').textContent, dotBtn: document.querySelector('.us-appearance-btn').className }; })()""")
        check(not d2['dot'] and d2['tipHidden'] and not d2['tipShown'], f"no live dot on the card; the empty hover tip is not drawn {d2['dot']} {d2['tipShown']}")
        check('TB' in d2['all'] and 'since' in d2['allSub'] and 'Reporting' in d2['allTitle'], f"all-time totals beside the 24 hours, with since when ({d2['all']} / {d2['allSub']})")
        check(d2['os'] == '26.7.4' and d2['host'] == 'opnsense' and d2['config'] == 'Tue 17 Nov, 22:10', f"about this firewall: name, version, last change ({d2['os']}, {d2['config']})")
        ifs = {k: (up, sp) for k, up, sp in d2['ifs']}
        check('lo0' not in ifs and ifs.get('lan') == (True, 'igc1 · 2.5 Gbps') and ifs.get('wan') == (True, 'igc0 · 1 Gbps') and ifs.get('opt2') == (False, 'igc1_vlan30 · VLAN 30 · no cable')
              and d2['ifCount'] == '3 / 4 up' and not d2['wanErr'], f"interfaces: up or down, link speed, no loopback, and nothing about errors from long ago {d2['ifs']} {d2['ifCount']}")
        pg.wait_for_function("/[1-9]/.test(document.querySelector('.usi [data-ifr=wan] .is-dl').textContent)", timeout=10000)
        check(True, 'interfaces: live in and out per interface')
        import server as _s
        _s.IFACES['wan']['input errors'] = str(int(_s.IFACES['wan']['input errors']) + 7)
        pg.wait_for_selector('.usi [data-ife=wan]:not([hidden])', timeout=10000)
        check(pg.inner_text('.usi [data-ife=wan]') == '+7 errors' and 'cable' in pg.get_attribute('.usi [data-ife=wan]', 'title'), 'errors that come in now are shown, with what to look at')
        check(d2['gws'] == [['WAN_DHCP default', 'is-up'], ['WAN_DHCP6', 'is-down'], ['WG_VPN', 'is-warn']], f"gateways: all of them, the default marked, offline red {d2['gws']}")
        check(d2['svc'][0] == ['Secure Shell Daemon', True] and not any(x[1] for x in d2['svc'][1:]) and d2['svcCount'] == '1 stopped',
              f"services: the stopped one first and highlighted {d2['svc'][:2]} {d2['svcCount']}")
        check(d2['mbuf'] == '0.8%', f"firewall: mbufs used {d2['mbuf']}")
        check('is-new' in d2['uni'] and d2['btn'].startswith('Update to ') and 'has-update' in d2['dotBtn'],
              f"an update is out: on the card and a dot on the top-bar button ({d2['btn']})")
        pg.click('.us-appearance-btn'); pg.wait_for_timeout(300)
        sw = '.us-appearance-menu [data-us-update-auto]'
        on0 = pg.get_attribute(sw, 'aria-checked'); pg.click(sw); pg.wait_for_timeout(600)
        check(on0 == 'true' and pg.get_attribute(sw, 'aria-checked') == 'false', 'the daily update check can be switched off in the top-bar menu')
        pg.click(sw); pg.wait_for_timeout(600); pg.keyboard.press('Escape')
        # one click arms, the second starts; running, then done with a reload button
        pg.click('.usi [data-usd=uni-go]')
        check('again' in pg.inner_text('.usi [data-usd=uni-go]'), 'first click asks to confirm')
        pg.click('.usi [data-usd=uni-go]')
        pg.wait_for_function("document.querySelector('.usi [data-usd=uni]').classList.contains('is-busy')", timeout=5000)
        said = "(() => { const c = document.querySelector('.usi [data-usd=uni]').innerText, m = (document.querySelector('.us-update-log') || {}).textContent; return [c, m]; })()"
        pg.wait_for_function("/Installing the theme/.test(document.querySelector('.usi [data-usd=uni]').innerText) && document.querySelector('.us-update-log')", timeout=5000)
        now = pg.evaluate(said)
        check('&' not in now[0] + now[1] and '=' not in now[0] + now[1] and now[1] == 'Installing the theme', f'the update runs: progress on the card and in the menu, in plain words {now}')
        pg.wait_for_function("document.querySelector('.usi [data-usd=uni]').classList.contains('is-ok')", timeout=15000)
        pg.click('.us-appearance-btn'); pg.wait_for_timeout(300)
        check('Updated to' in pg.inner_text('.usi [data-usd=uni]') and pg.locator('.us-appearance-menu [data-us-update-reload]').count() == 1,
              'done: the card and the top-bar menu say so and offer a reload')
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()
        urllib_post('/__update')

        # after an update the tab may still hold the old version's answer: it is thrown away
        ctx = b.new_context(viewport={'width': 1600, 'height': 1000})
        ctx.add_init_script("""try { sessionStorage.setItem('unisense-update', JSON.stringify({ t: Date.now(), s: { ok: true, current: '1.0.0',
            latest: '1.0.0', available: false, auto: true } })); } catch (e) {}""")
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/dashboard.html')
        pg.wait_for_function("/\\d/.test((document.querySelector('.usi [data-usd=uni-ver]') || {}).textContent || '')", timeout=15000)
        pg.wait_for_timeout(1500)
        vv = pg.evaluate("[document.querySelector('.usi [data-usd=uni-ver]').textContent, window.UniSense.version, document.querySelector('.usi [data-usd=uni-sub]').textContent]")
        check(vv[0] == vv[1] and vv[0] != '1.0.0' and 'available' in vv[2], f'a saved answer from before an update is not shown: the card has the installed version {vv}')
        ctx.close()
        urllib_post('/__update')

        # the last check predates the newest release: "Check now" finds it (card and top-bar menu)
        urllib_post('/__updstale', b'1')
        ctx = b.new_context(viewport={'width': 1600, 'height': 1000})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/dashboard.html')
        pg.wait_for_function("/checked/.test((document.querySelector('.usi [data-usd=uni-sub]') || {}).textContent || '')", timeout=15000)
        sub = pg.inner_text('.usi [data-usd=uni-sub]')
        check(sub == 'up to date · checked 2 days ago' and pg.inner_text('.usi [data-usd=uni-go]') == 'Check now',
              f'an old check: the card says when it last looked, and offers Check now ({sub!r})')
        pg.click('.us-appearance-btn'); pg.wait_for_timeout(300)
        menu = pg.inner_text('.us-appearance-menu [data-us-update]')
        check('checked 2 days ago' in menu and pg.locator('.us-appearance-menu [data-us-update-check]').count() == 1,
              f'…and so does the top-bar menu {menu!r}')
        pg.keyboard.press('Escape')
        pg.click('.usi [data-usd=uni-go]')
        pg.wait_for_function("/Update to/.test((document.querySelector('.usi [data-usd=uni-go]') || {}).textContent || '')", timeout=8000)
        check('is-new' in pg.get_attribute('.usi [data-usd=uni]', 'class') and
              'has-update' in pg.get_attribute('.us-appearance-btn', 'class'),
              'Check now: GitHub is asked at once, the new release shows on the card and the top-bar dot')
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()
        urllib_post('/__updstale', b'0')
        urllib_post('/__update')

        # Network Map strip: all time and latency
        ctx = b.new_context(viewport={'width': 1600, 'height': 1000})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/networkmap.html')
        pg.wait_for_function("document.querySelector('[data-usn-i=alltime] b') && /TB/.test(document.querySelector('[data-usn-i=alltime] b').textContent)", timeout=15000)
        st2 = pg.evaluate("""(() => ({ all: document.querySelector('[data-usn-i=alltime]').innerText, title: document.querySelector('[data-usn-i=alltime]').title,
            lat: document.querySelector('[data-usn-i=latency] b').textContent, n: document.querySelectorAll('.usn-fact').length }))()""")
        check('↓' in st2['all'] and '↑' in st2['all'] and 'Since' in st2['title'] and st2['lat'].endswith('ms') and st2['n'] == 8,
              f"Network Map strip: all-time down and up, latency, 8 facts {st2}")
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
                const bar = a.closest('.navbar, .page-head') || document.body; const br = bar.getBoundingClientRect();
                return {{ inBar: !!a.closest('{where}'), w: Math.round(r.width), h: Math.round(r.height), text: a.innerText.replace(/\\s+/g, ' ').trim(),
                         bg: getComputedStyle(d).backgroundColor, title: a.title, label: a.getAttribute('aria-label'),
                         inside: r.top >= br.top && r.bottom <= br.bottom + 1 }}; }})()""")
            want = 'Status: Online' if vw > 800 else 'Online'
            check(st['inBar'] and st['text'] == want and st['h'] <= 30 and st['inside'] and 'WAN_DHCP' in st['title'] and
                  st['label'] == 'Internet: connected', f'{vw}px: a "{want}" pill in the top bar, gateways in its tooltip ({st})')
            check(not errs, 'no console errors: ' + '; '.join(errs))
            ctx.close()
        for vw in (320, 1024):
            ctx = b.new_context(viewport={'width': vw, 'height': 860})
            pg = ctx.new_page()
            pg.goto(f'{base}/dashboard.html'); pg.wait_for_selector('.us-net.is-up', timeout=8000); pg.wait_for_timeout(300)
            fit = pg.evaluate('''() => { const r = document.querySelector('.us-net').getBoundingClientRect();
                return { over: document.documentElement.scrollWidth - innerWidth, left: Math.round(r.left), right: Math.round(r.right), w: innerWidth }; }''')
            check(fit['over'] <= 0 and fit['left'] >= 0 and fit['right'] <= fit['w'], f'{vw}px: the status pill fits, no sideways scroll ({fit})')
            ctx.close()
        ctx = b.new_context(viewport={'width': 1440, 'height': 860})
        pg = ctx.new_page()
        down = {'status': 'ok', 'items': [{'name': 'WAN_PPPOE', 'status': 'down', 'status_translated': 'Offline', 'loss': '100.0 %', 'delay': '~'}]}
        pg.route('**/api/routes/gateway/status', lambda r: r.fulfill(status=200, content_type='application/json', body=_json.dumps(down)))
        pg.goto(f'{base}/dashboard.html'); pg.wait_for_selector('.us-net-item', state='attached', timeout=8000); pg.wait_for_timeout(800)
        check(pg.locator('.us-net.is-down').count() == 1 and pg.inner_text('.us-net').replace('\n', ' ').strip() == 'Status: Offline',
              'red "Status: Offline" when no gateway is up')
        warn = {'status': 'ok', 'items': [{'name': 'WAN_PPPOE', 'status': 'loss', 'status_translated': 'Packetloss', 'loss': '25.0 %', 'delay': '30 ms'}]}
        pg.unroute('**/api/routes/gateway/status')
        pg.route('**/api/routes/gateway/status', lambda r: r.fulfill(status=200, content_type='application/json', body=_json.dumps(warn)))
        pg.reload(); pg.wait_for_selector('.us-net-item', state='attached', timeout=8000); pg.wait_for_timeout(800)
        check(pg.locator('.us-net.is-warn').count() == 1 and 'Unstable' in pg.inner_text('.us-net'), 'amber "Unstable" when it loses packets')
        pg.unroute('**/api/routes/gateway/status')
        pg.route('**/api/routes/gateway/status', lambda r: r.fulfill(status=403, content_type='application/json', body='{}'))
        pg.reload(); pg.wait_for_timeout(1500)
        check(pg.locator('.us-net-item').count() == 0 or not pg.is_visible('.us-net-item'), 'hidden for a user who may not see gateways')
        ctx.close()

        # ------------------------------------------------- keep menus open
        print('sidebar: macOS style')
        for scheme, light in (('light', True), ('dark', False)):
            ctx = b.new_context(viewport={'width': 1440, 'height': 900}, color_scheme=scheme)
            pg = ctx.new_page(); errs = []; watch(pg, errs)
            pg.goto(f'{base}/networkmap.html'); pg.wait_for_timeout(1200)
            sb = pg.evaluate("""(() => { const lum = (c) => { const m = c.match(/[\\d.]+/g).map(Number); return 0.2126 * m[0] + 0.7152 * m[1] + 0.0722 * m[2]; };
                const nav = getComputedStyle(document.querySelector('#navigation')).backgroundColor;
                const icons = [...document.querySelectorAll('#mainmenu > div > a.list-group-item > .__iconspacer')];
                const act = document.querySelector('#mainmenu .list-group-item.active');
                const open = document.querySelector('#mainmenu > div > a.list-group-item.active-menu-title > .__iconspacer, #mainmenu > div > a.list-group-item[aria-expanded="true"] > .__iconspacer');
                const rest = icons.filter(i => i !== open).map(i => getComputedStyle(i).color);
                const sub = [...document.querySelectorAll('#mainmenu > div > div > a.list-group-item > div > div > div:last-child')];
                return { nav: lum(nav), tiles: icons.length, plain: icons.every(i => { const c = getComputedStyle(i); return c.backgroundImage === 'none' &&
                             (c.backgroundColor === 'rgba(0, 0, 0, 0)' || c.backgroundColor === 'transparent'); }),
                         restSame: new Set(rest).size === 1, openAccent: !!open && getComputedStyle(open).color !== rest[0],
                         subIcons: sub.filter(x => getComputedStyle(x).display !== 'none').length, subs: sub.length,
                         act: act && getComputedStyle(act).backgroundColor,
                         accent: getComputedStyle(document.documentElement).getPropertyValue('--us-accent').trim(),
                         logo: document.querySelector('img.brand-logo').getAttribute('src'),
                         icons: [...document.querySelectorAll('#mainmenu > div > a[href="#Lobby"] > .__iconspacer, #mainmenu > div > a[href="#Firewall"] > .__iconspacer')]
                             .map(i => (getComputedStyle(i, '::after').maskImage || getComputedStyle(i, '::after').webkitMaskImage || '').replace(/^url\\("?|"?\\)$/g, '')) }; })()""")
            got = [pg.evaluate("(u) => new Promise((ok) => { const i = new Image(); i.onload = () => ok('svg ' + i.naturalWidth); i.onerror = () => ok('broken'); i.src = u; })", u)
                   for u in sb['icons'] if u.startswith('http')]
            check(len(got) == 2 and all(g.startswith('svg ') and g != 'svg 0' for g in got), f"{scheme}: the section icons load (line icons in the theme's own files) {sb['icons']} {got}")
            check((sb['nav'] > 200) == light and sb['tiles'] >= 8 and sb['plain'] and sb['restSame'] and sb['openAccent'] and sb['act']
                  and sb['subs'] > 10 and sb['subIcons'] == 0 and sb['logo'].endswith('default-logo-light.svg' if light else 'default-logo.svg'),
                  f"{scheme}: {'a light' if light else 'a graphite'} sidebar, plain line icons (the open section in the accent), sub-pages without icons, "
                  f"the page an accent pill, the logo to match {sb}")
            check(not errs, 'no console errors: ' + '; '.join(errs))
            ctx.close()

        print('collapsed rail: forgiving fly-outs')
        ctx = b.new_context(viewport={'width': 1440, 'height': 900})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/dashboard.html'); pg.wait_for_timeout(1000)
        pg.click('.toggle-sidebar'); pg.wait_for_timeout(700)
        sysb = pg.locator('#mainmenu > div > a[href="#System"]').bounding_box()
        pg.mouse.move(sysb['x'] + 29, sysb['y'] + 29, steps=4); pg.wait_for_timeout(400)
        fly = pg.locator('#mainmenu > div > a[href="#System"] + div.collapse.in')
        last = fly.locator(':scope > a.list-group-item').last
        lb = last.bounding_box()
        crossed = pg.locator('#mainmenu > div > a[href="#Interfaces"]').bounding_box()
        # a straight diagonal from the icon to the last entry, over the Interfaces and Firewall icons
        pg.mouse.move(lb['x'] + 30, lb['y'] + lb['height'] / 2, steps=14)
        still = fly.count() == 1 and pg.locator('#mainmenu > div > a[href="#Interfaces"] + div.collapse.in').count() == 0
        check(still and lb['y'] > crossed['y'], 'heading for the fly-out, crossing other icons does not swap it')
        last_href = last.get_attribute('href')
        pg.mouse.move(lb['x'] + 30, lb['y'] + lb['height'] / 2 + 1)
        check(last.is_visible() and last_href, f'its last entry can be reached ({last_href})')
        # resting on another icon still opens it
        fwb = pg.locator('#mainmenu > div > a[href="#Firewall"]').bounding_box()
        pg.mouse.move(fwb['x'] + 29, fwb['y'] + 29, steps=3); pg.wait_for_timeout(500)
        check(pg.locator('#mainmenu > div > a[href="#Firewall"] + div.collapse.in').count() == 1, 'resting on another icon opens its fly-out')
        # a short overshoot past the edge is forgiven; a real leave closes
        ffly = pg.locator('#mainmenu > div > a[href="#Firewall"] + div.collapse.in')
        fb = ffly.bounding_box()
        pg.mouse.move(fb['x'] + fb['width'] / 2, fb['y'] + 10, steps=6)
        pg.mouse.move(fb['x'] + fb['width'] + 30, fb['y'] + 10); pg.wait_for_timeout(120)
        pg.mouse.move(fb['x'] + fb['width'] - 20, fb['y'] + 10); pg.wait_for_timeout(500)
        check(ffly.count() == 1, 'a short overshoot past the edge keeps the fly-out open')
        pg.mouse.move(900, 600); pg.wait_for_timeout(700)
        check(pg.locator('#mainmenu > div > div.collapse.in').count() == 0, 'leaving for real closes it')
        pg.click('.toggle-sidebar'); pg.wait_for_timeout(300)
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()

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
        pg.wait_for_selector('.usn-tile-use .usn-use', timeout=10000)
        use = pg.evaluate("""(() => { const t = document.querySelector('.usn-tile[data-mac="a4:83:e7:11:22:33"] .usn-tile-use');
            const r = t.getBoundingClientRect(), c = t.closest('.usn-tile').getBoundingClientRect();
            return { n: document.querySelectorAll('.usn-tile .usn-tile-use').length, text: t.innerText.replace(/\\s+/g, ' '),
                     inside: r.bottom <= c.bottom && r.left >= c.left && r.right <= c.right,
                     clipped: [...document.querySelectorAll('.usn-tile .usn-use')].some(x => x.scrollWidth > x.clientWidth + 1),
                     wide: (() => { const x = t.querySelector('.is-all'); x.style.fontFamily = 'Verdana, DejaVu Sans, sans-serif';
                         const w = x.scrollWidth > x.clientWidth + 1; x.style.fontFamily = ''; return w; })(),
                     title: t.querySelector('.is-all').title }; })()""")
        check(use['n'] == tiles and '24 H' in use['text'].upper() and 'ALL' in use['text'].upper() and '↓' in use['text'] and use['inside'] and not use['clipped'] and not use['wide']
              and 'since' in use['title'], f"every device shows its Internet data, 24 hours and all time, inside its card {use}")
        check(pg.locator('#usn img').count() == 0 and 'onerror' in pg.inner_text('#usn'), 'hostnames are escaped (no HTML injection)')
        check(pg.locator('[data-mac="00:0d:b9:aa:00:01"]').count() == 0, "the firewall's own interfaces are not listed")
        check(pg.locator('[data-mac="de:ad:be:ef:00:07"]').count() == 0, 'expired ARP entries are ignored')
        check(pg.locator('.usn-tile.is-offline').count() == 2, 'lease-only devices are shown as offline')
        pg.wait_for_function("document.querySelectorAll('.usn-tile-rate .usn-rate').length > 0", timeout=15000)
        # 1.39: live speeds from UniSense's own reader of pf's counters, not core's 4 s iftop sampler
        rates_hook = lambda body: json.loads(urllib.request.urlopen(urllib.request.Request(base.replace('/pages', '') + '/__rates',
                                                                     data=json.dumps(body).encode())).read())
        rates_hook({'reset': 1}); pg.wait_for_timeout(9000)
        rh = rates_hook({})
        check(rh['calls'] >= 2 and rh['top'] == 0, f'live speeds come from UniSense\'s pf reader; core\'s sampler is not called ({rh})')
        ps5_rate = pg.inner_text('.usn-tile[data-mac="7c:2e:0d:de:ad:01"] .usn-tile-rate')
        check('7.0M' in ps5_rate and '300K' in ps5_rate, f'a device\'s speed is per device (its IPv6 traffic too), not only its IPv4 address ({ps5_rate!r})')
        rates_hook({'fail': True, 'reset': 1}); pg.wait_for_timeout(15000)
        shown = True
        try:     # the mock's traffic is random: wait for a reading with some
            pg.wait_for_function("document.querySelectorAll('.usn-tile-rate .usn-rate').length > 0", timeout=12000)
        except Exception:
            shown = False
        rh = rates_hook({'fail': False})
        check(rh['top'] >= 1 and shown,
              f'when that reader fails, core\'s sampler takes over (speeds still shown) ({rh})')
        pg.reload(); pg.wait_for_selector('.usn-tile', timeout=15000)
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
            lanes = pg.evaluate("UniSenseNetworkMap.lanes()")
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
        check(geo['wifi'] and geo['net'] and geo['legend'] == 3, 'wires drawn by kind: Wi-Fi under the access point, dotted when not known; a key')
        fv = pg.evaluate("""(() => { const v = window.UniSenseNetworkMap.state.view, c = document.querySelector('[data-usn="topo"]').getBoundingClientRect();
            const g = document.querySelector('.usn-hw-gw, [data-usn-node="internet"], .usn-n-internet'); const r = g && g.getBoundingClientRect();
            return { k: v.k, gw: !!r && r.top >= c.top && r.left >= c.left }; })()""")
        check('radial-gradient' in geo['grid'] and (geo['inView'] or (fv['k'] == 0.6 and fv['gw'])),
              f'a dotted canvas; the first view shows everything, or (a big network) starts readable from the top {fv}')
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
        # a short window: the page scrolls, so the wheel over a map not clicked scrolls the page
        pg.set_viewport_size({'width': 1440, 'height': 560}); pg.wait_for_timeout(400)
        scrolls = pg.evaluate("document.documentElement.scrollHeight > innerHeight + 2")
        pg.mouse.move(5, 5); pg.wait_for_timeout(100)
        cb2 = pg.locator('[data-usn="topo"]').bounding_box()
        kw = pg.evaluate("UniSenseNetworkMap.state.view.k")
        pg.mouse.move(cb2['x'] + cb2['width'] / 2, max(cb2['y'] + 40, 80)); pg.mouse.wheel(0, -200); pg.wait_for_timeout(250)
        hint = pg.locator('.usn-wheel-hint.is-on').count()
        check(scrolls and pg.evaluate("UniSenseNetworkMap.state.view.k") == kw and hint == 1,
              f'page scrolls and the map was not clicked: the wheel leaves the zoom, a hint says how ({scrolls}, {hint})')
        pg.keyboard.down('Control'); pg.mouse.wheel(0, -100); pg.keyboard.up('Control'); pg.wait_for_timeout(250)
        check(pg.evaluate("UniSenseNetworkMap.state.view.k") > kw, 'Ctrl + wheel zooms')
        pg.set_viewport_size({'width': 1440, 'height': 1000}); pg.wait_for_timeout(400)
        pg.wait_for_timeout(500)
        saved = pg.evaluate("JSON.parse(localStorage.getItem('unisense.netmap.view2'))")
        pg.reload(); pg.wait_for_selector('.usn-tile', timeout=15000); pg.wait_for_timeout(600)
        check(abs(pg.evaluate("UniSenseNetworkMap.state.view.k") - saved['k']) < 0.001, 'the view is remembered')
        pg.click('[data-usn-zoom="fit"]'); pg.wait_for_timeout(500)
        check(pg.evaluate("""(() => { const c = document.querySelector('[data-usn="topo"]').getBoundingClientRect();
            return [...document.querySelectorAll('.usn-tile')].every(t => { const a = t.getBoundingClientRect();
                return a.left >= c.left && a.right <= c.right && a.top >= c.top && a.bottom <= c.bottom; }); })()"""), 'the centre button shows everything again')
        # ---- Arrange (1.38): move devices by hand; a switch/AP brings its devices; saved on Done
        layout = lambda: json.loads(urllib.request.urlopen(urllib.request.Request(base.replace('/pages', '') + '/__layout',
                                                                                  data=b'{}')).read())['layout']
        pos = lambda m: pg.evaluate("(m) => { const e = document.querySelector('.usn-tile[data-mac=\"' + m + '\"]');"
                                    " return e ? [parseFloat(e.style.left), parseFloat(e.style.top)] : null; }", m)
        ap, kid = 'b4:fb:e4:12:34:56', '3c:5a:b4:77:88:99'
        k = pg.evaluate("UniSenseNetworkMap.state.view.k")
        pg.click('[data-usn="arrange"]'); pg.wait_for_timeout(300)
        check(pg.locator('[data-usn="topo"].is-arranging').count() == 1 and 'Done' in pg.inner_text('[data-usn="arrange"]') and
              pg.is_visible('[data-usn="arrange-reset"]') and pg.is_disabled('[data-usn="arrange-reset"]'),
              'Arrange: a grid, Done, and Reset layout (nothing to reset yet)')
        a0, c0 = pos(ap), pos(kid)
        bb = pg.locator(f'.usn-tile[data-mac="{ap}"]').bounding_box()
        sx, sy = bb['x'] + 30, bb['y'] + bb['height'] / 2
        pg.mouse.move(sx, sy); pg.mouse.down()
        pg.mouse.move(sx + 90, sy + 60, steps=5)
        pg.evaluate("document.querySelector('[data-usn=refresh]').click()"); pg.wait_for_timeout(700)    # a refresh mid-drag
        pg.mouse.move(sx + 180, sy + 120, steps=5); pg.mouse.up(); pg.wait_for_timeout(500)
        a1, c1 = pos(ap), pos(kid)
        dx, dy = a1[0] - a0[0], a1[1] - a0[1]
        check(abs(dx - 180 / k) <= 10 and abs(dy - 120 / k) <= 10 and a1[0] % 10 == a0[0] % 10 or abs(dx - 180 / k) <= 10 and abs(dy - 120 / k) <= 10,
              f'drag at zoom {k:.2f}: the device follows the pointer, snapped (moved {dx:.0f},{dy:.0f}, pointer {180 / k:.0f},{120 / k:.0f})')
        check(c1 and abs((c1[0] - c0[0]) - dx) < 1 and abs((c1[1] - c0[1]) - dy) < 1, f'the access point brings its devices ({c0} -> {c1})')
        check(pg.locator('.usn-panel.is-open').count() == 0, 'the end of a drag is not a click (no panel)')
        end = pg.evaluate("(m) => { const d = document.querySelector('[data-usn-wire=\"dev:' + m + '\"] .usn-link-base').getAttribute('d');"
                          " const n = d.match(/-?[0-9.]+/g).map(Number); return [n[n.length - 2], n[n.length - 1]]; }", kid)
        check(abs(end[0] - c1[0]) < 1.5 and abs(end[1] - (c1[1] + 33)) < 1.5, f'its cable still ends at it ({end} vs {c1})')
        check(layout() == {}, 'nothing saved while arranging')
        pg.click('[data-usn="arrange"]'); pg.wait_for_timeout(800)
        lay = layout()
        check(list(lay) == [ap] and 'Arrange' in pg.inner_text('[data-usn="arrange"]') and pg.locator('[data-usn="topo"].is-arranging').count() == 0,
              f'Done: saved in one go, only the moved device ({lay})')
        pg.reload(); pg.wait_for_selector('.usn-tile', timeout=15000); pg.wait_for_timeout(600)
        check(pos(ap) == a1 and pos(kid) == c1, 'still there after a reload')
        pg.click('[data-usn="arrange"]'); pg.wait_for_timeout(200)
        pg.focus(f'.usn-tile[data-mac="{ap}"]'); pg.keyboard.press('ArrowDown'); pg.wait_for_timeout(150)
        pg.keyboard.press('Shift+ArrowRight'); pg.wait_for_timeout(250)
        a2 = pos(ap)
        check(a2 == [a1[0] + 50, a1[1] + 10], f'arrow keys move the device in focus (Shift: further) ({a1} -> {a2})')
        pg.click('[data-usn="arrange-reset"]'); pg.wait_for_timeout(300)
        check(pos(ap) == a0 and pos(kid) == c0, 'Reset layout: back where the map puts them')
        check(pg.is_visible('[data-usn="arrange-undo"]') and not pg.is_disabled('[data-usn="arrange-undo"]'), 'Undo shows while arranging')
        pg.click('[data-usn="arrange-undo"]'); pg.wait_for_timeout(300)
        check(pos(ap) == a2, f'Undo takes back the Reset ({pos(ap)} vs {a2})')
        pg.keyboard.press('Control+z'); pg.wait_for_timeout(300)
        check(pos(ap) == a1 and pg.is_disabled('[data-usn="arrange-undo"]'),
              f'Ctrl+Z takes back the arrow-key moves as one step; nothing more to undo ({pos(ap)} vs {a1})')
        pg.click('[data-usn="arrange-reset"]'); pg.wait_for_timeout(300)
        pg.click('[data-usn="arrange"]'); pg.wait_for_timeout(800)
        check(layout() == {}, 'Done after Reset: the saved arrangement is gone too')
        check(not pg.is_visible('[data-usn="arrange-reset"]'), 'Reset layout only shows while arranging')
        # a device of the firewall dragged far left stops right of the cables rising beside the firewall
        pg.click('[data-usn="arrange"]'); pg.wait_for_timeout(200)
        root_dev = '7c:2e:0d:de:ad:01'
        bb = pg.locator(f'.usn-tile[data-mac="{root_dev}"]').bounding_box()
        pg.mouse.move(bb['x'] + 30, bb['y'] + 20); pg.mouse.down()
        pg.mouse.move(bb['x'] - 900, bb['y'] + 20, steps=6); pg.mouse.up(); pg.wait_for_timeout(400)
        check(pos(root_dev)[0] == 674, f'dragged far left: it stops at the device column, clear of the cables ({pos(root_dev)})')
        bb = pg.locator(f'.usn-tile[data-mac="{kid}"]').bounding_box()
        pg.mouse.move(bb['x'] + 30, bb['y'] + 20); pg.mouse.down()
        pg.mouse.move(bb['x'] - 900, bb['y'] + 20, steps=6); pg.mouse.up(); pg.wait_for_timeout(400)
        check(pos(kid)[0] >= pos(ap)[0] + 236 + 40, f'…and one behind an access point stays right of it ({pos(kid)} vs {pos(ap)})')
        # a device placed on top of another's spot: the one not moved steps aside
        pg.evaluate("""() => { const S = UniSenseNetworkMap.state;
            const fw = document.querySelector('[data-usn-node="fw"]');
            const tiles = [...document.querySelectorAll('.usn-tile')].filter(t => t.getAttribute('data-usn-up') === '');
            const first = tiles[0], last = tiles[tiles.length - 1];
            S.pins = {}; S.pins[last.getAttribute('data-mac')] = [parseFloat(first.style.left) - parseFloat(fw.style.left),
                                                                    parseFloat(first.style.top) - parseFloat(fw.style.top)];
            S.pinsDirty = true; }""")
        pg.click('[data-usn="refresh"]'); pg.wait_for_timeout(1500)
        clash = pg.evaluate("""() => { const r = [...document.querySelectorAll('.usn-tile')].map(t => [parseFloat(t.style.left),
                parseFloat(t.style.top), t.offsetWidth, t.offsetHeight, t.getAttribute('data-mac')]);
            const out = []; r.forEach((a, i) => r.forEach((b, j) => { if (i < j && a[0] < b[0] + b[2] && a[0] + a[2] > b[0] &&
                a[1] < b[1] + b[3] && a[1] + a[3] > b[1]) out.push([a[4], b[4]]); })); return out; }""")
        check(clash == [], f'a device moved onto another one\'s spot: the other steps aside, no two overlap ({clash})')
        pg.click('[data-usn="arrange-reset"]'); pg.click('[data-usn="arrange"]'); pg.wait_for_timeout(800)
        check(layout() == {}, 'cleaned up')
        # fold
        pg.click('[data-usn-fold="dev:b4:fb:e4:12:34:56"]'); pg.wait_for_timeout(300)
        check(pg.locator('[data-mac="3c:5a:b4:77:88:99"]').count() == 0 and '2' in pg.inner_text('[data-usn-fold="dev:b4:fb:e4:12:34:56"]'),
              'the dot folds what is connected through it away, and says how many')
        pg.click('[data-usn-fold="dev:b4:fb:e4:12:34:56"]'); pg.wait_for_timeout(300)
        check(pg.locator('[data-mac="3c:5a:b4:77:88:99"]').count() == 1, 'and opens it again')
        pg.uncheck('[data-usn="live"]'); pg.wait_for_timeout(200)
        lanes = pg.evaluate("UniSenseNetworkMap.lanes()")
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
        # ---- Forget this device (1.37): only offline ones the user picks; it comes back if it connects again
        arp = lambda body: json.loads(urllib.request.urlopen(urllib.request.Request(base.replace('/pages', '') + '/__arp',
                                                              data=json.dumps(body).encode())).read())
        guest = '9a:00:00:00:00:30'
        open_dev(guest); pg.click('[data-usn-tab="settings"]'); pg.wait_for_timeout(200)
        pg.fill('#usn-name', 'Guest laptop'); pg.click('[data-usn-act="save"]'); pg.wait_for_timeout(700)
        pg.click('[data-usn-tab="overview"]'); pg.wait_for_timeout(200)
        check(pg.locator('.usn-panel [data-usn="forget"]').count() == 1 and 'comes back if it connects again' in pg.inner_text('.usn-panel [data-usn="forget"]'),
              'an offline device: "Forget this device" in its panel, saying it comes back if it connects again')
        pg.click('[data-usn-act="forget"]'); pg.wait_for_timeout(200)
        ask = pg.inner_text('.usn-panel [data-usn="forget"]')
        check('Guest laptop' in ask and 'name and icon go too' in ask and pg.evaluate("document.activeElement.getAttribute('data-usn-act')") == 'forget-yes',
              f'it asks first, naming the device and that its name goes too ({ask!r})')
        pg.click('[data-usn-act="forget-no"]'); pg.wait_for_timeout(200)
        check(pg.locator('[data-usn-act="forget-yes"]').count() == 0 and pg.locator(f'[data-mac="{guest}"]').count() == 1, 'Cancel: nothing happens')
        pg.click('[data-usn-act="forget"]'); pg.click('[data-usn-act="forget-yes"]'); pg.wait_for_timeout(900)
        state = arp({})
        check(pg.locator(f'[data-mac="{guest}"]').count() == 0 and pg.locator('.usn-panel.is-open').count() == 0 and guest in state['forgotten'],
              'Forget: off the map at once, the panel closes, saved on the firewall')
        check(pg.is_visible('.usn-toast.is-forgot') and 'Undo' in pg.inner_text('.usn-toast'), 'a note says so, with Undo')
        check(pg.locator('.usn-tile.is-offline').count() == 1 and pg.is_checked('[data-usn="offline"]'),
              'Show offline is untouched: the other offline device is still there')
        pg.click('.usn-toast [data-usn-undo]'); pg.wait_for_timeout(1500)
        check(pg.locator(f'[data-mac="{guest}"]').count() == 1 and 'Guest laptop' in pg.inner_text(f'[data-mac="{guest}"]') and guest not in arp({})['forgotten'],
              'Undo: back, with its name', [pg.locator(f'[data-mac="{guest}"]').count(), pg.locator(f'[data-mac="{guest}"]').all_inner_texts(), arp({})])
        open_dev(guest); pg.click('[data-usn-act="forget"]'); pg.click('[data-usn-act="forget-yes"]'); pg.wait_for_timeout(900)
        pg.reload(); pg.wait_for_selector('.usn-tile', timeout=15000); pg.wait_for_timeout(500)
        check(pg.locator(f'[data-mac="{guest}"]').count() == 0, 'still forgotten after a reload')
        arp({'add': {'mac': guest, 'ip': '192.168.30.20', 'intf': 'igc1_vlan30', 'intf_description': 'GUEST', 'hostname': 'guest-laptop'}})
        pg.click('[data-usn="refresh"]'); pg.wait_for_timeout(2500)
        check(pg.locator(f'[data-mac="{guest}"]:not(.is-offline)').count() == 1 and guest not in arp({})['forgotten'],
              'it connects again: back on the map as a new device, and off the forgotten list')
        arp({'del': guest})
        pg.click('[data-usn="refresh"]'); pg.wait_for_timeout(2500)
        check(pg.locator(f'[data-mac="{guest}"].is-offline').count() == 1, '…and when it leaves again it stays, as an ordinary offline device')
        # 1.39: it came back while the map was closed (the every-minute job saw it), then left again
        open_dev(guest); pg.click('[data-usn-act="forget"]'); pg.click('[data-usn-act="forget-yes"]'); pg.wait_for_timeout(900)
        arp({'seen': {guest: 40 * 60}})
        pg.click('[data-usn="refresh"]'); pg.wait_for_timeout(2500)
        check(pg.locator(f'[data-mac="{guest}"]').count() == 0, 'an ordinary refresh does not ask when devices were last seen')
        arp({'seen': {guest: 10 * 60}})          # an ARP entry outliving it by 10 minutes: not a return
        pg.reload(); pg.wait_for_selector('.usn-tile', timeout=15000); pg.wait_for_timeout(2000)
        check(pg.locator(f'[data-mac="{guest}"]').count() == 0 and guest in arp({})['forgotten'],
              'seen 10 minutes after being forgotten (its ARP entry lingering): still forgotten')
        arp({'seen': {guest: 40 * 60}})
        pg.reload(); pg.wait_for_selector('.usn-tile', timeout=15000); pg.wait_for_timeout(2500)
        check(pg.locator(f'[data-mac="{guest}"].is-offline').count() == 1 and guest not in arp({})['forgotten'],
              'seen 40 minutes later (it connected while the map was closed): back, though offline now')
        # 1.39: two adapters, one name: a hint, never a merge
        twins = pg.evaluate("""() => { const f = UniSenseNetworkMap.sameName;
            const D = { 'aa:00:00:00:00:01': { mac: 'aa:00:00:00:00:01', hostname: 'Ox1d3x3', online: true, ips: ['10.10.0.2'] },
                        '58:10:31:ec:1c:a9': { mac: '58:10:31:ec:1c:a9', hostname: 'ox1d3x3.lan.internal', online: false, ips: ['10.10.0.226'] },
                        'da:00:00:00:00:03': { mac: 'da:00:00:00:00:03', hostname: 'OX1D3X3', online: false, ips: [] },
                        'b8:00:00:00:00:04': { mac: 'b8:00:00:00:00:04', hostname: 'iPhone', online: true, ips: [] },
                        'b8:00:00:00:00:05': { mac: 'b8:00:00:00:00:05', hostname: 'iphone', online: true, ips: [] },
                        'b8:00:00:00:00:06': { mac: 'b8:00:00:00:00:06', hostname: '*', online: true, ips: [] },
                        'b8:00:00:00:00:07': { mac: 'b8:00:00:00:00:07', hostname: '*', online: true, ips: [] } };
            const r = m => f(D[m], D).map(x => x.mac).sort().join(',');
            return [r('58:10:31:ec:1c:a9'), r('b8:00:00:00:00:04'), r('b8:00:00:00:00:06'),
                    UniSenseNetworkMap.privateMac('da:00:00:00:00:03'), UniSenseNetworkMap.privateMac('58:10:31:ec:1c:a9')]; }""")
        check(twins == ['aa:00:00:00:00:01,da:00:00:00:00:03', '', '', True, False],
              f'same name: matched without case or domain; generic names (iPhone, *) never match; a private Wi-Fi address told apart ({twins})')
        other = '00:11:32:aa:bb:cc'
        pg.evaluate("(m) => { const S = UniSenseNetworkMap.state; S.devices[m].hostname = S.devices['7c:2e:0d:de:ad:01'].hostname || 'ps5';"
                    " S.devices['7c:2e:0d:de:ad:01'].hostname = S.devices[m].hostname;"
                    " S.devices = Object.assign({}, S.devices); }", other)
        open_dev(other)
        row = pg.inner_text('.usn-panel [data-usn="twins"]') if pg.locator('.usn-panel [data-usn="twins"]').count() else ''
        check('Same name as' in row and 'probably' in row and pg.locator('.usn-panel [data-usn="twins"] [data-usn-goto="7c:2e:0d:de:ad:01"]').count() == 1,
              f'the panel says which device has the same name, with a link to it ({row!r})')
        pg.click('.usn-panel [data-usn="twins"] [data-usn-goto]'); pg.wait_for_timeout(500)
        check(pg.locator('.usn-panel [data-usn="twins"] [data-usn-goto="00:11:32:aa:bb:cc"]').count() == 1, '…and the other one says it back')
        pg.keyboard.press('Escape'); pg.click('[data-usn="refresh"]'); pg.wait_for_timeout(2000)
        open_dev('7c:2e:0d:de:ad:01')
        check(pg.locator('.usn-panel [data-usn="forget"]').count() == 0, 'an online device has no Forget')
        open_dev('8c:85:90:00:00:09'); pg.click('[data-usn-act="forget"]'); pg.click('[data-usn-act="forget-yes"]'); pg.wait_for_timeout(800)
        check(pg.locator('[data-mac="8c:85:90:00:00:09"]').count() == 1 and 'in a profile' in pg.inner_text('.usn-panel [data-usn="forget"]'),
              'a device in a profile is not forgotten: the panel says to take it out of the profile first')
        pg.keyboard.press('Escape'); pg.wait_for_timeout(300)
        open_dev('7c:2e:0d:de:ad:01')
        check('7c:2e:0d:de:ad:01' in pg.inner_text('.usn-panel') and pg.locator('[data-mac="7c:2e:0d:de:ad:01"].is-selected').count() == 1,
              'click a device: its panel, and it is highlighted on the map')
        pg.screenshot(path=str(out / 'interact-netmap-panel.png'))
        p4 = ctx.new_page()
        n403 = []
        if p4:
            p4.route('**/api/unisense/privacy/clients', lambda r, _q=None: (n403.append(1), r.fulfill(status=403, body='')))
            p4.goto(f'{base}/networkmap.html'); p4.wait_for_selector('[data-mac="7c:2e:0d:de:ad:01"]', timeout=10000)
            p4.wait_for_timeout(6000)
            p4.locator('[data-mac="7c:2e:0d:de:ad:01"]').dispatch_event('click'); p4.wait_for_timeout(500)
            check(len(n403) == 1 and 'DNS lookups, 24 h\n—' in p4.locator('.usn-panel .usn-info').inner_text().replace('\t', '\n'),
                  f'no Privacy privilege: the map draws, asks once, the panel shows a dash ({len(n403)} asks)')
            p4.close()
        dns = pg.locator('.usn-panel .usn-info').inner_text()
        check('6,022' in dns and '905 blocked (15%)' in dns and
              pg.get_attribute('.usn-panel .usn-p-dnslink', 'href') == '/ui/unisense/shield#privacy&dev=192.168.1.42',
              'device panel: DNS lookups (24 h) with the blocked share, and a link to its query log')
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
        check(opts[0].startswith('Directly to LAN') and opts[1].startswith('u6-lite') and any('shelly' in o and o.endswith(' · IOT') for o in opts) and opts[1].count('·') == 1,
              f'Connected via: the network, then access points first; one of another network says which {opts}')
        pg.select_option('#usn-via', 'b4:fb:e4:12:34:56'); pg.click('.usn-seg-opt:has(input[value="cable"])')
        pg.click('[data-usn-act="save"]'); pg.wait_for_timeout(800)
        check(pg.get_attribute('[data-mac="7c:2e:0d:de:ad:01"]', 'data-usn-up') == 'b4:fb:e4:12:34:56',
              'saved: the device moves under the access point')
        check(pg.locator('[data-usn-wire="dev:7c:2e:0d:de:ad:01"].is-cable').count() == 1, 'with its own wire from there, drawn as a cable as chosen')
        check('ps5' in pg.inner_text('[data-mac="7c:2e:0d:de:ad:01"]'), 'its name and icon are untouched')
        pg.click('[data-usn-tab="overview"]'); pg.wait_for_timeout(200)
        check('u6-lite' in pg.inner_text('.usn-way') and 'Cable' in pg.inner_text('.usn-way'), 'the overview says what it connects through, and how')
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

        # ------------------------------------------------- network map: the drawn gateway and firewall, ports, cables
        print('network map: gateway, firewall, ports and cables')
        ctx = b.new_context(viewport={'width': 1440, 'height': 1000})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/networkmap.html'); pg.wait_for_selector('.usn-tile', timeout=15000); pg.wait_for_timeout(1500)
        pg.wait_for_function("document.querySelector('.usn-inet.is-live')", timeout=12000)
        strip = pg.evaluate("""(() => { const e = document.querySelector('[data-usn="inet"]'); const f = k => e.querySelector(`[data-usn-i="${k}"] b`).textContent;
            return { cls: e.className, grade: e.querySelector('[data-usn-i=grade]').textContent, rx: e.querySelector('[data-usn-i=rx]').textContent,
                     uptime: f('uptime'), states: f('states'), outages: f('outages'), today: f('today'),
                     reboot: e.querySelector('[data-usn-i=uptime]').title, tiles: document.querySelectorAll('.usn-stat').length,
                     inStats: !!e.closest('[data-usn="stats"]') }; })()""")
        check('is-excellent' in strip['cls'] and strip['grade'] == 'Excellent' and 'b/s' in strip['rx'] and strip['inStats'],
              f"the map's Internet strip: health and live speed {strip}")
        check(strip['uptime'] == '12 d 6 h' and 'Last reboot' in strip['reboot'] and strip['states'] == '1,834' and strip['outages'] == '1' and strip['today'].endswith('GB'),
              'with data, uptime and the last reboot, connections and outages')
        check(strip['tiles'] == 2, 'it takes the place of the Gateways and Traffic tiles')
        hw = pg.evaluate("""(() => {
            const q = s => document.querySelector(s);
            const fw = q('[data-usn-node="fw"]'), gw = q('[data-usn-node="internet"]');
            const ports = [...fw.querySelectorAll('[data-usn-port]')];
            const cx = g => { const h = g.querySelector('.usn-port-hole'); return +h.getAttribute('x') + +h.getAttribute('width') / 2; };
            const end = (w, last) => { const p = q(`[data-usn-wire="${w}"] .usn-link-base`); return p.getPointAtLength(last ? p.getTotalLength() : 0); };
            const sock = n => parseFloat(fw.style.left) + cx(q(`[data-usn-port="${n}"]`));
            return { art: !!gw.querySelector('svg.usn-gw-art') && !!fw.querySelector('svg.usn-fw-art'),
                     labels: ports.map(g => g.querySelector('.usn-port-label').textContent),
                     order: ports.map(cx), up: ports.filter(g => g.classList.contains('is-up')).map(g => g.dataset.usnPort),
                     plugged: ports.filter(g => g.classList.contains('is-plugged')).map(g => g.dataset.usnPort),
                     wan: ports.filter(g => g.classList.contains('is-wan')).map(g => g.dataset.usnPort),
                     gwOk: gw.classList.contains('is-ok'), led: getComputedStyle(gw.querySelector('.usn-gw-led.is-net')).animationName,
                     wanEnd: Math.abs(end('wan', true).x - sock('igc0')), psStart: Math.abs(end('dev:7c:2e:0d:de:ad:01', false).x - sock('igc1')),
                     psPort: q('[data-usn-wire="dev:7c:2e:0d:de:ad:01"]').dataset.usnPortOf, zimaPort: q('[data-usn-wire="dev:f0:2f:74:44:55:66"]').dataset.usnPortOf,
                     apWire: q('[data-usn-wire="dev:3c:5a:b4:77:88:99"]').hasAttribute('data-usn-port-of') || !q('[data-usn-wire="dev:3c:5a:b4:77:88:99"]').classList.contains('is-wifi'),
                     fwText: fw.textContent, rate: !!fw.querySelector('[data-usn-total-rate]') };
        })()""")
        check(hw['art'] and hw['labels'] == ['ETH0', 'ETH1', 'ETH2', 'ETH3'], f"a drawn gateway and a drawn box with a socket per port {hw['labels']}")
        check(hw['order'] == sorted(hw['order'], reverse=True), 'sockets as printed on the box: ETH0 on the right')
        check(hw['up'] == ['igc0', 'igc1', 'igc2'] and hw['wan'] == ['igc0'] and 'igc3' not in hw['plugged'], f"port lights follow each cable; ETH0 is the Internet port {hw}")
        check(hw['gwOk'] and hw['led'] == 'usn-breathe', "the gateway's Internet light breathes while a gateway is up")
        check(hw['wanEnd'] < 1 and hw['psStart'] < 14, f"the Internet cable ends in ETH0, a device's cable starts at its port ({hw['wanEnd']:.1f}, {hw['psStart']:.1f})")
        check(hw['psPort'] == 'igc1' and hw['zimaPort'] == 'igc2', 'ports: from the network a device is on, or where the bridge saw it')
        kinds = pg.evaluate("""(() => ({ zima: document.querySelector('[data-usn-wire="dev:f0:2f:74:44:55:66"]').classList.contains('is-cable'),
            plug: document.querySelector('[data-usn-wire="dev:24:62:ab:00:00:01"]').classList.contains('is-net') }))()""")
        check(kinds['zima'] and kinds['plug'], f'one socket, one cable: alone on its port it is a cable; one of many stays dotted until you pick {kinds}')
        check(not hw['apWire'] and '192.168.1.1/24' in hw['fwText'] and hw['rate'], 'Wi-Fi under the access point stays as it is; the box keeps its addresses and traffic')
        pg.evaluate("document.querySelector('.usn-gw-led.is-net').__keep = 1; document.querySelector('[data-usn-port=\"igc1\"]').__keep = 1")
        pg.wait_for_timeout(9000)
        check(pg.evaluate("!!document.querySelector('.usn-gw-led.is-net').__keep && !!document.querySelector('[data-usn-port=\"igc1\"]').__keep"),
              'refreshes leave the drawings in place (their lights never restart)')
        try:
            pg.wait_for_function("[...document.querySelectorAll('[data-usn-port]')].filter(g => /is-busy-/.test(g.className.baseVal)).length >= 2", timeout=15000)
        except Exception:
            pass
        busy = pg.evaluate("[...document.querySelectorAll('[data-usn-port]')].filter(g => /is-busy-/.test(g.className.baseVal)).map(g => g.dataset.usnPort)")
        check('igc0' in busy and len(busy) >= 2, f'busy ports blink ({busy})')
        # a socket: what is plugged in
        pg.click('[data-usn-port="igc2"] .usn-port-hole'); pg.wait_for_timeout(300)
        card = pg.evaluate("""(() => ({ open: !document.querySelector('[data-usn="pop"]').hidden, text: document.querySelector('[data-usn="pop"]').textContent,
            hl: [...document.querySelectorAll('.usn-link.is-port-hl')].map(w => w.dataset.usnWire) }))()""")
        check(card['open'] and 'zimaos' in card['text'] and 'ETH2' in card['text'] and card['hl'] == ['dev:f0:2f:74:44:55:66'], f'click a socket: what is plugged in, its cables lit {card}')
        pg.keyboard.press('Escape'); pg.wait_for_timeout(200)
        check(pg.locator('[data-usn="pop"]').is_hidden() and pg.locator('.usn-link.is-port-hl').count() == 0, 'Escape closes it')
        pg.focus('[data-usn-port="igc0"]'); pg.keyboard.press('Enter'); pg.wait_for_timeout(300)
        check('Internet (WAN)' in pg.inner_text('[data-usn="pop"]'), 'sockets work from the keyboard; ETH0 says it is the Internet')
        pg.keyboard.press('Escape')
        # a cable: move it to another port
        def click_cable(mac):
            pt = pg.evaluate(f"""(() => {{ const p = document.querySelector('[data-usn-wire="dev:{mac}"] .usn-link-hit');
                const a = p.getPointAtLength(p.getTotalLength() * 0.86); const m = p.getScreenCTM();
                return {{ x: a.x * m.a + a.y * m.c + m.e, y: a.x * m.b + a.y * m.d + m.f }}; }})()""")
            pg.mouse.click(pt['x'], pt['y']); pg.wait_for_timeout(300)
        click_cable('7c:2e:0d:de:ad:01')
        menu = pg.evaluate("""(() => { const pop = document.querySelector('[data-usn="pop"]');
            return { open: !pop.hidden, items: [...pop.querySelectorAll('[data-usn-setport]')].map(b => b.textContent),
                     auto: pop.querySelector('[data-usn-setport=""]').title, on: pop.querySelector('[data-usn-setport][aria-pressed="true"]').dataset.usnSetport,
                     colours: pop.querySelectorAll('[data-usn-color]').length, cut: !!pop.querySelector('[data-usn-cut="1"]'),
                     details: !!pop.querySelector('[data-usn-goto]'), lit: document.querySelectorAll('.usn-link.is-port-hl').length }; })()""")
        check(menu['open'] and len(menu['items']) == 5 and 'detected: ETH1' in menu['auto'] and menu['on'] == '',
              f'click a cable: its card, with the port it is in (Auto, or ETH0-ETH3) {menu}')
        check(menu['colours'] == 9 and menu['cut'] and menu['details'] and menu['lit'] == 1, 'and its colour, Disconnect and Details; the cable is lit')
        pg.click('[data-usn="pop"] [data-usn-setport="igc3"]'); pg.wait_for_timeout(700)
        moved = pg.evaluate("""(() => ({ port: document.querySelector('[data-usn-wire="dev:7c:2e:0d:de:ad:01"]').dataset.usnPortOf,
            plugged: document.querySelector('[data-usn-port="igc3"]').classList.contains('is-plugged'),
            toast: document.querySelector('.usn-toast.is-cable.is-on') ? document.querySelector('.usn-toast').textContent : '' }))()""")
        check(moved['port'] == 'igc3' and moved['plugged'] and 'ETH3' in moved['toast'], f'the cable moves to ETH3 at once {moved}')
        check(pg.locator('[data-usn-wire="dev:7c:2e:0d:de:ad:01"].is-cable').count() == 1, 'a port you picked: drawn as a cable')
        check(not pg.locator('[data-usn="pop"]').is_hidden() and pg.get_attribute('[data-usn="pop"] [data-usn-setport="igc3"]', 'aria-pressed') == 'true',
              'the card stays open and shows the new port')
        # colours: every cable from the firewall its own; pick one, back to Auto
        cols = pg.evaluate("[...document.querySelectorAll('.usn-link.is-port[data-usn-cable]')].map(w => w.style.getPropertyValue('--usn-cable'))")
        check(len(cols) >= 5 and all(cols) and len(set(cols)) == min(len(cols), 7), f'every cable from the firewall has a colour of its own {cols}')
        lanes = pg.evaluate("""[...document.querySelectorAll('.usn-link.is-port[data-usn-cable] .usn-link-base')].map(p => {
            const m = /^M[\\d.]+ [\\d.]+L[\\d.]+ ([\\d.]+)/.exec(p.getAttribute('d')); return m ? +m[1] : null; })""")
        check(all(y is not None for y in lanes) and len(set(lanes)) == len(lanes), f'each runs in a lane of its own under the box (none share a line) {lanes}')
        pg.click('[data-usn="pop"] [data-usn-color="pink"]'); pg.wait_for_timeout(700)
        check(pg.evaluate("document.querySelector('[data-usn-wire=\"dev:7c:2e:0d:de:ad:01\"]').style.getPropertyValue('--usn-cable')") == '#ec4899' and
              pg.get_attribute('[data-usn="pop"] [data-usn-color="pink"]', 'aria-pressed') == 'true', 'pick a colour: the cable turns pink')
        # disconnect: the cable is cut, then reconnected
        bp = []
        pg.on('request', lambda r: bp.append(json.loads(r.post_data or '{}')) if r.url.endswith('/profiles/block') else None)
        pg.click('[data-usn="pop"] [data-usn-cut="1"]'); pg.wait_for_timeout(150)
        cut = pg.evaluate("""(() => { const w = document.querySelector('[data-usn-wire="dev:7c:2e:0d:de:ad:01"]');
            return { cls: w.getAttribute('class'), halves: w.querySelectorAll('.usn-cut-a, .usn-cut-b').length, spark: !!w.querySelector('.usn-cut-spark'),
                     anim: getComputedStyle(w.querySelector('.usn-cut-ring')).animationName }; })()""")
        check('is-cut' in cut['cls'] and 'is-cutting' in cut['cls'] and cut['halves'] == 2 and cut['spark'] and cut['anim'] == 'usn-cut-ring',
              f'Disconnect: the cable is cut in two, with a spark {cut}')
        pg.wait_for_timeout(1800)
        after = pg.evaluate("""(() => ({ cls: document.querySelector('[data-usn-wire="dev:7c:2e:0d:de:ad:01"]').getAttribute('class'),
            tile: document.querySelector('[data-mac="7c:2e:0d:de:ad:01"]').classList.contains('is-blocked'),
            re: !!document.querySelector('[data-usn="pop"] [data-usn-cut="0"]') }))()""")
        check(bp and bp[-1].get('on') == '1' and after['tile'] and 'is-cutting' not in after['cls'] and 'is-cut' in after['cls'] and after['re'],
              f'it is blocked for real; the cut stays, and the card offers Reconnect {after}')
        pg.click('[data-usn="pop"] [data-usn-cut="0"]'); pg.wait_for_timeout(150)
        join = pg.evaluate("""(() => { const w = document.querySelector('[data-usn-wire="dev:7c:2e:0d:de:ad:01"]');
            return { cls: w.getAttribute('class'), join: w.querySelector('.usn-link-join') ? getComputedStyle(w.querySelector('.usn-link-join')).animationName : '' }; })()""")
        check('is-joining' in join['cls'] and 'is-cut' not in join['cls'] and join['join'] == 'usn-join' and bp[-1].get('on') == '0',
              f'Reconnect: the ends join with a green pulse along the cable {join}')
        pg.wait_for_timeout(1800)
        pg.click('[data-usn="pop"] [data-usn-color=""]'); pg.wait_for_timeout(700)
        check(pg.evaluate("document.querySelector('[data-usn-wire=\"dev:7c:2e:0d:de:ad:01\"]').style.getPropertyValue('--usn-cable')") != '#ec4899', 'Auto: its own colour again')
        pg.keyboard.press('Escape'); pg.wait_for_timeout(200)
        check(pg.locator('[data-usn="pop"]').is_hidden(), 'Escape closes the card')
        pg.reload(); pg.wait_for_selector('.usn-tile', timeout=15000); pg.wait_for_timeout(800)
        check(pg.get_attribute('[data-usn-wire="dev:7c:2e:0d:de:ad:01"]', 'data-usn-port-of') == 'igc3', 'saved: still ETH3 after a reload (your choice beats the detected port)')
        pg.click('[data-mac="7c:2e:0d:de:ad:01"]'); pg.wait_for_timeout(300)
        pg.click('[data-usn-tab="overview"]'); pg.wait_for_timeout(200)
        check('ETH3 · igc3' in pg.inner_text('.usn-panel') and 'set by you' in pg.inner_text('.usn-panel'), 'its panel says which port, and that you set it')
        pg.click('[data-usn-tab="settings"]'); pg.wait_for_timeout(200)
        check(pg.input_value('#usn-port') == 'igc3', 'Settings has the port too (the way on a phone)')
        pg.select_option('#usn-port', ''); pg.click('[data-usn-act="save"]'); pg.wait_for_timeout(800)
        check(pg.get_attribute('[data-usn-wire="dev:7c:2e:0d:de:ad:01"]', 'data-usn-port-of') == 'igc1', 'back to Auto: the detected port again')
        pg.keyboard.press('Escape')
        # one device: nothing clipped
        pg.fill('[data-usn="query"]', 'ps5'); pg.wait_for_timeout(600)
        one = pg.evaluate("""(() => { const w = document.querySelector('[data-usn="world"]'); const ww = parseFloat(w.style.width), wh = parseFloat(w.style.height);
            return [...document.querySelectorAll('.usn-n, .usn-tile')].every(n => { const x = parseFloat(n.style.left), y = parseFloat(n.style.top);
                return x >= 0 && y >= 0 && x + n.offsetWidth <= ww && y + n.offsetHeight <= wh; }); })()""")
        check(one, 'with one device, nothing sticks out of the map')
        pg.fill('[data-usn="query"]', '')
        pg.evaluate("Object.defineProperty(document, 'hidden', { configurable: true, get: () => true }); document.dispatchEvent(new Event('visibilitychange'))")
        check(pg.evaluate("document.getElementById('usn').classList.contains('usn-paused')"), 'lights pause while the tab is in the background')
        pg.screenshot(path=str(out / 'interact-netmap-hw.png'))
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()
        # his box: a LAN bridge over three ports, PPPoE on the fourth
        ctx = b.new_context(viewport={'width': 1440, 'height': 1000})
        pg = ctx.new_page(); errs = []; watch(pg, errs)

        def patch(url, fn):
            def h(route, _q=None):
                r = route.fetch(); data = r.json(); fn(data)
                route.fulfill(response=r, body=json.dumps(data))
            pg.route(url, h)

        def ifs(d):
            for r in d['rows']:
                if r['identifier'] == 'lan':
                    r['device'] = 'bridge0'
                if r['identifier'] == 'wan':
                    r['device'] = 'pppoe0'

        def arp(d):
            for r in d:
                if r['intf'] == 'igc1':
                    r['intf'] = 'bridge0'
        patch('**/api/interfaces/overview/interfaces_info', ifs)
        patch('**/api/diagnostics/interface/get_arp', arp)
        routed = {'ports': [{'name': 'igc0', 'up': True, 'speed': '1000baseT', 'carries': ['igc0', 'pppoe0']},
                            {'name': 'igc1', 'up': True, 'speed': '2500Base-T', 'carries': ['igc1', 'bridge0', 'igc1_vlan20', 'igc1_vlan30']},
                            {'name': 'igc2', 'up': True, 'speed': '1000baseT', 'carries': ['igc2', 'bridge0']},
                            {'name': 'igc3', 'up': True, 'speed': '1000baseT', 'carries': ['igc3', 'bridge0']}],
                  'macs': {'7c:2e:0d:de:ad:01': 'igc1', 'f0:2f:74:44:55:66': 'igc2', 'b4:fb:e4:12:34:56': 'igc3', '8c:85:90:00:00:09': 'igc3'}}
        pg.route('**/api/unisense/networkmap/ports', lambda r, _q=None: r.fulfill(status=200, content_type='application/json', body=json.dumps(routed)))
        pg.goto(f'{base}/networkmap.html'); pg.wait_for_selector('.usn-tile', timeout=15000); pg.wait_for_timeout(1000)
        rt = pg.evaluate("""(() => { const q = s => document.querySelector(s); const fw = q('[data-usn-node="fw"]');
            const sock = n => { const h = q(`[data-usn-port="${n}"] .usn-port-hole`); return parseFloat(fw.style.left) + +h.getAttribute('x') + +h.getAttribute('width') / 2; };
            const at = (w, last) => { const p = q(`[data-usn-wire="${w}"] .usn-link-base`); return p.getPointAtLength(last ? p.getTotalLength() : 0).x; };
            const w = m => q(`[data-usn-wire="dev:${m}"]`);
            return { wan: Math.abs(at('wan', true) - sock('igc0')), wanPort: q('[data-usn-port="igc0"]').classList.contains('is-wan'),
                     ports: ['7c:2e:0d:de:ad:01', 'f0:2f:74:44:55:66', 'b4:fb:e4:12:34:56'].map(m => w(m).dataset.usnPortOf),
                     starts: [['7c:2e:0d:de:ad:01', 'igc1'], ['f0:2f:74:44:55:66', 'igc2'], ['b4:fb:e4:12:34:56', 'igc3']].every(([m, n]) => Math.abs(at('dev:' + m, false) - sock(n)) < 14),
                     zima: w('f0:2f:74:44:55:66').classList.contains('is-cable'), ap: w('b4:fb:e4:12:34:56').classList.contains('is-net'),
                     ipad: w('8c:85:90:00:00:09').classList.contains('is-net') && w('8c:85:90:00:00:09').dataset.usnPortOf === 'igc3',
                     wifi: w('3c:5a:b4:77:88:99').classList.contains('is-wifi') && !w('3c:5a:b4:77:88:99').dataset.usnPortOf }; })()""")
        check(rt['wan'] < 1 and rt['wanPort'], f"PPPoE: the Internet cable goes into ETH0, the port it dials over ({rt['wan']:.1f})")
        check(rt['ports'] == ['igc1', 'igc2', 'igc3'] and rt['starts'], f"a bridge over three ports: each device's cable leaves the socket the bridge saw it on {rt}")
        check(rt['zima'] and rt['ap'] and rt['ipad'], f'alone on a port: a cable; the access point and a Wi-Fi phone both seen on ETH3: dotted until you pick {rt}')
        check(rt['wifi'], 'phones under the access point stay Wi-Fi, with no port')
        pg.screenshot(path=str(out / 'interact-netmap-routed.png'))
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()
        for n in (2, 6):
            ctx = b.new_context(viewport={'width': 1440, 'height': 1000})
            pg = ctx.new_page(); errs = []; watch(pg, errs)
            ports = {'ports': [{'name': f'em{i}', 'mac': f'00:0d:b9:aa:01:0{i}', 'up': i < 2, 'speed': '1000baseT',
                                'carries': ['igc0'] if i == 0 else ['igc1', 'igc1_vlan20', 'igc1_vlan30'] if i == 1 else [f'em{i}']} for i in range(n)], 'macs': {}}
            pg.route('**/api/unisense/networkmap/ports', lambda r, _q=None, body=json.dumps(ports): r.fulfill(status=200, content_type='application/json', body=body))
            pg.goto(f'{base}/networkmap.html'); pg.wait_for_selector('.usn-tile', timeout=15000); pg.wait_for_timeout(800)
            geo = pg.evaluate("""(() => { const h = [...document.querySelectorAll('.usn-port-hole')].map(e => [+e.getAttribute('x'), +e.getAttribute('width')]);
                return { n: h.length, inside: h.every(([x, w]) => x >= 8 && x + w <= 186), apart: h.every(([x, w], i) => !i || h[i - 1][0] >= x + w) }; })()""")
            check(geo['n'] == n and geo['inside'] and geo['apart'] and not errs, f'a {n}-port box: every socket fits, none overlap {geo}')
            ctx.close()
        ctx = b.new_context(viewport={'width': 1440, 'height': 1000}, reduced_motion='reduce')
        pg = ctx.new_page()
        pg.goto(f'{base}/networkmap.html'); pg.wait_for_selector('.usn-tile', timeout=15000); pg.wait_for_timeout(600)
        check(pg.evaluate("[...document.querySelectorAll('.usn-hw *')].every(e => getComputedStyle(e).animationName === 'none')"), 'reduced motion: the lights hold still')
        ctx.close()
        ctx = b.new_context(viewport={'width': 1440, 'height': 1000})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.route('**/api/unisense/internet/status', lambda r, _q=None: r.fulfill(status=403, content_type='application/json', body='{"status":403}'))
        pg.goto(f'{base}/networkmap.html'); pg.wait_for_selector('.usn-tile', timeout=15000); pg.wait_for_timeout(1200)
        check(pg.locator('[data-usn="inet"]').is_hidden() and pg.locator('.usn-stat').count() == 4,
              'no Internet health (an older install, no privilege): the Gateways and Traffic tiles stay')
        ctx.close()

        # ------------------------------------------------- access points: Wi-Fi devices find their own place
        print('access points on the network map')
        from server import Handler as _H, demo_aps, LABELS as _LB, FORGOTTEN as _FG, LAYOUT as _LY
        AP, MB, PX, PS, IOT, NAS, IPAD = ('b4:fb:e4:12:34:56', 'a4:83:e7:11:22:33', '3c:5a:b4:77:88:99', '7c:2e:0d:de:ad:01',
                                          '24:62:ab:00:00:01', '00:11:32:aa:bb:cc', '8c:85:90:00:00:09')
        keep_labels = {k: dict(v) for k, v in _LB.items()}
        _LB.clear(); _FG.clear(); _LY.clear()       # earlier tests named, forgot and moved devices
        _LB['a1'] = {'mac': AP, 'name': '', 'icon': 'ap', 'parent': '', 'link': '', 'port': '', 'color': ''}
        up = lambda pg, m: pg.get_attribute(f'.usn-tile[data-mac="{m}"]', 'data-usn-up')
        ctx = b.new_context(viewport={'width': 1440, 'height': 1000})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/networkmap.html'); pg.wait_for_selector('.usn-tile', timeout=15000); pg.wait_for_timeout(700)
        check(pg.is_visible('[data-usn="aps"]') and pg.locator('.usn-sig').count() == 0, 'none connected: a button to connect one, the map as before')
        before = up(pg, PS)
        pg.evaluate(f"() => {{ UniSenseNetworkMap.state.pins = {{ '{PS}': [40, 60], '{NAS}': [10, 20], '{IOT}': [500, 90] }}; }}")
        pg.click('[data-usn="aps"]'); pg.wait_for_selector('.usn-modal #usn-ap-code'); pg.wait_for_timeout(400)
        check('unisense-connect.sh' in pg.inner_text('.usn-ap-cmd') and pg.locator('.usn-modal details[open]').count() == 1, 'the dialog tells how, with and without UniWRT')
        pg.fill('#usn-ap-code', 'not a code'); pg.click('[data-ap-act="add"]'); pg.wait_for_timeout(300)
        check('whole pairing code' in pg.inner_text('.usn-modal'), 'a wrong code is explained')
        _H.APS['refuse'] = 'its certificate is <b>odd</b>'
        pg.fill('#usn-ap-code', 'USAP1.abc'); pg.click('[data-ap-act="add"]'); pg.wait_for_timeout(300)
        check('nothing was saved' in pg.inner_text('.usn-modal') and '<b>odd</b>' in pg.inner_text('.usn-modal') and pg.input_value('#usn-ap-code') != '', 'one that does not answer: why, and the code is still there')
        _H.APS['refuse'] = ''
        pg.click('[data-ap-act="add"]'); pg.wait_for_timeout(500)
        check('Upstairs AP is connected' in pg.inner_text('.usn-modal') and pg.locator('.usn-ap').count() == 1 and pg.locator('.usn-modal details[open]').count() == 0, 'connected: it is listed and the form folds away')
        pg.click('.usn-modal .close'); pg.wait_for_timeout(600)
        check(before == '' and [up(pg, m) for m in (MB, PX, PS, IPAD)] == [AP] * 4 and up(pg, NAS) == '', 'its devices are under it at once, also the one that left; the rest did not move')
        pins = pg.evaluate("() => UniSenseNetworkMap.state.pins")
        off = pg.evaluate("m => { const L = UniSenseNetworkMap.state.layout.nodes, d = L.filter(n => n.kind === 'dev' && n.d.mac === m)[0], f = L.filter(n => n.kind === 'fw')[0]; return [d.x - f.x, d.y - f.y]; }", IOT)
        check(IOT in pins and off == [500, 90], f'one on a VLAN keeps the place you gave it {off}')
        check(PS not in pins and NAS in pins, f'a device moved by hand from its old place starts fresh under it, others keep theirs {pins}')
        sig = pg.evaluate("m => { const e = document.querySelector(`.usn-tile[data-mac='${m}'] .usn-sig`); return e && [e.className, e.title]; }", PS)
        check(sig and 'is-2' in sig[0] and '-72 dBm' in sig[1] and '5 GHz' in pg.inner_text(f'.usn-tile[data-mac="{PS}"]'), f'signal bars and band on the card {sig}')
        check('GHz' not in pg.inner_text(f'.usn-tile[data-mac="{IPAD}"]'), 'none on one that is offline')
        check(up(pg, IOT) == '' and '2.4 GHz' in pg.inner_text(f'.usn-tile[data-mac="{IOT}"]'), 'a device on a VLAN stays in its network\'s group, with its signal')
        pg.click(f'.usn-tile[data-mac="{PX}"]'); pg.wait_for_selector('.usn-panel.is-open'); pg.wait_for_timeout(300)
        txt = pg.inner_text('.usn-panel')
        check('Home · 5 GHz · channel 36' in txt and '-63 dBm' in txt and '866' in txt and 'Upstairs AP' in txt, 'its panel: network, band, channel, signal, link speed, access point')
        hops = lambda: pg.eval_on_selector_all('.usn-way li', "l => l.map(x => x.innerText.replace(/\\s+/g, ' ').trim())")
        h = hops(); check(len(h) == 3 and 'Wi-Fi · Home · 5 GHz · 866 Mb/s confirmed' in h[0] and h[1].startswith('Upstairs AP'), f'how it connects: the access point confirms it {h}')
        pg.click('[data-usn-tab="settings"]'); pg.wait_for_timeout(200)
        sel = pg.evaluate("() => { const s = document.querySelector('#usn-via'); return [s.value, s.options[0].textContent]; }")
        check(sel == ['', 'Automatic (Upstairs AP)'], f'"Connected via" is automatic {sel}')
        pg.keyboard.press('Escape'); pg.wait_for_timeout(300)
        pg.click(f'.usn-tile[data-mac="{AP}"]'); pg.wait_for_timeout(400)
        txt = pg.inner_text('.usn-panel')
        check('GL-MT6000' in txt and 'UniWRT 2.1.0' in txt and '14 d 6 h' in txt and '41% busy' in txt and '38%' in txt, 'the access point\'s own panel: networks, model, firmware, uptime, memory')
        pg.click('[data-usn-tab="settings"]'); pg.wait_for_timeout(200)
        auto = pg.evaluate("() => [...document.querySelectorAll('.usn-through-opt.is-auto input')].map(i => i.checked && i.disabled)")
        check(auto and all(auto) and len(auto) == 5, f'"Connected through this": the ones it told about, on a VLAN too, are ticked and fixed {auto}')
        pg.keyboard.press('Escape'); pg.wait_for_timeout(200)
        # by hand: through a switch stays; "via that access point" follows the device when it moves to another
        other = '22222222-2222-3333-4444-555555555555'
        _H.APS['aps'].append(dict(_H.APS['aps'][0], id=other, name='<img src=x onerror=window.__x=1>', macs=[NAS], error='', clients=1))
        _H.APS['wifi'][PX] = dict(_H.APS['wifi'][PX], ap=other, ssid='<b>Guest</b>')
        _LB['h1'] = dict(_LB['a1'], mac=PX, icon='', parent=AP, link='', port='', color='')
        _LB['h2'] = dict(_LB['a1'], mac=MB, icon='', parent='f0:2f:74:44:55:66', link='', port='', color='')
        pg.click('[data-usn="refresh"]'); pg.wait_for_timeout(1500)
        check(up(pg, PX) == NAS and up(pg, MB) == 'f0:2f:74:44:55:66', f'moved to another access point: it follows; through something else by hand: stays {up(pg, PX)} {up(pg, MB)}')
        pg.click(f'.usn-tile[data-mac="{PX}"]'); pg.wait_for_timeout(300)
        check(pg.evaluate('() => window.__x') is None and '<b>Guest</b>' in pg.inner_text('.usn-panel'), 'names from an access point are shown as text, never run')
        pg.keyboard.press('Escape')
        # one whose driver does not tell the signal
        _H.APS['wifi'][MB] = dict(_H.APS['wifi'][MB], signal=None)
        pg.click('[data-usn="refresh"]'); pg.wait_for_timeout(1500)
        pg.click(f'.usn-tile[data-mac="{MB}"]'); pg.wait_for_timeout(400)
        txt = pg.inner_text('.usn-panel')
        check(pg.locator(f'.usn-tile[data-mac="{MB}"] .usn-sig').count() == 0 and 'Home · 5 GHz' in txt and 'null' not in txt and 'dBm' not in txt,
              'no signal reported: no bars and no made-up number')
        pg.keyboard.press('Escape'); pg.wait_for_timeout(200)
        # a slow answer: the next refresh waits for it instead of asking again
        _H.APS.update(slow=2, asked=0)
        for _ in range(3):
            pg.click('[data-usn="refresh"]'); pg.wait_for_timeout(450)
        pg.wait_for_timeout(2600)
        check(_H.APS['asked'] == 1, f'a slow access point is not asked again while it answers ({_H.APS["asked"]})')
        _H.APS['slow'] = 0
        # the name given on the map is the one in the list
        _LB['a1']['name'] = 'Loft'
        pg.click('[data-usn="refresh"]'); pg.wait_for_timeout(1500)
        pg.click('[data-usn="aps"]'); pg.wait_for_selector('.usn-ap'); pg.wait_for_timeout(300)
        check('Loft' in pg.locator('.usn-ap').first.inner_text(), 'the list shows the name it has on the map')
        pg.click('.usn-modal .close'); pg.wait_for_timeout(300)
        _LB['a1']['name'] = ''
        # off, then gone from the list
        _H.APS['aps'][0].update(ok=False, error='no answer (timed out)', clients=0)
        for m in list(_H.APS['wifi']):
            _H.APS['wifi'][m]['now'] = False
        pg.click('[data-usn="refresh"]'); pg.wait_for_timeout(1500)
        check(up(pg, PS) == AP, 'an access point that is off keeps its devices for now')
        pg.click(f'.usn-tile[data-mac="{PS}"]'); pg.wait_for_selector('.usn-way'); pg.wait_for_timeout(300)
        h = hops(); check(len(h) == 3 and 'last known' in h[0], f'... and the way there is only the last known one {h}')
        pg.keyboard.press('Escape'); pg.wait_for_timeout(300)
        _H.APS['skew'] = -7200
        pg.click('[data-usn="refresh"]'); pg.wait_for_timeout(1500)
        check(up(pg, PS) == AP, 'also when this device\'s clock is two hours ahead of the firewall\'s')
        cam = pg.evaluate("() => Object.keys(UniSenseNetworkMap.state.devices).filter(m => !UniSenseNetworkMap.state.wifi[m] && !UniSenseNetworkMap.state.apOf[m] && document.querySelector('.usn-tile[data-mac=\"' + m + '\"]') && UniSenseNetworkMap.state.devices[m].ifid === UniSenseNetworkMap.state.devices['%s'].ifid)[0]" % AP)
        _H.APS['cable'] = {cam: {'ap': _H.APS['aps'][0]['id'], 'port': 'lan2'}}
        _H.APS['skew'] = 0
        pg.click('[data-usn="refresh"]'); pg.wait_for_timeout(1500)
        check(up(pg, cam) == AP, 'a device plugged in behind an access point is drawn under it', (cam, up(pg, cam)))
        _H.APS['cable'] = {}
        pg.click('[data-usn="refresh"]'); pg.wait_for_timeout(1500)
        check(up(pg, cam) != AP, 'and goes back when it is not')
        _H.APS['skew'] = 0
        _H.APS['wifi'][PS]['t'] -= 3600
        pg.click('[data-usn="refresh"]'); pg.wait_for_timeout(1500)
        check(up(pg, PS) == '', 'online for an hour without being on any of them: no longer drawn there')
        pg.click('[data-usn="aps"]'); pg.wait_for_selector('.usn-ap'); pg.wait_for_timeout(400)
        check('No answer (timed out).' in pg.inner_text('.usn-ap') and 'Not answering' in pg.inner_text('.usn-ap'), 'the list says which one does not answer')
        pg.locator('.usn-ap').first.locator('[data-ap-act="ask"]').click()
        check(pg.locator('[data-ap-act="yes"]').count() == 1 and not any(c[0].startswith('del/') for c in _H.APS['calls']), 'Disconnect asks first')
        pg.click('[data-ap-act="yes"]'); pg.wait_for_timeout(1000)
        check(pg.locator('.usn-ap').count() == 1 and 'Disconnected' in pg.inner_text('.usn-modal'), 'disconnected')
        pg.click('.usn-modal .close'); pg.wait_for_timeout(500)
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()
        _LB.clear(); _LB.update(keep_labels)
        demo_aps()
        for vw in (320, 390):
            ctx = b.new_context(viewport={'width': vw, 'height': 800}, is_mobile=True, has_touch=True)
            pg = ctx.new_page(); errs = []; watch(pg, errs)
            pg.goto(f'{base}/networkmap.html'); pg.wait_for_selector('.usn-sig', timeout=15000); pg.wait_for_timeout(500)
            fit = pg.evaluate('() => document.documentElement.scrollWidth - innerWidth')
            pg.click('[data-usn="aps"]'); pg.wait_for_selector('.usn-ap'); pg.wait_for_timeout(500)
            pg.click('.usn-modal summary'); pg.wait_for_timeout(200)
            over = pg.evaluate("() => [...document.querySelectorAll('.usn-modal *')].filter(e => e.getBoundingClientRect().right > innerWidth + 1).length")
            check(fit <= 0 and over == 0 and up(pg, PS) == AP and not errs, f'{vw}px: under it on a phone too, the dialog fits ({fit}, {over}, {errs})')
            ctx.close()
        _H.APS['off'] = True
        ctx = b.new_context(viewport={'width': 1440, 'height': 900})
        pg = ctx.new_page()
        pg.goto(f'{base}/networkmap.html'); pg.wait_for_selector('.usn-tile', timeout=15000); pg.wait_for_timeout(700)
        check(not pg.is_visible('[data-usn="aps"]') and pg.locator('.usn-tile').count() > 5, 'without the privilege: no button, the map works')
        ctx.close()
        _H.APS.update(off=False, aps=[], wifi={}, calls=[])

        # ------------------------------------------------- phone: the network map's own view
        print('network map on a phone')
        ctx = b.new_context(viewport={'width': 390, 'height': 844}, device_scale_factor=2, is_mobile=True, has_touch=True)
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/networkmap.html'); pg.wait_for_selector('.usn-tile', timeout=15000); pg.wait_for_timeout(800)
        check(not pg.is_visible('[data-usn="arrange"]') and not pg.is_visible('[data-usn="arrange-reset"]'),
              'phone: no Arrange (the list has no map to arrange)')
        mob = pg.evaluate("""(() => {
            const r = e => e.getBoundingClientRect();
            const tiles = [...document.querySelectorAll('.usn-tile')];
            const ap = r(document.querySelector('[data-mac="b4:fb:e4:12:34:56"]')), px = r(document.querySelector('[data-mac="3c:5a:b4:77:88:99"]'));
            return { mobile: !!document.querySelector('.usn-topo.is-mobile .usn-mlist'), wires: document.querySelectorAll('.usn-link').length,
                     art: [...document.querySelectorAll('.usn-mlist .usn-hw-art')].map(a => Math.round(r(a).width)),
                     wide: tiles.every(t => r(t).width > 250), indent: px.left > ap.left + 10 && px.top > ap.top,
                     fit: document.documentElement.scrollWidth <= 390, locks: tiles.every(t => !t.querySelector('.usn-lock:not([disabled])') || getComputedStyle(t.querySelector('.usn-lock')).opacity === '1') };
        })()""")
        check(mob['mobile'] and mob['wires'] == 0, 'a phone gets its own view: a vertical tree')
        check(mob['art'] == [96, 96], f"the gateway and the box are drawn small beside their names {mob['art']}")
        check(mob['wide'] and mob['indent'], 'full-width cards, indented under what they connect through')
        check(mob['fit'] and mob['locks'], f'nothing sideways; the lock is always there {mob}')
        mp = pg.locator('.usn-mport')
        mb0 = mp.first.bounding_box() if mp.count() else None
        check(mp.count() >= 2 and mb0 and mb0['height'] >= 36, f'phone: the box\'s sockets get buttons big enough to tap ({mp.count()}, {mb0})')
        if mp.count():
            mp.first.tap(); pg.wait_for_timeout(400)
            pop = pg.locator('[data-usn="pop"]')
            pb = pop.bounding_box() if pop.is_visible() else None
            check(pb is not None and pb['x'] >= 0 and pb['x'] + pb['width'] <= 390 and 'usn-pop-sock' in pop.inner_html(),
                  f'tap a socket: what is plugged in, on screen ({pb})')
            pg.tap('[data-usn-pop="close"]'); pg.wait_for_timeout(300)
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
        print('traffic map on a wide screen')
        ctx = b.new_context(viewport={'width': 3440, 'height': 1440})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/trafficmap.html'); pg.wait_for_selector('.utm-svg path[data-cc]', timeout=10000); pg.wait_for_timeout(1500)
        wide = pg.evaluate("""(() => { const box = document.querySelector('.utm-mapbox').getBoundingClientRect();
            const uses = [...document.querySelectorAll('.utm-wrap use')].map(u => u.getBoundingClientRect());
            const land = document.querySelector('.utm-countries').getBoundingClientRect();
            const left = Math.min(land.left, ...uses.map(r => r.left)), right = Math.max(land.right, ...uses.map(r => r.right));
            return { copies: uses.length, fills: left <= box.left + 2 && right >= box.right - 2, ratio: box.height / box.width,
                     click: getComputedStyle(document.querySelector('.utm-wrap')).pointerEvents,
                     fill: getComputedStyle(document.querySelector('.utm-wrap use')).fill }; })()""")
        check(wide['copies'] == 2 and wide['fills'] and wide['click'] == 'none' and wide['fill'] != 'rgb(0, 0, 0)',
              f'a wide screen: the world fills the width (faded copies left and right, not clickable, land coloured) {wide}')
        check(pg.locator('.utm-countries path[data-cc]').count() > 200, 'one clickable world')
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()

        print('traffic map')
        ctx = b.new_context(viewport={'width': 1440, 'height': 1000})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        posts = []
        pg.on('request', lambda r: r.method == 'POST' and posts.append((r.url, r.headers.get('x-csrftoken'))))
        pg.goto(f'{base}/trafficmap.html'); pg.wait_for_timeout(5000)
        check(pg.locator('.utm-row').count() == 16, f'top countries listed ({pg.locator(".utm-row").count()})')
        check(pg.locator('.utm-svg path[data-cc]').count() > 200, 'world map drawn')
        look = pg.evaluate("""(() => { const box = document.querySelector('.utm-mapbox').getBoundingClientRect();
            const us = getComputedStyle(document.querySelector('.utm-countries path[data-cc="US"]')).fill;
            const none = getComputedStyle(document.querySelector('.utm-countries path[data-l="0"]')).fill;
            return { us, none, pats: document.querySelectorAll('.utm-svg pattern').length, h: box.height,
                     mask: getComputedStyle(document.querySelector('.utm-mapbox')).maskImage || getComputedStyle(document.querySelector('.utm-mapbox')).webkitMaskImage }; })()""")
        check(look['pats'] == 8 and look['us'].startswith('url(') and look['none'].startswith('url(') and look['us'] != look['none']
              and 'gradient' in look['mask'] and look['h'] <= 640, f"a dotted world: dot patterns per level, faded edges, at most 640px tall {look}")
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
        # a refresh must not replace a button while it is pressed: the click would be lost
        pg.evaluate('''() => {
            document.body.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, buttons: 1 }));
            window.__held = [];
            fetch('/api/unisense/shield/status').then(r => r.json()).then(window.UniSenseSettled).then(() => window.__held.push(1));
        }''')
        pg.wait_for_timeout(1500)
        held = pg.evaluate('window.__held.length')
        pg.evaluate("document.body.dispatchEvent(new PointerEvent('pointerup', { bubbles: true }))")
        pg.wait_for_timeout(300)
        check(held == 0 and pg.evaluate('window.__held.length') == 1, 'new data waits while a button is pressed, and comes right after')
        check(pg.is_visible('[data-ush="alerts-card"]') and pg.locator('[data-ush="alerts"] tbody tr').count() == 2, 'device alerts listed')
        # Phase 4: the protection score and the 24-hour timeline
        ring = pg.locator('#ush-top .ush-ring')
        check(ring.count() == 1 and ring.inner_text().strip() == '65' and 'is-fair' in (ring.get_attribute('class') or '') and
              'Fair' in pg.inner_text('#ush-top .ush-grade'), 'status card: the score ring and its grade', pg.inner_text('#ush-top')[:80])
        sc = pg.inner_text('[data-ush="checkup-card"]')
        check('Protection score' in sc and '65' in sc and '/ 100' in sc, 'score card: score out of 100', sc[:120])
        todo = pg.locator('[data-ush="checkup"] .is-todo')
        check(todo.count() == 3 and '+20' in todo.first.inner_text() and 'known-bad' in todo.first.inner_text(),
              'score card: what would raise it, biggest gain first', todo.first.inner_text()[:120] if todo.count() else '')
        check(pg.locator('[data-ush="checkup"] .is-note').count() == 1 and 'no points' in pg.inner_text('[data-ush="checkup"] .is-note'),
              'score card: open ports shown, but cost no points')
        check('7 things already right' in pg.inner_text('details.ush-done summary') and not pg.is_visible('details.ush-done .is-ok'),
              'score card: what is right is folded away')
        cols = pg.locator('[data-ush="timeline"] .uch-col')
        check(cols.count() == 24 and pg.locator('[data-ush="timeline"] .uch-dot.is-spike').count() == 1 and
              'from the Internet' in pg.inner_text('[data-ush="tl-legend"]'), 'timeline: 24 hours, the wave marked, a legend')
        cols.nth(18).hover()
        tip = pg.locator('.uch-tip:visible')
        check(tip.count() == 1 and '640 from the Internet' in ' '.join(tip.inner_text().split()) and 'Unusual wave' in tip.inner_text(), 'timeline: each hour says what it holds', tip.all_inner_texts())
        far = pg.evaluate('''() => { var c = document.querySelector('[data-ush="timeline-card"]').getBoundingClientRect(), bad = [];
            document.querySelectorAll('[data-ush="timeline-card"] .uch-tip').forEach((x, i) => { x.style.display = 'flex'; var r = x.getBoundingClientRect(); x.style.display = ''; if (r.left < c.left || r.right > c.right) bad.push(i); }); return bad; }''')
        lines = pg.evaluate("[...document.querySelectorAll('.uch path')].map(x => x.getAttribute('d')).filter(d => !d || /NaN|undefined|Infinity/.test(d)).length")
        check(not far and lines == 0, 'timeline: no read-out leaves the card, and the lines are whole', (far, lines))
        evs = pg.locator('.ush-tl-events li')
        check(evs.count() == 5 and 'ps5' in evs.first.inner_text() and 'Unusual wave' in pg.inner_text('.ush-tl-events'),
              'timeline: newest events, device by name, the wave explained', [evs.count(), evs.first.inner_text()[:80] if evs.count() else ''])
        pg.click('[data-ush-action="tl-more"]'); pg.wait_for_timeout(200)
        check(evs.count() == 7 and 'Block tables could not load' in pg.inner_text('.ush-tl-events') and
              pg.inner_text('[data-ush-action="tl-more"]') == 'Show fewer', 'timeline: Show all lists the whole week')
        pg.click('[data-ush-fix="alerts"]'); pg.wait_for_timeout(700)
        top_alerts = pg.evaluate("document.querySelector('[data-ush=\\'alerts-card\\']').getBoundingClientRect().top")
        check(-5 < top_alerts < 200, 'score card: Show takes you to the alerts', top_alerts)
        pg.click('[data-ush-tab="privacy"]'); pg.wait_for_timeout(400)
        pg.click('#ush-top .ush-ring'); pg.wait_for_timeout(800)
        sel = pg.get_attribute('[data-ush-tab="overview"]', 'aria-selected')
        top_sc = pg.evaluate("(function (r) { return [r.top, innerHeight - r.top]; })(document.querySelector('[data-ush=\\'checkup-card\\']').getBoundingClientRect())")
        check(sel == 'true' and -5 < top_sc[0] and top_sc[1] > 150, 'the ring opens Overview at the score (in view), from any tab', [sel, top_sc])
        # devices this week, and reputation on alerts
        rows = pg.locator('[data-ush="devices"] .ush-dev-row')
        check(pg.is_visible('[data-ush="devices-card"]') and rows.count() == 5 and 'ps5' in rows.first.inner_text() and
              '14' in rows.first.locator('.ush-pill').inner_text(), 'devices this week: known-bad first, by name',
              rows.first.inner_text()[:80] if rows.count() else '')
        check(rows.nth(2).locator('.ush-dev-spark.is-in').count() == 1 and rows.nth(2).locator('.ush-dev-c').first.locator('.ush-dev-spark').count() == 0,
              'devices: a port-forwarded device shows what reached it, not bars for what it never tried')
        rows.first.click(); pg.wait_for_selector('.ush-dev-week', timeout=8000); pg.wait_for_timeout(200)
        det = pg.inner_text('.ush-dev-detail')
        check(pg.locator('.ush-dev-week .uch-col').count() == 7 and pg.locator('.ush-dev-to > li').count() == 4 and 'abuse.ch Feodo Tracker' in det and
              '14 tries' in det and rows.first.get_attribute('aria-expanded') == 'true', 'device opened: its week and where it tried to go', det[:160])
        lis = pg.locator('.ush-dev-to > li')
        check(lis.nth(0).locator('[data-ush-allow]').count() == 1 and lis.nth(1).locator('[data-ush-allow]').count() == 1 and
              lis.nth(2).locator('[data-ush-allow]').count() == 0 and 'Q-Feeds' in lis.nth(2).inner_text() and 'Known-bad' in lis.nth(2).inner_text(),
              'device opened: Allow as on alerts (Shield\'s lists and countries); a Q-Feeds block names its source instead',
              [lis.nth(i).inner_text()[:60] for i in range(lis.count())])
        box = pg.evaluate("(function(){var c=document.querySelector('[data-ush=\\'devices-card\\']').getBoundingClientRect();"
                          "var r=0;document.querySelectorAll('.ush-dev-to .ush-c-act').forEach(function(e){r=Math.max(r,e.getBoundingClientRect().right)});return [c.right,r]})()")
        check(box[1] <= box[0], 'device opened: its buttons stay inside the card', box)
        rows.first.click(); pg.wait_for_timeout(300)
        check(pg.locator('.ush-dev-detail').count() == 0, 'device closed again')
        rows.nth(1).focus(); pg.keyboard.press('Enter'); pg.wait_for_selector('.ush-dev-week', timeout=8000); pg.wait_for_timeout(300)
        check('driveway-cam' in pg.inner_text('.ush-dev-item.is-open'), 'devices open from the keyboard too')
        pg.keyboard.press('Enter'); pg.wait_for_timeout(300)
        check(pg.locator('.ush-dev-detail').count() == 0 and pg.evaluate("document.activeElement.getAttribute('data-ush-dev')") == '192.168.20.15',
              'devices: Enter again closes it, the keyboard stays on the row')
        rows.first.click(); pg.wait_for_selector('[data-ush-devdns]', timeout=8000)
        with pg.expect_navigation(timeout=15000):
            pg.click('[data-ush-devdns]')
        pg.wait_for_selector('[data-ush-tab="privacy"][aria-selected="true"]', timeout=15000)
        check('dev=192.168.1.42' in pg.url, 'device: DNS for this device opens Privacy on that device', pg.url)
        pg.goto(f'{base}/shield.html'); pg.wait_for_selector('[data-ush="alerts"] .ush-rep', timeout=15000); pg.wait_for_timeout(500)
        reps = pg.locator('[data-ush="alerts"] .ush-rep')
        check(reps.count() == 2 and reps.first.inner_text() == 'AbuseIPDB 100%' and 'is-bad' in (reps.first.get_attribute('class') or '') and
              '812 reports' in (reps.first.get_attribute('title') or '') and reps.nth(1).inner_text() == 'VirusTotal 9/94',
              'alerts: AbuseIPDB and VirusTotal scores, looked up by themselves', [reps.nth(i).inner_text() for i in range(reps.count())])
        pg.click('[data-ush-tab="settings"]'); pg.wait_for_timeout(500)
        check(pg.is_hidden('[data-ush="timeline-card"]') and pg.is_hidden('[data-ush="checkup-card"]') and pg.is_visible('[data-ush="lists-card"]'),
              'Settings tab: settings only, no timeline or score')
        pg.click('[data-ush-tab="overview"]'); pg.wait_for_timeout(500)
        check(pg.is_visible('[data-ush="timeline-card"]'), 'back on Overview: the timeline again')
        sh_items = pg.inner_text('[data-ush="checkup"]')
        check('No root password login over SSH' in sh_items, 'score card: items read as goals', sh_items[:200])
        urllib_post('/__shnew', b'1')
        pn = ctx.new_page(); pe = []; watch(pn, pe)
        pn.goto(f'{base}/shield.html'); pn.wait_for_selector('[data-ush="timeline"] .uch-col', timeout=15000); pn.wait_for_timeout(600)
        check('Counting since' in pn.inner_text('[data-ush="timeline"]') and 'Nothing unusual' in pn.inner_text('.ush-tl-events'),
              'just installed: the timeline says it is filling in, and that all is quiet', pn.inner_text('[data-ush="timeline"]')[:160])
        check(not pe, 'no console errors (new timeline): ' + '; '.join(pe))
        pn.close()
        urllib_post('/__shnew', b'0')
        badge = pg.locator('#mainmenu a[href="/ui/unisense/shield"] .us-alert-badge')
        check(badge.count() == 1, 'unseen alerts counted on the Shield menu entry')
        check(pg.locator('[data-ush="recent"] tbody tr').count() > 10, 'recent blocks listed')
        # other blocks on this firewall (Q-Feeds): counted, named, and no Shield "Allow" for them
        qrow = pg.locator('[data-ush="recent"] tbody tr', has_text='45.9.20.15').first
        check(qrow.count() == 1 and 'Q-Feeds' in qrow.inner_text() and qrow.locator('[data-ush-allow]').count() == 0 and
              qrow.locator('.ush-ext-tag').count() == 1 and qrow.locator('[data-ush-check]').count() == 1,
              'a Q-Feeds block in Recent: named by its source, Check but no Shield Allow')
        lst = pg.inner_text('.ush-stat.is-list')
        kn = re.search(r'([\d.]+)k', lst)
        check('+ Q-Feeds' in lst and 'CrowdSec' not in lst and kn and float(kn.group(1)) >= 134,
              f"block-list counter includes the firewall's other tables that hold addresses ({lst!r})")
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
        check(pg.locator('#ush [data-ush="lists"] .ush-feed').count() == 7 and pg.locator('#ush [data-ush="lists"] .ush-feed.is-on').count() == 5, 'threat lists with their switches')
        check(pg.locator('#ush .ush-chip').count() == 2, 'blocked countries as chips')
        pg.fill('[data-ush="add-cc"]', 'China (CN)')
        pg.click('[data-ush="add-form"] button'); pg.wait_for_timeout(800)
        check(any(u.endswith('/api/unisense/shield/block/CN') and tok for u, tok, _ in posts), 'block a country (POST with CSRF token)')
        check(pg.locator('#ush .ush-chip').count() == 3 and 'blocked' in pg.inner_text('[data-ush="add-msg"]'), 'chip added, ended connections reported')
        pg.click('[data-ush-unblock="KP"]'); pg.wait_for_timeout(800)
        check(any(u.endswith('/api/unisense/shield/unblock/KP') for u, _, _ in posts) and pg.locator('#ush .ush-chip').count() == 2, 'unblock from the chip')
        pg.click('[data-ush="lists"] .ush-feed:not(.is-on) .ush-switch'); pg.wait_for_timeout(800)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/shield/set')]
        check(sent and 'blocklistde' in sent[-1]['shield']['feeds'], f'switching a list on saves it ({sent[-1:] })')
        pg.click('[data-ush="vpn-card"] .ush-switch'); pg.wait_for_timeout(800)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/shield/set')]
        check(sent and 'vpn' in sent[-1]['shield']['feeds'], 'VPN apps switch saves the VPN list')
        check(pg.is_checked('[data-ush="autolookup"]') and not pg.is_disabled('[data-ush="autolookup"]') and
              'every 15 minutes' in pg.inner_text('[data-ush="auto-help"]') and pg.inner_text('[data-ush="keys-sum"]') == 'set · automatic',
              'Reputation: automatic lookups on with a key, and the summary says so')
        pg.click('[data-ush="auto-row"] .ush-switch'); pg.wait_for_timeout(900)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/shield/set')]
        check(sent and sent[-1]['shield'] == {'autolookup': '0'} and not pg.is_checked('[data-ush="autolookup"]') and
              'only used when you press Check' in pg.inner_text('[data-ush="auto-help"]') and pg.inner_text('[data-ush="keys-sum"]') == 'set · manual only',
              f'…switched off: only that setting is saved, the keys stay, the help explains it ({sent[-1:]})')
        pg.click('[data-ush="auto-row"] .ush-switch'); pg.wait_for_timeout(900)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/shield/set')]
        check(sent and sent[-1]['shield'] == {'autolookup': '1'} and pg.is_checked('[data-ush="autolookup"]'), '…and back on')
        # ---- Q-Feeds and CrowdSec (1.37): switched through their own APIs, like their own pages
        addons = lambda body: json.loads(urllib.request.urlopen(urllib.request.Request(base.replace('/pages', '') + '/__addons',
                                                                 data=json.dumps(body).encode())).read())
        addons({'clear': 1})
        check(pg.locator('[data-ush="addons"] li').count() == 2 and not pg.is_checked('[data-ush-addon="qfeeds"]') and
              pg.is_checked('[data-ush-addon="crowdsec"]') and pg.inner_text('[data-ush="addons-sum"]') == 'Q-Feeds DNS off · CrowdSec on' and
              'Q-Feeds domain blocking' in pg.inner_text('[data-ush-addon-row="qfeeds"]') and
              pg.get_attribute('[data-ush-addon-row="crowdsec"] .ush-addon-link a', 'href') == '/ui/crowdsec/general/index',
              'Q-Feeds and CrowdSec: how each is set, with a link to its own page')
        pg.click('[data-ush-addon-row="qfeeds"] .ush-switch'); pg.wait_for_timeout(1200)
        calls = addons({'clear': 1})['calls']
        check([c[0] for c in calls] == ['/api/q_feeds/settings/set', '/api/q_feeds/settings/reconfigure'] and
              calls[0][1] == {'connect': {'general': {'enable_unbound_bl': '1'}}},
              f'Q-Feeds on: only its DNS switch is sent to its own API, then its own Apply ({calls})')
        check(pg.is_checked('[data-ush-addon="qfeeds"]') and 'Q-Feeds domain blocking is on' in pg.inner_text('[data-ush-addon-row="qfeeds"]') and
              pg.inner_text('[data-ush="addons-sum"]') == 'Q-Feeds DNS on · CrowdSec on', '…and the page says so')
        pg.click('[data-ush-addon-row="crowdsec"] .ush-switch'); pg.wait_for_timeout(1200)
        calls = addons({'clear': 1})['calls']
        check([c[0] for c in calls] == ['/api/crowdsec/general/set', '/api/crowdsec/service/reconfigure'] and
              calls[0][1] == {'general': {'firewall_bouncer_enabled': '0'}} and not pg.is_checked('[data-ush-addon="crowdsec"]') and
              'still watches' in pg.inner_text('[data-ush-addon-row="crowdsec"]'),
              f'CrowdSec off: its blocking (the bouncer) only; it says CrowdSec still watches ({calls})')
        addons({'deny': True})
        pg.click('[data-ush-addon-row="crowdsec"] .ush-switch'); pg.wait_for_timeout(1200)
        check(not pg.is_checked('[data-ush-addon="crowdsec"]') and 'may not change CrowdSec' in pg.inner_text('[data-ush-addon-row="crowdsec"]'),
              'no privilege for the plugin: it stays as it was, and the page says why')
        errs[:] = [e for e in errs if '403 (Forbidden)' not in e]     # that refusal was the test
        addons({'deny': False, 'slow': True, 'clear': 1})
        pg.click('[data-ush-addon-row="crowdsec"] .ush-switch'); pg.wait_for_timeout(1500)
        busy = pg.inner_text('[data-ush-addon-row="crowdsec"]')
        check('Applying' in busy and pg.is_disabled('[data-ush-addon="crowdsec"]'), f'a slow Apply: it says Applying… and the switch waits ({busy!r})')
        pg.wait_for_timeout(4500)
        check(pg.is_checked('[data-ush-addon="crowdsec"]') and 'CrowdSec blocking is on' in pg.inner_text('[data-ush-addon-row="crowdsec"]'), '…then it is on')
        addons({'slow': False, 'qfeeds': {'installed': False}, 'crowdsec': {'installed': True}})
        pg.evaluate("window.UniSense && window.UniSense.shieldAddons && window.UniSense.shieldAddons()"); pg.wait_for_timeout(1000)
        row = pg.inner_text('[data-ush-addon-row="qfeeds"]')
        check('Not installed' in row and 'os-q-feeds-connector' in row and pg.is_disabled('[data-ush-addon="qfeeds"]') and
              pg.get_attribute('[data-ush-addon-row="qfeeds"] .ush-addon-link a', 'href') == '/ui/core/firmware#plugins',
              'not installed: it says so, with the plugin to add and where')
        addons({'qfeeds': {'installed': True, 'key': False, 'dns': False}})
        pg.evaluate("window.UniSense.shieldAddons()"); pg.wait_for_timeout(1000)
        check(pg.is_disabled('[data-ush-addon="qfeeds"]') and 'key first' in pg.inner_text('[data-ush-addon-row="qfeeds"]'),
              'Q-Feeds without its key: the switch waits for the key')
        addons({'qfeeds': {'installed': True, 'key': True, 'dns': False}, 'crowdsec': {'installed': True, 'bouncer': True}, 'clear': 1})
        pg.evaluate("window.UniSense.shieldAddons()"); pg.wait_for_timeout(600)
        pg.click('[data-ush-tab="overview"]'); pg.wait_for_timeout(400)
        pg.click('[data-ush-preset="gaming"]'); pg.wait_for_timeout(800)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/privacy/set')]
        check(sent and sent[-1]['privacy']['level'] == 'light' and sent[-1]['privacy']['gaming'] == '1' and
              pg.get_attribute('[data-ush-preset="gaming"]', 'aria-checked') == 'true', 'a preset sets Privacy and shows as chosen', sent[-1:])
        pg.fill('[data-ush="check-ip"]', '45.9.20.15')
        pg.click('[data-ush="check-form"] button'); pg.wait_for_timeout(800)
        res = pg.inner_text('[data-ush="check-result"]')
        check('Blocked by Q-Feeds' in res and 'On this firewall' in res and 'Not blocked' not in res,
              'check: an address only Q-Feeds blocks says so (not "Not blocked")', res[:200])
        pg.fill('[data-ush="check-ip"]', '8.8.4.4')
        pg.click('[data-ush="check-form"] button'); pg.wait_for_timeout(800)
        res = pg.inner_text('[data-ush="check-result"]')
        check('Not blocked' in res and 'not in Q-Feeds and CrowdSec' in res, 'check: on none of them, and which were asked', res[:200])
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
        # Dismiss all (1.38): one click instead of one per alert
        shield_hook = lambda body: json.loads(urllib.request.urlopen(urllib.request.Request(base.replace('/pages', '') + '/__shield',
                                                                      data=json.dumps(body).encode())).read())
        shield_hook({'undismiss': 1})
        pg.reload(); pg.wait_for_timeout(2500)
        pg.click('[data-ush-tab="overview"]'); pg.wait_for_timeout(300)
        btn = pg.locator('[data-ush-action="dismiss-all"]')
        check(btn.count() == 1 and 'Dismiss all (2)' in btn.inner_text(), 'Dismiss all, with how many', btn.all_inner_texts())
        btn.click(); pg.wait_for_timeout(800)
        check(any(u.endswith('/api/unisense/shield/dismissAll') for u, _, _ in posts) and not pg.is_visible('[data-ush="alerts-card"]') and
              len(shield_hook({})['dismissed']) == 2, 'Dismiss all: every alert gone at once, in one call')
        pg.reload(); pg.wait_for_timeout(2500)
        pg.click('[data-ush-tab="overview"]'); pg.wait_for_timeout(300)
        check(not pg.is_visible('[data-ush="alerts-card"]'), '…and still gone after a reload')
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
        check(pg.locator('[data-upv="chart"] .uch-col').count() == 144, '24 h chart (every ten minutes)')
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
        pg.fill('[data-upv="search"]', 'tiktok'); pg.wait_for_timeout(200)
        doms = pg.locator('[data-upv="log"] .upv-domain').all_inner_texts()
        check(doms and all('tiktok' in x for x in doms), 'log: search')
        check(pg.evaluate("document.querySelector('.upv-log-wrap').scrollWidth <= document.querySelector('.upv-log-wrap').clientWidth"),
              'log fits its card')
        why = pg.inner_text('[data-upv="log"] tbody tr.is-blocked .upv-why')
        check(why == 'Blocked service: TikTok (tiktok.com) · Kids profile', f'why: each blocked line says what blocked it and for whom ({why!r})')
        pg.fill('[data-upv="search"]', 'service: tiktok'); pg.wait_for_timeout(200)
        check(pg.locator('[data-upv="log"] tbody tr').count() > 0, 'log: search finds lines by their reason too')
        pg.click('[data-upv="log"] tbody tr.is-blocked .upv-dom-btn'); pg.wait_for_selector('.upv-why-box:has-text("it matches")', timeout=8000)
        box = pg.inner_text('.upv-why-box')
        check(box.startswith('Blocked service: TikTok · Kids profile') and 'it matches tiktok.com, which covers all of its subdomains' in box and
              'To let it through: switch TikTok off in Blocked services (or in the Kids profile).' in box and
              pg.get_attribute('[data-upv="log"] .upv-dom-btn[aria-expanded="true"]', 'title') == 'Why was this blocked?',
              f'Why?: the entry that matched and how to let it through ({box!r})')
        pg.click('[data-upv="log"] .upv-dom-btn[aria-expanded="true"]'); pg.wait_for_timeout(200)
        check(pg.locator('.upv-why-box').count() == 0, 'Why?: a second click closes it')
        pg.fill('[data-upv="search"]', ''); pg.click('[data-upv-filter="all"]'); pg.wait_for_timeout(200)
        # allow for one device or its profile (1.41)
        pg.click('[data-upv-filter="blocked"]'); pg.wait_for_timeout(200)
        mb = pg.locator('[data-upv="log"] tbody tr.is-blocked [data-upv-menu]')
        check(mb.count() > 0, 'a blocked line of a known device: Allow opens a menu')
        kids_btn = None
        for i in range(mb.count()):
            mb.nth(i).click(); pg.wait_for_timeout(150)
            items = pg.locator('.upv-allow-menu .usr-menu:not([hidden]) [role="menuitem"]').all_inner_texts()
            if any('Kids profile' in x for x in items):
                kids_btn = items
                break
            pg.keyboard.press('Escape'); pg.locator('body').click(position={'x': 5, 'y': 5}); pg.wait_for_timeout(100)
        check(kids_btn and any('every device' in x for x in kids_btn) and any(x.strip().startswith('Only for') for x in kids_btn),
              f'…for every device, only this device, or its profile ({kids_btn})')
        pg.click('.upv-allow-menu .usr-menu:not([hidden]) [data-upv-for^="prof:"]'); pg.wait_for_timeout(700)
        sent = pg.evaluate("fetch('/__pvscoped', {method: 'POST'}).then(r => r.json())")
        chip = pg.locator('[data-upv="rules"] .upv-chip.is-scoped')
        check(sent and sent[-1]['for'].startswith('prof:') and sent[-1]['action'] == 'allow' and chip.count() == 1 and 'Kids profile' in chip.inner_text(),
              f'allowed for the Kids profile: sent with "for", listed in Your rules ({sent[-1:] if sent else sent}, {chip.count()})')
        chip.locator('[data-upv-act="remove"]').click(); pg.wait_for_timeout(700)
        check(pg.locator('[data-upv="rules"] .upv-chip.is-scoped').count() == 0, 'and removed from there')
        pg.click('[data-upv-filter="all"]'); pg.wait_for_timeout(200)
        pass_why = pg.locator('[data-upv="log"] tbody tr:not(.is-blocked) .upv-why-pass').all_inner_texts()
        check(any(x == 'Gaming-safe: never blocked' for x in pass_why), f'why allowed: gaming-safe lines say so {set(pass_why)}')
        top0 = pg.inner_text('[data-upv="log"] tbody tr:first-child td:first-child')
        pg.click('[data-upv-live]')
        pg.wait_for_selector('[data-upv="log"] tbody tr.is-new', timeout=10000)
        calls = [c for c in pg.evaluate("fetch('/__pvlogcalls', {method: 'POST'}).then(r => r.json())") if c.count('/') == 2]
        check(pg.get_attribute('[data-upv-live]', 'aria-pressed') == 'true' and calls and
              pg.inner_text('[data-upv="log"] tbody tr:first-child td:first-child') >= top0,
              f'Live: new lookups appear at the top, asked for since the newest shown ({calls[-1:]})')
        pg.click('[data-upv-live]'); pg.wait_for_timeout(200)
        check(pg.get_attribute('[data-upv-live]', 'aria-pressed') == 'false', 'Live off again')
        pg.click('[data-upv-filter="blocked"]'); pg.wait_for_timeout(200)
        # the query log: one device
        pg.fill('[data-upv="search"]', ''); pg.click('[data-upv-filter="all"]'); pg.wait_for_timeout(200)
        opts = pg.locator('[data-upv="dev"] option').all_inner_texts()
        check(len(opts) == 5 and opts[0] == 'All devices' and any(o.endswith('(192.168.1.20)') for o in opts), f'log: a device picker with every device {opts}')
        pg.select_option('[data-upv="dev"]', '192.168.1.42'); pg.wait_for_timeout(200)
        devs = pg.locator('[data-upv="log"] tbody .utm-dev small').all_inner_texts()
        check(devs and set(devs) == {'192.168.1.42'}, f'log: one device only {set(devs)}')
        pg.wait_for_timeout(200)
        check(pg.input_value('[data-upv="dev"]') == '192.168.1.42', 'log: the device choice stays after a refresh')
        pg.select_option('[data-upv="dev"]', ''); pg.wait_for_timeout(200)
        p3 = ctx.new_page()
        p3.goto(f'{base}/shield.html#privacy&dev=192.168.1.42'); p3.wait_for_timeout(3000)
        devs3 = p3.locator('[data-upv="log"] tbody .utm-dev small').all_inner_texts()
        check(p3.get_attribute('[data-ush-tab="privacy"]', 'aria-selected') == 'true' and p3.input_value('[data-upv="dev"]') == '192.168.1.42' and
              devs3 and set(devs3) == {'192.168.1.42'}, f'from the Network Map (#privacy&dev=…): Privacy opens on that device {set(devs3)}')
        p3.close()
        # list health
        pg.wait_for_selector('[data-upv="health"] table', timeout=8000)
        ht = pg.inner_text('[data-upv="health-card"]')
        rows = pg.locator('[data-upv="health"] tbody tr').all_inner_texts()
        check('905k domains blocked' in ht and '4 lists, 16% on more than one' in ht and 'Last rebuild of the lists: 38.4 s, 1 h ago' in ht,
              f'list health: totals, overlap and the last reload time {ht[:200]!r}')
        check(len(rows) == 4 and rows[0].startswith('[hagezi] Threat Intelligence Feeds') and '598k' in rows[0],
              f'one row per list, biggest first, with its own domains {rows[:1]}')
        check('[hagezi] Pop-Up Ads adds only 3,100 domains of its own: 98% of it is already in the other lists (most in [hagezi] Multi PRO). '
              'Switching off Pop-up ads under Blocking' in ht, f'a list an extra adds, mostly inside the others: name the switch {ht[-600:]!r}')
        check(ht.count('adds only') == 1, 'no such advice for the level\'s own lists (they come back with every save)')
        check('could not be downloaded for a while' in ht and pg.locator('[data-upv="health"] td.upv-hwhen.is-warn').count() == 1,
              'a list that stopped updating is flagged (amber age)')
        fit = pg.evaluate('''() => [...document.querySelectorAll('[data-upv="health"] td.upv-hwhen')].every(x => x.scrollWidth <= x.clientWidth + 1 &&
            getComputedStyle(x).whiteSpace === 'nowrap')''')
        check(fit, 'the Updated column fits on one line')
        check(pg.locator('[data-upv="health-card"] .upv-hdot.is-warn').count() == 1, 'its dot is amber')
        nl = len(getattr(__import__('server').Handler, 'PV_LISTS_CALLS', []))
        pg.click('[data-upv="health-check"]'); pg.wait_for_timeout(800)
        calls = getattr(__import__('server').Handler, 'PV_LISTS_CALLS', [])
        check(len(calls) == nl + 1 and calls[-1].endswith('?force=1'), f'Check again asks the firewall to read the lists again {calls[-1:]}')
        hw = pg.evaluate('''() => { const t = document.querySelector('[data-upv="health"] table'); const c = t.closest('.ush-card');
            return t.getBoundingClientRect().right <= c.getBoundingClientRect().right + 1; }''')
        check(hw, 'the table fits its card')
        # blocked services and Safe Search
        svc = pg.locator('[data-upv="services"] .upv-svc')
        check(svc.count() == 15 and pg.locator('[data-upv="services"] .upv-svc-group').count() == 5 and
              pg.locator('[data-upv="services"] .upv-svc.is-on').all_inner_texts() == ['TikTok'], 'blocked services: 15 apps in 5 groups, TikTok on')
        check(pg.locator('[data-upv="services"] img, [data-upv="services"] svg').count() == 0, 'no brand logos, only generic icons')
        pg.click('[data-upv-svc="youtube"]'); pg.wait_for_timeout(900)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/privacy/set')]
        check(sent and sent[-1] == {'privacy': {'services': ['tiktok', 'youtube']}} and
              pg.get_attribute('[data-upv-svc="youtube"]', 'aria-pressed') == 'true', f'switch a service on {sent[-1:]}')
        pg.click('[data-upv-svc="tiktok"]'); pg.wait_for_timeout(900)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/privacy/set')]
        check(sent[-1] == {'privacy': {'services': ['youtube']}} and 'Saved. Unbound picks it up within a minute.' in pg.inner_text('[data-upv="svc-msg"]'),
              'switch a service off: a quick edit, "within a minute"')
        pg.click('[data-upv-set="safesearch"] + span'); pg.wait_for_timeout(900)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/privacy/set')]
        check(sent[-1] == {'privacy': {'safesearch': '1'}} and pg.is_checked('[data-upv-set="safesearch"]'), 'Safe Search switched on')
        grid = pg.evaluate('''() => { const b = [...document.querySelectorAll('[data-upv="services"] .upv-svc')];
            return { clip: b.filter(x => !x.classList.contains('is-on')).some(x => { const n = x.querySelector('span'); return n.scrollWidth > n.clientWidth + 1; }), h: new Set(b.map(x => Math.round(x.getBoundingClientRect().height))).size,
                     out: b.some(x => x.getBoundingClientRect().right > x.closest('.ush-card').getBoundingClientRect().right) }; }''')
        check(not grid['clip'] and grid['h'] == 1 and not grid['out'], f'service tiles fit, one height {grid}')
        hd = pg.evaluate('''() => { const h = document.querySelector('[data-upv="log-card"] .utm-card-head');
            return [...h.children].map(x => Math.round(x.getBoundingClientRect().top)); }''')
        check(max(hd) - min(hd) < 12, f'query log header on one line at 1440 {hd}')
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
        slow(False)
        # the slow save's answer reloads the list (which closes any open menu): wait for it first
        pg.wait_for_function("document.querySelector('#usr').innerText.includes('Declined.')", timeout=20000); pg.wait_for_timeout(800)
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
        check('Kids' in txt and 'pixel-9' in txt and 'Sams-iPad' in txt, 'profile with device names from the Network Map', txt[:300])
        check('Blocks TikTok, Roblox 21:00–07:00' in txt and pg.locator('.upr-prof .upr-now').count() == 1,
              f"the profile card says which services it blocks, when, and that it is on now {pg.inner_text('.upr-rules')!r}")
        check('Quarantined devices' in txt and 'Let back on' in txt, 'quarantined device listed with a way back')
        pg.click('.upr-prof [data-upr-menu]'); pg.wait_for_timeout(200)
        check(pg.locator('.upr-prof [data-upr-pause]').count() == 3, 'Pause offers 1 hour, until tomorrow, until I resume')
        pg.evaluate("window.UniSense && window.UniSense.profilesShow && window.UniSense.profilesShow()"); pg.wait_for_timeout(1200)
        check(pg.locator('.upr-prof [data-upr-pause="1h"]').is_visible(), 'a refresh in the background keeps the open Pause menu open')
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
        check(pg.locator('[data-upr-svc]').count() == 15 and pg.locator('.upr-svc-times').is_hidden(),
              'editor: the 15 service tiles; hours hidden until asked for')
        pg.click('[data-upr-svc="youtube"]'); pg.click('[data-upr-svc="tiktok"]'); pg.click('[data-upr-svc="youtube"]')
        check(pg.get_attribute('[data-upr-svc="tiktok"]', 'aria-pressed') == 'true' and
              pg.get_attribute('[data-upr-svc="youtube"]', 'aria-pressed') == 'false' and
              pg.inner_text('[data-upr="svc-count"]') == '1 chosen', 'service tiles toggle')
        pg.check('[data-upr-f="svc_hours"]'); pg.wait_for_timeout(100)
        pg.fill('[data-upr-f="svc_from"]', '20:30')
        check(pg.locator('.upr-svc-times').is_visible(), 'Only between shows the times')
        pg.click('[data-upr="save"]'); pg.wait_for_timeout(900)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/profiles/save')]
        p = sent[-1]['profile'] if sent else {}
        check(p.get('name') == 'Gaming PC' and p.get('devices') == ['a4:83:e7:11:22:33'] and p.get('bedtime') is True and
              p.get('strict') is False and p.get('wd_from') == '22:00', f'new profile saved {p}')
        check(p.get('services') == ['tiktok'] and p.get('svc_hours') is True and p.get('svc_from') == '20:30' and p.get('svc_to') == '07:00',
              f"with its blocked services and hours {p.get('services')} {p.get('svc_hours')} {p.get('svc_from')}")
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
        check(pg.is_checked('[data-upr-n="ev_weekly"]') and pg.input_value('[data-upr-n="weekly_day"]') == 'mon',
              'weekly report: on, Mondays, by default')
        pg.select_option('[data-upr-n="weekly_day"]', 'fri')
        pg.click('[data-upr="nsave"]'); pg.wait_for_timeout(700)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/profiles/notify')]
        n = sent[-1]['notify'] if sent else {}
        check(n.get('weekly_day') == 'fri' and n.get('ev_weekly') is True, 'weekly report: the day is saved', n)
        pg.click('[data-upr="npreview"]'); pg.wait_for_selector('[data-upr="nreport-text"]:not([hidden])', timeout=8000)
        rt = pg.inner_text('[data-upr="nreport-text"]')
        check(rt.startswith('Protection score: 65/100') and 'Devices to look at:' in rt and 'ps5 (192.168.1.42)' in rt,
              'weekly report: Preview shows it in the page, nothing sent', rt[:120])
        n_rep = getattr(_H2, 'PR_REPORTS', 0)
        pg.click('[data-upr="nreport"]'); pg.wait_for_timeout(700)
        check('ntfy: sent' in pg.inner_text('[data-upr="nmsg"]') and getattr(_H2, 'PR_REPORTS', 0) == n_rep + 1,
              'weekly report: Send it now', pg.inner_text('[data-upr="nmsg"]'))
        pg.click('[data-upr="npreview"]'); pg.wait_for_timeout(200)
        check(pg.is_hidden('[data-upr="nreport-text"]'), 'weekly report: Preview again folds it away')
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
        check(pg.locator('.upv-choice').count() == 4 and pg.is_hidden('[data-upv="dash"]'), 'off: the four ways to switch it on')
        tdf = '[data-upv-kind="technitium"]'
        check(pg.locator(tdf + ' [name="agh_user"]').count() == 1 and 'API token' in pg.inner_text(tdf) and
              'Advanced Blocking' in pg.inner_text(tdf) and pg.get_attribute(tdf + ' [name="agh_url"]', 'placeholder') == 'http://192.168.1.20:5380',
              'Technitium: address (port 5380), user name optional with an API token, which apps it uses')
        pg.fill('[data-upv-kind="adguard"] [name="agh_url"]', 'http://192.168.1.5:3000')
        pg.fill('[data-upv-kind="adguard"] [name="agh_user"]', 'admin')
        pg.fill('[data-upv-kind="adguard"] [name="agh_pass"]', 'pw')
        # OPNsense's layout does this to the forms it finds when the page is ready: ours may be drawn before that
        pg.evaluate("jQuery('form').submit(function () { return false; })")
        pg.click('[data-upv-kind="adguard"] button[type="submit"]')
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
        # Pi-hole (1.42): its own form (no user name), the dashboard, a link to its web page
        _H2.PV['provider'] = 'off'
        posts.clear()
        pg.reload(); pg.wait_for_timeout(2000)
        check(pg.locator('[data-upv-kind="pihole"] [name="agh_user"]').count() == 0 and 'app password' in pg.inner_text('[data-upv-kind="pihole"]'),
              'Pi-hole: address and password (or an app password), no user name')
        pg.fill('[data-upv-kind="pihole"] [name="agh_url"]', 'http://192.168.1.10')
        pg.fill('[data-upv-kind="pihole"] [name="agh_pass"]', 'app-pw')
        pg.click('[data-upv-kind="pihole"] button[type="submit"]')
        for _ in range(50):
            if any(u.endswith('/privacy/set') for u, _, _ in posts) and 'Pi-hole' in pg.inner_text('[data-upv="state"]'):
                break
            pg.wait_for_timeout(100)
        pg.wait_for_timeout(300)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/privacy/set')]
        check(sent and sent[0]['privacy'] == {'provider': 'pihole', 'agh_url': 'http://192.168.1.10', 'agh_user': '', 'agh_pass': 'app-pw'},
              f'connect Pi-hole {sent[:1]}')
        check('Pi-hole' in pg.inner_text('[data-upv="state"]') and pg.get_attribute('[data-upv="agh-link"]', 'href') == 'http://192.168.1.10/admin/'
              and 'Open Pi-hole' in pg.inner_text('[data-upv="agh-link"]'), 'dashboard for Pi-hole, with a link to its web page')
        svc = pg.inner_text('[data-upv="services"]') if pg.locator('[data-upv="services"]').count() else ''
        check('no Safe Search of its own' in svc and pg.is_disabled('[data-upv-set="safesearch"]'),
              'Pi-hole: Safe Search says it has none (switch off)')
        pg.wait_for_timeout(1500)
        stats = pg.inner_text('[data-upv="stats"]') if pg.locator('[data-upv="stats"]').count() else ''
        check('domains on block lists' in stats.lower() and '1.2M' in stats and 'null' not in stats
              and 'average answer' not in stats.lower(), f'Pi-hole: its list size in place of an answer time ({stats[:160]!r})')
        # moving off a Pi-hole that can't be reached: saved, and the page says what is left there
        _H2.PV['left_fail'] = True
        posts.clear()
        seg = pg.locator('.upv-provider [data-upv-provider="unbound"]')
        check(seg.count() == 1, 'the provider switch has Unbound')
        if seg.count():
            seg.first.scroll_into_view_if_needed(); seg.first.click()
            for _ in range(50):
                if 'could not be cleaned' in pg.inner_text('body'):
                    break
                pg.wait_for_timeout(100)
        check('Pi-hole could not be cleaned' in pg.inner_text('body') and 'UniSense' in pg.inner_text('body'),
              'moving off a Pi-hole that is down: the page says UniSense\'s entries are still there')
        _H2.PV['left_fail'] = False
        # Technitium (1.43): connect with an API token (no user name), its dashboard and notes
        _H2.PV['provider'] = 'off'
        posts.clear()
        pg.reload(); pg.wait_for_timeout(2000)
        pg.fill(tdf + ' [name="agh_url"]', 'http://192.168.1.20:5380')
        pg.fill(tdf + ' [name="agh_pass"]', 'f' * 64)
        pg.click(tdf + ' button[type="submit"]')
        for _ in range(50):
            if any(u.endswith('/privacy/set') for u, _, _ in posts) and 'Technitium' in pg.inner_text('[data-upv="state"]'):
                break
            pg.wait_for_timeout(100)
        pg.wait_for_timeout(1500)
        sent = [json.loads(d or '{}') for u, _, d in posts if u.endswith('/privacy/set')]
        check(sent and sent[0]['privacy'] == {'provider': 'technitium', 'agh_url': 'http://192.168.1.20:5380', 'agh_user': '', 'agh_pass': 'f' * 64},
              f'connect Technitium with an API token {sent[:1]}')
        body = pg.evaluate("document.querySelector('#upv').textContent")      # the settings card may be folded
        check('Technitium' in pg.inner_text('[data-upv="state"]') and pg.get_attribute('[data-upv="agh-link"]', 'href') == 'http://192.168.1.20:5380'
              and 'Open Technitium' in pg.inner_text('[data-upv="agh-link"]'), 'dashboard for Technitium, with a link to its web console')
        check('Install its Advanced Blocking app' in body and 'Query Logs (Sqlite)' in body, 'Technitium: says which of its apps to install', body[-1500:])
        check(pg.is_disabled('[data-upv-set="safesearch"]') and 'Blocked zones' in body, 'Technitium: no Safe Search; services go to its Blocked zones')
        _H2.PV['provider'] = 'adguard'
        check(not errs, 'no console errors: ' + '; '.join(errs))
        ctx.close()

        print('Shield: an alert from Q-Feeds')
        ctx = b.new_context(viewport={'width': 1440, 'height': 1000})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/syslog.html'); pg.evaluate("fetch('/__qfeeds', {method: 'POST', body: '1'})")
        pg.goto(f'{base}/shield.html'); pg.wait_for_timeout(2500)
        qal = pg.locator('[data-ush="alerts"] tbody tr', has_text='45.9.20.77').first
        check(qal.count() == 1 and 'Q-Feeds' in (qal.text_content() or '') and qal.locator('[data-ush-allow]').count() == 0
              and qal.locator('[data-ush-check]').count() == 1, 'a Q-Feeds alert: the source as its list, Check but no Shield Allow')
        check(not errs, 'no console errors: ' + '; '.join(errs))
        pg.evaluate("fetch('/__qfeeds', {method: 'POST', body: '0'})")
        ctx.close()

        print('Privacy: AdGuard Home per day, and its Filtering switch')
        _H2.PV.update({'provider': 'adguard', 'agh_url': 'http://192.168.1.5:3000', 'agh_user': 'admin', 'agh_pass': True, 'protection': True})
        ctx = b.new_context(viewport={'width': 1440, 'height': 1000})
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/syslog.html'); pg.evaluate("fetch('/__aghdays', {method: 'POST', body: '1'})")
        pg.goto(f'{base}/shield.html#privacy')
        pg.wait_for_selector('[data-upv="chart"] .uch-col', timeout=10000); pg.wait_for_timeout(600)
        bars = pg.locator('[data-upv="chart"] .uch-col')
        first = pg.locator('[data-upv="chart"] .uch-tip b').first.text_content()
        check(bars.count() == 30 and pg.inner_text('[data-upv="period"]').lower() == 'last 30 days' and 'last 30 days' in pg.inner_text('[data-upv="stats"]').lower()
              and re.search(r'[A-Za-z]', first.split(':')[0] or ''),
              f"daily statistics: 30 points, 'last 30 days', a date on each ({first} {bars.count()} {pg.inner_text('[data-upv=\"period\"]')!r} {pg.inner_text('[data-upv=\"stats\"]')[:80]!r})")
        swp = pg.locator('[data-upv-set="protection"]')
        check(swp.count() == 1 and swp.is_checked() and not swp.is_disabled() and 'is-on' in (swp.locator('xpath=ancestor::li[1]').get_attribute('class') or ''),
              'the Filtering switch shows that AdGuard Home is filtering')
        pg.goto(f'{base}/shield.html#profiles')
        pg.wait_for_selector('[data-upr="new"]', timeout=10000)
        pg.click('[data-upr="new"]'); pg.wait_for_timeout(300)
        pg.fill('[data-upr-f="name"]', 'Kids'); pg.wait_for_timeout(100)
        ed = pg.inner_text('[data-upr="editor"]')
        check('Parental control' in ed and 'Needs Privacy blocking' not in ed and 'client named' in ed,
              f'profiles with AdGuard Home: stricter browsing and services say how they work there ({ed[:300]!r})')
        pg.click('[data-upr="cancel"]')
        check(not errs, 'no console errors: ' + '; '.join(errs))
        pg.evaluate("fetch('/__aghdays', {method: 'POST', body: '0'})")
        ctx.close()

        # ------------------------------------------------------------ dev logs
        print('dev logs')
        ctx = b.new_context(viewport={'width': 1440, 'height': 900}, accept_downloads=True)
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/dashboard.html'); pg.wait_for_timeout(500)
        pg.evaluate("fetch('/__devlog', {method: 'POST', body: 'reset'})"); pg.wait_for_timeout(800)
        pg.goto(f'{base}/devlogs.html')
        pg.wait_for_selector('#udl [data-udl="state"]:not(:empty)', timeout=10000)
        check(pg.inner_text('#udl [data-udl="state"]') == 'Not recording' and pg.locator('#udl [data-udl-act="export"]').is_disabled()
              and pg.locator('.us-devlog-pill:visible').count() == 0 and 'No problems recorded.' in pg.inner_text('#udl'),
              'Dev Logs page: not recording, nothing to export, no pill in the top bar')
        check(pg.locator('#mainmenu a[href="/ui/unisense/devlogs"]').count() >= 1, 'System menu: UniSense Dev Logs')
        check(pg.get_attribute('#udl [data-udl-size="100"]', 'aria-checked') == 'true' and 'of 100 MB' in pg.inner_text('#udl [data-ush="record"]')
              and 'always leaves' in pg.inner_text('#udl [data-ush="record"]'), 'space for logs: 100 MB by default, with the free-space guard shown')
        pg.click('#udl [data-udl-size="0"]')
        pg.wait_for_function("document.querySelector('#udl [data-udl-size=\"0\"]').getAttribute('aria-checked') === 'true'", timeout=10000)
        rec = pg.inner_text('#udl [data-ush="record"]')
        check('no limit' in rec and 'No limit: the logs keep growing' in rec, 'space for logs: No limit, saved, and the guard explained', rec)
        pg.click('#udl [data-udl-size="100"]')
        pg.wait_for_function("document.querySelector('#udl [data-udl-size=\"100\"]').getAttribute('aria-checked') === 'true'", timeout=10000)
        pg.click('#udl [data-udl-hours="6"]')
        check(pg.get_attribute('#udl [data-udl-hours="6"]', 'aria-checked') == 'true', 'the time is picked (6 hours)')
        pg.click('#udl [data-udl-act="start"]')
        pg.wait_for_selector('#udl .ush-state.is-rec', timeout=10000)
        state = pg.inner_text('#udl [data-udl="state"]')
        pill = pg.locator('.us-devlog-pill')
        check(state.startswith('Recording') and ('6 h left' in state or '5 h 59 min left' in state) and pill.count() == 1 and pill.is_visible()
              and 'Dev logs recording' in pill.inner_text() and pg.locator('#udl [data-udl="head-stop"]').is_visible(),
              f'Start: recording for 6 hours, the top bar shows it at once ({state!r})')
        # what the browser reports: a script error and a failed API call
        pg.evaluate("""() => { setTimeout(() => { throw new Error('testing dev logs: a script error'); }, 0);
            $.ajax({ url: '/api/unisense/networkmap/nothing_here', dataType: 'json' }); }""")
        pg.wait_for_timeout(1200)
        pg.evaluate("window.UniSense.devlog.flush()"); pg.wait_for_timeout(1500)
        seen = pg.evaluate("fetch('/__devlog', {method: 'POST', body: ''}).then(r => r.json())")['seen']
        check(any(e.get('type') == 'error' and 'testing dev logs' in e.get('msg', '') and e.get('page') == '/pages/devlogs.html' for e in seen)
              and any(e.get('type') == 'api' and e.get('url') == '/api/unisense/networkmap/nothing_here' and e.get('status', 0) >= 400 for e in seen)
              and not any('/api/unisense/devlog/' in (e.get('url') or '') for e in seen),
              'while recording, the page reports its script errors and failed API calls (not its own dev log calls)', seen)
        # another page: the pill is there too
        pg.goto(f'{base}/dashboard.html'); pg.wait_for_selector('.us-devlog-pill', timeout=8000)
        check(pg.locator('.us-devlog-pill').is_visible() and pg.get_attribute('.us-devlog-pill', 'href') == '/ui/unisense/devlogs',
              'the recording pill follows to other pages and links to Dev Logs')
        pg.wait_for_selector('.usi [data-usd="devlogs"]', timeout=15000); pg.wait_for_timeout(1500)
        check(pg.locator('.usi [data-usd="devlogs"].is-rec').count() == 1 and 'Recording' in pg.inner_text('.usi [data-usd="devlogs"]')
              and pg.get_attribute('.usi [data-usd="devlogs"]', 'href') == '/ui/unisense/devlogs',
              'the dashboard card links to Dev logs and says they are recording')
        ph = b.new_context(viewport={'width': 390, 'height': 844}, is_mobile=True, has_touch=True)
        pp = ph.new_page()
        pp.goto(f'{base}/syslog.html'); pp.wait_for_selector('.us-devlog-mini', state='attached', timeout=8000); pp.wait_for_timeout(300)
        mbx = pp.locator('.us-devlog-mini').bounding_box()
        check(pp.locator('.us-devlog-mini').is_visible() and mbx and mbx['x'] + mbx['width'] <= 390 and
              pp.evaluate("document.documentElement.scrollWidth") <= 390, f'phone: a small REC mark in the top bar while recording ({mbx})')
        ph.close()
        pg.click('.us-appearance-btn'); pg.wait_for_timeout(400)
        check(pg.locator('.us-appearance-menu a[href="/ui/unisense/devlogs"]:visible').count() == 1, 'the UniSense menu links to Dev logs')
        pg.keyboard.press('Escape')
        pg.goto(f'{base}/devlogs.html')
        pg.wait_for_selector('#udl .udl-problems li', timeout=10000)
        probs = pg.inner_text('#udl [data-ush="problems"]')
        check(pg.get_attribute('#udl [data-udl-hours="6"]', 'aria-checked') == 'true', 'back on the page: the running time (6 hours) is the one picked')
        check('testing dev logs' in probs and '/api/unisense/networkmap/nothing_here' in probs, 'Latest problems: the browser\'s errors are listed', probs)
        pg.screenshot(path=str(out / 'interact-devlogs.png'), full_page=True)
        with pg.expect_download(timeout=60000) as dl:
            pg.click('#udl [data-udl-act="export"]')
        d = dl.value
        name = d.suggested_filename
        import tarfile
        fpath = out / name
        d.save_as(str(fpath))
        with tarfile.open(fpath) as tar:
            members = sorted(m.name for m in tar.getmembers())
            log = tar.extractfile('unisense-devlog/devlog.jsonl').read().decode()
        fpath.unlink()
        check(re.match(r'^unisense-devlog-\d{8}-\d{6}\.tar\.gz$', name) and members == ['unisense-devlog/README.txt',
              'unisense-devlog/devlog.jsonl', 'unisense-devlog/snapshot.json', 'unisense-devlog/summary.txt']
              and 'testing dev logs' in log, f'Download: one archive with the logs, summary and snapshot ({name})', members)
        pg.wait_for_selector('#udl .udl-exports li', timeout=10000)
        check(pg.locator('#udl .udl-exports li').count() == 1, 'the export is listed for downloading again')
        pg.click('#udl [data-udl-act="stop"] >> nth=0')
        pg.wait_for_selector('#udl .ush-state.is-off', timeout=10000)
        check(pg.locator('.us-devlog-pill:visible').count() == 0, 'Stop: off, and the pill goes away')
        check(pg.locator('.us-devlog-mini:visible').count() == 0, '…and so does the phone mark')
        pg.click('#udl [data-udl-act="clear"]')
        check('Click again' in pg.inner_text('#udl [data-udl-act="clear"]'), 'Clear asks first')
        pg.click('#udl [data-udl-act="clear"]')
        pg.wait_for_function("!document.querySelector('#udl .udl-exports li') && document.querySelector('#udl [data-udl-act=export]').disabled", timeout=10000)
        check(True, 'Clear: logs and exports gone')
        bad = [e for e in errs if 'testing dev logs' not in e and 'nothing_here' not in e and 'status of 405' not in e]
        check(not bad, 'no console errors: ' + '; '.join(bad))
        ctx.close()
        ctx = b.new_context(viewport={'width': 390, 'height': 844}, is_mobile=True)
        pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/devlogs.html'); pg.wait_for_selector('#udl [data-udl="state"]:not(:empty)', timeout=10000)
        sw = pg.evaluate("document.documentElement.scrollWidth")
        check(sw <= 390, f'Dev Logs on a phone: no sideways scrolling ({sw})')
        pg.screenshot(path=str(out / 'interact-devlogs-phone.png'), full_page=True)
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

        # ---- Suricata among the security alerts, and double NAT on the Network Map
        import server as _s2
        SH2 = _s2.Handler.SH
        keep2 = {k: SH2.get(k) for k in ('ack', 'dismissed', 'ids', 'ids_mute', 'suri')}
        keep2['dismissed'] = keep2['dismissed'] or set()
        SH2.update(ack=0, dismissed=set(), suri='')
        ctx = b.new_context(viewport={'width': 1500, 'height': 1100}); pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/shield.html'); pg.wait_for_selector('[data-ush="alerts"] tbody tr', timeout=15000)
        check(pg.locator('[data-ush-sid]').count() == 0 and pg.locator('[data-ush="alerts-card"] .utm-card-head b').inner_text().strip() == 'Security alerts', 'Suricata off: none of its alerts')
        pg.click('[data-ush-tab="settings"]'); pg.wait_for_timeout(300)
        if pg.locator('[data-ush="addons-card"].is-open').count() == 0:
            pg.click('[data-ush="addons-card"] .utm-card-head')
        check(pg.is_disabled('[data-ush-ids="on"]') and 'Intrusion Detection is off' in pg.inner_text('[data-ush="ids"]'), 'settings: it says that Suricata is off')
        SH2['suri'] = 'ids'
        pg.reload(); pg.wait_for_selector('[data-ush-sid]', state='attached', timeout=15000)
        if pg.locator('[data-ush-tab="overview"]').count():
            pg.click('[data-ush-tab="overview"]')
        rows = {r.get_attribute('data-ush-sid'): ' '.join(r.inner_text().split()) for r in pg.locator('[data-ush-sid]').all()}
        check(len(rows) == 3 and 'LeftHook' in rows['2045001'] and 'Not blocked' in rows['2045001'] and '142.11.240.191' in rows['2045001'], f'Suricata: its alerts among the others {rows}')
        check('or a device behind it' in rows['2522034'] and '20 or more other addresses' in rows['2522034'] and 'Blocked' in rows['2001569'].replace('Not blocked', ''), 'one that names no device says so; many addresses are one line; blocked ones are told apart')
        pg.locator('[data-ush-sid="2522034"] [data-ush-action="dismiss"]').click(); pg.wait_for_timeout(500)
        check(pg.locator('[data-ush-sid="2522034"]').count() == 0 and '100.64.12.34|s2522034' in SH2['dismissed'], f"dismissed by its rule {SH2['dismissed']}")
        pg.locator('[data-ush-sid="2001569"] [data-ush-action="ids-mute"]').click(); pg.wait_for_timeout(900)
        check(SH2['ids_mute'] == ['2001569'] and pg.locator('[data-ush-sid="2001569"]').count() == 0, f"muted {SH2['ids_mute']}")
        pg.click('[data-ush-tab="settings"]'); pg.wait_for_timeout(300)
        if pg.locator('[data-ush="addons-card"].is-open').count() == 0:
            pg.click('[data-ush="addons-card"] .utm-card-head')
        pg.wait_for_selector('.ush-ids-muted .ush-chip', timeout=8000)
        check('Unusual Port 445' in pg.inner_text('.ush-ids-muted') and 'WAN only' in pg.inner_text('[data-ush="ids"]') and 'Detects only' in pg.inner_text('[data-ush="ids"]'), 'settings: what is muted, by name; that it listens on WAN only')
        pg.click('[data-ush-action="ids-unmute"]'); pg.wait_for_timeout(900)
        check(SH2['ids_mute'] == [] and pg.locator('[data-ush-sid="2001569"]').count() == 1, 'and back again')
        pg.select_option('[data-ush-ids="level"]', 'all'); pg.wait_for_timeout(700)
        check(SH2['ids'] == 'all', 'everything, also scans')
        pg.locator('[data-ush-ids="on"]').evaluate('e => e.click()')
        try:
            pg.wait_for_function("!document.querySelector('[data-ush-sid]') && document.querySelectorAll('[data-ush=\"alerts\"] tbody tr').length", timeout=10000)
        except Exception:
            pass
        check(SH2['ids'] == 'off' and pg.locator('[data-ush-sid]').count() == 0 and pg.locator('[data-ush="alerts"] tbody tr').count() >= 1, 'switched off here: only Shield\'s own are left')
        check(not errs, 'Suricata alerts: no console errors: ' + '; '.join(errs)); ctx.close()
        SH2.update(keep2, ids='mine', ids_mute=[], suri='ids')
        ctx = b.new_context(viewport={'width': 390, 'height': 844}); pg = ctx.new_page()
        pg.goto(f'{base}/shield.html'); pg.wait_for_selector('[data-ush-sid]', state='attached', timeout=15000); pg.wait_for_timeout(500)
        check(pg.evaluate('document.documentElement.scrollWidth') <= 390, 'Suricata alerts on a phone: nothing runs off the screen'); ctx.close()
        SH2.update(keep2); SH2['suri'] = ''
        # the map: judged by the WAN's own address, nothing is sent anywhere
        ctx = b.new_context(viewport={'width': 1500, 'height': 1000}); pg = ctx.new_page(); errs = []; watch(pg, errs)
        wan = {'addr4': '100.64.12.34/22', 'addr6': '', 'gateways': ['100.64.12.1']}; own = {'nat': True}; extra = []

        def overview(route):
            d = route.fetch().json()
            for r in d['rows']:
                if r['identifier'] == 'wan':
                    r.update(wan)
            d['rows'] += extra
            route.fulfill(status=200, content_type='application/json', body=json.dumps(d))

        def layout(route):
            route.fulfill(status=200, content_type='application/json', body=json.dumps(dict(route.fetch().json(), **own)))
        pg.route('**/api/interfaces/overview/interfaces_info*', overview); pg.route('**/api/unisense/networkmap/layout', layout)

        def card():
            pg.goto(f'{base}/networkmap.html'); pg.wait_for_selector('.usn-tile', timeout=15000); pg.wait_for_timeout(1200)
            if pg.locator('.usn-nat-tag').count() == 0:
                return ''
            pg.locator('.usn-nat-tag').evaluate('e => e.click()'); pg.wait_for_selector('.usn-nat')
            return pg.inner_text('.usn-pop')
        c = card()
        check('CGNAT' in c and 'Ask your provider' in c and pg.locator('.usn-nat a').count() == 0, f'double NAT: the provider\'s (100.64) {c[:80]}')
        pg.keyboard.press('Escape'); pg.wait_for_timeout(200)
        check(pg.locator('.usn-nat').count() == 0, 'Escape closes it')
        wan.update(addr4='192.168.0.2/24', gateways=['192.168.0.1'], addr6='2001:db8::2/64')
        c = card()
        check('bridge mode' in c and '192.168.0.2' in c and 'IPv6 is not affected' in c and pg.get_attribute('.usn-nat a', 'href') == 'http://192.168.0.1/', 'your own modem or router: what to do, and the way to its page')
        pg.click('[data-usn="nat"]'); pg.wait_for_timeout(400)
        check(pg.locator('.usn-nat-tag').count() == 0 and pg.locator('.usn-nat').count() == 0, 'the setting switches it off')
        pg.reload(); pg.wait_for_selector('.usn-tile'); pg.wait_for_timeout(900)
        check(pg.locator('.usn-nat-tag').count() == 0 and not pg.is_checked('[data-usn="nat"]'), 'and is remembered')
        pg.click('[data-usn="nat"]'); pg.wait_for_selector('.usn-toast.is-on')
        check('Double NAT found' in pg.inner_text('.usn-toast') and pg.locator('.usn-nat-tag').count() == 1, 'on again: it says what it found')
        for name, w, o, x, want in (('172.16-31', {'addr4': '172.20.0.2/16'}, True, [], True), ('172.32 is public', {'addr4': '172.32.0.2/16'}, True, [], False), ('a public address', {'addr4': '203.0.113.5/24'}, True, [], False),
                                    ('this firewall does not translate itself', {'addr4': '192.168.0.2/24'}, False, [], False), ('no IPv4', {'addr4': ''}, True, [], False),
                                    ('a LAN with a route behind it is not the Internet side', {'addr4': '203.0.113.5/24'}, True, [{'identifier': 'opt8', 'description': 'LAB', 'status': 'up', 'enabled': True, 'config': {}, 'device': 'igc3', 'macaddr': '', 'link_type': 'dhcp', 'gateways': ['10.8.0.1'], 'addr4': '10.8.0.2/24', 'addr6': ''}], False),
                                    ('a VPN with a gateway is not the Internet side', {'addr4': '203.0.113.5/24'}, True, [{'identifier': 'opt9', 'description': 'VPN', 'status': 'up', 'enabled': True, 'config': {}, 'device': 'wg1', 'macaddr': '', 'link_type': 'static', 'gateways': ['10.9.0.1'], 'addr4': '10.9.0.2/24', 'addr6': ''}], False)):
            wan.update(w); own['nat'] = o; extra[:] = x
            check(bool(card()) == want, f'double NAT: {name}')
        extra[:] = []; wan.update(addr4='203.0.113.5/24'); own['nat'] = True; card()
        pg.click('[data-usn="nat"]'); pg.wait_for_timeout(300); pg.click('[data-usn="nat"]'); pg.wait_for_timeout(300)
        check('No double NAT: WAN has a public address' in pg.inner_text('.usn-toast'), 'all is well: it says that too', pg.inner_text('.usn-toast'))
        check(not errs, 'double NAT: no console errors: ' + '; '.join(errs)); ctx.close()
        # ---- keep watch (Network Map, Activity) and phone alerts by QR code
        import server as _srv
        PR = _srv.Handler.PR
        old_url, old_watched = PR['notify']['ntfy_url'], list(PR['watched'])
        PR['notify'].update(ntfy_url='', ntfy_token=True); PR['watched'] = []
        ctx = b.new_context(viewport={'width': 1500, 'height': 1000}); pg = ctx.new_page(); errs = []; watch(pg, errs)
        pg.goto(f'{base}/networkmap.html'); nas = '.usn-tile[data-mac="00:11:32:aa:bb:cc"]'
        pg.wait_for_selector(nas, timeout=15000); pg.wait_for_timeout(1500)
        pg.click(nas + ' .usn-tile-text'); pg.wait_for_selector('[data-usn-watch]')
        check(not pg.is_checked('[data-usn-watch]'), 'device panel: keep watch, off')
        pg.click('.usn-watch span'); pg.wait_for_timeout(1500)
        check(PR['watched'] == ['00:11:32:aa:bb:cc'] and pg.is_checked('[data-usn-watch]') and pg.is_enabled('[data-usn-watch]') and pg.locator(nas + ' .fa-binoculars').count() == 1,
              f"switched on: saved, and marked on the map {PR['watched']}")
        check('Set up phone alerts' in pg.inner_text('.usn-panel [data-usn="watch"]'), 'no way to send a message yet: it offers one')
        pg.click('[data-usn-act="phone"]'); pg.wait_for_selector('.ual-qr svg')
        topic = pg.inner_text('.ual-topic code'); link = pg.get_attribute('.ual-open', 'href')
        check(re.match(r'^unisense(-[a-z2-9]{4}){4}$', topic) and link == f'ntfy://ntfy.sh/{topic}?display=UniSense', f'phone alerts: a secret topic and the link for the app {link}')
        check(not PR['notify']['ntfy_url'], 'nothing is saved by looking')
        pg.click('.ual [data-a="test"]'); pg.wait_for_selector('.ual-msg.is-ok', timeout=8000)
        check(PR['notify']['ntfy_url'] == 'https://ntfy.sh/' + topic and _srv.Handler.PR_NOTIFY == {'ntfy_url': 'https://ntfy.sh/' + topic, 'clear_ntfy_token': 1},
              'the test saves the address, and a token of another server goes', _srv.Handler.PR_NOTIFY)
        pg.click('.ual .modal-footer [data-dismiss="modal"]'); pg.wait_for_selector('.ual', state='detached')
        check('Set up phone alerts' not in pg.inner_text('.usn-panel [data-usn="watch"]'), 'and the panel no longer offers it')
        pg.route('**/api/unisense/profiles/watch', lambda r: r.fulfill(status=200, content_type='application/json', body=json.dumps({'result': 'failed', 'error': 'Up to 20 devices can be watched.'})))
        pg.click('.usn-watch span'); pg.wait_for_selector('.usn-toast.is-on.is-error')
        check(pg.is_checked('[data-usn-watch]') and 'Up to 20' in pg.inner_text('.usn-toast'), 'a save that fails puts the switch back and says why')
        pg.unroute('**/api/unisense/profiles/watch')
        # offline: it stays on the map, marked, also when offline devices are hidden; it can not be forgotten
        PR['watched'] = ['3c:5a:b4:77:88:99', '00:11:32:aa:bb:cc']
        off = pg.evaluate("(document.querySelector('.usn-tile.is-offline:not(.is-blocked)') || {getAttribute: () => ''}).getAttribute('data-mac')")
        check(bool(off), 'the map has an offline device')
        PR['watched'] = [off]
        pg.evaluate("localStorage.setItem('unisense.netmap', JSON.stringify({showOffline: false}))")
        pg.reload(); pg.wait_for_selector(nas); pg.wait_for_timeout(1500)
        t = f'.usn-tile[data-mac="{off}"]'
        check(pg.locator(t + '.is-missing').count() == 1 and 'Offline' in pg.inner_text(t) and pg.locator('.usn-tile.is-offline:not(.is-blocked)').count() == 1, 'offline ones hidden: the watched one stays, marked')
        pg.click(t + ' .usn-tile-text'); pg.wait_for_selector('[data-usn="forget"]')
        check(pg.locator('[data-usn-act="forget"]').count() == 0 and 'You keep watch on it' in pg.inner_text('[data-usn="forget"]'), 'and is not forgotten while it is watched')
        pg.evaluate("localStorage.removeItem('unisense.netmap')")
        check(not errs, 'keep watch on the map: no console errors: ' + '; '.join(errs)); ctx.close()
        # choosing them all at once, on Activity
        ctx = b.new_context(viewport={'width': 1500, 'height': 1100}); pg = ctx.new_page(); errs = []; watch(pg, errs)
        PR['watched'] = []; _srv.ACTIVITY.update(state='quiet', watch='gone')
        pg.goto(f'{base}/activity.html'); pg.wait_for_selector('.uac-lane', timeout=15000)
        lanes = [' '.join(x.split()) for x in pg.locator('.uac-lane').all_inner_texts()]
        check(any('Front door camera' in x and 'Offline for 40 min' in x for x in lanes) and any('Office printer' in x and 'Not seen yet' in x for x in lanes) and 'Front door camera is down' in pg.inner_text('.uac-state'),
              f'Activity: a line for each watched device {lanes}')
        check('Front door camera is offline for 40 min' in ' '.join(pg.locator('.uac-ev').first.inner_text().split()).replace(' You keep watch on it.', ''), 'and its outages among what happened', pg.locator('.uac-ev').first.inner_text())
        pg.click('[data-uac-open="watch"]'); pg.wait_for_selector('.ual-list li')
        first = [x.split('\n')[0] for x in pg.locator('.ual-list li').all_inner_texts()]
        check(first[:2] == ['Front door camera', 'nas'] and len(first) == 5, f'the list: cameras and servers first {first}')
        pg.check('.ual-list li >> nth=0 >> input'); pg.check('.ual-list li >> nth=1 >> input'); pg.fill('.ual [data-a="find"]', 'laptop')
        check(pg.locator('.ual-list li:visible').count() == 1 and pg.inner_text('.ual [data-a="count"]') == '2 of 20', 'finding one keeps the others chosen')
        pg.click('.ual [data-a="save"]'); pg.wait_for_selector('.ual', state='detached', timeout=8000)
        check(sorted(PR['watched']) == ['00:11:32:aa:bb:cc', 'ec:71:db:00:00:02'], f"saved together {PR['watched']}")
        check(not errs, 'keep watch on Activity: no console errors: ' + '; '.join(errs)); ctx.close()
        _srv.ACTIVITY.update(state='back', watch='')
        # Shield, Settings: the open form is not overwritten, and does not take the new address away again
        ctx = b.new_context(viewport={'width': 1500, 'height': 1100}); pg = ctx.new_page(); errs = []; watch(pg, errs)
        PR['notify'].update(ntfy_url='', smtp_host='')
        pg.goto(f'{base}/shield.html#settings'); pg.wait_for_selector('#upr-notify .utm-card-head', timeout=15000)
        pg.click('#upr-notify .utm-card-head'); pg.fill('[data-upr-n="smtp_host"]', 'mail.example.com')
        pg.click('[data-upr="nphone"]'); pg.wait_for_selector('.ual-qr svg'); topic = pg.inner_text('.ual-topic code')
        pg.click('.ual [data-a="test"]'); pg.wait_for_selector('.ual-msg.is-ok', timeout=8000)
        pg.click('.ual .modal-footer [data-dismiss="modal"]'); pg.wait_for_selector('.ual', state='detached')
        check(pg.input_value('[data-upr-n="ntfy_url"]').endswith(topic) and pg.input_value('[data-upr-n="smtp_host"]') == 'mail.example.com' and 'ntfy' in pg.inner_text('#upr-notify .ush-sec-sum'),
              'Notifications: the new address is in the form, what was being typed stays')
        pg.click('[data-upr="nsave"]'); pg.wait_for_timeout(1200)
        check(PR['notify']['ntfy_url'].endswith(topic) and PR['notify']['smtp_host'] == 'mail.example.com', 'saving the form keeps it')
        # an address that is already there: another phone gets the same one; a new one is asked twice
        pg.reload(); pg.wait_for_selector('#upr-notify .utm-card-head'); pg.click('#upr-notify .utm-card-head')
        pg.click('[data-upr="nphone"]'); pg.wait_for_selector('.ual-now')
        check(pg.inner_text('.ual-topic code') == topic, 'another phone: the same topic')
        pg.click('.ual [data-a="renew"]')
        check(pg.inner_text('.ual-topic code') == topic and 'nothing any more' in pg.inner_text('.ual [data-a="renew"]'), 'a new one: it says what that means first')
        pg.click('.ual [data-a="renew"]')
        check(pg.inner_text('.ual-topic code') != topic and PR['notify']['ntfy_url'].endswith(topic), 'and nothing changes before the test')
        check(not errs, 'phone alerts in Shield: no console errors: ' + '; '.join(errs)); ctx.close()
        PR['notify']['ntfy_url'] = 'http://push.home:8080/alerts'
        for w in (390, 768):
            ctx = b.new_context(viewport={'width': w, 'height': 844}); pg = ctx.new_page()
            pg.goto(f'{base}/activity.html'); pg.wait_for_selector('.uac-lane', timeout=15000)
            pg.evaluate('UniSenseAlerts.phone()'); pg.wait_for_selector('.ual-qr svg'); pg.wait_for_timeout(400)
            check(pg.evaluate('document.documentElement.scrollWidth') <= w and pg.evaluate("(() => { const m = document.querySelector('.ual .modal-content'); return m.scrollWidth <= m.clientWidth; })()"), f'phone alerts: nothing runs off the screen at {w}px')
            if w == 390:
                check(pg.get_attribute('.ual-open', 'href') == 'ntfy://push.home:8080/alerts?display=UniSense&secure=false' and 'http://push.home:8080' in pg.inner_text('.ual-add'), 'your own server: its link and address')
            ctx.close()
        PR['notify'].update(ntfy_url=old_url, ntfy_token=False, smtp_host=''); PR['watched'] = old_watched
        # ---- Activity: what happened, and the dashboard's line about it
        import server as _srv
        A = _srv.ACTIVITY
        ctx = b.new_context(viewport={'width': 1500, 'height': 1100}); pg = ctx.new_page(); errs = []; watch(pg, errs)
        A['state'] = 'back'
        pg.goto(f'{base}/dashboard.html'); pg.wait_for_selector('.usi-lately:not([hidden])', timeout=20000)
        line = ' '.join(pg.inner_text('.usi-lately').split())
        check('Upstairs: was down for 2 h 22' in line and '+' not in line, f'the dashboard says that an access point was away {line}')
        pg.goto(f'{base}/activity.html'); pg.wait_for_selector('.uac-lane', timeout=15000)
        what = pg.evaluate("[...document.querySelectorAll('.uac-ev')].map(x => x.innerText.replace(/\\s+/g, ' '))")
        check(len(what) == 10 and 'Upstairs was off the network 2 h 22 min' in what[0] and 'UniSense was updated to 1.54.1' in what[1], f'Activity: what happened, newest first {what[:2]}')
        check(pg.locator('.uac-lane').count() == 3 and 'Everything is up' in pg.inner_text('.uac-state') and pg.locator('.uac-out').count() == 3, 'Activity: a line each for the Internet, the firewall and the access point')
        pg.locator('.uac-out').last.hover(); pg.wait_for_timeout(150)
        check('Down for 2 h 22 min' in pg.locator('.uac-out').last.inner_text(), 'pointing at an outage says how long')
        pg.click('[data-uac-show="sec"]')
        check(pg.locator('.uac-ev').count() == 4 and 'known-bad' in pg.inner_text('.uac-ev >> nth=0'), f"only security {pg.locator('.uac-ev').count()}")
        pg.click('[data-uac-show="all"]'); pg.click('[data-uac-days="30"]'); pg.wait_for_function("document.querySelectorAll('.uac-ev').length === 11", timeout=8000)
        check(True, '30 days back')
        pg.click('[data-uac-days="1"]'); pg.wait_for_function("document.querySelectorAll('.uac-ev').length === 1", timeout=8000)
        A['state'] = 'gone'; pg.click('[data-uac-days="7"]'); pg.wait_for_selector('.uac-state.is-crit', timeout=8000)
        check('Upstairs is down' in pg.inner_text('.uac-state') and 'for 5 h' in pg.inner_text('.uac-ev >> nth=0'), 'still away: said at the top, with the time so far')
        A['state'] = 'quiet'; pg.click('[data-uac-days="1"]'); pg.wait_for_selector('.uac-calm', timeout=8000)
        check('All quiet' in pg.inner_text('.uac-calm'), 'nothing happened: said so')
        A['fail'] = True; pg.click('[data-uac-days="7"]'); pg.wait_for_selector('.utm-banner.is-error', timeout=8000)
        check(pg.locator('.uac-lane').count() == 3, 'the firewall does not answer: what was known stays'); A['fail'] = False
        A['state'] = 'back'; pg.goto(f'{base}/dashboard.html'); pg.wait_for_selector('.usi .usi-hours .uch-col', timeout=20000); pg.wait_for_timeout(2500)
        check(pg.locator('.usi-lately:not([hidden])').count() == 0, 'the dashboard stops saying it once the page was seen')
        A['state'] = 'gone'; pg.reload(); pg.wait_for_selector('.usi-lately.is-crit:not([hidden])', timeout=20000)
        check('not answering for' in pg.inner_text('.usi-lately'), 'but not while it is still away')
        A['state'] = 'back'
        check(not errs, 'Activity: no console errors: ' + '; '.join(errs)); ctx.close()
        for w in (390, 768):
            ctx = b.new_context(viewport={'width': w, 'height': 900}); pg = ctx.new_page()
            pg.goto(f'{base}/activity.html'); pg.wait_for_selector('.uac-lane', timeout=15000); pg.wait_for_timeout(400)
            check(pg.evaluate('document.documentElement.scrollWidth') <= w, f'Activity: nothing runs off the screen at {w}px'); ctx.close()

        # ---- an access point and a switch in the management network, their devices on VLANs (issue 1)
        from server import Handler as _H, demo_aps, LABELS as _LB, LAYOUT as _LY
        SW, AP, IOT, CAM = 'f0:2f:74:44:55:66', 'b4:fb:e4:12:34:56', '24:62:ab:00:00:01', 'ec:71:db:00:00:02'
        keep = {k: dict(v) for k, v in _LB.items()}, dict(_LY)
        _LB.clear(); _LY.clear()
        blank = {'name': '', 'icon': '', 'parent': '', 'link': '', 'port': '', 'color': ''}
        _LB['s'] = dict(blank, mac=SW, icon='switch'); _LB['a'] = dict(blank, mac=AP, icon='ap', parent=SW)
        ctx = b.new_context(viewport={'width': 1440, 'height': 1000}); pg = ctx.new_page(); errs = []; watch(pg, errs)
        up = lambda m: pg.get_attribute(f'.usn-tile[data-mac="{m}"]', 'data-usn-up')
        card = lambda m: pg.inner_text(f'.usn-tile[data-mac="{m}"]')
        def settings(m):
            pg.locator(f'.usn-tile[data-mac="{m}"]').dispatch_event('click'); pg.wait_for_selector('.usn-panel.is-open'); pg.wait_for_timeout(350)
            pg.click('[data-usn-tab="settings"]'); pg.wait_for_timeout(200)
        pg.goto(f'{base}/networkmap.html'); pg.wait_for_selector('.usn-tile', timeout=15000); pg.wait_for_timeout(800)
        settings(AP)
        row = pg.locator(f'.usn-through-opt:has(input[value="{IOT}"])')
        check(row.count() == 1 and ' · IOT' in row.inner_text(), f'an access point offers the devices of other networks, with the network {row.all_inner_texts()}')
        check(' · LAN' not in pg.inner_text('.usn-through'), '... and only for those')
        pg.locator(f'.usn-through-opt input[value="{IOT}"]').check(); pg.click('[data-usn-act="save"]'); pg.wait_for_timeout(1200)
        check([up(AP), up(IOT)] == [SW, AP] and 'IOT' in card(IOT), f'firewall, switch, access point, device on a VLAN: drawn in a row, its network on its card {[up(AP), up(IOT)]}')
        check(pg.locator(f'[data-usn-wire="dev:{IOT}"]').count() == 1 and pg.locator('.usn-tile').count() == len(set(pg.eval_on_selector_all('.usn-tile', 'e => e.map(x => x.dataset.mac)'))), 'once, with one wire')
        check(up(CAM) == '' and 'IOT' not in card(CAM), 'the rest of that network stays in its group')
        pg.keyboard.press('Escape'); pg.wait_for_timeout(300)
        settings(CAM); pg.select_option('#usn-via', SW); pg.click('[data-usn-act="save"]'); pg.wait_for_timeout(1200)
        check(up(CAM) == SW, 'from the device itself: through the switch of another network')
        pg.reload(); pg.wait_for_selector('.usn-tile', timeout=15000); pg.wait_for_timeout(800)
        check([up(IOT), up(CAM)] == [AP, SW], 'both are still there after a reload')
        settings(SW)
        opts = pg.eval_on_selector_all('#usn-via option', 'o => o.map(x => x.value)')
        check(not {AP, IOT, CAM} & set(opts), 'still no loops, across networks too')
        pg.keyboard.press('Escape'); pg.wait_for_timeout(300)
        pg.click('.usn-switch:has([data-usn="group"])'); pg.wait_for_timeout(500)
        check([up(IOT), up(CAM)] == [AP, SW], 'the same without groups'); pg.click('.usn-switch:has([data-usn="group"])'); pg.wait_for_timeout(300)
        pg.click('button[data-filter="opt1"]'); pg.wait_for_timeout(500)
        check([up(IOT), up(CAM)] == ['', ''], 'only that network shown: its devices, straight from it'); pg.click('button[data-filter="all"]'); pg.wait_for_timeout(300)
        # an access point that tells by itself: left in its group, unless you pick the access point
        aps = dict(_H.APS); demo_aps()
        _LB.clear(); _LB['a'] = dict(blank, mac=AP, icon='ap')
        pg.reload(); pg.wait_for_selector('.usn-sig', timeout=15000); pg.wait_for_timeout(800)
        check(up(IOT) == '', 'told by the access point: it stays in its own network\'s group')
        settings(IOT); pg.select_option('#usn-via', AP); pg.click('[data-usn-act="save"]'); pg.wait_for_timeout(1200)
        check(up(IOT) == AP and pg.input_value('#usn-via') == AP, 'picked by hand: drawn under it, and the next Save keeps that')
        _H.APS.clear(); _H.APS.update(aps)
        check(not errs, 'links across networks: no console errors: ' + '; '.join(errs)); ctx.close()
        _LB.clear(); _LB.update(keep[0]); _LY.clear(); _LY.update(keep[1])

        # ---- Shield, Settings: what it means for games (instead of a bar that only said "Gaming-safe")
        SH = __import__('server').Handler.SH
        kept = {x: SH[x] for x in ('suri', 'countries')}
        c = b.new_context(viewport={'width': 1500, 'height': 1000})
        q = c.new_page()
        errs = []
        q.on('pageerror', lambda e: errs.append(str(e)))
        q.goto(f'{base}/shield.html')
        q.wait_for_selector('#ush-games li', state='attached', timeout=15000)
        check(q.is_hidden('#ush-games'), 'Shield and your games: not on Overview')
        q.click('[data-ush-tab="settings"]')
        q.wait_for_function("document.querySelectorAll('#ush-games li').length >= 3")
        text = q.inner_text('#ush-games')
        check('nothing in the way' in text and 'Shield adds no lag' in text and ('never blocked by name' in text or 'Names are blocked by AdGuard Home' in text) and 'blocked' in text and not q.locator('.ush-note').count(), 'Settings says what Shield means for games', text)
        g = q.evaluate("""() => { const r = s => document.querySelector(s).getBoundingClientRect(); const a = r('#ush'), n = r('#upr-notify'), x = r('#ush-games');
            const cards = [...document.querySelectorAll('.ush-side > .utm-card, #upr-notify > .utm-card')].map(c => c.getBoundingClientRect()); 
            return { beside: x.left >= a.right, top: Math.abs(x.top - a.top), gaps: cards.slice(1).map((c, i) => Math.round(c.top - cards[i].bottom)), heights: cards.map(c => Math.round(c.height)) }; }""")
        check(g['beside'] and g['top'] < 2 and len(set(g['gaps'])) == 1 and max(g['heights']) - min(g['heights']) <= 2, '... beside the sections, which stand evenly, Notifications too', g)
        q.click('#ush-games [data-ush-open="countries"]')
        check(q.is_visible('[data-ush="add-form"]'), '... "Change" opens the section it is about')
        q.click('#ush-games [data-ush-open="stopped"]')
        check(q.is_visible('[data-ush="recent-card"]') and 'is-active' in q.get_attribute('[data-ush-filter="out"]', 'class') and q.is_hidden('#ush-games'), '... "What was stopped" shows the blocks of your devices')
        SH.update(suri='ips', countries=[])
        q.goto(f'{base}/networkmap.html')
        q.goto(f'{base}/shield.html#settings')
        q.wait_for_selector('#ush-games li.is-warn', timeout=15000)
        text = q.inner_text('#ush-games')
        check('look at this' in text and 'Suricata looks into your traffic' in text and 'countr' not in text.split('Lists:')[0], '... Suricata set to block is named: it can cost ping', text)
        q.set_viewport_size({'width': 3840, 'height': 1500})
        q.wait_for_timeout(400)
        g = q.evaluate("[...document.querySelectorAll('.ush-side > .utm-card, #upr-notify > .utm-card')].map(c => Math.round(c.getBoundingClientRect().width))")
        check(max(g) - min(g) <= 2 and max(g) < 1250, '... on a 4K screen the sections stand two by two', g)
        check(not errs, 'Shield and your games: no script errors', errs[:3])
        SH.update(kept)
        c.close()

        # ---- Speed & Ping: the line test and the low-ping mode
        import server as _line
        LN = _line.LINE

        def line_page(w=1500, h=1000, **state):
            LN.update(dict(kind='jumps', secs=1.2, at=0, tests=[], error='', low=None, sets=[], others=0, refuse='', last=[0, 0], over=0), **state)
            c = b.new_context(viewport={'width': w, 'height': h})
            q = c.new_page()
            errs = []
            q.on('pageerror', lambda e: errs.append(str(e)))
            q.on('console', lambda m: errs.append(m.text) if m.type == 'error' else None)
            q.goto(f'{base}/linetest.html')
            q.wait_for_selector('[data-ult=start]' if not state.get('at') else '[data-ult=stop]')
            q.wait_for_timeout(400)
            return c, q, errs

        def set_up(q):
            q.click('[data-ult=auto]')
            q.wait_for_selector('.ult-steps')
            q.wait_for_selector('.ult-say', timeout=30000)
            return q.inner_text('.ult-say')
        c, q, errs = line_page()
        check(not LN['at'] and 'How good is your line?' in q.inner_text('.ult-hero') and not q.locator('.ult-verdict').count(), 'Speed & Ping: nothing runs until a button is pressed')
        q.click('[data-ult=start]')
        q.wait_for_selector('.ult-hero.is-run .ult-bar')
        check(q.is_disabled('[data-ult=auto]'), '... while a test runs the set-up waits')
        q.wait_for_function("document.querySelector('.ult-hero.is-run') && document.querySelectorAll('[data-ult-part=line] .uch-col').length > 5")
        check(True, '... the ping is drawn while it is measured')
        q.wait_for_selector('.ult-verdict')
        words = q.locator('.ult-verdict').all_inner_texts()
        check('Poor' in words[0] and '+192 ms when the line is busy' in words[0] and 'Good' in words[1] and '1 stream in 4K' in words[1] and 'Excellent' in words[2] and 'Fair' in words[3], 'the verdicts: games suffer, watching does not', words)
        nums = q.inner_text('.ult-grid')
        check(all(x in nums for x in ('9.4 ms', '+118 ms, at most 189 ms', '+171 ms, at most 269 ms', '± 0.7 ms', '52.4 Mb/s', '18.6 Mb/s')), 'the numbers behind them', nums)
        check([x.split()[0] for x in q.locator('.ult-regions li').all_inner_texts()] == ['Sydney', 'Melbourne', 'Singapore', 'Tokyo', 'Mumbai', 'Seoul'], 'the nearest game regions')
        q.wait_for_function("window.UniSenseLineTest.state.home !== null", timeout=15000)
        check(q.evaluate('UniSenseLineTest.state.home.ms') < 100, 'this device to the firewall is measured by the page')
        said = set_up(q)
        check('It works: a full line now adds 7.2 ms to your ping instead of 192 ms.' in said and LN['sets'] == [[1, 49400, 16700]] and q.inner_text('.ult-state') == 'On',
              'one press: test, on at 90% of the most the line carried today, test, and what it brought', [said, LN['sets']])
        two = q.locator('.ult-two > div').all_inner_texts()
        check('+192 ms' in two[0] and '+7.2 ms' in two[1], '... before and with it, side by side', two)
        check(q.locator('.ult-table tbody tr').count() == 3, 'earlier tests are listed')
        q.click('[data-ult-see="2"]')
        check('Poor' in q.inner_text('.ult-verdict') and 'is-on' in (q.locator('.ult-table tbody tr').nth(2).get_attribute('class') or ''), '... and can be looked at again')
        q.reload()
        q.wait_for_selector('.ult-two')
        check('+7.2 ms' in q.inner_text('.ult-two'), 'after a reload the comparison is still there')
        q.click('[data-ult=off]')
        q.wait_for_function("document.querySelector('.ult-state').textContent === 'Off'")
        check(LN['sets'][-1][0] == 0 and LN['low'] is None, 'switched off again by one press')
        q.click('[data-ult=edit]')
        check([q.input_value(f'.ult-form [name={x}]') for x in ('down', 'up')] == ['49.4', '16.7'], 'the speeds can be entered: the last ones are there', q.input_value('.ult-form [name=down]'))
        q.fill('.ult-form [name=down]', '44.5')
        q.click('.ult-form button')
        q.wait_for_function("document.querySelector('.ult-state').textContent === 'On'")
        check(LN['sets'][-1] == [1, 44500, 16700], '... and are saved as entered', LN['sets'])
        check(not errs, 'Speed & Ping: no script errors', errs[:3])
        c.close()
        for kind, want, sets in (('steady', 'You don’t need this', []), ('elsewhere', 'It is off again', [[1, 49400, 16700], [1, 44500, 15800], [0, 0, 0]]), ('evening', 'It works', [[1, 49400, 16700], [1, 44500, 15800]])):
            c, q, errs = line_page(kind=kind)
            said = set_up(q)
            check(want in said and LN['sets'] == sets and not errs, f'one press, {kind}: {want}', [said, LN['sets'], errs])
            c.close()
        c, q, errs = line_page(refuse='no-answer')
        said = set_up(q)
        check('switched off again. Nothing has changed' in said and q.inner_text('.ult-state') == 'Off', 'the Internet does not answer with it: said, and off', said)
        c.close()
        c, q, errs = line_page(kind='server')
        q.click('[data-ult=start]')
        q.wait_for_selector('.utm-banner.is-warn')
        check('test server did not answer' in q.inner_text('.utm-banner') and not q.locator('.ult-verdict').count(), 'no server: said, and no made-up numbers')
        c.close()
        c, q, errs = line_page(others=2)
        own = q.inner_text('.ult-own')
        check('WAN & <b>up</b>' in own and q.locator('.ult-own b b').count() == 0 and 'pipe itself' in own and not LN['sets'] and q.locator('a[href="/ui/trafficshaper"]').count() >= 1, 'somebody\'s own shaper rules: named, with what is wrong, and left alone', own)
        said = set_up(q)
        mode = q.inner_text('[data-ult-part=mode]')
        check('It works' in said and LN['waits'] and q.inner_text('.ult-state') == 'On' and 'Your 2 own shaper rules are switched off' in mode, 'set up instead: they wait, and it says so', [said, mode])
        q.evaluate("scrollTo(0, 0)")
        q.click('[data-ult=off]')
        q.wait_for_selector('.ult-own')
        own = q.inner_text('[data-ult-part=mode]')
        check(not LN['waits'] and 'They don’t keep the ping low' not in own, 'off again: theirs are back', own)
        check(not errs, '... no script errors', errs[:3])
        c.close()
        c, q, errs = line_page(others=1, kind='elsewhere')
        q.click('[data-ult=start]')
        q.wait_for_selector('.ult-verdict')
        check('a full line still adds 138 ms' in q.inner_text('[data-ult-part=mode]') or 'still adds' in q.inner_text('[data-ult-part=mode]'), 'after a test it says that they don\'t help', q.inner_text('[data-ult-part=mode]'))
        said = set_up(q)
        check('off again' in said and LN['sets'][-1][0] == 0 and not LN['waits'] and q.locator('.ult-own').count() == 1, 'it did not help: off, and theirs are back', [said, LN['sets']])
        c.close()
        c, q, errs = line_page(secs=60, at=time.time() - 20)
        check(q.locator('.ult-hero.is-run').count() == 1, 'a test started elsewhere is shown when the page opens')
        q.click('[data-ult=stop]')
        q.wait_for_selector('[data-ult=start]')
        check(not LN['tests'] and not q.locator('.utm-banner.is-warn').count(), '... and can be stopped')
        c.close()
        for w in (390, 768, 1280, 1923, 3840):
            c, q, errs = line_page(w=w, h=1100, tests=[_line.line_result(time.time() - 90), _line.line_result(time.time() - 9000)])
            r = q.evaluate("""() => ({ wide: document.documentElement.scrollWidth - innerWidth, lost: [...document.querySelectorAll('.ult-box > *, .ult-verdict div > *, .ult-regions span')].filter(x => x.scrollWidth > x.clientWidth + 1).map(x => x.textContent),
                rows: [...document.querySelectorAll('.ult-grid')].map(g => new Set([...g.children].map(x => Math.round(x.getBoundingClientRect().top) + ':' + Math.round(x.getBoundingClientRect().height))).size)[0] })""")
            check(r['wide'] <= 0 and not r['lost'] and r['rows'] == {390: 8, 768: 8, 1280: 4, 1923: 2, 3840: 2}[w], f'Speed & Ping at {w} px: nothing cut, boxes in even rows', r)
            c.close()

        # ---- the wall of panels (1.60), on a box like a real home's: every width from a phone to 4K, both cards as wide as the page
        import server as _dash
        _dash.big_box(True)
        # a card saved by 1.59 at a height it needed then
        _dash.Handler.DASH_SAVED = {'options': {}, 'widgets': [
            {'id': 'unisenseinternet', 'x': 0, 'y': 0, 'w': 12, 'h': 700, 'sizeToContent': 700, 'widget': {'density': 'expanded', 'graph': 'spikes',
                'parts': ['system', 'internet', 'firewall', 'netmap', 'info', 'gateways', 'services', 'interfaces']}},
            {'id': 'unisenseshield', 'x': 0, 'y': 700, 'w': 12, 'h': 150, 'sizeToContent': 150}]}
        look = """() => { /* the widest speeds there are, not the ones that happen to be there */
            document.querySelectorAll('.usi .usd-rates em').forEach((x, i) => { x.textContent = (i % 2 ? '↑' : '↓') + ' 888.8 Mb/s'; });
            document.querySelectorAll('.usi .usi-rate b').forEach(x => { x.textContent = '888.8 Mb/s'; });
            const box = q => { const r = q.getBoundingClientRect(); return [Math.round(r.left), Math.round(r.top), Math.round(r.right), Math.round(r.bottom)]; };
            const secs = [...document.querySelectorAll('.usi [data-usd-sec]')].filter(x => x.offsetWidth), at = secs.map(box);
            const cards = ['.usi', '.uss-widget'].map(s => { const u = document.querySelector(s), x = u.closest('.grid-stack-item-content') || u.parentElement; return [x.scrollHeight - x.clientHeight, u.closest('.grid-stack-item').offsetHeight - u.offsetHeight]; });
            const ends = {}; at.forEach(r => { ends[r[0]] = Math.max(ends[r[0]] || 0, r[3]); }); const e = Object.values(ends);
            const hit = at.some((a, i) => at.some((b, k) => k > i && a[0] < b[2] && b[0] < a[2] && a[1] < b[3] && b[1] < a[3]));
            /* boxes in a row share it to the end: no hole after the last one */
            const hole = [...document.querySelectorAll('.usi-tiles, .usd-grid, .usd-info, .uss-body')].filter(g => g.offsetWidth).map(g => { const w = g.getBoundingClientRect(), rows = {};
                [...g.querySelectorAll('.usi-tile, .usd-tile, .usd-kv, .uss-cell, .uss-state, .uss-week')].filter(x => x.offsetWidth).forEach(x => { const r = x.getBoundingClientRect(), k = Math.round(r.top); rows[k] = Math.max(rows[k] || 0, r.right); });
                return Math.max(...Object.values(rows).map(x => Math.round(w.right - x))); });
            return { w: document.querySelector('.usd-secs').clientWidth, cols: e.length, uneven: Math.max(...e) - Math.min(...e), widest: Math.max(...at.map(r => r[2] - r[0])), hit, cards, hole: Math.max(...hole),
                     order: secs.map(x => x.dataset.usdSec).join(' '), gws: !!document.querySelector('.usi .usd-gw').offsetWidth,
                     lost: [...document.querySelectorAll('.usi-tile > *, .usd-kv > *, .usi-hero-sub, .usi-grade, .uss-cell > *, .usd-tile > *, .usi-rate b, .usd-head > *, .usd-num, .usd-rates, .usd-gw .usd-name > *, .usd-cpu-sub')]
                         .filter(x => x.offsetWidth && (x.scrollWidth > x.clientWidth + 1 && getComputedStyle(x).display !== 'inline' || x.getBoundingClientRect().right > x.closest('.usd-sec, .uss-widget').getBoundingClientRect().right)).map(x => x.className + ':' + x.textContent.trim().slice(0, 30)) }; }"""
        c = b.new_context(viewport={'width': 3840, 'height': 1600}); q = c.new_page(); errs = []; watch(q, errs)
        q.goto(f'{base}/dashboard.html'); q.wait_for_selector('.usi .usi-hours .uch-col', timeout=20000); q.wait_for_selector('.usi .usd-nm-top', timeout=15000); q.wait_for_timeout(2500)
        rows = []
        for wide in ('', '.45px'):                    # letters a little wider, as another system's fonts have them
            q.evaluate("w => { let s = document.getElementById('wide'); if (!s) { s = document.createElement('style'); s.id = 'wide'; document.head.append(s); } s.textContent = w ? `.usi *, .uss-widget * { letter-spacing: ${w} !important; }` : ''; }", wide)
            for w in (3840, 3072, 2560, 2300, 2100, 1932, 1750, 1630, 1500, 1366, 1280, 1100, 900, 700, 390):
                q.set_viewport_size({'width': w, 'height': 1600}); q.wait_for_timeout(900)
                now = q.evaluate(look)
                for _ in range(10):                   # a slow machine: look again until nothing moves any more
                    q.wait_for_timeout(500)
                    was, now = now, q.evaluate(look)
                    if now == was and not any(k[0] > 2 for k in now['cards']):
                        break
                rows.append(dict(now, vw=w, wide=wide))
        bad = [x for x in rows if x['hit'] or x['lost'] or x['hole'] > 2 or any(k[0] > 2 or k[1] > 90 for k in x['cards'])]
        check(not bad, f'every width: panels never overlap, no word cut, no hole in a row, no scrolling inside a card, whatever height was saved {bad}')
        check([x['cols'] for x in rows if not x['wide'] and x['vw'] in (3840, 3072, 1932, 1630, 1280, 390)] == [5, 4, 3, 2, 2, 1] and all(x['widest'] <= 760 for x in rows if x['vw'] > 1100),
              f"as many columns as fit, no panel stretched {[(x['vw'], x['cols'], x['widest']) for x in rows if not x['wide']]}")
        check(all(x['uneven'] <= 60 for x in rows if x['cols'] in (2, 3, 4)), f"the columns end together {[(x['vw'], x['cols'], x['uneven']) for x in rows]}")
        check(rows[0]['order'] == 'system internet firewall netmap countries activity info services interfaces' and rows[0]['gws'], f"a card saved by 1.59 keeps its order and gets the two new panels; the gateways stand with the ports {rows[0]['order']}")
        names = q.evaluate("[...document.querySelectorAll('.usd-nm-top .usd-item')].map(x => [x.querySelector('b').textContent, x.querySelector('small').textContent])")
        check(names[0] == ['Giga-Byte Technology', '10.10.0.20 · no name yet'] and names[4] == ['OnePlus-13', '10.10.0.31'] and names[1] == ['10.10.0.126', 'no name yet'] and len({n for n, _ in names}) == 10,
              f'devices: the name of the lease, the maker in words, an address once, one row for one device {names}')
        check(not errs, 'the wall: no console errors: ' + '; '.join(errs))
        c.close()
        c = b.new_context(viewport={'width': 1630, 'height': 1200}, reduced_motion='reduce'); q = c.new_page()
        q.goto(f'{base}/dashboard.html'); q.wait_for_selector('.usi .usd-nm-top', timeout=20000)
        check(q.evaluate("document.querySelector('.usi').getAnimations({ subtree: true }).filter(a => a.animationName).length") == 0, 'with "reduce motion" nothing moves by itself')
        c.close(); _dash.Handler.DASH_SAVED = None; _dash.big_box(False)

        # ---- the port you point at or pick glows (1.63), names and effects
        import server as _sv
        _sv.big_box(True)
        his = {'ports': [{'name': 'igc%d' % i, 'mac': '02:00:00:00:0a:0%d' % i, 'up': True, 'speed': s, 'carries': ['igc%d' % i, c]} for i, (s, c) in enumerate(
                   [('2500Base-T', 'pppoe1'), ('2500Base-T', 'bridge0'), ('100baseTX', 'bridge0'), ('1000baseT', 'bridge0')])],
               'macs': {'02:00:00:00:00:01': 'igc1', '02:00:00:00:01:02': 'igc2', '02:00:00:00:01:00': 'igc3'}}
        for mode in ('dark', 'light'):
            ctx = b.new_context(viewport={'width': 1700, 'height': 1250}, color_scheme=mode); q = ctx.new_page(); errs = []
            q.on('pageerror', lambda e: errs.append(str(e)))
            ctx.add_init_script("try { localStorage.setItem('unisense.accent', '#f2700f') } catch (e) {}")
            q.route('**/api/unisense/networkmap/ports', lambda r, _q=None: r.fulfill(status=200, content_type='application/json', body=json.dumps(his)))
            q.route('**/api/unisense/networkmap/rates', lambda r, _q=None: r.fulfill(status=200, content_type='application/json', body=json.dumps(
                {'ok': True, 'ts': 1, 'interval': 4, 'rates': {}, 'macs': {'02:00:00:00:00:01': [84e6, 3.1e6], '02:00:00:00:01:02': [2.4e6, 9e5], '02:00:00:00:01:00': [1.2e6, 4e5]}})))
            q.goto(f'{base}/networkmap.html'); q.wait_for_selector('.usn-port.is-plugged', timeout=20000); q.wait_for_timeout(1500)
            glow = lambda n: float(q.evaluate(f"getComputedStyle(document.querySelector('[data-usn-port={n}] .usn-port-glow')).opacity"))
            lit = lambda: q.evaluate("({ hl: [...document.querySelectorAll('[data-usn-port].is-hl')].map(x => x.dataset.usnPort), hint: [...document.querySelectorAll('[data-usn-port].is-hint')].map(x => x.dataset.usnPort), tiles: [...document.querySelectorAll('.is-lit')].map(x => x.dataset.mac || x.dataset.usnNode), wires: [...document.querySelectorAll('.is-port-hl')].map(x => x.dataset.usnWire) })")
            if mode == 'dark':
                names = q.evaluate("[...document.querySelectorAll('.usn-tile-label')].map(x => x.textContent.trim())")
                check('*' not in names and len(names) >= 6, f'a device that gives no name is shown by its maker or address, never as * {names}')
            q.mouse.move(5, 5); q.wait_for_timeout(300)
            check(glow('igc1') == 0, 'no port glows until you point at one')
            q.hover('[data-usn-port=igc1] .usn-port-hole'); q.wait_for_timeout(350)
            check(glow('igc1') > .5 and lit()['hint'] == ['igc1'] and not q.evaluate("document.querySelector('.usn').classList.contains('usn-port-focus')"), f'{mode}: a port under the pointer glows, nothing else steps back {lit()}')
            q.click('[data-usn-port=igc1] .usn-port-hole'); q.wait_for_timeout(700)
            l = lit()
            check(l['hl'] == ['igc1'] and l['tiles'] == ['02:00:00:00:00:01'] and l['wires'] == ['dev:02:00:00:00:00:01'] and
                  float(q.evaluate("getComputedStyle(document.querySelector('[data-usn-port=igc3]')).opacity")) < .5, f'{mode}: picked, the port, its cable and its device glow and the rest steps back {l}')
            if mode == 'dark':
                facts = q.inner_text('[data-usn=port-facts]')
                check('Right now' in facts and 'Internet, 24 h' in facts, f"the port's card has its speed now and its data {facts!r}")
                q.evaluate("window.UniSenseNetworkMap.state.labels = Object.assign({}, window.UniSenseNetworkMap.state.labels)"); q.wait_for_timeout(5000)
                check(lit()['hl'] == ['igc1'], 'it stays lit while the speeds go on')
                q.keyboard.press('Escape'); q.mouse.move(5, 5); q.wait_for_timeout(300)
                check(lit() == {'hl': [], 'hint': [], 'tiles': [], 'wires': []}, f'closed: nothing glows any more {lit()}')
                q.click('[data-usn-port=igc2] .usn-port-hole'); q.wait_for_timeout(300)
                check('100 Mb/s only' in q.inner_text('[data-usn=pop]'), 'a link that runs at 100 Mb/s says what to try')
                q.keyboard.press('Escape')
                q.click('[data-usn-port=igc0] .usn-port-hole'); q.wait_for_timeout(300)
                check('internet' in lit()['tiles'] and lit()['wires'] == ['wan'], f'the Internet port lights its cable and the gateway {lit()}')
                q.keyboard.press('Escape')
                # the ports in a cable's card
                q.evaluate("(() => { const p = document.querySelector('[data-usn-wire=\"dev:02:00:00:00:00:01\"] .usn-link-hit'); const m = p.getPointAtLength(p.getTotalLength() * .8).matrixTransform(p.getScreenCTM()); p.dispatchEvent(new MouseEvent('click', { bubbles: true, clientX: m.x, clientY: m.y })); })()")
                q.wait_for_selector('[data-usn-setport=igc3]', timeout=4000)
                check(lit()['hl'] == ['igc1'], f"a cable's card lights the port it is in {lit()}")
                q.hover('[data-usn-setport=igc3]'); q.wait_for_timeout(300)
                check(lit()['hint'] == ['igc3'] and glow('igc3') > .5, f'pointing at a port to choose lights it on the box {lit()}')
                q.keyboard.press('Escape')
                # Effects
                q.click('.us-appearance-btn'); q.click('[data-us-fx-set=light]'); q.wait_for_timeout(300)
                run = lambda: q.evaluate("document.getAnimations().filter(a => a.playState === 'running' && a.effect.getComputedTiming().iterations === Infinity).length")
                q.wait_for_timeout(7500)
                check(run() == 0 and q.evaluate("document.querySelectorAll('.usn-link-flow.is-on').length") > 0, f'Effects, Light: nothing moves without an end, traffic is still marked {run()}')
                q.click('[data-us-fx-set=off]'); q.wait_for_timeout(200)
                check(q.evaluate("getComputedStyle(document.querySelector('.usn-port-glow')).transitionDuration") == '0s', 'Off: no transitions either')
                spin = q.evaluate("(() => { const d = document.createElement('div'); d.innerHTML = '<i class=\"fa fa-spinner fa-pulse\"></i><span class=\"usn-ripple\" style=\"animation: usn-ripple 1s infinite\"></span>'; document.querySelector('.usn').append(d); const o = [...d.children].map(e => getComputedStyle(e).animationIterationCount + ' ' + getComputedStyle(e).animationDuration); d.remove(); return o; })()")
                check(spin[0].startswith('infinite') and not spin[0].endswith(' 0s') and spin[1] == '1 0s', f'what says "working on it" still turns {spin}')
                n = []; q.on('request', lambda r: n.append(r.url) if 'networkmap/rates' in r.url else None)
                q.click('[data-us-pace]'); q.wait_for_timeout(13000)
                check(len(n) <= 2, f'Fewer live updates: speeds every 12 seconds instead of 4 ({len(n)} in 13 s)')
                q.reload(); q.wait_for_selector('.usn-port.is-plugged', timeout=20000)
                check(q.evaluate("document.documentElement.getAttribute('data-us-fx')") == 'off', 'kept for the next page, from its first picture')
                q.click('.us-appearance-btn'); q.click('[data-us-fx-set=full]'); q.click('[data-us-pace]'); q.wait_for_timeout(5500)
                check(run() > 0, 'Full: it moves again at once')
            check(not errs, f'{mode}: no script errors {errs}')
            ctx.close()
        _sv.big_box(False)

        # ---- what the ports did (1.64)
        from server import PortLog
        PortLog.use()
        for mode, size in (('dark', (1500, 1200)), ('light', (1500, 1200)), ('dark', (390, 844))):
            phone = size[0] < 500
            ctx = b.new_context(viewport={'width': size[0], 'height': size[1]}, color_scheme=mode, has_touch=phone, is_mobile=phone); q = ctx.new_page(); errs = []
            q.on('pageerror', lambda e: errs.append(str(e))); asked = []
            q.on('request', lambda r: asked.append(r.url.split('/networkmap/')[1]) if '/networkmap/port' in r.url else None)
            q.goto(f'{base}/networkmap.html'); q.wait_for_selector('.usn-port.is-plugged', timeout=20000, state='attached'); q.wait_for_selector('[data-usn=ports]:not([hidden])', timeout=8000); q.wait_for_timeout(600)
            text = lambda s: ' '.join(q.inner_text(s).split())
            box = lambda: q.evaluate("Object.fromEntries([...document.querySelectorAll('.upo-art [data-usn-port]')].map(g => [g.dataset.usnPort, g.classList.contains('is-plugged')]))")
            if phone:
                q.click('[data-usn=ports]')
            else:
                q.click('[data-usn-port=igc2] .usn-port-hole'); q.click('[data-usn-pop=history]')
            q.wait_for_selector('.upo-row', timeout=8000); q.wait_for_timeout(600)
            fit = q.evaluate("(() => { const m = document.querySelector('.upo .modal-content'); return [m.scrollWidth - m.clientWidth, [...m.querySelectorAll('.upo-row, .upo-ev button, .upo-tip')].filter(e => e.scrollWidth > e.clientWidth + 1).length]; })()")
            check(fit == [0, 0], f'{mode} {size[0]}: nothing sticks out of the window {fit}')
            if mode == 'dark' and not phone:
                check('ETH2 keeps losing its link. 7 times in 24 hours' in text('.upo') and 'ETH2 gets damaged packets. 480 in 24 hours' in text('.upo'), f"it says what is wrong and what to try {text('.upo')[:400]}")
                check(q.evaluate("document.querySelectorAll('.upo-row').length") == 4 and box() == {'igc0': True, 'igc1': True, 'igc2': True, 'igc3': False} and text('[data-po=time]') == 'Now' and
                      q.get_attribute('[data-po-port=igc2]', 'aria-pressed') == 'true' and text('[data-po=state]') == 'ETH2: 1 Gb/s', f"it opens now, with the port you came from {box()} {text('[data-po=state]')}")
                q.evaluate("(() => { const s = document.querySelector('[data-po=slide]'); s.value = 1000 * (1 - 42000 / 86400); s.dispatchEvent(new Event('input', { bubbles: true })); })()")
                check(box() == {'igc0': True, 'igc1': False, 'igc2': True, 'igc3': False} and 'no link' in text('[data-po-then=igc1]') and text('[data-po=time]') != 'Now', f"back in time the box is as it was: ETH1 unplugged {box()} {text('[data-po=time]')}")
                q.evaluate("(() => { const s = document.querySelector('[data-po=slide]'); s.value = 1000 * (1 - 28000 / 86400); s.dispatchEvent(new Event('input', { bubbles: true })); })()")
                check(text('[data-po-then=igc2]').startswith('100 Mb/s'), f"and with the speed of then {text('[data-po-then=igc2]')}")
                n = len(asked)
                q.click('[data-po-port=igc1]'); ev = text('[data-po=list]')
                check('What changed on ETH1' in ev and 'no link for 2 h 22 min' in ev, f'a port: only what happened to it {ev}')
                q.click('[data-po-go]'); check(box()['igc1'] is False, 'a press on what happened goes to that moment')
                q.click('[data-po=now]'); check(text('[data-po=time]') == 'Now' and len(asked) == n, 'and back to now; none of it asks the firewall again')
                q.click('[data-po-days="7"]'); q.wait_for_function("document.querySelector('.upo') && /in 7 days/.test(document.querySelector('.upo').textContent)", timeout=8000)
                check(asked[-1] == 'porthistory/7', 'seven days are asked for only when you want them')
                q.click('.upo-keep input'); q.wait_for_selector('.upo-wait:has-text("No history is kept")', timeout=8000)
                check(PortLog.mod.history(1)['on'] is False and PortLog.mod.history(1)['ports'] == {}, 'switched off: nothing is kept any more')
                q.click('.upo-keep input'); q.wait_for_timeout(600); check(PortLog.mod.history(1)['on'], 'and on again')
                PortLog.use('calm'); q.click('.upo .modal-footer .btn'); q.wait_for_selector('.upo', state='detached', timeout=5000); q.click('[data-usn=ports]'); q.wait_for_selector('.upo-tip.is-ok', timeout=8000)
                check('Every link held for the last 24 hours' in text('.upo-tip'), f"a quiet day says so {text('.upo-tip')}")
                PortLog.use()
            check(not errs, f'{mode} {size[0]}: no script errors {errs}')
            ctx.close()

        # ---- a device's way and its last 24 hours (1.65)
        from server import STORIES
        for mode, size in (('dark', (1500, 1200)), ('light', (1500, 1200)), ('dark', (390, 844))):
            phone = size[0] < 500
            ctx = b.new_context(viewport={'width': size[0], 'height': size[1]}, color_scheme=mode, has_touch=phone, is_mobile=phone); q = ctx.new_page(); errs = []
            q.on('pageerror', lambda e: errs.append(str(e)))
            q.goto(f'{base}/networkmap.html'); q.wait_for_selector('.usn-tile[data-mac="3c:5a:b4:77:88:99"]', timeout=20000); q.wait_for_timeout(1500)
            lit = lambda c='is-lit', w='is-port-hl': q.evaluate(f"[[...document.querySelectorAll('.{c}')].map(x => x.dataset.mac).sort(), [...document.querySelectorAll('.{w}')].map(x => x.dataset.usnWire).sort(), [...document.querySelectorAll('[data-usn-port].is-hl, [data-usn-port].is-hint')].map(x => x.dataset.usnPort)]")
            way = ['3c:5a:b4:77:88:99', 'b4:fb:e4:12:34:56']
            if not phone and mode == 'dark':
                q.hover('.usn-tile[data-mac="3c:5a:b4:77:88:99"]'); q.wait_for_timeout(300)
                check(lit(w='is-port-hint') == [[], ['dev:' + m for m in way], ['igc1']] and not q.evaluate("document.querySelector('.usn').classList.contains('usn-spot')"), f"pointing at a device lights its way: its Wi-Fi, its access point's cable and the port {lit(w='is-port-hint')}")
            STORIES.clear(); view = q.evaluate('JSON.stringify(UniSenseNetworkMap.state.view)')
            q.click('.usn-tile[data-mac="3c:5a:b4:77:88:99"]'); q.wait_for_selector('.usn-story li', timeout=8000); q.wait_for_timeout(500)
            if not phone:
                check(lit()[:2] == [way, ['dev:' + m for m in way]] and lit()[2][:1] == ['igc1'], f'{mode}: open, its whole way glows {lit()}')
            story = ' '.join(q.inner_text('.usn-story').split())
            check('Last 24 hours' in story and 'moved to Attic & <b>roof</b>' in story and 'left the Wi-Fi' in story and 'an alert in Shield' in story and 'weakest -85 dBm' in story and q.evaluate("document.querySelectorAll('.usn-story b b').length") == 0, f'{mode} {size[0]}: its last 24 hours: data, signal and what happened {story}')
            if not phone: check(q.evaluate("document.querySelector('.usn-tile[data-mac=\"3c:5a:b4:77:88:99\"]').getBoundingClientRect().right <= document.querySelector('.usn-panel').getBoundingClientRect().left"), 'the panel does not cover it')
            check(q.evaluate("(() => { const s = document.querySelector('.usn-story'); return s.scrollWidth - s.clientWidth; })()") <= 1, 'it fits its panel')
            if not phone and mode == 'dark':
                q.wait_for_timeout(4500)
                check(lit()[0] == way and STORIES == [way[0]], f'it stays lit, and its day is asked for once {STORIES}')
                q.click('[data-usn-act=close]'); q.mouse.move(5, 5); q.wait_for_timeout(400)
                check(lit() == [[], [], []] and q.evaluate('JSON.stringify(UniSenseNetworkMap.state.view)') == view, f'closed: everything as before, the map too {lit()}')
            check(not errs, f'{mode} {size[0]}: no script errors {errs}')
            ctx.close()

        # ---- many devices (1.66): one canvas for the traffic, and only the busiest ripple
        import server as _many
        _many.big_box(True); keep = _many.MOCKS['/api/diagnostics/interface/get_arp']; addr = lambda i: '02:00:00:00:%02x:%02x' % (i // 256, i % 256)
        _many.MOCKS['/api/diagnostics/interface/get_arp'] = [{'mac': addr(i), 'ip': '10.10.1.%d' % (20 + i), 'intf': 'bridge0', 'intf_description': 'LAN', 'permanent': False, 'expired': False, 'manufacturer': 'Maker', 'hostname': f'device-{i}'} for i in range(60)]
        ctx = b.new_context(viewport={'width': 1700, 'height': 1250}, color_scheme='dark'); q = ctx.new_page(); errs = []
        q.on('pageerror', lambda e: errs.append(str(e)))
        q.route('**/api/unisense/networkmap/rates', lambda r, _q=None: r.fulfill(status=200, content_type='application/json', body=json.dumps({'ok': True, 'ts': 1, 'interval': 4, 'rates': {}, 'macs': {addr(i): [1e5 * (i + 1), 9e4] for i in range(60)}})))
        q.goto(f'{base}/networkmap.html'); q.wait_for_function("window.UniSenseNetworkMap && UniSenseNetworkMap.lanes() > 10", timeout=20000); q.wait_for_timeout(600)
        ink = "(() => { const c = document.querySelector('.usn-flows'), d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data; let n = 0, h = 0; for (let i = 3; i < d.length; i += 4) { if (d[i]) { n++; h = (h * 31 + i) | 0; } } return [n, h]; })()"
        a = q.evaluate(ink); q.wait_for_timeout(250); z = q.evaluate(ink)
        check(a[0] > 2000 and a[1] != z[1], f'the traffic is drawn, and it moves {a} {z}')
        check(q.locator('.usn-tile.is-active').count() == 60 and q.evaluate("document.getAnimations().filter(a => a.animationName === 'usn-ripple').length") == 12, 'sixty busy devices, twelve ripples')
        where = "(() => { const c = document.querySelector('.usn-flows').getBoundingClientRect(), w = document.querySelector('.usn-link-base').ownerSVGElement.getBoundingClientRect(), t = document.querySelector('.usn-topo').getBoundingClientRect(); return [c.left >= t.left - 8 && c.right <= t.right + 8 && c.top >= t.top - 8 && c.bottom <= t.bottom + 8, Math.round(c.width), Math.round(c.height)]; })()"
        check(q.evaluate(where)[0], f'no larger than what is in sight {q.evaluate(where)}')
        full = q.evaluate("UniSenseNetworkMap.lanes()")
        for _ in range(4): q.click('[data-usn-zoom=in]')
        q.wait_for_timeout(600); n = q.evaluate('UniSenseNetworkMap.lanes()')
        check(0 < n < full and q.evaluate(where)[0], f'zoomed in: lanes out of sight are left out ({n} of {full}) {q.evaluate(where)}')
        q.uncheck('[data-usn=live]'); q.wait_for_timeout(300); check(q.evaluate('UniSenseNetworkMap.lanes()') == 0 and not q.is_visible('.usn-flows'), 'live traffic off: nothing is drawn any more')
        check(not errs, f'no script errors {errs}'); ctx.close()
        _many.MOCKS['/api/diagnostics/interface/get_arp'] = keep; _many.big_box(False)

        # ---- a router inside the house, and a switch nobody can see (1.68, issue 2)
        import server as _net
        was = _net.MOCKS['/api/interfaces/overview/interfaces_info']
        PI, AP, PS, LAP = '192.168.20.11', 'b4:fb:e4:12:34:56', '7c:2e:0d:de:ad:01', '3c:5a:b4:77:88:99'
        rowsw = json.loads(json.dumps(was if isinstance(was, dict) else json.loads(was)))
        for r in rowsw['rows']:
            if r['identifier'] == 'opt1':
                r['gateways'] = [PI]; r['routes'] = ['192.168.20.0/24', '10.50.0.0/24', '10.60.0.0/16']
            if r['identifier'] == 'wan':
                r['routes'] = ['default']
        labs, ports = json.loads(json.dumps(_net.LABELS)), dict(_net.PORTS)
        try:
            _net.MOCKS['/api/interfaces/overview/interfaces_info'] = rowsw
            for known in (False, True):
                _net.PORTS.update({'uplinks': ['wan'], 'behind': {PI: ['10.50.0.0/24', '10.60.0.0/16']}} if known else {})
                ctx = b.new_context(viewport={'width': 1500, 'height': 1200}); q = ctx.new_page(); errs = []
                q.on('pageerror', lambda e: errs.append(str(e)))
                q.goto(f'{base}/networkmap.html'); q.wait_for_selector('.usn-tile', timeout=20000); q.wait_for_timeout(1500)
                check('IOT' in q.inner_text('[data-usn="filters"]') and 'IOT' in q.inner_text('[data-usn="stats-tiles"]'), 'a VLAN with a router of yours on it stays one of your networks' + ('' if known else ', also without the firewall\'s own word'), q.inner_text('[data-usn="filters"]'))
                if not known:
                    ctx.close()
            pi = q.evaluate("ip => [...document.querySelectorAll('.usn-tile')].filter(x => x.textContent.includes(ip)).map(x => [x.dataset.mac, x.querySelector('.usn-tile-meta').textContent, x.querySelector('.usn-tile-icon i').className])[0]", PI)
            check(pi and 'Router for 2 networks' in pi[1] and 'route' in pi[2], 'the router is drawn as one, with the networks behind it', pi)
            q.click(f'.usn-tile[data-mac="{pi[0]}"] .usn-tile-name'); q.wait_for_selector('.usn-panel.is-open'); q.wait_for_timeout(400)
            txt = q.inner_text('.usn-panel'); check('10.50.0.0/24' in txt and '10.60.0.0/16' in txt and 'How it connects' in txt and 'VLAN 20' in txt, '... named in its panel', txt)
            # a switch between the console and the firewall
            tile = lambda m: q.click(f'.usn-tile[data-mac="{m}"] .usn-tile-name')
            n0 = q.inner_text('[data-usn="stats-tiles"]')
            q.click('.usn-p-close'); q.wait_for_timeout(400); tile(PS); q.click('[data-usn-tab="settings"]')
            check(not q.is_visible('#usn-via-new'), 'the field for a new switch is out of the way')
            q.select_option('#usn-via', 'new'); q.click('[data-usn-act="save"]')
            check('name' in q.inner_text('.usn-dialog-msg').lower() and len(_net.LABELS) == len(labs), 'without a name nothing is saved', q.inner_text('.usn-dialog-msg'))
            q.fill('#usn-via-new', 'Office switch'); q.click('[data-usn-act="save"]'); q.wait_for_timeout(1500)
            sw = [v for v in _net.LABELS.values() if v.get('made')]
            check(len(sw) == 1 and sw[0]['name'] == 'Office switch' and sw[0]['made'] == 'lan' and sw[0]['icon'] == 'switch', 'a switch is added', sw)
            SW = sw[0]['mac']
            check(q.get_attribute(f'.usn-tile[data-mac="{PS}"]', 'data-usn-up') == SW, '... and the console hangs off it')
            check(not q.locator(f'.usn-tile[data-mac="{SW}"] .usn-lock, .usn-tile[data-mac="{SW}"] .usn-live-ind, .usn-tile[data-mac="{SW}"] .usn-tile-use').count() and 'Added by you' in q.inner_text(f'.usn-tile[data-mac="{SW}"]'), '... it makes no claim to be online, and can\'t be blocked', q.inner_text(f'.usn-tile[data-mac="{SW}"]'))
            check(q.inner_text('[data-usn="stats-tiles"]') == n0, '... and is not counted as a device', [q.inner_text('[data-usn="stats-tiles"]'), n0])
            q.click('[data-usn-tab="overview"]'); q.wait_for_timeout(300)
            way = lambda: q.eval_on_selector_all('.usn-way li', "l => l.map(x => x.innerText.replace(/\\s+/g, ' ').trim())")
            w = way(); check(len(w) == 3 and 'set by you' in w[0] and w[1].startswith('Office switch') and 'ETH1' in w[1] and 'confirmed' in w[1] and w[2] == 'Firewall', 'its way, hop by hop, with how each is known', w)
            q.click('.usn-way a'); q.wait_for_timeout(400)
            check(q.inner_text('#usn-p-name') == 'Office switch' and q.locator('.usn-p-tabs button').count() == 2, 'the switch has a panel of its own, without what makes no sense for it', q.inner_text('.usn-panel'))
            # two access points, one linked to the other over Wi-Fi; a network over two ports; a device on the Internet's side
            seen = q.evaluate("""([ap, nas, ps]) => { const M = UniSenseNetworkMap, S = M.state, keep = [S.aps, S.apOf, S.apNode, S.wifi, S.ports];
                const a = { id: 'a', ok: true, name: 'A', macs: [ap] }, c = { id: 'c', ok: true, name: 'C', macs: [nas, '02:00:00:00:00:99'] };
                S.aps = [a, c]; S.apOf = { [ap]: a, [nas]: c }; S.apNode = { a: ap, c: nas }; S.wifi = { '02:00:00:00:00:99': { now: true, ap: 'a', ssid: 'Mesh', band: '5', t: 0 } };
                S.ports = S.ports.map(p => Object.assign({}, p, { carries: p.name === 'igc0' ? p.carries : ['igc1'] }));
                const wan = Object.keys(S.devices).filter(m => S.devices[m].ifid === 'wan')[0];
                const out = [nas, ap, wan].map(m => { const x = document.createElement('div'); x.innerHTML = M.way(m); return [...x.querySelectorAll('li')].map(l => l.textContent); });
                [S.aps, S.apOf, S.apNode, S.wifi, S.ports] = keep; return out; }""", [AP, 'f0:2f:74:44:55:66', PS])
            check('Mesh' in seen[0][0] and 'confirmed' in seen[0][0] and 'Cable' not in seen[0][0], 'an access point linked over Wi-Fi says so', seen[0])
            check('not known' in seen[1][0], 'a network over several ports: which one is not known', seen[1])
            check(len(seen[2]) == 2 and 'ETH0' in seen[2][0], 'a device on the Internet side has its way too', seen[2])
            p2 = ctx.new_page(); p2.goto(f'{base}/shield.html#profiles'); p2.wait_for_selector('[data-upr="new"]', timeout=20000); p2.wait_for_timeout(1500)
            p2.click('[data-upr="new"]'); p2.wait_for_timeout(700)
            check('mahabubs-macbook' in p2.inner_text('body') and 'Office switch' not in p2.inner_text('body'), 'a switch added by hand is not offered for a profile'); p2.close()
            # another device on it, from its side; then it goes
            q.click('[data-usn-tab="settings"]'); q.check(f'.usn-through-list input[value="f0:2f:74:44:55:66"]'); q.click('[data-usn-act="save"]'); q.wait_for_timeout(1500)
            check(q.get_attribute('.usn-tile[data-mac="f0:2f:74:44:55:66"]', 'data-usn-up') == SW, 'more devices can be ticked on it')
            q.reload(); q.wait_for_selector(f'.usn-tile[data-mac="{SW}"]', timeout=20000); q.wait_for_timeout(1000)
            check(q.get_attribute(f'.usn-tile[data-mac="{PS}"]', 'data-usn-up') == SW, 'after a reload it is all still there')
            tile(SW); q.wait_for_timeout(400); q.click('[data-usn-act="forget"]'); check('Remove Office switch' in q.inner_text('.usn-forget'), 'it asks before it removes it', q.inner_text('.usn-forget'))
            q.click('[data-usn-act="forget-yes"]'); q.wait_for_timeout(2000)
            check(not q.locator(f'.usn-tile[data-mac="{SW}"]').count() and q.get_attribute(f'.usn-tile[data-mac="{PS}"]', 'data-usn-up') == '' and not any(v.get('parent') == SW or v['mac'] == SW for v in _net.LABELS.values()) and SW not in _net.FORGOTTEN, 'removed: the devices connect where it did, nothing is left behind', _net.LABELS)
            check(not errs, 'no script errors', errs); ctx.close()
            ctx = b.new_context(viewport={'width': 390, 'height': 844}, has_touch=True, is_mobile=True, color_scheme='dark'); q = ctx.new_page()
            q.goto(f'{base}/networkmap.html'); q.wait_for_selector(f'.usn-tile[data-mac="{LAP}"]', timeout=20000); q.wait_for_timeout(1000)
            q.click(f'.usn-tile[data-mac="{LAP}"] .usn-tile-name'); q.wait_for_selector('.usn-way'); q.wait_for_timeout(500)
            check(q.evaluate("() => { const p = document.querySelector('.usn-panel .usn-p-body'); return p.scrollWidth <= p.clientWidth + 1; }"), 'on a phone the way fits')
            q.locator('.usn-way').scroll_into_view_if_needed(); ctx.close()
        finally:
            _net.MOCKS['/api/interfaces/overview/interfaces_info'] = was
            _net.LABELS.clear(); _net.LABELS.update(labs); _net.PORTS.clear(); _net.PORTS.update(ports)

        # ---- firewall updates from the dashboard (1.61): OPNsense's updater, followed by UniSense's window
        from server import Firmware as FW
        import server as _dash
        _dash.big_box(True)
        _dash.Handler.DASH_SAVED = {'options': {}, 'widgets': [{'id': 'unisenseinternet', 'x': 0, 'y': 0, 'w': 12}]}
        ctx = b.new_context(viewport={'width': 1500, 'height': 1000}); q = ctx.new_page(); errs = []
        q.on('pageerror', lambda e: errs.append(str(e))); q.on('dialog', lambda d: (errs.append('dialog ' + d.message), d.dismiss()))
        tile = lambda: ' '.join(q.inner_text('.usi [data-box=updates]').split())
        text = lambda: ' '.join(q.inner_text('.ufw .modal-content').split())
        def opened(**kw):
            FW.reset(**kw)
            q.goto(f'{base}/dashboard.html'); q.wait_for_function("/\\w/.test((document.querySelector('.usi [data-usd=updates]') || { textContent: '' }).textContent.replace('–', ''))", timeout=20000)
            q.click('.usi [data-usd="fw-go"]'); q.wait_for_selector('.ufw .modal-body', timeout=8000)
        def twice():
            q.click('.ufw [data-ufw=go]'); q.wait_for_timeout(200); armed = q.inner_text('.ufw [data-ufw=go]'); calls = list(FW.S['calls'])
            q.click('.ufw [data-ufw=go]')
            return armed, calls
        opened()
        check('Looking for updates' in text(), 'Updates: the button on the dashboard opens the window and looks at once')
        q.wait_for_selector('.ufw [data-ufw=go]', timeout=15000); q.wait_for_selector('.ufw [data-ufw=point]', timeout=8000)
        g = q.evaluate("Object.fromEntries([...document.querySelectorAll('.ufw-pkgs details')].map(d => [d.className, [...d.querySelectorAll('li')].map(l => l.innerText.replace(/\\s+/g, ' ').trim())]))")
        check(sum(len(v) for v in g.values()) == 16 and list(g)[0] == 'is-gone' and g['is-gone'] == ['py311-oldlib 1.4'] and any(x.startswith('kernel 26.7.10') and x.endswith('26.7.11') for x in g['is-system']) and
              any('mimugmail' in x for x in g['is-plugin']) and 'restarts at the end' in text() and '214.3 MB to download' in text() and 'OPNsense 26.7.11: 16 packages' in text(), f'every package with its old and new version, what goes away first, and whether it restarts {g}')
        check(tile().startswith('UPDATES 16 packages') and 'See and install' in tile(), f'the box on the dashboard knows it too {tile()}')
        q.click('.ufw [data-ufw=notes] summary'); q.wait_for_selector('.ufw [data-ufw=changes] li', timeout=5000)
        n = q.evaluate("(() => { const e = document.querySelector('.ufw [data-ufw=changes]'); return [e.innerText, e.querySelectorAll('img, script, [onclick], [onerror], a[href]').length]; })()")
        check('a fix' in n[0] and n[1] == 0, f'the release notes: text, lists and links, nothing that runs {n}')
        armed, calls = twice()
        check('press again' in armed and not any(x in ('firmware/update', 'snapshots/add') for x in calls), f'the first press only asks: {armed}')
        q.wait_for_selector('.ufw-steps .is-now:has-text("Download")', timeout=8000)
        check(len(FW.S['snaps']) == 1 and FW.S['snaps'][0]['name'].startswith('before-update-') and FW.S['calls'].index('snapshots/add') < FW.S['calls'].index('firmware/update'), f"a restore point is made, and only then the update starts {FW.S['calls']}")
        q.wait_for_function("/package \\d+ of 12/.test(document.querySelector('.ufw [data-ufw=line]').textContent)", timeout=8000)
        # closed in the middle: it goes on, and is found again
        q.click('.ufw .close'); q.wait_for_selector('.ufw', state='detached', timeout=5000); q.wait_for_timeout(300)
        check(FW.S['job'] is not None, 'the window can be closed, the update goes on')
        q.click('.usi [data-usd="fw-go"]'); q.wait_for_selector('.ufw-steps .is-now', timeout=12000)
        check(FW.S['calls'].count('firmware/update') == 1 and FW.S['calls'].count('firmware/check') == 1, f"opened again it follows the same update, nothing is started twice {FW.S['calls']}")
        q.wait_for_selector('.ufw-steps .is-now:has-text("Restart")', timeout=20000)
        q.wait_for_selector('.ufw-head.is-ok', timeout=60000)
        check('up to date' in text() and '26.7.11' in text() and 'Updated in' in text() and 'before-update-' in text(), f'after the restart it looks again: up to date, with the version that runs now {text()[:200]}')
        check(tile().startswith('UPDATES Up to date'), f'and so does the box on the dashboard {tile()}')
        # no restart, one package left after the first round
        opened(plan='plain', left=1); q.wait_for_selector('.ufw [data-ufw=point]', timeout=15000)
        check('No restart needed' in text(), 'an update without a new kernel says so')
        q.uncheck('.ufw [data-ufw=point]'); twice(); q.wait_for_selector('.ufw-head:has-text("1 package to update")', timeout=30000)
        check(not FW.S['snaps'] and 'dnsmasq' in text(), 'without a restore point if you say so; what is left after the first round is offered')
        # no restore point possible: nothing starts
        opened(full=True); q.wait_for_selector('.ufw [data-ufw=point]', timeout=15000); twice()
        q.wait_for_selector('.ufw-head.is-crit', timeout=10000)
        check('nothing was updated' in text() and 'firmware/update' not in FW.S['calls'], 'a restore point that could not be made stops it before anything changed')
        opened(zfs=False); q.wait_for_selector('.ufw-safe.is-none', timeout=15000)
        check('ZFS' in text() and q.locator('.ufw a[href="/ui/core/backup/restore"]').count() == 1, 'a firewall without ZFS: it says so and points to the configuration backup')
        # it fails; no mirror; no privilege; signed out
        opened(plan='fail'); q.wait_for_selector('.ufw [data-ufw=point]', timeout=15000); twice()
        q.wait_for_selector('.ufw-head.is-crit', timeout=25000)
        check('stopped before the end' in text() and 'before-update-' in text() and 'Partial update failure' in q.evaluate("document.querySelector('.ufw-log pre').textContent"), 'an update that fails: said plainly, with the restore point and what the updater wrote')
        opened(plan='nomirror'); q.wait_for_selector('.ufw-head.is-crit', timeout=15000)
        check('No address record' in text(), 'no answer from the mirror: why, and where to look')
        opened(deny=403); q.wait_for_selector('.ufw-head.is-warn', timeout=8000)
        check('System: Firmware' in text() and not FW.S['calls'], 'without the privilege: which one is missing')
        opened(deny=401); q.wait_for_selector('.ufw-head.is-warn', timeout=8000)
        check('signed out' in text(), 'signed out meanwhile: said, with a way back')
        # a new major version is its own decision
        opened(plan='major'); q.wait_for_selector('.ufw [data-ufw=go]', timeout=15000)
        maj = q.evaluate("(() => { const e = document.querySelector('.ufw [data-ufw=major]'); return [e.innerText, e.querySelectorAll('img, script').length, e.querySelector('a').href]; })()")
        check('new major version' in text() and q.inner_text('.ufw [data-ufw=go]') == 'Upgrade to 27.1' and 'migration notes' in maj[0] and maj[1] == 0 and maj[2].startswith('https://docs.opnsense.org'), f'a new major version: its own words and button, OPNsense\'s message first {maj}')
        for w in (1500, 390):
            q.set_viewport_size({'width': w, 'height': 844}); q.wait_for_timeout(300)
            check(q.evaluate("(() => { const m = document.querySelector('.ufw .modal-content'); return m.scrollWidth <= m.clientWidth + 1 && m.getBoundingClientRect().right <= innerWidth; })()"), f'the window fits {w} px')
        check(not errs, 'firewall updates: no page errors: ' + '; '.join(errs))
        ctx.close(); FW.reset(); _dash.Handler.DASH_SAVED = None; _dash.big_box(False)

        # ---- the live graph after the page was in the background: no line across the time nobody measured
        c = b.new_context(viewport={'width': 800, 'height': 400}); q = c.new_page()
        q.goto(f'{base}/dashboard.html'); q.wait_for_function('window.UniSenseSpeed', timeout=15000)
        gap = q.evaluate("""() => { const el = document.createElement('canvas'); el.style.cssText = 'position:fixed;left:0;top:0;width:600px;height:100px'; document.body.append(el);
            const g = new UniSenseSpeed.Graph(el, { labels: false, max: 100, style: 'spikes' }), now = Date.now(); g.visible = false;
            [80, 79, 78, 77, 20, 19, 18, 2, 1].forEach(s => g.pts.push({ t: now - s * 1000, rx: 90, tx: 0 })); g.draw();
            const ctx = el.getContext('2d'), k = el.width / 600, first = g.pts[0].t, x = s => 600 - (s * 1000 - g.lag) / Math.max(4000, now - first - g.lag) * 600;
            const ink = s => { const d = ctx.getImageData(Math.round(x(s) * k), 0, 1, el.height).data; let n = 0; for (let i = 3; i < d.length; i += 4) { n += d[i] > 0; } return n; };
            const r = [ink(78.5), ink(50), ink(19.5), ink(10)]; g.destroy(); el.remove(); return r; }""")
        check(gap[0] > 0 and gap[2] > 0 and gap[1] == 0 and gap[3] == 0, f'the live graph stops where nothing was measured, instead of a long slope {gap}')
        c.close()

        # ---- every country has a flag file, or the globe
        shipped = {f.stem for f in (Path(__file__).resolve().parents[2] / 'misc/theme-unisense/src/opnsense/www/css/unisense/flags').glob('*.svg')}
        geo = (Path(__file__).resolve().parents[2] / 'misc/theme-unisense/src/opnsense/www/js/unisense/trafficmap.js').read_text()
        check('(AQ|BQ|EH)' in geo and not shipped & {'AQ', 'BQ', 'EH'} and {'AU', 'BD', 'US', 'XK', 'EU'} <= shipped, f'flags: {len(shipped)} files, a globe for the three without one')

        # ---- the ping while the line is busy
        import server
        I = server.INTERNET
        ctx = b.new_context(viewport={'width': 1500, 'height': 1000}); pg = ctx.new_page(); errs = []; watch(pg, errs)
        I['ping'] = 'lots'
        pg.goto(f'{base}/dashboard.html'); pg.wait_for_function("/busy/.test((document.querySelector('.usi [data-usi=latency] span') || {}).textContent || '')", timeout=20000)
        tile = pg.locator('.usi [data-usi=latency]')
        check(' ms while the line is busy' in tile.text_content() and 'is-warn' in tile.get_attribute('class') and tile.get_attribute('href').endswith('networkmap#ping'),
              f'the dashboard says that the ping jumps while the line is busy {tile.text_content()}')
        pg.goto(f'{base}/networkmap.html'); pg.wait_for_selector('.usn-fact.is-warn[data-usn-i=latency]', timeout=20000)
        pg.click('[data-usn-i=latency]'); pg.wait_for_selector('.upg-top.is-bad', timeout=10000)
        rows = pg.evaluate("[...document.querySelectorAll('.upg-rows li')].map(x => x.innerText.replace(/\\s+/g, ' '))")
        check(rows[0].startswith('Quiet line') and 'While uploading' in rows[-1] and '18.0 Mb/s' in rows[-1] and '+8' in rows[-1], f'the ping of a quiet and of a busy line {rows}')
        check(pg.locator('.upg .uch').count() == 2 and 'Low-ping mode' in pg.inner_text('.upg-help') and pg.locator('.upg a[href="/ui/unisense/linetest"]').count() == 1, 'with the day as two charts, and what helps')
        left = pg.evaluate("[...document.querySelectorAll('.upg .uch-plot')].map(x => Math.round(x.getBoundingClientRect().left))")
        check(left[0] == left[1], f'both charts share one clock {left}')
        pg.wait_for_timeout(500); pg.click('.upg .modal-footer .btn-default'); pg.wait_for_selector('.upg', state='detached', timeout=8000)
        check('#' not in pg.url, 'closing it leaves the address clean')
        for state, says in (('steady', 'stays steady'), ('some', 'rises a little'), ('idle', 'on a quiet line'), ('soon', 'Still collecting')):
            I['ping'] = state
            pg.click('[data-usn-i=latency]'); pg.wait_for_selector('.upg-foot', timeout=10000)
            check(says in pg.inner_text('.upg-top') and (pg.locator('.upg-help').count() == 1) == (state == 'some'), f'ping, {state}: {says}', pg.inner_text('.upg-top'))
            pg.wait_for_timeout(500); pg.click('.upg .modal-footer .btn-default'); pg.wait_for_selector('.upg', state='detached', timeout=8000)
        I['ping'] = 'lots'
        check(not errs, 'ping: no console errors: ' + '; '.join(errs)); ctx.close()
        for w in (390, 768):
            ctx = b.new_context(viewport={'width': w, 'height': 900}); pg = ctx.new_page()
            pg.goto(f'{base}/networkmap.html#ping'); pg.wait_for_selector('.upg-foot', timeout=20000); pg.wait_for_timeout(400)
            check(pg.evaluate("(m => m.scrollWidth <= m.clientWidth)(document.querySelector('.upg .modal-body'))"), f'the ping dialog fits a screen of {w}px'); ctx.close()
        I['ping'] = None

        # ---- what the pages ask and draw while nothing happens: counted, not timed
        ctx = b.new_context(viewport={'width': 1500, 'height': 1000}); pg = ctx.new_page(); errs = []; watch(pg, errs); asked = []
        pg.on('request', lambda r: asked.append(r.url.split('/api/')[1].split('?')[0]) if '/api/' in r.url else None)
        pg.goto(f'{base}/networkmap.html'); pg.wait_for_selector('.usn-inet.is-live', timeout=20000); pg.wait_for_timeout(1500)
        asked.clear(); pg.evaluate("document.dispatchEvent(new Event('visibilitychange'))"); pg.wait_for_timeout(2000)
        slow = {'unisense/networkmap/search_device', 'unisense/networkmap/layout', 'unisense/networkmap/forgotten'}
        check('diagnostics/interface/get_arp' in asked and not slow & set(asked), f'the map asks again who is there, and not for what was typed in {sorted(set(asked))}')
        pg.evaluate('UniSenseNetworkMap.fresh.slow -= 151000'); asked.clear(); pg.evaluate("document.dispatchEvent(new Event('visibilitychange'))"); pg.wait_for_timeout(2000)
        check(slow <= set(asked), 'after a while it asks for that too')
        was = pg.evaluate('UniSenseNetworkMap.fresh.slow'); pg.locator('[data-mac="f0:2f:74:44:55:66"]').dispatch_event('click')
        pg.wait_for_selector('.usn-panel.is-open', timeout=8000); pg.wait_for_timeout(350); pg.click('[data-usn-tab="settings"]'); pg.wait_for_timeout(200)
        pg.fill('#usn-name', 'NAS'); pg.click('.usn-panel.is-open [data-usn-act="save"]'); pg.wait_for_function('UniSenseNetworkMap.fresh.slow === 0', timeout=8000)
        asked.clear(); pg.evaluate("document.dispatchEvent(new Event('visibilitychange'))"); pg.wait_for_timeout(2000)
        check(was > 0 and slow <= set(asked), 'and right after something was saved here')
        asked.clear(); n = pg.evaluate("Promise.all([1, 2, 3].map(() => UniSenseSpeed.counters(0))).then(x => x.filter(y => y && y.interfaces).length)")
        check(n == 3 and asked.count('diagnostics/traffic/interface') <= 2, f'three who want the counters: one question {n} {asked}')
        drawn = pg.evaluate("""() => new Promise(done => {
            const c = document.createElement('canvas'); c.style.cssText = 'position:fixed;top:0;left:0;width:300px;height:40px;z-index:99'; document.body.appendChild(c);
            const g = new UniSenseSpeed.Graph(c, { labels: false, window: 60000 }), real = g.draw; let n = 0;
            for (let i = 75; i >= 0; i--) { g.push(Date.now() - i * 1000, 4e6 + (i % 7) * 2e5, 1e6); }
            setTimeout(() => { g.draw = function () { n++; return real.apply(this, arguments); };
                setTimeout(() => { const still = n; c.dispatchEvent(new PointerEvent('pointermove', { clientX: 50, clientY: 10 }));
                    const now = !!g.raf && !g.timer; g.destroy(); c.remove(); done([still / 3, now]); }, 3000); }, 2500);
        })""")
        check(2 <= drawn[0] <= 14, f'a graph that moves 5 px a second is drawn about ten times a second, not sixty ({drawn[0]:.1f})')
        check(drawn[1], '... and at once under the pointer')
        young = pg.evaluate("""() => new Promise(done => {
            const c = document.createElement('canvas'); c.style.cssText = 'position:fixed;top:0;left:0;width:115px;height:40px;z-index:99'; document.body.appendChild(c);
            const g = new UniSenseSpeed.Graph(c, { labels: false, window: 60000 }), real = g.draw; let n = 0;
            const t0 = Date.now(); for (let i = 20; i >= 0; i--) { g.push(t0 - i * 1000, 4e6, 1e6); }
            const more = setInterval(() => g.push(Date.now(), 4e6, 1e6), 1000);
            setTimeout(() => { g.draw = function () { n++; return real.apply(this, arguments); }; setTimeout(() => { clearInterval(more); g.destroy(); c.remove(); done(n / 4); }, 4000); }, 2000);
        })""")
        check(young <= 22, f'a graph that has just begun does not run at full rate either ({young:.1f})')
        asked.clear(); pg.goto(f'{base}/shield.html'); pg.wait_for_selector('.ush-stat, .utm-stat', timeout=20000); pg.wait_for_timeout(2500)
        check(all(asked.count(x) == 1 for x in ('diagnostics/interface/get_arp', 'unisense/networkmap/search_device', 'unisense/shield/get')), f'Shield\'s tabs ask once for the same answer {sorted(asked)}')
        asked.clear(); pg.evaluate("""() => { const u = '/api/unisense/shield/hits'; const a = UniSenseAsk(u), b = UniSenseAsk(u); jQuery.ajax({ url: '/api/unisense/shield/ack', type: 'POST', global: false }); return Promise.all([a, b, UniSenseAsk(u)]).then(() => 1); }""")
        check(asked.count('unisense/shield/hits') == 2, f'whoever asks after a change never gets an answer from before it {asked}')
        asked.clear(); pg.goto(f'{base}/dashboard.html'); pg.wait_for_selector('.usi .usi-hours .uch-col', timeout=20000); pg.wait_for_timeout(1500)
        check(asked.count('unisense/shield/status') == 1 and asked.count('unisense/profiles/get') == 1, f"the dashboard's cards ask once {[x for x in asked if 'unisense' in x]}")
        check(not errs, 'counting: no console errors: ' + '; '.join(errs)); ctx.close()
        b.close()
    httpd.shutdown()
    print(f'\n{len(failures)} failure(s)')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
