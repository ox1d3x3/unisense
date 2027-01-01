#!/usr/bin/env python3
"""Browser checks for Lobby: Wi-Fi. The page talks to UniSense's real wifi.py, which talks to two fake
access points (wifirig.py), so a click here goes all the way.

Usage: wifi_interact.py --core /path/to/core [--shots]      (after render.py for that core)
"""
import argparse
import re
import sys
import time
from pathlib import Path

import numpy as np
import zxingcpp
from PIL import Image
from playwright.sync_api import sync_playwright

import wifirig
from server import serve, Handler

HERE = Path(__file__).resolve().parent
failures = []


def check(cond, msg, detail=None):
    print(('  ok   ' if cond else '  FAIL ') + msg + ('' if cond or detail is None else '  -> ' + repr(detail)[:500]))
    if not cond:
        failures.append(msg)


def until(f, secs=15):
    end = time.time() + secs
    while time.time() < end:
        if f():
            return True
        time.sleep(0.15)
    return False


def box_of(where):
    """where something is. The page may be replacing it at this very moment: then ask again"""
    got = []
    until(lambda: got.append(where.bounding_box()) or got[-1])
    return got[-1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--core', required=True)
    ap.add_argument('--port', type=int, default=8771)
    a = ap.parse_args()
    out = HERE / 'shots'
    out.mkdir(exist_ok=True)
    httpd = serve(a.core, HERE / 'site/pages', a.port)
    url = f'http://127.0.0.1:{a.port}/pages/wifi.html'
    R = wifirig.start()
    up, garage = R['a'], R['b']
    CARD = '.uwf-net:has(.uwf-net-name b:text-is("%s"))'

    def sent():
        return [c for c in R['calls'] if c[0] == 'apply'][-1][1]['aps']

    def done(pg, secs=40):
        pg.wait_for_selector('.uwf-note', timeout=secs * 1000)
        pg.wait_for_timeout(1200)
        text = pg.inner_text('.uwf-note')
        pg.click('[data-uwf="note"]')                                    # so that the next one is the next one
        return text

    with sync_playwright() as p:
        b = p.chromium.launch()
        ctx = b.new_context(viewport={'width': 1440, 'height': 1000}, color_scheme='dark')
        pg = ctx.new_page()
        errs = []
        pg.on('console', lambda m: errs.append(m.text) if m.type == 'error' else None)
        pg.on('pageerror', lambda e: errs.append('pageerror: %s' % e))

        print('networks')
        pg.goto(url)
        pg.wait_for_selector('[data-uwf="new"]', timeout=20000)
        pg.wait_for_timeout(500)
        names = pg.locator('.uwf-net .uwf-net-name b').all_inner_texts()
        check(names[:2] == ['Home', 'Smart Home'] and names[-1] == 'Guests', f'one card for each name, those in use first ({names})')
        home = pg.inner_text(CARD % 'Home')
        check('Upstairs AP, Garage' in home and '2.4 GHz' in home and '5 GHz' in home and '6 GHz' not in home and '3 devices' in home and 'WPA2 and WPA3' in home, 'Home: where it is, its bands, security and devices', home)
        check('is-off' in pg.get_attribute(CARD % 'Guests', 'class') and pg.locator((CARD % 'Guests') + ' input:checked').count() == 0, 'one that is off looks like it')
        check('fa-wifi' in pg.inner_html('#mainmenu a[href="/ui/unisense/wifi"]') or pg.locator('#mainmenu a[href="/ui/unisense/wifi"]').count() == 1, 'it is in the menu')
        pg.screenshot(path=str(out / 'wifi-networks.png'))

        print('system')
        SYS = '.uwf-system section[aria-label="%s"]'
        pg.wait_for_selector((SYS % 'Garage') + ' .uch-col')
        look = """s => [...document.querySelectorAll(s + ' .uwf-gauge')].map(g => [g.querySelector('.uwf-gauge-now > span:last-child b').textContent, g.querySelector('.uwf-dial b').textContent, g.querySelector('.uwf-gauge-now > span:last-child').innerText.split('\\n').slice(1), g.querySelectorAll('.uch-col').length])"""
        g = pg.evaluate(look, SYS % 'Upstairs AP')
        check([x[0] for x in g] == ['Processor', 'Memory', 'Temperature'] and g[0][1] == '7%' and g[2][1] == '58°' and [x[3] for x in g] == [96, 96, 96], f'each access point: processor, memory and temperature, with their day ({g})')
        check(g[0][2][1].startswith('Average') and 'peak' in g[0][2][1] and 'free' in g[1][2][0] and g[2][2][1].startswith('Peak') and 'up for' in pg.inner_text((SYS % 'Garage') + ' h4') and '61 MB of 96 MB storage free' in pg.inner_text((SYS % 'Garage') + ' h4'), 'in words too, how long it has been up, and its storage')
        check(pg.locator((SYS % 'Garage') + ' .uwf-gauge').first.locator('.uch-area').count() == 1 and 'no answer' in ' '.join(pg.locator((SYS % 'Garage') + ' .uwf-gauge').first.locator('.uch-tip').all_text_contents()), 'the time it was off is a gap, not a zero')
        pg.locator('.uwf-system').scroll_into_view_if_needed()
        pg.screenshot(path=str(out / 'wifi-system.png'))
        n = len(R['calls'])
        pg.click('[data-uwf-span="week"]')
        check(until(lambda: pg.locator((SYS % 'Garage') + ' .uwf-gauge >> nth=0 >> .uch-col').count() == 96) and '7 days ago' in pg.inner_text(SYS % 'Garage'), 'seven days with one press')
        pg.screenshot(path=str(out / 'wifi-system-week.png'))
        pg.click('[data-uwf-span="day"]')
        check(until(lambda: pg.locator((SYS % 'Garage') + ' .uwf-gauge >> nth=0 >> .uch-tip >> nth=0').text_content().count(',') == 0), '... and back')
        for w in (1000, 390, 1440):
            pg.set_viewport_size({'width': w, 'height': 1000})
            pg.wait_for_timeout(400)
            bad = pg.evaluate("[...document.querySelectorAll('.uwf-system, .uwf-gauge, .uwf-gauge-now > span, .uwf-machines h4')].filter(x => x.scrollWidth > x.clientWidth + 1 && getComputedStyle(x).display !== 'inline').map(x => x.className + x.textContent.slice(0, 40))")
            check(not bad and pg.evaluate('document.documentElement.scrollWidth <= innerWidth'), f'the system card fits {w} px', bad)
        # the first hours: the charts show those, not an empty day with a little line at its end
        young = b.new_context(viewport={'width': 1440, 'height': 1000}).new_page()
        def few(route):  # noqa: E306
            d = route.fetch().json()
            d['machine'] = [r for r in d['machine'] if r[1] > d['t'] - 9000]
            d['rows'] = [[*r[:4], 97 if 40000 < d['t'] - r[2] < 52000 else r[4], r[5]] if r[1] == '2.4' else r for r in d['rows']]
            route.fulfill(json=d)
        young.route('**/wifi/load/24', few)
        young.goto(url)
        young.wait_for_selector((SYS % 'Garage') + ' .uch-col')
        t = young.locator((SYS % 'Garage') + ' .uwf-gauge').nth(2)
        x = [t.locator('.uch-col').count(), t.locator('.uch-x').inner_text(), t.locator('.uch-y').inner_text().split()]
        check(20 <= x[0] <= 30 and '24 h ago' not in x[1] and re.search(r'\d:\d\d', x[1]) and x[2][-1] != '0', f'the first hours fill the chart, and a temperature is not drawn from zero ({x})')
        full = young.locator('.uwf-full')
        check(full.count() >= 1 and 'Nearly full from' in full.first.inner_text(), 'a channel that was full for hours: when, and what to do', full.all_inner_texts())
        young.screenshot(path=str(out / 'wifi-young.png'), full_page=True)
        young.context.close()
        pg.evaluate('scrollTo(0, 0)')

        print('editing')
        pg.click((CARD % 'Home') + ' [data-uwf-edit]')
        pg.wait_for_selector('.uwf-modal.in, .uwf-modal.show')
        pg.wait_for_timeout(400)
        spots = [x.strip() for x in pg.locator('.uwf-spots label').all_inner_texts()]
        check(spots == ['Upstairs AP · 2.4 GHz', 'Upstairs AP · 5 GHz', 'Upstairs AP · 6 GHz', 'Garage · 2.4 GHz', 'Garage · 5 GHz'], f'every radio of every access point to choose from ({spots})')
        check([pg.locator('[data-spot="%d"]' % i).is_checked() for i in range(5)] == [True, True, False, True, True], 'ticked where it is now')
        check(pg.input_value('#uwf-key') == '' and 'correct horse' not in pg.content(), 'the password is not in the page')
        pg.click('[data-f="show"]')
        until(lambda: pg.input_value('#uwf-key') != '')
        check(pg.input_value('#uwf-key') == 'correct horse 1' and R['calls'][-1][0] == 'key', 'Show asks for it')
        pg.fill('#uwf-key', 'short')
        pg.click('[data-f="save"]')
        check('8 to 63' in pg.inner_text('[data-f="msg"]') and not [c for c in R['calls'] if c[0] == 'apply'], 'a password that is too short is caught here')
        pg.click('[data-f="suggest"]')
        new = pg.input_value('#uwf-key')
        check(len(new) == 17 and new.count('-') == 2, f'Suggest: long, easy to read out ({len(new)})')
        check('new password (3 devices are on it now)' in pg.inner_text('[data-f="warn"]'), 'says who has to connect again', pg.inner_text('[data-f="warn"]'))
        pg.screenshot(path=str(out / 'wifi-edit.png'))
        pg.check('[data-spot="2"]')
        pg.click('[data-f="save"]')
        pg.wait_for_selector('.uwf-job')
        pg.wait_for_timeout(600)
        check('Changing your Wi-Fi' in pg.inner_text('.uwf-job') and pg.locator('[data-uwf-edit]:not([disabled])').count() == 0, 'while it runs: progress, and no second change')
        note = done(pg)
        s = sent()
        check(s[wifirig.UP]['ops'] == [{'op': 'net', 'id': 'default_radio0', 'key': new}, {'op': 'net', 'id': 'default_radio1', 'key': new},
              {'op': 'add', 'radio': 'radio2', 'ssid': 'Home', 'security': 'wpa3', 'hidden': False, 'isolate': False, 'lan': 'lan', 'key': new}] and
              s[wifirig.DOWN]['ops'] == [{'op': 'net', 'id': 'default_radio0', 'key': new}, {'op': 'net', 'id': 'default_radio1', 'key': new}], 'only what changed is sent; 6 GHz gets WPA3', s)
        check('Upstairs AP: saved' in note and 'Garage: saved' in note and up.undo is None and {n['key'] for n in up.nets if n['ssid'] == 'Home'} == {new}, 'both saved and confirmed', note)
        check('6 GHz' in pg.inner_text(CARD % 'Home'), 'and the card shows it')

        print('switching, adding, deleting')
        pg.click((CARD % 'Guests') + ' .ush-switch')
        done(pg)
        check(sent() == {wifirig.UP: {'rev': sent()[wifirig.UP]['rev'], 'ops': [{'op': 'net', 'id': 'unisense2', 'on': True}]}} and up.nets[3]['on'] is True, 'the switch on a card', sent())
        pg.click('[data-uwf="new"]')
        pg.wait_for_selector('.uwf-modal [data-f="ssid"]')
        pg.wait_for_timeout(400)
        pg.click('[data-f="save"]')
        check('1 to 32' in pg.inner_text('[data-f="msg"]'), 'a new one needs a name')
        evil = 'Mo\'s "x" <img src=x onerror=alert(1)>'[:32]
        pg.fill('[data-f="ssid"]', evil)
        pg.fill('#uwf-key', 'p;a:s,s"w\\o&lt;<d')
        pg.uncheck('[data-spot="3"]')
        pg.uncheck('[data-spot="4"]')
        pg.click('[data-f="save"]')
        done(pg)
        check([n['ssid'] for n in up.nets].count(evil) == 2 and len(garage.nets) == 2, 'a new network, on the chosen radios only', [n['ssid'] for n in up.nets])
        check(evil in pg.locator('.uwf-net .uwf-net-name b').all_inner_texts() and pg.locator('.uwf img').count() == 0, 'a name with HTML in it is just a name')
        i = pg.locator('.uwf-net .uwf-net-name b').all_inner_texts().index(evil)
        pg.locator('.uwf-net').nth(i).locator('[data-uwf-share]').click()
        pg.wait_for_selector('.uwf-share svg')
        pg.wait_for_timeout(500)
        pg.locator('.uwf-share svg').screenshot(path=str(out / 'wifi-qr.png'))
        got = zxingcpp.read_barcodes(np.array(Image.open(out / 'wifi-qr.png').convert('L')))
        want = 'WIFI:T:WPA;S:' + evil.replace('"', '\\"') + ';P:p\\;a\\:s\\,s\\"w\\\\o&lt\\;<d;;'
        check(len(got) == 1 and got[0].text == want, 'Share: a phone reads the right name and password', [x.text for x in got])
        check(pg.inner_text('[data-f="pw"]') == 'p;a:s,s"w\\o&lt;<d', 'and it can be read')
        pg.screenshot(path=str(out / 'wifi-share.png'))
        pg.click('.uwf-modal .modal-footer .btn-primary')
        pg.wait_for_timeout(500)
        pg.locator('.uwf-net').nth(i).locator('[data-uwf-edit]').click()
        pg.wait_for_selector('[data-f="del"]')
        pg.wait_for_timeout(400)
        pg.click('[data-f="del"]')
        check('Really' in pg.inner_text('[data-f="del"]') and evil in [n['ssid'] for n in up.nets], 'Delete asks first')
        pg.click('[data-f="del"]')
        done(pg)
        check(evil not in [n['ssid'] for n in up.nets], 'deleted')

        print('guest Wi-Fi')
        G = CARD % 'Home Guest'
        pg.click('[data-uwf="guest"]')
        pg.wait_for_selector('.uwf-long')
        pg.wait_for_timeout(400)
        key = pg.input_value('#uwf-key')
        check(pg.input_value('[data-f="ssid"]') == 'Home Guest' and len(key) == 17 and pg.is_checked('input[name="uwf-long"][value="24"]'), 'a name, a password and a day are filled in', (pg.input_value('[data-f="ssid"]'), len(key)))
        pg.fill('[data-f="ssid"]', 'Home')
        pg.click('[data-f="save"]')
        check('already a network' in pg.inner_text('[data-f="msg"]') and not R['times'], 'not the name of your own')
        pg.fill('[data-f="ssid"]', 'Home Guest')
        pg.click('label:has(input[name="uwf-long"][value="8"])')
        pg.select_option('[data-f="rate"]', '20')
        pg.screenshot(path=str(out / 'wifi-guest-new.png'))
        pg.click('[data-f="save"]')
        check(until(lambda: 'makes the guest network' in (pg.locator('.uwf-job').inner_text() if pg.locator('.uwf-job').count() else ''), 8), 'says what it waits for')
        pg.wait_for_selector('.uwf-share svg', timeout=40000)
        pg.wait_for_timeout(600)
        s = sent()
        check(s[wifirig.UP] == {'rev': s[wifirig.UP]['rev'], 'rate': 20, 'ops': [{'op': 'add', 'guest': True, 'radio': r, 'ssid': 'Home Guest', 'security': 'mixed', 'key': key} for r in ('radio0', 'radio1')]} and len(s[wifirig.DOWN]['ops']) == 2,
              'one tap: on 2.4 and 5 GHz of both, with the limit', s)
        check(up.guest['rate'] == 20 and garage.guest['rate'] == 20 and abs(R['times'][0]['until'] - time.time() - 8 * 3600) < 60, 'and it ends in 8 hours', (up.guest, R['times']))
        pg.locator('.uwf-share svg').screenshot(path=str(out / 'wifi-qr.png'))
        got = zxingcpp.read_barcodes(np.array(Image.open(out / 'wifi-qr.png').convert('L')))
        check(len(got) == 1 and got[0].text == 'WIFI:T:WPA;S:Home Guest;P:%s;;' % key and 'by itself' in pg.inner_text('.uwf-share'), 'then the QR code for the guest, without asking for it', [x.text for x in got])
        pg.screenshot(path=str(out / 'wifi-guest-qr.png'))
        pg.click('.uwf-modal .modal-footer .btn-primary')
        pg.wait_for_timeout(500)
        done(pg)
        check('guests: Internet only' in pg.inner_text(G) and 'until' in pg.inner_text(G) and pg.locator('[data-uwf="guest"]').count() == 0, 'the card says so, and until when', pg.inner_text(G))
        pg.screenshot(path=str(out / 'wifi-guest-card.png'))
        pg.click(G + ' [data-uwf-edit]')
        pg.wait_for_selector('.uwf-modal [data-f="when"]')
        pg.wait_for_timeout(400)
        check(pg.locator('.uwf-modal [data-f="isolate"], .uwf-modal [data-f="lan"]').count() == 0 and pg.input_value('.uwf-modal [data-f="when"]') == 'until' and pg.input_value('.uwf-modal [data-f="rate"]') == '20' and len(pg.locator('.uwf-spots label').all_inner_texts()) == 4, 'Edit: nothing there that could let guests in')
        n = len([c for c in R['calls'] if c[0] == 'apply'])
        pg.select_option('.uwf-modal [data-f="when"]', 'hours')
        for d in '67':
            pg.click('.uwf-days label:has([data-day="%s"])' % d)
        pg.fill('.uwf-modal [data-f="on"]', '00:00')
        pg.fill('.uwf-modal [data-f="off"]', '23:59')
        pg.screenshot(path=str(out / 'wifi-times.png'))
        for d in '12345':
            pg.click('.uwf-days label:has([data-day="%s"])' % d)
        pg.click('.uwf-modal [data-f="save"]')
        check('at least one day' in pg.inner_text('.uwf-modal [data-f="msg"]'), 'no day: says so')
        for d in '1234567':
            pg.click('.uwf-days label:has([data-day="%s"])' % d)
        pg.click('.uwf-modal [data-f="save"]')
        check(until(lambda: '00:00–23:59, every day' in pg.inner_text(G)) and len([c for c in R['calls'] if c[0] == 'apply']) == n, 'set times: saved without touching the Wi-Fi', (pg.inner_text(G), R['times']))
        pg.click(G + ' [data-uwf-edit]')
        pg.wait_for_selector('.uwf-modal [data-f="when"]')
        pg.wait_for_timeout(400)
        pg.fill('.uwf-modal [data-f="ssid"]', 'Visitors')
        pg.select_option('.uwf-modal [data-f="rate"]', '0')
        pg.click('.uwf-modal [data-f="save"]')
        done(pg)
        check(until(lambda: [t['ssid'] for t in R['times']] == ['Visitors']) and up.guest['rate'] == 0, 'a new name keeps its times; the limit is gone', (R['times'], up.guest))
        G = CARD % 'Visitors'
        pg.click(G + ' .ush-switch')
        done(pg)
        check(until(lambda: 'is-off' in pg.get_attribute(G, 'class')), 'off with the switch')
        pg.click(G + ' .ush-switch')
        done(pg)
        check(until(lambda: 'is-off' not in pg.get_attribute(G, 'class')) and R['times'][0]['off'] == '23:59', 'and on: the set times stay as they are', R['times'])
        pg.click(G + ' [data-uwf-edit]')
        pg.wait_for_selector('.uwf-modal [data-f="when"]')
        pg.wait_for_timeout(400)
        pg.select_option('.uwf-modal [data-f="when"]', 'always')
        pg.click('.uwf-modal [data-f="save"]')
        check(until(lambda: not R['times'] and '23:59' not in pg.inner_text(G)), 'Always: no times any more', R['times'])
        pg.wait_for_timeout(600)
        pg.click(G + ' .ush-switch')
        done(pg)
        pg.click(G + ' .ush-switch')
        pg.wait_for_selector('.uwf-modal .uwf-long')
        pg.wait_for_timeout(400)
        check('How long' in pg.inner_text('.uwf-modal'), 'on again: asks for how long')
        pg.click('.uwf-modal [data-dismiss="modal"].btn')
        pg.wait_for_timeout(700)
        check(pg.locator(G + ' input:checked').count() == 0, 'Cancel: it stays off, and looks it')
        pg.click(G + ' .ush-switch')
        pg.wait_for_selector('.uwf-modal .uwf-long')
        pg.wait_for_timeout(400)
        pg.click('.uwf-modal label:has(input[value="3"])')
        pg.click('.uwf-modal [data-f="save"]')
        done(pg)
        check(until(lambda: 'is-off' not in pg.get_attribute(G, 'class')) and abs(R['times'][0]['until'] - time.time() - 3 * 3600) < 60, 'on for 3 hours', R['times'])
        pg.click(G + ' [data-uwf-edit]')
        pg.wait_for_selector('.uwf-modal [data-f="del"]')
        pg.wait_for_timeout(400)
        pg.click('.uwf-modal [data-f="del"]')
        pg.click('.uwf-modal [data-f="del"]')
        done(pg)
        check(until(lambda: up.guest is None and garage.guest is None and not R['times'], 10), 'deleted: its network and its times go too', (up.guest, R['times']))
        up.guest_breaks = 'rules'
        pg.click('[data-uwf="guest"]')
        pg.wait_for_selector('.uwf-long')
        pg.wait_for_timeout(400)
        pg.click('.uwf-modal [data-f="save"]')
        pg.wait_for_selector('.uwf-share svg', timeout=60000)
        pg.wait_for_timeout(600)
        pg.click('.uwf-modal .modal-footer .btn-primary')
        pg.wait_for_timeout(600)
        note = done(pg)
        check('rules that keep guests out' in note and not [n for n in up.nets if n['guest']], 'where its rules do not hold: no guest Wi-Fi, and why', note)
        check([n for n in garage.nets if n['guest']] and [t['ssid'] for t in R['times']] == ['Home Guest'], 'the other access point has it, and its end stays', R['times'])
        if [n for n in garage.nets if n['guest']]:
            pg.click((CARD % 'Home Guest') + ' [data-uwf-edit]')
            pg.wait_for_selector('.uwf-modal [data-f="del"]')
            pg.wait_for_timeout(400)
            pg.click('.uwf-modal [data-f="del"]')
            pg.click('.uwf-modal [data-f="del"]')
            done(pg)
        garage.guest_breaks = 'rules'
        pg.click('[data-uwf="guest"]')
        pg.wait_for_selector('.uwf-long')
        pg.wait_for_timeout(400)
        pg.click('.uwf-modal [data-f="save"]')
        done(pg, 60)
        check(until(lambda: not R['times'], 5) and pg.locator('.uwf-share').count() == 0, 'on none of them: no times are left, and no QR code', R['times'])
        up.guest_breaks = garage.guest_breaks = ''

        print('a network set up in a special way')
        up.nets.append(wifirig.net('corp', 'radio0', 'Office', 'other', simple=False))
        up.sessions.clear()
        time.sleep(8.5)
        pg.click('[data-uwf="refresh"]')
        pg.wait_for_selector((CARD % 'Office') + ' [data-uwf-edit]', timeout=20000)
        pg.click((CARD % 'Office') + ' [data-uwf-edit]')
        pg.wait_for_selector('.uwf-modal [data-f="ssid"]')
        pg.wait_for_timeout(400)
        spots = pg.locator('.uwf-spots label').all_inner_texts()
        check(len(spots) == 1 and pg.locator('.uwf-modal [data-f="security"], .uwf-modal [data-f="key"]').count() == 0, 'its security stays with the access point, and it is offered only where it is', spots)
        pg.fill('.uwf-modal [data-f="ssid"]', 'Office 2')
        pg.click('.uwf-modal [data-f="save"]')
        done(pg)
        check(sent()[wifirig.UP]['ops'] == [{'op': 'net', 'id': 'corp', 'ssid': 'Office 2'}], 'a new name changes the name only', sent())
        up.nets[:] = [n for n in up.nets if n['id'] != 'corp']
        time.sleep(8.5)
        pg.click('[data-uwf="refresh"]')
        pg.wait_for_selector(CARD % 'Office 2', state='detached', timeout=20000)
        pg.wait_for_timeout(1500)

        print('a change that does not work')
        pg.click('[data-uwf-tab="points"]')
        pg.wait_for_selector('.uwf-spark svg')
        t = pg.inner_text('[data-uwf-ap="%s"]' % wifirig.UP)
        check('Channel 6 · 20 MHz · 16% busy' in t and 'Plugged into it' in t and '02:cc:00:00:00:01' in t and 'pixel-9' in t and 'UniWRT 2.7.0' in t, 'an access point: channels, how busy, cabled devices', t)
        pg.screenshot(path=str(out / 'wifi-points.png'))
        pg.click('[data-uwf-radios="%s"]' % wifirig.UP)
        pg.wait_for_selector('[data-radio="0"]')
        pg.wait_for_timeout(400)
        pg.click('[data-radio="0"] [data-r="scan"]')
        pg.wait_for_selector('[data-pick]')
        picks = pg.locator('[data-radio="0"] [data-pick]').all_inner_texts()
        check(picks[0].startswith('11 free') and '2 networks nearby' in pg.inner_text('[data-radio="0"] [data-r="found"]'), f'the quietest channel first ({picks})')
        pg.click('[data-radio="0"] [data-pick="11"]')
        check(pg.input_value('[data-radio="0"] [data-r="channel"]') == '11', 'a click chooses it')
        pg.select_option('[data-radio="1"] [data-r="channel"]', '52')
        check('gaming' in pg.inner_text('[data-radio="1"] [data-r="hint"]'), 'a radar channel says what that means for gaming')
        pg.screenshot(path=str(out / 'wifi-radios.png'))
        pg.select_option('[data-radio="1"] [data-r="channel"]', '149')
        up.broken = {149}
        wifirig_up = up.rev()
        pg.click('.uwf-modal [data-f="save"]')
        pg.wait_for_selector('.uwf-note.is-error', timeout=110000)
        pg.screenshot(path=str(out / 'wifi-undone.png'))
        note = done(pg)
        check('did not come back' in note and 'Home (5 GHz)' in note and up.rev() == wifirig_up, 'undone, with the network that did not come back', note)
        up.broken = set()
        pg.wait_for_timeout(1500)
        up.nets[0]['hidden'] = True                                      # someone in LuCI, meanwhile
        pg.click('[data-uwf-radios="%s"]' % wifirig.UP)
        pg.wait_for_selector('[data-radio="0"]')
        pg.wait_for_timeout(400)
        pg.select_option('[data-radio="0"] [data-r="channel"]', '1')
        pg.click('.uwf-modal [data-f="save"]')
        note = done(pg)
        check('changed on the access point in the meantime' in note, 'settings changed elsewhere are not overwritten', note)
        up.nets[0]['hidden'] = False
        pg.click('[data-uwf-ask="reboot:%s"]' % wifirig.DOWN)
        check('Restart it?' in pg.inner_text('[data-uwf-ap="%s"]' % wifirig.DOWN) and garage.calls[-1][0] != 'reboot', 'Restart asks first')
        pg.click('[data-uwf-reboot="%s"]' % wifirig.DOWN)
        check(until(lambda: any(m == 'reboot' for m, _ in garage.calls)) and 'restarts now' in done(pg), 'and then does it')

        print('devices')
        pg.click('[data-uwf-tab="devices"]')
        pg.wait_for_selector('.uwf-dev')
        rows = pg.locator('.uwf-devs').first.locator('.uwf-dev').all_inner_texts()
        check('866 Mb/s' in rows[3], 'link speed in Mb/s, from the unit hostapd uses', rows[3])
        check(len(rows) == 5 and 'driveway-cam' in rows[0] and 'weak' in rows[0] and '192.168.20.15' in rows[0], f'devices by name, with address and signal ({len(rows)})', rows)
        pg.fill('[data-uwf="find"]', 'smart home')
        check(pg.locator('.uwf-devs').first.locator('.uwf-dev').count() == 2 and pg.evaluate('document.activeElement.getAttribute("data-uwf")') == 'find', 'find: by network too, and the box keeps the cursor')
        pg.fill('[data-uwf="find"]', '')
        pg.click('[data-uwf-dev="%s"]' % wifirig.WHO[0][0])
        pg.wait_for_selector('.uwf-chart svg')
        t = pg.inner_text('.uwf-panel')
        check('On average' in t and 'dBm' in t and 'Reconnect' in t, 'a device: its day', t)
        check(pg.get_attribute('.uwf-line', 'd').count('M') == 2, 'a gap where it was away', pg.get_attribute('.uwf-line', 'd').count('M'))

        def read(x):
            box = box_of(pg.locator('.uwf-chart'))
            pg.mouse.move(box['x'] + box['width'] * x, box['y'] + 40)
            return pg.inner_text('[data-uwf-read]')
        check(until(lambda: all(w in read(.88) + read(.9) for w in (' dBm, ', 'Upstairs AP'))), 'the moment under the mouse in words', pg.inner_text('[data-uwf-read]'))
        pg.screenshot(path=str(out / 'wifi-devices.png'))
        pg.click('[data-uwf-why]')
        check(until(lambda: 'Having a look' in pg.inner_text('.uwf-why'), 3), 'Why is it slow: has a look')
        pg.wait_for_selector('.uwf-why ul', timeout=20000)
        t = pg.inner_text('.uwf-why')
        check('Look again' in t and pg.locator('.uwf-why li').count() >= 4 and pg.locator('.uwf-why li.is-bad, .uwf-why li.is-warn').count() >= 1 and len(pg.inner_text('.uwf-why p')) > 20, 'one answer, one tip, and what was looked at', t)
        pg.screenshot(path=str(out / 'wifi-why.png'))
        pg.click('[data-uwf-kick]')
        check(until(lambda: any(m == 'kick' for m, _ in up.calls)) and until(lambda: 'connects again' in pg.inner_text('[data-uwf-dev-msg]'), 5), 'Reconnect')
        pg.click('label:has([data-uwf-opt="wifi_block"])')
        until(lambda: R['opts']['wifi_block'] == '1')
        pg.click('[data-uwf-block="%s"]' % wifirig.WHO[0][0])
        check(until(lambda: up.bans == [wifirig.WHO[0][0]] and garage.bans == [wifirig.WHO[0][0]]), 'Block: off the Wi-Fi of both', (up.bans, garage.bans))
        check(until(lambda: 'Sams-iPad' in pg.inner_text('.uwf-blocked') and pg.locator('.uwf-devs').first.locator('.uwf-dev').count() == 4), 'it moves to the blocked ones')
        pg.click('.uwf-blocked [data-uwf-block]')
        check(until(lambda: up.bans == []) and Handler.PR['blocked'] == [m for m in Handler.PR['blocked'] if m != wifirig.WHO[0][0]], 'Allow: back')

        print('activity')
        pg.click('[data-uwf-tab="activity"]')
        pg.wait_for_selector('.uwf-log li')
        until(lambda: 'undone' in pg.inner_text('.uwf-log'), 5)          # what is known at once, then the newest
        t = pg.inner_text('.uwf-log')
        check('pixel-9 joined Home (5 GHz) at Upstairs AP' in t and 'mahabubs-macbook moved from Garage to Upstairs AP' in t and 'Garage stopped answering' in t and 'did not work and was undone' in t, 'what happened, in words', t)
        pg.screenshot(path=str(out / 'wifi-activity.png'))
        pg.click('[data-uwf-big="1"]')
        t = pg.inner_text('.uwf-log')
        check('joined' not in t and 'Garage is back' in t, 'access points only')
        pg.click('label:has([data-uwf-opt="history"])')
        check(until(lambda: R['opts']['history'] == '0'), 'the history can be switched off')
        pg.click('label:has([data-uwf-opt="history"])')
        check(until(lambda: R['opts']['history'] == '1'), 'and on again right away')
        pg.reload()
        pg.wait_for_selector('.uwf-log li, .utm-empty', timeout=15000)
        check(pg.get_attribute('[data-uwf-tab="activity"]', 'aria-selected') == 'true', 'a reload stays on the tab')

        print('without permission, and without an answer')
        up.manage = False
        up.sessions.clear()
        garage.manage, garage.api, garage.uniwrt = False, 1, '2.1.1'
        garage.sessions.clear()
        time.sleep(8.5)
        pg.click('[data-uwf-tab="networks"]')
        pg.reload()
        pg.wait_for_selector('.utm-banner', timeout=15000)
        pg.wait_for_timeout(800)
        t = ' '.join(pg.locator('.utm-banner').all_inner_texts())
        check('Upstairs AP can only be looked at' in t and 'Allow managing' in t and 'Garage has UniWRT 2.1.1. Update it to 2.3' in t, 'look only: says what to press, or what to update', t)
        check(pg.locator('[data-uwf-edit], [data-uwf="new"], [data-uwf-net-on]').count() == 0 and 'Home' in pg.inner_text('.uwf-nets'), 'and shows the networks without buttons that would not work')
        pg.screenshot(path=str(out / 'wifi-lookonly.png'))
        up.manage = garage.manage = True
        garage.api, garage.uniwrt = 4, '2.4.0'
        up.sessions.clear()
        garage.sessions.clear()
        garage.dead = True
        time.sleep(8.5)
        pg.click('[data-uwf="refresh"]')
        check(until(lambda: '1 access point not answering' in pg.inner_text('.utm-head'), 20), 'one that is off: in the header')
        garage.dead = False
        R['lost'] = True
        pg.reload()
        check(until(lambda: 'Could not read your Wi-Fi' in pg.inner_text('#uwf')), 'no privilege or no answer: says so')
        R['lost'] = False
        time.sleep(8.5)
        pg.click('[data-uwf="refresh"]')
        pg.wait_for_selector('[data-uwf="new"]', timeout=20000)
        check(not errs, 'no console errors', errs)

        print('phone')
        ctx = b.new_context(viewport={'width': 390, 'height': 844}, is_mobile=True, has_touch=True, color_scheme='dark')
        pg = ctx.new_page()
        pg.goto(url)
        pg.wait_for_selector('[data-uwf="new"]', timeout=20000)
        pg.wait_for_timeout(500)
        for tab in ('networks', 'points', 'devices', 'activity'):
            pg.locator('[data-uwf-tab="%s"]' % tab).tap()
            pg.wait_for_timeout(1200)
            sw = pg.evaluate('document.documentElement.scrollWidth')
            check(sw <= 390, f'{tab}: no sideways scrolling ({sw})')
            pg.screenshot(path=str(out / f'wifi-phone-{tab}.png'), full_page=True)
        pg.locator('[data-uwf-tab="networks"]').tap()
        pg.locator('[data-uwf-edit]').first.tap()
        pg.wait_for_selector('.uwf-modal [data-f="save"]')
        pg.wait_for_timeout(600)
        pg.screenshot(path=str(out / 'wifi-phone-edit.png'))
        ctx.close()

        print('the overview')
        wide = b.new_context(viewport={'width': 1854, 'height': 1988}).new_page()      # his window
        wide.on('pageerror', lambda e: errs.append(str(e)))
        wide.goto(url)
        wide.wait_for_selector('.uwf-tr:nth-child(6)', timeout=20000)
        wide.wait_for_selector('.uwf-air', timeout=20000)
        check(until(lambda: '↓ 23 Mb/s' in wide.inner_text('.uwf-table')), 'the devices with what they use now', wide.inner_text('.uwf-table'))
        t = wide.inner_text('.uwf-table')
        check(t.index('mahabubs-macbook') < t.index('pixel-9') < t.index('driveway-cam') < t.index('shelly-plug-1') and '↓ 15 GB' in t and '↑ 6.3 GB' in t and '-47 dBm' in t, 'the last 24 hours, most data first', t)
        t = wide.inner_text('.uwf-check-up')
        check('driveway-cam has a weak signal' in t and 'Smart Home could also offer WPA3' in t, 'what could be better, in words', t)
        n = wide.locator('.uwf-check-up li').count()
        wide.click('.uwf-check-up li:has-text("WPA3") [data-uwf-hide]')
        wide.wait_for_timeout(300)
        wide.reload()
        wide.wait_for_selector('.uwf-check-up li', timeout=20000)
        check('WPA3' not in wide.inner_text('.uwf-check-up'), 'a hidden tip stays hidden', (n, wide.inner_text('.uwf-check-up')))
        wide.wait_for_selector('.uwf-air', timeout=20000)

        def moment():
            for at in (200, 210):               # a redraw starts over: move again
                wide.hover('.uwf-air >> nth=0 >> .uwf-chart', position={'x': at, 'y': 40})
            return wide.inner_text('.uwf-air >> nth=0')
        check(until(lambda: re.search(r'\d+:\d+.*% busy, \d+ devices?, channel \d+', moment())), 'the day chart: the moment under the mouse in words', wide.inner_text('.uwf-air >> nth=0'))
        wide.hover('.uwf-stat >> nth=0')
        check(until(lambda: '% busy on average' in wide.inner_text('.uwf-air >> nth=0')), 'and back')
        m = wide.locator('.uwf-mini >> nth=0')
        t = m.inner_text()
        check(all(x in t for x in ('Up for', '61 MB of 96 MB storage free', '1 Gb/s', '100 Mb/s', 'free')) and 'Processor' not in t, 'beside the networks: up for how long, its storage and sockets; the rest is in the System card', t)
        low = wide.evaluate('Math.max(...[...document.querySelectorAll(".uwf-main, .uwf-side")].map(x => x.getBoundingClientRect().bottom)) / innerHeight')
        check(low > 0.7, f'his window is filled to {low:.0%}')
        wide.screenshot(path=str(out / 'wifi-overview.png'))
        up.tools.clear()
        m.locator('[data-uwf-tool="find"]').click()
        check(until(lambda: up.tools == ['find'] and 'blink for 20 seconds' in wide.inner_text('.uwf-note')), 'Find it', up.tools)
        check(m.locator('[data-uwf-tool="find"]').is_disabled() and 'Blinking' in m.locator('[data-uwf-tool="find"]').inner_text(), 'once at a time: the button waits until the lights are done')
        m.locator('[data-uwf-tool="dark"]').click()
        check(until(lambda: up.tools == ['find', 'dark'] and wide.locator('.uwf-mini >> nth=0').locator('[data-uwf-tool="lights"]').count() == 1), 'Lights off, then the button switches them on', up.tools)
        m.locator('[data-uwf-ask^="wifi:"]').click()
        check('Every device drops off' in m.inner_text() and up.tools == ['find', 'dark'], 'Restart Wi-Fi asks first', m.inner_text())
        m.locator('[data-uwf="no"]').click()
        m.locator('[data-uwf-ask^="wifi:"]').click()
        m.locator('[data-uwf-rewifi]').click()
        check(until(lambda: up.tools == ['find', 'dark', 'wifi']), 'and then does it', up.tools)
        m.locator('[data-uwf-log]').click()
        check(until(lambda: '<b>authenticated</b> & "ok"' in (wide.inner_text('.uwf-lines') if wide.locator('.uwf-lines').count() else '')), 'its log, as it is')
        wide.fill('.uwf-modal [data-f="find"]', '00:07')
        check(len(wide.inner_text('.uwf-lines').splitlines()) == 1, 'only the lines with a word', wide.inner_text('.uwf-lines'))
        wide.screenshot(path=str(out / 'wifi-log.png'))
        wide.click('.uwf-modal .modal-footer .btn-primary')
        wide.wait_for_timeout(600)
        wide.click('.uwf-set [data-uwf-opt="history"] + span')
        check(until(lambda: R['opts']['history'] == '0', 45), 'the switches work there too', R['opts'])
        wide.click('.uwf-set [data-uwf-opt="history"] + span')
        check(until(lambda: R['opts']['history'] == '1', 45), 'and back')
        wide.wait_for_timeout(2500)
        wide.evaluate('''() => { const f = window.fetch; let one = true;         // an answer from before the press that comes after it
            window.fetch = (u, o) => String(u).endsWith('wifi/status') && one ? (one = false, f(u, o).then(r => r.text()).then(x => new Promise(k => setTimeout(() => k(new Response(x)), 3500)))) : f(u, o);
            document.querySelector('[data-uwf="refresh"]').click(); }''')
        wide.wait_for_timeout(1500)
        wide.click('.uwf-set [data-uwf-opt="history"] + span')
        flips = wide.evaluate('''async () => { let n = 0; for (let i = 0; i < 60; i++) { await new Promise(k => setTimeout(k, 100)); n += document.querySelector('.uwf-set [data-uwf-opt="history"]').checked ? 1 : 0; } return n; }''')
        check(flips == 0 and R['opts']['history'] == '0', 'an old answer that comes late never turns a switch back', (flips, R['opts']))
        wide.click('.uwf-set [data-uwf-opt="history"] + span')
        check(until(lambda: R['opts']['history'] == '1', 45), 'so the next press does what it shows')
        wide.wait_for_timeout(1500)
        x = box_of(wide.locator('.uwf-set [data-uwf-opt="history"] + span'))
        wide.evaluate('document.querySelector(".uwf-set").dataset.old = "1"')
        wide.mouse.move(x['x'] + x['width'] / 2, x['y'] + x['height'] / 2)
        wide.mouse.down()
        wide.evaluate('document.querySelector(\'[data-uwf="refresh"]\').click()')      # new data while a finger is down
        wide.wait_for_timeout(4000)
        held = wide.locator('.uwf-set[data-old]').count() == 1
        wide.mouse.up()
        check(until(lambda: R['opts']['history'] == '0', 45) and held, 'new data never takes the button away from under a press', (held, R['opts']))
        check(until(lambda: wide.locator('.uwf-set[data-old]').count() == 0), 'and is shown right after')
        wide.click('.uwf-set [data-uwf-opt="history"] + span')
        until(lambda: R['opts']['history'] == '1', 45)
        wide.context.close()

        print('a wide screen with one access point, look only')
        keep, R['aps'] = R['aps'], R['aps'][:1]
        up.manage, up.api, up.uniwrt = False, 1, '2.1.1'
        up.sessions.clear()
        wifirig.config()
        time.sleep(8.5)
        ctx = b.new_context(viewport={'width': 1876, 'height': 1200})
        pg = ctx.new_page()
        asked = []
        pg.on('request', lambda r: asked.append(r.url.split('/wifi/')[-1]) if '/wifi/' in r.url else None)
        pg.goto(url)
        pg.wait_for_selector('.uwf-side .uwf-log li', timeout=20000)
        pg.wait_for_timeout(800)
        edge = lambda sel: pg.evaluate('(s) => { var a = document.getElementById("uwf").getBoundingClientRect(), b = [...document.querySelectorAll(s)].map(x => x.getBoundingClientRect()); return [Math.round(Math.min(...b.map(x => x.left)) - a.left), Math.round(a.right - Math.max(...b.map(x => x.right)))]; }', sel)
        t = [x.replace('\n', ' ') for x in pg.locator('.uwf-stat .utm-stat-body').all_inner_texts()]
        check(len(t) == 4 and '5 2 on 2.4 GHz' in t[0] and '1 weak' in t[1] and '39% 6 GHz, channel 5' in t[2] and 'Online' in t[3], 'the state of the Wi-Fi in four numbers', t)
        check(edge('.uwf-stat') == [0, 0] and edge('.uwf-net, .uwf-side') == [0, 0], 'networks: from edge to edge', (edge('.uwf-stat'), edge('.uwf-net, .uwf-side')))
        check('Upstairs AP' in pg.inner_text('.uwf-mini') and pg.locator('.uwf-side .uwf-log li').count() >= 3, 'the access point and what happened lately beside them')
        pg.screenshot(path=str(out / 'wifi-wide-networks.png'))
        pg.click('.uwf-tr button:has-text("pixel-9")')
        pg.wait_for_selector('.uwf-one .uwf-chart')
        check('pixel-9' in pg.inner_text('.uwf-one') and pg.get_attribute('[data-uwf-tab="devices"]', 'aria-selected') == 'true' and pg.locator('.uwf-dev .uwf-panel').count() == 0, 'a click on a device there: its details beside the list')
        pg.click('[data-uwf-dev="%s"]' % wifirig.WHO[3][0])
        pg.wait_for_function('document.querySelector(".uwf-one .uwf-chart") && document.querySelector(".uwf-one b").textContent === "driveway-cam"')
        pg.wait_for_timeout(1500)
        n = len([x for x in asked if x.startswith('history/')])
        check(n == 2 and edge('.uwf-split > *') == [0, 0], f'another one; each asked for once ({n})', asked[-6:])
        pg.screenshot(path=str(out / 'wifi-wide-devices.png'))
        pg.fill('[data-uwf="find"]', 'nobody')
        check(pg.locator('.uwf-one').count() == 0 and 'No device matches' in pg.inner_text('.uwf-split'), 'nothing found: no details of something else')
        pg.fill('[data-uwf="find"]', '')
        pg.set_viewport_size({'width': 1000, 'height': 900})
        pg.wait_for_selector('.uwf-dev .uwf-panel')
        check(pg.locator('.uwf-one').count() == 0, 'a narrower window: the details fold out under the device')
        pg.set_viewport_size({'width': 1876, 'height': 1200})
        pg.wait_for_selector('.uwf-one')
        pg.click('[data-uwf-tab="points"]')
        pg.wait_for_selector('.uwf-ap .uwf-spark')
        check(edge('.uwf-ap') == [0, 0] and box_of(pg.locator('.uwf-ap .uwf-spark').first)['width'] > 300, 'one access point takes the whole width')
        pg.screenshot(path=str(out / 'wifi-wide-points.png'))
        R['aps'] = keep
        up.manage, up.api, up.uniwrt = True, 6, '2.7.0'
        up.sessions.clear()
        ctx.close()

        print('nothing connected')
        keep, R['aps'] = R['aps'], []
        wifirig.config()
        ctx = b.new_context(viewport={'width': 1200, 'height': 800})
        pg = ctx.new_page()
        pg.goto(url)
        pg.wait_for_selector('.uwf-welcome', timeout=15000)
        pg.click('.uwf-welcome [data-uwf="aps"]')
        pg.wait_for_selector('#usn-ap-code')
        check('manage it or only look' in pg.inner_text('.usn-modal'), 'the first step: connecting one')
        pg.wait_for_timeout(500)
        pg.screenshot(path=str(out / 'wifi-welcome.png'))
        R['aps'] = keep
        wifirig.config()
        b.close()
    httpd.shutdown()
    print(f'\n{len(failures)} failure(s)')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
