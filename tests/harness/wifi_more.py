#!/usr/bin/env python3
"""Browser checks for Lobby: Wi-Fi, second part: the smart-home network. Same rig as wifi_interact.py
(UniSense's real wifi.py against two fake access points).

Usage: wifi_more.py --core /path/to/core      (after render.py for that core)
"""
import argparse
import re
import sys
import tarfile
import time

from playwright.sync_api import sync_playwright

import server
import wifirig
from server import serve
from wifi_interact import HERE, check, failures, until

CARD = '.uwf-net:has(.uwf-net-name b:text-is("%s"))'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--core', required=True)
    ap.add_argument('--port', type=int, default=8772)
    ap.add_argument('--only', default='')
    a = ap.parse_args()
    out = HERE / 'shots'
    out.mkdir(exist_ok=True)
    httpd = serve(a.core, HERE / 'site/pages', a.port)
    R = wifirig.start()
    with sync_playwright() as p:
        b = p.chromium.launch()
        ctx = b.new_context(viewport={'width': 1440, 'height': 1000}, color_scheme='dark')
        pg = ctx.new_page()
        errs = []
        pg.on('console', lambda m: errs.append(m.text) if m.type == 'error' else None)
        pg.on('pageerror', lambda e: errs.append('pageerror: %s' % e))
        pg.goto(f'http://127.0.0.1:{a.port}/pages/wifi.html')
        pg.wait_for_selector('[data-uwf="new"]', timeout=20000)
        if not a.only:
            care(pg, R, out)
            smart_home(pg, R, out)
        if a.only in ('', 'night'):
            night(pg, R, out)
        if a.only in ('', 'roam'):
            roaming(pg, R, out)
        if a.only in ('', 'limits'):
            limits(pg, out)
        check(not errs, 'no script errors', errs)
        b.close()
    httpd.shutdown()
    print(f'\n{len(failures)} failure(s)')
    sys.exit(1 if failures else 0)


def sent(R):
    return [c for c in R['calls'] if c[0] == 'apply'][-1][1]['aps']


def done(pg, secs=60):
    pg.wait_for_selector('.uwf-note', timeout=secs * 1000)
    pg.wait_for_timeout(1200)
    text = pg.inner_text('.uwf-note')
    pg.click('[data-uwf="note"]')
    return text


def modal(pg, click):
    pg.click(click)
    pg.wait_for_selector('.uwf-modal [data-f="save"]')
    pg.wait_for_timeout(450)


def fresh(pg, *aps):
    """what the access points are now, not a moment ago"""
    for x in aps:
        x.sessions.clear()
    time.sleep(8.5)
    pg.click('[data-uwf="refresh"]')


def care(pg, R, out):
    print('backup and updates')
    up, garage = R['a'], R['b']
    U = '.uwf-mini:has-text("Upstairs AP") '
    check(until(lambda: pg.locator(U + '.uwf-soft').count() == 1, 15) and 'up to date' in pg.inner_text(U + '.uwf-soft') and 'Looked 2 h' in pg.inner_text(U + '.uwf-soft'), 'the software of an access point, and when it last looked', pg.inner_text(U))
    pg.click(U + '[data-uwf-backup]')
    pg.wait_for_selector('.uwf-modal [data-f="save"]')
    pg.wait_for_timeout(450)
    check('Wi-Fi passwords in it' in pg.inner_text('.uwf-modal') and 'keeps no copy' in pg.inner_text('.uwf-modal'), 'a backup: says what is in it')
    pg.screenshot(path=str(out / 'wifi-backup.png'))
    with pg.expect_download() as got:
        pg.click('.uwf-modal [data-f="save"]')
    f = got.value
    names = tarfile.open(f.path()).getnames()
    check(re.match(r'^backup-Upstairs-AP-\d{4}-\d\d-\d\d\.tar\.gz$', f.suggested_filename) and 'etc/config/wireless' in names, 'one file, with its name and the day', (f.suggested_filename, names))
    pg.wait_for_timeout(700)
    done(pg)
    up.news.update(latest='2.8.0', fw='25.12.8')
    pg.click(U + '[data-uwf-look]')
    check(until(lambda: 'Looking' in pg.inner_text(U + '.uwf-soft'), 5) and until(lambda: '2.8.0' in pg.inner_text(U + '.uwf-soft') and 'just now' in pg.inner_text(U + '.uwf-soft'), 12), 'Look again finds a new one', pg.inner_text(U + '.uwf-soft'))
    check('UniWRT 2.8.0 is out' in pg.inner_text('.uwf-check-up') and 'OpenWrt 25.12.8 is out' in pg.inner_text('.uwf-check-up'), 'and it is among the tips', pg.inner_text('.uwf-check-up'))
    pg.screenshot(path=str(out / 'wifi-updates.png'))
    pg.click(U + '[data-uwf-update]')
    pg.wait_for_selector('.uwf-modal [data-f="save"]')
    pg.wait_for_timeout(450)
    check('Something <b>good</b>' in pg.inner_text('.uwf-modal'), 'what is new, as plain text')
    pg.click('.uwf-modal [data-f="save"]')
    check(until(lambda: 'Installing' in pg.inner_text(U + '.uwf-soft'), 8), 'it says what it does')
    check('has UniWRT 2.8.0 now' in done(pg) and until(lambda: 'up to date' in pg.inner_text(U + '.uwf-soft li:first-child'), 10), 'then the new version')
    pg.click(U + '[data-uwf-firmware]')
    pg.wait_for_selector('.uwf-modal .uwf-new')
    pg.wait_for_timeout(450)
    text = pg.inner_text('.uwf-modal')
    check('Make a backup' in text and 'Attended Sysupgrade' in text and 'does not install this itself' in text and pg.locator('.uwf-modal a[href^="https://127.0.0.1"]').count() == 1, 'OpenWrt: how, on its own page', text)
    pg.click('.uwf-modal [data-f="backup"]')
    check(until(lambda: 'Backup of Upstairs AP' in ' '.join(pg.locator('.uwf-modal h4').all_inner_texts()), 5), 'with a backup first')
    pg.wait_for_timeout(500)
    pg.click('.uwf-modal .modal-footer [data-dismiss="modal"]')
    pg.wait_for_timeout(600)
    garage.news.update(latest='2.8.0', block=[{'id': 'flash', 'a': '900', 'b': '20'}])
    pg.click('[data-uwf="refresh"]')
    G = '.uwf-mini:has-text("Garage") '
    check(until(lambda: 'not enough storage' in pg.inner_text(G + '.uwf-soft'), 12) and pg.locator(G + '[data-uwf-update]').count() == 0, 'one that has to wait: why, and no button', pg.inner_text(G + '.uwf-soft'))
    garage.news.update(block=[], ends='failed', line='Download failed: no answer. Nothing was changed.', takes=1)
    pg.click('[data-uwf="refresh"]')
    pg.wait_for_selector(G + '[data-uwf-update]')
    pg.click(G + '[data-uwf-update]')
    pg.wait_for_selector('.uwf-modal [data-f="save"]')
    pg.wait_for_timeout(450)
    pg.click('.uwf-modal [data-f="save"]')
    check('Nothing was changed' in done(pg), 'one that did not work: says so, in its own words')
    garage.news.update(latest='', going=0)
    garage.going = 0


def smart_home(pg, R, out):
    print('smart-home Wi-Fi')
    up, garage = R['a'], R['b']
    phone, laptop = wifirig.WHO[1][0], wifirig.WHO[2][0]
    modal(pg, '[data-uwf="home"]')
    M = '.uwf-modal '
    check(pg.input_value(M + '[data-f="ssid"]') == 'Home IoT' and len(pg.input_value('#uwf-key')) == 17 and pg.is_checked('input[name="uwf-mine"][value="all"]') and pg.is_checked(M + '[data-f="inet"]') and
          not pg.is_visible(M + '[data-f="mine"]'), 'one tap: a name, a password, everyone at home, with Internet')
    names = pg.locator(M + '[data-f="from"] option').all_inner_texts()
    check(names[0] == 'A new one' and any(x.startswith('Smart Home (2 devices') for x in names) and not any('Guests' in x for x in names) or 'Guests' in ' '.join(names), 'or one that is there already', names)
    pg.click('label:has(input[name="uwf-mine"][value="some"])')
    pg.click(M + '[data-f="save"]')
    check('at least one device' in pg.inner_text(M + '[data-f="msg"]'), 'only these, and none chosen: says so')
    shown = pg.locator('.uwf-mine-list label:visible').all_inner_texts()
    check(any('pixel-9' in x for x in shown) and any('mahabubs-macbook' in x for x in shown), 'the devices to choose from, by name', shown)
    pg.fill(M + '[data-f="mine-find"]', 'pixel')
    check(pg.locator('.uwf-mine-list label:visible').count() == 1, 'found by typing')
    pg.click('.uwf-mine-list label:has([data-mine="%s"])' % phone)
    pg.fill(M + '[data-f="mine-find"]', '')
    pg.click('.uwf-mine-list label:has([data-mine="%s"])' % laptop)
    pg.screenshot(path=str(out / 'wifi-home-new.png'))
    key = pg.input_value('#uwf-key')
    pg.click(M + '[data-f="save"]')
    check(until(lambda: 'keep smart devices apart' in (pg.locator('.uwf-job').inner_text() if pg.locator('.uwf-job').count() else ''), 8), 'says what it waits for')
    pg.wait_for_selector('.uwf-share svg', timeout=60000)
    pg.wait_for_timeout(600)
    h = {'inet': True, 'who': 'some', 'macs': sorted([phone, laptop])}
    s = sent(R)
    check(s[wifirig.UP] == {'rev': s[wifirig.UP]['rev'], 'home': h, 'ops': [{'op': 'add', 'home': True, 'radio': r, 'ssid': 'Home IoT', 'security': 'wpa2', 'key': key} for r in ('radio0', 'radio1')]} and len(s[wifirig.DOWN]['ops']) == 2,
          'on 2.4 and 5 GHz of both access points, with the chosen devices', s)
    check('one after the other' in pg.inner_text('.uwf-share'), 'then its password and QR code')
    pg.click('.uwf-modal .modal-footer .btn-primary')
    pg.wait_for_timeout(500)
    done(pg)
    C = CARD % 'Home IoT'
    text = pg.inner_text(C)
    check('smart home: only answers' in text and 'used by 2 devices' in text and pg.locator('[data-uwf="home"]').count() == 0, 'the card says so', text)
    pg.screenshot(path=str(out / 'wifi-home-card.png'))
    n = len([c for c in up.calls if c[0] == 'wifi_set'])
    modal(pg, C + ' [data-uwf-edit]')
    check(pg.locator(M + '[data-f="isolate"], ' + M + '[data-f="lan"]').count() == 0 and pg.is_checked('[data-mine="%s"]' % phone) and pg.is_checked('input[name="uwf-mine"][value="some"]'), 'Edit: who may use them, as it is')
    pg.click('label:has(input[name="uwf-mine"][value="all"])')
    pg.click(M + 'label:has([data-f="inet"])')
    check('restarts' not in pg.inner_text(M + '[data-f="warn"]'), 'no word of a restart: there is none')
    pg.click(M + '[data-f="save"]')
    done(pg)
    text = pg.inner_text(C)
    check('everyone at home' in text and 'no Internet' in text and up.home['inet'] is False and garage.home['who'] == 'all' and len([c for c in up.calls if c[0] == 'wifi_set']) == n, 'changed, and the Wi-Fi went on', (text, up.home))
    up.home['error'] = 'bypass'
    for x in up.nets:
        x['on'] = x['on'] and not x['home']
    fresh(pg, up)
    check(until(lambda: pg.locator('.utm-banner:has-text("is kept off")').count() == 1, 10) and 'past the rules' in pg.inner_text('.utm-banner:has-text("is kept off")'), 'rules that do not hold: it says so, and why')
    up.home['error'] = ''
    fresh(pg, up)
    pg.wait_for_timeout(800)
    modal(pg, C + ' [data-uwf-edit]')
    pg.click(M + '[data-f="del"]')
    pg.click(M + '[data-f="del"]')
    done(pg)
    check(until(lambda: up.home is None and garage.home is None and not [x for x in up.nets + garage.nets if x['home']], 10), 'deleted: its rules go too', (up.home, garage.home))

    modal(pg, '[data-uwf="home"]')
    pick = [o for o in pg.locator(M + '[data-f="from"] option').all() if o.inner_text().startswith('Smart Home')][0].get_attribute('value')
    pg.select_option(M + '[data-f="from"]', pick)
    check(not pg.is_visible(M + '[data-f="ssid"]') and 'keeps its name and password' in pg.inner_text(M) and pg.inner_text(M + '[data-f="save"]') == 'Turn it into one', 'one that is there: nothing to type')
    pg.screenshot(path=str(out / 'wifi-home-turn.png'))
    pg.click(M + '[data-f="save"]')
    done(pg)
    s, C = sent(R), CARD % 'Smart Home'
    check(list(s) == [wifirig.UP] and s[wifirig.UP]['ops'] == [{'op': 'net', 'id': 'unisense1', 'home': True}] and 'smart home: only answers' in pg.inner_text(C), 'turned into a smart-home Wi-Fi, its devices stay on', s)
    modal(pg, C + ' [data-uwf-edit]')
    pg.click(M + 'summary')
    pg.click(M + 'label:has([data-f="ordinary"])')
    pg.click(M + '[data-f="save"]')
    done(pg)
    check('home' not in sent(R)[wifirig.UP] and sent(R)[wifirig.UP]['ops'] == [{'op': 'net', 'id': 'unisense1', 'home': False}] and until(lambda: up.home is None, 8) and 'only answers' not in pg.inner_text(C), 'and an ordinary one again', sent(R))
    up.api, up.uniwrt, garage.api, garage.uniwrt = 4, '2.5.0', 4, '2.5.0'
    fresh(pg, up, garage)
    check(until(lambda: pg.locator('[data-uwf="home"]:disabled').count() == 1 and 'Update UniWRT to 2.6' in pg.inner_text('[data-uwf="home"]'), 12), 'an older UniWRT: says what to update')
    up.api, up.uniwrt, garage.api, garage.uniwrt = 6, '2.7.0', 6, '2.7.0'
    fresh(pg, up, garage)


def night(pg, R, out):
    print('lights, restart, and a network with WPA')
    M, up, id_ = '.uwf-modal ', R['a'], wifirig.UP
    pg.click('[data-uwf-tab="points"]')
    B = '[data-uwf-care="%s"]' % id_
    modal(pg, B)
    check(not pg.is_checked(M + '[data-f="dark"]') and not pg.is_checked(M + '[data-f="restart"]') and not pg.is_visible(M + '[data-f="from"]') and not pg.is_visible(M + '[data-f="at"]'), 'both off until he wants them')
    pg.click(M + 'label:has([data-f="dark"])')
    pg.fill(M + '[data-f="to"]', '22:00')
    pg.click(M + 'label:has([data-f="restart"])')
    pg.select_option(M + '[data-f="day"]', '7')
    pg.screenshot(path=str(out / 'wifi-night.png'))
    pg.fill(M + '[data-f="from"]', '00:00')
    pg.fill(M + '[data-f="to"]', '23:59')
    pg.click(M + '[data-f="save"]')
    pg.wait_for_selector('.uwf-modal', state='detached')
    check(up.care == {'dark_from': '00:00', 'dark_to': '23:59', 'restart_day': '7', 'restart_at': '05:00'} and until(lambda: 'lights off 00:00 to 23:59' in pg.inner_text('#uwf') and 'restarts Sundays 05:00' in pg.inner_text('#uwf'), 8), 'saved, and shown at the access point', up.care)
    check(until(lambda: up.lights is False, 8), 'it is that time now: they go off at once')
    modal(pg, B)
    check(pg.is_checked(M + '[data-f="dark"]') and pg.input_value(M + '[data-f="day"]') == '7', 'as it is')
    pg.click(M + 'label:has([data-f="dark"])')
    pg.click(M + 'label:has([data-f="restart"])')
    pg.click(M + '[data-f="save"]')
    pg.wait_for_selector('.uwf-modal', state='detached')
    check(up.care == {} and until(lambda: up.lights is True, 12), 'taken away: the lights are back', (up.care, up.lights))

    up.nets.append(dict(wifirig.net('attic', 'radio0', 'Attic', 'other'), simple=False, old=True))
    fresh(pg, up)
    pg.click('[data-uwf-tab="networks"]')
    pg.reload()
    C = CARD % 'Attic'
    pg.wait_for_selector(C, timeout=20000)
    check(until(lambda: pg.locator('.uwf-check-up li:has-text("Attic still allows WPA")').count() == 1, 10) and 'WPA and WPA2 (out of date)' in pg.inner_text(C), 'a tip, and its card says so', pg.inner_text(C))
    modal(pg, C + ' [data-uwf-edit]')
    check(pg.input_value(M + '[data-f="security"]') == 'old' and 'can be broken' in pg.inner_text(M + '[data-f="sec-help"]'), 'Edit: what it has now, and why to change it')
    n = len([c for c in up.calls if c[0] == 'wifi_set'])
    pg.select_option(M + '[data-f="security"]', 'mixed')
    pg.click(M + '[data-f="save"]')
    done(pg)
    check(sent(R)[id_]['ops'] == [{'op': 'net', 'id': 'attic', 'security': 'mixed'}] and [x for x in up.nets if x['id'] == 'attic'][0]['security'] == 'mixed' and 'out of date' not in pg.inner_text(C), 'changed with one choice, same password', sent(R))
    modal(pg, C + ' [data-uwf-edit]')
    check('old' not in pg.eval_on_selector_all(M + '[data-f="security"] option', 'x => x.map(o => o.value)'), 'never offered')
    pg.click(M + '[data-dismiss="modal"] >> nth=0')
    pg.wait_for_selector('.uwf-modal', state='detached')
    up.nets = [x for x in up.nets if x['id'] != 'attic']


def roaming(pg, R, out):
    print('roaming help')
    up, garage = R['a'], R['b']
    up.api = garage.api = 7
    fresh(pg, up, garage)
    pg.click('[data-uwf-tab="networks"]')
    if pg.locator('[data-uwf="ideas"]:has-text("All")').count():
        pg.click('[data-uwf="ideas"]')
    check(until(lambda: pg.locator('.uwf-check-up li:has-text("could help devices to move")').count() == 1, 10), 'two access points with the same Wi-Fi: a tip')
    pg.click('.uwf-check-up li:has-text("could help devices to move") .btn')
    check(not pg.is_checked('[data-uwf-opt="roam"]') and up.near == {}, 'off until he wants it')
    pg.click('.uwf-roam label')
    check(until(lambda: len(up.near) and 'knows 2 places on other access points' in pg.inner_text('.uwf-roam'), 25), 'on: each knows the places of the other', (up.near, pg.inner_text('.uwf-roam')))
    pg.evaluate("document.querySelector('.uwf-roam').scrollIntoView({ block: 'center' })")
    pg.screenshot(path=str(out / 'wifi-roam.png'))
    garage.api = 6
    fresh(pg, garage)
    from wifirig import run
    run('accesspoints.py', 'tick')
    pg.click('[data-uwf="refresh"]')
    check(until(lambda: 'needs UniWRT 2.9' in pg.inner_text('.uwf-roam'), 10), 'one with an older UniWRT: said', pg.inner_text('.uwf-roam'))
    garage.api = 7
    fresh(pg, garage)
    pg.click('.uwf-roam label')
    check(until(lambda: up.near == {} and garage.near == {} and pg.locator('.uwf-roams').count() == 0, 15), 'off again: nothing is left', (up.near, garage.near))


def limits(pg, out):
    print('speed limits')
    L, D, M = server.LIMITS, '.usn-limits ', '.uwf-modal '
    pg.click('[data-uwf-tab="devices"]')
    mac = wifirig.WHO[0][0]
    if pg.get_attribute('[data-uwf-dev="%s"]' % mac, 'aria-pressed') != 'true':
        pg.click('[data-uwf-dev="%s"]' % mac)
    pg.click('[data-uwf-limit="%s"]' % mac)
    pg.wait_for_selector(D + '[data-l="save"]')
    pg.wait_for_timeout(500)
    text = pg.inner_text(D)
    check('It counts for the Internet, not between devices at home' in text and 'Games and calls on this device' in text and 'ends open connections once' in text and pg.locator(D + 'input:visible').count() == 0, 'a device: what it does and does not do', text)
    pg.click(D + '[data-l="save"]')
    check('at least one' in pg.inner_text(D + '[data-l="msg"]') and not L['sent'], 'nothing chosen: nothing sent')
    pg.select_option(D + '[data-l="down"]', '20')
    pg.select_option(D + '[data-l="up"]', 'own')
    pg.fill(D + '[data-l="up-own"]', '0')
    pg.click(D + '[data-l="save"]')
    check('1 to 4000' in pg.inner_text(D + '[data-l="msg"]') and not L['sent'], 'a number that can not be')
    pg.fill(D + '[data-l="up-own"]', '3')
    pg.screenshot(path=str(out / 'limit-device.png'))
    L['say'] = 'pipes'
    pg.click(D + '[data-l="save"]')
    check(until(lambda: 'Nobody is cut off' in pg.inner_text(D + '[data-l="msg"]'), 8) and pg.is_enabled(D + '[data-l="save"]'), 'the shaper did not start: said, and can be tried again')
    L['say'] = ''
    pg.click(D + '[data-l="save"]')
    pg.wait_for_selector('.usn-limits', state='detached')
    check(L['rows'] == [{'kind': 'device', 'who': mac, 'down': 20, 'up': 3}] and until(lambda: '↓ 20 ↑ 3 Mbit/s' in pg.inner_text('#uwf'), 5), 'saved, and shown at the device', L)
    pg.click('[data-uwf-tab="networks"]')
    C = '.uwf-net:has(.uwf-ico .fa-wifi) >> nth=0'
    modal(pg, C + ' >> [data-uwf-edit]')
    name = pg.input_value(M + '[data-f="ssid"]')
    pg.click(M + '[data-f="limit"]')
    pg.wait_for_selector(D + '[data-l="save"]')
    pg.wait_for_timeout(500)
    check(name in pg.inner_text(D) and 'everybody on this Wi-Fi together' in pg.inner_text(D), 'a Wi-Fi network: for everybody on it together')
    pg.select_option(D + '[data-l="down"]', '50')
    pg.click(D + '[data-l="save"]')
    pg.wait_for_selector('.usn-limits', state='detached')
    check(L['rows'][-1] == {'kind': 'wifi', 'who': name, 'down': 50, 'up': 0} and until(lambda: 'limit ↓ 50 Mbit/s' in pg.inner_text(C), 5), 'its card says so', L)
    pg.screenshot(path=str(out / 'limit-card.png'))
    L['error'] = 'pipes'
    pg.reload()
    check(until(lambda: pg.locator('.uwf-chip.is-warn:has-text("limit not in force")').count() >= 1, 12), 'not in force: the page does not claim it')
    L['error'] = ''
    mac = 'a4:83:e7:11:22:33'                  # the map's test network has other devices
    L['rows'].append({'kind': 'device', 'who': mac, 'down': 20, 'up': 3})
    pg.goto(pg.url.split('/pages/')[0] + '/pages/networkmap.html#' + mac)
    pg.wait_for_selector('.usn-panel [data-usn-tab="rules"]', timeout=20000)
    pg.click('.usn-panel [data-usn-tab="rules"]')
    check(until(lambda: '↓ 20 ↑ 3 Mbit/s' in pg.inner_text('.usn-panel'), 8), 'Network Map: the same limit at the device')
    pg.click('[data-usn-act="limit"]')
    pg.wait_for_selector(D + '[data-l="away"]')
    pg.wait_for_timeout(500)
    check(pg.input_value(D + '[data-l="up"]') == '3' and pg.input_value(D + '[data-l="down"]') == '20', 'as it is, own number too')
    pg.screenshot(path=str(out / 'limit-map.png'))
    pg.click(D + '[data-l="away"]')
    pg.wait_for_selector('.usn-limits', state='detached')
    check(not [x for x in L['rows'] if x['who'] == mac] and until(lambda: 'it may use all of your Internet' in pg.inner_text('.usn-panel'), 5), 'removed', L)


if __name__ == '__main__':
    main()
