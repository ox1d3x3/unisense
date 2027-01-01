#!/usr/bin/env python3
"""Names with & < > " and code in them, on every page: shown exactly as they are, never run, never shown as
"&amp;". The firewall's answers go through the same encoding as OPNsense's (server.py, _json).

    python3 render.py --core <opnsense/core> && python3 hostile.py --core <opnsense/core>
"""
import argparse
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

import server

HERE = Path(__file__).resolve().parent
BAD = ' R&D <img src=x onerror="window.pwned=1">"\''
KEYS = {'gateway', 'name', 'descr', 'description', 'hostname', 'host', 'manufacturer', 'label', 'org', 'model', 'ssid', 'title', 'client_name', 'agh_user', 'error', 'intf_description', 'line', 'text',
        'os', 'version_text', 'reason', 'list', 'country_name', 'message'}
MAPS = {'names', 'labels'}
SEEN = '''() => {
    const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    const bad = /&(amp|lt|gt|quot|#\\d+);/, out = { twice: [], shown: 0, img: [...document.querySelectorAll('img[src="x"]')].map(e => (e.closest('.grid-stack-item') || e.parentNode).getAttribute('gs-id') || e.parentNode.outerHTML.slice(0, 160)), ran: !!window.pwned };
    const e2 = (n, where) => { const c = where === 'text' && n && n.parentNode && n.parentNode.closest('.grid-stack-item'); return c ? ' in ' + c.getAttribute('gs-id') : ''; };
    const look = (s, where) => { if (bad.test(s)) { out.twice.push(where + (e2(w.currentNode, where)) + ': ' + s.trim().slice(0, 90)); } if (s.includes('R&D <img')) { out.shown++; } };
    while (w.nextNode()) { if (!/^(SCRIPT|STYLE)$/.test(w.currentNode.parentNode.nodeName)) { look(w.currentNode.data, 'text'); } }
    document.querySelectorAll('[title], [aria-label], [placeholder], input, textarea').forEach(e => {
        ['title', 'aria-label', 'placeholder'].forEach(a => look(e.getAttribute(a) || '', a)); look(e.value || '', 'value');
        [...e.attributes].filter(a => /^on/.test(a.name)).forEach(a => { if (/pwned/.test(a.value)) { out.ran = true; } }); });
    out.twice = [...new Set(out.twice)].slice(0, 6); return out; }'''


def spoil(v, key=''):
    if isinstance(v, dict):
        return {k: ({a: b + BAD if isinstance(b, str) else spoil(b) for a, b in x.items()} if k in MAPS and isinstance(x, dict) else spoil(x, k)) for k, x in v.items()}
    if isinstance(v, list):
        return [x + BAD if key == 'log' and isinstance(x, str) else spoil(x, '') for x in v]
    return v + BAD if isinstance(v, str) and v and key in KEYS else v


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--core', required=True)
    ap.add_argument('--port', type=int, default=8797)
    a = ap.parse_args()
    H = [c for c in vars(server).values() if isinstance(c, type) and hasattr(c, '_json')][0]
    real = H._json
    # not the list of cards and the news of opnsense.org: OPNsense's own texts, no name from the network is in them
    # nor the firewall's own ports: their names come from its drivers
    H._json = lambda self, obj, code=200: real(self, obj if 'core/dashboard/' in self.path or 'networkmap/port' in self.path else spoil(obj), code)
    server.ACTIVITY['watch'] = 'gone'
    server.Handler.SH['suri'] = 'ids'
    server.serve(a.core, HERE / 'site/pages', a.port)
    bad_test = server.line_result(time.time() - 60)             # what a test server says about itself is its own text
    bad_test['down']['error'] = 'broken' + BAD
    server.LINE['tests'] = [bad_test]
    fails = []

    def check(ok, name, more=''):
        print('  ok  ' if ok else '  FAIL', name, '' if ok else ' -> %s' % (more,))
        fails.append(name) if not ok else None

    with sync_playwright() as p:
        b = p.chromium.launch()
        for page, tabs, least in (('dashboard', [], 5), ('networkmap', [], 3), ('trafficmap', [], 3), ('activity', [], 5), ('linetest', [], 1), ('shield', ['overview', 'privacy', 'profiles', 'requests', 'settings'], 3), ('devlogs', [], 0)):
            pg = b.new_context(viewport={'width': 1500, 'height': 1000}).new_page()
            errs = []
            pg.on('pageerror', lambda e, errs=errs: errs.append(str(e)))
            pg.goto(f'http://127.0.0.1:{a.port}/pages/{page}.html')
            pg.wait_for_timeout(6000)
            for tab in tabs or ['']:
                if tab:
                    pg.click(f'[data-ush-tab="{tab}"]')
                    pg.wait_for_timeout(2500)
                r = pg.evaluate(SEEN)
                where = page + (', ' + tab if tab else '')
                check(not r['ran'] and not r['img'], f'{where}: a name is never run as code', r)
                check(not r['twice'], f'{where}: nothing is written twice as &amp;', r['twice'])
                if not tab or tab == 'overview':
                    check(r['shown'] >= least, f'{where}: and such names are shown as they are ({r["shown"]})')
            # the dialogs for phone alerts and keep watch, and a watched device's lines
            for what in ('phone', 'watch') if page == 'activity' else ():
                pg.evaluate(f"document.querySelectorAll('.ual').forEach(e => jQuery(e).modal('hide')); UniSenseAlerts.{what}()")
                pg.wait_for_selector('.ual-steps' if what == 'phone' else '.ual-list li')
                pg.wait_for_timeout(700)
                r = pg.evaluate(SEEN)
                check(not r['ran'] and not r['img'] and not r['twice'], f'{what} dialog: names are shown as they are, once', r)
            # the ping dialog names the gateway when its monitoring is off
            if page == 'networkmap':
                pg.evaluate("document.querySelectorAll('.modal').forEach(e => jQuery(e).modal('hide')); document.querySelector('[data-usn=ports]').click()")
                pg.wait_for_selector('.upo-row')
                pg.wait_for_timeout(500)
                r = pg.evaluate(SEEN)
                check('<' in pg.inner_text('.upo-lines') and not r['ran'] and not r['img'] and not r['twice'], 'port history: names are shown as they are, once', [r, pg.inner_text('.upo-lines')])
                pg.evaluate("document.querySelectorAll('.modal').forEach(e => jQuery(e).modal('hide'))")
                pg.wait_for_timeout(500)
                server.INTERNET['ping'] = 'off'
                pg.evaluate("document.querySelectorAll('.modal').forEach(e => jQuery(e).modal('hide')); UniSensePing.open()")
                pg.wait_for_selector('.upg-top')
                pg.wait_for_timeout(500)
                r = pg.evaluate(SEEN)
                check('<img' in pg.inner_text('.upg-top') and not r['ran'] and not r['img'] and not r['twice'], 'ping dialog: names are shown as they are, once', [r, pg.inner_text('.upg-top')])
                server.INTERNET['ping'] = None
            check(not errs, f'{page}: no script errors', errs[:3])
        b.close()
    print(len(fails), 'failure(s)')
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())
