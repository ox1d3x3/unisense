"""The Wi-Fi page's data for the browser harness: UniSense's real wifi.py, wifilog.py and accesspoints.py
against two fake access points (tests/fakeap.py). Does what Api/WifiController.php does with them."""
import json
import math
import os
import random
import subprocess
import sys
import tempfile
import threading
import time
from xml.sax.saxutils import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LIB = ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense'
sys.path.insert(0, str(ROOT / 'tests'))
from fakeap import FakeAP, net, radio                                    # noqa: E402

TMP = tempfile.mkdtemp(prefix='wifirig.')
ENV = dict(os.environ, UNISENSE_AP_DIR=TMP + '/ap', UNISENSE_CONFIG_XML=TMP + '/config.xml', UNISENSE_DB=TMP, UNISENSE_PROFILES_DIR=TMP + '/profiles',
           UNISENSE_PROFILES_STATE=TMP + '/profiles/state.json', UNISENSE_DNSMASQ_LEASES=TMP + '/leases', UNISENSE_PING=TMP + '/ping', PYTHONDONTWRITEBYTECODE='1')
UP, DOWN = '0a000001-1111-2222-3333-444444444444', '0a000002-1111-2222-3333-444444444444'
WHO = [('48:e1:5c:00:00:21', 'Sams-iPad', '192.168.1.77', 'Home', '5', -52, 866), ('9c:5a:81:00:00:31', 'pixel-9', '192.168.1.31', 'Home', '5', -47, 1201),
       ('a4:83:e7:00:00:20', 'mahabubs-macbook', '192.168.1.20', 'Home', '5', -61, 780), ('d8:3a:dd:00:00:15', 'driveway-cam', '192.168.20.15', 'Smart Home', '2.4', -79, 39),
       ('e8:db:84:00:00:11', 'shelly-plug-1', '192.168.20.11', 'Smart Home', '2.4', -64, 65)]
R = {}
LOCK = threading.Lock()


def start():
    with LOCK:
        if R:
            return R
        a = FakeAP('upstairs', [radio('radio0', '2.4', 6), radio('radio1', '5', 36), radio('radio2', '6', 'auto', on=False)],
                   [net('default_radio0', 'radio0', 'Home'), net('default_radio1', 'radio1', 'Home'), net('unisense1', 'radio0', 'Smart Home', 'wpa2', 'plugs and cams', isolate=True),
                    net('unisense2', 'radio1', 'Guests', 'wpa3', on=False, isolate=True, lan='guest')],
                   [[m, s, b, sig, mb * 1000, mb * 900] for m, _, _, s, b, sig, mb in WHO], wired=[['02:cc:00:00:00:01', 'lan2']])
        b = FakeAP('garage', [radio('radio0', '2.4', 11), radio('radio1', '5', 149)], [net('default_radio0', 'radio0', 'Home'), net('default_radio1', 'radio1', 'Home')], [], mac='02:aa:00:00:00:02')
        a.scan = [{'ssid': 'Neighbour', 'channel': 6, 'mhz': 2437, 'signal': -55}, {'ssid': 'NextDoor <b>', 'channel': 1, 'mhz': 2412, 'signal': -78}]
        R.update(a=a, b=b, opts={'roam': '0', 'wifi_block': '0', 'history': '1', 'ev_wifi': '1'}, blocked=[], aps=[(UP, 'Upstairs AP', a), (DOWN, 'Garage', b)], calls=[], lost=False, times=[])
        os.makedirs(TMP + '/profiles')
        with open(TMP + '/ping', 'w') as f:
            f.write('#!/bin/sh\nsleep 1\nprintf "10 packets transmitted, 7 packets received, 30.0%% packet loss\\nround-trip min/avg/max/stddev = 3.1/48.2/190.4/60.1 ms\\n"\n')
        os.chmod(TMP + '/ping', 0o755)
        with open(TMP + '/profiles/state.json', 'w') as f:
            json.dump({'devices': {m: {'ips': {ip: time.time()}, 'last': time.time()} for m, _, ip, _, _, _, _ in WHO}}, f)
        config()
        run('accesspoints.py', 'tick')
        history()
        return R


def config():
    o = R['opts']
    with open(TMP + '/config.xml', 'w') as f:
        f.write('<opnsense><OPNsense><unisense><accesspoints><roam>%s</roam><wifi_block>%s</wifi_block><history>%s</history><aps>%s</aps><times>%s</times></accesspoints><networkmap><devices>%s</devices></networkmap>'
                '<profiles><blocked>%s</blocked><ev_wifi>%s</ev_wifi><ntfy_url>https://ntfy.example/x</ntfy_url></profiles></unisense></OPNsense></opnsense>' % (
                    o['roam'], o['wifi_block'], o['history'], ''.join(x.xml(u, n) for u, n, x in R['aps']),
                    ''.join('<time>%s</time>' % ''.join('<%s>%s</%s>' % (k, escape(str(v)), k) for k, v in t.items() if v) for t in R['times']),
                    ''.join('<device uuid="%s"><mac>%s</mac><name>%s</name></device>' % (m, m, n) for m, n, *_ in WHO), ','.join(R['blocked']), o['ev_wifi']))


def history():
    """a day that looks like one"""
    import sqlite3
    con, now, rnd = sqlite3.connect(TMP + '/ap/wifi.db'), int(time.time() // 60 * 60), random.Random(4)
    for m, _, _, _, band, sig, mb in WHO:
        for i in range(1440, 0, -1):
            if m == WHO[0][0] and 500 < i < 900:                         # out of the house
                continue
            far = -16 if m == WHO[0][0] and i < 300 else 0
            con.execute('INSERT OR REPLACE INTO sample VALUES (?,?,?,?,?,?,?)', (m, now - i * 60, UP, band, round(sig + far + 5 * math.sin(i / 90) + rnd.uniform(-2, 2)), mb, mb))
    for ap, bands in ((UP, ('2.4', '5')), (DOWN, ('2.4', '5'))):
        for n, b in enumerate(bands):
            for i in range(1440, 0, -5):
                con.execute('INSERT OR REPLACE INTO radio VALUES (?,?,?,?,?,?)', (ap, b, now - i * 60, 6, max(3, round(38 - 25 * n + 14 * math.sin(i / 200) + rnd.uniform(-5, 5))), 3))
    for ap, cpu, mem, temp in ((UP, 9, 44, 57), (DOWN, 21, 71, 66)):
        for i in range(10080, 0, -5 if ap == UP else -10):               # a week; the garage was off for a while
            if i > 1440 and i % 10 or ap == DOWN and 600 < i < 700:
                continue
            busy = 34 if 200 < i % 1440 < 330 else 0
            con.execute('INSERT OR REPLACE INTO machine VALUES (?,?,?,?,?)', (ap, now // 600 * 600 - i * 60 if i > 1440 else now - i * 60, round(cpu + busy + rnd.uniform(-4, 6)), round(mem + 4 * math.sin(i / 300)), round(temp + busy / 5 + 3 * math.sin(i / 230))))
    ev = [(200, 'joined', WHO[1][0], UP, 'Home', '5'), (150, 'ap-off', '', DOWN, '', ''), (144, 'ap-on', '', DOWN, '', ''), (90, 'moved', WHO[2][0], UP, DOWN, '5'), (60, 'band', WHO[0][0], UP, '2.4', '5'),
          (30, 'changed', '', UP, '', ''), (12, 'left', '9c:5a:81:00:00:99', UP, 'Home', '5')]
    con.executemany('INSERT INTO event (t, kind, mac, ap, a, b) VALUES (?,?,?,?,?,?)', [(now - a * 60, *x) for a, *x in ev])
    con.commit()
    con.close()


def run(tool, *args):
    r = subprocess.run([sys.executable, str(LIB / tool), *args], capture_output=True, text=True, env=ENV, timeout=150)
    if r.stderr and 'Traceback' in r.stderr:
        print(r.stderr[-800:])
    return json.loads(r.stdout) if r.stdout.strip() else {'ok': False, 'error': 'no answer'}


def api(name, method, body, blocked):
    r = start()
    real = [b for b in blocked if any(b == w[0] for w in WHO)]
    if real != r['blocked']:
        r['blocked'] = real
        config()
        run('accesspoints.py', 'tick')
    p = name.split('/')
    if method == 'POST':
        r['calls'].append([p[0], body])
    if r['lost'] and p[0] in ('check', 'status', 'settings'):
        return {'status': 403}
    if p[0] == 'status':
        return run('wifi.py', 'status')
    if p[0] == 'settings':
        return run('wifi.py', 'get')
    if p[0] == 'check':
        return run('wifi.py', 'check')
    if p[0] == 'updates':
        return run('wifi.py', 'updates')
    if p[0] in ('history', 'load', 'log'):
        return run('wifilog.py', p[0], *p[1:])
    if method != 'POST':
        return {'ok': False, 'error': 'POST required'}
    if p[0] == 'apply':
        path = '/tmp/unisense-wifi-' + os.urandom(10).hex()[:19]
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600), 'w') as f:
            json.dump({'aps': body.get('aps')}, f)
        return run('wifi.py', 'apply', path)
    if p[0] == 'times':                                                  # what saveTimes() in the controller does
        old, rest = [t for t in r['times'] if t['ssid'] == body['ssid']], [t for t in r['times'] if t['ssid'] != body['ssid']]
        if body.get('from'):
            old = [t for t in rest if t['ssid'] == body['from']]
            if old:
                r['times'].append(dict(old[0], ssid=body['ssid']))
            t = {}
        else:
            t = {k: body.get(k, '') for k in ('ssid', 'days', 'on', 'off')}
            t['until'] = int(time.time()) + body['hours'] * 3600 if body.get('hours') else 0
            r['times'] = rest + ([t] if t['on'] or t['until'] else [])
        config()
        if body.get('wait') is not True:
            run('accesspoints.py', 'tick')
        return {'ok': True, 'until': t.get('until', 0)}
    if p[0] == 'care':                                                   # what careAction() in the controller does
        [x for u, _, x in r['aps'] if u == body['ap']][0].care = {k: body[k] for k in ('dark_from', 'dark_to', 'restart_day', 'restart_at') if body[k]}
        config()
        run('accesspoints.py', 'tick')
        return {'ok': True}
    if p[0] == 'options':
        r['opts'].update({k: v for k, v in body.items() if k in r['opts']})
        config()
        run('accesspoints.py', 'tick')
        return {'ok': True}
    args = {'key': ('ap', 'net'), 'kick': ('mac',), 'why': ('mac',), 'scan': ('ap', 'radio'), 'reboot': ('ap',), 'tool': ('ap', 'do'), 'backup': ('ap',), 'update': ('ap', 'do')}.get(p[0])
    return run('wifi.py', p[0], *[str(body.get(k, '')) for k in args]) if args else {'ok': False, 'error': 'unknown'}
