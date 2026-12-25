#!/usr/bin/env python3
"""UniSense's guest Wi-Fi, networks with times, and "Why is it slow?" (wifi.py, wifitimes.py, wifiwhy.py)
against access points that speak like UniWRT's helper. That the guest network itself keeps guests out is
tested where it lives, with real packets: ox1d3x3/uniwrt-luci, tests/unisense/test.py.

    python3 tests/test-wifimore.py
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.dont_write_bytecode = True
TMP = tempfile.mkdtemp()
os.environ.update(UNISENSE_AP_DIR=TMP + '/ap', UNISENSE_CONFIG_XML=TMP + '/config.xml', UNISENSE_DB=TMP, UNISENSE_PROFILES_DIR=TMP + '/profiles',
                  UNISENSE_PROFILES_STATE=TMP + '/profiles/state.json', UNISENSE_DNSMASQ_LEASES=TMP + '/leases', PYTHONDONTWRITEBYTECODE='1', TZ='Australia/Perth',
                  UNISENSE_PING=TMP + '/ping')
time.tzset()
ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense'
sys.path[:0] = [str(LIB), str(ROOT / 'tests')]
dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
dns.bind(('127.0.0.1', 0))
os.environ['UNISENSE_GUEST_DNS_PORT'] = str(dns.getsockname()[1])
import accesspoints as ap                                                # noqa: E402
import shield as sh                                                      # noqa: E402
import wifi                                                              # noqa: E402
import wifilog                                                           # noqa: E402
import wifitimes as wt                                                   # noqa: E402
import wifiwhy                                                           # noqa: E402
from fakeap import FakeAP, net, radio                                    # noqa: E402

PASS = FAIL = 0
SECRET = 'planted ' + os.urandom(6).hex()
SAID = []
DNS_ON = [True]


def name_server():
    while True:
        q, who = dns.recvfrom(600)
        if DNS_ON[0]:
            dns.sendto(q[:2] + b'\x81\x80' + q[4:], who)


threading.Thread(target=name_server, daemon=True).start()


def t(name, cond, detail=''):
    global PASS, FAIL
    PASS, FAIL = PASS + bool(cond), FAIL + (not cond)
    print('  ok  ' if cond else '  FAIL', name, '' if cond else str(detail)[:900])


def uid(n):
    return '%08x-1111-2222-3333-444444444444' % n


def config(times='', profiles='', opts=''):
    with open(TMP + '/config.xml', 'w') as f:
        f.write('<opnsense><OPNsense><unisense><accesspoints>%s<aps>%s%s</aps><times>%s</times></accesspoints><networkmap><devices/></networkmap><profiles>%s</profiles></unisense></OPNsense></opnsense>'
                % (opts, one.xml(uid(1), 'Upstairs'), two.xml(uid(2), 'Garage'), times, profiles))


def run(tool, *args, timeout=120, **env):
    r = subprocess.run([sys.executable, str(LIB / tool), *args], capture_output=True, text=True, timeout=timeout, env=dict(os.environ, **env))
    SAID.append(r.stderr)
    return json.loads(r.stdout) if r.stdout.strip() else {'nothing': r.stderr[-500:]}


def apply(aps):
    path = '/tmp/unisense-wifi-' + os.urandom(10).hex()[:19]
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600), 'w') as f:
        json.dump({'aps': aps}, f)
    r = run('wifi.py', 'apply', path)
    return finish() if r.get('ok') else r


def finish(limit=120):
    end = time.time() + limit
    while time.time() < end:
        j = run('wifi.py', 'check')['job']
        if not j or j['done']:
            return j['aps'] if j else {}
        time.sleep(0.4)
    return {}


def fresh():
    st = ap.load()                                                       # not the answer from a moment ago
    st['t'] = 0
    ap.save(st)


A = 'aa:bb:cc:00:00:01'
G = '9a:bb:cc:00:00:09'
one = FakeAP('Upstairs', [radio('radio0', '2.4', 6), radio('radio1', '5', 36)], [net('default_radio0', 'radio0', 'Home'), net('default_radio1', 'radio1', 'Home'), net('kids', 'radio0', 'Kids', on=False)],
             [[A, 'Home', '5', -48, 1200900, 866700], [G, 'Our guests', '5', -60, 300000, 200000]])
two = FakeAP('Garage', [radio('radio0', '2.4', 11)], [net('default_radio0', 'radio0', 'Home', 'wpa2')], [], mac='02:aa:00:00:00:02')
config()
revs = lambda: {u: x['rev'] for u, x in run('wifi.py', 'get')['aps'].items()}
add = lambda radio, **kw: dict({'op': 'add', 'radio': radio, 'ssid': 'Our guests', 'security': 'mixed', 'key': SECRET, 'guest': True}, **kw)

print('a guest network')
g = run('wifi.py', 'get')
t('the page learns that it is possible', g['aps'][uid(1)]['guest'] is True and not any(n['guest'] for n in g['aps'][uid(1)]['nets']), g)
order = []
hook = lambda m, a: order.append((m, a.get('on') if m == 'guest' else None)) if m in ('guest', 'wifi_set', 'wifi_keep', 'wifi_undo') else None
one.hook = hook
r = revs()
x = apply({uid(1): {'rev': r[uid(1)], 'ops': [add('radio0'), add('radio1')], 'rate': 20}, uid(2): {'rev': r[uid(2)], 'ops': [add('radio0')], 'rate': 20}})
t('made on both access points', [x.get(uid(i), {}).get('state') for i in (1, 2)] == ['kept', 'kept'], x)
t('its own network first, then the Wi-Fi', order == [('guest', True), ('wifi_set', None), ('wifi_keep', None)], order)
t('names are asked at this firewall, because it answers them', one.guest['dns'] == '127.0.0.1' and one.guest['rate'] == 20, one.guest)
t('the networks are guest networks', [n['guest'] for n in one.nets if n['ssid'] == 'Our guests'] == [True, True], one.nets)
# ---- how the access point itself does, and small things on it
fresh()
y = [a for a in run('wifi.py', 'status')['aps'] if a['id'] == uid(1)][0]['sys']
t('processor, heat, room, sockets and lights', y == {'cpu': 7, 'temp': 58, 'flash': [96000000, 61000000], 'ports': [['lan2', True, 1000], ['lan3', False, 0], ['lan4', True, 100], ['wan', True, 1000]], 'lights': True}, y)
t('an odd answer does no harm', [ap.machine({'sys': x}) for x in (None, 5, [])] == [None] * 3 and
  ap.machine({'sys': {'cpu': 'x', 'temp': -5, 'flash': 'full', 'ports': [1, ['a'], ['<b>', 1, 'fast'], ['', True, 1]], 'lights': 'yes'}}) ==
  {'cpu': 0, 'temp': 0, 'flash': [0, 0], 'ports': [['<b>', False, 0]], 'lights': None}, ap.machine({'sys': {'cpu': 'x', 'ports': [['<b>', 1, 'fast']]}}))
t('blink, lights, only the Wi-Fi', [run('wifi.py', 'tool', uid(1), w).get('ok') for w in ('find', 'dark', 'lights', 'wifi')] == [True] * 4 and one.tools == ['find', 'dark', 'lights', 'wifi'], one.tools)
n = len(one.tools)
t('nothing else gets there', [run('wifi.py', 'tool', uid(1), w).get('ok') for w in ('reboot', 'log;x', '')] == [False] * 3 and run('wifi.py', 'tool', uid(7), 'find')['ok'] is False and len(one.tools) == n)
d = run('wifi.py', 'tool', uid(1), 'log')
t('its log', d['ok'] and len(d['lines']) == 10 and d['lines'][3].endswith('<b>authenticated</b> & "ok"'), d)

one.leases = [[G, '172.30.77.21', 'Sams-phone <b>'], ['ff:ff:ff:ff:ff:ff', 'x', 'y'], 5]
for _ in range(10):                             # a look that the change itself started may still be on its way back
    fresh()
    s = run('wifi.py', 'status')
    if G in s['names']:
        break
    time.sleep(0.5)
t('a guest is listed with the name only the access point knows', s['names'].get(G) == ['Sams-phone b', '172.30.77.21'] and s['wifi'][G]['guest'] is True and s['wifi'][A]['guest'] is False, (s['names'], s['wifi']))
t('and the page sees that it stands', s['aps'][0]['guest'] == {'ok': True, 'error': '', 'rate': 20}, s['aps'][0].get('guest'))
order.clear()
x = apply({uid(1): {'rev': revs()[uid(1)], 'ops': [], 'rate': 5}})
t('another limit: no Wi-Fi restart', x[uid(1)]['state'] == 'kept' and order == [('guest', True)] and one.guest['rate'] == 5, (x, order))

print('its rules are gone')
one.guest['error'] = 'rules'
fresh()
run('accesspoints.py', 'tick')
t('asked for again within a minute, as it was', order[-1] == ('guest', True) and one.guest == dict(one.guest, dns='127.0.0.1', rate=5, error=''), (order, one.guest))
t('the dev logs hear of it, without a name', any('lost its rules' in e for e in SAID) and not any('guests' in e and 'Our' in e for e in SAID))
order.clear()
run('accesspoints.py', 'tick')
t('nothing to do: nothing is asked', order == [], order)

print('when it does not work')
r = revs()
x = apply({uid(1): {'rev': r[uid(1)], 'ops': [{'op': 'del', 'id': n['id']} for n in one.nets if n['guest']]}})
t('deleted: its network goes too', x[uid(1)]['state'] == 'kept' and one.guest is None, (x, one.guest))
one.guest_breaks = 'rules'
order.clear()
wifi_before = one.rev()
x = apply({uid(1): {'rev': revs()[uid(1)], 'ops': [add('radio0')]}})
t('its rules can\'t be loaded: no Wi-Fi goes on the air', x[uid(1)]['state'] == 'failed' and x[uid(1)]['error'] == 'guest-rules' and one.rev() == wifi_before and ('wifi_set', None) not in order, (x, order))
t('…and nothing of it stays', one.guest is None)
one.guest_breaks = ''
one.broken = {6}
order.clear()
x = apply({uid(1): {'rev': revs()[uid(1)], 'ops': [add('radio0')]}})
t('its Wi-Fi does not come up: undone', x[uid(1)]['state'] == 'undone' and one.rev() == wifi_before, x)
t('…and its network goes', one.guest is None and order[-1] == ('guest', False), order)
one.broken = set()
was_state = one.guest_state
seen_ok = []


def flaky():
    d = was_state()
    if d and one.undo:                                                   # the Wi-Fi is on the air, the rules went missing
        d.update(ok=False, error='rules')
        seen_ok.append(1)
    return d


one.guest_state, wifi.GIVE_UP = flaky, 75
t0 = time.time()
x = apply({uid(1): {'rev': revs()[uid(1)], 'ops': [add('radio0')]}})
t('on the air, but its rules are gone: that is undone too (%.0f s)' % (time.time() - t0), x[uid(1)]['state'] == 'undone' and seen_ok and not any(n['guest'] for n in one.nets), x)
one.guest_state = was_state
DNS_ON[0] = False
x = apply({uid(1): {'rev': revs()[uid(1)], 'ops': [add('radio0')]}})
t('no name server on this firewall: the access point uses its own', x[uid(1)]['state'] == 'kept' and one.guest['dns'] == '', one.guest)
DNS_ON[0] = True
bad = [run('wifi.py', 'apply', p) for p in []]
for rate in (-1, 2000, True, '5', None):
    y = apply({uid(1): {'rev': 'x', 'ops': [], 'rate': rate}})
    bad.append(y)
t('a limit has to be a sensible number', all(b.get('error') == 'nothing to change' for b in bad), bad)
one.hook = None

print('backup and updates')
d = run('wifi.py', 'backup', uid(1))
import base64                                                            # noqa: E402
import io                                                                # noqa: E402
import tarfile                                                           # noqa: E402
tar = tarfile.open(fileobj=io.BytesIO(base64.b64decode(d.get('data', '')))) if d.get('ok') else None
t('the settings in one file', d.get('ok') and tar and 'etc/config/wireless' in tar.getnames() and SECRET in tar.extractfile('etc/config/wireless').read().decode(), d if not d.get('ok') else '')
t('nothing of it stays on this firewall, nor in what is said', not [p for p, _, fs in os.walk(TMP) for f in fs if f != 'config.xml' and d['data'][200:260].encode() in open(os.path.join(p, f), 'rb').read()] and not any(d['data'][200:260] in e for e in SAID))
one.hook = lambda m, a: {'v': 1, 'ok': True, 'data': '<script>'} if m == 'backup' else None
t('something else than a file is refused', run('wifi.py', 'backup', uid(1)).get('ok') is False)
one.hook = lambda m, a: {'v': 1, 'error': 'too-big'} if m == 'backup' else None
t('the access point says why not', run('wifi.py', 'backup', uid(1)).get('error') == 'too-big')
one.hook = None
one.news.update(latest='2.8.0', fw='25.12.8', takes=1.5)
two.api = 5
fresh()
d = run('wifi.py', 'updates')['aps']
t('new versions, only from those that can tell', list(d) == [uid(1)] and d[uid(1)]['update'] is True and d[uid(1)]['latest'] == '2.8.0' and d[uid(1)]['fw'] == {'version': '25.12.7', 'latest': '25.12.8', 'kind': 'service', 'page': True, 'block': []}, d)
two.api = 6
t('looks again', run('wifi.py', 'update', uid(1), 'check')['checking'] is True)
d = run('wifi.py', 'update', uid(1), 'start')
time.sleep(2)
e = run('wifi.py', 'update', uid(1), 'status')
t('an update is started and followed', d['run']['state'] == 'running' and e['run']['state'] == 'done' and e['version'] == '2.8.0' and e['update'] is False, (d, e))
t('fixed words only', [run('wifi.py', 'update', uid(1), w).get('ok') for w in ('start;x', '', 'remove')] == [False] * 3)
t('odd answers do no harm', wifi.versions({'state': {'block': 5, 'notes': {}, 'fw': [], 'run': 'x', 'version': ['a'], 'checked': 'soon'}})['version'] == '' and wifi.versions({})['run'] is None)
t('the history has them', {e[1] for e in run('wifilog.py', 'log')['events']} >= {'backup', 'update'})

print('a smart-home network')
order = []
one.hook = lambda m, a: order.append((m, a.get('on') if m == 'home' else None)) if m in ('home', 'wifi_set', 'wifi_keep', 'wifi_undo') else None
g = run('wifi.py', 'get')['aps'][uid(1)]
t('the page learns that it is possible', g['home'] is True and not any(n['home'] for n in g['nets']), g)
iot = lambda radio, **kw: dict({'op': 'add', 'radio': radio, 'ssid': 'IoT', 'security': 'wpa2', 'key': SECRET, 'home': True}, **kw)
mine = {'inet': False, 'who': 'some', 'macs': [A]}
x = apply({uid(1): {'rev': revs()[uid(1)], 'ops': [iot('radio0'), iot('radio1')], 'home': mine}})
t('its rules first, then the Wi-Fi', x[uid(1)]['state'] == 'kept' and order == [('home', True), ('wifi_set', None), ('wifi_keep', None)] and [n['home'] for n in one.nets if n['ssid'] == 'IoT'] == [True, True], (x, order))
fresh()
s = [a for a in run('wifi.py', 'status')['aps'] if a['id'] == uid(1)][0]
t('the page sees who may use them, and that the rules stand', s['home'] == dict(mine, ok=True, error='') and [r['home'] for r in s['radios'] if r['ssid'] == 'IoT'] == [True, True], s['home'])
order.clear()
x = apply({uid(1): {'rev': 'any', 'ops': [], 'home': {'inet': True, 'who': 'all', 'macs': []}}})
t('changed without a Wi-Fi restart', x[uid(1)]['state'] == 'kept' and order == [('home', True)] and one.home['who'] == 'all' and one.home['inet'] is True, (x, order, one.home))
bad = [apply({uid(1): {'rev': 'x', 'ops': [], 'home': h}}) for h in (None, {}, {'inet': 1, 'who': 'all', 'macs': []}, {'inet': True, 'who': 'x', 'macs': []}, {'inet': True, 'who': 'some', 'macs': ['ff:ff:ff:ff:ff:ff']},
                                                                      {'inet': True, 'who': 'some', 'macs': ['$(id)']}, {'inet': True, 'who': 'some', 'macs': [A] * 65}, {'inet': True, 'who': 'all', 'macs': [], 'x': 1})]
t('nonsense does not get there', all(b.get('error') == 'nothing to change' for b in bad), bad)
one.home['error'] = 'rules'
fresh()
order.clear()
run('accesspoints.py', 'tick')
t('its rules are gone: asked for again within a minute, as they were', order[-1:] == [('home', True)] and one.home['error'] == '' and one.home['inet'] is True and any('smart-home Wi-Fi of an access point lost its rules' in e for e in SAID), (order, one.home))
ids = [n['id'] for n in one.nets if n['ssid'] == 'IoT']
x = apply({uid(1): {'rev': revs()[uid(1)], 'ops': [{'op': 'net', 'id': i, 'on': False} for i in ids]}})
one.home_breaks = 'bypass'
x = apply({uid(1): {'rev': revs()[uid(1)], 'ops': [{'op': 'net', 'id': i, 'on': True} for i in ids]}})
t('switched on again: its rules are looked at first, and without them it stays off', x[uid(1)] == dict(x[uid(1)], state='failed', error='home-bypass') and not any(n['on'] for n in one.nets if n['ssid'] == 'IoT'), x)
one.home_breaks = ''
x = apply({uid(1): {'rev': revs()[uid(1)], 'ops': [{'op': 'net', 'id': i, 'on': True} for i in ids]}})
t('with them it comes on', x[uid(1)]['state'] == 'kept', x)
x = apply({uid(1): {'rev': revs()[uid(1)], 'ops': [{'op': 'net', 'id': i, 'home': False} for i in ids]}})
t('an ordinary Wi-Fi again: the rules go', x[uid(1)]['state'] == 'kept' and one.home is None and not any(n['home'] for n in one.nets), (x, one.home))
x = apply({uid(1): {'rev': revs()[uid(1)], 'ops': [{'op': 'net', 'id': i, 'home': True} for i in ids], 'home': mine}})
t('and back, with its name and password', x[uid(1)]['state'] == 'kept' and all(n['home'] and n['key'] == SECRET for n in one.nets if n['id'] in ids), x)
x = apply({uid(1): {'rev': revs()[uid(1)], 'ops': [{'op': 'del', 'id': i} for i in ids]}})
t('deleted: its rules go too', x[uid(1)]['state'] == 'kept' and one.home is None, (x, one.home))
one.home_breaks = 'rules'
x = apply({uid(1): {'rev': revs()[uid(1)], 'ops': [iot('radio0')], 'home': mine}})
t('its rules can\'t be loaded: no Wi-Fi goes on the air, and nothing stays', x[uid(1)]['error'] == 'home-rules' and one.home is None and not any(n['ssid'] == 'IoT' for n in one.nets), (x, one.home))
one.home_breaks = ''
one.hook = None

print('hours, days and ends')
at = lambda text: time.mktime(time.strptime(text, '%Y-%m-%d %H:%M'))
e = {'ssid': 'x', 'days': '12345', 'on': '07:00', 'off': '21:00', 'until': 0}           # 2026-12-21 is a Monday
got = [wt.wanted(e, at('2026-12-%s' % x)) for x in ('21 06:59', '21 07:00', '21 20:59', '21 21:00', '26 12:00')]
t('on from seven to nine on weekdays', got == [False, True, True, False, False], got)
n = dict(e, on='18:00', off='02:00', days='5')
got = [wt.wanted(n, at('2026-12-%s' % x)) for x in ('25 17:59', '25 18:00', '26 01:59', '26 02:00', '26 19:00', '25 01:00')]
t('past midnight belongs to the evening it started', got == [False, True, True, False, False, False], got)
d = dict(e, on='06:00', off='06:00', days='1')
got = [wt.wanted(d, at('2026-12-%s' % x)) for x in ('21 05:59', '21 06:00', '22 05:59', '22 06:00')]
t('the same time twice: a whole day', got == [False, True, True, False], got)
u = {'ssid': 'x', 'days': '', 'on': '', 'off': '', 'until': int(at('2026-12-24 20:00'))}
t('until a moment', [wt.wanted(u, at('2026-12-24 19:59')), wt.wanted(u, at('2026-12-24 20:00'))] == [True, False])
t('what comes next is known', wt.following(e, at('2026-12-21 08:00')) == [int(at('2026-12-21 21:00')), False] and wt.following(e, at('2026-12-25 22:00')) == [int(at('2026-12-28 07:00')), True] and
  wt.following(u, at('2026-12-24 12:00')) == [int(at('2026-12-24 20:00')), False] and wt.following(u, at('2026-12-25 12:00')) is None and
  wt.following(dict(e, until=int(at('2026-12-21 15:00'))), at('2026-12-21 08:00')) == [int(at('2026-12-21 15:00')), False],
  [wt.following(e, at('2026-12-21 08:00')), wt.following(e, at('2026-12-25 22:00'))])
every = dict(e, days='1234567')
ny = subprocess.run([sys.executable, '-c', "import sys, time; sys.path.insert(0, %r); import wifitimes as w; e = %r; a = lambda x: time.mktime(time.strptime(x, '%%Y-%%m-%%d %%H:%%M'));"
                     "print([w.wanted(e, a('2026-11-01 ' + h)) for h in ('06:59', '07:00', '20:59', '21:00')], time.strftime('%%H:%%M', time.localtime(w.following(e, a('2026-10-31 22:00'))[0])))" % (str(LIB), every)],
                    capture_output=True, text=True, env=dict(os.environ, TZ='America/New_York')).stdout.strip()
t('the clock changes: still seven o\'clock', ny == '[False, True, True, False] 07:00', ny)

print('networks with times')
row = lambda ssid, **k: '<time uuid="%s"><ssid>%s</ssid>%s</time>' % (ssid, ssid, ''.join('<%s>%s</%s>' % (a, b, a) for a, b in k.items()))
day = time.strftime('%u')
hours = lambda a, b: {'days': '1234567', 'on': time.strftime('%H:%M', time.localtime(time.time() + a * 3600)), 'off': time.strftime('%H:%M', time.localtime(time.time() + b * 3600))}
state = lambda ssid, x=one: [n['on'] for n in x.nets if n['ssid'] == ssid]
tick = lambda: (fresh(), run('accesspoints.py', 'tick'), finish())
one.hook = hook
order.clear()
last = max(x[0] for x in run('wifilog.py', 'log')['events'])
time.sleep(1.1)
config(times=row('Home', **hours(-2, 2)))
tick()
t('inside its hours and on: nothing happens', order == [] and state('Home') == [True, True] and two.nets[0]['on'], order)
config(times=row('Home', **hours(2, 4)))
tick()
t('outside: off everywhere, one change each', state('Home') == [False, False] and not two.nets[0]['on'] and [o[0] for o in order] == ['wifi_set', 'wifi_keep'], (order, one.nets))
t('the others stay as they were', state('Kids') == [False] and state('Our guests') == [True])
order.clear()
tick()
tick()
t('then it is quiet', order == [], order)
ev = run('wifilog.py', 'log')['events']
t('the history says why', sorted(x[4] for x in ev if x[1] == 'times-off') == ['Home', 'Home'] and [x for x in ev if x[1] == 'changed' and x[0] > last] == [], ev[:6])
one.nets[0]['on'] = True                                                 # somebody switches one on by hand
tick()
t('a switch by hand holds until the next switching moment', state('Home') == [True, False] and order == [], order)
one.nets[0]['on'] = False
config(times=row('Home', **hours(-1, 4)))
tick()
t('inside its hours again: on, where it was', state('Home') == [True, True] and two.nets[0]['on'], one.nets)
one.radios[1]['on'] = False
one.nets[0]['on'] = one.nets[1]['on'] = False
os.unlink(wt.FILE)
config(times=row('Home', **hours(-1, 3)))
tick()
t('a radio that is off stays off', state('Home') == [True, False] and one.radios[1]['on'] is False, (one.nets, one.radios))
one.radios[1]['on'] = one.nets[1]['on'] = True

print('a guest network for an evening')
order.clear()
config(times=row('Our guests', until=int(time.time()) + 3600))
tick()
s = run('wifi.py', 'status')
t('before its end: on, and the page knows when it ends', state('Our guests') == [True] and order == [] and s['times'][0]['now'] is True and s['times'][0]['next'][1] is False, s['times'])
config(times=row('Our guests', until=int(time.time()) - 5))
two.dead = True
tick()
t('after it: off, its rules stay', state('Our guests') == [False] and one.guest is not None, one.nets)
two.dead = False
tick()                                                                   # it is seen to be off, and that is the end of it
one.nets[-1]['on'] = True
tick()
t('switched on again by hand: it stays', state('Our guests') == [True])

print('trouble')
one.nets[-1]['on'] = True
config(times=row('Kids', **hours(-1, 3)))
one.hook = lambda m, a: {'v': 1, 'error': 'no-space'} if m == 'wifi_set' else hook(m, a)
for _ in range(wt.TRIES + 1):
    tick()
st = json.load(open(wt.FILE))['Kids'][uid(1)]
ev = [x[1] for x in run('wifilog.py', 'log')['events']]
t('ten tries, then it is said once', st[2] == -1 and ev.count('times-failed') == 1, (st, ev[:14]))
one.hook = hook
two.nets.append(net('kids2', 'radio0', 'Kids', on=False))
two.dead = True
config(times=row('Kids', **hours(-1, 2)))
tick()
t('one access point is away: the other gets it', state('Kids') == [True] and state('Kids', two) == [False])
two.dead = False
st = ap.load()
st['aps'][uid(2)]['refused_at'] = 0
ap.save(st)
tick()
t('and it, when it is back', state('Kids', two) == [True], two.nets)
one.undo = ('0' * 16, (one.radios, one.nets), time.time() + 60)
order.clear()
config(times=row('Kids', **hours(2, 3)))
tick()
t('somebody\'s change is still being checked: it waits', order == [] and state('Kids') == [True], order)
one.undo = None
tick()
t('and then does it', state('Kids') == [False] and state('Kids', two) == [False])
hostile = '<time uuid="a"><ssid>x</ssid><on>25:00</on><off>07:00</off><days>1</days></time><time uuid="b"><ssid></ssid><until>5</until></time><time uuid="c"><ssid>y</ssid><until>soon</until></time><time uuid="d"/>'
config(times=hostile)
t('damaged settings are left out', wt.settings(sh.config_root()) == [])
tick()
t('no times any more: nothing is kept', not os.path.exists(wt.FILE))
with open(wt.FILE, 'w') as f:
    f.write('[1, {"x": 5}]')
config(times=row('Kids', **hours(2, 3)))
tick()
t('a damaged state file starts again', isinstance(json.load(open(wt.FILE)).get('Kids'), dict))
one.hook = None

print('why is it slow?')
fine = {'ap': 'Upstairs', 'signal': -50, 'average': -52, 'band': '5', 'channel': 36, 'better': False, 'knows': '5', 'busy': 20, 'link': 866, 'gen': 6, 'held': '', 'ping': {'lost': 0, 'avg': 3.1, 'max': 8},
        'use': {'total': 4e6, 'mine': 1e6, 'top': [['TV', 3e6]]}, 'line': {'state': 0, 'delay': 9.1, 'loss': 0.0}, 'most': 48e6}
why = lambda **k: wifiwhy.look(dict(fine, **k))
cases = [('nothing', {}, 'Nothing here holds it back', ''), ('a pause', {'held': 'paused by the profile "Kids"'}, 'It is paused', 'shield'), ('the line is down', {'line': {'state': 2}, 'signal': -80}, 'Your Internet line is down', ''),
         ('a line that loses packets', {'line': {'state': 1, 'delay': 30, 'loss': 8.0}}, 'Your Internet line has a problem now', ''), ('far away', {'signal': -80, 'average': -79}, 'Its signal is weak', ''),
         ('further than usual', {'signal': -80, 'average': -55}, 'It is farther from the access point than usual', ''), ('only fair', {'signal': -71}, 'Its signal is only fair', ''),
         ('the slow band', {'band': '2.4', 'better': True, 'channel': 6}, 'It is on the slow band', 'reconnect'), ('a crowded channel', {'busy': 85}, 'Its channel is crowded', 'radios'),
         ('a shaky link', {'ping': {'lost': 30, 'avg': 40, 'max': 300}}, 'Its Wi-Fi link is shaky', 'reconnect'), ('a full line', {'use': {'total': 45e6, 'mine': 2e6, 'top': [['PlayStation', 40e6]]}}, 'Your Internet line is full', ''),
         ('itself', {'use': {'total': 46e6, 'mine': 44e6, 'top': [['Laptop', 44e6]]}}, 'It is not slow: it uses nearly the whole line', ''), ('an old device', {'link': 65, 'gen': 4, 'band': '2.4'}, 'Its Wi-Fi link is slower than your Internet line', '')]
for name, k, want, act in cases:
    r = why(**k)
    t(name, r['headline'].startswith(want) and r['act'] == act and r['tip'].endswith('.') and len(r['checks']) >= 3, r)
t('a full line names who it is', 'PlayStation' in why(use={'total': 45e6, 'mine': 2e6, 'top': [['PlayStation', 40e6]]})['tip'])
r = why(band='2.4', better=True, knows='', channel=6, link=72, most=25e6)
t('a plug that never used 5 GHz is not told to', r['headline'] == 'Nothing here holds it back' and any('can only do 2.4 GHz' in c[1] for c in r['checks']), r)
t('72 Mb/s on a line of 25: not the reason', 'slower' not in why(link=72, most=25e6)['headline'])
t('a phone that does not answer a ping is not a problem', why(ping={'lost': 100, 'avg': 0, 'max': 0})['headline'] == 'Nothing here holds it back')
t('nothing known but the signal', wifiwhy.look({'ap': 'x', 'signal': None, 'band': '5', 'channel': 36})['headline'] == 'Nothing here holds it back')
BSD = '10 packets transmitted, 9 packets received, 10.0% packet loss\nround-trip min/avg/max/stddev = 1.234/5.678/20.100/3.000 ms\n'
t('ping, as FreeBSD writes it', wifiwhy.parse_ping(BSD) == {'lost': 10, 'avg': 5.678, 'max': 20.1} and wifiwhy.parse_ping('10 packets transmitted, 0 packets received, 100.0% packet loss')['lost'] == 100 and wifiwhy.parse_ping('') is None)
with open(TMP + '/ping', 'w') as f:
    f.write('#!/bin/sh\necho "$@" > %s/ping.args\nprintf "%s"\n' % (TMP, BSD.replace('%', '%%').replace('\n', '\\n')))
os.chmod(TMP + '/ping', 0o755)
os.makedirs(TMP + '/profiles', exist_ok=True)
with open(TMP + '/profiles/state.json', 'w') as f:
    json.dump({'devices': {A: {'ips': {'192.168.1.20': time.time()}, 'last': time.time()}}}, f)
config(profiles='<blocked>%s</blocked>' % A)
fresh()
t0 = time.time()
r = run('wifi.py', 'why', A)
t('for a device that is here (%.1f s)' % (time.time() - t0), r.get('ok') and r['headline'] == 'It is blocked' and any('lost' in c[1] for c in r['checks']) and open(TMP + '/ping.args').read().split()[-1] == '192.168.1.20', r)
os.unlink(TMP + '/ping.args')
one.stations[1][2] = '2.4'
fresh()
r = run('wifi.py', 'why', G)
t('a guest: no ping, it is behind the access point', r.get('ok') and not os.path.exists(TMP + '/ping.args'), r)
t('one that is not here', run('wifi.py', 'why', '02:00:00:00:00:77') == {'ok': False, 'error': 'gone'} and 'usage' in run('wifi.py', 'why', 'x; reboot').get('error', ''))

print('lights at night, and the weekly restart')
import wificare as wc                                                    # noqa: E402
at = lambda x: time.mktime(time.strptime(x, '%Y-%m-%d %H:%M'))
t('dark over midnight and by day', [wc.is_dark(['22:00', '07:00'], at('2026-12-21 ' + x)) for x in ('21:59', '22:00', '03:00', '06:59', '07:00')] == [False, True, True, True, False] and
  [wc.is_dark(['09:00', '17:00'], at('2026-12-21 ' + x)) for x in ('08:59', '09:00', '17:00')] == [False, True, False])
t('the last Monday at 5', [wc.last_time([1, '05:00'], at(x)) == at(y) for x, y in (('2026-12-21 05:00', '2026-12-21 05:00'), ('2026-12-21 04:59', '2026-12-14 05:00'), ('2026-12-27 23:00', '2026-12-21 05:00'))] == [True] * 3)
for x in (one, two):
    x.tools.clear()
reboots = lambda x: len([c for c in x.calls if c[0] == 'reboot'])


def care(when):
    fresh()
    res = ap.run(minute=True)
    wc.tick(sh.config_root(), res, at(when))


config()
care('2026-12-20 22:30')
t('nothing without a setting', not one.tools and not two.tools and not os.path.exists(wc.FILE))
one.care = {'dark_from': '22:00', 'dark_to': '07:00', 'restart_day': '1', 'restart_at': '05:00'}
config()
care('2026-12-20 21:58')
t('before its time: nothing', not one.tools, one.tools)
care('2026-12-20 22:00')
care('2026-12-20 22:01')
care('2026-12-20 22:02')
t('dark at 22:00, told once, and only this access point', one.tools == ['dark'] and one.lights is False and not two.tools, (one.tools, two.tools))
one.lights = True
care('2026-12-20 23:00')
t('switched on by hand: stays on', one.tools == ['dark'])
n = reboots(one)
care('2026-12-21 04:59')
t('not before its time', reboots(one) == n)
with open(wifi.JOB_LOCK, 'w') as f:
    import fcntl
    fcntl.flock(f, fcntl.LOCK_EX)
    care('2026-12-21 05:00')
    t('not in the middle of a change', reboots(one) == n)
one.update_now = one.do_update
one.do_update = lambda a: {'v': 1, 'ok': True, 'state': {'run': {'state': 'running'}}}
care('2026-12-21 05:01')
t('not in the middle of an update', reboots(one) == n)
one.do_update = one.update_now
care('2026-12-21 05:02')
care('2026-12-21 05:03')
t('then once', reboots(one) == n + 1 and reboots(two) == 0 + reboots(two), reboots(one) - n)
one.uptime = 60
care('2026-12-21 05:05')
one.uptime = 93784
care('2026-12-21 07:00')
t('light again at 7, if it is dark', one.lights is True and reboots(one) == n + 1)
one.do_reboot_was, one.hook_was = one.do_reboot, one.hook
one.do_reboot = lambda a: {'v': 1, 'error': 'busy'}
care('2026-12-28 05:00')
care('2026-12-28 05:29')
one.do_reboot = one.do_reboot_was
m = reboots(one)
care('2026-12-28 05:31')
care('2026-12-28 09:00')
kinds = [e[1] for e in run('wifilog.py', 'log')['events']]
t('it was busy for half an hour: left out until next week, and that is told', reboots(one) == m and kinds.count('restart-late') == 1 and kinds.count('restart-plan') == 1, (reboots(one) - m, kinds[:6]))
one.uptime = 1200
care('2027-01-04 05:00')
one.uptime = 93784
care('2027-01-04 05:10')
t('it started by itself a moment ago: no need for another', reboots(one) == m)
one.care = {'dark_from': '22:00', 'dark_to': '07:00', 'restart_day': '1', 'restart_at': '10:00'}
config()
care('2027-01-04 10:05')
t('set five minutes after that time: not now, next week', reboots(one) == m)
care('2027-01-11 10:00')
t('…then', reboots(one) == m + 1)
one.tools.clear()
care('2027-01-11 22:00')
t('dark', one.lights is False)
one.care = {}
config()
care('2027-01-11 22:30')
care('2027-01-11 22:31')
t('taken away at night: the lights come back, and nothing is left', one.lights is True and one.tools == ['dark', 'lights'] and not os.path.exists(wc.FILE), one.tools)
one.care = {'dark_from': '22:00', 'dark_to': '07:00'}
config()
one.lights = None
care('2027-01-11 23:00')
t('one that can not switch them (before OpenWrt 25.12): not asked again and again', one.tools == ['dark', 'lights'])
one.lights, one.care = True, {'dark_from': '7', 'dark_to': '07:00', 'restart_day': '8', 'restart_at': '05:00'}
config()
t('damaged settings are none', wc.settings(sh.config_root()) == {})
one.care = {'dark_from': '22:00', 'dark_to': '07:00', 'restart_day': '7', 'restart_at': '05:00'}
config()
t('the page gets them', run('wifi.py', 'status').get('care') == {uid(1): {'dark': ['22:00', '07:00'], 'restart': [7, '05:00']}})
with open(wc.FILE, 'w') as f:
    json.dump({uid(1): {'dark': 5, 'restart': 'x'}, 'y': []}, f)
care('2027-01-12 12:00')
t('a damaged state file does no harm', isinstance(json.load(open(wc.FILE)), dict))
one.care = {}
config()

print('a network that still allows WPA (UniWRT 2.8 tells)')
one.nets.append(dict(net('attic', 'radio0', 'Attic', 'other'), simple=False, old=True))
g = run('wifi.py', 'get')['aps'][uid(1)]
n = [x for x in g['nets'] if x['id'] == 'attic'][0]
t('known as such, and may be changed', n['security'] == 'old' and n['simple'] is True, n)
x = apply({uid(1): {'rev': g['rev'], 'ops': [{'op': 'net', 'id': 'attic', 'security': 'mixed'}]}})
n = [x for x in run('wifi.py', 'get')['aps'][uid(1)]['nets'] if x['id'] == 'attic'][0]
t('changed', x[uid(1)]['state'] == 'kept' and n['security'] == 'mixed', (x, n))

print('roaming help')
import wifiroam as wr                                                    # noqa: E402


def minute(on, ts):
    fresh()
    wr.tick(on, ap.run(minute=True), ts)
    return wr.shown()


asked = lambda x: [a['what'] for m, a in x.calls if m == 'roam']
for x in (one, two):
    x.api = 7
    x.calls.clear()
t('off: nobody is asked', minute(False, 1000) == {} and asked(one) == [] and not os.path.exists(wr.FILE))
s = minute(True, 2000)
names = {r['dev']: r['ssid'] for r in one.air()}
home = sorted(d for d, n in names.items() if n == 'Home')
owns = {d: m for x in (one, two) for d, m, *_ in [(x.host + r[0], r[1]) for r in x.do_roam({'what': 'own'})['own']]}
t('both know each other, the other one first, then the own second band', [len(one.near[d]) for d in home] == [2, 2] and all(one.near[d][0][0] == owns['Garagephy0-ap0'] for d in home) and
  one.near[home[0]][1][0] == owns['Upstairs' + home[1]] and [x[0] for x in two.near['phy0-ap0']] == sorted(owns['Upstairs' + d] for d in home), (one.near, two.near))
t('never itself, and never another network', all(m != owns['Upstairs' + d] for d in one.near for m, _ in one.near[d]) and all(one.near[d] == [] for d, n in names.items() if n not in ('Home',) and n not in {r['ssid'] for r in two.air()}), one.near)
t('the page learns what came of it', s == {uid(1): {'error': '', 'n': 1, 'trans': 1, 'nets': len(names)}, uid(2): {'error': '', 'n': 2, 'trans': 0, 'nets': 1}}, s)
n = len(asked(one))
minute(True, 2060)
t('a minute later: not asked again', len(asked(one)) == n)
minute(True, 2601)
t('every ten minutes, because a restart of the Wi-Fi forgets it', len(asked(one)) == n + 2)
two.radios[0]['channel'] = '1'
minute(True, 2660)
t('another channel: at once', len(asked(one)) == n + 4 and one.near[home[0]][0][1].endswith('01'), one.near[home[0]])
two.api = 6
s = minute(True, 2720)
t('an older UniWRT: said, and not in the lists', s[uid(2)]['error'] == 'old' and [len(one.near[d]) for d in home] == [1, 1] and s[uid(1)]['n'] == 0, (s, one.near))
two.api, two.steered = 7, True
s = minute(True, 2780)
t('usteer runs there: left to it', s[uid(2)]['error'] == 'steered', s)
two.steered = False
odd = wr.mine({'own': [['phy0-ap0', 'ff:ff:ff:ff:ff:ff', 'Home', 'f' * 26, True], ['../x', '02:aa:00:00:00:09', 'Home', '02aa00000009' + '0' * 14, True], ['phy0-ap0', '02:aa:00:00:00:09', 'Home', 'zz' * 13, True], 5, ['a'], ['phy0-ap0', '02:aa:00:00:00:09', '', '02' * 13, 1],
                       ['phy1-ap0', '02:AA:00:00:00:09', 'Home', '02aa00000009' + '0' * 14, 1]]})
t('odd answers of an access point go no further', odd == [['phy1-ap0', '02:aa:00:00:00:09', 'Home', '02aa00000009' + '0' * 14, False]] and wr.mine({}) == wr.mine({'own': 'x'}) == [], odd)
two.hook = lambda m, a: {'v': 1, 'error': 'busy'} if m == 'roam' else None
s = minute(True, 3500)
t('one that does not answer: said', s[uid(2)]['error'] == 'it did not answer' and s[uid(1)]['error'] == '', s)
two.hook, two.near = None, {}
s = minute(True, 3560)
t('one that did not answer gets it as soon as it does', s[uid(2)]['error'] == '' and two.near['phy0-ap0'], s)
minute(False, 3620)
t('switched off: the lists are emptied, once', one.near == {} and two.near == {} and asked(one)[-1] == 'off' and not os.path.exists(wr.FILE))
n = len(asked(one))
minute(False, 3680)
t('…', len(asked(one)) == n)
config(opts='<roam>1</roam>')
fresh()
run('accesspoints.py', 'tick')
r = run('wifi.py', 'status')
t('the every-minute job does it, and the page shows it', r['options']['roam'] is True and r['roam'][uid(1)]['n'] == 1, r.get('roam'))
config()

t('no crash on the way', not [x for x in SAID if 'Traceback' in x], [x for x in SAID if 'Traceback' in x][:1])
t('no password in what the tools say', not [x for x in SAID if SECRET in x])
print('%d passed, %d failed' % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
