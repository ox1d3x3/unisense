#!/usr/bin/env python3
"""UniSense's Wi-Fi page backend (wifi.py, wifilog.py, the every-minute part of accesspoints.py) against
access points that speak like UniWRT's helper: reading, changing with confirm or undo, passwords,
channel advice, blocks and bedtimes, cabled devices, history and alerts, and what must never leak.

    python3 tests/test-wifi.py
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True
TMP = tempfile.mkdtemp()
ENV = dict(UNISENSE_AP_DIR=TMP + '/ap', UNISENSE_CONFIG_XML=TMP + '/config.xml', UNISENSE_DB=TMP, UNISENSE_PROFILES_DIR=TMP + '/profiles',
           UNISENSE_PROFILES_STATE=TMP + '/profiles/state.json', UNISENSE_DNSMASQ_LEASES=TMP + '/leases', PYTHONDONTWRITEBYTECODE='1')
os.environ.update(ENV)
ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense'
sys.path[:0] = [str(LIB), str(ROOT / 'tests')]
import accesspoints as ap                                                # noqa: E402
import wifi                                                              # noqa: E402
import wifilog                                                           # noqa: E402
from fakeap import FakeAP, net, radio                                    # noqa: E402

PASS = FAIL = 0
SAID, ARGS = [], []
SECRET = 'planted ' + os.urandom(6).hex()


def t(name, cond, detail=''):
    global PASS, FAIL
    PASS, FAIL = PASS + bool(cond), FAIL + (not cond)
    print('  ok  ' if cond else '  FAIL', name, '' if cond else str(detail)[:700])


def uid(n):
    return '%08x-1111-2222-3333-444444444444' % n


def config(*aps, opts='', profiles='', names=''):
    with open(TMP + '/config.xml', 'w') as f:
        f.write('<opnsense><OPNsense><unisense><accesspoints>%s<aps>%s</aps></accesspoints><networkmap><devices>%s</devices></networkmap><profiles>%s</profiles></unisense></OPNsense></opnsense>'
                % (opts, ''.join(aps), names, profiles))


def run(tool, *args, timeout=120):
    r = subprocess.run([sys.executable, str(LIB / tool), *args], capture_output=True, text=True, timeout=timeout)
    SAID.append(r.stderr)
    return json.loads(r.stdout) if r.stdout.strip() else {'nothing': r.stderr[-500:]}


def page(changes, name='/tmp/unisense-wifi-', mode=0o600):
    path = name + os.urandom(10).hex()[:page.n]                     # PHP's tempnam(): 19 characters since 8.4, 6 before
    page.n = 25 - page.n
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600), 'w') as f:
        json.dump(changes, f)
    os.chmod(path, mode)
    r = run('wifi.py', 'apply', path)
    return r, path


page.n = 19


def change(ops, uuid=None, rev=None, wait=True):
    uuid = uuid or uid(1)
    r, _ = page({'aps': {uuid: {'rev': rev or run('wifi.py', 'get')['aps'][uuid]['rev'], 'ops': ops}}})
    if not r.get('ok') or not wait:
        return r
    return finish()[uuid]


def finish(limit=200):
    end = time.time() + limit
    while time.time() < end:
        j = run('wifi.py', 'check')['job']
        ARGS.append(subprocess.run(['ps', '-ww', '-eo', 'args'], capture_output=True, text=True).stdout)
        if j['done']:
            return j['aps']
        time.sleep(0.4)
    return {}


A, B, C, D = ('aa:bb:cc:00:00:0%d' % i for i in range(1, 5))
one = FakeAP('Upstairs', [radio('radio0', '2.4', 6), radio('radio1', '5', 36)],
             [net('default_radio0', 'radio0', 'Home'), net('default_radio1', 'radio1', 'Home'), net('office', 'radio1', 'Office', 'other', simple=False, on=False)],
             [[A, 'Home', '5', -48, 1200900, 866700], [B, 'Home', '2.4', -79, 72200, 65000]])
two = FakeAP('Garage', [radio('radio0', '2.4', 11)], [net('default_radio0', 'radio0', 'Home', 'wpa2')], [], mac='02:aa:00:00:00:02')
config(one.xml(uid(1), 'Upstairs AP'), two.xml(uid(2)), names='<device uuid="x"><mac>%s</mac><name>Laptop</name></device>' % A)

print('reading')
g = run('wifi.py', 'get')
r1 = g['aps'][uid(1)]
t('both access points', sorted(g['aps']) == [uid(1), uid(2)] and all(x['ok'] for x in g['aps'].values()), g)
t('widths in the kind the radio uses', r1['radios'][1]['widths'] == {'20': 'HE20', '40': 'HE40', '80': 'HE80', '160': 'HE160'}, r1['radios'][1])
t('radar channels are marked', [c['n'] for c in r1['radios'][1]['channels'] if c['dfs']] == [52, 56, 60, 64, 100, 104, 108, 112], r1['radios'][1]['channels'])
t('a password only as "there is one"', r1['nets'][0]['has_key'] is True and 'correct horse' not in json.dumps(g))
s = run('wifi.py', 'status')
t('devices with their names, and the page\'s switches', s['labels'].get(A) == 'Laptop' and s['wifi'][A]['signal'] == -48 and
  s['options'] == {'wifi_block': False, 'history': True, 'roam': False, 'ev_wifi': True, 'channels': []}, s.get('options'))
two.manage = False
two.sessions.clear()


def asked_again():
    st = ap.load()                                                       # not the answer from a moment ago
    st['t'] = 0
    ap.save(st)


asked_again()
t('one that may only be looked at is left out', sorted(run('wifi.py', 'get')['aps']) == [uid(1)])
two.manage = True
two.sessions.clear()
asked_again()
hostile = {'v': 1, 'radios': [5, {'id': ['x'], 'band': {}, 'channel': None, 'power': 'x'}, {'id': 'r', 'band': '5', 'channel': 'x' * 99}], 'nets': 'none', 'lans': [1, 'lan'], 'rev': 7, 'features': []}
two.hook = lambda m, a: hostile if m == 'wifi' else None
g = run('wifi.py', 'get')
t('nonsense from one does not break the page', g['aps'][uid(1)]['ok'] and not g['aps'][uid(2)]['ok'] and g['aps'][uid(2)]['error'] == ap.ODD, g['aps'].get(uid(2)))
two.hook = None

print('changing')
t0 = time.time()
x = change([{'op': 'net', 'id': 'default_radio0', 'ssid': 'Home 2', 'key': SECRET}])
t('kept when everything is back (%.0f s)' % (time.time() - t0), x.get('state') == 'kept' and one.undo is None and one.nets[0]['ssid'] == 'Home 2' and one.nets[0]['key'] == SECRET, x)
one.broken = {149}
before = one.rev()
t0 = time.time()
x = change([{'op': 'radio', 'id': 'radio1', 'channel': 149}])
t('undone when a network does not come back, and which (%.0f s)' % (time.time() - t0), x.get('state') == 'undone' and x['missing'] == ['Home (5 GHz)'] and one.rev() == before and one.undo is None, x)
r5 = lambda ch, w='HE80', on=True: {'id': 'radio1', 'band': '5', 'channel': str(ch), 'width': w, 'on': on}
t('how long 5 GHz may be silent', [wifi.silence(r5(*x)) for x in ((36,), (36, 'HE160'), (52, 'HE20'), (100,), (116,), (149,), ('auto',), (100, 'HE80', False))] == [0, 60, 60, 60, 600, 0, 60, 0],
  [wifi.silence(r5(*x)) for x in ((36,), (36, 'HE160'), (52, 'HE20'), (100,), (116,), (149,), ('auto',), (100, 'HE80', False))])
cfg = {'radios': [{'id': 'radio0', 'band': '2.4', 'channel': '6', 'on': True}, r5(100)], 'nets': [{'id': 'a', 'radio': 'radio0'}, {'id': 'b', 'radio': 'radio1'}]}
t('only what is touched counts', [wifi.patience(cfg, [x]) for x in ({'op': 'net', 'id': 'a'}, {'op': 'net', 'id': 'b'}, {'op': 'radio', 'id': 'radio1', 'channel': 36}, {'op': 'radio', 'id': 'radio1', 'channel': 124},
  {'op': 'add', 'radio': 'radio1'}, {'op': 'net', 'id': 'gone'})] == [75, 135, 75, 675, 135, 75])
one.cac = 85
t0 = time.time()
x = change([{'op': 'radio', 'id': 'radio1', 'channel': 100}])
t('silent for longer than any other change may take: still seen through (%.0f s)' % (time.time() - t0), x.get('state') == 'kept' and time.time() - t0 > 80 and one.undo is None, x)
one.cac = 0
x = change([{'op': 'radio', 'id': 'radio1', 'channel': 36}])
one.cac = 4
one.broken = {36}
time.sleep(1.5)
x = change([{'op': 'net', 'id': 'default_radio0', 'hidden': True}])
t('a network that was already off the air does not undo another change', x.get('state') == 'kept' and x['still'] == ['Home (5 GHz)'] and one.nets[0]['hidden'] is True, x)
one.broken = set()
x = change([{'op': 'net', 'id': 'default_radio0', 'key': 'short'}])
t('refused: the reason, and nothing changed', x == {'state': 'failed', 'error': 'key', 'at': 0} and one.undo is None, x)
x = change([{'op': 'net', 'id': 'default_radio0', 'on': False}], rev='0' * 16)
t('changed on the access point meanwhile', x.get('error') == 'changed', x)
r, _ = page({'aps': {uid(1): {'rev': one.rev(), 'ops': [{'op': 'radio', 'id': 'radio0', 'channel': 1}]}, uid(2): {'rev': two.rev(), 'ops': [{'op': 'net', 'id': 'default_radio0', 'key': 'x'}]}}})
t('a second change while one runs has to wait', page({'aps': {uid(1): {'rev': 'x', 'ops': [{}]}}})[0].get('error') == 'busy')
x = finish()
t('two at once: each has its own result', x[uid(1)]['state'] == 'kept' and x[uid(2)]['state'] == 'failed', x)
r = change([{'op': 'radio', 'id': 'radio0', 'channel': 6}], wait=False)
time.sleep(2.5)
for pid in [x for x in os.listdir('/proc') if x.isdigit()]:              # this test's job only
    try:
        if b'wifi.py\0job' in open('/proc/%s/cmdline' % pid, 'rb').read() and TMP.encode() in open('/proc/%s/environ' % pid, 'rb').read():
            os.kill(int(pid), 9)
    except OSError:
        pass
time.sleep(0.5)
j = run('wifi.py', 'check')['job']
t('the job is killed halfway: the page is told, and the access point still has its undo', j['done'] and j.get('lost') and j['aps'][uid(1)] == {'state': 'undone', 'missing': []} and one.undo is not None, j)
one.back()
time.sleep(1.2)
one.hook = lambda m, a: None
r = change([{'op': 'radio', 'id': 'radio0', 'channel': 6}], wait=False)
time.sleep(2)
one.dead = True
time.sleep(5)
one.dead = False
x = finish()[uid(1)]
t('unreachable for a moment (over the Wi-Fi that restarts): still seen through', x.get('state') == 'kept', x)
config(one.xml(uid(1), 'Upstairs AP'), two.xml(uid(2)), opts='<wifi_block>1</wifi_block>', profiles='<blocked>%s</blocked>' % C)
one.bans = [C]
x = change([{'op': 'radio', 'id': 'radio0', 'channel': 1}])              # (a restart of the Wi-Fi forgets its bans)
end = time.time() + 10
while one.bans != [C] and time.time() < end:
    time.sleep(0.2)
t('right after a change the blocks are sent again', x.get('state') == 'kept' and one.bans == [C], (x, one.bans))
config(one.xml(uid(1), 'Upstairs AP'), two.xml(uid(2)))
one.bans = []

print('the file from the page')
good = {'aps': {uid(1): {'rev': one.rev(), 'ops': [{'op': 'net', 'id': 'default_radio0', 'on': True}]}}}
r, path = page(good, mode=0o644)
t('one that others can read is refused, and gone', r['ok'] is False and not os.path.exists(path), r)
r, path = page(good, name=TMP + '/other-')
t('only the page\'s own files', r['ok'] is False and os.path.exists(path), r)
link = '/tmp/unisense-wifi-' + os.urandom(3).hex()
os.symlink(TMP + '/config.xml', link)
r = run('wifi.py', 'apply', link)
t('never through a link', r['ok'] is False and os.path.exists(TMP + '/config.xml'), r)
os.unlink(link)
for bad in ({}, {'aps': {}}, {'aps': {'x': {'rev': 'a', 'ops': [1]}}}, {'aps': {uid(1): {'rev': 1, 'ops': [1]}}}, {'aps': {uid(1): {'rev': 'a', 'ops': []}}}, {'aps': {uid(9): {'rev': 'a', 'ops': [1]}}}, [], 5):
    r, path = page(bad)
    t('refused: %s' % json.dumps(bad)[:60], r['ok'] is False and not os.path.exists(path), r)

print('one at a time')
t('a password, when asked for', run('wifi.py', 'key', uid(1), 'default_radio0') == {'ok': True, 'key': SECRET})
t('nothing odd reaches it', all(run('wifi.py', *a)['ok'] is False for a in (('key', uid(1), '../x'), ('key', 'x', 'y'), ('key', uid(1)), ('kick', 'ff:ff:ff:ff:ff:ff'), ('reboot', uid(1), 'x'), ('scan', uid(1), 'a b'), ())))
t('reconnect', run('wifi.py', 'kick', A) == {'ok': True} and one.calls[-1] == ('kick', {'mac': A}), one.calls[-1])
t('restart', run('wifi.py', 'reboot', uid(2)) == {'ok': True} and two.calls[-1][0] == 'reboot')
one.scan = [{'ssid': 'Loud', 'channel': 1, 'mhz': 2412, 'signal': -40}, {'ssid': 'Quiet', 'channel': 11, 'mhz': 2462, 'signal': -88}, {'ssid': None, 'channel': 44, 'mhz': 5220, 'signal': -60}]
r = run('wifi.py', 'scan', uid(1), 'radio0')
t('2.4 GHz: 1, 6 and 11, the quietest first', [x[0] for x in r['advice']] == [6, 11, 1] and [f['signal'] for f in r['found']] == [-40, -88], r)
r = run('wifi.py', 'scan', uid(1), 'radio1')
t('5 GHz: by blocks of the width in use, radar channels last', [x[0] for x in r['advice']] == [149, 36, 52, 100] and [x[3] for x in r['advice']] == [False, False, True, True], r)

print('who stays off the Wi-Fi')
now = time.localtime()
m = now.tm_hour * 60 + now.tm_min
clock = lambda x: '%02d:%02d' % (x // 60 % 24, x % 60)
times = lambda a, b: ''.join('<%s>%s</%s>' % (k, clock(m + (a if 'from' in k else b)), k) for k in ('wd_from', 'wd_to', 'we_from', 'we_to'))
kids = lambda off, a, b: '<profiles><profile uuid="%s"><name>Kids</name><devices>%s,ff:ff:ff:ff:ff:ff</devices><bedtime>1</bedtime><wifi_off>%d</wifi_off>%s</profile></profiles>' % (uid(7), B, off, times(a, b))
both = (one.xml(uid(1), 'Upstairs AP'), two.xml(uid(2)))


def tick():
    subprocess.run([sys.executable, str(LIB / 'accesspoints.py'), 'tick'], check=True, stderr=subprocess.DEVNULL)


def blocks():
    return [a['macs'] for m_, a in one.calls if m_ == 'block']


tick()
one.calls.clear()
config(*both, profiles='<blocked>%s</blocked>' % C)
tick()
t('a block alone changes nothing on the Wi-Fi: that has its own switch', blocks() == [], blocks())
config(*both, opts='<wifi_block>1</wifi_block>', profiles='<blocked>%s</blocked><quarantine>%s</quarantine>' % (C, D))
tick()
one.stations.append([C, 'Home', '5', -50, 1, 1])
one.bans = []
tick()
t('a device that is sent away is off the list at once', run('wifi.py', 'status')['wifi'].get(C, {}).get('now') is not True)
one.stations.pop()
one.calls.clear()
tick()
t('switched on: blocked and quarantined devices', blocks() == [[C, D]] and one.bans == [C, D] and two.bans == [C, D], blocks())
config(*both, profiles=kids(1, -5, 30))
tick()
t('a bedtime with "off the Wi-Fi"; never "everyone"', blocks()[-1] == [B], blocks())
config(*both, profiles=kids(0, -5, 30))
tick()
t('a bedtime without it: allowed again', blocks()[-1] == [] and one.bans == [], blocks())
n = len(blocks())
config(*both, profiles=kids(1, 30, 60))
tick()
t('outside the bedtime nothing is sent', len(blocks()) == n, blocks())
two.hook = lambda m_, a: {'v': 1, 'error': 'not-allowed'} if m_ == 'block' else None
config(*both, opts='<wifi_block>1</wifi_block>', profiles='<blocked>%s</blocked>' % C)
tick()
s = run('wifi.py', 'status')
t('one that refuses is named, the other has it', [x['bans_error'] for x in s['aps']] == ['', 'not-allowed'] and one.bans == [C], [x['bans_error'] for x in s['aps']])
two.hook = None
config(*both)
tick()

print('cables')
one.wired = [['02:aa:00:00:00:02', 'lan2'], [C, 'lan2'], [D, 'lan1'], [A, 'lan2'], ['ff:ff:ff:ff:ff:ff', 'lan1'], 'x', [1, 2]]
two.wired = [[C, 'lan1']]
time.sleep(1)
tick()
s = run('wifi.py', 'status')
t('behind the nearest one, and the second behind the first', s['cable'] == {'02:aa:00:00:00:02': {'ap': uid(1), 'port': 'lan2'}, C: {'ap': uid(2), 'port': 'lan1'}, D: {'ap': uid(1), 'port': 'lan1'}}, s['cable'])
one.wired, two.wired = [], None
tick()
t('a quiet one is remembered for a while', D in run('wifi.py', 'status')['cable'])
one.stations.append([D, 'Home 2', '2.4', -60, 1, 1])
tick()
t('not once it is on the Wi-Fi', D not in run('wifi.py', 'status')['cable'])

print('history')
h = run('wifilog.py', 'history', A)
t('a device: signal, speed, place', h['ok'] and h['rows'] and h['rows'][-1][1:] == [uid(1), '5', -48, 1201, 867], h)
ev = run('wifilog.py', 'log')['events']
kinds = [e[1] for e in ev]
t('what happened', kinds.count('changed') == 7 and 'undone' in kinds and 'restart' in kinds and ['joined', D] in [[e[1], e[2]] for e in ev], kinds)
t('nobody "joined" when it was first looked at', not [e for e in ev if e[1] == 'joined' and e[2] in (A, B)], ev)
t('how busy the channels were', run('wifilog.py', 'load')['rows'][0][:2] == [uid(1), '2.4'], run('wifilog.py', 'load'))
m = run('wifilog.py', 'load')
last = [r for r in m['machine'] if r[0] == uid(1)][-1]
t('the access point itself: processor, memory, temperature', last[2:4] == [7, 7] and last[5] == 58 and 0 < last[4] < 100, last)
quiet = {'aps': [{'id': 'x', 'ok': True, 'mem': [0, 0], 'sys': None, 'radios': []}, {'id': 'y', 'ok': True, 'mem': [100, 25], 'sys': None, 'radios': []}, {'id': 'z', 'ok': False, 'mem': [100, 25], 'sys': {'cpu': 3, 'temp': 0}, 'radios': []}]}
t('what one does not say is no zero', [wifilog.machine(a) for a in quiet['aps']] == [(None, None, None), (None, 75, None), (3, 75, None)])
import sqlite3                                                           # noqa: E402
con = sqlite3.connect(wifilog.DB)
old = int(time.time()) // 600 * 600
con.executemany('INSERT OR REPLACE INTO machine VALUES (?, ?, 1, 1, 1)', [('p', old - 8 * 86400), ('p', old - 2 * 86400), ('p', old - 2 * 86400 + 60), ('p', old - 3600 + 60)])
wifilog.prune(con, old)
t('a day by the minute, a week in steps, then gone', [r[0] - old for r in con.execute("SELECT t FROM machine WHERE ap = 'p' ORDER BY t")] == [-2 * 86400, -3600 + 60])
con.execute('DROP TABLE machine')
con.commit()
con.close()
m = run('wifilog.py', 'load')
t('a history from before 1.62 is read, and gets its table with the next minute', m['ok'] and m['rows'] and m['machine'] == [], m['machine'])
tick()
t('... and then it is there', len(run('wifilog.py', 'load')['machine']) == 2, '')
con = sqlite3.connect(wifilog.DB)
con.executescript('PRAGMA user_version = 0; UPDATE sample SET down = 90740, up = 6500')         # as 1.46.0 left it
con.close()
tick()
tick()
h = run('wifilog.py', 'history', A)
t('speeds 1.46.0 wrote a hundred times too high: put right, once', [r[4:] for r in h['rows'][:-1]] == [[907, 65]] * (len(h['rows']) - 1) and h['rows'][-1][4:] in ([907, 65], [1201, 867]), h['rows'])
t('for root only', oct(os.stat(wifilog.DB).st_mode & 0o777) == '0o600')
state = ap.load()
res = {'aps': [{'id': uid(1), 'ok': True, 'radios': []}], 'wifi': {A: {'ap': uid(1), 'ssid': 'Home', 'band': '5', 'signal': -50, 'down': 1, 'up': 1, 'now': True}}}
state['here'], state['here_t'], base = {}, 1, time.time()
step = lambda mins, **kw: wifilog.changes(state, dict(res, **kw), base + mins * 60)
gone = {A: dict(res['wifi'][A], now=False)}
t('joined; a phone that sleeps for two minutes has not left', [e[0] for e in step(0)] == ['joined'] and step(1, wifi=gone) == [] and step(3, wifi=gone) == [] and step(3.5) == [])
t('gone for longer: left, once', [step(5, wifi=gone), [e[0] for e in step(9, wifi=gone)], step(10, wifi=gone)] == [[], ['left'], []])
step(11)
t('another band', [e[0] for e in step(12, wifi={A: dict(res['wifi'][A], band='2.4')})] == ['band'])
t('an access point that is off: its devices have not left', step(20, wifi=gone, aps=[{'id': uid(1), 'ok': False, 'radios': []}]) == [] and step(40, wifi=gone, aps=[{'id': uid(1), 'ok': False, 'radios': []}]) == [])
big = {'aa:%02x:%02x:00:00:01' % (i >> 8, i & 255): dict(res['wifi'][A]) for i in range(1, 120)}
t0 = time.time()
for i in range(0, 8 * 24 * 6):                                           # eight days, every tenth minute
    wifilog.minute(state, dict(res, wifi=big if i % 36 == 0 else {A: big['aa:00:01:00:00:01']}), True, base + i * 600)
con = wifilog.connect()
n, old = con.execute('SELECT count(*), min(t) FROM sample').fetchone()
con.close()
t('a week is kept, no more (%d rows, %.1f s, %d KB)' % (n, time.time() - t0, os.path.getsize(wifilog.DB) // 1024), base + 8 * 86400 - old < 7.1 * 86400)
with open(wifilog.DB, 'wb') as f:
    f.write(b'not a database' * 100)
tick()
t('a damaged file starts again', run('wifilog.py', 'history', A)['rows'] != [], run('wifilog.py', 'history', A))
config(*both, opts='<history>0</history>')
os.unlink(wifilog.DB)
tick()
t('switched off: nothing is written', not os.path.exists(wifilog.DB) or run('wifilog.py', 'history', A)['rows'] == [])

print('an access point that is off')
config(*both, names='<device uuid="x"><mac>02:aa:00:00:00:02</mac><name>Shed</name></device>', profiles='<ntfy_url>http://127.0.0.1:9/x</ntfy_url>')
tick()
queued = lambda: json.load(open(TMP + '/profiles/state.json')).get('queue', {}).get('wifi', []) if os.path.exists(TMP + '/profiles/state.json') else []
two.dead = True
tick()
t('not told at once: it may only restart', queued() == [])
state = ap.load()
state['aps'][uid(2)]['down'] -= 200
ap.save(state)
tick()
tick()
t('told once, by the name on the map', len(queued()) == 1 and queued()[0].startswith('Shed has not answered since '), queued())
two.dead = False
state = ap.load()
state['aps'][uid(2)]['refused_at'] = 0
ap.save(state)
tick()
t('and when it is back', queued()[1:] == ['Shed is back.'], queued())
config(*both, profiles='<ev_wifi>0</ev_wifi>')
two.dead = True
tick()
state = ap.load()
state['aps'][uid(2)]['down'] -= 200
ap.save(state)
tick()
t('switched off: only in the history', len(queued()) == 2)
two.dead = False

print('what must never leak')
t('no password on a command line', not [a for a in ARGS if SECRET in a] and len(ARGS) > 10)
t('nor in what the tools say', not [x for x in SAID if SECRET in x])
left = [os.path.join(p, f) for p, _, fs in os.walk(TMP) for f in fs if SECRET.encode() in open(os.path.join(p, f), 'rb').read()]
t('nor in a file that stays', left == [] and not [f for f in os.listdir('/tmp') if re.match(r'unisense-wifi-', f)], left)
t('no network name in what goes to the dev logs', not [x for x in SAID if 'Home' in x or 'Office' in x], [x for x in SAID if 'Home' in x][:2])
t('no crash on the way', not [x for x in SAID if 'Traceback' in x], [x for x in SAID if 'Traceback' in x][:1])

print('%d passed, %d failed' % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
