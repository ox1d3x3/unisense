#!/usr/bin/env python3
"""UniSense Activity (scripts/unisense/activity.py): what the other jobs keep, put in order. Real stores are
written by the real code (Internet samples, the Wi-Fi history, profiles, Shield, updates), then read back.

    python3 tests/test-activity.py
"""
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True
TMP = tempfile.mkdtemp()
os.environ.update(UNISENSE_DB=TMP, UNISENSE_DB_DIR=TMP, UNISENSE_AP_DIR=TMP + '/ap', UNISENSE_CONFIG_XML=TMP + '/config.xml', UNISENSE_CONFIG=TMP + '/config.xml',
                  UNISENSE_PROFILES_DIR=TMP + '/profiles', UNISENSE_PROFILES_STATE=TMP + '/profiles/state.json', UNISENSE_SHIELD_DIR=TMP + '/shield',
                  UNISENSE_DNSMASQ_LEASES=TMP + '/leases')
LIB = Path(__file__).resolve().parents[1] / 'misc/theme-unisense/src/opnsense/scripts/unisense'
sys.path.insert(0, str(LIB))
import accesspoints as ap  # noqa: E402
import activity  # noqa: E402
import internet  # noqa: E402
import profiles  # noqa: E402
import shield as sh  # noqa: E402
import wifilog  # noqa: E402

PASS = FAIL = 0
NOW = int(time.time())
H, D = 3600, 86400
U1, U2 = '11111111-1111-4111-8111-111111111111', '22222222-2222-4222-8222-222222222222'
MAC = 'aa:bb:cc:00:00:01'


def t(name, cond, detail=''):
    global PASS, FAIL
    PASS, FAIL = PASS + bool(cond), FAIL + (not cond)
    print('  ok  ' if cond else '  FAIL', name, '' if cond else detail)


def config(aps, extra=''):
    Path(TMP, 'config.xml').write_text('<?xml version="1.0"?><opnsense><interfaces><lan><if>igc1</if></lan></interfaces><OPNsense><unisense>'
                                       '<networkmap><devices><device><mac>%s</mac><name>Sam&apos;s TV &amp; &lt;b&gt;</name></device></devices></networkmap><accesspoints><aps>%s</aps></accesspoints>'
                                       '<profiles>%s</profiles></unisense></OPNsense></opnsense>' % (MAC, ''.join(
                                           '<ap uuid="%s"><name>%s</name><url>https://192.0.2.1/ubus</url><secret>x</secret></ap>' % a for a in aps), extra))


def kinds(r, *k):
    return [e for e in r['events'] if e['kind'] in k]


print('nothing there yet')
config([])
r = activity.collect(7, NOW)
t('an empty firewall: no events, the Internet and the firewall itself', r['ok'] and r['events'] == [] and [x['kind'] for x in r['lanes']] == ['internet', 'firewall'] and not r['missing'], r)
t('nothing is made by looking', set(os.listdir(TMP)) <= {'config.xml', 'hostnames.json'}, os.listdir(TMP))

print('outages and restarts of the firewall')
UP = {'status': 'none', 'loss': '0.0 %', 'delay': '8 ms', 'stddev': '1 ms'}
DOWN = {'status': 'down', 'loss': '100.0 %', 'delay': '~', 'stddev': '~'}
start, boot, d = NOW - 30 * H, NOW - 60 * D, {}
off = {NOW - 20 * H + i * 60 for i in range(5)}
for ts in range(start, NOW + 1, 60):
    if NOW - 10 * H < ts <= NOW - 10 * H + 180:          # switched off: no samples, then a new start
        boot = NOW - 10 * H + 150
        continue
    d = internet.add_sample(d, ts, 'igc0', (1, 1), DOWN if any(abs(ts - x) < 30 for x in off) else UP, {}, 5, boot=boot)
internet.save(d)
r = activity.collect(7, NOW)
i = kinds(r, 'internet')
t('an outage of five minutes is one event, with its end', len(i) == 1 and i[0]['t'] == NOW - 20 * H - 60 and i[0]['end'] == NOW - 20 * H + 240, i)
b = kinds(r, 'boot')
t('a restart, and how long the firewall was off', len(b) == 1 and b[0]['t'] == NOW - 10 * H + 150 and b[0]['off'] == 150, b)
lane = r['lanes'][0]
t('its share of the time since it is watched', lane['since'] == start and lane['up'] == round(100 * (1 - 300 / (30 * H)), 2) and lane['down'] == 0, lane)
t('kept when the samples of that day are gone', len(d['m']) < 1500 and d['outs'][0][0] == NOW - 20 * H - 60)
gone = json.loads(json.dumps(d))
for ts in (NOW + 60, NOW + 120, NOW + 180):
    gone = internet.add_sample(gone, ts, '', None, None, {}, 5, boot=boot)
internet.save(gone)
x = activity.collect(1, NOW + 200)
t('still down: no end yet, and the page can say so', kinds(x, 'internet')[0]['end'] == 0 and x['lanes'][0]['down'] == NOW, (kinds(x, 'internet'), x['lanes'][0]))
old = {'m': d['m'][-200:], 'prev': d['prev']}
old['m'][50] = old['m'][50][:5] + [2] + old['m'][50][6:]
internet.save(old)
t('a store from before this version: its last day is read', len(kinds(activity.collect(7, NOW), 'internet')) == 1)
up = internet.add_sample(json.loads(json.dumps(old)), NOW + 60, 'igc0', (1, 1), UP, {}, 5, boot=boot)
t('and taken over at the next sample', len(up['outs']) == 1 and up['outs_since'] == old['m'][0][0], up.get('outs'))
bad = dict(d, outs=[[5], 'x', [NOW - 100, 'y'], None], boots='no')
t('damaged entries stop neither the sampler nor the page', internet.add_sample(json.loads(json.dumps(bad)), NOW + 60, 'igc0', (1, 1), UP, {}, 5, boot=boot)['boots'] == [])
internet.save(bad)
t('  (the page)', activity.collect(7, NOW)['missing'] == [])
t('no program is started for the boot time', abs(internet.booted(time.time()) - (time.time() - float(open('/proc/uptime').read().split()[0]))) < 5)
internet.save(d)

print('access points')
config([(U1, 'Up &amp; stairs'), (U2, 'Shed')])


def put(ts, kind, who=U1, a='', mac=''):
    wifilog.fresh(lambda con: wifilog.add_event(con, ts, kind, mac, who, a))


put(NOW - 5 * D, 'joined', mac=MAC, a='Home')
put(NOW - 4 * D, 'ap-off')                                  # 1.54: told after some minutes, without since when
put(NOW - 4 * D + H, 'ap-on')
put(NOW - 5 * H, 'ap-off', a=str(NOW - 5 * H - 150))
put(NOW - 3 * H, 'ap-on')
put(NOW - 2 * H, 'changed')
put(NOW - 2 * H, 'restart', '33333333-3333-4333-8333-333333333333')     # one that is not connected any more
put(NOW - H, 'ap-off', U2, str(NOW - H - 150))
wifilog.fresh(lambda con: con.execute('INSERT INTO radio VALUES (?, ?, ?, 1, 1, 1)', (U1, '5', NOW - 6 * D)))
os.makedirs(TMP + '/ap', exist_ok=True)
ap.save(dict(ap.load(), aps={U1: {'error': '', 'ok_at': NOW}, U2: {'error': 'no answer (timed out)', 'down': NOW - H - 150, 'told': True, 'ok_at': NOW - D}}, t=NOW))
r = activity.collect(7, NOW)
a = kinds(r, 'ap')
t('away and back is one event with a start and an end', [(e['name'], e['t'], e['end']) for e in a] == [
    ('Shed', NOW - H - 150, 0), ('Up & stairs', NOW - 5 * H - 150, NOW - 3 * H), ('Up & stairs', NOW - 4 * D - 150, NOW - 4 * D + H)], a)
lanes = {x['name']: x for x in r['lanes'] if x['kind'] == 'ap'}
t('one that is away now', lanes['Shed']['down'] == NOW - H - 150 and lanes['Up & stairs']['down'] == 0, lanes)
t('watched since its first history', lanes['Up & stairs']['since'] == NOW - 6 * D, lanes['Up & stairs'])
t('changes made from here; not the comings and goings of phones, nor a removed access point', [e['what'] for e in kinds(r, 'wifi')] == ['changed'], kinds(r, 'wifi'))
t('one day back: only what touches that day', len(kinds(activity.collect(1, NOW), 'ap')) == 2)

print('the page does not wait for an access point that is away')
asked = []
real = ap.ask_all
ap.ask_all = lambda ask, *x, **kw: asked.append([z['id'] for z in ask])
aps = ap.settings(sh.config_root())


def state(down1, down2, age):
    ap.save(dict(ap.load(), t=time.time() - age, aps={z['id']: dict({'ident': ap.ident(z), 'ok_at': NOW - D}, **({'error': 'no answer (timed out)', 'down': time.time() - w} if w else {'error': ''}))
                                                         for z, w in zip(aps, (down1, down2))}))


def looks(**kw):
    del asked[:]
    ap.run(**kw)
    return [x for y in asked for x in y]


state(0, 600, 30)
t('one is away: a page asks only the other', looks() == [U1], asked)
state(600, 600, 30)
t('all are away: nobody is asked, the answer is what is known', looks() == [] and [z['ok'] for z in ap.run()['aps']] == [False, False], asked)
import fcntl  # noqa: E402
with open(TMP + '/ap/lock', 'w') as lk:
    fcntl.flock(lk, fcntl.LOCK_EX)
    t0 = time.time()
    ap.run()
    t('and it does not wait for the every-minute run either', time.time() - t0 < 0.5, time.time() - t0)
state(600, 600, 30)
t('the every-minute run and a press on "look again" ask all', looks(minute=True) == [U1, U2] and looks(force=True) == [U1, U2])
state(600, 600, 300)
t('the every-minute run has stopped: the page asks itself', looks() == [U1, U2], asked)
state(0, 60, 30)
t('away for a moment only: asked as always', looks() == [U1, U2], asked)
ap.ask_all = real

print('devices, Shield, requests, updates')
os.makedirs(TMP + '/profiles', exist_ok=True)
profiles.save_state({'learned': NOW - 6 * D, 'known': {MAC: NOW - 6 * D + 60, 'aa:bb:cc:00:00:02': NOW - 2 * D, 'aa:bb:cc:00:00:03': NOW - 20 * D},
                     'devices': {MAC: {'ips': {'192.168.1.5': NOW}}, 'aa:bb:cc:00:00:02': {'ips': {'fd00::2': NOW, '192.168.1.6': NOW}}}})
os.makedirs(sh.SHIELD_DIR, exist_ok=True)
today = time.strftime('%Y-%m-%d', time.localtime(NOW))
Path(sh.STATE_FILE).write_text(json.dumps({'days': {today: {'country-in': 5, 'ext-in': 2, 'threat-out': 1, '_bad': 9}, '2020-01-01': {'country-in': 5}}, 'events': [
    {'ts': NOW - H, 'kind': 'alert', 'device': '192.168.1.5', 'remote': '192.0.2.9', 'org': 'EXAMPLE', 'cc': 'NL', 'source': 'Feodo'},
    {'ts': NOW - 2 * H, 'kind': 'list-error', 'name': 'CINS'}, 'junk', {'kind': 'alert'}]}))
Path(sh.REQUESTS_FILE).write_text(json.dumps([{'id': 'x', 'ip': '192.168.1.5', 'name': 'Sam', 'site': 'blocked.example', 'reason': 'private words', 't': NOW - H, 'status': 'pending', 'until': 0}]))
Path(TMP, 'update.json').write_text(json.dumps({'last': {'version': '1.55.0', 'from': '1.54.1', 't': NOW - H, 'ok': True, 'error': None, 'done': NOW - H}}))
r = activity.collect(7, NOW)
n = kinds(r, 'new')
t('a new device; not those of the first day', [e['mac'] for e in n] == ['aa:bb:cc:00:00:02'] and n[0]['ip'] == '192.168.1.6', n)
t('an alert has the device\'s name', kinds(r, 'alert')[0]['name'] == "Sam's TV & <b> (192.168.1.5)", kinds(r, 'alert'))
t('blocked from the Internet, by day', r['blocked'] == {today: 7}, r['blocked'])
t('a request never says which site or why', kinds(r, 'request')[0]['name'] == 'Sam' and 'blocked.example' not in json.dumps(r) and 'private words' not in json.dumps(r))
t('the last update, from a version that kept only one', [e['version'] for e in kinds(r, 'update')] == ['1.55.0'])
t('no secrets of the access points', '"x"' not in json.dumps(r) and 'secret' not in json.dumps(r))
t('newest first', [e['t'] for e in r['events']] == sorted((e['t'] for e in r['events']), reverse=True))

print('messages')
sent = []
profiles.send = lambda cfg, title, body: sent.append(body) or {'ntfy': 'ok'}
cfg = dict(profiles.settings(), ntfy_url='https://ntfy.example/x')
for ts, line in ((NOW, 'Shed has not answered'), (NOW + 60, 'Shed is back'), (NOW + 360, None)):
    st = profiles.load_state()
    if line:
        profiles.queue(st, 'wifi', [line])
        profiles.queue(st, 'devices', [line])
    profiles.save_state(st)
    profiles.flush_queue(cfg, ts)
t('"is back" comes within minutes; other kinds stay at one message an hour', sent == ['Shed has not answered', 'Shed has not answered', 'Shed is back'], sent)

print('damaged stores')
for f in ('internet.json', 'update.json', 'profiles/state.json', 'shield/state.json', 'shield/requests.json', 'ap/state.json', 'ap/wifi.db'):
    p = Path(TMP, f) if not f.startswith('shield/') else Path(sh.SHIELD_DIR, f[7:])
    keep = p.read_bytes()
    for rubbish in (b'', b'[1,2', b'[]', b'{"events": 5, "known": [], "days": [], "last": 3, "history": 7, "m": 3, "outs": {}, "aps": 1}', b'null'):
        p.write_bytes(rubbish)
        try:
            ok = activity.collect(7, NOW)['ok']
        except Exception as e:                  # noqa: BLE001
            ok = '%s: %r' % (rubbish, e)
        if ok is not True:
            break
    t(f + ' may be damaged', ok is True, ok)
    p.write_bytes(keep)

print('one device')
import trafficmap as tm  # noqa: E402
hour = NOW // 3600 * 3600
stored = tm.load_devices()
keep = Path(tm.DEVICES_FILE).read_bytes() if Path(tm.DEVICES_FILE).exists() else None
Path(tm.DEVICES_FILE).parent.mkdir(parents=True, exist_ok=True)
Path(tm.DEVICES_FILE).write_text(json.dumps({'since': 1, 'm': {MAC: {'h': [[hour - 30 * H, 9, 9], [hour - 2 * H, 500, 40], [hour, 7, 1]], 't': [516, 50]}}}))
wifilog.fresh(lambda con: (con.executemany('INSERT OR REPLACE INTO sample VALUES (?, ?, ?, ?, ?, ?, ?)', [(MAC, hour + k * 60, U1, '5', -60 - k, 1, 1) for k in range(3)]),
                           wifilog.add_event(con, NOW - 50, 'moved', MAC, U1, U2, '5'), wifilog.add_event(con, NOW - 40, 'left', 'aa:bb:cc:00:00:99', U1, 'Home', '5')))
r = activity.device(MAC, NOW)
t('its data, hour by hour, and nothing older', len(r['data']) == 24 and r['data'][21][1:] == [500, 40] and r['data'][23][1:] == [7, 1] and sum(x[1] for x in r['data']) == 507, r['data'])
t('its signal: average and weakest', [x for x in r['signal'] if x] == [[-61, -62]] and len(r['signal']) == 48, r['signal'])
t('its own moves only, with the names of the access points', r['events'][0]['kind'] == 'moved' and r['events'][0]['ap'] and U1 not in json.dumps(r) and not any(e['t'] == NOW - 40 for e in r['events']) and not r['missing'], r)
t('no site, no list, no secret', 'blocked.example' not in json.dumps(r) and '"x"' not in json.dumps(r) and all(set(e) <= {'t', 'end', 'kind', 'ap', 'from', 'band'} for e in r['events']), r['events'][:5])
t('a device nobody knows', activity.device('aa:bb:cc:00:00:77', NOW)['events'] == [] and activity.device('aa:bb:cc:00:00:77', NOW)['data'] == [])
x = subprocess.run([sys.executable, str(LIB / 'activity.py'), 'device', MAC + ';id'], capture_output=True, text=True)
t('only a MAC address is a device', x.returncode == 2)
Path(tm.DEVICES_FILE).write_bytes(keep) if keep else Path(tm.DEVICES_FILE).unlink()

print('as the page calls it')
for arg, days in (([], 7), (['30'], 30), (['999'], 30), (['0'], 1), (['7; id'], 7)):
    x = subprocess.run([sys.executable, str(LIB / 'activity.py'), 'list'] + arg, capture_output=True, text=True)
    t('list %s' % ' '.join(arg), x.returncode == 0 and json.loads(x.stdout)['days'] == days, x.stderr[-300:])
t0 = time.time()
wifilog.fresh(lambda con: con.executemany('INSERT INTO event (t, kind, mac, ap, a, b) VALUES (?, ?, ?, ?, ?, ?)', [(NOW - k * 100, 'joined', MAC, U1, 'Home', '5') for k in range(19000)]))
t0 = time.time()
activity.collect(30, NOW)
t('a full Wi-Fi history takes no time (%.0f ms)' % ((time.time() - t0) * 1000), time.time() - t0 < 1)

print('%d passed, %d failed' % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
