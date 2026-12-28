#!/usr/bin/env python3
"""UniSense keep watch (scripts/unisense/watch.py): real runs with a ping and an arp that answer as told.

    python3 tests/test-watch.py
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
BIN = Path(TMP, 'bin')
BIN.mkdir()
UP, ARP = Path(TMP, 'up'), Path(TMP, 'arp')         # the addresses that answer; the ARP table
os.environ.update(UNISENSE_DB=TMP + '/db', UNISENSE_AP_DIR=TMP + '/db/accesspoints', UNISENSE_CONFIG_XML=TMP + '/config.xml', UNISENSE_CONFIG=TMP + '/config.xml',
                  UNISENSE_PROFILES_DIR=TMP + '/profiles', UNISENSE_SHIELD_DIR=TMP + '/shield', UNISENSE_DNSMASQ_LEASES=TMP + '/leases',
                  UNISENSE_ARP=str(BIN / 'arp'), UNISENSE_NDP='/bin/false', UNISENSE_PING=str(BIN / 'ping'), TZ='UTC')
time.tzset()
(BIN / 'arp').write_text('#!/bin/sh\ncat %s\n' % ARP)
(BIN / 'ping').write_text('#!/bin/sh\necho "ping $*" >> %s/asked\nfor i; do :; done\ngrep -qx "$i" %s\n' % (TMP, UP))
for f in BIN.iterdir():
    f.chmod(0o755)
LIB = Path(__file__).resolve().parents[1] / 'misc/theme-unisense/src/opnsense/scripts/unisense'
sys.path.insert(0, str(LIB))
import accesspoints as ap  # noqa: E402
import activity  # noqa: E402
import profiles  # noqa: E402
import watch  # noqa: E402

PASS = FAIL = 0
CAM, NAS, PC = 'aa:bb:cc:00:00:01', 'aa:bb:cc:00:00:02', 'aa:bb:cc:00:00:03'
U1 = '11111111-1111-4111-8111-111111111111'
NOW = 1798430400                                    # 2026-12-28 04:00 UTC


def t(name, cond, detail=''):
    global PASS, FAIL
    PASS, FAIL = PASS + bool(cond), FAIL + (not cond)
    print('  ok  ' if cond else '  FAIL', name, '' if cond else detail)


def config(watched, blocked='', aps=''):
    Path(TMP, 'config.xml').write_text(
        '<?xml version="1.0"?><opnsense><interfaces><lan><if>igc1</if></lan></interfaces><OPNsense><unisense>'
        '<networkmap><devices><device><mac>%s</mac><name>Front door &amp; &lt;b&gt;</name></device></devices></networkmap>'
        '<accesspoints><aps>%s</aps></accesspoints><profiles><watched>%s</watched><blocked>%s</blocked></profiles></unisense></OPNsense></opnsense>'
        % (CAM, aps, ','.join(watched), blocked))


def net(up=(), arp=None):
    """up: addresses that answer a ping; arp: {ip: mac or None (being asked for)}"""
    UP.write_text(''.join(i + '\n' for i in up))
    ARP.write_text(''.join('? (%s) at %s on igc1 %s\n' % (i, m or '(incomplete)', 'expires in 900 seconds [ethernet]' if m else 'expired [ethernet]') for i, m in (arp or {}).items()))


def run(minutes, start):
    """-> (the news of each minute, the time after it)"""
    out = []
    for i in range(minutes):
        out.append(watch.tick(start + 60 * i))
    return out, start + 60 * minutes


def waiting():
    return profiles.load_state().get('queue', {}).get('watch', [])


ALL = {'192.0.2.1': CAM, '192.0.2.2': NAS, '192.0.2.3': PC}
print('a camera that goes away')
config([CAM, NAS])
net(['192.0.2.1', '192.0.2.2'], ALL)
r, now = run(3, NOW)
asked = Path(TMP, 'asked').read_text().split('\n')[:-1]
t('one ping per watched device a minute, nobody else', len(asked) == 6 and not any('192.0.2.3' in a for a in asked) and asked[0].startswith('ping -n -c 1 -t 2 '), asked)
t('everybody is there: no news', r == [[], [], []] and not waiting(), r)
net(['192.0.2.2'], ALL)                             # its ARP entry stays for up to 20 minutes
r, now = run(3, now)
t('two minutes without an answer: nothing yet', r[:2] == [[], []], r)
t('the third: told once', [x[:2] for x in r[2]] == [(CAM, 'off')], r)
t('  since the last time it was there, with its own name', waiting() == ['Front door & <b> (192.0.2.1) is offline since 04:02.'], waiting())
r, now = run(15, now)
net(['192.0.2.2'], {'192.0.2.1': None, '192.0.2.2': NAS})      # FreeBSD forgets it after 20 minutes
q, now = run(17, now)
t('and not again, also when its address is forgotten', not any(r + q) and len(waiting()) == 1, r + q)
net(['192.0.2.1', '192.0.2.2'], ALL)
r, now = run(1, now)
t('back: told, with how long it was away', [x[:2] for x in r[0]] == [(CAM, 'on')] and waiting()[-1] == 'Front door & <b> (192.0.2.1) is back after 36 min.', waiting())
k = watch.load()['devs'][CAM]
t('the outage is kept', k['outs'] == [[NOW + 120, now - 60]], k)

print('another device got its address')
net(['192.0.2.1', '192.0.2.2'], {'192.0.2.1': PC, '192.0.2.2': NAS})
r, now = run(4, now)
t('an answer from somebody else is not from the camera', [x[:2] for y in r for x in y] == [(CAM, 'off')], r)
net(['192.0.2.9', '192.0.2.2'], {'192.0.2.9': CAM, '192.0.2.2': NAS})
r, now = run(1, now)
t('it is found at its new address', [x[:2] for x in r[0]] == [(CAM, 'on')] and watch.load()['devs'][CAM]['ip'] == '192.0.2.9', r)

print('a device that never answers a ping (a PC with its own firewall)')
config([PC])
net([], ALL)
r, now = run(30, now)
t('its entry in the ARP table is enough', not any(r) and watch.load()['devs'][PC]['ok'] == now - 60, r)
t('no longer watched: not kept', set(watch.load()['devs']) == {PC})
net([], {'192.0.2.3': None})
r, now = run(4, now)
t('gone from there: told', [x[:2] for y in r for x in y] == [(PC, 'off')], r)
net([], ALL)
r, now = run(1, now)
t('and back', [x[:2] for x in r[0]] == [(PC, 'on')])

print('a device that used to answer and no longer does')
config([NAS])
net(['192.0.2.2'], ALL)
r, now = run(2, now)
net([], ALL)
r, now = run(40, now)
flat = [(i, x[1]) for i, y in enumerate(r) for x in y]
t('reported; the ARP table is believed again when it must be newer than the last answer', flat == [(2, 'off'), (22, 'on')], flat)

print('nothing to go by')
config(['aa:bb:cc:00:00:99'])
r, now = run(10, now)
t('a device never seen since it is watched: no message', not any(r), r)

print('the firewall was off, or restarts')
config([CAM])
net(['192.0.2.1'], ALL)
r, now = run(2, now)
net([], {'192.0.2.1': None})
now += 3600
r, now = run(2, now)
t('it does not count the hour it was off itself', not any(r), r)
r, now = run(2, now)
t('three minutes from there', [x[:2] for y in r for x in y] == [(CAM, 'off')], r)
t('a clock that went back does not stop it', watch.tick(now - 86400) is not None and watch.load()['t'] == now - 86400)

print('a save starts the minute\'s work too')
Path(TMP, 'asked').write_text('')
net(['192.0.2.1'], ALL)
watch.tick(now)
for s in (3, 9, 25):
    watch.tick(now + s)
t('not asked again within half a minute', len(Path(TMP, 'asked').read_text().split('\n')) == 2)

print('blocked')
now += 60
config([CAM], blocked=CAM)
net([], {'192.0.2.1': None})
Path(TMP, 'asked').write_text('')
r, now = run(10, now)
t('a blocked device is not judged, nor asked', not any(r) and Path(TMP, 'asked').read_text() == '', r)
config([CAM])
r, now = run(2, now)
t('allowed again: counted from there', not any(r), r)

print('on the Wi-Fi')
PHONE = '<ap uuid="%s"><name>Attic</name><url>https://192.0.2.50/ubus</url><secret>x</secret></ap>' % U1


def wifi(at, macs, error=''):
    st = ap.load()
    st['aps'][U1] = {'ok_at': int(at), 'error': error, 'sta': [[m, 'Home', '5', 36, -50, 1, 1, 100] for m in macs], 'info': {}}
    os.makedirs(os.path.dirname(ap.STATE_FILE), exist_ok=True)
    ap.save(st)


watch.FILE and os.path.exists(watch.FILE) and os.unlink(watch.FILE)
config([CAM], aps=PHONE)
net([], ALL)
out = []
for i in range(6):
    wifi(now, [CAM])
    out += watch.tick(now)
    now += 60
t('a sleeping device that is on the Wi-Fi is there', out == [] and watch.load()['devs'][CAM]['by'] == 'wifi', watch.load())
for i in range(3):
    wifi(now, [])
    out += watch.tick(now)
    now += 60
t('it left the Wi-Fi: told at the third minute, whatever ARP remembers', [x[:2] for x in out] == [(CAM, 'off')], out)
wifi(now, [CAM])
watch.tick(now)
out = []
for i in range(8):
    now += 60
    wifi(now - 60 * i - 60, [CAM], 'timeout')
    out += watch.tick(now)
t('the access point does not answer: ARP counts, no false alarm', out == [], out)

print('nothing watched, damaged files, a slow ping')
config([])
watch.tick(now + 60)
t('its file goes, so nothing runs every minute', not os.path.exists(watch.FILE))
started = []
real, subprocess.Popen = subprocess.Popen, lambda cmd, **k: started.append(cmd[1:])
try:
    profiles.aside(profiles.WATCH_PY, 'keep watch')
finally:
    subprocess.Popen = real
t('profiles.py starts it by its name', started == [[str(LIB / 'watch.py'), 'tick']], started)
config([CAM])
for bad in ('{', '[]', '{"t": "x", "devs": {"%s": 5}}' % CAM, '{"t": 5, "devs": []}', '{"t": 5, "devs": {"%s": {"outs": "x", "ok": "y", "proof": [], "ref": 5, "ip": 7}}}' % CAM,
            '{"t": 5, "devs": {"%s": {"outs": [[5], null, ["a", 0], [%d, 0]]}}}' % (CAM, now)):
    Path(watch.FILE).write_text(bad)
    try:
        watch.tick(now + 120)
        ok = activity.collect(7, now + 130)['missing'] == []
    except Exception as e:      # noqa: BLE001
        ok = False
        print(repr(e))
    t('a damaged file: %s' % bad[:44], ok)
os.unlink(watch.FILE)
(BIN / 'ping').write_text('#!/bin/sh\nsleep 1\nexit 1\n')
config(['aa:bb:cc:00:01:%02x' % i for i in range(30)])
net([], {'198.51.100.%d' % i: 'aa:bb:cc:00:01:%02x' % i for i in range(30)})
a = time.time()
watch.tick(now)
t('twenty at most, side by side', time.time() - a < 3.5 and len(watch.load()['devs']) == 20, time.time() - a)
t('no name in what the dev logs would keep', subprocess.run([sys.executable, str(LIB / 'watch.py')], capture_output=True, text=True).returncode == 2)

print('on the Activity page')
config([CAM, NAS, PC], blocked=PC)
Path(watch.FILE).write_text(json.dumps({'t': now, 'devs': {
    CAM: {'since': now - 5 * 86400, 'ok': now - 600, 'ref': now - 600, 'ip': '192.0.2.1', 'outs': [[now - 9000, now - 6000], [now - 600, 0]]},
    NAS: {'since': now - 60}, PC: {'since': now - 9000, 'ok': now}}}))
r = activity.collect(7, now)
ln = {x['id']: x for x in r['lanes'] if x['kind'] == 'device'}
ev = [e for e in r['events'] if e['kind'] == 'gone']
t('a line each', set(ln) == {CAM, NAS, PC} and ln[CAM]['down'] == now - 600 and ln[CAM]['name'] == 'Front door & <b>', ln)
t('not seen yet, and blocked', ln[NAS]['new'] and ln[NAS]['up'] is None and ln[PC]['blocked'], ln)
t('the outages, the one still going on without an end', [(e['t'], e['end']) for e in ev] == [(now - 600, 0), (now - 9000, now - 6000)], ev)

print('%d passed, %d failed' % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
