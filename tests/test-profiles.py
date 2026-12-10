#!/usr/bin/env python3
"""Device profile tests: devices found by MAC in ARP and NDP, addresses kept with
their device, bedtime windows (school nights and weekends, past midnight), pause,
quarantine, the pf table and ended connections, new devices (silent first run),
notifications (ntfy and email, one per kind per hour) and the DNS policy resync.

    python3 tests/test-profiles.py
"""
import datetime
import importlib
import json
import os
import shutil
import socketserver
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense'

PASS = 0
FAIL = 0


def t(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print('  ok   ' + name)
    else:
        FAIL += 1
        print('  FAIL ' + name + (('  -> ' + str(detail)) if detail else ''))


FAKE_PFCTL = r'''#!/usr/bin/env python3
import os, sys
d = os.environ['FAKE_PF_DIR']
a = sys.argv[1:]
open(os.path.join(d, 'calls'), 'a').write(' '.join(a) + '\n')
if a[:1] == ['-t']:
    path = os.path.join(d, 'table-' + a[1])
    if a[3] == 'show':
        if not os.path.exists(path):
            sys.stderr.write('pfctl: Table does not exist.\n'); sys.exit(1)
        sys.stdout.write(''.join('   %s\n' % l.strip() for l in open(path) if l.strip()))
    elif a[3] == 'replace':
        open(path, 'w').write(open(a[5]).read())
'''

FAKE_CMD = r'''#!/bin/sh
cat "$FAKE_PF_DIR/$(basename "$0").out" 2>/dev/null
'''

FAKE_PRIVACY = r'''#!/bin/sh
echo "$@" >> "$FAKE_PF_DIR/privacy-calls"
if [ -f "$FAKE_PF_DIR/privacy-fail" ]; then echo "Privacy settings not valid: test" >&2; exit 1; fi
'''

KID = 'aa:aa:aa:aa:aa:01'
KID2 = 'aa:aa:aa:aa:aa:02'
DAD = 'bb:bb:bb:bb:bb:01'
NEW = 'cc:cc:cc:cc:cc:01'

ARP1 = f"""? (10.10.0.1) at 00:0d:b9:00:00:01 on igc1 permanent [ethernet]
? (10.10.0.50) at {KID} on igc1 expires in 1180 seconds [ethernet]
? (10.10.0.51) at {KID2} on igc1 expires in 900 seconds [ethernet]
? (10.10.0.20) at {DAD} on igc1 expires in 1199 seconds [ethernet]
? (10.10.0.99) at (incomplete) on igc1 expired [ethernet]
? (100.64.12.1) at 00:1e:58:00:00:03 on igc0 expires in 1200 seconds [ethernet]
"""
NDP1 = f"""Neighbor                             Linklayer Address  Netif Expire    1s 5s
fe80::1%igc1                         00:0d:b9:00:00:01   igc1 permanent R
fe80::a:1%igc1                       {KID}   igc1 23h59m58s S
2001:db8::50                         {KID}   igc1 23h59m58s S
2001:db8::1                          00:0d:b9:00:00:01   igc1 permanent R
fe80::21e:58ff:fe00:3%igc0           00:1e:58:00:00:03   igc0 23h59m58s S
2001:db8:ffff::1                     00:1e:58:00:00:03   igc0 23h59m58s R
"""


def config_xml(profiles='', quarantine='', extra='', provider='unbound'):
    return f'''<?xml version="1.0"?>
<opnsense>
  <system><hostname>x1wall</hostname><domain>lan.internal</domain><timezone>Australia/Perth</timezone></system>
  <interfaces>
    <wan><if>igc0</if><ipaddr>dhcp</ipaddr></wan>
    <lan><if>igc1</if><ipaddr>10.10.0.1</ipaddr></lan>
  </interfaces>
  <OPNsense>
    <unisense>
      <privacy><provider>{provider}</provider></privacy>
      <networkmap><devices><device uuid="n1"><mac>{KID.upper()}</mac><name>Kid tablet</name></device></devices></networkmap>
      <profiles>
        <profiles>{profiles}</profiles>
        <quarantine>{quarantine}</quarantine>
        {extra}
      </profiles>
    </unisense>
  </OPNsense>
</opnsense>
'''


def profile(uuid='p1', name='Kids', devices=KID + ',' + KID2, strict=1, bedtime=1, paused=0,
            wd=('21:00', '06:30'), we=('22:30', '08:00')):
    return (f'<profile uuid="{uuid}"><name>{name}</name><devices>{devices}</devices><strict>{strict}</strict>'
            f'<bedtime>{bedtime}</bedtime><wd_from>{wd[0]}</wd_from><wd_to>{wd[1]}</wd_to>'
            f'<we_from>{we[0]}</we_from><we_to>{we[1]}</we_to><paused_until>{paused}</paused_until></profile>')


def local(y, mo, d, h, mi):
    return time.mktime(datetime.datetime(y, mo, d, h, mi).timetuple())


class Ntfy(BaseHTTPRequestHandler):
    got = []

    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0))
        Ntfy.got.append({'path': self.path, 'title': self.headers.get('Title'),
                         'auth': self.headers.get('Authorization'), 'body': self.rfile.read(n).decode()})
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{}')

    def log_message(self, *a):
        pass


class Smtp(socketserver.StreamRequestHandler):
    got = []

    def handle(self):
        w = self.wfile.write
        w(b'220 test\r\n')
        data, in_data, auth = [], False, False
        while True:
            line = self.rfile.readline()
            if not line:
                return
            s = line.decode().rstrip('\r\n')
            if in_data:
                if s == '.':
                    in_data = False
                    Smtp.got.append({'auth': auth, 'data': '\n'.join(data)})
                    data = []
                    w(b'250 ok\r\n')
                else:
                    data.append(s)
                continue
            cmd = s.split(' ')[0].upper()
            if cmd == 'EHLO':
                w(b'250-test\r\n250 AUTH PLAIN LOGIN\r\n')
            elif cmd == 'AUTH':
                auth = True
                w(b'235 ok\r\n')
            elif cmd == 'DATA':
                in_data = True
                w(b'354 go\r\n')
            elif cmd == 'QUIT':
                w(b'221 bye\r\n')
                return
            else:
                w(b'250 ok\r\n')


def main():
    work = Path(tempfile.mkdtemp(prefix='unisense-profiles-'))
    try:
        run(work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print('\n%d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


def run(work):
    os.environ['TZ'] = 'Australia/Perth'
    time.tzset()
    pf = work / 'pf'
    pf.mkdir()
    for name, body in (('pfctl', FAKE_PFCTL), ('arp', FAKE_CMD), ('ndp', FAKE_CMD), ('setup_privacy.php', FAKE_PRIVACY)):
        (work / name).write_text(body)
        (work / name).chmod(0o755)
    (pf / 'arp.out').write_text(ARP1)
    (pf / 'ndp.out').write_text(NDP1)
    cfg_path = work / 'config.xml'
    os.environ.update(FAKE_PF_DIR=str(pf), UNISENSE_PFCTL=str(work / 'pfctl'), UNISENSE_ARP=str(work / 'arp'),
                      UNISENSE_NDP=str(work / 'ndp'), UNISENSE_PRIVACY_PHP=str(work / 'setup_privacy.php'),
                      UNISENSE_CONFIG_XML=str(cfg_path), UNISENSE_DB_DIR=str(work / 'db'),
                      UNISENSE_CURL=str(work / 'no-curl'), UNISENSE_BLOCKPAGE_WWW=str(work / 'www'))
    sys.path.insert(0, str(SCRIPTS))
    import trafficmap
    import shield
    import profiles as P
    importlib.reload(trafficmap)
    importlib.reload(shield)
    importlib.reload(P)

    def calls():
        p = pf / 'calls'
        return p.read_text().splitlines() if p.exists() else []

    def table():
        p = pf / 'table-unisense_paused'
        return sorted(x.strip() for x in p.read_text().splitlines() if x.strip()) if p.exists() else []

    def privacy_calls():
        p = pf / 'privacy-calls'
        return p.read_text().splitlines() if p.exists() else []

    def state():
        return json.loads((work / 'db/profiles/state.json').read_text())

    def tick(ts, xml):
        cfg_path.write_text(xml)
        return P.tick(ts=ts)

    print('neighbours')
    cfg_path.write_text(config_xml(profile()))
    n = P.neighbours()
    t('ARP and NDP are merged by MAC', n.get(KID) == {'10.10.0.50', '2001:db8::50'}, n.get(KID))
    t('the firewall itself (permanent) is left out', '00:0d:b9:00:00:01' not in n, n)
    t('only your own networks: the ISP side (WAN) is left out', '00:1e:58:00:00:03' not in n, n)
    t('inside interfaces from the config', P.inside_interfaces() == {'igc1'}, P.inside_interfaces())
    t('no interfaces known: nothing is left out', '00:1e:58:00:00:03' in P.neighbours(inside=set()))
    t('link-local and incomplete entries are left out', all('fe80' not in i for s in n.values() for i in s) and
      not any('10.10.0.99' in s for s in n.values()))

    print('bedtime')
    cfg_path.write_text(config_xml(profile()))
    p = P.settings()['profiles'][0]
    t('profile read from the config', p['name'] == 'Kids' and p['devices'] == [KID, KID2] and p['strict'], p)
    # 2026-12-07 is a Monday
    t('Monday 21:30: school-night bedtime', P.in_bedtime(p, local(2026, 12, 7, 21, 30)))
    t('Monday 20:59: not yet', not P.in_bedtime(p, local(2026, 12, 7, 20, 59)))
    t('Tuesday 06:00: still last night\'s bedtime', P.in_bedtime(p, local(2026, 12, 8, 6, 0)))
    t('Tuesday 06:30: morning, online', not P.in_bedtime(p, local(2026, 12, 8, 6, 30)))
    t('Friday 21:30: weekend times, not yet', not P.in_bedtime(p, local(2026, 12, 11, 21, 30)))
    t('Friday 22:45: weekend bedtime', P.in_bedtime(p, local(2026, 12, 11, 22, 45)))
    t('Saturday 07:30: Friday night runs to 08:00', P.in_bedtime(p, local(2026, 12, 12, 7, 30)))
    t('Sunday 21:15: a school night again', P.in_bedtime(p, local(2026, 12, 13, 21, 15)))
    t('Sunday 06:45 after Saturday night: still bedtime', P.in_bedtime(p, local(2026, 12, 13, 6, 45)))
    t('Monday 07:00 after Sunday (school night ends 06:30): online', not P.in_bedtime(p, local(2026, 12, 14, 7, 0)))
    q = dict(p, wd=(13 * 60, 15 * 60))
    t('a daytime window works too', P.in_bedtime(q, local(2026, 12, 7, 14, 0)) and not P.in_bedtime(q, local(2026, 12, 7, 15, 0)))
    q = dict(p, wd=(600, 600))
    t('the same start and end: never', not P.in_bedtime(q, local(2026, 12, 7, 10, 0)))
    T0 = local(2026, 12, 7, 15, 0)     # Monday afternoon
    t('pause until resumed', P.profile_state(dict(p, paused_until=-1), T0) == ('paused', -1))
    t('pause for an hour, then on', P.profile_state(dict(p, paused_until=int(T0) + 60), T0)[0] == 'paused' and
      P.profile_state(dict(p, paused_until=int(T0) - 1), T0)[0] == 'on')

    print('first tick')
    xml = config_xml(profile(bedtime=1, strict=1))
    tick(T0, xml)
    st = state()
    t('first run learns the devices without alerting; Network Map names are known too',
      st['learned'] and not st.get('new') and len(st['known']) == 3, st.get('new'))
    t('nothing paused in the afternoon: no table written', table() == [] and not any(c.startswith('-k') for c in calls()))
    t('strict profile: DNS policy resynced', privacy_calls() == ['sync apply'], privacy_calls())
    t('state keeps the profile addresses', st['strict'] == {'p1': {'name': 'Kids', 'ips': ['10.10.0.50', '10.10.0.51', '2001:db8::50']}}, st['strict'])
    tick(T0 + 60, xml)
    t('no change: no resync', privacy_calls() == ['sync apply'])
    (pf / 'privacy-fail').write_text('1')
    renamed = config_xml(profile(name='Little ones', bedtime=1, strict=1))
    tick(T0 + 120, renamed)
    t('a rename updates the policy (its description)', len(privacy_calls()) == 2)
    t('a failed update is not recorded as done', state()['strict']['p1']['name'] == 'Kids' and state().get('strict_failed'))
    tick(T0 + 180, renamed)
    t('…and not retried every minute', len(privacy_calls()) == 2)
    (pf / 'privacy-fail').unlink()
    tick(T0 + 120 + P.RETRY, renamed)
    t('…but after a while, and then recorded', len(privacy_calls()) == 3 and state()['strict']['p1']['name'] == 'Little ones'
      and 'strict_failed' not in state())
    (pf / 'privacy-calls').write_text('sync apply\n')

    print('bedtime and pause')
    night = local(2026, 12, 7, 21, 5)
    tick(night, xml)
    t('bedtime: the kids\' addresses are in the table', table() == ['10.10.0.50', '10.10.0.51', '2001:db8::50'], table())
    t('their open connections are ended', {'-k 10.10.0.50', '-k 10.10.0.51', '-k 2001:db8::50'} <= set(calls()))
    t('the parent device is not touched', '10.10.0.20' not in table() and '-k 10.10.0.20' not in calls())
    n_calls = len(calls())
    tick(night + 60, xml)
    t('next minute: no new kills, no new replace', not [c for c in calls()[n_calls:] if c.startswith('-k') or 'replace' in c])
    (pf / 'table-unisense_paused').write_text('')       # pf after a reboot
    tick(night + 120, xml)
    t('table refilled after a reboot', table() == ['10.10.0.50', '10.10.0.51', '2001:db8::50'], table())
    morning = local(2026, 12, 8, 6, 31)
    tick(morning, xml)
    t('morning: the table is empty again', table() == [], table())
    tick(morning + 60, config_xml(profile(bedtime=0, paused=-1)))
    t('paused until resumed', table() == ['10.10.0.50', '10.10.0.51', '2001:db8::50'])
    tick(morning + 120, config_xml(profile(bedtime=0, paused=0)))
    t('resumed', table() == [])

    print('the first day learns quietly')
    (pf / 'arp.out').write_text(ARP1 + '? (10.10.0.90) at cc:cc:cc:cc:cc:09 on igc1 expires in 1200 seconds [ethernet]\n')
    tick(morning + 90, config_xml(profile(bedtime=0)))
    t('a device that was asleep at the first run is learned, not alerted', not state().get('new') and
      'cc:cc:cc:cc:cc:09' in state()['known'])
    (pf / 'arp.out').write_text(ARP1)

    print('addresses follow the device')
    (pf / 'arp.out').write_text(ARP1.replace('10.10.0.51', '10.10.0.77'))
    (pf / 'ndp.out').write_text('Neighbor Linklayer Netif Expire S\n')
    before = len(privacy_calls())
    tick(morning + 180, config_xml(profile(bedtime=0, paused=-1)))
    t('a new address joins the device; the old one stays for a day', table() == ['10.10.0.50', '10.10.0.51', '10.10.0.77', '2001:db8::50'], table())
    t('the strict policy is resynced for the new address', len(privacy_calls()) == before + 1)
    (pf / 'arp.out').write_text(ARP1.replace('10.10.0.51', '10.10.0.78'))
    tick(morning + 240, config_xml(profile(bedtime=0, paused=-1)))
    t('another new address a minute later waits (no reload storm)', len(privacy_calls()) == before + 1)
    tick(morning + 180 + P.SETTLE, config_xml(profile(bedtime=0, paused=-1)))
    t('…and is applied a few minutes on', len(privacy_calls()) == before + 2)
    (pf / 'arp.out').write_text(ARP1.replace('10.10.0.51', '10.10.0.77'))
    tick(morning + 180 + 86401, config_xml(profile(bedtime=0, paused=-1)))
    t('after a day unseen, an old address is dropped', '10.10.0.51' not in table() and '2001:db8::50' not in table(), table())
    (pf / 'arp.out').write_text(ARP1.replace('10.10.0.20', '10.10.0.77').replace('10.10.0.51', '10.10.0.52'))
    tick(morning + 180 + 86461, config_xml(profile(bedtime=0, paused=-1)))
    t('an address taken by another device leaves the old one', '10.10.0.77' not in table(), table())
    t('the new owner has it', '10.10.0.77' in state()['devices'][DAD]['ips'])

    print('quarantine and new devices')
    T1 = morning + 2 * 86400
    (pf / 'arp.out').write_text(ARP1 + f'? (10.10.0.66) at {NEW} on igc1 expires in 1200 seconds [ethernet]\n')
    xml = config_xml(profile(bedtime=0))
    tick(T1, xml)
    st = state()
    t('a new device is listed', [x['mac'] for x in st['new']] == [NEW] and st['new'][0]['ips'] == ['10.10.0.66'], st.get('new'))
    tick(T1 + 60, xml)
    t('listed once', len(state()['new']) == 1)
    tick(T1 + 120, config_xml(profile(bedtime=0), quarantine=NEW))
    t('quarantine: in the table', table() == ['10.10.0.66'], table())
    P.cmd_ack(NEW)
    t('ack takes it off the list', state()['new'] == [])
    P.cmd_ack('all')
    t('ack all', state()['new'] == [])
    t('ack refuses junk', P.cmd_ack('../x') == 0 and state()['new'] == [])
    (pf / 'arp.out').write_text(ARP1 + '? (10.10.0.67) at cc:cc:cc:cc:cc:02 on igc1 expires in 1200 seconds [ethernet]\n')
    tick(T1 + 180, config_xml(profile(bedtime=0), extra='<newdevices>0</newdevices>'))
    t('watching off: learned silently', state()['new'] == [] and 'cc:cc:cc:cc:cc:02' in state()['known'])

    print('blocked completely (Network Map)')
    n_calls = len(calls())
    tick(T1 + 200, config_xml(profile(bedtime=0), extra=f'<blocked>{DAD}</blocked>'))
    bt = pf / 'table-unisense_blocked'
    t('blocked: its addresses in unisense_blocked', bt.exists() and sorted(x.strip() for x in bt.read_text().split()) ==
      sorted(state()['devices'][DAD]['ips']), bt.read_text() if bt.exists() else None)
    new_calls = calls()[n_calls:]
    ip = sorted(state()['devices'][DAD]['ips'])[0]
    t('connections from it and to it are ended', '-k ' + ip in new_calls and '-k 0.0.0.0/0 -k ' + ip in new_calls, new_calls)
    t('a blocked device is not paused (its own table)', not set(state()['devices'][DAD]['ips']) & set(table()))
    import io
    import contextlib
    cfg_path.write_text(config_xml(profile(bedtime=0)))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        P.cmd_tables()
    t('allow: the tables command empties it at once', json.loads(buf.getvalue()) == {'ok': True, 'blocked': []} and
      bt.read_text().strip() == '', buf.getvalue())
    cfg_path.write_text(config_xml(profile(bedtime=0), extra=f'<blocked>{DAD}</blocked>'))
    with contextlib.redirect_stdout(io.StringIO()):
        P.cmd_tables()
    t('block again: at once too', bt.read_text().strip() != '')
    tick(T1 + 220, config_xml(profile(bedtime=0)))

    print('provider off: no strict policies')
    n0 = len(privacy_calls())
    tick(T1 + 240, config_xml(profile(bedtime=0), provider='off'))
    t('strict profiles dropped when Privacy is not Unbound (one resync to remove them)',
      state()['strict'] == {} and len(privacy_calls()) == n0 + 1)

    print('notifications')
    srv = HTTPServer(('127.0.0.1', 0), Ntfy)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    smtp = socketserver.ThreadingTCPServer(('127.0.0.1', 0), Smtp)
    smtp.daemon_threads = True
    threading.Thread(target=smtp.serve_forever, daemon=True).start()
    url = 'http://127.0.0.1:%d/unisense-test' % srv.server_port
    notify = (f'<ntfy_url>{url}</ntfy_url><ntfy_token>tk_abc</ntfy_token><smtp_host>127.0.0.1</smtp_host>'
              f'<smtp_port>{smtp.server_address[1]}</smtp_port><smtp_security>none</smtp_security>'
              '<smtp_user>me</smtp_user><smtp_pass>pw</smtp_pass><smtp_from>fw@example.com</smtp_from>'
              '<smtp_to>me@example.com</smtp_to><ev_alerts>1</ev_alerts><ev_requests>1</ev_requests><ev_devices>1</ev_devices>')
    cfg_path.write_text(config_xml(profile(bedtime=0), extra=notify))
    cfg = P.settings()
    t('channels from the config', sorted(P.channels(cfg)) == ['email', 'ntfy'])
    res = P.send(cfg, 'Hello', 'Body text')
    t('ntfy and email both sent', res == {'ntfy': 'ok', 'email': 'ok'}, res)
    t('ntfy: title, token and body', Ntfy.got and Ntfy.got[-1]['title'] == 'Hello' and Ntfy.got[-1]['auth'] == 'Bearer tk_abc'
      and Ntfy.got[-1]['body'] == 'Body text', Ntfy.got[-1:])
    t('email: logged in, subject has the firewall name', Smtp.got and Smtp.got[-1]['auth'] and
      'Subject: [x1wall.lan.internal] Hello' in Smtp.got[-1]['data'], Smtp.got[-1:])
    bad = dict(cfg, ntfy_url='http://127.0.0.1:1/nothing')
    res = P.send(bad, 'x', 'y')
    t('one failing channel does not stop the other', res['email'] == 'ok' and res['ntfy'] != 'ok', res)

    Ntfy.got.clear()
    Smtp.got.clear()
    T2 = T1 + 3600
    sdir = work / 'db/shield'
    sdir.mkdir(parents=True, exist_ok=True)
    (sdir / 'state.json').write_text(json.dumps({'alerts': [
        {'device': '10.10.0.50', 'remote': '50.16.16.211', 'first': int(T2) + 5, 'last': int(T2) + 5, 'org': 'Example Net'},
        {'device': '10.10.0.20', 'remote': '50.16.16.212', 'first': int(T0) - 10, 'last': int(T0) - 10},
    ]}))
    (sdir / 'requests.json').write_text(json.dumps([
        {'id': 'r1', 'ip': '10.10.0.50', 'name': 'Sam', 'site': 'testing blocked website.example', 'reason': 'For homework',
         'status': 'pending', 't': int(T2) + 6},
    ]))
    (pf / 'arp.out').write_text(ARP1 + f'? (10.10.0.68) at {KID.replace("01", "09")} on igc1 expires in 1200 seconds [ethernet]\n')
    xml = config_xml(profile(bedtime=0), extra=notify)
    tick(T2 + 10, xml)
    titles = sorted(g['title'] for g in Ntfy.got)
    t('one message per kind: alert, request, new device', titles == sorted(P.TITLES[k] for k in ('alerts', 'requests', 'devices')), titles)
    body = {g['title']: g['body'] for g in Ntfy.got}
    t('the alert names the device and address', '10.10.0.50 tried to reach 50.16.16.211 (Example Net)' in body.get(P.TITLES['alerts'], ''), body)
    t('old alerts are not sent', '50.16.16.212' not in body.get(P.TITLES['alerts'], ''))
    t('the request has the name and website', 'Sam asks to open testing blocked website.example' in body.get(P.TITLES['requests'], ''))
    t('email sent too', len(Smtp.got) == 3, len(Smtp.got))
    Ntfy.got.clear()
    reqs = json.loads((sdir / 'requests.json').read_text())
    reqs.append({'id': 'r2', 'ip': '10.10.0.51', 'name': 'Alex', 'site': 'example.org', 'reason': 'School project',
                 'status': 'pending', 't': int(T2) + 70})
    reqs.append({'id': 'r3', 'ip': '10.10.0.52', 'name': 'Kim', 'site': 'example.net', 'reason': 'Reading',
                 'status': 'pending', 't': int(T2) + 71})
    (sdir / 'requests.json').write_text(json.dumps(reqs))
    tick(T2 + 80, xml)
    t('within the hour: nothing sent, the requests wait', Ntfy.got == [] and len(state()['queue']['requests']) == 2)
    tick(T2 + 10 + 3600, xml)
    t('after the hour: one message with both', len(Ntfy.got) == 1 and Ntfy.got[0]['title'] == P.TITLES['requests'] + ' (2)'
      and 'Alex' in Ntfy.got[0]['body'] and 'Kim' in Ntfy.got[0]['body'], Ntfy.got)
    t('the queue is empty after sending', state()['queue']['requests'] == [])
    Ntfy.got.clear()
    reqs.append({'id': 'r4', 'ip': '10.10.0.53', 'name': 'Lee', 'site': 'example.com', 'reason': 'x', 'status': 'pending',
                 't': int(T2) + 7300})
    (sdir / 'requests.json').write_text(json.dumps(reqs))
    tick(T2 + 7400, config_xml(profile(bedtime=0), extra=notify.replace('<ev_requests>1', '<ev_requests>0')))
    t('a kind switched off is not sent', Ntfy.got == [])
    st0 = state()
    st0['queue'] = {'devices': ['x joined your network.']}
    st0['sent'] = {}
    (work / 'db/profiles/state.json').write_text(json.dumps(st0))
    down = notify.replace(url, 'http://127.0.0.1:1/x').replace(str(smtp.server_address[1]), '1')
    cfg_path.write_text(config_xml(profile(bedtime=0), extra=down))
    P.flush_queue(P.settings(), T2 + 8000)
    t('every channel down: the message waits for the next hour', state()['queue'].get('devices') == ['x joined your network.'],
      state().get('queue'))
    tick(T2 + 9999, config_xml(profile(bedtime=0)))
    t('no channel set up: nothing queued forever', all(not v for v in state()['queue'].values()))

    print('test command')
    cfg_path.write_text(config_xml(profile(bedtime=0)))
    import io
    import contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        P.cmd_test()
    t('test without a channel explains what to do', json.loads(buf.getvalue()) == {'ok': False, 'error': 'Set up ntfy or email first, then save.'})
    cfg_path.write_text(config_xml(profile(bedtime=0), extra=notify))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        P.cmd_test()
    t('test sends to both', json.loads(buf.getvalue()) == {'ok': True, 'results': {'ntfy': 'ok', 'email': 'ok'}}, buf.getvalue())
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        P.cmd_status()
    s = json.loads(buf.getvalue())
    t('status: profiles, devices with names, channels', s['ok'] and s['profiles'][0]['state'] == 'on' and
      s['devices'][KID]['name'] == 'Kid tablet' and s['channels'] == ['email', 'ntfy'], s)
    srv.shutdown()
    smtp.shutdown()


if __name__ == '__main__':
    sys.exit(main())
