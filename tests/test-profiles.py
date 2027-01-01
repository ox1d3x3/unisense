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


def config_xml(profiles='', quarantine='', extra='', provider='unbound', shield='', allow_for='', agh_url=''):
    return f'''<?xml version="1.0"?>
<opnsense>
  <system><hostname>x1wall</hostname><domain>lan.internal</domain><timezone>Australia/Perth</timezone></system>
  <interfaces>
    <wan><if>igc0</if><ipaddr>dhcp</ipaddr></wan>
    <lan><if>igc1</if><ipaddr>10.10.0.1</ipaddr></lan>
  </interfaces>
  <OPNsense>
    <unisense>
      <privacy><provider>{provider}</provider><allow_for>{allow_for}</allow_for><agh_url>{agh_url}</agh_url></privacy>{shield}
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
            wd=('21:00', '06:30'), we=('22:30', '08:00'), services='', svc_hours=0, svc=('21:00', '07:00')):
    return (f'<profile uuid="{uuid}"><name>{name}</name><devices>{devices}</devices><strict>{strict}</strict>'
            f'<bedtime>{bedtime}</bedtime><wd_from>{wd[0]}</wd_from><wd_to>{wd[1]}</wd_to>'
            f'<we_from>{we[0]}</we_from><we_to>{we[1]}</we_to><paused_until>{paused}</paused_until>'
            f'<services>{services}</services><svc_hours>{svc_hours}</svc_hours><svc_from>{svc[0]}</svc_from>'
            f'<svc_to>{svc[1]}</svc_to></profile>')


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
    inside = P.sh.ET.fromstring('<opnsense><interfaces><wan><enable>1</enable><if>pppoe0</if><ipaddr>pppoe</ipaddr></wan><opt1><enable>1</enable><if>igc1_vlan20</if><ipaddr>10.0.20.1</ipaddr>'
                                '<gateway>OPENWRT</gateway></opt1></interfaces><OPNsense><Gateways><gateway_item><name>OPENWRT</name><interface>opt1</interface><gateway>10.0.20.2</gateway></gateway_item>'
                                '</Gateways></OPNsense><staticroutes><route><network>10.50.0.0/24</network><gateway>OPENWRT</gateway></route></staticroutes></opnsense>')
    t('a network with a router of yours on it is still yours (issue 2)', P.inside_interfaces(inside) == {'igc1_vlan20'} and P.sh.wan_devices(inside) == {'pppoe0'}, P.inside_interfaces(inside))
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
    t('state keeps the profile addresses', st['strict'] == {'p1': {'name': 'Kids', 'ips': ['10.10.0.50', '10.10.0.51', '2001:db8::50'], 'strict': True, 'svc': []}}, st['strict'])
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

    print('blocked services per profile, with hours')
    cfg_path.write_text(config_xml(profile(services='tiktok,youtube', svc_hours=1)))
    p = P.settings()['profiles'][0]
    t('services and hours read', p['services'] == ['tiktok', 'youtube'] and p['svc_hours'] and p['svc'] == (21 * 60, 7 * 60), p)
    t('20:59: not yet', P.services_now(p, local(2026, 12, 7, 20, 59)) == [])
    t('21:00: on', P.services_now(p, local(2026, 12, 7, 21, 0)) == ['tiktok', 'youtube'])
    t('06:59 next morning: still on', P.services_now(p, local(2026, 12, 8, 6, 59)) == ['tiktok', 'youtube'])
    t('07:00: off', P.services_now(p, local(2026, 12, 8, 7, 0)) == [])
    t('a daytime window (09:00-15:00)', P.services_now(dict(p, svc=(540, 900)), local(2026, 12, 8, 10, 0)) and
      not P.services_now(dict(p, svc=(540, 900)), local(2026, 12, 8, 15, 0)))
    t('always (no hours): on all day', P.services_now(dict(p, svc_hours=False), local(2026, 12, 8, 12, 0)) == ['tiktok', 'youtube'])
    t('no services: nothing', P.services_now(dict(p, services=[]), local(2026, 12, 7, 22, 0)) == [])
    n0 = len(privacy_calls())
    svc_xml = config_xml(profile(strict=0, bedtime=0, services='tiktok', svc_hours=1))
    eve = local(2026, 12, 9, 20, 58)
    tick(eve, svc_xml)
    st = state()
    t('a services-only profile gets a policy (resync), nothing active yet', len(privacy_calls()) == n0 + 1 and
      st['svc_active'] == {'p1': []} and st['strict']['p1']['strict'] is False, (privacy_calls()[n0:], st.get('svc_active')))
    tick(eve + 60, svc_xml)
    t('20:59: no change, no resync', len(privacy_calls()) == n0 + 1)
    tick(eve + 120, svc_xml)
    t('21:00: the window opens: resync at once (no settle wait)', len(privacy_calls()) == n0 + 2 and
      state()['svc_active'] == {'p1': ['tiktok']}, state().get('svc_active'))
    t('…clearing only TikTok\'s names from the cache', privacy_calls()[-1] == 'sync apply svc:tiktok', privacy_calls()[-1:])
    t('the first policy (a new profile) cleared everything', privacy_calls()[n0] == 'sync apply', privacy_calls()[n0:n0 + 1])
    tick(eve + 180, svc_xml)
    t('21:01: nothing more', len(privacy_calls()) == n0 + 2)
    tick(local(2026, 12, 10, 7, 0), svc_xml)
    t('07:00: the window closes: resync, nothing active, TikTok\'s names cleared', len(privacy_calls()) == n0 + 3 and
      state()['svc_active'] == {'p1': []} and privacy_calls()[-1] == 'sync apply svc:tiktok')
    tick(local(2026, 12, 10, 7, 1), config_xml(profile(strict=0, bedtime=0)))
    t('services taken away: policy goes (resync)', len(privacy_calls()) == n0 + 4 and state()['strict'] == {})
    (pf / 'privacy-calls').write_text('sync apply\n')

    print('allows for one device or one profile (1.41)')
    n0 = len(privacy_calls())
    U = '11111111-2222-3333-4444-555555555555'
    sxml = config_xml(profile(uuid=U, strict=0, bedtime=1, services=''), allow_for='prof:%s|roblox.com,dev:%s|gigabyte.com' % (U, DAD))
    tick(local(2026, 12, 11, 10, 0), sxml)
    st = state()['strict']
    t('a profile with only its own allows, and a device with one, get policies (resync at once)',
      len(privacy_calls()) == n0 + 1 and st.get(U, {}).get('allow') == ['roblox.com'] and
      st.get('dev:' + DAD, {}).get('allow') == ['gigabyte.com'] and st['dev:' + DAD]['ips'], st)
    tick(local(2026, 12, 11, 10, 1), sxml)
    t('no change: no resync', len(privacy_calls()) == n0 + 1)
    tick(local(2026, 12, 11, 10, 2), config_xml(profile(uuid=U, strict=0, bedtime=1, services='')))
    t('allows taken away: resync, nothing left', len(privacy_calls()) == n0 + 2 and state()['strict'] == {}, state()['strict'])
    (pf / 'privacy-calls').write_text('sync apply\n')

    print('AdGuard Home: the profiles go to it as clients (1.41)')
    (work / 'privacy.py').write_text('#!%s\nimport json, os, sys\nd = sys.stdin.read()\n'
                                     'open(os.environ["FAKE_PF_DIR"] + "/agh-profiles", "a").write(d + "\\n")\n'
                                     'open(os.environ["FAKE_PF_DIR"] + "/privacy-argv", "a").write(" ".join(sys.argv[1:]) + "\\n")\n'
                                     'print(json.dumps({"ok": not os.path.exists(os.environ["FAKE_PF_DIR"] + "/agh-fail"), '
                                     '"conflicts": ["10.10.0.51"]}))\n' % sys.executable)
    (work / 'privacy.py').chmod(0o755)
    os.environ['UNISENSE_PRIVACY_PY'] = str(work / 'privacy.py')
    importlib.reload(P)
    argv = lambda: (pf / 'privacy-argv').read_text().splitlines() if (pf / 'privacy-argv').exists() else []
    agh = lambda: [json.loads(x) for x in (pf / 'agh-profiles').read_text().splitlines()] if (pf / 'agh-profiles').exists() else []
    n0 = len(privacy_calls())
    axml = config_xml(profile(strict=0, bedtime=0, services='tiktok'), provider='adguard')
    tick(local(2026, 12, 11, 12, 0), axml)
    t('a services profile on AdGuard Home: sent to privacy.py profiles, not the Unbound setup',
      agh() and agh()[-1] == {'p1': {'name': 'Kids', 'ips': ['10.10.0.50', '10.10.0.51', '2001:db8::50'], 'strict': False,
                                     'svc': ['tiktok']}} and len(privacy_calls()) == n0 and state()['strict'].get('p1'), agh())
    tick(local(2026, 12, 11, 12, 1), axml)
    t('no change: not sent again', len(agh()) == 1)
    (pf / 'agh-fail').write_text('1')
    tick(local(2026, 12, 11, 12, 2), config_xml(profile(strict=1, bedtime=0, services='tiktok'), provider='adguard'))
    t('AdGuard Home unreachable: not recorded as done, tried again later', len(agh()) == 2 and state().get('strict_failed'))
    (pf / 'agh-fail').unlink()
    tick(local(2026, 12, 11, 12, 3) + P.RETRY, config_xml(profile(strict=0, bedtime=0), provider='adguard'))
    t('nothing left to do: an empty set goes (UniSense\'s clients removed)', agh()[-1] == {} and state()['strict'] == {}, agh()[-1:])
    n1 = len(agh())
    tick(local(2026, 12, 11, 13, 0), config_xml(profile(strict=0, bedtime=0)))
    tick(local(2026, 12, 11, 13, 1), config_xml(profile(strict=0, bedtime=0)))
    t('Privacy moved to Unbound: UniSense\'s AdGuard Home clients are taken out once',
      len(agh()) == n1 + 1 and agh()[-1] == {} and 'agh_clients' not in state(), (agh()[n1:], state().get('agh_clients')))
    tick(local(2026, 12, 11, 13, 2), config_xml(profile(strict=0, bedtime=0, services='tiktok'), provider='adguard', agh_url='http://192.168.1.5:3000'))
    t('the AdGuard Home address it synced to is noted', state().get('ext_url') == 'http://192.168.1.5:3000' and
      state().get('ext_profiles') == 'adguard', state().get('ext_url'))
    n2 = len(agh()); c2 = len(argv())
    for m in (3, 4, 5):
        tick(local(2026, 12, 11, 13, m), config_xml(profile(strict=0, bedtime=0), provider='pihole', agh_url='http://192.168.1.10'))
    t('moved straight to Pi-hole (a new address): the page left AdGuard Home; the tick does not "leave" at the new one',
      not [c for c in argv()[c2:] if 'leave' in c] and argv()[:c2], argv())
    tick(local(2026, 12, 11, 13, 6), config_xml(profile(strict=0, bedtime=0, services='tiktok'), provider='adguard', agh_url='http://192.168.1.5:3000'))
    st = state()
    st.pop('ext_url', None)                                # as 1.41 left it: its clients, no provider or address noted
    st.pop('ext_profiles', None)
    st['agh_clients'] = ['UniSense profile: Kids']
    (work / 'db/profiles/state.json').write_text(json.dumps(st))
    c3 = len(argv())
    for m in (7, 8):
        tick(local(2026, 12, 11, 13, m), config_xml(profile(strict=0, bedtime=0, services='tiktok'), provider='pihole', agh_url='http://192.168.1.10'))
    t('state from 1.41 (no address noted), moved to Pi-hole: no "leave" sent to the Pi-hole address',
      not [c for c in argv()[c3:] if 'leave' in c], argv()[c3:])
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
    t('the alert names the device (by its Network Map name) and the address',
      'Kid tablet (10.10.0.50) tried to reach 50.16.16.211 (Example Net)' in body.get(P.TITLES['alerts'], ''), body)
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

    print('weekly report')
    import datetime
    perth = datetime.timezone(datetime.timedelta(hours=8))
    MON = datetime.datetime(2026, 12, 21, 8, 5, tzinfo=perth).timestamp()       # a Monday, 08:05
    SHIELD = '<shield><enabled>1</enabled><feeds>spamhaus</feeds></shield>'
    sh = P.sh
    sh.NOW = MON
    hits = []
    for i in range(9):                    # today, the 7 days of the report, and the day before them
        three = datetime.datetime.fromtimestamp(MON - i * 86400, perth).replace(hour=3, minute=0, second=0).timestamp()
        for k in range(100 + i + (600 if i == 7 else 0)):
            hits.append({'ts': three + k % 60, 'kind': 'scanner-in', 'device': '115.64.1.1', 'remote': '45.0.%d.%d' % (i, k % 250 + 1),
                         'port': '22', 'proto': 'tcp'})
        for k in range({0: 3, 8: 5}.get(i, 1)):
            hits.append({'ts': three + 100 + k, 'kind': 'threat-out', 'device': '10.10.0.50', 'remote': '50.16.16.211',
                         'port': '443', 'proto': 'tcp'})
        if i == 3:
            for k in range(2):
                hits.append({'ts': three + 200 + k, 'kind': 'ext-out', 'threat': True, 'src': 'Q-Feeds', 'device': '10.10.0.50',
                             'remote': '185.100.87.66', 'port': '443', 'proto': 'tcp'})
    hits.sort(key=lambda h: h['ts'])
    cfg_path.write_text(config_xml(profile(bedtime=0), extra=notify, shield=SHIELD))
    sst = {'since': int(MON) - 30 * 86400, 'feeds': {}}
    sh.record(sst, hits, sh.settings())
    sst['events'] = [{'ts': int(MON) - 9 * 3600 - 300, 'kind': 'list-error', 'name': 'CINS Army', 'error': 'timed out'},
                     {'ts': int(MON) - 7 * 3600 - 300, 'kind': 'list-back', 'name': 'CINS Army'}]
    (sdir / 'state.json').write_text(json.dumps(sst))
    st0 = state()
    for k in ('weekly_sent', 'weekly_try', 'weekly_at'):
        st0.pop(k, None)
    (work / 'db/profiles/state.json').write_text(json.dumps(st0))
    xmlw = config_xml(profile(bedtime=0), extra=notify, shield=SHIELD)
    Ntfy.got.clear()
    Smtp.got.clear()
    tick(MON - 3600, xmlw)
    t('not before 08:00 on the day', not [g for g in Ntfy.got if g['title'] == P.TITLES['weekly']])
    tick(MON, xmlw)
    wk = [g for g in Ntfy.got if g['title'] == P.TITLES['weekly']]
    t('Monday 08:00: the weekly report, by ntfy and email', len(wk) == 1 and any(P.TITLES['weekly'] in m['data'] for m in Smtp.got),
      [g['title'] for g in Ntfy.got])
    b = wk[0]['body'] if wk else ''
    t('…the protection score first', b.startswith('Protection score: ') and '/100' in b.split('\n')[0], b[:80])
    t('…the 7 full days before today, the first one included (8 days kept)',
      '1,328 blocked from the Internet' in b and '9 stopped from your devices, 9 to known-bad addresses' in b, b)
    t('…known-bad counts Q-Feeds too; today and the day before the week are left out',
      'Kid tablet (10.10.0.50): 9 tries to known-bad addresses' in b, b)
    t('…the wave on the first morning of the week', '1 unusual wave from the Internet (the largest: 707 blocks' in b, b)
    t('…a list that failed Sunday night and came back Monday is not "still down"',
      'CINS Army could not be refreshed for 2 h' in b and 'has not refreshed' not in b, b)
    t('…signed with the firewall', b.rstrip().endswith('x1wall.lan.internal'), b[-60:])
    t('…plain and friendly words only', all(w not in b.lower() for w in ('error', 'fatal', 'none')), b)
    n = len(wk)
    tick(MON + 3600, xmlw)
    tick(MON + 2 * 86400, xmlw)
    t('once a week: not again that day, nor on Wednesday', len([g for g in Ntfy.got if g['title'] == P.TITLES['weekly']]) == n)
    tue = notify.replace('<ev_devices>1</ev_devices>', '<ev_devices>1</ev_devices><weekly_day>tue</weekly_day>')
    tick(MON + 86400, config_xml(profile(bedtime=0), extra=tue, shield=SHIELD))
    t('the day changed after this week\'s report: not a second one this week',
      len([g for g in Ntfy.got if g['title'] == P.TITLES['weekly']]) == n)
    Ntfy.got.clear()
    tick(MON + 7 * 86400, xmlw)
    t('the next Monday again', len([g for g in Ntfy.got if g['title'] == P.TITLES['weekly']]) == 1)
    Ntfy.got.clear()
    fri = notify.replace('<ev_devices>1</ev_devices>', '<ev_devices>1</ev_devices><weekly_day>fri</weekly_day>')
    tick(MON + 14 * 86400, config_xml(profile(bedtime=0), extra=fri, shield=SHIELD))
    t('another day chosen: not on Monday', not Ntfy.got)
    tick(MON + 18 * 86400, config_xml(profile(bedtime=0), extra=fri, shield=SHIELD))
    t('…but on Friday', [g['title'] for g in Ntfy.got] == [P.TITLES['weekly']], [g['title'] for g in Ntfy.got])
    Ntfy.got.clear()
    off = notify.replace('<ev_devices>1</ev_devices>', '<ev_devices>1</ev_devices><ev_weekly>0</ev_weekly>')
    tick(MON + 21 * 86400, config_xml(profile(bedtime=0), extra=off, shield=SHIELD))
    t('switched off: no report', not Ntfy.got)
    tick(MON + 28 * 86400, config_xml(profile(bedtime=0), extra=notify))
    t('Shield off (no lists, no countries): no report, though notifications are set up', not Ntfy.got)
    down = notify.replace(url, 'http://127.0.0.1:1/x').replace(str(smtp.server_address[1]), '1')
    tick(MON + 35 * 86400, config_xml(profile(bedtime=0), extra=down, shield=SHIELD))
    tick(MON + 35 * 86400 + 600, xmlw)
    t('every channel down at 08:00: tried again an hour later, not every minute', not Ntfy.got)
    tick(MON + 35 * 86400 + 3700, xmlw)
    t('…and sent then', [g['title'] for g in Ntfy.got] == [P.TITLES['weekly']], [g['title'] for g in Ntfy.got])
    import io
    import contextlib
    Ntfy.got.clear()
    P.NOW = MON
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        P.cmd_report(False)
    r = json.loads(buf.getvalue())
    t('preview: the report, nothing sent', r['ok'] and r['title'] == P.TITLES['weekly'] and r['body'].startswith('Protection score') and not Ntfy.got, r)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        P.cmd_report(True)
    r = json.loads(buf.getvalue())
    t('send now: sent to both', r['ok'] and r['results'] == {'ntfy': 'ok', 'email': 'ok'} and len(Ntfy.got) == 1, r)
    P.NOW = None
    sh.NOW = None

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
    # last seen, for forgotten devices (the Network Map asks only for those)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        P.cmd_seen(KID + ',' + KID2.upper().replace(':', '-') + ',00:00:5e:00:53:99,junk')
    sn = json.loads(buf.getvalue())
    t('seen: when each asked-for device was last seen (MACs normalised, unknown ones left out, junk ignored)',
      sn['ok'] and set(sn['seen']) == {KID, KID2} and sn['seen'][KID] == state()['devices'][KID]['arp'], sn)
    # gone from ARP, but its IPv6 neighbour entry lingers (FreeBSD keeps a stale one up to a day): not seen
    before = sn['seen'][KID]
    (pf / 'arp.out').write_text('\n'.join(l for l in ARP1.splitlines() if KID not in l) + '\n')
    (pf / 'ndp.out').write_text(NDP1)
    tick(before + 3600, cfg_path.read_text())
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        P.cmd_seen(KID)
    t('seen counts ARP only: a lingering IPv6 neighbour entry does not make a device "seen"',
      json.loads(buf.getvalue())['seen'][KID] == before and state()['devices'][KID]['last'] > before, (buf.getvalue(), before))
    t('status: profiles, devices with names, channels', s['ok'] and s['profiles'][0]['state'] == 'on' and
      s['devices'][KID]['name'] == 'Kid tablet' and s['channels'] == ['email', 'ntfy'], s)
    srv.shutdown()
    smtp.shutdown()


if __name__ == '__main__':
    sys.exit(main())
