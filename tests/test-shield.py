#!/usr/bin/env python3
"""Shield backend tests: list parsing and safety filters, country tables,
allow-list exceptions, list refresh (intervals, broken downloads), pf table
loading, open connections ended for newly blocked countries, block counting
from the firewall log (incremental, rotation), alerts, IP check and checkup.

    python3 tests/test-shield.py
"""
import importlib
import ipaddress
import json
import os
import shutil
import struct
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True   # never leave __pycache__ inside the plugin tree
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


# a pfctl stand-in: tables live in files, -k calls are logged
FAKE_PFCTL = r'''#!/usr/bin/env python3
import os, sys
d = os.environ['FAKE_PF_DIR']
a = sys.argv[1:]
open(os.path.join(d, 'calls'), 'a').write(' '.join(a) + '\n')
if a[:1] == ['-sm']:
    print('states        hard limit   400000\ntable-entries hard limit  %s' % os.environ.get('FAKE_PF_LIMIT', '1000000'))
elif a[:1] == ['-sr']:
    p = os.path.join(d, 'rules')
    sys.stdout.write(open(p).read() if os.path.exists(p) else '')
elif a[:1] == ['-sT']:
    for n in sorted(os.listdir(d)):
        if n.startswith('table-'):
            print('-pa-r--\t%s\n\tAddresses:   %d' % (n[6:], len([l for l in open(os.path.join(d, n)) if l.strip()])))
elif a[:1] == ['-t'] and a[3] == 'test':
    import ipaddress
    path = os.path.join(d, 'table-' + a[1])
    if not os.path.exists(path):
        sys.stderr.write('pfctl: Table does not exist.\n'); sys.exit(1)
    ip = ipaddress.ip_address(a[4])
    hit = any(l.strip() and ip in ipaddress.ip_network(l.strip(), strict=False) for l in open(path))
    sys.exit(0 if hit else 2)
elif a[:1] == ['-t']:
    path = os.path.join(d, 'table-' + a[1])
    if a[3] == 'show':
        if not os.path.exists(path):
            sys.stderr.write('pfctl: Table does not exist.\n'); sys.exit(1)
        sys.stdout.write(''.join('   %s\n' % l.strip() for l in open(path) if l.strip()))
    elif a[3] == 'replace':
        lines = [l for l in open(a[5]) if l.strip()]
        if len(lines) > int(os.environ.get('FAKE_PF_LIMIT', '1000000')):
            sys.stderr.write('pfctl: Cannot allocate memory.\n'); sys.exit(1)
        open(path, 'w').write(''.join(lines))
    elif a[3] == 'flush':
        open(path, 'w').write('')
    elif a[3] in ('add', 'delete'):
        have = [l.strip() for l in open(path)] if os.path.exists(path) else []
        e = a[4] if '/' in a[4] else a[4] + ('/128' if ':' in a[4] else '/32')
        have = [l for l in have if l and l != e] + ([e] if a[3] == 'add' else [])
        open(path, 'w').write(''.join(l + '\n' for l in have))
'''

U = {k: '11111111-1111-4111-8111-1111111111%02d' % i for i, k in enumerate(
    ('country-in', 'country-out', 'threat-in', 'threat-out', 'scanner-in', 'vpn-out', 'vpnport-out'))}


def config_xml(enabled=True, countries='SG', feeds='spamhaus,feodo,cins', allow='23.10.5.5,10.0.0.1,bogus',
               extra=''):
    rules = ','.join('%s:%s' % (k, v) for k, v in U.items())
    return f'''<?xml version="1.0"?>
<opnsense>
  <system>
    <webgui><protocol>http</protocol></webgui>
    <ssh><enabled>enabled</enabled><permitrootlogin>1</permitrootlogin><passwordauth>1</passwordauth></ssh>
    <timezone>Australia/Perth</timezone>
  </system>
  <interfaces>
    <wan><if>igc0</if><descr/><blockpriv>1</blockpriv><blockbogons>1</blockbogons></wan>
    <lan><if>igc1</if><descr>Home</descr></lan>
  </interfaces>
  <nat><rule><interface>wan</interface></rule><rule><disabled>1</disabled></rule></nat>
  <OPNsense>
    <unboundplus><general><enabled>1</enabled><dnssec>1</dnssec></general>
      <dnsbl><blocklist uuid="x"><enabled>0</enabled><type>ag</type></blocklist></dnsbl></unboundplus>
    <unisense><shield>
      <enabled>{1 if enabled else 0}</enabled><countries>{countries}</countries><feeds>{feeds}</feeds>
      <allowlist>{allow}</allowlist><vtkey/><abuseipdbkey/><rules>{rules}</rules>{extra}
    </shield></unisense>
  </OPNsense>
</opnsense>
'''


def write_geo(db):
    g4 = struct.Struct('>II2s')
    g6 = struct.Struct('>16s16s2s')
    rows4 = sorted([
        (int(ipaddress.IPv4Address('8.8.8.0')), int(ipaddress.IPv4Address('8.8.8.255')), b'US'),
        (int(ipaddress.IPv4Address('23.10.0.0')), int(ipaddress.IPv4Address('23.10.255.255')), b'SG'),
        (int(ipaddress.IPv4Address('23.20.0.0')), int(ipaddress.IPv4Address('23.20.1.9')), b'SG'),
        (int(ipaddress.IPv4Address('115.64.0.0')), int(ipaddress.IPv4Address('115.64.255.255')), b'AU'),
    ])
    rows6 = [(ipaddress.IPv6Address('2406:da00::').packed, ipaddress.IPv6Address('2406:da00::ffff').packed, b'SG')]
    os.makedirs(db, exist_ok=True)
    Path(db, 'geo4.bin').write_bytes(b''.join(g4.pack(*r) for r in rows4))
    Path(db, 'geo6.bin').write_bytes(b''.join(g6.pack(*r) for r in rows6))


IFCONFIG = """igc0: flags=8863<UP> metric 0 mtu 1500
\tinet 115.64.181.190 netmask 0xffffff00
igc1: flags=8863<UP> metric 0 mtu 1500
\tinet 10.10.0.1 netmask 0xffffff00
"""

STATES = """all tcp 115.64.181.190:64321 (10.10.0.20:50544) -> 23.10.4.4:443       ESTABLISHED:ESTABLISHED
   age 00:00:31, expires in 23:59:59, 26:25 pkts, 1000:5000 bytes, rule 7
all udp 115.64.181.190:3074 (10.10.0.30:3074) -> 8.8.8.8:3074       MULTIPLE:MULTIPLE
   age 00:10:00, expires in 00:00:59, 26:25 pkts, 1000:5000 bytes, rule 7
"""

SPAMHAUS4 = '\n'.join([
    '{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}',
    '{"cidr":"1.10.20.0/22","sblid":"SBL1","rir":"apnic"}',          # inside the /20: collapsed
    '{"cidr":"10.0.0.0/8","sblid":"SBL2","rir":"x"}',                # private: never
    '{"cidr":"0.0.0.0/0","sblid":"SBL3","rir":"x"}',                 # everything: never
    '{"cidr":"not-an-ip"}',
    '{"type":"metadata","timestamp":1732400000,"size":3,"records":3}',
]) + '\n'
SPAMHAUS6 = '{"cidr":"2a06:e480::/29","sblid":"SBL9","rir":"ripencc"}\n{"type":"metadata"}\n'
FEODO = """#####
# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (recommended)
# DstIP
50.16.16.211
192.168.1.5
224.0.0.5
# END 1 entries
"""
CINS = '\n'.join('45.%d.%d.%d' % (i // 65536, (i // 256) % 256, i % 256) for i in range(2000)) + '\n'
DSHIELD = """#   DShield.org Recommended Block List
Start\tEnd\tNetblock\tAttacks\tName\tCountry\temail
185.224.128.0\t185.224.128.255\t24\t1902\tExample\tNL\tabuse@example.org
"""


def filterlog(ts, uuid, iface, direction, src, dst, sport='50544', dport='443', proto='tcp', v=4):
    if v == 4:
        num = '6' if proto == 'tcp' else '17'
        csv = f'82,,,{uuid},{iface},match,block,{direction},4,0x0,,64,41234,0,DF,{num},{proto},60,{src},{dst},{sport},{dport},0'
        if proto == 'tcp':
            csv += ',S,123,,64240,,mss'
    else:
        csv = f'82,,,{uuid},{iface},match,block,{direction},6,0x00,0x00000,64,{proto},17,60,{src},{dst},{sport},{dport},0'
    return f'<134>1 {ts} OPNsense.localdomain filterlog 12345 - [meta sequenceId="5"] {csv}\n'


def main():
    work = Path(tempfile.mkdtemp(prefix='unisense-shield-test-'))
    try:
        run(work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print('\n%d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


def run(work):
    os.environ['TZ'] = 'Australia/Perth'    # days are counted in the firewall's local time
    time.tzset()
    pf = work / 'pf'
    pf.mkdir()
    (work / 'pfctl').write_text(FAKE_PFCTL)
    (work / 'pfctl').chmod(0o755)
    (work / 'ifconfig').write_text('#!/bin/sh\ncat "%s"\n' % (work / 'ifconfig.txt'))
    (work / 'ifconfig').chmod(0o755)
    (work / 'ifconfig.txt').write_text(IFCONFIG)
    (work / 'states.txt').write_text(STATES)
    (work / 'config.xml').write_text(config_xml())
    logs = work / 'log'
    logs.mkdir()
    write_geo(work / 'db')
    feeds = work / 'feeds'
    feeds.mkdir()
    for name, data in (('drop4.json', SPAMHAUS4), ('drop6.json', SPAMHAUS6), ('feodo.txt', FEODO),
                       ('cins.txt', CINS), ('dshield.txt', DSHIELD)):
        (feeds / name).write_text(data)

    os.environ.update(FAKE_PF_DIR=str(pf), UNISENSE_PFCTL=str(work / 'pfctl'),
                      UNISENSE_IFCONFIG=str(work / 'ifconfig'), UNISENSE_DB_DIR=str(work / 'db'),
                      UNISENSE_SHIELD_DIR=str(work / 'db/shield'), UNISENSE_CONFIG_XML=str(work / 'config.xml'),
                      UNISENSE_STATES_FILE=str(work / 'states.txt'), UNISENSE_FILTER_LOG_DIR=str(logs),
                      UNISENSE_CURL=str(work / 'no-curl'), UNISENSE_FLOW_CACHE=str(work / 'flow.json'),
                      UNISENSE_RULES_DEBUG=str(work / 'rules.debug'))
    sys.path.insert(0, str(SCRIPTS))
    import trafficmap  # noqa: F401
    importlib.reload(trafficmap)
    import shield as S
    importlib.reload(S)
    S.FEED_BY_ID['spamhaus']['urls'] = [(feeds / 'drop4.json').as_uri(), (feeds / 'drop6.json').as_uri()]
    S.FEED_BY_ID['feodo']['urls'] = [(feeds / 'feodo.txt').as_uri()]
    S.FEED_BY_ID['cins']['urls'] = [(feeds / 'cins.txt').as_uri()]
    S.FEED_BY_ID['dshield']['urls'] = [(feeds / 'dshield.txt').as_uri()]
    (feeds / 'vpn.txt').write_text('# VPN networks\n104.200.128.0/19\n185.159.156.0/22\n')
    S.FEED_BY_ID['vpn']['urls'] = [(feeds / 'vpn.txt').as_uri()]

    def call(*args):
        import io
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            S.main(['shield.py'] + list(args))
        return json.loads(buf.getvalue())

    def table(name):
        p = pf / ('table-' + name)
        return [ln.strip() for ln in p.read_text().splitlines() if ln.strip()] if p.exists() else None

    print('list parsing')
    nets = [str(n) for n in S.parse_feed(SPAMHAUS4 + SPAMHAUS6)]
    t('Spamhaus JSON lines, IPv4 and IPv6', nets == ['1.10.16.0/20', '2a06:e480::/29'], nets)
    nets = [str(n) for n in S.parse_feed(FEODO)]
    t('plain list: comments, private and multicast dropped', nets == ['50.16.16.211/32'], nets)
    nets = [str(n) for n in S.parse_feed(DSHIELD, 'dshield')]
    t('DShield start/end/prefix columns', nets == ['185.224.128.0/24'], nets)
    nets = S.parse_feed('1.2.3.4,comment\n5.6.7.0/24 ; x\n100.64.1.1\n127.0.0.1\n::1\n2001:db8::1\n')
    t('CSV/semicolon lines; CGNAT, loopback and documentation ranges dropped',
      [str(n) for n in nets] == ['1.2.3.4/32', '5.6.7.0/24'], nets)
    nets = S.parse_feed('192.168.0.0/15\n192.160.0.0/12\n100.0.0.0/8\n172.0.0.0/8\n2000::/3\n8.8.0.0/16\n')
    t('a block that only partly covers private / CGNAT space is dropped too', [str(n) for n in nets] == ['8.8.0.0/16'], nets)

    print('fast networks: the same answers as ipaddress (the old, exact code)')
    import random as _r
    _r.seed(20261217)

    def norm(entries):
        return {(n.version, int(n.network_address), n.prefixlen) for n in (ipaddress.ip_network(x, strict=False) for x in entries)}

    edges = []
    for ver, rs in S.SUSPECT.items():
        bits = 32 if ver == 4 else 128
        for s_, e_ in rs:
            for a_ in (s_ - 1, s_, e_, e_ + 1):
                if 0 <= a_ < 1 << bits:
                    edges.append(str(ipaddress.ip_address(a_)) if ver == 4 else str(ipaddress.IPv6Address(a_)))
    for n in S.NEVER:
        edges += [str(n), str(n.supernet()) if n.prefixlen else str(n)]
    cands = list(edges)
    for _ in range(6000):
        if _r.random() < .7:
            a_ = _r.getrandbits(32); p_ = _r.choice([32, 32, 31, 30, 24, 22, 20, 16, 12, 9, 8, 7])
            cands.append('%s/%d' % (ipaddress.IPv4Address(a_), p_))
        else:
            a_ = _r.choice([_r.getrandbits(128), (0x2001 << 112) | _r.getrandbits(112), (0x2a00 << 112) | _r.getrandbits(100)])
            cands.append('%s/%d' % (ipaddress.IPv6Address(a_), _r.choice([128, 64, 48, 32, 29, 20, 19, 18, 16, 3])))
    diff = []
    for c in cands:
        old = ipaddress.ip_network(c, strict=False)
        r = S.parse_net(c)
        if r is None or (r[0], r[1], r[3]) != (old.version, int(old.network_address), old.prefixlen) or \
                S.usable_range(*r) != S.usable(old):
            diff.append(c)
    t('%d networks (random, and the edges of every private or special range): same check as before' % len(cands), not diff, diff[:5])
    for trial in range(40):
        pool = []
        base = _r.getrandbits(24) << 8
        for _ in range(_r.randint(1, 400)):        # nested, adjacent, duplicate and scattered blocks, both families
            k = _r.random()
            if k < .5:
                pool.append('%s/%d' % (ipaddress.IPv4Address(base + _r.randint(0, 4096)), _r.choice([32, 31, 30, 29, 28, 24])))
            elif k < .8:
                pool.append('%s/%d' % (ipaddress.IPv4Address(_r.getrandbits(32)), _r.choice([32, 24, 16, 20])))
            else:
                pool.append('%s/%d' % (ipaddress.IPv6Address((0x2a06 << 112) + _r.getrandbits(40)), _r.choice([128, 120, 64, 48])))
        pool += pool[:5]
        old = {(n.version, int(n.network_address), n.prefixlen) for n in S.collapse([ipaddress.ip_network(x, strict=False) for x in pool])}
        new = norm(S.ranges_to_entries(S.lines_to_ranges(pool)))
        if old != new:
            break
    t('40 random sets (nested, adjacent, duplicate, IPv4 and IPv6): exactly the same blocks as collapse_addresses', old == new,
      (len(old), len(new)))
    t('whole space and single addresses', S.ranges_to_entries({4: [(0, 2 ** 32 - 1)], 6: [(5, 5)]}) == ['0.0.0.0/0', '::5/128'])
    t('junk is refused, not guessed', [S.parse_net(x) for x in ('1.2.3', '1.2.3.4/33', 'x::y', '1.2.3.4/a', '')] == [None] * 5)

    print('settings')
    cfg = S.settings()
    t('countries, lists and allow list read from config.xml',
      cfg['enabled'] and cfg['countries'] == ['SG'] and cfg['feeds'] == ['spamhaus', 'feodo', 'cins'], cfg)
    t('rule ids mapped to what they block', cfg['rules'].get(U['threat-out']) == 'threat-out' and len(cfg['rules']) == 7)
    (work / 'config2.xml').write_text(config_xml().replace('<feeds>spamhaus,feodo,cins</feeds>', ''))
    os.environ['UNISENSE_CONFIG_XML'] = str(work / 'config2.xml')
    importlib.reload(trafficmap)
    t('no list setting yet: the recommended lists', S.settings()['feeds'] ==
      [f['id'] for f in S.FEEDS if f['default']])
    (work / 'config2.xml').write_text(config_xml(feeds=''))
    t('every list switched off stays off (empty setting)', S.settings()['feeds'] == [], S.settings()['feeds'])
    os.environ['UNISENSE_CONFIG_XML'] = str(work / 'config.xml')
    importlib.reload(trafficmap)

    print('country table')
    nets = [str(n) for n in S.country_networks(['SG'])]
    t('every range of the country, as CIDR blocks (IPv4 + IPv6)',
      nets == ['23.10.0.0/16', '23.20.0.0/24', '23.20.1.0/29', '23.20.1.8/31', '2406:da00::/112'], nets)
    allow = S.allow_entries(cfg, {'115.64.181.190'})
    t('allow list + own address become exceptions; private and invalid ignored',
      allow == ['!115.64.181.190/32', '!23.10.5.5/32'], allow)

    print('inert until used')
    (work / 'config.xml').write_text(config_xml(enabled=False, countries=''))
    r = call('apply')
    t('nothing blocked: no pf table is created', r['ok'] and not list(pf.glob('table-*')), list(pf.glob('table-*')))
    (work / 'config.xml').write_text(config_xml())

    print('update')
    r = call('update')
    t('lists downloaded', r['ok'] and sorted(r['updated']) == ['cins', 'feodo', 'spamhaus'], r)
    th = table('unisense_threats')
    t('threat table = Spamhaus + Feodo (+ exceptions)', th is not None and '1.10.16.0/20' in th and
      '50.16.16.211/32' in th and '2a06:e480::/29' in th and '!23.10.5.5/32' in th, th)
    t('private, CGNAT, link-local and ULA always excepted in every table', all(
      x in (th or []) and x in (table('unisense_geoblock') or [])
      for x in ('!10.0.0.0/8', '!192.168.0.0/16', '!100.64.0.0/10', '!169.254.0.0/16', '!fc00::/7', '!fe80::/10')))
    sc = table('unisense_scanners')
    t('scanner table: CINS, collapsed', sc is not None and len([x for x in sc if not x.startswith('!')]) < 2000
      and '45.0.0.0/22' in sc, (sc or [])[:4])
    geo = table('unisense_geoblock')
    t('country table loaded', geo is not None and '23.10.0.0/16' in geo and '!23.10.5.5/32' in geo, geo)
    flags = trafficmap.Flags()
    t('Traffic Map marks listed addresses (threat, scanner, none)',
      (flags('1.10.17.1'), flags('45.0.0.7'), flags('8.8.8.8'), flags('2a06:e480::1')) ==
      ('threat', 'scanner', '', 'threat'))
    t('Traffic Map knows the blocked countries', trafficmap.shield_countries() == ['SG'])
    t('pf counted in one call, never a -T show of whole tables', '-T show' not in (pf / 'calls').read_text() and
      '-sT -vv' in (pf / 'calls').read_text())
    os.environ['UNISENSE_MEM_BYTES'] = '4000'
    threats_before = table('unisense_threats')
    (pf / 'table-unisense_geoblock').write_text('')          # after a reboot: pf's tables are empty
    r = call('apply')
    t('lists too big for the memory: refused with a reason, the list tables in pf left as they are',
      r['ok'] is False and 'switch off a list' in r['errors'][0] and table('unisense_threats') == threats_before, r)
    t('…while country blocking still loads (a reboot does not leave it empty)', '23.10.0.0/16' in (table('unisense_geoblock') or []),
      table('unisense_geoblock'))
    os.environ['UNISENSE_MEM_BYTES'] = str(8 << 30)
    t('enough memory: applied as usual', call('apply')['ok'])
    del os.environ['UNISENSE_MEM_BYTES']
    calls = (pf / 'calls').read_text()
    r = call('update')
    t('nothing due: no download, no table reload', r['updated'] == [] and
      (pf / 'calls').read_text().count('-T replace') == calls.count('-T replace'))
    before = table('unisense_scanners')
    (feeds / 'cins.txt').write_text('<html>Service unavailable</html>\n')
    r = call('update', '--force')
    st = json.loads((work / 'db/shield/state.json').read_text())
    t('a broken download keeps the previous list', 'cins' not in r['updated'] and
      st['feeds']['cins']['error'] and table('unisense_scanners') == before and '45.0.0.0/22' in before, st['feeds']['cins'])
    (feeds / 'feodo.txt').write_text('# empty today\n')
    r = call('update', '--force')
    t('a small list may legitimately empty', 'feodo' in r['updated'] and '50.16.16.211/32' not in table('unisense_threats'))
    # a list site that is slow must not hold Shield's lock: the every-minute profiles job and the page wait on it
    import fcntl
    seen_free = []
    plain_fetch = S.fetch_text

    def watched_fetch(url, *a, **kw):
        with open(os.path.join(S.SHIELD_DIR, '.lock'), 'a') as lf_:
            try:
                fcntl.flock(lf_, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(lf_, fcntl.LOCK_UN)
                seen_free.append(True)
            except OSError:
                seen_free.append(False)
        return plain_fetch(url, *a, **kw)
    S.fetch_text = watched_fetch
    r = call('update', '--force')
    S.fetch_text = plain_fetch
    t('lists are downloaded without holding the lock (others never wait on a slow list site)',
      seen_free and all(seen_free) and r['ok'], (seen_free, r))
    # two updates at once (the cron job and "Update lists now"): each stages its own copy, neither errs
    feed = S.FEED_BY_ID['feodo']
    a1 = S.stage_feed(feed, ['50.16.16.211/32'])
    a2 = S.stage_feed(feed, ['50.16.16.212/32'])
    os.replace(a1[0], S.feed_path('feodo'))
    os.replace(a2[0], S.feed_path('feodo'))
    t('two updates at once: separate staged files, the later one wins, nothing left behind',
      a1[0] != a2[0] and open(S.feed_path('feodo')).read() == '50.16.16.212/32\n' and
      not [f for f in os.listdir(os.path.dirname(S.feed_path('feodo'))) if '.new.' in f])
    (pf / 'table-unisense_threats').write_text('')   # a reboot empties pf's tables
    r = call('apply')
    t('tables refilled after a reboot', '1.10.16.0/20' in table('unisense_threats'), r)

    print('blocking a country ends its open connections')
    (pf / 'calls').write_text('')
    (work / 'config.xml').write_text(config_xml(countries='SG,US'))
    r = call('apply', '--kill')
    kills = [ln for ln in (pf / 'calls').read_text().splitlines() if ln.startswith('-k')]
    t('states to the newly blocked US address ended (SG was already blocked)',
      r['killed'] == 1 and '-k 0.0.0.0/0 -k 8.8.8.8' in kills and not any('23.10.4.4' in k for k in kills), kills)
    r = call('apply', '--kill')
    t('applying again ends nothing', r['killed'] == 0)

    print('table limit')
    os.environ['FAKE_PF_LIMIT'] = '3'
    (work / 'config.xml').write_text(config_xml(countries='SG,US,AU'))
    r = call('apply')
    t('too many addresses: a clear message, not a crash', not r['ok'] and
      'Maximum Table Entries' in ' '.join(r['errors']), r)
    del os.environ['FAKE_PF_LIMIT']
    r = call('apply')
    t('…and it recovers once the limit is raised', r['ok'], r)

    print('blocks from the firewall log')
    (work / 'config.xml').write_text(config_xml())
    day = logs / 'filter_20261124.log'
    day.write_text(
        filterlog('2026-11-24T10:00:01+08:00', U['threat-out'], 'igc1', 'in', '10.10.0.20', '1.10.16.9') +
        filterlog('2026-11-24T10:00:02+08:00', '99999999-9999-4999-8999-999999999999', 'igc0', 'in', '1.2.3.4', '115.64.181.190') +
        filterlog('2026-11-24T10:00:03+08:00', U['scanner-in'], 'igc0', 'in', '45.0.0.7', '115.64.181.190',
                  '40000', '22') +
        filterlog('2026-11-24T10:00:04+08:00', U['country-out'], 'igc1', 'in', '2001:db8:1::20', '2406:da00::1',
                  '5000', '3478', 'udp', 6) +
        filterlog('2026-11-24T10:00:05+08:00', U['threat-out'], 'igc1', 'in', '10.10.0.20', '1.10.16.9'))
    S.NOW = 1795485610   # 2026-11-24 10:00:10 Perth
    r = call('hits')
    hits = r['hits']
    t('only Shield rules counted (4 of 5 lines)', len(hits) == 4, hits)
    t('newest first; direction decides device vs remote',
      hits[0]['device'] == '10.10.0.20' and hits[0]['remote'] == '1.10.16.9' and hits[0]['port'] == '443' and
      hits[2]['remote'] == '45.0.0.7' and hits[2]['port'] == '22', hits[:3])
    t('IPv6 + UDP parsed', hits[1]['kind'] == 'country-out' and hits[1]['remote'] == '2406:da00::1' and
      hits[1]['proto'] == 'udp' and hits[1]['port'] == '3478', hits[1])
    t('interfaces shown by name', hits[0]['iface'] == 'Home' and hits[2]['iface'] == 'WAN', hits[0]['iface'])
    t('country looked up', hits[1]['cc'] == 'SG', hits[1])
    stf = work / 'db/shield/state.json'
    m1 = stf.stat().st_mtime_ns
    call('status')
    call('alerts')
    t('reading again with nothing new does not rewrite the state', stf.stat().st_mtime_ns == m1)
    a = call('alerts')
    t('alerts say whether the lists are on (the menu badge stops polling without them)', a['enabled'] is True)
    t('one alert: a device tried to reach a botnet/criminal address twice',
      a['unseen'] == 1 and len(a['alerts']) == 1 and a['alerts'][0]['count'] == 2 and
      a['alerts'][0]['lists'] == ['spamhaus'], a)
    with day.open('a') as f:
        f.write(filterlog('2026-11-24T10:01:00+08:00', U['scanner-in'], 'igc0', 'in', '45.0.0.8', '115.64.181.190'))
    r = call('hits')
    t('incremental: only the new line is added', len(r['hits']) == 5 and r['hits'][0]['remote'] == '45.0.0.8')
    (logs / 'filter_20261125.log').write_text(
        filterlog('2026-11-25T00:00:01+08:00', U['threat-out'], 'igc1', 'in', '10.10.0.21', '50.16.16.211'))
    r = call('hits')
    t('carries on into the next day\'s file', len(r['hits']) == 6 and r['hits'][0]['device'] == '10.10.0.21')
    S.NOW = 1795536600   # 2026-11-25 00:10 Perth
    call('ack')
    a = call('alerts')
    t('alerts marked as seen', a['unseen'] == 0 and len(a['alerts']) == 2, a)
    s = call('status')
    t('status: counters today and this week', s['stats']['today']['threat-out'] == 1 and
      s['stats']['week']['scanner-in'] == 2 and s['stats']['week']['threat-out'] == 3, s['stats'])
    t('status: tables, lists, rules', s['tables']['threat']['entries'] > 0 and
      len(s['feeds']) == len(S.FEEDS) and s['rules'] == sorted(U), s['tables'])

    print('check an address')
    c = call('check', '1.10.16.9')
    t('known-bad address: which list, blocked', c['ok'] and c['blocked'] and
      [x['id'] for x in c['lists']] == ['spamhaus'] and 'virustotal.com' in c['links']['virustotal'], c)
    c = call('check', '23.10.5.5')
    t('allow-listed address in a blocked country: not blocked', c['cc'] == 'SG' and c['country_blocked']
      and c['allowed'] and not c['blocked'], c)
    t('invalid address refused', call('check', '1.2.3;rm')['ok'] is False)

    print('timed exceptions (Allow for …)')
    os.environ['UNISENSE_BOOT_ID'] = 'boot-A'
    before = (pf / 'calls').read_text().count('-T replace')
    r = call('allow', '1.10.16.9', '1h')
    t('Allow adds one exception, without rebuilding any table (fast)', (pf / 'calls').read_text().count('-T replace') == before
      and '-T add !1.10.16.9/32' in (pf / 'calls').read_text())
    t('allow for an hour: taken out of every table at once', r['ok'] and '!1.10.16.9/32' in table('unisense_threats')
      and '!1.10.16.9/32' in table('unisense_geoblock'), r)
    c = call('check', '1.10.16.9')
    t('the check shows it allowed, with its end time', c['allowed'] and not c['blocked'] and
      c['allow_until'] == int(S.NOW) + 3600 and c['lists'], c)
    s1 = call('status')
    t('listed on the page with its duration', any(a['addr'] == '1.10.16.9' and a['dur'] == '1h' for a in s1['allows'])
      and any(a['forever'] and a['addr'] == '23.10.5.5' for a in s1['allows']), s1['allows'])
    r = call('allow', '50.16.16.0/24', 'restart')
    t('a small network until the next restart', r['ok'] and '!50.16.16.0/24' in table('unisense_threats'), r)
    for bad, dur, why in (('10.0.0.1', '1h', 'private'), ('1.0.0.0/8', '1h', 'too wide'), ('1.10.16.9', 'week', 'duration'),
                          ('1.2.3;rm', '1h', 'not an address')):
        r = call('allow', bad, dur)
        t('refused: ' + why, r['ok'] is False, r)
    S.NOW += 3601
    s1 = call('status')
    t('after an hour it expires by itself (on the next poll or cron run)',
      not any(a['addr'] == '1.10.16.9' for a in s1['allows']) and '!1.10.16.9/32' not in table('unisense_threats'), s1['allows'])
    t('…while "until restart" stays', '!50.16.16.0/24' in table('unisense_threats'))
    os.environ['UNISENSE_BOOT_ID'] = 'boot-B'
    call('apply')
    t('after a restart it is gone', '!50.16.16.0/24' not in table('unisense_threats'))
    call('allow', '85.203.46.168', '1mo')
    r = call('unallow', '85.203.46.168')
    t('removed on request', r['ok'] and r['removed'] and '!85.203.46.168/32' not in table('unisense_threats'), r)

    print('unblock requests')
    hook = work / 'hook.log'
    for name in ('php', 'py'):
        (work / ('fake-' + name)).write_text('#!/bin/sh\necho "%s $*" >> "%s"\n' % (name, hook))
        (work / ('fake-' + name)).chmod(0o755)
    S.PRIVACY_PHP, S.PRIVACY_PY = str(work / 'fake-php'), str(work / 'fake-py')
    hooks = lambda: hook.read_text().splitlines() if hook.exists() else []   # noqa: E731
    base = {'ip': '10.10.0.20', 'name': 'Mahabub', 'site': 'gigabyte.com', 'reason': 'driver downloads for my board'}
    t('a valid request is kept', S.add_request(base) == 'ok')
    r = call('requests')
    t('listed as pending', r['pending'] == 1 and r['requests'][0]['status'] == 'pending' and
      r['requests'][0]['kind'] == 'domain', r)
    t('asking again for the same site keeps one request', S.add_request(dict(base, reason='still need it')) == 'ok'
      and len(call('requests')['requests']) == 1)
    t('a reason of 101 words is refused', S.add_request(dict(base, site='a.com', reason='w ' * 101)) == 'invalid')
    t('a name of 61 characters is refused', S.add_request(dict(base, site='a.com', name='x' * 61)) == 'invalid')
    t('a site that is neither a domain nor an address is refused',
      S.add_request(dict(base, site='<script>')) == 'invalid')
    S.add_request(dict(base, name='a\x00b<i>', site='b.com'))
    rq = {x['site']: x for x in call('requests')['requests']}
    t('control characters dropped, the rest kept as written (the page escapes it)', rq['b.com']['name'] == 'ab<i>', rq['b.com'])
    for i in range(3):
        S.add_request(dict(base, site='s%d.com' % i))
    t('the 6th new request in an hour from one device is refused', S.add_request(dict(base, site='s9.com')) == 'rate')
    t('…another device can still ask', S.add_request(dict(base, ip='10.10.0.21', site='s9.com')) == 'ok')
    t('status counts pending requests for the badge', call('status')['requests_pending'] == 6)
    gid = rq['gigabyte.com']['id']
    r = call('request', 'approve', gid, '1h')
    st = json.loads((work / 'db/shield/state.json').read_text())
    t('approve a website for an hour: kept with its end time', r['ok'] and
      st['domain_allows']['gigabyte.com']['until'] == int(S.NOW) + 3600, st.get('domain_allows'))
    t('…and Unbound is told once', hooks() == ['php sync apply'], hooks())
    call('request', 'approve', gid, '1h')
    t('approving again does not resync', hooks() == ['php sync apply'] and
      {x['id']: x for x in call('requests')['requests']}[gid]['status'] == 'approved', hooks())
    call('request', 'decline', rq['b.com']['id'])
    t('declined', {x['id']: x for x in call('requests')['requests']}[rq['b.com']['id']]['status'] == 'declined')
    S.add_request(dict(base, site='1.10.16.9', ip='10.10.0.22'))
    aid = next(x['id'] for x in call('requests')['requests'] if x['site'] == '1.10.16.9')
    r = call('request', 'approve', aid, '24h')
    t('an address request uses Allow', r['ok'] and any(a['addr'] == '1.10.16.9' and a['dur'] == '24h' for a in r['allows']), r)
    t('unknown duration refused', call('request', 'approve', aid, 'week')['ok'] is False)
    S.NOW += 3601
    call('status')
    st = json.loads((work / 'db/shield/state.json').read_text())
    t('an hour later the website approval ends and Unbound is told', 'gigabyte.com' not in st.get('domain_allows', {})
      and hooks()[-1] == 'php sync apply' and len(hooks()) == 2, hooks())
    t('…and the request shows expired', {x['id']: x for x in call('requests')['requests']}[gid]['status'] == 'expired')
    S.NOW += 31 * 24 * 3600
    S.add_request(dict(base, site='new.com', ip='10.10.0.30'))
    t('declined requests are dropped after 30 days', not any(x['site'] == 'b.com' for x in call('requests')['requests']))
    S.NOW -= 31 * 24 * 3600

    print('requests: review fixes')
    fid = next(x['id'] for x in call('requests')['requests'] if x['site'] == 's0.com')
    call('request', 'approve', fid, 'forever')
    st = json.loads((work / 'db/shield/state.json').read_text())
    t('"always" for a website is not kept a second time out of sight', 's0.com' not in st.get('domain_allows', {}), st.get('domain_allows'))
    n0 = len(hooks())
    sid = next(x['id'] for x in call('requests')['requests'] if x['site'] == 's1.com')
    call('request', 'approve', sid, '1h')
    S.NOW += 3601
    os.environ['UNISENSE_BOOT_ID'] = 'boot-B'
    call('update')
    st = json.loads((work / 'db/shield/state.json').read_text())
    t('the cron job (update) ends timed website approvals, and tells Privacy', 's1.com' not in st.get('domain_allows', {})
      and len(hooks()) == n0 + 2 and hooks()[-1] == 'php sync apply', hooks()[n0:])
    inbox = work / 'db-blockpage/inbox'
    inbox.mkdir(parents=True, exist_ok=True)
    victim = work / 'victim'
    victim.mkdir()
    (victim / 'keep.json').write_text('{}')
    os.mkfifo(str(inbox / 'fifo.json'))
    (inbox / 'link.json').symlink_to(victim / 'keep.json')
    (inbox / 'badt.json').write_text(json.dumps(dict(base, site='bad-t.com', t=[1])))
    (inbox / 'list.json').write_text('[1, 2]')
    (inbox / 'good.json').write_text(json.dumps(dict(base, ip='10.10.0.40', site='good.com', t=int(S.NOW))))
    import threading
    res = {}
    th = threading.Thread(target=lambda: res.setdefault('r', call('requests')), daemon=True)
    th.start()
    th.join(10)
    t('odd files in the inbox (a FIFO, a symlink, a bad time, a list) never hang or break it', 'r' in res and
      any(x['site'] == 'good.com' for x in res['r']['requests']) and not any(x['site'] == 'bad-t.com' for x in res['r']['requests']), res)
    t('…they are dropped, and a symlink\'s target is left alone', not list(inbox.iterdir()) and (victim / 'keep.json').exists())
    shutil.rmtree(inbox)
    (work / 'db-blockpage/inbox').symlink_to(victim)
    call('requests')
    t('an inbox that is a symlink is not read at all', (victim / 'keep.json').exists())
    (work / 'db-blockpage/inbox').unlink()

    print('VPN apps')
    (work / 'config.xml').write_text(config_xml(feeds='spamhaus,feodo,cins,vpn'))
    r = call('update')
    vt = table('unisense_vpn')
    t('VPN apps on: their own table, kept apart from the threat lists', r['ok'] and vt is not None and
      '104.200.128.0/19' in vt and '104.200.128.0/19' not in (table('unisense_threats') or []), (r, vt))
    n0 = len(call('alerts')['alerts'])
    ts = time.strftime('%Y-%m-%dT%H:%M:%S+08:00', time.localtime(S.NOW))
    with (logs / ('filter_%s.log' % time.strftime('%Y%m%d', time.localtime(S.NOW)))).open('a') as f:
        f.write(filterlog(ts, U['vpn-out'], 'igc1', 'in', '10.10.0.20', '104.200.130.5'))
    st = call('status')
    t('a VPN block is counted, but is no "device may be infected" alert', len(call('alerts')['alerts']) == n0 and
      st['ok'], st.get('stats'))
    (work / 'config.xml').write_text(config_xml())
    call('update')
    t('VPN apps off: its table emptied', not [x for x in (table('unisense_vpn') or []) if not x.startswith('!')])

    print('dismiss alerts')
    a = call('alerts')['alerts'][0]
    n = len(call('alerts')['alerts'])
    r = call('dismiss', a['device'], a['remote'])
    t('dismissed: the alert is hidden', r['ok'] and len(call('alerts')['alerts']) == n - 1)
    t('unknown alert refused', call('dismiss', '1.1.1.1', '2.2.2.2')['ok'] is False)
    ts = time.strftime('%Y-%m-%dT%H:%M:%S+08:00', time.localtime(S.NOW))
    with (logs / ('filter_%s.log' % time.strftime('%Y%m%d', time.localtime(S.NOW)))).open('a') as f:
        f.write(filterlog(ts, U['threat-out'], 'igc1', 'in', a['device'], a['remote']))
    al = call('alerts')
    t('a new try brings it back as new', any(x['remote'] == a['remote'] and x['new'] for x in al['alerts']), al)
    n = len(call('alerts')['alerts'])
    r = call('dismiss_all')
    t('Dismiss all: every alert shown is hidden at once', r['ok'] and r['dismissed'] >= n >= 1 and call('alerts')['alerts'] == [], r)
    S.NOW += 120
    ts = time.strftime('%Y-%m-%dT%H:%M:%S+08:00', time.localtime(S.NOW))
    with (logs / ('filter_%s.log' % time.strftime('%Y%m%d', time.localtime(S.NOW)))).open('a') as f:
        f.write(filterlog(ts, U['threat-out'], 'igc1', 'in', a['device'], a['remote']))
    al = call('alerts')
    t('…and each comes back when its device tries again', [x['remote'] for x in al['alerts']] == [a['remote']], al)

    print('checkup')
    k = {x['id']: x for x in call('checkup')['checks']}
    t('HTTP GUI flagged', not k['https']['ok'] and k['https']['level'] == 'warn')
    t('no ">" in any message (the API escapes it)', not any('>' in x['detail'] + x['title'] for x in k.values()))
    t('root SSH with password flagged', not k['ssh']['ok'])
    t('WAN bogons/private ok, DNSSEC ok', k['bogons']['ok'] and k['dnssec']['ok'])
    t('DNS blocklist suggested (info only)', not k['dnsbl']['ok'] and k['dnsbl']['level'] == 'info')
    t('Shield threat lists on', k['shield']['ok'])
    t('one port forward reported', not k['exposed']['ok'] and '1 port forward' in k['exposed']['detail'], k['exposed'])

    print('other blocks on this firewall (Q-Feeds, CrowdSec, aliases)')
    QF_OUT, QF_IN, ALIAS = 'aaaaaaaa-0000-4000-8000-000000000001', '0b1c9f3e5d7a4c2e8f6a1b3c5d7e9f01', 'cccccccc-0000-4000-8000-000000000003'
    SOCIAL = 'eeeeeeee-0000-4000-8000-000000000005'
    (pf / 'rules').write_text(
        'pass in quick on igc1 inet from <__lan_network> to any label "pass-lan"\n'
        'block return in log quick on igc1 inet from any to <__qfeeds_malware_ip> label "%s"\n'
        'block drop in log quick on igc0 inet from <__qfeeds_malware_ip> to any label "%s"\n'
        'block drop in log quick on igc0 inet from <My_Blocklist> to any label "%s"\n'
        'block drop in log quick on igc0 inet from ! <Friends> to any label "not-friends"\n'
        'block drop in log quick on igc0 inet from <bogons> to any label "bogons"\n'
        'block drop in log quick on igc0 inet from <unisense_threats> to any label "%s"\n'
        'block drop in quick on igc0 inet from <crowdsec_blacklists> to any\n'
        'block return in log quick on igc1 inet from <IoT_Devices> to any label "iot-lan"\n'
        'block return in log quick on igc1 inet from <Kids> to <__qfeeds_malware_ip> label "kids-qf"\n'
        'block return in log quick on igc1 inet from any to <Social_Media> label "%s"\n' % (QF_OUT, QF_IN, ALIAS, U['threat-in'], SOCIAL))
    (work / 'rules.debug').write_text('# rules v1\n')
    ext = S.parse_rules((pf / 'rules').read_text(), {'igc0'})
    t('the rules: block rules on tables that are not Shield\'s own (no pass, negation, bogons, LAN-side device groups)',
      ext['tables'] == {'__qfeeds_malware_ip': 'Q-Feeds', 'My_Blocklist': 'My_Blocklist', 'crowdsec_blacklists': 'CrowdSec',
                        'Social_Media': 'Social_Media'} and
      ext['rules'] == {QF_OUT: ['ext-out', '__qfeeds_malware_ip'], QF_IN: ['ext-in', '__qfeeds_malware_ip'],
                       ALIAS: ['ext-in', 'My_Blocklist'], 'kids-qf': ['ext-out', '__qfeeds_malware_ip'],
                       SOCIAL: ['ext-out', 'Social_Media']}, ext)
    t('WAN interfaces from the configuration', 'igc0' in S.wan_devices(S.config_root()) and 'igc1' not in S.wan_devices(S.config_root()))
    (pf / 'table-__qfeeds_malware_ip').write_text('45.9.20.0/24\n185.100.87.66/32\n')
    (pf / 'table-My_Blocklist').write_text('194.26.29.0/24\n')
    (pf / 'table-crowdsec_blacklists').write_text('')
    c = call('check', '45.9.20.15')
    t('check: listed in Q-Feeds on this firewall (pfctl -T test)', c['external'] == [{'table': '__qfeeds_malware_ip', 'name': 'Q-Feeds'}], c.get('external'))
    c = call('check', '8.8.8.8')
    t('check: on none of them', c['external'] == [], c.get('external'))
    (pf / 'table-My_Blocklist').write_text('194.26.29.0/24\n10.10.0.0/24\n')
    c = call('check', '10.10.0.20')
    t('check: a private address is not tested against them', c['external'] == [], c.get('external'))
    (pf / 'table-My_Blocklist').write_text('194.26.29.0/24\n')
    calls0 = (pf / 'calls').read_text().count('-sr')
    S.external()
    S.external()
    t('the rules are read once until they change', (pf / 'calls').read_text().count('-sr') == calls0)
    os.utime(work / 'rules.debug', (time.time() + 5, time.time() + 5))
    S.external()
    t('…and again after a filter reload', (pf / 'calls').read_text().count('-sr') == calls0 + 1)
    with open(logs / 'filter_20261125.log', 'a') as f:
        f.write(filterlog('2026-11-25T09:00:01+08:00', QF_OUT, 'igc1', 'in', '10.10.0.20', '185.100.87.66') +
                filterlog('2026-11-25T09:00:02+08:00', QF_IN, 'igc0', 'in', '45.9.20.15', '115.64.181.190') +
                filterlog('2026-11-25T09:00:03+08:00', ALIAS, 'igc0', 'in', '194.26.29.7', '115.64.181.190') +
                filterlog('2026-11-25T09:00:04+08:00', 'dddddddd-0000-4000-8000-00000000dead', 'igc0', 'in', '9.9.9.9', '115.64.181.190') +
                filterlog('2026-11-25T09:00:05+08:00', SOCIAL, 'igc1', 'in', '10.10.0.21', '157.240.1.35') +
                filterlog('2026-11-25T09:00:06+08:00', QF_OUT, 'igc1', 'in', '10.10.0.20', '10.10.0.99'))
    hits = call('hits')['hits']
    mine = [h for h in hits if h.get('src')]
    t('their blocks are read from the log, with where they came from',
      sorted((h['kind'], h['src'], h['remote']) for h in mine) ==
      [('ext-in', 'My_Blocklist', '194.26.29.7'), ('ext-in', 'Q-Feeds', '45.9.20.15'), ('ext-out', 'Q-Feeds', '185.100.87.66'),
       ('ext-out', 'Social_Media', '157.240.1.35')] and
      not any(h['remote'] in ('9.9.9.9', '10.10.0.99') for h in hits), mine)
    st = call('status')
    t('…counted in the day (in and out); none with no Internet end', st['stats']['week'].get('ext-in') == 2 and st['stats']['week'].get('ext-out') == 2,
      st['stats']['week'])
    t('your own alias (Social_Media) is counted, not an alert', not [a for a in call('alerts')['alerts'] if a['remote'] == '157.240.1.35'])
    al = [a for a in call('alerts')['alerts'] if a['remote'] == '185.100.87.66']
    t('a device reaching a Q-Feeds address is an alert, named by its source',
      len(al) == 1 and al[0]['source'] == 'Q-Feeds' and al[0]['device'] == '10.10.0.20' and al[0]['lists'] == [], al)
    ex = {x['table']: x for x in st['external']}
    t('status: the other blocking tables and their sizes',
      ex['__qfeeds_malware_ip']['entries'] == 2 and ex['__qfeeds_malware_ip']['name'] == 'Q-Feeds' and ex['My_Blocklist']['entries'] == 1
      and 'IoT_Devices' not in ex, st['external'])
    t('orientation by the addresses: an alias on the "wrong" side is turned round',
      S.ext_orient({'kind': 'ext-out', 'device': '45.9.20.15', 'remote': '10.10.0.20'}, set()) ==
      {'kind': 'ext-in', 'device': '10.10.0.20', 'remote': '45.9.20.15'} and
      S.ext_orient({'kind': 'ext-in', 'device': '115.64.181.190', 'remote': '45.9.20.15'}, {'115.64.181.190'})['remote'] == '45.9.20.15')
    (pf / 'rules').write_text('')
    os.utime(work / 'rules.debug', (time.time() + 10, time.time() + 10))

    print('per device')
    lf = logs / ('filter_%s.log' % time.strftime('%Y%m%d', time.localtime(S.NOW)))
    stamp = lambda back: time.strftime('%Y-%m-%dT%H:%M:%S+08:00', time.localtime(S.NOW - back))
    with lf.open('a') as f:
        for i in range(3):
            f.write(filterlog(stamp(60 - i), U['country-out'], 'igc1', 'in', '10.10.0.50', '5.5.5.5'))
        for i in range(2):
            f.write(filterlog(stamp(50 - i), U['threat-out'], 'igc1', 'in', '10.10.0.50', '1.10.16.9'))
        for i in range(4):
            f.write(filterlog(stamp(40 - i), U['scanner-in'], 'igc0', 'in', '45.9.9.%d' % (i + 1), '10.10.0.60', dport='3074'))
        f.write(filterlog(stamp(30), U['scanner-in'], 'igc0', 'in', '45.9.9.9', '115.64.181.190'))
    devs = {d['device']: d for d in call('status')['devices']}
    d50 = devs.get('10.10.0.50', {})
    t('a device that tried blocked addresses: what it tried, and how many were known-bad',
      d50.get('out', 0) >= 5 and d50.get('threat', 0) >= 2 and d50.get('today', 0) >= 5, d50)
    t('a device behind a port forward: what reached it from the Internet', devs.get('10.10.0.60', {}).get('in') == 4, devs.get('10.10.0.60'))
    t('the firewall\'s own WAN address is not a device', '115.64.181.190' not in devs, list(devs))
    order = [d['device'] for d in call('status')['devices']]
    t('devices that tried known-bad addresses come first', all(devs[x]['threat'] > 0 for x in order[:1]), order[:4])
    t('…each with 7 days of counts, oldest first: what it tried, and what reached it',
      len(d50.get('days', [])) == 7 and d50['days'][-1] >= 5 and devs['10.10.0.60']['days_in'][-1] == 4 and
      devs['10.10.0.60']['days'][-1] == 0, [d50.get('days'), devs.get('10.10.0.60')])
    dv = call('device', '10.10.0.50')
    to = {x['remote']: x for x in dv.get('to', [])}
    t('device view: where it tried to go, most first', dv.get('ok') and dv['to'][0]['remote'] == '5.5.5.5' and
      to['5.5.5.5']['count'] == 3 and to['5.5.5.5']['kind'] == 'country-out', dv.get('to'))
    t('…known-bad ones with their list', to.get('1.10.16.9', {}).get('kind') == 'threat-out' and
      'spamhaus' in to['1.10.16.9'].get('lists', []), to.get('1.10.16.9'))
    t('…its week, day by day', len(dv.get('days', [])) == 7 and dv['days'][-1]['out'] >= 5 and dv['days'][-1]['threat'] >= 2, dv.get('days'))
    t('…and its alerts', any(a['remote'] == '1.10.16.9' for a in dv.get('alerts', [])), dv.get('alerts'))
    t('device view: not an address', call('device', 'nope').get('ok') is False)
    (pf / 'rules').write_text(
        'block return in log quick on igc1 inet from any to <__qfeeds_malware_ip> label "%s"\n'
        'block return in log quick on igc1 inet from any to <Social_Media> label "%s"\n' % (QF_OUT, SOCIAL))
    (pf / 'table-__qfeeds_malware_ip').write_text('185.100.87.66/32\n')
    os.utime(work / 'rules.debug', (time.time() + 60, time.time() + 60))
    with lf.open('a') as f:
        f.write(filterlog(stamp(25), QF_OUT, 'igc1', 'in', '10.10.0.52', '185.100.87.66') +
                filterlog(stamp(24), SOCIAL, 'igc1', 'in', '10.10.0.52', '157.240.1.35'))
    to = {x['remote']: x for x in call('device', '10.10.0.52').get('to', [])}
    t('device view: a block by another firewall table keeps its kind and source (no Shield Allow for it)',
      to.get('185.100.87.66', {}).get('kind') == 'ext-out' and to['185.100.87.66'].get('source') == 'Q-Feeds' and to['185.100.87.66'].get('bad') and
      to.get('157.240.1.35', {}).get('source') == 'Social_Media' and not to['157.240.1.35'].get('bad'), to)
    (pf / 'rules').write_text('')
    os.utime(work / 'rules.debug', (time.time() + 120, time.time() + 120))
    to2 = {x['remote']: x for x in call('device', '10.10.0.50')['to']}
    t('…Shield\'s own known-bad ones are marked known-bad', to2['1.10.16.9']['bad'] and not to2['5.5.5.5']['bad'], to2)
    ifc = (work / 'ifconfig.txt').read_text()
    (work / 'ifconfig.txt').write_text(ifc + 'igc2: flags=8863<UP> metric 0 mtu 1500\n\tinet 192.168.0.2 netmask 0xffffff00\n')
    with lf.open('a') as f:
        f.write(filterlog(stamp(23), U['scanner-in'], 'igc2', 'in', '45.9.8.1', '192.168.0.2'))
    t('a private WAN address (a modem in front) is the firewall, not a device',
      '192.168.0.2' not in {d['device'] for d in call('status')['devices']})
    (work / 'ifconfig.txt').write_text(ifc)
    with lf.open('a') as f:
        for i in range(20):
            f.write(filterlog(stamp(20), U['country-out'], 'igc1', 'in', '10.10.0.50', '6.6.%d.1' % i))
    to = {x['remote']: x for x in call('device', '10.10.0.50')['to']}
    t('at most 12 places per device; a known-bad one is never pushed out by ordinary ones',
      len(to) == 12 and '1.10.16.9' in to and '5.5.5.5' in to, sorted(to))
    with lf.open('a') as f:
        for i in range(70):
            f.write(filterlog(stamp(70 - i), U['country-out'], 'igc1', 'in', '10.20.%d.%d' % (i // 200, i % 200 + 1), '5.5.5.5'))
    call('status')
    st = json.loads(stf.read_text())
    t('at most 64 devices are kept, the quietest-longest go first', len(st['devs']) == 64 and
      '10.10.0.50' in st['devs'] and '10.20.0.1' not in st['devs'], len(st['devs']))
    t('state stays small: per device a week of [out, threat, in] and its places',
      all(set(v) <= {'d', 'to', 'last'} and len(v['d']) <= 8 for v in st['devs'].values()), list(st['devs'].values())[0])
    day = time.strftime('%Y-%m-%d', time.localtime(S.NOW))
    t('each day counts its known-bad tries, whichever list (for the weekly report)', st['days'][day].get('_bad', 0) >= 2, st['days'][day])
    dd = st['devs']['10.10.0.50']['d']
    old = time.strftime('%Y-%m-%d', time.localtime(S.NOW - 7 * 86400))
    older = time.strftime('%Y-%m-%d', time.localtime(S.NOW - 8 * 86400))
    dd[old] = [1, 1, 0]
    dd[older] = [1, 1, 0]
    stf.write_text(json.dumps(st))
    with lf.open('a') as f:
        f.write(filterlog(stamp(19), U['country-out'], 'igc1', 'in', '10.10.0.50', '5.5.5.5'))
    call('status')
    dd = json.loads(stf.read_text())['devs']['10.10.0.50']['d']
    t('device days: 8 kept (7 shown), older ones go', old in dd and older not in dd and
      len(call('device', '10.10.0.50')['days']) == 7, sorted(dd))
    d50b = {d['device']: d for d in call('status')['devices']}['10.10.0.50']
    t('…"this week" counts the 7 days shown, not the eighth kept for the report',
      d50b['threat'] == sum(v[1] for k, v in dd.items() if k != old), [d50b['threat'], dd])

    print('reputation on alerts')
    calls = []

    def fake_fetch(url, headers=None, timeout=20):
        calls.append(url)
        if 'abuseipdb' in url:
            return json.dumps({'data': {'abuseConfidenceScore': 100, 'totalReports': 812, 'usageType': 'Data Center', 'isp': 'x'}})
        return json.dumps({'data': {'attributes': {'last_analysis_stats': {'malicious': 9, 'suspicious': 1, 'harmless': 60, 'undetected': 24}}}})
    real_fetch = S.fetch_text
    S.fetch_text = fake_fetch
    cx = (work / 'config.xml').read_text()
    al = call('alerts')['alerts']
    t('no keys: alerts carry no reputation and nothing is looked up', all('rep' not in a for a in al) and not calls)
    (work / 'config.xml').write_text(cx.replace('<vtkey/>', '<vtkey>vt-test</vtkey>').replace('<abuseipdbkey/>', '<abuseipdbkey>ab-test</abuseipdbkey>'))
    call('update')
    remotes = {a['remote'] for a in call('alerts')['alerts']}
    t('with keys, the list refresh looks up alert addresses by itself, a few per run',
      0 < len({u.split('/')[-1].split('=')[-1] for u in calls}) <= S.AUTO_LOOKUPS and len(calls) <= 2 * S.AUTO_LOOKUPS, calls)
    rep = next((a['rep'] for a in call('alerts')['alerts'] if a.get('rep')), {})
    t('…and alerts show the scores', rep.get('abuse') == 100 and rep.get('reports') == 812 and rep.get('vt') == 9 and rep.get('vt_total') == 94, rep)
    n = len(calls)
    for _ in range(int(len(remotes) / S.AUTO_LOOKUPS) + 2):
        call('update')
    looked = {u.rstrip('/').split('/')[-1].split('=')[-1] for u in calls}
    t('…until every alert has them; an address is never looked up twice in a day', remotes <= looked and
      len(calls) == 2 * len(looked), [len(calls), len(looked), sorted(remotes - looked)])

    def broken(url, headers=None, timeout=20):
        calls.append(url)
        raise OSError('timed out')
    S.fetch_text = broken
    stj = json.loads(stf.read_text())
    with lf.open('a') as f:
        f.write(filterlog(stamp(5), U['threat-out'], 'igc1', 'in', '10.10.0.51', '1.10.16.77'))
    call('status')
    n = len(calls)
    call('update')
    call('update')
    t('a lookup that fails waits before it is tried again', len(calls) - n == 2, calls[n:])

    # the "Look up alert addresses automatically" switch: off keeps the keys, stops only the automatic lookups
    S.fetch_text = fake_fetch
    keyed = (work / 'config.xml').read_text()
    t('no <autolookup> element (a box upgraded from 1.36): automatic lookups stay on', S.settings()['autolookup'] is True)
    (work / 'config.xml').write_text(keyed.replace('<rules>', '<autolookup>0</autolookup><rules>'))
    t('…switched off: the setting reads off, the keys stay', S.settings()['autolookup'] is False and S.settings()['vtkey'] == 'vt-test')
    with lf.open('a') as f:
        f.write(filterlog(stamp(4), U['threat-out'], 'igc1', 'in', '10.10.0.52', '1.10.16.99'))
    call('status')
    n = len(calls)
    S.NOW += S.LOOKUP_RETRY + 1
    call('update')
    t('…and the list refresh looks nothing up by itself', len(calls) == n, calls[n:])
    t('…status says lookups are off, keys still set', call('status')['keys'] == {'vt': True, 'abuseipdb': True, 'auto': False})
    res = call('check', '1.10.16.99')
    t('…the manual "Check an address" still uses the keys', len(calls) > n and res.get('ok') is not False, calls[n:])
    (work / 'config.xml').write_text(keyed.replace('<rules>', '<autolookup>1</autolookup><rules>'))
    n = len(calls)
    S.NOW += S.LOOKUP_RETRY + 1
    call('update')
    t('switched back on: the next refresh looks alert addresses up again', len(calls) > n, calls[n:])
    S.fetch_text = real_fetch
    (work / 'config.xml').write_text(cx)

    print('protection score')
    base_now = S.NOW
    s = call('status')
    pr = s.get('protection') or {}
    items = {x['id']: x for x in pr.get('items', [])}
    t('score out of 100, from weighted items', pr.get('max') == 100 and
      sum(x['max'] for x in items.values()) == 100 and pr.get('score') == sum(x['got'] for x in items.values()), pr)
    t('a grade with the score', pr.get('grade') in ('excellent', 'good', 'fair', 'risk'), pr)
    t('Shield with threat lists: full points', items['shield']['got'] == items['shield']['max'] == 25, items.get('shield'))
    t('HTTP GUI and root SSH password cost points, each with a fix link',
      items['https']['got'] == 0 and items['ssh']['got'] == 0 and items['https']['url'] and items['ssh']['url'], items.get('https'))
    t('open ports are shown but never cost points (a console port forward is a choice)',
      'exposed' in items and items['exposed']['max'] == 0 and not items['exposed']['ok'], items.get('exposed'))
    t('a device alert in the last 24 h costs the alert points',
      items['alerts']['got'] == 0 and 'devices tried to reach' in items['alerts']['detail'], items.get('alerts'))
    S.NOW += 3 * 86400
    items = {x['id']: x for x in call('status')['protection']['items']}
    t('…an older one costs part of them', 0 < items['alerts']['got'] < items['alerts']['max'], items['alerts'])
    S.NOW += 8 * 86400
    items = {x['id']: x for x in call('status')['protection']['items']}
    t('…and after a week none', items['alerts']['got'] == items['alerts']['max'], items['alerts'])
    stj = json.loads(stf.read_text())
    for m in stj['feeds'].values():
        m['updated'] = int(S.NOW) - 10 * 86400
    stf.write_text(json.dumps(stj))
    items = {x['id']: x for x in call('status')['protection']['items']}
    t('lists not refreshed for days: fewer points, and the reason', items['fresh']['got'] < items['fresh']['max'] and
      'Spamhaus' in items['fresh']['detail'], items['fresh'])
    before = items['fresh']['got']
    call('update', 'force')
    items = {x['id']: x for x in call('status')['protection']['items']}
    t('…refreshed: the points come back (CINS Army is broken on purpose earlier)',
      items['fresh']['got'] > before and 'Spamhaus' not in items['fresh']['detail'], items['fresh'])
    sc1 = call('status')['protection']['score']
    with (logs / ('filter_%s.log' % time.strftime('%Y%m%d', time.localtime(S.NOW)))).open('a') as f:
        ts = time.strftime('%Y-%m-%dT%H:%M:%S+08:00', time.localtime(S.NOW - 5))
        for i in range(50):
            f.write(filterlog(ts, U['scanner-in'], 'igc0', 'in', '45.0.0.%d' % (i + 10), '115.64.181.190'))
    t('more blocks never raise the score', call('status')['protection']['score'] == sc1)

    cx = (work / 'config.xml').read_text()
    (work / 'config.xml').write_text(cx.replace('<blockpriv>1</blockpriv>', ''))
    items = {x['id']: x for x in call('status')['protection']['items']}
    t('a private WAN address (private-network blocking off) costs no points; bogons decide',
      items['bogons']['ok'] and 'private WAN address' in items['bogons']['detail'], items['bogons'])
    (work / 'config.xml').write_text(cx)
    t('score items read as goals, right or not', items['ssh']['title'] == 'No root password login over SSH' and
      items['exposed']['title'] == 'Nothing open to the whole Internet', [items['ssh']['title'], items['exposed']['title']])

    print('timeline')
    tl = call('status')['timeline']
    hrs = tl['hours']
    t('24 hourly buckets, oldest first, ending with this hour',
      len(hrs) == 24 and hrs[-1]['t'] == int(S.NOW // 3600) * 3600 and hrs[0]['t'] == hrs[-1]['t'] - 23 * 3600, hrs[-1])
    t('the 50 inbound blocks are in this hour', hrs[-1]['in'] == 50 and hrs[-1]['out'] == 0, hrs[-1])
    st = json.loads((work / 'db/shield/state.json').read_text())
    t('buckets are kept compact: [in, out, threat] by epoch hour',
      all(isinstance(v, list) and len(v) == 3 for v in st['hours'].values()), st['hours'])
    t('timeline knows when counting started', isinstance(tl.get('since'), int) and tl['since'] > 0, tl.get('since'))
    # a late hit (the log is read every few minutes) lands in its own hour, not in "now"
    late = S.NOW - 2 * 3600
    with (logs / ('filter_%s.log' % time.strftime('%Y%m%d', time.localtime(S.NOW)))).open('a') as f:
        f.write(filterlog(time.strftime('%Y-%m-%dT%H:%M:%S+08:00', time.localtime(late)), U['threat-out'], 'igc1', 'in',
                          '10.10.0.22', '1.10.16.9'))
    hrs = {h['t']: h for h in call('status')['timeline']['hours']}
    h2 = hrs[int(late // 3600) * 3600]
    t('a hit read late is counted in the hour it happened', h2['out'] == 1 and h2['threat'] == 1, h2)
    evs = call('status')['timeline']['events']
    ev = next((e for e in evs if e['kind'] == 'alert'), {})
    t('a new alert is an event, with the device and the address it tried',
      ev.get('device') == '10.10.0.22' and ev.get('remote') == '1.10.16.9' and ev.get('ts') == int(late), evs[:3])
    # unusual waves from the Internet
    def seed(per_hour, hours_back, since_back):
        stj = json.loads(stf.read_text())
        cur = int(S.NOW // 3600)
        stj['hours'] = {str(h): [per_hour, 0, 0] for h in range(cur - hours_back, cur)}
        stj['since'] = int(S.NOW) - since_back
        stf.write_text(json.dumps(stj))

    def wave(n):
        with (logs / ('filter_%s.log' % time.strftime('%Y%m%d', time.localtime(S.NOW)))).open('a') as f:
            ts = time.strftime('%Y-%m-%dT%H:%M:%S+08:00', time.localtime(S.NOW - 1))
            for i in range(n):
                f.write(filterlog(ts, U['scanner-in'], 'igc0', 'in', '45.%d.%d.%d' % (n % 200, i // 200, i % 200 + 1), '115.64.181.190'))
        return [e for e in call('status')['timeline']['events'] if e['kind'] == 'spike']

    seed(0, 0, 3 * 3600)
    t('no wave without a day of counting first (a busy WAN is not news)', wave(400) == [])
    seed(350, 48, 3 * 86400)
    t('a busy network at its usual level is no wave', wave(0) == [])
    sp = wave(2000)
    t('five times the usual hour is an unusual wave', len(sp) == 1 and sp[0]['count'] >= 2000 and
      sp[0]['ts'] == int(S.NOW // 3600) * 3600, sp)
    stj = json.loads(stf.read_text())
    stj['hours'][str(int(S.NOW // 3600) - 30)] = [5000, 0, 0]
    stf.write_text(json.dumps(stj))
    sp = [e for e in call('status')['timeline']['events'] if e['kind'] == 'spike']
    t('a wave from yesterday is still in the week\'s events', len(sp) == 2, sp)
    # a list that stops working, then works again
    good = S.FEED_BY_ID['feodo']['urls']
    S.FEED_BY_ID['feodo']['urls'] = [(feeds / 'missing.txt').as_uri()]
    call('update', 'force')
    call('update', 'force')
    S.FEED_BY_ID['feodo']['urls'] = good
    evs = [e for e in call('status')['timeline']['events'] if e['kind'] in ('list-error', 'list-back') and 'Feodo' in e['name']]
    t('a failing list is one event, not one per try', len([e for e in evs if e['kind'] == 'list-error']) == 1, evs)
    call('update', 'force')
    evs = [e for e in call('status')['timeline']['events'] if e['kind'] in ('list-error', 'list-back') and 'Feodo' in e['name']]
    t('…and its recovery is the next', evs and evs[0]['kind'] == 'list-back' and 'Feodo' in evs[0]['name'], evs)
    # old buckets go
    S.NOW += 8 * 86400
    call('status')
    st = json.loads((work / 'db/shield/state.json').read_text())
    t('hourly buckets older than 8 days are dropped (7 shown; the weekly report needs its first day)',
      all(int(k) >= S.NOW // 3600 - 8 * 24 for k in st['hours']), sorted(st['hours'])[:3])
    S.NOW = base_now

    print('switching the lists off')
    (work / 'config.xml').write_text(config_xml(enabled=False))
    r = call('apply')
    t('list tables emptied, countries still blocked', r['ok'] and table('unisense_threats') == [] and
      table('unisense_scanners') == [] and '23.10.0.0/16' in table('unisense_geoblock'), r)
    r = call('update', 'force')
    t('…and no list is downloaded', r['updated'] == [])
    c = call('check', '1.10.16.9')
    t('a listed address is not blocked while the lists are off', not c['blocked'] and c['lists'], c)
    (work / 'config.xml').write_text(config_xml(enabled=False, countries=''))
    r = call('apply')
    t('no countries: the country table is empty too', table('unisense_geoblock') == [], r)


if __name__ == '__main__':
    sys.exit(main())
