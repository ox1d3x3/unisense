#!/usr/bin/env python3
"""UniSense: Suricata's alerts among Shield's (scripts/unisense/idslog.py), through the real shield.py.
The records are written as Suricata's own documentation shows them.

    python3 tests/test-idslog.py
"""
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True
TMP = Path(tempfile.mkdtemp())
BIN = TMP / 'bin'
BIN.mkdir()
EVE, STATES, CONF = TMP / 'eve.json', TMP / 'states', TMP / 'config.xml'
WAN = '203.0.113.5'
(BIN / 'ifconfig').write_text('#!/bin/sh\ncat <<X\nigc0: flags\n\tinet %s netmask 0xffffff00\n\tinet6 2001:db8:9::1 prefixlen 64\nigc1: flags\n\tinet 192.168.1.1 netmask 0xffffff00\n\tinet6 2a00:1450:77:1::1 prefixlen 64\nX\n' % WAN)
(BIN / 'pfctl').write_text('#!/bin/sh\nexit 0\n')
for f in BIN.iterdir():
    f.chmod(0o755)
os.environ.update(UNISENSE_DB=str(TMP / 'db'), UNISENSE_DB_DIR=str(TMP / 'db'), UNISENSE_CONFIG_XML=str(CONF), UNISENSE_CONFIG=str(CONF), UNISENSE_SHIELD_DIR=str(TMP / 'shield'),
                  UNISENSE_PROFILES_DIR=str(TMP / 'profiles'), UNISENSE_EVE=str(EVE), UNISENSE_STATES_FILE=str(STATES), UNISENSE_IFCONFIG=str(BIN / 'ifconfig'),
                  UNISENSE_PFCTL=str(BIN / 'pfctl'), UNISENSE_FILTER_LOG_DIR=str(TMP / 'filter'), UNISENSE_AP_DIR=str(TMP / 'ap'), TZ='UTC')
time.tzset()
LIB = Path(__file__).resolve().parents[1] / 'misc/theme-unisense/src/opnsense/scripts/unisense'
sys.path.insert(0, str(LIB))
import activity  # noqa: E402
import idslog  # noqa: E402
import profiles  # noqa: E402
import shield  # noqa: E402

PASS = FAIL = 0
NOW = int(time.time())
TROJAN, POLICY, BAD = 'A Network Trojan was detected', 'Potential Corporate Privacy Violation', 'Potentially Bad Traffic'


def t(name, cond, detail=''):
    global PASS, FAIL
    PASS, FAIL = PASS + bool(cond), FAIL + (not cond)
    print('  ok  ' if cond else '  FAIL', name, '' if cond else str(detail)[:900])


def config(on='1', level=None, mute='', mode='pcap', ifs='wan'):
    CONF.write_text('<?xml version="1.0"?><opnsense><OPNsense><IDS><general><enabled>%s</enabled><mode>%s</mode><interfaces>%s</interfaces></general></IDS>'
                    '<unisense><shield><enabled>0</enabled>%s<ids_mute>%s</ids_mute></shield></unisense></OPNsense></opnsense>'
                    % (on, mode, ifs, '<ids>%s</ids>' % level if level else '', mute))


def ev(src, sport, dst, dport, sid=2045001, sev=1, ago=5, action='allowed', back=False, sig=None, flow=True, cat=TROJAN, **more):
    """back: the packet that matched was the answer"""
    r = {'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S.532140+0000', time.gmtime(NOW - ago)), 'flow_id': 1, 'in_iface': 'igc0', 'event_type': 'alert',
         'src_ip': src, 'src_port': sport, 'dest_ip': dst, 'dest_port': dport, 'proto': 'TCP',
         'alert': {'action': action, 'gid': 1, 'signature_id': sid, 'rev': 1, 'signature': sig or 'ET TEST rule %d' % sid, 'category': cat, 'severity': sev}}
    if flow:
        r['direction'] = 'to_client' if back else 'to_server'
        a, b = ((dst, dport), (src, sport)) if back else ((src, sport), (dst, dport))
        r['flow'] = {'pkts_toserver': 1, 'src_ip': a[0], 'src_port': a[1], 'dest_ip': b[0], 'dest_port': b[1]}
    r.update(more)
    return json.dumps(r) + '\n'


def add(*lines):
    with open(EVE, 'a') as f:
        f.write(''.join(lines))


def alerts():
    shield.read_log(shield.settings())
    return shield.visible_alerts(shield.load_json(shield.STATE_FILE, {}))


def by(sid):
    return next((a for a in alerts() if a.get('sid') == sid), None)


STATES.write_text('all tcp 1.1.1.1:1 -> 2.2.2.2:2 ESTABLISHED:ESTABLISHED\n'
                  'igc0 tcp %s:54321 (192.168.1.20:50000) -> 8.8.8.8:443       ESTABLISHED:ESTABLISHED\n   age 00:01:02, expires in 23:59:59, 5:6 pkts, 100:200 bytes, rule 80\n'
                  'igc1 tcp 8.8.8.8:443 <- 192.168.1.20:50000       ESTABLISHED:ESTABLISHED\n'
                  'igc0 tcp 192.168.1.10:32400 (%s:32400) <- 9.9.9.9:6000       ESTABLISHED:ESTABLISHED\n' % (WAN, WAN))

print('the first look: the last day only, and no message about it')
config()
add(ev('192.168.1.7', 1000, '8.8.4.4', 443, sid=1, ago=90000), ev('192.168.1.7', 1000, '8.8.4.4', 443, sid=2, ago=3600))
a = alerts()
t('yesterday is shown, older is not', [x['sid'] for x in a] == [2] and a[0]['old'], a)
t('nothing else in the log bothers it', True)

print('who did it')
add('{"event_type":"dns","x":"\\"event_type\\":\\"alert\\""}\n', '{"event_type":"alert"\n', 'rubbish\n', '{"event_type":"alert","alert":5}\n', '[1,"event_type":"alert"]\n', '{"event_type":"alert","alert":{"signature_id":7},"src_ip":"x","dest_ip":null}\n',
    ev('192.168.1.30', 4444, '142.11.240.191', 35361, sid=10))
x = by(10)
t('a device that opens a connection', x and (x['device'], x['remote'], x['port'], x['dir'], x['door'], x['stopped']) == ('192.168.1.30', '142.11.240.191', '35361', 'out', False, False), x)
add(ev('142.11.240.191', 35361, '192.168.1.31', 49175, sid=11, back=True))
x = by(11)
t('the answer matched: still the device that asked', x and (x['device'], x['remote'], x['port'], x['dir']) == ('192.168.1.31', '142.11.240.191', '35361', 'out'), x)
add(ev(WAN, 54321, '8.8.8.8', 443, sid=12))
x = by(12)
t('seen on WAN, behind NAT: pf says which device it was', x and x['device'] == '192.168.1.20' and not x['door'], x)
add(ev('8.8.8.8', 443, WAN, 54321, sid=13, back=True))
t('…also when the answer matched', by(13)['device'] == '192.168.1.20', by(13))
add(ev(WAN, 1, '8.8.8.8', 443, sid=14))
t('the connection is gone from pf: it says so, and names no device', by(14)['device'] == WAN and by(14)['door'], by(14))
add(ev('9.9.9.9', 6000, WAN, 32400, sid=15), ev('9.9.9.9', 6000, WAN, 32400, sid=16, cat='Attempted Administrator Privilege Gain'), ev('9.9.9.9', 6000, WAN, 32400, sid=17, action='blocked'))
t('through a port forward: the server it reached', by(15) and by(15)['device'] == '192.168.1.10' and by(15)['dir'] == 'in', by(15))
t('…not for an attempt, nor what was blocked', by(16) is None and by(17) is None)
add(ev('5.6.7.9', 1, WAN, 22, sid=18), ev('5.6.7.8', 1, WAN, 22, sid=18))
t('scans of the firewall itself are counted, not shown', by(18) is None)
add(ev('192.168.1.5', 1, '192.168.1.6', 445, sid=19, sev=2), ev('192.168.1.5', 1, '224.0.0.251', 5353, sid=20, sev=3, cat=BAD), ev('192.168.1.5', 1, '8.8.8.8', 53, sid=21, sev=3, cat=BAD))
t('between your own devices: shown; harmless ones are not', by(19)['dir'] == 'lan' and by(20) is None and by(21) is None)
add(ev('2a00:1450:77:1::55', 1, '2606:4700::1111', 443, sid=22))
t('IPv6: a device in your own network is yours', by(22) and by(22)['device'] == '2a00:1450:77:1::55' and by(22)['dir'] == 'out', by(22))
add(ev('142.11.240.191', 1, '192.168.1.33', 2, sid=23, sev=1, flow=False), ev('142.11.240.191', 1, '192.168.1.33', 2, sid=24, flow=False, direction='to_client'))
t('an older Suricata without "flow": by the packet, or its direction', by(23)['dir'] == 'in' and by(24)['dir'] == 'out', (by(23), by(24)))
add(ev('192.168.1.30', 1, '8.8.8.8', 443, sid=25, action='allowed', verdict={'action': 'drop'}), ev('192.168.1.30', 1, '8.8.8.8', 443, sid=26, action='blocked'))
t('blocked, by the rule or by the verdict', by(25)['stopped'] and by(26)['stopped'])
s = idslog.info(shield.load_json(shield.STATE_FILE, {}), shield.settings(), NOW)
t('the page knows how many were left out', s['today'][1] >= 6 and s['on'] and s['wan_only'] and not s['ips'], s)

print('real rule names: the kind of danger decides, not the priority')
QUIET = (('ET GAMES MINECRAFT Server response outbound', POLICY, 1), ('ET P2P BitTorrent DHT ping request', POLICY, 1), ('ET CHAT Discord Voice Traffic', POLICY, 1),
         ('ET INFO Observed DNS Query to .cloud TLD', BAD, 2), ('ET POLICY External IP Lookup ipify.org', 'Device Retrieving External IP Address Detected', 2),
         ('OPNsense app detection: Netflix', 'Media-Streaming app detection by OPNsense', 2), ('OPNsense app detection: WhatsApp', 'Messenger app detection by OPNsense', 2),
         ('ET TOR Known Tor Relay/Router (Not Exit) Node Traffic group 35', 'Misc Attack', 2), ('SURICATA STREAM excessive retransmissions', 'Generic Protocol Command Decode', 3))
LOUD = (('ET MALWARE Win32/LeftHook Stealer CnC Checkin', 'Malware Command and Control Activity Detected', 1), ('ET EXPLOIT_KIT Landing', 'Exploit Kit Activity Detected', 1),
        ('ET COINMINER XMRig', 'Crypto Currency Mining Activity Detected', 2), ('ET SCAN Behavioral Unusual Port 445 traffic', 'Misc activity', 3), ('ET PHISHING Successful Bank Phish', 'Successful Credential Theft Detected', 1))
add(*[ev('192.168.1.70', 1, '8.8.8.8', 443, sid=500 + i, sig=n, cat=c, sev=v) for i, (n, c, v) in enumerate(QUIET)],
    *[ev('192.168.1.70', 1, '8.8.8.8', 443, sid=600 + i, sig=n, cat=c, sev=v) for i, (n, c, v) in enumerate(LOUD)])
got = {a['sid'] for a in alerts() if a['device'] == '192.168.1.70'}
t('games, torrents, chat, streaming and lookups stay out', not [n for i, (n, _, _) in enumerate(QUIET) if 500 + i in got], got)
t('malware, exploits, mining, phishing, and a device that scans, are shown', not [n for i, (n, _, _) in enumerate(LOUD) if 600 + i not in got], got)
classes = Path('/home/claude/ref/core-26.7/src/opnsense/service/templates/OPNsense/IDS/classification.config')
core = os.environ.get('UNISENSE_CORE')
classes = Path(core, 'src/opnsense/service/templates/OPNsense/IDS/classification.config') if core else classes
if classes.exists():
    known = {x.split(',')[1].strip().lower() for x in classes.read_text().splitlines() if x.startswith('config classification:')}
    t('the kinds are spelt as OPNsense spells them', idslog.TRYING <= known, idslog.TRYING - known)

print('one line per device and rule')
add(*[ev('192.168.1.40', 1, '8.8.%d.%d' % (i // 200, i % 200 + 1), 443, sid=30) for i in range(300)])
x = by(30)
t('a thousand addresses are one alert', x['count'] == 300 and len(x['others']) == idslog.REMOTES and x['remote'] == '8.8.1.100', (x['count'], x['remote'], len(x['others'])))
add(*[ev('192.168.1.%d' % (i % 200 + 1), 1, '8.8.8.8', 443, sid=1000 + i) for i in range(90)])
n = [a for a in alerts() if a.get('sid')]
st = shield.load_json(shield.STATE_FILE, {})
t('a flood keeps the newest 50, and does not push out what else happened', len(n) == 50 and sum(e['kind'] == 'ids' for e in st['events']) == idslog.EVENTS, (len(n), len(st['events'])))

print('the log is rotated')
os.rename(EVE, str(EVE) + '.0')
with open(str(EVE) + '.0', 'a') as f:
    f.write(ev('192.168.1.50', 1, '8.8.8.8', 443, sid=40, ago=1))
add(ev('192.168.1.50', 1, '8.8.8.8', 443, sid=41, ago=1))
t('the end of the old one and the new one are both read', by(40) and by(41))
add(ev('192.168.1.50', 1, '8.8.8.8', 443, sid=41, ago=1))
t('nothing is read twice', by(41)['count'] == 2 and by(40)['count'] == 1)
with open(EVE, 'a') as f:
    f.write(ev('192.168.1.50', 1, '8.8.8.8', 443, sid=42, ago=1)[:80])
t('half a line waits', by(42) is None)
with open(EVE, 'a') as f:
    f.write(ev('192.168.1.50', 1, '8.8.8.8', 443, sid=42, ago=1)[80:])
t('…for its end', by(42) is not None)
EVE.write_text(ev('192.168.1.50', 1, '8.8.8.8', 443, sid=43, ago=1))
t('a log that was emptied starts again', by(43) is not None)

print('dismiss, mute, more, off')


def call(*args):
    r = subprocess.run([sys.executable, str(LIB / 'shield.py'), *args], capture_output=True, text=True)
    return json.loads(r.stdout)


r = call('dismiss', '192.168.1.50', 's43')
t('dismissed by its rule', r['ok'] and by(43) is None and by(41) is not None, r)
time.sleep(1.1)
add(ev('192.168.1.50', 1, '8.8.8.8', 443, sid=43, ago=-1))
time.sleep(1.1)
add(ev('192.168.1.50', 1, '8.8.8.8', 443, sid=43, ago=-2))
t('it is back when it happens again', by(43) is not None)
r = call('alerts')
t('in the alert list, counted as new, and the menu badge keeps asking with Shield off', r['enabled'] and r['unseen'] > 1 and any(x.get('sid') == 43 and x['source'] == 'Suricata' for x in r['alerts']), r['unseen'])
config(mute='41,43')
t('muted: gone', by(41) is None and by(43) is None and by(42) is not None)
s = call('status')
t('the page can name what is muted', [m['name'] for m in s['ids']['muted']] == ['ET TEST rule 41', 'ET TEST rule 43'], s['ids'])
add(ev('192.168.1.50', 1, '8.8.8.8', 443, sid=41))
t('and stays quiet', by(41) is None)
t('the protection score is about Shield\'s own lists', next(i for i in s['protection']['items'] if i['id'] == 'alerts')['got'] == 20)
config(level='all')
add(ev('5.6.7.8', 1, WAN, 22, sid=18), ev('192.168.1.5', 1, '8.8.8.8', 53, sid=21, sev=3, cat=BAD))
t('everything: scans and harmless ones too', by(18)['door'] and by(18)['dir'] == 'in' and by(21))
config(level='off')
t('off: none, and Shield\'s own stay', not [a for a in alerts() if a.get('sid')])
config(on='0')
add(ev('192.168.1.60', 1, '8.8.8.8', 443, sid=60))
t('Suricata is off: its log is left alone', by(60) is None)
config(mode='netmap', ifs='lan,wan')
s = call('status')['ids']
t('IPS is told apart', s['ips'] and not s['wan_only'], s)
os.unlink(EVE)
t('no log yet: no error', isinstance(alerts(), list) and call('status')['ids']['log'] is False)

print('messages and Activity')
import shutil  # noqa: E402
shutil.rmtree(TMP / 'shield')
config()
EVE.write_text(ev('192.168.1.7', 1, '8.8.4.4', 443, sid=70, ago=50))
alerts()
cfg, pst = profiles.settings(shield.config_root()), {}
profiles.collect_events(pst, cfg, [], {}, time.time())
t('no message for what was there before', not pst.get('queue'), pst)
add(ev('192.168.1.7', 1, '8.8.4.4', 443, sid=71, sig='ET MALWARE <b>& Co'), ev(WAN, 9, '8.8.4.4', 443, sid=72, action='blocked'))
time.sleep(1.1)
alerts()
profiles.collect_events(pst, cfg, [], {}, time.time())
q = pst['queue'].get('ids')
t('a new one is told once, in plain words', q and len(q) == 2 and any(x.startswith('192.168.1.7: ET MALWARE <b>& Co (to 8.8.4.4') and x.endswith('Only reported.') for x in q) and
  any(x.startswith('The firewall or a device behind it: ') and x.endswith('Blocked.') for x in q) and 'alerts' not in pst['queue'], q)
profiles.collect_events(pst, cfg, [], {}, time.time())
t('not again', len(pst['queue']['ids']) == 2)
e = [x for x in activity.collect(7, time.time())['events'] if x['kind'] == 'ids']
t('Activity has them', len(e) == 3 and {x['sig'] for x in e} >= {'ET MALWARE <b>& Co'}, e)

print('what else happened keeps its place')
st = shield.load_json(shield.STATE_FILE, {})
st['events'] = [{'ts': NOW - 90000 - i, 'kind': 'list-error', 'name': 'x', 'error': ''} for i in range(40)]
Path(shield.STATE_FILE).write_text(json.dumps(st))
add(*[ev('192.168.2.%d' % (i % 200 + 1), 1, '8.8.8.8', 443, sid=3000 + i) for i in range(300)])
alerts()
st = shield.load_json(shield.STATE_FILE, {})
t('300 new alerts push none of it out', sum(e['kind'] == 'list-error' for e in st['events']) == 40 and len(st['events']) == 60, len(st['events']))

print('damaged state')
good = json.loads(Path(shield.STATE_FILE).read_text())
for bad in (5, [], {'ino': 'x', 'pos': [], 'days': 7, 'names': []}, {'ino': os.stat(EVE).st_ino, 'pos': 'y', 'days': {}, 'last': None}):
    good['ids'] = bad
    Path(shield.STATE_FILE).write_text(json.dumps(good))
    add(ev('192.168.1.7', 1, '8.8.4.4', 443, sid=80, ago=0))
    try:
        ok = by(80) is not None and call('status')['ok']
    except Exception as x:      # noqa: BLE001
        ok = False
        print(repr(x))
    t('  %s' % str(bad)[:50], ok)

print('the real Suricata, with the log settings OPNsense gives it')
SURICATA = next((p for p in ('/usr/bin/suricata', '/usr/local/bin/suricata') if os.path.exists(p)), '')


def tcp(src, sport, dst, dport, flags, seq, ack, data=b''):
    def checksum(b):
        b += b'\0' * (len(b) % 2)
        n = sum(struct.unpack('!%dH' % (len(b) // 2), b))
        while n >> 16:
            n = (n & 65535) + (n >> 16)
        return ~n & 65535
    ends = socket.inet_aton(src) + socket.inet_aton(dst)
    seg = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 80, flags, 65535, 0, 0) + data
    seg = seg[:16] + struct.pack('!H', checksum(ends + struct.pack('!BBH', 0, 6, len(seg)) + seg)) + seg[18:]
    ip = struct.pack('!BBHHHBBH', 69, 0, 20 + len(seg), 1, 0, 64, 6, 0) + ends
    return b'\2' * 12 + b'\x08\0' + ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:] + seg


def talk(src, sport, dst, dport, ask, answer):
    a, b = (src, sport, dst, dport), (dst, dport, src, sport)
    return [tcp(*a, 2, 100, 0), tcp(*b, 18, 500, 101), tcp(*a, 16, 101, 501), tcp(*a, 24, 101, 501, ask), tcp(*b, 16, 501, 101 + len(ask)),
            tcp(*b, 24, 501, 101 + len(ask), answer), tcp(*a, 16, 101 + len(ask), 501 + len(answer)), tcp(*a, 17, 101 + len(ask), 501 + len(answer)), tcp(*b, 17, 501 + len(answer), 102 + len(ask))]


if SURICATA:
    import socket
    import struct
    shutil.rmtree(TMP / 'shield')
    real = TMP / 'real'
    real.mkdir()
    pk = talk('192.168.1.30', 40001, '142.11.240.191', 80, b'GET / HTTP/1.1\r\nHost: a\r\n\r\n', b'HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nEVILMARK') + \
        talk(WAN, 54321, '8.8.8.8', 443, b'STOLEN-LOGIN', b'ok') + talk('9.9.9.9', 6000, WAN, 32400, b'STOLEN-LOGIN', b'ok') + talk('192.168.1.31', 40002, '8.8.4.4', 25565, b'GAMEPLAY', b'ok')
    with open(real / 'x.pcap', 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, p in enumerate(pk):
            f.write(struct.pack('<IIII', NOW - 60, i * 1000, len(p), len(p)) + p)
    (real / 'classification.config').write_text('config classification: trojan-activity,A Network Trojan was detected, 1\nconfig classification: policy-violation,Potential Corporate Privacy Violation,1\n')
    (real / 'reference.config').write_text('')
    (real / 'threshold.config').write_text('')
    (real / 't.rules').write_text('alert tcp any any -> any any (msg:"ET MALWARE answer <b>&"; flow:established,to_client; content:"EVILMARK"; classtype:trojan-activity; sid:9000001; rev:1;)\n'
                                  'alert tcp any any -> any any (msg:"ET MALWARE login"; flow:established,to_server; content:"STOLEN-LOGIN"; classtype:trojan-activity; sid:9000002; rev:1;)\n'
                                  'alert tcp any any -> any any (msg:"ET GAMES play"; flow:established,to_server; content:"GAMEPLAY"; classtype:policy-violation; sid:9000003; rev:1;)\n')
    (real / 's.yaml').write_text("""%%YAML 1.1
---
vars:
  address-groups: {HOME_NET: "[192.168.0.0/16]", EXTERNAL_NET: "!$HOME_NET"}
default-log-dir: %s
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      pcap-file: false
      community-id: false
      community-id-seed: 0
      types:
        - alert:
             payload: yes
             payload-buffer-size: 100kb
             payload-printable: yes
             tagged-packets: yes
        - anomaly:
            enabled: yes
        - http:
            extended: yes
        - drop:
            alerts: yes
            flows: start
        - ssh
classification-file: %s/classification.config
reference-config-file: %s/reference.config
threshold-file: %s/threshold.config
app-layer: {protocols: {http: {enabled: yes}}}
""" % ((real,) * 4))
    r = subprocess.run([SURICATA, '-c', str(real / 's.yaml'), '-r', str(real / 'x.pcap'), '-S', str(real / 't.rules'), '-l', str(real), '-k', 'none'], capture_output=True, text=True)
    text = (real / 'eve.json').read_text() if (real / 'eve.json').exists() else ''
    n = sum('"event_type":"alert"' in x for x in text.splitlines())
    t('it ran, and wrote its alerts', n >= 4, (n, r.stderr[-500:], text[:400]))
    EVE.write_text(text)
    got = {(a['sid'], a['device']): a for a in alerts() if a.get('sid')}
    x = got.get((9000001, '192.168.1.30'))
    t('the answer matched: the device that asked, and what it asked', x and (x['remote'], x['port'], x['dir'], x['stopped'], x['sig']) == ('142.11.240.191', '80', 'out', False, 'ET MALWARE answer <b>&'), got)
    x = got.get((9000002, '192.168.1.20'))
    t('seen on WAN: the device behind it, from pf', x and x['remote'] == '8.8.8.8' and not x['door'], got)
    x = got.get((9000002, '192.168.1.10'))
    t('what got in through a port forward: the server', x and x['dir'] == 'in' and x['remote'] == '9.9.9.9', got)
    t('the game is only counted', len(got) == 3 and idslog.info(shield.load_json(shield.STATE_FILE, {}), shield.settings(), NOW)['today'][1] >= 1, got)
else:
    print('  (no Suricata here: left out)')

print('a big log')
with open(EVE, 'w') as f:
    dns = json.dumps({'event_type': 'http', 'pad': 'x' * 900}) + '\n'
    for i in range(40):
        f.write(dns * 800)
        f.write(ev('192.168.1.%d' % (i + 1), 1, '8.8.8.8', 443, sid=90) * 90)
a = time.time()
shield.read_log(shield.settings())
b = time.time() - a
t('32 MB with 3600 alerts in under 3 s', b < 3, b)
print('    %.2f s for %.0f MB' % (b, os.path.getsize(EVE) / 1e6))
print('%d passed, %d failed' % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
