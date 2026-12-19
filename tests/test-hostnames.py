#!/usr/bin/env python3
"""Host name tests: names from dnsmasq, Kea and ISC dhcpd leases and from the reservations
of all three, which wins, the cache, and the names in alerts, new-device messages and the
weekly report (a Network Map name always first).

    python3 tests/test-hostnames.py
"""
import json
import os
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense'
TMP = tempfile.mkdtemp()
os.environ['UNISENSE_DB'] = os.path.join(TMP, 'db')
os.environ['UNISENSE_DNSMASQ_LEASES'] = os.path.join(TMP, 'dnsmasq.leases')
os.environ['UNISENSE_KEA_LEASES'] = os.path.join(TMP, 'kea-leases4.csv')
os.environ['UNISENSE_ISC_LEASES'] = os.path.join(TMP, 'dhcpd.leases')
os.environ['UNISENSE_CONFIG_XML'] = os.path.join(TMP, 'config.xml')
os.environ['UNISENSE_PROFILES_DIR'] = os.path.join(TMP, 'profiles')
sys.path.insert(0, str(SCRIPTS))
import hostnames as hn  # noqa: E402

PASS = FAIL = 0


def t(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print('  ok   ' + name)
    else:
        FAIL += 1
        print('  FAIL ' + name + (('  -> ' + str(detail)) if detail else ''))


def write(path, text):
    with open(path, 'w') as f:
        f.write(text)


now = int(time.time())
# dnsmasq: expiry mac ip hostname client-id; an IPv6 line has an IAID where the MAC would be; * is "no name"
write(hn.DNSMASQ, '%d aa:bb:cc:00:00:01 192.168.1.20 kids-ipad 01:aa:bb:cc:00:00:01\n'
                  '%d aa:bb:cc:00:00:02 192.168.1.21 * 01:aa:bb:cc:00:00:02\n'
                  '%d 1234567 fd00::20 phone-v6 00:01:00:01:aa:bb:cc:dd:ee:ff\n'
                  'duid 00:01:00:01:2c:3d:4e:5f\n' % (now + 3600, now + 3600, now + 3600))
# Kea memfile: a released lease (state 2) is not a name
write(hn.KEA, 'address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n'
              '192.168.1.30,aa:bb:cc:00:00:03,,3600,%d,1,0,0,living-room-tv.home.arpa,0,,0\n'
              '192.168.1.31,aa:bb:cc:00:00:04,,3600,%d,1,0,0,gone-laptop,2,,0\n' % (now + 3600, now + 3600))
# ISC: the later lease for the same device is newer
write(hn.ISC, 'lease 192.168.1.40 {\n  starts 4 2026/12/17 10:00:00;\n  hardware ethernet AA:BB:CC:00:00:05;\n'
              '  client-hostname "old-name";\n}\n'
              'lease 192.168.1.40 {\n  starts 5 2026/12/18 10:00:00;\n  hardware ethernet aa:bb:cc:00:00:05;\n'
              '  client-hostname "Mahabubs-PC";\n}\n'
              'lease 192.168.1.41 {\n  hardware ethernet aa:bb:cc:00:00:06;\n}\n')
CONFIG = '''<opnsense>
  <dhcpd><lan><staticmap><mac>aa:bb:cc:00:00:07</mac><ipaddr>192.168.1.50</ipaddr><hostname>nas</hostname>
    <descr>Home NAS</descr></staticmap></lan></dhcpd>
  <dnsmasq><hosts uuid="1"><host>printer</host><ip>192.168.1.60</ip><hwaddr>aa:bb:cc:00:00:08</hwaddr><descr></descr></hosts>
    <hosts uuid="2"><host>pi</host><ip>192.168.1.61</ip></hosts></dnsmasq>
  <OPNsense><Kea><dhcp4><reservations><reservation uuid="3"><hw_address>aa:bb:cc:00:00:05</hw_address>
    <hostname>study-pc</hostname><description>Study PC</description></reservation></reservations></dhcp4></Kea>
  <unisense><networkmap><devices><device><mac>aa:bb:cc:00:00:01</mac><name>Kid tablet</name></device></devices></networkmap>
  </unisense></OPNsense>
</opnsense>'''
write(os.environ['UNISENSE_CONFIG_XML'], CONFIG)

print('leases')
t('dnsmasq: names by MAC; "*" and IPv6 lines skipped', [x[1:] for x in hn.dnsmasq_leases()] == [('aa:bb:cc:00:00:01', 'kids-ipad')])
t('Kea: the domain dropped, released leases skipped', [x[1:] for x in hn.kea_leases()] == [('aa:bb:cc:00:00:03', 'living-room-tv')])
t('ISC: every lease with a name, MACs in lower case', [x[1:] for x in hn.isc_leases()] ==
  [('aa:bb:cc:00:00:05', 'old-name'), ('aa:bb:cc:00:00:05', 'Mahabubs-PC')])
t('missing lease files are fine', hn.dnsmasq_leases('/nope') == [] and hn.kea_leases('/nope') == [] and hn.isc_leases('/nope') == [])
t('names are cleaned: no control characters, no quotes, at most 63 characters',
  hn.clean_name('"bad\x00name"') == 'badname' and len(hn.clean_name('x' * 200)) == 63 and hn.clean_name('localhost') == '')

print('reservations')
root = ET.fromstring(CONFIG)
res = hn.reservations(root)
t('ISC fixed address: its description', res.get('aa:bb:cc:00:00:07') == 'Home NAS', res)
t('dnsmasq host: its host name when there is no description; entries without a MAC skipped',
  res.get('aa:bb:cc:00:00:08') == 'printer' and len(res) == 3, res)
t('Kea reservation: its description', res.get('aa:bb:cc:00:00:05') == 'Study PC', res)

print('together')
names = hn.names()
t('leases and reservations together', names.get('aa:bb:cc:00:00:01') == 'kids-ipad' and
  names.get('aa:bb:cc:00:00:03') == 'living-room-tv' and names.get('aa:bb:cc:00:00:07') == 'Home NAS', names)
t('a reservation beats what the device sends', names.get('aa:bb:cc:00:00:05') == 'Study PC', names)
calls = []
real = hn.from_leases
hn.from_leases = lambda: calls.append(1) or real()
hn.names()
t('cached: unchanged lease files are not read again', calls == [])
time.sleep(1.1)
write(hn.DNSMASQ, '%d aa:bb:cc:00:00:01 192.168.1.20 renamed-ipad x\n' % (now + 3600))
n2 = hn.names()
t('…and read again when one changes', calls == [1] and n2.get('aa:bb:cc:00:00:01') == 'renamed-ipad', n2)
hn.from_leases = real
t('a reservation edited in the configuration counts at once (not cached)',
  hn.names(ET.fromstring(CONFIG.replace('Home NAS', 'Backup NAS'))).get('aa:bb:cc:00:00:07') == 'Backup NAS')

print('in messages')
import profiles  # noqa: E402
cfg = profiles.settings(ET.fromstring(CONFIG))
st = {'devices': {'aa:bb:cc:00:00:01': {'ips': {'192.168.1.20': now}}, 'aa:bb:cc:00:00:03': {'ips': {'192.168.1.30': now}},
                  'aa:bb:cc:00:00:09': {'ips': {'192.168.1.90': now}}}}
labels = profiles.ip_labels(st, cfg)
t('alerts and the weekly report: a Network Map name first, else the DHCP name, else the address',
  labels.get('192.168.1.20') == 'Kid tablet (192.168.1.20)' and labels.get('192.168.1.30') == 'living-room-tv (192.168.1.30)'
  and '192.168.1.90' not in labels, labels)
t('a new device is announced by its DHCP name', profiles.device_label(cfg, 'aa:bb:cc:00:00:03', ['192.168.1.30']) ==
  'living-room-tv (192.168.1.30)' and profiles.device_label(cfg, 'aa:bb:cc:00:00:09', ['192.168.1.90']) ==
  'aa:bb:cc:00:00:09 at 192.168.1.90')
t('a broken lease file never stops the minute\'s work', isinstance(profiles.host_names(None), dict))
write(hn.ISC, 'lease { garbage\n\x00\x01')
t('…nor a garbled one', isinstance(hn.isc_leases(), list))

print('\n%d passed, %d failed' % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
