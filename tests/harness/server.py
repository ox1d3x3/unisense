#!/usr/bin/env python3
"""Static + mock-API server for the UniSense visual test harness.

  /ui/themes/unisense/...  -> theme from this repository
  /ui/...                  -> opnsense/core src/opnsense/www
  /pages/...               -> rendered pages (render.py)
  /api/...                 -> canned JSON / server-sent events
"""
import argparse
import json
import os
import math
import random
import re
import uuid
import threading
import time
import xml.etree.ElementTree as ET
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from urllib.parse import unquote, urlparse

HERE = Path(__file__).resolve().parent
PLUGIN_WWW = HERE.parents[1] / 'misc/theme-unisense/src/opnsense/www'
THEME = PLUGIN_WWW / 'themes/unisense'


def dashboard_modules(core_www):
    mods = []
    for f in sorted(list((core_www / 'js/widgets/Metadata').glob('*.xml')) + list((PLUGIN_WWW / 'js/widgets/Metadata').glob('*.xml'))):
        for node in ET.parse(f).getroot():
            tn = node.find('translations')
            tr = {c.tag: (c.text or '') for c in tn} if tn is not None else {}
            mods.append({'id': node.tag, 'module': node.findtext('filename'), 'link': node.findtext('link') or '',
                         'multiple': node.find('multiple') is not None, 'translations': tr})
    return mods


DASHBOARD = {'options': {}, 'widgets': [
    {'id': 'systeminformation', 'x': 0, 'y': 0, 'w': 4},
    {'id': 'unisenseshield', 'x': 0, 'y': 4, 'w': 4},
    # saved by 1.18: its default sections (1.19 must still show its new ones)
    {'id': 'unisenseinternet', 'x': 4, 'y': 4, 'w': 4, 'widget': {'sections': ['internet', 'system', 'firewall'], 'graph': 'spikes'}},
    {'id': 'memory', 'x': 4, 'y': 0, 'w': 2},
    {'id': 'disk', 'x': 6, 'y': 0, 'w': 2},
    {'id': 'cpu', 'x': 8, 'y': 0, 'w': 4},
    {'id': 'gateways', 'x': 0, 'y': 1, 'w': 4},
    {'id': 'interfaces', 'x': 4, 'y': 1, 'w': 4},
    {'id': 'traffic', 'x': 8, 'y': 1, 'w': 4},
    {'id': 'services', 'x': 0, 'y': 2, 'w': 4},
    {'id': 'interfacestatistics', 'x': 4, 'y': 2, 'w': 4},
    {'id': 'announcements', 'x': 8, 'y': 2, 'w': 4},
    {'id': 'firewallstates', 'x': 0, 'y': 3, 'w': 2},
    {'id': 'thermalsensors', 'x': 2, 'y': 3, 'w': 3},
    {'id': 'dnsmasqleases', 'x': 5, 'y': 3, 'w': 3},
]}

IFACES = {
    'lan': {'name': 'LAN', 'bytes received': '81234567890', 'bytes transmitted': '412345678901',
            'packets received': '91234567', 'packets transmitted': '312345678', 'input errors': '0',
            'output errors': '0', 'collisions': '0'},
    'wan': {'name': 'WAN', 'bytes received': '512345678901', 'bytes transmitted': '71234567890',
            'packets received': '412345678', 'packets transmitted': '81234567', 'input errors': '2',
            'output errors': '0', 'collisions': '0'},
    'opt1': {'name': 'IOT', 'bytes received': '1234567890', 'bytes transmitted': '9234567890',
             'packets received': '4234567', 'packets transmitted': '7234567', 'input errors': '0',
             'output errors': '0', 'collisions': '0'},
    'opt2': {'name': 'GUEST', 'bytes received': '234567890', 'bytes transmitted': '934567890',
             'packets received': '434567', 'packets transmitted': '734567', 'input errors': '0',
             'output errors': '0', 'collisions': '0'},
}


def grid(rows):
    return {'rows': rows, 'rowCount': len(rows), 'total': len(rows), 'current': 1}


MOCKS = {
    '/api/core/menu/search/': [
        {'Url': '/ui/core/dashboard', 'breadcrumb': 'Lobby / Dashboard'},
        {'Url': '/ui/cron', 'breadcrumb': 'System / Settings / Cron'},
        {'Url': '/ui/syslog', 'breadcrumb': 'System / Settings / Logging'},
        {'Url': '/system_general.php', 'breadcrumb': 'System / Settings / General'},
    ],
    '/api/core/system/status': {
        'metadata': {'system': {'status': 'NOTICE'},
                     'translations': {'dialogTitle': 'System Status', 'dialogCloseButton': 'Close'}},
        'subsystems': {'firmware': {'status': 'NOTICE', 'title': 'Firmware', 'message': 'There are updates available.',
                                    'persistent': False, 'isBanner': False, 'location': '/ui/core/firmware'}},
    },
    '/api/diagnostics/system/system_information': {
        'name': 'opnsense.home.arpa', 'versions': ['OPNsense 26.7.4-amd64', 'FreeBSD 14.3-RELEASE-p4',
                                                   'OpenSSL 3.0.17'],
        'updates': 'Click to check for updates.'},
    '/api/diagnostics/system/system_time': {'uptime': '12 days 06:41:12', 'loadavg': '0.16, 0.21, 0.18',
                                            'datetime': 'Wed Nov 18 08:47:00 AWST 2026',
                                            'config': 'Tue Nov 17 22:10:31 AWST 2026'},
    '/api/diagnostics/system/system_resources': {'memory': {'total': '8361738240', 'total_frmt': '7974',
                                                            'used': '2462162944', 'used_frmt': '2348',
                                                            'arc': '1073741824', 'arc_frmt': '1024'}},
    '/api/diagnostics/system/system_disk': {'devices': [
        {'device': 'zroot/ROOT/default', 'type': 'zfs', 'mountpoint': '/', 'used_bytes': 3221225472,
         'total_bytes': 115964116992, 'used_pct': 3, 'used': '3.0G', 'blocks': '108G', 'available': '105G'},
        {'device': 'tmpfs', 'type': 'tmpfs', 'mountpoint': '/var/log', 'used_bytes': 134217728,
         'total_bytes': 1073741824, 'used_pct': 12, 'used': '128M', 'blocks': '1.0G', 'available': '896M'}]},
    '/api/diagnostics/system/system_mbuf': {'mbuf-statistics': {'mbuf-current': '12300', 'cluster-total': '8120', 'cluster-max': '1009226'}},
    '/api/diagnostics/system/system_swap': {'swap': [{'device': '/dev/gpt/swapfs', 'total': '8388608', 'used': '0'}]},
    '/api/diagnostics/cpu_usage/getcputype': 'Intel(R) N100 (4 cores, 4 threads)',
    '/api/diagnostics/traffic/interface': {'interfaces': IFACES, 'time': 0},
    '/api/diagnostics/interface/get_interface_names': {'lan': 'LAN', 'wan': 'WAN', 'opt1': 'IOT', 'opt2': 'GUEST'},
    '/api/routing/settings/search_gateway': grid([
        {'uuid': 'gw1', 'name': 'WAN_DHCP', 'gateway': '100.64.12.1', 'status': 'Online', 'loss': '0.0 %',
         'delay': '4.2 ms', 'stddev': '0.4 ms', 'defaultgw': True},
        {'uuid': 'gw2', 'name': 'WAN_DHCP6', 'gateway': 'fe80::1%igc0', 'status': 'Offline', 'loss': '100.0 %',
         'delay': '~', 'stddev': '~', 'defaultgw': False},
        {'uuid': 'gw3', 'name': 'WG_VPN', 'gateway': '10.10.0.1', 'status': 'Latency', 'loss': '0.0 %',
         'delay': '212.4 ms', 'stddev': '12.1 ms', 'defaultgw': False}]),
    '/api/interfaces/overview/interfaces_info': grid([
        {'identifier': 'lan', 'description': 'LAN', 'status': 'up', 'enabled': True, 'config': {}, 'device': 'igc1',
         'macaddr': '00:0d:b9:aa:00:01', 'link_type': 'static', 'gateways': [],
         'media': '2500baseT <full-duplex>', 'addr4': '192.168.1.1/24', 'addr6': 'fd00:1::1/64'},
        {'identifier': 'wan', 'description': 'WAN', 'status': 'up', 'enabled': True, 'config': {}, 'device': 'igc0',
         'macaddr': '00:0d:b9:aa:00:00', 'link_type': 'dhcp', 'gateways': ['100.64.12.1'],
         'media': '1000baseT <full-duplex>', 'addr4': '100.64.12.34/22', 'addr6': ''},
        {'identifier': 'opt1', 'description': 'IOT', 'status': 'up', 'enabled': True, 'config': {}, 'device': 'igc1_vlan20',
         'macaddr': '00:0d:b9:aa:00:01', 'link_type': 'static', 'gateways': [], 'vlan_tag': 20,
         'media': 'Ethernet autoselect', 'addr4': '192.168.20.1/24', 'addr6': ''},
        {'identifier': 'opt2', 'description': 'GUEST', 'status': 'down', 'enabled': True, 'config': {}, 'device': 'igc1_vlan30',
         'macaddr': '00:0d:b9:aa:00:01', 'link_type': 'static', 'gateways': [], 'vlan_tag': 30,
         'media': 'no carrier', 'addr4': '192.168.30.1/24', 'addr6': ''},
        {'identifier': 'lo0', 'description': 'Loopback', 'status': 'up', 'enabled': True, 'config': {}, 'device': 'lo0',
         'macaddr': '', 'link_type': 'none', 'gateways': [], 'media': '', 'addr4': '127.0.0.1/8', 'addr6': '::1/128'}]),
    '/api/routes/gateway/status': {'status': 'ok', 'items': [
        {'name': 'WAN_DHCP', 'address': '100.64.12.1', 'status': 'none', 'status_translated': 'Online',
         'loss': '0.0 %', 'delay': '4.2 ms', 'stddev': '0.4 ms'},
        {'name': 'WAN_DHCP6', 'address': 'fe80::1', 'status': 'down', 'status_translated': 'Offline',
         'loss': '100.0 %', 'delay': '~', 'stddev': '~'}]},
    '/api/diagnostics/interface/get_arp': [
        {'mac': '00:0d:b9:aa:00:01', 'ip': '192.168.1.1', 'intf': 'igc1', 'intf_description': 'LAN', 'permanent': True,
         'expired': False, 'manufacturer': 'PC Engines', 'hostname': ''},
        {'mac': 'a4:83:e7:11:22:33', 'ip': '192.168.1.20', 'intf': 'igc1', 'intf_description': 'LAN', 'permanent': False,
         'expired': False, 'manufacturer': 'Apple, Inc.', 'hostname': 'mahabubs-macbook'},
        {'mac': 'f0:2f:74:44:55:66', 'ip': '192.168.1.10', 'intf': 'igc1', 'intf_description': 'LAN', 'permanent': False,
         'expired': False, 'manufacturer': 'ASUSTek COMPUTER INC.', 'hostname': 'zimaos'},
        {'mac': '3c:5a:b4:77:88:99', 'ip': '192.168.1.31', 'intf': 'igc1', 'intf_description': 'LAN', 'permanent': False,
         'expired': False, 'manufacturer': 'Google, Inc.', 'hostname': 'pixel-9'},
        {'mac': '00:11:32:aa:bb:cc', 'ip': '192.168.1.5', 'intf': 'igc1', 'intf_description': 'LAN', 'permanent': False,
         'expired': False, 'manufacturer': 'Synology Incorporated', 'hostname': 'diskstation'},
        {'mac': 'b4:fb:e4:12:34:56', 'ip': '192.168.1.2', 'intf': 'igc1', 'intf_description': 'LAN', 'permanent': False,
         'expired': False, 'manufacturer': 'Ubiquiti Inc', 'hostname': 'u6-lite'},
        {'mac': '7c:2e:0d:de:ad:01', 'ip': '192.168.1.42', 'intf': 'igc1', 'intf_description': 'LAN', 'permanent': False,
         'expired': False, 'manufacturer': 'Sony Interactive Entertainment', 'hostname': 'ps5'},
        {'mac': '24:62:ab:00:00:01', 'ip': '192.168.20.11', 'intf': 'igc1_vlan20', 'intf_description': 'IOT', 'permanent': False,
         'expired': False, 'manufacturer': 'Espressif Inc.', 'hostname': 'shelly-plug-1'},
        {'mac': 'ec:71:db:00:00:02', 'ip': '192.168.20.15', 'intf': 'igc1_vlan20', 'intf_description': 'IOT', 'permanent': False,
         'expired': False, 'manufacturer': 'Reolink Innovation Limited', 'hostname': 'driveway-cam'},
        {'mac': '00:1e:58:00:00:03', 'ip': '100.64.12.1', 'intf': 'igc0', 'intf_description': 'WAN', 'permanent': False,
         'expired': False, 'manufacturer': 'D-Link Corporation', 'hostname': ''},
        {'mac': 'de:ad:be:ef:00:07', 'ip': '192.168.1.66', 'intf': 'igc1', 'intf_description': 'LAN', 'permanent': False,
         'expired': True, 'manufacturer': '', 'hostname': ''}],
    '/api/kea/leases4/search': grid([
        {'address': '192.168.1.31', 'hwaddr': '3c:5a:b4:77:88:99', 'hostname': 'Pixel-9.', 'if': 'igc1', 'if_descr': 'LAN'},
        {'address': '192.168.1.77', 'hwaddr': '8c:85:90:00:00:09', 'hostname': 'Sams-iPad', 'if': 'igc1', 'if_descr': 'LAN',
         'mac_info': 'Apple, Inc.'},
        {'address': '192.168.30.20', 'hwaddr': '9a:00:00:00:00:30', 'hostname': 'guest-laptop', 'if': 'igc1_vlan30',
         'if_descr': 'GUEST'}]),
    '/api/dnsmasq/leases/search': grid([
        {'address': '192.168.1.31', 'hostname': 'pixel-9', 'hwaddr': '3c:5a:b4:77:88:99', 'expire': 2000000000},
        {'address': '192.168.1.77', 'hostname': 'Sams-iPad', 'hwaddr': '8c:85:90:00:00:09', 'expire': 1999999000},
        {'address': '192.168.1.42', 'hostname': '*', 'hwaddr': '7c:2e:0d:de:ad:01', 'expire': 1999998000}]),
    '/api/dnsmasq/settings/get': {'dnsmasq': {'enable': '1', 'dhcp': {'lease_max': ''}}},
    '/api/diagnostics/firewall/pf_states': {'current': '1210', 'limit': '1617800'},
    '/api/diagnostics/system/system_temperature': [
        {'device': 'dev.cpu.%d.temperature' % i, 'device_seq': str(i), 'type': 'cpu', 'type_translated': 'CPU',
         'temperature': str(t)} for i, t in enumerate((44.0, 47.0, 52.0, 81.0))] + [
        {'device': 'hw.acpi.thermal.tz0.temperature', 'device_seq': '0', 'type': 'zone', 'type_translated': 'Zone',
         'temperature': '27.9'}],
    # ISC DHCP (core up to 25.7, plugin later): different field names
    '/api/dhcpv4/leases/search_lease': grid([
        {'address': '192.168.1.5', 'mac': '00:11:32:aa:bb:cc', 'hostname': 'diskstation', 'man': 'Synology Incorporated',
         'if_descr': 'LAN', 'status': 'online'}]),
    '/api/core/service/search': grid([
        {'id': 'configd', 'name': 'configd', 'description': 'System Configuration Daemon', 'running': 1, 'locked': 1},
        {'id': 'unbound', 'name': 'unbound', 'description': 'Unbound DNS', 'running': 1, 'locked': 0},
        {'id': 'kea-dhcp4', 'name': 'kea-dhcp4', 'description': 'KEA DHCPv4 server', 'running': 1, 'locked': 0},
        {'id': 'ntpd', 'name': 'ntpd', 'description': 'Network Time Daemon', 'running': 1, 'locked': 0},
        {'id': 'openssh', 'name': 'openssh', 'description': 'Secure Shell Daemon', 'running': 0, 'locked': 0},
        {'id': 'syslog-ng', 'name': 'syslog-ng', 'description': 'Syslog-ng Daemon', 'running': 1, 'locked': 0}]),
    '/api/core/dashboard/product_info_feed': {'items': [
        {'title': 'OPNsense 26.7.4 released', 'description': 'This update brings fixes and improvements.',
         'link': '#', 'pubDate': 'Tue, 10 Nov 2026', 'guid': '1'},
        {'title': 'OPNsense 26.7.3 released', 'description': 'Security and stability fixes.',
         'link': '#', 'pubDate': 'Tue, 27 Oct 2026', 'guid': '2'}]},
    '/api/cron/settings/search_jobs': grid([
        {'uuid': 'a1', 'enabled': '1', 'minutes': '0', 'hours': '3', 'days': '*', 'months': '*', 'weekdays': '*',
         'description': 'Update and reload firewall aliases', 'command': 'Update and reload firewall aliases'},
        {'uuid': 'a2', 'enabled': '1', 'minutes': '30', 'hours': '4', 'days': '*', 'months': '*', 'weekdays': '1',
         'description': 'Firmware update check', 'command': 'Firmware update check'},
        {'uuid': 'a3', 'enabled': '0', 'minutes': '*/15', 'hours': '*', 'days': '*', 'months': '*', 'weekdays': '*',
         'description': 'Periodic interface reset', 'command': 'Periodic interface reset'},
        {'uuid': 'a4', 'enabled': '1', 'minutes': '0', 'hours': '1', 'days': '1', 'months': '*', 'weekdays': '*',
         'description': 'Monthly configuration backup to Nextcloud', 'command': 'Backup configuration'}]),
    '/api/syslog/settings/search_destinations': grid([
        {'uuid': 'd1', 'enabled': '1', 'transport': 'udp4', 'hostname': '192.168.1.10', 'port': '514',
         'description': 'NAS syslog'},
        {'uuid': 'd2', 'enabled': '0', 'transport': 'tls4', 'hostname': 'logs.example.net', 'port': '6514',
         'description': 'Graylog (TLS)'}]),
    '/api/monit/settings/search_service': grid([
        {'uuid': 's1', 'enabled': '1', 'name': '$HOST', 'type': 'System', 'description': 'System health'},
        {'uuid': 's2', 'enabled': '1', 'name': 'RootFs', 'type': 'Filesystem', 'description': 'Root filesystem'}]),
}


LABELS = {   # two devices drawn under the access point they connect through
    'a0000000-0000-4000-8000-000000000001': {'mac': '3c:5a:b4:77:88:99', 'name': '', 'icon': '', 'parent': 'b4:fb:e4:12:34:56', 'link': '', 'port': '', 'color': ''},
    'a0000000-0000-4000-8000-000000000002': {'mac': 'a4:83:e7:11:22:33', 'name': '', 'icon': '', 'parent': 'b4:fb:e4:12:34:56', 'link': '', 'port': '', 'color': ''},
}
FORGOTTEN = {}   # mac -> when (Network Map: devices the user forgot)
LAYOUT = {}      # mac -> [dx, dy] (Network Map: devices moved by hand)
SEEN = {}        # mac -> when the every-minute job last saw it (tests set it through /__arp)
PORTS = {   # a four-port box: WAN, the LAN with its VLANs, a homelab port, the access point's port
    'ports': [
        {'name': 'igc0', 'mac': '00:0d:b9:aa:00:00', 'up': True, 'speed': '1000baseT', 'carries': ['igc0']},
        {'name': 'igc1', 'mac': '00:0d:b9:aa:00:01', 'up': True, 'speed': '2500Base-T', 'carries': ['igc1', 'igc1_vlan20', 'igc1_vlan30']},
        {'name': 'igc2', 'mac': '00:0d:b9:aa:00:02', 'up': True, 'speed': '1000baseT', 'carries': ['igc2']},
        {'name': 'igc3', 'mac': '00:0d:b9:aa:00:03', 'up': False, 'speed': '', 'carries': ['igc3']}],
    'macs': {'f0:2f:74:44:55:66': 'igc2'},   # zimaos: learned behind igc2
}
STORIES = []                 # the devices whose last 24 hours were asked for


class PortLog:
    """the real ports.py over a store made here: a week in which ETH1 was unplugged once, ETH2 loses its link for moments and was slower for an hour"""
    mod = None

    @classmethod
    def use(cls, kind='week'):
        import importlib.util
        import math
        import tempfile
        if not cls.mod:
            spec = importlib.util.spec_from_file_location('unisense_ports', str(Path(__file__).resolve().parents[2] / 'misc/theme-unisense/src/opnsense/scripts/unisense/ports.py'))
            cls.mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.mod)
            cls.mod.STORE = os.path.join(tempfile.mkdtemp(prefix='usn-ports-'), 'ports.json')
        now = int(time.time())
        last = {'igc%d' % i: {'up': i != 3, 'speed': v} for i, v in enumerate(('1000baseT', '2500Base-T', '1000baseT', ''))}
        if kind == 'calm':
            last['igc3'] = {'up': True, 'speed': '1000baseT'}
        rows = {}
        for i, top in enumerate((3e9, 2e9, 6e8, 1e8)):
            if last['igc%d' % i]['up']:
                mine = rows['igc%d' % i] = []
                for k in range(287, -1, -1):
                    step = 600 if k < 144 else 3600
                    t = now - (k * 600 if k < 144 else 86400 + (k - 144) * 3600)
                    day = max(0, math.sin((t % 86400) / 86400 * 2 * math.pi + i)) ** 2
                    if i == 1 and 38000 < now - t < 46600:
                        continue
                    mine.append([t, int(top * step / 600 * (.05 + day)), int(top * step / 6000 * (.05 + day)), 40 if kind == 'week' and i == 2 and k % 12 == 0 else 0, step])
        ev = [] if kind == 'calm' else [[now - 46600, 'igc1', 'down', ''], [now - 38080, 'igc1', 'up', ''], [now - 30000, 'igc2', 'speed', '1000baseT>100baseTX'], [now - 26400, 'igc2', 'speed', '100baseTX>1000baseT'],
                                         [now - 5 * 86400, 'igc3', 'down', '']] + [[now - 20000 + k * 900 + o, 'igc2', w, ''] for k in range(7) for o, w in ((0, 'down'), (4, 'up'))]
        cls.mod.save({'off': kind == 'off', 'since': now - 7 * 86400 if kind != 'young' else now - 7200, 'flush': now, 'log': ['', 0], 'last': last, 'rows': rows, 'ev': sorted(ev)})
        return cls.mod


def _internet_mod():
    import importlib.util
    spec = importlib.util.spec_from_file_location('unisense_internet', str(Path(__file__).resolve().parents[2] /
                                                  'misc/theme-unisense/src/opnsense/scripts/unisense/internet.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


INTERNET = {'store': None}


def internet_status(ping=False):
    """a day of samples like a real line: busy evenings, a short outage at 03:00, some loss"""
    inet = _internet_mod()
    now = int(time.time())
    if INTERNET['store'] is None:
        r = random.Random(11)
        rows = []
        for i in range(1440, 0, -1):
            t = now - i * 60
            hr = time.localtime(t).tm_hour
            load = 0.25 + (0.75 if 18 <= hr <= 23 else 0.35 if 8 <= hr < 18 else 0.08)
            rx = int(r.uniform(0.3, 1.0) * load * 60 * 40e6 / 8)
            tx = int(rx * r.uniform(0.08, 0.2))
            state, delay, loss = 0, round(r.uniform(5.2, 8.5), 1), 0.0
            if 1440 - i in range(420, 424):
                state, delay, loss, rx, tx = 2, None, 100.0, 0, 0
            elif r.random() < 0.01:
                state, loss, delay = 1, round(r.uniform(2, 9), 1), round(r.uniform(30, 90), 1)
            rows.append([t, rx, tx, delay, loss, state, r.randint(20, 400), r.randint(400, 2600), 60, round(r.uniform(0.3, 2.0), 1)])
        INTERNET['store'] = {'m': rows, 'since': rows[0][0]}
    if ping:
        P = INTERNET.get('ping') or 'lots'
        rows = []
        for r in INTERNET['store']['m']:                   # backups go up at night and in the evening: the ping rises with them
            hr, mi, r = time.localtime(r[0]).tm_hour, r[0] // 60 % 60, list(r)
            if r[3] is not None and hr in (2, 19, 21) and mi < 25:
                r[2] = int(18e6 / 8 * 60)
                r[1] = int(2e6 / 8 * 60)
                r[3] = {'lots': 88.0, 'steady': 9.0, 'some': 24.0}.get(P, 88.0) + mi % 7
            rows.append(r)
        rows = {'soon': rows[-20:], 'off': [r[:3] + [None, None] + r[5:] for r in rows], 'idle': [[r[0], 9000, 900] + r[3:] for r in rows]}.get(P, rows)
        out = dict({'ok': True, 'now': now}, **inet.under_load(rows))
        out['slots'] = inet.day_of_ping(rows, now)
        out['wan'] = {'name': 'WAN', 'gateway': 'WAN_DHCP', 'monitored': P != 'off'}
        return out
    out = inet.summarise(INTERNET['store'], now, {'state': 0, 'delay': 6.1, 'loss': 0.0, 'jitter': 0.8})
    if INTERNET.get('ping'):
        p = internet_status(True)
        out['day']['busy'] = {'verdict': p['verdict'], 'quiet': (p['quiet'] or {}).get('ms'), 'ms': max((x['ms'] for x in p['busy']), default=None)}
    out['wan'] = {'dev': 'igc0', 'if': 'wan', 'name': 'WAN', 'gateway': 'WAN_DHCP', 'address': '100.64.12.1'}
    out['firewall'] = {'states': 1834, 'limit': 1000000, 'new_per_s': 12.4, 'blocked_24h': out['day']['blocked'],
                       'pf_since': 'Enabled for 12 days 06:41:12'}
    out['system'] = {'boot': now - 12 * 86400 - 6 * 3600 - 41 * 60, 'uptime': 12 * 86400 + 6 * 3600 + 41 * 60}
    out['total'] = {'rx': 4_812_345_678_901 + out['day']['rx'], 'tx': 612_345_678_901 + out['day']['tx'],
                    'since': int(now) - 214 * 86400, 'source': 'history'}
    return out


BIG = {'on': False, 'was': {}}


class Firmware:
    """OPNsense's updater, as core's FirmwareController and scripts/firmware answer: a job takes seconds, the web server
    restarts in every update, a new kernel restarts the firewall. Tests set 'plan' and read 'calls'."""
    CLEAN = {'version': '26.7.10', 'plan': 'reboot', 'zfs': True, 'snaps': [], 'calls': [], 'job': None, 'log': '***GOT REQUEST TO AUDIT HEALTH***\nCurrently running OPNsense 26.7.10 at Mon Dec 14 10:00:00 AWST 2026\n***DONE***\n',
             'checked': False, 'left': 0, 'boot': 0, 'deny': 0, 'full': False, 'fast': 1.0}
    S = json.loads(json.dumps(CLEAN))

    PKGS = [('opnsense', '26.7.10', '26.7.11', 'OPNsense'), ('opnsense-update', '26.7.9', '26.7.11', 'OPNsense'), ('os-crowdsec', '1.0.12', '1.0.13', 'OPNsense'), ('os-theme-extra', '1.2', '1.3', 'mimugmail'),
            ('curl', '8.16.0', '8.17.0', 'OPNsense'), ('openssl35', '3.5.9', '3.5.10', 'OPNsense'), ('php84', '8.4.14', '8.4.15', 'OPNsense'), ('python313', '3.13.9', '3.13.10', 'OPNsense'), ('suricata', '8.0.2', '8.0.3', 'OPNsense'),
            ('unbound', '1.24.1', '1.24.2', 'OPNsense'), ('sudo', '1.9.17p2', '1.9.18', 'OPNsense'), ('strongswan', '6.0.3', '6.0.4', 'OPNsense')]

    @classmethod
    def reset(cls, **kw):
        cls.S = dict(json.loads(json.dumps(cls.CLEAN)), **kw)

    @classmethod
    def away(cls):
        """is anything there to answer? (the web page restarts in an update, the firewall after it)"""
        s, now = cls.S, time.time()
        j = s['job']
        if j and j['kind'] in ('UPDATE', 'UPGRADE'):
            t = (now - j['t']) / s['fast']
            if 3 < t < 4.5:
                return True
            if j['end'] == 'REBOOT' and t > 8:
                if t < 14:
                    return True
                s.update(boot=now - 20, job=None, checked=False, log='')
        return False

    @classmethod
    def tick(cls):
        s = cls.S
        j = s['job']
        if not j:
            return
        t = (time.time() - j['t']) / s['fast']
        lines = [x for at, x in j['lines'] if t >= at]
        s['log'] = '***GOT REQUEST TO %s***\nCurrently running OPNsense %s at %s\n' % (j['name'], j['was'], j['at']) + '\n'.join(lines) + '\n'
        if t >= j['over']:
            s['log'] += '***%s***\n' % j['end']
            if j['kind'] == 'CHECK':
                s['checked'] = True
            if j['end'] == 'DONE':
                s['job'] = None

    @classmethod
    def run(cls, kind):
        s = cls.S
        plan = s['plan']
        j = {'kind': kind, 'name': 'CHECK FOR UPDATES' if kind == 'CHECK' else kind, 't': time.time() + .6, 'at': time.strftime('%c'), 'was': s['version'], 'end': 'DONE', 'over': 2, 'lines': [(0, 'Updating OPNsense repository catalogue...')]}
        if kind == 'CHECK':
            s['checked'] = False
        else:
            n = len(cls.PKGS)
            j['lines'] += [(1 + i * .1, '[%d/%d] Fetching %s-%s.pkg: .......... done' % (i + 1, n, p[0], p[2])) for i, p in enumerate(cls.PKGS)] + [(2.2, 'Checking integrity... done (0 conflicting)')]
            j['lines'] += [(2.3 + i * .05, '[%d/%d] Upgrading %s from %s to %s...' % (i + 1, n, p[0], p[1], p[2])) for i, p in enumerate(cls.PKGS)]
            j['over'] = 6
            if plan == 'fail':
                j['lines'] += [(5, 'Partial update failure detected: report this error log to OPNsense.')]
            else:
                if plan == 'reboot' or kind == 'UPGRADE':
                    j['lines'] += [(4.6, 'Fetching base-26.7.11-amd64.txz: .......... done'), (5.2, 'Installing kernel-26.7.11-amd64.txz... done')]
                    j['end'] = 'REBOOT'
                s['version'] = '27.1' if kind == 'UPGRADE' else '26.7.11'
        s['job'] = j

    @classmethod
    def status(cls):
        s = cls.S
        prod = {'product_id': 'opnsense', 'product_version': s['version'], 'product_name': 'OPNsense', 'product_check': None}
        if not s['checked']:
            return {'product': prod, 'status_msg': 'Firmware status requires to check for update first to provide more information.', 'status': 'none'}
        d = {'product_id': 'opnsense', 'product_target': 'opnsense', 'product_version': s['version'], 'last_check': 'now', 'connection': 'ok', 'repository': 'ok', 'needs_reboot': '0', 'upgrade_major_version': '', 'upgrade_major_message': '',
             'upgrade_packages': [], 'remove_packages': [], 'new_packages': [], 'upgrade_sets': [], 'all_packages': [], 'all_sets': []}
        d['product'] = dict(prod, product_check=dict(d))
        if s['plan'] == 'nomirror':
            return dict(d, connection='unresolved', status='error', status_msg='No address record found for the selected mirror.')
        if s['plan'] == 'major' and s['version'] != '27.1':
            sets = [{'name': n, 'current_version': '26.7.10', 'new_version': '27.1', 'repository': 'OPNsense', 'size': str(z)} for n, z in (('base', 91_000_000), ('kernel', 41_000_000), ('packages', 780_000_000))]
            return dict(d, status='upgrade', status_reboot='1', upgrade_major_version='27.1', upgrade_sets=sets, all_sets={x['name']: {'reason': 'upgrade', 'old': '26.7.10', 'new': '27.1', 'repository': 'OPNsense', 'name': x['name']} for x in sets},
                        upgrade_major_message='<p>Read the <a href="https://docs.opnsense.org/releases.html">migration notes</a>. <img src=x onerror=alert(1)><script>alert(1)</script></p>', status_msg='There are 3 updates available.')
        if s['version'] in ('26.7.11', '27.1') and not s['left']:
            return dict(d, status='none', status_msg='There are no updates available on the selected mirror.')
        pk = [('dnsmasq', '2.91', '2.92', 'OPNsense')] if s['version'] == '26.7.11' else cls.PKGS
        allp = {p[0]: {'reason': 'upgrade', 'old': p[1], 'new': p[2], 'repository': p[3], 'name': p[0]} for p in pk}
        up = [{'name': p[0], 'repository': p[3], 'current_version': p[1], 'new_version': p[2]} for p in pk]
        gone, new = [], []
        if len(pk) > 1:
            gone = [{'name': 'py311-oldlib', 'version': '1.4', 'repository': 'OPNsense'}]
            new = [{'name': 'py313-newlib', 'version': '2.0', 'repository': 'OPNsense'}]
            allp['py311-oldlib'] = {'reason': 'obsolete', 'new': 'N/A', 'old': '1.4', 'name': 'py311-oldlib', 'repository': 'OPNsense'}
            allp['py313-newlib'] = {'new': '2.0', 'reason': 'new', 'name': 'py313-newlib', 'repository': 'OPNsense', 'old': 'N/A'}
            if s['plan'] == 'reboot':
                for n, z in (('base', 91_000_000), ('kernel', 41_000_000)):
                    up.append({'name': n, 'size': str(z), 'repository': 'OPNsense', 'current_version': '26.7.10', 'new_version': '26.7.11'})
                    allp[n] = {'reason': 'upgrade', 'old': '26.7.10', 'new': '26.7.11', 'repository': 'OPNsense', 'name': n}
        rb = '1' if s['plan'] == 'reboot' and len(pk) > 1 else '0'
        return dict(d, status='update', status_reboot=rb, needs_reboot=rb, upgrade_packages=up, remove_packages=gone, new_packages=new, all_packages=allp, status_msg='There are %d updates available, total download size is 214.3MiB.' % len(allp))

    @classmethod
    def api(cls, path, method, body):
        s = cls.S
        cls.tick()
        if s['deny']:
            return s['deny'], {'status': s['deny'], 'message': 'no'}
        what = path.split('/api/core/')[1]
        if method == 'POST':
            s['calls'].append(what)
        if what == 'firmware/running':
            return 200, {'status': 'busy' if s['job'] else 'ready'}
        if what == 'firmware/upgradestatus':
            log = s['log']
            return 200, {'status': 'done' if '***DONE***' in log else 'reboot' if '***REBOOT***' in log else 'running' if log else 'error', 'log': log}
        if what == 'firmware/status':
            return 200, cls.status()
        if what.startswith('firmware/changelog/'):
            return 200, {'status': 'ok', 'version': '26.7.11', 'date': 'now', 'html': '<p>Hello there,</p><ul><li>system: a fix</li><li onclick="alert(1)">web: <b>another</b> <a href="javascript:alert(1)">one</a><img src=x onerror=alert(1)></li></ul>'}
        if what in ('firmware/check', 'firmware/update', 'firmware/upgrade') and method == 'POST':
            cls.run(what.split('/')[1].upper())
            return 200, {'status': 'ok', 'msg_uuid': 'x'}
        if what == 'snapshots/is_supported':
            return 200, {'supported': s['zfs']}
        if what == 'snapshots/add' and method == 'POST':
            if not s['full']:
                s['snaps'].append({'uuid': str(len(s['snaps'])), 'name': body.get('name'), 'note': body.get('note'), 'active': '-'})
            return 200, {'status': 'OK'}
        if what == 'snapshots/search':
            return 200, {'rows': [{'uuid': 'x', 'name': 'default', 'active': 'NR'}] + s['snaps'], 'rowCount': 1, 'total': 1, 'current': 1}
        return 404, {'errorMessage': 'Endpoint not found'}


def big_box(on):
    """a real home firewall instead of the lab's: one PPPoE gateway, six ports, a bridge with old errors, 18 services,
    four cores that are equally warm, a long host name, ten devices of which half have no name"""
    if on == BIG['on']:
        return
    BIG['on'] = on
    if not on:
        MOCKS.update(BIG['was'])
        return
    port = lambda i, d, dev, media, a4: {'identifier': i, 'description': d, 'status': 'up', 'enabled': True, 'config': {}, 'device': dev, 'macaddr': '',
                                         'link_type': 'static', 'gateways': [], 'media': media, 'addr4': a4, 'addr6': ''}
    new = {
        '/api/diagnostics/system/system_information': {'name': 'Firewall01.lan.internal', 'versions': ['OPNsense 26.7.11p3-amd64', 'FreeBSD 15.1-RELEASE-p8', 'OpenSSL 3.5.10'],
                                                       'updates': 'Click to check for updates.'},
        '/api/routing/settings/search_gateway': grid([{'uuid': 'gw1', 'name': 'WAN_PPPOE', 'gateway': '100.64.25.183', 'status': 'Online', 'loss': '0.0 %', 'delay': '5.5 ms', 'stddev': '1.5 ms', 'defaultgw': True}]),
        '/api/interfaces/overview/interfaces_info': grid([port('opt4', 'MODEM', 'igc0', '1000baseT <full-duplex>', '192.168.1.2/24'), port('opt1', 'PORT_PC', 'igc1', '2500Base-T <full-duplex>', ''),
                                                          port('opt2', 'PORT_HOMELAB', 'igc2', '2500Base-T <full-duplex>', ''), port('opt3', 'PORT_AP', 'igc3', '1000baseT <full-duplex>', ''),
                                                          port('lan', 'LAN', 'bridge0', '', '10.10.0.1/24'), port('wan', 'WAN', 'pppoe1', '', '203.0.113.92/32')]),
        '/api/diagnostics/system/system_temperature': [{'device': 'dev.cpu.%d.temperature' % i, 'device_seq': str(i), 'type': 'cpu', 'type_translated': 'CPU', 'temperature': '59.0'} for i in range(4)] + [
            {'device': 'hw.acpi.thermal.tz0.temperature', 'device_seq': '0', 'type': 'zone', 'type_translated': 'Zone', 'temperature': '27.9'}],
        '/api/core/service/search': grid([{'id': n, 'name': n, 'description': n, 'running': 1, 'locked': 0} for n in (
            'Configd', 'Cron', 'CrowdSec', 'Dnsmasq DNS/DHCP', 'Gateway WAN_PPPOE', 'Gateway Watcher', 'Hostwatch', 'netdata daemon', 'Ntpd', 'Packet Filter', 'Secure Shell', 'Shaper', 'Syslog-ng',
            'System routing', 'System tunables', 'Unbound', 'Users and Groups', 'Web GUI')]),
        '/api/kea/leases4/search': grid([{'address': '10.10.0.250', 'hostname': 'old-lease', 'hwaddr': '02:00:00:00:09:09'}]),
        '/api/dnsmasq/leases/search': grid([{'address': '10.10.0.%d' % (30 + i), 'hostname': n, 'hwaddr': '02:00:00:00:01:%02x' % i, 'expire': 2000000000} for i, n in enumerate(('Living-Room-TV', 'OnePlus-13', 'zimaos', '*'))]),
        '/api/diagnostics/interface/get_arp': [{'mac': '02:00:00:00:00:01', 'ip': '10.10.0.20', 'intf': 'bridge0', 'intf_description': 'LAN', 'permanent': False, 'expired': False,
                                                'manufacturer': 'GIGA-BYTE TECHNOLOGY CO.,LTD.', 'hostname': ''}] + [
            {'mac': '02:00:00:00:01:%02x' % i, 'ip': '10.10.0.%d' % (30 + i), 'intf': 'bridge0', 'intf_description': 'LAN', 'permanent': False, 'expired': False, 'manufacturer': '', 'hostname': ''} for i in range(6)],
    }
    BIG['was'] = {k: MOCKS.get(k) for k in new}
    MOCKS.update(new)


def big_usage():
    now, out = int(time.time()), {}
    for i, (key, ip, gb) in enumerate((('02:00:00:00:00:01', '10.10.0.20', 43.8), ('ip:10.10.0.126', '10.10.0.126', 4.3), ('ip:10.10.0.228', '10.10.0.228', .77), ('02:00:00:00:01:00', '10.10.0.30', .6), ('ip:10.10.0.31', '10.10.0.31', .41),
                                       ('02:00:00:00:01:02', '10.10.0.32', .3), ('02:00:00:00:01:03', '10.10.0.33', .2), ('ip:10.10.0.99', '10.10.0.99', .11), ('02:00:00:00:01:04', '10.10.0.34', .05), ('02:00:00:00:01:05', '10.10.0.35', .02),
                                       ('02:00:00:00:01:01', '10.10.0.31', .01), ('02:00:00:00:01:09', '10.10.0.39', .004))):
        d, u = int(gb * 1e9), int(gb * 8e7)
        out[key] = {'day': [d, u], 'all': [d * 30, u * 30], 'first': now - 86400 * 60, 'last': now, 'ip': ip, 'hours': [int((d + u) / 24 * (1 + math.sin(h / 3 + i))) for h in range(24)]}
    return {'ok': True, 'now': now, 'since': now - 86400 * 60, 'devices': out}


def device_usage():
    """Internet data per device, as trafficmap.py devices answers"""
    if BIG['on']:
        return big_usage()
    now = int(time.time())
    arp = MOCKS['/api/diagnostics/interface/get_arp']
    out = {}
    for i, a in enumerate(arp):
        if a.get('expired') or a['ip'].startswith('100.') or a['mac'].startswith('00:0d:b9'):
            continue
        day = [(i + 1) * 731_000_000 % 9_000_000_000, (i + 1) * 61_000_000 % 900_000_000]
        out[a['mac']] = {'day': day, 'all': [day[0] * (40 + i * 7), day[1] * (35 + i * 5)], 'first': now - (60 + i) * 86400,
                         'last': now, 'ip': a['ip']}
    import wifirig
    for i, (mac, _, ip, *_) in enumerate(wifirig.WHO):                    # the devices of the Wi-Fi page
        day = [[4_100_000_000, 210_000_000], [9_800_000_000, 640_000_000], [15_200_000_000, 1_900_000_000], [88_000_000, 6_300_000_000], [900_000, 400_000]][i]
        out.setdefault(mac, {'day': day, 'all': [day[0] * 40, day[1] * 35], 'first': now - 60 * 86400, 'last': now, 'ip': ip})
    for i, e in enumerate(out.values()):
        e['hours'] = [int(sum(e['day']) / 24 * (1 + math.sin(h / 3 + i))) for h in range(24)]
    return {'ok': True, 'now': now, 'since': now - 90 * 86400, 'devices': out}


# UniSense updates: a newer release is out; "run" goes through running to done
UPDATE = {'phase': 'idle', 't': 0}


# dev logs: the real devlog.py on a scratch folder (the API's own file reads are mirrored here)
DEVLOG_DB = None


def devlog_dir():
    global DEVLOG_DB
    if DEVLOG_DB is None:
        import tempfile
        DEVLOG_DB = tempfile.mkdtemp(prefix='unisense-devlog-')
    return DEVLOG_DB


def devlog_run(*args):
    import subprocess
    import sys
    env = dict(os.environ, UNISENSE_DB=devlog_dir(), UNISENSE_CONFIG='/nonexistent',
               UNISENSE_VERSION_FILE=str(THEME / 'VERSION'))
    r = subprocess.run([sys.executable, str(HERE.parents[1] / 'misc/theme-unisense/src/opnsense/scripts/unisense/devlog.py')] +
                       list(args), capture_output=True, text=True, env=env, timeout=120)
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {'ok': False, 'error': (r.stderr or r.stdout)[-300:]}


def devlog_flag():
    try:
        with open(os.path.join(devlog_dir(), 'devlog', 'on.json')) as f:
            d = json.load(f)
        return d if d.get('until', 0) > time.time() else None
    except (OSError, ValueError):
        return None


def devlog_api(name, body):
    """what DevlogController does: everything through devlog.py (configd on a firewall)"""
    import base64
    from urllib.parse import parse_qs
    form = {k: v[0] for k, v in parse_qs((body or b'').decode()).items()}
    if name in ('state', 'status'):
        return devlog_run(name)
    if name == 'start':
        if form.get('hours') not in ('1', '6', '24'):
            return {'ok': False, 'error': 'hours must be 1, 6 or 24'}
        return devlog_run('start', form['hours'])
    if name in ('stop', 'clear'):
        return devlog_run(name)
    if name == 'export':
        return devlog_run('export_start', '0' if form.get('anon') == '0' else '1')
    if name == 'size':
        if form.get('mb') not in ('20', '100', '500', '2000', '0'):
            return {'ok': False, 'error': 'size must be 20, 100, 500, 2000 or 0 (no limit)'}
        return devlog_run('size', form['mb'])
    if name == 'client':
        events = json.loads(form.get('events') or '[]')
        for e in events:
            if isinstance(e.get('t'), (int, float)):
                e['t'] = e['t'] / 1000.0
        DEVLOG_SEEN.extend(events)
        payload = base64.urlsafe_b64encode(json.dumps(events).encode()).decode().rstrip('=')
        return devlog_run('client', payload)
    return {'ok': False, 'error': 'unknown'}


DEVLOG_SEEN = []


def update_api(name, body):
    ver = (Path(__file__).resolve().parents[2] / 'misc/theme-unisense/src/opnsense/www/themes/unisense/VERSION').read_text().strip()
    a, b, c = (int(x) for x in ver.split('.'))
    nxt = '%d.%d.0' % (a, b + 1)
    if name == 'auto':
        UPDATE['auto'] = b'auto=1' in (body or b'')
    if name == 'run':
        UPDATE.update(phase='running', t=time.time())
        return {'ok': True, 'started': True, 'version': nxt}
    if name == 'check':
        UPDATE['checks'] = UPDATE.get('checks', 0) + 1
        UPDATE['stale'] = False              # GitHub answered: the newer release is known now
    st = {'ok': True, 'current': ver, 'latest': nxt, 'available': UPDATE['phase'] == 'idle',
          'url': 'https://github.com/ox1d3x3/unisense/releases/tag/v' + nxt, 'checked': int(time.time()) - 3600,
          'error': None, 'running': False, 'last': None, 'auto': UPDATE.get('auto', True)}
    if UPDATE.get('stale'):                  # tests: the last check was before the release
        st.update(latest=ver, available=False, checked=int(time.time()) - 2 * 86400)
    if UPDATE['phase'] == 'running':
        if time.time() - UPDATE['t'] < 3:
            st.update(running=True, log=['Downloading the installer of release ' + nxt, 'Checksum OK', '==> Installing the theme'])
        else:
            UPDATE['phase'] = 'done'
    if UPDATE['phase'] == 'done':
        st.update(current=nxt, available=False, last={'version': nxt, 'from': ver, 'ok': True, 'done': int(time.time()), 'error': None})
    return st


# the line test. kind: jumps (the shaper helps), steady, elsewhere (it does not help), evening (it helps at 80% only), server (no answer);
# secs: how long a test takes here. low: the low-ping mode; sets: what the page saved
LINE = {'kind': 'jumps', 'secs': 2.5, 'at': 0, 'tests': [], 'error': '', 'low': None, 'sets': [], 'others': 0, 'refuse': '', 'last': [0, 0]}


def line_result(t):
    """what linetest.py keeps of a test"""
    L = LINE
    low = L['low']
    full = {'jumps': [118, 171], 'steady': [5, 7], 'elsewhere': [96, 120], 'evening': [118, 171]}.get(L['kind'], [0, 0])
    if low and (L['kind'] == 'jumps' or L['kind'] == 'evening' and low[0] < 45000):
        full = [6, 5]
    rate = [min(52.4e6, low[0] * 975 if low else 1e12), min(18.6e6, low[1] * 975 if low else 1e12)]
    way = lambda i: {'n': 80, 'loss': 1.3 if full[i] > 50 else 0, 'ms': 9.4 + full[i], 'p90': 9.9 + full[i] * 1.12, 'max': 12 + full[i] * 1.5, 'jitter': 2.1, 'bits': int(rate[i]), 'low': int(rate[i] * .9),
                     'bytes': int(rate[i] * 1.2), 'error': '', 'secs': 10}
    line = [['q', 9 + (i % 4) * .3, 0, 300000, 90000] for i in range(28)]
    for w, i in (('d', 0), ('u', 1)):
        line += [[w, round(9.4 + full[i] * min(1, j / 7) + (j * 7 % 5), 1), 1 if full[i] > 50 and j == 22 else 0, int(rate[0] * min(1, j / 5)) if i == 0 else 400000, int(rate[1] * min(1, j / 5)) if i else 600000] for j in range(38)]
    return {'t': int(t), 'mode': low, 'target': '1.1.1.1', 'quiet': {'n': 80, 'loss': 0, 'ms': 9.4, 'p90': 9.8, 'max': 12.1, 'jitter': 0.7}, 'down': way(0), 'up': way(1), 'others': [300000, 90000], 'line': line,
            'regions': [['Sydney', 49.8], ['Melbourne', 53.1], ['Singapore', 58.4], ['Tokyo', 118.0], ['Mumbai', 131.5], ['Seoul', 139.2]], 'bytes': int(sum(rate) * 1.2), 'secs': 34}


def line_status():
    L, now = LINE, time.time()
    if L['at'] and now - L['at'] >= L['secs']:
        if L['kind'] == 'server':
            L['error'] = 'no-server'
        elif not L['error']:
            L['tests'].insert(0, line_result(max(int(now), L['tests'][0]['t'] + 1 if L['tests'] else 0)))
        L['at'], L['over'] = 0, now
    run = None
    if L['at']:
        part = (now - L['at']) / L['secs']
        n = int(part * 104)
        run = {'t': int(L['at']), 'step': ['quiet', 'regions', 'download', 'download', 'upload', 'upload'][min(5, int(part * 6))], 'done': round(part * 34, 1), 'line': line_result(now)['line'][:n]}
    elif L.get('over'):
        run = {'t': int(L['over']), 'over': True, 'error': L['error']}
    return {'ok': True, 'now': int(now), 'running': bool(L['at']), 'run': run, 'secs': 34, 'server': 'speed.cloudflare.com', 'tests': L['tests']}


def line_mode():
    L = LINE
    return {'ok': True, 'on': bool(L['low']), 'down': L['last'][0], 'up': L['last'][1], 'since': int(time.time()) - 600, 'works': True if L['low'] else None, 'wan': {'key': 'wan', 'name': 'WAN'}, 'top': [54900000, 17000000],
            'others': L['others'] if not (L['low'] and L.get('waits')) else 0, 'waiting': L['others'] if L['low'] and L.get('waits') else 0, 'found': [
                {'name': 'WAN & <b>up</b>', 'way': 'out', 'queue': False, 'scheduler': 'fq_codel', 'kbit': 20000}, {'name': 'Download', 'way': 'in', 'queue': True, 'scheduler': 'fq_codel', 'kbit': 900000}][:L['others']]}


ACTIVITY = {'state': 'back', 'calls': 0, 'fail': False, 'watch': ''}      # watch: '', 'here' or 'gone' (a camera and a printer)


def activity(days):
    """activity.py's answer: an access point that was away for 2 h 22 min (tests: 'gone' = still away, 'quiet' = nothing at all)"""
    now, A = int(time.time()), ACTIVITY
    A['calls'] += 1
    if A['fail']:
        return {'ok': False, 'error': 'no answer from configd'}
    start = now - days * 86400
    H, D = 3600, 86400
    a = now - 5 * H
    ev = [{'t': a, 'end': 0 if A['state'] == 'gone' else a + 8520, 'kind': 'ap', 'name': 'Upstairs'},
          {'t': now - D - 2 * H, 'kind': 'update', 'version': '1.54.1', 'from': '1.54.0', 'ok': True, 'error': ''},
          {'t': now - D - 3 * H, 'kind': 'new', 'mac': '3c:5a:b4:77:88:99', 'name': 'Pixel-8', 'ip': '192.168.1.61'},
          {'t': now - 2 * D, 'kind': 'alert', 'name': 'driveway-cam (192.168.20.15)', 'remote': '1.10.16.9', 'org': 'CHINANET', 'cc': 'CN', 'source': 'Spamhaus DROP'},
          {'t': now - 2 * D - 4 * H, 'end': now - 2 * D - 4 * H + 340, 'kind': 'internet'}, {'t': now - 3 * D, 'kind': 'boot', 'off': 95},
          {'t': now - 3 * D - H, 'kind': 'wifi', 'what': 'changed', 'name': 'Upstairs', 'a': ''},
          {'t': now - 4 * D, 'kind': 'list-back', 'name': 'CINS Army'}, {'t': now - 4 * D - 6 * H, 'kind': 'list-error', 'name': 'CINS Army'},
          {'t': now - 5 * D, 'kind': 'request', 'name': 'Sam', 'status': 'approved'},
          {'t': now - 12 * D, 'end': now - 12 * D + 60, 'kind': 'internet'}] if A['state'] != 'quiet' else []
    cam = [{'t': now - 2400, 'end': 0, 'kind': 'gone', 'mac': 'ec:71:db:00:00:02', 'name': 'Front door camera'}] if A['watch'] == 'gone' else []
    cam += [{'t': now - D - H, 'end': now - D - H + 900, 'kind': 'gone', 'mac': 'ec:71:db:00:00:02', 'name': 'Front door camera'}] if A['watch'] else []
    ev = [e for e in sorted(ev + cam, key=lambda e: -e['t']) if (e.get('end', e['t']) or now) >= start]
    out = lambda k: [[e['t'], e['end']] for e in reversed(ev) if e['kind'] == k]
    boots = [[e['t'] - e['off'], e['t']] for e in ev if e['kind'] == 'boot']

    def lane(kind, name, outs, since):
        lost = sum((b or now) - x for x, b in outs)
        return {'kind': kind, 'id': kind, 'name': name, 'since': since, 'outs': outs, 'up': round(100 - 100 * lost / (now - max(since, start)), 2), 'down': outs[-1][0] if outs and not outs[-1][1] else 0}
    return {'ok': True, 'now': now, 'days': days, 'events': ev, 'more': 0, 'missing': [], 'channels': [],
            'lanes': [lane('internet', '', out('internet'), now - 40 * D), lane('firewall', '', boots, now - 40 * D), lane('ap', 'Upstairs', out('ap'), now - 6 * D)] +
            ([lane('device', 'Front door camera', out('gone'), now - 3 * D), dict(lane('device', 'Office printer', [], now - 60), up=None, new=True)] if A['watch'] else []),
            'blocked': {time.strftime('%Y-%m-%d', time.localtime(now - i * D)): 6100 + i * 137 for i in range(days)} if A['state'] != 'quiet' else {}}


T_START = time.time()
WAN_CTR = {'t': None, 'rx': 0.0, 'tx': 0.0}


def traffic_counters():
    """interface counters that grow like a real line: bursty, about 40 / 6 Mb/s on WAN, never
    going down"""
    now = time.time()
    if WAN_CTR['t'] is not None:
        dt = max(0.0, now - WAN_CTR['t'])
        burst = random.choice((0.3, 0.6, 1.0, 1.0, 1.4, 2.2))
        WAN_CTR['rx'] += dt * 40e6 / 8 * burst * random.uniform(0.7, 1.3)
        WAN_CTR['tx'] += dt * 6e6 / 8 * random.uniform(0.4, 1.8)
    WAN_CTR['t'] = now
    out = {'interfaces': {}, 'time': now}
    for k, v in IFACES.items():
        row = dict(v)
        if k == 'wan':
            row['bytes received'] = str(int(v['bytes received']) + int(WAN_CTR['rx']))
            row['bytes transmitted'] = str(int(v['bytes transmitted']) + int(WAN_CTR['tx']))
        out['interfaces'][k] = row
    return out


NAME_RE = re.compile(r'^[^\x00-\x1f\x7f<>]{0,64}$')
ICON_RE = re.compile(r'^(|auto|laptop|desktop|mobile|tablet|tv|game|server|nas|printer|camera|ap|switch|router|iot|speaker|watch|car|other)$')
NOT_FOUND = set()   # endpoints that should answer 404 (none by default)


def validate_label(dev, own_uuid):
    """mirror of the NetworkMap.xml model constraints"""
    errs = {}
    mac = str(dev.get('mac', ''))
    if not re.match(r'^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$', mac):
        errs['device.mac'] = 'Invalid MAC address.'
    elif any(v['mac'] == mac.lower() and u != own_uuid for u, v in LABELS.items()):
        errs['device.mac'] = 'This device already has a label.'
    if not NAME_RE.match(str(dev.get('name', ''))):
        errs['device.name'] = 'Use up to 64 characters (no < or >).'
    if not ICON_RE.match(str(dev.get('icon', ''))):
        errs['device.icon'] = 'Unknown icon.'
    if dev.get('parent') and not re.match(r'^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$', str(dev['parent'])):
        errs['device.parent'] = 'Choose a device from the map.'
    if not re.match(r'^(|[a-z][a-z0-9_]{0,31})$', str(dev.get('made', ''))):
        errs['device.made'] = 'Choose one of your networks.'
    if not re.match(r'^(|[a-z][a-z0-9_]{0,14}[0-9])$', str(dev.get('port', ''))):
        errs['device.port'] = "Choose one of the firewall's ports."
    if str(dev.get('color', '')) not in ('', 'blue', 'purple', 'teal', 'amber', 'pink', 'green', 'red', 'slate'):
        errs['device.color'] = 'Choose one of the cable colours.'
    if str(dev.get('link', '')) not in ('', 'cable', 'wifi'):
        errs['device.link'] = 'Choose cable or Wi-Fi.'
    return errs


def demo_aps():
    """one access point (the demo network's u6-lite is it) with five devices, one of them gone"""
    now = int(time.time())
    uid = '11111111-2222-3333-4444-555555555555'

    def w(ssid, band, ch, sig, down, up, on=True):
        return {'ap': uid, 'ssid': ssid, 'band': band, 'channel': ch, 'signal': sig, 'down': down, 'up': up, 'now': on, 't': now if on else now - 7200}
    Handler.APS['aps'] = [{'id': uid, 'name': 'Upstairs AP', 'page': 'https://192.168.1.2/', 'tls': True, 'ok': True, 'error': '', 'seen': now, 'clients': 4,
                           'host': 'Upstairs', 'model': 'GL.iNet GL-MT6000', 'os': 'OpenWrt 25.12.4 r32933', 'uniwrt': '2.1.0', 'uptime': 1234567, 'load': 0.12,
                           'mem': [1000000000, 620000000], 'router': False, 'macs': ['b4:fb:e4:12:34:56', 'b4:fb:e4:12:34:57'],
                           'radios': [{'dev': 'phy0-ap0', 'ssid': 'Home', 'band': '2.4', 'channel': 6, 'busy': 41, 'up': True, 'clients': 1},
                                      {'dev': 'phy1-ap0', 'ssid': 'Home', 'band': '5', 'channel': 36, 'busy': 12, 'up': True, 'clients': 3}]}]
    Handler.APS['wifi'] = {'a4:83:e7:11:22:33': w('Home', '5', 36, -48, 1201, 1201), '3c:5a:b4:77:88:99': w('Home', '5', 36, -63, 866, 720),
                           '7c:2e:0d:de:ad:01': w('Home', '5', 36, -72, 433, 325), '24:62:ab:00:00:01': w('Home', '2.4', 6, -82, 72, 6),
                           '8c:85:90:00:00:09': w('Home', '5', 36, -60, 800, 700, False)}


LIMITS = {'rows': [], 'error': '', 'say': '', 'sent': []}            # speed limits (api/unisense/limits), for the page tests


class Handler(SimpleHTTPRequestHandler):
    core_www = None
    pages = None

    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        # like OPNsense's Response.php: htmlspecialchars(json, ENT_NOQUOTES)
        body = json.dumps(obj).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except BrokenPipeError:              # the page was left meanwhile
            pass

    def _sse(self, gen, count=30, interval=0.5):
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.send_header('Cache-Control', 'no-cache')
        self.end_headers()
        try:
            for i in range(count):
                self.wfile.write(f'data: {json.dumps(gen(i))}\n\n'.encode())
                self.wfile.flush()
                time.sleep(interval)
        except (BrokenPipeError, ConnectionResetError):
            pass

    # Q-Feeds and CrowdSec as their own APIs answer (tests switch them; 'deny': no privilege, 'slow': Apply takes 4 s)
    ADDONS = {'qfeeds': {'installed': True, 'key': True, 'dns': False}, 'crowdsec': {'installed': True, 'bouncer': True, 'agent': True},
              'deny': False, 'slow': False, 'calls': []}

    RATES = {'fail': False, 'calls': 0, 'top': 0}

    def addon_api(self, path):
        A = Handler.ADDONS
        body = self.sh_body()
        A['calls'].append([path, body])
        k = 'qfeeds' if path.startswith('/api/q_feeds/') else 'crowdsec'
        if not A[k]['installed']:
            return self._json({'errorMessage': 'Endpoint not found'}, 404)
        if A['deny']:
            return self._json({'status': 403, 'message': 'Forbidden'}, 403)
        if self.command != 'POST':
            return self._json({'result': 'failed'})
        if path in ('/api/q_feeds/settings/set', '/api/crowdsec/general/set'):
            v = (body.get('connect', {}).get('general', {}).get('enable_unbound_bl') if k == 'qfeeds'
                 else body.get('general', {}).get('firewall_bouncer_enabled'))
            if v not in ('0', '1'):
                return self._json({'result': 'failed', 'validations': {'x': 'bad value'}})
            A[k]['dns' if k == 'qfeeds' else 'bouncer'] = v == '1'
            return self._json({'result': 'saved'})
        if path in ('/api/q_feeds/settings/reconfigure', '/api/crowdsec/service/reconfigure'):
            if A['slow']:
                time.sleep(4)
            return self._json({'status': 'ok'})
        return self._json({'errorMessage': 'Endpoint not found'}, 404)

    # access points as accesspoints.py answers (tests fill 'aps' and 'wifi'; 'off': no privilege)
    APS = {'off': False, 'aps': [], 'wifi': {}, 'calls': [], 'refuse': '', 'slow': 0, 'asked': 0, 'skew': 0}

    def aps_api(self, name):
        A = Handler.APS
        if A['off']:
            return self._json({'status': 403, 'message': 'Forbidden'}, 403)
        full = {'ok': True, 't': int(time.time()) + A['skew'], 'aps': A['aps'],
                'wifi': {m: dict(w, t=w['t'] + A['skew']) for m, w in A['wifi'].items()}, 'cable': A.get('cable', {})}
        if name == 'status':
            A['asked'] += 1
            time.sleep(A['slow'])
            return self._json(full)
        body = self.sh_body()
        A['calls'].append([name, body])
        if name == 'add':
            if not str(body.get('code', '')).startswith('USAP1.'):
                return self._json({'result': 'failed', 'reason': 'code'})
            if A['refuse']:
                return self._json({'result': 'failed', 'reason': 'answer', 'url': 'https://192.168.1.2/ubus', 'error': A['refuse']})
            demo_aps()
            full.update(aps=A['aps'], wifi=A['wifi'])
            return self._json({'result': 'saved', 'uuid': A['aps'][0]['id'], 'again': False, 'status': full})
        if name.startswith('del/'):
            A['aps'] = [a for a in A['aps'] if a['id'] != name[4:]]
            A['wifi'] = {m: w for m, w in A['wifi'].items() if w['ap'] != name[4:]}
            return self._json({'result': 'saved'})
        return self._json({'errorMessage': 'Endpoint not found'}, 404)

    def wifi_api(self, name):
        """the Wi-Fi page: UniSense's own wifi.py and wifilog.py against two fake access points (wifirig.py)"""
        import wifirig
        return self._json(wifirig.api(name, self.command, self.sh_body() if self.command == 'POST' else {}, self.PR['blocked']))

    def api(self):
        path = urlparse(self.path).path
        if Firmware.away():
            return self._json({'errorMessage': 'Bad gateway'}, 502)
        if path.startswith('/api/core/firmware/') or path.startswith('/api/core/snapshots/'):
            code, d = Firmware.api(path, self.command, self.sh_body() if self.command == 'POST' else {})
            return self._json(d, code)
        if path == '/api/diagnostics/system/system_time' and Firmware.S['boot']:
            t = int(time.time() - Firmware.S['boot'])
            return self._json(dict(MOCKS[path], uptime='00:%02d:%02d' % (t // 60, t % 60)))
        if path == '/api/unisense/limits/get':
            return self._json({'ok': True, 'error': LIMITS['error'], 'limits': LIMITS['rows']})
        if path == '/api/unisense/limits/set':
            b = self.sh_body()
            LIMITS['sent'].append(b)
            if LIMITS['say']:
                return self._json({'ok': False, 'error': LIMITS['say']})
            LIMITS['rows'] = [x for x in LIMITS['rows'] if (x['kind'], x['who']) != (b['kind'], b['who'])]
            if b['down'] or b['up']:
                LIMITS['rows'].append({k: b[k] for k in ('kind', 'who', 'down', 'up')})
            LIMITS['error'] = ''
            return self._json({'ok': True, 'error': ''})
        if path.startswith('/api/unisense/wifi/'):
            return self.wifi_api(path[len('/api/unisense/wifi/'):])
        if path.startswith('/api/q_feeds/') or path.startswith('/api/crowdsec/'):
            return self.addon_api(path)
        if path.startswith('/api/unisense/trafficmap/'):
            return self.trafficmap_api(path[len('/api/unisense/trafficmap/'):])
        if path.startswith('/api/unisense/privacy/'):
            return self.privacy_api(path[len('/api/unisense/privacy/'):])
        if path.startswith('/api/unisense/shield/'):
            return self.shield_api(path[len('/api/unisense/shield/'):])
        if path.startswith('/api/unisense/profiles/'):
            return self.profiles_api(path[len('/api/unisense/profiles/'):])
        if path.startswith('/api/unisense/accesspoints/'):
            return self.aps_api(path[len('/api/unisense/accesspoints/'):])
        if path == '/api/unisense/networkmap/usage':
            return self._json(device_usage())
        if path.startswith('/api/unisense/networkmap/'):
            return self.labels_api(path[len('/api/unisense/networkmap/'):])
        if path == '/api/unisense/linetest/status':
            return self._json(line_status())
        if path == '/api/unisense/linetest/mode':
            return self._json(line_mode())
        if path.startswith('/api/unisense/activity/list'):
            return self._json(activity(int(path.rsplit('/', 1)[1])))
        if path == '/api/unisense/internet/ping':
            return self._json(internet_status(True))
        if path == '/api/unisense/internet/status':
            return self._json(internet_status())
        if path.startswith('/api/unisense/devlog/download/'):
            import base64
            name = path.rsplit('/', 1)[-1]
            data, off, ok = b'', 0, bool(re.match(r'^unisense-devlog-\d{8}-\d{6}\.tar\.gz$', name))
            while ok:
                got = devlog_run('fetch', name, str(off))
                if not got.get('ok'):
                    ok = False
                    break
                data += base64.b64decode(got['data'])
                off = got['next']
                if off >= got['size']:
                    break
            if not ok:
                return self._json({'ok': False, 'error': 'no such export'}, 404)
            self.send_response(200)
            self.send_header('Content-Type', 'application/gzip')
            self.send_header('Content-Disposition', 'attachment; filename=' + name)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return None
        if path.startswith('/api/unisense/devlog/'):
            return self._json(devlog_api(path.rsplit('/', 1)[-1], getattr(self, 'body', b'')))
        if path.startswith('/api/unisense/update/'):
            return self._json(update_api(path.rsplit('/', 1)[-1], getattr(self, 'body', b'')))
        if path == '/api/diagnostics/traffic/interface':
            return self._json(traffic_counters())
        if path in NOT_FOUND:
            return self._json({'errorMessage': 'Endpoint not found', 'errorTitle': 'Error'}, 404)
        if path in ('/api/core/dashboard/get_dashboard', '/api/core/dashboard/get_defaults'):
            dash = DASHBOARD
            if getattr(Handler, 'DASH_PARTS', False):      # a card saved by 1.19–1.31: the seven old parts
                dash = json.loads(json.dumps(DASHBOARD))
                for w in dash['widgets']:
                    if w['id'] == 'unisenseinternet':
                        w['widget'] = {'parts': ['internet', 'system', 'info', 'interfaces', 'gateways', 'services', 'firewall'], 'graph': 'spikes'}
            if path.endswith('get_dashboard') and getattr(Handler, 'DASH_SAVED', None):
                dash = Handler.DASH_SAVED
            return self._json({'modules': dashboard_modules(self.core_www), 'dashboard': dash})
        if path == '/api/diagnostics/cpu_usage/stream':
            return self._sse(lambda i: {'total': 8 + random.randint(0, 9), 'user': 4 + random.randint(0, 4),
                                        'sys': 2 + random.randint(0, 3), 'intr': random.randint(0, 2)})
        if path.startswith('/api/diagnostics/traffic/stream'):
            t0 = time.time()
            return self._sse(lambda i: {'time': t0 + i, 'interfaces': {
                k: {'inbytes': random.randint(200000, 6000000), 'outbytes': random.randint(50000, 1500000)}
                for k in IFACES}})
        if path.startswith('/api/diagnostics/traffic/top/'):
            Handler.RATES['top'] += 1
            ips = {'lan': ['192.168.1.20', '192.168.1.10', '192.168.1.31', '192.168.1.42'],
                   'opt1': ['192.168.20.15']}
            out = {}
            for intf in path.rsplit('/', 1)[1].split(','):
                # like real traffic: devices come and go between polls
                out[intf] = {'records': [{'address': ip, 'rate_bits_in': random.randint(20000, 90000000),
                                          'rate_bits_out': random.randint(10000, 9000000)}
                                         for ip in ips.get(intf, []) if random.random() < 0.6]}
            return self._json(out)
        if path == '/api/diagnostics/system/system_resources':
            # memory that moves a little, like a real box
            used = 2300 + int(120 * math.sin(time.time() / 9)) + random.randint(-25, 25)
            return self._json({'memory': {'total': '8361738240', 'total_frmt': '7974', 'used': str(used * 1048576),
                                          'used_frmt': str(used), 'arc': '1073741824', 'arc_frmt': '1024'}})
        if path == '/api/diagnostics/firewall/stream_log':
            rules = [('r1', 'Default deny / state violation rule', 'block', 'wan'),
                     ('r2', 'Allow LAN to any', 'pass', 'lan'),
                     ('r3', 'Block IOT to LAN', 'block', 'opt1'),
                     ('r4', 'Allow GUEST DNS', 'pass', 'opt2')]
            cnt = {}

            def ev(i):
                rid, label, act, intf = random.choice(rules)
                cnt[rid] = cnt.get(rid, 0) + random.randint(1, 30)
                return {'rid': rid, 'label': label, 'action': act, 'interface': intf, 'counter': cnt[rid],
                        'rulenr': '10', '__timestamp__': time.strftime('%Y-%m-%dT%H:%M:%S'),
                        'src': f'192.168.1.{random.randint(2, 200)}', 'dst': f'1.1.{random.randint(1, 9)}.1',
                        'dstport': str(random.choice([53, 443, 80, 123]))}
            return self._sse(ev, count=40, interval=0.2)
        if path == '/api/kea/leases4/search' and os.environ.get('UNISENSE_HARNESS_XSS'):
            data = json.loads(json.dumps(MOCKS[path]))
            data['rows'][-1]['hostname'] = '<img src=x onerror=alert(1)>'
            return self._json(data)
        for key in (path, path.rstrip('/'), path.rstrip('/') + '/'):
            if key in MOCKS:
                return self._json(MOCKS[key])
        if '/search' in path or path.rstrip('/').endswith('/stats') or self.command == 'POST':
            return self._json(grid([]))
        return self._json({})

    def labels_api(self, action):
        parts = action.strip('/').split('/')
        name, arg = parts[0], (parts[1] if len(parts) > 1 else None)
        body = {}
        if getattr(self, 'body', b''):
            try:
                body = json.loads(self.body.decode())
            except ValueError:
                body = {}
        if name == 'ports':
            return self._json(PORTS)
        if name == 'story':
            arg = arg.replace('%3A', ':')
            STORIES.append(arg)
            now = int(time.time())
            first = now // 3600 * 3600 - 23 * 3600
            wifi = arg == '3c:5a:b4:77:88:99'
            return self._json({'ok': True, 'now': now, 'mac': arg, 'missing': [], 'data': [[first + i * 3600, int(4e8 * abs((i % 12) - 6)), int(5e7 * ((i * 7) % 5))] for i in range(24)],
                               'signal': [[-58 - (i % 9) * 2.5, -61 - (i % 9) * 3] if i > 6 else None for i in range(48)] if wifi else [],
                               'events': [{'t': now - 1800, 'kind': 'alert'}] + ([{'t': now - 7200, 'kind': 'moved', 'ap': 'Attic &amp; <b>roof</b>', 'from': 'Hall', 'band': '5'}, {'t': now - 9000, 'kind': 'joined', 'ap': 'Hall', 'from': 'Home', 'band': '5'},
                                          {'t': now - 30000, 'kind': 'left', 'ap': 'Hall', 'from': 'Home', 'band': '5'}] if wifi else [])})
        if name == 'porthistory':
            return self._json((PortLog.mod or PortLog.use()).history(int(arg or 1)))
        if name == 'portkeep':
            return self._json((PortLog.mod or PortLog.use()).keep(body.get('on') is True))
        if name == 'search_device':
            return self._json(grid([dict(uuid=u, **v) for u, v in sorted(LABELS.items())]))
        if name == 'forgotten':      # last seen only when asked (?seen=1), like the controller
            ask = 'seen=1' in urlparse(self.path).query
            return self._json({'forgotten': [{'mac': m, 't': w, 'seen': SEEN.get(m, 0) if ask else 0}
                                             for m, w in sorted(FORGOTTEN.items())]})
        if name == 'layout':
            return self._json({'layout': LAYOUT})
        if name == 'rates':        # trafficmap.py rates; tests make it fail through /__rates
            Handler.RATES['calls'] += 1
            if Handler.RATES['fail']:
                return self._json({'ok': False, 'rates': {}})
            ips = ['192.168.1.20', '192.168.1.10', '192.168.1.31', '192.168.1.42', '192.168.20.15']
            rates = {ip: [random.randint(20000, 90000000), random.randint(10000, 9000000)] for ip in ips if random.random() < 0.6}
            # per MAC: the PS5 also has IPv6 traffic its address alone wouldn't show (tests look for 7 Mbps down)
            return self._json({'ok': True, 'interval': 4.0, 'rates': rates,
                               'macs': {'7c:2e:0d:de:ad:01': [7000000, 300000], '9c:5a:81:00:00:31': [23400000, 1200000], 'd8:3a:dd:00:00:15': [40000, 3100000]} if Handler.RATES.get('mac', True) else {}})
        if self.command != 'POST':
            return self._json({'errorMessage': 'POST required'}, 405)
        if name in ('add_device', 'set_device'):
            dev = body.get('device') or {}
            errs = validate_label(dev, None if name == 'add_device' else arg)
            if errs:
                return self._json({'result': 'failed', 'validations': errs})
            uid = arg if name == 'set_device' else str(uuid.uuid4())
            if name == 'set_device' and uid not in LABELS:
                return self._json({'result': 'failed'})
            LABELS[uid] = {'mac': dev['mac'].lower(), 'name': dev.get('name', ''), 'icon': dev.get('icon', ''),
                           'parent': str(dev.get('parent', '')).lower(), 'link': str(dev.get('link', '')),
                           'port': str(dev.get('port', '')), 'color': str(dev.get('color', '')), 'made': str(dev.get('made', ''))}
            return self._json({'result': 'saved', 'uuid': uid} if name == 'add_device' else {'result': 'saved'})
        if name == 'saveLayout':
            lay = body.get('layout') if isinstance(body.get('layout'), dict) else {}
            LAYOUT.clear()
            LAYOUT.update({k.lower(): [int(v[0]), int(v[1])] for k, v in lay.items() if isinstance(v, list) and len(v) >= 2})
            return self._json({'result': 'saved'})
        if name == 'forget':      # like NetworkmapController::forget(): guards, the label goes, one save
            mac = str(body.get('mac', '')).lower()
            if not re.match(r'^([0-9a-f]{2}:){5}[0-9a-f]{2}$', mac):
                return self._json({'result': 'failed', 'error': 'invalid MAC address'})
            pr = self.PR
            reason = 'blocked' if mac in pr['blocked'] else 'quarantine' if mac in pr['quarantine'] else \
                'profile' if any(mac in x['devices'] for x in pr['profiles']) else ''
            if reason:
                return self._json({'result': 'failed', 'reason': reason})
            label = None
            for u, v in list(LABELS.items()):
                if v['mac'] == mac:
                    label = {k: v[k] for k in ('name', 'icon', 'parent', 'link', 'port', 'color', 'made')}
                    del LABELS[u]
            FORGOTTEN[mac] = int(time.time())
            return self._json({'result': 'saved', 'mac': mac, 'label': label})
        if name == 'unforget':
            mac = str(body.get('mac', '')).lower()
            FORGOTTEN.pop(mac, None)
            lab = body.get('label')
            if isinstance(lab, dict) and not any(v['mac'] == mac for v in LABELS.values()):
                LABELS[str(uuid.uuid4())] = dict({k: str(lab.get(k, '')) for k in ('name', 'icon', 'parent', 'link', 'port', 'color', 'made')}, mac=mac)
            return self._json({'result': 'saved', 'mac': mac})
        if name == 'del_device':
            if arg in LABELS:
                del LABELS[arg]
                return self._json({'result': 'deleted'})
            return self._json({'result': 'not found'})
        return self._json({'errorMessage': 'Endpoint not found'}, 404)

    def translate_path(self, path):
        p = urlparse(path).path
        if p.startswith('/ui/themes/unisense/'):
            return str(THEME / p[len('/ui/themes/unisense/'):])
        if p.startswith('/ui/') and (PLUGIN_WWW / p[4:]).is_file():
            return str(PLUGIN_WWW / p[4:])
        if p.startswith('/ui/'):
            return str(self.core_www / p[4:])
        if p.startswith('/pages/'):
            return str(self.pages / p[7:])
        return str(self.pages / 'missing')

    # OPNsense's real Content-Security-Policy headers. MVC pages
    # (ControllerBase) allow data:/blob: images; legacy PHP pages and the
    # sign-in page (guiconfig.inc) do not — "default-src 'self'" only.
    CSP_MVC = ("default-src 'self' ;img-src 'self' data: blob: ;script-src 'self' 'unsafe-inline' 'unsafe-eval' ;"
               "style-src 'self' 'unsafe-inline' 'unsafe-eval' ;")
    CSP_LEGACY = ("default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; "
                  "style-src 'self' 'unsafe-inline' 'unsafe-eval';")
    LEGACY_PAGES = ('legacy.html', 'login.html')

    def end_headers(self):
        p = urlparse(self.path).path
        if p.startswith('/pages/') and p.endswith('.html'):
            legacy = p.rsplit('/', 1)[-1] in self.LEGACY_PAGES
            self.send_header('Content-Security-Policy', self.CSP_LEGACY if legacy else self.CSP_MVC)
        super().end_headers()

    # ---- Traffic Map (scripts/unisense/trafficmap.py output) ----
    TM_COUNTRIES = [
        # cc, typical down/up (bit/s), connections, networks
        ('US', 48e6, 3.1e6, 142, [(15169, 'GOOGLE'), (16509, 'AMAZON-02'), (2906, 'AS-SSI'), (8075, 'MICROSOFT-CORP-MSN-AS-BLOCK')]),
        ('AU', 31e6, 1.2e6, 88, [(1221, 'ASN-TELSTRA Telstra Limited'), (13335, 'CLOUDFLARENET'), (4826, 'VOCUS-BACKBONE-AS')]),
        ('SG', 12e6, 0.9e6, 41, [(16509, 'AMAZON-02'), (32590, 'VALVE-CORPORATION')]),
        ('JP', 6.5e6, 0.4e6, 22, [(2516, 'KDDI KDDI CORPORATION'), (9370, 'SAKURA-B SAKURA Internet Inc.')]),
        ('NL', 2.2e6, 0.6e6, 17, [(60781, 'LEASEWEB-NL-AMS-01'), (1136, 'KPN')]),
        ('DE', 1.4e6, 0.3e6, 15, [(24940, 'HETZNER-AS'), (3320, 'DTAG Internet service provider operations')]),
        ('GB', 0.9e6, 0.2e6, 11, [(5089, 'NTL Virgin Media Limited')]),
        ('HK', 0.7e6, 0.1e6, 9, [(4515, 'ERX-STAR HKT PCCW-HKT DataCom Services')]),
        ('IN', 0.4e6, 0.08e6, 6, [(55836, 'RELIANCEJIO-IN Reliance Jio Infocomm Limited')]),
        ('FR', 0.25e6, 0.05e6, 5, [(16276, 'OVH')]),
        ('BR', 0.12e6, 0.03e6, 4, [(28573, 'Claro NXT Telecomunicacoes Ltda')]),
        ('CA', 0.09e6, 0.02e6, 3, [(812, 'ROGERS-COMMUNICATIONS')]),
        ('KR', 0.05e6, 0.01e6, 2, [(4766, 'KIXS-AS-KR Korea Telecom')]),
        ('NZ', 0.02e6, 0.004e6, 2, [(9500, 'VODAFONE-TRANSIT-AS-AP Vodafone NZ Ltd.')]),
        ('ZA', 0, 0, 1, [(37100, 'SEACOM-AS')]),
        ('??', 0.01e6, 0.002e6, 1, [(0, '')]),
    ]
    TM_TICK = [0]

    def trafficmap_api(self, action):
        if action == 'status':
            return self._json({'ok': True, 'db': self.tm_db()})
        if action == 'update':
            return self._json({'status': 'started'})
        if action.startswith('conns/'):
            return self._json(self.tm_conns(action.split('/', 1)[1].upper()))
        if action == 'history':
            return self._json(self.tm_history())
        if action == 'reset':
            return self._json({'ok': True})
        if action != 'flows':
            return self._json({'ok': False, 'error': 'unknown action'})
        self.TM_TICK[0] += 1
        first = self.TM_TICK[0] == 1
        countries = []
        tot = {'in_bps': 0, 'out_bps': 0, 'conns': 0, 'bytes_in': 0, 'bytes_out': 0}
        for cc, dn, up, conns, nets in self.TM_COUNTRIES:
            f = 0 if first else random.uniform(0.55, 1.45)
            c = {'cc': cc, 'in_bps': int(dn * f), 'out_bps': int(up * f), 'conns': conns,
                 'bytes_in': int(dn * 60), 'bytes_out': int(up * 60), 'asns': []}
            for i, (asn, name) in enumerate(nets):
                share = 0.6 / (i + 1)
                c['asns'].append({'asn': asn, 'name': name, 'in_bps': int(c['in_bps'] * share),
                                  'out_bps': int(c['out_bps'] * share), 'conns': max(1, conns // (i + 2)),
                                  'bytes': int((dn + up) * 60 * share)})
            countries.append(c)
            for k in tot:
                tot[k] += c[k]
        countries.sort(key=lambda c: (c['in_bps'] + c['out_bps'], c['bytes_in'] + c['bytes_out']), reverse=True)
        return self._json({'ok': True, 'ts': int(time.time()), 'interval': 0 if first else 3.0, 'home': 'AU',
                           'blocked': list(self.SH['countries']),
                           'db': self.tm_db(), 'totals': tot, 'countries': countries})

    # countries seen earlier but not right now (history only)
    TM_PAST = ['CN', 'IE', 'SE', 'FI', 'ES', 'IT', 'PL', 'TW', 'VN', 'TH', 'MY', 'ID', 'PH', 'AE', 'IL', 'MX', 'AR', 'CL',
               'CH', 'AT', 'BE', 'DK', 'NO', 'PT', 'CZ', 'RO', 'UA', 'TR', 'EG', 'NG', 'KE', 'RU']

    def tm_history(self):
        now = int(time.time())
        out = []
        for i, (cc, dn, up, conns, _) in enumerate(self.TM_COUNTRIES):
            out.append({'cc': cc, 'bytes_in': int(dn * 3600 * 9), 'bytes_out': int(up * 3600 * 9), 'conns': conns * 61,
                        'first': now - 86400 * 6, 'last': now})
        for i, cc in enumerate(self.TM_PAST):
            out.append({'cc': cc, 'bytes_in': int(4e9 / (i + 2) ** 1.6), 'bytes_out': int(4e8 / (i + 2) ** 1.6),
                        'conns': 200 // (i + 1) + 1, 'first': now - 86400 * 5, 'last': now - 3600 * (i * 3 + 1)})
        out.sort(key=lambda c: c['bytes_in'] + c['bytes_out'], reverse=True)
        return {'ok': True, 'ts': now, 'since': now - 86400 * 6, 'countries': out}

    TM_LOCAL = ['192.168.1.10', '192.168.1.20', '192.168.1.31', '192.168.1.42', '192.168.20.15', '192.168.1.5']
    TM_PORTS = [(443, 'HTTPS', 'tcp'), (443, 'HTTPS', 'udp'), (53, 'DNS', 'udp'), (123, 'NTP', 'udp'),
                (27015, 'Steam', 'udp'), (3478, 'STUN/TURN', 'udp'), (5228, 'Google push', 'tcp'), (8443, 'HTTPS alt', 'tcp')]

    def tm_conns(self, cc):
        if cc == 'UNKNOWN':
            cc = '??'
        rnd = random.Random(cc)
        rows = []
        for ccc, dn, up, conns, nets in self.TM_COUNTRIES:
            if cc not in ('ALL', ccc):
                continue
            for i in range(min(conns, 60)):
                asn, org = nets[i % len(nets)]
                port, svc, proto = self.TM_PORTS[rnd.randrange(len(self.TM_PORTS))]
                busy = i < 4
                rows.append({'proto': proto, 'local': self.TM_LOCAL[rnd.randrange(len(self.TM_LOCAL))],
                             'lport': str(rnd.randint(40000, 65000)),
                             'remote': '%d.%d.%d.%d' % (rnd.randint(1, 223), rnd.randint(0, 255), rnd.randint(0, 255), rnd.randint(1, 254)),
                             'rport': str(port), 'service': svc, 'cc': ccc, 'asn': asn, 'org': org,
                             'bytes_in': rnd.randint(2000, 90000000), 'bytes_out': rnd.randint(500, 9000000),
                             'in_bps': int(dn / 4 * random.uniform(.5, 1.5)) if busy else 0,
                             'out_bps': int(up / 4 * random.uniform(.5, 1.5)) if busy else 0, 'age': rnd.randint(2, 90000),
                             'flag': 'threat' if (ccc == 'NL' and i == 2) else ('scanner' if (ccc == 'DE' and i == 1) else '')})
        rows.sort(key=lambda r: (r['in_bps'] + r['out_bps'], r['bytes_in'] + r['bytes_out']), reverse=True)
        return {'ok': True, 'ts': int(time.time()), 'cc': cc, 'total': len(rows), 'interval': 3.0, 'conns': rows[:300]}

    # ---- Shield (scripts/unisense/shield.py output) ----
    SH = {'enabled': True, 'countries': ['RU', 'KP'], 'feeds': ['spamhaus', 'feodo', 'et', 'cins', 'dshield'],
          'allowlist': ['203.0.113.7'], 'vtkey': True, 'abuseipdbkey': False, 'autolookup': True, 'ack': 0, 'allows': {},
          'suri': '', 'ids': 'mine', 'ids_mute': []}        # suri: Suricata is '' (off), 'ids' or 'ips'
    SH_IDS = [('192.168.1.42', '142.11.240.191', '35361', 'out', 2045001, 'ET MALWARE Win32/LeftHook Stealer Browser Extension Config Inbound', 1, False, False, 'US', 'HOSTWINDS', 4, []),
              ('100.64.12.34', '185.220.101.34', '443', 'out', 2522034, 'ET MALWARE <b>CnC</b> & "Checkin" to a known server', 1, True, False, 'DE', 'ARTIKEL10', 212, ['185.220.101.%d' % i for i in range(20)]),
              ('192.168.20.15', '192.168.1.5', '445', 'lan', 2001569, 'ET SCAN Behavioral Unusual Port 445 traffic Potential Scan or Infection', 2, False, True, '', '', 31, ['192.168.1.10'])]

    def sh_ids(self):
        sh = self.SH
        if not sh['suri'] or sh['ids'] == 'off':
            return []
        now, dis = int(time.time()), sh.get('dismissed', set())
        return [{'device': d, 'remote': r, 'port': p, 'proto': 'tcp', 'dir': w, 'sid': i, 'sig': n, 'cat': 'A Network Trojan was detected', 'sev': v, 'door': o, 'stopped': x,
                 'cc': c, 'org': g, 'count': k, 'others': m, 'lists': [], 'source': 'Suricata', 'first': now - 7000, 'last': now - 400 * (j + 1), 'new': now - 400 * (j + 1) > sh['ack']}
                for j, (d, r, p, w, i, n, v, o, x, c, g, k, m) in enumerate(self.SH_IDS) if str(i) not in sh['ids_mute'] and '%s|s%d' % (d, i) not in dis]

    SH_FEEDS = [
        ('spamhaus', 'Spamhaus DROP', 'threat', True, 'Hijacked and criminal networks that should never be reached at all.', 1489),
        ('feodo', 'abuse.ch Feodo Tracker', 'threat', True, 'Active botnet command servers (Emotet, QakBot, Dridex …); often only a handful at a time.', 3),
        ('et', 'Emerging Threats compromised hosts', 'scanner', True, 'Hosts known to be compromised and attacking others.', 512),
        ('cins', 'CINS Army', 'scanner', True, 'Scanners and attackers seen by the Sentinel IPS network.', 14873),
        ('dshield', 'DShield top attackers', 'scanner', True, 'The networks attacking the most right now (SANS Internet Storm Center).', 20),
        ('blocklistde', 'blocklist.de', 'scanner', False, 'Hosts reported for SSH, mail and web attacks in the last 48 hours.', 0),
        ('tor', 'Tor exit nodes', 'scanner', False, 'Connections coming from the Tor network (your own Tor use is not affected).', 0),
    ]

    def sh_settings(self):
        sh = self.SH
        return {k: sh[k] for k in ('enabled', 'countries', 'feeds', 'allowlist', 'vtkey', 'abuseipdbkey', 'autolookup', 'ids', 'ids_mute')}

    def sh_status(self):
        now = int(time.time())
        sh = self.SH
        days = []
        for i in range(6, -1, -1):
            r = random.Random(i)
            days.append({'day': time.strftime('%Y-%m-%d', time.localtime(now - i * 86400)),
                         'counts': {'scanner-in': r.randint(300, 1400), 'threat-in': r.randint(5, 60),
                                    'country-in': r.randint(20, 300), 'country-out': r.randint(0, 6),
                                    'threat-out': 2 if i == 0 else r.randint(0, 1)}})
        week = {}
        for d in days:
            for k, v in d['counts'].items():
                week[k] = week.get(k, 0) + v
        feeds = [{'id': f, 'name': n, 'kind': k, 'default': dflt, 'about': a, 'home': 'https://example.org/',
                  'every': 900 if f == 'feodo' else 3600, 'enabled': f in sh['feeds'],
                  'entries': e if f in sh['feeds'] else 0, 'updated': now - 600 if f in sh['feeds'] else 0,
                  'checked': now - 600, 'error': ''} for f, n, k, dflt, a, e in self.SH_FEEDS]
        threat = sum(f['entries'] for f in feeds if f['enabled'] and f['kind'] == 'threat')
        scanner = sum(f['entries'] for f in feeds if f['enabled'] and f['kind'] == 'scanner')
        unseen = 0 if sh['ack'] > now - 3600 else 1
        return {'ok': True, 'ts': now, 'enabled': sh['enabled'], 'countries': sh['countries'], 'allow': sh['allowlist'],
                'feeds': feeds, 'tables': {'country': {'name': 'unisense_geoblock', 'entries': 18342 * len(sh['countries'])},
                                           'threat': {'name': 'unisense_threats', 'entries': threat if sh['enabled'] else 0},
                                           'scanner': {'name': 'unisense_scanners', 'entries': scanner if sh['enabled'] else 0}},
                'limit': 1000000, 'rules': ['country-in', 'country-out', 'scanner-in', 'threat-in', 'threat-out'],
                'updated': now - 600, 'stats': {'today': days[-1]['counts'], 'week': week, 'days': days},
                'alerts': unseen, 'alerts_total': 2, 'keys': {'vt': sh['vtkey'], 'abuseipdb': sh['abuseipdbkey'], 'auto': sh['autolookup']},
                'db': True, 'errors': [], 'home': 'AU',
                'ids': {'on': bool(sh['suri']), 'ips': sh['suri'] == 'ips', 'level': sh['ids'], 'today': [len(self.sh_ids()), 1204 if sh['suri'] else 0], 'last': now - 400,
                        'wan_only': bool(sh['suri']), 'log': bool(sh['suri']), 'muted': [{'sid': int(m), 'name': next((x[5] for x in self.SH_IDS if str(x[4]) == str(m)), '')} for m in sh['ids_mute']]},
                'protection': self.sh_protection(unseen), 'timeline': self.sh_timeline(), 'devices': self.sh_devices(),
                'allows': [{'net': n + '/32', 'addr': n, 'dur': d, 'until': u, 'added': now, 'forever': False}
                           for n, (d, u) in sorted(sh['allows'].items())] +
                          [{'net': a, 'addr': a, 'dur': 'forever', 'until': 0, 'added': 0, 'forever': True} for a in sh['allowlist']]}

    def sh_checks(self):
        return [
                {'id': 'https', 'ok': True, 'level': 'ok', 'title': 'Web GUI over HTTPS', 'detail': 'Logins to this page are encrypted.', 'url': '#'},
                {'id': 'ssh', 'ok': False, 'level': 'warn', 'title': 'No root password login over SSH',
                 'detail': 'SSH allows root to log in with a password. Use a key, or turn password login off.', 'url': '#'},
                {'id': 'bogons', 'ok': True, 'level': 'ok', 'title': 'Bogon addresses dropped on WAN', 'detail': 'Spoofed and unroutable sources are dropped on WAN.', 'url': '#'},
                {'id': 'dnssec', 'ok': True, 'level': 'ok', 'title': 'DNSSEC validation', 'detail': 'Forged DNS answers are rejected.', 'url': '#'},
                {'id': 'dnsbl', 'ok': False, 'level': 'info', 'title': 'DNS blocklist for malware domains',
                 'detail': 'Shield blocks bad addresses; Unbound can also block bad domain names. Turn on a blocklist under Services > Unbound DNS > Blocklist.', 'url': '#'},
                {'id': 'shield', 'ok': True, 'level': 'ok', 'title': 'Shield threat lists', 'detail': 'Botnet and criminal networks are blocked for every device.', 'url': '#'},
                {'id': 'exposed', 'ok': False, 'level': 'info', 'title': 'Nothing open to the whole Internet',
                 'detail': '2 port forward(s) and 0 WAN rule(s) accept connections from anywhere. Country blocking and the scanner lists protect them; limit the source where you can.', 'url': '#'}]

    def sh_protection(self, unseen):
        sh = self.SH
        chk = {c['id']: c for c in self.sh_checks()}
        on = sh['enabled']
        items = [
            {'id': 'shield', 'max': 25, 'got': 25 if on else 0, 'title': 'Shield threat lists', 'detail': chk['shield']['detail'] if on else
             'Turn on Shield with the recommended lists.', 'url': '', 'action': 'enable'},
            {'id': 'fresh', 'max': 10, 'got': 10 if on else 0, 'title': 'Lists up to date',
             'detail': 'Every list refreshed on time.' if on else 'No threat lists are on.', 'url': '', 'action': 'update'},
            {'id': 'tables', 'max': 10, 'got': 10, 'title': 'Block tables loaded', 'detail': 'Every block table is in the firewall.', 'url': '', 'action': 'update'},
            {'id': 'scanner', 'max': 5, 'got': 5 if on else 0, 'title': 'Scanner lists',
             'detail': 'Known port scanners are dropped before they reach you.', 'url': '', 'action': 'lists'},
            {'id': 'alerts', 'max': 20, 'got': 0, 'title': 'No device trying known-bad addresses',
             'detail': '1 device tried to reach a known-bad address in the last 24 h. Check it, then dismiss the alert.', 'url': '', 'action': 'alerts'}]
        for cid, mx in (('dnsbl', 10), ('https', 5), ('ssh', 5), ('bogons', 5), ('dnssec', 5)):
            c = chk[cid]
            items.append({'id': cid, 'max': mx, 'got': mx if c['ok'] else 0, 'title': c['title'], 'detail': c['detail'], 'url': c['url'], 'action': ''})
        c = chk['exposed']
        items.append({'id': 'exposed', 'max': 0, 'got': 0, 'title': c['title'], 'detail': c['detail'], 'url': c['url'], 'action': ''})
        for x in items:
            x['ok'] = x['got'] >= x['max'] if x['id'] != 'exposed' else c['ok']
        score = sum(x['got'] for x in items)
        grade = 'excellent' if score >= 90 else 'good' if score >= 75 else 'fair' if score >= 50 else 'risk'
        return {'score': score, 'max': 100, 'grade': grade, 'items': items}

    SH_DEVS = [  # device, stopped this week, known-bad, from the Internet, per day (stopped + from the Internet)
        ('192.168.1.42', 31, 14, 0, [0, 2, 1, 0, 6, 8, 14]),
        ('192.168.20.15', 9, 3, 0, [0, 0, 3, 3, 1, 1, 1]),
        ('192.168.1.88', 0, 0, 412, [40, 61, 55, 70, 58, 66, 62]),
        ('192.168.1.31', 22, 0, 0, [2, 4, 3, 1, 5, 4, 3]),
        ('192.168.1.20', 7, 0, 0, [1, 0, 2, 0, 1, 2, 1])]

    def sh_devices(self):
        now = int(time.time())
        return [{'device': d, 'out': o, 'threat': th, 'in': i, 'today': days[-1], 'last': now - 60 * (n + 1) ** 2,
                 'days': days if o else [0] * 7, 'days_in': days if i else [0] * 7}
                for n, (d, o, th, i, days) in enumerate(self.SH_DEVS)]

    def sh_device(self, ip):
        now = int(time.time())
        row = next((x for x in self.SH_DEVS if x[0] == ip), None)
        if row is None:
            return {'ok': False, 'error': 'invalid address'}
        days = []
        for k in range(6, -1, -1):
            v = row[4][6 - k]
            th = (v + 1) // 2 if row[2] else 0
            days.append({'day': time.strftime('%Y-%m-%d', time.localtime(now - k * 86400)),
                         'out': v if row[1] else 0, 'threat': th, 'in': v if row[3] else 0})
        to = []
        if ip == '192.168.1.42':
            to = [{'remote': '50.16.16.211', 'count': 14, 'last': now - 95, 'kind': 'threat-out', 'port': '443', 'cc': 'US',
                   'org': 'AMAZON-AES', 'lists': ['feodo'], 'bad': True, 'source': ''},
                  {'remote': '185.220.101.4', 'count': 11, 'last': now - 3600, 'kind': 'country-out', 'port': '443', 'cc': 'RU',
                   'org': 'EXAMPLE-NET', 'lists': [], 'bad': False, 'source': ''},
                  {'remote': '45.9.20.77', 'count': 7, 'last': now - 5400, 'kind': 'ext-out', 'port': '443', 'cc': 'NL',
                   'org': 'ROUTERHOSTING', 'lists': [], 'bad': True, 'source': 'Q-Feeds'},
                  {'remote': '198.51.100.20', 'count': 6, 'last': now - 7200, 'kind': 'vpnport-out', 'port': '1194', 'cc': 'NL',
                   'org': 'TEST-VPN', 'lists': [], 'bad': False, 'source': ''}]
        return {'ok': True, 'device': ip, 'last': now - 95, 'days': days, 'to': to,
                'alerts': [a for a in self.sh_alerts()['alerts'] if a['device'] == ip]}

    def sh_timeline(self):
        now = int(time.time())
        cur = now // 3600
        rnd = random.Random(3)
        hours = []
        for hr in range(cur - 23, cur + 1):
            i_n = rnd.randint(25, 90) + (40 if 1 <= (hr % 24) <= 6 else 0)
            if hr == cur - 5:
                i_n = 640                      # an unusual wave
            o = rnd.choice([0, 0, 0, 1, 2])
            th = 2 if hr == cur else 1 if hr == cur - 9 else 0
            hours.append({'t': hr * 3600, 'in': i_n, 'out': o + th, 'threat': th})
        since = now - 2 * 3600 if self.SH.get('tl_new') else now - 9 * 86400
        if self.SH.get('tl_new'):
            for h in hours[:-2]:
                h['in'] = h['out'] = h['threat'] = 0
        events = [
            {'ts': now - 95, 'kind': 'alert', 'device': '192.168.1.42', 'remote': '50.16.16.211', 'cc': 'US', 'org': 'AMAZON-AES',
             'source': 'abuse.ch Feodo Tracker'},
            {'ts': (cur - 5) * 3600, 'kind': 'spike', 'count': 640},
            {'ts': now - 3 * 3600, 'kind': 'list-back', 'name': 'CINS Army'},
            {'ts': now - 4 * 3600 - 600, 'kind': 'list-error', 'name': 'CINS Army',
             'error': 'Could not reach cinsscore.com (timed out).'},
            {'ts': now - 26 * 3600, 'kind': 'alert', 'device': '192.168.20.15', 'remote': '1.10.16.9', 'cc': 'CN', 'org': 'CHINANET',
             'source': 'Spamhaus DROP'},
            {'ts': now - 3 * 86400, 'kind': 'tables-back'},
            {'ts': now - 3 * 86400 - 900, 'kind': 'tables-error',
             'error': 'unisense_threats: too many addresses for the firewall: raise Firewall Maximum Table Entries'}]
        return {'hours': hours, 'events': events if not self.SH.get('tl_new') else [], 'since': since, 'usual': 55}

    def sh_status_ext(self, st):
        st['external'] = [{'table': '__qfeeds_malware_ip', 'name': 'Q-Feeds', 'entries': 134010},
                          {'table': 'crowdsec_blacklists', 'name': 'CrowdSec', 'entries': 0}]
        for k, v in (('ext-in', 37), ('ext-out', 1)):
            st['stats']['today'][k] = v
            st['stats']['week'][k] = v * 5
        return st

    def sh_hits(self):
        now = int(time.time())
        rnd = random.Random(7)
        hits = []
        sample = [('scanner-in', '45.148.10.%d', 'NL', 'Techoff Srv Limited', ['22', '23', '3389', '8080', '5900']),
                  ('country-in', '91.240.118.%d', 'RU', 'Chang Way Technologies', ['445', '1433', '22']),
                  ('threat-in', '185.220.101.%d', 'DE', 'Zwiebelfreunde e.V.', ['443']),
                  ('scanner-in', '162.142.125.%d', 'US', 'CENSYS-ARIN-01', ['80', '8443', '161'])]
        for i in range(60):
            kind, ip, cc, org, ports = sample[rnd.randrange(len(sample))]
            hits.append({'ts': now - i * 37 - rnd.randint(0, 30), 'kind': kind, 'iface': 'WAN', 'proto': 'tcp',
                         'device': '115.64.181.190', 'remote': ip % rnd.randint(2, 250), 'port': rnd.choice(ports),
                         'sport': str(rnd.randint(30000, 65000)), 'cc': cc, 'org': org})
        hits.insert(1, {'ts': now - 40, 'kind': 'ext-in', 'iface': 'WAN', 'proto': 'tcp', 'device': '115.64.181.190',
                        'remote': '45.9.20.15', 'port': '22', 'sport': '41234', 'cc': 'NL', 'org': 'ROUTERHOSTING', 'src': 'Q-Feeds'})
        hits.insert(3, {'ts': now - 95, 'kind': 'threat-out', 'iface': 'LAN', 'proto': 'tcp', 'device': '192.168.1.42',
                        'remote': '50.16.16.211', 'port': '443', 'sport': '51544', 'cc': 'US', 'org': 'AMAZON-AES'})
        hits.insert(9, {'ts': now - 400, 'kind': 'country-out', 'iface': 'LAN', 'proto': 'udp', 'device': '192.168.1.20',
                        'remote': '95.163.32.9', 'port': '3478', 'sport': '50000', 'cc': 'RU', 'org': 'VK'})
        return {'ok': True, 'hits': hits}

    def sh_alerts(self):
        now = int(time.time())
        alerts = [{'device': '192.168.1.42', 'remote': '50.16.16.211', 'port': '443', 'proto': 'tcp', 'first': now - 7200,
                   'last': now - 95, 'count': 14, 'cc': 'US', 'org': 'AMAZON-AES', 'lists': ['feodo'],
                   'rep': {'abuse': 100, 'reports': 812, 'vt': 9, 'vt_total': 94}},
                  {'device': '192.168.20.15', 'remote': '1.10.16.9', 'port': '8080', 'proto': 'tcp', 'first': now - 86400 * 2,
                   'last': now - 86400, 'count': 3, 'cc': 'CN', 'org': 'CHINANET', 'lists': ['spamhaus']}]
        if Handler.SLOW.get('qfeeds'):       # tests: a device reached an address Q-Feeds blocks
            alerts.append({'device': '192.168.1.31', 'remote': '45.9.20.77', 'port': '443', 'proto': 'tcp', 'first': now - 3 * 86400,
                           'last': now - 2 * 86400, 'count': 2, 'cc': 'NL', 'org': 'ROUTERHOSTING', 'lists': [], 'source': 'Q-Feeds'})
        if Handler.SLOW.get('many'):         # tests: a device that keeps trying many bad addresses
            alerts = [{'device': '10.10.0.20', 'remote': '85.203.46.%d' % i, 'port': '443', 'proto': 'tcp',
                       'first': now - 7200, 'last': now - 60 - i * 30, 'count': 1, 'cc': 'GB', 'org': 'CDNEXT',
                       'lists': ['spamhaus']} for i in range(60)] + alerts
        ack = self.SH['ack']
        alerts = [a for a in alerts if a['device'] + '|' + a['remote'] not in self.SH.setdefault('dismissed', set())]
        alerts = sorted(alerts + self.sh_ids(), key=lambda a: -a['last'])
        for a in alerts:
            a['new'] = a['last'] > ack
        pending = len([r for r in self.SH_REQS if r['status'] == 'pending'])
        return {'ok': True, 'enabled': True, 'unseen': len([a for a in alerts if a['new']]), 'alerts': alerts,
                'requests': pending, 'blockpage': True}

    def sh_body(self):
        try:
            return json.loads((getattr(self, 'body', b'') or b'{}').decode() or '{}')
        except ValueError:
            return {}

    SH_REQS = [
        {'id': 'a1b2c3d4e5f6', 't': int(time.time()) - 600, 'ip': '192.168.1.20', 'name': 'Mahabub', 'site': 'gigabyte.com',
         'kind': 'domain', 'reason': 'BIOS and driver downloads for my motherboard.', 'status': 'pending', 'until': 0},
        {'id': 'b1b2c3d4e5f6', 't': int(time.time()) - 3600, 'ip': '192.168.20.15', 'name': 'Sam', 'site': 'shop.example.com',
         'kind': 'domain', 'reason': 'Uni textbook order <b>urgent</b>', 'status': 'pending', 'until': 0},
        {'id': 'c1b2c3d4e5f6', 't': int(time.time()) - 86400, 'ip': '192.168.1.42', 'name': 'Guest', 'site': 'casino.example',
         'kind': 'domain', 'reason': 'please', 'status': 'declined', 'until': 0}]

    def shield_api(self, action):
        sh = self.SH
        if action == 'addons':
            return self._json({k: dict(Handler.ADDONS[k]) for k in ('qfeeds', 'crowdsec')})
        if action == 'requests':
            reqs = self.SH_REQS
            return self._json({'ok': True, 'pending': len([r for r in reqs if r['status'] == 'pending']), 'requests': reqs})
        if action == 'request' and self.command == 'POST':
            b = self.sh_body()
            for r in self.SH_REQS:
                if r['id'] == b.get('id'):
                    r['status'] = 'approved' if b.get('action') == 'approve' else 'declined'
                    r['dur'] = b.get('duration', '')
                    r['until'] = int(time.time()) + {'1h': 3600, '24h': 86400, '1mo': 2592000}.get(b.get('duration'), 0)
                    return self._json({'ok': True})
            return self._json({'ok': False, 'error': 'no such request'})
        if action == 'dismissAll' and self.command == 'POST':
            d = sh.setdefault('dismissed', set())
            for a in self.sh_alerts().get('alerts', []):
                d.add(a['device'] + '|' + ('s%d' % a['sid'] if a.get('sid') else a['remote']))
            return self._json({'ok': True, 'dismissed': len(d)})
        if action == 'dismiss' and self.command == 'POST':
            b = self.sh_body()
            sh.setdefault('dismissed', set()).add(str(b.get('device')) + '|' + str(b.get('remote')))
            return self._json({'ok': True})
        if action == 'get':
            return self._json({'settings': self.sh_settings(), 'status': self.sh_status_ext(self.sh_status())})
        if action == 'status':
            return self._json(self.sh_status_ext(self.sh_status()))
        if action == 'hits':
            return self._json(self.sh_hits())
        if action == 'alerts':
            return self._json(self.sh_alerts())
        if action == 'ack':
            sh['ack'] = int(time.time())
            return self._json({'ok': True})
        if action == 'update':
            time.sleep(0.6)
            return self._json({'ok': True, 'updated': ['feodo'], 'errors': []})
        if action == 'checkup':
            return self._json({'ok': True, 'score': 4, 'total': 7, 'checks': self.sh_checks()})
        if action in ('allow', 'unallow'):
            body = self.sh_body()
            addr = str(body.get('address', ''))
            if action == 'allow':
                dur = body.get('duration')
                if dur == 'forever':
                    sh['allowlist'] = sh['allowlist'] + [addr]
                else:
                    secs = {'1h': 3600, '6h': 21600, '24h': 86400, '1mo': 2592000, 'restart': 0}[dur]
                    sh['allows'][addr] = (dur, int(time.time()) + secs if secs else 0)
            else:
                sh['allows'].pop(addr.replace('/32', ''), None)
                sh['allowlist'] = [a for a in sh['allowlist'] if a != addr]
            return self._json({'ok': True, 'allows': self.sh_status()['allows']})
        if action.startswith('device/'):
            return self._json(self.sh_device(action.split('/', 1)[1]))
        if action.startswith('check/'):
            ip = action.split('/', 1)[1]
            bad = ip.startswith('50.16.') or ip.startswith('1.10.')
            qf = [{'table': '__qfeeds_malware_ip', 'name': 'Q-Feeds'}] if ip.startswith('45.9.20.') else []
            return self._json({'ok': True, 'ip': ip, 'public': not ip.startswith('192.168.'), 'cc': 'US', 'asn': 14618, 'org': 'AMAZON-AES',
                               'lists': [{'id': 'feodo', 'name': 'abuse.ch Feodo Tracker', 'kind': 'threat', 'enabled': True}] if bad else [],
                               'country_blocked': False, 'allowed': False, 'blocked': bad, 'external': qf,
                               'links': {'virustotal': 'https://www.virustotal.com/gui/ip-address/' + ip, 'abuseipdb': 'https://www.abuseipdb.com/check/' + ip},
                               'virustotal': {'ok': True, 'malicious': 9 if bad else 0, 'suspicious': 2 if bad else 0, 'harmless': 61, 'undetected': 22,
                                              'reputation': -14, 'owner': 'AMAZON-AES', 'ts': int(time.time())}})
        if action in ('set',) or action.startswith('block/') or action.startswith('unblock/'):
            if self.command != 'POST':
                return self._json({'result': 'failed', 'error': 'POST required'})
            killed = 0
            if action == 'set':
                body = self.sh_body().get('shield', {})
                if 'ids' in body:
                    sh['ids'] = str(body['ids'])
                for k in ('countries', 'feeds', 'allowlist', 'ids_mute'):
                    if k in body:
                        sh[k] = list(body[k]) if isinstance(body[k], list) else [x for x in str(body[k]).split(',') if x]
                if 'enabled' in body:
                    sh['enabled'] = str(body['enabled']) == '1'
                if 'autolookup' in body:
                    sh['autolookup'] = str(body['autolookup']) == '1'
                for k in ('vtkey', 'abuseipdbkey'):
                    if k in body:
                        sh[k] = bool(body[k])
            elif action.startswith('block/'):
                cc = action.split('/', 1)[1].upper()
                if cc not in sh['countries']:
                    sh['countries'] = sorted(sh['countries'] + [cc])
                    killed = 3
            else:
                cc = action.split('/', 1)[1].upper()
                sh['countries'] = [c for c in sh['countries'] if c != cc]
            return self._json({'result': 'saved', 'settings': self.sh_settings(), 'apply': {'ok': True, 'killed': killed, 'errors': []}})
        return self._json({'ok': False, 'error': 'unknown action'})

    # ---- Privacy (scripts/unisense/privacy.py output) ----
    PV = {'provider': __import__('os').environ.get('PV_PROVIDER', 'unbound'), 'level': 'balanced', 'extras': ['scams'], 'gaming': True, 'allow': ['gigabyte.com'],
          'block': ['tiktok.com'], 'agh_url': '', 'agh_user': '', 'agh_pass': False, 'redirect': True, 'dot': False,
          'interfaces': ['lan'], 'protection': True, 'bp_enabled': True, 'bp_address': '198.18.0.80', 'bp_ca': '',
          'services': ['tiktok'], 'safesearch': False, 'allow_for': [], 'allow_for_names': {}}
    PV_SERVICES = [('tiktok', 'TikTok', 'social'), ('instagram', 'Instagram', 'social'), ('facebook', 'Facebook', 'social'),
                   ('snapchat', 'Snapchat', 'social'), ('twitter', 'X (Twitter)', 'social'), ('reddit', 'Reddit', 'social'),
                   ('pinterest', 'Pinterest', 'social'), ('whatsapp', 'WhatsApp', 'messaging'), ('telegram', 'Telegram', 'messaging'),
                   ('youtube', 'YouTube', 'video'), ('netflix', 'Netflix', 'video'), ('disneyplus', 'Disney+', 'video'),
                   ('twitch', 'Twitch', 'video'), ('roblox', 'Roblox', 'games'), ('chatgpt', 'ChatGPT', 'ai')]

    def pv_settings(self):
        return {k: v for k, v in self.PV.items() if k != 'protection'}

    def privacy_api(self, action):
        pv = self.PV
        now = int(time.time())
        if action == 'get':
            return self._json({'settings': self.pv_settings(), 'info': {
                'extras': ['scams', 'popups', 'gambling', 'social', 'adult', 'bypass'], 'gaming': ['xboxlive.com'],
                'interfaces': [{'name': 'lan', 'descr': 'LAN'}, {'name': 'opt1', 'descr': 'IoT'}, {'name': 'opt2', 'descr': 'Guest'}],
                'redirect': True, 'unbound': True, 'policies': 1, 'domain': 'lan.internal',
                'cas': [{'refid': '6a1b2c3d4e5f6', 'descr': 'x1wall CA'}], 'safesearch_core': False,
                'services': [{'id': i, 'name': n, 'group': g, 'domains': 6} for i, n, g in self.PV_SERVICES]}})
        if action == 'blockpage':
            return self._json({'ok': True, 'running': pv['bp_enabled'], 'https': bool(pv['bp_ca']), 'address': pv['bp_address']})
        if action == 'summary':
            if pv['provider'] == 'off':
                return self._json({'ok': False, 'provider': 'off'})
            r = random.Random(3)
            series = [{'t': now - (143 - i) * 600, 'total': int(180 + 120 * abs(((i % 144) - 80) / 80.0) * r.uniform(.6, 1.2)),
                       'blocked': 0} for i in range(144)]
            for x in series:
                x['blocked'] = int(x['total'] * r.uniform(.08, .22))
            tot = sum(x['total'] for x in series)
            blk = sum(x['blocked'] for x in series)
            d = {'ok': True, 'provider': pv['provider'], 'total': tot, 'blocked': blk, 'pct': round(100.0 * blk / tot, 1),
                 'listed': 412873, 'since': now - 86400 * 3, 'series': series,
                 'top_domains': [{'domain': d, 'count': c} for d, c in [('www.google.com', 2841), ('i.ytimg.com', 1902), ('graph.facebook.com', 1311),
                                                                         ('api.steampowered.com', 980), ('gateway.icloud.com', 744), ('pubsub.pubnub.com', 512)]],
                 'top_blocked': [{'domain': d, 'count': c, 'list': l} for d, c, l in [
                     ('app-measurement.com', 1204, 'hagezi Multi PRO - Extended protection'), ('ads.tiktok.com', 811, 'hagezi Multi PRO - Extended protection'),
                     ('telemetry.dropbox.com', 455, 'hagezi Multi PRO - Extended protection'), ('tiktok.com', 120, 'Your blocks'),
                     ('mobile.events.data.microsoft.com', 98, 'hagezi Multi PRO - Extended protection'), ('b.scorecardresearch.com', 61, 'hagezi Threat Intelligence Feeds')]],
                 'top_clients': [{'client': '192.168.1.20', 'name': 'desktop', 'count': 14211}, {'client': '192.168.1.42', 'name': 'ps5', 'count': 6022},
                                 {'client': '192.168.20.15', 'name': '', 'count': 3120}, {'client': '192.168.1.31', 'name': 'iphone', 'count': 2011}]}
            if pv['provider'] in ('adguard', 'pihole', 'technitium'):
                d.update({'protection': pv['protection'], 'version': {'adguard': 'v0.107.55', 'pihole': 'v6.3', 'technitium': '14.3'}[pv['provider']], 'ms': 11.8,
                          'units': 'hours', 'period': 86400})
                if pv['provider'] in ('pihole', 'technitium'):    # what pihole.py / technitium.py answer: no answer time, list size
                    d.update(ms=None, listed=1234567)
                if pv['provider'] == 'technitium':      # its apps: none installed yet
                    d.update(app=False, logs=False)
                    d.pop('version_note', None)
                if Handler.SLOW.get('aghdays'):     # tests: AdGuard Home keeping 30 days, counted per day
                    day0 = int(time.mktime(time.localtime(now)[:3] + (0, 0, 0, 0, 0, -1)))
                    d['series'] = [{'t': day0 - (29 - i) * 86400, 'total': 4000 + 150 * (i % 7), 'blocked': 900 + 40 * (i % 5)} for i in range(30)]
                    tot30, blk30 = sum(x['total'] for x in d['series']), sum(x['blocked'] for x in d['series'])
                    d.update(units='days', period=30 * 86400, total=tot30, blocked=blk30, pct=round(100.0 * blk30 / tot30, 1))
            return self._json(d)
        if action.startswith('log'):
            r = random.Random(9)
            W = {'app-measurement.com': {'kind': 'list', 'why': 'On the hagezi PRO list', 'list': 'hagezi PRO', 'scope': 'every device'},
                 'testing-blocked-website.example': {'kind': 'rule', 'why': 'Your block list', 'rule': 'testing-blocked-website.example',
                                                     'scope': 'every device'},
                 'www.tiktok.com': {'kind': 'service', 'why': 'Blocked service: TikTok', 'rule': 'tiktok.com', 'service': 'tiktok',
                                    'scope': 'Kids profile'},
                 'api.steampowered.com': {'kind': 'gaming', 'why': 'Gaming-safe: never blocked'},
                 'www.google.com': {'kind': 'local', 'why': 'Answered by the firewall (Safe Search or a host override)'},
                 'i.ytimg.com': {'kind': 'pass', 'why': 'Allowed'}}
            doms = [('app-measurement.com', True), ('www.google.com', False), ('i.ytimg.com', False), ('www.tiktok.com', True),
                    ('api.steampowered.com', False), ('testing-blocked-website.example', True)]
            parts = action.split('/')
            since = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
            Handler.PV_LOG_CALLS = getattr(Handler, 'PV_LOG_CALLS', []) + [action]
            if since:
                # live: one new lookup a second since the last one shown
                rows = []
                for k, t in enumerate(range(max(since + 1, now - 5), now + 1)):
                    dmn, b = doms[(t + k) % len(doms)]
                    rows.append({'t': t, 'client': 'kids-ipad', 'ip': '192.168.1.42', 'name': 'kids-ipad', 'domain': dmn, 'type': 'A',
                                 'blocked': b, 'list': W[dmn].get('list', ''), 'why': W[dmn], 'source': 'Recursion', 'rcode': 'NOERROR', 'ms': 0 if b else 9})
                return self._json({'ok': True, 'rows': rows[::-1], 'now': now})
            rows = []
            for i in range(80):
                dmn, b = doms[r.randrange(len(doms))]
                ip = r.choice(['192.168.1.20', '192.168.1.42', '192.168.20.15', '192.168.1.31'])
                dev = {'192.168.1.42': ('7c:2e:0d:de:ad:01', []), '192.168.1.31': ('3c:5a:b4:77:88:99', [{'uuid': '7a1c0000-0000-4000-8000-000000000001', 'name': 'Kids'}])}.get(ip)
                rows.append({'t': now - 10 - i * 7, 'client': ip, 'ip': ip, 'domain': dmn, 'type': r.choice(['A', 'AAAA', 'HTTPS']),
                             'mac': dev[0] if dev else '', 'profiles': dev[1] if dev else [],
                             'blocked': b, 'list': W[dmn].get('list', ''), 'why': W[dmn], 'source': 'Cache' if r.random() < .4 else 'Recursion',
                             'rcode': 'NOERROR', 'ms': 0 if b else r.randint(0, 40)})
            return self._json({'ok': True, 'rows': rows, 'now': now})
        if action.startswith('explain'):
            from urllib.parse import parse_qs
            qs = parse_qs(urlparse(self.path).query)
            dom = (qs.get('domain') or [''])[0]
            if dom == 'www.tiktok.com':
                return self._json({'ok': True, 'blocked': True, 'domain': dom, 'client': (qs.get('client') or [''])[0], 'entry': 'tiktok.com',
                                   'covers_subdomains': True, 'why': {'kind': 'service', 'why': 'Blocked service: TikTok', 'rule': 'tiktok.com',
                                                                      'scope': 'Kids profile'}})
            return self._json({'ok': True, 'blocked': False, 'domain': dom, 'why': {'kind': 'pass', 'why': 'Allowed'}})
        if action == 'test':
            return self._json({'ok': True, 'version': 'v0.107.55', 'protection': True})
        if action == 'lists':
            Handler.PV_LISTS_CALLS = getattr(Handler, 'PV_LISTS_CALLS', []) + [self.path]
            now = int(time.time())
            return self._json({'ok': True, 'at': now - 120, 'took': 4.2, 'total': 1180000, 'distinct': 905000, 'multi': 141000,
                               'reload': {'at': now - 3600, 'seconds': 38.4, 'bytes': 61000000}, 'lists': [
                {'code': 'hgz003', 'name': '[hagezi] Multi PRO', 'url': 'https://hagezi-mirror.dnsbunker.org/wildcard/pro.txt', 'state': 'ok', 'from': 'level',
                 'domains': 312000, 'unique': 180400, 'updated': now - 5 * 3600, 'shared': {'oisd1': 120000, 'hgz011': 11600}},
                {'code': 'hgz011', 'name': '[hagezi] Threat Intelligence Feeds', 'url': 'https://hagezi-mirror.dnsbunker.org/wildcard/tif.txt',
                 'state': 'ok', 'from': 'level', 'domains': 610000, 'unique': 598000, 'updated': now - 5 * 3600, 'shared': {'hgz003': 11600, 'oisd1': 400}},
                {'code': 'hgz010', 'name': '[hagezi] Pop-Up Ads', 'url': 'https://hagezi-mirror.dnsbunker.org/wildcard/popupads.txt', 'state': 'ok',
                 'from': 'extra:popups',
                 'domains': 255000, 'unique': 3100, 'updated': now - 6 * 3600, 'shared': {'hgz003': 120000, 'hgz011': 400}},
                {'code': 'custom1', 'name': 'https://lists.example/mine.txt', 'url': 'https://lists.example/mine.txt', 'state': 'stale', 'from': 'other',
                 'domains': 3000, 'unique': 2950, 'updated': now - 4 * 86400, 'shared': {}}]})
        if action == 'clients':
            Handler.PV_CLIENT_CALLS = getattr(Handler, 'PV_CLIENT_CALLS', 0) + 1
            if pv['provider'] in ('adguard', 'pihole', 'technitium'):
                return self._json({'ok': True, 'provider': pv['provider'], 'top_only': True, 'period': 86400,
                                   'clients': {'192.168.1.20': {'total': 14211, 'blocked': None}}})
            return self._json({'ok': True, 'provider': 'unbound', 'period': 86400, 'clients': {
                '192.168.1.20': {'total': 14211, 'blocked': 1820}, '192.168.1.31': {'total': 2011, 'blocked': 0},
                '192.168.1.42': {'total': 6022, 'blocked': 905}}})
        if self.command != 'POST':
            return self._json({'ok': False, 'error': 'POST required'})
        body = self.sh_body()
        if action == 'set':
            was = pv['provider']
            for k, v in (body.get('privacy') or {}).items():
                if k in ('gaming', 'redirect', 'dot', 'bp_enabled', 'safesearch'):
                    pv[k] = str(v) in ('1', 'true', 'True')
                elif k == 'agh_pass':
                    pv[k] = bool(v)
                else:
                    pv[k] = v
            out = {'result': 'saved', 'settings': self.pv_settings(), 'applied': ['dnsbl'],
                   'quick': set((body.get('privacy') or {}).keys()) <= {'services', 'block'}}
            if pv['provider'] in ('adguard', 'pihole', 'technitium') and ('services' in (body.get('privacy') or {}) or 'safesearch' in (body.get('privacy') or {})):
                out['adguard'] = {'ok': True, 'services': pv['services']}
            if was in ('adguard', 'pihole', 'technitium') and pv['provider'] != was and pv.get('left_fail'):
                out['left'] = {'ok': False, 'error': 'Cannot reach %s at http://192.168.1.10 (timed out)' % ('Pi-hole' if was == 'pihole' else 'AdGuard Home'),
                               'left': was}
            return self._json(out)
        if action == 'domain' and body.get('for'):
            item = body['for'] + '|' + body.get('domain')
            pv['allow_for'] = [x for x in pv['allow_for'] if x != item] + ([item] if body.get('action') == 'allow' else [])
            names = {'dev:3c:5a:b4:77:88:99': 'Kids iPad', 'prof:7a1c0000-0000-4000-8000-000000000001': 'Kids'}
            pv['allow_for_names'] = {x.split('|')[0]: names[x.split('|')[0]] for x in pv['allow_for'] if x.split('|')[0] in names}
            Handler.PV_SCOPED = getattr(Handler, 'PV_SCOPED', []) + [body]
            return self._json({'ok': True, 'result': 'saved', 'settings': self.pv_settings()})
        if action == 'domain':
            dmn, act = body.get('domain'), body.get('action')
            pv['allow'] = [x for x in pv['allow'] if x != dmn]
            pv['block'] = [x for x in pv['block'] if x != dmn]
            if act in ('allow', 'block'):
                pv[act] = pv[act] + [dmn]
            return self._json({'ok': True, 'result': 'saved', 'settings': self.pv_settings()})
        if action == 'protection':
            pv['protection'] = str(body.get('on')) in ('1', 'true')
            return self._json({'ok': True})
        if action == 'gaming':
            return self._json({'ok': True, 'added': 31})
        return self._json({'ok': False, 'error': 'unknown action'})

    PR = {
        'profiles': [{'uuid': '7a1c0000-0000-4000-8000-000000000001', 'name': 'Kids', 'paused_until': 0,
                      'devices': ['3c:5a:b4:77:88:99', '8c:85:90:00:00:09'], 'strict': True, 'bedtime': True,
                      'wd_from': '21:00', 'wd_to': '06:30', 'we_from': '22:30', 'we_to': '08:00',
                      'services': ['tiktok', 'roblox'], 'svc_hours': True, 'svc_from': '21:00', 'svc_to': '07:00'}],
        'quarantine': [],
        'blocked': ['ec:71:db:00:00:02'],
        'watched': [],
        'self': 'a4:83:e7:11:22:33',
        'notify': {'newdevices': True, 'ntfy_url': 'https://ntfy.sh/x1wall-demo', 'ntfy_token': False, 'smtp_host': '',
                   'smtp_port': '587', 'smtp_security': 'starttls', 'smtp_user': '', 'smtp_pass': False, 'smtp_from': '',
                   'smtp_to': '', 'ev_alerts': True, 'ev_requests': True, 'ev_devices': True, 'ev_weekly': True, 'weekly_day': 'mon'},
        'new': [{'mac': 'de:ad:be:ef:00:42', 'ips': ['192.168.1.88'], 't': int(time.time()) - 420},
                {'mac': '7c:2e:0d:de:ad:01', 'ips': ['192.168.1.42'], 't': int(time.time()) - 3600}],
    }

    PR_DEVICES = [('ec:71:db:00:00:02', 'Front door camera', '', '192.168.40.21', 30), ('a4:83:e7:11:22:33', 'Mahabub laptop', 'mbp', '192.168.1.20', 5),
                  ('00:11:32:aa:bb:cc', '', 'nas', '192.168.1.10', 20), ('7c:2e:0d:de:ad:01', '', '', '192.168.1.42', 90000),
                  ('de:ad:be:ef:00:42', '', '', '192.168.1.88', 10)]

    def pr_status(self):
        pr = self.PR
        now = int(time.time())
        profs = []
        for p in pr['profiles']:
            pu = p['paused_until']
            state = 'paused' if pu == -1 or pu > now else 'on'
            profs.append({'uuid': p['uuid'], 'state': state, 'until': pu, 'ips': [],
                          'services_now': list(p.get('services') or []), 'services_applied': list(p.get('services') or [])})
        return {'ok': True, 'now': now, 'profiles': profs, 'new': pr['new'], 'quarantine': pr['quarantine'],
                'devices': {'de:ad:be:ef:00:42': {'ips': ['192.168.1.88'], 'last': now, 'name': ''}},
                'learned': True, 'channels': ['ntfy'] if pr['notify']['ntfy_url'] else []}

    def pr_settings(self):
        return {k: self.PR[k] for k in ('profiles', 'quarantine', 'blocked', 'watched', 'notify')}

    def profiles_api(self, action):
        pr = self.PR
        parts = [unquote(x) for x in action.split('/')]
        if parts[0] == 'get':
            return self._json({'settings': self.pr_settings(), 'status': self.pr_status(), 'provider': self.PV['provider'], 'wifi': bool(self.APS['aps']),
                               'services': [{'id': i, 'name': n, 'group': g} for i, n, g in self.PV_SERVICES]})
        if parts[0] == 'blocked':
            return self._json({'blocked': pr['blocked'], 'watched': pr['watched'], 'tells': bool(pr['notify']['ntfy_url']), 'self': pr['self']})
        if parts[0] == 'watched':
            now = int(time.time())
            return self._json({'ok': True, 'watched': pr['watched'], 'tells': bool(pr['notify']['ntfy_url']), 'most': 20, 'devices': [
                {'mac': m, 'name': n, 'host': h, 'ip': i, 'last': now - ago, 'blocked': m in pr['blocked']} for m, n, h, i, ago in self.PR_DEVICES]})
        if self.command != 'POST':
            return self._json({'result': 'failed', 'error': 'POST required'})
        b = self.sh_body()
        if parts[0] == 'save':
            p = b.get('profile') or {}
            if not str(p.get('name', '')).strip() or '<' in str(p.get('name', '')):
                return self._json({'result': 'failed', 'validations': {'profiles.profiles.profile.name': 'Use 1 to 40 characters.'}})
            row = next((x for x in pr['profiles'] if x['uuid'] == p.get('uuid')), None)
            if row is None:
                row = {'uuid': '7a1c0000-0000-4000-8000-%012d' % (len(pr['profiles']) + 1), 'paused_until': 0}
                pr['profiles'].append(row)
            for k in ('name', 'devices', 'strict', 'bedtime', 'wifi_off', 'wd_from', 'wd_to', 'we_from', 'we_to',
                      'services', 'svc_hours', 'svc_from', 'svc_to'):
                if k in p:
                    row[k] = p[k]
            return self._json({'result': 'saved', 'settings': self.pr_settings()})
        if parts[0] == 'del':
            pr['profiles'] = [x for x in pr['profiles'] if x['uuid'] != parts[1]]
            return self._json({'result': 'saved', 'settings': self.pr_settings()})
        if parts[0] == 'pause':
            row = next((x for x in pr['profiles'] if x['uuid'] == parts[1]), None)
            row['paused_until'] = {'1h': int(time.time()) + 3600, 'tomorrow': int(time.time()) + 50000,
                                   'forever': -1, 'resume': 0}[parts[2]]
            return self._json({'result': 'saved', 'settings': self.pr_settings()})
        if parts[0] == 'block':
            mac = str(b.get('mac', ''))
            if not re.match(r'^([0-9a-f]{2}:){5}[0-9a-f]{2}$', mac):
                return self._json({'result': 'failed', 'error': 'POST a MAC address'})
            on = str(b.get('on')) == '1'
            if on and mac == pr['self']:
                return self._json({'result': 'failed', 'error': 'This is the device you are using: blocking it would lock you out.'})
            time.sleep(float(os.environ.get('MOCK_BLOCK_DELAY', '0.6')))
            pr['blocked'] = [m for m in pr['blocked'] if m != mac] + ([mac] if on else [])
            return self._json({'result': 'saved', 'settings': self.pr_settings()})
        if parts[0] == 'watch':
            time.sleep(float(os.environ.get('MOCK_BLOCK_DELAY', '0.6')) / 2)
            if isinstance(b.get('macs'), list):
                new = list(b['macs'])
            else:
                new = [m for m in pr['watched'] if m != b.get('mac')] + ([b['mac']] if str(b.get('on')) == '1' else [])
            if len(new) > 20:
                return self._json({'result': 'failed', 'error': 'Up to 20 devices can be watched.'})
            pr['watched'] = new
            return self._json({'result': 'saved', 'settings': self.pr_settings()})
        if parts[0] == 'ack':
            mac = str(b.get('mac', ''))
            pr['new'] = [] if mac == 'all' else [n for n in pr['new'] if n['mac'] != mac]
            return self._json({'ok': True})
        if parts[0] == 'quarantine':
            mac = str(b.get('mac', ''))
            pr['new'] = [n for n in pr['new'] if n['mac'] != mac]
            pr['quarantine'] = [m for m in pr['quarantine'] if m != mac] + ([mac] if str(b.get('on')) == '1' else [])
            return self._json({'result': 'saved', 'settings': self.pr_settings()})
        if parts[0] == 'notify':
            n = b.get('notify') or {}
            Handler.PR_NOTIFY = n
            if n.get('clear_ntfy_token'):
                pr['notify']['ntfy_token'] = False
            for k, v in n.items():
                if k in ('ntfy_token', 'smtp_pass'):
                    if v:
                        pr['notify'][k] = True
                elif k in pr['notify']:
                    pr['notify'][k] = v
            return self._json({'result': 'saved', 'settings': self.pr_settings()})
        if parts[0] == 'test':
            return self._json({'ok': True, 'results': {'ntfy': 'ok'}})
        if parts[0] == 'report':
            if b.get('send'):
                Handler.PR_REPORTS = getattr(Handler, 'PR_REPORTS', 0) + 1
                return self._json({'ok': True, 'results': {'ntfy': 'ok'}})
            return self._json({'ok': True, 'title': 'UniSense weekly report', 'body': '\n'.join([
                'Protection score: 65/100 (Fair)',
                'To raise it: No device trying known-bad addresses (+20), DNS blocklist for malware domains (+10).', '',
                'The week (Fri 11 Dec to Thu 17 Dec):', '- 6,455 blocked from the Internet (busiest day: Tue, 1,402)',
                '- 25 stopped from your devices, 14 to known-bad addresses', '', 'Devices to look at:',
                '- ps5 (192.168.1.42): 14 tries to known-bad addresses', '- Most stopped otherwise: pixel-9 (192.168.1.31), 22 stopped', '',
                'What happened:', '- CINS Army could not be refreshed for 1 h', '- 1 unusual wave from the Internet (the largest: 640 blocks in one hour, Thu 16:00)',
                '- 2 new device alerts', '', 'Lists: 5 on, all up to date.', '', 'UniSense on opnsense.home.arpa'])})
        return self._json({'result': 'failed'})

    def tm_db(self):
        if os.environ.get('UNISENSE_HARNESS_NODB'):
            return {'ready': False, 'geo': None, 'asn': None, 'checked': None, 'errors': []}
        now = int(time.time())
        return {'ready': True, 'geo': {'month': time.strftime('%Y-%m'), 'updated': now - 86400 * 3, 'ranges': 812345},
                'asn': {'updated': now - 3600 * 13, 'ranges': 498765}, 'checked': now - 3600 * 13, 'errors': []}

    def do_GET(self):
        if self.path.startswith('/api/'):
            return self.api()
        return super().do_GET()

    SLOW = {'on': False}

    def do_POST(self):
        length = int(self.headers.get('Content-Length') or 0)
        self.body = self.rfile.read(length) if length else b''
        if self.path == '/__line':           # tests: how the line behaves (LINE)
            LINE.update(json.loads(self.body.decode() or '{}'))
            return self._json({k: v for k, v in LINE.items() if k != 'tests'})
        if self.path.startswith('/api/unisense/linetest/'):
            req, what = json.loads(self.body.decode() or '{}'), self.path.rsplit('/', 1)[1]
            if what == 'start':
                LINE.update(at=time.time(), error='')
            elif what == 'stop':
                LINE.update(at=1, error='stopped')
            elif what == 'set':
                LINE['sets'].append([req['on'], req['down'], req['up']])
                if req['on'] and LINE['others'] and not req.get('replace'):
                    return self._json({'ok': False, 'error': 'others'})
                if req['on'] and LINE['refuse']:
                    return self._json({'ok': False, 'error': LINE['refuse'], 'undone': True})
                LINE['low'] = [req['down'], req['up']] if req['on'] else None
                LINE['waits'] = bool(req['on'] and req.get('replace'))
                if req['on']:
                    LINE['last'] = [req['down'], req['up']]
            return self._json({'ok': True})
        if self.path == '/__slow':           # tests: answer saves like a busy firewall (2.5 s)
            Handler.SLOW['on'] = self.body == b'1'
            return self._json({'ok': True})
        if self.path == '/__rates':          # tests: {"fail": true} makes UniSense's speed reader fail
            req = json.loads(self.body.decode() or '{}')
            if 'fail' in req:
                Handler.RATES['fail'] = bool(req['fail'])
            if req.get('reset'):
                Handler.RATES.update(calls=0, top=0)
            return self._json(dict(Handler.RATES))
        if self.path == '/__layout':         # tests: what the page saved as its arrangement
            return self._json({'layout': LAYOUT})
        if self.path == '/__shield':         # tests: {"undismiss": 1} brings every dismissed alert back
            req = json.loads(self.body.decode() or '{}')
            if req.get('undismiss'):
                Handler.SH.get('dismissed', set()).clear()
            return self._json({'ok': True, 'dismissed': sorted(Handler.SH.get('dismissed', set()))})
        if self.path == '/__addons':         # tests: how the two plugins answer, and what the page sent them
            req = json.loads(self.body.decode() or '{}')
            for k, v in req.items():
                if k in ('qfeeds', 'crowdsec'):
                    Handler.ADDONS[k].update(v)
                elif k in ('deny', 'slow'):
                    Handler.ADDONS[k] = bool(v)
            calls = Handler.ADDONS['calls'][:]
            if req.get('clear'):
                Handler.ADDONS['calls'][:] = []
            return self._json({'calls': calls, 'qfeeds': Handler.ADDONS['qfeeds'], 'crowdsec': Handler.ADDONS['crowdsec']})
        if self.path == '/__arp':            # tests: a device connects ({"add": {...}}) or leaves ({"del": mac})
            req = json.loads(self.body.decode() or '{}')
            arp = MOCKS['/api/diagnostics/interface/get_arp']
            if req.get('add'):
                arp.append(dict({'intf': 'igc1', 'intf_description': 'LAN', 'permanent': False, 'expired': False,
                                 'manufacturer': '', 'hostname': ''}, **req['add']))
            if req.get('del'):
                arp[:] = [a for a in arp if a['mac'] != req['del']]
            for m, ago in (req.get('seen') or {}).items():    # seen N seconds after it was forgotten
                SEEN[m] = FORGOTTEN.get(m, int(time.time())) + int(ago)
            return self._json({'ok': True, 'forgotten': sorted(FORGOTTEN), 'times': dict(FORGOTTEN)})
        if self.path == '/__update':         # tests: back to "an update is available"
            UPDATE.update(phase='idle', t=0, auto=True)
            return self._json({'ok': True})
        if self.path == '/api/core/dashboard/save_widgets':   # the dashboard's own Save (tests read what was sent)
            Handler.DASH_SAVED = json.loads(self.body or b'{}')
            return self._json({'result': 'saved'})
        if self.path == '/__pvlogcalls':      # tests: which query log calls the page made
            return self._json(getattr(Handler, 'PV_LOG_CALLS', []))
        if self.path == '/__pvscoped':        # tests: the allows for one device or profile the page sent
            return self._json(getattr(Handler, 'PV_SCOPED', []))
        if self.path == '/__devlogdemo':     # docs: a recording in progress with a few problems
            import base64
            devlog_run('stop')
            devlog_run('clear')
            devlog_run('start', '24')
            d = os.path.join(devlog_dir(), 'devlog')
            now = time.time()
            rows = [
                {'t': now - 5400, 'src': 'shield', 'cmd': 'update', 'pid': 4121, 'kind': 'net-error',
                 'url': 'https://lists.example.org/botnet.txt', 'method': 'GET', 'ms': 8003.1,
                 'error': 'TimeoutError: The read operation timed out'},
                {'t': now - 2700, 'src': 'profiles', 'cmd': 'tick', 'pid': 5230, 'kind': 'say',
                 'text': 'unisense profiles: ntfy: HTTP Error 429: Too Many Requests'},
            ]
            with open(os.path.join(d, 'devlog.jsonl'), 'a') as f:
                f.write(''.join(json.dumps(r) + '\n' for r in rows))
            with open(os.path.join(d, 'errors.jsonl'), 'a') as f:
                f.write(json.dumps(rows[0]) + '\n')
                f.write(json.dumps(dict(rows[1], kind='error', msg=rows[1]['text'])) + '\n')
            ev = [{'type': 'api', 'url': '/api/unisense/privacy/summary', 'method': 'GET', 'status': 502, 'ms': 30012,
                   't': now - 600, 'page': '/ui/unisense/shield'}]
            devlog_run('client', base64.urlsafe_b64encode(json.dumps(ev).encode()).decode().rstrip('='))
            return self._json({'ok': True})
        if self.path == '/__devlog':         # tests: what the pages sent, and a clean start
            if self.body == b'reset':
                devlog_run('stop')
                devlog_run('clear')
                del DEVLOG_SEEN[:]
            return self._json({'seen': DEVLOG_SEEN})
        if self.path == '/__dashsaved':
            return self._json(getattr(Handler, 'DASH_SAVED', None) or {})
        if self.path == '/__dashreset':      # tests: back to the stock mock dashboard
            Handler.DASH_SAVED = None
            Handler.DASH_PARTS = self.body == b'parts'
            return self._json({'ok': True})
        if self.path == '/__shnew':          # tests: Shield only just started counting (the timeline is filling)
            Handler.SH['tl_new'] = self.body == b'1'
            return self._json({'ok': True})
        if self.path == '/__updstale':       # tests: the last update check predates the newest release
            UPDATE['stale'] = self.body == b'1'
            return self._json({'ok': True})
        if self.path == '/__qfeeds':         # tests: a Q-Feeds alert too
            Handler.SLOW['qfeeds'] = self.body == b'1'
            return self._json({'ok': True})
        if self.path == '/__aghdays':        # tests: AdGuard Home answers per day
            Handler.SLOW['aghdays'] = self.body == b'1'
            return self._json({'ok': True})
        if self.path == '/__many':           # tests: 60 alerts instead of 2
            Handler.SLOW['many'] = self.body == b'1'
            return self._json({'ok': True})
        if Handler.SLOW['on'] and self.path.startswith('/api/unisense/'):
            time.sleep(2.5)
        if self.path.startswith('/api/'):
            return self.api()
        self.send_error(405)


def serve(core, pages, port=8765):
    Handler.core_www = Path(core) / 'src/opnsense/www'
    Handler.pages = Path(pages)
    httpd = ThreadingHTTPServer(('127.0.0.1', port), Handler)
    httpd.daemon_threads = True
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--core', required=True)
    ap.add_argument('--pages', default=str(HERE / 'site/pages'))
    ap.add_argument('--port', type=int, default=8765)
    a = ap.parse_args()
    serve(a.core, a.pages, a.port)
    print(f'serving on http://127.0.0.1:{a.port}/pages/dashboard.html')
    while True:
        time.sleep(3600)
