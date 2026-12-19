#!/usr/local/bin/python3
"""
    UniSense host names: what each device calls itself, from the firewall's own DHCP.

    OPNsense hands out addresses with dnsmasq (the default since 25.1), Kea or ISC
    dhcpd. Each keeps a lease file, and each can have fixed reservations in the
    configuration. This reads all of them and gives {mac: name}:

      1. a reservation's description (you wrote it), else its host name;
      2. the host name a device sent when it asked for an address (the newest lease).

    A name you give a device on the Network Map always comes first: that is up to the
    callers (profiles.py: alerts, new devices, the weekly report).

    The lease part is cached next to the other UniSense state and only re-read when a
    lease file changes, so the every-minute job pays one stat per file.

    hostnames.py           print {mac: name} as JSON

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import csv
import json
import os
import re
import sys
import tempfile
import xml.etree.ElementTree as ET

DB_DIR = os.environ.get('UNISENSE_DB', '/var/db/unisense')
CACHE = os.path.join(DB_DIR, 'hostnames.json')
CONFIG = os.environ.get('UNISENSE_CONFIG_XML', os.environ.get('UNISENSE_CONFIG', '/conf/config.xml'))
DNSMASQ = os.environ.get('UNISENSE_DNSMASQ_LEASES', '/var/db/dnsmasq.leases')
KEA = os.environ.get('UNISENSE_KEA_LEASES', '/var/db/kea/kea-leases4.csv')
ISC = os.environ.get('UNISENSE_ISC_LEASES', '/var/dhcpd/var/db/dhcpd.leases')
VERSION = 1

MAC_RE = re.compile(r'^([0-9a-f]{2}:){5}[0-9a-f]{2}$')
NOT_NAMES = {'', '*', '-', '?', 'localhost', 'unknown', '(null)'}


def clean_mac(v):
    v = str(v or '').strip().lower().replace('-', ':')
    return v if MAC_RE.match(v) else ''


def clean_name(v):
    """a host name fit to show: printable, one line, at most 63 characters, without the domain"""
    v = re.sub(r'[\x00-\x1f\x7f]', '', str(v or '')).strip().strip('"').strip()
    if '.' in v and ' ' not in v:
        v = v.split('.', 1)[0]           # "kids-ipad.home.arpa" -> "kids-ipad"
    v = v[:63].strip()
    return '' if v.lower() in NOT_NAMES else v


# ----------------------------------------------------------------- leases
def dnsmasq_leases(path=DNSMASQ):
    """'<expiry> <mac> <ip> <hostname> <client-id>' per line (IPv6 lines carry an IAID instead)"""
    out = []
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            for line in f:
                p = line.split()
                if len(p) >= 4 and p[0].isdigit() and ':' not in p[2]:
                    mac, name = clean_mac(p[1]), clean_name(p[3])
                    if mac and name:
                        out.append((int(p[0]), mac, name))
    except OSError:
        pass
    return out


def kea_leases(path=KEA):
    """Kea's memfile CSV: address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,…"""
    out = []
    try:
        with open(path, encoding='utf-8', errors='replace', newline='') as f:
            for row in csv.DictReader(f):
                mac, name = clean_mac(row.get('hwaddr')), clean_name(row.get('hostname'))
                try:
                    expire = int(row.get('expire') or 0)
                except ValueError:
                    expire = 0
                if mac and name and (row.get('state') or '0') == '0':
                    out.append((expire, mac, name))
    except (OSError, csv.Error):
        pass
    return out


ISC_LEASE = re.compile(r'lease\s+[0-9.]+\s*\{(.*?)\}', re.S)


def isc_leases(path=ISC):
    """ISC dhcpd: 'lease <ip> { … ends 4 2026/12/19 10:00:00; hardware ethernet <mac>; client-hostname "<name>"; }'"""
    out = []
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            text = f.read()
    except OSError:
        return out
    for i, m in enumerate(ISC_LEASE.finditer(text)):
        body = m.group(1)
        hw = re.search(r'hardware ethernet\s+([0-9a-fA-F:]{17})', body)
        hn = re.search(r'client-hostname\s+"([^"]*)"', body)
        if hw and hn:
            mac, name = clean_mac(hw.group(1)), clean_name(hn.group(1))
            if mac and name:
                out.append((i, mac, name))      # later in the file is newer
    return out


# ----------------------------------------------------------------- reservations
def _text(node, path):
    v = node.findtext(path) if node is not None else None
    return (v or '').strip()


def reservations(root):
    """{mac: name} from the fixed addresses of all three DHCP servers (description first)"""
    out = {}
    if root is None:
        return out

    def add(macs, descr, host):
        name = clean_name(descr) if descr.strip() else ''
        name = name or clean_name(host)
        for mac in (clean_mac(x) for x in re.split(r'[,\s]+', macs or '')):
            if mac and name:
                out.setdefault(mac, name)

    dhcpd = root.find('dhcpd')
    for iface in (list(dhcpd) if dhcpd is not None else []):
        for sm in iface.findall('staticmap'):
            add(_text(sm, 'mac'), _text(sm, 'descr'), _text(sm, 'hostname'))
    for r in root.findall('OPNsense/Kea/dhcp4/reservations/reservation'):
        add(_text(r, 'hw_address'), _text(r, 'description'), _text(r, 'hostname'))
    for h in root.findall('dnsmasq/hosts'):            # dnsmasq's model is mounted at /dnsmasq
        add(_text(h, 'hwaddr'), _text(h, 'descr'), _text(h, 'host'))
    return out


# ----------------------------------------------------------------- together
def _stamp(path):
    try:
        st = os.stat(path)
        return [int(st.st_mtime), st.st_size]
    except OSError:
        return None


def from_leases():
    names = {}
    for _, mac, name in sorted(dnsmasq_leases() + kea_leases() + isc_leases()):
        names[mac] = name                   # sorted oldest first: the newest lease wins
    return names


def cached_leases():
    """the lease names; re-read only when a lease file changed (one stat per file otherwise)"""
    stamp = {'v': VERSION, 'files': [_stamp(p) for p in (DNSMASQ, KEA, ISC)]}
    try:
        with open(CACHE) as f:
            cached = json.load(f)
        if cached.get('stamp') == stamp and isinstance(cached.get('names'), dict):
            return cached['names']
    except (OSError, ValueError, AttributeError):
        pass
    result = from_leases()
    try:
        os.makedirs(DB_DIR, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=DB_DIR, prefix='.hostnames.')
        with os.fdopen(fd, 'w') as f:
            json.dump({'stamp': stamp, 'names': result}, f)
        os.replace(tmp, CACHE)
    except OSError:
        pass
    return result


def names(root=None):
    """{mac: name}: reservations (from the configuration given, else the firewall's), then leases"""
    if root is None:
        try:
            root = ET.parse(CONFIG).getroot()
        except (OSError, ET.ParseError):
            root = None
    result = dict(cached_leases())
    result.update(reservations(root))       # a reservation is what you set: it beats what the device says
    return result


if __name__ == '__main__':
    try:  # dev logs: records this run when turned on (see devlog.py)
        import devlog
        devlog.watch('hostnames')
    except Exception:  # noqa: BLE001
        pass
    json.dump(names(), sys.stdout, indent=1, sort_keys=True)
    sys.stdout.write('\n')
