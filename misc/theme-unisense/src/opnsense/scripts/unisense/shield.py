#!/usr/local/bin/python3
"""
    UniSense Shield backend (configd: "unisense shield ...")

    shield.py status            settings, lists, table sizes, block counters (JSON)
    shield.py apply [kill]      rebuild the pf tables from the settings and the
                                downloaded lists; --kill also ends the open
                                connections to newly blocked countries
    shield.py update [--force]  download the threat lists that are due, then apply
    shield.py hits              the latest blocks (JSON)
    shield.py alerts            devices that tried to reach a known-bad address (JSON)
    shield.py ack               mark the alerts as seen
    shield.py check <ip>        everything known about one address (JSON)
    shield.py checkup           a short security check of the firewall's settings (JSON)
    shield.py clear             empty every Shield table
    shield.py allow <ip> <for>  let an address through: 1h, 6h, 24h, 1mo or restart
    shield.py unallow <ip>      take a timed exception out
    shield.py dismiss <device> <remote>   hide an alert until that device tries again
    shield.py requests          unblock requests from the block page
    shield.py request add       (JSON on stdin) a new request; request approve <id> <for|forever>; request decline <id>
    shield.py unallow-domain <domain>     end an approved website early

    How it blocks. Three pf tables, each behind "External" aliases and quick
    floating rules that UniSense adds to the firewall (see Shield.php):

      unisense_geoblock   blocked countries        dropped inbound, refused for
      unisense_threats    botnet / criminal lists  your devices (instant error,
                                                   so nothing hangs)
      unisense_scanners   scanner / attacker lists dropped inbound only, so a
                                                   false positive can never break
                                                   an outgoing (game) connection

    Blocked countries apply whenever the list is not empty; the threat lists have
    their own switch ("enabled").

    A table lookup is a radix-tree search inside pf: no packet inspection and no
    measurable latency. Private, reserved and the firewall's own addresses are
    never added, and allow-listed addresses are added as "!address" exceptions.

    Countries come from the Traffic Map's DB-IP country database. The lists are
    free public feeds (see FEEDS); each has its own refresh interval and a bad
    download never replaces a good copy. Blocks are counted from the firewall
    log: every Shield rule logs, and its log lines carry the rule's id.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import bisect
import datetime
import fcntl
import glob
import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import stat
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import idslog  # noqa: E402  (Suricata's alerts)
import trafficmap as tm  # noqa: E402  (IP databases, pf state parsing)

SHIELD_DIR = os.environ.get('UNISENSE_SHIELD_DIR', os.path.join(tm.DB_DIR, 'shield'))
STATE_FILE = os.path.join(SHIELD_DIR, 'state.json')
LOOKUPS_FILE = os.path.join(SHIELD_DIR, 'lookups.json')
EXT_FILE = os.path.join(SHIELD_DIR, 'external.json')
REQUESTS_FILE = os.path.join(SHIELD_DIR, 'requests.json')
PRIVACY_PHP = os.environ.get('UNISENSE_PRIVACY_PHP', '/usr/local/opnsense/scripts/unisense/setup_privacy.php')
PRIVACY_PY = os.environ.get('UNISENSE_PRIVACY_PY', '/usr/local/opnsense/scripts/unisense/privacy.py')
LOG_DIR = os.environ.get('UNISENSE_FILTER_LOG_DIR', '/var/log/filter')
CURL = os.environ.get('UNISENSE_CURL', '/usr/local/bin/curl')
NOW = None  # tests pin the clock

TABLES = {'country': 'unisense_geoblock', 'threat': 'unisense_threats', 'scanner': 'unisense_scanners', 'vpn': 'unisense_vpn'}
KINDS = ('country-in', 'country-out', 'threat-in', 'threat-out', 'scanner-in', 'vpn-out', 'vpnport-out',
         'ext-in', 'ext-out')
# blocks by other parts of this firewall (Q-Feeds, CrowdSec, your own aliases): found in its rules
EXT_KINDS = ('ext-in', 'ext-out')
RULES_DEBUG = os.environ.get('UNISENSE_RULES_DEBUG', '/tmp/rules.debug')
EXT_SKIP = re.compile(r'^(unisense_|bogons$|bogonsv6$|__\w+_network$|__\w+_address$)')
EXT_NAMES = ((re.compile(r'^__qfeeds', re.I), 'Q-Feeds'), (re.compile(r'^crowdsec', re.I), 'CrowdSec'),
             (re.compile(r'^sshlockout$'), 'SSH lockout'), (re.compile(r'^virusprot$'), 'Login lockout'),
             (re.compile(r'^__spamhaus', re.I), 'Spamhaus'))
EXT_TTL = 300                      # without rules.debug to watch: look at the rules again after 5 minutes
# threat-intelligence tables: a device reaching one of them is an alert (your own aliases are only counted)
EXT_THREAT = re.compile(r'qfeeds|crowdsec|spamhaus|malware|botnet|threat|feodo|abuse|blocklist|blacklist|'
                        r'firehol|emerging|compromised|attack|c2', re.I)

M = 60
H = 3600
FEEDS = [
    {'id': 'spamhaus', 'name': 'Spamhaus DROP', 'kind': 'threat', 'default': True, 'every': 6 * H,
     'about': 'Hijacked and criminal networks that should never be reached at all.',
     'home': 'https://www.spamhaus.org/drop/',
     'urls': ['https://www.spamhaus.org/drop/drop_v4.json', 'https://www.spamhaus.org/drop/drop_v6.json']},
    {'id': 'feodo', 'name': 'abuse.ch Feodo Tracker', 'kind': 'threat', 'default': True, 'every': 15 * M,
     'about': 'Active botnet command servers (Emotet, QakBot, Dridex …); often only a handful at a time.',
     'home': 'https://feodotracker.abuse.ch/blocklist/',
     'urls': ['https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt']},
    {'id': 'et', 'name': 'Emerging Threats compromised hosts', 'kind': 'scanner', 'default': True, 'every': H,
     'about': 'Hosts known to be compromised and attacking others.',
     'home': 'https://rules.emergingthreats.net/',
     'urls': ['https://rules.emergingthreats.net/blockrules/compromised-ips.txt']},
    {'id': 'cins', 'name': 'CINS Army', 'kind': 'scanner', 'default': True, 'every': H,
     'about': 'Scanners and attackers seen by the Sentinel IPS network.',
     'home': 'https://cinsscore.com/',
     'urls': ['https://cinsscore.com/list/ci-badguys.txt']},
    {'id': 'dshield', 'name': 'DShield top attackers', 'kind': 'scanner', 'default': True, 'every': H,
     'about': 'The networks attacking the most right now (SANS Internet Storm Center).',
     'home': 'https://isc.sans.edu/', 'format': 'dshield',
     'urls': ['https://feeds.dshield.org/block.txt']},
    {'id': 'blocklistde', 'name': 'blocklist.de', 'kind': 'scanner', 'default': False, 'every': H,
     'about': 'Hosts reported for SSH, mail and web attacks in the last 48 hours.',
     'home': 'https://www.blocklist.de/',
     'urls': ['https://lists.blocklist.de/lists/all.txt']},
    {'id': 'vpn', 'name': 'VPN apps', 'kind': 'vpn', 'default': False, 'every': 24 * H,
     'about': 'Stops devices connecting to commercial VPN services (NordVPN, PIA, ExpressVPN, Mullvad …) and '
              'the usual VPN ports. Game and party-chat traffic is not affected.',
     'home': 'https://github.com/X4BNet/lists_vpn',
     'urls': ['https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt']},
    {'id': 'tor', 'name': 'Tor exit nodes', 'kind': 'scanner', 'default': False, 'every': H,
     'about': 'Connections coming from the Tor network (your own Tor use is not affected).',
     'home': 'https://www.torproject.org/',
     'urls': ['https://check.torproject.org/torbulkexitlist']},
]
FEED_BY_ID = {f['id']: f for f in FEEDS}

RECENT_MAX = 200
ALERTS_MAX = 100
REQ_NAME_MAX = 60
REQ_WORDS_MAX = 100
REQ_CHARS_MAX = 800
REQ_PER_HOUR = 5
REQ_PENDING_PER_IP = 10
REQ_MAX = 200
REQ_KEEP = 30 * 24 * 3600
DOMAIN_RE = re.compile(r'^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$')
CONTROL_RE = re.compile(r'[\x00-\x08\x0b-\x1f\x7f]')
DAYS_KEEP = 30
READ_MAX = 32 * 1024 * 1024        # log bytes read per run
FIRST_READ = 4 * 1024 * 1024       # on the very first run: the tail of today's log
LOOKUP_TTL = 24 * H
HOURS_KEEP = 7 * 24                # hourly block counts for the timeline: a week …
HOURS_RETAIN = 8 * 24              # … kept a day longer, so the weekly report still has its first day
EVENTS_MAX = 60                    # what happened (new alerts, lists failing or back …), newest first
SPIKE_MIN = 200                    # an hour with this many blocks from the Internet …
SPIKE_X = 5                        # … and this many times the usual hour is an unusual wave
SPIKE_BASE = 24                    # hours counted before anything is called unusual
DEV_MAX = 64                       # devices with their own week of counts …
DEV_TO = 12                        # … and the places each tried most
DEV_DAYS = 7                       # shown …
DEV_KEEP = 8                       # … and kept (the weekly report covers the 7 days before today)
AUTO_LOOKUPS = 3                   # alert addresses looked up per 15-minute refresh (VT free: 4/min, 500/day)
LOOKUP_TIMEOUT = 8                 # seconds per automatic lookup; a service that fails is skipped for the run
LOOKUP_RETRY = 6 * H               # a lookup that failed is tried again after this


def log(msg):
    sys.stderr.write('unisense shield: %s\n' % msg)


def now():
    return NOW if NOW is not None else time.time()


def out(obj):
    print(json.dumps(obj, separators=(',', ':')))
    return 0


STATE_SHAPE = {'ack': 0, 'alerts': [], 'allows': {}, 'countries': [], 'days': {'*': {}}, 'devs': {}, 'dismissed': {},
               'domain_allows': {}, 'errors': [], 'events': [], 'feeds': {'*': {}}, 'hours': {'*': []}, 'limit': 0,
               'ids': {}, 'recent': [], 'since': 0, 'tables': {'*': {}}, 'updated': 0, 'log': {}, 'looktry': {}}


def load_json(path, default):
    st = tm.load_json(path, default, STATE_SHAPE if path == STATE_FILE else {'rules': {'*': []}, 'tables': {'*': ''}} if path == EXT_FILE else None)
    if path == STATE_FILE and not all(isinstance(e, (list, tuple)) and len(e) > 1 for e in st.get('errors') or []):
        st.pop('errors', None)
    if path == STATE_FILE and st.get('alerts'):
        st['alerts'] = [a for a in st['alerts'] if isinstance(a, dict) and isinstance(a.get('last'), (int, float)) and
                        isinstance(a.get('device'), str) and isinstance(a.get('remote'), str)]
    return st


def save_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tm.write_atomic(path, json.dumps(obj, separators=(',', ':')))


class Locked:
    """one writer at a time: the cron job, the page's polls and apply"""

    def __enter__(self):
        os.makedirs(SHIELD_DIR, exist_ok=True)
        self.f = open(os.path.join(SHIELD_DIR, '.lock'), 'a')
        fcntl.flock(self.f, fcntl.LOCK_EX)
        return self

    def __exit__(self, *a):
        fcntl.flock(self.f, fcntl.LOCK_UN)
        self.f.close()


# ---------------------------------------------------------------- settings
def config_root():
    try:
        return ET.parse(tm.CONFIG_XML).getroot()
    except (OSError, ET.ParseError):
        return None


def text(node, path, default=''):
    if node is None:
        return default
    el = node.find(path)
    return (el.text or '').strip() if el is not None and el.text is not None else default


def split_list(value):
    return [v for v in re.split(r'[\s,]+', value or '') if v]


def settings(root=None):
    root = config_root() if root is None else root
    node = root.find('OPNsense/unisense/shield') if root is not None else None
    # no <feeds> element yet: the recommended lists; an empty one: none
    feeds = text(node, 'feeds') if node is not None and node.find('feeds') is not None else None
    rules = {}
    for item in split_list(text(node, 'rules')):
        kind, _, uuid = item.partition(':')
        if kind in KINDS and re.match(r'^[0-9a-f-]{36}$', uuid):
            rules[uuid] = kind
    return {
        'enabled': text(node, 'enabled') == '1',
        'countries': sorted({c.upper() for c in split_list(text(node, 'countries')) if re.match(r'^[A-Za-z]{2}$', c)}),
        'feeds': [f for f in (split_list(feeds) if feeds is not None else
                              [f['id'] for f in FEEDS if f['default']]) if f in FEED_BY_ID],
        'allow': split_list(text(node, 'allowlist')),
        'vtkey': text(node, 'vtkey'),
        'abusekey': text(node, 'abuseipdbkey'),
        # look alert addresses up by themselves (cron): on unless switched off (no element = a box from before 1.37)
        'autolookup': text(node, 'autolookup') != '0',
        'rules': rules,
        'ids': idslog.settings(root, text, node),      # Suricata's alerts among ours
    }


def interface_names(root):
    """igb0 -> 'WAN' (the description, or the interface key)"""
    names = {}
    ifs = root.find('interfaces') if root is not None else None
    if ifs is not None:
        for el in ifs:
            dev = text(el, 'if')
            if dev:
                names[dev] = text(el, 'descr') or el.tag.upper()
    return names


# ---------------------------------------------------------------- networks
# never blocked, whatever a list says: private, shared (CGNAT), link-local,
# loopback and multicast space (also added to every table as "!" exceptions)
NEVER = [ipaddress.ip_network(n) for n in (
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
    '192.168.0.0/16', '224.0.0.0/4', '240.0.0.0/4',
    '::1/128', 'fc00::/7', 'fe80::/10', 'ff00::/8')]
NEVER_ENTRIES = ['!' + str(n) for n in NEVER]


def usable(net):
    """a public network that is safe to put in a block table (no overlap with NEVER)"""
    if net.version == 4 and net.prefixlen < 8:
        return False
    if net.version == 6 and net.prefixlen < 19:
        return False
    if not net.is_global or net.is_multicast:
        return False
    return not any(net.version == n.version and net.overlaps(n) for n in NEVER)


# ------------------------------------------- fast networks: plain integer ranges
# Lists can hold a million addresses: ipaddress objects took 31 s and 1.6 GB for that.
# Ranges are (start, end) integers per family, merged after one sort, and written back as
# the fewest CIDR blocks (the same set ipaddress.collapse_addresses gives).
BITS = {4: 32, 6: 128}
FAMILY = {4: socket.AF_INET, 6: socket.AF_INET6}
# every range Python's ipaddress may call non-global or special (any version), plus NEVER:
# a network touching one is checked the old, exact way; all others only by prefix length
SUSPECT = {4: [], 6: []}
for _n in ('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
           '192.0.0.0/24', '192.0.2.0/24', '192.31.196.0/24', '192.52.193.0/24', '192.88.99.0/24', '192.168.0.0/16',
           '192.175.48.0/24', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/3',
           '::/3', '2001::/16', '2002::/16', '2620:4f:8000::/48', '3fff::/20', '4000::/2', '8000::/1'):
    _x = ipaddress.ip_network(_n)
    SUSPECT[_x.version].append((int(_x.network_address), int(_x.broadcast_address)))
_SUS = {}                          # per family: merged, sorted (starts, ends) for a binary search
FIRST_WORD = re.compile(r'[^\s,;|]+')


def parse_net(text):
    """'a.b.c.d', 'a.b.c.d/nn' or IPv6 (host bits ignored) -> (version, start, end, prefixlen), or None"""
    addr, _, plen = text.partition('/')
    ver = 6 if ':' in addr else 4
    try:
        a = int.from_bytes(socket.inet_pton(FAMILY[ver], addr), 'big')
        bits = BITS[ver]
        p = int(plen) if plen else bits
    except (OSError, ValueError):
        return None
    if not 0 <= p <= bits or (plen and not plen.isdigit()):
        return None
    host = (1 << (bits - p)) - 1
    return ver, a & ~host, (a & ~host) | host, p


def usable_range(ver, start, end, plen):
    """usable() for an integer network: exact (ipaddress) near special space, else the prefix rule"""
    if plen < (8 if ver == 4 else 19):
        return False
    if ver not in _SUS:
        m = merge(SUSPECT[ver])
        _SUS[ver] = ([r[0] for r in m], [r[1] for r in m])
    starts, ends = _SUS[ver]
    i = bisect.bisect_right(starts, end) - 1
    if i >= 0 and ends[i] >= start:
        return usable(ipaddress.ip_network((start, plen)))
    return True


def merge(ranges):
    """sorted, overlapping and adjacent ranges joined"""
    out = []
    for s, e in sorted(ranges):
        if out and s <= out[-1][1] + 1:
            if e > out[-1][1]:
                out[-1][1] = e
        else:
            out.append([s, e])
    return out


def cidrs(ver, start, end):
    """the fewest CIDR blocks covering start..end: [(network, prefixlen)]"""
    bits = BITS[ver]
    res = []
    while start <= end:
        size = start & -start if start else 1 << bits
        while size > end - start + 1:
            size >>= 1
        res.append((start, bits - size.bit_length() + 1))
        start += size
    return res


def fmt_net(ver, a, plen):
    return '%s/%d' % (socket.inet_ntop(FAMILY[ver], a.to_bytes(BITS[ver] // 8, 'big')), plen)


def ranges_to_entries(ranges):
    """{4: [(s, e)], 6: [...]} -> ['a.b.c.d/nn', ...] (IPv4 first), collapsed"""
    out = []
    for ver in (4, 6):
        for s, e in merge(ranges.get(ver, [])):
            out.extend(fmt_net(ver, a, p) for a, p in cidrs(ver, s, e))
    return out


def lines_to_ranges(lines, ranges=None):
    """saved list lines (already checked) -> {4: [(s, e)], 6: [...]}"""
    ranges = ranges if ranges is not None else {4: [], 6: []}
    for ln in lines:
        r = parse_net(ln)
        if r:
            ranges[r[0]].append((r[1], r[2]))
    return ranges


def parse_feed(data, fmt='', stats=None):
    """the networks in one downloaded list (text, JSON lines or DShield's tab format)"""
    nets = []
    bad = 0
    for line in data.splitlines():
        line = line.strip()
        if not line or line[0] in '#;/':
            continue
        cand = None
        if line.startswith('{'):
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            cand = rec.get('cidr') if isinstance(rec, dict) else None
        elif fmt == 'dshield':
            parts = line.split('\t')
            if len(parts) >= 3 and parts[2].strip().isdigit():
                cand = '%s/%s' % (parts[0].strip(), parts[2].strip())
        else:
            m = FIRST_WORD.match(line)
            cand = m.group(0) if m else None
        if not cand:
            continue
        r = parse_net(cand.strip())
        if r is None:
            bad += 1
            continue
        if usable_range(*r):
            nets.append(r)
    if stats is not None:
        stats['bad'] = stats.get('bad', 0) + bad
        stats['read'] = stats.get('read', 0) + len(nets)
    ranges = {4: [], 6: []}
    for ver, a, b, _ in nets:
        ranges[ver].append((a, b))
    return ranges_to_entries(ranges)


def collapse(nets):
    v4 = [n for n in nets if n.version == 4]
    v6 = [n for n in nets if n.version == 6]
    return list(ipaddress.collapse_addresses(v4)) + list(ipaddress.collapse_addresses(v6))


def country_networks(countries):
    """every range of the given countries in the Traffic Map's DB-IP database"""
    want = {c.encode('ascii') for c in countries}
    if not want:
        return []
    look = tm.Lookup()
    ranges = {4: [], 6: []}
    for table, ver in ((look.geo4, 4), (look.geo6, 6)):
        size, unpack, mm = table.layout.size, table.layout.unpack_from, table.mm
        for i in range(table.n):
            s, e, cc = unpack(mm, i * size)
            if cc not in want:
                continue
            if ver == 6:
                s, e = int.from_bytes(s, 'big'), int.from_bytes(e, 'big')
            for a, p in cidrs(ver, s, e):
                if usable_range(ver, a, a | ((1 << (BITS[ver] - p)) - 1), p):
                    ranges[ver].append((a, a | ((1 << (BITS[ver] - p)) - 1)))
    return ranges_to_entries(ranges)


# timed exceptions ("Allow for …"): seconds; 0 = until the firewall restarts
DURATIONS = {'1h': H, '6h': 6 * H, '24h': 24 * H, '1mo': 30 * 24 * H, 'restart': 0}


def boot_id():
    """identifies this boot (FreeBSD kern.boottime; tests set UNISENSE_BOOT_ID)"""
    if os.environ.get('UNISENSE_BOOT_ID'):
        return os.environ['UNISENSE_BOOT_ID']
    try:
        r = subprocess.run(['/sbin/sysctl', '-n', 'kern.boottime'], capture_output=True, text=True, timeout=5)
        m = re.search(r'sec = (\d+)', r.stdout)
        if m:
            return m.group(1)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        with open('/proc/stat') as f:
            for line in f:
                if line.startswith('btime'):
                    return line.split()[1]
    except OSError:
        pass
    return ''


def prune_allows(st):
    """drop timed exceptions that ran out, and "until restart" ones from an earlier boot; -> changed"""
    allows = st.get('allows', {})
    boot = None
    keep = {}
    for net, a in allows.items():
        if a.get('until') and a['until'] <= now():
            continue
        if a.get('dur') == 'restart':
            boot = boot_id() if boot is None else boot
            if a.get('boot') != boot:
                continue
        keep[net] = a
    changed = len(keep) != len(allows)
    if changed:
        st['allows'] = keep
    return changed


def prune_domains(st):
    """timed website approvals that ran out -> their domains"""
    allows = st.get('domain_allows', {})
    gone = [d for d, a in allows.items() if a.get('until') and a['until'] <= now()]
    for d in gone:
        del allows[d]
    return gone


def privacy_provider():
    root = config_root()
    return text(root.find('OPNsense/unisense/privacy') if root is not None else None, 'provider', 'off')


def privacy_changed(domains, action):
    """tell Privacy about approved / expired websites: Unbound re-reads them from the state, AdGuard Home gets rules"""
    if not domains:
        return
    try:
        if privacy_provider() in ('adguard', 'pihole', 'technitium'):
            for d in domains:
                subprocess.run([sys.executable, PRIVACY_PY, 'rule', action, d], capture_output=True, timeout=60)
        else:
            subprocess.run([PRIVACY_PHP, 'sync', 'apply'], capture_output=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as e:
        log('could not update Privacy: %s' % e)


def allow_entries(cfg, own=(), temp=()):
    """'!address' exceptions: the allow list, timed exceptions and the firewall's own public addresses"""
    res = []
    for a in list(cfg['allow']) + list(temp) + sorted(own):
        try:
            net = ipaddress.ip_network(a, strict=False)
        except ValueError:
            continue
        if net.is_global:
            res.append('!' + str(net))
    return sorted(set(res))


class Lists:
    """which downloaded list contains an address (binary search per list)"""

    def __init__(self, feed_ids):
        self.idx = []
        for fid in feed_ids:
            ranges = {4: [], 6: []}
            for line in read_lines(feed_path(fid)):
                try:
                    n = ipaddress.ip_network(line, strict=False)
                except ValueError:
                    continue
                ranges[n.version].append((int(n.network_address), int(n.broadcast_address)))
            for v in ranges:
                ranges[v].sort()
            self.idx.append((fid, {v: ([r[0] for r in rs], rs) for v, rs in ranges.items()}))

    def find(self, addr):
        try:
            a = ipaddress.ip_address(addr)
        except ValueError:
            return []
        k = int(a)
        hits = []
        for fid, fam in self.idx:
            starts, rs = fam[a.version]
            i = bisect.bisect_right(starts, k) - 1
            if i >= 0 and rs[i][0] <= k <= rs[i][1]:
                hits.append(fid)
        return hits


# ---------------------------------------------------------------- downloads
def feed_path(fid):
    return os.path.join(SHIELD_DIR, 'feeds', fid + '.txt')


def read_lines(path):
    try:
        with open(path) as f:
            return [ln.strip() for ln in f if ln.strip()]
    except OSError:
        return []


def fetch_text(url, headers=None, timeout=60):
    """FreeBSD fetch(1) or curl on the firewall (system CA store); urllib elsewhere"""
    if url.startswith('http') and not headers and os.path.exists('/usr/bin/fetch'):
        r = subprocess.run(['/usr/bin/fetch', '-q', '-T', str(timeout), '-o', '-', url],
                           capture_output=True, timeout=timeout + 15)
        if r.returncode != 0:
            raise IOError((r.stderr.decode('utf-8', 'replace') or 'download failed').strip()[:200])
        return r.stdout.decode('utf-8', 'replace')
    if url.startswith('http') and os.path.exists(CURL):
        cmd = [CURL, '-sS', '-f', '-L', '--max-time', str(timeout), '-A', 'UniSense-OPNsense']
        for k, v in (headers or {}).items():
            cmd += ['-H', '%s: %s' % (k, v)]
        r = subprocess.run(cmd + [url], capture_output=True, timeout=timeout + 15)
        if r.returncode != 0:
            raise IOError((r.stderr.decode('utf-8', 'replace') or 'download failed').strip()[:200])
        return r.stdout.decode('utf-8', 'replace')
    import ssl                      # only here: most runs never go online
    import urllib.request
    req = urllib.request.Request(url, headers=dict({'User-Agent': 'UniSense-OPNsense'}, **(headers or {})))
    ctx = None
    for ca in ('/usr/local/etc/ssl/cert.pem', '/etc/ssl/cert.pem', '/usr/local/share/certs/ca-root-nss.crt'):
        if url.startswith('https') and os.path.exists(ca):
            ctx = ssl.create_default_context(cafile=ca)
            break
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return resp.read().decode('utf-8', 'replace')


def download_feed(feed, meta):
    """download and check one list (no lock held: list sites can be slow); the entries, or raises"""
    nets = []
    seen = {}
    for url in feed['urls']:
        nets.extend(parse_feed(fetch_text(url), feed.get('format', ''), seen))
    nets = ranges_to_entries(lines_to_ranges(nets))
    if seen.get('bad', 0) > seen.get('read', 0):
        # an error page, a login page, a changed format: not a list
        raise IOError('the download is not an address list; keeping the previous list')
    prev = meta.get('entries', 0)
    if prev >= 1000 and len(nets) < prev // 10:
        raise IOError('only %d entries (was %d); keeping the previous list' % (len(nets), prev))
    return nets


def sweep_staged():
    """staged copies an interrupted update left behind (an hour old)"""
    d = os.path.dirname(feed_path('x'))
    try:
        for f in os.listdir(d):
            p = os.path.join(d, f)
            if '.new.' in f and time.time() - os.path.getmtime(p) > 3600:
                os.unlink(p)
    except OSError:
        pass


def store_feed(feed, nets):
    os.makedirs(os.path.dirname(feed_path(feed['id'])), exist_ok=True)
    tm.write_atomic(feed_path(feed['id']), ''.join(str(n) + '\n' for n in nets))
    return len(nets)


def stage_feed(feed, nets):
    """write a downloaded list beside its file (no lock); swapped in under the lock with os.replace"""
    path = feed_path(feed['id'])
    os.makedirs(os.path.dirname(path), exist_ok=True)
    # a name of its own: the cron job and "Update lists now" may download the same list at once
    tmp = '%s.new.%d.%d' % (path, os.getpid(), int(time.time() * 1000000) % 1000000000)
    tm.write_atomic(tmp, ''.join(str(n) + '\n' for n in nets))
    return tmp, len(nets)


def update_feed(feed, meta):
    """download one list; keep the previous copy when the new one looks broken"""
    return store_feed(feed, download_feed(feed, meta))


# ---------------------------------------------------------------- pf
def pfctl(*args, data=None):
    r = subprocess.run([tm.PFCTL] + list(args), input=data, capture_output=True, text=True, timeout=120)
    return r.returncode, (r.stdout or ''), (r.stderr or '')


def table_limit():
    rc, so, _ = pfctl('-sm')
    m = re.search(r'table-entries\s+hard limit\s+(\d+)', so)
    return int(m.group(1)) if m else 0


def own_public():
    return {a for a in tm.local_addresses() if tm.is_remote(a, set())}


def build_tables(cfg, own, temp=()):
    """-> {table: [entries]} for the current settings (countries and lists switch on separately)"""
    allow = allow_entries(cfg, own, temp)
    lists = {'threat': {4: [], 6: []}, 'scanner': {4: [], 6: []}, 'vpn': {4: [], 6: []}}
    for fid in cfg['feeds'] if cfg['enabled'] else []:
        lines_to_ranges(read_lines(feed_path(fid)), lists[FEED_BY_ID[fid]['kind']])
    res = {}
    for key, table in TABLES.items():
        nets = country_networks(cfg['countries']) if key == 'country' else ranges_to_entries(lists[key])
        res[table] = [str(n) for n in nets] + (allow + NEVER_ENTRIES if nets else [])
    return res


def load_tables(tables, st):
    """pfctl -T replace, only for tables that changed (or are empty in pf after a reboot)"""
    errors = []
    applied = st.setdefault('tables', {})
    # what pf holds now, for every table in one call (not a -T show of a million lines each)
    counts = table_counts()
    for table, entries in tables.items():
        digest = hashlib.sha1('\n'.join(entries).encode()).hexdigest()
        loaded = counts.get(table, -1)
        want = len(entries)
        if not want and loaded <= 0:
            continue                      # nothing to block and nothing loaded: leave pf alone
        if applied.get(table, {}).get('sha') == digest and loaded == want:
            continue
        path = os.path.join(SHIELD_DIR, 'tables', table + '.txt')
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tm.write_atomic(path, ''.join(e + '\n' for e in entries))
        rc, so, se = pfctl('-t', table, '-T', 'replace', '-f', path)
        if rc != 0:
            msg = (se.strip().splitlines() or ['pfctl failed'])[-1]
            if 'memory' in msg.lower() or 'limit' in msg.lower():
                msg = ('too many addresses for the firewall (%d): raise Firewall > Settings > Advanced > '
                       'Firewall Maximum Table Entries' % want)
            errors.append('%s: %s' % (table, msg))
            applied[table] = {'sha': '', 'n': 0, 'error': msg}
        else:
            applied[table] = {'sha': digest, 'n': want, 'ts': int(now())}
    return errors


def write_flags(tables):
    """
    the list tables as sorted binary ranges, in the Traffic Map's record layout,
    so its connection list can mark listed addresses without loading the lists
    """
    for key, code in (('threat', b'TH'), ('scanner', b'SC')):
        ranges = lines_to_ranges(e for e in tables[TABLES[key]] if not e.startswith('!'))
        for ver, layout in ((4, tm.GEO4), (6, tm.GEO6)):
            recs = []
            for s, e in merge(ranges[ver]):
                if ver == 4:
                    recs.append(layout.pack(s, e, code))
                else:
                    recs.append(layout.pack(s.to_bytes(16, 'big'), e.to_bytes(16, 'big'), code))
            os.makedirs(SHIELD_DIR, exist_ok=True)
            tm.write_atomic(os.path.join(SHIELD_DIR, '%s%d.bin' % (key, ver)), b''.join(recs), 'wb')


def kill_states(countries):
    """end the open connections to the given countries (their next packet is refused)"""
    if not countries:
        return 0
    own = tm.local_addresses()
    look = tm.Lookup()
    remotes = set()
    for _key, (_d, _u, remote, _age) in tm.parse_states(tm.read_states(), own).items():
        if look.ready and look(remote)[0] in countries:
            remotes.add(remote)
    for r in sorted(remotes)[:500]:
        anyaddr = '::/0' if ':' in r else '0.0.0.0/0'
        pfctl('-k', anyaddr, '-k', r)
        pfctl('-k', r)
    return len(remotes)


# ---------------------------------------------------------------- log
LINE_TS = re.compile(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:[+-]\d\d:?\d\d|Z)?)')


def parse_hit(line, rules):
    """a filterlog line of a Shield rule -> hit dict, else None"""
    if 'filterlog' not in line:
        return None
    if re.search(r'filterlog\[\d*\]:', line):
        csv = re.split(r'filterlog[^:]*:', line, 1)[1]     # RFC 3164
    else:
        csv = line.split()[-1]                              # RFC 5424: the record is the last field
    f = csv.strip().split(',')
    if len(f) < 9 or f[3] not in rules:
        return None
    kind = rules[f[3]]
    try:
        if f[8] == '4' and len(f) >= 20:
            proto, src, dst, rest = f[16], f[18], f[19], f[20:]
        elif f[8] == '6' and len(f) >= 17:
            proto, src, dst, rest = f[12], f[15], f[16], f[17:]
        else:
            return None
    except IndexError:
        return None
    sport = dport = ''
    if proto in ('tcp', 'udp') and len(rest) >= 2:
        sport, dport = rest[0], rest[1]
    ts = now()
    m = LINE_TS.search(line[:64])
    if m:
        try:
            ts = datetime.datetime.fromisoformat(m.group(1).replace('Z', '+00:00')).timestamp()
        except ValueError:
            pass
    out_dir = kind.endswith('-out')
    return {'ts': int(ts), 'kind': kind, 'iface': f[4], 'proto': proto,
            'device': src if out_dir else dst, 'remote': dst if out_dir else src,
            'port': dport, 'sport': sport, 'rule': f[3]}


# ------------------------------------------- other blocks on this firewall
def ext_name(table):
    for rx, name in EXT_NAMES:
        if rx.search(table):
            return name
    return table.lstrip('_')


def wan_devices(root):
    """the devices of the WAN-type interfaces (a gateway, or DHCP/PPPoE addressing)"""
    out = set()
    ifs = root.find('interfaces') if root is not None else None
    for el in (ifs if ifs is not None else []):
        dev = text(el, 'if')
        if dev and (el.tag.startswith('wan') or text(el, 'gateway') or text(el, 'gatewayv6') or
                    text(el, 'ipaddr') in ('dhcp', 'pppoe', 'pptp', 'l2tp')):
            out.add(dev)
    return out


def parse_rules(text, wan=None):
    """pfctl -sr -> {'rules': {label: [kind, table]}, 'tables': {table: name}}: block rules on a table
    that isn't Shield's own. The Internet end is the table: "to <t>" (your devices stopped, ext-out;
    preferred when both ends are tables), else "from <t>" (ext-in) on a WAN interface or a floating
    rule. A "from <t>" on a LAN interface is a group of your own devices: not counted."""
    wan = set(wan or ())
    rules, tables = {}, {}
    for line in (text or '').splitlines():
        if not line.startswith('block'):
            continue
        lab = re.search(r'label "([^"]+)"', line)
        on = re.search(r'\bon (\S+)', line)
        ends = {}
        for m in re.finditer(r'\b(from|to) (! ?)?<([^>]+)>', line):
            direction, neg, table = m.groups()
            if not neg and not EXT_SKIP.search(table):
                ends.setdefault(direction, table)
        if 'to' in ends:
            kind, table = 'ext-out', ends['to']
        elif 'from' in ends and (not on or not wan or on.group(1) in wan or EXT_THREAT.search(ends['from'])):
            kind, table = 'ext-in', ends['from']
        else:
            continue
        tables[table] = ext_name(table)
        if lab and lab.group(1) not in rules:
            rules[lab.group(1)] = [kind, table]
    return {'rules': rules, 'tables': tables}


def ext_orient(h, own):
    """an external block, by its addresses: the public end is the remote (the rule's side can't be
    trusted for aliases); None when neither end is on the Internet"""
    out_dir = h['kind'].endswith('-out')
    src, dst = (h['device'], h['remote']) if out_dir else (h['remote'], h['device'])

    def public(x):
        try:
            return ipaddress.ip_address(x).is_global and x not in own
        except ValueError:
            return False
    ps, pd = public(src), public(dst)
    if ps and not pd:
        h.update(kind='ext-in', device=dst, remote=src)
    elif pd and not ps:
        h.update(kind='ext-out', device=src, remote=dst)
    elif not (ps or pd):
        return None
    return h


def external(force=False):
    """the other blocking tables and their rules; read again only when the firewall rules change"""
    try:
        key = int(os.path.getmtime(RULES_DEBUG))
    except OSError:
        key = int(now() // EXT_TTL)
    cache = load_json(EXT_FILE, {})
    if not force and cache.get('key') == key and isinstance(cache.get('rules'), dict):
        return cache
    rc, so, _ = pfctl('-sr')
    res = parse_rules(so, wan_devices(config_root())) if rc == 0 else {'rules': {}, 'tables': {}}
    res['key'] = key
    try:
        save_json(EXT_FILE, res)
    except OSError:
        pass
    return res


def external_match(ip, ext=None):
    """which of those tables hold this address (pfctl -T test: 0 = in it)"""
    ext = external() if ext is None else ext
    found = []
    for table, name in sorted(ext.get('tables', {}).items()):
        rc, _, _ = pfctl('-t', table, '-T', 'test', ip)
        if rc == 0:
            found.append({'table': table, 'name': name})
    return found


def external_sizes(ext=None):
    """[{table, name, entries}] from pfctl -sT -vv (one call for all tables)"""
    ext = external() if ext is None else ext
    if not ext.get('tables'):
        return []
    counts = table_counts()
    return [{'table': t, 'name': n, 'entries': counts.get(t, 0)} for t, n in sorted(ext['tables'].items())]


def table_counts():
    """{table: entries} for every pf table, from one pfctl -sT -vv"""
    rc, so, _ = pfctl('-sT', '-vv')
    counts, cur = {}, None
    for line in so.splitlines():
        m = re.match(r'^\S+\s+(\S+)$', line)
        if m and not line.startswith('\t'):
            cur = m.group(1)
            continue
        m = re.match(r'^\s+Addresses:\s+(\d+)', line)
        if m and cur:
            counts[cur] = int(m.group(1))
    return counts


def log_files():
    return sorted(glob.glob(os.path.join(LOG_DIR, 'filter_*.log')))


def collect(st, cfg):
    """read the firewall log from where the last run stopped; count and keep Shield's blocks"""
    rules = dict(cfg['rules'])
    src, threat = {}, {}
    try:
        ext = external()
    except Exception:
        ext = {}
    for label, (kind, table) in (ext.get('rules') or {}).items():
        if label not in rules:
            rules[label] = kind
            src[label] = (ext.get('tables') or {}).get(table) or table
            threat[label] = bool(EXT_THREAT.search(table) or EXT_THREAT.search(src[label]))
    own = None
    files = log_files()
    st.setdefault('since', int(now()))     # when counting began (the timeline says so until it is full)
    pos = st.setdefault('log', {})
    if not files or not rules:
        return 0
    if pos.get('file') not in files:
        later = [f for f in files if pos.get('file') and f > pos['file']]
        if later:
            # the file we were reading was rotated away: go on with the next one
            pos['file'], pos['pos'] = later[0], 0
        else:
            # first run (or the log was cleared): only the tail of today's log
            pos['file'], pos['pos'] = files[-1], max(0, os.path.getsize(files[-1]) - FIRST_READ)
    uid = re.compile('|'.join(re.escape(u) for u in rules))
    hits = []
    budget = READ_MAX
    i = files.index(pos['file'])
    while i < len(files) and budget > 0:
        path = files[i]
        size = os.path.getsize(path)
        off = pos['pos'] if path == pos['file'] else 0
        if off > size:
            off = 0                       # truncated or rotated in place
        with open(path, 'rb') as fh:
            fh.seek(off)
            chunk = fh.read(budget)
        cut = chunk.rfind(b'\n') + 1      # only whole lines
        for raw in chunk[:cut].split(b'\n'):
            if raw and uid.search(raw.decode('utf-8', 'replace')):
                h = parse_hit(raw.decode('utf-8', 'replace'), rules)
                if h:
                    label = h.pop('rule', '')
                    if label in src:
                        if own is None:
                            own = own_public()
                        if not ext_orient(h, own):
                            continue
                        h['src'] = src[label]
                        if threat[label]:
                            h['threat'] = True
                    hits.append(h)
        budget -= cut
        pos['file'], pos['pos'] = path, off + cut
        if off + cut < size:
            break                         # budget spent mid-file: carry on next time
        i += 1
    record(st, hits, cfg)
    return len(hits)


def record(st, hits, cfg):
    if not hits:
        return
    days = st.setdefault('days', {})
    recent = st.setdefault('recent', [])
    alerts = st.setdefault('alerts', [])
    lists = None
    hours = st.setdefault('hours', {})
    for h in hits:
        day = time.strftime('%Y-%m-%d', time.localtime(h['ts']))
        d = days.setdefault(day, {})
        d[h['kind']] = d.get(h['kind'], 0) + 1
        if h['kind'] == 'threat-out' or (h['kind'] == 'ext-out' and h.get('threat')):
            d['_bad'] = d.get('_bad', 0) + 1           # known-bad, whichever list (Q-Feeds, CrowdSec … too)
        # the hour the block happened in (a log read late still lands in its own hour)
        b = hours.setdefault(str(int(h['ts'] // H)), [0, 0, 0])
        if h['kind'].endswith('-out'):
            b[1] += 1
            if h['kind'] == 'threat-out' or h.get('threat'):
                b[2] += 1
        else:
            b[0] += 1
    count_devices(st, hits)
    prune_hours(st)
    look = tm.Lookup()
    for h in hits[-RECENT_MAX:]:
        cc, asn, org = look(h['remote']) if look.ready else ('', 0, '')
        h['cc'], h['org'] = cc, org
    recent[:0] = list(reversed(hits[-RECENT_MAX:]))
    del recent[RECENT_MAX:]
    # alerts: one of your devices tried to reach a known-bad address
    for h in hits:
        # alerts: Shield's threat lists, and threat-intelligence tables elsewhere on the firewall
        # (Q-Feeds, CrowdSec …); your own aliases are counted, not alerted
        if h['kind'] != 'threat-out' and not (h['kind'] == 'ext-out' and h.get('threat')):
            continue
        a = next((x for x in alerts if x['device'] == h['device'] and x['remote'] == h['remote'] and not x.get('sid')), None)
        if a is None:
            cc, asn, org = look(h['remote']) if look.ready else ('', 0, '')
            a = {'device': h['device'], 'remote': h['remote'], 'port': h['port'], 'proto': h['proto'],
                 'first': h['ts'], 'last': h['ts'], 'count': 0, 'cc': cc, 'org': org}
            if h['kind'] == 'ext-out':
                a['lists'], a['source'] = [], h.get('src') or 'Firewall'
            else:
                if lists is None:
                    lists = Lists([f for f in cfg['feeds'] if FEED_BY_ID[f]['kind'] == 'threat'])
                a['lists'] = lists.find(h['remote'])
            alerts.append(a)
            add_event(st, {'ts': int(h['ts']), 'kind': 'alert', 'device': h['device'], 'remote': h['remote'],
                           'cc': cc, 'org': org, 'source': a.get('source') or ', '.join(
                               FEED_BY_ID[f]['name'] for f in a['lists'] if f in FEED_BY_ID)})
        a['count'] += 1
        a['last'] = max(a['last'], h['ts'])
        a['port'] = h['port'] or a['port']
    alerts.sort(key=lambda x: x['last'], reverse=True)
    del alerts[ALERTS_MAX:]
    for k in sorted(days)[:-DAYS_KEEP]:
        del days[k]


def count_devices(st, hits):
    """each device's week: what it tried that was blocked, how much was known-bad, what reached it from the
    Internet (a port forward), and the places it tried most. Capped, as state.json is read on every call."""
    devs = st.setdefault('devs', {})
    local = {}
    own = None
    for h in hits:
        dev, out_dir = h['device'], h['kind'].endswith('-out')
        if not out_dir:
            # inbound: only when it reached a device here (a port forward), not the firewall's WAN address
            if dev not in local:
                try:
                    a = ipaddress.ip_address(dev)
                    local[dev] = a.is_private and not a.is_loopback
                except ValueError:
                    local[dev] = False
                if local[dev]:
                    # a modem that hands out a private WAN address: the firewall itself is not a device
                    own = tm.local_addresses() if own is None else own
                    local[dev] = dev not in own
            if not local[dev]:
                continue
        d = devs.setdefault(dev, {'d': {}, 'to': {}, 'last': 0})
        day = time.strftime('%Y-%m-%d', time.localtime(h['ts']))
        row = d['d'].setdefault(day, [0, 0, 0])
        bad = h['kind'] == 'threat-out' or bool(h.get('threat'))
        if out_dir:
            row[0] += 1
            row[1] += bad
            to = d['to']
            x = to.get(h['remote'])
            if x is None:
                if len(to) >= DEV_TO:
                    # make room: the least-tried ordinary place goes; a known-bad one stays
                    drop = min(to, key=lambda r: (bool(to[r][4]), to[r][0], to[r][1]))
                    if to[drop][4] and not bad:
                        continue
                    del to[drop]
                # [tries, last, kind, port, known-bad, the firewall table that blocked it (not Shield's)]
                x = to[h['remote']] = [0, 0, h['kind'], h.get('port') or '', int(bad),
                                       (h.get('src') or 'Firewall') if h['kind'] == 'ext-out' else '']
            x[0] += 1
            x[1] = max(x[1], int(h['ts']))
        else:
            row[2] += 1
        d['last'] = max(d['last'], int(h['ts']))
    first = time.strftime('%Y-%m-%d', time.localtime(now() - (DEV_KEEP - 1) * 86400))
    for dev in list(devs):
        dd = devs[dev]['d']
        for k in [k for k in dd if k < first]:
            del dd[k]
        if not dd:
            del devs[dev]
    if len(devs) > DEV_MAX:
        for dev in sorted(devs, key=lambda k: devs[k]['last'])[:len(devs) - DEV_MAX]:
            del devs[dev]


def week_days():
    return [time.strftime('%Y-%m-%d', time.localtime(now() - i * 86400)) for i in range(DEV_DAYS - 1, -1, -1)]


def device_summary(st):
    days = week_days()
    rows = []
    for dev, d in st.get('devs', {}).items():
        tot = [0, 0, 0]
        for k in days:                       # the 7 days shown (8 are kept for the weekly report)
            tot = [a + b for a, b in zip(tot, d['d'].get(k, [0, 0, 0]))]
        today = d['d'].get(days[-1], [0, 0, 0])
        rows.append({'device': dev, 'out': tot[0], 'threat': tot[1], 'in': tot[2], 'today': today[0] + today[2],
                     'last': d['last'], 'days': [d['d'].get(k, [0, 0, 0])[0] for k in days],
                     'days_in': [d['d'].get(k, [0, 0, 0])[2] for k in days]})
    rows.sort(key=lambda r: (-r['threat'], -r['out'], -r['in'], -r['last']))
    return rows[:20]


def weekly_report(ts, labels=None, host='OPNsense'):
    """the weekly report as plain text (ntfy and email): the score, the 7 full days before today,
    the devices to look at and what happened. Read-only."""
    global NOW
    saved, NOW = NOW, ts
    try:
        labels = labels or {}
        root = config_root()
        cfg = settings(root)
        st = load_json(STATE_FILE, {})
        st = st if isinstance(st, dict) else {}
        days = [time.strftime('%Y-%m-%d', time.localtime(ts - i * 86400)) for i in range(7, 0, -1)]
        start, end = time.mktime(time.strptime(days[0], '%Y-%m-%d')), time.mktime(time.strptime(days[-1], '%Y-%m-%d')) + 86400

        def day_name(d):
            return time.strftime('%a', time.strptime(d, '%Y-%m-%d'))

        def n(x):
            return '{:,}'.format(x)

        lines = []
        pr = protection(st, cfg, checkup_checks(root, cfg))
        lines.append('Protection score: %d/100 (%s)' % (pr['score'], {'excellent': 'Excellent', 'good': 'Good', 'fair': 'Fair',
                                                                       'risk': 'At risk'}[pr['grade']]))
        todo = sorted([i for i in pr['items'] if not i['ok'] and i['max']], key=lambda i: i['got'] - i['max'])[:2]
        lines.append('To raise it: ' + ', '.join('%s (+%d)' % (i['title'], i['max'] - i['got']) for i in todo) + '.'
                     if todo else 'Everything that counts is in place.')
        # the week in numbers
        per_in = {d: sum(v for k, v in st.get('days', {}).get(d, {}).items() if k.endswith('-in')) for d in days}
        total_in = sum(per_in.values())
        total_out = sum(v for d in days for k, v in st.get('days', {}).get(d, {}).items() if k.endswith('-out'))
        devs = []
        for ip, d in st.get('devs', {}).items():
            row = [sum(d['d'].get(x, [0, 0, 0])[i] for x in days) for i in range(3)]
            if any(row):
                devs.append((ip, row))
        # known-bad per day (1.31+), or Shield's own lists from before that
        bad = sum(max(st.get('days', {}).get(d, {}).get('_bad', 0), st.get('days', {}).get(d, {}).get('threat-out', 0)) for d in days)
        lines += ['', 'The week (%s to %s):' % (time.strftime('%a %d %b', time.localtime(start)),
                                                time.strftime('%a %d %b', time.localtime(end - 1)))]
        busiest = max(days, key=lambda d: per_in[d])
        lines.append('- %s blocked from the Internet%s' % (n(total_in), ' (busiest day: %s, %s)' % (day_name(busiest), n(per_in[busiest]))
                                                          if total_in else ''))
        lines.append('- %s stopped from your devices, %s to known-bad addresses' % (n(total_out), n(bad)))
        # devices to look at
        lines += ['', 'Devices to look at:']
        worst = sorted([x for x in devs if x[1][1]], key=lambda x: -x[1][1])[:3]
        for ip, r in worst:
            lines.append('- %s: %s to known-bad addresses' % (labels.get(ip, ip), n(r[1]) + (' try' if r[1] == 1 else ' tries')))
        if not worst:
            lines.append('- No device tried a known-bad address.')
        most = sorted([x for x in devs if not x[1][1] and x[1][0]], key=lambda x: -x[1][0])[:1]
        for ip, r in most:
            lines.append('- Most stopped otherwise: %s, %s stopped' % (labels.get(ip, ip), n(r[0])))
        # what happened
        # events up to now: a list that failed late Sunday and came back early Monday is not "still down"
        evs = sorted([e for e in st.get('events', []) if start <= e['ts'] <= ts], key=lambda e: e['ts'])
        happened = []
        down = {}
        for e in evs:
            if e['ts'] >= end and e['kind'] != 'list-back':
                continue
            if e['kind'] == 'list-error':
                down.setdefault(e['name'], e['ts'])
            elif e['kind'] == 'list-back' and e['name'] in down:
                hrs = max(1, int(round((e['ts'] - down.pop(e['name'])) / 3600.0)))
                happened.append('%s could not be refreshed for %d h' % (e['name'], hrs))
            elif e['kind'] == 'tables-error':
                happened.append('Block tables could not load on %s' % time.strftime('%a', time.localtime(e['ts'])))
            elif e['kind'] == 'tables-back':
                happened.append('Block tables loaded again on %s' % time.strftime('%a', time.localtime(e['ts'])))
        for name, t0 in down.items():
            happened.append('%s has not refreshed since %s' % (name, time.strftime('%a %H:%M', time.localtime(t0))))
        wv, _ = waves(st, int(start // H), int(end // H) - 1)
        if wv:
            big = max(wv, key=lambda e: e['count'])
            happened.append('%d unusual wave%s from the Internet (the largest: %s blocks in one hour, %s)' % (
                len(wv), '' if len(wv) == 1 else 's', n(big['count']), time.strftime('%a %H:%M', time.localtime(big['ts']))))
        alerts = len([e for e in evs if e['kind'] == 'alert' and e['ts'] < end])
        if alerts:
            happened.append('%d new device alert%s' % (alerts, '' if alerts == 1 else 's'))
        ids = len([e for e in evs if e['kind'] == 'ids' and e['ts'] < end])
        if ids:
            happened.append('%d new Suricata alert%s' % (ids, '' if ids == 1 else 's'))
        lines += ['', 'What happened:'] + ['- ' + h for h in happened] if happened else ['', 'What happened: nothing unusual.']
        fresh = next((i for i in pr['items'] if i['id'] == 'fresh'), None)
        on = [f for f in cfg['feeds'] if cfg['enabled']]
        if on:
            lines += ['', 'Lists: %d on, all up to date.' % len(on) if not fresh or fresh['ok'] else
                      'Lists: %d on. %s' % (len(on), fresh['detail'])]
        else:
            lines += ['', 'Lists: off. Turn them on in Lobby: Shield.']
        lines += ['', 'UniSense on ' + host]
        return '\n'.join(lines)
    finally:
        NOW = saved


def cached_reputation(cache, ip):
    """the scores we already have for an address (no lookup)"""
    r = {}
    ab, vt = cache.get('ab|' + ip), cache.get('vt|' + ip)
    if ab and ab.get('ok'):
        r.update(abuse=ab.get('score', 0), reports=ab.get('reports', 0))
    if vt and vt.get('ok'):
        r.update(vt=vt.get('malicious', 0), vt_total=sum(vt.get(k, 0) for k in ('malicious', 'suspicious', 'harmless', 'undetected')))
    return r


def lookup_cache():
    return {k: v for k, v in load_json(LOOKUPS_FILE, {}).items() if now() - v.get('ts', 0) < LOOKUP_TTL}


def add_event(st, ev):
    """keep what happened, newest first (only changes: a new alert, a list failing or back …)"""
    evs = st.setdefault('events', [])
    evs.insert(0, ev)                     # newest first, also among events of the same second
    evs.sort(key=lambda e: e['ts'], reverse=True)
    del evs[EVENTS_MAX:]


def prune_hours(st):
    hours = st.get('hours')
    if hours:
        first = int(now() // H) - HOURS_RETAIN
        for k in [k for k in hours if int(k) < first]:
            del hours[k]


def waves(st, first, last):
    """unusual waves from the Internet in the hours first..last: far above the usual hour of the week
    ending at last. Only once a day of hours has been counted: without that, a busy but normal WAN
    would look like a wave. -> ([spike events], the usual hour)"""
    hours = st.get('hours', {})
    since = st.get('since', now())
    counted = [hr for hr in range(last - HOURS_KEEP, last + 1) if hr * H >= since - H]
    week = sorted(hours.get(str(hr), [0])[0] for hr in counted)
    usual = week[len(week) // 2] if week else 0
    if len(counted) <= SPIKE_BASE:
        return [], usual
    return [{'ts': hr * H, 'kind': 'spike', 'count': hours[str(hr)][0]} for hr in range(first, last + 1)
            if str(hr) in hours and hr * H >= since - H and hours[str(hr)][0] >= max(SPIKE_MIN, SPIKE_X * usual)], usual


def timeline(st):
    """the last 24 hours, hour by hour, and what happened in the last week"""
    hours = st.get('hours', {})
    cur = int(now() // H)
    rows = []
    for hr in range(cur - 23, cur + 1):
        b = hours.get(str(hr), [0, 0, 0])
        rows.append({'t': hr * H, 'in': b[0], 'out': b[1], 'threat': b[2]})
    spikes, usual = waves(st, cur - HOURS_KEEP, cur)
    since = st.get('since', now())
    week_ago = now() - 7 * 86400
    evs = [e for e in st.get('events', []) if e['ts'] >= week_ago] + spikes
    evs.sort(key=lambda e: e['ts'], reverse=True)
    return {'hours': rows, 'events': evs[:30], 'since': int(since), 'usual': usual}


GRADES = ((90, 'excellent'), (75, 'good'), (50, 'fair'), (0, 'risk'))


def protection(st, cfg, checks):
    """a score out of 100: Shield's own state and the firewall settings that matter most.
    Blocks never raise it (more blocks is not more protection); choices such as a console's
    port forward are shown but cost nothing."""
    chk = {c['id']: c for c in checks}
    items = []

    def add(iid, mx, got, title, detail, url='', action=''):
        items.append({'id': iid, 'max': mx, 'got': int(round(got)), 'ok': got >= mx, 'title': title,
                      'detail': detail, 'url': url, 'action': action})

    c = chk.get('shield', {})
    add('shield', 25, 25 if c.get('ok') else 0, 'Shield threat lists', c.get('detail', ''), '', 'enable')
    t = now()
    on = [f for f in cfg['feeds'] if cfg['enabled'] and FEED_BY_ID[f]['kind'] in ('threat', 'scanner')]
    meta = st.get('feeds', {})
    stale = [FEED_BY_ID[f]['name'] for f in on if meta.get(f, {}).get('error') or
             t - meta.get(f, {}).get('updated', 0) > 3 * FEED_BY_ID[f]['every']]
    if not on:
        add('fresh', 10, 0, 'Lists up to date', 'No threat lists are on.', '', 'enable')
    else:
        add('fresh', 10, 10.0 * (len(on) - len(stale)) / len(on), 'Lists up to date',
            'Every list refreshed on time.' if not stale else
            'Not refreshed lately: %s. Check the Internet connection, or press Update lists now.' %
            ', '.join(stale[:3]) + (' and %d more' % (len(stale) - 3) if len(stale) > 3 else ''), '', 'update')
    errs = st.get('errors') or []
    add('tables', 10, 0 if errs else 10, 'Block tables loaded',
        'Every block table is in the firewall.' if not errs else errs[0][:200], '', 'update')
    scan = any(FEED_BY_ID[f]['kind'] == 'scanner' for f in cfg['feeds']) and cfg['enabled']
    add('scanner', 5, 5 if scan else 0, 'Scanner lists',
        'Known port scanners are dropped before they reach you.' if scan else
        'Turn on a scanner list (DShield or CINS Army) to drop known port scanners.', '', 'lists')
    shown = [a for a in visible_alerts(st) if not a.get('sid')]     # the score is about Shield's own lists
    day = [a for a in shown if a['last'] >= t - 86400]
    week = [a for a in shown if a['last'] >= t - 7 * 86400]
    if day:
        n = len({a['device'] for a in day})
        add('alerts', 20, 0, 'No device trying known-bad addresses',
            '%d device%s tried to reach a known-bad address in the last 24 h. Check %s, then dismiss the alert.' %
            (n, '' if n == 1 else 's', 'it' if n == 1 else 'them'), '', 'alerts')
    elif week:
        add('alerts', 20, 10, 'No device trying known-bad addresses',
            'A device tried to reach a known-bad address this week. Dismiss the alert once you have checked it.',
            '', 'alerts')
    else:
        add('alerts', 20, 20, 'No device trying known-bad addresses', 'No device has tried in the last week.')
    for cid, mx in (('dnsbl', 10), ('https', 5), ('ssh', 5), ('bogons', 5), ('dnssec', 5)):
        c = chk.get(cid)
        if c:
            add(cid, mx, mx if c['ok'] else 0, c['title'], c['detail'], c['url'])
    c = chk.get('exposed')
    if c:
        add('exposed', 0, 0, c['title'], c['detail'], c['url'])
        items[-1]['ok'] = c['ok']
    score = sum(i['got'] for i in items)
    grade = next(g for lim, g in GRADES if score >= lim)
    return {'score': score, 'max': sum(i['max'] for i in items), 'grade': grade, 'items': items}


# ---------------------------------------------------------------- commands
def feed_info(st, cfg):
    meta = st.get('feeds', {})
    res = []
    for f in FEEDS:
        m = meta.get(f['id'], {})
        res.append({'id': f['id'], 'name': f['name'], 'about': f['about'], 'kind': f['kind'],
                    'home': f['home'], 'every': f['every'], 'default': f['default'],
                    'enabled': f['id'] in cfg['feeds'], 'entries': m.get('entries', 0),
                    'updated': m.get('updated', 0), 'checked': m.get('checked', 0), 'error': m.get('error', '')})
    return res


def stats(st):
    days = st.get('days', {})
    today = time.strftime('%Y-%m-%d', time.localtime(now()))
    week = [time.strftime('%Y-%m-%d', time.localtime(now() - i * 86400)) for i in range(7)]
    tot = {k: 0 for k in KINDS}
    for d in week:
        for k, v in days.get(d, {}).items():
            if k in tot:
                tot[k] += v
    return {'today': {k: days.get(today, {}).get(k, 0) for k in KINDS}, 'week': tot,
            'days': [{'day': d, 'counts': days.get(d, {})} for d in reversed(week)]}


def home_country():
    """where the firewall is: its public address, else its time zone"""
    look = tm.Lookup()
    if look.ready:
        for a in sorted(own_public()):
            cc = look(a)[0]
            if cc:
                return cc
    return tm.timezone_country()


def read_log(cfg):
    """the state, with the firewall log read up to now; saved only when something changed"""
    with Locked():
        st = load_json(STATE_FILE, {})
        before = json.dumps(st, sort_keys=True)
        gone = []
        try:
            if prune_allows(st):
                apply(cfg, st)            # a timed exception ran out: take it out of the tables
            gone = prune_domains(st)
            collect(st, cfg)
            idslog.collect(st, cfg, now(), add_event)
            prune_hours(st)
            if json.dumps(st, sort_keys=True) != before:
                save_json(STATE_FILE, st)
        except OSError:
            pass
    privacy_changed(gone, 'remove')
    return st


def visible_alerts(st):
    """alerts without the dismissed ones (a dismissed alert comes back on a newer try)"""
    dis = st.get('dismissed', {})
    return [a for a in st.get('alerts', []) if a['last'] > dis.get(idslog.key(a), 0)]


def cmd_status():
    root = config_root()
    cfg = settings(root)
    st = read_log(cfg)
    tables = st.get('tables', {})
    shown = visible_alerts(st)
    unseen = len([a for a in shown if a['last'] > st.get('ack', 0)])
    try:
        ext = external_sizes()
    except Exception:
        ext = []
    return out({
        'ok': True, 'ts': int(now()), 'enabled': cfg['enabled'], 'countries': cfg['countries'],
        'allow': cfg['allow'], 'feeds': feed_info(st, cfg),
        'tables': {k: {'name': t, 'entries': tables.get(t, {}).get('n', 0), 'error': tables.get(t, {}).get('error', '')}
                   for k, t in TABLES.items()},
        'limit': st.get('limit', 0), 'rules': sorted(set(cfg['rules'].values())),
        'updated': st.get('updated', 0), 'stats': stats(st), 'alerts': unseen,
        'alerts_total': len(shown), 'requests_pending': pending_count(), 'keys': {'vt': bool(cfg['vtkey']), 'abuseipdb': bool(cfg['abusekey']), 'auto': cfg['autolookup']},
        'db': bool(tm.Lookup().geo4.n), 'errors': st.get('errors', []), 'home': home_country(),
        'allows': allow_list(st, cfg), 'external': ext,
        'protection': protection(st, cfg, checkup_checks(root, cfg)), 'timeline': timeline(st),
        'devices': device_summary(st), 'ids': idslog.info(st, cfg, now()),
    })


# about what building tables takes per list line (measured: a million lines ~ 420 MB)
BYTES_PER_LINE = 450


def free_memory():
    """bytes the firewall can give a process (FreeBSD: hw.usermem; tests: UNISENSE_MEM_BYTES)"""
    if os.environ.get('UNISENSE_MEM_BYTES'):
        return int(os.environ['UNISENSE_MEM_BYTES'])
    try:
        r = subprocess.run(['/sbin/sysctl', '-n', 'hw.usermem'], capture_output=True, text=True, timeout=5)
        return int(r.stdout.strip())
    except (OSError, ValueError, subprocess.SubprocessError):
        return 0                      # unknown: no guard


def memory_check(cfg):
    """'' when the chosen lists fit in memory, else why not (the tables in pf stay as they are)"""
    lines = 0
    for fid in cfg['feeds'] if cfg['enabled'] else []:
        try:
            with open(feed_path(fid), 'rb') as f:
                lines += sum(1 for _ in f)
        except OSError:
            pass
    need, have = lines * BYTES_PER_LINE, free_memory()
    if have and need > have // 2:
        return ('the chosen lists hold %d addresses; building them needs about %d MB and this firewall can spare '
                '%d MB: switch off a list (the list tables already in the firewall stay as they are)' %
                (lines, need >> 20, (have // 2) >> 20))
    return ''


def apply(cfg, st, kill=False):
    own = own_public()
    prune_allows(st)
    why = memory_check(cfg)
    if why:
        # the lists stay as pf has them; countries (from the IP database, not the lists) still load,
        # so a reboot does not leave country blocking empty
        log(why)
        tables = build_tables(dict(cfg, feeds=[]), own, sorted(st.get('allows', {})))
        errors = [why] + load_tables({TABLES['country']: tables[TABLES['country']]}, st)
    else:
        tables = build_tables(cfg, own, sorted(st.get('allows', {})))
        errors = load_tables(tables, st)
        try:
            write_flags(tables)        # the Traffic Map's list marks (kept as they were when the guard trips)
        except OSError as e:
            log('could not write the flag files: %s' % e)
    if errors and not st.get('errors'):
        add_event(st, {'ts': int(now()), 'kind': 'tables-error', 'error': errors[0][:200]})
    elif not errors and st.get('errors'):
        add_event(st, {'ts': int(now()), 'kind': 'tables-back'})
    newly = [c for c in cfg['countries'] if c not in st.get('countries', [])]
    killed = kill_states(set(newly)) if kill and newly else 0
    st['countries'] = cfg['countries']
    st['errors'] = errors
    st['limit'] = table_limit()
    return errors, killed


def cmd_apply(kill=False):
    cfg = settings()
    with Locked():
        st = load_json(STATE_FILE, {})
        errors, killed = apply(cfg, st, kill)
        save_json(STATE_FILE, st)
    return out({'ok': not errors, 'errors': errors, 'killed': killed,
                'tables': {t: v.get('n', 0) for t, v in st.get('tables', {}).items()}})


def due_feeds(cfg, meta, force):
    out = []
    for fid in cfg['feeds'] if cfg['enabled'] else []:
        feed, m = FEED_BY_ID[fid], meta.get(fid, {})
        if os.path.exists(feed_path(fid)) and not force and now() - m.get('checked', 0) < feed['every'] - 60:
            continue
        out.append(fid)
    return out


def cmd_update(force=False):
    cfg = settings()
    # download first, without the lock: a slow list site must not hold up the every-minute
    # profiles job or the page (state.json is written atomically, so reading it here is safe)
    meta0 = load_json(STATE_FILE, {}).get('feeds', {})
    got = {}
    for fid in due_feeds(cfg, meta0, force):
        try:   # one list in memory at a time: each goes to disk as soon as it is checked
            got[fid] = stage_feed(FEED_BY_ID[fid], download_feed(FEED_BY_ID[fid], meta0.get(fid, {})))
        except Exception as e:  # a list that is down must not stop the others
            got[fid] = e
    with Locked():
        st = load_json(STATE_FILE, {})
        meta = st.setdefault('feeds', {})
        done = []
        for fid, res in got.items():
            feed, m = FEED_BY_ID[fid], meta.setdefault(fid, {})
            m['checked'] = int(now())
            was = m.get('error', '')
            try:
                if isinstance(res, Exception):
                    raise res
                os.replace(res[0], feed_path(fid))
                m['entries'] = res[1]
                m['updated'] = int(now())
                m['error'] = ''
                done.append(fid)
            except Exception as e:
                m['error'] = str(e)[:200] or e.__class__.__name__
                log('%s: %s' % (fid, m['error']))
            if m['error'] and not was:
                add_event(st, {'ts': int(now()), 'kind': 'list-error', 'name': feed['name'], 'error': m['error']})
            elif was and not m['error']:
                add_event(st, {'ts': int(now()), 'kind': 'list-back', 'name': feed['name']})
        st['updated'] = int(now()) if done else st.get('updated', 0)
        sweep_staged()
        errors, _ = apply(cfg, st)
        gone = prune_domains(st)          # the cron job ends timed website approvals too
        try:
            collect(st, cfg)
        except OSError:
            pass
        # the 15-minute job looks alert addresses up; "Update lists now" does not wait for that
        todo = [] if force else lookup_todo(st, cfg)
        save_json(STATE_FILE, st)
    privacy_changed(gone, 'remove')
    looked = auto_lookup(todo, cfg)
    return out({'ok': not errors, 'updated': done, 'errors': errors, 'looked_up': looked})


def lookup_todo(st, cfg):
    """alert addresses without scores yet (newest first), a few per run; a failed one waits a while"""
    if not (cfg['vtkey'] or cfg['abusekey']) or not cfg.get('autolookup', True):
        return []
    cache = lookup_cache()
    tried = st.setdefault('looktry', {})
    for ip in [ip for ip, ts in tried.items() if now() - ts > LOOKUP_TTL]:
        del tried[ip]
    todo = []
    for a in visible_alerts(st):
        ip = a['remote']
        if a.get('sid') and a.get('dir') != 'out':
            continue
        if a['last'] < now() - 7 * 86400:
            break                      # newest first: the rest are older than a week
        if ip in todo or now() - tried.get(ip, 0) < LOOKUP_RETRY:
            continue
        need = (cfg['abusekey'] and 'ab|' + ip not in cache) or (cfg['vtkey'] and 'vt|' + ip not in cache)
        if need:
            todo.append(ip)
            tried[ip] = int(now())
            if len(todo) >= AUTO_LOOKUPS:
                break
    return todo


def auto_lookup(todo, cfg):
    """outside the lock, short timeouts; a service that fails is left alone for the rest of the run"""
    down = set()
    for ip in todo:
        try:
            res = reputation(ip, cfg, LOOKUP_TIMEOUT, down)
        except Exception as e:  # a lookup must never break the list refresh
            log('lookup %s: %s' % (ip, e))
            continue
        for svc, hit in res.items():
            if not hit.get('ok'):
                down.add(svc)
                log('lookup %s (%s): %s' % (ip, svc, hit.get('error', '')))
    return todo


def cmd_hits():
    cfg = settings()
    st = read_log(cfg)
    names = interface_names(config_root())
    hits = [dict(h, iface=names.get(h.get('iface'), h.get('iface'))) for h in st.get('recent', [])]
    return out({'ok': True, 'hits': hits})


def cmd_alerts():
    cfg = settings()
    st = read_log(cfg)
    ack = st.get('ack', 0)
    alerts = [dict(a, new=a['last'] > ack) for a in visible_alerts(st)]
    if cfg['vtkey'] or cfg['abusekey']:
        cache = lookup_cache()
        for a in alerts:
            r = cached_reputation(cache, a['remote'])
            if r:
                a['rep'] = r
    # "enabled": alerts only come from the threat lists; the menu badge stops polling without them
    bp = load_json(os.path.join(os.environ.get('UNISENSE_BLOCKPAGE_DIR', os.path.join(tm.DB_DIR, 'blockpage')), 'conf.json'), {})
    return out({'ok': True, 'enabled': cfg['enabled'] or (cfg['ids']['on'] and cfg['ids']['level'] != 'off'), 'unseen': len([a for a in alerts if a['new']]), 'alerts': alerts,
                'requests': pending_count(), 'blockpage': bool(bp.get('enabled'))})


def cmd_ack():
    with Locked():
        st = load_json(STATE_FILE, {})
        st['ack'] = int(now())
        save_json(STATE_FILE, st)
    return out({'ok': True})


def cmd_dismiss(device, remote):
    with Locked():
        st = load_json(STATE_FILE, {})
        key = device + '|' + remote        # remote: an address, or s<rule number> for Suricata's
        a = next((x for x in st.get('alerts', []) if idslog.key(x) == key), None)
        if a is None:
            return out({'ok': False, 'error': 'no such alert'})
        dis = st.setdefault('dismissed', {})
        dis[key] = a['last']
        known = {idslog.key(x) for x in st.get('alerts', [])}
        for k in [k for k in dis if k not in known]:
            del dis[k]
        save_json(STATE_FILE, st)
    return out({'ok': True})


def cmd_dismiss_all():
    """every alert shown now: hidden until its device tries again"""
    with Locked():
        st = load_json(STATE_FILE, {})
        dis = {}
        for a in st.get('alerts', []):
            dis[idslog.key(a)] = a['last']
        st['dismissed'] = dis
        save_json(STATE_FILE, st)
    return out({'ok': True, 'dismissed': len(dis)})


# ---------------------------------------------------------------- unblock requests
def clean(value, limit):
    return CONTROL_RE.sub('', str(value or '')).strip()[:limit + 1]


def site_kind(site):
    try:
        ipaddress.ip_address(site)
        return 'address'
    except ValueError:
        return 'domain' if DOMAIN_RE.match(site) else ''


def prune_requests(reqs):
    return [r for r in reqs if r['status'] == 'pending' or now() - r.get('done', r['t']) < REQ_KEEP]


def validate_request(req):
    """a request as typed on the block page -> the cleaned request, or None"""
    name = clean(req.get('name'), REQ_NAME_MAX)
    site = clean(req.get('site'), 253).lower().rstrip('.')
    reason = clean(req.get('reason'), REQ_CHARS_MAX)
    ip = clean(req.get('ip'), 45)
    kind = site_kind(site)
    if (not name or len(name) > REQ_NAME_MAX or not reason or len(reason) > REQ_CHARS_MAX or
            len(reason.split()) > REQ_WORDS_MAX or not kind or not ip):
        return None
    return {'ip': ip, 'name': name, 'site': site, 'kind': kind, 'reason': reason, 'why': clean(req.get('why'), 120)}


def admit(reqs, r, t):
    """may this request join the list? -> 'ok' | 'again' (same pending site) | 'rate' | 'full'"""
    mine = [x for x in reqs if x['ip'] == r['ip']]
    if any(x['status'] == 'pending' and x['site'] == r['site'] for x in mine):
        return 'again'
    if len([x for x in mine if t - x['t'] < 3600]) >= REQ_PER_HOUR:
        return 'rate'
    if len([x for x in mine if x['status'] == 'pending']) >= REQ_PENDING_PER_IP or len(reqs) >= REQ_MAX:
        return 'full'
    return 'ok'


def add_request(req, now_ts=None):
    """a request from the block page -> 'ok' | 'rate' | 'full' | 'invalid'"""
    t = int(now_ts if now_ts is not None else now())
    r = validate_request(req)
    if r is None:
        return 'invalid'
    with Locked():
        reqs = prune_requests(load_json(REQUESTS_FILE, []))
        res = admit(reqs, r, t)
        if res == 'again':            # asked again: keep one request, with the newest words
            same = next(x for x in reqs if x['ip'] == r['ip'] and x['status'] == 'pending' and x['site'] == r['site'])
            same.update(name=r['name'], reason=r['reason'], t=t)
        elif res == 'ok':
            reqs.append(dict(r, id=secrets.token_hex(6), t=t, status='pending', until=0))
        else:
            return res
        save_json(REQUESTS_FILE, reqs)
    return 'ok'


def www_dir():
    """the block page's own folder (it runs as www): certificates and the request inbox.
    Kept apart from /var/db/unisense, which www cannot enter."""
    return os.environ.get('UNISENSE_BLOCKPAGE_WWW', tm.DB_DIR.rstrip('/') + '-blockpage')


def inbox_dir():
    return os.environ.get('UNISENSE_BLOCKPAGE_INBOX', os.path.join(www_dir(), 'inbox'))


def read_inbox(remove=True):
    """the requests the block page (www) left in its inbox, read with care: regular files only,
    no symlinks, nothing that blocks, at most 8 KB each -> [dict with an int 't']"""
    d = inbox_dir()
    try:
        st = os.lstat(d)
    except OSError:
        return []
    if not stat.S_ISDIR(st.st_mode):
        return []
    res = []
    for name in sorted(os.listdir(d))[:500]:
        if not name.endswith('.json'):
            continue
        path = os.path.join(d, name)
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
            try:
                if stat.S_ISREG(os.fstat(fd).st_mode):
                    req = json.loads(os.read(fd, 8192).decode('utf-8', 'replace'))
                    if isinstance(req, dict) and isinstance(req.get('t'), int):
                        res.append(req)
            finally:
                os.close(fd)
        except Exception:   # anything odd in a file www wrote: skip it (and drop it below)
            pass
        if remove:
            try:
                os.unlink(path)
            except OSError:
                pass
    return res


def ingest():
    """requests the block page left in its inbox (it runs as www and never writes Shield's files)"""
    for req in read_inbox():
        add_request(req, req['t'])


def pending_count():
    ingest()
    return len([r for r in load_json(REQUESTS_FILE, []) if r.get('status') == 'pending'])


def cmd_requests():
    ingest()
    reqs = sorted(load_json(REQUESTS_FILE, []), key=lambda r: (r['status'] != 'pending', -r['t']))
    st = load_json(STATE_FILE, {})
    live = set(st.get('domain_allows', {})) | {n.split('/')[0] for n in st.get('allows', {})}
    for r in reqs:
        if r['status'] == 'approved' and r.get('until') and r['site'] not in live:
            r['status'] = 'expired'
    return out({'ok': True, 'pending': len([r for r in reqs if r['status'] == 'pending']), 'requests': reqs})


def cmd_request(action, rid, dur=''):
    if action == 'add':               # from the block page, JSON on stdin
        try:
            req = json.loads(sys.stdin.read(4096) or '{}')
        except ValueError:
            req = {}
        res = add_request(req if isinstance(req, dict) else {})
        return out({'ok': res == 'ok', 'error': '' if res == 'ok' else res})
    if action not in ('approve', 'decline'):
        return out({'ok': False, 'error': 'unknown action'})
    if action == 'approve' and dur not in DURATIONS and dur != 'forever':
        return out({'ok': False, 'error': 'unknown duration'})
    with Locked():
        reqs = load_json(REQUESTS_FILE, [])
        r = next((x for x in reqs if x['id'] == rid), None)
        if r is None:
            return out({'ok': False, 'error': 'no such request'})
        r['status'] = 'approved' if action == 'approve' else 'declined'
        r['done'] = int(now())
        r['dur'] = dur if action == 'approve' else ''
        r['until'] = int(now() + DURATIONS[dur]) if action == 'approve' and DURATIONS.get(dur) else 0
        save_json(REQUESTS_FILE, reqs)
    if action == 'decline':
        return out({'ok': True})
    if dur == 'forever':              # the controller put it on the permanent list, where it can be seen and removed
        return out({'ok': True})
    if r['kind'] == 'address':
        return cmd_allow(r['site'], dur)
    with Locked():
        st = load_json(STATE_FILE, {})
        da = st.setdefault('domain_allows', {})
        new = r['site'] not in da
        da[r['site']] = {'dur': dur, 'added': int(now()), 'until': r['until'],
                         'boot': boot_id() if dur == 'restart' else ''}
        save_json(STATE_FILE, st)
    if new:
        privacy_changed([r['site']], 'allow')
    return out({'ok': True})


def cmd_unallow_domain(domain):
    with Locked():
        st = load_json(STATE_FILE, {})
        found = st.get('domain_allows', {}).pop(domain, None) is not None
        save_json(STATE_FILE, st)
    if found:
        privacy_changed([domain], 'remove')
    return out({'ok': True, 'removed': found})


def allow_list(st, cfg):
    """every exception, timed and permanent, for the page"""
    res = []
    for net, a in sorted(st.get('allows', {}).items()):
        res.append({'net': net, 'addr': net[:-3] if net.endswith('/32') else (net[:-4] if net.endswith('/128') else net),
                    'dur': a.get('dur', ''), 'until': a.get('until', 0), 'added': a.get('added', 0), 'forever': False})
    for x in cfg['allow']:
        res.append({'net': x, 'addr': x, 'dur': 'forever', 'until': 0, 'added': 0, 'forever': True})
    return res


def quick_exception(st, net, add):
    """one '!address' exception added to / taken from the loaded tables, without rebuilding them
    (an Allow click: milliseconds instead of re-reading every list); the next full apply re-checks"""
    errors = []
    for table, meta in st.get('tables', {}).items():
        if not meta.get('n'):
            continue                      # an empty table has no exceptions either
        rc, _, se = pfctl('-t', table, '-T', 'add' if add else 'delete', '!' + net)
        if rc != 0:
            errors.append('%s: %s' % (table, (se.strip().splitlines() or ['pfctl failed'])[-1]))
        meta['sha'] = ''                  # its content no longer matches the digest: the cron's apply resyncs
    return errors


def cmd_allow(addr, dur):
    """let an address through for a while (it stays on its lists; Shield just skips it)"""
    try:
        net = ipaddress.ip_network(addr, strict=False)
    except ValueError:
        return out({'ok': False, 'error': 'invalid address'})
    if dur not in DURATIONS:
        return out({'ok': False, 'error': 'unknown duration'})
    if not net.is_global or (net.version == 4 and net.prefixlen < 16) or (net.version == 6 and net.prefixlen < 32):
        return out({'ok': False, 'error': 'allow single addresses or small public networks only'})
    cfg = settings()
    with Locked():
        st = load_json(STATE_FILE, {})
        st.setdefault('allows', {})[str(net)] = {
            'dur': dur, 'added': int(now()),
            'until': int(now() + DURATIONS[dur]) if DURATIONS[dur] else 0,
            'boot': boot_id() if dur == 'restart' else ''}
        errors = quick_exception(st, str(net), True)
        if errors:                        # pf refused the quick way: do it the full way
            errors, _ = apply(cfg, st)
        save_json(STATE_FILE, st)
    return out({'ok': not errors, 'errors': errors, 'allows': allow_list(st, cfg)})


def cmd_unallow(addr):
    try:
        net = str(ipaddress.ip_network(addr, strict=False))
    except ValueError:
        return out({'ok': False, 'error': 'invalid address'})
    cfg = settings()
    with Locked():
        st = load_json(STATE_FILE, {})
        found = st.get('allows', {}).pop(net, None) is not None
        errors = []
        if found and '!' + net not in allow_entries(cfg):     # still on the permanent list: keep its exception
            errors = quick_exception(st, net, False)
        if errors:
            errors, _ = apply(cfg, st)
        save_json(STATE_FILE, st)
    return out({'ok': not errors, 'removed': found, 'errors': errors, 'allows': allow_list(st, cfg)})


def cmd_clear():
    with Locked():
        st = load_json(STATE_FILE, {})
        for t in TABLES.values():
            pfctl('-t', t, '-T', 'flush')
        st['tables'] = {}
        st['countries'] = []
        save_json(STATE_FILE, st)
    return out({'ok': True})


def reputation(ip, cfg, timeout=20, skip=()):
    """VirusTotal / AbuseIPDB, when the user added a free API key (cached for a day)"""
    cache = load_json(LOOKUPS_FILE, {})
    cache = {k: v for k, v in cache.items() if now() - v.get('ts', 0) < LOOKUP_TTL}
    res = {}
    if cfg['vtkey'] and 'virustotal' not in skip:
        hit = cache.get('vt|' + ip)
        if hit is None:
            try:
                d = json.loads(fetch_text('https://www.virustotal.com/api/v3/ip_addresses/' + ip,
                                          {'x-apikey': cfg['vtkey']}, timeout))
                a = d.get('data', {}).get('attributes', {})
                s = a.get('last_analysis_stats', {})
                hit = {'ok': True, 'malicious': s.get('malicious', 0), 'suspicious': s.get('suspicious', 0),
                       'harmless': s.get('harmless', 0), 'undetected': s.get('undetected', 0),
                       'reputation': a.get('reputation', 0), 'owner': a.get('as_owner', '')}
            except Exception as e:
                hit = {'ok': False, 'error': str(e)[:160]}
            hit['ts'] = int(now())
            if hit['ok']:
                cache['vt|' + ip] = hit
        res['virustotal'] = hit
    if cfg['abusekey'] and 'abuseipdb' not in skip:
        hit = cache.get('ab|' + ip)
        if hit is None:
            try:
                d = json.loads(fetch_text('https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress=' + ip,
                                          {'Key': cfg['abusekey'], 'Accept': 'application/json'}, timeout)).get('data', {})
                hit = {'ok': True, 'score': d.get('abuseConfidenceScore', 0), 'reports': d.get('totalReports', 0),
                       'usage': d.get('usageType') or '', 'isp': d.get('isp') or '', 'tor': bool(d.get('isTor'))}
            except Exception as e:
                hit = {'ok': False, 'error': str(e)[:160]}
            hit['ts'] = int(now())
            if hit['ok']:
                cache['ab|' + ip] = hit
        res['abuseipdb'] = hit
    if cache:
        try:
            save_json(LOOKUPS_FILE, dict(sorted(cache.items(), key=lambda kv: kv[1]['ts'])[-500:]))
        except OSError:
            pass
    return res


def cmd_device(ip):
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        return out({'ok': False, 'error': 'invalid address'})
    cfg = settings()
    st = read_log(cfg)
    d = st.get('devs', {}).get(ip, {'d': {}, 'to': {}, 'last': 0})
    look = tm.Lookup()
    threat = Lists([f for f in cfg['feeds'] if FEED_BY_ID[f]['kind'] == 'threat'])
    to = []
    for remote, x in sorted(d['to'].items(), key=lambda kv: (-kv[1][0], -kv[1][1])):
        n, last, kind, port = x[:4]
        bad, src = (x[4], x[5]) if len(x) > 5 else (kind == 'threat-out', '')
        cc, asn, org = look(remote) if look.ready else ('', 0, '')
        to.append({'remote': remote, 'count': n, 'last': last, 'kind': kind, 'port': port, 'cc': cc, 'org': org,
                   'bad': bool(bad), 'source': src, 'lists': threat.find(remote) if kind == 'threat-out' else []})
    days = [{'day': k, 'out': d['d'].get(k, [0, 0, 0])[0], 'threat': d['d'].get(k, [0, 0, 0])[1],
             'in': d['d'].get(k, [0, 0, 0])[2]} for k in week_days()]
    alerts = [a for a in visible_alerts(st) if a['device'] == ip]
    return out({'ok': True, 'device': ip, 'last': d['last'], 'days': days, 'to': to, 'alerts': alerts})


def cmd_check(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return out({'ok': False, 'error': 'invalid address'})
    ip = str(a)
    cfg = settings()
    look = tm.Lookup()
    cc, asn, org = look(ip) if look.ready else ('', 0, '')
    lists = Lists([f['id'] for f in FEEDS]).find(ip)
    allowed = False
    allow_until = None
    st = load_json(STATE_FILE, {})
    prune_allows(st)
    for x in cfg['allow']:
        try:
            if a in ipaddress.ip_network(x, strict=False):
                allowed = True
                allow_until = -1
        except ValueError:
            pass
    for x, v in st.get('allows', {}).items():
        try:
            if a in ipaddress.ip_network(x, strict=False) and not allowed:
                allowed = True
                allow_until = v.get('until', 0)
        except ValueError:
            pass
    res = {'ok': True, 'ip': ip, 'public': a.is_global, 'cc': cc, 'asn': asn, 'org': org,
           'lists': [{'id': f, 'name': FEED_BY_ID[f]['name'], 'kind': FEED_BY_ID[f]['kind'],
                      'enabled': f in cfg['feeds']} for f in lists],
           'country_blocked': bool(cc) and cc in cfg['countries'], 'allowed': allowed, 'allow_until': allow_until,
           'blocked': not allowed and ((bool(cc) and cc in cfg['countries']) or
                                       (cfg['enabled'] and any(f in cfg['feeds'] for f in lists))),
           'links': {'virustotal': 'https://www.virustotal.com/gui/ip-address/' + ip,
                     'abuseipdb': 'https://www.abuseipdb.com/check/' + ip}}
    try:
        res['external'] = external_match(ip) if a.is_global else []
    except Exception:
        res['external'] = []
    if a.is_global:
        res.update(reputation(ip, cfg))
    return out(res)


def checkup_checks(root, cfg):
    """a few settings that matter most for a home firewall; read-only"""
    checks = []

    def add(cid, ok, title, detail, url, level='warn'):
        checks.append({'id': cid, 'ok': bool(ok), 'level': 'ok' if ok else level, 'title': title,
                       'detail': detail, 'url': url})

    sysn = root.find('system') if root is not None else None
    add('https', text(sysn, 'webgui/protocol', 'https') == 'https', 'Web GUI over HTTPS',
        'Logins to this page are encrypted.' if text(sysn, 'webgui/protocol', 'https') == 'https' else
        'Logins to this page travel unencrypted. Switch the protocol to HTTPS.', '/system_advanced_admin.php')
    ssh_on = text(sysn, 'ssh/enabled') in ('enabled', '1')
    ssh_root = text(sysn, 'ssh/permitrootlogin') == '1'
    ssh_pw = text(sysn, 'ssh/passwordauth') == '1'
    add('ssh', not (ssh_on and ssh_root and ssh_pw), 'No root password login over SSH',
        'SSH is off or uses keys.' if not ssh_on or not (ssh_root and ssh_pw) else
        'SSH allows root to log in with a password. Use a key, or turn password login off.',
        '/system_advanced_admin.php')
    wan = root.find('interfaces/wan') if root is not None else None
    # bogons decide it: "Block private networks" must stay off when the modem hands out a private WAN address
    bogons = text(wan, 'blockbogons') == '1'
    priv = text(wan, 'blockpriv') == '1'
    add('bogons', bogons, 'Bogon addresses dropped on WAN',
        ('Spoofed and unroutable sources are dropped on WAN.' if priv else
         'Unroutable sources are dropped on WAN. "Block private networks" is off: right if your modem gives '
         'you a private WAN address, otherwise turn it on too.') if bogons else
        'Turn on "Block bogon networks" on the WAN interface (and "Block private networks", unless your modem '
        'gives you a private WAN address).', '/interfaces.php?if=wan')
    ub = root.find('OPNsense/unboundplus') if root is not None else None
    unbound_on = text(ub, 'general/enabled') == '1'
    add('dnssec', not unbound_on or text(ub, 'general/dnssec') == '1', 'DNSSEC validation',
        'Forged DNS answers are rejected.' if text(ub, 'general/dnssec') == '1' else
        'Turn on DNSSEC in Unbound DNS so forged DNS answers are rejected.' if unbound_on else
        'Unbound DNS is not in use.', '/ui/unbound/general', 'info')
    dnsbl = False
    if ub is not None:
        for el in ub.iter():
            if el.tag == 'blocklist' and text(el, 'enabled') == '1' and (text(el, 'type') or text(el, 'lists')):
                dnsbl = True
        if text(ub, 'dnsbl/enabled') == '1':
            dnsbl = True
    ext = text(root.find('OPNsense/unisense/privacy') if root is not None else None, 'provider')
    if ext in ('adguard', 'pihole', 'technitium'):
        add('dnsbl', True, 'DNS blocklist for malware domains', '%s blocks ads, trackers and malware domains (Lobby: Privacy).' %
            {'adguard': 'AdGuard Home', 'pihole': 'Pi-hole', 'technitium': 'Technitium'}[ext], '/ui/unisense/privacy')
    else:
        add('dnsbl', dnsbl or not unbound_on, 'DNS blocklist for malware domains',
            'Unbound blocks known malware and tracking domains.' if dnsbl else
            'Shield blocks bad addresses; ad, tracker and malware domains can be blocked too: turn on '
            'Lobby: Privacy.' if unbound_on else 'Unbound DNS is not in use.',
            '/ui/unisense/privacy', 'info')
    shield_ok = cfg['enabled'] and any(FEED_BY_ID[f]['kind'] == 'threat' for f in cfg['feeds'])
    add('shield', shield_ok, 'Shield threat lists',
        'Botnet and criminal networks are blocked for every device.' if shield_ok else
        'Turn on Shield with the recommended lists.', '/ui/unisense/shield')
    # what the Internet can reach: WAN pass rules from anywhere and port forwards
    open_rules = 0
    for r in (root.findall('filter/rule') if root is not None else []):
        if text(r, 'interface') == 'wan' and text(r, 'type') == 'pass' and r.find('disabled') is None \
                and r.find('source/any') is not None:
            open_rules += 1
    for r in (root.findall('OPNsense/Firewall/Filter/rules/rule') if root is not None else []):
        if 'wan' in text(r, 'interface').split(',') and text(r, 'action') == 'pass' and \
                text(r, 'enabled', '1') == '1' and text(r, 'source_net', 'any') == 'any':
            open_rules += 1
    forwards = len([r for r in (root.findall('nat/rule') if root is not None else [])
                    if r.find('disabled') is None])
    forwards += len([r for r in (root.findall('OPNsense/Firewall/DNat/rule') if root is not None else [])
                     if text(r, 'disabled') != '1'])
    exposed = open_rules + forwards
    add('exposed', exposed == 0, 'Nothing open to the whole Internet',
        'No WAN rule or port forward accepts connections from anywhere.' if exposed == 0 else
        '%d port forward(s) and %d WAN rule(s) accept connections from anywhere. Country blocking and the '
        'scanner lists protect them; limit the source where you can.' % (forwards, open_rules),
        '/ui/firewall/d_nat' if forwards else '/firewall_rules.php?if=wan', 'info')
    return checks


def cmd_checkup():
    root = config_root()
    checks = checkup_checks(root, settings(root))
    return out({'ok': True, 'checks': checks,
                'score': len([c for c in checks if c['ok']]), 'total': len(checks)})


def main(argv):
    cmd = argv[1] if len(argv) > 1 else 'status'
    if cmd == 'status':
        return cmd_status()
    if cmd == 'apply':
        return cmd_apply('kill' in argv or '--kill' in argv)
    if cmd == 'update':
        return cmd_update('force' in argv or '--force' in argv)
    if cmd == 'hits':
        return cmd_hits()
    if cmd == 'alerts':
        return cmd_alerts()
    if cmd == 'ack':
        return cmd_ack()
    if cmd == 'device':
        return cmd_device(argv[2] if len(argv) > 2 else '')
    if cmd == 'check':
        return cmd_check(argv[2] if len(argv) > 2 else '')
    if cmd == 'checkup':
        return cmd_checkup()
    if cmd == 'clear':
        return cmd_clear()
    if cmd == 'allow':
        return cmd_allow(argv[2] if len(argv) > 2 else '', argv[3] if len(argv) > 3 else '')
    if cmd == 'unallow':
        return cmd_unallow(argv[2] if len(argv) > 2 else '')
    if cmd == 'dismiss':
        return cmd_dismiss(argv[2] if len(argv) > 2 else '', argv[3] if len(argv) > 3 else '')
    if cmd == 'dismiss_all':
        return cmd_dismiss_all()
    if cmd == 'requests':
        return cmd_requests()
    if cmd == 'request':
        return cmd_request(*(argv[2:5] + [''] * (3 - len(argv[2:5]))))
    if cmd == 'unallow-domain':
        return cmd_unallow_domain(argv[2] if len(argv) > 2 else '')
    sys.stderr.write(__doc__)
    return 2


if __name__ == '__main__':
    try:  # dev logs: records this run when turned on (see devlog.py)
        import devlog
        devlog.watch('shield')
    except Exception:  # noqa: BLE001
        pass
    sys.exit(main(sys.argv))
