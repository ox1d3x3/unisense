#!/usr/local/bin/python3
"""
    UniSense Traffic Map backend (configd: "unisense trafficmap ..." / "unisense geoip update")

    trafficmap.py update [--force]   download + compile the IP databases
    trafficmap.py flows              live traffic per country / network (JSON)
    trafficmap.py status             database status (JSON)
    trafficmap.py rates              live speed per device for the Network Map (JSON)

    Databases (in /var/db/unisense, about 40 MB):
      * iptoasn.com "ip2asn-combined" (public domain): network (AS) number,
        organisation and the AS's registration country, refreshed daily
      * DB-IP "IP to Country Lite" (CC BY 4.0, https://db-ip.com): where an
        address is actually located, refreshed when a new month is published

    Both are compiled into sorted fixed-size binary records that are searched
    in place (mmap + binary search), so a lookup never loads the database.

    Live rates come from pf: `pfctl -vvs state` lists every connection with its
    byte counters. A connection usually shows up twice (the LAN-side state and
    the NAT-ed WAN-side state); they are merged by (protocol, client, remote).
    Counters of the previous call are kept in a small cache file and the
    difference over the elapsed time is the rate.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import fcntl
import hashlib
import ipaddress
import json
import mmap
import os
import re
import struct
import subprocess
import sys
import tempfile
import time

DB_DIR = os.environ.get('UNISENSE_DB_DIR', '/var/db/unisense')
CACHE_FILE = os.environ.get('UNISENSE_FLOW_CACHE', '/tmp/unisense-trafficmap.json')
ASN_URL = os.environ.get('UNISENSE_ASN_URL', 'https://iptoasn.com/data/ip2asn-combined.tsv.gz')
GEO_URL = os.environ.get('UNISENSE_GEO_URL', 'https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz')
PFCTL = os.environ.get('UNISENSE_PFCTL', '/sbin/pfctl')
IFCONFIG = os.environ.get('UNISENSE_IFCONFIG', '/sbin/ifconfig')
CONFIG_XML = os.environ.get('UNISENSE_CONFIG_XML', '/conf/config.xml')
ZONE_TAB = os.environ.get('UNISENSE_ZONE_TAB', '/usr/share/zoneinfo/zone.tab')
# every country the firewall has talked to: written at most once a minute
HISTORY_FILE = os.environ.get('UNISENSE_HISTORY', os.path.join(DB_DIR, 'trafficmap-history.json'))
HISTORY_FLUSH = int(os.environ.get('UNISENSE_HISTORY_FLUSH', '60'))  # seconds between writes
HISTORY_KEEP = 90 * 86400   # forget countries not seen for 90 days
DEVICES_FILE = os.environ.get('UNISENSE_DEVICES', os.path.join(DB_DIR, 'devices-usage.json'))
DEVICES_KEEP = 180 * 86400  # forget devices not seen for 180 days
# the Network Map's live speeds: counters of its own (the Traffic Map's history is never advanced from here)
RATES_CACHE = os.environ.get('UNISENSE_RATES_CACHE', '/tmp/unisense-rates.json')

# record layouts (big-endian, so byte order == numeric order)
GEO4 = struct.Struct('>II2s')            # start, end, country
GEO6 = struct.Struct('>16s16s2s')
ASN4 = struct.Struct('>IIII2s')          # start, end, asn, name offset, country
ASN6 = struct.Struct('>16s16sII2s')

TOP_ASNS = 5
CONNS_MAX = 300             # connections listed per country


# --------------------------------------------------------------- helpers
def log(msg):
    sys.stderr.write('unisense trafficmap: %s\n' % msg)


def write_atomic(path, data, mode='w'):
    # the same content again (a quiet minute): leave the file alone, no write to the disk
    try:
        if os.path.getsize(path) == len(data.encode() if isinstance(data, str) else data):
            with open(path, 'rb') as f:
                if f.read() == (data.encode() if isinstance(data, str) else data):
                    return
    except OSError:
        pass
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or '.', prefix='.tmp-')
    try:
        with os.fdopen(fd, mode) as f:
            f.write(data)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def download(url, dest):
    """fetch(1) on FreeBSD (system CA store), urllib elsewhere / for file:// in tests"""
    if url.startswith('http') and os.path.exists('/usr/bin/fetch'):
        r = subprocess.run(['/usr/bin/fetch', '-q', '-T', '120', '-o', dest, url], capture_output=True, text=True)
        if r.returncode != 0:
            raise IOError((r.stderr or 'fetch failed').strip())
    else:
        import shutil               # libraries that only a refresh needs are loaded there: the rest runs every few seconds
        import urllib.request
        req = urllib.request.Request(url, headers={'User-Agent': 'UniSense-OPNsense'})
        with urllib.request.urlopen(req, timeout=120) as resp, open(dest, 'wb') as f:
            shutil.copyfileobj(resp, f)
    if os.path.getsize(dest) < 1024:
        raise IOError('download too small')


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for part in iter(lambda: f.read(1 << 20), b''):
            h.update(part)
    return h.hexdigest()


def ip_bytes(text):
    """'1.2.3.4' -> (4, int) ; '2001:db8::1' -> (6, 16 bytes)"""
    a = ipaddress.ip_address(text)
    if a.version == 4:
        return 4, int(a)
    return 6, a.packed


def load_meta():
    try:
        with open(os.path.join(DB_DIR, 'meta.json')) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


# --------------------------------------------------------------- compile
def compile_asn(src_gz):
    """ip2asn-combined.tsv.gz -> asn4.bin, asn6.bin, asn-names.txt"""
    v4, v6 = [], []
    names = {}
    blob = []
    offset = 0
    import gzip
    with gzip.open(src_gz, 'rt', encoding='utf-8', errors='replace') as f:
        for line in f:
            parts = line.rstrip('\n').split('\t')
            if len(parts) < 5:
                continue
            first, last, asn, cc, desc = parts[0], parts[1], parts[2], parts[3], parts[4]
            if not asn.isdigit() or asn == '0':
                continue              # "Not routed"
            cc = cc.strip().upper()
            if not re.match(r'^[A-Z]{2}$', cc):
                cc = '--'
            desc = desc.strip()[:96]
            if desc not in names:
                names[desc] = offset
                enc = desc.encode('utf-8') + b'\n'
                blob.append(enc)
                offset += len(enc)
            try:
                fam, s = ip_bytes(first)
                fam2, e = ip_bytes(last)
            except ValueError:
                continue
            if fam != fam2:
                continue
            rec = (s, e, int(asn), names[desc], cc.encode('ascii'))
            (v4 if fam == 4 else v6).append(rec)
    if len(v4) < 1000:
        raise ValueError('ip2asn data looks wrong (%d IPv4 ranges)' % len(v4))
    v4.sort()
    v6.sort()
    write_atomic(os.path.join(DB_DIR, 'asn4.bin'), b''.join(ASN4.pack(*r) for r in v4), 'wb')
    write_atomic(os.path.join(DB_DIR, 'asn6.bin'), b''.join(ASN6.pack(*r) for r in v6), 'wb')
    write_atomic(os.path.join(DB_DIR, 'asn-names.txt'), b''.join(blob), 'wb')
    return len(v4) + len(v6)


def compile_geo(src_gz):
    """dbip-country-lite CSV (start,end,cc) -> geo4.bin, geo6.bin"""
    v4, v6 = [], []
    import gzip
    with gzip.open(src_gz, 'rt', encoding='utf-8', errors='replace') as f:
        for line in f:
            parts = line.strip().split(',')
            if len(parts) < 3:
                continue
            cc = parts[2].strip().strip('"').upper()
            if not re.match(r'^[A-Z]{2}$', cc) or cc == 'ZZ':
                continue
            try:
                fam, s = ip_bytes(parts[0].strip('"'))
                fam2, e = ip_bytes(parts[1].strip('"'))
            except ValueError:
                continue
            if fam != fam2:
                continue
            (v4 if fam == 4 else v6).append((s, e, cc.encode('ascii')))
    if len(v4) < 1000:
        raise ValueError('country data looks wrong (%d IPv4 ranges)' % len(v4))
    v4.sort()
    v6.sort()
    write_atomic(os.path.join(DB_DIR, 'geo4.bin'), b''.join(GEO4.pack(*r) for r in v4), 'wb')
    write_atomic(os.path.join(DB_DIR, 'geo6.bin'), b''.join(GEO6.pack(*r) for r in v6), 'wb')
    return len(v4) + len(v6)


def month_candidates(now=None):
    t = time.gmtime(now or time.time())
    y, m = t.tm_year, t.tm_mon
    py, pm = (y, m - 1) if m > 1 else (y - 1, 12)
    return ['%04d-%02d' % (y, m), '%04d-%02d' % (py, pm)]


def cmd_update(force=False):
    os.makedirs(DB_DIR, mode=0o755, exist_ok=True)
    meta = load_meta()
    errors = []
    work = tempfile.mkdtemp(prefix='unisense-geo-')
    try:
        # networks (daily)
        try:
            src = os.path.join(work, 'asn.tsv.gz')
            download(ASN_URL, src)
            same = '1:' + sha256(src)        # 1: raise it when compile_asn writes something else
            old = meta.get('asn') or {}
            if not force and old.get('file') == same and all(
                    os.path.exists(os.path.join(DB_DIR, x)) for x in ('asn4.bin', 'asn6.bin', 'asn-names.txt')):
                n = old.get('ranges', 0)     # the list has not changed: no need for 13 s of work and 260 MB
            else:
                n = compile_asn(src)
            meta['asn'] = {'updated': int(time.time()), 'ranges': n, 'source': ASN_URL, 'file': same}
            print('networks: %d ranges' % n)
        except Exception as e:  # keep the previous database
            errors.append('networks: %s' % e)
        # locations (monthly file)
        have = meta.get('geo', {}).get('month')
        for month in month_candidates():
            if have == month and not force:
                print('countries: %s is current' % month)
                break
            try:
                src = os.path.join(work, 'geo.csv.gz')
                url = GEO_URL.format(month=month)
                download(url, src)
                n = compile_geo(src)
                meta['geo'] = {'updated': int(time.time()), 'ranges': n, 'month': month, 'source': url}
                print('countries: %d ranges (%s)' % (n, month))
                break
            except Exception as e:
                errors.append('countries %s: %s' % (month, e))
        meta['checked'] = int(time.time())
        meta['errors'] = errors
        write_atomic(os.path.join(DB_DIR, 'meta.json'), json.dumps(meta))
    finally:
        import shutil
        shutil.rmtree(work, ignore_errors=True)
    for e in errors:
        log(e)
    ok = os.path.exists(os.path.join(DB_DIR, 'asn4.bin')) or os.path.exists(os.path.join(DB_DIR, 'geo4.bin'))
    print('OK' if ok else 'FAILED')
    return 0 if ok else 1


# ---------------------------------------------------------------- lookup
class Table:
    """binary search over fixed-size sorted records in an mmap'ed file"""

    def __init__(self, name, layout):
        self.layout = layout
        self.mm = None
        self.n = 0
        path = os.path.join(DB_DIR, name)
        try:
            if os.path.getsize(path) >= layout.size:
                self.f = open(path, 'rb')
                self.mm = mmap.mmap(self.f.fileno(), 0, access=mmap.ACCESS_READ)
                self.n = len(self.mm) // layout.size
        except OSError:
            pass

    def find(self, key):
        lo, hi = 0, self.n - 1
        size, unpack = self.layout.size, self.layout.unpack_from
        while lo <= hi:
            mid = (lo + hi) // 2
            rec = unpack(self.mm, mid * size)
            if rec[0] > key:
                hi = mid - 1
            elif rec[1] < key:
                lo = mid + 1
            else:
                return rec
        return None


class Lookup:
    def __init__(self):
        self.geo4 = Table('geo4.bin', GEO4)
        self.geo6 = Table('geo6.bin', GEO6)
        self.asn4 = Table('asn4.bin', ASN4)
        self.asn6 = Table('asn6.bin', ASN6)
        self.names = None
        try:
            with open(os.path.join(DB_DIR, 'asn-names.txt'), 'rb') as f:
                self.names = f.read()
        except OSError:
            pass
        self.cache = {}

    @property
    def ready(self):
        return bool(self.geo4.n or self.asn4.n)

    def name_at(self, off):
        if self.names is None:
            return ''
        end = self.names.find(b'\n', off)
        return self.names[off:end if end >= 0 else None].decode('utf-8', 'replace')

    def __call__(self, addr):
        """-> (country, asn, organisation)"""
        if addr in self.cache:
            return self.cache[addr]
        try:
            fam, key = ip_bytes(addr)
        except ValueError:
            return ('', 0, '')
        geo = (self.geo4 if fam == 4 else self.geo6).find(key)
        asn = (self.asn4 if fam == 4 else self.asn6).find(key)
        cc = geo[2].decode() if geo else ''
        if asn:
            if not cc and asn[4] != b'--':
                cc = asn[4].decode()
            res = (cc, asn[2], self.name_at(asn[3]))
        else:
            res = (cc, 0, '')
        self.cache[addr] = res
        return res


# ---------------------------------------------------------------- states
def split_addr(text):
    """'1.2.3.4:443' / '2001:db8::1[443]' -> ('1.2.3.4', '443')"""
    if text.count(':') > 1:
        if '[' in text:
            a, p = text.split('[', 1)
            return a, p.rstrip(']')
        return text, ''
    a, _, p = text.partition(':')
    return a, p


def local_addresses():
    own = set()
    try:
        out = subprocess.run([IFCONFIG, '-a'], capture_output=True, text=True, timeout=10).stdout
    except Exception:
        return own
    for m in re.finditer(r'^\s+inet6?\s+([0-9a-fA-F:.]+)', out, re.M):
        own.add(m.group(1).split('%')[0])
    return own


_GLOBAL = {}


def is_remote(addr, own):
    """a public address that is not one of the firewall's own"""
    if addr in own:
        return False
    g = _GLOBAL.get(addr)
    if g is None:
        try:
            a = ipaddress.ip_address(addr)
            g = a.is_global and not a.is_multicast
        except ValueError:
            g = False
        _GLOBAL[addr] = g
    return g


def parse_states(text, own):
    """
    -> {key: [down_bytes, up_bytes, remote_addr, age_seconds]} with one
       entry per connection; down = towards us, up = towards the remote side.
    """
    conns = {}
    rec = None
    for line in text.split('\n'):
        if not line:
            continue
        if not line.startswith(' '):
            parts = line.split()
            rec = None
            if len(parts) < 6 or parts[-3] not in ('->', '<-'):
                continue
            proto = parts[1]
            left, right = parts[2], parts[-2]
            nat = parts[3][1:-1] if parts[3].startswith('(') else None
            # like core's lib/states.py: "->" lists src first, "<-" dst first
            if parts[-3] == '->':
                src, dst = left, right
            else:
                src, dst = right, left
            src_a, _ = split_addr(src)
            dst_a, _ = split_addr(dst)
            # the inner client: the pre-NAT source when this is the WAN-side state
            client = nat if (nat and parts[-3] == '->') else src
            if is_remote(dst_a, own):
                # we (or a client) opened it: byte counter 0 = src -> dst = upload
                rec = {'key': '%s|%s|%s' % (proto, client, dst), 'remote': dst_a, 'up_first': True}
            elif is_remote(src_a, own):
                # opened from the Internet (port forward, VPN, ...): counter 0 = download
                rec = {'key': '%s|%s|%s' % (proto, dst, src), 'remote': src_a, 'up_first': False}
        elif rec is not None and line.lstrip().startswith('age '):
            m = re.search(r'(\d+):(\d+) bytes', line)
            if not m:
                rec = None
                continue
            b0, b1 = int(m.group(1)), int(m.group(2))
            down, up = (b1, b0) if rec['up_first'] else (b0, b1)
            a = re.search(r'age (\d+):(\d+):(\d+)', line)
            age = int(a.group(1)) * 3600 + int(a.group(2)) * 60 + int(a.group(3)) if a else 0
            prev = conns.get(rec['key'])
            if prev is None or down + up > prev[0] + prev[1]:
                conns[rec['key']] = [down, up, rec['remote'], age]
            rec = None
    return conns


def read_states():
    path = os.environ.get('UNISENSE_STATES_FILE')
    if path:
        with open(path) as f:
            return f.read()
    r = subprocess.run([PFCTL, '-vvs', 'state'], capture_output=True, text=True, timeout=60)
    return r.stdout


def timezone_country():
    """
    The country of the firewall's configured time zone (System > Settings >
    General), for when it has no public address of its own (CGNAT, a modem
    in router mode, ...). zone.tab maps 'Australia/Perth' -> 'AU'.
    """
    try:
        with open(CONFIG_XML, errors='replace') as f:
            m = re.search(r'<timezone>\s*([^<\s]+)\s*</timezone>', f.read(262144))
        if not m:
            return ''
        tz = m.group(1)
        with open(ZONE_TAB, errors='replace') as f:
            for line in f:
                parts = line.split('\t')
                if len(parts) >= 3 and not line.startswith('#') and parts[2].strip() == tz:
                    return parts[0].strip().upper()
    except OSError:
        pass
    return ''


class Locked:
    """serialise the page's polls and the cron sampler (they share the cache)"""

    def __enter__(self):
        try:
            self.f = open(CACHE_FILE + '.lock', 'a')
            fcntl.flock(self.f, fcntl.LOCK_EX)
        except OSError:
            self.f = None
        return self

    def __exit__(self, *a):
        if self.f:
            fcntl.flock(self.f, fcntl.LOCK_UN)
            self.f.close()


def like(value, model):
    """is value of the model's kind? 0: a number, '' / [] / {}: that type, {'*': m}: a dict whose
    values are all like m"""
    if isinstance(model, (int, float)):
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if isinstance(model, dict) and '*' in model:
        return isinstance(value, dict) and all(like(v, model['*']) for v in value.values())
    return isinstance(value, type(model))


def tidy(d, shape):
    """drop what is not of its expected kind: a damaged state file then starts over with that part
    instead of stopping the job every minute from now on"""
    for k, model in shape.items():
        if k in d and not like(d[k], model):
            log('dropped a damaged part of a state file (%s)' % k)
            del d[k]
    return d


CACHE_SHAPE = {'ts': 0, 'c': {'*': []}, 'p': {'*': []}, 'd': {'*': []}, 'f': 0, 's': []}
RATES_SHAPE = {'ts': 0, 'rts': 0, 'c': {'*': []}, 'r': {}, 'm': {}, 'nb': {}, 'nbts': 0}


def load_json(path, default, shape=None):
    try:
        with open(path) as f:
            v = json.load(f)
        if not isinstance(v, type(default)):
            return default
        return tidy(v, shape) if shape else v
    except (OSError, ValueError):
        return default


def load_history():
    h = load_json(HISTORY_FILE, {}, {'since': 0, 'c': {'*': []}})
    h.setdefault('since', 0)
    h.setdefault('c', {})
    return h


def snapshot():
    """
    Read the state table once and compare it with the previous snapshot:
    rates for the live view, and per-country byte/connection counts added to
    the history. Bytes are counted from the previous snapshot's counters, so a
    connection is never counted twice; connections that start and finish
    between two snapshots are missed (the cron sampler runs every minute).
    """
    now = time.time()
    own = local_addresses()
    conns = parse_states(read_states(), own)
    look = Lookup()

    prev = load_json(CACHE_FILE, {}, CACHE_SHAPE)
    prev_ts = prev.get('ts', 0)
    prev_c = prev.get('c', {})
    dt = now - prev_ts if prev_ts else 0
    valid = 0.5 < dt < 120
    pending = prev.get('p', {})          # history not yet written to disk
    dpend = prev.get('d', {})            # per LAN address, not yet written to disk
    flushed = prev.get('f', 0)

    countries = {}
    totals = {'in_bps': 0.0, 'out_bps': 0.0, 'conns': 0, 'bytes_in': 0, 'bytes_out': 0}
    for key, (down, up, remote, _age) in conns.items():
        cc, asn, org = look(remote) if look.ready else ('', 0, '')
        cc = cc or '??'
        c = countries.get(cc)
        if c is None:
            c = countries[cc] = {'cc': cc, 'in_bps': 0.0, 'out_bps': 0.0, 'conns': 0,
                                 'bytes_in': 0, 'bytes_out': 0, '_asn': {}}
        din = dup = 0.0
        p = prev_c.get(key)
        if p is not None and down >= p[0] and up >= p[1]:
            gin, gout, new = down - p[0], up - p[1], 0
            if valid:
                din = gin * 8.0 / dt
                dup = gout * 8.0 / dt
        else:
            gin, gout, new = down, up, 1
        if gin or gout:
            ip = split_addr(key.split('|')[1])[0]
            dv = dpend.get(ip)
            if dv is None:
                dv = dpend[ip] = [0, 0]
            dv[0] += gin
            dv[1] += gout
        if look.ready and (gin or gout or new):
            h = pending.get(cc)
            if h is None:
                h = pending[cc] = [0, 0, 0]
            h[0] += gin
            h[1] += gout
            h[2] += new
        c['in_bps'] += din
        c['out_bps'] += dup
        c['conns'] += 1
        c['bytes_in'] += down
        c['bytes_out'] += up
        a = c['_asn'].get(asn)
        if a is None:
            a = c['_asn'][asn] = {'asn': asn, 'name': org, 'in_bps': 0.0, 'out_bps': 0.0, 'conns': 0, 'bytes': 0}
        a['in_bps'] += din
        a['out_bps'] += dup
        a['conns'] += 1
        a['bytes'] += down + up
        totals['in_bps'] += din
        totals['out_bps'] += dup
        totals['conns'] += 1
        totals['bytes_in'] += down
        totals['bytes_out'] += up

    # countries seen in this snapshot are "last seen now", even when idle
    for cc in countries:
        if look.ready:
            pending.setdefault(cc, [0, 0, 0])
    seen = sorted(countries)

    if now - flushed >= HISTORY_FLUSH:
        if merge_history(pending, seen if look.ready else [], now):
            pending, flushed = {}, now
            if merge_devices(dpend, now):
                dpend = {}
    try:
        write_atomic(CACHE_FILE, json.dumps({'ts': now, 'c': {k: v[:2] for k, v in conns.items()},
                                             'p': pending, 'd': dpend, 'f': flushed, 's': seen}))
    except OSError:
        pass
    return now, dt, valid, countries, totals, own, look


# ---------------------------------------------------- live speed per device (Network Map)
def parse_device_states(text, own):
    """
    -> {key: [src_to_dst_bytes, dst_to_src_bytes, src_device, dst_device]}, one per connection.
    Unlike parse_states() this keeps traffic between your own networks too (a PC copying from the
    NAS on another network), crediting both ends; a device is any address that is not the
    firewall's own and not on the Internet side of the connection. The firewall's own traffic
    counts for no device.
    """
    conns = {}
    rec = None
    for line in text.split('\n'):
        if not line:
            continue
        if not line.startswith(' '):
            parts = line.split()
            rec = None
            if len(parts) < 6 or parts[-3] not in ('->', '<-'):
                continue
            proto = parts[1]
            left, right = parts[2], parts[-2]
            nat = parts[3][1:-1] if parts[3].startswith('(') else None
            src, dst = (left, right) if parts[-3] == '->' else (right, left)
            if nat and parts[-3] == '->':
                src = nat                    # the WAN-side state of an outbound NAT: its real client
            src_a, dst_a = split_addr(src)[0], split_addr(dst)[0]
            if is_remote(dst_a, own):
                devs = (src_a if src_a not in own else None, None)
            elif is_remote(src_a, own):
                devs = (None, dst_a if dst_a not in own else None)
            else:
                devs = (src_a if src_a not in own else None, dst_a if dst_a not in own else None)
            if devs == (None, None):
                continue
            rec = {'key': '%s|%s|%s' % (proto, src, dst), 'devs': devs}
        elif rec is not None and line.lstrip().startswith('age '):
            m = re.search(r'(\d+):(\d+) bytes', line)
            if m:
                b0, b1 = int(m.group(1)), int(m.group(2))
                a = re.search(r'age (\d+):(\d+):(\d+)', line)
                age = int(a.group(1)) * 3600 + int(a.group(2)) * 60 + int(a.group(3)) if a else 1 << 30
                prev = conns.get(rec['key'])
                # a connection pf keeps on two interfaces (routed between networks, or NAT): count it once
                if prev is None or b0 + b1 > prev[0] + prev[1]:
                    conns[rec['key']] = [b0, b1, rec['devs'][0], rec['devs'][1], age]
            rec = None
    return conns


def cmd_rates():
    """{rates: {address: [in_bps, out_bps]}}: in = towards the device (download), out = from it"""
    with Locked():
        now = time.time()
        conns = parse_device_states(read_states(), local_addresses())
        prev = load_json(RATES_CACHE, {}, RATES_SHAPE)
        dt = now - prev.get('ts', 0) if prev.get('ts') else 0
        last = prev.get('r', {})
        if 0 < dt <= 0.5 and now - prev.get('rts', 0) < 30:
            # two pages a moment apart: too short to measure; the last speeds, and the counters kept
            print(json.dumps({'ok': True, 'ts': int(now), 'interval': round(now - prev['rts'] + prev.get('iv', 0), 2),
                              'rates': last, 'macs': prev.get('m', {})}, separators=(',', ':')))
            return 0
        rates = {}
        if 0.5 < dt < 120:
            old = prev.get('c', {})
            for key, (b0, b1, sdev, ddev, age) in conns.items():
                p = old.get(key)
                if p is None or b0 < p[0] or b1 < p[1]:
                    # not in the last reading (or a reused one): if it started since, all its bytes
                    # are from this interval; an older one simply wasn't seen and isn't guessed at
                    if age > dt + 1:
                        continue
                    p = [0, 0]
                d0, d1 = (b0 - p[0]) * 8.0 / dt, (b1 - p[1]) * 8.0 / dt
                if not (d0 or d1):
                    continue
                if sdev:
                    r = rates.setdefault(sdev, [0.0, 0.0])
                    r[0] += d1
                    r[1] += d0
                if ddev:
                    r = rates.setdefault(ddev, [0.0, 0.0])
                    r[0] += d0
                    r[1] += d1
        rates = {a: [round(v[0]), round(v[1])] for a, v in rates.items()}
        # per device (MAC) too: its IPv4 and IPv6 addresses together. ARP/NDP read at most every 30 s
        nb, nbts = prev.get('nb'), prev.get('nbts', 0)
        if rates and (not isinstance(nb, dict) or not 0 <= now - nbts < 30):
            nb, nbts = neighbours(), now
        macs = {}
        for a, v in rates.items():
            m = (nb or {}).get(a.lower())
            if m:
                x = macs.setdefault(m, [0, 0])
                x[0] += v[0]
                x[1] += v[1]
        try:
            write_atomic(RATES_CACHE, json.dumps({'ts': now, 'c': {k: v[:2] for k, v in conns.items()},
                                                  'r': rates, 'm': macs, 'rts': now, 'nb': nb or {}, 'nbts': nbts,
                                                  'iv': round(dt, 2) if 0.5 < dt < 120 else 0}))
        except OSError:
            pass
    print(json.dumps({'ok': True, 'ts': int(now), 'interval': round(dt, 2) if 0.5 < dt < 120 else 0, 'rates': rates,
                      'macs': macs}, separators=(',', ':')))
    return 0


# ---------------------------------------------------- data per device
def neighbours():
    """LAN address -> MAC, from the ARP and NDP tables"""
    out = {}
    for cmd, rx in (([os.environ.get('UNISENSE_ARP', '/usr/sbin/arp'), '-an'], r'\(([0-9.]+)\) at ([0-9a-f:]{17})'),
                    ([os.environ.get('UNISENSE_NDP', '/usr/sbin/ndp'), '-an'], r'^([0-9a-f:]+)(?:%\S+)?\s+([0-9a-f:]{17})\s')):
        try:
            text = subprocess.run(cmd, capture_output=True, text=True, timeout=15).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        for line in text.split('\n'):
            m = re.search(rx, line.strip().lower())
            if m:
                out[m.group(1)] = m.group(2)
    return out


def load_devices():
    d = load_json(DEVICES_FILE, {}, {'since': 0, 'm': {'*': {}}})
    if not isinstance(d, dict) or not isinstance(d.get('m'), dict):
        d = {'since': 0, 'm': {}}
    return d


def add_device_bytes(d, pend, now, macs):
    """pend {ip: [down, up]} into hourly buckets and an all-time total per MAC
    (an address without a known MAC is kept under 'ip:<address>')"""
    if not d.get('since'):
        d['since'] = int(now)
    hour = int(now // 3600 * 3600)
    for ip, (down, up) in pend.items():
        if not (down or up):
            continue
        key = macs.get(ip.lower()) or 'ip:' + ip
        e = d['m'].get(key)
        if e is None:
            e = d['m'][key] = {'t': [0, 0], 'h': [], 'f': int(now), 'l': int(now), 'ip': ip}
        e['t'][0] += int(down)
        e['t'][1] += int(up)
        e['l'] = int(now)
        e['ip'] = ip
        if e['h'] and e['h'][-1][0] == hour:
            e['h'][-1][1] += int(down)
            e['h'][-1][2] += int(up)
        else:
            e['h'].append([hour, int(down), int(up)])
        e['h'] = [b for b in e['h'] if b[0] > now - 25 * 3600]
    d['m'] = {k: e for k, e in d['m'].items() if now - e.get('l', 0) < DEVICES_KEEP}
    return d


def merge_devices(pend, now):
    if not pend:
        return True
    d = add_device_bytes(load_devices(), pend, now, neighbours())
    try:
        os.makedirs(os.path.dirname(DEVICES_FILE), exist_ok=True)
        write_atomic(DEVICES_FILE, json.dumps(d, separators=(',', ':')))
        return True
    except OSError:
        return False


def device_usage(d, now):
    """what the Network Map and the dashboard show: the last 24 hours (also hour by hour, both ways
    together) and all time, per MAC"""
    out = {}
    first = int(now // 3600 * 3600) - 23 * 3600
    for key, e in (d.get('m') or {}).items():
        day = [b for b in e.get('h', []) if b[0] > now - 24 * 3600 - 3600 and b[0] + 3600 > now - 24 * 3600]
        out[key] = {'day': [sum(b[1] for b in day), sum(b[2] for b in day)], 'all': list(e.get('t', [0, 0])),
                    'first': e.get('f'), 'last': e.get('l'), 'ip': e.get('ip', '')}
        if day:
            hours = out[key]['hours'] = [0] * 24
            for b in day:
                if b[0] >= first:
                    hours[min(23, int(b[0] - first) // 3600)] += b[1] + b[2]
    return {'ok': True, 'now': int(now), 'since': d.get('since') or None, 'devices': out}


def cmd_devices():
    print(json.dumps(device_usage(load_devices(), time.time()), separators=(',', ':')))
    return 0


def merge_history(pending, seen, now):
    h = load_history()
    if not h['since']:
        h['since'] = int(now)
    for cc, (bin_, bout, nc) in pending.items():
        e = h['c'].get(cc)
        if e is None:
            e = h['c'][cc] = [0, 0, 0, int(now), int(now)]
        e[0] += int(bin_)
        e[1] += int(bout)
        e[2] += int(nc)
        e[4] = int(now)
    for cc in seen:
        if cc in h['c']:
            h['c'][cc][4] = int(now)
    h['c'] = {cc: e for cc, e in h['c'].items() if now - e[4] < HISTORY_KEEP}
    try:
        os.makedirs(os.path.dirname(HISTORY_FILE), exist_ok=True)
        write_atomic(HISTORY_FILE, json.dumps(h, separators=(',', ':')))
        return True
    except OSError:
        return False


def cmd_flows():
    with Locked():
        now, dt, valid, countries, totals, own, look = snapshot()

    for c in countries.values():
        asns = sorted(c.pop('_asn').values(), key=lambda x: (x['in_bps'] + x['out_bps'], x['bytes']), reverse=True)
        c['asns'] = [dict(x, in_bps=round(x['in_bps']), out_bps=round(x['out_bps'])) for x in asns[:TOP_ASNS]]
        c['in_bps'] = round(c['in_bps'])
        c['out_bps'] = round(c['out_bps'])
    totals['in_bps'] = round(totals['in_bps'])
    totals['out_bps'] = round(totals['out_bps'])

    # where the firewall itself is: the country of its public addresses
    home = ''
    if look.ready:
        for a in sorted(own):
            if is_remote(a, set()):
                home = look(a)[0]
                if home:
                    break
    if not home:
        home = timezone_country()

    meta = load_meta()
    out = {
        'ok': True,
        'ts': int(now),
        'interval': round(dt, 2) if valid else 0,
        'home': home,
        'blocked': shield_countries(),
        'db': db_info(meta, look),
        'totals': totals,
        'countries': sorted(countries.values(), key=lambda c: (c['in_bps'] + c['out_bps'], c['bytes_in'] + c['bytes_out']),
                            reverse=True),
    }
    print(json.dumps(out, separators=(',', ':')))
    return 0


SERVICES = {
    20: 'FTP data', 21: 'FTP', 22: 'SSH', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3', 123: 'NTP', 143: 'IMAP',
    443: 'HTTPS', 465: 'SMTPS', 587: 'Mail submission', 853: 'DNS over TLS', 993: 'IMAPS', 995: 'POP3S',
    1194: 'OpenVPN', 1883: 'MQTT', 3074: 'Xbox Live', 3478: 'STUN/TURN', 3479: 'STUN/TURN', 3480: 'STUN/TURN',
    5222: 'XMPP', 5223: 'Apple push', 5228: 'Google push', 8080: 'HTTP alt', 8443: 'HTTPS alt', 8883: 'MQTT TLS',
    9993: 'ZeroTier', 19302: 'Google STUN', 51820: 'WireGuard', 500: 'IPsec IKE', 4500: 'IPsec NAT-T',
}


def service_name(proto, port):
    try:
        p = int(port)
    except ValueError:
        return ''
    if p in SERVICES:
        return SERVICES[p]
    if 27000 <= p <= 27100:
        return 'Steam'
    if 3478 <= p <= 3497:
        return 'Game/voice (STUN)'
    return ''


class Flags:
    """addresses on a Shield list (shield.py writes the lists as sorted ranges)"""

    def __init__(self):
        self.t = [(Table(os.path.join('shield', '%s%d.bin' % (k, v)), GEO4 if v == 4 else GEO6), v, k)
                  for k in ('threat', 'scanner') for v in (4, 6)]

    def __call__(self, addr):
        try:
            fam, key = ip_bytes(addr)
        except ValueError:
            return ''
        for table, v, kind in self.t:
            if v == fam and table.n and table.find(key):
                return kind
        return ''


def shield_countries():
    """the countries Shield blocks (as last applied)"""
    st = load_json(os.path.join(DB_DIR, 'shield', 'state.json'), {})
    c = st.get('countries', [])
    return [x for x in c if isinstance(x, str) and re.match(r'^[A-Z]{2}$', x)] if isinstance(c, list) else []


def cmd_conns(cc):
    """the connections behind one country (or 'all'): who, to where, how much"""
    cc = (cc or '').upper()
    if not re.match(r'^([A-Z]{2}|\?\?|ALL)$', cc):
        print(json.dumps({'ok': False, 'error': 'invalid country'}))
        return 0
    now = time.time()
    own = local_addresses()
    conns = parse_states(read_states(), own)
    look = Lookup()
    prev = load_json(CACHE_FILE, {}, CACHE_SHAPE)
    prev_c = prev.get('c', {})
    dt = now - prev.get('ts', 0) if prev.get('ts') else 0
    valid = 0.5 < dt < 120
    rows = []
    flags = Flags()
    for key, (down, up, remote, age) in conns.items():
        rcc, asn, org = look(remote) if look.ready else ('', 0, '')
        rcc = rcc or '??'
        if cc != 'ALL' and rcc != cc:
            continue
        proto, local, rem = key.split('|', 2)
        laddr, lport = split_addr(local)
        raddr, rport = split_addr(rem)
        rin = rout = 0
        p = prev_c.get(key)
        if valid and p is not None and down >= p[0] and up >= p[1]:
            rin = round((down - p[0]) * 8.0 / dt)
            rout = round((up - p[1]) * 8.0 / dt)
        rows.append({'proto': proto, 'local': laddr, 'lport': lport, 'remote': raddr, 'rport': rport,
                     'service': service_name(proto, rport), 'cc': rcc, 'asn': asn, 'org': org,
                     'bytes_in': down, 'bytes_out': up, 'in_bps': rin, 'out_bps': rout, 'age': age,
                     'flag': flags(raddr)})
    rows.sort(key=lambda r: (r['in_bps'] + r['out_bps'], r['bytes_in'] + r['bytes_out']), reverse=True)
    out = {'ok': True, 'ts': int(now), 'cc': cc, 'total': len(rows), 'interval': round(dt, 2) if valid else 0,
           'conns': rows[:CONNS_MAX]}
    print(json.dumps(out, separators=(',', ':')))
    return 0


def cmd_sample():
    """cron, every minute: keep the history going while nobody has the page open"""
    with Locked():
        snapshot()
    return 0


def cmd_history():
    """every country seen since the history started, newest data included"""
    h = load_history()
    cache = load_json(CACHE_FILE, {}, CACHE_SHAPE)
    now = int(time.time())
    merged = {cc: list(e) for cc, e in h['c'].items()}
    for cc, (bin_, bout, nc) in cache.get('p', {}).items():
        e = merged.get(cc)
        if e is None:
            e = merged[cc] = [0, 0, 0, int(cache.get('ts', now)), int(cache.get('ts', now))]
        e[0] += int(bin_)
        e[1] += int(bout)
        e[2] += int(nc)
        e[4] = max(e[4], int(cache.get('ts', now)))
    out = {
        'ok': True,
        'ts': now,
        'since': h['since'] or (int(cache['ts']) if cache.get('ts') and merged else 0),
        'countries': sorted(({'cc': cc, 'bytes_in': e[0], 'bytes_out': e[1], 'conns': e[2], 'first': e[3], 'last': e[4]}
                             for cc, e in merged.items()), key=lambda c: c['bytes_in'] + c['bytes_out'], reverse=True),
    }
    print(json.dumps(out, separators=(',', ':')))
    return 0


def cmd_reset():
    try:
        os.unlink(HISTORY_FILE)
    except OSError:
        pass
    with Locked():
        cache = load_json(CACHE_FILE, {}, CACHE_SHAPE)
        cache['p'] = {}
        cache['f'] = time.time()
        try:
            write_atomic(CACHE_FILE, json.dumps(cache))
        except OSError:
            pass
    print(json.dumps({'ok': True}))
    return 0


def db_info(meta, look=None):
    look = look or Lookup()
    return {
        'ready': look.ready,
        'geo': meta.get('geo'),
        'asn': meta.get('asn'),
        'checked': meta.get('checked'),
        'errors': meta.get('errors', []),
    }


def cmd_status():
    print(json.dumps({'ok': True, 'db': db_info(load_meta())}, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    try:  # dev logs: records this run when turned on (see devlog.py)
        import devlog
        devlog.watch('trafficmap')
    except Exception:  # noqa: BLE001
        pass
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'status'
    if cmd == 'update':
        sys.exit(cmd_update('--force' in sys.argv))
    elif cmd == 'flows':
        sys.exit(cmd_flows())
    elif cmd == 'sample':
        sys.exit(cmd_sample())
    elif cmd == 'history':
        sys.exit(cmd_history())
    elif cmd == 'reset':
        sys.exit(cmd_reset())
    elif cmd == 'conns':
        sys.exit(cmd_conns(sys.argv[2] if len(sys.argv) > 2 else ''))
    elif cmd == 'devices':
        sys.exit(cmd_devices())
    elif cmd == 'rates':
        sys.exit(cmd_rates())
    elif cmd == 'status':
        sys.exit(cmd_status())
    print('usage: trafficmap.py update [--force] | flows | conns CC | sample | history | reset | rates | status')
    sys.exit(2)
