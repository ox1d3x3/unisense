#!/usr/local/bin/python3
"""
    UniSense device profiles, new-device alerts and notifications
    (configd: "unisense profiles ...", cron: every minute)

    profiles.py tick            find each device by its MAC address, fill the pf table
                                unisense_paused (paused, bedtime, quarantined), notice
                                new devices and send the notifications that are due
    profiles.py status          devices, profiles and new devices (JSON)
    profiles.py tables          only fill the tables (right after a device is blocked or allowed)
    profiles.py ack <mac|all>   a new device is fine: take it off the list
    profiles.py test            send a test message to every channel that is set up (JSON)

    Devices are found by MAC address in the ARP (IPv4) and NDP (IPv6) tables, so a
    profile keeps working when a device gets a new address. Addresses seen in the
    last 24 hours stay with their device (an idle phone drops out of ARP).

    A paused device still reaches the firewall itself (DNS, the block page): the
    Shield rule refuses everything else (see Shield.php, "pause-out"). Its open
    connections are ended when it is paused.

    A blocked device (Network Map) gets nothing through the firewall in either direction, the
    firewall included: table unisense_blocked, Shield rules "block-from" and "block-to".

    Stricter browsing is one more Unbound blocklist policy per profile (Privacy.php);
    when a profile's addresses change this runs "setup_privacy.php sync apply".

    The first day learns the devices on the network without alerting (and devices named on
    the Network Map are known from the start).

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import datetime
import fcntl
import ipaddress
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import trafficmap as tm  # noqa: E402
import shield as sh  # noqa: E402
import hostnames  # noqa: E402  (what devices call themselves, from DHCP)

PROFILES_DIR = os.environ.get('UNISENSE_PROFILES_DIR', os.path.join(tm.DB_DIR, 'profiles'))
STATE_FILE = os.path.join(PROFILES_DIR, 'state.json')
ARP = os.environ.get('UNISENSE_ARP', '/usr/sbin/arp')
NDP = os.environ.get('UNISENSE_NDP', '/usr/sbin/ndp')
PRIVACY_PHP = os.environ.get('UNISENSE_PRIVACY_PHP', '/usr/local/opnsense/scripts/unisense/setup_privacy.php')
ACCESSPOINTS_PY = os.environ.get('UNISENSE_ACCESSPOINTS_PY', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'accesspoints.py'))
WATCH_PY = os.environ.get('UNISENSE_WATCH_PY', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'watch.py'))
WATCH_FILE = os.path.join(os.environ.get('UNISENSE_DB', tm.DB_DIR), 'watch.json')
PRIVACY_PY = os.environ.get('UNISENSE_PRIVACY_PY', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'privacy.py'))
TABLE = 'unisense_paused'
BLOCK_TABLE = 'unisense_blocked'
MAC_RE = re.compile(r'^([0-9a-f]{2}:){5}[0-9a-f]{2}$')
KEEP_IPS = 24 * 3600         # an address stays with its device this long after it was last seen
NEW_MAX = 50                 # new devices listed at most
QUEUE_MAX = 20               # lines waiting for the next message, per kind
EVERY = 3600                 # at most one message per kind per hour
SOON = {'wifi': 300, 'watch': 300}      # but "is back" an hour late is no news
WEEKLY_HOUR = 8              # the weekly report goes out at 08:00 on the chosen day
WEEKDAYS = ('mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun')
RETRY = 900                  # a failed DNS policy update is tried again after this long
SETTLE = 300                 # address changes alone update the DNS policies at most this often
LEARN = 24 * 3600            # the first day: devices are learned without alerting (some sleep)
NOW = None                   # tests pin the clock


def now():
    return NOW if NOW is not None else time.time()


def out(obj):
    print(json.dumps(obj, separators=(',', ':')))
    return 0


def log(msg):
    sys.stderr.write('unisense profiles: %s\n' % msg)


class Locked:
    def __enter__(self):
        os.makedirs(PROFILES_DIR, exist_ok=True)
        self.f = open(os.path.join(PROFILES_DIR, '.lock'), 'a')
        fcntl.flock(self.f, fcntl.LOCK_EX)
        return self

    def __exit__(self, *a):
        fcntl.flock(self.f, fcntl.LOCK_UN)
        self.f.close()


STATE_SHAPE = {'devices': {'*': {}}, 'known': {}, 'new': [], 'learned': 0, 'strict': {'*': {}}, 'strict_at': 0, 'strict_failed': 0,
               'cursor': {}, 'queue': {}, 'sent': {}, 'weekly_at': 0, 'weekly_sent': 0, 'weekly_try': 0, 'agh_failed': 0,
               'ext_profiles': '', 'ext_url': '', 'table': [], 'blocked_table': []}


def load_state():
    return tm.load_json(STATE_FILE, {}, STATE_SHAPE)


def save_state(st):
    os.makedirs(PROFILES_DIR, exist_ok=True)
    tm.write_atomic(STATE_FILE, json.dumps(st, separators=(',', ':')))


# ---------------------------------------------------------------- settings
def mac_list(value):
    return [m for m in (v.strip().lower() for v in (value or '').split(',')) if MAC_RE.match(m)]


def hhmm(value, default):
    m = re.match(r'^([01]\d|2[0-3]):([0-5]\d)$', value or '')
    return int(m.group(1)) * 60 + int(m.group(2)) if m else default


def settings(root=None):
    root = sh.config_root() if root is None else root
    node = root.find('OPNsense/unisense/profiles') if root is not None else None
    t = sh.text
    profiles = []
    for p in (node.findall('profiles/profile') if node is not None else []):
        try:
            paused = int(t(p, 'paused_until', '0') or 0)
        except ValueError:
            paused = 0
        profiles.append({
            'uuid': p.get('uuid', ''), 'name': t(p, 'name'), 'devices': mac_list(t(p, 'devices')),
            'strict': t(p, 'strict') == '1', 'bedtime': t(p, 'bedtime') == '1', 'wifi_off': t(p, 'wifi_off') == '1',
            'wd': (hhmm(t(p, 'wd_from'), 21 * 60), hhmm(t(p, 'wd_to'), 6 * 60 + 30)),
            'we': (hhmm(t(p, 'we_from'), 22 * 60 + 30), hhmm(t(p, 'we_to'), 8 * 60)),
            'paused_until': paused,
            'services': [x for x in t(p, 'services').split(',') if x],
            'svc_hours': t(p, 'svc_hours') == '1',
            'svc': (hhmm(t(p, 'svc_from'), 21 * 60), hhmm(t(p, 'svc_to'), 7 * 60)),
        })
    names = {}
    nm = root.find('OPNsense/unisense/networkmap') if root is not None else None
    for d in (nm.findall('devices/device') if nm is not None else []):
        mac = t(d, 'mac').lower()
        if MAC_RE.match(mac) and t(d, 'name'):
            names[mac] = t(d, 'name')
    pv = root.find('OPNsense/unisense/privacy') if root is not None else None
    return {
        'profiles': profiles,
        'quarantine': mac_list(t(node, 'quarantine')),
        'blocked': mac_list(t(node, 'blocked')),
        'watched': mac_list(t(node, 'watched')),
        'newdevices': t(node, 'newdevices', '1') != '0',
        'ntfy_url': t(node, 'ntfy_url'), 'ntfy_token': t(node, 'ntfy_token'),
        'smtp': {'host': t(node, 'smtp_host'), 'port': int(t(node, 'smtp_port', '587') or 587),
                 'security': t(node, 'smtp_security', 'starttls'), 'user': t(node, 'smtp_user'),
                 'password': t(node, 'smtp_pass'), 'from': t(node, 'smtp_from'),
                 'to': [a for a in t(node, 'smtp_to').split(',') if a]},
        'events': {'alerts': t(node, 'ev_alerts', '1') != '0', 'requests': t(node, 'ev_requests', '1') != '0',
                   'devices': t(node, 'ev_devices', '1') != '0', 'weekly': t(node, 'ev_weekly', '1') != '0',
                   'wifi': t(node, 'ev_wifi', '1') != '0'},
        'aps': bool(root is not None and root.findall('OPNsense/unisense/accesspoints/aps/ap')),
        'weekly_day': WEEKDAYS.index(t(node, 'weekly_day', 'mon')) if t(node, 'weekly_day', 'mon') in WEEKDAYS else 0,
        'names': names,
        'hostnames': host_names(root),
        'strict_dns': sh.text(pv, 'provider') in ('unbound', 'adguard', 'pihole', 'technitium'),
        'dns_provider': sh.text(pv, 'provider'),
        'ext_url': sh.text(pv, 'agh_url').rstrip('/'),
        'allow_for': scoped_allows(sh.text(pv, 'allow_for')),
        'hostname': '.'.join(x for x in (t(root, 'system/hostname'), t(root, 'system/domain')) if x) or 'OPNsense',
    }


# ---------------------------------------------------------------- schedule
SCHOOL_NIGHTS = (6, 0, 1, 2, 3)     # a bedtime that starts Sunday to Thursday evening


def in_bedtime(p, ts):
    """is the profile's bedtime on at ts (local time)? School nights and weekends have their own times."""
    dt = datetime.datetime.fromtimestamp(ts)
    minute = dt.hour * 60 + dt.minute
    for back in (0, 1):                     # tonight's window, and last night's that runs past midnight
        day = (dt - datetime.timedelta(days=back)).weekday()
        start, end = p['wd'] if day in SCHOOL_NIGHTS else p['we']
        if start == end:
            continue
        if start < end:                     # within one day
            if back == 0 and start <= minute < end:
                return True
        elif back == 0 and minute >= start:
            return True
        elif back == 1 and minute < end:
            return True
    return False


def in_window(window, ts):
    """is ts (local time) inside the daily window (from, to) in minutes? One that runs past midnight
    (21:00-07:00) covers the evening and the next morning; from == to means all day."""
    dt = datetime.datetime.fromtimestamp(ts)
    minute = dt.hour * 60 + dt.minute
    start, end = window
    if start == end:
        return True
    return start <= minute < end if start < end else (minute >= start or minute < end)


def services_now(p, ts):
    """the profile's blocked services in force at ts: all of them, or only inside its hours"""
    if not p.get('services'):
        return []
    if p.get('svc_hours') and not in_window(p['svc'], ts):
        return []
    return list(p['services'])


def profile_state(p, ts):
    """-> ('paused', until) | ('bedtime', 0) | ('on', 0); until -1: until resumed"""
    pu = p['paused_until']
    if pu == -1 or pu > ts:
        return 'paused', pu
    if p['bedtime'] and in_bedtime(p, ts):
        return 'bedtime', 0
    return 'on', 0


# ---------------------------------------------------------------- devices
ARP_LINE = re.compile(r'\(([0-9.]+)\) at ([0-9a-f:]{17}) on (\S+)(.*)$', re.I)


def run(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        return r.stdout if r.returncode == 0 else ''
    except (OSError, subprocess.SubprocessError):
        return ''


WAN_TYPES = ('dhcp', 'dhcp6', 'pppoe', 'pptp', 'l2tp', 'slaac')


def inside_interfaces(root=None):
    """the devices of your own networks (LAN, VLANs, Wi-Fi...): not WAN, nor any interface with
    an upstream gateway or an address from the provider. Empty: unknown, keep everything."""
    root = sh.config_root() if root is None else root
    res = set()
    for node in (list(root.find('interfaces')) if root is not None and root.find('interfaces') is not None else []):
        dev = sh.text(node, 'if')
        if not dev or node.tag == 'wan' or node.tag.startswith('wan') or sh.text(node, 'gateway') or \
                sh.text(node, 'gatewayv6') or sh.text(node, 'ipaddr') in WAN_TYPES:
            continue
        res.add(dev)
    return res


def neighbours(inside=None):
    """MAC -> set of addresses, from the ARP and NDP tables of your own networks
    (the firewall's own, link-local and the Internet side left out)"""
    inside = inside_interfaces() if inside is None else inside
    res = {}
    for line in run([ARP, '-an']).splitlines():
        m = ARP_LINE.search(line)
        if m and 'permanent' not in m.group(4) and (not inside or m.group(3) in inside):
            res.setdefault(m.group(2).lower(), set()).add(m.group(1))
    for line in run([NDP, '-an']).splitlines()[1:]:
        f = line.split()
        if len(f) < 4 or f[3] == 'permanent' or not MAC_RE.match(f[1].lower()) or (inside and f[2] not in inside):
            continue
        addr = f[0].split('%')[0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if not ip.is_link_local and not ip.is_multicast:
            res.setdefault(f[1].lower(), set()).add(str(ip))
    return res


def update_devices(st, seen, ts):
    """merge what was seen into the remembered devices -> did any device's addresses change?"""
    devs = st.setdefault('devices', {})
    owner = {ip: mac for mac, ips in seen.items() for ip in ips}
    before = {mac: sorted(d.get('ips', {})) for mac, d in devs.items()}
    for mac, d in devs.items():
        ips = d.setdefault('ips', {})
        for ip in list(ips):
            if ts - ips[ip] > KEEP_IPS or (ip in owner and owner[ip] != mac):
                del ips[ip]
    for mac, ips in seen.items():
        d = devs.setdefault(mac, {'first': int(ts), 'ips': {}})
        d['last'] = int(ts)
        if any('.' in ip for ip in ips):
            # in ARP: really there now (an IPv6 neighbour entry can linger for up to a day after it left)
            d['arp'] = int(ts)
        for ip in ips:
            d['ips'][ip] = int(ts)
    for mac in [m for m, d in devs.items() if not d['ips'] and ts - d.get('last', 0) > 30 * 86400]:
        del devs[mac]
    return {mac: sorted(d.get('ips', {})) for mac, d in devs.items()} != before


def addresses(st, macs):
    res = set()
    for mac in macs:
        res.update(st.get('devices', {}).get(mac, {}).get('ips', {}))
    return sorted(res)


def watch_new(st, cfg, seen, ts):
    """-> the devices that just joined. The first day only learns (devices asleep at the first
    run turn up later), and devices named on the Network Map are known from the start."""
    known = st.setdefault('known', {})
    if not st.get('learned'):
        st['learned'] = int(ts)
        for mac in cfg['names']:
            known.setdefault(mac, int(ts))
    fresh = [mac for mac in sorted(seen) if mac not in known]
    for mac in fresh:
        known[mac] = int(ts)
    if ts - st['learned'] < LEARN:
        return []
    if not cfg['newdevices']:
        return []
    new = st.setdefault('new', [])
    for mac in fresh:
        new.append({'mac': mac, 'ips': sorted(seen[mac]), 't': int(ts)})
    del new[:-NEW_MAX]
    return fresh


# ---------------------------------------------------------------- the pf table
def blocked_macs(cfg, ts):
    macs = set(cfg['quarantine'])
    for p in cfg['profiles']:
        if profile_state(p, ts)[0] != 'on':
            macs.update(p['devices'])
    return macs


def fill_table(st, ips, table=TABLE, key='table', both_ways=False):
    """make a table hold exactly these addresses (again after a reboot); end the open connections
    of the newly added ones, so a game or a video stops too (both_ways: also the ones towards them)"""
    rc, so, _ = sh.pfctl('-t', table, '-T', 'show')
    loaded = {ln.strip().split('/')[0] for ln in so.splitlines() if ln.strip()} if rc == 0 else None
    if loaded != set(ips) and (ips or loaded):
        path = os.path.join(PROFILES_DIR, table + '.txt')
        tm.write_atomic(path, ''.join(ip + '\n' for ip in ips))
        rc, _, se = sh.pfctl('-t', table, '-T', 'replace', '-f', path)
        if rc != 0:
            log('could not fill %s: %s' % (table, se.strip()[:200]))
    old = set(st.get(key, []))
    for ip in ips:
        if ip not in old:
            sh.pfctl('-k', ip)
            if both_ways:
                sh.pfctl('-k', '::/0' if ':' in ip else '0.0.0.0/0', '-k', ip)
    st[key] = list(ips)


def fill_tables(st, cfg, ts):
    """paused / bedtime / quarantined: no Internet; blocked: nothing at all"""
    fill_table(st, addresses(st, blocked_macs(cfg, ts)))
    fill_table(st, addresses(st, cfg['blocked']), BLOCK_TABLE, 'blocked_table', both_ways=True)


def speed_limits(st):
    """who is in the pipes of the speed limits (limits.py); its problems stay its own"""
    try:
        import limits
        limits.tick(sh.config_root(), st)
    except Exception as e:      # noqa: BLE001
        log('speed limits: %s: %s' % (type(e).__name__, e))


def scoped_allows(value):
    """{'dev:<mac>' or 'prof:<uuid>': [domains]} from Privacy's allows for one device or profile"""
    res = {}
    for x in (value or '').lower().split(','):
        m = re.match(r'^(dev:[0-9a-f]{2}(:[0-9a-f]{2}){5}|prof:[0-9a-f-]{36})\|([a-z0-9*_.-]+)$', x.strip())
        if m:
            res.setdefault(m.group(1), []).append(m.group(3))
    return res


def strict_profiles(st, cfg, ts):
    """what the profiles' DNS policies (stricter browsing, blocked services, their own allows) and the
    devices' own policies (allows for one device) are made from: a change means a resync"""
    scoped = cfg.get('allow_for') or {}
    res = {}
    for p in cfg['profiles']:
        allow = sorted(scoped.get('prof:' + p['uuid'], []))
        if (p['strict'] or p['services'] or allow) and p['devices']:
            res[p['uuid']] = {'name': p['name'], 'ips': addresses(st, p['devices']), 'strict': p['strict'],
                              'svc': services_now(p, ts)}
            if allow:
                res[p['uuid']]['allow'] = allow
    for key, doms in scoped.items():
        if key.startswith('dev:'):
            res[key] = {'name': key[4:], 'ips': addresses(st, [key[4:]]), 'strict': False, 'svc': [], 'allow': sorted(doms)}
    return res


def sync_privacy(services=None, strict=None, provider='unbound'):
    """-> True when the DNS policies were brought in line (and applied). With `services` (only
    blocked-services windows moved), Unbound's cache loses just those apps' names, not everything.
    AdGuard Home: a persistent client per profile, Pi-hole and Technitium: a group per profile, made
    from `strict` (privacy.py profiles); "leave-<provider>": take UniSense's out of the one Privacy left."""
    if provider.replace('leave-', '') in ('adguard', 'pihole', 'technitium'):
        args = ['leave', provider[6:]] if provider.startswith('leave-') else ['profiles']
        where = {'adguard': 'AdGuard Home', 'pihole': 'Pi-hole', 'technitium': 'Technitium'}[provider.replace('leave-', '')]
        try:
            r = subprocess.run([PRIVACY_PY] + args, input=json.dumps(strict or {}), capture_output=True, text=True,
                               timeout=120)
            ans = json.loads(r.stdout or '{}')
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            log('could not update the profiles in %s: %s' % (where, e))
            return False
        if not ans.get('ok'):
            log('could not update the profiles in %s: %s' % (where, ans.get('error') or r.stderr.strip()[:300]))
            return False
        if ans.get('conflicts'):
            log('%s: a client of your own already has %s, so the profile does not apply there'
                % (where, ', '.join(ans['conflicts'][:10])))
        if ans.get('needs_app'):
            log('Technitium: profiles need its "Advanced Blocking" app (Apps → App Store): %s not applied yet'
                % ', '.join(ans.get('unsupported', [])[:5]))
        elif ans.get('unsupported'):
            log('%s has no stricter browsing of its own: profile %s gets its blocked services only'
                % (where, ', '.join(ans['unsupported'][:5])))
        if ans.get('app_off'):
            log('Technitium: the Advanced Blocking app is switched off (its "enableBlocking"), so the profiles do nothing there')
        return True
    try:
        r = subprocess.run([PRIVACY_PHP, 'sync', 'apply'] + (['svc:' + ','.join(services)] if services else []),
                           capture_output=True, text=True, timeout=600)
    except (OSError, subprocess.SubprocessError) as e:
        log('could not update the profile DNS policies: %s' % e)
        return False
    if r.returncode != 0:
        log('could not update the profile DNS policies: %s' % ((r.stderr or r.stdout or '').strip()[:300]))
        return False
    return True


# ---------------------------------------------------------------- notifications
def host_names(root):
    try:
        return hostnames.names(root)
    except Exception as e:  # noqa: BLE001  — a name is a nicety: never stop the minute's work for it
        log('host names: %s' % e)
        return {}


def name_of(cfg, mac):
    """the Network Map name you gave it, else the name it has in DHCP (a reservation, or what it sent)"""
    return cfg['names'].get(mac) or cfg.get('hostnames', {}).get(mac) or ''


def ip_labels(st, cfg):
    """{ip: 'Kid tablet (10.10.0.50)'} for the devices seen lately that have a name (others stay their address)"""
    res = {}
    for mac, d in st.get('devices', {}).items():
        name = name_of(cfg, mac)
        for ip in d.get('ips', {}) if name else ():
            res[ip] = '%s (%s)' % (name, ip)
    return res


def device_label(cfg, mac, ips=()):
    name = name_of(cfg, mac)
    ip = next((i for i in ips if ':' not in i), next(iter(ips), ''))
    return '%s (%s)' % (name, ip or mac) if name else '%s%s' % (mac, ' at ' + ip if ip else '')


TITLES = {
    'alerts': 'A device tried to reach a known-bad address',
    'ids': 'Suricata alert',
    'requests': 'New unblock request',
    'devices': 'New device on your network',
    'test': 'UniSense test message',
    'weekly': 'UniSense weekly report',
    'wifi': 'Wi-Fi access point',
    'watch': 'Keep watch',
}


def send_ntfy(cfg, title, body):
    headers = {'Title': title, 'Tags': 'shield', 'User-Agent': 'UniSense-OPNsense'}
    if cfg['ntfy_token']:
        headers['Authorization'] = 'Bearer ' + cfg['ntfy_token']
    if os.path.exists(sh.CURL):
        cmd = [sh.CURL, '-sS', '-f', '--max-time', '20', '--data-binary', '@-']
        for k, v in headers.items():
            cmd += ['-H', '%s: %s' % (k, v)]
        r = subprocess.run(cmd + [cfg['ntfy_url']], input=body.encode(), capture_output=True, timeout=40)
        if r.returncode != 0:
            raise IOError((r.stderr.decode('utf-8', 'replace') or 'could not reach ntfy').strip()[:200])
        return
    import urllib.request
    req = urllib.request.Request(cfg['ntfy_url'], data=body.encode(), headers=headers, method='POST')
    urllib.request.urlopen(req, timeout=20).close()


def send_email(cfg, title, body):
    import smtplib                  # only when there is mail to send: this tool runs every minute
    import ssl
    from email.message import EmailMessage
    from email.utils import formatdate, make_msgid
    s = cfg['smtp']
    msg = EmailMessage()
    msg['Subject'] = '[%s] %s' % (cfg['hostname'], title)
    msg['From'] = s['from'] or s['user']
    msg['To'] = ', '.join(s['to'])
    msg['Date'] = formatdate(localtime=True)
    msg['Message-ID'] = make_msgid('unisense')
    msg.set_content(body + '\n\n-- \nUniSense on %s\n' % cfg['hostname'])
    ctx = ssl.create_default_context()
    for ca in ('/usr/local/etc/ssl/cert.pem', '/etc/ssl/cert.pem'):
        if os.path.exists(ca):
            ctx = ssl.create_default_context(cafile=ca)
            break
    if s['security'] == 'ssl':
        conn = smtplib.SMTP_SSL(s['host'], s['port'], timeout=30, context=ctx)
    else:
        conn = smtplib.SMTP(s['host'], s['port'], timeout=30)
    try:
        if s['security'] == 'starttls':
            conn.starttls(context=ctx)
        if s['user']:
            conn.login(s['user'], s['password'])
        conn.send_message(msg)
    finally:
        try:
            conn.quit()
        except Exception:
            pass


def channels(cfg):
    res = {}
    if cfg['ntfy_url']:
        res['ntfy'] = send_ntfy
    if cfg['smtp']['host'] and cfg['smtp']['to'] and (cfg['smtp']['from'] or cfg['smtp']['user']):
        res['email'] = send_email
    return res


def send(cfg, title, body):
    """-> {channel: 'ok' | error text}"""
    res = {}
    for name, fn in channels(cfg).items():
        try:
            fn(cfg, title, body)
            res[name] = 'ok'
        except Exception as e:   # a channel that fails never stops the other one
            res[name] = str(e)[:200] or e.__class__.__name__
            log('%s: %s' % (name, res[name]))
    return res


def queue(st, kind, lines):
    q = st.setdefault('queue', {}).setdefault(kind, [])
    q.extend(lines)
    del q[:-QUEUE_MAX]


def flush_queue(cfg, ts):
    """send what waits, at most one message per kind per hour. The messages are taken under the
    lock and sent outside it (a slow mail server never holds up the page); what fails on every
    channel goes back in the queue for the next hour."""
    with Locked():
        st = load_state()
        sent = st.setdefault('sent', {})
        due = {}
        for kind, lines in list(st.get('queue', {}).items()):
            if not channels(cfg):
                st['queue'][kind] = []          # nowhere to send it: never keep it
                continue
            if not lines or ts - sent.get(kind, 0) < SOON.get(kind, EVERY):
                continue
            st['queue'][kind] = []
            due[kind] = lines
            sent[kind] = int(ts)
        save_state(st)
    failed = {}
    for kind, lines in due.items():
        title = TITLES.get(kind, 'UniSense')
        if len(lines) > 1:
            title += ' (%d)' % len(lines)
        res = send(cfg, title, '\n'.join(lines))
        if not any(v == 'ok' for v in res.values()):
            failed[kind] = lines
    if failed:
        with Locked():
            st = load_state()
            for kind, lines in failed.items():
                queue(st, kind, lines)
            save_state(st)


def collect_events(st, cfg, new_macs, seen, ts):
    cur = st.setdefault('cursor', {})
    if 'alerts' not in cur:          # the first run: nothing from before
        cur['alerts'] = cur['requests'] = int(ts)
    ev = cfg['events']
    shield_st = sh.load_json(sh.STATE_FILE, {})
    shown = sh.visible_alerts(shield_st) if isinstance(shield_st, dict) else []
    alerts = [a for a in shown if a.get('first', 0) > cur['alerts'] and not a.get('sid')]
    # Suricata's: by when they were read (its log comes in later than the firewall's); not those from before
    ids = [a for a in shown if a.get('sid') and a.get('added', 0) > cur.setdefault('ids', int(ts) - 90) and not a.get('old')]
    if ids:
        cur['ids'] = max(a['added'] for a in ids)
        if ev['alerts']:
            labels = ip_labels(st, cfg)
            queue(st, 'ids', ['%s: %s (%s %s%s). %s' % (
                'The firewall or a device behind it' if a.get('door') else labels.get(a['device'], a['device']), a.get('sig', ''),
                'from' if a.get('dir') == 'in' else 'to', a['remote'], ', %s' % a['org'] if a.get('org') else '',
                'Blocked.' if a.get('stopped') else 'Only reported.') for a in ids])
    if alerts:
        cur['alerts'] = max(a['first'] for a in alerts)
        if ev['alerts']:
            labels = ip_labels(st, cfg)
            queue(st, 'alerts', ['%s tried to reach %s%s, which %s.' % (
                labels.get(a['device'], a['device']), a['remote'], ' (%s)' % a['org'] if a.get('org') else '',
                'is on %s' % a['source'] if a.get('source') else 'is on a threat list') for a in alerts])
    try:
        sh.ingest()
    except Exception as e:
        log('could not read the block page requests: %s' % e)
    reqs = [r for r in tm.load_json(sh.REQUESTS_FILE, []) or []
            if isinstance(r, dict) and r.get('status') == 'pending' and r.get('t', 0) > cur['requests']]
    if reqs:
        cur['requests'] = max(r['t'] for r in reqs)
        if ev['requests']:
            queue(st, 'requests', ['%s asks to open %s: "%s"' % (r['name'], r['site'], r['reason'][:200])
                                   for r in reqs])
    if new_macs and ev['devices']:
        queue(st, 'devices', ['%s joined your network.' % device_label(cfg, m, sorted(seen.get(m, ())))
                              for m in new_macs])


def shield_on():
    """the report is about Shield: none while it is off (no lists, no countries)"""
    try:
        c = sh.settings()
        return bool(c['enabled'] or c['countries'])
    except Exception:
        return False


def weekly_slot(ts, day):
    """the latest report time (the chosen weekday, 08:00 local) at or before ts"""
    lt = time.localtime(ts)
    back = (lt.tm_wday - day) % 7
    slot = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday - back, WEEKLY_HOUR, 0, 0, 0, 0, -1))
    return slot - 7 * 86400 if slot > ts else slot


def weekly(cfg, ts, mode='tick'):
    """the weekly report: due once on the chosen day from 08:00; if every channel fails it is
    tried again the next hour (that day only). Built and sent outside the lock."""
    with Locked():
        st = load_state()
        slot = weekly_slot(ts, cfg['weekly_day'])
        if mode == 'tick':
            if not cfg['events']['weekly'] or not channels(cfg) or not shield_on():
                return None
            if st.get('weekly_sent', 0) >= slot or ts - slot >= 86400 or ts - st.get('weekly_try', 0) < EVERY:
                return None
            if ts - st.get('weekly_at', 0) < 6 * 86400:
                return None              # the day was changed after this week's report: next week then
            st['weekly_try'] = int(ts)
        labels = ip_labels(st, cfg)
        save_state(st)
    body = sh.weekly_report(ts, labels, cfg['hostname'])
    if mode == 'preview':
        return body
    res = send(cfg, TITLES['weekly'], body)
    if any(v == 'ok' for v in res.values()) and mode == 'tick':
        with Locked():
            st = load_state()
            st['weekly_sent'] = int(slot)
            st['weekly_at'] = int(ts)
            save_state(st)
    return res


# ---------------------------------------------------------------- commands
def aside(tool, what):
    """another tool's every-minute work, in a process of its own: an access point or a device that is
    slow or off never holds up a pause or a bedtime"""
    try:
        subprocess.Popen([sys.executable, tool, 'tick'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)
    except OSError as e:
        log('%s: %s' % (what, e))


def tick(cfg=None, ts=None):
    ts = now() if ts is None else ts
    cfg = settings() if cfg is None else cfg
    if cfg.get('aps'):
        aside(ACCESSPOINTS_PY, 'access points')      # the Wi-Fi history, and who stays off the Wi-Fi
    if cfg.get('watched') or os.path.exists(WATCH_FILE):
        aside(WATCH_PY, 'keep watch')
    # Shield's firewall-log reader, every minute (it otherwise runs with the 15-minute list
    # refresh): new blocks and alerts are counted, and notified, within a minute
    try:
        sh.read_log(sh.settings())
    except Exception:
        pass
    with Locked():
        st = load_state()
        seen = neighbours()
        update_devices(st, seen, ts)
        new_macs = watch_new(st, cfg, seen, ts)
        fill_tables(st, cfg, ts)
        speed_limits(st)
        strict = strict_profiles(st, cfg, ts) if cfg['strict_dns'] else {}
        # what Privacy reads for the profiles' policies: the blocked services in force now
        st['svc_active'] = {u: p['svc'] for u, p in strict.items()}
        # recorded only once the policies are in place; a failure is tried again after a while
        old = st.get('strict', {})
        # a new name, stricter browsing switched, or a services window opening or closing: at once
        urgent = {u: (p['name'], p['strict'], p['svc'], p.get('allow', [])) for u, p in strict.items()} != \
            {u: (p.get('name'), p.get('strict', True), p.get('svc', []), p.get('allow', [])) for u, p in old.items()}
        # new addresses alone (IPv6 privacy addresses come and go) wait a few minutes between updates
        resync = strict != old and ts - st.get('strict_failed', 0) >= RETRY and \
            (urgent or ts - st.get('strict_at', 0) >= SETTLE)
        # only services windows moved (same profiles, names, addresses): clear just those apps' names
        svc_only = set(strict) == set(old) and all(
            (p['name'], p['strict'], p['ips'], p.get('allow', [])) ==
            (old[u].get('name'), old[u].get('strict', True), old[u].get('ips'), old[u].get('allow', []))
            for u, p in strict.items())
        moved = sorted({x for u, p in strict.items() for x in set(p['svc']) ^ set(old[u].get('svc', []))}) if svc_only else None
        ext = st.get('ext_profiles') or ('adguard' if st.get('agh_clients') else '')
        agh_left = ext if ext and cfg.get('dns_provider') != ext else ''
        was = st.get('ext_url')
        if agh_left and ((was is not None and was != cfg.get('ext_url', '')) or
                         (was is None and cfg.get('dns_provider') in ('adguard', 'pihole', 'technitium'))):
            # (state from before 1.42 has no address: when the address now belongs to the other one, skip it)
            # the page left it before saving the new address (and AdGuard Home and Pi-hole share that
            # setting): nothing to do here, and the new address is not the server that was left
            st.pop('ext_profiles', None)
            st.pop('agh_clients', None)
            agh_left = ''
        agh_failed = st.get('agh_failed', 0)
        collect_events(st, cfg, new_macs, seen, ts)
        save_state(st)
    flush_queue(cfg, ts)
    try:
        weekly(cfg, ts)
    except Exception as e:      # the report must never stop the minute's work
        log('weekly report: %s' % e)
    prov = cfg.get('dns_provider', 'unbound')
    if resync:
        ok = sync_privacy(moved, strict, prov)
        with Locked():
            st = load_state()
            if ok:
                st['strict'] = strict
                st['strict_at'] = int(ts)
                st.pop('strict_failed', None)
                if prov in ('adguard', 'pihole', 'technitium') and strict:
                    st['ext_profiles'] = prov       # what to take out of it if Privacy moves away
                    st['ext_url'] = cfg.get('ext_url', '')
                    st.pop('agh_clients', None)
            else:
                st['strict_failed'] = int(ts)
            save_state(st)
    elif agh_left and ts - agh_failed >= RETRY:
        # Privacy moved off AdGuard Home or Pi-hole: take UniSense's clients / groups out of it once
        ok = sync_privacy(None, {}, 'leave-' + agh_left)
        with Locked():
            st = load_state()
            if ok:
                st.pop('agh_clients', None)
                st.pop('ext_profiles', None)
                st.pop('ext_url', None)
                st.pop('agh_failed', None)
            else:
                st['agh_failed'] = int(ts)
            save_state(st)
    return 0


def cmd_tables():
    """right after a block or allow: just the tables, at once (no notifications, no DNS policies)"""
    ts = now()
    cfg = settings()
    with Locked():
        st = load_state()
        update_devices(st, neighbours(), ts)
        fill_tables(st, cfg, ts)
        save_state(st)
    return out({'ok': True, 'blocked': addresses(st, cfg['blocked'])})


def cmd_seen(macs):
    """when the given devices were last seen in ARP (the Network Map asks for the ones it forgot)"""
    want = set()
    for m in str(macs or '').split(','):
        m = m.strip().lower().replace('-', ':')
        if MAC_RE.match(m):
            want.add(m)
    devs = load_state().get('devices', {})
    return out({'ok': True, 'seen': {m: int(devs[m].get('arp', 0)) for m in sorted(want) if m in devs}})


def cmd_status():
    cfg = settings()
    st = load_state()
    ts = now()
    profiles = []
    for p in cfg['profiles']:
        state, until = profile_state(p, ts)
        profiles.append({'uuid': p['uuid'], 'state': state, 'until': until, 'ips': addresses(st, p['devices']),
                         'services_now': services_now(p, ts),
                         'services_applied': (st.get('strict', {}).get(p['uuid']) or {}).get('svc', [])})
    devices = {mac: {'ips': sorted(d.get('ips', {})), 'last': d.get('last', 0), 'name': cfg['names'].get(mac, ''),
                     'host': cfg.get('hostnames', {}).get(mac, '')}
               for mac, d in st.get('devices', {}).items()}
    return out({'ok': True, 'now': int(ts), 'profiles': profiles, 'devices': devices,
                'new': st.get('new', []), 'quarantine': cfg['quarantine'], 'blocked': cfg['blocked'], 'learned': bool(st.get('learned')),
                'channels': sorted(channels(cfg))})


def cmd_ack(mac):
    mac = mac.lower()
    if mac != 'all' and not MAC_RE.match(mac):
        return out({'ok': False, 'error': 'not a MAC address'})
    with Locked():
        st = load_state()
        st['new'] = [] if mac == 'all' else [n for n in st.get('new', []) if n['mac'] != mac]
        save_state(st)
    return out({'ok': True})


def cmd_report(send_now=False):
    """the weekly report: a preview, or sent now (the scheduled one still goes out on its day)"""
    cfg = settings()
    if not send_now:
        return out({'ok': True, 'title': TITLES['weekly'], 'body': weekly(cfg, now(), 'preview')})
    if not channels(cfg):
        return out({'ok': False, 'error': 'Set up ntfy or email first, then save.'})
    res = weekly(cfg, now(), 'send')
    return out({'ok': all(v == 'ok' for v in res.values()), 'results': res})


def cmd_test():
    cfg = settings()
    if not channels(cfg):
        return out({'ok': False, 'error': 'Set up ntfy or email first, then save.'})
    res = send(cfg, TITLES['test'], 'Notifications from %s work.' % cfg['hostname'])
    return out({'ok': all(v == 'ok' for v in res.values()), 'results': res})


def main(argv):
    cmd = argv[1] if len(argv) > 1 else 'status'
    if cmd == 'tick':
        try:                            # keep the query log's Why? index in step with Unbound's blocklist
            import privacy
            privacy.refresh_index(only_if_used=True)
        except Exception:  # noqa: BLE001
            pass
        return tick()
    if cmd == 'status':
        return cmd_status()
    if cmd == 'seen':
        return cmd_seen(sys.argv[2] if len(sys.argv) > 2 else '')
    if cmd == 'tables':
        return cmd_tables()
    if cmd == 'ack':
        return cmd_ack(argv[2] if len(argv) > 2 else '')
    if cmd == 'test':
        return cmd_test()
    if cmd == 'report':
        return cmd_report(len(argv) > 2 and argv[2] == 'send')
    sys.stderr.write(__doc__)
    return 2


if __name__ == '__main__':
    try:  # dev logs: records this run when turned on (see devlog.py)
        import devlog
        devlog.watch('profiles')
    except Exception:  # noqa: BLE001
        pass
    sys.exit(main(sys.argv))
