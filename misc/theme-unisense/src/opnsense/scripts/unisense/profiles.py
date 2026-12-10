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
import smtplib
import ssl
import subprocess
import sys
import time
import urllib.request
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import trafficmap as tm  # noqa: E402
import shield as sh  # noqa: E402

PROFILES_DIR = os.environ.get('UNISENSE_PROFILES_DIR', os.path.join(tm.DB_DIR, 'profiles'))
STATE_FILE = os.path.join(PROFILES_DIR, 'state.json')
ARP = os.environ.get('UNISENSE_ARP', '/usr/sbin/arp')
NDP = os.environ.get('UNISENSE_NDP', '/usr/sbin/ndp')
PRIVACY_PHP = os.environ.get('UNISENSE_PRIVACY_PHP', '/usr/local/opnsense/scripts/unisense/setup_privacy.php')
TABLE = 'unisense_paused'
BLOCK_TABLE = 'unisense_blocked'
MAC_RE = re.compile(r'^([0-9a-f]{2}:){5}[0-9a-f]{2}$')
KEEP_IPS = 24 * 3600         # an address stays with its device this long after it was last seen
NEW_MAX = 50                 # new devices listed at most
QUEUE_MAX = 20               # lines waiting for the next message, per kind
EVERY = 3600                 # at most one message per kind per hour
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


def load_state():
    st = tm.load_json(STATE_FILE, {})
    return st if isinstance(st, dict) else {}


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
            'strict': t(p, 'strict') == '1', 'bedtime': t(p, 'bedtime') == '1',
            'wd': (hhmm(t(p, 'wd_from'), 21 * 60), hhmm(t(p, 'wd_to'), 6 * 60 + 30)),
            'we': (hhmm(t(p, 'we_from'), 22 * 60 + 30), hhmm(t(p, 'we_to'), 8 * 60)),
            'paused_until': paused,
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
        'newdevices': t(node, 'newdevices', '1') != '0',
        'ntfy_url': t(node, 'ntfy_url'), 'ntfy_token': t(node, 'ntfy_token'),
        'smtp': {'host': t(node, 'smtp_host'), 'port': int(t(node, 'smtp_port', '587') or 587),
                 'security': t(node, 'smtp_security', 'starttls'), 'user': t(node, 'smtp_user'),
                 'password': t(node, 'smtp_pass'), 'from': t(node, 'smtp_from'),
                 'to': [a for a in t(node, 'smtp_to').split(',') if a]},
        'events': {'alerts': t(node, 'ev_alerts', '1') != '0', 'requests': t(node, 'ev_requests', '1') != '0',
                   'devices': t(node, 'ev_devices', '1') != '0'},
        'names': names,
        'strict_dns': sh.text(pv, 'provider') == 'unbound',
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


def strict_profiles(st, cfg):
    """what the stricter-browsing DNS policies are made from: a change means a resync"""
    return {p['uuid']: {'name': p['name'], 'ips': addresses(st, p['devices'])}
            for p in cfg['profiles'] if p['strict'] and p['devices']}


def sync_privacy():
    """-> True when the DNS policies were brought in line (and applied)"""
    try:
        r = subprocess.run([PRIVACY_PHP, 'sync', 'apply'], capture_output=True, text=True, timeout=600)
    except (OSError, subprocess.SubprocessError) as e:
        log('could not update the profile DNS policies: %s' % e)
        return False
    if r.returncode != 0:
        log('could not update the profile DNS policies: %s' % ((r.stderr or r.stdout or '').strip()[:300]))
        return False
    return True


# ---------------------------------------------------------------- notifications
def device_label(cfg, mac, ips=()):
    name = cfg['names'].get(mac)
    ip = next((i for i in ips if ':' not in i), next(iter(ips), ''))
    return '%s (%s)' % (name, ip or mac) if name else '%s%s' % (mac, ' at ' + ip if ip else '')


TITLES = {
    'alerts': 'A device tried to reach a known-bad address',
    'requests': 'New unblock request',
    'devices': 'New device on your network',
    'test': 'UniSense test message',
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
    req = urllib.request.Request(cfg['ntfy_url'], data=body.encode(), headers=headers, method='POST')
    urllib.request.urlopen(req, timeout=20).close()


def send_email(cfg, title, body):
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
            if not lines or ts - sent.get(kind, 0) < EVERY:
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
    shield_st = tm.load_json(sh.STATE_FILE, {})
    alerts = [a for a in sh.visible_alerts(shield_st) if a.get('first', 0) > cur['alerts']] \
        if isinstance(shield_st, dict) else []
    if alerts:
        cur['alerts'] = max(a['first'] for a in alerts)
        if ev['alerts']:
            queue(st, 'alerts', ['%s tried to reach %s%s, which is on a threat list.' % (
                a['device'], a['remote'], ' (%s)' % a['org'] if a.get('org') else '') for a in alerts])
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


# ---------------------------------------------------------------- commands
def tick(cfg=None, ts=None):
    ts = now() if ts is None else ts
    cfg = settings() if cfg is None else cfg
    with Locked():
        st = load_state()
        seen = neighbours()
        update_devices(st, seen, ts)
        new_macs = watch_new(st, cfg, seen, ts)
        fill_tables(st, cfg, ts)
        strict = strict_profiles(st, cfg) if cfg['strict_dns'] else {}
        # recorded only once the policies are in place; a failure is tried again after a while
        old = st.get('strict', {})
        renamed = {u: p['name'] for u, p in strict.items()} != {u: p.get('name') for u, p in old.items()}
        # new addresses alone (IPv6 privacy addresses come and go) wait a few minutes between updates
        resync = strict != old and ts - st.get('strict_failed', 0) >= RETRY and \
            (renamed or ts - st.get('strict_at', 0) >= SETTLE)
        collect_events(st, cfg, new_macs, seen, ts)
        save_state(st)
    flush_queue(cfg, ts)
    if resync:
        ok = sync_privacy()
        with Locked():
            st = load_state()
            if ok:
                st['strict'] = strict
                st['strict_at'] = int(ts)
                st.pop('strict_failed', None)
            else:
                st['strict_failed'] = int(ts)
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


def cmd_status():
    cfg = settings()
    st = load_state()
    ts = now()
    profiles = []
    for p in cfg['profiles']:
        state, until = profile_state(p, ts)
        profiles.append({'uuid': p['uuid'], 'state': state, 'until': until, 'ips': addresses(st, p['devices'])})
    devices = {mac: {'ips': sorted(d.get('ips', {})), 'last': d.get('last', 0), 'name': cfg['names'].get(mac, '')}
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


def cmd_test():
    cfg = settings()
    if not channels(cfg):
        return out({'ok': False, 'error': 'Set up ntfy or email first, then save.'})
    res = send(cfg, TITLES['test'], 'Notifications from %s work.' % cfg['hostname'])
    return out({'ok': all(v == 'ok' for v in res.values()), 'results': res})


def main(argv):
    cmd = argv[1] if len(argv) > 1 else 'status'
    if cmd == 'tick':
        return tick()
    if cmd == 'status':
        return cmd_status()
    if cmd == 'tables':
        return cmd_tables()
    if cmd == 'ack':
        return cmd_ack(argv[2] if len(argv) > 2 else '')
    if cmd == 'test':
        return cmd_test()
    sys.stderr.write(__doc__)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
