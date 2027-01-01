#!/usr/local/bin/python3
"""
    UniSense Network Map: the firewall's own network ports (configd: "unisense networkmap ports")

    ports.py                JSON: {"ports": [...], "macs": {mac: port}}
    ports.py history [days] JSON: what each port did: link, speed, data and errors (1 to 7 days)
    ports.py keep on|off    keep that history, or stop and delete it

    ports  every physical Ethernet port, in natural order (igc0, igc1, ... igc10),
           with its MAC, whether a cable is plugged in, its speed and the logical
           interfaces that run over it (itself, VLANs, bridges, laggs, PPPoE)
    macs   who is behind which port, learned from the bridges' address tables
           (ifconfig bridgeN addr); a hint only: entries age out after a while

    The history is written by the every-minute job (internet.py sample calls sample() here). A minute
    costs one ifconfig and a look at the new lines of the system log, where the kernel writes every
    link change with its time; the store is written when a link changed, else every ten minutes.

    PPPoE has no parent in ifconfig, so its port comes from the configuration
    (<ppps><ppp><if>pppoe0</if><ports>igc0</ports>).

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import fcntl
import glob
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from datetime import datetime

CONFIG = '/conf/config.xml'
STORE = os.path.join(os.environ.get('UNISENSE_DB', '/var/db/unisense'), 'ports.json')
LOG_DIR = os.environ.get('UNISENSE_SYSTEM_LOG_DIR', '/var/log/system')
IFCONFIG = os.environ.get('UNISENSE_IFCONFIG', '/sbin/ifconfig')
NETSTAT = os.environ.get('UNISENSE_NETSTAT', '/usr/bin/netstat')
DAY, STEP, HOUR = 86400, 600, 3600
KEEP = 7 * DAY
EVENTS_MAX = 2000               # a port that flaps all the time must not fill the disk
LOG_MAX = 8 << 20               # of one day's system log, its end
LINK = re.compile(r'^(?:<\d+>\d? ?)?(\d{4}-\d\d-\d\dT\S+) .*?\b([a-z][a-z0-9_]*\d): link state changed to (UP|DOWN)\b')
VIRTUAL = re.compile(r'^(lo|enc|pflog|pfsync|bridge|vlan|qinq|lagg|gif|gre|tun|tap|ovpn|wg|pppoe|pptp|l2tp|ppp|'
                     r'vxlan|ipsec|wlan|carp|stf|faith|epair|ng|ue)\d*', re.I)
MAC = re.compile(r'^[0-9a-f]{2}(:[0-9a-f]{2}){5}$')


def natural(name):
    return [int(p) if p.isdigit() else p for p in re.split(r'(\d+)', name)]


def run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return ''


def parse_ifconfig(text):
    """ifconfig -a output -> {name: {ether, media, status, members, vlan_parent, laggports}}"""
    ifs = {}
    cur = None
    for line in text.splitlines():
        if line and not line[0].isspace() and ':' in line and 'flags=' in line:
            cur = {'name': line.split(':', 1)[0], 'ether': '', 'media': '', 'status': '',
                   'members': [], 'parent': '', 'laggports': []}
            ifs[cur['name']] = cur
            continue
        if cur is None:
            continue
        s = line.strip()
        if s.startswith('ether ') or s.startswith('hwaddr '):
            if not cur['ether'] or s.startswith('hwaddr '):
                cur['ether'] = s.split()[1].lower()
        elif s.startswith('media:'):
            cur['media'] = s[6:].strip()
        elif s.startswith('status:'):
            cur['status'] = s[7:].strip()
        elif s.startswith('member:'):
            cur['members'].append(s.split()[1])
        elif s.startswith('laggport:'):
            cur['laggports'].append(s.split()[1])
        else:
            m = re.search(r'parent interface:\s*(\S+)', s)
            if m:
                cur['parent'] = m.group(1)
    return ifs


def ppp_ports(path=CONFIG):
    """PPPoE/PPTP/L2TP interface -> the ports it dials over (from the configuration)"""
    out = {}
    try:
        tree = ET.parse(path)
    except (OSError, ET.ParseError):
        return out
    for ppp in tree.getroot().iter('ppp'):
        dev = (ppp.findtext('if') or '').strip()
        ports = [p for p in (ppp.findtext('ports') or '').split(',') if p.strip()]
        if dev and ports:
            out[dev] = [p.strip() for p in ports]
    return out


def parse_addr(text, own):
    """ifconfig bridgeN addr: '<mac> Vlan1 <member> <expire> flags=0<>' -> {mac: member}"""
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and MAC.match(parts[0].lower()):
            mac = parts[0].lower()
            if mac not in own:
                out[mac] = parts[2]
    return out


def physical_ports(ifs):
    return sorted([n for n, i in ifs.items() if not VIRTUAL.match(n) and i['ether'] and 'ethernet' in i['media'].lower()], key=natural)


def speed_of(i):
    m = re.search(r'\((\S+)', i['media'])
    return m.group(1) if m else ''


def build(ifs, ppps, addr_tables):
    physical = physical_ports(ifs)
    pset = set(physical)

    def roots(name, seen=None):
        """the physical ports under a logical interface"""
        seen = seen or set()
        if name in seen:
            return []
        seen.add(name)
        if name in pset:
            return [name]
        i = ifs.get(name, {})
        found = []
        for sub in ([i.get('parent')] if i.get('parent') else []) + i.get('members', []) + i.get('laggports', []) + ppps.get(name, []):
            found += roots(sub, seen)
        return found

    carries = {p: [p] for p in physical}
    for name in sorted(set(ifs) | set(ppps), key=natural):
        if name in pset:
            continue
        for p in roots(name):
            if name not in carries[p]:
                carries[p].append(name)

    own = {i['ether'] for i in ifs.values() if i['ether']}
    macs = {}
    for bridge, text in addr_tables.items():
        for mac, member in parse_addr(text, own).items():
            r = roots(member)
            if r:
                macs[mac] = r[0]

    ports = []
    for p in physical:
        i = ifs[p]
        ports.append({'name': p, 'mac': i['ether'], 'up': i['status'] == 'active',
                      'speed': speed_of(i), 'carries': carries[p]})
    return {'ports': ports, 'macs': macs}


# ---------------------------------------------------------------- history
def num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def load():
    """the store; a damaged part is left out, never tripped over every minute"""
    try:
        with open(STORE) as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    d = d if isinstance(d, dict) else {}
    last = d.get('last') if isinstance(d.get('last'), dict) else {}
    rows = d.get('rows') if isinstance(d.get('rows'), dict) else {}
    ev = d.get('ev') if isinstance(d.get('ev'), list) else []
    return {'off': d.get('off') is True, 'since': num(d.get('since')) or 0, 'flush': num(d.get('flush')) or 0,
            'log': [str(x) for x in d['log'][:1]] + [int(num(d['log'][1]) or 0)] if isinstance(d.get('log'), list) and len(d['log']) == 2 else ['', 0],
            'last': {p: x for p, x in last.items() if isinstance(x, dict)},
            'rows': {p: [x for x in v if isinstance(x, list) and len(x) == 5 and all(num(n) is not None for n in x)] for p, v in rows.items() if isinstance(v, list)},
            'ev': [x for x in ev if isinstance(x, list) and len(x) == 4 and num(x[0])]}


def save(d):
    os.makedirs(os.path.dirname(STORE), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(STORE), prefix='.ports.')
    with os.fdopen(fd, 'w') as f:
        json.dump(d, f, separators=(',', ':'))
    os.chmod(tmp, 0o644)
    os.replace(tmp, STORE)


def parse_counters(text):
    """netstat -ibn: {interface: (bytes in, bytes out, errors)}; read from the right, like internet.py"""
    lines = [x for x in text.splitlines() if x.strip()]
    if not lines:
        return {}
    head = lines[0].split()
    try:
        col = [len(head) - head.index(k) for k in ('Ibytes', 'Obytes', 'Ierrs', 'Oerrs')]
    except ValueError:
        return {}
    out = {}
    for line in lines[1:]:
        p = line.split()
        if len(p) > 2 and p[2].startswith('<Link'):
            try:
                v = [int(p[-c]) for c in col]
            except (ValueError, IndexError):
                continue
            out[p[0].rstrip('*')] = (v[0], v[1], v[2] + v[3])
    return out


def parse_links(lines, names):
    """the kernel's own words: [[time, port, 'up'|'down', '']]"""
    out = []
    for line in lines:
        if 'link state changed' not in line:
            continue
        m = LINK.match(line)
        if m and m.group(2) in names:
            try:
                out.append([int(datetime.fromisoformat(m.group(1).replace('Z', '+00:00')).timestamp()), m.group(2), m.group(3).lower(), ''])
            except ValueError:
                continue
    return out


def log_days():
    return sorted(glob.glob(os.path.join(LOG_DIR, 'system_[0-9]*.log')))


def read_log(path, pos):
    """(whole new lines since pos, where the next look starts)"""
    try:
        size = os.path.getsize(path)
        pos = pos if 0 <= pos <= size else 0
        with open(path, 'rb') as f:
            f.seek(max(pos, size - LOG_MAX))
            data = f.read(LOG_MAX)
    except OSError:
        return [], pos
    end = data.rfind(b'\n') + 1
    start = max(pos, size - LOG_MAX)
    return data[:end].decode('utf-8', 'replace').splitlines(), start + end


def new_links(d, names, now):
    """link changes logged since the last look; the first look goes through the week that is still there"""
    days = log_days()
    if not days:
        return []
    path, pos = d['log']
    if path in days:
        todo = [(p, pos if p == path else 0) for p in days[days.index(path):]]
    else:
        todo = [(p, 0) for p in days[-7:]]
    out = []
    for p, at in todo:
        lines, end = read_log(p, at)
        out += parse_links(lines, names)
        d['log'] = [p, end]
    return [e for e in out if now - KEEP < e[0] <= now + 60]


def add_events(d, found, seen, now):
    """what the log tells, then what only the look at the ports tells; True when something is new"""
    state = {p: x.get('up') for p, x in d['last'].items()}
    for e in d['ev']:
        if e[2] in ('up', 'down'):
            state[e[1]] = e[2] == 'up'
    have = {(e[0], e[1], e[2]) for e in d['ev']}
    new = [e for e in found if (e[0], e[1], e[2]) not in have]
    for e in new:
        state[e[1]] = e[2] == 'up'
    for p, x in seen.items():
        was = d['last'].get(p)
        if was is not None and state.get(p) is not None and state[p] != x['up']:
            new.append([int(now), p, 'up' if x['up'] else 'down', ''])
        if was and x['up'] and x['speed'] and was.get('speed') and was['speed'] != x['speed']:
            new.append([int(now), p, 'speed', was['speed'] + '>' + x['speed']])
    if new:
        d['ev'] = sorted(d['ev'] + new, key=lambda e: e[0])[-EVENTS_MAX:]
    return bool(new)


def thin(rows, now):
    """ten-minute steps for a day, hours before that: [end, in, out, errors, seconds]"""
    out = []
    for r in rows:
        if r[0] <= now - KEEP:
            continue
        if out and r[0] < now - DAY - HOUR and out[-1][0] // HOUR == r[0] // HOUR:
            a = out[-1]
            out[-1] = [r[0], a[1] + r[1], a[2] + r[2], a[3] + r[3], a[4] + r[4]]
        else:
            out.append(r)
    return out


def grown(a, b):
    return a - b if a >= b else a


class Lock:
    """a minute's look and the switch never write over each other"""
    def __enter__(self):
        os.makedirs(os.path.dirname(STORE), exist_ok=True)
        self.f = open(os.path.join(os.path.dirname(STORE), '.ports.lock'), 'w')
        fcntl.flock(self.f, fcntl.LOCK_EX)

    def __exit__(self, *a):
        self.f.close()


def sample(now=None):
    """once a minute, from internet.py"""
    with Lock():
        look(now)


def look(now):
    now = time.time() if now is None else now
    d = load()
    if d['off']:
        return
    ifs = parse_ifconfig(run([IFCONFIG, '-a']))
    seen = {p: {'up': ifs[p]['status'] == 'active', 'speed': speed_of(ifs[p]) if ifs[p]['status'] == 'active' else ''} for p in physical_ports(ifs)}
    if not seen:
        return
    changed = add_events(d, new_links(d, set(seen), now), seen, now)
    due = now - d['flush'] >= STEP - 20 or now < d['flush']
    if not changed and not due:
        return
    if due:
        cnt = parse_counters(run([NETSTAT, '-ibn']))
        for p in seen:
            c, was = cnt.get(p), d['last'].get(p, {}).get('c')
            if c and isinstance(was, list) and len(was) == 3 and 0 < now - d['flush'] <= 3 * STEP:
                d['rows'].setdefault(p, []).append([int(now)] + [grown(c[i], was[i]) for i in range(3)] + [int(now - d['flush'])])
            seen[p]['c'] = list(c) if c else None
            d['rows'][p] = thin(d['rows'].get(p, []), now)
        d['flush'] = int(now)
        d['ev'] = [e for e in d['ev'] if e[0] > now - KEEP]
    for p, x in seen.items():
        was = d['last'].get(p, {})
        d['last'][p] = {'up': x['up'], 'speed': x['speed'] or was.get('speed', ''), 'c': x.get('c', was.get('c'))}
    d['since'] = d['since'] or int(min([now] + [e[0] for e in d['ev']]))
    save(d)


def history(days, now=None):
    now = int(time.time() if now is None else now)
    d = load()
    start = now - days * DAY
    out = {}
    for p in sorted(d['last'], key=natural):
        rows = [r for r in d['rows'].get(p, []) if r[0] > start]
        ev = [e for e in d['ev'] if e[1] == p]
        before = [e for e in ev if e[0] <= start and e[2] != 'speed']
        ev = [[e[0], e[2], e[3]] for e in ev if e[0] > start]
        flips = [e for e in ev if e[1] != 'speed']
        # the state at the start: the last change before it, else the opposite of the first change after it
        up = before[-1][2] == 'up' if before else flips[0][1] == 'down' if flips else bool(d['last'][p].get('up'))
        out[p] = {'up': bool(d['last'][p].get('up')), 'speed': str(d['last'][p].get('speed') or ''), 'first': up, 'rows': rows, 'ev': ev[-400:], 'more': max(0, len(ev) - 400)}
    return {'ok': True, 'on': not d['off'], 'now': now, 'days': days, 'since': int(d['since']), 'ports': out}


def keep(on):
    with Lock():
        if on:
            d = load()
            d['off'] = False
            save(d)
        else:
            save({'off': True})
    return {'ok': True, 'on': on}


def main():
    ifs = parse_ifconfig(run(['/sbin/ifconfig', '-a']))
    tables = {n: run(['/sbin/ifconfig', n, 'addr']) for n in ifs if n.startswith('bridge')}
    json.dump(build(ifs, ppp_ports(), tables), sys.stdout)


if __name__ == '__main__':
    try:  # dev logs: records this run when turned on (see devlog.py)
        import devlog
        devlog.watch('ports')
    except Exception:  # noqa: BLE001
        pass
    args = sys.argv[1:]
    if not args:
        main()
    elif args[0] == 'history':
        json.dump(history(max(1, min(7, int(args[1]) if len(args) > 1 and args[1].isdigit() else 1))), sys.stdout, separators=(',', ':'))
    elif args[0] == 'keep' and args[1:] in (['on'], ['off']):
        json.dump(keep(args[1] == 'on'), sys.stdout)
    else:
        print('usage: ports.py [history [days] | keep on|off]', file=sys.stderr)
        sys.exit(2)
