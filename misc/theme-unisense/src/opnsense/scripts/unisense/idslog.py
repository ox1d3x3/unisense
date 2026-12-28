"""UniSense: Suricata's alerts for Shield (used by shield.py; OPNsense's Intrusion Detection writes the log).

Reads /var/log/suricata/eve.json from where the last run stopped. What becomes an alert ("mine"): a sign
that one of your devices is infected or attacks another one, and what got in through a port forward. It goes by
the kind of danger a rule reports, not by its priority: "corporate privacy violation" (games, torrents, a chat
program) is priority 1 too. The rest, and scans of the firewall itself, are counted only; "all" takes everything.
One alert per device and rule: a rule that fires for a thousand addresses is one line.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import datetime
import ipaddress
import json
import os
import re
import subprocess
import time

import trafficmap as tm

EVE = os.environ.get('UNISENSE_EVE', '/var/log/suricata/eve.json')
LEVELS = ('mine', 'all', 'off')
READ_MAX = 32 * 1024 * 1024         # bytes a run
FIRST_READ = 4 * 1024 * 1024        # the first run: the log's end …
FIRST_AGE = 86400                   # … and the last day of it, without a message
PARSE_MAX = 4000                    # alerts looked into per run (a flood: the rest is counted)
KEEP = 50                           # in the alert list, beside Shield's own
EVENTS = 20                         # in "what happened", of its 60
REMOTES = 20                        # addresses remembered per alert, to count them
DAYS = 8
# the classes that mean harm, as classification.config describes them (eve.json has the description)
INSIDE = {'a network trojan was detected', 'malware command and control activity detected', 'domain observed used for c2 detected',
          'successful credential theft detected', 'targeted malicious activity was detected', 'successful administrator privilege gain',
          'successful user privilege gain', 'crypto currency mining activity detected', 'information leak', 'large scale information leak'}
TRYING = INSIDE | {'exploit kit activity detected', 'executable code was detected', 'attempted administrator privilege gain',
                   'attempted user privilege gain', 'web application attack', 'possible social engineering attempted'}
SCANS = re.compile(r'^(ET|ETPRO|GPL) SCAN\b')        # a device here that scans others
MARK = re.compile(rb'"event_type"\s*:\s*"alert"')


def num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else 0


def settings(root, get, node):
    """root: config.xml; get(node, path, default): shield.text; node: Shield's own settings"""
    ids = root.find('OPNsense/IDS/general') if root is not None else None
    level = get(node, 'ids', 'mine')
    return {'on': get(ids, 'enabled') == '1',
            'ips': get(ids, 'mode') in ('netmap', 'divert') or get(ids, 'ips') == '1',
            'ifs': [i for i in get(ids, 'interfaces').split(',') if i],
            'level': level if level in LEVELS else 'mine',
            'mute': {int(s) for s in get(node, 'ids_mute').split(',') if s.isdigit()}}


def split(ip):
    try:
        return ipaddress.ip_address(ip)
    except ValueError:
        return None


class Net:
    """whose address is it: the firewall's, a device's here, or the Internet's"""

    def __init__(self):
        self.own = tm.local_addresses()
        self.six = {ipaddress.ip_network((a, 64), strict=False) for a in self.own
                    if ':' in a and split(a) is not None and split(a).is_global}
        self.inner = None

    def ours(self, ip):
        a = split(ip)
        return ip in self.own or a is None or not a.is_global or a.is_multicast or (a.version == 6 and any(a in n for n in self.six))

    def behind(self, proto, here, there):
        """on WAN every device has the firewall's address: pf still knows which one it was"""
        if self.inner is None:
            self.inner = {}
            try:
                lines = tm.read_states().split('\n')
            except (OSError, subprocess.SubprocessError):
                lines = []
            for line in lines:
                p = line.split()
                if line[:1] in ('', ' ', '\t') or len(p) < 7 or not p[3].startswith('(') or p[-3] not in ('->', '<-'):
                    continue
                left, paren = p[2], p[3][1:-1]
                seen, real = (left, paren) if p[-3] == '->' else (paren, left)
                self.inner[(p[1], seen, p[-2])] = tm.split_addr(real)[0]
        return self.inner.get((proto, here, there), '')


def when(rec):
    try:
        return datetime.datetime.fromisoformat(re.sub(r'([+-]\d\d)(\d\d)$', r'\1:\2', str(rec.get('timestamp')))).timestamp()
    except ValueError:
        return 0


def ends(ip, port):
    return '%s[%s]' % (ip, port) if ':' in ip else '%s:%s' % (ip, port)


def understand(rec, net):
    """an eve.json alert -> {dir, device, remote, …}, or None when it isn't one"""
    al = rec.get('alert')
    if not isinstance(al, dict) or not num(al.get('signature_id')) or split(str(rec.get('src_ip'))) is None or split(str(rec.get('dest_ip'))) is None:
        return None
    src, sport, dst, dport = str(rec['src_ip']), rec.get('src_port'), str(rec['dest_ip']), rec.get('dest_port')
    flow = rec.get('flow') if isinstance(rec.get('flow'), dict) else {}
    # the packet that matched may be the answer: what counts is who opened the connection
    if (flow.get('src_ip') == dst and flow.get('dest_ip') == src and src != dst and flow.get('src_port') == dport) or \
            ('src_ip' not in flow and rec.get('direction') == 'to_client'):
        src, sport, dst, dport = dst, dport, src, sport
    proto = str(rec.get('proto') or '').lower()
    a, b = net.ours(src), net.ours(dst)
    if not a and not b:
        return None
    way = 'lan' if a and b else 'out' if a else 'in'
    device, remote = (dst, src) if way == 'in' else (src, dst)
    door = False
    if device in net.own and way != 'lan':
        here, there = (ends(dst, dport), ends(src, sport)) if way == 'in' else (ends(src, sport), ends(dst, dport))
        real = net.behind(proto, here, there)
        device, door = real or device, not real
    verdict = rec.get('verdict') if isinstance(rec.get('verdict'), dict) else {}
    return {'ts': int(when(rec)), 'dir': way, 'door': door, 'device': device, 'remote': remote,
            'port': str(num(dport) or ''), 'proto': proto, 'sid': int(al['signature_id']),
            'sig': re.sub(r'[\x00-\x1f\x7f]', '', str(al.get('signature') or 'Rule %d' % al['signature_id']))[:160],
            'cat': str(al.get('category') or '')[:80], 'sev': int(num(al.get('severity')) or 3),
            'stopped': al.get('action') == 'blocked' or verdict.get('action') == 'drop'}


def wanted(h, level):
    if level == 'all':
        return True
    kind = h['cat'].lower()
    if h['dir'] == 'in':                # attempts never end; what counts is one that worked
        return not h['door'] and kind in INSIDE and not h['stopped']
    return kind in TRYING or bool(SCANS.match(h['sig']))


def new_lines(pos):
    """the alert lines written since pos ({'ino', 'pos'}); pos moves on. -> ([lines], first run)"""
    try:
        cur = os.stat(EVE)
    except OSError:
        return [], False
    first = not num(pos.get('ino'))
    todo = []
    if first:
        todo.append((EVE, max(0, cur.st_size - FIRST_READ)))
    elif cur.st_ino != pos['ino']:                      # rotated: the rest of the old one first
        try:
            if os.stat(EVE + '.0').st_ino == pos['ino']:
                todo.append((EVE + '.0', num(pos.get('pos'))))
        except OSError:
            pass
        todo.append((EVE, 0))
    else:
        todo.append((EVE, num(pos.get('pos')) if num(pos.get('pos')) <= cur.st_size else 0))
    lines, budget = [], READ_MAX
    for path, off in todo:
        with open(path, 'rb') as f:
            here = os.fstat(f.fileno())
            if here.st_size - off > 4 * READ_MAX:       # hopelessly behind: go on near the end
                off = here.st_size - READ_MAX
            f.seek(off)
            chunk = f.read(budget)
        cut = chunk.rfind(b'\n') + 1
        lines += [x for x in chunk[:cut].split(b'\n') if MARK.search(x)]
        pos['ino'], pos['pos'] = here.st_ino, off + cut
        budget -= cut
        if off + len(chunk) < here.st_size or budget <= 0:
            break
    return lines, first


def key(a):
    """an alert's name in "dismissed": Suricata's go by device and rule"""
    return a['device'] + '|' + ('s%d' % a['sid'] if a.get('sid') else a['remote'])


def collect(st, cfg, now, add_event):
    """into Shield's state: new alerts, and how many there were a day"""
    c = cfg['ids']
    alerts = st.setdefault('alerts', [])
    if c['level'] == 'off':
        if st.pop('ids', None) is not None:
            alerts[:] = [a for a in alerts if not a.get('sid')]
        return 0
    hushed = [a for a in alerts if a.get('sid') and a['sid'] in c['mute']]
    if hushed:
        s = st.setdefault('ids', {})
        if not isinstance(s.get('names'), dict):
            s['names'] = {}
        s['names'].update({str(a['sid']): str(a.get('sig') or '') for a in hushed})
        alerts[:] = [a for a in alerts if a not in hushed]
    if not c['on']:
        return 0
    s = st.setdefault('ids', {})
    lines, first = new_lines(s)
    if not lines:
        return 0
    net, look = Net(), tm.Lookup()
    days = s['days'] if isinstance(s.get('days'), dict) else {}
    s['days'] = days
    names = s['names'] if isinstance(s.get('names'), dict) else {}
    today = time.strftime('%Y-%m-%d', time.localtime(now))
    shown = 0
    if len(lines) > PARSE_MAX:
        days.setdefault(today, [0, 0])[1] += len(lines) - PARSE_MAX
        lines = lines[-PARSE_MAX:]
    for raw in lines:
        try:
            rec = json.loads(raw)
            h = understand(rec, net) if isinstance(rec, dict) else None
        except (ValueError, TypeError, RecursionError):
            continue
        if h is None:
            continue
        h['ts'] = min(h['ts'], int(now)) or int(now)
        if first and h['ts'] < now - FIRST_AGE:
            continue
        s['last'] = max(num(s.get('last')), h['ts'])
        day = days.setdefault(time.strftime('%Y-%m-%d', time.localtime(h['ts'])), [0, 0])
        ok = h['sid'] not in c['mute'] and wanted(h, c['level'])
        day[0 if ok else 1] += 1
        if h['sid'] in c['mute']:
            names[str(h['sid'])] = h['sig']
        if not ok:
            continue
        shown += 1
        a = next((x for x in alerts if x.get('sid') == h['sid'] and x['device'] == h['device']), None)
        if a is None:
            a = {'device': h['device'], 'remote': h['remote'], 'port': h['port'], 'proto': h['proto'], 'first': h['ts'],
                 'last': 0, 'count': 0, 'cc': '', 'org': '', 'lists': [], 'source': 'Suricata', 'sid': h['sid'],
                 'added': int(now), 'others': []}
            if first:
                a['old'] = True
            alerts.append(a)
        elif not isinstance(a.get('others'), list):
            a['others'] = []
        if h['remote'] != a['remote'] and h['remote'] not in a['others']:
            a['others'] = ([a['remote']] + a['others'])[:REMOTES]
        a['count'] += 1
        a['first'], a['last'] = min(a['first'], h['ts']), max(a['last'], h['ts'])
        a.update({k: h[k] for k in ('remote', 'port', 'proto', 'sig', 'cat', 'sev', 'dir', 'door', 'stopped')})
        a['others'] = [x for x in a['others'] if x != a['remote']]
        cc, _, org = look(a['remote']) if look.ready and h['dir'] != 'lan' else ('', 0, '')
        a['cc'], a['org'] = cc, org
        if a['count'] == 1:
            mine = [e for e in st.get('events', []) if e.get('kind') == 'ids']
            if len(mine) >= EVENTS:                     # the oldest of Suricata's goes, never another one
                st['events'].remove(mine[-1])
            add_event(st, {'ts': h['ts'], 'kind': 'ids', 'device': a['device'], 'remote': a['remote'], 'cc': cc, 'org': org,
                           'sig': a['sig'], 'sid': a['sid'], 'dir': a['dir'], 'door': a['door'], 'stopped': a['stopped']})
    for d in sorted(days)[:-DAYS]:
        del days[d]
    s['names'] = {k: v for k, v in names.items() if k.isdigit() and int(k) in c['mute']}
    alerts.sort(key=lambda x: x['last'], reverse=True)
    mine = [a for a in alerts if a.get('sid')]
    if len(mine) > KEEP:
        gone = {id(a) for a in mine[KEEP:]}
        alerts[:] = [a for a in alerts if id(a) not in gone]
    return shown


def info(st, cfg, now):
    """for the page: is Suricata on, what it said today"""
    c, s = cfg['ids'], st.get('ids') or {}
    d = (s.get('days') if isinstance(s.get('days'), dict) else {}).get(time.strftime('%Y-%m-%d', time.localtime(now)), [0, 0])
    names = s.get('names') if isinstance(s.get('names'), dict) else {}
    return {'on': c['on'], 'ips': c['ips'], 'level': c['level'], 'today': d if isinstance(d, list) and len(d) == 2 else [0, 0],
            'last': num(s.get('last')), 'wan_only': c['on'] and set(c['ifs']) == {'wan'}, 'log': os.path.exists(EVE),
            'muted': [{'sid': m, 'name': str(names.get(str(m)) or '')} for m in sorted(c['mute'])]}
