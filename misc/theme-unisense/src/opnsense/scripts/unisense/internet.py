#!/usr/local/bin/python3
"""
    UniSense Internet health (configd: "unisense internet sample" / "unisense internet status")

    internet.py sample    cron, every minute: one sample of the Internet connection
    internet.py status    JSON for the dashboard card and the Network Map strip
    internet.py ping      JSON: the ping of the last 24 hours, with a busy line and with a quiet one

    A sample is what happened in the last minute on the interface of the default
    route (for PPPoE that is pppoe0): bytes down and up (from its counters), the
    gateway's latency, jitter and loss (dpinger, through the core's
    gateway_status.php), how many packets the firewall blocked (pf's interface
    counters, through the core's pfstatistics.py; a bridge and its ports count
    each packet once) and the open connections
    (states). 24 hours of samples are kept in /var/db/unisense/internet.json,
    with a running all-time total of the bytes down and up. The total starts
    from Reporting › Health's traffic history (the RRD of the WAN) when that
    exists, once, and from then on grows by each minute's bytes.

    Counters go back to zero when PPPoE reconnects, the firewall reloads or
    reboots: a sample whose counter went down counts from zero, never as a
    huge negative or positive jump. Minutes without a sample (the box was off)
    are gaps, not outages.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import fcntl
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

DB_DIR = os.environ.get('UNISENSE_DB', '/var/db/unisense')
STORE = os.path.join(DB_DIR, 'internet.json')
CONFIG = os.environ.get('UNISENSE_CONFIG', '/conf/config.xml')
GW_STATUS = '/usr/local/opnsense/scripts/routes/gateway_status.php'
PF_STATS = '/usr/local/opnsense/scripts/filter/pfstatistics.py'
RRD_DIR = os.environ.get('UNISENSE_RRD', '/var/db/rrd')
ROUTE = os.environ.get('UNISENSE_ROUTE', '/sbin/route')
RRDTOOL = '/usr/local/bin/rrdtool'
KEEP = 24 * 3600 + 120
KEEP_OUTS = 60 * 86400         # outages and restarts of the firewall, for the Activity page
GAP = 150                      # seconds between samples that still count as one stretch


def run(cmd, timeout=15):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError):
        return ''


def run_json(cmd, timeout=15):
    try:
        return json.loads(run(cmd, timeout) or 'null')
    except ValueError:
        return None


# ----------------------------------------------------------------- sources
def parse_route(text):
    """route -n get default -> (interface, gateway)"""
    dev = gw = ''
    for line in text.splitlines():
        k, _, v = line.strip().partition(':')
        if k == 'interface':
            dev = v.strip()
        elif k == 'gateway':
            gw = v.strip()
    return dev, gw


def default_route():
    dev, gw = parse_route(run([ROUTE, '-n', 'get', 'default']))
    if not dev:
        dev, gw = parse_route(run([ROUTE, '-n', 'get', '-inet6', 'default']))
    return dev, gw


def parse_netstat(text, dev):
    """netstat -ibn -I dev: the <Link#> row's byte counters, read from the right
    (the Address column is empty for PPPoE, so counting from the left is wrong)"""
    lines = [x for x in text.splitlines() if x.strip()]
    if not lines:
        return None
    head = lines[0].split()
    try:
        ib, ob = len(head) - head.index('Ibytes'), len(head) - head.index('Obytes')
    except ValueError:
        return None
    for line in lines[1:]:
        parts = line.split()
        if parts and parts[0].rstrip('*') == dev and len(parts) > 2 and parts[2].startswith('<Link'):
            try:
                return int(parts[-ib]), int(parts[-ob])
            except (ValueError, IndexError):
                return None
    return None


def counters(dev):
    return parse_netstat(run(['/usr/bin/netstat', '-ibn', '-I', dev]), dev) if dev else None


def num(v):
    m = re.match(r'\s*(-?[\d.]+)', str(v))
    return float(m.group(1)) if m else None


def gw_state(g):
    """the same rule as the top-bar light: 0 up, 1 losing packets or slow, 2 down"""
    st = str(g.get('status', '')).lower()
    if st in ('down', 'force_down'):
        return 2
    if st in ('none', 'online', ''):
        return 0
    return 1


def monitored(g):
    """dpinger answers for it (a gateway with monitoring off reports "~")"""
    return bool(g) and num(g.get('delay')) is not None


def pick_gateway(gws, gw_addr, dev=''):
    """the gateway behind the default route (same address); else the best one: not down,
    monitored, IPv4 when the default route is IPv4"""
    if not isinstance(gws, dict) or not gws:
        return None
    rows = [dict(v, name=k) for k, v in gws.items() if isinstance(v, dict)]
    for g in rows:
        if gw_addr and str(g.get('address', '')) == gw_addr:
            return g
    v4 = [g for g in rows if ':' not in str(g.get('address', ''))]
    rows.sort(key=lambda g: (gw_state(g) == 2, not monitored(g), ':' in str(g.get('address', '')),
                             gw_state(g), num(g.get('delay')) or 0))
    if gw_addr and ':' not in gw_addr and v4:
        rows.sort(key=lambda g: ':' in str(g.get('address', '')))
    return rows[0] if rows else None


def pf_stats():
    """pf's info, memory limits and interface counters, as the core's pfstatistics.py
    reads them (one section at a time: the full run also walks every rule)"""
    out = {}
    for sec in ('info', 'memory', 'interfaces'):
        part = run_json([PF_STATS, sec])
        if isinstance(part, dict) and isinstance(part.get(sec), dict):
            out[sec] = part[sec]
    return out


def pf_blocked(stats):
    """{interface: packets it blocked}, real interfaces only (groups such as 'all' are left out)"""
    out = {}
    for name, c in ((stats or {}).get('interfaces') or {}).items():
        if re.search(r'\d$', name) and isinstance(c, dict):
            out[name] = sum(v for k, v in c.items() if k.endswith('_block_packets') and isinstance(v, int))
    return out


def parse_members(text):
    return re.findall(r'^\s+member: (\S+)', text or '', re.M)


def bridges(names):
    """({bridge: its ports}, whether pf checks the ports too: net.link.bridge.pfil_member, on by default in OPNsense)"""
    found = {n: parse_members(run(['/sbin/ifconfig', n])) for n in names if re.match(r'^bridge\d+$', n)}
    return found, not found or run(['/sbin/sysctl', '-n', 'net.link.bridge.pfil_member']).strip() != '0'


def blocked_since(now, before, members, ports_checked):
    """blocked packets since the last sample, each one once. The kernel shows pf a broadcast on a bridge
    up to three times (if_bridge.c, bridge_input: as a bridged packet, as the port's own and as the
    bridge's own), so a bridge counts as the larger of its own number and its ports'. When pf does not
    check the ports, all they can have is those copies. An interface that was not there before starts at zero"""
    if not isinstance(now, dict) or not isinstance(before, dict):
        return 0                                # first sample, or a store from 1.45 (one number for all)
    grown = {n: delta(v, before[n]) for n, v in now.items() if isinstance(before.get(n), int)}
    total = 0
    for br, ports in members.items():
        ports = sum(grown.pop(p, 0) for p in ports)
        total += max(grown.pop(br, 0), ports if ports_checked else 0)
    return total + sum(grown.values())


def pf_states(stats):
    info = (stats or {}).get('info') or {}
    st = info.get('state-table') or {}
    cur = (st.get('current-entries') or {}).get('total')
    ins = (st.get('inserts') or {}).get('rate')
    limit = ((stats or {}).get('memory') or {}).get('states')
    return cur, limit, ins


def boot_time(text=None):
    text = run(['/sbin/sysctl', '-n', 'kern.boottime']) if text is None else text
    m = re.search(r'sec = (\d+)', text or '')
    return int(m.group(1)) if m else None


def wan_key(dev, path=CONFIG):
    """the interface (wan, opt1...) and its name for a device, from the configuration"""
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError):
        return '', ''
    ifs = root.find('interfaces')
    for node in list(ifs) if ifs is not None else []:
        if (node.findtext('if') or '') == dev:
            return node.tag, (node.findtext('descr') or node.tag.upper())
    return '', ''


# ------------------------------------------------------------------ store
def load(path=STORE):
    try:
        with open(path) as f:
            d = json.load(f)
        if not isinstance(d, dict):
            return {}
        # a damaged part is dropped, not tripped over every minute from now on
        if not isinstance(d.get('m', []), list) or not all(isinstance(r, list) and len(r) >= 9 for r in d.get('m', [])):
            d.pop('m', None)
        if not isinstance(d.get('prev', {}), dict):
            d.pop('prev', None)
        return d
    except (OSError, ValueError):
        return {}


def save(d, path=STORE):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix='.internet.')
    with os.fdopen(fd, 'w') as f:
        json.dump(d, f, separators=(',', ':'))
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def delta(now, before):
    """a counter's growth; a counter that went down started again from zero"""
    if now is None or before is None:
        return 0
    return now - before if now >= before else now


def outages(rows):
    """down samples next to each other; a gap between samples is not an outage"""
    res, cur = [], None
    for r in rows:
        if r[5] == 2:
            if cur and r[0] - cur['to'] <= GAP:
                cur['to'] = r[0]
            else:
                cur = {'from': r[0] - (r[8] if len(r) > 8 else 60), 'to': r[0]}
                res.append(cur)
        else:
            cur = None
    return res


def booted(now):
    """when the firewall started, without starting a program for it every minute"""
    for name in ('CLOCK_UPTIME', 'CLOCK_BOOTTIME'):
        if hasattr(time, name):
            return now - time.clock_gettime(getattr(time, name))
    return None


def remember(d, now, state, secs, last, boot):
    """outages, and restarts with the time the firewall was off: kept longer than the samples"""
    if not isinstance(d.get('outs'), list) or not isinstance(d.get('boots'), list):
        d['outs'] = [[int(o['from']), int(o['to'])] for o in outages(d['m'][:-1])]
        d['outs_since'], d['boots'] = int(d['m'][0][0]), []
    d['outs'] = [o for o in d['outs'] if isinstance(o, list) and len(o) == 2 and num(o[1]) is not None and o[1] > now - KEEP_OUTS][-200:]
    d['boots'] = [o for o in d['boots'] if isinstance(o, list) and len(o) == 2 and num(o[1]) is not None and o[1] > now - KEEP_OUTS][-200:]
    if state == 2:
        row = d['m'][-2] if len(d['m']) > 1 else None
        if row and row[5] == 2 and now - row[0] <= GAP and d['outs']:
            d['outs'][-1][1] = int(now)
        else:
            d['outs'].append([int(now - secs), int(now)])
    if last and boot and last < boot < now:
        d['boots'].append([int(last), int(boot)])


def add_sample(d, now, dev, ctr, gw, blocked, states, members=None, ports_checked=True, boot=None):
    """one sample into the store; returns the store"""
    prev = d.get('prev') or {}
    rows = d.get('m') or []
    rx = tx = blk = 0
    fresh = prev.get('t') and 0 < now - prev['t'] <= GAP
    if ctr and fresh and prev.get('dev') == dev:
        rx, tx = delta(ctr[0], prev.get('rx')), delta(ctr[1], prev.get('tx'))
    if fresh:
        blk = blocked_since(blocked, prev.get('blk'), members or {}, ports_checked)
    state = 2 if not dev else (gw_state(gw) if gw else 0)
    secs = now - prev['t'] if fresh else 60
    rows.append([int(now), rx, tx, num(gw.get('delay')) if gw else None, num(gw.get('loss')) if gw else None,
                 state, blk, states, int(secs), num(gw.get('stddev')) if gw else None])
    rows = [r for r in rows if r[0] > now - KEEP]
    d['m'] = rows
    remember(d, now, state, secs, prev.get('t'), boot)
    d['prev'] = {'t': int(now), 'dev': dev, 'rx': ctr[0] if ctr else None, 'tx': ctr[1] if ctr else None, 'blk': blocked}
    tot = d.get('total')
    if not isinstance(tot, dict):
        tot = d['total'] = {'rx': 0, 'tx': 0, 'since': int(now), 'source': 'unisense'}
    tot['rx'] = int(tot.get('rx') or 0) + rx
    tot['tx'] = int(tot.get('tx') or 0) + tx
    d.setdefault('since', int(now))
    if not rows or len(rows) == 1:
        d['since'] = int(now)
    return d


def parse_rrd_fetch(text):
    """rrdtool fetch output -> (rx bytes, tx bytes, first timestamp with data, end of the last row with data);
    rates are bytes per second, so each row counts rate x its step; 'in' data
    sources (pass and block, v4 and v6) are down, 'out' are up"""
    names, rows = [], []
    for line in (text or '').splitlines():
        if ':' in line:
            ts, vals = line.split(':', 1)
            try:
                rows.append((int(ts.strip()), vals.split()))
            except ValueError:
                continue
        elif line.strip() and not names:
            names = line.split()
    if not names or len(rows) < 2:
        return None
    rx = tx = 0.0
    first = last = None
    for i in range(1, len(rows)):
        step = rows[i][0] - rows[i - 1][0]
        if step <= 0:
            continue
        for name, v in zip(names, rows[i][1]):
            try:
                v = float(v)
            except ValueError:
                continue
            if v != v or v < 0:          # nan, or a broken counter
                continue
            if name.startswith('in'):
                rx += v * step
            elif name.startswith('out'):
                tx += v * step
            else:
                continue
            if first is None and v > 0:
                first = rows[i][0] - step
            last = rows[i][0]
    if first is None:
        return None
    return int(rx), int(tx), first, last


def rrd_history(key, now):
    """the WAN's traffic so far, from Reporting › Health (None when there is none).
    The core keeps /var/db/rrd/<interface>-traffic.rrd: COUNTER data sources inpass,
    outpass, inblock, outblock and the same with 6, a minute step, and AVERAGE
    archives of 1 minute (20 h), 5 minutes (2.5 days), 1 hour (77 days) and 1 day
    (6 years). The longest fetch is daily: it ends at the last finished day."""
    path = os.path.join(RRD_DIR, '%s-traffic.rrd' % key) if key else ''
    if not path or not os.path.exists(path) or not os.path.exists(RRDTOOL):
        return None
    end = int(now) // 60 * 60
    best = None
    # the long archives are coarse: ask for each span and keep the one that sees furthest back
    for span, res in ((2280 * 86400, 86400), (70 * 86400, 3600)):
        got = parse_rrd_fetch(run([RRDTOOL, 'fetch', path, 'AVERAGE', '-r', str(res), '-s', str(end - span), '-e', str(end)], 30))
        if got and (best is None or got[2] < best[2]):
            best = got
    return best


def seed_total(d, key, now, history=rrd_history):
    """once: start the all-time total from the box's own traffic history"""
    if isinstance(d.get('total'), dict):
        return d
    got = None
    try:
        got = history(key, now)
    except Exception:
        got = None
    rows = d.get('m') or []
    if got:
        # the history ends at its last finished row; this store's own minutes carry on from there
        end = got[3] if len(got) > 3 and got[3] else now
        later = [r for r in rows if r[0] > end]
        d['total'] = {'rx': got[0] + sum(r[1] for r in later), 'tx': got[1] + sum(r[2] for r in later), 'since': got[2], 'source': 'history'}
    else:
        # what this store already counted (up to 24 hours), so all time is never less than the day
        d['total'] = {'rx': sum(r[1] for r in rows), 'tx': sum(r[2] for r in rows),
                      'since': int(rows[0][0] - (rows[0][8] if len(rows[0]) > 8 else 60)) if rows else int(now), 'source': 'unisense'}
    return d


def cmd_sample():
    os.makedirs(DB_DIR, exist_ok=True)
    with open(os.path.join(DB_DIR, '.internet.lock'), 'w') as lk:
        try:
            fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return
        dev, gw_addr = default_route()
        gw = pick_gateway(run_json(['/usr/local/bin/php', GW_STATUS]), gw_addr, dev)
        stats = pf_stats()
        d = load()
        cur, _limit, _ins = pf_states(stats)
        if not isinstance(d.get('total'), dict):
            seed_total(d, wan_key(dev)[0], time.time())
        blocked = pf_blocked(stats)
        now = time.time()
        add_sample(d, now, dev, counters(dev), gw, blocked, cur, *bridges(blocked), boot=booted(now))
        save(d)
    try:                        # what each port did: a job of its own would start another Python every minute
        import ports
        ports.sample()
    except Exception as e:      # noqa: BLE001
        print('internet sample, ports: %s: %s' % (type(e).__name__, e), file=sys.stderr)


# ----------------------------------------------------------------- status
HEALTH = ('excellent', 'good', 'online', 'unstable', 'down')


def grade(state, delay, loss, jitter=None):
    """excellent / good / unstable / down: down and unstable as the gateway says
    (so it agrees with the top-bar light); a healthy line is excellent when fast
    and clean"""
    if state == 2:
        return 'down'
    if state == 1:
        return 'unstable'
    if delay is None and loss is None:
        return 'online'                 # up, but the gateway is not monitored: no grade
    if (loss or 0) >= 1 or (delay is not None and delay >= 100):
        return 'good'
    if (loss or 0) > 0 or (delay is not None and delay >= 40) or (jitter is not None and jitter >= 15):
        return 'good'
    return 'excellent'


# ------------------------------------------------- the ping while the line is busy
# A line whose modem or provider queues too much answers slowly as soon as somebody downloads
# or uploads: games feel it as lag. Every minute's sample already holds the gateway's average
# latency and the bytes of that same minute, so nothing has to be measured or loaded for it.
BUSY = (5e6, 1e6)               # bits/s down and up: with less than this a minute is never called busy
ENOUGH = 3                      # busy minutes before anything is said about them
STEADY, SOME = 10, 30           # ms more than on a quiet line


def median(v):
    v = sorted(v)
    return v[len(v) // 2] if len(v) % 2 else (v[len(v) // 2 - 1] + v[len(v) // 2]) / 2


def minutes(rows):
    """[time, latency, loss, bits/s down, bits/s up] of the minutes in which the gateway answered"""
    out = []
    for r in rows:
        secs = r[8] if len(r) > 8 else 60
        if r[5] != 2 and r[3] is not None and secs >= 20:
            out.append([r[0], r[3], r[4] or 0, r[1] * 8 / secs, r[2] * 8 / secs])
    return out


def under_load(rows):
    """how the latency of busy minutes compares with the quiet ones'"""
    m = minutes(rows)
    out = {'verdict': 'soon', 'minutes': len(m), 'quiet': None, 'busy': []}
    if len(m) < 60:
        return out
    top = [sorted(r[i] for r in m)[-ENOUGH] for i in (3, 4)]        # not the one highest minute: it may be a slip
    top = [max(top[i], BUSY[i]) for i in (0, 1)]
    share = lambda r: max(r[3] / top[0], r[4] / top[1])
    quiet = [r for r in m if share(r) < 0.1]
    if len(quiet) < 15:
        quiet = sorted(m, key=share)[:max(15, len(m) // 5)]
    base = median([r[1] for r in quiet])
    jumps = [r for r in quiet if r[1] > base + max(20, base)]
    out['quiet'] = {'n': len(quiet), 'ms': round(base, 1), 'jumps': len(jumps),
                    'worst': [max(jumps, key=lambda r: r[1])[i] for i in (0, 1)] if jumps else None}
    full = lambda r, i: r[3 + i] >= max(top[i] / 2, BUSY[i])
    kinds = {'down': [], 'up': [], 'both': []}
    for r in m:
        d, u = full(r, 0), full(r, 1)
        if d or u:
            kinds['both' if d and u else 'down' if d else 'up'].append(r)
    for kind, got in kinds.items():
        if len(got) >= ENOUGH:
            ms = median([r[1] for r in got])
            out['busy'].append({'kind': kind, 'n': len(got), 'ms': round(ms, 1), 'more': round(max(0, ms - base), 1),
                                'max': max(r[1] for r in got), 'loss': round(sum(r[2] for r in got) / len(got), 1),
                                'down': int(median([r[3] for r in got])), 'up': int(median([r[4] for r in got]))})
    more = max((b['more'] for b in out['busy']), default=None)
    out['verdict'] = 'idle' if more is None else 'steady' if more < STEADY else 'some' if more < SOME else 'lots'
    return out


def day_of_ping(rows, now, step=900):
    """[start, typical latency, highest, loss, bits/s down, bits/s up] for each quarter of an hour"""
    first = int(now // step * step) - 95 * step
    slots = [[] for _ in range(96)]
    for r in minutes(rows):
        i = int((r[0] - 1 - first) // step)             # a sample stands for the minute before it
        if 0 <= i < 96:
            slots[i].append(r)
    return [[first + i * step] + ([round(median([r[1] for r in s]), 1), max(r[1] for r in s), max(r[2] for r in s),
                                   int(sum(r[3] for r in s) / len(s)), int(sum(r[4] for r in s) / len(s))] if s else [None] * 5)
            for i, s in enumerate(slots)]


def low_ping(path=CONFIG):
    """[is the low-ping mode on, since when it is as it is]"""
    try:
        n = ET.parse(path).getroot().find('OPNsense/unisense/lowping')
        return [n.findtext('on') == '1', int(n.findtext('since') or 0)] if n is not None else [False, 0]
    except (OSError, ET.ParseError, ValueError):
        return [False, 0]


def cmd_ping():
    now = time.time()
    dev, gw_addr = default_route()
    mode = low_ping()
    gw = pick_gateway(run_json(['/usr/local/bin/php', GW_STATUS]), gw_addr, dev)
    rows = [r for r in (load().get('m') or []) if r[0] > now - 86400]
    # judged since the low-ping mode is as it is now: what was before says nothing about it
    out = dict({'ok': True, 'now': int(now), 'mode': mode}, **under_load([r for r in rows if r[0] > mode[1] + 60]))
    out['slots'] = day_of_ping(rows, now)
    out['wan'] = {'name': wan_key(dev)[1], 'gateway': gw.get('name') if gw else '', 'monitored': monitored(gw)}
    json.dump(out, sys.stdout, separators=(',', ':'))


def summarise(d, now, live=None, after=0):
    rows = [r for r in (d.get('m') or []) if r[0] > now - 86400]
    out = {'ok': True, 'now': int(now), 'since': d.get('since'), 'samples': len(rows), 'collecting': len(rows) < 5}
    rx = sum(r[1] for r in rows)
    tx = sum(r[2] for r in rows)
    peak_rx = max(rows, key=lambda r: r[1] / max(r[8] if len(r) > 8 else 60, 1), default=None)
    peak_tx = max(rows, key=lambda r: r[2] / max(r[8] if len(r) > 8 else 60, 1), default=None)
    rate = lambda r, i: round(r[i] * 8 / max(r[8] if len(r) > 8 else 60, 1)) if r else 0
    delays = [r[3] for r in rows if r[3] is not None and r[5] != 2]
    losses = [r[4] for r in rows if r[4] is not None]
    lossy = [r for r in rows if (r[4] or 0) > 0]
    outs = outages(rows)
    hours = []
    start = int(now // 3600 * 3600) - 23 * 3600
    for h in range(24):
        a, b = start + h * 3600, start + (h + 1) * 3600
        hr = [r for r in rows if a < r[0] <= b]
        hours.append({'t': a, 'n': len(hr), 'rx': sum(r[1] for r in hr), 'tx': sum(r[2] for r in hr),
                      'state': max((r[5] for r in hr), default=None),
                      'loss': max(((r[4] or 0) for r in hr), default=0)})
    out['day'] = {
        'rx': rx, 'tx': tx,
        'peak_rx': {'bps': rate(peak_rx, 1), 't': peak_rx[0] if peak_rx else None},
        'peak_tx': {'bps': rate(peak_tx, 2), 't': peak_tx[0] if peak_tx else None},
        'delay_avg': round(sum(delays) / len(delays), 1) if delays else None,
        'loss_avg': round(sum(losses) / len(losses), 2) if losses else None,
        'loss_max': max(losses) if losses else None,
        'loss_minutes': len(lossy),
        'outages': outs[-10:], 'outage_secs': sum(o['to'] - o['from'] for o in outs),
        'blocked': sum((r[6] or 0) for r in rows),
        'states_max': max((r[7] for r in rows if r[7] is not None), default=None),
        'hours': hours,
    }
    ping = under_load([r for r in rows if r[0] > after + 60])       # since the low-ping mode is as it is now
    out['day']['busy'] = {'verdict': ping['verdict'], 'quiet': (ping['quiet'] or {}).get('ms'),
                          'ms': max((b['ms'] for b in ping['busy']), default=None)}
    last = rows[-1] if rows else None
    if live:
        st, delay, loss, jitter = live['state'], live['delay'], live['loss'], live.get('jitter')
    elif last:
        st, delay, loss, jitter = last[5], last[3], last[4], (last[9] if len(last) > 9 else None)
    else:
        st, delay, loss, jitter = None, None, None, None
    health = grade(st, delay, loss, jitter) if st is not None else None
    # how long it has been like this
    since = None
    for r in reversed(rows):
        if grade(r[5], r[3], r[4], r[9] if len(r) > 9 else None) != health:
            break
        since = r[0]
    out['health'] = {'grade': health, 'state': st, 'delay': delay, 'loss': loss, 'jitter': jitter, 'since': since}
    return out


def cmd_status():
    now = time.time()
    dev, gw_addr = default_route()
    gw = pick_gateway(run_json(['/usr/local/bin/php', GW_STATUS]), gw_addr, dev)
    stats = pf_stats()
    d = load()
    live = {'state': 2 if not dev else (gw_state(gw) if gw else 0),
            'delay': num(gw.get('delay')) if gw else None, 'loss': num(gw.get('loss')) if gw else None,
            'jitter': num(gw.get('stddev')) if gw else None}
    out = summarise(d, now, live, low_ping()[1])
    key, name = wan_key(dev)
    out['wan'] = {'dev': dev, 'if': key, 'name': name, 'gateway': gw.get('name') if gw else '',
                  'address': gw.get('address') if gw else gw_addr, 'monitored': monitored(gw),
                  'status': (gw.get('status_translated') or gw.get('status')) if gw else ''}
    cur, limit, ins = pf_states(stats)
    out['firewall'] = {'states': cur, 'limit': limit, 'new_per_s': ins, 'blocked_24h': out['day']['blocked'],
                       'pf_since': ((stats.get('info') or {}).get('uptime') or '')}
    tot = d.get('total') if isinstance(d.get('total'), dict) else None
    out['total'] = {'rx': int(tot.get('rx') or 0), 'tx': int(tot.get('tx') or 0), 'since': tot.get('since'),
                    'source': tot.get('source') or 'unisense'} if tot else None
    bt = boot_time()
    out['system'] = {'boot': bt, 'uptime': int(now - bt) if bt else None}
    if not os.path.exists(STORE):
        out['note'] = 'collecting: the first samples arrive within a minute (needs the UniSense cron job)'
    json.dump(out, sys.stdout, separators=(',', ':'))


if __name__ == '__main__':
    try:  # dev logs: records this run when turned on (see devlog.py)
        import devlog
        devlog.watch('internet')
    except Exception:  # noqa: BLE001
        pass
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'status'
    if cmd == 'sample':
        cmd_sample()
    elif cmd == 'status':
        cmd_status()
    elif cmd == 'ping':
        cmd_ping()
    else:
        print('usage: internet.py sample|status|ping', file=sys.stderr)
        sys.exit(2)
