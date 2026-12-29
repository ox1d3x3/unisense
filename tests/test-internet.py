#!/usr/bin/env python3
"""Internet health tests: the default route, WAN byte counters (PPPoE has no
Address column), the gateway behind the default route, pf's blocked packets and
states (the core's pfstatistics.py JSON), counters that restart, gaps that are
not outages, the 24 hours, peak speed, health grades.

    python3 tests/test-internet.py
"""
import importlib.util
import json
import os
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
TMP = tempfile.mkdtemp()
os.environ['UNISENSE_DB'] = TMP
spec = importlib.util.spec_from_file_location('internet', ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense/internet.py')
inet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inet)

PASS = FAIL = 0


def t(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print('  ok  ', name)
    else:
        FAIL += 1
        print('  FAIL', name, detail)


ROUTE = """   route to: default
destination: default
       mask: default
    gateway: 10.20.0.1
        fib: 0
  interface: pppoe0
      flags: <UP,GATEWAY,DONE,STATIC>
"""
t('default route: interface and gateway', inet.parse_route(ROUTE) == ('pppoe0', '10.20.0.1'))
t('no default route: nothing', inet.parse_route('route: route has not been found\n') == ('', ''))

NETSTAT = """Name    Mtu Network       Address              Ipkts Ierrs Idrop     Ibytes    Opkts Oerrs     Obytes  Coll
pppoe0 1492 <Link#7>                         812345     0     0  987654321   412345     0   45678901     0
pppoe0    - 106.68.245.16 106.68.245.161      7000     -     -     600000     5000     -     400000     -
"""
t('PPPoE counters (no Address column) read from the right', inet.parse_netstat(NETSTAT, 'pppoe0') == (987654321, 45678901), inet.parse_netstat(NETSTAT, 'pppoe0'))
ETH = """Name    Mtu Network       Address              Ipkts Ierrs Idrop     Ibytes    Opkts Oerrs     Obytes  Coll  Drop
igc0   1500 <Link#1>      7c:2b:e1:00:00:00   100     0     0       5000      200     0       9000     0     0
"""
t('Ethernet counters with a MAC and a Drop column', inet.parse_netstat(ETH, 'igc0') == (5000, 9000), inet.parse_netstat(ETH, 'igc0'))
t('another device or garbage: nothing', inet.parse_netstat(ETH, 'igc1') is None and inet.parse_netstat('', 'igc0') is None)

GWS = {'WAN_PPPOE': {'name': 'WAN_PPPOE', 'address': '10.20.0.1', 'status': 'none', 'loss': '0.0 %', 'delay': '6.1 ms', 'stddev': '0.8 ms'},
       'WAN_DHCP6': {'name': 'WAN_DHCP6', 'address': 'fe80::1', 'status': 'down', 'loss': '100.0 %', 'delay': '~', 'stddev': '~'}}
t('the gateway behind the default route', inet.pick_gateway(GWS, '10.20.0.1')['name'] == 'WAN_PPPOE')
t('no match: the best monitored one', inet.pick_gateway(GWS, '')['name'] == 'WAN_PPPOE')
OFF = {'WAN_PPPOE': {'address': '58.1.2.3', 'status': 'none', 'loss': '~', 'delay': '~', 'stddev': '~'},
       'WAN_DHCP6': {'address': 'fe80::1', 'status': 'none', 'loss': '0.0 %', 'delay': '9 ms', 'stddev': '1 ms'}}
t('the matched gateway is kept even when not monitored', inet.pick_gateway(OFF, '58.1.2.3')['name'] == 'WAN_PPPOE' and not inet.monitored(inet.pick_gateway(OFF, '58.1.2.3')))
t('no match on an IPv4 route: an IPv4 gateway, not the IPv6 one', inet.pick_gateway(OFF, '10.9.9.9')['name'] == 'WAN_PPPOE')
t('no match, no route: the monitored one first', inet.pick_gateway(OFF, '')['name'] == 'WAN_DHCP6')
t('no gateways: nothing', inet.pick_gateway({}, '') is None and inet.pick_gateway(None, '') is None)
t('gateway states like the top-bar light', [inet.gw_state({'status': s}) for s in ('none', 'online', 'loss', 'delay', 'delay+loss', 'down', 'force_down')] == [0, 0, 1, 1, 1, 2, 2])
t('numbers out of "6.1 ms" and "0.0 %"', inet.num('6.1 ms') == 6.1 and inet.num('0.0 %') == 0.0 and inet.num('~') is None)

PF = {'info': {'uptime': 'Enabled for 12 days 06:41:12', 'state-table': {'current-entries': {'total': 1834},
                                                                         'inserts': {'total': 99999, 'rate': 12.4}}},
      'memory': {'states': 1000000},
      'interfaces': {'all': {'in4_block_packets': 999999},
                     'igc0': {'in4_pass_packets': 5, 'in4_block_packets': 120, 'in6_block_packets': 3, 'out4_block_packets': 1, 'in4_block_bytes': 9000},
                     'pppoe0': {'in4_block_packets': 400, 'references': 3},
                     'lo0': {'in4_block_packets': 0}}}
t('blocked packets: every real interface by itself, not the "all" group', inet.pf_blocked(PF) == {'igc0': 124, 'pppoe0': 400, 'lo0': 0}, inet.pf_blocked(PF))
B = {'igc0': 100, 'bridge0': 1000, 'igc1': 2000, 'igc2': 50}
BR = {'bridge0': ['igc1', 'igc2']}
one = lambda now, br=BR, ports=True, before=B: inet.blocked_since(now, before, br, ports)
# a broadcast that comes in on igc1: checked as a bridged packet, again as igc1's own, and once more as bridge0's
t('a bridge: one blocked broadcast is not three', one({'igc0': 100, 'bridge0': 1010, 'igc1': 2020, 'igc2': 50}) == 20)
t('a bridge whose ports are not checked: their copies do not count', one({'igc0': 100, 'bridge0': 1010, 'igc1': 2040, 'igc2': 50}, ports=False) == 10)
t('traffic between two ports counts, and so does every other interface', one({'igc0': 107, 'bridge0': 1000, 'igc1': 2005, 'igc2': 53}) == 15)
t('no bridge: a plain sum', one({'igc0': 101, 'bridge0': 1001, 'igc1': 2001, 'igc2': 51}, {}) == 4)
t('an interface that comes or goes (PPPoE reconnects) is no jump', one({'igc0': 103, 'pppoe0': 900000}, {}) == 3 and inet.blocked_since({'igc0': 5, 'pppoe0': 900000}, {'igc0': 4}, {}, True) == 1)
t('counters that started again count from zero, each by itself', one({'igc0': 7, 'bridge0': 1000, 'igc1': 2000, 'igc2': 50}) == 7)
t('the first minute after an update from 1.45 is no jump', inet.blocked_since(B, 987654, BR, True) == 0 and inet.blocked_since(B, None, BR, True) == 0)
t('members of a bridge out of ifconfig', inet.parse_members('''bridge0: flags=1008843<UP> metric 0 mtu 1500
\tether 58:9c:fc:10:ff:01
\tid 00:00:00:00:00:00 priority 32768 hellotime 2 fwddelay 15
\tmember: igc2 flags=143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>
\t        ifmaxaddr 0 port 3 priority 128 path cost 55
\tmember: vlan0.20 flags=143<LEARNING>
''') == ['igc2', 'vlan0.20'])
t('states, limit, new per second', inet.pf_states(PF) == (1834, 1000000, 12.4))
t('nothing from pf: zero / unknown', inet.pf_blocked({}) == {} and inet.pf_states({}) == (None, None, None))
t('boot time from kern.boottime', inet.boot_time('{ sec = 1765500000, usec = 12345 } Fri Dec 12 08:40:00 2026') == 1765500000)

with tempfile.NamedTemporaryFile('w', suffix='.xml', delete=False) as f:
    f.write('<?xml version="1.0"?><opnsense><interfaces><wan><if>pppoe0</if><descr>WAN_PPPOE</descr></wan>'
            '<lan><if>bridge0</if></lan></interfaces></opnsense>')
t('the interface of a device, from the configuration', inet.wan_key('pppoe0', f.name) == ('wan', 'WAN_PPPOE') and inet.wan_key('bridge0', f.name) == ('lan', 'LAN'))

# ---- samples
gw = GWS['WAN_PPPOE']
d = {}
T0 = 1765500000
d = inet.add_sample(d, T0, 'pppoe0', (1000, 500), gw, {'igc0': 100}, 50)
t('the first sample: nothing counted yet', d['m'][-1][1:3] == [0, 0] and d['since'] == T0)
d = inet.add_sample(d, T0 + 60, 'pppoe0', (61000, 3500), gw, {'igc0': 130}, 60)
t('a minute later: bytes and blocks since then', d['m'][-1][1:3] == [60000, 3000] and d['m'][-1][6] == 30, d['m'][-1])
d = inet.add_sample(d, T0 + 120, 'pppoe0', (2000, 100), gw, {'igc0': 5}, 60)
t('PPPoE reconnected (counters went down): counted from zero, never negative', d['m'][-1][1:3] == [2000, 100] and d['m'][-1][6] == 5, d['m'][-1])
d = inet.add_sample(d, T0 + 4000, 'pppoe0', (900000, 900000), gw, {'igc0': 10}, 60)
t('after a gap (the box was off): nothing counted across it', d['m'][-1][1:3] == [0, 0])
down = {'status': 'down', 'loss': '100.0 %', 'delay': '~', 'stddev': '~'}
for i in range(1, 4):
    d = inet.add_sample(d, T0 + 4000 + i * 60, 'pppoe0', (900000, 900000), down, {'igc0': 10}, 60)
d = inet.add_sample(d, T0 + 4300, 'pppoe0', (960000, 905000), gw, {'igc0': 10}, 60)
lossy = dict(gw, status='loss', loss='4.0 %', delay='31 ms')
d = inet.add_sample(d, T0 + 4360, 'pppoe0', (1080000, 911000), lossy, {'igc0': 12}, 70)
d = inet.add_sample(d, T0 + 4420, '', None, None, {'igc0': 12}, 70)

s = inet.summarise(d, T0 + 4430)
day = s['day']
t('24 h totals', day['rx'] == 60000 + 2000 + 60000 + 120000 and day['tx'] == 3000 + 100 + 5000 + 6000, (day['rx'], day['tx']))
t('peak: the busiest minute, in bits per second', day['peak_rx']['bps'] == 120000 * 8 // 60 and day['peak_rx']['t'] == T0 + 4360, day['peak_rx'])
t('outages: down minutes next to each other are one; no route is down too', len(day['outages']) == 2 and
  day['outages'][0]['from'] == T0 + 4000 and day['outages'][0]['to'] == T0 + 4180, day['outages'])
t('the gap before them is not an outage', all(o['from'] >= T0 + 4000 for o in day['outages']))
t('packet loss seen', day['loss_max'] == 100.0 and day['loss_minutes'] >= 4)
t('blocked in 24 h, most connections', day['blocked'] == 30 + 5 + 2 and day['states_max'] == 70, (day['blocked'], day['states_max']))
t('24 hourly slots', len(day['hours']) == 24 and sum(h['n'] for h in day['hours']) == len(d['m']) and
  max(h['state'] for h in day['hours'] if h['state'] is not None) == 2)
t('health from the last sample when not live: down (no route)', s['health']['grade'] == 'down')
# the all-time total: every minute's bytes, kept across counter restarts and past 24 h
t('total: grows by each minute (restart counted from zero)', d['total']['rx'] == sum(r[1] for r in d['m']) and d['total']['tx'] == sum(r[2] for r in d['m']),
  json.dumps(d.get('total')))
t('total: started by UniSense when there is no history', d['total']['source'] == 'unisense' and d['total']['since'] == T0)
kept = inet.add_sample({'total': {'rx': 10 ** 12, 'tx': 5, 'since': T0 - 9 * 86400, 'source': 'history'}, 'm': [],
                        'prev': {'t': T0 - 60, 'dev': 'pppoe0', 'rx': 0, 'tx': 0}}, T0, 'pppoe0', (700, 300), gw, None, None)
t('total: outlives the 24-hour window', kept['total'] == {'rx': 10 ** 12 + 700, 'tx': 305, 'since': T0 - 9 * 86400, 'source': 'history'})
RRD = """                 inpass          outpass          inblock         outblock          inpass6         outpass6

1000: nan nan nan nan nan nan
1060: 0.0000000000e+00 0.0000000000e+00 nan nan nan nan
1120: 1.0000000000e+03 5.0000000000e+02 1.0000000000e+01 0.0000000000e+00 2.0000000000e+02 nan
1180: 1.0000000000e+03 5.0000000000e+02 nan nan 0.0000000000e+00 1.0000000000e+02
"""
t('history: in = down, out = up, rate x step, nan skipped', inet.parse_rrd_fetch(RRD) == (int((1210 + 1000) * 60), int((500 + 600) * 60), 1060, 1180))
t('history: empty or no data', inet.parse_rrd_fetch('') is None and inet.parse_rrd_fetch('  inpass\n\n1: nan\n2: nan\n') is None)
seeded = inet.seed_total({}, 'wan', T0, history=lambda k, n: (5 * 10 ** 9, 10 ** 9, T0 - 200 * 86400) if k == 'wan' else None)
t('seed: from the history, once', seeded['total'] == {'rx': 5 * 10 ** 9, 'tx': 10 ** 9, 'since': T0 - 200 * 86400, 'source': 'history'})
t('seed: never twice', inet.seed_total(seeded, 'wan', T0 + 99, history=lambda k, n: (1, 1, 1))['total']['rx'] == 5 * 10 ** 9)
t('seed: no history, start now', inet.seed_total({}, 'wan', T0, history=lambda k, n: None)['total'] == {'rx': 0, 'tx': 0, 'since': T0, 'source': 'unisense'})
old24 = {'m': [[T0 - 3000, 500, 50, 1, 0, 0, 0, 1, 60, 0], [T0 - 2940, 700, 70, 1, 0, 0, 0, 1, 60, 0]]}
t('seed: no history, the day already counted is the start', inet.seed_total(old24, 'wan', T0, history=lambda k, n: None)['total'] ==
  {'rx': 1200, 'tx': 120, 'since': T0 - 3060, 'source': 'unisense'})
late = {'m': [[T0 - 7200, 1000, 100, 1, 0, 0, 0, 1, 60, 0], [T0 - 60, 30, 3, 1, 0, 0, 0, 1, 60, 0]]}
t('seed: history up to its last day, then this store\'s own minutes', inet.seed_total(late, 'wan', T0, history=lambda k, n: (10 ** 9, 10 ** 8, T0 - 90 * 86400, T0 - 3600))['total'] ==
  {'rx': 10 ** 9 + 30, 'tx': 10 ** 8 + 3, 'since': T0 - 90 * 86400, 'source': 'history'})
t('seed: a failing history is no history', inet.seed_total({}, 'wan', T0, history=lambda k, n: 1 / 0)['total']['source'] == 'unisense')
t('history: no rrd file', inet.rrd_history('nope', T0) is None and inet.rrd_history('', T0) is None)
live = inet.summarise(d, T0 + 4430, {'state': 0, 'delay': 6.1, 'loss': 0.0, 'jitter': 0.8})
t('live: excellent', live['health']['grade'] == 'excellent')
t('grades', [inet.grade(0, 6, 0), inet.grade(0, 55, 0), inet.grade(0, 6, 0.5), inet.grade(0, 6, 0, 20), inet.grade(1, 6, 4),
             inet.grade(2, None, 100), inet.grade(0, None, None)] == ['excellent', 'good', 'good', 'good', 'unstable', 'down', 'online'])
empty = inet.summarise({}, T0)
t('no history yet: collecting, no health claimed', empty['collecting'] and empty['health']['grade'] is None and empty['day']['rx'] == 0)
old = {'m': [[T0 - 90000, 5, 5, 1, 0, 0, 0, 1, 60, 0]], 'since': T0 - 90000}
t('older than 24 h: left out', inet.summarise(old, T0)['day']['rx'] == 0)
t('the store keeps 24 h', all(r[0] > T0 + 4420 - inet.KEEP for r in inet.add_sample(old, T0 + 4420, 'pppoe0', None, gw, None, None)['m']))

print('ping while the line is busy')


def day(busy, quiet=8.0, n=600, start=T0):
    """n quiet minutes with now and then a busy one: busy = {minute: (down Mbit/s, up Mbit/s, latency)}"""
    return [[start + i * 60, int(busy.get(i, (0.2, 0.05))[0] * 1e6 / 8 * 60), int(busy.get(i, (0.2, 0.05))[1] * 1e6 / 8 * 60),
             busy[i][2] if i in busy else quiet + i % 3, 0, 0, 0, 1, 60, 1.0] for i in range(n)]


u = inet.under_load(day({i: (3, 18, 95 + i % 5) for i in range(100, 110)} | {i: (90, 1, 12) for i in range(200, 220)}))
by = {b['kind']: b for b in u['busy']}
t('an upload that fills the line, and the ping goes up: lots', u['verdict'] == 'lots' and by['up']['ms'] == 97 and by['up']['n'] == 10, u)
t('... compared with a quiet line', u['quiet']['ms'] == 9 and by['up']['more'] == 88)
t('... downloads told apart from it', by['down']['more'] == 3 and by['down']['down'] == 90e6 and 'both' not in by)
t('a line that stays quick is steady', inet.under_load(day({i: (90, 9, 11) for i in range(100, 140)}))['verdict'] == 'steady')
t('a little slower: some', inet.under_load(day({i: (90, 1, 27) for i in range(100, 140)}))['verdict'] == 'some')
t('two busy minutes say nothing yet', inet.under_load(day({100: (90, 9, 300), 101: (90, 9, 300)}))['verdict'] == 'idle')
t('a line that was never used: idle', inet.under_load(day({}))['verdict'] == 'idle')
t('under an hour of samples: soon', inet.under_load(day({}, n=59))['verdict'] == 'soon' and inet.under_load([])['verdict'] == 'soon')
j = inet.under_load(day({i: (0.2, 0.05, 140) for i in (50, 51, 300)}))
t('jumps while nobody uses the line are counted on their own', j['quiet']['jumps'] == 3 and j['quiet']['worst'][1] == 140 and j['verdict'] == 'idle', j)
always = inet.under_load(day({i: (60 + i % 40, 5, 9 + (i % 40) / 4) for i in range(600)}))
t('a line that is always in use is compared with its least busy minutes', always['quiet']['n'] >= 100 and always['verdict'] == 'steady', always)
down = day({})
down[5][5], down[6][3] = 2, None
t('minutes without an answer are left out', inet.under_load(down)['minutes'] == 598)
t('samples from before jitter was kept are read too', inet.under_load([r[:9] for r in day({i: (90, 1, 60) for i in range(9)})])['verdict'] == 'lots')
sl = inet.day_of_ping(day({30: (0.2, 0.05, 77)}, n=90, start=T0), T0 + 90 * 60)
t('a day in quarters of an hour, the empty ones without a value', len(sl) == 96 and sl[0][1:] == [None] * 5 and max(x[2] or 0 for x in sl) == 77)
t('... each sample in the quarter its minute belongs to', sum(1 for x in sl if x[1] is not None) in (6, 7) and all(b[0] - a[0] == 900 for a, b in zip(sl, sl[1:])))
b = inet.summarise({'m': day({i: (3, 18, 95) for i in range(100, 110)}, start=T0 - 36000)}, T0)['day']['busy']
t('the short answer goes with the status', b == {'verdict': 'lots', 'quiet': 9.0, 'ms': 95}, b)
import time as _time  # noqa: E402
big, c0 = day({i: (90, 1, 27) for i in range(100, 340)}, n=1440), _time.perf_counter()
inet.under_load(big)
t('a full day takes no time (%.0f ms)' % ((_time.perf_counter() - c0) * 1000), _time.perf_counter() - c0 < 0.1)

inet.save(d, os.path.join(TMP, 'x.json'))
t('saved and read back', inet.load(os.path.join(TMP, 'x.json'))['m'] == json.loads(json.dumps(d['m'])))
t('a broken store reads as empty', (open(os.path.join(TMP, 'bad.json'), 'w').write('{nope') and inet.load(os.path.join(TMP, 'bad.json')) == {}))

print(f'\n{PASS} passed, {FAIL} failed')
sys.exit(1 if FAIL else 0)
