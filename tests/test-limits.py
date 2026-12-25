#!/usr/bin/env python3
"""Speed limits (scripts/unisense/limits.py): the order in which they are put in force, who is in them, connections that
are ended once, and that a rule never stays without its pipe. With pf, dummynet and configd made up; the real
ones are in tests/freebsd/limits.sh, OPNsense's own rule writer in tests/test-real-php.sh.

    python3 tests/test-limits.py
"""
import json
import os
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True
T = tempfile.mkdtemp()
ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense'
os.makedirs(T + '/pf')
os.makedirs(T + '/plug')
os.environ.update(UNISENSE_CONFIG_XML=T + '/config.xml', UNISENSE_DB=T, UNISENSE_PROFILES_DIR=T + '/profiles', UNISENSE_PROFILES_STATE=T + '/profiles/state.json', UNISENSE_AP_DIR=T + '/ap', UNISENSE_PFCTL=T + '/pfctl',
                  UNISENSE_DNCTL=T + '/dnctl', UNISENSE_CONFIGCTL=T + '/configctl', UNISENSE_PLUGIN=T + '/plug/unisense.inc', UNISENSE_ARP=T + '/arp', UNISENSE_NDP=T + '/ndp', FAKE=T)
BIN = {'pfctl': r'''#!/usr/bin/env python3
import os, sys
d, a = os.environ['FAKE'], sys.argv[1:]
open(d + '/calls', 'a').write('pfctl ' + ' '.join(a) + '\n')
if a[:1] == ['-t']:
    p = d + '/pf/' + a[1]
    if a[3] == 'show':
        if not os.path.exists(p): sys.exit(1)
        print(open(p).read(), end='')
    elif a[3] == 'replace': open(p, 'w').write(open(a[5]).read())
''', 'configctl': '''#!/bin/sh
echo "configctl $*" >> $FAKE/calls
[ "$1" = filter ] && { [ -e $FAKE/plug/unisense.inc ] && echo rules-on >> $FAKE/calls || echo rules-off >> $FAKE/calls; }
[ "$1 $2" = "shaper reload" ] && [ ! -e $FAKE/broken ] && cp $FAKE/wanted-pipes $FAKE/pipes
exit 0
''', 'dnctl': '#!/bin/sh\ncat $FAKE/pipes 2>/dev/null; exit 0\n', 'arp': '#!/bin/sh\ncat $FAKE/arp.out\n', 'ndp': '#!/bin/sh\ncat $FAKE/ndp.out 2>/dev/null\n'}
for name, text in BIN.items():
    with open('%s/%s' % (T, name), 'w') as f:
        f.write(text)
    os.chmod('%s/%s' % (T, name), 0o755)
sys.path.insert(0, str(LIB))
import limits                                                            # noqa: E402
import profiles                                                          # noqa: E402
import shield as sh                                                      # noqa: E402

PASS = FAIL = 0
TV, PC, CAM = 'aa:bb:cc:00:00:01', 'aa:bb:cc:00:00:02', 'aa:bb:cc:00:00:03'


def t(name, cond, detail=''):
    global PASS, FAIL
    PASS, FAIL = PASS + bool(cond), FAIL + (not cond)
    print('  ok  ' if cond else '  FAIL', name, '' if cond else str(detail)[:700])


def config(*rows, pipes=None):
    """rows: (slot, kind, who, down, up)"""
    pipes = [p for r in rows for p in (10000 + 2 * r[0] - 1, 10000 + 2 * r[0])] if pipes is None else pipes
    with open(T + '/config.xml', 'w') as f:
        f.write('<opnsense><OPNsense><TrafficShaper><pipes><pipe uuid="own"><number>10000</number><enabled>1</enabled></pipe>%s</pipes></TrafficShaper><unisense><limits><limits>%s</limits></limits><profiles/></unisense></OPNsense></opnsense>' % (
            ''.join('<pipe uuid="p%d"><number>%d</number><enabled>1</enabled></pipe>' % (p, p) for p in pipes),
            ''.join('<limit uuid="u%d"><slot>%d</slot><kind>%s</kind><who>%s</who><down>%d</down><up>%d</up><pipe_down>p%d</pipe_down><pipe_up>p%d</pipe_up></limit>' % (
                r[0], *r, 10000 + 2 * r[0] - 1, 10000 + 2 * r[0]) for r in rows)))
    with open(T + '/wanted-pipes', 'w') as f:
        f.write(''.join('%05d:  20.000 Mbit/s    0 ms burst 0 \nq75538  50 sl. 0 flows (1 buckets) sched 10002\n' % p for p in [10000, *pipes]))


def arp(**who):
    with open(T + '/arp.out', 'w') as f:
        f.write(''.join('? (192.168.1.%s) at %s on em1 expires in 900 seconds [ethernet]\n' % (n[1:], m) for n, m in who.items()))


def calls():
    p = T + '/calls'
    text = open(p).read().splitlines() if os.path.exists(p) else []
    open(p, 'w').close()
    return text


def table(n):
    p = '%s/pf/unisense_limit_%d' % (T, n)
    return sorted(open(p).read().split()) if os.path.exists(p) else None


def minute():
    with profiles.Locked():
        st = profiles.load_state()
        profiles.update_devices(st, profiles.neighbours(), time.time())
        profiles.save_state(st)
    limits.tick(sh.config_root(), st)
    return calls()


arp(n10=TV, n11=PC, n12=CAM)
config()
t('nothing to do without a limit: no command, no file', minute() == [] and not os.path.exists(limits.FILE) and not os.path.exists(limits.PLUGIN))
config((1, 'device', TV, 20, 4))
r = limits.cmd_apply()
c = calls()
order = [x for x in c if not x.startswith('pfctl')]
t('the pipes, then the rules, then who is in them', r == {'ok': True, 'error': ''} and order == ['configctl template reload OPNsense/Filter', 'configctl template reload OPNsense/Shaper', 'configctl shaper reload', 'configctl filter reload', 'rules-on'] and
  c.index('rules-on') < [i for i, x in enumerate(c) if '-T replace' in x][0] and table(1) == ['192.168.1.10'], c)
t('its open connections are ended once, nobody else\'s', [x for x in c if x.startswith('pfctl -k')] == ['pfctl -k 192.168.1.10', 'pfctl -k 0.0.0.0/0 -k 192.168.1.10'], c)
c = minute()
t('a minute later: nothing is changed', not [x for x in c if 'replace' in x or '-k' in x or 'configctl' in x], c)
arp(n77=TV, n11=PC)
c = minute()
t('it has another address: in the table, and its connections stay', '192.168.1.77' in table(1) and not [x for x in c if '-k' in x or 'configctl' in x], (table(1), c))
config((1, 'device', TV, 50, 4))
limits.cmd_apply()
c = calls()
t('another speed: no connection is ended', 'configctl shaper reload' in c and not [x for x in c if '-k' in x], c)
t('status', limits.cmd_status() == {'ok': True, 'error': '', 'limits': [{'kind': 'device', 'who': TV, 'down': 50, 'up': 4, 'n': 2}]}, limits.cmd_status())

import accesspoints as ap                                                # noqa: E402
os.makedirs(ap.DIR, exist_ok=True)
sta = lambda mac, ssid, guest=False: [mac, ssid, '5', 36, -50, 100, 100, 1, 6, guest]


def air(*list_):
    st = ap.load()
    st['aps'] = {'x': {'sta': list(list_)}}
    ap.save(st)


air(sta(TV, 'Kids'), sta(PC, 'Kids'), sta(CAM, 'Home'), sta('aa:bb:cc:00:00:09', 'Kids', True))
config((1, 'device', TV, 50, 4), (2, 'wifi', 'Kids', 10, 10))
limits.cmd_apply()
c = calls()
t('a Wi-Fi network: everybody on it, but who has a limit of its own', table(2) == ['192.168.1.11'] and '192.168.1.11' not in table(1), (table(1), table(2)))
t('…only theirs are ended, not those of the limit that was there', [x for x in c if '-k' in x] == ['pfctl -k 192.168.1.11', 'pfctl -k 0.0.0.0/0 -k 192.168.1.11'], c)
air(sta(TV, 'Kids'), sta(CAM, 'Kids'), sta(PC, 'Home'))
arp(n77=TV, n11=PC, n12=CAM)
c = minute()
t('who joins or leaves it is in or out within a minute, without a cut', table(2) == ['192.168.1.12'] and not [x for x in c if '-k' in x], (table(2), c))

print('what must not happen')
os.unlink(T + '/pipes')
c = minute()
t('the pipes are gone from the kernel: put back', 'configctl shaper reload' in c and os.path.exists(T + '/pipes') and os.path.exists(limits.PLUGIN), c)
os.unlink(T + '/pipes')
open(T + '/broken', 'w').close()
c = minute()
t('they do not come back: the rules go, so nobody is cut off', 'rules-off' in c and not os.path.exists(limits.PLUGIN) and limits.cmd_status()['error'] == 'pipes' and [x for x in c if '-k 192.168.1.77' in x], c)
c = minute()
t('…said once, and not tried every minute', not [x for x in c if 'configctl' in x], c)
os.unlink(T + '/broken')
t('the next change brings them back', limits.cmd_apply()['ok'] is True and os.path.exists(limits.PLUGIN))
calls()
config((1, 'device', TV, 50, 4), pipes=[10001])
c = minute()
t('a pipe deleted under Firewall > Shaper: the same', 'rules-off' in c and not os.path.exists(limits.PLUGIN), c)
config((1, 'device', TV, 50, 4))
limits.cmd_apply()
with open(limits.PLUGIN, 'a') as f:
    f.write('// older\n')
calls()
c = minute()
t('another UniSense version: its rules file is renewed', 'rules-on' in c and open(limits.PLUGIN).read() == open(limits.OURS).read(), c)
config()
c = minute()
t('no limit any more (a restored configuration): everything goes', 'rules-off' in c and not os.path.exists(limits.PLUGIN) and not os.path.exists(limits.FILE) and minute() == [], c)
with open(limits.FILE, 'w') as f:
    json.dump({'slots': [1], 'error': 7}, f)
config((1, 'device', TV, 50, 4))
minute()
t('a damaged state file does no harm', table(1) and limits.load()['slots']['1']['who'] == TV)
print('\n%d passed, %d failed' % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
