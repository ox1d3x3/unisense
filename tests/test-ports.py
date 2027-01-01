#!/usr/bin/env python3
"""Network Map port tests: physical ports in natural order, what runs over each
(VLANs, bridges, laggs, PPPoE from the configuration), cable status and speed,
and who is behind which bridge port.

    python3 tests/test-ports.py
"""
import importlib.util
import json
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('ports', ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense/ports.py')
ports = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ports)

PASS = FAIL = 0


def t(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print('  ok  ', name)
    else:
        FAIL += 1
        print('  FAIL', name, detail)


IFCONFIG = """igc0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\toptions=4e027bb<RXCSUM,TXCSUM,VLAN_MTU>
\tether 7c:2b:e1:00:00:00
\tmedia: Ethernet autoselect (2500Base-T <full-duplex>)
\tstatus: active
\tnd6 options=29<PERFORMNUD,IFDISABLED,NO_DAD>
igc1: flags=1008943<UP,BROADCAST,RUNNING,PROMISC,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 7c:2b:e1:00:00:01
\tmedia: Ethernet autoselect (1000baseT <full-duplex>)
\tstatus: active
igc2: flags=1008943<UP,BROADCAST,RUNNING,PROMISC,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 7c:2b:e1:00:00:02
\tmedia: Ethernet autoselect
\tstatus: no carrier
igc10: flags=8802<BROADCAST,SIMPLEX,MULTICAST> metric 0 mtu 1500
\tether 7c:2b:e1:00:00:0a
\thwaddr 7c:2b:e1:00:00:aa
\tmedia: Ethernet autoselect
\tstatus: no carrier
igc3: flags=1008943<UP,BROADCAST,RUNNING,PROMISC,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 7c:2b:e1:00:00:03
\tmedia: Ethernet autoselect (1000baseT <full-duplex>)
\tstatus: active
lo0: flags=1008049<UP,LOOPBACK,RUNNING,MULTICAST,LOWER_UP> metric 0 mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
enc0: flags=0 metric 0 mtu 1536
pflog0: flags=20100<PROMISC,PPROMISC> metric 0 mtu 33152
bridge0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 58:9c:fc:10:ff:01
\tinet 10.10.0.1 netmask 0xffffff00 broadcast 10.10.0.255
\tid 00:00:00:00:00:00 priority 32768 hellotime 2 fwddelay 15
\tmember: vlan01 flags=143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>
\t        ifmaxaddr 0 port 9 priority 128 path cost 20000
\tmember: igc3 flags=143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>
\tmember: igc1 flags=143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>
\tgroups: bridge
vlan01: flags=1008943<UP,BROADCAST,RUNNING,PROMISC,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 7c:2b:e1:00:00:02
\tvlan: 20 vlanproto: 802.1q vlanpcp: 0 parent interface: igc2
\tmedia: Ethernet autoselect
\tstatus: no carrier
\tgroups: vlan
igc4: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 7c:2b:e1:00:00:04
\tmedia: Ethernet autoselect (1000baseT <full-duplex>)
\tstatus: active
igc5: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 7c:2b:e1:00:00:05
\tmedia: Ethernet autoselect (1000baseT <full-duplex>)
\tstatus: active
lagg0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 7c:2b:e1:00:00:04
\tlaggproto lacp lagghash l2,l3,l4
\tlaggport: igc4 flags=1c<ACTIVE,COLLECTING,DISTRIBUTING>
\tlaggport: igc5 flags=1c<ACTIVE,COLLECTING,DISTRIBUTING>
\tmedia: Ethernet autoselect
\tstatus: active
vlan02: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 7c:2b:e1:00:00:04
\tvlan: 50 vlanproto: 802.1q vlanpcp: 0 parent interface: lagg0
\tmedia: Ethernet autoselect
\tstatus: active
pppoe0: flags=1008851<UP,POINTOPOINT,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1492
\tinet 106.68.245.161 --> 10.20.0.1 netmask 0xffffffff
"""
ADDR = """a4:83:e7:11:22:33 Vlan1 igc1 1185 flags=0<>
b4:fb:e4:12:34:56 Vlan1 igc3 1190 flags=0<>
f0:2f:74:44:55:66 Vlan1 vlan01 900 flags=0<>
7c:2b:e1:00:00:01 Vlan1 igc1 0 flags=1<STATIC>
garbage line
"""
CONFIG = """<?xml version="1.0"?><opnsense><ppps><ppp><ptpid>0</ptpid><type>pppoe</type><if>pppoe0</if>
<ports>igc0</ports></ppp></ppps></opnsense>"""

ifs = ports.parse_ifconfig(IFCONFIG)
t('every interface parsed', {'igc0', 'igc10', 'bridge0', 'vlan01', 'pppoe0', 'lo0'} <= set(ifs))
t('bridge members', ifs['bridge0']['members'] == ['vlan01', 'igc3', 'igc1'], ifs['bridge0']['members'])
t('VLAN parent', ifs['vlan01']['parent'] == 'igc2')
t('a changed MAC: the hardware one', ifs['igc10']['ether'] == '7c:2b:e1:00:00:aa', ifs['igc10']['ether'])

with tempfile.NamedTemporaryFile('w', suffix='.xml', delete=False) as f:
    f.write(CONFIG)
ppp = ports.ppp_ports(f.name)
t('PPPoE port from the configuration', ppp == {'pppoe0': ['igc0']}, ppp)
t('no configuration: nothing', ports.ppp_ports('/nonexistent.xml') == {})

out = ports.build(ifs, ppp, {'bridge0': ADDR})
names = [p['name'] for p in out['ports']]
t('physical ports only, natural order', names == ['igc0', 'igc1', 'igc2', 'igc3', 'igc4', 'igc5', 'igc10'], names)
by = {p['name']: p for p in out['ports']}
t('WAN: PPPoE runs over igc0', by['igc0']['carries'] == ['igc0', 'pppoe0'], by['igc0']['carries'])
t('bridge over its members', 'bridge0' in by['igc1']['carries'] and 'bridge0' in by['igc3']['carries'])
t('bridge through a VLAN member reaches its port', by['igc2']['carries'] == ['igc2', 'bridge0', 'vlan01'], by['igc2']['carries'])
t('a lagg over its ports, and a VLAN over the lagg', by['igc4']['carries'] == ['igc4', 'lagg0', 'vlan02'] and by['igc5']['carries'] == ['igc5', 'lagg0', 'vlan02'],
  (by['igc4']['carries'], by['igc5']['carries']))
t('cable and speed', by['igc0']['up'] and by['igc0']['speed'] == '2500Base-T' and not by['igc2']['up'] and by['igc2']['speed'] == '')
t('who is behind which port', out['macs'] == {'a4:83:e7:11:22:33': 'igc1', 'b4:fb:e4:12:34:56': 'igc3', 'f0:2f:74:44:55:66': 'igc2'}, out['macs'])
t('JSON out', json.loads(json.dumps(out)) == out)
t('nothing to read: empty', ports.build({}, {}, {}) == {'ports': [], 'macs': {}})
loop = ports.parse_ifconfig("bridge1: flags=1 mtu 1500\n\tmember: bridge2 flags=0\nbridge2: flags=1 mtu 1500\n\tmember: bridge1 flags=0\n")
t('a loop of bridges ends', ports.build(loop, {}, {}) == {'ports': [], 'macs': {}})

# ---------------------------------------------------------------- which side is the Internet (issue 2)
import xml.etree.ElementTree as ET  # noqa: E402


def net(ifs, gws='', more=''):
    """ifs: {key: (device, address)}; the reporter's: PPPoE WAN, LAN, family, IoT, guests"""
    return ET.fromstring('<opnsense><interfaces>%s</interfaces><OPNsense><Gateways>%s</Gateways></OPNsense>%s</opnsense>' % (
        ''.join('<%s><enable>1</enable><if>%s</if><ipaddr>%s</ipaddr></%s>' % (k, d, a, k) for k, (d, a) in ifs.items()),
        ''.join('<gateway_item uuid="%d"><disabled>0</disabled><name>%s</name><interface>%s</interface><gateway>%s</gateway><defaultgw>%s</defaultgw></gateway_item>' % (i, *g) for i, g in enumerate(gws)), more))


HOME = {'wan': ('pppoe0', 'pppoe'), 'lan': ('igc1', '10.0.0.1'), 'opt1': ('igc1_vlan20', '10.0.20.1'), 'opt2': ('igc1_vlan30', '10.0.30.1')}
ROUTER = [('OPENWRT', 'opt1', '10.0.20.2', '0')]
VIA = '<staticroutes><route uuid="r"><network>10.50.0.0/24</network><gateway>OPENWRT</gateway><enabled>%s</enabled></route><route uuid="q"><network>10.60.0.0/16</network><gateway>OPENWRT</gateway><enabled>1</enabled></route></staticroutes>'
up = lambda r, now=('pppoe0',): ports.uplinks(r, set(now))  # noqa: E731
r = net(HOME, ROUTER, VIA % '1')
t("a router inside the house is a gateway, not the Internet", up(r) == {'wan'}, up(r))
t('... with the networks behind it', ports.routers_inside(r, {'wan'}) == {'10.0.20.2': ['10.50.0.0/24', '10.60.0.0/16']}, ports.routers_inside(r, {'wan'}))
t('... without a route that is switched off', ports.routers_inside(net(HOME, ROUTER, VIA % '0'), {'wan'}) == {'10.0.20.2': ['10.60.0.0/16']})
t('... also when the routes come another way (OSPF) and there are none here', up(net(HOME, ROUTER)) == {'wan'})
t('... and when the gateway is set at the interface too', up(net({**HOME, 'opt1': ('igc1_vlan20', '10.0.20.1</ipaddr><gateway>OPENWRT</gateway><ipaddr>')}, ROUTER, VIA % '1')) == {'wan'})
RULE = '<filter><rule><gateway>OPENWRT</gateway><destination>%s</destination></rule></filter>'
t('... and when a firewall rule sends one of your own networks there', up(net(HOME, ROUTER, RULE % '<address>10.50.0.0/24</address>')) == {'wan'} and up(net(HOME, ROUTER, RULE % '<network>opt2</network>')) == {'wan'})
t('... but not when a rule sends everything there', up(net(HOME, ROUTER, RULE % '<any>1</any>')) == {'wan', 'opt1'} and up(net(HOME, ROUTER, RULE % '<address>10.50.0.0/24</address><not>1</not>')) == {'wan', 'opt1'})
t('... a rule that is switched off says nothing', up(net(HOME, ROUTER, (RULE % '<any>1</any>').replace('<rule>', '<rule><disabled>1</disabled>'))) == {'wan'})
t("... a group's description is not a member", up(net(HOME, ROUTER, '<gateways><gateway_group><name>G</name><item>WAN_PPPOE|1</item><descr>not OPENWRT</descr></gateway_group></gateways>')) == {'wan'})
t('... and with default gateway switching on', up(net(HOME, ROUTER, '<system><gw_switch_default>1</gw_switch_default></system>')) == {'wan'})
WAN2 = {**HOME, 'opt3': ('igc2', '192.168.8.2')}
for what, gw, more in (('ticked as Upstream Gateway', ('LTE', 'opt3', '192.168.8.1', '1'), ''), ('with a public address', ('LTE', 'opt3', '9.9.9.9', '0'), ''), ("with a provider's shared address", ('LTE', 'opt3', '100.64.3.1', '0'), ''),
                       ('in a gateway group', ('LTE', 'opt3', '192.168.8.1', '0'), '<gateways><gateway_group><name>FAILOVER</name><item>WAN_PPPOE|1|address</item><item>LTE|2|address</item></gateway_group></gateways>'),
                       ('chosen at the interface itself', ('LTE', 'opt3', '192.168.8.1', '0'), 'IF'),
                       ('with a route to a public network', ('LTE', 'opt3', '192.168.8.1', '0'), '<staticroutes><route><network>9.9.9.9/32</network><gateway>LTE</gateway></route></staticroutes>'),
                       ('used by a firewall rule', ('LTE', 'opt3', '192.168.8.1', '0'), '<filter><rule><gateway>LTE</gateway></rule></filter>'),
                       ('used by a rule for all but your networks', ('LTE', 'opt3', '192.168.8.1', '0'), '<OPNsense><Firewall><Alias><aliases><alias><name>HOME</name><content>10.0.0.0/8\n192.168.0.0/16</content></alias></aliases></Alias><Filter><rules><rule><enabled>1</enabled><gateway>LTE</gateway><destination_net>HOME</destination_net><destination_not>1</destination_not></rule></rules></Filter></Firewall></OPNsense>')):
    one = net(WAN2, [gw], more) if more != 'IF' else net({**WAN2, 'opt3': ('igc2', '192.168.8.2</ipaddr><gateway>LTE</gateway><ipaddr>')}, [gw])
    t('a second connection stays the Internet: ' + what, up(one) == {'wan', 'opt3'}, up(one))
t('... and when the default route uses it now', up(net(WAN2, [('LTE', 'opt3', '192.168.8.1', '0')]), ('igc2',)) == {'wan', 'opt3'})
t('the only way out, on an interface of another name, behind another router', up(net({'lan': ('igc1', '10.0.0.1'), 'opt1': ('igc0', '192.168.1.2')}, [('ISP', 'opt1', '192.168.1.1', '0')]), ()) == {'opt1'})
t('a gateway that is switched off says nothing', up(ET.fromstring(ET.tostring(net(WAN2, [('LTE', 'opt3', '192.168.8.1', '1')]), 'unicode').replace('<disabled>0', '<disabled>1'))) == {'wan'})
t('the older place of the gateways', up(ET.fromstring(ET.tostring(net(WAN2), 'unicode').replace('</opnsense>', '<gateways><gateway_item><interface>opt3</interface><gateway>192.168.8.1</gateway><name>LTE</name><defaultgw>1</defaultgw></gateway_item></gateways></opnsense>'))) == {'wan', 'opt3'})
t('no configuration: nothing is claimed', ports.uplinks(None) == set() and ports.routers_inside(None, set()) == {})

# ---------------------------------------------------------------- the history
import os  # noqa: E402
import shutil  # noqa: E402
import time  # noqa: E402
box = Path(tempfile.mkdtemp())
ports.STORE, ports.LOG_DIR = str(box / 'db' / 'ports.json'), str(box / 'log')
(box / 'log').mkdir()
NOW = 1767340800                # a fixed moment, 08:00 UTC
STAMP = lambda ts: time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime(ts))  # noqa: E731
state = {'igc1': ('1000baseT <full-duplex>', True), 'igc2': ('2500Base-T <full-duplex>', True)}
count = {'igc1': [1000, 2000, 191258], 'igc2': [5, 5, 0]}
asked = []


def fake(cmd):
    asked.append(cmd[1])
    if cmd[0] == ports.IFCONFIG:
        return ''.join('%s: flags=1 metric 0 mtu 1500\n\tether 7c:2b:e1:00:00:0%s\n\tmedia: Ethernet autoselect%s\n\tstatus: %s\n' % (
            n, n[-1], ' (%s)' % m if up else '', 'active' if up else 'no carrier') for n, (m, up) in state.items()) + 'bridge0: flags=1 mtu 1500\n\tether 7c:2b:e1:00:00:0f\n'
    return 'Name    Mtu Network       Address              Ipkts Ierrs Idrop     Ibytes    Opkts Oerrs     Obytes  Coll\n' + ''.join(
        '%s   1500 <Link#%s>      7c:2b:e1:00:00:0%s  10 %d 0 %d 10 0 %d 0\n%s - 10.0.0.0/24 10.0.0.1 1 - - 7 1 - 7 -\n' % (n, n[-1], n[-1], c[2], c[0], c[1], n) for n, c in count.items())


def log(ts, text, day='20260102'):
    with open(box / 'log' / ('system_%s.log' % day), 'a') as f:
        f.write('<13>1 %s X1Firewall.lan kernel - - [meta sequenceId="7"] <6>%s\n' % (STAMP(ts), text))


ports.run = fake
log(NOW - 90000, 'igc2: link state changed to DOWN', '20260101')
log(NOW - 81480, 'igc2: link state changed to UP', '20260101')
log(NOW - 30000, 'igc1_vlan20: link state changed to DOWN')
ports.sample(NOW)
h = ports.history(7, NOW)
t('the first look finds what the log still has', h['ports']['igc2']['ev'] == [[NOW - 90000, 'down', ''], [NOW - 81480, 'up', '']] and h['ports']['igc1']['ev'] == [], h)
t('before the first change it was the opposite', h['ports']['igc2']['first'] is True and h['ports']['igc2']['up'] is True)
t('a day back starts with the state of then', ports.history(1, NOW)['ports']['igc2']['first'] is False, ports.history(1, NOW))
wrote = os.path.getmtime(ports.STORE), os.stat(ports.STORE).st_ino
asked.clear()
ports.sample(NOW + 60)
t('a quiet minute: one ifconfig, nothing written', asked == ['-a'] and os.stat(ports.STORE).st_ino == wrote[1], asked)
log(NOW + 100, 'igc1: link state changed to DOWN')
log(NOW + 103, 'igc1: link state changed to UP')
ports.sample(NOW + 120)
t('a drop of three seconds between two looks is kept', ports.history(1, NOW + 120)['ports']['igc1']['ev'] == [[NOW + 100, 'down', ''], [NOW + 103, 'up', '']])
state['igc1'] = ('100baseTX <full-duplex>', True)
state['igc2'] = ('', False)
ports.sample(NOW + 180)
h = ports.history(1, NOW + 180)['ports']
t('no word in the log: the look itself counts', h['igc2']['ev'][-1] == [NOW + 180, 'down', ''] and not h['igc2']['up'], h)
t('a slower link is told with both speeds', h['igc1']['ev'][-1] == [NOW + 180, 'speed', '1000baseT>100baseTX'] and h['igc1']['speed'] == '100baseTX', h)
ports.sample(NOW + 240)
t('and nothing is told twice', ports.history(1, NOW + 240)['ports'] == h)
count['igc1'] = [601000, 302000, 191260]
count['igc2'] = [1, 1, 0]                    # the counters started again
ports.sample(NOW + 600)
h = ports.history(1, NOW + 600)['ports']
t('ten minutes later: data and new errors only, never the old total', h['igc1']['rows'] == [[NOW + 600, 600000, 300000, 2, 600]], h['igc1']['rows'])
t('counters that start again are no negative data', h['igc2']['rows'] == [[NOW + 600, 1, 1, 0, 600]], h['igc2']['rows'])
ports.sample(NOW + 600 + 7200)
t('two hours without a look: a gap, not one big step', len(ports.history(1, NOW + 7800)['ports']['igc1']['rows']) == 1)
long = ports.thin([[NOW - 7 * 86400 - 5 + i * 600, 10, 1, 0, 600] for i in range(1009)], NOW)
t('a week stays small: hours, and ten minutes for the last day', len(long) < 300 and sum(r[1] for r in long) in (10070, 10080), (len(long), sum(r[1] for r in long)))
log(NOW + 86400, 'igc2: link state changed to UP', '20260103')
with open(box / 'log' / 'system_20260103.log', 'a') as f:
    f.write('<13>1 2026-01-03T09:00:00+00:00 half a li')
state['igc2'] = ('2500Base-T <full-duplex>', True)
ports.sample(NOW + 86460)
t('the next day has a file of its own, and a half-written line waits', ports.history(1, NOW + 86460)['ports']['igc2']['ev'][-1] == [NOW + 86400, 'up', ''])
Path(ports.STORE).write_text('{"last": {"igc1": 3, "igc2": {"up": true, "c": "x"}}, "rows": {"igc2": [1, [1, 2], ["a", 1, 1, 1, 1]]}, "ev": [[], "x", [null, "igc2", "up", ""]], "log": [3, "x"]}')
ports.sample(NOW + 90000)
t('a damaged store is mended', ports.history(1, NOW + 90000)['ok'] and ports.history(1, NOW + 90000)['ports']['igc2']['rows'] == [])
ports.keep(False)
asked.clear()
ports.sample(NOW + 90060)
t('switched off: nothing is asked, the history is gone', asked == [] and ports.history(7, NOW + 90060)['ports'] == {} and ports.history(7, NOW + 90060)['on'] is False)
ports.keep(True)
ports.sample(NOW + 90120)
t('switched on again it starts again', ports.history(7, NOW + 90120)['on'] and 'igc1' in ports.history(7, NOW + 90120)['ports'])
import threading  # noqa: E402
quick, sure = ports.run, threading.Event()
def slow(cmd):  # noqa: E302
    sure.set()
    time.sleep(.3)
    return quick(cmd)
ports.run = slow
w = threading.Thread(target=ports.sample, args=(NOW + 99000,))
w.start()
sure.wait(5)
ports.keep(False)
w.join()
t('switched off in the middle of a look: it stays off', ports.history(1, NOW + 99000)['on'] is False)
shutil.rmtree(box)

print(f'\n{PASS} passed, {FAIL} failed')
sys.exit(1 if FAIL else 0)
