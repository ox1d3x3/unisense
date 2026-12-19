#!/usr/local/bin/python3
"""
    UniSense Network Map: the firewall's own network ports (configd: "unisense networkmap ports")

    ports.py          JSON: {"ports": [...], "macs": {mac: port}}

    ports  every physical Ethernet port, in natural order (igc0, igc1, ... igc10),
           with its MAC, whether a cable is plugged in, its speed and the logical
           interfaces that run over it (itself, VLANs, bridges, laggs, PPPoE)
    macs   who is behind which port, learned from the bridges' address tables
           (ifconfig bridgeN addr); a hint only: entries age out after a while

    PPPoE has no parent in ifconfig, so its port comes from the configuration
    (<ppps><ppp><if>pppoe0</if><ports>igc0</ports>).

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

CONFIG = '/conf/config.xml'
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


def build(ifs, ppps, addr_tables):
    physical = sorted([n for n, i in ifs.items() if not VIRTUAL.match(n) and i['ether'] and 'ethernet' in i['media'].lower()],
                      key=natural)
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
        speed = re.search(r'\((\S+)', i['media'])
        ports.append({'name': p, 'mac': i['ether'], 'up': i['status'] == 'active',
                      'speed': speed.group(1) if speed else '', 'carries': carries[p]})
    return {'ports': ports, 'macs': macs}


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
    main()
