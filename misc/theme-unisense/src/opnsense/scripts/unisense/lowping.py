#!/usr/local/bin/python3
"""
    UniSense low-ping mode: what models/OPNsense/Unisense/LowPing.php saved, put in force

    lowping.py apply     OPNsense's shaper loads its pipes, queues and rules; then a look whether they are
                         really there and whether the Internet still answers
    lowping.py status    the settings, the Internet interface, and the most the line carried in 24 hours

    Everything is OPNsense's own shaper, so it is there again after a restart without UniSense's help.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import internet  # noqa: E402
import shield as sh  # noqa: E402

CONFIGCTL = os.environ.get('UNISENSE_CONFIGCTL', '/usr/local/sbin/configctl')
DNCTL = os.environ.get('UNISENSE_DNCTL', '/sbin/dnctl')
IPFW = os.environ.get('UNISENSE_IPFW', '/sbin/ipfw')
MARK = 'UniSense low ping'


def settings(root):
    """{on, down, up: kbit/s, since, numbers: the numbers of our queues}, or None: never used"""
    n = root.find('OPNsense/unisense/lowping') if root is not None else None
    if n is None:
        return None
    num = lambda k: int(sh.text(n, k) or 0) if (sh.text(n, k) or '0').isdigit() else 0
    return {'on': sh.text(n, 'on') == '1', 'down': num('down'), 'up': num('up'), 'since': num('since'),
            'numbers': [int(sh.text(q, 'number')) for q in root.findall('OPNsense/TrafficShaper/queues/queue')
                        if sh.text(q, 'description').startswith(MARK) and sh.text(q, 'enabled', '1') == '1' and sh.text(q, 'number').isdigit()]}


def out(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ''


def configctl(*args):
    try:
        subprocess.run([CONFIGCTL, *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        print('configctl %s: %s' % (args[0], e), file=sys.stderr)


def in_force(numbers):
    """our two queues are in the kernel, and the firewall sends packets to them"""
    queues = {int(x) for x in re.findall(r'^q0*(\d+)\s', out(DNCTL, 'queue', 'show'), re.M)}
    rules = {int(x) for x in re.findall(r'\squeue (\d+) ip from any to any', out(IPFW, 'show'))}
    return len(numbers) == 2 and set(numbers) <= queues & rules


def answers():
    """does the Internet answer? Not judged without a ping before it: see cmd_apply()"""
    import linetest
    return linetest.nearest([x for x in linetest.TARGETS if x]) is not None


def reload(on):
    configctl('template', 'reload', 'OPNsense/Shaper')
    configctl('template', 'reload', 'OPNsense/IPFW')
    # a rule without its queue would drop what it is given: so first the queues, and the rules go first
    for what in ('shaper', 'ipfw') if on else ('ipfw', 'shaper'):
        configctl(what, 'reload')


def cmd_apply():
    s = settings(sh.config_root()) or {'on': False, 'numbers': []}
    before = answers() if s['on'] else False
    reload(s['on'])
    if not s['on']:
        return {'ok': True}
    if not in_force(s['numbers']):
        print('low ping: the queues or their rules are not there', file=sys.stderr)
        return {'ok': False, 'undo': True, 'error': 'not-there'}
    if before and not answers() and not answers():
        print('low ping: the Internet does not answer any more', file=sys.stderr)
        return {'ok': False, 'undo': True, 'error': 'no-answer'}
    return {'ok': True}


def cmd_status():
    s = settings(sh.config_root())
    dev, _ = internet.default_route()
    key, name = internet.wan_key(dev)
    now, rows = time.time(), internet.minutes(internet.load().get('m') or [])
    rows = [r for r in rows if r[0] >= now - 86400]
    top = [int(sorted(r[i] for r in rows)[-min(3, len(rows))]) if rows else 0 for i in (3, 4)]
    return {'ok': True, 'on': bool(s and s['on']), 'down': s['down'] if s else 0, 'up': s['up'] if s else 0, 'since': s['since'] if s else 0,
            'works': in_force(s['numbers']) if s and s['on'] else None, 'wan': {'key': key, 'name': name}, 'top': top}


def main(argv):
    fn = {'apply': cmd_apply, 'status': cmd_status}.get(argv[0] if len(argv) == 1 else '')
    json.dump(fn() if fn else {'ok': False, 'error': 'usage: lowping.py apply | status'}, sys.stdout, separators=(',', ':'), ensure_ascii=False)
    return 0


if __name__ == '__main__':
    try:  # dev logs: records this run when turned on (see devlog.py)
        import devlog
        devlog.watch('lowping')
    except Exception:  # noqa: BLE001
        pass
    sys.exit(main(sys.argv[1:]))
