#!/usr/local/bin/python3
"""
    UniSense speed limits: devices, and everybody on a Wi-Fi network together (settings: models/OPNsense/
    Unisense/Limits.php; tried on a real FreeBSD: tests/freebsd/limits.sh)

    limits.py apply     after a change of the settings (configd): the pipes, then the rules, then who is in them
    limits.py status    the limits and whether they are in force, as JSON

    The rules send only the addresses in the tables unisense_limit_1 to _32 through dummynet; nobody else's
    packets get near it. Every minute (profiles.py tick) the tables get the addresses these devices have now,
    and for a Wi-Fi network those of the devices that are on it.

    A rule whose queue is not there would stop that device altogether. So pipes and queues come first, they are looked
    at again every minute, and without them the rules are taken out: rather no limit than no Internet.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import fcntl
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import shield as sh  # noqa: E402
import trafficmap as tm  # noqa: E402

DIR = os.environ.get('UNISENSE_PROFILES_DIR', os.path.join(tm.DB_DIR, 'profiles'))
FILE = os.path.join(DIR, 'limits.json')
SHAPE = {'slots': {'*': {}}, 'error': ''}               # slots: {slot: {who, ips}} as they are in force
CONFIGCTL = os.environ.get('UNISENSE_CONFIGCTL', '/usr/local/sbin/configctl')
DNCTL = os.environ.get('UNISENSE_DNCTL', '/sbin/dnctl')
PLUGIN = os.environ.get('UNISENSE_PLUGIN', '/usr/local/etc/inc/plugins.inc.d/unisense.inc')
OURS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'plugin.inc')
TABLE = 'unisense_limit_'


def settings(root):
    """[{slot, kind, who, down, up, pipes, queues: their numbers}]. No queues: a limit from before 1.59"""
    if root is None:
        return []
    numbers = {p.get('uuid'): sh.text(p, 'number') for p in root.findall('OPNsense/TrafficShaper/pipes/pipe') if sh.text(p, 'enabled', '1') == '1'}
    lines = {q.get('uuid'): sh.text(q, 'number') for q in root.findall('OPNsense/TrafficShaper/queues/queue') if sh.text(q, 'enabled', '1') == '1'}
    out = []
    for n in root.findall('OPNsense/unisense/limits/limits/limit'):
        slot, who = sh.text(n, 'slot'), sh.text(n, 'who')
        if slot.isdigit() and 1 <= int(slot) <= 32 and who:
            num = [numbers.get(sh.text(n, k), '') for k in ('pipe_down', 'pipe_up')]
            q = [sh.text(n, k) for k in ('queue_down', 'queue_up')]
            out.append({'slot': int(slot), 'kind': sh.text(n, 'kind'), 'who': who, 'down': int(sh.text(n, 'down') or 0), 'up': int(sh.text(n, 'up') or 0),
                        'pipes': [int(x) for x in num if x.isdigit()],
                        'queues': [int(lines[x]) if lines.get(x, '').isdigit() else 0 for x in q] if all(q) else []})
    return sorted(out, key=lambda x: x['slot'])


def on_wifi():
    """{network name: devices on it now}, as the access points last said; guests are behind their access point"""
    import accesspoints as ap
    out = {}
    if os.path.exists(ap.STATE_FILE):
        for k in ap.load()['aps'].values():
            for s in k.get('sta') or []:
                if isinstance(s, list) and len(s) > 9 and not s[9]:
                    out.setdefault(s[1], set()).add(s[0])
    return out


def members(rows, st):
    """{slot: addresses}. A device with a limit of its own does not count for its Wi-Fi network"""
    import profiles
    own = {r['who'] for r in rows if r['kind'] == 'device'}
    wifi = on_wifi() if any(r['kind'] == 'wifi' for r in rows) else {}
    return {r['slot']: profiles.addresses(st, [r['who']] if r['kind'] == 'device' else sorted(wifi.get(r['who'], set()) - own)) for r in rows}


def configctl(*args):
    try:
        subprocess.run([CONFIGCTL, *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        print('configctl %s: %s' % (args[0], e), file=sys.stderr)


def pipes_there(rows):
    """are all of their pipes and queues in the kernel?"""
    want = {n for r in rows for n in r['pipes']}
    lines = {n for r in rows for n in r['queues']}
    if len(want) != 2 * len(rows) or 0 in lines:
        return False                                    # one was deleted under Firewall > Shaper
    for what, need, look in (('pipe', want, r'^0*(\d+):\s'), ('queue', lines, r'^q0*(\d+)\s')):
        try:
            so = subprocess.run([DNCTL, what, 'show'], capture_output=True, text=True, timeout=20).stdout if need else ''
        except (OSError, subprocess.TimeoutExpired):
            return False
        if not need <= {int(x) for x in re.findall(look, so, re.M)}:
            return False
    return True


def plugin(on):
    """the file that adds the rules when OPNsense loads them. True: it changed"""
    try:
        with open(PLUGIN) as f:
            have = f.read()
    except OSError:
        have = None
    if not on:
        if have is None:
            return False
        os.unlink(PLUGIN)
        return True
    with open(OURS) as f:
        want = f.read()
    if have == want:
        return False
    with open(PLUGIN + '.new', 'w') as f:
        f.write(want)
    os.chmod(PLUGIN + '.new', 0o644)
    os.replace(PLUGIN + '.new', PLUGIN)
    return True


def forget(ips):
    """ends the open connections of these addresses: each keeps the pipe (or none) it began with"""
    for ip in ips:
        sh.pfctl('-k', ip)
        sh.pfctl('-k', '::/0' if ':' in ip else '0.0.0.0/0', '-k', ip)


def fill(slot, ips):
    table = TABLE + str(slot)
    rc, so, _ = sh.pfctl('-t', table, '-T', 'show')
    have = {x.strip().split('/')[0] for x in so.splitlines() if x.strip()} if rc == 0 else None
    if have == set(ips) or not ips and not have:
        return
    path = os.path.join(DIR, table + '.txt')
    tm.write_atomic(path, '\n'.join(ips) + ('\n' if ips else ''))
    rc, _, se = sh.pfctl('-t', table, '-T', 'replace', '-f', path)
    if rc != 0:
        print('could not fill %s: %s' % (table, se.strip()[:200]), file=sys.stderr)


def put_in_force(rows, st, state):
    """the order matters: see above. The connections of who is new here, or has left, are ended once"""
    was = {(v.get('kind'), v.get('who')): v.get('ips') or [] for v in state['slots'].values()}
    configctl('template', 'reload', 'OPNsense/Filter')
    configctl('template', 'reload', 'OPNsense/Shaper')
    configctl('shaper', 'reload')
    good = pipes_there(rows)
    plugin(bool(rows) and good)
    configctl('filter', 'reload')
    now = members(rows, st) if good else {}
    for slot, ips in now.items():
        fill(slot, ips)
    here = {(r['kind'], r['who']): now.get(r['slot'], []) for r in rows} if good else {}
    for who in set(was) ^ set(here):
        forget(sorted(set(was.get(who, [])) | set(here.get(who, []))))
    state['slots'] = {str(r['slot']): {'kind': r['kind'], 'who': r['who'], 'ips': now[r['slot']]} for r in rows} if good else {}
    state['error'] = '' if good else 'pipes'
    if not good:
        print('speed limits: the pipes are not there, so the rules were taken out', file=sys.stderr)


class Locked:
    def __enter__(self):
        os.makedirs(DIR, exist_ok=True)
        self.f = open(os.path.join(DIR, 'limits.lock'), 'w')
        fcntl.flock(self.f, fcntl.LOCK_EX)
        return self

    def __exit__(self, *a):
        self.f.close()


def load():
    return dict({'slots': {}, 'error': ''}, **tm.tidy(tm.load_json(FILE, {}), SHAPE)) if os.path.exists(FILE) else {'slots': {}, 'error': ''}


def save(state):
    tm.write_atomic(FILE, json.dumps(state, separators=(',', ':')))


def tick(root, st):
    """every minute, with what profiles.py knows about the devices. Nothing to do without a limit"""
    rows = settings(root)
    if not rows and not os.path.exists(FILE) and not os.path.exists(PLUGIN):
        return
    with Locked():
        state = load()
        try:
            with open(PLUGIN) as f, open(OURS) as g:
                same = f.read() == g.read()
        except OSError:
            same = False
        known = {(v.get('kind'), v.get('who')) for v in state['slots'].values()} == {(r['kind'], r['who']) for r in rows}
        there = bool(rows) and pipes_there(rows)
        if rows and there and same and known:
            now = members(rows, st)
            for r in rows:
                fill(r['slot'], now[r['slot']])
                state['slots'][str(r['slot'])] = {'kind': r['kind'], 'who': r['who'], 'ips': now[r['slot']]}
        elif not rows or there or not state['error'] or os.path.exists(PLUGIN):
            # new after an update or a restored configuration, or something of it is gone: all of it once more.
            # Not over and over where that did not bring the pipes back: then the next change does
            put_in_force(rows, st, state)
        if rows or state['slots']:
            save(state)
        elif os.path.exists(FILE):
            os.unlink(FILE)


def cmd_apply():
    import profiles
    with profiles.Locked():
        st = profiles.load_state()
        profiles.update_devices(st, profiles.neighbours(), profiles.now())
        profiles.save_state(st)
    with Locked():
        state = load()
        rows = settings(sh.config_root())
        put_in_force(rows, st, state)
        save(state)
    return {'ok': not state['error'], 'error': state['error']}


def cmd_status():
    state, rows = load(), settings(sh.config_root())
    return {'ok': True, 'error': state['error'], 'limits': [dict({k: r[k] for k in ('kind', 'who', 'down', 'up')}, n=len((state['slots'].get(str(r['slot'])) or {}).get('ips') or [])) for r in rows]}


def main(argv):
    fn = {'apply': cmd_apply, 'status': cmd_status}.get(argv[0] if len(argv) == 1 else '')
    json.dump(fn() if fn else {'ok': False, 'error': 'usage: limits.py apply | status'}, sys.stdout, separators=(',', ':'), ensure_ascii=False)
    return 0


if __name__ == '__main__':
    try:  # dev logs: records this run when turned on (see devlog.py)
        import devlog
        devlog.watch('limits')
    except Exception:  # noqa: BLE001
        pass
    sys.exit(main(sys.argv[1:]))
