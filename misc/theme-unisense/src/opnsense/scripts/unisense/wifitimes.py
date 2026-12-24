"""
    UniSense Wi-Fi times: networks that are on at set times, or until a moment (guests for the evening)

    The settings hold, per network name, the days with "on" and "off" (this firewall's clock) and/or an
    end. Every minute (accesspoints.py tick) what should be is compared with what was last put through:
    only when that changes is an access point asked and, if needed, told, with the page's own job and
    its undo. So switching a network by hand holds until the next switching moment, an access point
    that was away gets it when it is back, and nothing touches a radio in between.

    OpenWrt takes one network off a radio, or puts one on it, without restarting the others.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import fcntl
import hashlib
import json
import os
import re
import sys
import time

import accesspoints as ap
import shield as sh
import trafficmap as tm

FILE = os.path.join(ap.DIR, 'times.json')
TRIES = 10                  # then it is said once, and left until the next switching moment
SHAPE = {'*': {'*': []}}    # {network name: {access point: [what the settings were, on or off, tries (-1: done), the networks that were on]}}
HHMM = re.compile(r'^([01][0-9]|2[0-3]):[0-5][0-9]$')


def settings(root):
    out = []
    node = root.find('OPNsense/unisense/accesspoints') if root is not None else None
    for t in (node.findall('times/time') if node is not None else []):
        ssid, on, off = sh.text(t, 'ssid'), sh.text(t, 'on'), sh.text(t, 'off')
        until = sh.text(t, 'until')
        e = {'ssid': ssid, 'days': ''.join(d for d in '1234567' if d in sh.text(t, 'days')), 'on': on, 'off': off, 'until': int(until) if until.isdigit() else 0}
        if not (HHMM.match(on) and HHMM.match(off) and e['days']):
            e.update(days='', on='', off='')
        if ssid and (e['on'] or e['until']) and not any(x['ssid'] == ssid for x in out):
            out.append(e)
    return out[:64]


def minutes(hhmm):
    return int(hhmm[:2]) * 60 + int(hhmm[3:])


def in_hours(e, ts):
    """on at this moment by its days and hours; hours past midnight belong to the day they started"""
    t = time.localtime(ts)
    now, on, off, day = t.tm_hour * 60 + t.tm_min, minutes(e['on']), minutes(e['off']), t.tm_wday + 1
    today, yesterday = str(day) in e['days'], str((day - 2) % 7 + 1) in e['days']
    if on == off:
        return today and now >= on or yesterday and now < off
    if on < off:
        return today and on <= now < off
    return today and now >= on or yesterday and now < off


def wanted(e, ts):
    if e['until'] and ts >= e['until']:
        return False
    return in_hours(e, ts) if e['on'] else True


def following(e, ts):
    """[when it changes next, on or off], or None"""
    now = wanted(e, ts)
    if e['until'] and ts >= e['until']:
        return None
    ends = [e['until']] if e['until'] else []
    if e['on']:
        t = time.localtime(ts)
        for d in range(9):
            for hhmm in (e['on'], e['off']):
                at = time.mktime((t.tm_year, t.tm_mon, t.tm_mday + d, int(hhmm[:2]), int(hhmm[3:]), 0, 0, 0, -1))
                if at > ts:
                    ends.append(int(at))
    for at in sorted(ends):
        if wanted(e, at + 1) != now:
            return [int(at), not now]
    return None


def shown(root, ts=None):
    ts = time.time() if ts is None else ts
    return [dict(e, now=wanted(e, ts), next=following(e, ts)) for e in settings(root)]


def sig(e):
    return hashlib.sha256(json.dumps(e, sort_keys=True).encode()).hexdigest()[:12]


def due(state, entries, ids, ts):
    """{access point: {network name: on or off}} of what is not put through yet"""
    out = {}
    for e in entries:
        want = wanted(e, ts)
        for i in ids:
            r = state.get(e['ssid'], {}).get(i)
            if not (isinstance(r, list) and len(r) == 4 and r[0] == sig(e) and r[1] == want):
                r = state.setdefault(e['ssid'], {})[i] = [sig(e), want, 0, r[3] if isinstance(r, list) and len(r) == 4 and isinstance(r[3], list) else []]
            if r[2] >= 0:
                out.setdefault(i, {})[e['ssid']] = want
    return out


def operations(d, ssid, want, had):
    """what an access point has to do for it; and which of its networks were on"""
    radios = {r.get('id'): r.get('on') is True for r in d.get('radios') or [] if isinstance(r, dict)}
    nets = [n for n in d.get('nets') or [] if isinstance(n, dict) and n.get('ssid') == ssid and isinstance(n.get('id'), str)]
    on = [n['id'] for n in nets if n.get('on') is True]
    if not want:
        return [{'op': 'net', 'id': i, 'on': False} for i in on], on or had
    if on:
        return [], on                           # it is on: whichever places it has are its owner's choice
    # the places it had, else those whose radio is on (switching a network on would switch its radio on too)
    back = [n['id'] for n in nets if n['id'] in had] or [n['id'] for n in nets if radios.get(n.get('radio'))]
    return [{'op': 'net', 'id': i, 'on': True} for i in back], had


def tick(root, res, ts=None):
    ts = time.time() if ts is None else ts
    entries = settings(root)
    if not entries and not os.path.exists(FILE):
        return
    ids = [a['id'] for a in res['aps'] if a['ok'] and a['manage']]
    os.makedirs(ap.DIR, mode=0o700, exist_ok=True)
    with open(FILE + '.lock', 'w') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return
        if not entries:
            os.unlink(FILE)
            return
        state = tm.tidy(tm.load_json(FILE, {}), SHAPE)
        before = json.dumps(state, sort_keys=True)
        known = {a['id'] for a in res['aps']}
        state = {s: {i: r for i, r in x.items() if i in known} for s, x in state.items() if any(e['ssid'] == s for e in entries)}
        todo = due(state, entries, ids, ts)
        if todo:
            put_through(state, todo, res)
        if json.dumps(state, sort_keys=True) != before:
            tm.write_atomic(FILE, json.dumps(state, separators=(',', ':')))


def put_through(state, todo, res):
    import wifi
    import wifilog
    def read(i):
        try:
            return wifi.ask(wifi.client(i), 'wifi')
        except IOError:
            return None                         # it did not answer: next minute
    got = wifi.side_by_side(read, list(todo), wifi.READ_FOR)
    changes, busy = {}, False
    for i, names in todo.items():
        d = got.get(i)
        if not d:
            continue
        if d.get('pending'):
            busy = True
            continue
        ops = []
        for ssid, want in names.items():
            r = state[ssid][i]
            mine, r[3] = operations(d, ssid, want, r[3])
            if not mine:
                if r[2] > 0:                    # it took a change, and the access point shows it now
                    wifilog.event('times-on' if want else 'times-off', ap=i, a=ssid)
                r[2] = -1
            elif r[2] >= TRIES:
                r[2] = -1
                wifilog.event('times-failed', ap=i, a=ssid)
                print('Wi-Fi times: a network could not be switched %s' % ('on' if want else 'off'), file=sys.stderr)
            else:
                ops += mine
        if ops:
            changes[i] = {'rev': d.get('rev'), 'ops': ops}
    if not changes or busy:
        return
    if wifi.start_job(changes, by='times')['ok']:
        for i in changes:
            for ssid in todo[i]:
                if state[ssid][i][2] >= 0:
                    state[ssid][i][2] += 1
