"""
    UniSense access point care: its lights off between two times, and a restart once a week

    Both only where somebody switched them on (the settings of the access point), by this firewall's
    clock, and looked at every minute (accesspoints.py tick). Like the Wi-Fi times: the lights are
    touched at a switching moment only, so what is done by hand holds until the next one, and an
    access point that was away gets it when it is back. A restart that could not be done within half
    an hour is left out until next week: nobody wants it at breakfast instead.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import json
import os
import sys
import time

import accesspoints as ap
import shield as sh
import trafficmap as tm
from wifitimes import HHMM, minutes

FILE = os.path.join(ap.DIR, 'care.json')
WITHIN = 1800               # seconds after its time in which a restart may still be done
AWAKE = 3600                # it started less than this ago: a restart would do nothing for it
TRIES = 10
SHAPE = {'*': {'dark': [], 'restart': []}}     # {access point: {dark: [from, to, dark or not, tries (-1: done)], restart: [day, at, the last one that is dealt with]}}


def settings(root):
    """{access point: {dark: [from, to] or None, restart: [day (1 is Monday), at] or None}}, only those with one of them"""
    out = {}
    node = root.find('OPNsense/unisense/accesspoints') if root is not None else None
    for a in (node.findall('aps/ap') if node is not None else []):
        start, end, day, at = (sh.text(a, k) for k in ('dark_from', 'dark_to', 'restart_day', 'restart_at'))
        e = {'dark': [start, end] if HHMM.match(start) and HHMM.match(end) and start != end else None,
             'restart': [int(day), at] if day in tuple('1234567') and HHMM.match(at) else None}
        if ap.UUID.match(a.get('uuid', '')) and (e['dark'] or e['restart']):
            out[a.get('uuid')] = e
    return out


def is_dark(e, ts):
    t = time.localtime(ts)
    now, a, b = t.tm_hour * 60 + t.tm_min, minutes(e[0]), minutes(e[1])
    return a <= now < b if a < b else now >= a or now < b


def last_time(e, ts):
    """the last moment this restart should have been"""
    t = time.localtime(ts)
    for back in range(9):
        at = time.mktime((t.tm_year, t.tm_mon, t.tm_mday - back, int(e[1][:2]), int(e[1][3:]), 0, 0, 0, -1))
        if at <= ts and time.localtime(at).tm_wday + 1 == e[0]:
            return int(at)
    return 0


def lights(a, k, e, ts):
    """k: what is remembered of this access point"""
    import wifi
    want = is_dark(e, ts)
    d = k.get('dark')
    if not (isinstance(d, list) and len(d) == 4 and d[:3] == [e[0], e[1], want]):
        d = k['dark'] = [e[0], e[1], want, 0]
    if d[3] < 0:
        return
    if a['sys'].get('lights') is None or a['sys']['lights'] != want or d[3] >= TRIES:
        d[3] = -1                               # it can't switch them, or they are as they should be
        return
    d[3] += 1
    wifi.ask(wifi.client(a['id']), 'tool', {'what': 'dark' if want else 'lights'})


def restart(a, k, e, ts):
    import wifi
    import wifilog
    at, r = last_time(e, ts), k.get('restart')
    if not (isinstance(r, list) and len(r) == 3 and r[:2] == e and isinstance(r[2], int)):
        r = k['restart'] = [e[0], e[1], at]     # just switched on or changed: never for a moment that is over
    if r[2] >= at:
        return
    if ts - at > WITHIN or a['uptime'] < AWAKE:
        r[2] = at
        if a['uptime'] >= AWAKE:
            wifilog.event('restart-late', ap=a['id'])
        return
    c = wifi.client(a['id'])
    with open(wifi.JOB_LOCK, 'w') as lock:      # held until it is told, so that no change starts meanwhile
        if wifi.job_running(lock):
            return
        if a['api'] >= 6:
            try:
                run = wifi.versions(wifi.ask(c, 'update', {'what': 'status'}, timeout=10))['run']
            except IOError:
                run = None                      # without UniWRT there is no updater
            if run and run['state'] == 'running':
                return
        wifi.ask(c, 'reboot')
    r[2] = at
    wifilog.event('restart-plan', ap=a['id'])


def tick(root, res, ts=None):
    ts = time.time() if ts is None else ts
    want = settings(root)
    if not want and not os.path.exists(FILE):
        return
    state = tm.tidy(tm.load_json(FILE, {}), SHAPE)
    before = json.dumps(state, sort_keys=True)
    state = {i: k for i, k in state.items() if any(a['id'] == i for a in res['aps'])}
    for a in res['aps']:
        e, k = want.get(a['id'], {'dark': None, 'restart': None}), state.setdefault(a['id'], {})
        if not e['restart']:
            k.pop('restart', None)
        if not (a['ok'] and a['manage'] and a.get('sys') is not None):
            continue
        try:
            if e['dark']:
                lights(a, k, e['dark'], ts)
            elif isinstance(k.get('dark'), list) and len(k['dark']) == 4:
                if k['dark'][2] and a['sys'].get('lights') is False:      # no nights any more, and these made them dark
                    import wifi
                    wifi.ask(wifi.client(a['id']), 'tool', {'what': 'lights'})
                k.pop('dark')
            if e['restart']:
                restart(a, k, e['restart'], ts)
        except IOError as err:                  # next minute
            print('access point care: %s' % err, file=sys.stderr)
    state = {i: k for i, k in state.items() if k}
    if json.dumps(state, sort_keys=True) != before:
        os.makedirs(ap.DIR, mode=0o700, exist_ok=True)
        tm.write_atomic(FILE, json.dumps(state, separators=(',', ':')))
    if not state and not want and os.path.exists(FILE):
        os.unlink(FILE)
