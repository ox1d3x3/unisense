"""
    UniSense roaming help: each access point knows the others that have the same Wi-Fi

    A phone that looks for a better place may ask its access point which others there are (802.11k),
    and, where the access point has it, which one it would take (802.11v). Without an answer it has to
    listen on every channel first, so many devices stay with a far access point for too long. Here the
    access points are asked who they are, and each one gets the list of the others with that network,
    its own other band included. Only when somebody switched it on; no device is ever told to move, and
    none notices when the lists change. It is in no settings: a restart of the Wi-Fi forgets it, so it
    is said again when something changed, and every ten minutes.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import hashlib
import json
import os
import re
import sys
import time

import accesspoints as ap
import trafficmap as tm

FILE = os.path.join(ap.DIR, 'roam.json')
AGAIN = 600
API = 7                     # UniWRT 2.9
MAX_NEAR = 16               # neighbours in one list; a device would not try more
SHAPE = {'sig': '', 't': 0, 'aps': {'*': {'error': '', 'n': 0, 'trans': 0, 'nets': 0}}}
REPORT = re.compile(r'^([0-9a-f]{2}){13,128}\Z')


def mine(d):
    """[[interface, address, network name, report, does it have 802.11v]] of one access point"""
    out = []
    for x in d.get('own') if isinstance(d.get('own'), list) else []:
        if isinstance(x, list) and len(x) == 5 and all(isinstance(y, str) for y in x[:4]) and re.match(r'^[A-Za-z0-9._-]{1,15}\Z', x[0]) and ap.device_mac(x[1]) and REPORT.match(x[3]) and x[2]:
            out.append([x[0], ap.device_mac(x[1]), x[2], x[3], x[4] is True])
    return out[:32]


def lists(own):
    """own: {access point: mine()}. {access point: {interface: [[address, report] of the others with this network]}}"""
    every = [(i, x) for i, v in own.items() for x in v]
    out = {}
    for i, v in own.items():
        for dev, mac, ssid, _, _ in v:
            others = [(j != i, y) for j, y in every if y[2] == ssid and y[1] != mac]
            others.sort(key=lambda o: (not o[0], o[1][1]))      # other access points first
            out.setdefault(i, {})[dev] = [[y[1], y[3]] for _, y in others[:MAX_NEAR]]
    return out


def signature(res):
    what = sorted((a['id'], a['api'], sorted((r['dev'], r['ssid'], r['channel']) for r in a['radios'])) for a in res['aps'] if a['ok'] and a['manage'])
    return hashlib.sha256(json.dumps(what).encode()).hexdigest()[:16]


def shown():
    d = tm.tidy(tm.load_json(FILE, {}), SHAPE)
    return d.get('aps') or {}


def tick(on, res, ts=None):
    ts = time.time() if ts is None else ts
    if not on and not os.path.exists(FILE):
        return
    import wifi
    state = tm.tidy(tm.load_json(FILE, {}), SHAPE)
    ids = [a['id'] for a in res['aps'] if a['ok'] and a['manage'] and a['api'] >= API]
    if not on:
        # one that is away now forgets it by itself when its Wi-Fi restarts, and is not waited for
        wifi.side_by_side(lambda i: quiet(i, {'what': 'off'}), [i for i in ids if i in (state.get('aps') or {})], wifi.READ_FOR)
        os.unlink(FILE)
        return
    sig = signature(res)
    if state.get('sig') == sig and 0 <= ts - state.get('t', 0) < AGAIN:
        return
    got = wifi.side_by_side(lambda i: quiet(i, {'what': 'own'}), ids, wifi.READ_FOR)
    own = {i: mine(d) for i, d in got.items() if d and not d.get('error')}
    say = lists(own)
    put = wifi.side_by_side(lambda i: quiet(i, {'what': 'set', 'lists': say.get(i, {})}), list(own), wifi.READ_FOR)
    aps = {}
    for a in res['aps']:
        i = a['id']
        if not a['ok'] or not a['manage']:
            continue
        d = got.get(i) if i not in own else put.get(i)
        if a['api'] < API:
            aps[i] = {'error': 'old', 'n': 0, 'trans': 0, 'nets': 0}
        else:
            near = {y for v in say.get(i, {}).values() for y, _ in v} - {x[1] for x in own.get(i, [])}
            aps[i] = {'error': 'it did not answer' if not d else ap.text(d.get('error'), 40), 'n': len(near), 'trans': int(any(x[4] for x in own.get(i, []))), 'nets': len(own.get(i, []))}
    wrong = [v['error'] for v in aps.values() if v['error'] == 'it did not answer']
    os.makedirs(ap.DIR, mode=0o700, exist_ok=True)
    tm.write_atomic(FILE, json.dumps({'sig': '' if wrong else sig, 't': int(ts), 'aps': aps}, separators=(',', ':')))


def quiet(uuid, args):
    import wifi
    try:
        return wifi.ask(wifi.client(uuid), 'roam', args)
    except IOError as e:
        if str(e) == 'steered':
            return {'error': 'steered'}
        print('roaming help: %s' % e, file=sys.stderr)
        return None
