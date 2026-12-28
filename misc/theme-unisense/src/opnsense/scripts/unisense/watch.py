#!/usr/local/bin/python3
"""UniSense: keep watch, the devices that should always be there (cameras, a NAS, a printer).

    watch.py tick      every minute, started by profiles.py while devices are watched

One ping per watched device a minute. A device is there when it answers, or while an access point has it
on its Wi-Fi. One that never answers a ping counts by its entry in the firewall's ARP table, which goes
about 20 minutes after it left. It is reported after three minutes away, once, and when it is back.
Nothing is changed on the network.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import fcntl
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import accesspoints as ap  # noqa: E402
import profiles  # noqa: E402
import shield as sh  # noqa: E402
import trafficmap as tm  # noqa: E402

FILE = profiles.WATCH_FILE
PING = os.environ.get('UNISENSE_PING', '/sbin/ping')
SHAPE = {'t': 0, 'devs': {'*': {}}}
MOST = 20                   # devices (the same number in ProfilesController)
OFTEN = 30                  # a save starts the minute's work too: not sooner than this after the last look
GAP = 300                   # no look for longer than this (the firewall was off): count again from now
AWAY = 150                  # reported at the third minute without a sign of it
ARP_LIFE = 1320             # FreeBSD forgets an address 20 minutes after the device last answered for it
KEEP = 30 * 86400
OUTS_MAX = 200


def num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else 0


def load():
    st = tm.tidy(tm.load_json(FILE, {}), SHAPE) if os.path.exists(FILE) else {}
    return {'t': num(st.get('t')), 'devs': st.get('devs') or {}}


def ping(ip):
    try:
        return subprocess.run([PING, '-n', '-c', '1', '-t', '2', ip], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=5).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def on_wifi(root, now):
    """(the devices the access points have right now, whether one of them does not answer)"""
    aps = ap.settings(root)
    if not aps:
        return set(), False
    state = ap.load()
    fresh = {a['id'] for a in aps if not state['aps'].get(a['id'], {}).get('error') and now - num(state['aps'].get(a['id'], {}).get('ok_at')) <= 130}
    macs = {s[0] for i in fresh for s in state['aps'][i].get('sta') or [] if isinstance(s, list) and s}
    return macs, len(fresh) < len(aps)


def v4(ips):
    return sorted(i for i in ips if ':' not in i)


def look(macs, devs, kept, inside=None):
    """{mac: (it answered a ping, it is in the ARP table, the address asked)}"""
    seen = profiles.neighbours(inside)
    ask = {}
    for m in macs:
        ips = v4(seen.get(m, ()))
        if not ips:
            old = (kept.get(m) or {}).get('ips') or {}      # (profiles.py remembers them for a day)
            ips = sorted(v4(old), key=lambda i: -num(old[i]))[:1] or [i for i in [(devs.get(m) or {}).get('ip')] if isinstance(i, str) and i]
        ask[m] = ips[:3]
    todo = [(m, i) for m, ips in ask.items() for i in ips]
    with ThreadPoolExecutor(max_workers=MOST) as pool:
        hit = [x for x, ok in zip(todo, pool.map(lambda x: ping(x[1]), todo)) if ok]
    # whose address it is now: another device may have got it meanwhile
    seen = profiles.neighbours(inside)
    owner = {i: m for m, ips in seen.items() for i in ips}
    good = {m: i for m, i in hit if owner.get(i, m) == m}
    return {m: (m in good, bool(v4(seen.get(m, ()))), good.get(m) or (ask[m] or [''])[0]) for m in macs}


def step(st, macs, blocked, looked, wifi, trouble, now):
    """one look -> [(mac, 'off' | 'on', since, how long)] that are news"""
    news, old = [], st['devs']
    gap = now - st['t'] > GAP or now < st['t']
    devs = {}
    for m in macs:
        k = devs[m] = old.get(m) if isinstance(old.get(m), dict) else {'since': int(now)}
        k.setdefault('since', int(now))
        outs = [o for o in (k.get('outs') if isinstance(k.get('outs'), list) else [])
                if isinstance(o, list) and len(o) == 2 and num(o[0]) and (not o[1] or num(o[1]) > now - KEEP)]
        k['outs'] = outs[-OUTS_MAX:]
        gone = bool(k['outs']) and not k['outs'][-1][1]
        if m in blocked:                # the firewall itself does not reach it: no judgement, no message
            k['ref'] = int(now)
            if gone:
                k['outs'][-1][1] = int(now)
            continue
        pinged, arp, ip = looked.get(m, (False, False, ''))
        if ip:
            k['ip'] = ip
        proof = num(k.get('proof'))
        if pinged or m in wifi:
            here = True
            k['proof'], k['by'] = int(now), 'ping' if pinged else 'wifi'
        else:
            # it stopped answering: what the ARP table still knows proves nothing, unless it never answered,
            # was written after its last answer, or an access point that had it can't be asked
            here = arp and (not proof or now - proof > ARP_LIFE or (k.get('by') == 'wifi' and trouble))
        if here:
            k['ok'] = k['ref'] = int(now)
            if gone:
                k['outs'][-1][1] = int(now)
                news.append((m, 'on', k['outs'][-1][0], now - k['outs'][-1][0]))
            continue
        if gap or 'ref' not in k:
            k['ref'] = int(now)
        if not gone and num(k.get('ok')) and now - num(k['ref']) >= AWAY:       # never seen since it is watched: no news
            k['outs'].append([int(k['ref']), 0])
            news.append((m, 'off', k['ref'], 0))
    st['devs'], st['t'] = devs, int(now)
    return news


def long(secs):
    m = max(1, int(round(secs / 60)))
    h, d = m // 60, m // 1440
    return '%d d %d h' % (d, h % 24) if d else '%d h %d min' % (h, m % 60) if h else '%d min' % m


def tell(news, cfg, ips):
    lines = []
    for m, what, since, secs in news:
        name = profiles.device_label(cfg, m, [ips.get(m)] if ips.get(m) else ())
        lines.append('%s is offline since %s.' % (name, time.strftime('%H:%M', time.localtime(since))) if what == 'off' else
                     '%s is back after %s.' % (name, long(secs)))
    with profiles.Locked():
        st = profiles.load_state()
        profiles.queue(st, 'watch', lines)
        profiles.save_state(st)


def tick(now=None):
    now = time.time() if now is None else now
    os.makedirs(os.path.dirname(FILE), exist_ok=True)
    with open(FILE + '.lock', 'a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return []                   # the last look is still going on
        st = load()
        if 0 <= now - st['t'] < OFTEN:
            return []
        root = sh.config_root()
        cfg = profiles.settings(root)
        macs = cfg['watched'][:MOST]
        if not macs:                    # nothing left to watch: profiles.py stops starting this
            if os.path.exists(FILE):
                os.unlink(FILE)
            return []
        wifi, trouble = on_wifi(root, now)
        ask = [m for m in macs if m not in cfg['blocked']]
        looked = look(ask, st['devs'], profiles.load_state().get('devices', {}))
        news = step(st, macs, set(cfg['blocked']), looked, wifi, trouble, now)
        tm.write_atomic(FILE, json.dumps(st, separators=(',', ':')))
    if news:
        tell(news, cfg, {m: k.get('ip') for m, k in st['devs'].items()})
        # the dev logs get how many, not which
        print('keep watch: %d away, %d back' % (sum(n[1] == 'off' for n in news), sum(n[1] == 'on' for n in news)), file=sys.stderr)
    return news


def main(argv):
    if argv != ['tick']:
        print('usage: watch.py tick', file=sys.stderr)
        return 2
    tick()
    return 0


if __name__ == '__main__':
    try:  # dev logs: records this run when turned on (see devlog.py)
        import devlog
        devlog.watch('watch')
    except Exception:  # noqa: BLE001
        pass
    sys.exit(main(sys.argv[1:]))
