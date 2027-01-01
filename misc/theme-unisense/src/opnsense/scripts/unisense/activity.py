#!/usr/local/bin/python3
"""UniSense: Activity, what happened on the network.

    activity.py list [days]     outages, restarts, new devices, alerts, Wi-Fi changes and updates (JSON)
    activity.py device <mac>    one device's last 24 hours: data by the hour, signal, what happened (JSON)

Nothing runs for this page and nothing is asked of the network: it reads what the every-minute jobs
already keep (Internet samples, the Wi-Fi history, watched devices, Shield, profiles, updates) and puts it in order.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import accesspoints as ap  # noqa: E402
import internet  # noqa: E402
import profiles  # noqa: E402
import shield as sh  # noqa: E402
import trafficmap as tm  # noqa: E402
import update  # noqa: E402
import watch  # noqa: E402
import wifilog  # noqa: E402

DAYS_MAX = 30
EVENTS_MAX = 300
NOW_GAP = 300               # an outage whose last sample is this young is still going on
WIFI = ('changed', 'undone', 'restart', 'restart-plan', 'restart-late', 'update', 'backup', 'times-on', 'times-off', 'times-failed')


def num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else 0


def spans(v):
    """[[from, to], ...] as they should be: a damaged entry is left out"""
    return [[int(x[0]), int(x[1])] for x in v if isinstance(x, list) and len(x) >= 2 and num(x[0]) > 0 and num(x[1]) >= num(x[0])] if isinstance(v, list) else []


def share(outs, since, start, now):
    """the part of the time since start (or since it is watched) without an outage, in per cent"""
    a = max(start, since)
    if now <= a:
        return None
    off = sum(max(0, min(o[1] or now, now) - max(o[0], a)) for o in outs)
    return round(100 * (1 - min(off, now - a) / (now - a)), 2)


def lane(kind, ident, name, outs, since, start, now):
    outs = [o for o in outs if (o[1] or now) > start]
    return {'kind': kind, 'id': ident, 'name': name, 'since': int(since), 'outs': outs, 'up': share(outs, since, start, now),
            'down': int(outs[-1][0]) if outs and not outs[-1][1] else 0}


def from_internet(start, now):
    d = internet.load()
    rows = d.get('m') or []
    since = num(d.get('outs_since')) or (rows[0][0] if rows else now)
    outs = spans(d.get('outs')) if 'outs' in d else [[o['from'], o['to']] for o in internet.outages(rows)]
    if outs and rows and rows[-1][5] == 2 and now - outs[-1][1] <= NOW_GAP:
        outs[-1][1] = 0
    boots = spans(d.get('boots'))
    ev = [{'t': a, 'end': b, 'kind': 'internet'} for a, b in outs] + [{'t': b, 'kind': 'boot', 'off': b - a} for a, b in boots]
    return ev, [lane('internet', '', '', outs, since, start, now), lane('firewall', '', '', boots, since, start, now)]


def from_wifi(root, start, now):
    ev, lanes, aps = [], [], ap.settings(root)
    if not aps:
        return ev, lanes
    state = ap.load()
    names = {a['id']: ap.shown_name(root, a, state['aps'].get(a['id'], {}).get('info')) for a in aps}
    rows = wifilog.rows("SELECT t, kind, ap, a FROM event WHERE mac = '' AND t >= ? ORDER BY id", (int(now - wifilog.KEEP_EVENTS),))
    seen = dict(wifilog.rows('SELECT ap, min(t) FROM radio GROUP BY ap', ()))
    for i, name in names.items():
        outs = []
        for t, kind, who, a in rows:
            if who != i:
                continue
            if kind == 'ap-off':
                # told after some minutes: it says since when (1.54 and older did not)
                outs.append([int(a) if str(a).isdigit() else int(t - ap.DOWN), 0])
            elif kind == 'ap-on' and outs and not outs[-1][1]:
                outs[-1][1] = int(t)
            elif kind in WIFI:
                ev.append({'t': int(t), 'kind': 'wifi', 'what': kind, 'name': name, 'a': str(a or '')[:64]})
        kept = state['aps'].get(i, {})
        if not kept.get('error') and outs and not outs[-1][1]:       # it answers, and its return was not written down
            outs.pop()
        first = min([num(seen.get(i)) or now] + [o[0] for o in outs])
        ev += [{'t': a, 'end': b, 'kind': 'ap', 'name': name} for a, b in outs]
        lanes.append(lane('ap', i, name, outs, first, start, now))
    return ev, lanes


def from_watch(cfg, start, now):
    """the devices you keep watch on: each has a line of its own"""
    ev, lanes, devs = [], [], watch.load()['devs']
    for m in cfg['watched']:
        k = devs.get(m)
        if not isinstance(k, dict):
            k = {}
        name = profiles.name_of(cfg, m) or str(k.get('ip') or m)
        outs = [[int(o[0]), int(num(o[1]))] for o in (k.get('outs') if isinstance(k.get('outs'), list) else [])
                if isinstance(o, list) and len(o) == 2 and num(o[0]) > 0]
        x = lane('device', m, name, outs, num(k.get('since')) or now, start, now)
        if not num(k.get('ok')):
            x.update(up=None, new=True)         # nothing seen of it since it is watched
        if m in cfg['blocked']:
            x.update(blocked=True)
        ev += [{'t': a, 'end': b, 'kind': 'gone', 'mac': m, 'name': name} for a, b in outs]
        lanes.append(x)
    return ev, lanes


def from_devices(cfg, st):
    """a device's first time here; the first day only learned who lives here"""
    learned = num(st.get('learned'))
    ev = []
    for mac, t in (st.get('known') or {}).items():
        if learned and num(t) >= learned + profiles.LEARN:
            ips = sorted((st.get('devices', {}).get(mac) or {}).get('ips', {}), key=lambda x: (':' in x, x))
            ev.append({'t': int(t), 'kind': 'new', 'mac': mac, 'name': profiles.name_of(cfg, mac), 'ip': ips[0] if ips else ''})
    return ev


def from_shield(labels):
    st = tm.load_json(sh.STATE_FILE, {}, sh.STATE_SHAPE)
    ev = []
    for e in st.get('events') or []:
        if not isinstance(e, dict) or not num(e.get('ts')):
            continue
        k = e.get('kind')
        if k == 'alert':
            ev.append({'t': int(e['ts']), 'kind': 'alert', 'name': labels.get(e.get('device'), e.get('device') or ''), 'remote': e.get('remote') or '',
                       'org': e.get('org') or '', 'cc': e.get('cc') or '', 'source': e.get('source') or ''})
        elif k == 'ids':
            ev.append({'t': int(e['ts']), 'kind': 'ids', 'name': '' if e.get('door') else labels.get(e.get('device'), e.get('device') or ''), 'sig': str(e.get('sig') or '')[:160],
                       'remote': e.get('remote') or '', 'org': e.get('org') or '', 'dir': e.get('dir') or '', 'stopped': bool(e.get('stopped'))})
        elif k in ('list-error', 'list-back', 'tables-error', 'tables-back'):
            ev.append({'t': int(e['ts']), 'kind': k, 'name': str(e.get('name') or '')[:80]})
    days = {d: sum(num(v) for k, v in c.items() if k in sh.KINDS + sh.EXT_KINDS and k.endswith('-in'))
            for d, c in (st.get('days') or {}).items() if isinstance(c, dict)}
    # who asked and what became of it, never which site: this page is seen by more people than that one
    for r in tm.load_json(sh.REQUESTS_FILE, []) or []:
        if isinstance(r, dict) and num(r.get('t')):
            ev.append({'t': int(r['t']), 'kind': 'request', 'name': str(r.get('name') or '')[:64], 'status': str(r.get('status') or '')})
    return ev, days


def from_updates():
    d = update.load()
    past = d.get('history')
    past = [x for x in past if isinstance(x, dict)] if isinstance(past, list) else []
    past = past or [d.get('last') or {}]
    return [{'t': int(x['done']), 'kind': 'update', 'version': str(x.get('version') or ''), 'from': str(x.get('from') or ''), 'ok': bool(x.get('ok')),
             'error': str(x.get('error') or '')[:200]} for x in past if num(x.get('done'))]


def collect(days, now=None):
    now = int(time.time() if now is None else now)
    start = now - days * 86400
    root = sh.config_root()
    cfg, st = profiles.settings(root), profiles.load_state()
    ev, lanes, blocked, missing = [], [], {}, []

    def part(name, work):
        """one source that can't be read leaves the others alone"""
        try:
            return work()
        except Exception as e:                  # noqa: BLE001
            missing.append(name)
            print('activity, %s: %s: %s' % (name, type(e).__name__, e), file=sys.stderr)
            return None
    for name, work in (('internet', lambda: from_internet(start, now)), ('wifi', lambda: from_wifi(root, start, now)),
                       ('watch', lambda: from_watch(cfg, start, now))):
        got = part(name, work)
        if got:
            ev += got[0]
            lanes += got[1]
    ev += part('devices', lambda: from_devices(cfg, st)) or []
    got = part('shield', lambda: from_shield(profiles.ip_labels(st, cfg)))
    if got:
        ev += got[0]
        blocked = got[1]
    ev += part('updates', from_updates) or []
    ev = sorted((e for e in ev if (e.get('end', e['t']) or now) >= start and e['t'] <= now + 60), key=lambda e: e['t'], reverse=True)
    first = time.strftime('%Y-%m-%d', time.localtime(start))
    return {'ok': True, 'now': now, 'days': days, 'lanes': lanes, 'events': ev[:EVENTS_MAX], 'more': max(0, len(ev) - EVENTS_MAX),
            'blocked': {d: n for d, n in blocked.items() if d >= first}, 'channels': sorted(profiles.channels(cfg)), 'missing': missing}


def device(mac, now=None):
    """for the Network Map's panel. Alerts are only counted in: what they were about is Shield's to tell"""
    now = int(time.time() if now is None else now)
    start, first = now - 86400, now // 3600 * 3600 - 23 * 3600
    missing = []

    def part(name, work, empty):
        try:
            return work()
        except Exception as e:                  # noqa: BLE001
            missing.append(name)
            print('activity, device, %s: %s: %s' % (name, type(e).__name__, e), file=sys.stderr)
            return empty

    def data():
        out = [[first + i * 3600, 0, 0] for i in range(24)]
        got = (tm.load_devices().get('m') or {}).get(mac) or {}
        for b in got.get('h') or []:
            i = (int(b[0]) - first) // 3600
            if 0 <= i < 24:
                out[i][1] += int(b[1])
                out[i][2] += int(b[2])
        return out if got else []

    def signal():
        sums = {}
        for t, sig in wifilog.rows('SELECT t, sig FROM sample WHERE mac = ? AND t >= ? ORDER BY t', (mac, first)):
            if num(sig):
                a = sums.setdefault(min(47, (int(t) - first) // 1800), [0, 0, 0])
                a[0] += sig
                a[1] += 1
                a[2] = min(a[2], sig)
        return [[round(sums[i][0] / sums[i][1]), sums[i][2]] if i in sums else None for i in range(48)] if sums else []

    def wifi():
        root = sh.config_root()
        aps = ap.settings(root)
        known = ap.load()['aps'] if aps else {}
        names = {a['id']: ap.shown_name(root, a, known.get(a['id'], {}).get('info')) for a in aps}
        return [{'t': int(t), 'kind': k, 'ap': names.get(i, ''), 'from': names.get(a, a) if k == 'moved' else str(a or '')[:64], 'band': str(b or '')}
                for t, k, i, a, b in wifilog.rows("SELECT t, kind, ap, a, b FROM event WHERE mac = ? AND t >= ? AND kind IN ('joined', 'moved', 'band', 'left') ORDER BY id DESC LIMIT 200", (mac, start))]

    def others():
        root = sh.config_root()
        cfg, st = profiles.settings(root), profiles.load_state()
        ev = [{'t': a, 'end': b, 'kind': 'gone'} for a, b in
              [[int(o[0]), int(num(o[1]))] for o in ((watch.load()['devs'].get(mac) or {}).get('outs') or []) if isinstance(o, list) and len(o) == 2 and num(o[0])]] if mac in cfg['watched'] else []
        ev += [{'t': e['t'], 'kind': 'new'} for e in from_devices(cfg, st) if e['mac'] == mac]
        ips = set((st.get('devices', {}).get(mac) or {}).get('ips', {}))
        seen = tm.load_json(sh.STATE_FILE, {}, sh.STATE_SHAPE).get('events') or []
        ev += [{'t': int(e['ts']), 'kind': 'alert'} for e in seen if isinstance(e, dict) and e.get('kind') in ('alert', 'ids') and e.get('device') in ips and num(e.get('ts'))]
        return [e for e in ev if (e.get('end', e['t']) or now) >= start]
    ev = part('wifi', wifi, []) + part('events', others, [])
    return {'ok': True, 'now': now, 'mac': mac, 'data': part('data', data, []), 'signal': part('signal', signal, []),
            'events': sorted(ev, key=lambda e: e['t'], reverse=True)[:60], 'missing': missing}


def main(argv):
    if len(argv) == 2 and argv[0] == 'device' and wifilog.MAC.match(argv[1]):
        json.dump(device(argv[1]), sys.stdout, separators=(',', ':'), ensure_ascii=False)
        return 0
    if not argv or argv[0] != 'list':
        print('usage: activity.py list [days] | device <mac>', file=sys.stderr)
        return 2
    try:
        days = max(1, min(DAYS_MAX, int(argv[1])))
    except (IndexError, ValueError):
        days = 7
    json.dump(collect(days), sys.stdout, separators=(',', ':'), ensure_ascii=False)
    return 0


if __name__ == '__main__':
    try:  # dev logs: records this run when turned on (see devlog.py)
        import devlog
        devlog.watch('activity')
    except Exception:  # noqa: BLE001
        pass
    sys.exit(main(sys.argv[1:]))
