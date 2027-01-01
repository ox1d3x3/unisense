#!/usr/local/bin/python3
"""
    UniSense access points: who is connected to which OpenWrt access point, and how well.

    The firewall can't see Wi-Fi: every device behind an access point looks the same to it. An OpenWrt
    access point knows, so it is asked: by the Network Map and the Wi-Fi page while they are open (once
    per 30 seconds), and once a minute for the Wi-Fi history. Each access point made UniSense an account
    of its own with a pairing code (UniWRT: System > UniWRT Theme > UniSense firewall; plain OpenWrt:
    unisense-connect.sh). That account can call "unisense.ap status" and "names"; only where the access
    point's owner allowed managing it can also change the Wi-Fi (wifi.py) and keep devices off it.

    What goes there: the names and addresses this firewall knows for the devices on your network, so
    UniWRT's own map can show them too (an access point does not know them itself). They are sent only
    to an access point that shows them, and only when they changed.

    HTTPS is pinned to the certificate in the pairing code (tlspin.urlopen_only): another one stops the
    call before the key is sent. A session is used again until the router drops it, so an access point
    sees one sign-in, not one per poll.

    accesspoints.py status          all access points and their Wi-Fi devices, as JSON
    accesspoints.py test <uuid>     ask one now, whatever is cached or went wrong before
    accesspoints.py leave <uuid>    take the names back before the access point is removed
    accesspoints.py tick            every minute (profiles.py starts it, only when there is an access
                                    point): history, alerts, which devices stay off the Wi-Fi, and
                                    networks with times (wifitimes.py), lights and weekly restarts (wificare.py), roaming help (wifiroam.py)

    Blocked devices: a ban lasts five minutes on the access point and is renewed every minute. With
    the firewall off nobody stays locked out, and an access point that restarts gets them again.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import copy
import fcntl
import hashlib
import json
import os
import re
import sys
import threading
import time

import hostnames
import shield as sh
import trafficmap as tm

DIR = os.environ.get('UNISENSE_AP_DIR', '/var/db/unisense/accesspoints')
STATE_FILE = os.path.join(DIR, 'state.json')
PROFILES_STATE = os.environ.get('UNISENSE_PROFILES_STATE', '/var/db/unisense/profiles/state.json')
# aps: {uuid: what is kept per access point}, last: {mac: [uuid, network name, band, when]},
# prev: {mac: {uuid: [bytes received, when it connected there]}}
# cable: {mac: [uuid, port, when]} plugged in behind it; here: {mac: [uuid, network name, band, gone since]}, for the history
SHAPE = {'aps': {'*': {}}, 'last': {'*': []}, 'prev': {'*': {}}, 'cable': {'*': []}, 'here': {'*': []}, 't': 0, 'here_t': 0, 'pruned': 0}
MAX_APS = 16
FRESH = 8                   # several open maps share one answer
TIMEOUT = 5                 # an access point that is off must not hold up the others
DEADLINE = 12               # nor one that answers drop by drop: all of its calls together
LOCK_WAIT = 15              # for another page's poll; then the last known answer
WAIT_REFUSED = 60           # a refused key is not tried again on every poll
KEEP_LAST = 30 * 86400      # where a device was last connected
KEEP_MAX = 2000
NAMES_MAX = 500             # what the access point keeps
NAMES_BYTES = 60000         # its web server takes 64 KB
KEEP_CABLE = 30 * 60        # a quiet device drops out of a switch's table after a few minutes
BAN = 300                   # seconds; renewed every minute
MAX_BANS = 256
AWAY = 100                  # the every-minute run asked them this short a time ago
DOWN = 150                  # an access point is reported after the third minute without an answer
NOBODY = '0' * 32
UUID = re.compile(r'^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$')
RATE = 100000               # hostapd's ubus rates are in 10 bit/s: its driver already gives kbit/s, and OpenWrt's ubus.c takes that times 100
BANDS = {'2.4', '5', '6', '60'}

ODD = 'it did not answer like an OpenWrt access point'
GONE = 'this access point no longer knows UniSense. Make a new code there and add it again'


class Refused(IOError):
    pass


def device_mac(v):
    """one device's address, or None: an access point takes ff:ff:ff:ff:ff:ff for everyone"""
    m = hostnames.clean_mac(v) if isinstance(v, str) else None
    return m if m and not int(m[:2], 16) & 1 and m != '00:00:00:00:00:00' else None


def text(v, limit=64):
    return re.sub(r'[\x00-\x1f\x7f]', '', v)[:limit] if isinstance(v, str) else ''


def num(v, low=0, high=1 << 62):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v:
        return 0
    return max(low, min(high, v))


def settings(root):
    out = []
    node = root.find('OPNsense/unisense/accesspoints') if root is not None else None
    for a in (node.findall('aps/ap') if node is not None else []):
        if UUID.match(a.get('uuid', '')) and sh.text(a, 'url'):
            out.append({'id': a.get('uuid'), 'name': sh.text(a, 'name'), 'url': sh.text(a, 'url'),
                        'secret': sh.text(a, 'secret'), 'fp': sh.text(a, 'fingerprint')})
    return out[:MAX_APS]


def ident(cfg):
    """changes when it is paired again: what is kept of it is then of no use"""
    return hashlib.sha256(('%s %s %s' % (cfg['url'], cfg['secret'], cfg['fp'])).encode()).hexdigest()[:16]


# ---------------------------------------------------------------- one access point
class AP:
    def __init__(self, cfg, kept):
        self.cfg, self.kept = cfg, kept
        if kept.get('ident') != ident(cfg):
            kept.clear()
            kept['ident'] = ident(cfg)

    def _call(self, sid, obj, method, args, timeout=None):
        import http.client                  # only to ask an access point: every minute's tools read this file too
        import urllib.error
        import urllib.request

        import tlspin
        body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'call', 'params': [sid, obj, method, args]}, ensure_ascii=False).encode()
        req = urllib.request.Request(self.cfg['url'], data=body, headers={'Content-Type': 'application/json'}, method='POST')
        try:
            with tlspin.urlopen_only(req, self.cfg['fp'], timeout=timeout or TIMEOUT) as r:
                d = json.loads(r.read(2 << 20).decode('utf-8', 'replace'))
        except urllib.error.HTTPError as e:
            raise IOError('it answered %d: is this still the access point\'s address?' % e.code)
        except urllib.error.URLError as e:
            if isinstance(e.reason, tlspin.Changed):
                raise Refused('its certificate is not the one in the pairing code. If the router made a new one, add it again '
                              'with a new code; if not, something else may be answering at that address')
            raise IOError('no answer (%s)' % (getattr(e.reason, 'strerror', None) or e.reason))
        except OSError as e:
            raise IOError('no answer (%s)' % (e.strerror or e))
        except (ValueError, http.client.HTTPException, RecursionError):
            raise IOError(ODD)
        if not isinstance(d, dict):
            raise IOError(ODD)
        if isinstance(d.get('error'), dict):
            return -1, None                     # "Access denied": no such session (any more)
        res = d.get('result')
        if not isinstance(res, list) or not res or not isinstance(res[0], int):
            raise IOError(ODD)
        return res[0], res[1] if len(res) > 1 else None

    def _login(self):
        code, d = self._call(NOBODY, 'session', 'login', {'username': 'unisense', 'password': self.cfg['secret']})
        sid = d.get('ubus_rpc_session') if code == 0 and isinstance(d, dict) else None
        if not isinstance(sid, str) or not re.match(r'^[0-9a-f]{32}$', sid):
            raise Refused(GONE)
        self.kept['sid'] = sid

    def call(self, method, args=None, obj='unisense.ap', timeout=None):
        """with the session kept from the last poll; signs in when there is none or it ran out"""
        for attempt in (0, 1):
            fresh = not self.kept.get('sid')
            if fresh:
                self._login()
            code, d = self._call(self.kept['sid'], obj, method, args or {}, timeout)
            if code == 0 and isinstance(d, dict) and d.get('error') != 'not-paired':
                return d
            self.kept.pop('sid', None)
            if fresh:
                break
        if code == 0:
            raise Refused(GONE)
        if code in (3, 4):                      # no such method or object
            raise Refused('its UniSense helper is gone. Install UniWRT or run unisense-connect.sh there again')
        raise IOError('it refused the request (%s)' % code)

    def poll(self, names, force=False, bans=None):
        """asks it; keeps the answer, or what went wrong. bans: who must stay off the Wi-Fi (None: not now)"""
        k, now = self.kept, time.time()
        if not force and k.get('refused') and now - num(k.get('refused_at')) < WAIT_REFUSED:
            return
        try:
            d = self.call('status')
            sta, info, cable = stations(d), about(d), wired(d)
        except Refused as e:
            k.update(error=str(e), refused=True, refused_at=now, sta=[])
            return
        except IOError as e:
            k.update(error=str(e), refused=False, sta=[])
            return
        except Exception as e:                  # an answer no check here thought of: this one's problem only
            k.update(error=ODD, refused=False, sta=[])
            print('%s: %s' % (type(e).__name__, e), file=sys.stderr)
            return
        k.update(error='', refused=False, ok_at=int(now), sta=sta, info=info, wired=cable)
        if k['info']['uniwrt'] and names and d.get('names_sig') != names['sig']:
            try:
                self.call('names', names)
            except IOError as e:
                k['names_error'] = str(e)
            else:
                k.pop('names_error', None)
        g = info['guest']
        if bans is not None and info['manage'] and g and not g['ok'] and any(r['guest'] for r in info['radios']):
            # guests on the air without their rules ("firewall stop" on it, for example): put back at once
            print('the guest network of an access point lost its %s: asked for them again' % g['error'], file=sys.stderr)
            try:
                self.call('guest', {'on': True})
            except IOError as e:
                print('guest network: %s' % e, file=sys.stderr)
        h = info['home']
        if bans is not None and info['manage'] and h and not h['ok'] and any(r['home'] for r in info['radios']):
            print('the smart-home Wi-Fi of an access point lost its %s: asked for them again' % h['error'], file=sys.stderr)
            try:
                self.call('home', {'on': True})
            except IOError as e:
                print('smart-home Wi-Fi: %s' % e, file=sys.stderr)
        if bans is not None and info['manage'] and (bans or k.get('bans')):
            try:
                d = self.call('block', {'macs': bans, 'secs': BAN})
                if d.get('ok') is not True:
                    raise IOError(text(d.get('error')) or ODD)
            except IOError as e:
                k['bans_error'] = str(e)
            else:
                k['bans'] = len(bans)
                k['sta'] = [s for s in sta if s[0] not in bans]      # it was asked before they were sent away
                k.pop('bans_error', None)


def about(d):
    radios = []
    for r in d.get('radios') if isinstance(d.get('radios'), list) else []:
        if isinstance(r, dict) and text(r.get('ssid')):
            radios.append({'dev': text(r.get('dev'), 32), 'ssid': text(r.get('ssid')), 'band': r['band'] if isinstance(r.get('band'), str) and r['band'] in BANDS else '',
                           'channel': int(num(r.get('channel'), 0, 1000)), 'up': r.get('up') is not False,
                           # hostapd counts how busy the channel is from 0 to 255
                           'busy': None if r.get('busy') is None else round(num(r.get('busy'), 0, 255) / 2.55),
                           'wait': int(num(r.get('wait'), 0, 3600)), 'clients': int(num(r.get('clients'), 0, 10000)), 'guest': r.get('guest') is True, 'home': r.get('home') is True})
    mem = d.get('memory') if isinstance(d.get('memory'), list) and len(d['memory']) == 2 else [0, 0]
    macs = [hostnames.clean_mac(m) for m in [d.get('mac')] + (d.get('macs') if isinstance(d.get('macs'), list) else [])]
    return {'host': text(d.get('host')), 'model': text(d.get('model')), 'os': text(d.get('os')), 'uniwrt': text(d.get('uniwrt'), 20),
            'uptime': int(num(d.get('uptime'))), 'load': round(num(d.get('load'), 0, 10000), 2), 'mem': [int(num(mem[0])), int(num(mem[1]))],
            'manage': d.get('manage') is True, 'api': int(num(d.get('api'), 1, 99)), 'router': d.get('ap') is False, 'macs': list(dict.fromkeys(m for m in macs if m))[:65], 'radios': radios[:32], 'guest': guest(d), 'home': home(d), 'sys': machine(d)}


def machine(d):
    """how the access point itself does (from UniWRT 2.4 on, else None): processor and flash use, heat, network sockets, lights"""
    y = d.get('sys')
    if not isinstance(y, dict):
        return None
    flash = y['flash'] if isinstance(y.get('flash'), list) and len(y['flash']) == 2 else [0, 0]
    ports = [[text(p[0], 15), p[1] is True, int(num(p[2], 0, 1000000))] for p in (y['ports'] if isinstance(y.get('ports'), list) else [])[:16] if isinstance(p, list) and len(p) == 3 and text(p[0])]
    return {'cpu': None if y.get('cpu') is None else int(num(y['cpu'], 0, 100)), 'temp': int(num(y.get('temp'), 0, 200)), 'flash': [int(num(flash[0])), int(num(flash[1]))],
            'ports': ports, 'lights': y['lights'] if isinstance(y.get('lights'), bool) else None}


def guest(d):
    """its guest network, or None: does it stand (rules, addresses), and who has an address there"""
    g = d.get('guest')
    if not isinstance(g, dict):
        return None
    leases = {}
    for e in g.get('leases') if isinstance(g.get('leases'), list) else []:
        if isinstance(e, list) and len(e) == 3 and device_mac(e[0]) and len(leases) < 256:
            leases[device_mac(e[0])] = [text(e[2]).replace('<', '').replace('>', ''), text(e[1], 15)]
    return {'ok': g.get('ok') is True, 'error': text(g.get('error'), 20), 'rate': int(num(g.get('rate'), 0, 10000)), 'leases': leases}


def home(d):
    """its smart-home Wi-Fi, or None: are its rules in place, may its devices use the Internet, and who may use them"""
    h = d.get('home')
    if not isinstance(h, dict):
        return None
    macs = [device_mac(m) for m in (h.get('macs') if isinstance(h.get('macs'), list) else [])[:256]]
    return {'ok': h.get('ok') is True, 'error': text(h.get('error'), 20), 'inet': h.get('inet') is True, 'who': 'some' if h.get('who') == 'some' else 'all', 'macs': sorted({m for m in macs if m})}


def stations(d):
    """[mac, network name, band, channel, signal dBm (None: the driver does not say), Mbit/s down, up, bytes received,
    kind of Wi-Fi, is it a guest network]"""
    nets = {r['dev']: r for r in about(d)['radios']}
    out = []
    for s in d.get('stations') if isinstance(d.get('stations'), list) else []:
        if not isinstance(s, list) or len(s) < 7 or not isinstance(s[0], str) or not isinstance(s[1], str):
            continue
        mac, net = hostnames.clean_mac(s[0]), nets.get(s[1])
        gen = s[7] if len(s) > 7 and s[7] in (4, 5, 6) and not isinstance(s[7], bool) else 0      # Wi-Fi 4, 5, 6 (or newer); 0: older, or not told
        if mac and net:
            # the router's view: what it sends (tx) is the device's download
            out.append([mac, net['ssid'], net['band'], net['channel'], int(num(s[2], -120, 0)) or None, round(num(s[4]) / RATE), round(num(s[3]) / RATE), int(num(s[5])), gen, net['guest']])
    return out[:1024]


def wired(d):
    """[[mac, port]] of what is plugged in behind it; None: it can't tell"""
    if not isinstance(d.get('wired'), list):
        return None
    out = []
    for e in d['wired'][:1024]:
        if isinstance(e, list) and len(e) == 2 and device_mac(e[0]):
            out.append([device_mac(e[0]), text(e[1], 15)])
    return out


# ---------------------------------------------------------------- names for the access points
def names_for(root):
    """{sig, names: {mac: [name, address]}} of the devices on the network now: the Network Map's names first"""
    try:
        with open(PROFILES_STATE) as f:
            seen = json.load(f).get('devices')
    except (OSError, ValueError, AttributeError):
        seen = None
    known = hostnames.names(root)
    nm = root.find('OPNsense/unisense/networkmap') if root is not None else None
    for d in (nm.findall('devices/device') if nm is not None else []):
        mac = hostnames.clean_mac(sh.text(d, 'mac'))
        if mac and sh.text(d, 'name') and not sh.text(d, 'made'):        # not a switch added by hand
            known[mac] = sh.text(d, 'name')
    devices = seen if isinstance(seen, dict) else {}
    recent = sorted((m for m in devices if isinstance(devices[m], dict)), key=lambda m: (-num(devices[m].get('last')), m))
    out, size = {}, 0
    for mac in recent + sorted(m for m in known if m not in devices):
        ips = devices[mac].get('ips') if mac in devices else None       # {address: when it was seen there}
        ip = max(((num(t), i) for i, t in ips.items() if ':' not in i), default=(0, ''))[1] if isinstance(ips, dict) else ''
        name = text(known.get(mac, '')).replace('<', '').replace('>', '')
        if not hostnames.clean_mac(mac) or not (name or ip):
            continue
        size += len(name.encode()) + len(ip) + 32
        if len(out) >= NAMES_MAX or size > NAMES_BYTES:
            break
        out[mac] = [name, ip]
    sig = hashlib.sha256(json.dumps(out, sort_keys=True).encode()).hexdigest()[:32]
    return {'sig': sig, 'names': out}


# ---------------------------------------------------------------- together
def place(state, aps, now):
    """{mac: where it is connected}. A phone that moved may still be listed by the access point it left
    (for up to five minutes): the one whose counter moves, else the one it joined last, has it"""
    here = {}
    for a in aps:
        for s in state['aps'].get(a['id'], {}).get('sta') or []:
            if isinstance(s, list) and len(s) >= 8:
                here.setdefault(s[0], []).append((a['id'], s))
    prev, state['prev'] = state['prev'], {}
    out = {}
    for mac, list_ in here.items():
        old = prev.get(mac) if isinstance(prev.get(mac), dict) else {}
        best, kept = None, {}
        for ap, s in list_:
            o = old.get(ap)
            o = o if isinstance(o, list) and len(o) == 2 and s[7] >= num(o[0]) else None     # counters start again: joined again
            joined = num(o[1]) if o else now
            if ap not in kept or s[7] > kept[ap][0]:
                kept[ap] = [s[7], joined]
            rank = (bool(o) and s[7] > num(o[0]) or not o and bool(old), joined, s[4] or -200)
            if best is None or rank > best[0]:
                best = (rank, ap, s)
        state['prev'][mac] = kept
        ap, s = best[1], best[2]
        out[mac] = {'ap': ap, 'ssid': s[1], 'band': s[2], 'channel': s[3], 'signal': s[4], 'down': s[5], 'up': s[6], 'now': True, 't': int(now),
                    'gen': s[8] if len(s) > 8 else 0, 'guest': len(s) > 9 and s[9] is True}
        state['last'][mac] = [ap, s[1], s[2], int(now)]
    ids = {a['id'] for a in aps}
    last = {m: v for m, v in state['last'].items() if len(v) == 4 and v[0] in ids and now - num(v[3]) < KEEP_LAST}
    if len(last) > KEEP_MAX:
        last = dict(sorted(last.items(), key=lambda x: -x[1][3])[:KEEP_MAX])
    state['last'] = last
    for mac, v in last.items():
        out.setdefault(mac, {'ap': v[0], 'ssid': v[1], 'band': v[2], 'now': False, 't': int(v[3])})
    return out


def cabled(state, aps, wifi, now):
    """{mac: {ap, port}}: plugged in behind an access point. Behind a chain of them a device is on the
    cable of each, and so is every Wi-Fi device of the farther ones: Wi-Fi goes first, then the
    access point with the fewest on its cables, which is the nearest"""
    ids = {a['id'] for a in aps}
    seen = state['cable'] = {m: v for m, v in state['cable'].items() if len(v) == 3 and v[0] in ids and 0 <= now - num(v[2]) < KEEP_CABLE}
    lists = sorted(((len(state['aps'].get(a['id'], {}).get('wired') or []), a['id']) for a in aps))
    found = {}
    for _, ap in lists:
        own = set((state['aps'].get(ap, {}).get('info') or {}).get('macs') or [])
        for mac, port in state['aps'].get(ap, {}).get('wired') or []:
            if mac not in own:
                found.setdefault(mac, [ap, port, int(now)])
    seen.update(found)
    for m in [m for m, w in wifi.items() if w['now']]:
        seen.pop(m, None)
    return {m: {'ap': v[0], 'port': v[1]} for m, v in seen.items()}


def answer(state, aps, now=None):
    now = time.time() if now is None else now
    wifi = place(state, aps, now)
    cable = cabled(state, aps, wifi, now)
    out = []
    for a in aps:
        k = state['aps'].get(a['id'], {})
        info = k.get('info') if isinstance(k.get('info'), dict) else {}
        out.append(dict(info, id=a['id'], name=a['name'], page=re.sub(r'^(https?://[^/]+).*$', r'\1/', a['url']), tls=a['url'].startswith('https:'),
                        ok=not k.get('error') and bool(k.get('ok_at')), error=k.get('error') or '', seen=int(num(k.get('ok_at'))),
                        manage=bool(info.get('manage')), bans=int(num(k.get('bans'))), bans_error=k.get('bans_error') or '',
                        clients=sum(1 for w in wifi.values() if w['now'] and w['ap'] == a['id'])))
    return {'ok': True, 't': int(now), 'aps': out, 'wifi': wifi, 'cable': cable}


def load():
    state = tm.tidy(tm.load_json(STATE_FILE, {}), SHAPE) if os.path.exists(STATE_FILE) else {}
    for k, v in SHAPE.items():
        state.setdefault(k, type(v)())
    return state


def save(state):
    """root only: it holds the sessions"""
    fd = os.open(STATE_FILE + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(state, f, separators=(',', ':'))
    os.replace(STATE_FILE + '.tmp', STATE_FILE)


def ask_all(ask, state, names, force, bans=None):
    """asks them side by side, each on a copy of what is kept: one that is not done in time changes nothing"""
    jobs = []
    for a in ask:
        job = AP(a, copy.deepcopy(state['aps'].get(a['id'], {})))
        th = threading.Thread(target=job.poll, args=(names, force, bans), daemon=True)
        th.start()
        jobs.append((a, job, th))
    end = time.monotonic() + DEADLINE
    for a, job, th in jobs:
        th.join(max(0, end - time.monotonic()))
        if th.is_alive():
            kept = state['aps'].get(a['id'], {})
            state['aps'][a['id']] = dict(kept, ident=ident(a), error='it is too slow to answer', refused=False, sta=[])
        else:
            state['aps'][a['id']] = job.kept


def tell(aps, before, state):
    """a problem that is new goes to the dev logs (stderr), once and without the access point's name"""
    for i, a in enumerate(aps, 1):
        err = state['aps'].get(a['id'], {}).get('error') or ''
        if err and err != before.get(a['id']):
            print('access point %d of %d: %s' % (i, len(aps), err), file=sys.stderr)


def locked(lock):
    """a second page waits for the first one's answer, but not forever"""
    end = time.monotonic() + LOCK_WAIT
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            if time.monotonic() > end:
                return False
            time.sleep(0.05)


def to_ask(aps, state, only, force, minute):
    """which ones to ask now. One that has been away for minutes is left to the every-minute run: a page
    that asked it too would only wait for it, and shows what is known at once instead"""
    if only:
        return [a for a in aps if a['id'] == only]
    if force or minute:
        return aps
    now, age = time.time(), time.time() - state['t']
    if 0 <= age < FRESH and all(state['aps'].get(a['id'], {}).get('ident') == ident(a) for a in aps):
        return []

    def away(a):
        k = state['aps'].get(a['id'], {})
        return k.get('ident') == ident(a) and k.get('error') and k.get('down') and now - num(k['down']) >= DOWN and 0 <= age < AWAY
    return [a for a in aps if not away(a)]


def run(only=None, force=False, minute=False):
    """minute: the every-minute run, which also keeps blocked devices off and writes the history"""
    root = sh.config_root()
    aps = settings(root)
    if not aps:                                 # nothing connected: nothing to do, nothing to write
        return {'ok': True, 't': int(time.time()), 'aps': [], 'wifi': {}, 'cable': {}}
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    if not (only or force or minute):           # nobody to ask: no need to wait for another run either
        state = load()
        if not to_ask(aps, state, only, force, minute):
            return answer(state, aps)
    with open(os.path.join(DIR, 'lock'), 'w') as lock:
        mine = locked(lock)
        state = load()
        ids = {a['id'] for a in aps}
        state['aps'] = {i: k for i, k in state['aps'].items() if i in ids}
        if not mine:
            return answer(state, aps)
        ask = to_ask(aps, state, only, force, minute)
        if ask:
            before = {i: k.get('error') for i, k in state['aps'].items()}
            ask_all(ask, state, names_for(root), force, wanted_bans(root) if minute else None)
            tell(aps, before, state)
            if not only:
                state['t'] = int(time.time())
        res = answer(state, aps)
        lines = down(state, aps, root) if minute else []
        if minute:
            try:
                import wifilog
                wifilog.minute(state, res, options(root)['history'])
            except Exception as e:              # the history must never stop the rest
                print('Wi-Fi history: %s: %s' % (type(e).__name__, e), file=sys.stderr)
        if ask:
            save(state)
    if lines:
        notify(root, lines)
    return res


# ---------------------------------------------------------------- every minute
def options(root):
    node = root.find('OPNsense/unisense/accesspoints') if root is not None else None
    return {'wifi_block': sh.text(node, 'wifi_block') == '1', 'history': sh.text(node, 'history', '1') != '0', 'roam': sh.text(node, 'roam') == '1'}


def wanted_bans(root, ts=None):
    """who has to stay off the Wi-Fi now: blocked and quarantined devices when that is on, and the
    devices of a profile in its bedtime where "Wi-Fi off too" is on"""
    import profiles
    cfg, ts = profiles.settings(root), profiles.now() if ts is None else ts
    macs = list(cfg['blocked'] + cfg['quarantine']) if options(root)['wifi_block'] else []
    for p in cfg['profiles']:
        if p.get('wifi_off') and profiles.profile_state(p, ts)[0] == 'bedtime':
            macs += p['devices']
    return [m for m in dict.fromkeys(macs) if device_mac(m)][:MAX_BANS]


def shown_name(root, cfg, info):
    """the name it has on the Network Map, else the one it was connected with"""
    macs = set((info or {}).get('macs') or [])
    nm = root.find('OPNsense/unisense/networkmap')
    for d in (nm.findall('devices/device') if nm is not None else []):
        if sh.text(d, 'name') and hostnames.clean_mac(sh.text(d, 'mac')) in macs:
            return sh.text(d, 'name')
    return cfg['name']


def down(state, aps, root):
    """an access point that stopped answering, and one that is back: told once"""
    now, lines = time.time(), []
    for a in aps:
        k = state['aps'].get(a['id'], {})
        name = shown_name(root, a, k.get('info'))
        if k.get('error'):
            since = k.setdefault('down', int(now))
            if now - num(since) >= DOWN and not k.get('told') and k.get('ok_at'):
                k['told'] = True
                lines.append(('ap-off', a['id'], str(int(num(since))), '%s has not answered since %s.' % (name, time.strftime('%H:%M', time.localtime(num(since))))))
        elif k.get('ok_at'):
            if k.pop('told', None):
                lines.append(('ap-on', a['id'], '', '%s is back.' % name))
            k.pop('down', None)
    return lines


def notify(root, lines):
    import profiles
    import wifilog
    for kind, ap, since, _ in lines:
        wifilog.event(kind, ap=ap, a=since)
    if not profiles.settings(root)['events'].get('wifi'):
        return
    with profiles.Locked():
        st = profiles.load_state()
        profiles.queue(st, 'wifi', [x[-1] for x in lines])
        profiles.save_state(st)


def leave(uuid):
    """the names this firewall gave it go; the account stays until "Disconnect" there"""
    cfg = [a for a in settings(sh.config_root()) if a['id'] == uuid]
    if not cfg:
        return {'ok': False, 'error': 'unknown access point'}
    res = {'ok': False, 'error': 'it is too slow to answer'}

    def go():
        try:
            AP(cfg[0], {}).call('names', {'sig': '', 'names': {}})
            res.update(ok=True, error='')
        except IOError as e:
            res['error'] = str(e)
    th = threading.Thread(target=go, daemon=True)
    th.start()
    th.join(DEADLINE)
    return dict(res)


def main(argv):
    cmd = argv[0] if argv else 'status'
    if cmd == 'status':
        res = run()
    elif cmd == 'tick':
        res = run(minute=True)
        import wifitimes
        root = sh.config_root()
        wifitimes.tick(root, res)
        import wificare
        wificare.tick(root, res)
        import wifiroam
        wifiroam.tick(options(root)['roam'], res)
        return 0
    elif cmd in ('test', 'leave') and len(argv) == 2 and UUID.match(argv[1]):
        res = leave(argv[1]) if cmd == 'leave' else run(argv[1], True)
    else:
        res = {'ok': False, 'error': 'usage: accesspoints.py status | test <uuid> | leave <uuid> | tick'}
    json.dump(res, sys.stdout, separators=(',', ':'), ensure_ascii=False)
    return 0


if __name__ == '__main__':
    try:  # dev logs: records this run when turned on (see devlog.py)
        import devlog
        devlog.watch('accesspoints')
    except Exception:  # noqa: BLE001
        pass
    sys.exit(main(sys.argv[1:]))
