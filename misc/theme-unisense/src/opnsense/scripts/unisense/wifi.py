#!/usr/local/bin/python3
"""
    UniSense Wi-Fi: the settings of your access points, read from them and changed on them

    Only for access points whose owner allowed managing (UniWRT: System > UniWRT Theme > UniSense
    firewall > Allow managing). They keep their own settings: nothing of it is stored here, no Wi-Fi
    password either, so what you change in LuCI shows up here and the other way round.

    wifi.py status                  access points, devices with their names, and the page's settings
    wifi.py get                     the settings of all of them, without passwords, and what their radios can do
    wifi.py apply <file>            changes from the page (JSON; the file is read once and deleted): starts a job
    wifi.py check                   how that job is doing
    wifi.py key <uuid> <network>    one network's password, to show or share it
    wifi.py why <mac>               why is this device slow? (wifiwhy.py; takes a few seconds)
    wifi.py kick <mac>              disconnects a device once, so that it connects again
    wifi.py scan <uuid> <radio>     other networks nearby, and the channels with the least of them
    wifi.py reboot <uuid>
    wifi.py updates                 what the access points know about new versions of UniWRT and OpenWrt
    wifi.py update <uuid> <what>    check: look again; start: let UniWRT's own updater install the new UniWRT
    wifi.py backup <uuid>           its settings in one file, straight to the page: nothing of it is kept here

    A change is sent to each access point in one piece. The access point undoes it by itself after 90
    seconds (longer where 5 GHz has to listen for radar first), unless this job has seen every
    network come back and says so. When one does not come
    back, the job asks for the undo at once.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import fcntl
import json
import os
import re
import secrets
import socket
import stat
import subprocess
import sys
import threading
import time
import urllib.parse

import accesspoints as ap
import shield as sh
import trafficmap as tm

JOB_FILE = os.path.join(ap.DIR, 'job.json')
JOB_LOCK = os.path.join(ap.DIR, 'job.lock')
FROM_PAGE = re.compile(r'^(/[A-Za-z0-9._-]+)+/unisense-wifi-[A-Za-z0-9]{6,64}$')      # tempnam(): 6 characters, 19 since PHP 8.4
NAME = re.compile(r'^[A-Za-z0-9_]{1,64}$')
READ_FOR = 20               # seconds for reading one access point's settings
SCAN_FOR = 25
GUEST_FOR = 25              # seconds for the guest network's rules and addresses to stand
MAX_MINE = 64               # devices that may use the smart-home ones (what the access point takes)
DNS_PORT = int(os.environ.get('UNISENSE_GUEST_DNS_PORT', '53'))
SETTLE = 4                  # the access point restarts its Wi-Fi a second after its answer
EVERY = 2
CHANNEL_FOR = 30            # after that another channel than asked for is fine (radar, a full channel)
GIVE_UP = 75                # seconds; the access point goes back by itself 15 later
RADAR = range(52, 145)      # 5 GHz channels where a radio listens for a minute before it sends…
WEATHER = range(120, 129)   # …or for ten, in many countries. hostapd shows nothing meanwhile


def configured():
    return ap.settings(sh.config_root())


def client(uuid):
    cfg = [a for a in configured() if a['id'] == uuid]
    if not cfg:
        raise IOError('unknown access point')
    if not cfg[0]['url'].startswith('https:'):
        raise IOError('managing needs HTTPS on the access point')
    return ap.AP(cfg[0], {})


def ask(c, method, args=None, **kw):
    """the helper's answer, or an IOError with its reason (a short word the page explains)"""
    d = c.call(method, args, **kw)
    if d.get('error'):
        e = IOError(ap.text(d['error'], 40))
        e.reason, e.at = ap.text(d['error'], 40), d.get('at')
        raise e
    return d


def side_by_side(work, items, limit):
    """{item: result}; what is not done in time is missing"""
    out = {}

    def go(i):
        out[i] = work(i)
    th = [threading.Thread(target=go, args=(i,), daemon=True) for i in items]
    for x in th:
        x.start()
    end = time.monotonic() + limit
    for x in th:
        x.join(max(0, end - time.monotonic()))
    return dict(out)


# ---------------------------------------------------------------- reading
def band_of(mhz):
    return '2.4' if mhz < 3000 else '5' if mhz < 5925 else '6' if mhz < 7200 else '60'


def widths(modes, now):
    """{MHz: htmode}: in the kind of Wi-Fi the radio uses now, else the newest it can do"""
    out = {}
    kinds = ['EHT', 'HE', 'VHT', 'HT']
    cur = re.match(r'^(EHT|HE|VHT|HT)', now or '')
    if cur:
        kinds.remove(cur.group(1))
        kinds.insert(0, cur.group(1))
    for kind in reversed(kinds):
        for m in modes:
            x = re.match(r'^(EHT|HE|VHT|HT)(20|40|80|160|320)$', m) if isinstance(m, str) else None
            if x and x.group(1) == kind:
                out[x.group(2)] = m
    if cur:                                     # never change the kind by the way: only widths of the kind it has
        out = {w: m for w, m in out.items() if m.startswith(cur.group(1))} or out
    return out


def radio(c, r):
    out = {'id': ap.text(r.get('id'), 64), 'band': r.get('band') if r.get('band') in ap.BANDS else '', 'channel': ap.text(str(r.get('channel')), 4) or 'auto',
           'width': ap.text(r.get('width'), 10), 'power': int(r['power']) if isinstance(r.get('power'), int) else None,
           'country': ap.text(r.get('country'), 2), 'on': r.get('on') is True, 'channels': [], 'widths': {}, 'powers': []}
    out['radar'] = silence(out)
    try:
        info = c.call('info', {'device': out['id']}, obj='iwinfo')
        out['widths'] = widths(info.get('htmodes') if isinstance(info.get('htmodes'), list) else [], out['width'])
        out['country'] = out['country'] or ap.text(info.get('country'), 2)
        for f in c.call('freqlist', {'device': out['id']}, obj='iwinfo').get('results') or []:
            ch = int(ap.num(f.get('channel'), 0, 999)) if isinstance(f, dict) else 0
            if ch and f.get('restricted') is not True and band_of(ap.num(f.get('mhz'))) == out['band']:
                out['channels'].append({'n': ch, 'dfs': out['band'] == '5' and ch in RADAR})
        out['powers'] = sorted({int(ap.num(p.get('dbm'), 0, 60)) for p in c.call('txpowerlist', {'device': out['id']}, obj='iwinfo').get('results') or [] if isinstance(p, dict)})
    except IOError:
        pass                                    # without iwinfo: what it is set to can still be shown
    return out


def network(n):
    old = n.get('old') is True                  # WPA, alone or with WPA2 (UniWRT 2.8 tells): may be changed, is never offered
    return {'id': ap.text(n.get('id'), 64), 'radio': ap.text(n.get('radio'), 64), 'ssid': ap.text(n.get('ssid'), 32), 'security': 'old' if old else ap.text(n.get('security'), 10),
            'lan': ap.text(n.get('lan'), 64), **{k: n.get(k) is True for k in ('hidden', 'isolate', 'on', 'has_key', 'guest', 'home')}, 'simple': n.get('simple') is True or old}


def rows(v):
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def read_one(uuid):
    try:
        c = client(uuid)
        d = ask(c, 'wifi')
        p = d.get('pending') if isinstance(d.get('pending'), dict) else None
        f = d.get('features') if isinstance(d.get('features'), dict) else {}
        return {'ok': True, 'rev': ap.text(d.get('rev')), 'radios': [radio(c, r) for r in rows(d.get('radios'))[:8]], 'nets': [network(n) for n in rows(d.get('nets'))[:64]],
                'others': int(ap.num(d.get('others'))), 'lans': [ap.text(x) for x in d.get('lans') or [] if isinstance(x, str)][:32],
                'sae': f.get('sae') is True, 'owe': f.get('owe') is True, 'guest': f.get('guest') is True, 'home': f.get('home') is True, 'pending': int(ap.num(p.get('left'))) if p else None}
    except IOError as e:
        return {'ok': False, 'error': str(e)}
    except Exception as e:                      # noqa: BLE001 an answer nobody thought of: this one's problem only
        print('%s: %s' % (type(e).__name__, e), file=sys.stderr)
        return {'ok': False, 'error': ap.ODD}


def cmd_get():
    res = ap.run()
    ids = [a['id'] for a in res['aps'] if a['ok'] and a['manage']]
    got = side_by_side(read_one, ids, READ_FOR)
    return {'ok': True, 'aps': {i: got.get(i) or {'ok': False, 'error': 'it is too slow to answer'} for i in ids}}


def cmd_status():
    import profiles
    import wificare
    import wifiroam
    import wifitimes
    root = sh.config_root()
    res = ap.run()
    cfg = profiles.settings(root)
    opt = ap.options(root)
    res.update(names=ap.names_for(root)['names'] if res['aps'] else {}, labels=cfg['names'], blocked=cfg['blocked'] + [m for m in cfg['quarantine'] if m not in cfg['blocked']],
               options={'wifi_block': opt['wifi_block'], 'history': opt['history'], 'roam': opt['roam'], 'ev_wifi': cfg['events']['wifi'], 'channels': sorted(profiles.channels(cfg))},
               bedtime=[p['name'] for p in cfg['profiles'] if p['wifi_off'] and p['bedtime']])
    for a in res['aps']:
        a['name'] = ap.shown_name(root, a, a)
        for mac, who in ((a.get('guest') or {}).pop('leases', None) or {}).items():      # only the access point knows its guests
            res['names'].setdefault(mac, who)
    res['times'] = wifitimes.shown(root)
    res['care'] = wificare.settings(root)
    res['roam'] = wifiroam.shown() if opt['roam'] else {}
    return res


# ---------------------------------------------------------------- changing
def take(path):
    """what the page wants, from a file only it and root can read; gone after this"""
    if not FROM_PAGE.match(path or ''):
        raise IOError('no such file')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(f.fileno())
        os.unlink(path)
        if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 or st.st_size > 1 << 18:
            raise IOError('unexpected file')
        d = json.loads(f.read().decode())
    aps = d.get('aps') if isinstance(d, dict) else None
    if not isinstance(aps, dict) or not 1 <= len(aps) <= ap.MAX_APS:
        raise IOError('nothing to change')
    for uuid, x in aps.items():
        if not ap.UUID.match(uuid) or not isinstance(x, dict) or not isinstance(x.get('rev'), str) or not isinstance(x.get('ops'), list) or not (x['ops'] or 'rate' in x or 'home' in x):
            raise IOError('nothing to change')
        if 'rate' in x and (isinstance(x['rate'], bool) or not isinstance(x['rate'], int) or not 0 <= x['rate'] <= 1000):
            raise IOError('nothing to change')
        if 'home' in x and not good_home(x['home']):
            raise IOError('nothing to change')
    return {u: {k: x[k] for k in ('rev', 'ops', 'rate', 'home') if k in x} for u, x in aps.items()}


def good_home(h):
    """{inet, who, macs}: may smart devices use the Internet, and who may use them"""
    return isinstance(h, dict) and set(h) == {'inet', 'who', 'macs'} and isinstance(h['inet'], bool) and h['who'] in ('all', 'some') and isinstance(h['macs'], list) and \
        len(h['macs']) <= MAX_MINE and all(ap.device_mac(m) == m for m in h['macs'])


def write_job(job):
    fd = os.open(JOB_FILE + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(job, f, separators=(',', ':'))
    os.replace(JOB_FILE + '.tmp', JOB_FILE)


def job_running(f):
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return False
    except OSError:
        return True


def cmd_apply(path):
    return start_job(take(path))


def start_job(changes, by=''):
    """by: 'times' when a network's hours do it, not a person"""
    known = {a['id'] for a in configured()}
    if any(u not in known for u in changes):
        raise IOError('unknown access point')
    os.makedirs(ap.DIR, mode=0o700, exist_ok=True)
    with open(JOB_LOCK, 'w') as lock:
        if job_running(lock):
            return {'ok': False, 'error': 'busy'}
        job = {'id': secrets.token_hex(8), 't': int(time.time()), 'by': by, 'done': False, 'aps': {u: {'state': 'sending'} for u in changes}}
        write_job(job)
        # the child holds the same lock until it is done; the changes (with passwords) go through a pipe
        p = subprocess.Popen([sys.executable, os.path.abspath(__file__), 'job'], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True, pass_fds=(lock.fileno(),))
        p.stdin.write(json.dumps({'job': job, 'changes': changes}).encode())
        p.stdin.close()
    return {'ok': True, 'job': job}


def cmd_check():
    job = tm.load_json(JOB_FILE, {})
    if not job.get('id') or not isinstance(job.get('aps'), dict):
        return {'ok': True, 'job': None}
    if not job.get('done'):
        with open(JOB_LOCK, 'a') as f:
            if not job_running(f):
                job = tm.load_json(JOB_FILE, job)
                if not job.get('done'):         # it was stopped halfway: the access point goes back by itself
                    job.update(done=True, lost=True, aps={u: x if x.get('state') in ('kept', 'failed', 'undone') else {'state': 'failed' if x.get('state') in ('sending', 'guest', 'home') else 'undone', 'missing': []} for u, x in job['aps'].items()})
    return {'ok': True, 'job': job}


def silence(r):
    """how long this radio may stay silent before it sends, because of radar (seconds)"""
    if r.get('band') != '5' or r.get('on') is not True:
        return 0
    if not str(r.get('channel')).isdigit():
        return 60                               # it chooses by itself, maybe one of those
    used = block(int(r['channel']), int(re.sub(r'\D', '', str(r.get('width'))) or 20))
    return 600 if used & set(WEATHER) else 60 if used & set(RADAR) else 0


def patience(d, ops):
    """how long the networks may take to come back after these changes"""
    radios = {r.get('id'): dict(r) for r in rows(d.get('radios'))}
    nets = {n.get('id'): n for n in rows(d.get('nets'))}
    touched = set()
    for op in ops:
        rid = op.get('radio') if op.get('op') == 'add' else op.get('id') if op.get('op') == 'radio' else (nets.get(op.get('id')) or {}).get('radio')
        if rid in radios:
            touched.add(rid)
            if op.get('op') == 'radio':
                radios[rid].update({k: v for k, v in op.items() if k in ('channel', 'width', 'on')})
            elif op.get('on') is not False:
                radios[rid]['on'] = True
    return GIVE_UP + max([silence(radios[r]) for r in touched] or [0])


def wanted(d):
    """{(band, name): channel or None}: the networks that have to be on the air with these settings"""
    radios = {r.get('id'): r for r in rows(d.get('radios')) if r.get('on') is True}
    out = {}
    for n in rows(d.get('nets')):
        r = radios.get(n.get('radio'))
        if r and n.get('on') is True:
            ch = str(r.get('channel'))
            out[(r.get('band'), ap.text(n.get('ssid'), 32))] = int(ch) if ch.isdigit() and int(ch) else None
    return out


def on_air(d):
    out = {}
    for r in ap.about(d)['radios']:
        if r['up'] or r['wait']:
            out[(r['band'], r['ssid'])] = r
    return out


def answers_names(server, port=53, name=b'openwrt'):
    """does it answer DNS? A question for openwrt.org, any proper answer will do"""
    ident = secrets.token_bytes(2)
    q = ident + b'\x01\x00\x00\x01' + bytes(6) + bytes([len(name)]) + name + b'\x03org\x00\x00\x01\x00\x01'
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2)
            s.connect((server, port))
            for _ in range(2):
                s.send(q)
                try:
                    r = s.recv(600)
                except socket.timeout:
                    continue
                return r[:2] == ident and r[2] & 0x80 and r[3] & 15 in (0, 3)
    except OSError:
        pass
    return False


def name_server(url):
    """who should answer the guests' names: this firewall, at the address the access point sees, when it
    answers DNS there (then its filters count for guests too). Else '': the access point's own"""
    to = urllib.parse.urlsplit(url)
    try:
        with socket.create_connection((to.hostname, to.port or 443), timeout=3) as s:
            me = s.getsockname()[0]
    except (OSError, ValueError):
        return ''
    return me if re.match(r'^[0-9.]+$', me) and answers_names(me, DNS_PORT) else ''


def guest_ready(c, x, say):
    """the guest network itself comes first: its rules and addresses have to stand before its Wi-Fi goes on the air"""
    say('guest')
    g = (ap.about(ask(c, 'status')).get('guest') or {})
    args = {'on': True, 'dns': name_server(c.cfg['url'])}
    if 'rate' in x:
        args['rate'] = x['rate']
    ask(c, 'guest', args)
    good, end = 0, time.monotonic() + GUEST_FOR
    while time.monotonic() < end:
        time.sleep(1)
        try:
            g = ap.about(ask(c, 'status')).get('guest') or {}
        except IOError:
            continue
        good = good + 1 if g.get('ok') and g.get('rate') == args.get('rate', g.get('rate')) else 0
        if good >= 2:
            return
    e = IOError('guest-' + (g.get('error') or 'network'))
    e.reason = str(e)
    raise e


def home_ready(c, x, say):
    """the rules that keep smart devices apart come first, too"""
    say('home')
    want = x.get('home') or {}
    ask(c, 'home', dict(want, on=True))
    h, good, end = {}, 0, time.monotonic() + GUEST_FOR
    while time.monotonic() < end:
        time.sleep(1)
        try:
            h = ap.about(ask(c, 'status')).get('home') or {}
        except IOError:
            continue
        same = all(h.get(k) == (sorted(set(v)) if k == 'macs' else v) for k, v in want.items())
        good = good + 1 if h.get('ok') and same else 0
        if good >= 2:
            return
    e = IOError('home-' + (h.get('error') or 'rules'))
    e.reason = str(e)
    raise e


def has_guests(d, kind='guest'):
    return any(n.get(kind) is True for n in rows(d.get('nets')))


def change(uuid, x, say):
    """sends one access point its change and sees it through. say(state, ...) tells the page"""
    c = client(uuid)
    before = ask(c, 'wifi')
    guests = any(o.get('op') == 'add' and o.get('guest') is True for o in x['ops'] if isinstance(o, dict))
    if guests or 'rate' in x:
        try:
            guest_ready(c, x, say)
        except IOError:
            if not has_guests(before):
                tidy_guests(c)
            raise
        if not x['ops']:
            return say('kept')
    homes = {n.get('id') for n in rows(before.get('nets')) if n.get('home') is True}
    needs = any(o.get('home') is True or o.get('on') is True and o.get('id') in homes for o in x['ops'] if isinstance(o, dict))
    if needs or 'home' in x:
        try:
            home_ready(c, x, say)
        except IOError:
            if not homes:
                tidy_guests(c, kind='home')
            raise
        if not x['ops']:
            return say('kept')
    done = False
    try:
        done = send(c, x, before, say)
    finally:
        if needs or homes:
            tidy_guests(c, 1 if done or homes else 4, 'home')
        # none left (deleted, or a new one did not come up): its network goes too
        if guests or has_guests(before):
            tidy_guests(c, 1 if done or has_guests(before) else 4)


def tidy_guests(c, tries=1, kind='guest'):
    try:
        while has_guests(ask(c, 'wifi'), kind):
            tries -= 1
            if tries < 1:
                return
            time.sleep(EVERY)                   # an undo takes a moment
        ask(c, kind, {'on': False})
    except IOError as e:
        if getattr(e, 'reason', '') != 'in-use':
            print('%s network: %s' % (kind, e), file=sys.stderr)


def send(c, x, before, say):
    """the change itself, seen through. True: kept"""
    # one that is not on the air already is not this change's fault
    for _ in range(4):
        broken = set(wanted(before)) - set(on_air(ask(c, 'status')))
        if not broken:
            break
        time.sleep(EVERY)                       # or it is only just coming back from the change before
    start = time.monotonic()
    limit = patience(before, x['ops'])
    d = ask(c, 'wifi_set', {'rev': x['rev'], 'ops': x['ops'], 'secs': limit + 15})
    token = d['token']
    limit = min(limit, d['undo'] - 15) if isinstance(d.get('undo'), int) else GIVE_UP
    radar = limit > GIVE_UP
    say('waiting')
    now = ask(c, 'wifi')
    want, missing, good = wanted(now), {}, 0
    apart = [k for k in ('guest', 'home') if any(n.get(k) is True and n.get('on') is True for n in rows(now.get('nets')))]
    time.sleep(SETTLE)
    while time.monotonic() - start < limit:
        spent = time.monotonic() - start
        try:
            d = ask(c, 'status')
            air, safe = on_air(d), all((ap.about(d)[k] or {}).get('ok') for k in apart)
        except ap.Refused:
            raise
        except IOError:                         # reached over the Wi-Fi that restarts, or busy with it
            air = None
        if air is not None:
            missing = {k: ch for k, ch in want.items() if k not in air or ch and not air[k]['wait'] and air[k]['channel'] != ch and spent < CHANNEL_FOR}
            lost = set(missing) - broken
            good = 0 if lost or not safe else good + 1
            if good >= 2:
                break
            say('waiting', missing=sorted('%s (%s GHz)' % (k[1], k[0]) for k in lost), radar=limit - GIVE_UP if radar and any(k[0] == '5' for k in lost) and spent > 8 else 0)
        time.sleep(EVERY)
    if good < 2:
        try:
            ask(c, 'wifi_undo', {'token': token})
        except IOError:
            pass                                # it does so by itself
        return say('undone', missing=sorted('%s (%s GHz)' % (k[1], k[0]) for k in set(missing) - broken))
    while True:
        try:
            ask(c, 'wifi_keep', {'token': token})
            break
        except IOError as e:
            if getattr(e, 'reason', '') == 'undone' or time.monotonic() - start > limit + 13:
                return say('undone', missing=[])
            time.sleep(1)
    air = on_air(ask(c, 'status'))
    say('kept', radar=max([r['wait'] for r in air.values()] or [0]), still=sorted('%s (%s GHz)' % (k[1], k[0]) for k in broken if k in want and k not in air))
    return True


def cmd_job():
    d = json.loads(sys.stdin.buffer.read().decode())
    job, lock = d['job'], threading.Lock()

    def one(uuid):
        def say(state, **kw):
            with lock:
                job['aps'][uuid] = dict(kw, state=state)
                write_job(job)
        try:
            change(uuid, d['changes'][uuid], say)
        except IOError as e:
            print('access point change: %s' % e, file=sys.stderr)
            at = getattr(e, 'at', None)
            # sent, then lost: it goes back by itself
            state = 'undone' if job['aps'][uuid]['state'] == 'waiting' else 'failed'
            say(state, error=getattr(e, 'reason', '') or str(e), at=at if isinstance(at, int) else None)
        except Exception as e:                  # noqa: BLE001
            print('access point change: %s: %s' % (type(e).__name__, e), file=sys.stderr)
            say('undone' if job['aps'][uuid]['state'] == 'waiting' else 'failed', error=ap.ODD)
    side_by_side(one, list(d['changes']), 960)
    job['done'] = True
    write_job(job)
    # for the dev logs: how it ended, and nothing of what it was about
    import devlog
    devlog.event('note', msg='%s: %s' % ('by its times' if job.get('by') == 'times' else 'from the page', ', '.join(
        '%s%s' % (x['state'], ' (%s)' % (x['error'] if re.match(r'^[a-z-]{1,24}$', str(x['error'])) else 'in words') if x['state'] != 'kept' and x.get('error') else '') for x in job['aps'].values())))
    import wifilog
    for uuid, x in job['aps'].items():
        if x['state'] != 'kept' or job.get('by') != 'times':          # that writes its own line when it is done
            wifilog.event('changed' if x['state'] == 'kept' else 'undone', ap=uuid)
    ap.run(minute=True)                         # Wi-Fi that restarted has forgotten who is blocked
    return None


# ---------------------------------------------------------------- one thing at a time
def cmd_key(uuid, net):
    d = ask(client(uuid), 'wifi_key', {'id': net})
    return {'ok': True, 'key': d['key'] if isinstance(d.get('key'), str) else ''}


def cmd_kick(mac):
    mac = ap.device_mac(mac)
    w = ap.run()['wifi'].get(mac) if mac else None
    if not w or not w['now']:
        return {'ok': False, 'error': 'gone'}
    ask(client(w['ap']), 'kick', {'mac': mac})
    return {'ok': True}


def cmd_why(mac):
    import wifiwhy
    return wifiwhy.why(mac)


def cmd_reboot(uuid):
    ask(client(uuid), 'reboot')
    import wifilog
    wifilog.event('restart', ap=uuid)
    return {'ok': True}


def cmd_tool(uuid, what):
    """small things on the access point: find (blink), dark, lights, wifi (restarts only that), log"""
    d = ask(client(uuid), 'tool', {'what': what})
    if what == 'log':                           # for the page alone: it is full of names and addresses
        return {'ok': True, 'lines': [ap.text(x, 400) for x in d.get('lines') or [] if isinstance(x, str)][-300:]}
    if what == 'wifi':
        import wifilog
        wifilog.event('restart', ap=uuid, a='wifi')
    return {'ok': True}


def versions(d):
    """what UniWRT's updater said, as the page needs it. fw: OpenWrt itself, which is only told, never installed from here"""
    s = d.get('state') if isinstance(d.get('state'), dict) else {}
    fw, go = (s.get(k) if isinstance(s.get(k), dict) else {} for k in ('fw', 'run'))

    def why(v):
        return [[ap.text(b.get('id'), 20), ap.text(b.get('a'), 80), ap.text(b.get('b'), 80)] for b in rows(v)[:8]]
    return {'version': ap.text(s.get('version'), 20), 'latest': ap.text(s.get('latest'), 20), 'update': s.get('update') is True, 'block': why(s.get('block')),
            'notes': [ap.text(n, 200) for n in (s.get('notes') if isinstance(s.get('notes'), list) else [])[:8] if isinstance(n, str)],
            'checked': int(ap.num(s.get('checked'))), 'checking': s.get('checking') is True, 'error': ap.text(s.get('error'), 200),
            'fw': {'version': ap.text(fw.get('version'), 30), 'latest': ap.text(fw.get('latest'), 30), 'kind': ap.text(fw.get('kind'), 10), 'page': fw.get('asu') is True, 'block': why(fw.get('block'))},
            'run': {k: ap.text(go.get(k), 300) for k in ('state', 'step', 'from', 'to', 'line')} if go else None}


def cmd_updates():
    ids = [a['id'] for a in ap.run()['aps'] if a['ok'] and a['manage'] and a['api'] >= 6]

    def one(uuid):
        try:
            return versions(ask(client(uuid), 'update', {'what': 'status'}, timeout=10))
        except IOError:
            return None                         # without UniWRT there is no updater
    return {'ok': True, 'aps': {i: v for i, v in side_by_side(one, ids, READ_FOR).items() if v}}


def cmd_update(uuid, what):
    d = versions(ask(client(uuid), 'update', {'what': what}, timeout=15))
    if what == 'start' and d['run'] and d['run']['state'] == 'running':
        import wifilog
        wifilog.event('update', ap=uuid, a=d['run']['to'])
    return dict(d, ok=True)


def cmd_backup(uuid):
    d = ask(client(uuid), 'backup', timeout=30)
    data = d.get('data')
    if not isinstance(data, str) or not re.match(r'^[A-Za-z0-9+/]{100,1000000}={0,2}$', data):
        raise IOError(ap.ODD)
    import wifilog
    wifilog.event('backup', ap=uuid)
    return {'ok': True, 'files': int(ap.num(d.get('files'))), 'data': data}


def signed(v):
    v = int(ap.num(v, -200))                    # sent as an unsigned number
    return v - (1 << 32) if v > 1 << 31 else v


def block(ch, width):
    """the channels a network of this width covers on 5 and 6 GHz"""
    n = max(1, width // 20)
    base = 149 if ch >= 149 and ch <= 177 else 36 if ch < 149 else 1
    if n == 1:
        return {ch}
    first = base + (ch - base) // (4 * n) * 4 * n
    return set(range(first, first + 4 * n, 4))


def advise(found, r):
    """[[channel, how much is on it, how many networks]], the quietest first; channels that need a radar
    check last, because a network there can have to move in the middle of a match"""
    width = int(re.sub(r'\D', '', r['width']) or 20)
    names = [c['n'] for c in r['channels']]
    if r['band'] == '2.4':
        cand = [c for c in (1, 6, 11) if c in names] or names
    elif r['band'] == '6':
        cand = [c['n'] for c in r['channels'] if (c['n'] - 5) % 16 == 0] or names
    else:                                       # one channel for each group of this width
        cand, done = [], set()
        for c in names:
            if c not in done and block(c, width) <= set(names):
                cand.append(c)
                done |= block(c, width)
        cand = cand or names
    dfs = {c['n'] for c in r['channels'] if c['dfs']}
    out = []
    for ch in cand:
        mine = block(ch, width) if r['band'] == '5' else {ch}
        load, n = 0.0, 0
        for f in found:
            part = max(0.0, 1 - abs(f['channel'] - ch) / 5) if r['band'] == '2.4' else 1.0 if f['channel'] in mine else 0.0
            if part > 0:
                load += part * max(0, f['signal'] + 95)
                n += 1
        out.append([ch, round(load), n, bool(mine & dfs) if r['band'] == '5' else ch in dfs])
    return sorted(out, key=lambda x: (x[3], x[1], x[0]))


def cmd_scan(uuid, name):
    c = client(uuid)
    r = [x for x in rows(ask(c, 'wifi').get('radios')) if x.get('id') == name]
    if not r:
        return {'ok': False, 'error': 'gone'}
    r = radio(c, r[0])
    found = []
    for f in rows(c.call('scan', {'device': name}, obj='iwinfo', timeout=SCAN_FOR).get('results'))[:256]:
        ch = int(ap.num(f.get('channel'), 0, 999))
        if ch and (not f.get('mhz') or band_of(ap.num(f['mhz'])) == r['band']):
            found.append({'ssid': ap.text(f.get('ssid'), 32), 'channel': ch, 'signal': max(-100, min(0, signed(f.get('signal'))))})
    found.sort(key=lambda f: -f['signal'])
    return {'ok': True, 'found': found, 'advice': advise(found, r), 'channel': r['channel']}


COMMANDS = {'status': (cmd_status, ()), 'get': (cmd_get, ()), 'apply': (cmd_apply, (FROM_PAGE,)), 'check': (cmd_check, ()), 'job': (cmd_job, ()),
            'key': (cmd_key, (ap.UUID, NAME)), 'kick': (cmd_kick, (re.compile(r'^[0-9a-fA-F:]{17}$'),)), 'why': (cmd_why, (re.compile(r'^[0-9a-fA-F:]{17}$'),)), 'scan': (cmd_scan, (ap.UUID, NAME)), 'reboot': (cmd_reboot, (ap.UUID,)),
            'tool': (cmd_tool, (ap.UUID, re.compile(r'^(find|dark|lights|wifi|log)$'))), 'updates': (cmd_updates, ()), 'update': (cmd_update, (ap.UUID, re.compile(r'^(status|check|start)$'))),
            'backup': (cmd_backup, (ap.UUID,))}


def main(argv):
    fn, want = COMMANDS.get(argv[0] if argv else '', (None, ()))
    args = argv[1:]
    if fn is None or len(args) != len(want) or not all(w.match(a) for w, a in zip(want, args)):
        res = {'ok': False, 'error': 'usage: wifi.py status | get | apply <file> | check | key <uuid> <network> | why <mac> | kick <mac> | scan <uuid> <radio> | reboot <uuid> | tool <uuid> <what> | updates | update <uuid> <what> | backup <uuid>'}
    else:
        try:
            res = fn(*args)
        except (OSError, ValueError) as e:
            res = {'ok': False, 'error': getattr(e, 'reason', '') or str(e) or type(e).__name__}
    if res is not None:
        json.dump(res, sys.stdout, separators=(',', ':'), ensure_ascii=False)
    return 0


if __name__ == '__main__':
    try:  # dev logs: records this run when turned on (see devlog.py)
        import devlog
        devlog.watch('wifi')
    except Exception:  # noqa: BLE001
        pass
    sys.exit(main(sys.argv[1:]))
