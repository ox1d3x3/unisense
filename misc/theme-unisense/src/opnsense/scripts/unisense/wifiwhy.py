"""
    UniSense: "Why is it slow?" for one Wi-Fi device: one answer, one thing to do, and what was looked at

    Looks at what is known (signal now and over the day, band, how busy the channel is, link speed, kind
    of Wi-Fi, pauses and blocks), listens for two seconds who uses the Internet line, and pings the
    device ten times. Nothing is changed and nothing is kept.

    look(...) decides from plain numbers, so every answer can be tested.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import json
import os
import re
import subprocess
import sys
import threading
import time

import accesspoints as ap
import shield as sh

HERE = os.path.dirname(os.path.abspath(__file__))
WEAK, FAIR, NEAR = -75, -68, -65
BUSY = 70                   # percent of the time somebody is sending on the channel
FULL = 0.8                  # of the most this line did in the last day
REAL = 5e6                  # bits a second: below this the "most" says nothing about the line


def mbit(bps):
    return ('%.1f' if bps < 9.95e6 else '%.0f') % (bps / 1e6)


def look(d):
    """d: what is known (see gather). -> {headline, tip, act, checks: [[state, text]]}; state: ok, warn, bad, info.
    act: what the page can offer: reconnect, radios, shield"""
    checks, found = [], []

    def say(state, text, headline='', tip='', act=''):
        checks.append([state, text])
        if headline:
            found.append(({'bad': 0, 'warn': 1, 'info': 2}[state], headline, tip, act))

    if d.get('held'):
        say('bad', 'It is ' + d['held'] + '.', 'It is ' + d['held'], 'That is a rule of yours: change it in Shield, Profiles.', 'shield')
    line, most = d.get('line') or {}, d.get('most') or 0
    if line.get('state') == 2:
        say('bad', 'The Internet line is down.', 'Your Internet line is down', 'It is not the Wi-Fi. Check the modem, or wait for your provider.')
    elif (line.get('loss') or 0) >= 3 or (line.get('delay') or 0) >= 150:
        say('bad', 'The Internet line: %s ms delay, %s%% of the packets lost.' % (round(line.get('delay') or 0), round(line.get('loss') or 0, 1)), 'Your Internet line has a problem now',
            'It is not the Wi-Fi: everything at home has it. Restarting the modem helps sometimes; otherwise tell your provider.')
    elif line:
        say('ok', 'The Internet line is fine' + (' (%s ms).' % round(line['delay']) if line.get('delay') is not None else '.'))

    s, avg = d.get('signal'), d.get('average')
    if s is None:
        say('info', 'This access point does not report the signal.')
    elif s < WEAK:
        if avg is not None and avg >= FAIR:
            say('bad', 'Signal: weak now (%d dBm), usually good (%d).' % (s, avg), 'It is farther from the access point than usual', 'Move closer, or into the same room, and it is fast again.')
        else:
            say('bad', 'Signal: weak (%d dBm).' % s, 'Its signal is weak', 'It is too far from %s, or a thick wall is between them. Moving either, or a second access point, helps more than any setting.' % d['ap'])
    elif s < FAIR:
        say('warn', 'Signal: only fair (%d dBm).' % s, 'Its signal is only fair', 'A few steps closer to %s, or fewer walls between them, make it faster.' % d['ap'])
    else:
        say('ok', 'Signal: good (%d dBm).' % s)

    if d['band'] == '2.4' and d.get('better'):
        if d.get('knows'):
            say('bad' if (s or -100) >= NEAR else 'warn', 'It is on 2.4 GHz, and was on %s GHz before.' % d['knows'], 'It is on the slow band',
                'Press Reconnect: it then chooses again, and near the access point it usually takes %s GHz. If it often stays on 2.4 GHz, turn its Wi-Fi off and on.' % d['knows'], 'reconnect')
        else:
            say('info', 'It is on 2.4 GHz, and was never on 5 GHz here. Many plugs, cameras and printers can only do 2.4 GHz.')
    elif d['band'] == '2.4':
        say('info', 'This network is only on 2.4 GHz here.' if not d.get('better') else 'It is on 2.4 GHz.')
    else:
        say('ok', 'It is on %s GHz, the fast band.' % d['band'])

    busy = d.get('busy')
    if busy is not None and busy >= BUSY:
        say('bad', 'Channel %s is busy %d%% of the time.' % (d['channel'], busy), 'Its channel is crowded',
            'Open Access points, Radios, and press "Find a quiet channel".' + (' Being on 5 GHz would help even more.' if d['band'] == '2.4' and d.get('better') else ''), 'radios')
    elif busy is not None:
        say('ok', 'Channel %s has room (%d%% busy).' % (d['channel'], busy))

    p = d.get('ping')
    if p is None:
        pass
    elif p['lost'] >= 100:
        say('info', 'It does not answer a ping. Many phones and laptops don\'t.')
    elif p['lost'] >= 20 or p['avg'] >= 60:
        say('bad' if d['band'] != '2.4' or p['lost'] >= 20 else 'warn', 'Between the firewall and it: %d%% of the packets lost, %s ms on average, %s at most.' % (p['lost'], round(p['avg']), round(p['max'])),
            'Its Wi-Fi link is shaky', 'Something disturbs it: distance, a microwave, a crowded channel or power saving on the device. Reconnecting often helps for the moment.', 'reconnect')
    else:
        say('ok', 'It answers in %s ms (%s at most), nothing lost.' % (round(p['avg'], 1), round(p['max'], 1)) if not p['lost'] else 'It answers in %s ms, one packet of ten lost.' % round(p['avg'], 1))

    use = d.get('use') or {}
    total, mine = use.get('total', 0), use.get('mine', 0)
    if most >= REAL and total >= FULL * most:
        top = [u for u in use.get('top', []) if u[1] >= 0.3 * total]
        who = top[0][0] if top else ''
        if mine >= 0.6 * total:
            say('info', 'It has most of the Internet line now: %s of %s Mbit/s.' % (mbit(mine), mbit(total)), 'It is not slow: it uses nearly the whole line', 'It downloads with %s Mbit/s, and your line does about %s.' % (mbit(mine), mbit(max(most, total))))
        else:
            say('bad', 'The Internet line is full: %s of about %s Mbit/s in use%s.' % (mbit(total), mbit(max(most, total)), ', %s of it by %s' % (mbit(top[0][1]), who) if who else ''), 'Your Internet line is full',
                ('%s uses most of it now. Pause it, or wait until it is done.' % who if who else 'Many devices share it now. Wait, or pause one of them.'))
    elif total:
        say('ok', 'The Internet line has room: %s Mbit/s in use%s.' % (mbit(total), ', and it did %s in the last day' % mbit(most) if most >= REAL else ''))

    link, gen = d.get('link') or 0, d.get('gen') or 0
    if link and most >= REAL and link * 1e6 * 0.6 < most:
        say('warn', 'Link speed: %d Mb/s. About 60%% of that arrives, less than your line can do (%s Mbit/s).' % (link, mbit(most)), 'Its Wi-Fi link is slower than your Internet line',
            'It is an older device (Wi-Fi 4): this is about what it can do. A cable or a newer device is faster.' if gen == 4 else
            'On 2.4 GHz this is about what a device gets. For a plug or a camera it is plenty; a phone or laptop is faster on 5 GHz.' if d['band'] == '2.4' else
            'With a better signal the link gets faster: move closer to %s, or use a cable.' % d['ap'])
    elif link:
        say('ok', 'Link speed: %d Mb/s%s.' % (link, ', faster than your Internet line' if most >= REAL else ''))
    if gen == 4:
        say('info', 'It uses Wi-Fi 4, from before 2014.')

    found.sort(key=lambda f: f[0])
    if found:
        _, headline, tip, act = found[0]
    else:
        headline, tip, act = 'Nothing here holds it back', 'Its Wi-Fi and your line are fine right now. If one site or app is slow, it is probably that one. Try again while it is slow.', ''
    return {'ok': True, 'headline': headline, 'tip': tip, 'act': act, 'checks': checks}


# ---------------------------------------------------------------- what is known
def parse_ping(text):
    sent = re.search(r'(\d+) packets transmitted, (\d+) (?:packets )?received', text)
    if not sent or not int(sent.group(1)):
        return None
    times = re.search(r'= *([\d.]+)/([\d.]+)/([\d.]+)/', text)
    return {'lost': round(100 - 100 * int(sent.group(2)) / int(sent.group(1))), 'avg': float(times.group(2)) if times else 0, 'max': float(times.group(3)) if times else 0}


def ping(ip):
    try:
        r = subprocess.run([os.environ.get('UNISENSE_PING', '/sbin/ping'), '-c', '10', '-i', '0.2', '-t', '6', ip], capture_output=True, text=True, timeout=8)
        return parse_ping(r.stdout)
    except subprocess.TimeoutExpired as e:
        return parse_ping((e.stdout or b'').decode() if isinstance(e.stdout, bytes) else e.stdout or '')
    except OSError:
        return None


def rates():
    r = subprocess.run([sys.executable, os.path.join(HERE, 'trafficmap.py'), 'rates'], capture_output=True, text=True, timeout=20)
    return json.loads(r.stdout)


def usage(mac):
    """who uses the line, over two seconds: {total, mine, top: [[mac, bits a second]]}, downloads. The
    total is the Internet port's own counter: a device's speed also has what it copies at home"""
    import internet
    try:
        dev = internet.default_route()[0]
        first, at = internet.counters(dev), time.monotonic()
        rates()
        time.sleep(2)
        macs = {m: v[0] for m, v in rates().get('macs', {}).items()}
        total = max(0, (internet.counters(dev)[0] - first[0]) * 8 / (time.monotonic() - at))
    except (OSError, ValueError, subprocess.SubprocessError, AttributeError, TypeError, IndexError):
        return {}
    top = sorted(([m, min(v, total)] for m, v in macs.items() if v), key=lambda x: -x[1])[:3]
    return {'total': total, 'mine': min(macs.get(mac, 0), total), 'top': top}


def held(root, mac):
    import profiles
    cfg, ts = profiles.settings(root), profiles.now()
    if mac in cfg['blocked']:
        return 'blocked'
    if mac in cfg['quarantine']:
        return 'waiting for your approval'
    for p in cfg['profiles']:
        if mac in p['devices']:
            state = profiles.profile_state(p, ts)[0]
            if state != 'on':
                return 'paused by the profile "%s"' % p['name'] if state == 'paused' else 'in the bedtime of the profile "%s"' % p['name']
    return ''


def gather(mac):
    import internet
    import wifi
    import wifilog
    res = wifi.cmd_status()
    w = res['wifi'].get(mac)
    if not w or not w['now']:
        return None
    a = [x for x in res['aps'] if x['id'] == w['ap']][0]
    now = time.time()
    here = {r['band'] for r in a['radios'] if r['ssid'] == w['ssid'] and r['up']}
    radio = [r for r in a['radios'] if r['band'] == w['band'] and r['ssid'] == w['ssid']]
    was = wifilog.rows('SELECT avg(sig), count(*) FROM sample WHERE mac = ? AND t >= ? AND sig IS NOT NULL', (mac, now - 86400))
    known = [r[0] for r in wifilog.rows('SELECT DISTINCT band FROM sample WHERE mac = ?', (mac,))]
    who = res['names'].get(mac) or ['', '']
    name = lambda m: res['labels'].get(m) or (res['names'].get(m) or [''])[0] or m
    out = {'ap': a['name'], 'signal': w['signal'], 'average': round(was[0][0]) if was and (was[0][1] or 0) > 30 and was[0][0] is not None else None, 'band': w['band'], 'channel': w['channel'],
           'better': bool(here & {'5', '6'}) and w['band'] == '2.4', 'knows': '5' if '5' in known else '6' if '6' in known else '', 'busy': radio[0]['busy'] if radio else None,
           'link': w['down'], 'gen': w.get('gen') or 0, 'held': held(sh.config_root(), mac)}
    got = {}
    jobs = [threading.Thread(target=lambda: got.update(use=usage(mac)), daemon=True)]
    if who[1] and not w.get('guest'):           # a guest is behind the access point: a ping can't reach it
        jobs.append(threading.Thread(target=lambda: got.update(ping=ping(who[1])), daemon=True))
    for j in jobs:
        j.start()
    for j in jobs:
        j.join(20)
    out.update(got)
    for u in (out.get('use') or {}).get('top', []):
        u[0] = name(u[0])
    try:
        day = internet.summarise(internet.load(), now)
        h = day['health']
        out['line'] = {k: h[k] for k in ('state', 'delay', 'loss')} if h.get('state') is not None else {}
        out['most'] = (day['day']['peak_rx'] or {}).get('bps') or 0
    except Exception as e:                      # noqa: BLE001 the rest is worth telling without it
        print('Internet line: %s: %s' % (type(e).__name__, e), file=sys.stderr)
    return out


def why(mac):
    mac = ap.device_mac(mac)
    d = gather(mac) if mac else None
    return look(d) if d else {'ok': False, 'error': 'gone'}
