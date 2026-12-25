"""An OpenWrt access point for tests: HTTPS, rpcd's JSON-RPC, and what UniWRT's helper ("unisense.ap", API 3)
and iwinfo answer. The settings are kept in memory and changed the way the helper changes them; the
helper itself runs on OpenWrt's real services in ox1d3x3/uniwrt-luci (tests/unisense/test.py, which
also runs UniSense's wifi.py against it). Used by tests/test-wifi.py and the browser harness."""
import copy
import hashlib
import http.server
import json
import os
import re
import secrets
import ssl
import subprocess
import tempfile
import threading
import time

WIDTHS = {'2.4': ['HT20', 'HT40', 'HE20', 'HE40'], '5': ['VHT80', 'HE20', 'HE40', 'HE80', 'HE160'], '6': ['HE20', 'HE80', 'HE160']}
CHANNELS = {'2.4': [(c, 2407 + 5 * c) for c in range(1, 14)], '5': [(c, 5000 + 5 * c) for c in (36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 149, 153, 157, 161)],
            '6': [(c, 5950 + 5 * c) for c in (5, 21, 37, 53)]}


def radio(id, band, channel='auto', width=None, power=None, on=True):
    return {'id': id, 'band': band, 'channel': str(channel), 'width': width or {'2.4': 'HE20', '5': 'HE80', '6': 'HE160'}[band], 'power': power, 'country': 'AU', 'on': on}


def net(id, radio, ssid, security='mixed', key='correct horse 1', on=True, hidden=False, isolate=False, lan='lan', simple=True, guest=False, home=False):
    return {'id': id, 'radio': radio, 'ssid': ssid, 'security': security, 'hidden': hidden, 'isolate': isolate, 'on': on, 'lan': 'usguest' if guest else lan, 'key': key, 'simple': simple, 'guest': guest, 'home': home}


class FakeAP:
    def __init__(self, host, radios, nets, stations=(), mac='02:aa:00:00:00:01', manage=True, uniwrt='2.7.0', wired=None):
        self.host, self.radios, self.nets, self.stations, self.mac = host, radios, nets, [list(s) for s in stations], mac
        self.manage, self.uniwrt, self.wired, self.api = manage, uniwrt, wired, 6
        self.lights, self.tools = True, []
        self.steered, self.near = False, {}      # usteer runs there; the lists hostapd has now
        self.care, self.uptime = {}, 93784       # what UniSense keeps for it: dark_from, dark_to, restart_day, restart_at
        self.sockets = [['lan2', True, 1000], ['lan3', False, 0], ['lan4', True, 100], ['wan', True, 1000]]
        self.guest = None                       # its guest network: {dns, rate, at (when it stands), error}
        self.leases, self.gen, self.guest_takes = [], {}, 1.0
        self.home = None                        # its smart-home rules: {inet, who, macs, error, at}
        self.news = {'latest': '', 'block': [], 'fw': '', 'kind': 'service', 'fwblock': [], 'line': '', 'ends': 'done', 'takes': 4}      # what its updater knows
        self.going, self.looked, self.looks = 0, int(time.time()) - 7200, 0
        self.key = secrets.token_hex(24)
        self.sessions, self.calls, self.bans, self.seen, self.scan = {}, [], [], [], []
        self.undo = self.undone = None          # (token, what it was)
        self.broken = set()                     # channels on which a radio does not come up
        self.restart = 1.0                      # seconds the Wi-Fi is off after a change
        self.cac = 4                            # seconds of radar check: hostapd shows the network only after it
        self.off_until, self.slow, self.dead, self.hook = 0, 0, False, None
        self.lock = threading.RLock()
        d = tempfile.mkdtemp()
        subprocess.check_call(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '30', '-subj', '/CN=OpenWrt',
                               '-keyout', d + '/k', '-out', d + '/c'], stderr=subprocess.DEVNULL)
        me = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                raw = self.rfile.read(int(self.headers['Content-Length']))
                if me.dead:
                    self.connection.close()
                    return
                time.sleep(me.slow)
                body = json.dumps(me.answer(json.loads(raw))).encode()
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class Quiet(http.server.ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request, client_address):
                pass
        self.srv = Quiet(('127.0.0.1', 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(d + '/c', d + '/k')
        self.srv.socket = ctx.wrap_socket(self.srv.socket, server_side=True)
        self.fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert(open(d + '/c').read())).hexdigest()
        self.url = 'https://127.0.0.1:%d/ubus' % self.srv.server_port
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def xml(self, uuid, name=None):
        return '<ap uuid="%s"><name>%s</name><url>%s</url><secret>%s</secret><fingerprint>%s</fingerprint>%s</ap>' % (uuid, name or self.host, self.url, self.key, self.fp, ''.join('<%s>%s</%s>' % (k, v, k) for k, v in self.care.items()))

    # ------------------------------------------------------------ the bus
    def answer(self, q):
        sid, obj, method, args = q['params']
        ok = lambda d: {'jsonrpc': '2.0', 'id': 1, 'result': [0, d]}
        denied = {'jsonrpc': '2.0', 'id': 1, 'error': {'code': -32002, 'message': 'Access denied'}}
        if obj == 'session' and method == 'login':
            if args.get('password') != self.key:
                return {'jsonrpc': '2.0', 'id': 1, 'result': [6]}
            s = secrets.token_hex(16)
            self.sessions[s] = self.manage
            return ok({'ubus_rpc_session': s, 'timeout': 300})
        if sid not in self.sessions or method not in ('status', 'names') and not self.sessions[sid]:
            return denied
        with self.lock:
            self.calls.append((method, copy.deepcopy(args)))
            if self.hook:
                d = self.hook(method, args)
                if d is not None:
                    return ok(d)
            return ok(getattr(self, ('iw_' if obj == 'iwinfo' else 'do_') + method)(args))

    def air(self):
        if time.time() < self.off_until:
            return []
        out = []
        for i, r in enumerate(self.radios):
            ch = int(r['channel']) if r['channel'].isdigit() else {'2.4': 1, '5': 36, '6': 5}[r['band']]
            if r['band'] == '5' and 52 <= ch <= 144 and time.time() < self.off_until + self.cac:
                continue
            for j, n in enumerate(x for x in self.nets if x['radio'] == r['id'] and x['on'] and r['on'] and ch not in self.broken):
                out.append({'dev': 'phy%d-ap%d' % (i, j), 'ssid': n['ssid'], 'band': r['band'], 'channel': ch, 'busy': 40 + 30 * i, 'up': True, 'wait': 0, 'clients': 0, 'guest': n['guest'], 'home': n['home']})
        return out

    def do_status(self, a):
        self.seen.append(time.time())
        air = self.air()
        sta = []
        for s in self.stations:                 # [mac, network name, band, signal, kbit/s down, up]
            dev = [r for r in air if r['ssid'] == s[1] and r['band'] == s[2]]
            if dev and s[0] not in self.bans:
                dev[0]['clients'] += 1
                sta.append([s[0], dev[0]['dev'], s[3], s[5] * 100, s[4] * 100,       # hostapd's own unit: 10 bit/s
                            int(time.time() * 1000) % 10 ** 9, 5, self.gen.get(s[0], 6)])
        return {'v': 1, 'api': self.api, 'manage': self.manage, 'uniwrt': self.uniwrt, 'host': self.host, 'model': 'AP 3000', 'os': 'OpenWrt 25.12.4', 'uptime': self.uptime, 'load': 0.2,
                'memory': [512000000, 300000000], 'ap': True, 'mac': self.mac, 'macs': [self.mac], 'radios': air, 'stations': sta, 'wired': self.wired, 'names_sig': '', 'guest': self.guest_state(), 'home': self.home_state(),
                **({'sys': {'cpu': 7, 'temp': 58, 'flash': [96000000, 61000000], 'ports': self.sockets, 'lights': self.lights}} if self.api > 3 else {})}

    def guest_state(self):
        if not self.guest or self.api < 3:
            return None
        error = self.guest['error'] or ('network' if time.time() < self.guest['at'] else '')
        return {'ok': not error, 'error': error, 'ip': '172.30.77.1', 'rate': self.guest['rate'], 'leases': self.leases}

    def home_state(self):
        if not self.home or self.api < 5:
            return None
        error = self.home['error'] or ('rules' if time.time() < self.home['at'] else '')
        return {'ok': not error, 'error': error, 'inet': self.home['inet'], 'who': self.home['who'], 'macs': self.home['macs']}

    def do_home(self, a):
        if a.get('on'):
            old = self.home or {}
            self.home = {'inet': a.get('inet', old.get('inet', True)), 'who': a.get('who', old.get('who', 'all')), 'macs': a.get('macs', old.get('macs', [])),
                         'at': old.get('at') or time.time() + 1, 'error': getattr(self, 'home_breaks', '')}
        elif any(n['home'] for n in self.nets):
            return {'v': 1, 'error': 'in-use'}
        else:
            self.home = None
        return {'v': 1, 'ok': True}

    def do_guest(self, a):
        if a.get('on'):
            old = self.guest or {}
            self.guest = {'dns': a.get('dns', old.get('dns', '')), 'rate': a.get('rate', old.get('rate', 0)), 'at': old.get('at') or time.time() + self.guest_takes, 'error': getattr(self, 'guest_breaks', '')}
        elif any(n['guest'] for n in self.nets):
            return {'v': 1, 'error': 'in-use'}
        else:
            self.guest = None
        return {'v': 1, 'ok': True}

    def do_names(self, a):
        return {'v': 1, 'ok': True, 'kept': len(a['names'])}

    def rev(self):
        return hashlib.sha256(json.dumps([self.radios, self.nets]).encode()).hexdigest()[:16]

    def do_wifi(self, a):
        self.timer()
        return {'v': 1, 'radios': copy.deepcopy(self.radios), 'nets': [dict({k: v for k, v in n.items() if k != 'key'}, has_key=bool(n['key'])) for n in self.nets], 'others': 0,
                'lans': ['lan', 'guest'], 'features': {'sae': True, 'owe': True, 'guest': self.api > 2, 'home': self.api > 4}, 'rev': self.rev(), 'pending': {'token': self.undo[0], 'left': 80} if self.undo else None, 'undone': self.undone}

    def timer(self):
        if self.undo and time.time() > self.undo[2]:
            self.back()

    def back(self):
        self.undone, (self.radios, self.nets) = self.undo[0], self.undo[1]
        self.undo, self.off_until = None, time.time() + self.restart

    def do_wifi_set(self, a):
        if self.undo:
            return {'v': 1, 'error': 'busy'}
        if a.get('rev') != self.rev():
            return {'v': 1, 'error': 'changed'}
        radios, nets = copy.deepcopy(self.radios), copy.deepcopy(self.nets)
        for i, op in enumerate(a['ops']):
            if op.get('guest') and not (self.guest_state() or {}).get('ok'):
                return {'v': 1, 'error': 'guest', 'at': i}
            was = [n for n in nets if n['id'] == op.get('id')]
            if (op.get('home') or op.get('on') is True and was and was[0]['home']) and not (self.home_state() or {}).get('ok'):
                return {'v': 1, 'error': 'home', 'at': i}
            if op.get('home') and was and was[0]['lan'] != 'lan':
                return {'v': 1, 'error': 'home-lan', 'at': i}
            if op.get('key') is not None and not re.match(r'^[ -~]{8,63}$', op['key']):
                return {'v': 1, 'error': 'key', 'at': i}
            if op['op'] == 'radio':
                r = [x for x in radios if x['id'] == op['id']][0]
                r.update({k: v for k, v in op.items() if k not in ('op', 'id')})
                r['channel'] = str(r['channel'])
                r['power'] = None if r['power'] == 'auto' else r['power']
            elif op['op'] == 'del':
                nets = [n for n in nets if n['id'] != op['id']]
            else:
                if op['op'] == 'add':
                    n = net('unisense%d' % (1 + max([int(x['id'][8:]) for x in nets if x['id'].startswith('unisense')] or [0])), op['radio'], '', key='')
                    nets.append(n)
                else:
                    n = [x for x in nets if x['id'] == op['id']][0]
                if 'security' in op and n.pop('old', None):
                    n['simple'] = True
                n.update({k: v for k, v in op.items() if k not in ('op', 'id')})
                if n['guest']:
                    n['lan'], n['isolate'] = 'usguest', True
                if n['security'] in ('open', 'owe'):
                    n['key'] = ''
                if op.get('on') is True or op['op'] == 'add':
                    [x for x in radios if x['id'] == n['radio']][0]['on'] = True
        secs = min(max(a.get('secs') or 90, 90), 900)
        self.undo = (secrets.token_hex(8), (self.radios, self.nets), time.time() + secs)
        self.radios, self.nets, self.off_until = radios, nets, time.time() + 1 + self.restart
        self.bans = []
        return {'v': 1, 'ok': True, 'token': self.undo[0], 'undo': secs}

    def do_wifi_keep(self, a):
        self.timer()
        if not self.undo or a['token'] != self.undo[0]:
            return {'v': 1, 'error': 'undone'}
        self.undo = None
        return {'v': 1, 'ok': True, 'rev': self.rev()}

    def do_wifi_undo(self, a):
        if not self.undo or a['token'] != self.undo[0]:
            return {'v': 1, 'error': 'undone'}
        self.back()
        return {'v': 1, 'ok': True}

    def do_wifi_key(self, a):
        n = [x for x in self.nets if x['id'] == a['id']]
        return {'v': 1, 'key': n[0]['key']} if n else {'v': 1, 'error': 'gone'}

    def do_block(self, a):
        self.bans = list(a['macs'])
        return {'v': 1, 'ok': True, 'on': 2, 'blocked': len(self.bans)}

    def do_kick(self, a):
        return {'v': 1, 'ok': True}

    def do_reboot(self, a):
        return {'v': 1, 'ok': True}

    def do_backup(self, a):
        import base64
        import io
        import tarfile
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode='w:gz') as t:
            for name, text in (('etc/config/wireless', json.dumps(self.nets)), ('etc/config/network', secrets.token_hex(400))):
                f = tarfile.TarInfo(name)
                f.size = len(text.encode())
                t.addfile(f, io.BytesIO(text.encode()))
        return {'v': 1, 'ok': True, 'files': 2, 'data': base64.b64encode(out.getvalue()).decode()}

    def do_update(self, a):
        n, now = self.news, time.time()
        if a['what'] == 'check':
            self.looked, self.looks = int(now), now + 2
        if a['what'] == 'start' and n['latest'] and not n['block']:
            self.going, self.was = now, self.uniwrt
        run = None
        if self.going:
            done = now - self.going > n['takes']
            if done and n['ends'] == 'done':
                self.uniwrt = n['latest']
            run = {'state': n['ends'] if done else 'running', 'step': 'install', 'from': self.was, 'to': n['latest'], 'line': n['line']}
        newer = bool(n['latest']) and n['latest'] != self.uniwrt
        return {'v': 1, 'ok': True, 'state': {'version': self.uniwrt, 'latest': n['latest'] or self.uniwrt, 'update': newer, 'type': 'standalone', 'edition': 'standard', 'pm': 'apk', 'release': '25.12.7', 'checked': self.looked,
                'checking': now < self.looks, 'error': '', 'block': n['block'] if newer else [], 'notes': ['Something <b>good</b>'] if newer else [], 'cron': True,
                'fw': {'version': '25.12.7', 'latest': n['fw'], 'kind': n['kind'] if n['fw'] else '', 'asu': True, 'error': '', 'block': n['fwblock']}, **({'run': run} if run else {})}}

    def do_roam(self, a):
        if self.api < 7:
            return {'v': 1, 'error': 'bad'}
        if self.steered and a['what'] != 'off':
            return {'v': 1, 'error': 'steered'}
        own = []
        for r in self.air():
            m = '02:aa:00:00:%s:%02x' % (self.mac[-2:], 16 * (self.radios[0]['band'] != r['band']) + int(r['dev'][-1]))
            own.append([r['dev'], m, r['ssid'], m.replace(':', '') + '8f0000005101%02x' % r['channel'], r['band'] == '5'])
        if a['what'] == 'own':
            return {'v': 1, 'ok': True, 'own': own}
        self.near = {d: a['lists'][d] for d in a['lists']} if a['what'] == 'set' else {}
        return {'v': 1, 'ok': True, 'n': len(self.near), 'trans': 1}

    def do_tool(self, a):
        self.tools.append(a['what'])
        if a['what'] in ('dark', 'lights'):
            self.lights = a['what'] == 'lights'
        if a['what'] == 'log':
            return {'v': 1, 'ok': True, 'lines': ['Thu Dec 24 15:0%d:00 2026 daemon.info hostapd: phy1-ap0: STA aa:bb:cc:00:00:0%d <b>authenticated</b> & "ok"' % (i, i) for i in range(10)]}
        return {'v': 1, 'ok': True} if a['what'] in ('dark', 'lights', 'find', 'wifi') else {'v': 1, 'error': 'bad'}

    # ------------------------------------------------------------ iwinfo
    def of(self, a):
        return [r for r in self.radios if r['id'] == a['device']][0]

    def iw_info(self, a):
        return {'htmodes': WIDTHS[self.of(a)['band']], 'country': 'AU'}

    def iw_freqlist(self, a):
        return {'results': [{'channel': c, 'mhz': m, 'restricted': False} for c, m in CHANNELS[self.of(a)['band']]]}

    def iw_txpowerlist(self, a):
        return {'results': [{'dbm': d, 'mw': 1} for d in range(0, 24)]}

    def iw_scan(self, a):
        return {'results': [dict(x, signal=x['signal'] + (1 << 32)) for x in self.scan if any(m == x['mhz'] for _, m in CHANNELS[self.of(a)['band']])]}
