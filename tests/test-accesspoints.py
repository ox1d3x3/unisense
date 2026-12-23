#!/usr/bin/env python3
"""UniSense access points (scripts/unisense/accesspoints.py) against a stand-in for an OpenWrt
access point: the same JSON-RPC replies as rpcd and uhttpd give (checked on the real ones by
tests/live/openwrt-live.py). Sign-ins, expired and refused keys, certificates, an access point
that is off, moving between two, names, and answers that are not what they should be.

    python3 tests/test-accesspoints.py
"""
import hashlib
import http.server
import importlib.util
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.dont_write_bytecode = True
TMP = tempfile.mkdtemp()
os.environ.update(UNISENSE_AP_DIR=TMP + '/ap', UNISENSE_CONFIG_XML=TMP + '/config.xml', UNISENSE_DB=TMP + '/db',
                  UNISENSE_PROFILES_STATE=TMP + '/profiles.json', UNISENSE_DNSMASQ_LEASES=TMP + '/leases')
ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense'
sys.path.insert(0, str(LIB))
spec = importlib.util.spec_from_file_location('accesspoints', LIB / 'accesspoints.py')
ap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ap)

PASS = FAIL = 0


def t(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print('  ok  ', name)
    else:
        FAIL += 1
        print('  FAIL', name, detail)


class Router:
    """one access point: its account, its sessions and what it reports"""
    def __init__(self, key, cert=None, uniwrt='2.1.0', host='Upstairs'):
        self.key, self.sessions, self.logins, self.calls, self.names, self.slow, self.raw = key, set(), 0, [], None, 0, None
        self.bodies = []
        self.paired = True
        self.reply = {'v': 1, 'uniwrt': uniwrt, 'host': host, 'model': 'AP 3000', 'os': 'OpenWrt 24.10.6', 'uptime': 1000, 'load': 0.25,
                      'memory': [100, 60], 'ap': True, 'mac': '02:aa:00:00:00:01', 'macs': ['02:aa:00:00:00:01', '02:aa:00:00:00:02'],
                      'radios': [{'dev': 'phy0-ap0', 'ssid': 'Home', 'band': '2.4', 'channel': 6, 'busy': 128, 'up': True, 'clients': 1},
                                 {'dev': 'phy1-ap0', 'ssid': 'Home', 'band': '5', 'channel': 36, 'busy': None, 'up': True, 'clients': 0}],
                      'stations': [], 'names_sig': ''}
        me = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                raw = self.rfile.read(int(self.headers['Content-Length']))
                me.bodies.append(raw)
                time.sleep(me.slow)
                body = me.raw if me.raw is not None else json.dumps(me.answer(json.loads(raw))).encode()
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except OSError:
                    pass

        class Quiet(http.server.ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                pass
        self.srv = Quiet(('127.0.0.1', 0), H)
        self.fp = ''
        if cert:
            self.use(cert)
        self.url = '%s://127.0.0.1:%d/ubus' % ('https' if cert else 'http', self.srv.server_port)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def use(self, cert):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert)
        plain = self.srv.socket
        self.srv.socket = ctx.wrap_socket(plain, server_side=True)
        self.fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert(open(cert).read().split('-----END PRIVATE KEY-----')[1].strip())).hexdigest()

    def answer(self, q):
        sid, obj, method, args = q['params']
        self.calls.append(method)
        denied = {'jsonrpc': '2.0', 'id': 1, 'error': {'code': -32002, 'message': 'Access denied'}}
        if method == 'login':
            self.logins += 1
            if not self.paired or args != {'username': 'unisense', 'password': self.key}:
                return {'jsonrpc': '2.0', 'id': 1, 'result': [6]}
            s = '%032x' % (self.logins + 16)
            self.sessions.add(s)
            return {'jsonrpc': '2.0', 'id': 1, 'result': [0, {'ubus_rpc_session': s, 'timeout': 300}]}
        if sid not in self.sessions:
            return denied
        if method == 'names':
            self.names = args
            self.reply['names_sig'] = args['sig']
            return {'jsonrpc': '2.0', 'id': 1, 'result': [0, {'v': 1, 'ok': True, 'kept': len(args['names'])}]}
        return {'jsonrpc': '2.0', 'id': 1, 'result': [0, self.reply]}


def cert(name):
    path = '%s/%s.pem' % (TMP, name)
    subprocess.check_call(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30', '-subj', '/CN=OpenWrt', '-keyout', path + '.k', '-out', path + '.c'],
                          stderr=subprocess.DEVNULL)
    with open(path, 'w') as f:
        f.write(open(path + '.k').read() + open(path + '.c').read())
    return path


def config(*aps, names=''):
    rows = ''.join('<ap uuid="%s"><name>%s</name><url>%s</url><secret>%s</secret><fingerprint>%s</fingerprint></ap>' % a for a in aps)
    with open(TMP + '/config.xml', 'w') as f:
        f.write('<opnsense><OPNsense><unisense><accesspoints><aps>%s</aps></accesspoints><networkmap><devices>%s</devices></networkmap></unisense></OPNsense></opnsense>' % (rows, names))


def uid(n):
    return '%08x-1111-2222-3333-444444444444' % n


def sta(mac, dev='phy1-ap0', sig=-50, rx=1000):
    return [mac, dev, sig, 86670000, 120090000, rx, 5]       # hostapd's own unit: 10 bit/s


def again():
    """the next poll, not the kept answer"""
    s = ap.load()
    s['t'] = 0
    ap.save(s)
    return ap.run()


K1, K2 = 'a' * 48, 'b' * 48
A = 'aa:bb:cc:00:00:01'
B = 'aa:bb:cc:00:00:02'

print('nothing connected')
config()
r = ap.run()
t('no access points: an empty answer and nothing written', r['aps'] == [] and r['wifi'] == {} and not os.path.exists(TMP + '/ap'), r)

print('one access point over HTTPS')
c1 = cert('one')
r1 = Router(K1, c1)
r1.reply['stations'] = [sta(A), sta(B, 'phy0-ap0', -71)]
config((uid(1), 'Upstairs AP', r1.url, K1, r1.fp))
r = ap.run()
a = r['aps'][0]
t('it answers', a['ok'] and a['error'] == '' and a['host'] == 'Upstairs' and a['uniwrt'] == '2.1.0' and a['tls'] and a['clients'] == 2, a)
t('its page is the address without /ubus', a['page'] == r1.url[:-4], a['page'])
t('how busy a channel is, in percent; unknown stays unknown', [x['busy'] for x in a['radios']] == [50, None], a['radios'])
t('a device: network, band, signal and speeds as the device sees them', {k: r['wifi'][A][k] for k in ('ap', 'ssid', 'band', 'channel', 'signal', 'down', 'up', 'now')} ==
  {'ap': uid(1), 'ssid': 'Home', 'band': '5', 'channel': 36, 'signal': -50, 'down': 1201, 'up': 867, 'now': True}, r['wifi'].get(A))
t('nothing of the key or the session is in the answer', K1 not in json.dumps(r) and '%032x' % 17 not in json.dumps(r))
t('the state file is for root only', oct(os.stat(ap.STATE_FILE).st_mode & 0o777) == '0o600' and oct(os.stat(TMP + '/ap').st_mode & 0o777) == '0o700')
n = len(r1.calls)
ap.run()
t('a second open map gets the same answer, the router is not asked again', len(r1.calls) == n)
for _ in range(5):
    again()
t('one sign-in, however often it is asked', r1.logins == 1, r1.logins)
r1.sessions.clear()
r = again()
t('a session that ran out: signs in once more', r['aps'][0]['ok'] and r1.logins == 2, (r1.logins, r['aps'][0]['error']))

print('a key that no longer works')
r1.paired = False
r1.sessions.clear()
r = again()
t('says what to do', not r['aps'][0]['ok'] and 'new code' in r['aps'][0]['error'], r['aps'][0]['error'])
n = r1.logins
again()
again()
t('a refused key is not tried on every poll', r1.logins == n, (n, r1.logins))
t('its devices stay under it as last seen', r['wifi'][A]['ap'] == uid(1) and r['wifi'][A]['now'] is False, r['wifi'].get(A))
r1.paired = True
t('"test" asks at once', ap.run(uid(1), True)['aps'][0]['ok'])
r1.reply = dict(r1.reply, error='not-paired')
r = again()
t('disconnected on the router with the session still open: the same', 'new code' in r['aps'][0]['error'], r['aps'][0])
r1.reply.pop('error')
ap.run(uid(1), True)

print('certificates')
r2 = Router(K1, cert('two'))
config((uid(1), 'Upstairs AP', r2.url, K1, r1.fp))
r = again()
t('another certificate: nothing is sent, and it says so', not r['aps'][0]['ok'] and 'certificate' in r['aps'][0]['error'] and not r2.bodies, (r['aps'][0]['error'], r2.bodies))
config((uid(1), 'Upstairs AP', r2.url, K1, ''))
r = again()
t('https without a known certificate is never trusted', not r['aps'][0]['ok'] and not r2.bodies, r['aps'][0])
os.environ.update(http_proxy='http://127.0.0.1:9', https_proxy='http://127.0.0.1:9', no_proxy='')
config((uid(1), 'Upstairs AP', r2.url, K1, r2.fp))
t('an access point is never asked through a proxy', again()['aps'][0]['ok'])
t('paired again: the old session is not used', r2.logins == 1)

print('two access points, one switched off')
r3 = Router(K2, host='Garage', uniwrt=None)
config((uid(1), 'Upstairs AP', r1.url, K1, r1.fp), (uid(2), 'Garage', r3.url, K2, ''), (uid(3), 'Off', 'http://127.0.0.1:9/ubus', K2, ''))
r = again()
by = {x['id']: x for x in r['aps']}
t('the others answer', by[uid(1)]['ok'] and by[uid(2)]['ok'] and not by[uid(3)]['ok'] and 'no answer' in by[uid(3)]['error'], by)
t('one without HTTPS is marked', by[uid(2)]['tls'] is False and by[uid(1)]['tls'] is True)
ap.TIMEOUT = 1
r3.slow = 3
t0 = time.time()
r = again()
took = time.time() - t0
t('one that hangs holds nobody up (%.1f s)' % took, took < 2.5 and r['aps'][0]['ok'] and not r['aps'][1]['ok'], r['aps'][1])
r3.slow, ap.TIMEOUT = 0, 5
time.sleep(2.5)

print('moving between them')
r1.reply['stations'] = [sta(A, rx=5000)]
r3.reply['stations'] = []
t('at home on the first', again()['wifi'][A]['ap'] == uid(1))
r3.reply['stations'] = [sta(A, rx=10, sig=-80)]
r = again()
t('moved: the one it joined last has it, though the first still lists it with a better signal', r['wifi'][A]['ap'] == uid(2), r['wifi'][A])
r3.reply['stations'] = [sta(A, rx=900, sig=-80)]
t('and it stays there', again()['wifi'][A]['ap'] == uid(2))
r1.reply['stations'] = []
t('the first lets go of it', again()['wifi'][A]['ap'] == uid(2))
r1.reply['stations'] = [sta(A, rx=20)]
t('back again', again()['wifi'][A]['ap'] == uid(1))
r1.reply['stations'] = r3.reply['stations'] = []
r = again()
t('gone: where it was last', r['wifi'][A]['now'] is False and r['wifi'][A]['ap'] == uid(1) and r['wifi'][A]['ssid'] == 'Home', r['wifi'][A])
s = ap.load()
s['last'][A][3] = int(time.time()) - 31 * 86400
s['t'] = 0
ap.save(s)
t('forgotten after a month', A not in ap.run()['wifi'])
r1.reply['stations'] = [sta(A)]
again()
config((uid(2), 'Garage', r3.url, K2, ''))
t('an access point that was removed takes its devices with it', A not in again()['wifi'])

print('names')
now = int(time.time())
with open(TMP + '/profiles.json', 'w') as f:
    json.dump({'devices': {A: {'ips': {'192.168.1.50': now, '192.168.1.40': now - 500, 'fe80::1': now}, 'last': now}, B: {'ips': {}, 'last': 5}, 'x': 3}}, f)
with open(TMP + '/leases', 'w') as f:
    f.write('%d %s 192.168.1.50 galaxy-tab *\n%d %s 192.168.1.51 printer *\n' % (now, A, now, B))
config((uid(1), 'Upstairs AP', r1.url, K1, r1.fp), (uid(2), 'Garage', r3.url, K2, ''),
       names='<device uuid="x"><mac>%s</mac><name>Kids &amp;lt;tablet&gt; é</name></device>' % A)
r1.names = None
again()
t('the Network Map\'s name first, then the host name; the newest IPv4 address', r1.names and r1.names['names'] == {A: ['Kids &lt;tablet é', '192.168.1.50'], B: ['printer', '']}, r1.names)
t('only to an access point that shows them', r3.names is None)
n = r1.calls.count('names')
again()
again()
t('only when they changed', r1.calls.count('names') == n)
r1.reply['names_sig'] = ''
again()
t('again after the router restarted', r1.calls.count('names') == n + 1)
with open(TMP + '/leases', 'w') as f:
    f.write(''.join('%d aa:00:00:00:%02x:%02x 10.0.0.1 %s *\n' % (now, i >> 8, i & 255, 'é' * 60) for i in range(900)))
os.utime(TMP + '/leases', (now + 5, now + 5))
again()
t('never more than its web server takes', len(r1.names['names']) <= 500 and len(max(r1.bodies, key=len)) < 65536, (len(r1.names['names']), len(max(r1.bodies, key=len))))
t('leaving takes them back', ap.leave(uid(1))['ok'] is True and r1.names == {'sig': '', 'names': {}}, r1.names)

print('answers that are not what they should be')
for name, raw in (('no JSON', b'<html>'), ('a list', b'[]'), ('no result', b'{}'), ('nothing', b''), ('a wrong type', b'{"result": "x"}'), ('an empty result', b'{"result": []}')):
    r3.raw = raw
    r = again()
    t('%s: an error on that one only' % name, r['aps'][0]['ok'] and not r['aps'][1]['ok'] and r['aps'][1]['error'], r['aps'][1])
r3.raw = None
good = r3.reply
bad = [{'radios': 5, 'stations': 'x'}, {'radios': [None, 3, {'ssid': 7}, {'ssid': 'N', 'dev': 'd', 'band': '9', 'channel': 'x', 'busy': 'y', 'clients': []}], 'stations': [None, [], [1] * 7, ['zz', 'd', 1, 1, 1, 1, 1], [A, 'd', 'x', None, {}, [], 1]]},
       {'memory': [1], 'macs': [1, None, 'x'], 'uptime': 'long', 'load': None, 'host': '\x1b[31m<img src=x>\n' + 'h' * 500, 'mac': 4}]
ok = True
for b in bad:
    r3.reply = dict(good, **b)
    r = again()
    ok = ok and r['aps'][1]['ok'] and all(isinstance(r['aps'][1][k], int) for k in ('uptime', 'clients')) and len(r['aps'][1]['host']) <= 64 and '\n' not in r['aps'][1]['host']
t('wrong types in it never stop the map', ok, r['aps'][1])
r3.reply = good
for junk in ('', '[]', '{"aps": 5, "last": {"x": 1}, "prev": [], "t": "now"}', '{"aps": {"%s": {"sta": [1, null], "info": 3, "ok_at": "x"}}, "last": {"q": []}}' % uid(1)):
    with open(ap.STATE_FILE, 'w') as f:
        f.write(junk)
    r = ap.run()
    if not r['aps'][0]['ok']:
        break
t('a damaged state file repairs itself', r['aps'][0]['ok'], r['aps'][0])

print('one that misbehaves must not take the others with it')
import socket                                                            # noqa: E402


class Odd:
    """a TCP server that answers with exactly these bytes, or drop by drop"""
    def __init__(self, data, drip=0):
        self.s = socket.create_server(('127.0.0.1', 0))
        self.url = 'http://127.0.0.1:%d/ubus' % self.s.getsockname()[1]
        self.data, self.drip = data, drip
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            c, _ = self.s.accept()
            threading.Thread(target=self.one, args=(c,), daemon=True).start()

    def one(self, c):
        try:
            c.recv(65536)
            if not self.drip:
                c.sendall(self.data)
            else:
                c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n')
                while True:
                    c.sendall(b' ')
                    time.sleep(self.drip)
        except OSError:
            pass
        c.close()


def beside(url, name='Odd', key=K2):
    config((uid(1), 'Upstairs AP', r1.url, K1, r1.fp), (uid(4), name, url, key, ''))
    try:
        r = again()
    except Exception as e:                                               # noqa: BLE001
        return False, '%s: %s' % (type(e).__name__, e)
    return r['aps'][0]['ok'] and not r['aps'][1]['ok'] and bool(r['aps'][1]['error']), [(x['ok'], x['error']) for x in r['aps']]


for name, data in (('not a web server (an SSH banner)', b'SSH-2.0-dropbear\r\n'), ('nothing at all', b''), ('half an answer', b'HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n{"js'),
                   ('JSON nested without end', b'HTTP/1.1 200 OK\r\n\r\n' + b'[' * 200000)):
    ok, got = beside(Odd(data).url)
    t(name, ok, got)
hop = Router(K2)
ok, got = beside(Odd(b'HTTP/1.1 302 Found\r\nLocation: ' + hop.url.encode() + b'\r\nContent-Length: 0\r\n\r\n').url)
t('one that sends us elsewhere is not followed', ok and not hop.bodies and '302' in got[1][1], (got, hop.bodies))
ap.DEADLINE, was = 3, ap.DEADLINE
t0 = time.time()
ok, got = beside(Odd(b'', drip=0.3).url)
t('one that answers drop by drop: given up on (%.1f s)' % (time.time() - t0), ok and time.time() - t0 < 4.5 and 'slow' in got[1][1], got)
t0 = time.time()
r = ap.leave(uid(4))
t('leaving such a one does not wait forever either', r['ok'] is False and time.time() - t0 < 4, r)
ap.DEADLINE = was
r3.reply = dict(good, radios=[{'dev': ['x'], 'ssid': 'N', 'band': ['5']}, {'dev': 'phy1-ap0', 'ssid': 'N', 'band': {}}], stations=[[A, ['phy1-ap0'], 1, 1, 1, 1, 1], [[1], {}, 1, 1, 1, 1, 1]])
try:
    config((uid(1), 'Upstairs AP', r1.url, K1, r1.fp), (uid(2), 'Garage', r3.url, K2, ''))
    r = again()
    t('lists where names should be', r['aps'][0]['ok'], r['aps'])
except Exception as e:                                                   # noqa: BLE001
    t('lists where names should be', False, '%s: %s' % (type(e).__name__, e))
r3.reply = dict(good, stations=[[A, 'phy1-ap0', 0, 0, 0, 10, 5]])
r1.reply['stations'] = []
w = again()['wifi'][A]
t('a driver that reports no signal: unknown, not "0 dBm, strong"', w['now'] and w['signal'] is None, w)
r3.reply = good
said = subprocess.run([sys.executable, '-c', 'import sys; sys.path.insert(0, %r); import accesspoints as a; a.run(None, True); a.run(None, True)' % str(LIB)], capture_output=True, text=True).stderr
t('nothing is said while all is well', said == '', said)
config((uid(1), 'Upstairs AP', r1.url, K1, r1.fp), (uid(3), 'Secret Name', 'http://127.0.0.1:9/ubus', K2, ''))
said = subprocess.run([sys.executable, '-c', 'import sys; sys.path.insert(0, %r); import accesspoints as a; a.run(None, True); a.run(None, True)' % str(LIB)], capture_output=True, text=True).stderr
t('a problem is told once for the dev logs, not on every poll, and without the name', said.count('access point 2 of 2: no answer') == 1 and 'Secret Name' not in said and K2 not in said, said)
r3.reply = good
config((uid(1), 'Upstairs AP', r1.url, K1, r1.fp), (uid(2), 'Garage', r3.url, K2, ''))
with open(TMP + '/ap/lock', 'w') as held:
    import fcntl
    fcntl.flock(held, fcntl.LOCK_EX)
    ap.LOCK_WAIT, was = 1, ap.LOCK_WAIT
    t0 = time.time()
    r = ap.run()
    t('another request still busy: the last known answer after a short wait', time.time() - t0 < 3 and len(r['aps']) == 2, r['aps'])
    ap.LOCK_WAIT = was

print('many')
r1.reply['stations'] = [sta('aa:bb:%02x:%02x:00:09' % (i >> 8, i & 255), rx=i) for i in range(512)]
again()
t0 = time.time()
r = again()
t('512 devices (%.0f ms)' % ((time.time() - t0) * 1000), r['aps'][0]['clients'] == 512 and time.time() - t0 < 1.5)
res = [None] * 6
s = ap.load()
s['t'] = 0
ap.save(s)
n = r1.calls.count('status')
th = [threading.Thread(target=lambda i=i: res.__setitem__(i, subprocess.run([sys.executable, str(LIB / 'accesspoints.py'), 'status'], capture_output=True, text=True, timeout=30))) for i in range(6)]
[x.start() for x in th]
[x.join() for x in th]
t('six maps opened at once: asked once, all get the answer', r1.calls.count('status') == n + 1 and all(json.loads(x.stdout)['aps'][0]['clients'] == 512 for x in res), r1.calls.count('status') - n)
x = subprocess.run([sys.executable, str(LIB / 'accesspoints.py'), 'test', '../../etc/passwd'], capture_output=True, text=True)
t('only a known id is accepted', json.loads(x.stdout)['ok'] is False)

print('%d passed, %d failed' % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
