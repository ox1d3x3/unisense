#!/usr/local/bin/python3

# Copyright (C) 2026 ox1d3x3
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice,
#    this list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in the
#    documentation and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
# INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
# AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
# AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
# OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
# SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
# CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
# ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.

"""UniSense block page: what people see when Shield or Privacy stops a site.

    blockpage.py start | stop | restart | status
    blockpage.py serve        (in the foreground; start runs this in the background)

Blocked names (Privacy) and web visits to known-bad addresses (Shield, 26.1+)
are answered with a private address on the firewall's loopback. A web GUI with
chosen "Listen Interfaces" takes ports 80 and 443 of every loopback address, this
one too, so this small server has two ports of its own there and the firewall
forwards the visits to them (26.1+, Privacy.php). On 25.7 it answers on 80 and 443
itself. It binds as root, then runs as www.

- a page visit gets "Stopped by UniSense Shield", the reason and a Request to
  unblock button; anything else (ad scripts, images) gets an empty answer
- requests go into an inbox that Shield takes in (Lobby: Shield, Requests)
- HTTPS only when a CA is chosen: each site gets a certificate signed by it,
  so devices that trust that CA see the page; without one, 443 is closed

Settings: /var/db/unisense/blockpage/conf.json, written by the Shield settings.
"""
import collections
import errno
import html
import json
import os
import re
import secrets
import select
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import shield  # noqa: E402

DIR = os.environ.get('UNISENSE_BLOCKPAGE_DIR', '/var/db/unisense/blockpage')
CONF = os.path.join(DIR, 'conf.json')
PIDFILE = os.environ.get('UNISENSE_BLOCKPAGE_PID', '/var/run/unisense-blockpage.pid')
PGREP = '/bin/pgrep' if os.path.exists('/bin/pgrep') else 'pgrep'
SOCKSTAT = os.environ.get('UNISENSE_SOCKSTAT', '/usr/bin/sockstat')
CONFIGCTL = os.environ.get('UNISENSE_CONFIGCTL', '/usr/local/sbin/configctl')
CONFIG_XML = os.environ.get('UNISENSE_CONFIG_XML', '/conf/config.xml')
PORTS = tuple(int(x) for x in os.environ.get('UNISENSE_BLOCKPAGE_PORTS', '80,443').split(','))
OWN = tuple(int(x) for x in os.environ.get('UNISENSE_BLOCKPAGE_OWN', '18080,18443').split(','))      # Privacy.php, PAGE_PORTS
OPENSSL = os.environ.get('UNISENSE_OPENSSL', '/usr/bin/openssl')
PRIVACY_PY = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'privacy.py')
HOST_RE = re.compile(r'^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$')
BODY_MAX = 4096
CERTS_MAX = 2000
CONNS_MAX = 128            # connections at once, and per device: one device can't keep the page from the others
CONNS_EACH = 32
CONN_SECONDS = 30          # a connection that takes longer is closed (a slow drip of bytes would hold it forever)
LOOKUPS_MAX = 4
RUN_AS = os.environ.get('UNISENSE_BLOCKPAGE_USER', 'www')

PAGE = '''<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>%(title)s</title>
<style>
:root{color-scheme:dark}*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:#0f1115;color:#e6e8ec;padding:24px}
.card{width:100%%;max-width:520px;background:#171a21;border:1px solid #262a33;border-radius:16px;padding:32px;
box-shadow:0 20px 60px rgba(0,0,0,.45)}
.badge{width:52px;height:52px;border-radius:14px;display:flex;align-items:center;justify-content:center;
background:rgba(255,120,30,.14);color:#ff8a3d;margin-bottom:18px}
h1{font-size:22px;margin:0 0 10px}p{margin:0 0 14px;color:#b7bcc7}b{color:#fff;word-break:break-all}
.why{background:#11141a;border:1px solid #262a33;border-radius:10px;padding:10px 14px;margin:16px 0;color:#cfd3db}
a.btn,button{display:inline-flex;align-items:center;gap:8px;border:0;border-radius:10px;padding:10px 18px;
font:600 14px system-ui,sans-serif;background:#ff7a1a;color:#111;text-decoration:none;cursor:pointer}
label{display:block;font-weight:600;margin:14px 0 6px;color:#e6e8ec}
input,textarea{width:100%%;background:#0f1115;border:1px solid #2c313b;border-radius:10px;padding:10px 12px;
color:#e6e8ec;font:14px system-ui,sans-serif}textarea{min-height:110px;resize:vertical}
input:focus,textarea:focus{outline:2px solid #ff7a1a;border-color:transparent}
.err{color:#ff8a8a}.ok{color:#7ddc9a}.foot{margin-top:22px;font-size:12px;color:#6f7582}
</style></head><body><main class="card">
<div class="badge"><svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor"
stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
<line x1="9" y1="9" x2="15" y2="15"/><line x1="15" y1="9" x2="9" y2="15"/></svg></div>
%(body)s
<div class="foot">UniSense Shield</div></main></body></html>'''


def esc(v):
    return html.escape(str(v or ''), quote=True)


def load_conf():
    try:
        with open(CONF) as f:
            c = json.load(f)
        return c if isinstance(c, dict) else {}
    except (OSError, ValueError):
        return {}


# ------------------------------------------------------------------ reasons
_why_cache = {}
_why_slots = threading.BoundedSemaphore(LOOKUPS_MAX)
_blocks = {'mtime': None, 'set': set()}
_state = {}


def admin_blocks():
    """the domains the admin blocked by hand (Privacy writes them for us; re-read when they change)"""
    path = os.path.join(shield.www_dir(), 'blocks.json')
    try:
        m = os.stat(path).st_mtime
        if m != _blocks['mtime']:
            with open(path) as f:
                d = json.load(f)
            _blocks.update(mtime=m, set={str(x).lower().strip('.') for x in d if isinstance(x, str)} if isinstance(d, list) else set())
    except (OSError, ValueError):
        _blocks.update(mtime=None, set=set())
    return _blocks['set']


def admin_blocked(host):
    parts = host.split('.')
    names = admin_blocks()
    return any('.'.join(parts[i:]) in names for i in range(len(parts) - 1))


_profiles = {'mtime': None, 'ips': set(), 'allow': set()}


def profile_clients():
    """devices with a profile's stricter browsing, and the names still allowed for them
    (Privacy writes them for us; re-read when they change)"""
    path = os.path.join(shield.www_dir(), 'profiles.json')
    try:
        m = os.stat(path).st_mtime
        if m != _profiles['mtime']:
            with open(path) as f:
                d = json.load(f)
            d = d if isinstance(d, dict) else {}
            _profiles.update(mtime=m, ips={str(x) for x in d.get('ips') or [] if isinstance(x, str)},
                             allow={str(x).lower().strip('.') for x in d.get('allow') or [] if isinstance(x, str)})
    except (OSError, ValueError, AttributeError):
        _profiles.update(mtime=None, ips=set(), allow=set())
    return _profiles


def still_blocked(host, addr, client=''):
    """ask the firewall's DNS again: is the site still pointed at the block page?
    (an allowed site keeps reaching us for a while: devices remember the blocked answer for up to an hour)
    A device with stricter browsing has rules the firewall's own lookups don't see: for it, a site
    counts as unblocked only once it is on the allow list."""
    p = profile_clients()
    if client and client in p['ips']:
        parts = host.lower().strip('.').split('.')
        if not any('.'.join(parts[i:]) in p['allow'] for i in range(len(parts))):
            return True
    hit = _state.get((host, addr))
    if hit and time.time() - hit[0] < 20:
        return hit[1]
    res = {}

    def look():
        try:
            res['ips'] = {a[4][0] for a in socket.getaddrinfo(host, None, socket.AF_INET)}
        except (OSError, UnicodeError):
            res['ips'] = set()
    th = threading.Thread(target=look, daemon=True)
    th.start()
    th.join(3)
    ips = res.get('ips')
    blocked = ips is None or not ips or addr in ips or '0.0.0.0' in ips
    if len(_state) > 500:
        _state.clear()
    _state[(host, addr)] = (time.time(), blocked)
    return blocked


def why(host, client):
    """why a name was blocked, from Unbound's query log (cached a minute)"""
    key = (host, client)
    hit = _why_cache.get(key)
    if hit and time.time() - hit[0] < 60:
        return hit[1]
    reason = 'it is on one of the block lists'
    if admin_blocked(host):
        reason = 'the network admin blocked it'
        _why_cache[key] = (time.time(), reason)
        return reason
    if not _why_slots.acquire(timeout=2):
        return reason                    # busy: the plain answer, not remembered
    try:
        r = subprocess.run([sys.executable, PRIVACY_PY, 'why', host, client],
                           capture_output=True, text=True, timeout=4)
        d = json.loads(r.stdout or '{}')
        if d.get('list'):
            reason = 'it is on the %s list' % d['list'] if d['list'] != 'Your blocks' else 'the network admin blocked it'
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    finally:
        _why_slots.release()
    if len(_why_cache) > 500:
        _why_cache.clear()
    _why_cache[key] = (time.time(), reason)
    return reason


# ------------------------------------------------------------------ requests
def submit(fields, client):
    """-> (http status, message)"""
    r = shield.validate_request({'name': fields.get('name'), 'site': fields.get('site'),
                                 'reason': fields.get('reason'), 'ip': client})
    if r is None:
        words = len(str(fields.get('reason') or '').split())
        if words > shield.REQ_WORDS_MAX or len(str(fields.get('reason') or '')) > shield.REQ_CHARS_MAX:
            return 400, 'Please keep the reason to 100 words.'
        return 400, 'Please fill in your name, the website and why you need it.'
    inbox = shield.inbox_dir()
    now = int(time.time())
    known = shield.prune_requests(shield.load_json(shield.REQUESTS_FILE, []))
    for x in shield.read_inbox(remove=False):
        r2 = shield.validate_request(x)
        if r2:
            known.append(dict(r2, t=x['t'], status='pending'))
    if r['kind'] == 'domain' and not still_blocked(r['site'], CONF_ADDRESS.get('address', ''), client):
        return 200, 'Good news: %s is already unblocked. Your device may remember the old answer for up to an hour: ' \
            'close the browser and open it again, or on Windows run ipconfig /flushdns.' % r['site']
    res = shield.admit(known, r, now)
    if res in ('rate', 'full'):
        return 429, 'Too many requests from this device. Please try again later.'
    os.makedirs(inbox, exist_ok=True)
    path = os.path.join(inbox, '%d-%s.json' % (now, secrets.token_hex(4)))
    with open(path + '.tmp', 'w') as f:
        json.dump(dict(r, t=now), f)
    os.replace(path + '.tmp', path)
    return 200, 'Sent. The network admin will look at it soon.'


# ------------------------------------------------------------------ pages
def page(title, body):
    return (PAGE % {'title': esc(title), 'body': body}).encode()


def block_page(host, client):
    return page('Blocked: ' + host, (
        '<h1>Stopped by UniSense Shield</h1>'
        '<p><b>%s</b> is blocked on this network.</p>'
        '<div class="why">Why: %s.</div>'
        '<p>If you need it, ask the network admin to unblock it.</p>'
        '<a class="btn" href="/?request=1">Request to unblock</a>') % (esc(host), esc(why(host, client))))


def unblocked_page(host):
    return page('Unblocked: ' + host, (
        '<h1>This site is unblocked</h1>'
        '<p class="ok"><b>%s</b> is allowed on this network again.</p>'
        '<p>Your device still remembers the old, blocked answer for a while (up to an hour). To open it now, '
        'close the browser and open it again, or on Windows run <b>ipconfig /flushdns</b>.</p>'
        '<a class="btn" href="/">Try again</a>') % esc(host))


def form_page(site='', msg='', ok=False, values=None):
    v = values or {}
    if ok:
        return page('Request sent', '<h1>Request sent</h1><p class="ok">%s</p>' % esc(msg))
    return page('Request to unblock', (
        '<h1>Request to unblock</h1>'
        '<p>Tell the network admin which website you need and why.</p>%s'
        '<form method="post" action="/request">'
        '<label for="n">Your name</label><input id="n" name="name" maxlength="60" required value="%s">'
        '<label for="s">Website</label><input id="s" name="site" maxlength="253" required placeholder="example.com" value="%s">'
        '<label for="r">Why do you need it? (100 words max)</label>'
        '<textarea id="r" name="reason" maxlength="800" required>%s</textarea>'
        '<p style="margin-top:16px"><button type="submit">Send request</button></p></form>') % (
            '<p class="err">%s</p>' % esc(msg) if msg else '', esc(v.get('name')), esc(v.get('site') or site),
            esc(v.get('reason'))))


class Handler(BaseHTTPRequestHandler):
    server_version = 'UniSense'
    sys_version = ''
    protocol_version = 'HTTP/1.1'
    timeout = 15

    def log_message(self, *a):
        pass

    def host(self):
        h = (self.headers.get('Host') or '').strip().lower()
        h = h.rsplit(':', 1)[0] if h.count(':') == 1 else h
        sni = getattr(self.connection, 'server_hostname', None)
        h = h or (sni or '')
        return h if HOST_RE.match(h) else 'this site'

    def send(self, status, body=b'', ctype='text/html; charset=utf-8'):
        self.send_response(status)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
        self.send_header('Connection', 'close')
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)
        self.close_connection = True

    def is_page(self):
        dest = self.headers.get('Sec-Fetch-Dest')
        if dest:
            return dest == 'document'
        return 'text/html' in (self.headers.get('Accept') or '')

    def from_elsewhere(self):
        """a form another website posted here through a visitor's browser (ours always names its own origin)"""
        if (self.headers.get('Sec-Fetch-Site') or '').lower() == 'cross-site':
            return True
        origin = self.headers.get('Origin')
        if origin is None:
            return False
        try:
            return (urllib.parse.urlsplit(origin.strip().lower()).hostname or '') != self.host()
        except ValueError:
            return True

    def do_HEAD(self):
        self.send(204)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if not self.is_page():
            return self.send(204)
        host = self.host()
        conf = self.server.conf
        if host == 'unblock.' + conf.get('domain', '') or host == conf.get('address') or \
                'request=1' in (url.query or ''):
            site = '' if host.startswith('unblock.') or host == conf.get('address') or host == 'this site' else host
            return self.send(200, form_page(site))
        if host != 'this site' and not still_blocked(host, conf.get('address', ''), self.client_address[0]):
            return self.send(200, unblocked_page(host))
        return self.send(200, block_page(host, self.client_address[0]))

    def do_POST(self):
        if urllib.parse.urlsplit(self.path).path != '/request':
            return self.send(404, page('Not found', '<h1>Not found</h1>'))
        if self.from_elsewhere():
            return self.send(403, form_page(msg='Please send the request from this page.'))
        try:
            n = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            n = -1
        if 'chunked' in (self.headers.get('Transfer-Encoding') or '').lower():
            n = -1
        if n < 0 or n > BODY_MAX:
            return self.send(413, page('Too long', '<h1>Too long</h1><p>That request is too long.</p>'))
        try:
            raw = self.rfile.read(n).decode('utf-8', 'replace')
            fields = {k: v[0] for k, v in urllib.parse.parse_qs(raw, max_num_fields=10).items()}
        except (ValueError, OSError):
            return self.send(400, form_page(msg='That request could not be read. Please try again.'))
        try:
            status, msg = submit(fields, self.client_address[0])
        except OSError:
            status, msg = 503, 'The request could not be saved. Please try again later.'
        return self.send(status, form_page(msg=msg, ok=status == 200, values=fields))


class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, *a, **kw):
        self.active = {}                 # socket -> (since, address)
        self.active_lock = threading.Lock()
        super().__init__(*a, **kw)

    def process_request(self, request, client_address):
        ip = client_address[0]
        with self.active_lock:
            full = len(self.active) >= CONNS_MAX or sum(1 for _, a in self.active.values() if a == ip) >= CONNS_EACH
            if not full:
                self.active[request] = (time.monotonic(), ip)
        if full:
            return self.shutdown_request(request)
        try:
            super().process_request(request, client_address)
        except RuntimeError:             # no thread to be had
            self.shutdown_request(request)

    def shutdown_request(self, request):
        with self.active_lock:
            self.active.pop(request, None)
        super().shutdown_request(request)

    def service_actions(self):
        """twice a second: close what has been open too long"""
        now = time.monotonic()
        with self.active_lock:
            late = [r for r, (t, _) in self.active.items() if now - t > CONN_SECONDS]
        for r in late:
            try:
                socket.socket.shutdown(r, socket.SHUT_RDWR)
            except OSError:
                pass

    def handle_error(self, request, client_address):
        pass                             # a connection that went away: nothing to report


# ------------------------------------------------------------------ HTTPS
class CertStore:
    """a certificate per site, signed by the chosen CA.

    The CA's key is read as root before the drop to www and handed to openssl on
    stdin: it never sits anywhere www can read. www only owns its own folder
    (/var/db/unisense-blockpage): the site certificates, their key and a copy of
    the CA certificate (public)."""

    def __init__(self, base, work):
        self.base = base
        self.work = work
        self.dir = os.path.join(work, 'certs')
        self.key = os.path.join(work, 'leaf.key')
        self.ca_crt = os.path.join(work, 'ca.crt')
        self.ca_key = b''
        self.lock = threading.Lock()
        self.ctx = collections.OrderedDict()

    def prepare(self):
        """as root, before the drop: keep the CA key in memory, give www its folder"""
        with open(os.path.join(self.base, 'ca.key'), 'rb') as f:
            self.ca_key = f.read()
        with open(os.path.join(self.base, 'ca.crt'), 'rb') as f:
            crt = f.read()
        os.makedirs(self.dir, exist_ok=True)
        os.makedirs(shield.inbox_dir(), exist_ok=True)
        os.chmod(self.work, 0o750)
        old = b''
        if os.path.exists(self.ca_crt):
            with open(self.ca_crt, 'rb') as f:
                old = f.read()
        if old != crt:                    # another CA: certificates signed by the old one must go
            for n in os.listdir(self.dir):
                os.unlink(os.path.join(self.dir, n))
            with open(self.ca_crt, 'wb') as f:
                f.write(crt)
        if not os.path.exists(self.key):
            subprocess.run([OPENSSL, 'ecparam', '-genkey', '-name', 'prime256v1', '-noout', '-out', self.key],
                           check=True, capture_output=True, timeout=30)
        os.chmod(self.key, 0o600)
        if os.getuid() == 0:
            import pwd
            pw = pwd.getpwnam(RUN_AS)
            for root, dirs, files in os.walk(self.work):
                for n in [root] + [os.path.join(root, x) for x in files]:
                    os.lchown(n, pw.pw_uid, pw.pw_gid)

    def mint(self, host):
        pem = os.path.join(self.dir, host + '.pem')
        if os.path.exists(pem):
            return pem
        tmp = os.path.join(self.dir, '.%s-%s' % (host, secrets.token_hex(4)))
        with open(tmp + '.ext', 'w') as f:
            f.write('subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n'
                    'extendedKeyUsage=serverAuth\n' % host)
        try:
            subprocess.run([OPENSSL, 'req', '-new', '-key', self.key, '-subj', '/CN=' + (host if len(host) <= 64 else 'UniSense block page'), '-out', tmp + '.csr'],
                           check=True, capture_output=True, timeout=15)
            crt = subprocess.run([OPENSSL, 'x509', '-req', '-days', '397', '-in', tmp + '.csr', '-CA', self.ca_crt,
                                  '-CAkey', '/dev/stdin', '-set_serial', str(int.from_bytes(os.urandom(8), 'big')),
                                  '-extfile', tmp + '.ext'],
                                 input=self.ca_key, check=True, capture_output=True, timeout=15).stdout
        finally:
            for x in ('.ext', '.csr'):
                try:
                    os.unlink(tmp + x)
                except OSError:
                    pass
        with open(self.ca_crt, 'rb') as f:
            chain = crt + f.read()
        with open(pem + '.tmp', 'wb') as f:
            f.write(chain)
        os.replace(pem + '.tmp', pem)
        files = sorted(os.listdir(self.dir))
        if len(files) > CERTS_MAX:
            for old in sorted(files, key=lambda n: os.path.getmtime(os.path.join(self.dir, n)))[:len(files) - CERTS_MAX]:
                os.unlink(os.path.join(self.dir, old))
        return pem

    def context(self, host):
        with self.lock:
            if host in self.ctx:
                self.ctx.move_to_end(host)
                return self.ctx[host]
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            c.load_cert_chain(self.mint(host), self.key)
            self.ctx[host] = c
            if len(self.ctx) > 256:
                self.ctx.popitem(last=False)
            return c


class TLSServer(Server):
    def __init__(self, addr, handler, store):
        self.store = store
        self.base_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.base_ctx.sni_callback = self.sni
        super().__init__(addr, handler)

    def sni(self, sock, name, _ctx):
        name = (name or '').lower()
        if not HOST_RE.match(name):
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        try:
            sock.context = self.store.context(name)
        except (OSError, subprocess.SubprocessError, ssl.SSLError):
            return ssl.ALERT_DESCRIPTION_INTERNAL_ERROR
        return None

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(10)
        return self.base_ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

    def process_request_thread(self, request, client_address):
        try:
            request.do_handshake()
        except (ssl.SSLError, OSError):
            self.shutdown_request(request)
            return
        super().process_request_thread(request, client_address)


# ------------------------------------------------------------------ running
CONF_ADDRESS = {}


def start_servers(conf, http_port=80, https_port=443, before_serving=None):
    """bind (as root), get ready, run before_serving (the drop to www), then answer"""
    CONF_ADDRESS['address'] = conf.get('address', '')
    servers = [Server((conf['address'], http_port), Handler)]
    if conf.get('ca'):
        store = CertStore(DIR, shield.www_dir())
        store.prepare()
        servers.append(TLSServer((conf['address'], https_port), Handler, store))
    for s in servers:
        s.conf = conf
    if before_serving:
        before_serving()
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    return servers


def drop_privileges():
    if os.getuid() != 0:
        return
    import pwd
    pw = pwd.getpwnam(RUN_AS)
    os.setgroups([])
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)


def ports(conf):
    """never 80 and 443 when it can do without: a web GUI that wants this address too would not start any more"""
    return OWN if conf.get('forward') else PORTS


def serve():
    conf = load_conf()
    if not conf.get('enabled') or not conf.get('address'):
        print('the block page is off')
        return 1
    try:
        servers = start_servers(conf, *ports(conf), before_serving=drop_privileges)
    except OSError as e:
        if e.errno not in (errno.EADDRINUSE, errno.EADDRNOTAVAIL):
            raise
        sys.stderr.write('block page: %s:%s: %s\n' % (conf['address'], '/'.join(map(str, ports(conf))), e.strerror))
        return 1
    told = os.environ.pop('UNISENSE_READY_FD', '')
    if told.isdigit():                  # start() waits for this: the addresses are ours
        os.write(int(told), b'1')
        os.close(int(told))
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *a: stop.set())
    signal.signal(signal.SIGINT, lambda *a: stop.set())
    stop.wait()
    for s in servers:
        s.shutdown()
    return 0


def running():
    """the pid of the server that runs, or 0. Asked of the system: a pid file can go missing while its server
    lives on (seen on a real firewall: it kept the ports, and every update's new server could not start)"""
    return (servers_up() or [0])[0]


def servers_up():
    me = os.path.abspath(__file__).replace('.', '[.]')
    try:
        r = subprocess.run([PGREP, '-f', 'python[0-9.]* %s serve$' % me], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return []
    return [int(x) for x in r.stdout.split() if x.isdigit()]


def stop():
    for sig, wait in ((signal.SIGTERM, 40), (signal.SIGKILL, 20)):
        for pid in servers_up():
            try:
                os.kill(pid, sig)
            except OSError:
                pass
        for _ in range(wait):
            if not servers_up():
                break
            time.sleep(0.1)
        else:
            continue
        break
    try:
        os.unlink(PIDFILE)          # 1.46 and older kept one
    except OSError:
        pass


def taken_by(address, wanted=PORTS):
    """the program that listens on the block page's own address, if it is another one: its name, or ''"""
    try:
        r = subprocess.run([SOCKSTAT, '-4', '-l', '-q', '-P', 'tcp', '-p', ','.join(map(str, wanted))], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return ''
    ours = [str(p) for p in servers_up()]
    for line in r.stdout.splitlines():
        f = line.split()                # user, command, pid, fd, protocol, local address, foreign address
        if len(f) >= 6 and f[2] not in ours and f[5] in ['%s:%d' % (address, p) for p in wanted]:
            return re.sub(r'[^A-Za-z0-9._-]', '', f[1])[:32]
    return ''


def reserved(address):
    """is the address marked in OPNsense as one that no other service may listen on? (Privacy.php does that)"""
    try:
        import xml.etree.ElementTree as ET
        return any((v.findtext('subnet') or '').strip() == address and (v.findtext('nobind') or '').strip() == '1'
                   for v in ET.parse(CONFIG_XML).getroot().iterfind('virtualip/vip'))
    except (OSError, ET.ParseError):
        return False


def asked_before(path, address):
    try:
        with open(path) as f:
            return f.read().strip() == address
    except OSError:
        return False


def launch():
    """start a server and wait until it holds its addresses. True when it does"""
    r, w = os.pipe()
    try:
        subprocess.Popen([sys.executable, os.path.abspath(__file__), 'serve'], cwd='/', start_new_session=True, pass_fds=[w],
                         env=dict(os.environ, UNISENSE_READY_FD=str(w)), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.close(w)
        w = None
        # its answer, or the end of the pipe when it gave up
        return bool(select.select([r], [], [], 10)[0]) and os.read(r, 1) == b'1'
    finally:
        os.close(r)
        if w is not None:
            os.close(w)


def start():
    """start it, and wait until it answers (or gave up)"""
    conf = load_conf()
    address = conf.get('address')
    if not conf.get('enabled') or not address or running():
        return
    asked = os.path.join(DIR, 'webgui-asked')          # the address the web GUI was asked to leave, until the page has run
    if launch():
        try:
            os.unlink(asked)
        except OSError:
            pass
        return
    who = taken_by(address, ports(conf))
    if not conf.get('forward') and who == 'lighttpd' and reserved(address) and not asked_before(asked, address):
        # OPNsense's web GUI took the address before it was reserved. It lets go of it when it starts again,
        # which takes it a second or two: what OPNsense itself does after a change of its settings. Once: where
        # that does not help, it would only interrupt the web GUI again at every start
        try:
            with open(asked, 'w') as f:
                f.write(address)
        except OSError:
            return
        subprocess.run([CONFIGCTL, 'webgui', 'restart', '1'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60, check=False)
        for _ in range(30):
            if taken_by(address) != 'lighttpd':
                break
            time.sleep(0.5)
        if launch():
            return
        who = taken_by(address)
    sys.stderr.write('the block page did not start: %s\n' % (who + ' listens on its address' if who else 'its address is not there, or in use'))


def main(argv):
    cmd = argv[1] if len(argv) > 1 else 'status'
    if cmd == 'serve':
        return serve()
    if cmd == 'start':
        start()
    elif cmd == 'stop':
        stop()
    elif cmd == 'restart':
        stop()
        start()
    elif cmd != 'status':
        sys.stderr.write(__doc__)
        return 2
    conf = load_conf()
    up = running()
    print(json.dumps({'ok': True, 'running': bool(up), 'pid': up, 'taken_by': '' if up or not conf.get('enabled') or not conf.get('address') else taken_by(conf['address'], ports(conf)), 'enabled': bool(conf.get('enabled')),
                      'address': conf.get('address', ''), 'https': bool(conf.get('ca')), 'forward': bool(conf.get('forward'))}))
    return 0


if __name__ == '__main__':
    try:  # dev logs: records this run when turned on (see devlog.py)
        import devlog
        devlog.watch('blockpage')
    except Exception:  # noqa: BLE001
        pass
    sys.exit(main(sys.argv))
