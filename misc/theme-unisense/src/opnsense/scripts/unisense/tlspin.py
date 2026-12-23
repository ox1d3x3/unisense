"""
    HTTPS to a DNS server on your own network (AdGuard Home, Pi-hole, Technitium) without sending the
    password to a stranger. A certificate the firewall trusts is checked the normal way. A self-signed
    one can't be, so the first one seen is remembered (its SHA-256, in PINS) and from then on only that
    one is accepted: another certificate stops the call before anything is sent. "Save and connect" on
    the Privacy page forgets it (privacy.py retrust), for a server whose certificate was replaced.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import hashlib
import http.client
import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request

PINS = os.environ.get('UNISENSE_TLS_PINS', '/var/db/unisense/privacy/tls-pins.json')
CA_FILES = ('/usr/local/etc/ssl/cert.pem', '/etc/ssl/cert.pem', '/usr/local/share/certs/ca-root-nss.crt')
CHANGED = ('its certificate is not the one it had when you connected it. If you replaced it, '
           'press Save and connect again; if not, something else may be answering at that address')


class Changed(OSError):
    pass


def load():
    try:
        with open(PINS) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def save(pins):
    try:
        os.makedirs(os.path.dirname(PINS), exist_ok=True)
        fd = os.open(PINS + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as f:
            json.dump(pins, f)
        os.replace(PINS + '.tmp', PINS)
    except OSError:
        pass


def forget():
    try:
        os.unlink(PINS)
    except OSError:
        pass


def verified_context():
    for ca in CA_FILES:
        if os.path.exists(ca):
            return ssl.create_default_context(cafile=ca)
    return ssl.create_default_context()


class _Handler(urllib.request.HTTPSHandler):
    def __init__(self, want, seen):
        super().__init__()
        self.want, self.seen = want, seen

    def https_open(self, req):
        want, seen = self.want, self.seen
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE         # checked below, by its fingerprint

        class Conn(http.client.HTTPSConnection):
            def connect(self):
                super().connect()               # nothing of the request is sent yet
                fp = hashlib.sha256(self.sock.getpeercert(True) or b'').hexdigest()
                if want is not None and fp != want:
                    self.close()
                    raise Changed(CHANGED)
                seen.append(fp)
        return self.do_open(Conn, req, context=ctx)


def urlopen(req, timeout=10):
    """like urllib.request.urlopen"""
    url = urllib.parse.urlsplit(req.full_url)
    if url.scheme != 'https':
        return urllib.request.urlopen(req, timeout=timeout)
    pins = load()
    want = pins.get(url.netloc)
    if want:
        try:
            return urllib.request.build_opener(_Handler(want, [])).open(req, timeout=timeout)
        except urllib.error.URLError as e:
            if not isinstance(e.reason, Changed):
                raise
    try:
        r = urllib.request.urlopen(req, timeout=timeout, context=verified_context())
        if want:                                # it has a trusted certificate now
            pins.pop(url.netloc, None)
            save(pins)
        return r
    except urllib.error.HTTPError:
        raise
    except urllib.error.URLError as e:
        if not isinstance(e.reason, ssl.SSLCertVerificationError):
            raise
    if want:
        raise urllib.error.URLError(CHANGED)
    seen = []
    try:
        return urllib.request.build_opener(_Handler(None, seen)).open(req, timeout=timeout)
    finally:
        if seen:
            pins[url.netloc] = seen[0]
            save(pins)


class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None                             # the 3xx is the answer (an HTTPError)


def urlopen_only(req, fp, timeout=10):
    """HTTPS to a server whose certificate is known in advance (its SHA-256 came with a pairing code):
    that one or nothing, whoever signed it. Never through a proxy, never on to another address.
    Without https: a plain request"""
    handlers = [urllib.request.ProxyHandler({}), _Stay()]
    if urllib.parse.urlsplit(req.full_url).scheme == 'https':
        handlers.append(_Handler(fp or '-', []))
    return urllib.request.build_opener(*handlers).open(req, timeout=timeout)
