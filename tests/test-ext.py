#!/usr/bin/env python3
"""
Talking to a DNS server elsewhere (tlspin.py, privacy.py): the certificate is remembered and nothing
is sent to a different one; one change at a time; nothing is put back while Privacy is moving away.
"""
import base64
import importlib
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense'
sys.path.insert(0, str(SCRIPTS))
PASS = FAIL = 0


def t(name, ok, detail=''):
    global PASS, FAIL
    PASS += bool(ok)
    FAIL += not ok
    print(('  ok   ' if ok else '  FAIL ') + name + ('' if ok else '  -> %s' % str(detail)[:500]))


SEEN = []
CLIENTS = []
SLOW = [0]


class Agh(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get('Content-Length') or 0)
        body = json.loads(self.rfile.read(n) or b'{}') if n else {}
        SEEN.append((self.path, self.headers.get('Authorization')))
        if self.path.endswith('/clients/add'):
            time.sleep(SLOW[0])
            CLIENTS.append(body)
        if self.path.endswith('/clients/delete'):
            CLIENTS[:] = [c for c in CLIENTS if c['name'] != body['name']]
        self.answer({})

    def do_GET(self):
        SEEN.append((self.path, self.headers.get('Authorization')))
        self.answer({'/control/status': {'version': 'v1', 'protection_enabled': True}, '/control/clients': {'clients': CLIENTS},
                     '/control/filtering/status': {'user_rules': []}, '/control/blocked_services/get': {'ids': []},
                     '/control/blocked_services/all': {'blocked_services': [{'id': 'tiktok'}]}}.get(self.path, {}))

    def answer(self, d):
        b = json.dumps(d).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(b)))
        self.end_headers()
        self.wfile.write(b)


def main():
    w = Path(tempfile.mkdtemp(prefix='usn-ext-'))

    def cert(name):
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30', '-subj', '/CN=' + name,
                        '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', str(w / (name + '.key')), '-out', str(w / (name + '.crt'))],
                       check=True, capture_output=True)

    def serve(name=None, port=0):
        s = ThreadingHTTPServer(('127.0.0.1', port), Agh)
        s.handle_error = lambda *a: None
        if name:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            c.load_cert_chain(w / (name + '.crt'), w / (name + '.key'))
            s.socket = c.wrap_socket(s.socket, server_side=True)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        return s

    cert('one')
    cert('two')
    U = '11111111-2222-3333-4444-555555555555'

    def config(url, provider='adguard'):
        (w / 'config.xml').write_text('<opnsense><OPNsense><unisense><privacy><provider>%s</provider><agh_url>%s</agh_url>'
                                      '<agh_user>me</agh_user><agh_pass>s3cret</agh_pass></privacy></unisense></OPNsense></opnsense>' % (provider, url))
    prof = {U: {'name': 'Kids', 'ips': ['10.0.0.5'], 'strict': False, 'svc': ['tiktok']}}
    (w / 'state.json').write_text(json.dumps({'strict': prof}))
    os.environ.update(UNISENSE_CONFIG_XML=str(w / 'config.xml'), UNISENSE_PROFILES_STATE=str(w / 'state.json'),
                      UNISENSE_DNS_CLIENTS=str(w / 'clients.json'), UNISENSE_TLS_PINS=str(w / 'pins.json'))
    import tlspin
    importlib.reload(tlspin)

    def run(*args, stdin=''):
        r = subprocess.run([sys.executable, str(SCRIPTS / 'privacy.py')] + list(args), capture_output=True, text=True, input=stdin,
                           timeout=60, env=dict(os.environ))
        try:
            return json.loads(r.stdout)
        except ValueError:
            return {'raw': r.stdout + r.stderr}

    print('the certificate is remembered')
    s = serve('one')
    port = s.server_address[1]
    config('https://127.0.0.1:%d' % port)
    r = run('test')
    t('self-signed: connects, and remembers the certificate (root only)', r.get('ok') and json.loads((w / 'pins.json').read_text()) and
      (w / 'pins.json').stat().st_mode & 0o777 == 0o600, r)
    t('the same certificate again: fine', run('test').get('ok'))
    s.shutdown()
    s.server_close()
    SEEN.clear()
    s = serve('two', port)
    r = run('test')
    t('another certificate at that address: refused, in words', not r.get('ok') and 'its certificate is not the one' in r.get('error', ''), r)
    t('…before the login or anything else was sent', SEEN == [], SEEN)
    run('retrust')
    r = run('test')
    t('"Save and connect" again: the new one is remembered', r.get('ok') and SEEN and SEEN[0][1] ==
      'Basic ' + base64.b64encode(b'me:s3cret').decode(), (r, SEEN))
    tlspin.CA_FILES = (str(w / 'two.crt'),)
    pins = {'127.0.0.1:%d' % port: '0' * 64}
    (w / 'pins.json').write_text(json.dumps(pins))
    ok = tlspin.urlopen(tlspin.urllib.request.Request('https://127.0.0.1:%d/control/status' % port)).status == 200
    t('replaced by a certificate the firewall trusts: accepted, nothing to remember', ok and json.loads((w / 'pins.json').read_text()) == {})
    s.shutdown()
    s.server_close()

    print('one change at a time, and leaving')
    s = serve()
    config('http://127.0.0.1:%d' % s.server_address[1])
    SLOW[0] = 1.0
    p = [subprocess.Popen([sys.executable, str(SCRIPTS / 'privacy.py'), 'profiles'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True, env=dict(os.environ)) for _ in range(2)]
    outs = [x.communicate(json.dumps(prof))[0] for x in p]
    t('two changes at once: the client is made once', [c['name'] for c in CLIENTS] == ['UniSense profile: Kids'] and
      all(json.loads(o).get('ok') for o in outs), (CLIENTS, outs))
    SLOW[0] = 0
    r = run('leave', 'current')
    t('leave current (the uninstaller): the provider in use is cleaned', r.get('ok') and r.get('left') == 'adguard' and CLIENTS == [], (r, CLIENTS))
    r = run('profiles', stdin=json.dumps(prof))
    t('the every-minute check right after a leave: puts nothing back', not r.get('ok') and CLIENTS == [], (r, CLIENTS))
    r = run('sync', '-', 'keep')
    t('not saved after all (a sync): the profiles are back', r.get('ok') and len(CLIENTS) == 1, (r, CLIENTS))
    t('…and the every-minute check works again', run('profiles', stdin=json.dumps(prof)).get('ok'))
    config('', 'unbound')
    t('leave current with the built-in blocking: nothing to do', run('leave', 'current') == {'ok': True, 'nothing': True})
    print('\n%d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
