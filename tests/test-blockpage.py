#!/usr/bin/env python3
"""Block page tests: the page and the request form over HTTP, a request saved
to the inbox and taken in by Shield, limits on what is typed, HTTPS with a
certificate signed on the fly by the chosen CA, refused straight away
without one, and host names that must never reach openssl.

    python3 tests/test-blockpage.py
"""
import http.client
import importlib
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense'

PASS = 0
FAIL = 0


def t(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print('  ok   ' + name)
    else:
        FAIL += 1
        print('  FAIL ' + name + (('  -> ' + str(detail)[:300]) if detail else ''))


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def get(port, host, path='/', doc=True, method='GET', body=None, headers=None):
    c = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    h = {'Host': host}
    if doc:
        h.update({'Accept': 'text/html', 'Sec-Fetch-Dest': 'document'})
    h.update(headers or {})
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    data = r.read().decode('utf-8', 'replace')
    c.close()
    return r.status, data


def post(port, host, fields):
    body = urllib.parse.urlencode(fields)
    return get(port, host, '/request', method='POST', body=body,
               headers={'Content-Type': 'application/x-www-form-urlencoded'})


def make_ca(d):
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30',
                    '-subj', '/CN=Test CA', '-keyout', str(d / 'ca.key'), '-out', str(d / 'ca.crt'),
                    '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign'],
                   check=True, capture_output=True)


def main():
    work = Path(tempfile.mkdtemp(prefix='unisense-blockpage-test-'))
    try:
        run(work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print('\n%d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


def run(work):
    bp_dir = work / 'blockpage'
    bp_dir.mkdir()
    make_ca(bp_dir)
    os.environ.update(UNISENSE_BLOCKPAGE_USER='nobody', UNISENSE_DB_DIR=str(work / 'db'), UNISENSE_SHIELD_DIR=str(work / 'db/shield'),
                      UNISENSE_BLOCKPAGE_DIR=str(bp_dir), UNISENSE_BLOCKPAGE_INBOX=str(bp_dir / 'inbox'),
                      UNISENSE_BLOCKPAGE_WWW=str(work / 'www'),
                      UNISENSE_CONFIG_XML=str(work / 'config.xml'))
    (work / 'config.xml').write_text('<?xml version="1.0"?><opnsense><OPNsense/></opnsense>')
    sys.path.insert(0, str(SCRIPTS))
    import trafficmap  # noqa: F401
    importlib.reload(trafficmap)
    import shield
    importlib.reload(shield)
    import blockpage as B
    importlib.reload(B)
    B.why = lambda host, client: 'it is on the ads and trackers list (hagezi PRO)'

    conf = {'address': '127.0.0.1', 'domain': 'lan.internal', 'ca': True}
    hp, sp = free_port(), free_port()
    servers = B.start_servers(conf, hp, sp)
    time.sleep(0.2)

    print('the page')
    st, body = get(hp, 'ads.example')
    t('block page for a blocked site', st == 200 and 'Stopped by UniSense Shield' in body and 'ads.example' in body
      and 'hagezi PRO' in body, body[:200])
    t('…with a Request to unblock button', 'Request to unblock' in body)
    st, body = get(hp, 'ads.example', '/pixel.gif', doc=False)
    t('images, scripts and the like get an empty answer', st == 204 and body == '', st)
    st, body = get(hp, 'unblock.lan.internal')
    t('the request form at unblock.<domain>', st == 200 and 'Your name' in body and 'Why do you need it?' in body, body[:200])
    st, body = get(hp, 'ads.example', '/?request=1')
    t('the form from the button, with the site filled in', st == 200 and 'value="ads.example"' in body)
    st, body = get(hp, '<script>x</script>')
    t('a hostile Host header is never echoed raw', '<script>x</script>' not in body)

    print('after the admin allows a site')
    real_still = B.still_blocked
    t('still blocked while the firewall still points it at the page', real_still('localhost', '127.0.0.1') is True)
    t('…not once it resolves elsewhere', real_still('localhost', '198.18.0.80') is False)
    t('…a name that does not resolve at all counts as blocked', real_still('nothing.invalid', '198.18.0.80') is True)
    (work / 'www').mkdir(exist_ok=True)
    (work / 'www' / 'profiles.json').write_text(json.dumps({'ips': ['10.0.0.50'], 'allow': ['example.org']}))
    t('a device with stricter browsing: still blocked although the firewall itself resolves it',
      real_still('localhost', '198.18.0.80', '10.0.0.50') is True)
    t('…other devices: unblocked as before', real_still('localhost', '198.18.0.80', '10.0.0.20') is False)
    (work / 'www' / 'profiles.json').write_text(json.dumps({'ips': ['10.0.0.50'], 'allow': ['localhost', 'example.org']}))
    os.utime(work / 'www' / 'profiles.json', (time.time() + 5, time.time() + 5))
    t('…once the site is allowed for everyone, that device is told it is unblocked too',
      real_still('localhost', '198.18.0.80', '10.0.0.50') is False)
    (work / 'www' / 'profiles.json').write_text('not json')
    os.utime(work / 'www' / 'profiles.json', (time.time() + 9, time.time() + 9))
    t('…a broken profiles file changes nothing for anyone', real_still('localhost', '198.18.0.80', '10.0.0.50') is False)
    B.still_blocked = lambda h, a, c='': h != 'allowed.example'
    st, body = get(hp, 'allowed.example')
    t('an allowed site that still lands here says so, instead of offering a request', st == 200 and
      'This site is unblocked' in body and 'ipconfig /flushdns' in body and 'Request to unblock' not in body, body[:300])
    (work / 'www' / 'blocks.json').write_text(json.dumps(['ox1de.xyz']))
    t('the admin\'s own blocks (and their subdomains) are named as such', B.admin_blocked('www.ox1de.xyz') and
      B.admin_blocked('ox1de.xyz') and not B.admin_blocked('example.com') and not B.admin_blocked('xyz'))

    print('requests')
    st, body = post(hp, 'unblock.lan.internal', {'name': 'Mahabub', 'site': 'gigabyte.com', 'reason': 'BIOS update'})
    t('sent', st == 200 and 'Sent. The network admin will look at it soon.' in body, body[:300])
    r = json.loads(shell(['requests']))
    t('Shield takes it in from the inbox', r['pending'] == 1 and r['requests'][0]['site'] == 'gigabyte.com'
      and r['requests'][0]['ip'] == '127.0.0.1' and not list((bp_dir / 'inbox').glob('*.json')), r)
    n0 = json.loads(shell(['requests']))['pending']
    st, body = post(hp, 'allowed.example', {'name': 'A', 'site': 'allowed.example', 'reason': 'r'})
    t('asking for a site that is already unblocked: told so, nothing stored', st == 200 and 'already unblocked' in body
      and json.loads(shell(['requests']))['pending'] == n0, body[:300])
    st, body = post(hp, 'ads.example', {'name': '<script>alert(1)</script>', 'site': 'ads.example', 'reason': 'x'})
    t('a name with markup is kept as text, never as markup', st == 200 and '<script>alert(1)' not in body)
    st, body = post(hp, 'ads.example', {'name': 'A', 'site': 'ads.example', 'reason': 'word ' * 101})
    t('a reason over 100 words is refused and not stored', st == 400 and '100 words' in body and
      json.loads(shell(['requests']))['pending'] == 2, body[:200])
    c = http.client.HTTPConnection('127.0.0.1', hp, timeout=5)
    try:
        c.request('POST', '/request', body=b'x' * (1024 * 1024),
                  headers={'Host': 'a.b', 'Content-Type': 'application/x-www-form-urlencoded'})
        st = c.getresponse().status
    except (BrokenPipeError, ConnectionResetError):
        st = 413               # refused before the whole body was sent
    c.close()
    t('a 1 MB post is refused', st == 413, st)
    t('…and the server still answers', get(hp, 'ads.example')[0] == 200)
    st, body = post(hp, 'ads.example', {'f%d' % i: 'x' for i in range(11)})
    t('a post with too many fields gets an answer, not a dropped connection', st == 400, st)
    c = http.client.HTTPConnection('127.0.0.1', hp, timeout=5)
    c.putrequest('POST', '/request')
    c.putheader('Host', 'a.b')
    c.putheader('Transfer-Encoding', 'chunked')
    c.endheaders()
    c.send(b'5\r\nhello\r\n0\r\n\r\n')
    st = c.getresponse().status
    c.close()
    t('a chunked post is refused', st == 413, st)
    for i in range(10):
        post(hp, 'ads.example', {'name': 'A', 'site': 'x%d.com' % i, 'reason': 'r'})
    st, body = post(hp, 'ads.example', {'name': 'A', 'site': 'y.com', 'reason': 'r'})
    t('too many from one device: told to wait', st == 429 and 'later' in body, body[:200])
    form = 'name=Sam&site=other.example&reason=please'
    head = {'Content-Type': 'application/x-www-form-urlencoded'}
    st = [get(hp, 'ads.example', '/request', method='POST', body=form, headers=dict(head, **h))[0] for h in (
        {'Origin': 'http://evil.example'}, {'Origin': 'null'}, {'Sec-Fetch-Site': 'cross-site'}, {'Origin': 'http://ads.example'})]
    t('a request another website posts through a visitor\'s browser: refused; the page\'s own form is not', st[:3] == [403] * 3 and st[3] == 429, st)

    print('one device can not tie it up')
    B.CONNS_EACH, B.CONN_SECONDS = 5, 1
    held = []
    for _ in range(9):
        c = socket.create_connection(('127.0.0.1', hp), timeout=5)
        c.sendall(b'GET / HTTP/1.1\r\nHost: ads')     # never finishes
        held.append(c)
    time.sleep(0.4)
    dead = 0
    for c in held[5:]:
        try:
            dead += c.recv(10) == b''
        except OSError:
            dead += 1
    t('more connections than one device may have: closed at once', dead == 4, dead)
    time.sleep(2)
    gone = 0
    for c in held[:5]:
        c.settimeout(2)
        try:
            gone += c.recv(10) == b''
        except OSError:
            gone += 1
    t('…and the ones that only sit there: closed after a while, the page answers again', gone == 5 and get(hp, 'ads.example')[0] == 200, gone)
    B.CONNS_EACH, B.CONN_SECONDS = 32, 30

    print('HTTPS')
    ctx = ssl.create_default_context(cafile=str(bp_dir / 'ca.crt'))
    with socket.create_connection(('127.0.0.1', sp), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname='ads.example') as tls:
            cert = tls.getpeercert()
            tls.sendall(b'GET / HTTP/1.1\r\nHost: ads.example\r\nAccept: text/html\r\nSec-Fetch-Dest: document\r\n'
                        b'Connection: close\r\n\r\n')
            page = b''
            while True:
                chunk = tls.recv(65536)
                if not chunk:
                    break
                page += chunk
    t('a certificate for the site, signed by the chosen CA', ('DNS', 'ads.example') in cert.get('subjectAltName', ()), cert)
    t('…and the page over HTTPS', b'Stopped by UniSense Shield' in page)
    try:
        with socket.create_connection(('127.0.0.1', sp), timeout=5) as raw:
            with ssl._create_unverified_context().wrap_socket(raw, server_hostname='evil;rm') as tls:
                tls.recv(1)
        bad = True
    except (ssl.SSLError, OSError):
        bad = False
    t('a name that is not a host name gets no certificate', not bad and not list(work.rglob('*evil*')))
    for s in servers:
        s.shutdown()
        s.server_close()

    print('as root: binds, then runs as an ordinary user')
    if os.getuid() == 0:
        import pwd
        user = 'nobody'
        # like the firewall: /var/db/unisense is closed to www, the CA key is root's alone
        rdb = work / 'rdb'
        root_dir = rdb / 'blockpage'
        root_dir.mkdir(parents=True)
        make_ca(root_dir)
        hp3, sp3 = free_port(), free_port()
        (root_dir / 'conf.json').write_text(json.dumps({'enabled': True, 'address': '127.0.0.1', 'domain': 'lan.internal', 'ca': True}))
        os.chmod(rdb, 0o750)
        os.chmod(root_dir, 0o700)
        os.chmod(root_dir / 'ca.key', 0o600)
        os.chmod(work, 0o755)
        www = work / 'rdb-blockpage'
        env = {k: v for k, v in os.environ.items() if not k.startswith('UNISENSE_')}
        env.update(UNISENSE_DB_DIR=str(rdb), UNISENSE_BLOCKPAGE_DIR=str(root_dir), UNISENSE_BLOCKPAGE_USER=user,
                   UNISENSE_SHIELD_DIR=str(rdb / 'shield'), PYTHONDONTWRITEBYTECODE='1')
        code = ('import sys, threading; sys.path.insert(0, %r); import blockpage as B; '
                'B.why = lambda h, c: "x"; c = B.load_conf(); '
                'B.start_servers(c, %d, %d, before_serving=B.drop_privileges); threading.Event().wait()') % (str(SCRIPTS), hp3, sp3)
        proc = subprocess.Popen([sys.executable, '-c', code], env=env, cwd='/')
        time.sleep(1.5)
        try:
            ctx3 = ssl.create_default_context(cafile=str(root_dir / 'ca.crt'))
            with socket.create_connection(('127.0.0.1', sp3), timeout=5) as raw:
                with ctx3.wrap_socket(raw, server_hostname='ads.example') as tls:
                    ok = ('DNS', 'ads.example') in tls.getpeercert().get('subjectAltName', ())
        except (ssl.SSLError, OSError) as e:
            ok = str(e)
        st, body = post(hp3, 'ads.example', {'name': 'A', 'site': 'ads.example', 'reason': 'r'})
        owner = sorted({pwd.getpwuid(p.stat().st_uid).pw_name for p in (www / 'certs').iterdir()}) if (www / 'certs').exists() else []
        inbox = list((www / 'inbox').glob('*.json')) if (www / 'inbox').exists() else []
        proc.terminate()
        proc.wait(5)
        t('HTTPS works after the drop: certificates signed, written by the ordinary user in its own folder',
          ok is True and owner == [user], (ok, owner))
        t('…the CA key stays root-only, where that user cannot even look', oct((root_dir / 'ca.key').stat().st_mode & 0o777) == '0o600'
          and (root_dir / 'ca.key').stat().st_uid == 0)
        t('…and requests are saved', st == 200 and len(inbox) == 1, (st, body[:200], inbox))
    else:
        print('  (skipped: not root)')

    print('start, stop and restart')
    hp4, sp4 = free_port(), free_port()
    (bp_dir / 'conf.json').write_text(json.dumps({'enabled': True, 'address': '127.0.0.1', 'domain': 'lan.internal', 'ca': False}))
    os.chmod(work, 0o755)
    env = dict(os.environ, UNISENSE_BLOCKPAGE_PORTS='%d,%d' % (hp4, sp4), UNISENSE_BLOCKPAGE_PID=str(work / 'old.pid'))

    def ctl(cmd):
        t0 = time.time()
        r = subprocess.run([sys.executable, str(SCRIPTS / 'blockpage.py'), cmd], env=env, capture_output=True, text=True, timeout=30)
        return dict(json.loads(r.stdout), took=time.time() - t0)

    def answers():
        try:
            socket.create_connection(('127.0.0.1', hp4), timeout=2).close()
            return True
        except OSError:
            return False
    try:
        t('off: nothing runs', ctl('status')['running'] is False and not answers())
        a = ctl('start')
        t('start: it answers when the command returns', a['running'] and answers(), a)
        b = ctl('start')
        t('start again: the same server', b['pid'] == a['pid'], (a, b))
        # as on a real firewall: the server lives, its pid file is gone
        c = ctl('restart')
        t('restart without a pid file: the old server goes, a new one answers', c['running'] and c['pid'] != a['pid'] and answers() and
          c['took'] < 8, (a, c))
        # one that does not listen to a polite request
        os.kill(c['pid'], signal.SIGSTOP)
        d = ctl('restart')
        t('restart when the old one hangs: it is ended', d['running'] and d['pid'] != c['pid'] and answers(), (c, d))
        t('stop: gone, the port is free', ctl('stop')['running'] is False and not answers())

        # as on a real firewall: OPNsense's web GUI (lighttpd) listens on the block page's own address
        def holder():
            s = socket.create_server(('127.0.0.1', hp4))
            (work / 'held').write_text('root lighttpd 4242 7 tcp4 127.0.0.1:%d *:*\nroot sshd 1 3 tcp4 *:22 *:*\n' % hp4)
            return s
        (work / 'sockstat').write_text('#!/bin/sh\n[ "$*" = "-4 -l -q -P tcp -p %d,%d" ] || exit 1\ncat %s/held 2>/dev/null; exit 0\n' % (hp4, sp4, work))
        (work / 'configctl').write_text('#!/bin/sh\necho "$*" >> %s/asked\ntouch %s/let-go\nsleep 1.5\n' % (work, work))
        for f in ('sockstat', 'configctl'):
            (work / f).chmod(0o755)
        vip = '<opnsense><virtualip><vip><interface>lo0</interface><subnet>127.0.0.1</subnet><nobind>%s</nobind></vip></virtualip></opnsense>'
        env.update(UNISENSE_SOCKSTAT=str(work / 'sockstat'), UNISENSE_CONFIGCTL=str(work / 'configctl'), UNISENSE_CONFIG_XML=str(work / 'vip.xml'))
        asked = lambda: (work / 'asked').read_text().splitlines() if (work / 'asked').exists() else []
        (work / 'vip.xml').write_text(vip % '0')
        s = holder()
        e = ctl('restart')
        t('another program on its address: not "running", and it says which', e['running'] is False and e['taken_by'] == 'lighttpd' and e['took'] < 6, e)
        t('the web GUI is not touched while the address is not reserved (it would take it again)', asked() == [], asked())
        (work / 'vip.xml').write_text(vip % '1')
        e = [ctl('restart'), ctl('restart'), ctl('start')]
        t('reserved, but it never lets go: asked once, not at every start', [x['running'] for x in e] == [False] * 3 and asked() == ['webgui restart 1'], (e, asked()))
        (bp_dir / 'webgui-asked').unlink()
        (work / 'asked').unlink()
        (work / 'let-go').unlink()

        def lets_go():
            while not (work / 'let-go').exists():
                time.sleep(0.05)
            s.close()
            (work / 'held').unlink()
        threading.Thread(target=lets_go, daemon=True).start()
        e = ctl('restart')
        t('reserved: the web GUI starts again once and lets go, then the block page runs', e['running'] and e['taken_by'] == '' and asked() == ['webgui restart 1'] and answers(), (e, asked()))
        e = ctl('restart')
        t('after that it is left alone', e['running'] and asked() == ['webgui restart 1'], (e, asked()))
        t('and nothing is remembered of it', not (bp_dir / 'webgui-asked').exists())
        ctl('stop')
        s = holder()
        (work / 'held').write_text((work / 'held').read_text().replace('lighttpd', 'nginx'))
        e = ctl('start')
        t('any other program is only named', e['running'] is False and e['taken_by'] == 'nginx' and asked() == ['webgui restart 1'], (e, asked()))
        s.close()
        # 26.1+: the firewall forwards the visits to two ports of its own
        hp5, sp5 = free_port(), free_port()
        env['UNISENSE_BLOCKPAGE_OWN'] = '%d,%d' % (hp5, sp5)
        (bp_dir / 'conf.json').write_text(json.dumps({'enabled': True, 'address': '127.0.0.1', 'domain': 'lan.internal', 'ca': False, 'forward': True}))
        (work / 'asked').write_text('')
        s = holder()
        e = ctl('restart')
        t('with forwards: the web GUI keeps the address, the block page runs beside it, and nothing is restarted', e['running'] and e['taken_by'] == '' and e['forward'] is True and asked() == [] and
          get(hp5, 'ads.example')[0] == 200, (e, asked()))
        s.close()
        try:
            socket.create_server(('127.0.0.1', hp4)).close()
            free = True
        except OSError:
            free = False
        t('…and it never holds 80 or 443, which the web GUI may want', free)
        ctl('stop')
    finally:
        subprocess.run(['pkill', '-9', '-f', 'blockpage.py serve$'], check=False)

    print('no CA chosen')
    hp2, sp2 = free_port(), free_port()
    servers = B.start_servers(dict(conf, ca=False), hp2, sp2)
    time.sleep(0.2)
    t0 = time.time()
    try:
        socket.create_connection(('127.0.0.1', sp2), timeout=5).close()
        refused = False
    except ConnectionRefusedError:
        refused = True
    t('HTTPS is refused at once, no waiting', refused and time.time() - t0 < 1)
    t('HTTP still works', get(hp2, 'ads.example')[0] == 200)
    for s in servers:
        s.shutdown()
        s.server_close()


def shell(args):
    env = dict(os.environ)
    r = subprocess.run([sys.executable, str(SCRIPTS / 'shield.py')] + args, capture_output=True, text=True, env=env)
    return r.stdout


if __name__ == '__main__':
    sys.exit(main())
