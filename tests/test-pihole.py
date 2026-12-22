#!/usr/bin/env python3
"""
Privacy with Pi-hole (pihole.py, privacy.py), against a stand-in for Pi-hole's v6 API that behaves
like the real one in what UniSense relies on: sessions (and a limit on them), one domain entry per
rule and type, groups that must exist, one client per address. tests/live/pihole-live.py runs the
same against a real Pi-hole.
"""
import importlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense'
sys.path.insert(0, str(SCRIPTS))
PASS = FAIL = 0


def t(name, ok, detail=''):
    global PASS, FAIL
    if ok:
        PASS += 1
        print('  ok   %s' % name)
    else:
        FAIL += 1
        print('  FAIL %s %s' % (name, str(detail)[:700]))


class Hole:
    def __init__(self):
        self.reset()

    def reset(self):
        self.password = 's3cret'
        self.sessions = {}
        self.max_sessions = 4
        self.logins = 0
        self.blocking = {'blocking': 'enabled', 'timer': None}
        self.domains = []
        self.groups = [{'id': 0, 'name': 'Default', 'comment': 'The default group', 'enabled': True}]
        self.clients = []
        self.next = 1
        self.queries = []
        self.calls = []


H = Hole()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        n = int(self.headers.get('Content-Length') or 0)
        return json.loads(self.rfile.read(n) or b'{}') if n else {}

    def _authed(self):
        sid = self.headers.get('X-FTL-SID')
        if sid in H.sessions and H.sessions[sid] > time.time():
            H.sessions[sid] = time.time() + 1800
            return True
        self._json({'error': {'key': 'unauthorized', 'message': 'Unauthorized'}}, 401)
        return False

    def do_GET(self):
        self.route('GET')

    def do_POST(self):
        self.route('POST')

    def do_PUT(self):
        self.route('PUT')

    def do_DELETE(self):
        self.route('DELETE')

    def route(self, m):
        u = urllib.parse.urlparse(self.path)
        p = urllib.parse.unquote(u.path)
        body = self._body() if m in ('POST', 'PUT') else {}
        H.calls.append((m, p))
        if p == '/api/auth' and m == 'POST':
            if body.get('password') != H.password:
                return self._json({'session': {'valid': False, 'message': 'password incorrect'}}, 401)
            if len(H.sessions) >= H.max_sessions:
                return self._json({'error': {'key': 'api_seats_exceeded', 'message': 'API seats exceeded'}}, 429)
            H.logins += 1
            sid = 'sid%d' % H.logins
            H.sessions[sid] = time.time() + 1800
            return self._json({'session': {'valid': True, 'sid': sid, 'csrf': 'x', 'validity': 1800}})
        if not p.startswith('/api/'):
            return self._json({}, 404)
        if not self._authed():
            return
        if p == '/api/auth' and m == 'DELETE':
            H.sessions.pop(self.headers.get('X-FTL-SID'), None)
            return self._json({}, 204)
        if p == '/api/info/version':
            return self._json({'version': {'core': {'local': {'version': 'v6.3'}}, 'ftl': {'local': {'version': 'v6.9.1'}}}})
        if p == '/api/dns/blocking':
            if m == 'POST':
                H.blocking = {'blocking': 'enabled' if body.get('blocking') else 'disabled', 'timer': body.get('timer')}
            return self._json(H.blocking)
        if p == '/api/stats/summary':
            bl = sum(1 for q in H.queries if q['status'] != 'FORWARDED')
            return self._json({'queries': {'total': len(H.queries), 'blocked': bl, 'percent_blocked': 0},
                               'gravity': {'domains_being_blocked': 123456}})
        if p == '/api/history':
            now = int(time.time()) // 600 * 600
            return self._json({'history': [{'timestamp': now - i * 600, 'total': 6, 'blocked': 2} for i in range(144)]})
        if p == '/api/stats/top_domains':
            q = urllib.parse.parse_qs(u.query)
            blocked = q.get('blocked') == ['true']
            return self._json({'domains': [{'domain': 'ads.example.net' if blocked else 'www.example.org', 'count': 9}]})
        if p == '/api/stats/top_clients':
            q = urllib.parse.parse_qs(u.query)
            return self._json({'clients': [{'ip': '10.10.0.50', 'name': 'kids-tablet', 'count': 4 if q.get('blocked') == ['true'] else 40}]})
        if p == '/api/queries':
            return self._json({'queries': H.queries})
        if p == '/api/lists':
            return self._json({'lists': [{'id': 3, 'address': 'https://lists.example/ads.txt', 'type': 'block'}]})
        if p.startswith('/api/domains'):
            return self.domains(m, p[len('/api/domains'):].strip('/').split('/', 2), body)
        if p.startswith('/api/groups'):
            name = p[len('/api/groups/'):] if p.startswith('/api/groups/') else ''
            if m == 'GET':
                return self._json({'groups': H.groups})
            if m == 'POST':
                g = {'id': H.next, 'name': body['name'], 'comment': body.get('comment'), 'enabled': True}
                H.next += 1
                H.groups.append(g)
                return self._json({'groups': [g], 'processed': {'errors': [], 'success': [{'item': g['name']}]}}, 201)
            if m == 'DELETE':
                gone = [g['id'] for g in H.groups if g['name'] == name]
                H.groups = [g for g in H.groups if g['name'] != name]
                for d in H.domains:                       # the gravity database's ON DELETE CASCADE
                    d['groups'] = [x for x in d['groups'] if x not in gone]
                for c in H.clients:
                    c['groups'] = [x for x in c['groups'] if x not in gone]
                return self._json({}, 204)
        if p.startswith('/api/clients'):
            ip = p[len('/api/clients/'):] if p.startswith('/api/clients/') else ''
            if m == 'GET':
                return self._json({'clients': H.clients})
            if m == 'POST':
                if any(c['client'] == body['client'] for c in H.clients):
                    return self._json({'error': {'key': 'database_error', 'message': 'UNIQUE constraint failed'}}, 400)
                if any(g not in [x['id'] for x in H.groups] for g in body.get('groups') or []):
                    return self._json({'error': {'key': 'database_error', 'message': 'FOREIGN KEY constraint failed'}}, 400)
                H.clients.append({'client': body['client'], 'groups': body.get('groups') or [0], 'comment': body.get('comment')})
                return self._json({'clients': H.clients[-1:]}, 201)
            if m == 'PUT':
                for c in H.clients:
                    if c['client'] == ip:
                        c.update(groups=body.get('groups', c['groups']), comment=body.get('comment', c['comment']))
                return self._json({'clients': H.clients})
            if m == 'DELETE':
                H.clients = [c for c in H.clients if c['client'] != ip]
                return self._json({}, 204)
        return self._json({'error': {'key': 'not_found', 'message': 'Not found'}}, 404)

    def domains(self, m, parts, body):
        typ = parts[0] if parts and parts[0] else None
        kind = parts[1] if len(parts) > 1 else None
        name = parts[2] if len(parts) > 2 else None
        if m == 'GET':
            return self._json({'domains': [d for d in H.domains if not typ or d['type'] == typ]})
        if m == 'POST':
            names = body['domain'] if isinstance(body['domain'], list) else [body['domain']]
            errs, ok = [], []
            for n in names:
                if any(d['domain'] == n and d['type'] == typ for d in H.domains):
                    errs.append({'item': n, 'error': 'UNIQUE constraint failed: domainlist.domain, domainlist.type'})
                    continue
                if any(g not in [x['id'] for x in H.groups] for g in body.get('groups') or [0]):
                    return self._json({'error': {'key': 'database_error', 'message': 'FOREIGN KEY constraint failed'}}, 400)
                H.domains.append({'id': H.next, 'domain': n, 'type': typ, 'kind': kind, 'comment': body.get('comment'),
                                  'groups': body.get('groups') or [0], 'enabled': True})
                H.next += 1
                ok.append({'item': n})
            return self._json({'domains': [], 'processed': {'errors': errs, 'success': ok}}, 201)
        if m == 'PUT':
            for d in H.domains:
                if d['domain'] == name and d['type'] == typ and d['kind'] == kind:
                    d.update(groups=body.get('groups', d['groups']), comment=body.get('comment', d['comment']))
            return self._json({})
        if m == 'DELETE':
            before = len(H.domains)
            H.domains = [d for d in H.domains if not (d['domain'] == name and d['type'] == typ and d['kind'] == kind)]
            return self._json({}, 204 if len(H.domains) < before else 404)


def main():
    srv = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = 'http://127.0.0.1:%d' % srv.server_address[1]
    work = Path(tempfile.mkdtemp(prefix='usn-ph-'))
    U1, U2 = '11111111-2222-3333-4444-555555555555', '22222222-3333-4444-5555-666666666666'

    def config(allow_for='', services='tiktok', password='s3cret', url_=None):
        (work / 'config.xml').write_text(f'''<?xml version="1.0"?><opnsense><OPNsense><unisense><privacy>
<provider>pihole</provider><agh_url>{url if url_ is None else url_}</agh_url><agh_user></agh_user><agh_pass>{password}</agh_pass>
<services>{services}</services><allow_for>{allow_for}</allow_for></privacy><profiles><profiles>
<profile uuid="{U1}"><name>Kids</name><devices>aa:bb:cc:00:00:50</devices></profile>
<profile uuid="{U2}"><name>Mum &amp; Dad's</name><devices>aa:bb:cc:00:00:51</devices></profile>
</profiles></profiles></unisense></OPNsense></opnsense>''')
    config()
    (work / 'state.json').write_text(json.dumps({'devices': {'aa:bb:cc:00:00:50': {'ips': {'10.10.0.50': 1}},
                                                             'aa:bb:cc:00:00:51': {'ips': {'10.10.0.51': 1}}},
                                                 'strict': {U1: {'name': 'Kids', 'ips': ['10.10.0.50'], 'strict': True, 'svc': ['roblox']}}}))
    env = {'UNISENSE_CONFIG_XML': str(work / 'config.xml'), 'UNISENSE_PIHOLE_SESSION': str(work / 'session.json'),
           'UNISENSE_PROFILES_STATE': str(work / 'state.json'), 'UNISENSE_DNS_CLIENTS': str(work / 'clients.json')}
    os.environ.update(env)
    import pihole as PH
    import privacy as P
    importlib.reload(PH)
    importlib.reload(P)

    def run(*args, stdin=None):
        r = subprocess.run([sys.executable, str(SCRIPTS / 'privacy.py')] + list(args), capture_output=True, text=True,
                           input=stdin, timeout=60, env=dict(os.environ))
        try:
            return json.loads(r.stdout)
        except ValueError:
            return {'raw': r.stdout + r.stderr}

    print('connecting')
    r = run('test')
    t('test: connected, version, blocking on', r.get('ok') and r.get('version') == 'v6.3' and r.get('protection'), r)
    n = H.logins
    for _ in range(6):
        run('test')
    t('one session, used again by every call (Pi-hole allows few)', H.logins == n == 1 and len(H.sessions) == 1, (H.logins, H.sessions))
    H.sessions.clear()                                  # Pi-hole restarted, or the session ran out
    r = run('test')
    t('a session Pi-hole dropped: logs in again, once', r.get('ok') and H.logins == 2, (r, H.logins))
    config(password='wrong')
    os.unlink(work / 'session.json')
    r = run('test')
    t('a wrong password: refused, in words', not r.get('ok') and 'refused the password' in r.get('error', ''), r)
    config()
    H.sessions = {'a': time.time() + 1800, 'b': time.time() + 1800, 'c': time.time() + 1800, 'd': time.time() + 1800}
    r = run('test')
    t('no free sessions: says what to do', not r.get('ok') and 'max_sessions' in r.get('error', ''), r)
    H.sessions.clear()
    config(url_='http://192.168.1.10/admin')
    t('an address ending in /admin is fine', PH.PiHole(P.settings()).base == 'http://192.168.1.10')
    config(url_='')
    r = run('test')
    t('no address: asks for it', 'Pi-hole address' in r.get('error', ''), r)
    config()

    print('rules, services, profiles')
    r = run('rule', 'block', 'testing-blocked-website.example')
    d = [x for x in H.domains if x['comment'] == 'UniSense']
    t('block: a wildcard rule for the domain and its subdomains', r.get('ok') and len(d) == 1 and d[0]['type'] == 'deny' and
      d[0]['kind'] == 'regex' and d[0]['domain'] == '(\\.|^)testing-blocked-website\\.example$', H.domains)
    run('rule', 'allow', 'testing-blocked-website.example')
    t('allow replaces the block', [(x['type'], x['comment']) for x in H.domains] == [('allow', 'UniSense')], H.domains)
    run('rule', 'remove', 'testing-blocked-website.example')
    t('remove: gone', H.domains == [])
    H.domains.append({'id': 98, 'domain': 'testing-blocked-website.example', 'type': 'deny', 'kind': 'exact', 'comment': 'mine', 'groups': [0], 'enabled': True})
    run('rule', 'allow', 'testing-blocked-website.example')
    run('rule', 'remove', 'testing-blocked-website.example')
    t('your own rule for the same name is never touched', [(x['comment'], x['domain']) for x in H.domains] ==
      [('mine', 'testing-blocked-website.example')], H.domains)
    H.domains = [{'id': 97, 'domain': 'own.testing-blocked-website.example', 'type': 'allow', 'kind': 'exact', 'comment': 'mine', 'groups': [0], 'enabled': True}]
    r = run('rule', 'block', 'own.testing-blocked-website.example')
    t('Block with an allow of your own for that name: added, and the answer says your allow still lets it through',
      r.get('ok') and 'lets own.testing-blocked-website.example through' in (r.get('note') or ''), r)
    H.domains = []
    H.domains.append({'id': 99, 'domain': '(\\.|^)tiktok\\.com$', 'type': 'deny', 'kind': 'regex', 'comment': 'mine', 'groups': [0], 'enabled': True})
    r = run('sync', '-', 'on')
    svc = [x for x in H.domains if str(x['comment']).startswith('UniSense service: tiktok')]
    t("everyone's blocked services: one wildcard rule per domain, default group; your own same rule is left alone",
      r.get('ok') and len(svc) == len(P.SERVICE_BY_ID['tiktok']['domains']) - 1 and all(x['groups'] == [0] for x in svc) and
      any(x['comment'] == 'mine' for x in H.domains) and r.get('safesearch') == 'unsupported', (r, len(svc)))
    t('the profile in the state (Kids: Roblox) is a group with its device, in the default group too',
      [g['name'] for g in H.groups] == ['Default', 'UniSense profile: Kids'] and H.clients == [
          {'client': '10.10.0.50', 'groups': [0, H.groups[1]['id']], 'comment': 'UniSense'}] and r.get('unsupported') == ['Kids'],
      (H.groups, H.clients, r))
    n = len(H.calls)
    run('sync', '-', 'keep')
    t('nothing changed: nothing written', not [c for c in H.calls[n:] if c[0] in ('POST', 'PUT', 'DELETE') and c[1] != '/api/auth'],
      H.calls[n:])
    H.clients.append({'client': '10.10.0.52', 'groups': [0], 'comment': 'my own'})
    H.clients.append({'client': 'AA:BB:CC:00:00:53', 'groups': [0], 'comment': 'my own, by MAC'})
    st = json.loads((work / 'state.json').read_text())
    st['devices']['aa:bb:cc:00:00:53'] = {'ips': {'10.10.0.53': 1}}
    (work / 'state.json').write_text(json.dumps(st))
    config(allow_for='prof:%s|testing-blocked-website.example' % U2)
    prof = {U1: {'name': 'Kids', 'ips': ['10.10.0.50'], 'strict': False, 'svc': ['roblox', 'tiktok']},
            U2: {'name': "Mum & Dad's", 'ips': ['10.10.0.51', '10.10.0.50', '10.10.0.52', '10.10.0.53'], 'strict': False, 'svc': ['roblox']}}
    r = run('profiles', stdin=json.dumps(prof))
    gid = {g['name']: g['id'] for g in H.groups}
    rb = [x for x in H.domains if x['domain'] == '(\\.|^)roblox\\.com$']
    tk = [x for x in H.domains if x['domain'] == '(\\.|^)tiktok\\.com$']
    al = [x for x in H.domains if x['type'] == 'allow']
    t('a rule two profiles share is one entry with both groups', len(rb) == 1 and sorted(rb[0]['groups']) ==
      sorted([gid['UniSense profile: Kids'], gid["UniSense profile: Mum & Dad's"]]), rb)
    t("a profile's service everyone has blocked already: the everyone entry covers it", all(x['groups'] == [0] for x in tk if
                                                                                         str(x['comment']).startswith('UniSense')), tk)
    t("a profile's own allow: for its group only", len(al) == 1 and al[0]['groups'] == [gid["UniSense profile: Mum & Dad's"]], al)
    t('a device in two profiles goes with the first; your own client (by address or by MAC) keeps it',
      r.get('shared') == ['10.10.0.50'] and r.get('conflicts') == ['10.10.0.52', '10.10.0.53'] and
      next(c for c in H.clients if c['client'] == '10.10.0.52')['groups'] == [0], (r, H.clients))
    # an allow for one device: a group of its own, the device's address in it as well as in its profile's
    config(allow_for='prof:%s|testing-blocked-website.example,dev:aa:bb:cc:00:00:50|roblox.com' % U2)
    r = run('profiles', stdin=json.dumps(prof))
    gid = {g['name']: g['id'] for g in H.groups}
    dg = gid.get('UniSense device: aa:bb:cc:00:00:50')
    kid = next((c for c in H.clients if c['client'] == '10.10.0.50'), {})
    dal = [x for x in H.domains if x['type'] == 'allow' and x['domain'] == '(\\.|^)roblox\\.com$']
    t('an allow for one device: its own group, the device in it and in its profile\'s (so its blocks stay)',
      dg is not None and sorted(kid.get('groups', [])) == sorted([0, gid['UniSense profile: Kids'], dg]) and
      len(dal) == 1 and dal[0]['groups'] == [dg] and dal[0]['comment'] == 'UniSense device allow', (r, kid, dal, H.groups))
    config(allow_for='prof:%s|testing-blocked-website.example' % U2)
    run('profiles', stdin=json.dumps(prof))
    t('…taken away again: the group and its allow go, the device stays in its profile',
      'UniSense device: aa:bb:cc:00:00:50' not in [g['name'] for g in H.groups] and
      not [x for x in H.domains if x['comment'] == 'UniSense device allow'] and
      sorted(next(c for c in H.clients if c['client'] == '10.10.0.50')['groups']) == sorted([0, gid['UniSense profile: Kids']]), (H.groups, H.clients))
    H.queries = [
        {'time': time.time() - 5, 'type': 'A', 'status': 'REGEX', 'domain': 'www.roblox.com', 'client': {'ip': '10.10.0.50', 'name': None},
         'list_id': rb[0]['id'], 'reply': {'type': 'IP', 'time': 0.0002}, 'cname': None},
        {'time': time.time() - 4, 'type': 'A', 'status': 'GRAVITY', 'domain': 'ads.example.net', 'client': {'ip': '10.10.0.51', 'name': 'mum-phone'},
         'list_id': 3, 'reply': {'type': 'IP', 'time': 0.0001}, 'cname': None},
        {'time': time.time() - 3, 'type': 'A', 'status': 'FORWARDED', 'domain': 'cdn.testing-blocked-website.example',
         'client': {'ip': '10.10.0.51', 'name': None}, 'list_id': None, 'reply': {'type': 'IP', 'time': 0.012}, 'cname': None},
        {'time': time.time() - 2, 'type': 'A', 'status': 'REGEX_CNAME', 'domain': 'cdn.example.org', 'client': {'ip': '10.10.0.51', 'name': None},
         'list_id': rb[0]['id'], 'reply': {'type': 'IP', 'time': 0.0001}, 'cname': 'x.roblox.com'},
    ]
    lg = run('log', '50')
    w = {x['domain']: x for x in lg.get('rows', [])}
    t('the query log: a service, a list (by its address), your allow, through a CNAME; the device and its profiles',
      w['www.roblox.com']['why']['why'] == 'Blocked service: Roblox' and w['www.roblox.com']['blocked'] and
      w['ads.example.net']['why']['why'] == 'On the list https://lists.example/ads.txt' and
      w['cdn.testing-blocked-website.example']['why']['kind'] == 'allow' and not w['cdn.testing-blocked-website.example']['blocked'] and
      w['cdn.example.org']['why']['why'] == 'Blocked service: Roblox (through x.roblox.com)' and
      w['www.roblox.com']['mac'] == 'aa:bb:cc:00:00:50' and w['www.roblox.com']['profiles'] == [{'uuid': U1, 'name': 'Kids'}], w)
    s = run('summary')
    t('summary: totals, hourly series, top lists, devices', s.get('ok') and s['provider'] == 'pihole' and s['total'] == 4 and
      s['blocked'] == 3 and len(s['series']) == 24 and s['series'][-2]['total'] == 36 and s['top_blocked'][0]['domain'] == 'ads.example.net' and
      s['top_clients'][0]['name'] == 'kids-tablet' and s['listed'] == 123456 and s['ms'] is None, s)
    c = run('clients')
    t('per-device lookups (Network Map)', c.get('ok') and c['clients']['10.10.0.50'] == {'total': 40, 'blocked': 4}, c)
    run('protection', 'off', '300')
    t('pause blocking for 5 minutes', H.blocking == {'blocking': 'disabled', 'timer': 300}, H.blocking)
    run('protection', 'on')
    t('…and back on', H.blocking['blocking'] == 'enabled')
    r = run('gaming')
    t('gaming-safe allow rules (default group)', r.get('added') == len(P.GAMING) and
      len([x for x in H.domains if x['comment'] == 'UniSense gaming']) == len(P.GAMING))
    r = run('profiles', stdin='{}')
    config(allow_for='', services='')
    r = run('profiles', stdin='{}')
    t('no profiles left: their groups and clients go; yours stay', [g['name'] for g in H.groups] == ['Default'] and
      [c['client'] for c in H.clients] == ['10.10.0.52', 'AA:BB:CC:00:00:53'], (H.groups, H.clients))
    run('rule', 'block', 'testing-blocked-website.example')
    config(services='tiktok')
    run('sync', '-', 'keep')
    (work / 'config.xml').write_text((work / 'config.xml').read_text().replace('<provider>pihole</provider>', '<provider>unbound</provider>'))
    r = run('leave', 'pihole')
    left = sorted({str(x['comment']) for x in H.domains})
    t("Privacy moved to Unbound: UniSense's services rules go; your allow/block rules, the gaming rules and your own stay",
      r.get('ok') and left == ['UniSense', 'UniSense gaming', 'mine'], left)
    srv.shutdown()
    srv.server_close()
    t0 = time.time()
    r = run('leave', 'pihole')
    t('leaving a Pi-hole that is down: a clear error, quickly (the page says it could not be cleaned)',
      r.get('ok') is False and 'Pi-hole' in (r.get('error') or '') and time.time() - t0 < 15, (r, time.time() - t0))
    print('\n%d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
