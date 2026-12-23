#!/usr/bin/env python3
"""
Privacy with Technitium DNS Server (technitium.py, privacy.py), against a stand-in for its HTTP API
written from Technitium's own source (DnsServerCore/DnsWebService*.cs, WebService*Api.cs,
Dns/DnsServer.cs IsAllowedAsync / ProcessBlockedQueryAsync, Apps/AdvancedBlockingApp/App.cs):
  - errors come as HTTP 200 with {"status": "error" | "invalid-token", "errorMessage"};
  - sessions end after 30 idle minutes; an API token does not;
  - Allowed / Blocked zones are plain names that cover their subdomains (export: one per line);
  - a name is answered allowed when the built-in Allowed zones or the Advanced Blocking app's group
    allow it (checked before any block), else blocked by the Blocked zones, the block lists or the
    app's group; the app picks the group of the most specific network that holds the client.
resolve() below decides each name the same way, so the checks test what a device would get.
"""
import calendar
import importlib
import ipaddress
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
ADULT = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/nsfw.txt'
LISTS = {ADULT: {'adult-site.example'}}           # what the app's lists would hold (the mock's download)


def t(name, ok, detail=''):
    global PASS, FAIL
    if ok:
        PASS += 1
        print('  ok   %s' % name)
    else:
        FAIL += 1
        print('  FAIL %s %s' % (name, str(detail)[:700]))


def cover(name, zones):
    d = name.lower().rstrip('.')
    while d:
        if d in zones:
            return True
        d = d.partition('.')[2]
    return False


class Tech:
    def __init__(self):
        self.reset()

    def reset(self):
        self.user, self.password, self.api_token = 'admin', 's3cret', 'f' * 64
        self.sessions = {}
        self.logins = 0
        self.enable_blocking = True
        self.disabled_till = ''
        self.allowed = set()
        self.blocked = set()
        self.blocklist = {'ads.example', 'tracker.example'}      # the downloaded block list zones
        self.apps = []                                           # installed apps
        self.app_config = None
        self.config_writes = 0
        self.queries = []
        self.calls = []

    def group_of(self, ip):
        c = json.loads(self.app_config) if self.app_config else {}
        a = ipaddress.ip_address(ip)
        best, name = -1, None
        for net, g in (c.get('networkGroupMap') or {}).items():
            n = ipaddress.ip_network(net, strict=False)
            if n.version == a.version and a in n and n.prefixlen > best:
                best, name = n.prefixlen, g
        return {g['name']: g for g in c.get('groups') or []}.get(name), c

    def resolve(self, ip, name):
        """'allowed' or 'blocked', as DnsServer.cs decides"""
        has_app = any(x.get('classPath') == 'AdvancedBlocking.App' for a in self.apps for x in a['dnsApps'])
        g, c = self.group_of(ip) if has_app else (None, {})
        app_on = has_app and c.get('enableBlocking', True) and g is not None and g.get('enableBlocking', True)
        if self.enable_blocking and not self.disabled_till and cover(name, self.allowed):
            return 'allowed'
        if app_on and cover(name, set(g.get('allowed') or [])):
            return 'allowed'
        if self.enable_blocking and not self.disabled_till and (cover(name, self.blocked) or cover(name, self.blocklist)):
            return 'blocked'
        if app_on:
            lists = set(g.get('blocked') or [])
            for u in g.get('adblockListUrls') or []:
                lists |= LISTS.get(u if isinstance(u, str) else u.get('url'), set())
            if cover(name, lists):
                return 'blocked'
        return 'allowed'


T = Tech()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _out(self, obj, ctype='application/json'):
        b = (json.dumps(obj) if ctype == 'application/json' else obj).encode()
        self.send_response(200)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def ok(self, response=None):
        return self._out({'status': 'ok', 'response': response or {}})

    def err(self, msg):
        return self._out({'status': 'error', 'errorMessage': msg})

    def do_POST(self):
        n = int(self.headers.get('Content-Length') or 0)
        form = dict(urllib.parse.parse_qsl(self.rfile.read(n).decode())) if n else {}
        self.route(form)

    def do_GET(self):
        self.route({})

    def route(self, form):
        u = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        q.update(form)
        p = u.path
        T.calls.append((self.command, p, q, u.query))
        if not p.startswith('/api/'):
            self.send_response(404)
            self.end_headers()
            return
        if p == '/api/user/login':
            if q.get('user') == T.user and q.get('pass') == T.password:
                T.logins += 1
                tok = '%064x' % (len(T.sessions) + 1 + T.logins * 1000)
                T.sessions[tok] = time.time()
                return self._out({'status': 'ok', 'token': tok, 'username': T.user})
            return self.err('Invalid username or password for user: %s' % q.get('user'))
        auth = (self.headers.get('Authorization') or '')
        # 15.0 and later read the header first; older versions only the token field (T.old)
        tok = q.get('token', '') if getattr(T, 'old', False) else (auth[7:] if auth.startswith('Bearer ') else q.get('token', ''))
        if tok != T.api_token and (tok not in T.sessions or time.time() - T.sessions[tok] > 1800):
            return self._out({'status': 'invalid-token', 'errorMessage': 'Invalid token or session expired.'})
        if tok in T.sessions:
            T.sessions[tok] = time.time()
        if p == '/api/settings/get':
            return self.ok({'version': '14.3', 'enableBlocking': T.enable_blocking, 'temporaryDisableBlockingTill': T.disabled_till})
        if p == '/api/settings/set':
            if 'enableBlocking' in q:
                T.enable_blocking = q['enableBlocking'] == 'true'
                T.disabled_till = ''
            return self.ok({'version': '14.3', 'enableBlocking': T.enable_blocking})
        if p == '/api/settings/temporaryDisableBlocking':
            T.disabled_till = '2026-12-23T10:%02d:00Z' % int(q['minutes'])
            return self.ok({'temporaryDisableBlockingTill': T.disabled_till})
        for which in ('allowed', 'blocked'):
            zs = T.allowed if which == 'allowed' else T.blocked
            if p == '/api/%s/add' % which:
                zs.add(q['domain'].lower())
                return self.ok()
            if p == '/api/%s/delete' % which:
                zs.discard(q['domain'].lower())
                return self.ok()
            if p == '/api/%s/export' % which:
                return self._out(''.join(d + '\n' for d in sorted(zs)), 'text/plain')
        if p == '/api/apps/list':
            return self.ok({'apps': T.apps})
        if p in ('/api/apps/config/get', '/api/apps/config/set'):
            if not any(a['name'] == q.get('name') for a in T.apps):   # by the installed name
                return self.err('DNS application was not found: %s' % q.get('name'))
            if p.endswith('get'):
                return self.ok({'config': T.app_config})
            if 'config' not in q:
                return self.err("Parameter 'config' missing.")
            json.loads(q['config'])                 # the app reads it on save: bad JSON would fail there
            T.app_config = q['config'] or None
            T.config_writes += 1
            return self.ok()
        if p == '/api/dashboard/stats/get':
            # as the real one (15.6.2): "LastDay" leaves the current hour out, so UniSense asks for its own 24 hours
            if q.get('type') != 'Custom':
                return self.err('UniSense should ask for the hours up to now')
            start, end = (calendar.timegm(time.strptime(q[k], '%Y-%m-%dT%H:%M:%SZ')) for k in ('start', 'end'))
            labels = [time.strftime('%Y-%m-%dT%H:00:00.0000000Z', time.gmtime(h + 3600)) for h in range(start, end + 1, 3600)]
            return self.ok({'stats': {'totalQueries': 925, 'totalBlocked': 49, 'blockListZones': 307447, 'blockedZones': len(T.blocked)},
                            'mainChartData': {'labels': labels, 'datasets': [
                                {'label': 'Total', 'data': [30 + i for i in range(24)]},
                                {'label': 'Blocked', 'data': [2] * 24}]},
                            'topClients': [{'name': '10.10.0.50', 'domain': 'kids-tablet.home', 'hits': 463}],
                            'topDomains': [{'name': 'www.google.com', 'hits': 34}],
                            'topBlockedDomains': [{'name': 'ads.example', 'hits': 20}]})
        if p == '/api/dashboard/stats/getTop':
            if q.get('type') != 'Custom' or q.get('noReverseLookup') != 'true':
                return self.err('the hours up to now, and no name lookup per client')
            return self.ok({'topClients': [{'name': '10.10.0.50', 'hits': 463}, {'name': '10.10.0.51', 'hits': 12}]})
        if p == '/api/logs/query':
            if not any(x.get('classPath') == q.get('classPath') for a in T.apps for x in a['dnsApps']):
                return self.err('DNS application was not found: %s' % q.get('name'))
            return self.ok({'pageNumber': 1, 'totalPages': 1, 'totalEntries': len(T.queries), 'entries': T.queries[:int(q.get('entriesPerPage', 10))]})
        return self.err('no such call %s' % p)


ABLOCK = {'name': 'Advanced Blocking', 'version': '9.0', 'dnsApps': [{'classPath': 'AdvancedBlocking.App', 'isRequestBlockingHandler': True}]}
QLOGS = {'name': 'Query Logs (Sqlite)', 'version': '7.0', 'dnsApps': [{'classPath': 'QueryLogsSqlite.App', 'isQueryLogger': True, 'isQueryLogs': True}]}
LOGEXP = {'name': 'Log Exporter', 'version': '2.0', 'dnsApps': [{'classPath': 'LogExporter.App', 'isQueryLogger': True, 'isQueryLogs': False}]}


def main():
    srv = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = 'http://127.0.0.1:%d' % srv.server_address[1]
    work = Path(tempfile.mkdtemp(prefix='usn-td-'))
    U1, U2 = '11111111-2222-3333-4444-555555555555', '22222222-3333-4444-5555-666666666666'

    def config(allow_for='', services='tiktok', user='admin', password='s3cret', url_=None, provider='technitium'):
        (work / 'config.xml').write_text(f'''<?xml version="1.0"?><opnsense><OPNsense><unisense><privacy>
<provider>{provider}</provider><agh_url>{url if url_ is None else url_}</agh_url><agh_user>{user}</agh_user><agh_pass>{password}</agh_pass>
<services>{services}</services><allow_for>{allow_for}</allow_for></privacy><profiles><profiles>
<profile uuid="{U1}"><name>Kids</name><devices>aa:bb:cc:00:00:50</devices></profile>
<profile uuid="{U2}"><name>Guests</name><devices>aa:bb:cc:00:00:51</devices></profile>
</profiles></profiles></unisense></OPNsense></opnsense>''')
    config()
    (work / 'state.json').write_text(json.dumps({'devices': {'aa:bb:cc:00:00:50': {'ips': {'10.10.0.50': 1, '2001:db8::50': 1}},
                                                             'aa:bb:cc:00:00:51': {'ips': {'10.10.0.51': 1}},
                                                             'aa:bb:cc:00:00:52': {'ips': {'10.10.0.52': 1}}},
                                                 'strict': {U1: {'name': 'Kids', 'ips': ['10.10.0.50', '2001:db8::50'], 'strict': True,
                                                                 'svc': ['roblox']}}}))
    env = {'UNISENSE_CONFIG_XML': str(work / 'config.xml'), 'UNISENSE_TECHNITIUM_SESSION': str(work / 'session.json'),
           'UNISENSE_TECHNITIUM_STATE': str(work / 'owned.json'),
           'UNISENSE_PROFILES_STATE': str(work / 'state.json'), 'UNISENSE_DNS_CLIENTS': str(work / 'clients.json')}
    os.environ.update(env)
    import technitium as TD
    import privacy as P
    importlib.reload(TD)
    importlib.reload(P)

    def run(*args, stdin=None):
        r = subprocess.run([sys.executable, str(SCRIPTS / 'privacy.py')] + list(args), capture_output=True, text=True,
                           input=stdin, timeout=60, env=dict(os.environ))
        try:
            return json.loads(r.stdout)
        except ValueError:
            return {'raw': r.stdout + r.stderr[-600:]}

    def app():
        return json.loads(T.app_config) if T.app_config else {}

    print('connecting')
    r = run('test')
    t('test: signed in with user and password, version, blocking on', r.get('ok') and r.get('version') == '14.3' and r.get('protection'), r)
    n = T.logins
    for _ in range(5):
        run('test')
    t('one session, kept and used again by every call', T.logins == n == 1, T.logins)
    T.sessions.clear()                                   # Technitium restarted, or 30 idle minutes
    r = run('test')
    t('a session Technitium dropped (invalid-token): signs in again, once', r.get('ok') and T.logins == 2, (r, T.logins))
    T.sessions.clear()                                   # …and when the first call is one of its text lists
    r = run('sync', '-', 'keep')
    t('…also when a change is the first thing after the restart', r.get('ok') and T.logins == 3, (r, T.logins))
    T.blocked.clear()
    run('leave', 'technitium')
    st = os.stat(work / 'session.json')
    t('the kept session is root only (0600)', st.st_mode & 0o777 == 0o600, oct(st.st_mode))
    config(password='wrong')
    os.unlink(work / 'session.json')
    r = run('test')
    t('a wrong password: refused, in words', not r.get('ok') and 'refused the sign-in' in r.get('error', ''), r)
    config(user='', password='f' * 64)
    n = T.logins
    r = run('test')
    t('an API token (no user name): no sign-in at all', r.get('ok') and T.logins == n, (r, T.logins))
    config(user='', password='0' * 64)
    r = run('test')
    t('a wrong API token: says to make a new one', not r.get('ok') and 'Create API Token' in r.get('error', ''), r)
    config(url_='http://127.0.0.1:1')
    t0 = time.time()
    r = run('test')
    t('not reachable: a clear error, quickly', not r.get('ok') and 'Cannot reach Technitium' in r.get('error', '') and time.time() - t0 < 15, r)
    config()

    T.old = True                                         # a Technitium before 15.0 (no Authorization header)
    (work / 'session.json').unlink(missing_ok=True)
    r = run('test')
    t('an older Technitium (token as a form field only): works too', r.get('ok'), r)
    T.old = False
    t('no password or token ever in an address (dev logs record addresses)',
      not [c for c in T.calls if 'pass=' in c[3] or 'token=' in c[3] or 'user=' in c[3]] and all(c[0] == 'POST' for c in T.calls), T.calls[:3])

    print('allow and block for everyone')
    run('rule', 'block', 'testing-blocked-website.example')
    t('block: a Blocked zone (covers subdomains)', 'testing-blocked-website.example' in T.blocked and
      T.resolve('10.10.0.52', 'www.testing-blocked-website.example') == 'blocked', T.blocked)
    run('rule', 'allow', 'testing-blocked-website.example')
    t('allow: moved to the Allowed zones', 'testing-blocked-website.example' in T.allowed and 'testing-blocked-website.example' not in T.blocked,
      (T.allowed, T.blocked))
    run('rule', 'remove', 'testing-blocked-website.example')
    t('remove: gone from both', not T.allowed and not T.blocked, (T.allowed, T.blocked))
    T.blocked.add('mine.example')
    run('rule', 'block', 'mine.example')
    run('rule', 'remove', 'mine.example')
    t('a Blocked zone you had already is yours: Remove leaves it', 'mine.example' in T.blocked, T.blocked)
    T.allowed.add('own-allow.example')
    r = run('rule', 'block', 'www.own-allow.example')
    t('Block under an Allowed zone of your own: added, and the answer says the allow wins',
      r.get('ok') and 'allow wins' in (r.get('note') or '') and T.resolve('10.10.0.52', 'www.own-allow.example') == 'allowed', r)
    run('rule', 'remove', 'www.own-allow.example')
    T.allowed.clear()
    T.blocked.clear()

    print('blocked services, gaming, protection')
    r = run('sync', '-', 'keep')
    tt = [d for d in P.SERVICE_BY_ID['tiktok']['domains']]
    t('everyone\'s blocked services: Blocked zones', r.get('ok') and set(tt) <= T.blocked and
      T.resolve('10.10.0.52', 'www.tiktok.com') == 'blocked', (r, T.blocked))
    T.blocked.add('tiktokcdn.com') if 'tiktokcdn.com' not in tt else None
    owned = json.loads((work / 'owned.json').read_text())[url]
    t('UniSense remembers which names it added (they carry no comments in Technitium)',
      all(owned['blocked'].get(d) == 'service:tiktok' for d in tt), owned)
    T.blocked.add('mine.example')
    config(services='')
    run('sync', '-', 'keep')
    t('a service switched off: its names go, yours stay', not (set(tt) & T.blocked) and 'mine.example' in T.blocked, T.blocked)
    config()
    run('sync', '-', 'keep')
    r = run('gaming')
    t('gaming-safe: Allowed zones (they win over every block list)', r.get('ok') and set(P.GAMING) <= T.allowed, r)
    r = run('gaming')
    t('…a second time adds nothing', r.get('added') == 0, r)
    run('protection', 'off', '300')
    t('pause blocking for 5 minutes', T.disabled_till.endswith('10:05:00Z'), T.disabled_till)
    s = run('summary')
    t('paused shows as blocking off', s.get('ok') and s.get('protection') is False, s)
    run('protection', 'on')
    t('…and back on', T.enable_blocking and not T.disabled_till)

    print('dashboard')
    s = run('summary')
    t('summary: totals, 24 hours, top lists, lists size, no answer time', s.get('ok') and s['total'] == 925 and s['blocked'] == 49 and
      len(s['series']) == 24 and s['series'][0]['total'] == 30 and s['top_clients'][0]['name'] == 'kids-tablet.home' and
      s['listed'] >= 307447 and s['ms'] is None and s['app'] is False and s['logs'] is False, s)
    c = run('clients')
    t('per-device lookups (Network Map)', c.get('ok') and c['clients']['10.10.0.50']['total'] == 463, c)
    lg = run('log', '50')
    t('no query log app: says which app to install', not lg.get('ok') and 'Query Logs (Sqlite)' in lg.get('error', ''), lg)

    print('profiles without the Advanced Blocking app')
    r = run('profiles', stdin=json.dumps({U1: {'name': 'Kids', 'ips': ['10.10.0.50'], 'strict': True, 'svc': ['roblox']}}))
    t('profiles need the app: said so, nothing written', r.get('ok') and r.get('needs_app') and r.get('unsupported') == ['profile: Kids'] and
      T.app_config is None, r)

    print('profiles with the Advanced Blocking app')
    T.allowed.clear()                                    # no gaming-safe button pressed in Technitium
    T.apps = [LOGEXP, dict(ABLOCK, name='Advanced Blocking App (renamed)'), QLOGS]
    T.app_config = json.dumps({'enableBlocking': True, 'blockingAnswerTtl': 30, 'blockListUrlUpdateIntervalHours': 24,
                               'localEndPointGroupMap': {}, 'networkGroupMap': {'0.0.0.0/0': 'everyone else', '[::]/0': 'everyone else',
                                                                                '10.10.0.52': 'mine'},
                               'groups': [{'name': 'everyone else', 'enableBlocking': True, 'allowTxtBlockingReport': True,
                                           'blockAsNxDomain': True, 'blockingAddresses': ['0.0.0.0', '::'], 'allowed': [],
                                           'blocked': ['family-blocked.example'], 'allowListUrls': [], 'blockListUrls': [],
                                           'allowedRegex': [], 'blockedRegex': [], 'regexAllowListUrls': [], 'regexBlockListUrls': [],
                                           'adblockListUrls': []},
                                          {'name': 'mine', 'enableBlocking': False}]})
    T.app_config = T.app_config.replace('"[::]/0"', '"::/0"')
    r = run('profiles', stdin=json.dumps({U1: {'name': 'Kids', 'ips': ['10.10.0.50', '2001:db8::50'], 'strict': True, 'svc': ['roblox']}}))
    c = app()
    g = {x['name']: x for x in c['groups']}
    kid = g.get('UniSense profile: Kids') or {}
    t('a group "UniSense profile: Kids", its addresses (IPv4 and IPv6) mapped to it', r.get('ok') and
      c['networkGroupMap'].get('10.10.0.50') == 'UniSense profile: Kids' and c['networkGroupMap'].get('2001:db8::50') == 'UniSense profile: Kids', (r, c))
    t('it starts from the group the device had (your own blocks stay in force for it)',
      T.resolve('10.10.0.50', 'family-blocked.example') == 'blocked', kid)
    t('the profile\'s blocked service blocks for that device only', T.resolve('10.10.0.50', 'www.roblox.com') == 'blocked' and
      T.resolve('10.10.0.51', 'www.roblox.com') == 'allowed', kid.get('blocked'))
    t('stricter browsing: hagezi\'s lists for that group (the app downloads them)', T.resolve('10.10.0.50', 'adult-site.example') == 'blocked' and
      T.resolve('10.10.0.51', 'adult-site.example') == 'allowed' and len([u for u in kid.get('adblockListUrls', []) if 'hagezi' in u]) == 4, kid)
    t('…phones still pass their Wi-Fi connectivity checks', 'connectivitycheck.gstatic.com' in kid.get('allowed', []))
    t('stricter browsing keeps games online without the gaming-safe button (social and VPN lists would hit them)',
      set(P.GAMING) <= set(kid.get('allowed', [])) and not T.allowed, kid.get('allowed'))
    run('gaming')
    t('gaming-safe also wins for the kids (Allowed zones come first)', T.resolve('10.10.0.50', 'login.callofduty.com') == 'allowed')
    t('the app found by its class, under the name you gave it', any(c[1] == '/api/apps/config/set' and c[2].get('name') == 'Advanced Blocking App (renamed)'
                                                                    for c in T.calls))
    t('your own groups and map entries are untouched', g.get('mine') == {'name': 'mine', 'enableBlocking': False} and
      c['networkGroupMap'].get('10.10.0.52') == 'mine' and g['everyone else']['blocked'] == ['family-blocked.example'], c)
    w = T.config_writes
    run('profiles', stdin=json.dumps({U1: {'name': 'Kids', 'ips': ['10.10.0.50', '2001:db8::50'], 'strict': True, 'svc': ['roblox']}}))
    t('nothing changed: the app config is not written again', T.config_writes == w, T.config_writes)
    r = run('profiles', stdin=json.dumps({U1: {'name': 'Kids', 'ips': ['10.10.0.50', '10.10.0.52'], 'strict': False, 'svc': ['roblox']}}))
    t('a device you mapped to a group yourself keeps it (reported)', '10.10.0.52' in r.get('conflicts', []) and
      app()['networkGroupMap'].get('10.10.0.52') == 'mine', r)

    print('allows for one profile and one device')
    config(allow_for=f'prof:{U1}|roblox.com,dev:aa:bb:cc:00:00:51|family-blocked.example')
    r = run('resync')
    c = app()
    g = {x['name']: x for x in c['groups']}
    t('an allow for the Kids profile lets its blocked service through, for them only', T.resolve('10.10.0.50', 'www.roblox.com') == 'allowed', g.get('UniSense profile: Kids'))
    t('an allow for one device: a group of its own, that device only', c['networkGroupMap'].get('10.10.0.51') == 'UniSense device: aa:bb:cc:00:00:51' and
      T.resolve('10.10.0.51', 'family-blocked.example') == 'allowed' and T.resolve('10.10.0.53', 'family-blocked.example') == 'blocked', c)
    t('…and it beats a block list, as an allow does in Technitium', T.resolve('10.10.0.51', 'ads.example') == 'blocked' and
      'family-blocked.example' in g['UniSense device: aa:bb:cc:00:00:51']['allowed'])
    config(allow_for=f'dev:aa:bb:cc:00:00:50|adult-site.example')
    run('resync')
    c = app()
    g = {x['name']: x for x in c['groups']}
    dev = g.get('UniSense device: aa:bb:cc:00:00:50') or {}
    t('a device in a profile with an allow of its own keeps the profile\'s blocks (roblox, stricter browsing)',
      T.resolve('10.10.0.50', 'adult-site.example') == 'allowed' and T.resolve('10.10.0.50', 'www.roblox.com') == 'blocked' and
      'UniSense profile: Kids' not in c['networkGroupMap'].values(), (dev, c['networkGroupMap']))

    print('query log')
    T.queries = [
        {'rowNumber': 1, 'timestamp': '2026-12-23T10:00:00Z', 'clientIpAddress': '10.10.0.50', 'protocol': 'Udp', 'responseType': 'Blocked',
         'rcode': 'NxDomain', 'qname': 'www.tiktok.com', 'qtype': 'A', 'qclass': 'IN', 'answer': ''},
        {'rowNumber': 2, 'timestamp': '2026-12-23T10:00:01Z', 'clientIpAddress': '10.10.0.50', 'protocol': 'Udp', 'responseType': 'Blocked',
         'rcode': 'NxDomain', 'qname': 'www.roblox.com', 'qtype': 'A', 'qclass': 'IN', 'answer': ''},
        {'rowNumber': 3, 'timestamp': '2026-12-23T10:00:02Z', 'clientIpAddress': '10.10.0.51', 'protocol': 'Udp', 'responseType': 'Recursive',
         'responseRtt': 12.5, 'rcode': 'NoError', 'qname': 'login.callofduty.com', 'qtype': 'A', 'qclass': 'IN', 'answer': '1.2.3.4'},
        {'rowNumber': 4, 'timestamp': '2026-12-23T10:00:03Z', 'clientIpAddress': '10.10.0.52', 'protocol': 'Udp', 'responseType': 'Blocked',
         'rcode': 'NxDomain', 'qname': 'ads.example', 'qtype': 'A', 'qclass': 'IN', 'answer': ''},
        {'rowNumber': 5, 'timestamp': '2026-12-23T10:00:04Z', 'clientIpAddress': '10.10.0.52', 'protocol': 'Udp', 'responseType': 'UpstreamBlocked',
         'rcode': 'NxDomain', 'qname': 'up.example', 'qtype': 'A', 'qclass': 'IN', 'answer': ''},
        {'rowNumber': 6, 'timestamp': '2026-12-23T10:00:05Z', 'clientIpAddress': '10.10.0.52', 'protocol': 'Udp', 'responseType': 'UpstreamBlockedCached',
         'rcode': 'NxDomain', 'qname': 'again.example', 'qtype': 'A', 'qclass': 'IN', 'answer': ''}]
    lg = run('log', '50')
    rows = {x['domain']: x for x in lg.get('rows') or []}
    t('log: read from the app that can answer (not Log Exporter), times in UTC', lg.get('ok') and
      rows.get('www.tiktok.com', {}).get('t') == 1798020000, (lg.get('error'), rows.get('www.tiktok.com', {}).get('t')))
    t('log: a blocked service for everyone', rows.get('www.tiktok.com', {}).get('why', {}).get('why') == 'Blocked service: TikTok', rows.get('www.tiktok.com'))
    t('log: a profile\'s blocked service says whose', 'Roblox' in rows.get('www.roblox.com', {}).get('why', {}).get('why', '') and
      'device' in rows['www.roblox.com']['why']['why'], rows.get('www.roblox.com'))
    t('log: gaming-safe and the device\'s MAC and profile', rows.get('login.callofduty.com', {}).get('why', {}).get('why') == 'Gaming-safe' and
      rows['www.tiktok.com']['mac'] == 'aa:bb:cc:00:00:50' and rows['www.tiktok.com']['profiles'][0]['name'] == 'Kids', rows.get('login.callofduty.com'))
    t('log: a block list, and an upstream block', 'block list' in rows.get('ads.example', {}).get('why', {}).get('why', '') and
      'Technitium asks' in rows.get('up.example', {}).get('why', {}).get('why', ''), (rows.get('ads.example'), rows.get('up.example')))

    t('log: an upstream block answered from the cache is still a block', 'Technitium asks' in rows['again.example'].get('why', {}).get('why', ''), rows.get('again.example'))

    print('leaving Technitium')
    T.blocked.add('mine.example')
    T.allowed.add('own-allow.example')
    run('rule', 'block', 'testing-blocked-website.example')
    config(provider='unbound')
    r = run('leave', 'technitium')
    c = app()
    t('Privacy moved off Technitium: UniSense\'s groups and map entries go; yours stay',
      r.get('ok') and r.get('left') == 'technitium' and not [x for x in c['groups'] if x['name'].startswith('UniSense')] and
      not [v for v in c['networkGroupMap'].values() if v.startswith('UniSense')] and c['networkGroupMap'].get('10.10.0.52') == 'mine', (r, c))
    t('…the blocked services go; your allow/block rules, the gaming-safe names and your own zones stay',
      not (set(tt) & T.blocked) and {'mine.example', 'testing-blocked-website.example'} <= T.blocked and
      {'own-allow.example'} | set(P.GAMING) <= T.allowed, (T.blocked, T.allowed))
    srv.shutdown()
    srv.server_close()
    t0 = time.time()
    r = run('leave', 'technitium')
    t('leaving a Technitium that is down: a clear error, quickly', r.get('ok') is False and 'Technitium' in (r.get('error') or '') and
      time.time() - t0 < 15, (r, time.time() - t0))
    import re
    php = re.search(r'const CONNECTIVITY = \[(.*?)\];', (ROOT / 'misc/theme-unisense/src/opnsense/mvc/app/models/OPNsense/Unisense/Privacy.php').read_text(), re.S)
    t('the connectivity checks are the same in Privacy.php and technitium.py', php and re.findall(r"'([^']+)'", php.group(1)) == TD.CONNECTIVITY)
    print('\n%d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
