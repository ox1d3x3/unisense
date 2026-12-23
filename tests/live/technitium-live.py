#!/usr/bin/env python3
"""
UniSense against a real Technitium DNS Server with its real Advanced Blocking app (not run by CI).
tests/live/technitium/build.sh builds all of it from source, without NuGet.

    DNS_SERVER_ADMIN_PASSWORD='live test ü+&' DNS_SERVER_WEB_SERVICE_HTTP_PORT=5390 dotnet DnsServerApp.dll /tmp/tdrun/config
    python3 tests/live/technitium-live.py [AdvancedBlockingApp's folder] [MemLogApp's folder]

It empties the Allowed and Blocked zones and the app's config first: use a throwaway server.
It brings its own upstream (every name is 1.2.3.4, a few it "blocks"), so nothing leaves the machine.
"""
import io, json, os, socket, struct, sys, tempfile, threading, time, urllib.parse, urllib.request, uuid, zipfile
SCRIPTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'misc/theme-unisense/src/opnsense/scripts/unisense')
sys.path.insert(0, SCRIPTS)
sys.dont_write_bytecode = True
W = tempfile.mkdtemp()
os.environ.update(UNISENSE_TECHNITIUM_SESSION=W + '/session.json', UNISENSE_TECHNITIUM_STATE=W + '/state.json', UNISENSE_DB=W)
URL = os.environ.get('TECHNITIUM_URL', 'http://127.0.0.1:5390')
PORT = 5356
import privacy                                                                              # noqa: E402
import technitium as T                                                                      # noqa: E402
PASS = FAIL = 0


def t(n, c, d=''):
    global PASS, FAIL
    PASS += bool(c)
    FAIL += (not c)
    print(('  ok   ' if c else '  FAIL ') + n + ('' if c else '  -> %s' % (d,)))


def q(name, src='127.0.0.1'):
    """'ok' (the upstream's 1.2.3.4), 'blocked' (NXDOMAIN or 0.0.0.0) or what else it was"""
    pkt = struct.pack('>HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0) + b''.join(bytes([len(x)]) + x.encode() for x in name.split('.')) + b'\0' + struct.pack('>HH', 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((src, 0))
    s.settimeout(5)
    s.sendto(pkt, ('127.0.0.1', PORT))
    try:
        r = s.recv(1500)
    except socket.timeout:
        return 'timeout'
    return 'ok' if b'\x01\x02\x03\x04' in r[12:] else 'blocked' if r[3] & 15 == 3 or b'\0\4\0\0\0\0' in r else 'rcode %d' % (r[3] & 15)


def upstream():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 5398))
    while True:
        d, a = s.recvfrom(1500)
        end = d[12:].index(b'\0') + 5
        ip = b'\0\0\0\0' if b'filtered-upstream' in d.lower() else b'\1\2\3\4'
        s.sendto(d[:2] + b'\x81\x80' + d[4:6] + b'\0\1\0\0\0\0' + d[12:12 + end] + b'\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4' + ip, a)


def install(name, folder):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        for f in os.listdir(folder):
            if not f.endswith('.pdb') and os.path.isfile(os.path.join(folder, f)):
                z.write(os.path.join(folder, f), f)
    b = uuid.uuid4().hex
    body = ('--%s\r\nContent-Disposition: form-data; name="file"; filename="app.zip"\r\nContent-Type: application/zip\r\n\r\n' % b).encode() + buf.getvalue() + ('\r\n--%s--\r\n' % b).encode()
    c = T.Technitium(cfg)
    c.call('/api/settings/get')
    req = urllib.request.Request(URL + '/api/apps/install?name=' + urllib.parse.quote(name), data=body, method='POST',
                                 headers={'Content-Type': 'multipart/form-data; boundary=' + b, 'Authorization': 'Bearer ' + c.token})
    d = json.loads(urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=60).read())
    t('(the app %s installs)' % name, d.get('status') == 'ok', d)


threading.Thread(target=upstream, daemon=True).start()
cfg = {'url': URL, 'user': 'admin', 'password': 'live test ü+&', 'services': [], 'allow_for': {}}
c = T.Technitium(cfg)
c.call('/api/settings/set', {'dnsServerLocalEndPoints': '127.0.0.1:%d' % PORT, 'forwarders': '127.0.0.1:5398', 'forwarderProtocol': 'Udp',
                             'dnssecValidation': 'false', 'enableBlocking': 'true', 'qnameMinimization': 'false', 'recursion': 'Allow'})
for w in ('allowed', 'blocked'):
    c.call('/api/%s/flush' % w)
for a in c.apps():
    c.call('/api/apps/uninstall', {'name': a['name']})
time.sleep(1)

r = T.test(cfg)
t('sign-in (a password with a space, ü, + and &), version, blocking state', r['ok'] and r['version'] and r['protection'], r)
print('       Technitium', r['version'])
tok = json.load(open(W + '/session.json'))['token']
T.test(cfg)
t('the session is kept and used again', json.load(open(W + '/session.json'))['token'] == tok)
try:
    os.rename(W + '/session.json', W + '/kept.json')
    T.test(dict(cfg, password='wrong'))
    t('a wrong password is refused, in words', False)
except IOError as e:
    t('a wrong password is refused, in words', 'refused the sign-in' in str(e), e)
os.replace(W + '/kept.json', W + '/session.json')
c.call('/api/user/logout')
r = T.test(cfg)
t('a session that ended: signs in again by itself', r['ok'] and json.load(open(W + '/session.json'))['token'] != tok)
s = json.load(open(W + '/session.json'))
json.dump(dict(s, token='0' * 64), open(W + '/session.json', 'w'))
t('also when the first call reads a list (text, not JSON)', T.Technitium(cfg).zones('blocked') == set())
api = T.Technitium(cfg).call('/api/user/createToken', {'user': 'admin', 'pass': cfg['password'], 'tokenName': 'unisense-live'})
api = api.get('token') or T.Technitium(cfg)._raw('/api/user/createToken', {'user': 'admin', 'pass': cfg['password'], 'tokenName': 'unisense-live2'}, auth=False).get('token')
t('an API token instead of a user', bool(api) and T.test(dict(cfg, user='', password=api))['ok'], api)

D = 'testing-blocked-website.example'
t('an unblocked name resolves', q('www.' + D) == 'ok', q('www.' + D))
T.rule(cfg, 'block', D)
t('block: the domain and its subdomains', (q(D), q('a.b.' + D)) == ('blocked', 'blocked'), (q(D), q('a.b.' + D)))
T.rule(cfg, 'allow', 'ok.' + D)
t('an allow below it wins', q('www.ok.' + D) == 'ok' and q(D) == 'blocked', q('www.ok.' + D))
T.rule(cfg, 'remove', 'ok.' + D)
T.rule(cfg, 'remove', D)
t('removed again', q(D) == 'ok' and c.zones('allowed') == set() and c.zones('blocked') == set(), (q(D), c.zones('blocked')))
c.zone('blocked', 'add', 'own.example')
r = T.rule(cfg, 'block', 'own.example')
T.rule(cfg, 'remove', 'own.example')
t('your own rule for the same name stays, and it says so', 'one of your own' in r.get('note', '') and c.zones('blocked') == {'own.example'}, (r, c.zones('blocked')))
c.zone('blocked', 'delete', 'own.example')

r = T.apply(dict(cfg, services=['tiktok']))
t("everyone's blocked services: TikTok", q('www.tiktok.com') == 'blocked' and q('v16.tiktokcdn.com') == 'blocked' and q('example.org') == 'ok', r)
r = T.gaming(cfg, sorted(privacy.GAMING))
t('gaming-safe names are allowed (%d)' % r['added'], r['ok'] and set(privacy.GAMING) <= c.zones('allowed'), set(privacy.GAMING) - c.zones('allowed'))
r = T.gaming(cfg, sorted(privacy.GAMING))
t('a second time changes nothing', r['added'] == 0)
T.gaming(cfg, [])
t('and off again', c.zones('allowed') == set(), c.zones('allowed'))

T.protection(cfg, False, 300)
t('pause for five minutes: blocking stops, and it reads as off', q('www.tiktok.com') == 'ok' and T.test(cfg)['protection'] is False, (q('www.tiktok.com'), T.test(cfg)))
T.protection(cfg, True)
t('back on before that', q('www.tiktok.com') == 'blocked' and T.test(cfg)['protection'] is True, (q('www.tiktok.com'), T.test(cfg)))
T.protection(cfg, False)
t('off until you turn it on', q('www.tiktok.com') == 'ok' and T.test(cfg)['protection'] is False)
T.protection(cfg, True)

# ---- profiles, first without the app
U1, U2 = '11111111-2222-3333-4444-555555555555', '22222222-3333-4444-5555-666666666666'
cprof = {U1: ('Kids', ['aa:bb:cc:00:00:01']), U2: ("Mum & Dad's", ['aa:bb:cc:00:00:02'])}
MACS = {'aa:bb:cc:00:00:01': ['127.0.0.2'], 'aa:bb:cc:00:00:02': ['127.0.0.3'], 'aa:bb:cc:00:00:03': ['127.0.0.4']}
privacy.mac_ips = lambda: MACS
profs = {U1: {'name': 'Kids', 'ips': ['127.0.0.2', '2403:5800:aaaa::50'], 'strict': False, 'svc': ['roblox']},
         U2: {'name': "Mum & Dad's", 'ips': ['127.0.0.3'], 'strict': False, 'svc': ['netflix']}}
r = T.apply(dict(cfg, services=['tiktok']), profs, cprof)
t('without the Advanced Blocking app: says it is needed', r['needs_app'] and len(r['unsupported']) == 2, r)

if len(sys.argv) > 1:
    install('Advanced Blocking', sys.argv[1])
    c = T.Technitium(cfg)
    t('the app is found by its class', c.app_name() == 'Advanced Blocking', c.apps())
    c.set_app_config({'enableBlocking': True, 'blockListUrlUpdateIntervalHours': 24, 'localEndPointGroupMap': {}, 'networkGroupMap': {'127.0.0.4': 'mine', '0.0.0.0/0': 'home', '[::]/0': 'home'},
                      'groups': [{'name': n, 'enableBlocking': True, 'allowTxtBlockingReport': True, 'blockAsNxDomain': True, 'blockingAddresses': ['0.0.0.0', '::'], 'allowed': [], 'blocked': bl,
                                  'allowListUrls': [], 'blockListUrls': [], 'allowedRegex': [], 'blockedRegex': [], 'regexAllowListUrls': [], 'regexBlockListUrls': [], 'adblockListUrls': []}
                                 for n, bl in (('home', ['house-rule.example']), ('mine', ['mine-only.example']))]})
    r = T.apply(dict(cfg, services=['tiktok']), profs, cprof)
    conf = T.Technitium(cfg).app_config()
    names = [g['name'] for g in conf['groups']]
    t('a group per profile, yours are still there', r['ok'] and not r['needs_app'] and names[:2] == ['home', 'mine'] and "UniSense profile: Kids" in names and "UniSense profile: Mum & Dad's" in names, (r, names))
    got = {who: tuple(q(n, src) for n in ('www.roblox.com', 'www.netflix.com', 'www.tiktok.com', 'house-rule.example', 'example.org'))
           for who, src in (('kid', '127.0.0.2'), ('parent', '127.0.0.3'), ('other', '127.0.0.1'), ('yours', '127.0.0.4'))}
    B, K = 'blocked', 'ok'
    t('each device gets its own profile, everyone\'s services and your house rules too', got == {'kid': (B, K, B, B, K), 'parent': (K, B, B, B, K), 'other': (K, K, B, B, K), 'yours': (K, K, B, K, K)}, got)
    r = T.apply(dict(cfg, services=['tiktok']), profs, cprof)
    t('a second pass changes nothing', T.Technitium(cfg).app_config() == conf)
    r = T.apply(dict(cfg, services=['tiktok'], allow_for={'prof:' + U1: ['house-rule.example'], 'dev:aa:bb:cc:00:00:02': ['netflix.com']}), profs, cprof)
    t('an allow for one profile, and for one device', (q('house-rule.example', '127.0.0.2'), q('house-rule.example', '127.0.0.3'), q('www.netflix.com', '127.0.0.3')) == (K, B, K),
      (q('house-rule.example', '127.0.0.2'), q('house-rule.example', '127.0.0.3'), q('www.netflix.com', '127.0.0.3')))
    r = T.apply(dict(cfg, services=['tiktok']), {U1: dict(profs[U1], ips=['127.0.0.2', '127.0.0.4'])}, cprof)
    t('a device you gave a group of its own keeps it, and it says so', q('mine-only.example', '127.0.0.4') == B and '127.0.0.4' in json.dumps(r['conflicts']), r)
    r = T.apply(dict(cfg, services=[]), {}, cprof, remove=True)
    left = T.Technitium(cfg).app_config()
    t('leaving: UniSense\'s groups and addresses go, yours stay', [g['name'] for g in left['groups']] == ['home', 'mine'] and
      left['networkGroupMap'] == {'127.0.0.4': 'mine', '0.0.0.0/0': 'home', '[::]/0': 'home'} and (q('www.roblox.com', '127.0.0.2'), q('www.tiktok.com')) == (K, K), left)

r = T.log(cfg, 50)
t('no query log app: says which one to install', not r['ok'] and 'Query Logs' in r['error'], r)
if len(sys.argv) > 2:
    install('Query Logs (memory)', sys.argv[2])
    T.apply(dict(cfg, services=['tiktok'], allow_for={'prof:' + U1: ['house-rule.example']}), profs, cprof)
    T.rule(cfg, 'block', D)
    T.rule(cfg, 'allow', 'ok.' + D)
    UP = 'a%d.filtered-upstream.example' % time.time()           # new each run: the server still has the last run's in its cache
    asked = [('www.' + D, '127.0.0.1'), ('ok.' + D, '127.0.0.1'), ('www.tiktok.com', '127.0.0.1'), ('www.roblox.com', '127.0.0.2'), ('house-rule.example', '127.0.0.2'),
             ('house-rule.example', '127.0.0.1'), (UP, '127.0.0.1'), (UP, '127.0.0.1'), ('plain.example', '127.0.0.3')]
    for n, src in asked:
        q(n, src)
    time.sleep(1)
    r = T.log(cfg, len(asked), macs={'127.0.0.2': 'aa:bb:cc:00:00:01'}, profs=cprof)
    rows = {(x['domain'], x['ip'], x['source']): (x['blocked'], x['why']['kind'], x['why']['why']) for x in r['rows']}
    want = {('www.' + D, '127.0.0.1', 'Blocked'): (True, 'rule', 'Your block list'),
            ('www.tiktok.com', '127.0.0.1', 'Blocked'): (True, 'service', 'Blocked service: TikTok'),
            ('www.roblox.com', '127.0.0.2', 'Blocked'): (True, 'service', 'Blocked service: Roblox, for the Kids profile'),
            ('house-rule.example', '127.0.0.1', 'Blocked'): (True, 'list', 'Blocked for the group home (Advanced Blocking) or a block list'),
            (UP, '127.0.0.1', 'UpstreamBlocked'): (True, 'list', 'Blocked by the DNS server Technitium asks'),
            (UP, '127.0.0.1', 'UpstreamBlockedCached'): (True, 'list', 'Blocked by the DNS server Technitium asks')}
    t('query log: what was blocked and why, also what the upstream blocked, cached or not', all(rows.get(k) == v for k, v in want.items()), {k: rows.get(k) for k in want if rows.get(k) != want[k]} or rows)
    ok = {k[:2]: v for k, v in rows.items() if not v[0]}
    t('query log: what was allowed and why', ok.get(('ok.' + D, '127.0.0.1')) == (False, 'allow', 'Your allow list') and ok.get(('house-rule.example', '127.0.0.2')) == (False, 'allow', 'Allowed for the Kids profile') and
      ok.get(('plain.example', '127.0.0.3')) == (False, 'pass', 'Allowed'), ok)
    x = [x for x in r['rows'] if x['domain'] == 'www.roblox.com'][0]
    t('query log: device, profile, type and time', x['mac'] == 'aa:bb:cc:00:00:01' and [p['name'] for p in x['profiles']] == ['Kids'] and x['type'] == 'A' and abs(x['t'] - time.time()) < 30, x)
    t('newest first', r['rows'][0]['domain'] == 'plain.example', r['rows'][0])
    T.apply(dict(cfg, services=[]), {}, cprof, remove=True)
    for n in (D, 'ok.' + D):
        T.rule(cfg, 'remove', n)
time.sleep(12)                                      # Technitium adds its counters up every 10 seconds
r = T.summary(cfg)
t('summary: totals, a series of hours, top names', r['ok'] and r['total'] > 20 and r['blocked'] > 5 and len(r['series']) == 24 and
  sum(x['total'] for x in r['series']) == r['total'] and all(x['t'] % 60 == 0 and x['t'] > 1e9 for x in r['series']) and r['top_domains'] and r['top_blocked'], r)
t('the series ends with the hour we are in, and that hour counts', 0 <= time.time() - r['series'][-1]['t'] < 3600 and r['series'][-1]['total'] > 0, r['series'][-1])
r = T.clients(cfg)
t('who asked how much', '127.0.0.1' in r['clients'] and r['clients']['127.0.0.1']['total'] > 5, r)
try:
    T.test(dict(cfg, url='http://127.0.0.1:5399'))
except IOError as e:
    t('a server that is not there: in words', 'Cannot reach' in str(e), e)
print('%d passed, %d failed' % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
