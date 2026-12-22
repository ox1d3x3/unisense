#!/usr/bin/env python3
"""
UniSense against a real AdGuard Home (not run by CI): per-profile clients, stricter browsing, the
allows for one device or profile, and the clean-up when Privacy leaves AdGuard Home.

    AdGuardHome --no-check-update -w WORK --web-addr 127.0.0.1:3399   # set up: admin / s3cret-pass,
    python3 tests/live/agh-live.py                                     # DNS on 127.0.0.1:5354, an upstream that answers

It deletes every client and custom rule of that AdGuard Home first: use a throwaway one.
"""
import json, os, socket, struct, sys, tempfile, time
SCRIPTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'misc/theme-unisense/src/opnsense/scripts/unisense')
sys.path.insert(0, SCRIPTS)
W = tempfile.mkdtemp()
U1, U2 = '11111111-2222-3333-4444-555555555555', '22222222-3333-4444-5555-666666666666'
MK = 'aa:bb:cc:00:00:01'   # the "kids" device, at 127.0.0.1 (the only source we can query from)
def cfg(prov, allow_for, p1name='Kids', devs1=MK, devs2='aa:bb:cc:00:00:02'):
    open(W + '/config.xml', 'w').write(f'''<?xml version="1.0"?><opnsense><OPNsense><unisense><privacy>
<provider>{prov}</provider><agh_url>{os.environ.get('AGH_URL', 'http://127.0.0.1:3399')}</agh_url><agh_user>admin</agh_user><agh_pass>s3cret-pass</agh_pass>
<allow_for>{allow_for}</allow_for></privacy><profiles><profiles>
<profile uuid="{U1}"><name>{p1name}</name><devices>{devs1}</devices></profile>
<profile uuid="{U2}"><name>Teen</name><devices>{devs2}</devices></profile></profiles></profiles></unisense></OPNsense></opnsense>''')
os.environ['UNISENSE_CONFIG_XML'] = W + '/config.xml'
open(W + '/state.json', 'w').write(json.dumps({'devices': {MK: {'ips': {'127.0.0.1': 1}}, 'aa:bb:cc:00:00:02': {'ips': {'10.9.9.2': 1}}}}))
os.environ['UNISENSE_PROFILES_STATE'] = W + '/state.json'
import privacy as P
A = lambda: P.AGH(P.settings())
def q(name):
    pkt = struct.pack('>HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0) + b''.join(bytes([len(x)]) + x.encode() for x in name.split('.')) + b'\0' + struct.pack('>HH', 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    s.sendto(pkt, ('127.0.0.1', int(os.environ.get('AGH_DNS_PORT', '5354'))))
    try:
        s.recv(512)
    except socket.timeout:
        pass
    for _ in range(40):
        time.sleep(0.3)
        log = A().call('/control/querylog?limit=30').get('data') or []
        for r in log:
            if (r.get('question') or {}).get('name', '').rstrip('.') == name:
                return r.get('reason'), (r.get('rules') or [{}])[0].get('text', '') if r.get('rules') else ''
    return None, ''
PASS = FAIL = 0
def t(n, c, d=''):
    global PASS, FAIL
    PASS += bool(c); FAIL += (not c)
    print(('  ok   ' if c else '  FAIL ') + n + ('' if c else '  -> %s' % (d,)))
cfg("adguard", "")
a = A()
for c in a.call('/control/clients').get('clients') or []:
    a.call('/control/clients/delete', {'name': c['name']})
a.set_rules([])
a.call('/control/clients/add', {'name': 'My laptop', 'ids': ['10.9.9.9'], 'use_global_settings': True, 'use_global_blocked_services': True,
                                'blocked_services': [], 'upstreams': [], 'tags': [], 'ignore_querylog': False, 'ignore_statistics': False})
cfg('adguard', '')
r = P.agh_profiles(P.settings(), {U1: {'name': 'Kids', 'ips': ['127.0.0.1'], 'strict': False, 'svc': ['roblox']},
                                   U2: {'name': 'Teen', 'ips': ['10.9.9.2', '10.9.9.9'], 'strict': True, 'svc': []}})
cl = {c['name']: c for c in a.call('/control/clients')['clients']}
t('real AdGuard Home: clients made, the user\'s own keeps its address', 'UniSense profile: Kids' in cl and cl['UniSense profile: Teen']['ids'] == ['10.9.9.2']
  and cl['My laptop']['ids'] == ['10.9.9.9'] and r['conflicts'] == ['10.9.9.9'], (r, cl))
t('stricter: parental, safe browsing, safe search on that client', cl['UniSense profile: Teen']['parental_enabled'] and cl['UniSense profile: Teen']['safebrowsing_enabled']
  and cl['UniSense profile: Teen']['safe_search']['enabled'] and cl['UniSense profile: Teen']['use_global_settings'] is False, cl['UniSense profile: Teen'])
print('   roblox for kids:', q('www.roblox.com'))
t('the Kids device: Roblox blocked as a service', q('www.roblox.com')[0] == 'FilteredBlockedService')
r2 = P.agh_profiles(P.settings(), {U1: {'name': 'Kids', 'ips': ['127.0.0.1'], 'strict': False, 'svc': ['roblox']},
                                    U2: {'name': 'Teen', 'ips': ['10.9.9.2'], 'strict': True, 'svc': []}})
t('second run: ok, nothing to do', r2['ok'])
try:
    r3 = P.agh_profiles(P.settings(), {U1: {'name': 'Kids', 'ips': ['127.0.0.1', '10.9.9.2'], 'strict': False, 'svc': ['roblox']},
                                        U2: {'name': 'Teen', 'ips': ['10.9.9.2'], 'strict': True, 'svc': []}})
    t('a device in two profiles: no error, it goes with the first', r3['ok'] and r3['shared'] == ['10.9.9.2'], r3)
except Exception as e:
    t('a device in two profiles: no error', False, e)
try:
    r4 = P.agh_profiles(P.settings(), {U1: {'name': 'Kids', 'ips': ['127.0.0.1', '10.9.9.2'], 'strict': False, 'svc': ['roblox']},
                                        U2: {'name': 'Teen', 'ips': ['10.9.9.3'], 'strict': True, 'svc': []}})
    cl = {c['name']: c for c in a.call('/control/clients')['clients']}
    t('an address moved from Teen to Kids', r4['ok'] and '10.9.9.2' in cl['UniSense profile: Kids']['ids'], (r4, cl.get('UniSense profile: Kids')))
except Exception as e:
    t('an address moved from Teen to Kids', False, e)
cfg('adguard', 'prof:%s|roblox.com' % U1, p1name="Mum &amp; Dad's")
try:
    r5 = P.agh_profiles(P.settings(), {U1: {'name': "Mum & Dad's", 'ips': ['127.0.0.1'], 'strict': False, 'svc': ['roblox']}})
    rules = a.rules()
    print('   rules:', rules)
    rq = q('cdn.roblox.com')
    print('   roblox now:', rq)
    t("a profile allow (name with & and an apostrophe) beats the profile's own blocked service", r5['ok'] and rq[0] in ('NotFilteredAllowList', 'NotFilteredWhiteList'), (r5, rq))
except Exception as e:
    t("a profile allow (name with & and an apostrophe) beats the profile's own blocked service", False, e)
cfg('adguard', 'dev:%s|roblox.com' % MK)
r6 = P.agh_profiles(P.settings(), {U1: {'name': 'Kids', 'ips': ['127.0.0.1'], 'strict': False, 'svc': ['roblox']}})
rq = q('img.roblox.com')
t('a device allow ($client=address) beats its profile\'s blocked service', rq[0] in ('NotFilteredAllowList', 'NotFilteredWhiteList'), (a.rules(), rq))

cfg('adguard', '')
a.call('/control/clients/add', {'name': 'Kids tablet (mine)', 'ids': [MK], 'use_global_settings': True, 'use_global_blocked_services': True,
                                'blocked_services': [], 'upstreams': [], 'tags': [], 'ignore_querylog': False, 'ignore_statistics': False})
a.call('/control/clients/add', {'name': 'Home network (mine)', 'ids': ['10.9.0.0/16'], 'use_global_settings': True, 'use_global_blocked_services': True,
                                'blocked_services': [], 'upstreams': [], 'tags': [], 'ignore_querylog': False, 'ignore_statistics': False})
r7 = P.agh_profiles(P.settings(), {U1: {'name': 'Kids', 'ips': ['127.0.0.1', '10.9.9.2'], 'strict': False, 'svc': ['roblox']}})
cl = {c['name']: c for c in a.call('/control/clients')['clients']}
t('your client for the device itself (by MAC) keeps it; one for a whole network does not stop the profile',
  r7['ok'] and '127.0.0.1' in r7['conflicts'] and cl.get('UniSense profile: Kids', {}).get('ids') == ['10.9.9.2'], (r7, cl.get('UniSense profile: Kids')))
for n in ('Kids tablet (mine)', 'Home network (mine)'):
    a.call('/control/clients/delete', {'name': n})
cfg('unbound', 'prof:%s|roblox.com' % U1)
import subprocess
pr = subprocess.run([sys.executable, os.path.join(SCRIPTS, 'privacy.py'), 'leave', 'adguard'], input='',
                    capture_output=True, text=True, env=dict(os.environ))
cl = [c['name'] for c in a.call('/control/clients')['clients']]
t('Privacy moved to Unbound: UniSense clients and rules gone (an allow for a profile does not bring one back), yours stays',
  json.loads(pr.stdout).get('ok') and cl == ['My laptop'] and not [r for r in a.rules() if 'UniSense' in r], (pr.stdout, cl, a.rules()))
print('%d passed, %d failed' % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
