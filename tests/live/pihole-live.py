#!/usr/bin/env python3
"""
UniSense against a real Pi-hole (v6 FTL, not run by CI): login and the kept session, summary, query
log with why, allow/block, everyone's blocked services, profiles as groups, and the clean-up.

    sudo pihole-FTL no-daemon   (FTLCONF_dns_port=5355 FTLCONF_webserver_port=8089, a gravity.db,
                                 webserver.api.password s3cret-pass, an upstream that answers)
    python3 tests/live/pihole-live.py

It deletes every client, group and domain rule of that Pi-hole first: use a throwaway one.
"""
import json, os, socket, struct, sys, tempfile, time
SCRIPTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'misc/theme-unisense/src/opnsense/scripts/unisense')
sys.path.insert(0, SCRIPTS)
W = tempfile.mkdtemp()
os.environ['UNISENSE_PIHOLE_SESSION'] = W + '/session.json'
URL = os.environ.get('PIHOLE_URL', 'http://127.0.0.1:8089')
PORT = int(os.environ.get('PIHOLE_DNS_PORT', '5355'))
U1, U2 = '11111111-2222-3333-4444-555555555555', '22222222-3333-4444-5555-666666666666'
import pihole as PH
PASS = FAIL = 0


def t(n, c, d=''):
    global PASS, FAIL
    PASS += bool(c)
    FAIL += (not c)
    print(('  ok   ' if c else '  FAIL ') + n + ('' if c else '  -> %s' % (d,)))


def q(name):
    time.sleep(1.5)                                  # Pi-hole rebuilds its rules a moment after a change
    pkt = struct.pack('>HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0) + b''.join(bytes([len(x)]) + x.encode() for x in name.split('.')) + \
        b'\0' + struct.pack('>HH', 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    s.sendto(pkt, ('127.0.0.1', PORT))
    try:
        return s.recv(512)[-4:] == b'\0\0\0\0'          # True: blocked (0.0.0.0)
    except socket.timeout:
        return None


cfg = {'url': URL, 'password': 's3cret-pass', 'services': [], 'allow_for': {}}
p = PH.PiHole(cfg)
for c in p.call('/clients').get('clients') or []:
    p.call('/clients/%s' % PH.urllib.parse.quote(c['client'], safe=''), method='DELETE')
for e in p.domains():
    p.delete_domain(e)
for g in p.call('/groups').get('groups') or []:
    if g['id'] != 0:
        p.call('/groups/%s' % PH.urllib.parse.quote(g['name'], safe=''), method='DELETE')

r = PH.test(cfg)
t('login, version and blocking state', r['ok'] and r['protection'], r)
sid = json.load(open(W + '/session.json'))['sid']
PH.test(cfg)
t('the session is kept and used again (Pi-hole allows few)', json.load(open(W + '/session.json'))['sid'] == sid)
try:
    os.rename(W + '/session.json', W + '/kept.json')
    PH.test(dict(cfg, password='wrong'))
    t('a wrong password is refused, in words', False)
except IOError as e:
    t('a wrong password is refused, in words', 'refused the password' in str(e), e)
os.rename(W + '/kept.json', W + '/session.json')

PH.rule(cfg, 'block', 'testing-blocked-website.example')
t('block: the domain and its subdomains', q('www.testing-blocked-website.example') and q('testing-blocked-website.example'))
PH.rule(cfg, 'allow', 'testing-blocked-website.example')
PH.rule(cfg, 'remove', 'testing-blocked-website.example')
p.add_domains('deny', 'exact', ['own.testing-blocked-website.example'], 'mine')
PH.rule(cfg, 'allow', 'own.testing-blocked-website.example')
PH.rule(cfg, 'remove', 'own.testing-blocked-website.example')
t('your own rule for the same name stays', [e['comment'] for e in p.domains() if 'own.testing' in e['domain']] == ['mine'], p.domains())
p.delete_domain([e for e in p.domains() if e['comment'] == 'mine'][0])
PH.rule(cfg, 'block', 'testing-blocked-website.example')
r = PH.apply(dict(cfg, services=['tiktok']), {})
t("everyone's blocked services: TikTok blocked", r['ok'] and q('www.tiktok.com') and q('v16.tiktokcdn.com'), r)
time.sleep(1)
PH.rule(cfg, 'allow', 'tiktokcdn.com')
t('an allow beats a blocked service', q('img.tiktokcdn.com') is False)
PH.rule(cfg, 'remove', 'tiktokcdn.com')

cprof = {U1: ('Kids', ['aa:bb:cc:00:00:01']), U2: ("Mum & Dad's", ['aa:bb:cc:00:00:02'])}
r = PH.apply(dict(cfg, services=['tiktok'], allow_for={'prof:' + U1: ['testing-blocked-website.example']}),
             {U1: {'name': 'Kids', 'ips': ['127.0.0.1', '2403:5800:aaaa::50'], 'strict': True, 'svc': ['roblox', 'tiktok']},
              U2: {'name': "Mum & Dad's", 'ips': ['10.9.9.2', '127.0.0.1'], 'strict': False, 'svc': ['roblox']}}, cprof)
groups = {g['name']: g['id'] for g in p.call('/groups').get('groups')}
cl = {c['client']: c for c in p.call('/clients').get('clients')}
t('profiles as groups; their devices in the group and the default one; a device in two goes with the first',
  r['ok'] and 'UniSense profile: Kids' in groups and "UniSense profile: Mum & Dad's" in groups and
  sorted(cl['127.0.0.1']['groups']) == [0, groups['UniSense profile: Kids']] and r['shared'] == ['127.0.0.1'] and
  r['unsupported'] == ['Kids'], (r, groups, cl))
t('an IPv6 address is a client too', sorted(cl.get('2403:5800:aaaa::50', {}).get('groups') or []) == [0, groups['UniSense profile: Kids']], cl)
rb = [e for e in p.domains('deny') if e['domain'] == PH.wildcard('roblox.com')]
t('a rule two profiles share is one entry with both groups', len(rb) == 1 and sorted(rb[0]['groups']) ==
  sorted([groups['UniSense profile: Kids'], groups["UniSense profile: Mum & Dad's"]]), rb)
time.sleep(1)
t('the Kids device: Roblox blocked by its profile, the profile allow beats your block for everyone',
  q('www.roblox.com') and q('cdn.testing-blocked-website.example') is False)
lg = PH.log(cfg, 50)
why = {}
for x in lg['rows']:                                  # newest first: keep the latest answer per name
    why.setdefault((x['domain'], x['blocked']), x['why'])
t('the query log says why', why.get(('www.tiktok.com', True), {}).get('why') == 'Blocked service: TikTok' and
  why.get(('www.roblox.com', True), {}).get('why') == 'Blocked service: Roblox' and
  why.get(('cdn.testing-blocked-website.example', False), {}).get('kind') == 'allow', why)
# an allow for one device (1.43): a group of its own beside its profile's; on the real FTL the allow
# in one of a client's groups beats the deny in another of its groups
import privacy as PV
PV.PROFILES_STATE = W + '/state.json'
json.dump({'devices': {'aa:bb:cc:00:00:01': {'ips': {'127.0.0.1': 1}}}}, open(PV.PROFILES_STATE, 'w'))
kids = {U1: {'name': 'Kids', 'ips': ['127.0.0.1'], 'strict': False, 'svc': ['roblox']}}
r = PH.apply(dict(cfg, services=[], allow_for={'dev:aa:bb:cc:00:00:01': ['roblox.com']}), kids, cprof)
groups = {g['name']: g['id'] for g in p.call('/groups').get('groups')}
cl = {c['client']: c for c in p.call('/clients').get('clients')}
t('an allow for one device: a group of its own, the device in it and in its profile\'s',
  r['ok'] and sorted(cl['127.0.0.1']['groups']) == sorted([0, groups['UniSense profile: Kids'], groups['UniSense device: aa:bb:cc:00:00:01']]),
  (r, cl, groups))
t('…on the real Pi-hole the device\'s allow beats its profile\'s block', q('www.roblox.com') is False)
r = PH.apply(dict(cfg, services=[]), kids, cprof)
t('…taken away: Roblox is blocked for the device again', 'UniSense device: aa:bb:cc:00:00:01' not in
  {g['name'] for g in p.call('/groups').get('groups')} and q('www.roblox.com'))
r = PH.apply(dict(cfg, services=[]), {U1: {'name': 'Kids', 'ips': ['127.0.0.1'], 'strict': False, 'svc': []}}, cprof)
groups = {g['name'] for g in p.call('/groups').get('groups')}
t('nothing left for the profiles: their groups, clients and rules go; your block rule stays',
  groups == {'Default'} and not p.call('/clients').get('clients') and
  [e['domain'] for e in p.domains()] == [PH.wildcard('testing-blocked-website.example')], (groups, p.domains()))
time.sleep(1)
t('…and Roblox and TikTok answer again', q('www.roblox.com') is False and q('www.tiktok.com') is False)
s = PH.summary(cfg)
t('summary: totals, top blocked, devices', s['ok'] and s['total'] > 5 and s['blocked'] > 2 and s['top_blocked'] and s['top_clients'], s)
PH.protection(cfg, False, 60)
st = p.call('/dns/blocking')
t('pause blocking for a minute', st.get('blocking') == 'disabled' and st.get('timer'), st)
PH.protection(cfg, True)
PH.rule(cfg, 'remove', 'testing-blocked-website.example')
p.call('/auth', method='DELETE')               # log out: Pi-hole has few API sessions
print('\n%d passed, %d failed' % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
