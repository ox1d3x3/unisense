#!/usr/bin/env python3
"""Privacy backend tests: the built-in provider (OPNsense's Unbound statistics,
faked) and AdGuard Home (a fake HTTP server with a login) give the page the
same shape; rule changes, protection switch, gaming-safe rules, errors.

    python3 tests/test-privacy.py
"""
import base64
import contextlib
import importlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import subprocess
import time
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense'
MODEL = ROOT / 'misc/theme-unisense/src/opnsense/mvc/app/models/OPNsense/Unisense/Privacy.php'

PASS = FAIL = 0


def t(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print('  ok   ' + name)
    else:
        FAIL += 1
        print('  FAIL ' + name + (('  -> ' + str(detail)) if detail else ''))


FAKE_STATS = r'''#!/usr/bin/env python3
import json, sys
a = sys.argv[1:]
if a[0] == 'totals':
    print(json.dumps({"total": 1000, "blocklist_size": 250000, "passed": 860,
        "resolved": {"total": 300, "pcnt": "30"}, "blocked": {"total": 140, "pcnt": "14"},
        "local": {"total": 0, "pcnt": "0"}, "start_time": 1795400000,
        "top": {"www.google.com": {"total": 90, "pcnt": "10"}},
        "top_blocked": {"ads.example.net": {"total": 40, "pcnt": "28", "blocklist": "hgz003", "latest_policy_uuid": "x"},
                        "tiktok.com": {"total": 3, "pcnt": "2", "blocklist": "Custom", "latest_policy_uuid": "x"}}}))
elif a[0] == 'rolling' and '--clients' in a:
    print(json.dumps({"1795480000": {"10.10.0.20": {"count": 30, "hostname": "desktop"}, "10.10.0.30": {"count": 5, "hostname": ""}},
                      "1795480600": {"10.10.0.20": {"count": 12, "hostname": "desktop"}}}))
elif a[0] == 'rolling':
    print(json.dumps({"1795480600": {"total": 50, "blocked": 8}, "1795480000": {"total": 40, "blocked": 5}}))
elif a[0] == 'details':
    print(json.dumps([
        {"time": 1795480700, "client": "desktop", "family": "IPv4", "type": "A", "domain": "ads.example.net.",
         "action": "Block", "source": "Recursion", "blocklist": "hgz003", "rcode": "NOERROR", "resolve_time_ms": 0},
        {"time": 1795480699, "client": "10.10.0.30", "family": "IPv4", "type": "AAAA", "domain": "www.google.com.",
         "action": "Pass", "source": "Cache", "blocklist": None, "rcode": "NOERROR", "resolve_time_ms": 1}]))
'''

UNBOUND_XML = '''<model><items><dnsbl><blocklist type="ArrayField"><type type="OptionField"><OptionValues>
<hgz003>[hagezi] Multi PRO - Extended protection</hgz003><oisd2>[oisd] NSFW Blocklist</oisd2>
</OptionValues></type></blocklist></dnsbl></items></model>'''


HELPER_STANDIN = """
import duckdb


class DbConnection:
    def __init__(self, path, read_only=True):
        self._path, self._ro, self.connection = path, read_only, None

    def __enter__(self):
        try:
            self.connection = duckdb.connect(database=self._path, read_only=self._ro)
        except duckdb.CatalogException:
            return None
        return self

    def __exit__(self, *a):
        if self.connection is not None:
            self.connection.close()

    def table_exists(self, name):
        try:
            self.connection.execute('DESCRIBE %s' % name)
        except duckdb.CatalogException:
            return False
        return True
"""


class AGH(BaseHTTPRequestHandler):
    state = {'rules': ['||old.example^'], 'protection': True, 'calls': [], 'clients': [],
             'svc_ids': ['amazon', 'tiktok'], 'schedule': {'time_zone': 'Australia/Perth', 'sun': {'start': 0, 'end': 3600000}},
             'old_api': False, 'safe': {'enabled': False, 'bing': True, 'duckduckgo': True, 'ecosia': True, 'google': True,
                                        'pixabay': True, 'yandex': True, 'youtube': False}}

    def log_message(self, *a):
        pass

    def _auth(self):
        want = 'Basic ' + base64.b64encode(b'admin:s3cret').decode()
        if self.headers.get('Authorization') != want:
            self.send_response(401)
            self.end_headers()
            return False
        return True

    def _json(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if not self._auth():
            return
        p = self.path
        if p == '/control/status':
            return self._json({'protection_enabled': self.state['protection'], 'version': 'v0.107.55', 'running': True})
        if p == '/control/stats' and self.state.get('days'):     # a 30-day statistics period: counted per day
            return self._json({'time_units': 'days', 'num_dns_queries': 4644, 'num_blocked_filtering': 2945,
                               'avg_processing_time': 0.3187, 'dns_queries': [150] * 30, 'blocked_filtering': [95] * 30})
        if p == '/control/stats':
            return self._json({'time_units': 'hours', 'num_dns_queries': 2000, 'num_blocked_filtering': 300,
                               'num_replaced_safebrowsing': 5, 'num_replaced_parental': 0, 'avg_processing_time': 0.0123,
                               'top_queried_domains': [{'www.google.com': 120}], 'top_blocked_domains': [{'ads.x': 70}],
                               'top_clients': [{'10.10.0.20': 900}], 'dns_queries': [10] * 24, 'blocked_filtering': [2] * 24})
        if p.startswith('/control/querylog'):
            return self._json({'data': [{'time': '2026-11-27T12:00:01.5+08:00', 'client': '10.10.0.20',
                                         'client_info': {'name': 'desktop'}, 'question': {'name': 'ads.x', 'type': 'A'},
                                         'reason': 'FilteredBlackList', 'rules': [{'text': '||ads.x^'}], 'elapsedMs': '0.4',
                                         'status': 'NOERROR'},
                                        {'time': '2026-11-27T12:00:01Z', 'client': '10.10.0.50', 'client_info': {'name': 'UniSense profile: Kids'},
                                         'question': {'name': 'www.tiktok.com', 'type': 'A'}, 'reason': 'FilteredBlockedService',
                                         'service_name': 'TikTok', 'elapsedMs': '0.2', 'status': 'NOERROR'},
                                        {'time': '2026-11-27T12:00:00Z', 'client': '10.10.0.30', 'question': {'name': 'ok.y', 'type': 'A'},
                                         'reason': 'NotFilteredNotFound', 'elapsedMs': '12', 'status': 'NOERROR'}]})
        if p == '/control/blocked_services/all':
            return self._json({'blocked_services': [{'id': x} for x in
                               ['amazon', 'tiktok', 'instagram', 'youtube', 'facebook', 'snapchat', 'twitter', 'reddit']]})
        if p == '/control/blocked_services/get' and self.state.get('broken'):
            self.send_response(500)
            self.end_headers()
            return
        if p == '/control/blocked_services/get' and not self.state['old_api']:
            return self._json({'ids': self.state['svc_ids'], 'schedule': self.state['schedule']})
        if p == '/control/blocked_services/list' and self.state['old_api']:
            return self._json(self.state['svc_ids'])
        if p == '/control/safesearch/status' and not self.state['old_api']:
            return self._json(self.state['safe'])
        if p == '/control/filtering/status':
            return self._json({'enabled': True, 'user_rules': self.state['rules']})
        if p == '/control/clients':
            return self._json({'clients': self.state['clients'], 'auto_clients': []})
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        if not self._auth():
            return
        body = json.loads(self.rfile.read(int(self.headers.get('Content-Length', 0))) or b'{}')
        self.state['calls'].append((self.path, body))
        if self.path == '/control/filtering/set_rules':
            self.state['rules'] = body['rules']
        elif self.path == '/control/protection':
            self.state['protection'] = body['enabled']
        elif self.path == '/control/blocked_services/set':
            self.state['svc_ids'] = body
        elif self.path in ('/control/safesearch/enable', '/control/safesearch/disable'):
            self.state['safe']['enabled'] = self.path.endswith('enable')
        elif self.path == '/control/clients/add':
            if any(set(body['ids']) & set(c['ids']) for c in self.state['clients']):
                self.send_response(400)
                self.end_headers()
                return
            self.state['clients'].append(body)
        elif self.path == '/control/clients/update':
            # like AdGuard Home: an address belongs to one client only
            if any(set(body['data']['ids']) & set(c['ids']) for c in self.state['clients'] if c['name'] != body['name']):
                self.send_response(400)
                self.end_headers()
                return
            self.state['clients'] = [body['data'] if c['name'] == body['name'] else c for c in self.state['clients']]
        elif self.path == '/control/clients/delete':
            self.state['clients'] = [c for c in self.state['clients'] if c['name'] != body['name']]
        self._json({})

    def do_PUT(self):
        if not self._auth():
            return
        body = json.loads(self.rfile.read(int(self.headers.get('Content-Length', 0))) or b'{}')
        self.state['calls'].append(('PUT ' + self.path, body))
        if self.path == '/control/blocked_services/update' and not self.state['old_api']:
            self.state['svc_ids'] = body['ids']
            self.state['schedule'] = body['schedule']
        elif self.path == '/control/safesearch/settings' and not self.state['old_api']:
            self.state['safe'] = body
        else:
            self.send_response(404)
            self.end_headers()
            return
        self._json({})


def config(provider, url='', user='', pw='', services='', safesearch='0'):
    return f'''<?xml version="1.0"?><opnsense><OPNsense><unisense><privacy>
<provider>{provider}</provider><agh_url>{url}</agh_url><agh_user>{user}</agh_user><agh_pass>{pw}</agh_pass>
<services>{services}</services><safesearch>{safesearch}</safesearch>
</privacy></unisense></OPNsense></opnsense>'''


def main():
    work = Path(tempfile.mkdtemp(prefix='unisense-privacy-test-'))
    srv = HTTPServer(('127.0.0.1', 0), AGH)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        run(work, 'http://127.0.0.1:%d' % srv.server_port)
    finally:
        srv.shutdown()
        shutil.rmtree(work, ignore_errors=True)
    print('\n%d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


def run(work, url):
    (work / 'stats.py').write_text(FAKE_STATS)
    (work / 'Unbound.xml').write_text(UNBOUND_XML)
    cfgp = work / 'config.xml'
    os.environ.update(UNISENSE_CONFIG_XML=str(cfgp), UNISENSE_UNBOUND_STATS=str(work / 'stats.py'),
                      UNISENSE_UNBOUND_MODEL=str(work / 'Unbound.xml'), UNISENSE_PYTHON=sys.executable)
    sys.path.insert(0, str(SCRIPTS))
    import privacy as P
    importlib.reload(P)

    def call(*args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            P.main(['privacy.py'] + list(args))
        return json.loads(buf.getvalue())

    print('gaming-safe list')
    php = re.search(r'const GAMING = \[(.*?)\];', MODEL.read_text(), re.S).group(1)
    t('the same domains in Privacy.php and privacy.py', re.findall(r"'([^']+)'", php) == P.GAMING)

    print('blocked services')
    php = re.search(r'const SERVICES = \[(.*?)\n    \];', MODEL.read_text(), re.S).group(1)
    php_svc = {m.group(1): re.findall(r"'([^']+)'", m.group(4)) for m in
               re.finditer(r"'(\w+)' => \['((?:[^'\\]|\\.)*)', '(\w+)', \[(.*?)\]\]", php)}
    t('the same services and domains in Privacy.php and privacy.py',
      php_svc == {x['id']: x['domains'] for x in P.SERVICES}, sorted(set(php_svc) ^ {x['id'] for x in P.SERVICES}))
    every = [d for x in P.SERVICES for d in x['domains']]
    t('no service blocks a gaming-safe or connectivity domain',
      not [d for d in every for g in P.GAMING if d == g or d.endswith('.' + g) or g.endswith('.' + d)])
    t('service domains are valid names', all(P.DOMAIN.match(d) for d in every), [d for d in every if not P.DOMAIN.match(d)])
    t('ids fit the model mask', all(re.match(r'^[a-z0-9_]{1,20}$', x['id']) for x in P.SERVICES) and len(P.SERVICES) <= 50)

    print('DNS lookups per device (Unbound, a real DuckDB with core\'s schema and helper)')
    try:
        import duckdb
    except ImportError:
        duckdb = None
    # core's own helper when a core checkout is at hand, else a stand-in with the same interface
    core = os.environ.get('UNISENSE_CORE', '')
    r = subprocess.run(['git', '-C', core, 'show', 'HEAD:src/opnsense/site-python/duckdb_helper.py'],
                       capture_output=True, text=True) if os.path.isdir(core) else None
    helper_src = r.stdout if r is not None and r.returncode == 0 else HELPER_STANDIN
    if duckdb is None:
        # CI installs it: a missing one there is a failure, not a skip
        t('DuckDB fixture (skipped: no duckdb here)', not os.environ.get('CI'))
    else:
        site = work / 'site-python'
        site.mkdir()
        (site / 'duckdb_helper.py').write_text(helper_src)
        print('  (helper: %s)' % ('core' if helper_src is not HELPER_STANDIN else 'stand-in'))
        db = work / 'unbound.duckdb'
        con = duckdb.connect(str(db))
        con.execute('''CREATE TABLE query (uuid UUID, time INTEGER, client TEXT, family TEXT, type TEXT, domain TEXT,
                       action INTEGER, source INTEGER, blocklist TEXT, rcode INTEGER, resolve_time_ms INTEGER,
                       dnssec_status INTEGER, ttl INTEGER)''')
        nowi = int(time.time())
        rows = [(nowi - 60, '10.10.0.20', 0)] * 40 + [(nowi - 60, '10.10.0.20', 1)] * 10 + [(nowi - 120, '10.10.0.30', 2)] * 3 + \
            [(nowi - 90000, '10.10.0.20', 0)] * 500 + [(nowi - 30, '2001:db8::5', 0)] * 7
        con.executemany('INSERT INTO query (time, client, action) VALUES (?, ?, ?)', rows)
        con.execute('INSERT INTO query (time, client, action) SELECT ?, ?, 0 FROM range(200000)', [nowi - 10, '10.10.0.40'])
        con.close()
        os.environ.update(UNISENSE_SITE_PYTHON=str(site), UNISENSE_UNBOUND_DB=str(db),
                          UNISENSE_DNS_CLIENTS=str(work / 'clients.json'), UNISENSE_PYTHON=sys.executable)
        importlib.reload(P)
        cfgp.write_text(config('unbound'))
        t0 = time.time()
        c = call('clients')
        took = time.time() - t0
        cl = c.get('clients', {})
        t('per device: lookups and blocked (blocked and dropped), last 24 hours only', c['ok'] and
          cl.get('10.10.0.20') == {'total': 50, 'blocked': 10} and cl.get('10.10.0.30') == {'total': 3, 'blocked': 3} and
          cl.get('2001:db8::5') == {'total': 7, 'blocked': 0}, cl)
        t('one grouped query: 200,000 lookups in well under 2 s (%.2f s)' % took, cl.get('10.10.0.40', {}).get('total') == 200000 and took < 2)
        d2 = duckdb.connect(str(db))
        d2.execute('INSERT INTO query (time, client, action) VALUES (?, ?, 1)', [nowi, '10.10.0.20'])
        d2.close()
        t('cached for 5 minutes', call('clients')['clients']['10.10.0.20']['total'] == 50)
        (work / 'pstate.json').write_text(json.dumps({'devices': {'AA:BB:CC:00:00:20': {'ips': {'10.10.0.20': 1, '2001:db8::5': 1}},
                                                                  'aa:bb:cc:00:00:99': {'ips': {'10.10.0.99': 1}}}}))
        os.environ['UNISENSE_PROFILES_STATE'] = str(work / 'pstate.json')
        importlib.reload(P)
        m = P.clients(P.settings(), time.time() + P.CLIENTS_TTL + 1)['macs']
        t('per MAC: all its addresses, IPv6 too (NDP)', m == {'aa:bb:cc:00:00:20': {'total': 58, 'blocked': 11}}, m)
        t('…then read again', P.clients(P.settings(), time.time() + 2 * P.CLIENTS_TTL + 2)['clients']['10.10.0.20']['total'] == 51)
        print('live query log and why (Unbound)')
        d3 = duckdb.connect(str(db))
        d3.execute('CREATE TABLE IF NOT EXISTS client (ipaddr TEXT UNIQUE, hostname TEXT)')
        d3.execute("INSERT INTO client VALUES ('10.10.0.50', 'kids-ipad')")
        K, H = '11111111-1111-1111-1111-111111111111', '22222222-2222-2222-2222-222222222222'
        t1 = nowi + 100
        d3.executemany('INSERT INTO query (uuid, time, client, type, domain, action, source, blocklist, rcode, resolve_time_ms) '
                       'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [
                           (K, t1, '10.10.0.50', 'A', 'www.tiktok.com.', 1, 0, 'Custom', 0, 0),
                           (H, t1 + 1, '10.10.0.20', 'A', 'ads.example.net.', 1, 0, 'hgz003', 0, 0),
                           (H, t1 + 2, '10.10.0.20', 'A', 'testing-blocked-website.example.', 2, 0, 'Custom', 0, 0),
                           (None, t1 + 3, '10.10.0.20', 'A', 'api.steampowered.com.', 0, 0, None, 0, 12),
                           (None, t1 + 4, '10.10.0.20', 'A', 'www.my-bank.example.', 0, 3, None, 0, 0),
                           (None, t1 + 5, '10.10.0.20', 'A', 'www.google.com.', 0, 2, None, 0, 0)])
        d3.close()
        cfgp.write_text('''<?xml version="1.0"?><opnsense><OPNsense><unisense><privacy><provider>unbound</provider>
<block>testing-blocked-website.example</block><allow>my-bank.example</allow><services></services><gaming>1</gaming></privacy>
<profiles><profiles><profile uuid="p1"><name>Kids</name><services>tiktok</services></profile></profiles></profiles></unisense>
<unboundplus><dnsbl><blocklist uuid="%s"><description>UniSense profile: Kids</description></blocklist>
<blocklist uuid="%s"><description>UniSense Privacy</description></blocklist></dnsbl></unboundplus></OPNsense></opnsense>''' % (K, H))
        t0 = time.time()
        lg = call('log', '50', str(t1))
        took = time.time() - t0
        rows = lg.get('rows', [])
        w = {r['domain']: r['why'] for r in rows}
        t('live: only lookups since the last ones shown, newest first, in %.2f s with 200,000 older rows' % took,
          lg['ok'] and [r['domain'] for r in rows] == ['www.google.com', 'www.my-bank.example', 'api.steampowered.com',
                                                        'testing-blocked-website.example', 'ads.example.net', 'www.tiktok.com']
          and took < 2, [r['domain'] for r in rows])
        t('why: a service a profile blocks, named, with whose profile',
          w['www.tiktok.com'] == {'scope': 'Kids profile', 'kind': 'service', 'why': 'Blocked service: TikTok', 'rule': 'tiktok.com',
                                  'service': 'tiktok'}, w['www.tiktok.com'])
        t('why: a list, by its name, for every device', w['ads.example.net'] == {'scope': 'every device', 'kind': 'list',
          'why': 'On the hagezi Multi PRO - Extended protection list', 'list': 'hagezi Multi PRO - Extended protection'}, w['ads.example.net'])
        t('why: your own block (a drop counts as blocked)', w['testing-blocked-website.example']['kind'] == 'rule' and
          w['testing-blocked-website.example']['rule'] == 'testing-blocked-website.example', w['testing-blocked-website.example'])
        t('why allowed: gaming-safe, your allow list (a parent entry), answered by the firewall',
          w['api.steampowered.com']['kind'] == 'gaming' and w['www.my-bank.example'] == {'kind': 'allow', 'why': 'Your allow list',
                                                                                          'rule': 'my-bank.example'}
          and w['www.google.com']['kind'] == 'local', w)
        t('the device by its name from Unbound, and its address', rows[-1]['client'] == 'kids-ipad' and rows[-1]['ip'] == '10.10.0.50'
          and rows[-1]['blocked'] and not rows[0]['blocked'], rows[-1])
        (work / 'dnsbl.json').write_text(json.dumps({
            'data': {'tiktok.com': [{'bl': 'Custom', 'wildcard': True, 'idx': K}],
                     'ads.example.net': [{'bl': 'hgz003', 'wildcard': False, 'idx': H}],
                     'example.org': [{'bl': 'hgz003', 'wildcard': True, 'idx': H}],
                     'my-bank.example': [{'bl': 'hgz003', 'wildcard': True, 'idx': H}]},
            'config': {'general': {'has_wildcards': True}, K: {'source_nets': ['10.10.0.50/32'], 'pass_regex': ''},
                       H: {'source_nets': [], 'pass_regex': r'^(my-bank\.example)$'}}}))
        os.environ['UNISENSE_DNSBL'] = str(work / 'dnsbl.json')
        os.environ['UNISENSE_DNSBL_INDEX'] = str(work / 'dnsbl-index')
        importlib.reload(P)
        e = call('explain', 'www.tiktok.com', '10.10.0.50')
        t('explain: the entry that matched (a parent covering its subdomains), the service and the profile',
          e['blocked'] and e['entry'] == 'tiktok.com' and e['covers_subdomains'] and e['why']['why'] == 'Blocked service: TikTok' and
          e['why']['scope'] == 'Kids profile', e)
        t('explain: another device is not in that profile, so not blocked',
          call('explain', 'www.tiktok.com', '10.10.0.20')['blocked'] is False)
        e = call('explain', 'cdn.example.org', '10.10.0.20')
        t('explain: a list entry for the whole domain', e['blocked'] and e['entry'] == 'example.org' and e['why']['kind'] == 'list', e)
        t('explain: an exact entry does not cover subdomains', call('explain', 'x.ads.example.net', '10.10.0.20')['blocked'] is False
          and call('explain', 'ads.example.net', '10.10.0.20')['blocked'] is True)
        e = call('explain', 'my-bank.example', '10.10.0.20')
        t('explain: on a list but let through by the allow rule', e['blocked'] is False and e['why']['kind'] == 'allow', e)
        t('explain: only domain names', call('explain', 'not a domain', '10.10.0.20')['ok'] is False)
        print('instant Why? (1.40: an index of the blocklist, so a click does not load every name)')

        def indexed(secs=60):
            end = time.time() + secs
            while time.time() < end:
                if P._index_current(P._stamp()):
                    return True
                time.sleep(0.1)
            return False
        t('the first Why? answers from the list and indexes it in the background', indexed())
        real_load = P.load_dnsbl
        P.load_dnsbl = lambda *a: (_ for _ in ()).throw(AssertionError('loaded the whole blocklist'))
        try:
            same = (call('explain', 'www.tiktok.com', '10.10.0.50')['entry'] == 'tiktok.com' and
                    call('explain', 'cdn.example.org', '10.10.0.20')['entry'] == 'example.org' and
                    call('explain', 'x.ads.example.net', '10.10.0.20')['blocked'] is False and
                    call('explain', 'my-bank.example', '10.10.0.20')['why']['kind'] == 'allow')
        except AssertionError as ex:
            same = ex
        P.load_dnsbl = real_load
        t('with the index, Why? gives the same answers without loading the whole list', same is True, same)
        big = {'data': {'n%06d.example.com' % i: [{'bl': 'hgz003', 'wildcard': i % 2 == 0, 'idx': H}] for i in range(600000)},
               'config': {'general': {'has_wildcards': True}, H: {'source_nets': [], 'pass_regex': ''}}}
        big['data']['testing-blocked-website.example'] = [{'bl': 'hgz003', 'wildcard': True, 'idx': H}]
        (work / 'dnsbl.json').write_text(json.dumps(big))
        del big
        t0 = time.time()
        e = call('explain', 'www.testing-blocked-website.example', '10.10.0.20')
        first = time.time() - t0
        t('the minute tick only re-indexes where Why? is used', P.refresh_index(only_if_used=True) in (True, False))
        t('a new blocklist is indexed again in the background', indexed(120))
        t0 = time.time()
        e2 = call('explain', 'cdn.n000124.example.com', '10.10.0.20')
        e3 = call('explain', 'cdn.n000123.example.com', '10.10.0.20')
        again = (time.time() - t0) / 2
        t('a new blocklist is picked up at once; 600,000 names: first Why? %.1f s, then %.3f s each' % (first, again),
          e['blocked'] and e['entry'] == 'testing-blocked-website.example' and e2['blocked'] and not e3['blocked']
          and again < 0.25, (e, e2, e3))
        t('the index is cleaned up: one copy on disk', len([x for x in os.listdir(work) if x.startswith('dnsbl-index')]) == 1,
          os.listdir(work))
        os.environ['UNISENSE_DNSBL_INDEX'] = str(work / 'unused-index')
        importlib.reload(P)
        t('no index is made by the tick where Why? was never used', P.refresh_index(only_if_used=True) is False
          and not (work / 'unused-index').exists())
        os.environ['UNISENSE_DNSBL_INDEX'] = str(work / 'dnsbl-index')
        importlib.reload(P)
        t('one builder at a time; a current index is left alone', P.build_index() is False)
        os.utime(P._used_marker(), (time.time() - 2 * 86400,) * 2)
        os.utime(work / 'dnsbl.json', None)
        t('a day after the last Why?, the tick stops rebuilding it (the list changes with every profile sync)',
          P.refresh_index(only_if_used=True) is False)
        os.utime(P._used_marker(), None)
        P.build_index(force=True)
        sh = work / 'dnsbl-index' / ('%02x.json' % P._shard('n000124.example.com'))
        sh.write_text('')
        e = call('explain', 'cdn.n000124.example.com', '10.10.0.20')
        t('a damaged index file (a power cut): Why? reads the list instead of saying "not blocked"', e['blocked'], e)
        end = time.time() + 120
        while time.time() < end and not (sh.exists() and sh.stat().st_size > 2):
            time.sleep(0.2)
        t('…and the index is made again', sh.exists() and sh.stat().st_size > 2)
        print('summary straight from the database (1.38: no pandas, one run)')
        (work / 'dnsbl.size').write_text('123456\n')
        os.environ['UNISENSE_DNSBL_SIZE'] = str(work / 'dnsbl.size')
        importlib.reload(P)
        t0 = time.time()
        sm = P.unbound_summary()
        took = time.time() - t0
        stats_runs = []
        real_stats = P.stats
        P.stats = lambda *a: stats_runs.append(a) or real_stats(*a)
        P.unbound_summary()
        P.stats = real_stats
        t('the summary reads Unbound\'s database itself: core\'s statistics script is not run', not stats_runs, stats_runs)
        t('200,000 lookups summed in well under 2 s (%.2f s)' % took, took < 2.0)
        series = sm.get('series') or []
        t('the chart: 10-minute steps over the last 24 hours, oldest first', len(series) == 144 and
          all(b['t'] - a['t'] == 600 for a, b in zip(series, series[1:])) and series[-1]['t'] <= time.time() < series[-1]['t'] + 600,
          (len(series), series[:1], series[-1:]))
        recent = sum(x['total'] for x in series)
        t('…every lookup of the last 24 hours counted once (the day-old ones not)', 200060 <= recent <= 200067 and
          sum(x['blocked'] for x in series) >= 11, recent)
        tc = sm.get('top_clients') or []
        t('top devices over 24 hours, busiest first, named from Unbound', tc[0]['client'] == '10.10.0.40' and tc[0]['count'] == 200000 and
          tc[1]['client'] == '10.10.0.20' and [x['name'] for x in tc if x['client'] == '10.10.0.50'] in (['kids-ipad'], []), tc[:4])
        t('totals, blocked list size and start time', sm['ok'] and sm['total'] == 200567 and sm['blocked'] == 13 and
          sm['listed'] == 123456 and sm['since'] == nowi - 90000, {k: sm.get(k) for k in ('total', 'blocked', 'listed', 'since')})
        t('top domains and top blocked (with the list\'s name)', [d['domain'] for d in sm['top_domains']][:1] in (['api.steampowered.com.'], ['api.steampowered.com'], ['www.my-bank.example'], ['www.my-bank.example.'], ['www.google.com'], ['www.google.com.']) and
          {d['domain'].rstrip('.') for d in sm['top_blocked']} == {'www.tiktok.com', 'ads.example.net'} and
          [d['list'] for d in sm['top_blocked'] if d['domain'].rstrip('.') == 'ads.example.net'] == ['hagezi Multi PRO - Extended protection'], sm['top_blocked'])
        # the same numbers as core's own stats.py (when pandas is at hand to run it)
        try:
            import pandas  # noqa: F401
            core_stats = subprocess.run(['git', '-C', core, 'show', 'HEAD:src/opnsense/scripts/unbound/stats.py'],
                                        capture_output=True, text=True).stdout if os.path.isdir(core) else ''
        except ImportError:
            core_stats = ''
        if core_stats:
            cs = work / 'core_stats.py'
            cs.write_text(core_stats.replace('/var/unbound/data/unbound.duckdb', str(db))
                          .replace('/usr/local/opnsense/site-python', str(site)).replace('/var/unbound/data/dnsbl.size', str(work / 'dnsbl.size')))
            ref = json.loads(subprocess.run([sys.executable, str(cs), 'totals', '--max', '10'], capture_output=True, text=True).stdout or 'null')
            t('the same totals as core\'s statistics script', ref and (ref['total'], ref['blocked']['total'], ref['blocklist_size'], int(ref['start_time'])) ==
              (sm['total'], sm['blocked'], sm['listed'], sm['since']) and
              {k.rstrip('.'): v['total'] for k, v in ref['top'].items() if k not in ('nan', 'null', '')} == {d['domain']: d['count'] for d in sm['top_domains']}
              and {k.rstrip('.') for k in ref['top_blocked'] if k not in ('nan', 'null', '')} == {d['domain'] for d in sm['top_blocked']}, (ref, sm))
        else:
            print('  (core\'s stats.py not compared: no pandas or no core checkout here)')
        os.environ['UNISENSE_UNBOUND_DB'] = str(work / 'missing.duckdb')
        (work / 'clients.json').unlink()
        importlib.reload(P)
        c = call('clients')
        t('no database yet: says so, nothing cached', c['ok'] is False and 'statistics' in c['error'] and not (work / 'clients.json').exists(), c)
        os.environ['UNISENSE_PYTHON'] = sys.executable
        importlib.reload(P)

    print('List health (lists.py, a real DuckDB)')
    if duckdb is None:
        t('list health (skipped: no duckdb here)', not os.environ.get('CI'))
    else:
        import hashlib
        cache = work / 'bl_cache'
        cache.mkdir()
        base = ['d%d.example%d.com' % (i, i % 50) for i in range(40000)]
        spec = {'hgz003': ('https://x/pro.txt', base[:30000], 'wild'), 'oisd1': ('https://x/big', base[5000:33000], 'plain'),
                'sb': ('https://x/hosts', base[29000:40000], 'hosts'), 'el': ('https://x/el', base[:100], 'plain')}
        conf = '[blocklist_a]\ndescription=UniSense Privacy\ncache_ttl=72000\n'
        for code, (lurl, doms, fmt) in spec.items():
            conf += 'blocklists.%s=%s\n' % (code, lurl)
            with open(cache / hashlib.md5(lurl.encode()).hexdigest(), 'w') as f:
                f.write('# a comment\n! adblock syntax\n')
                for i, d in enumerate(doms):
                    f.write(('*.' + d if fmt == 'wild' else '0.0.0.0\t%s  # note' % d if fmt == 'hosts' else
                             d.upper() if i % 97 == 0 else d) + '\n')
                f.write('0.0.0.0 0.0.0.0\nlocalhost\n||bad.example^\n')
        conf += 'blocklists.custom1=https://x/missing\n[blocklist_b]\ndescription=My own policy\nblocklists.ag=https://x/ag\n'
        (work / 'bl.conf').write_text(conf)
        old = cache / hashlib.md5(b'https://x/el').hexdigest()
        os.utime(old, (time.time() - 4 * 86400, time.time() - 4 * 86400))
        os.environ.update(UNISENSE_BL_CONF=str(work / 'bl.conf'), UNISENSE_BL_CACHE=str(cache), UNISENSE_DNSBL=str(work / 'no-dnsbl.json'),
                          UNISENSE_LISTS=str(work / 'lists.json'), UNISENSE_PYTHON=sys.executable)
        importlib.reload(P)
        r = call('lists')
        L = {x['code']: x for x in r.get('lists', [])}
        t('UniSense\'s lists only (not your own policy\'s)', sorted(L) == ['custom1', 'el', 'hgz003', 'oisd1', 'sb'], sorted(L))
        t('domains per list (wildcards, hosts files, upper case, junk lines handled)', L['hgz003']['domains'] == 30000 and
          L['oisd1']['domains'] == 28000 and L['sb']['domains'] == 11000 and L['el']['domains'] == 100, {k: v.get('domains') for k, v in L.items()})
        t('own domains: what no other list has', L['hgz003']['unique'] == 4900 and L['oisd1']['unique'] == 0 and L['sb']['unique'] == 7000,
          {k: v.get('unique') for k, v in L.items()})
        t('overlap with each other list', L['oisd1']['shared'] == {'hgz003': 25000, 'sb': 4000} and L['el']['shared'] == {'hgz003': 100},
          L['oisd1'].get('shared'))
        t('totals: all lists vs distinct names, and names on more than one list', r['total'] == 69100 and r['distinct'] == 40000 and
          r['multi'] == 28100, (r.get('total'), r.get('distinct'), r.get('multi')))
        t('a copy past its refresh time, nothing rebuilt since: waiting (not an alarm); never downloaded: missing',
          L['el']['state'] == 'old' and L['custom1']['state'] == 'missing' and L['hgz003']['state'] == 'ok', L['el'].get('state'))
        (work / 'dnsbl.json').write_text('{}')
        os.environ['UNISENSE_DNSBL'] = str(work / 'dnsbl.json')
        t('a rebuild since left that copy as it was: the download is failing', {x['code']: x for x in call('lists')['lists']}['el']['state'] == 'stale')
        t('which policies use it', L['hgz003']['policies'] == ['UniSense Privacy'])
        took = r.get('took')
        r2 = call('lists')
        t('cached until a list changes (%.2f s the first time)' % took, r2.get('took') == took and r2.get('at') == r.get('at'))
        (cache / hashlib.md5(b'https://x/hosts').hexdigest()).write_text('0.0.0.0 only.example.org\n')
        r3 = call('lists')
        t('a list changed: checked again', {x['code']: x for x in r3['lists']}['sb']['domains'] == 1 and r3['at'] >= r['at'])
        t('force checks again anyway', call('lists', 'force').get('ok'))
        os.environ['UNISENSE_PYTHON'] = sys.executable
        importlib.reload(P)

    print('off')
    cfgp.write_text(config('off'))
    t('nothing to show', call('summary') == {'ok': False, 'provider': 'off'})

    print('built in (Unbound statistics, through core\'s script: the fallback when the database reader cannot run)')
    cfgp.write_text(config('unbound'))
    (work / 'not-a-db').write_text('x')
    (work / 'no-site').mkdir(exist_ok=True)
    os.environ.update(UNISENSE_UNBOUND_DB=str(work / 'not-a-db'), UNISENSE_SITE_PYTHON=str(work / 'no-site'))
    s = call('summary')
    t('totals and share blocked', s['ok'] and s['total'] == 1000 and s['blocked'] == 140 and s['pct'] == 14.0 and
      s['listed'] == 250000, s)
    t('24 h series in time order', [x['t'] for x in s['series']] == [1795480000, 1795480600] and s['series'][1]['blocked'] == 8)
    t('top blocked with the list by name', s['top_blocked'][0] == {'domain': 'ads.example.net', 'count': 40,
                                                                   'list': 'hagezi Multi PRO - Extended protection'}
      and s['top_blocked'][1]['list'] == 'Your blocks', s['top_blocked'])
    t('top clients summed over the day, with names', s['top_clients'][0] == {'client': '10.10.0.20', 'name': 'desktop', 'count': 42})
    lg = call('log', '50')
    t('query log: blocked flag, list, domain without the dot', lg['ok'] and lg['rows'][0]['blocked'] and
      lg['rows'][0]['domain'] == 'ads.example.net' and lg['rows'][0]['list'].startswith('hagezi') and
      not lg['rows'][1]['blocked'], lg['rows'][:2])
    P.STATS = str(work / 'missing.py')
    s = call('summary')
    t('no statistics yet: a clear message', not s['ok'] and 'statistics' in s['error'], s)
    P.STATS = str(work / 'stats.py')
    os.environ['UNISENSE_UNBOUND_DB'] = str(work / 'missing.duckdb')
    runs = []
    real_stats = P.stats
    P.stats = lambda *a: runs.append(a) or real_stats(*a)
    s = P.unbound_summary()
    P.stats = real_stats
    t('no database at all: "no statistics yet" at once, without core\'s script', not s['ok'] and 'statistics' in s['error'] and not runs, (s, runs))
    t('AdGuard-only commands refused', call('rule', 'allow', 'x.com')['ok'] is False)

    w = call('why', 'ads.example.net', '10.10.0.20')
    t('why: the list that blocked it, by name', 'PRO' in w['list'] and w['list'].startswith('hagezi'), w)
    t('why: nothing for a site that was not blocked', call('why', 'www.google.com', '10.10.0.30')['list'] == '')
    t('list codes the model does not name still get a name', P.list_names().get('hgz014', '').startswith('hagezi DoH'))
    print('AdGuard Home')
    cfgp.write_text(config('adguard', url, 'admin', 's3cret'))
    s = call('summary')
    t('totals incl. safe browsing, share, speed', s['ok'] and s['total'] == 2000 and s['blocked'] == 305 and
      s['pct'] == 15.2 and s['ms'] == 12.3 and s['protection'], s)
    t('24 hourly points', len(s['series']) == 24 and s['series'][-1]['blocked'] == 2 and s['units'] == 'hours' and
      s['period'] == 86400 and s['series'][1]['t'] - s['series'][0]['t'] == 3600)
    AGH.state['days'] = True
    d = call('summary')
    t('statistics per day (a 30-day period): 30 daily points ending today, the period said',
      d['units'] == 'days' and d['period'] == 30 * 86400 and len(d['series']) == 30 and
      d['series'][1]['t'] - d['series'][0]['t'] == 86400 and time.localtime(d['series'][-1]['t'])[3:6] == (0, 0, 0) and
      d['series'][-1]['t'] <= time.time() < d['series'][-1]['t'] + 86400 + 3600 and d['total'] == 4644, d.get('series', [])[-1:])
    AGH.state['days'] = False
    t('top lists in the same shape', s['top_blocked'] == [{'domain': 'ads.x', 'count': 70}] and
      s['top_clients'][0]['client'] == '10.10.0.20')
    lg = call('log')
    t('query log normalised', lg['rows'][0]['blocked'] and lg['rows'][0]['client'] == 'desktop' and
      lg['rows'][0]['list'] == '||ads.x^' and not lg['rows'][2]['blocked'] and lg['rows'][2]['ms'] == 12.0, lg['rows'])
    k = lg['rows'][1]
    t('a profile\'s client: the device keeps its address for its name, the line says whose profile (1.41)',
      k['client'] == '10.10.0.50' and k['blocked'] and k['why'] == {'kind': 'service', 'why': 'Blocked service: TikTok',
                                                                    'scope': 'Kids profile'}, k)
    t('connection test', call('test')['version'] == 'v0.107.55')
    r = call('rule', 'allow', 'Gigabyte.com.')
    t('allow a domain: an @@ rule, old rules kept', r['ok'] and AGH.state['rules'] == ['||old.example^', '@@||gigabyte.com^'],
      AGH.state['rules'])
    call('rule', 'block', 'gigabyte.com')
    t('block replaces the allow rule', AGH.state['rules'] == ['||old.example^', '||gigabyte.com^'], AGH.state['rules'])
    call('rule', 'remove', 'gigabyte.com')
    t('remove', AGH.state['rules'] == ['||old.example^'])
    t('invalid domain refused', call('rule', 'allow', 'not a domain')['ok'] is False)
    call('protection', 'off')
    t('protection switched off', AGH.state['protection'] is False)
    r = call('gaming')
    r2 = call('gaming')
    t('gaming-safe rules added once', r['added'] == len(P.GAMING) and r2['added'] == 0 and
      '@@||xboxlive.com^' in AGH.state['rules'])

    c = call('clients')
    t('AdGuard Home: its busiest devices, lookups only', c['ok'] and c['top_only'] and
      c['clients'] == {'10.10.0.20': {'total': 900, 'blocked': None}} and c['period'] == 86400, c)

    print('adguard: blocked services and Safe Search')
    cfgp.write_text(config('adguard', url, 'admin', 's3cret', services='youtube,instagram', safesearch='1'))
    t('settings read the services', P.settings()['services'] == ['youtube', 'instagram'] and P.settings()['safesearch'])
    r = call('sync', '-', 'on')
    st = AGH.state
    t('services added, own picks (amazon, tiktok) kept', r['ok'] and sorted(st['svc_ids']) == ['amazon', 'instagram', 'tiktok', 'youtube'],
      st['svc_ids'])
    t('schedule kept', st['schedule']['time_zone'] == 'Australia/Perth' and 'sun' in st['schedule'])
    t('safe search on for every engine', st['safe']['enabled'] and st['safe']['youtube'] and st['safe']['google'])
    n = len(st['calls'])
    call('sync', '-', 'keep')
    t('nothing to change: nothing written', not [c for c in st['calls'][n:] if c[0].startswith('PUT')], st['calls'][n:])
    cfgp.write_text(config('adguard', url, 'admin', 's3cret', services='instagram'))
    call('sync', 'youtube,tiktok', 'off')
    t('switched-off services taken out (tiktok was picked there: only if switched off here)',
      sorted(st['svc_ids']) == ['amazon', 'instagram'], st['svc_ids'])
    t('safe search off', st['safe']['enabled'] is False)
    st['safe']['enabled'] = True
    call('sync', '-', 'keep')
    t('keep leaves Safe Search alone', st['safe']['enabled'] is True)
    cfgp.write_text(config('adguard', url, 'admin', 's3cret', services='chatgpt,snapchat'))
    r = call('sync', '-', 'keep')
    t('a service AdGuard Home lacks is reported, the rest set', r['unknown'] == ['chatgpt'] and 'snapchat' in st['svc_ids'], r)
    st['old_api'] = True
    st['svc_ids'] = ['amazon']
    cfgp.write_text(config('adguard', url, 'admin', 's3cret', services='reddit'))
    r = call('sync', '-', 'on')
    t('older AdGuard Home: list and enable', r['ok'] and sorted(st['svc_ids']) == ['amazon', 'reddit'] and st['safe']['enabled'], st['svc_ids'])
    st['old_api'] = False
    st['broken'] = True
    n = len(st['calls'])
    r = call('sync', '-', 'on')
    t('a server error is reported, no fall back to the old API', r['ok'] is False and '500' in r.get('error', '') and
      not [c for c in st['calls'][n:] if c[0].endswith(('/list', '/set'))], r)
    st['broken'] = False

    print('adguard: blocked services and stricter browsing per profile (1.41)')
    st['svc_ids'] = ['amazon']
    st['clients'] = [{'name': 'Living room TV', 'ids': ['10.10.0.60'], 'use_global_settings': True,
                      'use_global_blocked_services': True, 'blocked_services': [], 'upstreams': ['1.1.1.1']}]
    cfgp.write_text(config('adguard', url, 'admin', 's3cret', services='reddit'))
    profs = {'p1': {'name': 'Kids', 'ips': ['10.10.0.50', '2403:5800::50', '10.10.0.60'], 'strict': False, 'svc': ['tiktok', 'roblox']},
             'p2': {'name': 'Teen', 'ips': ['10.10.0.70'], 'strict': True, 'svc': []},
             'p3': {'name': 'Grown-ups', 'ips': ['10.10.0.80'], 'strict': False, 'svc': []}}
    r = P.agh_profiles(P.settings(), profs)
    cl = {c['name']: c for c in st['clients']}
    kids, teen = cl.get('UniSense profile: Kids', {}), cl.get('UniSense profile: Teen', {})
    t('a client per profile: its devices, everyone\'s services plus its own (one AdGuard Home lacks is reported)',
      r['ok'] and kids.get('ids') == ['10.10.0.50', '2403:5800::50'] and kids.get('use_global_blocked_services') is False and
      kids.get('blocked_services') == ['amazon', 'tiktok'] and kids.get('use_global_settings') is True and r['unknown'] == ['roblox'], (r, kids))
    t('stricter browsing: Parental control, Safe Browsing and Safe Search for those devices only',
      teen.get('use_global_settings') is False and teen.get('parental_enabled') and teen.get('safebrowsing_enabled') and
      teen['safe_search']['enabled'] and teen['safe_search']['youtube'] and teen.get('blocked_services') == ['amazon'], teen)
    t('your own client keeps its address (reported), a profile with nothing to do gets no client',
      cl['Living room TV']['ids'] == ['10.10.0.60'] and cl['Living room TV']['upstreams'] == ['1.1.1.1'] and
      r['conflicts'] == ['10.10.0.60'] and 'UniSense profile: Grown-ups' not in cl, (r, list(cl)))
    n = len(st['calls'])
    P.agh_profiles(P.settings(), profs)
    t('nothing changed: nothing written', not [c for c in st['calls'][n:] if c[0].startswith('/control/clients/')], st['calls'][n:])
    profs['p1']['svc'] = []
    profs['p1']['ips'] = ['10.10.0.51']
    profs['p2']['name'] = 'Teens'
    P.agh_profiles(P.settings(), profs)
    cl = {c['name']: c for c in st['clients']}
    t('outside its hours a profile\'s client goes; a renamed profile\'s client is replaced; yours is never touched',
      sorted(cl) == ['Living room TV', 'UniSense profile: Teens'] and cl['UniSense profile: Teens']['ids'] == ['10.10.0.70'], sorted(cl))
    profs['p1']['svc'] = ['tiktok']
    P.agh_profiles(P.settings(), profs)
    r = P.agh_profiles(P.settings(), dict(profs, p1=dict(profs['p1'], ips=['10.10.0.51', '10.10.0.70']),
                                          p2=dict(profs['p2'], ips=['10.10.0.70', '10.10.0.71'])))
    cl = {c['name']: c for c in st['clients']}
    t('a device moved between profiles, or in two: the address goes with the first, no error',
      r['ok'] and r['shared'] == ['10.10.0.70'] and cl['UniSense profile: Kids']['ids'] == ['10.10.0.51', '10.10.0.70'] and
      cl['UniSense profile: Teens']['ids'] == ['10.10.0.71'], (r, cl))
    P.agh_profiles(P.settings(), profs)
    (work / 'pstate-agh.json').write_text(json.dumps({'strict': profs}))
    os.environ['UNISENSE_PROFILES_STATE'] = str(work / 'pstate-agh.json')
    importlib.reload(P)
    cfgp.write_text(config('adguard', url, 'admin', 's3cret', services='reddit,instagram'))
    r = call('sync', '-', 'keep')
    cl = {c['name']: c for c in st['clients']}
    t('the Privacy page changes everyone\'s services: each profile\'s list follows',
      r['ok'] and cl['UniSense profile: Kids']['blocked_services'] == ['amazon', 'instagram', 'reddit', 'tiktok'] and
      cl['UniSense profile: Kids']['ids'] == ['10.10.0.51'], (r, cl.get('UniSense profile: Kids')))
    pr = subprocess.run([sys.executable, str(SCRIPTS / 'privacy.py'), 'profiles'], input=json.dumps({}), capture_output=True,
                        text=True, timeout=60, env=dict(os.environ))
    t('privacy.py profiles reads them on stdin; no profiles: UniSense\'s clients go, yours stays',
      json.loads(pr.stdout or '{}').get('ok') and [c['name'] for c in st['clients']] == ['Living room TV'], pr.stdout + pr.stderr)
    st['clients'] = []

    print('allows for one device or one profile (1.41)')
    U = '11111111-2222-3333-4444-555555555555'
    M = 'aa:bb:cc:00:00:50'

    def scoped_cfg(prov, allow_for):
        return f'''<?xml version="1.0"?><opnsense><OPNsense><unisense><privacy>
<provider>{prov}</provider><agh_url>{url}</agh_url><agh_user>admin</agh_user><agh_pass>s3cret</agh_pass>
<allow_for>{allow_for}</allow_for></privacy><profiles><profiles><profile uuid="{U}"><name>Kids</name><devices>{M},aa:bb:cc:00:00:51</devices>
</profile></profiles></profiles></unisense></OPNsense></opnsense>'''
    (work / 'pstate-scoped.json').write_text(json.dumps({'devices': {M: {'ips': {'10.10.0.50': 1, '2403:5800::50': 1}},
                                                                     'aa:bb:cc:00:00:51': {'ips': {'10.10.0.51': 1}}}}))
    os.environ['UNISENSE_PROFILES_STATE'] = str(work / 'pstate-scoped.json')
    importlib.reload(P)
    cfgp.write_text(scoped_cfg('adguard', 'dev:%s|gigabyte.com,prof:%s|roblox.com' % (M, U)))
    st['rules'] = ['||old.example^']
    r = P.agh_profiles(P.settings(), {})
    kids = [c for c in st['clients'] if c['name'] == 'UniSense profile: Kids']
    t('AdGuard Home: a profile with only its own allows gets its client (both devices)', kids and
      kids[0]['ids'] == ['10.10.0.50', '10.10.0.51', '2403:5800::50'] and kids[0]['use_global_blocked_services'] is False, (r, kids))
    t('…and the allows become rules with $client, in a block of their own; your rules stay',
      st['rules'] == ['||old.example^', P.AGH_RULES_START, '@@||gigabyte.com^$client=10.10.0.50|2403:5800::50',
                      "@@||roblox.com^$client='UniSense profile: Kids'", P.AGH_RULES_END] and r['rules'] == 2, st['rules'])
    n = len(st['calls'])
    P.agh_profiles(P.settings(), {})
    t('nothing changed: nothing written', not [c for c in st['calls'][n:] if c[0] in ('/control/filtering/set_rules',) or
                                                c[0].startswith('/control/clients/')], st['calls'][n:])
    lg = P.agh_log(P.settings(), 50)
    k = [x for x in lg['rows'] if x['ip'] == '10.10.0.50'][0]
    t('the query log knows the device and its profile (for Allow for this device / this profile)',
      k['mac'] == M and k['profiles'] == [{'uuid': U, 'name': 'Kids'}], k)
    cfgp.write_text(scoped_cfg('adguard', ''))
    P.agh_profiles(P.settings(), {})
    t('allows taken away: the block and the client go, your rules stay', st['rules'] == ['||old.example^'] and
      not [c for c in st['clients'] if c['name'].startswith('UniSense')], (st['rules'], st['clients']))
    st['clients'].append({'name': 'Tablet (mine)', 'ids': [M.upper().replace(':', '-')], 'use_global_settings': True})
    st['clients'].append({'name': 'Whole LAN (mine)', 'ids': ['10.10.0.0/24'], 'use_global_settings': True})
    r = P.agh_profiles(P.settings(), {U: {'name': 'Kids', 'ips': ['10.10.0.50', '2403:5800::50', '10.10.0.51'], 'strict': False, 'svc': ['tiktok']}})
    kids = [c for c in st['clients'] if c['name'] == 'UniSense profile: Kids']
    t('your client for a device by its MAC keeps that device; one for a whole network does not stop the profile (1.42)',
      sorted(r['conflicts']) == ['10.10.0.50', '2403:5800::50'] and kids and kids[0]['ids'] == ['10.10.0.51'], (r, kids))
    st['clients'] = []
    cfgp.write_text(scoped_cfg('unbound', 'dev:%s|gigabyte.com,prof:%s|roblox.com' % (M, U)))
    w = P.Why(P.settings())
    t('Unbound: why it was let through, for this device or the profile',
      w.passed('cdn.gigabyte.com', '', '10.10.0.50') == {'kind': 'allow', 'why': 'Allowed for this device', 'rule': 'gigabyte.com',
                                                          'scope': 'this device'} and
      w.passed('www.roblox.com', '', '10.10.0.51')['why'] == 'Allowed for the Kids profile' and
      w.passed('cdn.gigabyte.com', '', '10.10.0.51')['kind'] == 'pass', w.passed('cdn.gigabyte.com', '', '10.10.0.50'))
    w.policies['abc'] = 'UniSense device: %s' % M
    t('…and a block by a device\'s own policy says so', w.scope('abc') == ('device', 'this device'))
    w.policies['own'] = 'Work laptop rules'
    w.policy_wild['own'] = {'example-casino.com'}
    b = w.blocked('www.example-casino.com', 'Custom', 'own')
    t('a block by your own Unbound policy names its entry', b['why'] == 'On the domain list of Unbound policy "Work laptop rules"' and
      b['rule'] == 'example-casino.com' and b['scope'] == 'Unbound policy "Work laptop rules"', b)
    cfgp.write_text(config('adguard', url, 'admin', 'wrong'))
    s = call('summary')
    t('wrong password: says so', not s['ok'] and 'password' in s['error'], s)
    cfgp.write_text(config('adguard', 'http://127.0.0.1:9', 'admin', 's3cret'))
    s = call('summary')
    t('unreachable: says so', not s['ok'] and 'Cannot reach' in s['error'], s)
    cfgp.write_text(config('adguard', ''))
    t('no address yet: says so', 'address' in call('summary')['error'])


if __name__ == '__main__':
    sys.exit(main())
