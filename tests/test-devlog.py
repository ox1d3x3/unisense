#!/usr/bin/env python3
"""UniSense dev logs tests: the switch (on, off, time up), what a tool run
records (start/end, commands, web requests, warnings, crashes, ok:false
answers, function timings), quiet polls, masking of secrets, the size cap,
the export (anonymised or not), the summary, clear, and the cost when off.

    python3 tests/test-devlog.py
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense'
TMP = tempfile.mkdtemp()
DB = os.path.join(TMP, 'db')
os.environ['UNISENSE_DB'] = DB
os.environ['UNISENSE_VERSION_FILE'] = os.path.join(TMP, 'VERSION')
os.environ['UNISENSE_CONFIG'] = os.path.join(TMP, 'config.xml')
with open(os.environ['UNISENSE_VERSION_FILE'], 'w') as f:
    f.write('9.9.9\n')
with open(os.environ['UNISENSE_CONFIG'], 'w') as f:
    f.write('<opnsense><theme>unisense</theme><system><hostname>x1firewall</hostname></system>'
            '<OPNsense><unisense><shield><vtkey>SECRETKEY123</vtkey><countries>CN</countries></shield>'
            '<profiles><ntfy_topic>my-private-topic</ntfy_topic><email>me@example.com</email>'
            '<ntfy_url>https://push.example.net/family-alerts-77</ntfy_url><ntfy_token>tk_abcdef</ntfy_token>'
            '<smtp_user>mahabub</smtp_user><smtp_pass>pw-smtp</smtp_pass><smtp_from>fw@example.net</smtp_from>'
            '<smtp_to>me@example.net</smtp_to></profiles>'
            '<privacy><agh_url>http://192.168.1.5:3000</agh_url><agh_user>admin-x</agh_user><agh_pass>pw-agh</agh_pass>'
            '<block>testing-blocked-website.example\nads.example</block><allow>my-bank.example</allow><bp_ca>ca-ref-123</bp_ca></privacy>'
            '<networkmap><device><mac>aa:bb:cc:dd:ee:ff</mac><name>Kids tablet</name></device></networkmap>'
            '</unisense></OPNsense></opnsense>')

# the tools live next to devlog.py: the function timings only count functions from that folder
TOOLS = os.path.join(TMP, 'scripts')
shutil.copytree(SCRIPTS, TOOLS)
spec = importlib.util.spec_from_file_location('devlog', os.path.join(TOOLS, 'devlog.py'))
dl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dl)

PASS = FAIL = 0


def t(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print('  ok  ', name)
    else:
        FAIL += 1
        print('  FAIL', name, detail)


TOOL = r'''
import json, subprocess, sys, time, urllib.request
def busy():
    s = 0
    end = time.time() + 0.3
    while time.time() < end:
        s += 1
    return s
if __name__ == '__main__':
    try:
        import devlog
        devlog.watch('demo')
    except Exception:
        pass
    mode = sys.argv[1] if len(sys.argv) > 1 else 'run'
    if 'slow' in sys.argv:
        time.sleep(1.7)
    if mode in ('run', 'crash'):
        busy()
        subprocess.run(['true'])
        subprocess.call(['false'])
        try:
            subprocess.run(['/no/such/command-xyz'])
        except OSError:
            pass
        try:
            urllib.request.urlopen('http://127.0.0.1:9/list.txt?token=abcdef123456', timeout=2)
        except Exception:
            pass
        try:
            urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:9/my-secret-topic', data=b'x'), timeout=2)
        except Exception:
            pass
        sys.stderr.write('demo: could not log in with password=hunter22 as me@example.com\n')
        with devlog.span('load lists', lists=3):
            time.sleep(0.05)
        try:
            raise KeyError('feeds')
        except KeyError as e:
            devlog.caught('reading settings', e)
    if 'warn' in sys.argv:
        sys.stderr.write('demo: list download failed, keeping the old copy\n')
    if 'badexec' in sys.argv:
        subprocess.call(['false'])
    if 'noanswer' in sys.argv:
        subprocess.call([sys.argv[-1], '-n', '-c', '1', '192.0.2.1'])
    if mode == 'crash':
        raise ValueError('boom at the end')
    if 'fail' in sys.argv:
        print(json.dumps({'ok': False, 'error': 'list download failed'}))
        sys.exit(3)
    print(json.dumps({'ok': True}))
'''
with open(os.path.join(TOOLS, 'demo.py'), 'w') as f:
    f.write(TOOL)


def run(*args, tool='demo.py'):
    return subprocess.run([sys.executable, os.path.join(TOOLS, tool)] + list(args), capture_output=True, text=True,
                          env=dict(os.environ), timeout=60)


def records():
    out = []
    for p in dl.log_files():
        out += dl._read_jsonl(p)
    return out


def ctl(*args):
    r = subprocess.run([sys.executable, os.path.join(TOOLS, 'devlog.py')] + list(args), capture_output=True, text=True,
                       env=dict(os.environ), timeout=120)
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {'raw': r.stdout, 'err': r.stderr}


# ---- off
print('off')
r = run('run')
t('off: the tool works as before', r.returncode == 0 and r.stdout.strip() == '{"ok": true}' and 'hunter22' in r.stderr, r.stderr)
t('off: nothing is written, not even the folder', not os.path.exists(dl.DIR))
st = ctl('status')
t('status off: not recording, nothing recorded, 100 MB by default, free space known', st.get('ok') and st['on'] is False and
  st['size'] == 0 and st['cap'] == 100 * 1024 * 1024 and st['size_mb'] == 100 and st['free'] > 0 and
  st['keep_free'] >= 1024 * 1024 * 1024 and st['version'] == '9.9.9', st)
t0 = time.perf_counter()
for _ in range(20000):
    dl._on = None
    dl.enabled()
cost = (time.perf_counter() - t0) / 20000
t('off: checking the switch costs a few microseconds (one failed open)', cost < 0.0002, '%.1f µs' % (cost * 1e6))

# ---- the switch
print('switch')
t('start: only 1, 6 or 24 hours', ctl('start', '2').get('ok') is False and ctl('start', 'x').get('ok') is False and
  not os.path.exists(dl.FLAG))
st = ctl('start', '6')
t('start 6: on, about 6 hours left', st.get('on') is True and 6 * 3600 - 5 <= st['left'] <= 6 * 3600 and st['hours'] == 6, st)
first = st['started']
time.sleep(1.1)
st = ctl('start', '1')
t('restart with another time: the timer moves, the start stays', st['hours'] == 1 and st['left'] <= 3600 and
  st['started'] == first, st)
t('starting notes the versions', any(r.get('kind') == 'start' and r.get('src') == 'devlog' and r.get('unisense') == '9.9.9'
                                     for r in records()))

# ---- a tool run
print('a tool run')
r = run('run', 'fail')
t('on: the tool still answers the same and exits the same', r.returncode == 3 and '"ok": false' in r.stdout and
  'hunter22' in r.stderr, (r.returncode, r.stderr[-300:]))
recs = [x for x in records() if x.get('src') == 'demo']
kinds = [x.get('kind') for x in recs]
t('start and end recorded once each', kinds.count('start') == 1 and kinds.count('end') == 1, kinds)
end = [x for x in recs if x['kind'] == 'end'][0]
t('end: duration, CPU, memory and the exit code', end['ms'] > 0 and 'cpu_ms' in end and end['load_ms'] >= 0 and end.get('max_rss_kb', 0) > 0 and
  end['code'] == 3, end)
fns = [f['fn'] for f in end.get('functions') or []]
t('end: time per function of the tool, sampled (its own functions only)', any(f.startswith('demo.py:busy:') for f in fns) and
  [x for x in end['functions'] if x['fn'].startswith('demo.py:busy:')][0]['own_ms'] >= 150 and
  not any('subprocess' in f for f in fns), (end.get('ms'), fns[:5], end.get('functions')))
ex = [x for x in recs if x['kind'] == 'exec']
t('commands: each with its exit code and time', any(x['run'] == 'true' and x['rc'] == 0 for x in ex) and
  any(x['run'] == 'false' and x['rc'] == 1 for x in ex), ex)
t('commands: one that cannot start is noted once, with why', [x for x in ex if 'no/such' in x['run']] and
  len([x for x in ex if 'no/such' in x['run']]) == 1 and 'FileNotFoundError' in [x for x in ex if 'no/such' in x['run']][0].get('error', ''), ex)
net = [x for x in recs if x['kind'] in ('net', 'net-error')]
t('web requests: failures recorded with the error and time', len(net) == 2 and all(x['kind'] == 'net-error' and 'ms' in x for x in net), net)
t('web requests: tokens in addresses masked', any(x['url'] == 'http://127.0.0.1:9/list.txt?token=***' for x in net), net)
t('web requests: what is posted to (a notification topic) keeps only the host', any(x['method'] == 'POST' and
  x['url'] == 'http://127.0.0.1:9/…' for x in net), net)
say = [x for x in recs if x['kind'] == 'say']
t('warnings the tool printed are kept, secrets and e-mail masked', len(say) == 1 and 'password=***' in say[0]['text'] and
  '***@example.com' in say[0]['text'] and 'hunter22' not in json.dumps(recs), say)
t('spans: named blocks with their time', any(x['kind'] == 'span' and x['span'] == 'load lists' and x['ms'] >= 40 for x in recs))
t('errors the tool handled itself: where, what and the trace', any(x['kind'] == 'error' and x.get('where') == 'reading settings'
                                                                    and 'KeyError' in x['msg'] and x.get('trace') for x in recs))
t('an answer with ok:false is a problem', any(x['kind'] == 'error' and 'list download failed' in x.get('msg', '') for x in recs))
st = ctl('status')
t('status: latest problems listed, newest first', st['errors'] and any('list download failed' in e['msg'] for e in st['errors'])
  and st['recorded'] and st['size'] > 0, st.get('errors'))

r = run('crash')
crash = [x for x in records() if x.get('kind') == 'crash']
t('a crash: its traceback kept, exit marked, not repeated line by line',
  r.returncode != 0 and crash and 'ValueError: boom at the end' in crash[-1]['trace'] and
  [x for x in records() if x.get('kind') == 'end'][-1]['code'] == 'crash' and
  not any(x.get('kind') == 'say' and 'Traceback' in x.get('text', '') for x in records()), crash)

# ---- quiet polls
print('quiet polls')
n = len(records())
run('status')
t('a quick, fine poll (status) leaves nothing', len(records()) == n)
run('status', 'slow')
t('a slow poll is kept', len(records()) > n and [x for x in records() if x.get('kind') == 'end'][-1].get('cmd') == 'status')
n = len(records())
run('status', 'fail')
t('a poll that failed is kept', len(records()) > n)

n = len(records())
CHILD = """
import sys, threading, urllib.request, http.server
sys.path.insert(0, %r)
sys.argv = ['update.py', 'status']
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b'{"tag_name": "v9.9.9"}')
    def log_message(self, *a):
        pass
srv = http.server.HTTPServer(('127.0.0.1', 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
import devlog
devlog.watch('update')
urllib.request.urlopen('http://127.0.0.1:%%d/releases/latest' %% srv.server_port, timeout=5).read()
print('{"ok": true}')
""" % TOOLS
r = subprocess.run([sys.executable, '-c', CHILD], capture_output=True, text=True, env=dict(os.environ), timeout=30)
got = [x for x in records()[n:] if x.get('src') == 'update']
t('a quick update status that asked GitHub, and got an answer, is kept (with the request)',
  any(x.get('kind') == 'net' and x.get('status') == 200 for x in got) and any(x.get('kind') == 'end' for x in got), (r.stderr[-300:], got))
n = len(records())
run('status', 'warn')
t('a quick poll that printed a warning is kept (with the warning)', any(x.get('kind') == 'say' and 'keeping the old copy' in x.get('text', '')
                                                                        for x in records()[n:]))

# ---- every-minute jobs
n = len(records())
run('tick')
new = records()[n:]
t('a routine job (tick) that went fine keeps one line: its timing', [x['kind'] for x in new] == ['end'] and
  'functions' not in new[0] and new[0]['ms'] > 0, new)
n = len(records())
run('tick', 'fail')
new = records()[n:]
t('a routine job that failed keeps everything', 'start' in [x['kind'] for x in new] and 'error' in [x['kind'] for x in new], new)

n = len(records())
run('tick', 'badexec')
new = records()[n:]
t('a routine job whose command failed keeps everything (the command and its exit code)',
  any(x['kind'] == 'exec' and x['run'] == 'false' and x['rc'] == 1 for x in new) and 'start' in [x['kind'] for x in new], new)

n = len(records())
silent = os.path.join(DB, 'ping')
with open(silent, 'w') as f:
    f.write('#!/bin/sh\nexit 2\n')
os.chmod(silent, 0o755)
run('tick', 'noanswer', silent)
new = records()[n:]
t('a ping without an answer is no failed command: one line', [x['kind'] for x in new] == ['end'], new)

# ---- the real tools carry the hook
print('the UniSense tools')
for tool in ('shield.py', 'profiles.py', 'privacy.py', 'trafficmap.py', 'internet.py', 'update.py', 'ports.py', 'lists.py',
             'blockpage.py', 'dnsbl_quick.py', 'dnsclients.py', 'hostnames.py', 'querylog.py', 'accesspoints.py', 'wifi.py', 'wifilog.py', 'limits.py', 'activity.py', 'watch.py', 'linetest.py', 'lowping.py'):
    src = open(os.path.join(TOOLS, tool)).read()
    t('%s records itself when dev logs are on' % tool, "devlog.watch('%s'" % tool[:-3] in src)
n = len(records())
r = run('sample', tool='internet.py')
t('a real tool run (internet sample) is recorded under its name', any(x.get('src') == 'internet' and x.get('kind') == 'end'
                                                                       for x in records()[n:]), r.stderr[-300:])

# ---- masking
print('masking')
m = dl.scrub_text
t('mask: password=, token in a URL, user:password@', m('password=hunter22') == 'password=***' and
  m('https://x.io/a?key=ABCDEF123') == 'https://x.io/a?key=***' and m('https://bob:pw@x.io/') == 'https://***@x.io/')
t('mask: Authorization headers', m('Authorization: Bearer abcdef123456') == 'Authorization: ***', m('Authorization: Bearer abcdef123456'))
t('mask: "apikey": "…" in JSON', 'XYZ987654' not in m('{"apikey": "XYZ987654"}'))
t('mask: ntfy topics and e-mail addresses', m('https://ntfy.sh/my-topic-42') == 'https://ntfy.sh/***' and
  m('mail me@x.example.com') == 'mail ***@x.example.com')
t('mask: settings named like a secret lose their value (API keys, passwords, topics)',
  dl.scrub({'vtkey': 'abc', 'abuse_key': 'z', 'smtp_password': 'p', 'agh_pass': 'q', 'ntfy_topic': 'q', 'countries': 'CN', 'monkeys': 2}) ==
  {'vtkey': '***', 'abuse_key': '***', 'smtp_password': '***', 'agh_pass': '***', 'ntfy_topic': '***', 'countries': 'CN', 'monkeys': 2})
t('mask: long text is cut', len(m('x' * 10000)) <= dl.TEXT_MAX + 1)

# ---- browser events (written by the API) are part of the export
with open(dl.CLIENT, 'a') as f:
    f.write(json.dumps({'t': time.time(), 'src': 'browser', 'kind': 'client', 'type': 'api', 'url': '/api/unisense/shield/status',
                        'status': 500, 'ms': 2300, 'page': '/ui/unisense/shield', 'msg': 'from 192.168.1.42'}) + '\n')
    f.write(json.dumps({'t': time.time(), 'src': 'browser', 'kind': 'client', 'type': 'error', 'msg': 'x is undefined',
                        'where': 'shield.js:12:3', 'page': '/ui/unisense/shield'}) + '\n')
st = ctl('status')
t('status: the browser\'s errors are among the latest problems', any(e['src'] == 'browser' and 'x is undefined' in e['msg'] for e in st['errors'])
  and any(e['src'] == 'browser' and 'GET /api/unisense/shield/status → 500' in e['msg'] for e in st['errors']), st['errors'])
# device addresses in tool events
dl._on = None
dl._ctx.update(src='shield', cmd='update', quiet=False)
dl.event('say', text='device 192.168.1.42 (aa:bb:cc:dd:ee:ff, fe80::1:2:3:4) talked to 45.33.32.156; again 192.168.1.42')
dl.event('say', name='Kids tablet', text='x1firewall: Kids tablet blocked')
dl.flush(final=True)

# ---- names that are also ordinary words
a = dl.Anon('x1firewall')
recs = [{'kind': 'say', 'src': 'shield', 'cmd': 'update', 'name': 'Shield'}, {'name': 'Mac'}, {'name': 'LAN'},
        {'kind': 'say', 'src': 'shield', 'cmd': 'update', 'text': 'Shield blocked Mac at 192.168.1.5 (LAN). shield.py; /api/unisense/shield/status'},
        {'kind': 'client', 'src': 'browser', 'type': 'api', 'url': '/api/unisense/shield/status', 'page': '/ui/unisense/shield'},
        {'kind': 'end', 'src': 'shield', 'cmd': 'update', 'functions': [{'fn': 'shield.py:merge:323', 'own_ms': 5}]}]
a.learn(recs)
out = [a(r) for r in recs]
t('a device called "Shield", "Mac" or "LAN": its name is hidden, the log stays readable',
  out[3]['text'] == 'name-1 blocked name-2 at lan-ip-1 (name-3). shield.py; /api/unisense/shield/status' and
  out[3]['src'] == 'shield' and out[4]['url'] == '/api/unisense/shield/status' and out[4]['page'] == '/ui/unisense/shield' and
  out[5]['functions'][0]['fn'] == 'shield.py:merge:323', out)

# ---- setup scripts, heal.sh and the cron jobs (1.40)
print('setup scripts and heal.sh')
r = ctl('note', 'setup_privacy', '1', '1234', 'Unbound blocklists applied\nwarning: list 3 timed out', 'apply', 'dnsbl,filter')
recs = [x for x in records() if x.get('src') == 'setup_privacy']
end = [x for x in recs if x.get('kind') == 'end']
t('a setup script\'s run: its command, how long, its exit code and what it said',
  r.get('ok') and end and end[-1].get('cmd') == 'apply' and end[-1].get('ms') == 1234 and end[-1].get('code') == 1 and
  any(x.get('kind') == 'start' and x.get('args') == ['apply', 'dnsbl,filter'] for x in recs) and
  [x['text'] for x in recs if x.get('kind') == 'say'] == ['Unbound blocklists applied', 'warning: list 3 timed out'], recs)
PHP = shutil.which('php')
if PHP:
    inc = os.path.join(TOOLS, 'devlog.inc')
    demo = os.path.join(TMP, 'setup_demo.php')
    with open(demo, 'w') as f:
        f.write('<?php\nrequire_once(%r);\nunisense_devlog(\'setup_demo\');\necho "made 3 rules\\n";\n'
                'if (($argv[1] ?? \'\') === \'fail\') { unisense_exit(2); }\necho "done\\n";\n' % inc)
    env = dict(os.environ, UNISENSE_DEVLOG_PYTHON=sys.executable)
    p1 = subprocess.run([PHP, demo, 'sync'], capture_output=True, text=True, env=env, timeout=60)
    p2 = subprocess.run([PHP, demo, 'fail'], capture_output=True, text=True, env=env, timeout=60)
    recs = [x for x in records() if x.get('src') == 'setup_demo']
    ends = {x.get('cmd'): x for x in recs if x.get('kind') == 'end'}
    t('PHP setup scripts are recorded, their output and exit code unchanged',
      p1.stdout == 'made 3 rules\ndone\n' and p1.returncode == 0 and p2.stdout == 'made 3 rules\n' and p2.returncode == 2 and
      ends.get('sync', {}).get('code') == 0 and ends.get('fail', {}).get('code') == 2 and
      any(x.get('kind') == 'say' and x.get('text') == 'made 3 rules' for x in recs), (p1, p2, recs))
heal = subprocess.run(['sh', os.path.join(TOOLS, 'heal.sh')], capture_output=True, text=True, timeout=60,
                      env=dict(os.environ, UNISENSE_PREFIX=os.path.join(TMP, 'noroot'), UNISENSE_DEVLOG_PYTHON=sys.executable,
                               UNISENSE_DEVLOG_DIR=TOOLS))
t('heal.sh is recorded too (after updates and at boot)', heal.returncode == 0 and
  any(x.get('src') == 'heal' and x.get('kind') == 'end' for x in records()), (heal, [x for x in records() if x.get('src') == 'heal']))
tabs = os.path.join(TMP, 'tabs')
os.makedirs(tabs)
with open(os.path.join(tabs, 'nobody'), 'w') as f:
    f.write('# Origin/Description: UniSense/UniSense: device profiles, new devices and notifications (every minute)\n'
            "*/1\t*\t*\t*\t*\t/usr/local/sbin/configctl -d -- unisense profiles tick\n"
            '# Origin/Description: cron/Firmware update check\n0\t1\t*\t*\t*\t/usr/local/sbin/configctl -d -- firmware poll\n')
with open(os.path.join(tabs, 'root'), 'w') as f:
    f.write('*/5\t*\t*\t*\t*\t(/usr/local/sbin/configctl -d syslog archive) > /dev/null\n')
os.environ['UNISENSE_CRON_TABS'] = tabs

# ---- export
print('export')
os.makedirs(os.path.join(dl.DB_DIR, 'accesspoints'), exist_ok=True)
with open(os.path.join(dl.DB_DIR, 'accesspoints', 'state.json'), 'w') as f:
    json.dump({'t': 1, 'aps': {'uuid-of-it': {'ident': 'x', 'sid': 'SESSION77', 'ok_at': int(time.time()) - 60, 'error': 'no answer (timed out)',
                                              'sta': [['aa:bb:cc:dd:ee:ff', 'My Wi-Fi Name', '5', 36, None, 1, 1, 0]],
                                              'info': {'model': 'GL-MT6000', 'os': 'OpenWrt 25.12.4', 'uniwrt': '2.1.1', 'macs': ['aa:bb:cc:dd:ee:ff'], 'host': 'my-ap-host',
                                                       'radios': [{'dev': 'phy0-ap0', 'ssid': 'My Wi-Fi Name', 'band': '5', 'channel': 36, 'busy': 3, 'up': True, 'clients': 1}]}}}}, f)
ex1 = ctl('export', '1')
t('export: made, named by date and time', ex1.get('ok') and ex1['name'].startswith('unisense-devlog-') and
  ex1['name'].endswith('.tar.gz') and ex1['events'] > 10, ex1)
path = os.path.join(dl.EXPORTS, ex1['name'])
with tarfile.open(path) as tar:
    names = sorted(m.name for m in tar.getmembers())
    files = {m.name.split('/')[-1]: tar.extractfile(m).read().decode() for m in tar.getmembers()}
t('export: README, summary, snapshot and the log', names == ['unisense-devlog/README.txt', 'unisense-devlog/devlog.jsonl',
                                                              'unisense-devlog/snapshot.json', 'unisense-devlog/summary.txt'], names)
blob = '\n'.join(files.values())
t('anonymised: no device addresses, MACs or names left', all(s not in blob for s in ('192.168.1.42', 'aa:bb:cc:dd:ee:ff',
                                                                                     'fe80::1:2:3:4', '45.33.32.156', 'Kids tablet', 'x1firewall')), [s for s in ('192.168.1.42', 'aa:bb:cc:dd:ee:ff', 'fe80::1:2:3:4', '45.33.32.156', 'Kids tablet', 'x1firewall') if s in blob])
line = [json.loads(x) for x in files['devlog.jsonl'].splitlines() if 'talked to' in x][0]['text']
import re as _re
tok = _re.search(r'device (lan-ip-\d+)', line)
t('anonymised: the same device gets the same token, LAN and Internet told apart', tok and line.count(tok.group(1) + ' ') + line.count(tok.group(1) + '\n') + int(line.endswith(tok.group(1))) == 2 and
  'mac-1' in line and 'pub-ip-' in line and 'lan-ip-' in line, line)
t('anonymised: the firewall\'s own name is "firewall"', 'firewall: name-' in files['devlog.jsonl'], files['devlog.jsonl'][-400:])
snap = json.loads(files['snapshot.json'])
t('snapshot: versions, settings without secrets, files', snap['unisense'] == '9.9.9' and 'python' in snap and
  snap['settings']['shield']['countries'] == 'CN' and snap['settings']['profiles']['ntfy_topic'] == '***' and
  snap['settings']['shield']['vtkey'] == '***' and
  'SECRETKEY123' not in blob and 'my-private-topic' not in blob and 'me@example.com' not in blob and
  isinstance(snap['unisense_files'], list) and 'hostname' not in snap, snap.get('settings'))
t('snapshot: UniSense\'s cron jobs, from the cron model\'s crontab', snap.get('cron') ==
  ['*/1 * * * * /usr/local/sbin/configctl -d -- unisense profiles tick'], snap.get('cron'))
aps = snap.get('access_points') or [{}]
t('snapshot: how each access point does, without its name, networks, session or devices', len(aps) == 1 and aps[0].get('error') == 'no answer (timed out)' and
  aps[0].get('model') == 'GL-MT6000' and aps[0].get('without_signal') == 1 and aps[0].get('radios') == [['5', 36, 3, True, 1]] and
  not [x for x in ('My Wi-Fi Name', 'my-ap-host', 'SESSION77', 'uuid-of-it') if x in blob], aps)
leaks = [x for x in ('family-alerts-77', 'tk_abcdef', 'pw-smtp', 'mahabub', 'fw@example.net', 'me@example.net', 'admin-x',
                     'pw-agh', 'testing-blocked-website', 'my-bank.example', 'ca-ref-123') if x in blob]
t('anonymised export: no notification address, SMTP or AdGuard sign-in, CA, or your own sites', not leaks and
  snap['settings']['profiles']['ntfy_url'] == 'https://push.example.net/…' and snap['settings']['privacy']['block'] == '(2 entries)'
  and snap['settings']['privacy']['allow'] == '(1 entry)', (leaks, snap['settings'].get('privacy'), snap['settings'].get('profiles')))
A = dl.Anon('')
M = 'aa:bb:cc:dd:ee:0f'
got = [A({'layout': M + ':386:-305,' + M + ':-20:0'})['layout'], A({'text': M + ': timed out'})['text'], A({'x': 'dev:' + M + '|shop.example'})['x'],
       A({'text': 'fd00:1:2:3::9: refused'})['text'], A({'x': 'ip:fd00:1:2:3::9'})['x'], A({M: 1}), A({'text': 'at 10:20:30, shield.py:fetch_text:569'})['text']]
t('anonymised: also beside a colon (positions on the map, "dev:", "ip:", an error text) and as a key',
  got == ['mac-1:386:-305,mac-1:-20:0', 'mac-1: timed out', 'dev:mac-1|shop.example', 'lan-ip-1: refused', 'ip:lan-ip-1', {'mac-1': 1}, 'at 10:20:30, shield.py:fetch_text:569'], got)
t('anonymised: sites allowed for one device are counted, not named', A({'allow_for': 'dev:' + M + '|shop.example,prof:x|b.example'})['allow_for'] == '(2 entries)')
S = dl.Summary()
for r in ({'t': 1000, 'src': 'devlog', 'kind': 'start', 'hours': 1, 'unisense': '1.0.0'}, {'t': 1500, 'src': 'update', 'cmd': 'apply', 'kind': 'exec', 'rc': 0, 'run': '/bin/sh /tmp/x.sh install --version 1.1.0 --no-activate --yes'},
          {'t': 1600, 'src': 'update', 'cmd': 'apply', 'kind': 'exec', 'rc': 1, 'run': '/bin/sh /tmp/x.sh install --version 1.2.0 --no-activate --yes'},
          {'t': 9000, 'src': 'devlog', 'kind': 'stop', 'reason': 'time up', 'hours': 1}):
    S.add(r)
txt = S.text()
t('summary: an update made while recording is named', 'UniSense 1.1.0' in txt and 'earlier: 1.0.0' in txt and '1.2.0' not in txt, txt[:400])
t('summary: a recording that ran out ends when it ran out, not when that was noticed', '→ ' + dl._when(4600) in txt and '1.0 h' in txt, txt[:200])
t('anonymised: a site cleared from the DNS cache is a token too', dl.Anon('')({'run': 'privacy.py apply dnsbl,quick,flush:www.example.org'})['run']
  == 'privacy.py apply dnsbl,quick,flush:site-1')
t('export: the browser\'s events are in it', '"type":"api"' in files['devlog.jsonl'] and 'x is undefined' in files['devlog.jsonl'])
t('summary: problems first, then timings', files['summary.txt'].index('== Problems') < files['summary.txt'].index('== Tool runs') and
  'list download failed' in files['summary.txt'] and 'ValueError: boom at the end' in files['summary.txt'] and
  'Where the time goes' in files['summary.txt'] and 'Browser' in files['summary.txt'], files['summary.txt'][:800])
time.sleep(1.1)
ex0 = ctl('export', '0')
with tarfile.open(os.path.join(dl.EXPORTS, ex0['name'])) as tar:
    plain = '\n'.join(tar.extractfile(m).read().decode() for m in tar.getmembers())
t('not anonymised: addresses and your sites kept, secrets still masked', '192.168.1.42' in plain and 'SECRETKEY123' not in plain and
  'hunter22' not in plain and 'my-private-topic' not in plain and 'family-alerts-77' not in plain and 'pw-smtp' not in plain and
  'pw-agh' not in plain and 'mahabub' not in plain and 'my-bank.example' in plain)
for _ in range(3):
    time.sleep(1.05)
    ctl('export', '1')
st = ctl('status')
t('exports: the last 3 are kept', len(st['exports']) == 3 and ex1['name'] not in [e['name'] for e in st['exports']], st['exports'])
# two recordings in one export (a short test, then the real one after an update), like Mahabub's 2026-12-21 export
sm = dl.Summary()
T0 = 1797600000
for r in [
    {'t': T0, 'src': 'devlog', 'cmd': 'start', 'kind': 'start', 'unisense': '1.33.1', 'opnsense': '26.7.11', 'python': '3.13', 'system': 'FreeBSD'},
    {'t': T0 + 60, 'src': 'devlog', 'cmd': 'stop', 'kind': 'stop'},
    {'t': T0 + 72000, 'src': 'devlog', 'cmd': 'start', 'kind': 'start', 'unisense': '1.37.0', 'opnsense': '26.7.11p3', 'python': '3.13', 'system': 'FreeBSD'},
    {'t': T0 + 72100, 'src': 'browser', 'kind': 'client', 'type': 'api', 'url': '/api/x/top', 'status': 0, 'ms': 4200, 'page': '/ui/a'},
    {'t': T0 + 72110, 'src': 'browser', 'kind': 'client', 'type': 'api', 'url': '/api/x/top', 'status': 500, 'ms': 30, 'page': '/ui/a'},
    {'t': T0 + 72000 + 79200, 'src': 'devlog', 'cmd': 'stop', 'kind': 'stop'}]:
    sm.add(r)
txt = sm.text()
sm2 = dl.Summary()      # a recording that ran out (no stop event), then another one a day later
for r in [{'t': T0, 'src': 'devlog', 'cmd': 'start', 'kind': 'start', 'unisense': '1.38.0', 'hours': 1},
          {'t': T0 + 86400, 'src': 'devlog', 'cmd': 'start', 'kind': 'start', 'unisense': '1.38.0', 'hours': 6},
          {'t': T0 + 86400 + 1800, 'src': 'devlog', 'cmd': 'stop', 'kind': 'stop'}]:
    sm2.add(r)
t('summary: a recording that ran out counts its hours, not the gap to the next one',
  '1.5 h recorded in 2 recordings' in sm2.text().splitlines()[1], sm2.text().splitlines()[1])
t('summary: the version now running, and the earlier one named', 'UniSense 1.37.0' in txt and 'OPNsense 26.7.11p3' in txt and
  '1.33.1' in txt.split('Versions:')[1].splitlines()[0] and txt.index('1.37.0') < txt.index('1.33.1'), txt[:400])
t('summary: the time actually recorded (2 recordings, 22.0 h), not the span between them',
  '22.0 h recorded in 2 recordings' in txt.splitlines()[1], txt.splitlines()[1])
api = [l for l in txt.splitlines() if '/api/x/top' in l][0]
t('summary: a request with no answer (the page was left) is counted apart from a failed one',
  '1 failed' in api and '1 no answer' in api, api)
t('summary from an exported file (for whoever reads it)', 'UniSense dev log summary' in
  subprocess.run([sys.executable, os.path.join(TOOLS, 'devlog.py'), 'summary', os.path.join(dl.EXPORTS, st['exports'][0]['name'])],
                 capture_output=True, text=True).stdout)

# ---- the page's export: in the background, then fetched in pieces
print('background export')
r = ctl('export_start', '1')
t('export for the page starts in the background at once', r.get('ok') and r.get('started') and r['job'].get('running'), r)
again = ctl('export_start', '1')
t('…a second press while it runs starts nothing new', again.get('ok') and again.get('busy') and not again.get('started'), again)
for _ in range(120):
    job = ctl('status')['job']
    if not job.get('running'):
        break
    time.sleep(0.25)
t('…and finishes: ok, its name, 100 %', job.get('ok') and job.get('pct') == 100 and dl.EXPORT_NAME.match(job.get('name') or ''), job)
import base64
dl.FETCH_CHUNK = 1000
parts, off = [], 0
while True:
    f = dl.fetch(job['name'], off)
    parts.append(base64.b64decode(f['data']))
    off = f['next']
    if off >= f['size']:
        break
whole = open(os.path.join(dl.EXPORTS, job['name']), 'rb').read()
t('fetched in pieces, the bytes are the same', len(parts) > 1 and b''.join(parts) == whole, (len(parts), len(whole)))
t('fetch: a wrong name or offset is refused', not dl.fetch('../x', 0)['ok'] and not dl.fetch(job['name'], 'x')['ok'])
dl.FETCH_CHUNK = 4 * dl.MB
dl._job(running=True, pid=os.getpid(), started=int(time.time()), pct=10, anon=True)
c = dl.clear()
t('clear waits while an export is being prepared', c['ok'] is False and 'being prepared' in c['error'] and os.path.exists(dl.LOG))
dl._job(running=False, ok=True, pct=100)

# ---- space
print('space')
t('size: only 20, 100, 500, 2000 MB or no limit', ctl('size', '7').get('ok') is False and ctl('size', 'x').get('ok') is False)
st = ctl('size', '0')
t('size: no limit is a choice (the free-space guard still applies)', st['size_mb'] == 0 and st['cap'] == 0, st)
st = ctl('size', '20')
t('size: 20 MB', st['size_mb'] == 20 and st['cap'] == 20 * 1024 * 1024, st)
t('parts: a fifth for the browser (4 to 64 MB), the log in parts of up to 64 MB',
  dl.client_max(dl.cap_bytes(20)) == 4 * dl.MB and dl.seg_bytes(dl.cap_bytes(20)) == 8 * dl.MB and
  dl.client_max(0) == 64 * dl.MB and dl.seg_bytes(0) == 64 * dl.MB and dl.seg_bytes(dl.cap_bytes(2000)) == 64 * dl.MB)
# small parts to see the rotation: 20 MB chosen, parts of 20 kB, the server's share 40 kB
real_seg, real_cmax = dl.seg_bytes, dl.client_max
dl.seg_bytes = lambda cap: 20000
dl.client_max = lambda cap: cap - 40000
dl._on = None
for i in range(1500):
    dl.event('say', text='line %d %s' % (i, 'y' * 100))
    if i % 50 == 0:
        dl.flush(final=True)
dl.flush(final=True)
segs = dl.segments()
total = sum(dl._size(p) for p in dl.log_files())
alltext = ''.join(open(p).read() for p in dl.log_files())
t('the log moves into numbered parts; the oldest parts go first once over the size chosen',
  len(segs) >= 1 and total <= 40000 + 20000 + 15000 and 'line 1499 ' in alltext and 'line 0 ' not in alltext, (segs, total))
t('an export reads every part in order', [x['text'].split()[1] for x in records() if x.get('kind') == 'say' and
                                           x.get('text', '').startswith('line ')][-1] == '1499')
# the disk nearly full: the oldest parts go; with nothing left to drop, recording stops and says why
old_free = dl.FREE_MIN
dl.FREE_MIN = 10 ** 18
dl.event('say', text='after the disk filled')
dl.flush(final=True)
dl.FREE_MIN = old_free
t('disk nearly full: old parts dropped, recording stops with the reason', dl.segments() == [] and not os.path.exists(dl.FLAG) and
  records()[-1].get('reason') == 'disk nearly full', records()[-2:])
dl.seg_bytes, dl.client_max = real_seg, real_cmax
dl._on = None
ctl('size', '100')

# ---- time up, stop, clear
print('time up, stop, clear')
with open(dl.FLAG, 'w') as f:
    json.dump({'until': time.time() - 1, 'started': time.time() - 3601, 'hours': 1}, f)
n = len(records())
st = ctl('status')
t('time up: off by itself, noted once', st['on'] is False and not os.path.exists(dl.FLAG) and
  [x.get('reason') for x in records()[n:]] == ['time up'], records()[n:])
dl._on = None
n = len(records())
run('run')
t('after the time is up the tools stop recording', len(records()) == n)
ctl('start', '1')
st = ctl('stop')
t('stop: off now', st['on'] is False and records()[-1].get('reason') == 'stopped by hand')
st = ctl('clear')
t('clear: logs and exports gone', st['size'] == 0 and st['exports'] == [] and not os.path.exists(dl.LOG) and
  not os.path.exists(dl.EXPORTS) and not os.path.exists(dl.ERRORS))
t('configd answers are JSON with ok', all(isinstance(ctl(c), dict) for c in ('status', 'stop', 'clear')))

# ---- the Wi-Fi page: its passwords and network names
print('Wi-Fi settings and passwords')
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fakeap import FakeAP, net, radio                                    # noqa: E402
PSK, NEW, SSID = 'planted ' + os.urandom(5).hex(), 'fresh ' + os.urandom(5).hex(), 'My Secret Net ' + os.urandom(3).hex()
box = FakeAP('Loft', [radio('radio0', '2.4', 6)], [net('default_radio0', 'radio0', SSID, key=PSK)], [['aa:bb:cc:00:00:01', SSID, '2.4', -50, 1, 1]])
uid = '11111111-2222-3333-4444-555555555555'
os.environ.update(UNISENSE_AP_DIR=os.path.join(DB, 'accesspoints'), UNISENSE_CONFIG_XML=os.path.join(TMP, 'wifi.xml'), UNISENSE_PROFILES_DIR=os.path.join(TMP, 'wp'))
with open(os.environ['UNISENSE_CONFIG_XML'], 'w') as f:
    f.write('<opnsense><OPNsense><unisense><accesspoints><aps>%s</aps></accesspoints></unisense></OPNsense></opnsense>' % box.xml(uid))
ctl('start', '1')
n = len(records())
rev = json.loads(run('get', tool='wifi.py').stdout)['aps'][uid]['rev']
ask = '/tmp/unisense-wifi-' + os.urandom(10).hex()[:19]
with os.fdopen(os.open(ask, os.O_WRONLY | os.O_CREAT, 0o600), 'w') as f:
    json.dump({'aps': {uid: {'rev': rev, 'ops': [{'op': 'net', 'id': 'default_radio0', 'key': NEW, 'ssid': SSID + ' 2'}]}}}, f)
run('apply', ask, tool='wifi.py')
for _ in range(60):
    if json.loads(run('check', tool='wifi.py').stdout)['job']['done']:
        break
    time.sleep(0.5)
time.sleep(1.5)
key = json.loads(run('key', uid, 'default_radio0', tool='wifi.py').stdout)
bad = json.loads(run('key', uid, 'nope', tool='wifi.py').stdout)
run('tick', tool='accesspoints.py')
# a guest network, its times, and why a device is slow
GUEST, GKEY = 'Visitors of ' + os.urandom(4).hex(), 'come in ' + os.urandom(5).hex()


def put(ops, **more):
    path = '/tmp/unisense-wifi-' + os.urandom(10).hex()[:19]
    rev = json.loads(run('get', tool='wifi.py').stdout)['aps'][uid]['rev']
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600), 'w') as f:
        json.dump({'aps': {uid: dict({'rev': rev, 'ops': ops}, **more)}}, f)
    run('apply', path, tool='wifi.py')
    settle()


def settle():
    for _ in range(80):
        if json.loads(run('check', tool='wifi.py').stdout)['job']['done']:
            break
        time.sleep(0.5)
    time.sleep(1.5)


put([{'op': 'add', 'guest': True, 'radio': 'radio0', 'ssid': GUEST, 'security': 'mixed', 'key': GKEY}], rate=10)
made = [x['on'] for x in box.nets if x['ssid'] == GUEST]
with open(os.environ['UNISENSE_CONFIG_XML'], 'w') as f:
    f.write('<opnsense><OPNsense><unisense><accesspoints><aps>%s</aps><times><time><ssid>%s</ssid><until>%d</until></time></times></accesspoints></unisense></OPNsense></opnsense>' % (box.xml(uid), GUEST, time.time() - 5))
for _ in range(2):
    run('tick', tool='accesspoints.py')
    time.sleep(1)
    settle()
ended = [x['on'] for x in box.nets if x['ssid'] == GUEST]
run('why', 'aa:bb:cc:00:00:01', tool='wifi.py')
got = json.loads(run('tool', uid, 'log', tool='wifi.py').stdout)
box.dead = True
run('tick', tool='accesspoints.py')
run('get', tool='wifi.py')
box.dead = False
said = json.dumps(records()[n:], ensure_ascii=False)
t('(the change went through while recording, and the runs are in the log)', key == {'ok': True, 'key': NEW} and bad['ok'] is False and '"wifi"' in said and 'apply' in said, (key, said[-300:]))
t('no Wi-Fi password, network name or key in the dev logs', not [x for x in (PSK, NEW, SSID, box.key) if x in said], [x for x in (PSK, NEW, SSID, box.key) if x in said])
t('(a guest network was made, and its time ended, while recording)', made == [True] and ended == [False], (made, ended))
t('how each Wi-Fi change ended is there, from the page and by its times', '"msg": "from the page: kept"' in said and '"msg": "by its times: kept"' in said, [x for x in said.splitlines() if '"note"' in x][:4])
text = dl.summarize([{'t': 1000, 'src': 'wifi', 'cmd': 'job', 'kind': 'note', 'msg': 'from the page: undone (gone)'},
                     {'t': 1001, 'src': 'browser', 'kind': 'client', 'type': 'api', 'url': '/api/x', 'status': 200, 'ms': 7767382},
                     {'t': 1002, 'src': 'browser', 'kind': 'client', 'type': 'api', 'url': '/api/y', 'status': 200, 'ms': 2100}])
t('the summary lists them; hours of a sleeping computer are not a slow call', 'from the page: undone (gone)' in text and '/api/x' not in text and '/api/y' in text and '1 more were open while the computer slept' in text, text)
t('nor a line of the access point\'s own log', len(got.get('lines') or []) == 10 and 'authenticated' not in said and '"tool"' in said, (got, said[-200:]))
t('nothing of the guest network or its password either', not [x for x in (GUEST, GKEY) if x in said], [x for x in (GUEST, GKEY) if x in said])
stat = os.path.join(os.path.dirname(os.environ['UNISENSE_CONFIG_XML']), 'sockstat')
with open(stat, 'w') as f:
    f.write('#!/bin/sh\necho "root lighttpd 71 6 tcp4 127.0.0.1:443 *:*"\necho "www python3.13 72 3 tcp4 198.18.0.80:80 *:*"\n')
os.chmod(stat, 0o755)
os.environ['UNISENSE_SOCKSTAT'] = stat
dl.CONFIG, was = os.path.join(os.path.dirname(stat), 'webgui.xml'), dl.CONFIG
with open(was) as f:
    text = f.read()
with open(dl.CONFIG, 'w') as f:
    f.write(text.replace('</opnsense>', '<system><webgui><protocol>https</protocol><interfaces>lan</interfaces></webgui></system></opnsense>'))
snap = dl.snapshot()
dl.CONFIG = was
t('the snapshot says who listens where, how the web GUI is set, and how the block page is', snap['listeners'] == ['lighttpd 127.0.0.1:443', 'python3.13 198.18.0.80:80'] and
  snap['webgui'] == {'protocol': 'https', 'port': '', 'interfaces': 'lan', 'disablehttpredirect': ''} and snap['block_page'] and snap['block_page']['ok'] is True, (snap['listeners'], snap.get('webgui'), snap['block_page']))
snap = json.dumps(snap, ensure_ascii=False)
t('nor in the snapshot, guests included', not [x for x in (GUEST, GKEY) if x in snap] and not [x for x in (PSK, NEW, SSID, box.key) if x in snap])
ctl('stop')

# ---- cost when on: one run's extra time stays small
print('cost')
ctl('start', '1')
t0 = time.perf_counter()
run('status')
on_ms = (time.perf_counter() - t0) * 1000
ctl('stop')
t0 = time.perf_counter()
run('status')
off_ms = (time.perf_counter() - t0) * 1000
t('recording adds little to a quick run', on_ms - off_ms < 150, '%.0f ms on, %.0f ms off' % (on_ms, off_ms))

shutil.rmtree(TMP, ignore_errors=True)
print('libraries for going online: loaded only then, and still recorded')
SCRIPTS = os.path.dirname(os.path.abspath(devlog.__file__)) if 'devlog' in globals() and hasattr(devlog, '__file__') else str(ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense')
for name in ('trafficmap', 'shield', 'profiles', 'privacy', 'accesspoints', 'limits', 'internet'):
    r = subprocess.run([sys.executable, '-B', '-c', "import sys; sys.path.insert(0, %r); import %s; print(sorted({'urllib.request', 'http.client', 'smtplib'} & set(sys.modules)))" % (SCRIPTS, name)],
                       capture_output=True, text=True)
    t('%s starts without them' % name, r.stdout.strip() == '[]', r.stdout + r.stderr[-300:])
r = subprocess.run([sys.executable, '-B', '-c', """
import sys
sys.path.insert(0, %r)
import devlog
got = []
devlog.event = lambda k, **a: got.append(k)
devlog._hook_later()
assert 'urllib.request' not in sys.modules
import urllib.request, smtplib
try:
    urllib.request.urlopen('http://127.0.0.1:9/x', timeout=1)
except OSError:
    pass
print(got, getattr(smtplib.SMTP.send_message, '_unisense_devlog', False))
""" % SCRIPTS], capture_output=True, text=True)
t('a tool that loads them later is recorded all the same', r.stdout.strip() == "['net-error'] True", r.stdout + r.stderr[-300:])

print(f'\n{PASS} passed, {FAIL} failed')
sys.exit(1 if FAIL else 0)
