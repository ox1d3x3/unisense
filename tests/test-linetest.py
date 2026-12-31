#!/usr/bin/env python3
"""The line test (scripts/unisense/linetest.py) and the low-ping mode's tool (lowping.py), with a slow server of our own, a made-up
route, counters, dummynet and configd. The real ones: tests/freebsd/lowping.sh. Pinging needs root; without it those checks are left out.

    sudo python3 tests/test-linetest.py
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.dont_write_bytecode = True
T = tempfile.mkdtemp()
LIB = Path(__file__).resolve().parents[1] / 'misc/theme-unisense/src/opnsense/scripts/unisense'
MODE = {'answer': 200}
GOT = {'down': 0, 'up': 0, 'headers': set()}


class Server(BaseHTTPRequestHandler):
    """about 40 Mbit/s for each connection"""
    protocol_version = 'HTTP/1.1'

    def log_message(self, *a):
        pass

    def handle(self):
        try:
            super().handle()
        except OSError:
            pass

    def do_GET(self):
        GOT['headers'] |= {k.lower() for k in self.headers}
        if MODE['answer'] != 200:
            self.send_response(MODE['answer'])
            self.send_header('Content-Length', '0')
            return self.end_headers()
        left = int(self.path.split('=')[1])
        self.send_response(200)
        self.send_header('Content-Length', str(left))
        self.end_headers()
        while left > 0:
            self.wfile.write(b'\0' * min(left, 50000))
            GOT['down'] += 50000
            left -= 50000
            time.sleep(0.01)

    def do_POST(self):
        GOT['headers'] |= {k.lower() for k in self.headers}
        left = int(self.headers['Content-Length'])
        while left > 0:
            n = len(self.rfile.read(min(left, 50000)))
            if not n:
                return
            GOT['up'] += n
            left -= n
            time.sleep(0.02)
        self.send_response(200)
        self.send_header('Content-Length', '0')
        self.end_headers()


srv = ThreadingHTTPServer(('127.0.0.1', 0), Server)
srv.daemon_threads = True
threading.Thread(target=srv.serve_forever, daemon=True).start()
port = srv.server_address[1]
for name, text in {'configctl': '#!/bin/sh\necho "$*" >> $FAKE/calls\n[ "$1 $2" = "shaper reload" ] && [ ! -e $FAKE/broken ] && : > $FAKE/loaded\nexit 0\n',
                   'dnctl': '#!/bin/sh\n[ -e $FAKE/loaded ] && printf "q10001  50 sl. 0 flows (1 buckets) sched 10001 weight 100\\nq10002  50 sl. 0 flows (1 buckets) sched 10002 weight 100\\n"\nexit 0\n',
                   'ipfw': '#!/bin/sh\necho "60001 0 0 queue 10001 ip from any to any in via igc0"\necho "60002 0 0 queue 10002 ip from any to any out via igc0"\n',
                   'route': '#!/bin/sh\nprintf "    gateway: 127.0.0.1\\n  interface: igc0\\n"\n'}.items():
    with open('%s/%s' % (T, name), 'w') as f:
        f.write(text)
    os.chmod('%s/%s' % (T, name), 0o755)
os.environ.update(UNISENSE_DB_DIR=T, UNISENSE_DB=T, UNISENSE_CONFIG=T + '/config.xml', UNISENSE_CONFIG_XML=T + '/config.xml', UNISENSE_LINETEST_SERVER='http://127.0.0.1:%d' % port, UNISENSE_LINETEST_SECS='2.4',
                  UNISENSE_LINETEST_PING='127.0.0.1', UNISENSE_LINETEST_REGION='127.0.0.1:%d' % port, UNISENSE_CONFIGCTL=T + '/configctl', UNISENSE_DNCTL=T + '/dnctl', UNISENSE_IPFW=T + '/ipfw', UNISENSE_ROUTE=T + '/route', FAKE=T)
sys.path.insert(0, str(LIB))
import internet                                                          # noqa: E402
import linetest as lt                                                    # noqa: E402
import lowping as lp                                                     # noqa: E402

PASS = FAIL = 0


def t(name, cond, detail=''):
    global PASS, FAIL
    PASS, FAIL = PASS + bool(cond), FAIL + (not cond)
    print('  ok  ' if cond else '  FAIL', name, '' if cond else str(detail)[:900])


def config(low='', shaper=True):
    q = ''.join('<queue uuid="%s"><number>%d</number><enabled>1</enabled><description>%s</description></queue>' % x for x in
                (('m', 10009, 'my own'), ('a', 10001, 'UniSense low ping (download)'), ('b', 10002, 'UniSense low ping (upload)'))) if shaper else ''
    with open(T + '/config.xml', 'w') as f:
        f.write('<opnsense><interfaces><wan><if>igc0</if><descr>WAN</descr></wan></interfaces><OPNsense><TrafficShaper><queues>%s</queues></TrafficShaper><unisense>%s</unisense></OPNsense></opnsense>' % (q, low))


ON = '<lowping><on>1</on><down>48000</down><up>17000</up><since>1700000000</since></lowping>'
config()
print('what is made of the pings')
P = {i: [float(i), 10.0 + i % 2] for i in range(20)}
j = lt.judge(P)
t('a steady line', j == {'n': 20, 'loss': 0.0, 'ms': 10.5, 'p90': 11.0, 'max': 11.0, 'jitter': 1.0}, j)
P[3][1] = P[4][1] = None
t('two of twenty lost', lt.judge(P)['loss'] == 10.0, lt.judge(P))
t('only those after the line was full count', lt.judge(P, 10.0)['n'] == 10 and lt.judge(P, 10.0)['loss'] == 0)
t('none came back: no number is made up', lt.judge({1: [1.0, None]}) == {'n': 1, 'loss': 100.0, 'ms': None, 'p90': None, 'max': None, 'jitter': None})
t('the checksum of a real ping (RFC 1071)', lt.checksum(bytes.fromhex('0800000000010001')) == 0xf7fd and lt.checksum(b'\x01\x02\x03') == 0xfbfd)

print('nothing yet')
t('no test, nothing runs', {k: lt.cmd_status()[k] for k in ('running', 'run', 'tests')} == {'running': False, 'run': None, 'tests': []})
for junk in ('[1, {"t": "x"}, null]', '{"a": 1}', 'nonsense', '[{"t": 5, "quiet": {}, "down": {}, "up": 3}]'):
    os.makedirs(lt.DIR, exist_ok=True)
    Path(lt.TESTS).write_text(junk)
    Path(lt.RUN).write_text(junk)
    s = lt.cmd_status()
    t('a damaged file does no harm: %s' % junk[:18], s['ok'] and s['tests'] == [] and not s['running'], s)
os.unlink(lt.TESTS)
os.unlink(lt.RUN)

root = True
try:
    socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP).close()
except PermissionError:
    root = False
    print('  (not root: the checks with real pings are left out)')
if root:
    print('a whole test')
    BASE = time.monotonic()
    internet.counters = lambda dev: (GOT['down'] + int((time.monotonic() - BASE) * 25000), GOT['up'] + int((time.monotonic() - BASE) * 12500))
    config(ON)
    lt.cmd_job()
    d = lt.cmd_status()
    r = d['tests'][0] if d['tests'] else {}
    t('it is kept, and over', len(d['tests']) == 1 and d['run'] == {'t': r['t'], 'over': True, 'error': ''} and not d['running'], d)
    t('download and upload, from the interface\'s counters', 60e6 < r['down']['bits'] < 260e6 and 20e6 < r['up']['bits'] < 130e6 and r['down']['bytes'] > 5e6 and r['up']['bytes'] > 1e6, {k: r[k] for k in ('down', 'up')})
    t('pings on a quiet line and on a full one', r['quiet']['n'] >= 15 and r['quiet']['loss'] == 0 and r['quiet']['ms'] < 5 and r['down']['n'] >= 10 and r['down']['ms'] is not None, r['quiet'])
    t('others on the line are noticed', 120000 < r['others'][0] < 300000 and 50000 < r['others'][1] < 160000, r['others'])
    t('at most six regions, the nearest first', len(r['regions']) == 6 and r['regions'] == sorted(r['regions'], key=lambda x: x[1]), r['regions'])
    t('with the low-ping mode as it was', r['mode'] == [48000, 17000], r['mode'])
    t('a line for the picture: quiet, download, upload', [x[0] for x in r['line']] == sorted((x[0] for x in r['line']), key='qdu'.index) and {x[0] for x in r['line']} == set('qdu') and all(len(x) == 5 for x in r['line']), r['line'][:3])
    t('nothing about this network is sent', GOT['headers'] <= {'host', 'accept-encoding', 'user-agent', 'content-type', 'content-length'}, GOT['headers'])

    print('started, stopped, broken')
    n = subprocess.run([sys.executable, str(LIB / 'linetest.py'), 'start'], capture_output=True, text=True).stdout
    # its own process has the made-up route, but Linux has no netstat -ibn: the counters stay empty
    a = lt.cmd_status()
    t('started in the background', json.loads(n) == {'ok': True} and a['running'], [n, a])
    t('a second start joins the first', lt.cmd_start() == {'ok': True, 'already': True})
    lt.cmd_stop()
    for _ in range(60):
        if not lt.running():
            break
        time.sleep(0.1)
    a = lt.cmd_status()
    t('stopped: over at once, nothing kept', not a['running'] and a['run']['error'] == 'stopped' and len(a['tests']) == 1, a)
    MODE['answer'] = 429
    up, Server.do_POST = Server.do_POST, lambda self: self.send_error(429)
    lt.cmd_job()
    a = lt.cmd_status()
    t('the server says no: that is said, and no numbers are made up', a['run']['error'] == 'no-server' and len(a['tests']) == 1, a['run'])
    MODE['answer'], Server.do_POST = 200, up
    Path(lt.RUN).write_text(json.dumps({'t': 5, 'step': 'download'}))
    t('cut off by a restart: it does not run for ever', lt.cmd_status()['run'] == {'t': 5, 'over': True, 'error': 'failed'})
    one = lt.tests()[0]
    Path(lt.TESTS).write_text(json.dumps([dict(one, t=i) for i in range(1, 60)]))
    lt.cmd_job()
    k = lt.tests()
    t('forty are kept, the picture of the newest only', len(k) == lt.KEEP and sum('line' in x for x in k) == 6 and k[-1]['t'] > 1e9, [len(k), sum('line' in x for x in k)])
    internet.default_route = lambda: ('', '')
    lt.cmd_job()
    t('no way to the Internet', lt.cmd_status()['run']['error'] == 'no-internet')

print('the low-ping mode')
calls = lambda: Path(T + '/calls').read_text().splitlines() if os.path.exists(T + '/calls') else []
clean = lambda: [os.path.exists(T + '/' + x) and os.unlink(T + '/' + x) for x in ('calls', 'loaded', 'broken')]
answer = [True]
lp.answers = lambda: answer.pop(0) if len(answer) > 1 else answer[0]
clean()
config(ON)
t('its own two queues, not somebody else\'s', lp.settings(lp.sh.config_root())['numbers'] == [10001, 10002])
t('on: the queues are loaded before the rules', lp.cmd_apply() == {'ok': True} and [x for x in calls() if 'template' not in x] == ['shaper reload', 'ipfw reload'], calls())
t('... after both templates', calls()[:2] == ['template reload OPNsense/Shaper', 'template reload OPNsense/IPFW'])
clean()
Path(T + '/broken').touch()
t('the queues do not come: to be undone', lp.cmd_apply() == {'ok': False, 'undo': True, 'error': 'not-there'})
clean()
answer[:] = [True, False, False]
t('the Internet is gone with it: to be undone', lp.cmd_apply() == {'ok': False, 'undo': True, 'error': 'no-answer'})
clean()
answer[:] = [True, False, True]
t('one ping lost is not the end of it', lp.cmd_apply() == {'ok': True})
clean()
answer[:] = [False]
t('it did not answer before either: not our fault', lp.cmd_apply() == {'ok': True})
clean()
config(ON.replace('<on>1', '<on>0'), shaper=False)
t('off: the rules go before the queues', lp.cmd_apply() == {'ok': True} and [x for x in calls() if 'template' not in x] == ['ipfw reload', 'shaper reload'], calls())
now = int(time.time())
internet.default_route = lambda: ('igc0', '127.0.0.1')
row = lambda i, down: [now - 60 * i, int(down * 60 / 8), int(4e6 * 60 / 8), 9.0, 0, 0, 0, 0, 60]
Path(internet.STORE).write_text(json.dumps({'m': [row(i, 54e6 if i in (5, 6, 7) else 99e6 if i == 9 else 2e6) for i in range(200, 0, -1)]}))
s = lp.cmd_status()
t('status: off, its interface, what the line carried today (not one odd minute)', s['on'] is False and s['wan'] == {'key': 'wan', 'name': 'WAN'} and s['down'] == 48000 and s['works'] is None and abs(s['top'][0] - 54e6) < 1e6, s)
config()
t('never used', lp.cmd_status()['on'] is False and lp.settings(lp.sh.config_root()) is None)

print('the ping of the day, since it is as it is')
old = [[now - 60 * i, int(50e6 * 60 / 8) if i % 3 == 0 else 1000, 1000, 60.0 if i % 3 == 0 else 9.0, 0, 0, 0, 0, 60] for i in range(400, 100, -1)]
new = [[now - 60 * i, int(45e6 * 60 / 8) if i % 3 == 0 else 1000, 1000, 12.0 if i % 3 == 0 else 9.0, 0, 0, 0, 0, 60] for i in range(99, 0, -1)]
a, b = internet.summarise({'m': old + new}, now)['day']['busy'], internet.summarise({'m': old + new}, now, after=now - 100 * 60)['day']['busy']
t('it was bad before and is good since: judged since', a['verdict'] == 'lots' and b['verdict'] == 'steady', [a, b])
config(ON)
t('from the configuration', internet.low_ping(T + '/config.xml') == [True, 1700000000] and internet.low_ping(T + '/none') == [False, 0])
print('\n%d passed, %d failed' % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
