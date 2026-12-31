#!/usr/local/bin/python3
"""
    UniSense line test: is this Internet connection good for games, streaming and calls?

    linetest.py start          begins a test in the background (only ever because somebody pressed a button)
    linetest.py status         the test that runs, step by step, and the last ones, as JSON
    linetest.py stop           ends it

    About 30 seconds, measured by the firewall itself, so the Wi-Fi at home plays no part:
      1. quiet     ten pings a second to a server near by
      2. regions   how far the cloud regions are that many games rent their servers in (a TCP handshake each)
      3. download  as much as the line takes, and the same pings meanwhile
      4. upload    the same the other way
    The speed is read from the Internet interface's own counters: what the whole line carried, others at home
    included. The pings run in this process, the load in another one, so that one does not slow the other.

    The data comes from Cloudflare's speed test servers (SERVER): there is no measuring a line without somebody at
    the other end. Nothing about this network is sent, but they see its address, like any website.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import fcntl
import http.client
import json
import os
import select
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import internet  # noqa: E402
import trafficmap as tm  # noqa: E402

DIR = os.environ.get('UNISENSE_LINETEST_DIR', os.path.join(tm.DB_DIR, 'linetest'))
RUN, TESTS, LOCK, STOP = (os.path.join(DIR, x) for x in ('run.json', 'tests.json', 'lock', 'stop'))
SERVER = os.environ.get('UNISENSE_LINETEST_SERVER', 'https://speed.cloudflare.com')
TARGETS = os.environ.get('UNISENSE_LINETEST_PING', '1.1.1.1,8.8.8.8,9.9.9.9').split(',')
SECS = float(os.environ.get('UNISENSE_LINETEST_SECS', '10'))    # each of the three measurements
KEEP = 40                       # tests
STREAMS = 6                     # connections at once, as a browser or a game launcher opens them
CHUNK = 25000000                # bytes asked for in one request
MOST = 1500000000               # bytes each way: a very fast line stops there, before its time is up
EACH = 0.1                      # seconds between two pings
WAIT = 1.5                      # a ping that takes longer is lost: no game waits for it
WARM = 2.0                      # seconds until the load has filled the line: not judged

# cloud regions, by the place they are in: AWS's own names, reached at its public database address
REGIONS = {'ap-southeast-2': 'Sydney', 'ap-southeast-4': 'Melbourne', 'ap-southeast-1': 'Singapore', 'ap-northeast-1': 'Tokyo', 'ap-northeast-2': 'Seoul',
           'ap-east-1': 'Hong Kong', 'ap-south-1': 'Mumbai', 'me-central-1': 'UAE', 'eu-central-1': 'Frankfurt', 'eu-west-2': 'London', 'eu-west-3': 'Paris',
           'eu-north-1': 'Stockholm', 'eu-south-2': 'Spain', 'us-east-1': 'Virginia', 'us-east-2': 'Ohio', 'us-west-1': 'California', 'us-west-2': 'Oregon',
           'ca-central-1': 'Montreal', 'sa-east-1': 'São Paulo', 'af-south-1': 'Cape Town'}
REGION_HOST = os.environ.get('UNISENSE_LINETEST_REGION', 'dynamodb.%s.amazonaws.com:443')


class Stopped(Exception):
    pass


def median(v):
    v = sorted(v)
    return v[len(v) // 2] if len(v) % 2 else (v[len(v) // 2 - 1] + v[len(v) // 2]) / 2


def share(v, p):
    """the value that p (0..1) of them do not exceed"""
    v = sorted(v)
    return v[min(len(v) - 1, int(p * len(v)))]


# ------------------------------------------------------------------ ping
def checksum(b):
    if len(b) % 2:
        b += b'\0'
    s = sum(struct.unpack('!%dH' % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xffff)
    return ~(s + (s >> 16)) & 0xffff


class Ping:
    """pings one address at a steady pace; every answer is kept with the time its question left"""

    def __init__(self, address):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        self.sock.setblocking(False)
        self.address, self.id, self.seq = address, (os.getpid() ^ int(time.time() * 1000)) & 0xffff, 0
        self.sent = {}                                  # seq: [when it left, ms or None]

    def ask(self):
        self.seq = (self.seq + 1) & 0xffff
        body = struct.pack('!d', time.monotonic()) + b'UniSense line test'
        head = struct.pack('!BBHHH', 8, 0, 0, self.id, self.seq)
        head = struct.pack('!BBHHH', 8, 0, checksum(head + body), self.id, self.seq)
        self.sent[self.seq] = [time.monotonic(), None]
        try:
            self.sock.sendto(head + body, (self.address, 0))
        except OSError:
            pass                                        # no route, or no room in a queue: lost, as it would be for a game

    def answers(self, secs):
        """takes in what arrives during the next secs"""
        end = time.monotonic() + secs
        while True:
            left = end - time.monotonic()
            if not select.select([self.sock], [], [], max(0, left))[0]:
                return
            try:
                pkt, who = self.sock.recvfrom(2048)
            except OSError:
                continue
            now = time.monotonic()
            pkt = pkt[(pkt[0] & 15) * 4:]
            if len(pkt) >= 8 and who[0] == self.address:
                kind, _, _, pid, seq = struct.unpack('!BBHHH', pkt[:8])
                e = self.sent.get(seq)
                if kind == 0 and pid == self.id and e and e[1] is None and now - e[0] <= WAIT:
                    e[1] = (now - e[0]) * 1000
            if left <= 0:
                return

    def close(self):
        self.sock.close()


def nearest(targets):
    """the first of these that answers, and how fast"""
    best = None
    for a in targets:
        p = Ping(a)
        for _ in range(4):
            p.ask()
            p.answers(0.12)
        p.answers(0.5)
        got = [ms for _, ms in p.sent.values() if ms is not None]
        p.close()
        if len(got) >= 3 and (best is None or median(got) < best[1]):
            best = (a, median(got))
    return best[0] if best else None


def judge(sent, since=0.0):
    """{ms, p90, max, jitter, loss, n} of the pings that left after `since`"""
    rows = [(t, ms) for t, ms in sorted(sent.values()) if t >= since]
    got = [ms for _, ms in rows if ms is not None]
    if not rows:
        return None
    out = {'n': len(rows), 'loss': round(100 * (len(rows) - len(got)) / len(rows), 1), 'ms': None, 'p90': None, 'max': None, 'jitter': None}
    if got:
        steps = [abs(b - a) for a, b in zip(got, got[1:])]
        out.update(ms=round(median(got), 1), p90=round(share(got, 0.9), 1), max=round(max(got), 1), jitter=round(sum(steps) / len(steps), 1) if steps else 0)
    return out


# ------------------------------------------------------------------ regions
def handshake(host, port, times=4):
    """ms of the quickest-but-one TCP handshake: one that is slow by chance does not count"""
    try:
        where = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)[0][4]
    except OSError:
        return None
    got = []
    for _ in range(times):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.5)
        a = time.monotonic()
        try:
            s.connect(where)
            got.append((time.monotonic() - a) * 1000)
        except OSError:
            pass
        s.close()
    return round(median(got), 1) if len(got) > times // 2 else None


def regions():
    out = {}

    def one(r):
        host, _, port = (REGION_HOST % r if '%s' in REGION_HOST else REGION_HOST).rpartition(':')
        ms = handshake(host, int(port))
        if ms is not None:
            out[r] = ms
    t = [threading.Thread(target=one, args=(r,), daemon=True) for r in REGIONS]
    for x in t:
        x.start()
    end = time.monotonic() + 8
    for x in t:
        x.join(max(0, end - time.monotonic()))
    return sorted(([REGIONS[r], ms] for r, ms in dict(out).items()), key=lambda x: x[1])[:6]


# ------------------------------------------------------------------ load: a process of its own
def connect(url, timeout=10):
    scheme, _, host = url.partition('://')
    host = host.strip('/')
    if scheme == 'https':
        return http.client.HTTPSConnection(host, timeout=timeout, context=ssl.create_default_context())
    return http.client.HTTPConnection(host, timeout=timeout)


def load(kind, secs):
    """fills the line one way for so long; prints the bytes so far, four times a second, and what went wrong"""
    count, errors, end = [0] * STREAMS, [], time.monotonic() + secs
    head = {'User-Agent': 'UniSense line test'}
    over = lambda: time.monotonic() >= end or sum(count) >= MOST

    def one(i):
        block, buf, failed, sent = os.urandom(65536), bytearray(262144), 0, 0
        while not over() and failed < 3:
            c, sent = connect(SERVER), 0
            try:
                while not over():
                    if kind == 'down':
                        c.request('GET', '/__down?bytes=%d' % CHUNK, headers=head)
                        r = c.getresponse()
                        if r.status != 200:
                            raise http.client.HTTPException('the test server answered %d' % r.status)
                        while not over():
                            n = r.readinto(buf)
                            if not n:
                                break
                            count[i] += n
                    else:
                        c.putrequest('POST', '/__up')
                        for k, v in dict(head, **{'Content-Type': 'application/octet-stream', 'Content-Length': str(CHUNK)}).items():
                            c.putheader(k, v)
                        c.endheaders()
                        left, sent = CHUNK, 0
                        while left > 0 and not over():
                            c.send(block[:left])
                            left -= min(left, len(block))
                            count[i] += len(block)
                            sent += len(block)
                        if left <= 0:
                            r = c.getresponse()
                            r.read()
                            if r.status != 200:
                                raise http.client.HTTPException('the test server answered %d' % r.status)
                    failed = 0
            except (OSError, http.client.HTTPException) as e:
                if not over():
                    failed += 1
                    count[i] -= sent                    # refused: that was no upload
                    errors.append(str(e)[:120] or type(e).__name__)
                    time.sleep(0.3 * failed)
            finally:
                c.close()

    t = [threading.Thread(target=one, args=(i,), daemon=True) for i in range(STREAMS)]
    for x in t:
        x.start()
    while not over() and any(x.is_alive() for x in t):
        time.sleep(0.25)
        print(json.dumps({'bytes': sum(count)}), flush=True)
    print(json.dumps({'bytes': sum(count), 'error': errors[-1] if errors else ''}), flush=True)
    sys.stdout.flush()
    os._exit(0)                                         # a thread may hang in a connection: nothing is left to save


# ------------------------------------------------------------------ the test
class Test:
    def __init__(self, mode):
        self.dev, gw = internet.default_route()
        self.gw = gw.split('%')[0] if gw else ''
        self.state = {'t': int(time.time()), 'pid': os.getpid(), 'step': 'quiet', 'done': 0, 'line': [], 'down': None, 'up': None, 'regions': [], 'mode': mode}
        self.began, self.saved = time.monotonic(), 0

    def save(self, force=False):
        now = time.monotonic()
        if os.path.exists(STOP):
            raise Stopped()
        if force or now - self.saved >= 0.4:
            self.saved = now
            tm.write_atomic(RUN, json.dumps(self.state, separators=(',', ':')))

    def counted(self):
        c = internet.counters(self.dev)
        return (time.monotonic(), c[0], c[1]) if c else None

    def step(self, name, secs, kind=None):
        """pings for so long, with a load or without; (pings, [[bits/s down, up] every quarter of a second], load's last word)"""
        self.state['step'] = name
        self.save(True)
        ping, rates, word = Ping(self.target), [], {'bytes': 0, 'error': ''}
        proc = subprocess.Popen([sys.executable, os.path.abspath(__file__), 'load', kind, str(secs)], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True) if kind else None
        if proc:
            def listen():
                for line in proc.stdout:
                    try:
                        word.update(json.loads(line))
                    except ValueError:
                        pass
            ear = threading.Thread(target=listen, daemon=True)
            ear.start()
        start, last, shown = time.monotonic(), self.counted(), set()
        due, look = start, start + 0.25
        try:
            while time.monotonic() - start < secs and not (proc and proc.poll() is not None):
                ping.ask()
                due += EACH
                ping.answers(max(0, due - time.monotonic()))
                now = time.monotonic()
                if now >= look:
                    look = now + 0.25
                    c = self.counted()
                    if c and last and c[0] > last[0]:
                        rates.append([max(0, int((c[i] - last[i]) * 8 / (c[0] - last[0]))) for i in (1, 2)])
                    last = c or last
                    old = [x for x in ping.sent.items() if x[0] not in shown and (x[1][1] is not None or now - x[1][0] > WAIT)]
                    shown |= {x[0] for x in old}
                    if old:                             # [step, ms (none: all lost), how many lost, bits/s down, up]
                        got = [x[1][1] for x in old if x[1][1] is not None]
                        self.state['line'].append([name[0], round(median(got), 1) if got else None, len(old) - len(got)] + (rates[-1] if rates else [0, 0]))
                    self.state['done'] = round(now - self.began, 1)
                    self.save()
            ping.answers(min(WAIT, 1.0))
        finally:
            ping.close()
            if proc:
                if proc.poll() is None:
                    try:
                        proc.wait(2)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                ear.join(2)
        return ping.sent, rates, word, start

    def way(self, kind, i):
        sent, rates, word, start = self.step('download' if kind == 'down' else 'upload', SECS, kind)
        warm = min(WARM, SECS / 3)
        out = judge(sent, start + warm)
        last = max((t for t, _ in sent.values()), default=start)
        flow = [r[i] for r in rates[int(warm / 0.25):]] or [r[i] for r in rates]
        secs = [sum(flow[k:k + 4]) / 4 for k in range(0, len(flow) - 3, 4)]
        out = dict(out or judge({0: [0, None]}), bits=int(median(flow)) if flow else 0, low=int(min(secs)) if secs else 0, bytes=word['bytes'],
                   error=word.get('error') or '', secs=round(last - start, 1))
        self.state[kind] = out
        self.save(True)
        return out

    def run(self):
        self.save(True)
        if not self.dev:
            raise RuntimeError('no-internet')
        self.target = nearest([x for x in TARGETS if x]) or nearest([self.gw] if self.gw and ':' not in self.gw else [])
        if not self.target:
            raise RuntimeError('no-ping')
        sent, rates, _, _ = self.step('quiet', SECS * 0.8)
        quiet = judge(sent)
        self.state['quiet'] = quiet
        # what others at home did meanwhile: with a busy line the "quiet" ping is not quiet
        others = [int(median([r[i] for r in rates])) if rates else 0 for i in (0, 1)]
        self.state['step'] = 'regions'
        self.save(True)
        self.state['regions'] = regions()
        down = self.way('down', 0)
        time.sleep(1.5)                                 # the queue somewhere behind the modem empties
        up = self.way('up', 1)
        if not down['bytes'] or not up['bytes']:
            raise RuntimeError('no-server')
        return {'t': self.state['t'], 'mode': self.state['mode'], 'target': self.target, 'quiet': quiet, 'down': down, 'up': up, 'others': others,
                'line': self.state['line'], 'regions': self.state['regions'], 'bytes': down['bytes'] + up['bytes'], 'secs': round(time.monotonic() - self.began)}


def mode():
    """the low-ping mode while a test runs: [kbit/s down, up], or None"""
    try:
        import lowping
        s = lowping.settings(lowping.sh.config_root())
        return [s['down'], s['up']] if s and s['on'] else None
    except Exception as e:  # noqa: BLE001 — a test without this is still a test
        print('line test, mode: %s' % e, file=sys.stderr)
        return None


def tests():
    d = tm.load_json(TESTS, [])
    return [x for x in d if isinstance(x, dict) and isinstance(x.get('t'), int) and all(isinstance(x.get(k), dict) for k in ('quiet', 'down', 'up'))] if isinstance(d, list) else []


def note(text):
    """what was measured, for the dev logs: the first runs on a real line are only seen there"""
    try:
        import devlog
        devlog.event('note', msg='line test: ' + text)
    except Exception:  # noqa: BLE001 — not recording
        pass


def cmd_job():
    os.makedirs(DIR, exist_ok=True)
    with open(LOCK, 'w') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return
        if os.path.exists(STOP):
            os.unlink(STOP)
        t = Test(mode())
        end = {'t': t.state['t'], 'over': True, 'error': ''}
        try:
            got = t.run()
            old = tests()[1 - KEEP:]
            for x in old[:-5]:
                x.pop('line', None)                     # the picture is only kept of the newest
            tm.write_atomic(TESTS, json.dumps(old + [got], separators=(',', ':')))
            note(json.dumps({k: got[k] for k in ('quiet', 'down', 'up', 'others', 'target', 'mode', 'secs')}))
        except Stopped:
            end['error'] = 'stopped'
        except RuntimeError as e:
            end['error'] = str(e)
        except Exception:  # noqa: BLE001 — the page must hear that it is over
            end['error'] = 'failed'
            tm.write_atomic(RUN, json.dumps(end))
            raise
        tm.write_atomic(RUN, json.dumps(end))
        if end['error'] not in ('', 'stopped'):
            print('line test: %s' % end['error'], file=sys.stderr)


def running():
    """is a test under way? The lock says so, whatever became of its file"""
    try:
        with open(LOCK) as f:
            fcntl.flock(f, fcntl.LOCK_SH | fcntl.LOCK_NB)
        return False
    except FileNotFoundError:
        return False
    except OSError:
        return True


def cmd_start():
    if running():
        return {'ok': True, 'already': True}
    os.makedirs(DIR, exist_ok=True)
    now = int(time.time())
    tm.write_atomic(RUN, json.dumps({'t': now, 'step': 'quiet', 'done': 0, 'line': []}))
    subprocess.Popen([sys.executable, os.path.abspath(__file__), 'job'], cwd='/', stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True, close_fds=True)
    for _ in range(40):                                 # until it holds the lock, so that the first look finds it
        if running():
            break
        time.sleep(0.05)
    return {'ok': True}


def cmd_stop():
    if running():
        with open(STOP, 'w'):
            pass
    return {'ok': True}


def cmd_status():
    run = tm.load_json(RUN, {})
    run = run if isinstance(run, dict) else {}
    on = running()
    if not on and run and not run.get('over'):
        run = {'t': run.get('t'), 'over': True, 'error': 'failed'}     # it was cut off: the firewall restarted, or the job crashed
    return {'ok': True, 'now': int(time.time()), 'running': on, 'run': run or None, 'secs': round(SECS * 2.8 + 6), 'server': SERVER.split('://')[-1], 'tests': tests()[::-1]}


def main(argv):
    if argv[:1] == ['load'] and len(argv) == 3 and argv[1] in ('down', 'up'):
        load(argv[1], float(argv[2]))
    if argv == ['job']:
        cmd_job()
        return 0
    fn = {'start': cmd_start, 'status': cmd_status, 'stop': cmd_stop}.get(argv[0] if len(argv) == 1 else '')
    json.dump(fn() if fn else {'ok': False, 'error': 'usage: linetest.py start | status | stop'}, sys.stdout, separators=(',', ':'), ensure_ascii=False)
    return 0


if __name__ == '__main__':
    if sys.argv[1:2] != ['load']:                       # the load has no time for that
        try:  # dev logs: records this run when turned on (see devlog.py)
            import devlog
            devlog.watch('linetest')
        except Exception:  # noqa: BLE001
            pass
    sys.exit(main(sys.argv[1:]))
