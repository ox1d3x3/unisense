#!/usr/local/bin/python3
"""
    UniSense dev logs (configd: "unisense devlog status|start H|stop|clear|export A")

    A recorder for troubleshooting. It is off unless someone turns it on, for
    1, 6 or 24 hours; then it switches itself off. While it is on, every
    UniSense tool run by configd or cron records:
      - when it started and ended, how long it took, CPU and memory, its exit
        code and any crash with its traceback;
      - what it printed as a warning (the tools' own log lines);
      - each command it ran (pfctl, configctl …): how long, exit code;
      - each web request (lists, GitHub, lookups): host, status, how long;
      - each e-mail sent: server, success or the error;
      - the time spent in each of its own functions (sampled every 5 ms from
        a side thread: about 1 % slower), for runs longer than a fifth of a second;
      - an answer of {"ok": false, "error": …} it gave to the web page.
    The web pages add what the browser saw (scripts' errors, failed or slow
    API calls) through the API (DevlogController::clientAction). The API never
    opens these files itself: the GUI can run as a user that may not.

    Off, a tool pays one failed open() of the switch file. On, events are
    kept in memory and written once at the end of each run (every 10 s or 50
    events for long-running ones). Read-only polls (status, flows …) are only
    kept when they were slow or failed, so an open page does not fill the log.
    Passwords, API keys, tokens, notification topics and e-mail addresses are
    masked before anything is written. The logs use at most the space chosen
    (20 MB to 2 GB, or no limit), oldest part dropped first, and always leave
    at least 1 GB and 5 % of the disk free: past that, recording stops itself.

    devlog.py status          JSON: on/off, time left, size, latest problems, exports
    devlog.py state           JSON: on/off and until when (what every page asks)
    devlog.py start 1|6|24    record for that many hours
    devlog.py stop            stop recording now
    devlog.py clear           delete the recorded logs and exports
    devlog.py size MB         the space the logs may use: 20, 100, 500, 2000, 0 (no limit)
    devlog.py export 1|0      build a .tar.gz (1: device addresses and names replaced
                              by stable tokens) and print its name; streams, any size
    devlog.py export_start A  the same in the background, for the page (see status job)
    devlog.py fetch NAME [OFF] JSON with up to 4 MB of an export from OFF (base64), for the API
    devlog.py client B64      store the web pages' events (base64url JSON list, from the API)
    devlog.py note SRC CODE MS TEXT [ARGS…]  record a run of a PHP setup script or heal.sh (see devlog.inc)
    devlog.py summary [FILE]  plain-text digest of a log or an exported archive

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import atexit
import fcntl
import json
import os
import re
import subprocess
import sys
import time

# io, ipaddress, platform, shutil, tarfile and traceback load only when needed: a tool run with
# recording off pays for none of them

DB_DIR = os.environ.get('UNISENSE_DB', '/var/db/unisense')
DIR = os.path.join(DB_DIR, 'devlog')
FLAG = os.path.join(DIR, 'on.json')
LOG = os.path.join(DIR, 'devlog.jsonl')          # the newest part; older parts are devlog.jsonl.1, .2 …
SETTINGS = os.path.join(DIR, 'settings.json')      # how much space the logs may use (kept across recordings)
JOB = os.path.join(DIR, 'exports', '.job.json')    # the export being built in the background
CLIENT = os.path.join(DIR, 'client.jsonl')
ERRORS = os.path.join(DIR, 'errors.jsonl')
EXPORTS = os.path.join(DIR, 'exports')
LOCK = os.path.join(DIR, '.lock')
VERSION_FILE = os.environ.get('UNISENSE_VERSION_FILE', '/usr/local/opnsense/www/themes/unisense/VERSION')
CONFIG = os.environ.get('UNISENSE_CONFIG', '/conf/config.xml')
SCRIPTS = os.path.dirname(os.path.abspath(__file__))

HOURS = (1, 6, 24)
MB = 1024 * 1024
SIZES = (20, 100, 500, 2000, 0)  # MB the logs may use; 0 = no limit (the free-space guard still applies)
DEFAULT_SIZE = 100
SEG_MAX = 64 * MB                # the log is kept in parts of at most this; the oldest part goes first
# whatever the size chosen, recording leaves this much of the disk free (the larger of the two)
FREE_MIN = int(os.environ.get('UNISENSE_DEVLOG_FREE_MIN', 1024 * MB))
FREE_PCT = 5
FETCH_CHUNK = int(os.environ.get('UNISENSE_DEVLOG_CHUNK', 4 * MB))   # a download crosses configd in pieces
KEEP_EXPORTS = 3
ERRORS_KEEP = 200
FLUSH_EVENTS = 50
FLUSH_SECS = 10
QUIET = {'status', 'flows', 'conns', 'history', 'hits', 'alerts', 'get', 'usage', 'devices', 'list', 'device', 'check',
         'log', 'summary', 'clients', 'seen', 'rates', 'load', 'ping'}
QUIET_SLOW = 1.5                 # a quiet poll slower than this is kept
ROUTINE = {'sample', 'tick'}     # the every-minute jobs: a fine, quick run keeps one line (its timing)
ROUTINE_SLOW = 3.0
PROFILE_MIN = 0.2                # runs shorter than this keep no function timings
PROFILE_TOP = 25
SAMPLE_EVERY = 0.005             # the sampler's look at the stack, in seconds
TEXT_MAX = 2000
ERROR_KINDS = ('crash', 'error', 'net-error', 'mail-error')

# --------------------------------------------------------------- masking
SECRET_KEY = re.compile(r'pass|secret|token|key$|api_?key|apikey|auth|cookie|csrf|private|smtp_?pw|topic', re.I)
_TEXT_RULES = [
    # user:password@ in URLs
    (re.compile(r'(//)[^/@\s:"\']+:[^/@\s"\']*@'), r'\1***@'),
    # key=… in query strings and settings
    (re.compile(r'(?i)([?&;](?:key|token|apikey|api_key|auth|password|pass|secret|topic)=)[^&\s"\']+'), r'\1***'),
    # "Authorization: Bearer …", "key": "…", X-Apikey: …
    (re.compile(r'(?i)\b(authorization|x-apikey|api[_-]?key|apikey|token|password|secret)(["\']?\s*[:=]\s*["\']?)(?:bearer\s+|basic\s+)?[^\s"\',}]{6,}'),
     r'\1\2***'),
    # ntfy topics are passwords: ntfy.sh/<topic>
    (re.compile(r'(?i)(ntfy[a-z0-9.-]*(?::\d+)?/)[^\s"\'?/#]+'), r'\1***'),
    # e-mail addresses
    (re.compile(r'\b[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b'), r'***@\1'),
]


def scrub_text(s, limit=TEXT_MAX):
    s = str(s)
    if len(s) > limit:
        s = s[:limit] + '…'
    for rx, rep in _TEXT_RULES:
        s = rx.sub(rep, s)
    return s


# settings that are personal without looking like a secret (the UniSense models' field names)
SECRET_FIELDS = {'smtp_user', 'smtp_from', 'smtp_to', 'agh_user', 'bp_ca'}


def scrub(v, key='', depth=0):
    """a copy of v with secrets masked; keys that name a secret lose their value"""
    k = str(key).lower()
    if k and (SECRET_KEY.search(k) or k in SECRET_FIELDS) and v not in (None, '', 0, False, [], {}):
        return '***'
    if k.endswith('_url') and isinstance(v, str) and v:
        # a notification or AdGuard Home address: the server, not the path (an ntfy topic is a password)
        m = re.match(r'^([a-z]+://[^/?#]+)(.*)$', v.strip(), re.I)
        return scrub_text(m.group(1)) + ('/…' if m and m.group(2) not in ('', '/') else '') if m else '***'
    if depth > 8:
        return '…'
    if isinstance(v, dict):
        return {str(k): scrub(x, k, depth + 1) for k, x in list(v.items())[:200]}
    if isinstance(v, (list, tuple)):
        return [scrub(x, '', depth + 1) for x in list(v)[:200]]
    if isinstance(v, (int, float, bool)) or v is None:
        return v
    return scrub_text(v)


# --------------------------------------------------------------- the switch
_on = None
_checked = 0.0


def read_flag():
    try:
        with open(FLAG) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else False
    except (OSError, ValueError):
        return False


def enabled():
    """is recording on? (re-read once a minute, so long-running tools notice a stop)"""
    global _on, _checked
    t = time.time()
    if _on is None or t - _checked > 60:
        _checked = t
        _on = read_flag()
    return bool(_on) and float(_on.get('until', 0) or 0) > t


# --------------------------------------------------------------- recording
_buf = []
_errs = []
_last_flush = time.time()
_ctx = {'src': os.path.splitext(os.path.basename(sys.argv[0] or 'python'))[0], 'cmd': '', 'quiet': False,
        'routine': False, 'interesting': False, 'long': False}


def event(kind, **fields):
    """record one event (does nothing when recording is off)"""
    if not enabled():
        return
    rec = {'t': round(time.time(), 3), 'src': _ctx['src'], 'cmd': _ctx['cmd'], 'pid': os.getpid(), 'kind': kind}
    for k, v in fields.items():
        rec[k] = scrub(v, k)
    _buf.append(rec)
    if kind in ERROR_KINDS:
        _ctx['interesting'] = True
        _errs.append(rec)
    elif kind in ('say', 'net', 'mail') or (kind == 'exec' and (rec.get('error') or rec.get('rc') not in (0, None)) and not no_answer(rec)):
        # a warning, a failed command, or anything that went out to the Internet (an update check,
        # a list download, a notification): keep the whole run, even a quick poll
        _ctx['interesting'] = True
    if (_ctx['quiet'] or _ctx['routine']) and not _ctx['long']:
        if len(_buf) > 500:
            del _buf[1:100]
        return
    if len(_buf) >= FLUSH_EVENTS or time.time() - _last_flush > FLUSH_SECS:
        flush()


def no_answer(rec):
    """a ping that nobody answered is an answer too (keep watch, every minute), not a failed command"""
    return not rec.get('error') and rec.get('rc') in (1, 2) and re.match(r'(\S*/)?ping ', str(rec.get('run'))) is not None


class span:
    """with devlog.span('load lists', n=3): … records how long the block took"""

    def __init__(self, name, **fields):
        self.name, self.fields = name, fields

    def __enter__(self):
        self.t0 = time.time()
        return self

    def __exit__(self, et, ev, tb):
        f = dict(self.fields, span=self.name, ms=round((time.time() - self.t0) * 1000, 1))
        if et is not None and not issubclass(et, (SystemExit, KeyboardInterrupt)):
            f['error'] = '%s: %s' % (et.__name__, ev)
            event('error', **f)
        else:
            event('span', **f)
        return False


def caught(where, exc=None):
    import traceback
    """note an error a tool handled itself (and carries on after)"""
    e = exc if exc is not None else sys.exc_info()[1]
    if e is None:
        return
    event('error', where=where, msg='%s: %s' % (type(e).__name__, e),
          trace=''.join(traceback.format_exception(type(e), e, e.__traceback__, limit=6)))


def _append(path, lines):
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, lines.encode('utf-8', 'replace'))
    finally:
        os.close(fd)


def size_mb():
    """the space chosen for the logs, in MB (0: no limit)"""
    try:
        with open(SETTINGS) as f:
            v = int(json.load(f).get('mb'))
        return v if v in SIZES else DEFAULT_SIZE
    except (OSError, ValueError, TypeError, AttributeError):
        return DEFAULT_SIZE


def cap_bytes(mb=None):
    mb = size_mb() if mb is None else mb
    return mb * MB


def seg_bytes(cap):
    return SEG_MAX if not cap else max(MB, min(SEG_MAX, int(cap * 0.4)))


def client_max(cap):
    """the browser's share: a fifth (at least 4 MB, at most 64 MB)"""
    return 64 * MB if not cap else max(4 * MB, min(64 * MB, int(cap * 0.2)))


def segments():
    """the older parts of the log, oldest first: [(number, path)]"""
    out = []
    try:
        names = os.listdir(DIR)
    except OSError:
        return out
    base = os.path.basename(LOG) + '.'
    for n in names:
        if n.startswith(base) and n[len(base):].isdigit():
            out.append((int(n[len(base):]), os.path.join(DIR, n)))
    out.sort()
    return out


def log_files():
    return [p for _, p in segments()] + [LOG]


def disk():
    """(free bytes, bytes that must stay free)"""
    import shutil
    where = DIR
    while not os.path.isdir(where) and os.path.dirname(where) != where:
        where = os.path.dirname(where)
    try:
        u = shutil.disk_usage(where)
    except OSError:
        return None, FREE_MIN
    return u.free, max(FREE_MIN, u.total * FREE_PCT // 100)


def prune(cap=None):
    """drop the oldest parts past the size chosen, or while the disk is nearly full;
    -> False when even that leaves the disk too full (recording then stops)"""
    cap = cap_bytes() if cap is None else cap
    segs = segments()
    if cap:
        share = cap - client_max(cap)
        total = sum(_size(p) for _, p in segs) + _size(LOG)
        while segs and total > share:
            _, p = segs.pop(0)
            total -= _size(p)
            try:
                os.unlink(p)
            except OSError:
                pass
    free, need = disk()
    while free is not None and free < need and segs:
        _, p = segs.pop(0)
        try:
            os.unlink(p)
        except OSError:
            pass
        free, need = disk()
    return free is None or free >= need


def _write(records, errors):
    if not records:
        return
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    data = ''.join(json.dumps(r, separators=(',', ':'), default=str, ensure_ascii=False) + '\n' for r in records)
    with open(LOCK, 'a') as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        cap = cap_bytes()
        try:
            if os.path.getsize(LOG) > seg_bytes(cap):
                segs = segments()
                os.replace(LOG, '%s.%d' % (LOG, (segs[-1][0] + 1) if segs else 1))
        except OSError:
            pass
        if not prune(cap):
            # the disk is nearly full and nothing old is left to drop: stop recording, say why
            try:
                os.unlink(FLAG)
            except OSError:
                pass
            global _on
            _on = False
            data = json.dumps({'t': round(time.time(), 3), 'src': 'devlog', 'cmd': 'stop', 'pid': os.getpid(),
                               'kind': 'stop', 'reason': 'disk nearly full'}) + '\n'
            errors = []
        _append(LOG, data)
        if errors:
            _append(ERRORS, ''.join(json.dumps(r, separators=(',', ':'), default=str, ensure_ascii=False) + '\n'
                                    for r in errors))
            try:
                with open(ERRORS) as f:
                    keep = f.readlines()
                if len(keep) > ERRORS_KEEP * 1.5:
                    with open(ERRORS + '.tmp', 'w') as f:
                        f.writelines(keep[-ERRORS_KEEP:])
                    os.replace(ERRORS + '.tmp', ERRORS)
            except OSError:
                pass


def flush(final=False):
    """write what is buffered; a quiet poll that was quick and fine is dropped"""
    global _last_flush
    _last_flush = time.time()
    if not _buf:
        return
    if (_ctx['quiet'] or _ctx['routine']) and not _ctx['long'] and not final:
        return
    if _ctx['quiet'] and final and not _ctx['interesting']:
        del _buf[:]
        del _errs[:]
        return
    if _ctx['routine'] and final and not _ctx['interesting']:
        keep = [dict(r) for r in _buf if r.get('kind') == 'end']
        for r in keep:
            r.pop('functions', None)
        _buf[:] = keep
    records, errors = list(_buf), list(_errs)
    del _buf[:]
    del _errs[:]
    try:
        _write(records, errors)
    except Exception:  # noqa: BLE001  — recording must never break the tool
        pass


# --------------------------------------------------------------- hooks
class _Tee:
    """passes writes through and keeps a copy (stderr: each line an event; stdout: the answer)"""

    def __init__(self, real, on_line=None, keep=0):
        self.real, self.on_line, self.keep = real, on_line, keep
        self.part, self.copy, self.size = '', [], 0

    def write(self, s):
        n = self.real.write(s)
        if self.keep and self.size < self.keep:
            self.copy.append(s)
        self.size += len(s)
        if self.on_line:
            self.part += s
            while '\n' in self.part:
                line, self.part = self.part.split('\n', 1)
                if line.strip():
                    self.on_line(line)
        return n

    def flush(self):
        try:
            self.real.flush()
        except Exception:  # noqa: BLE001
            pass

    def __getattr__(self, name):
        return getattr(self.real, name)


def _cmd_text(args):
    if isinstance(args, (list, tuple)):
        args = ' '.join(str(a) for a in args)
    return scrub_text(args, 300)


def _hook_subprocess():
    base = subprocess.Popen
    if getattr(base, '_unisense_devlog', False):
        return

    class Popen(base):
        _unisense_devlog = True

        def __init__(self, args, *a, **kw):
            self._dl_t0 = time.time()
            self._dl_cmd = _cmd_text(args)
            self._dl_init = True
            try:
                super().__init__(args, *a, **kw)
            except Exception as e:
                event('exec', run=self._dl_cmd, rc=None, error='%s: %s' % (type(e).__name__, e))
                raise
            finally:
                self._dl_init = False

        def _handle_exitstatus(self, *a, **kw):
            super()._handle_exitstatus(*a, **kw)
            # a command that could not start ends inside __init__: that path reports it
            if not getattr(self, '_dl_done', False) and not getattr(self, '_dl_init', False):
                self._dl_done = True
                event('exec', run=self._dl_cmd, rc=self.returncode, ms=round((time.time() - self._dl_t0) * 1000, 1))

    subprocess.Popen = Popen


def _url_text(url, method):
    url = str(url)
    m = re.match(r'^([a-z]+://[^/]+)(.*)$', url, re.I)
    if not m:
        return scrub_text(url, 300)
    host, rest = m.group(1), m.group(2)
    # what a tool posts to is a notification address (an ntfy topic, a webhook): host only
    if method != 'GET':
        return scrub_text(host, 300) + ('/…' if rest else '')
    return scrub_text(host + rest, 300)


def _hook_urllib():
    import urllib.request as ur
    real = ur.urlopen
    if getattr(real, '_unisense_devlog', False):
        return

    def urlopen(url, *a, **kw):
        method = 'GET'
        target = url
        if isinstance(url, ur.Request):
            method = url.get_method()
            target = url.full_url
        elif len(a) > 0 and a[0] is not None or kw.get('data') is not None:
            method = 'POST'
        t0 = time.time()
        try:
            r = real(url, *a, **kw)
        except Exception as e:
            event('net-error', url=_url_text(target, method), method=method, ms=round((time.time() - t0) * 1000, 1),
                  error='%s: %s' % (type(e).__name__, e), status=getattr(e, 'code', None))
            raise
        event('net', url=_url_text(target, method), method=method, status=getattr(r, 'status', None),
              ms=round((time.time() - t0) * 1000, 1))
        return r

    urlopen._unisense_devlog = True
    ur.urlopen = urlopen


def _hook_smtp():
    try:
        import smtplib
    except ImportError:
        return
    real = smtplib.SMTP.send_message
    if getattr(real, '_unisense_devlog', False):
        return

    def send_message(self, *a, **kw):
        t0 = time.time()
        host = scrub_text(getattr(self, '_host', '') or '', 200)
        try:
            r = real(self, *a, **kw)
        except Exception as e:
            event('mail-error', server=host, error='%s: %s' % (type(e).__name__, e), ms=round((time.time() - t0) * 1000, 1))
            raise
        event('mail', server=host, ms=round((time.time() - t0) * 1000, 1))
        return r

    send_message._unisense_devlog = True
    smtplib.SMTP.send_message = send_message


HOOKS = {'urllib.request': _hook_urllib, 'smtplib': _hook_smtp}


class _Later:
    """the tools load these two only when they go online: hooked as soon as that happens,
    and a tool that never goes online loads nothing more"""
    @staticmethod
    def find_spec(name, path=None, target=None):
        if name not in HOOKS:
            return None
        for finder in sys.meta_path:
            spec = None if finder is _Later else finder.find_spec(name, path, target)
            if spec and spec.loader:
                run = spec.loader.exec_module

                def exec_module(module):
                    run(module)
                    try:
                        HOOKS[name]()
                    except Exception:  # noqa: BLE001
                        pass            # not recorded then; the tool itself must not notice
                spec.loader.exec_module = exec_module
                return spec
        return None


def _hook_later():
    for name, hook in HOOKS.items():
        if name in sys.modules:
            hook()
    if _Later not in sys.meta_path:
        sys.meta_path.insert(0, _Later)


_prof = None
_real_exit = sys.exit


def _exit(code=0):
    _ctx['code'] = code
    _real_exit(code)


def _excepthook(et, ev, tb):
    import traceback
    _ctx['dying'] = True    # the traceback core prints next is already in the crash event
    if not issubclass(et, (SystemExit, KeyboardInterrupt)):
        event('crash', msg='%s: %s' % (et.__name__, ev), trace=''.join(traceback.format_exception(et, ev, tb, limit=12)))
        _ctx['code'] = 'crash'
    _ctx['real_hook'](et, ev, tb)


class _Sampler:
    """where the time goes, cheaply: a side thread looks at the tool's stack every few
    milliseconds (a statistical profile: about 1 % slower, where Python's own profiler
    made a list build 2.3 times slower)"""

    def __init__(self, interval=SAMPLE_EVERY):
        import threading
        self.interval = interval
        self.own = {}
        self.total = {}
        self.samples = 0
        self.main = threading.main_thread().ident
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, name='devlog-sampler', daemon=True)
        self.mine = os.path.abspath(__file__)

    def start(self):
        self.thread.start()

    def run(self):
        frames = sys._current_frames
        clock = time.perf_counter
        last = clock()
        while not self.stop.wait(self.interval):
            f = frames().get(self.main)
            now = clock()
            dt, last = now - last, now      # the thread waits for the interpreter: weigh by real time
            self.samples += 1
            seen = set()
            inner = True
            while f is not None:
                co = f.f_code
                fn = co.co_filename
                if fn.startswith(SCRIPTS) and fn != self.mine:
                    key = (os.path.basename(fn), co.co_name, co.co_firstlineno)
                    if inner:
                        self.own[key] = self.own.get(key, 0) + dt
                        inner = False
                    if key not in seen:
                        seen.add(key)
                        self.total[key] = self.total.get(key, 0) + dt
                f = f.f_back

    def rows(self):
        self.stop.set()
        rows = [{'fn': '%s:%s:%d' % k, 'own_ms': round(self.own.get(k, 0) * 1000, 1), 'total_ms': round(n * 1000, 1)}
                for k, n in self.total.items()]
        rows.sort(key=lambda r: (-r['own_ms'], -r['total_ms']))
        return rows[:PROFILE_TOP]


def _finish():
    wall = time.time() - _ctx.get('t0', time.time())
    fields = {'ms': round(wall * 1000, 1)}
    try:
        t = os.times()
        c0 = _ctx.get('cpu0')
        if c0:
            fields['cpu_ms'] = round((t.user - c0.user + t.system - c0.system) * 1000, 1)
            fields['load_ms'] = round((c0.user + c0.system) * 1000, 1)     # CPU before the clock started: Python and the tool's libraries
        import resource
        fields['max_rss_kb'] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    except Exception:  # noqa: BLE001
        pass
    code = _ctx.get('code', 0)
    fields['code'] = code if isinstance(code, (int, str)) or code is None else str(code)
    out = _ctx.get('out')
    if out is not None:
        fields['out_bytes'] = out.size
        text = ''.join(out.copy).strip()
        if text.startswith('{'):
            try:
                ans = json.loads(text)
                if isinstance(ans, dict) and ans.get('ok') is False:
                    event('error', msg='answered ok:false: %s' % (ans.get('error') or ans.get('message') or '?'))
            except ValueError:
                pass
    err = _ctx.get('err')
    if err is not None and err.part.strip():
        event('say', text=err.part.strip())
    if (_ctx['quiet'] and wall > QUIET_SLOW) or (_ctx['routine'] and wall > ROUTINE_SLOW):
        _ctx['interesting'] = True
    if code not in (0, None) and code is not False:
        _ctx['interesting'] = True
    if _prof is not None:
        try:
            rows = _prof.rows()
            if wall >= PROFILE_MIN and rows:
                fields['functions'] = rows
        except Exception:  # noqa: BLE001
            pass
    event('end', **fields)
    flush(final=True)


def _say(line):
    if not _ctx.get('dying'):
        event('say', text=line)


def watch(src, argv=None):
    """call first thing in a tool's __main__: records this run if dev logs are on"""
    if argv is None:
        argv = sys.argv[1:]
    cmd = str(argv[0]) if argv else ''
    _ctx.update(src=src, cmd=cmd, quiet=cmd in QUIET, routine=cmd in ROUTINE, long=(cmd == 'serve'))
    if not enabled() and not _ctx['long']:
        return False
    global _prof
    _ctx['t0'] = time.time()
    _ctx['cpu0'] = os.times()
    try:
        _hook_subprocess()
        _hook_later()
        _ctx['err'] = _Tee(sys.stderr, on_line=_say)
        sys.stderr = _ctx['err']
        _ctx['out'] = _Tee(sys.stdout, keep=4096)
        sys.stdout = _ctx['out']
        sys.exit = _exit
        _ctx['real_hook'] = sys.excepthook
        sys.excepthook = _excepthook
        if not _ctx['long']:
            _prof = _Sampler()
            _prof.start()
        event('start', args=[scrub_text(a, 200) for a in list(argv)[:6]])
        atexit.register(_finish)
    except Exception:  # noqa: BLE001
        pass
    return True


def note(src, code, ms, text='', args=None):
    """a run of a tool that is not Python (the PHP setup scripts, heal.sh), told afterwards: what it was asked,
    how long it took, its exit code and what it printed"""
    if not enabled():
        return {'ok': True, 'recorded': False}
    args = [str(a) for a in (args or [])]
    _ctx.update(src=str(src)[:40], cmd=args[0] if args else '', quiet=False, routine=False, long=False)
    try:
        ms = round(float(ms), 1)
    except ValueError:
        ms = None
    try:
        code = int(code)
    except ValueError:
        code = str(code)[:40]
    event('start', args=[scrub_text(a, 200) for a in args[:6]])
    if _buf and ms is not None:
        _buf[-1]['t'] = round(time.time() - ms / 1000, 3)
    for line in [x.strip() for x in str(text or '').splitlines() if x.strip()][-40:]:
        event('say', text=line[:1000])
    if code not in (0, None):
        _ctx['interesting'] = True
    event('end', ms=ms, code=code)
    flush(final=True)
    return {'ok': True, 'recorded': True}


# --------------------------------------------------------------- status and control
def _size(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def _read_jsonl(path):
    out = []
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if isinstance(r, dict):
                    out.append(r)
    except OSError:
        pass
    return out


def _log_direct(kind, **fields):
    rec = {'t': round(time.time(), 3), 'src': 'devlog', 'cmd': kind, 'pid': os.getpid(), 'kind': kind}
    rec.update(scrub(fields))
    _write([rec], [])


def version():
    try:
        with open(VERSION_FILE) as f:
            return f.read().strip()
    except OSError:
        return ''


def exports():
    try:
        names = [n for n in os.listdir(EXPORTS) if n.endswith('.tar.gz')]
    except OSError:
        return []
    rows = []
    for n in names:
        p = os.path.join(EXPORTS, n)
        try:
            st = os.stat(p)
        except OSError:
            continue
        rows.append({'name': n, 'size': st.st_size, 't': int(st.st_mtime)})
    rows.sort(key=lambda r: -r['t'])
    return rows


def expire(now=None):
    """the time is up: switch off and note it (once)"""
    now = time.time() if now is None else now
    f = read_flag()
    if f and float(f.get('until', 0) or 0) <= now:
        try:
            os.unlink(FLAG)
        except OSError:
            pass
        _log_direct('stop', reason='time up', hours=f.get('hours'))
        return True
    return False


def client_problems(limit=8, chunk=65536):
    """the browser's latest errors (from the end of its log only: it can be 4 MB)"""
    try:
        with open(CLIENT, 'rb') as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - chunk))
            text = f.read().decode('utf-8', 'replace')
    except OSError:
        return []
    out = []
    for line in text.splitlines()[-400:]:
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if not isinstance(r, dict):
            continue
        kind = r.get('type')
        status = r.get('status') or 0
        if kind in ('error', 'rejection', 'console') or (kind == 'api' and (r.get('msg') or not (200 <= status < 400))):
            msg = r.get('msg') or ''
            if kind == 'api':
                msg = '%s %s → %s%s' % (r.get('method') or 'GET', r.get('url') or '?', int(status) or 'no answer',
                                       (': ' + msg) if msg else '')
            out.append({'t': r.get('t'), 'src': 'browser', 'cmd': r.get('page') or '', 'kind': kind, 'msg': scrub_text(msg, 400)})
    return out[-limit:]


def status(now=None):
    now = time.time() if now is None else now
    expire(now)
    f = read_flag()
    on = bool(f) and float(f.get('until', 0) or 0) > now
    errs = _read_jsonl(ERRORS)[-8:] + client_problems()
    errs.sort(key=lambda r: -(r.get('t') or 0))
    errs = errs[:8]
    size = sum(_size(p) for p in log_files()) + _size(CLIENT)
    free, need = disk()
    mb = size_mb()
    return {
        'ok': True,
        'on': on,
        'until': int(f.get('until', 0)) if on else 0,
        'started': int(f.get('started', 0)) if on else 0,
        'hours': f.get('hours') if on else None,
        'left': max(0, int(float(f.get('until', 0)) - now)) if on else 0,
        'size': size,
        'cap': cap_bytes(mb),
        'size_mb': mb,
        'sizes': list(SIZES),
        'free': free,
        'keep_free': need,
        'job': job_state(),
        'recorded': size > 0,
        'errors': [{'t': r.get('t'), 'src': r.get('src'), 'cmd': r.get('cmd'), 'kind': r.get('kind'),
                    'msg': r.get('msg') or r.get('error') or r.get('text') or ''} for r in errs],
        'exports': exports(),
        'version': version(),
    }


def state(now=None):
    """the cheap question every page asks: on, and until when"""
    now = time.time() if now is None else now
    expire(now)
    f = read_flag()
    on = bool(f) and float(f.get('until', 0) or 0) > now
    return {'ok': True, 'on': on, 'until': int(f['until']) if on else 0, 'left': max(0, int(float(f['until']) - now)) if on else 0}


CLIENT_TYPES = ('error', 'rejection', 'console', 'api', 'page')
CLIENT_TEXT = {'msg': 500, 'url': 200, 'method': 8, 'where': 200, 'trace': 900, 'page': 200}


def client(payload, now=None):
    """what the web pages saw, handed over by the API in small pieces (configd takes 4 KB a call)"""
    import base64
    now = time.time() if now is None else now
    if state(now)['on'] is False:
        return {'ok': True, 'on': False, 'kept': 0}
    try:
        raw = base64.urlsafe_b64decode(str(payload) + '=' * (-len(str(payload)) % 4))
        events = json.loads(raw.decode('utf-8', 'replace'))
    except (ValueError, TypeError):
        return {'ok': False, 'error': 'not a list of events'}
    if not isinstance(events, list):
        return {'ok': False, 'error': 'not a list of events'}
    cmax = client_max(cap_bytes())
    if _size(CLIENT) > cmax:
        # full: keep the newer half, so the oldest go first (as the page says)
        try:
            with open(LOCK, 'a') as lk:
                fcntl.flock(lk, fcntl.LOCK_EX)
                with open(CLIENT, 'rb') as f:
                    f.seek(-(cmax // 2), 2)
                    tail = f.read()
                tail = tail[tail.find(b'\n') + 1:]
                with open(CLIENT + '.tmp', 'wb') as f:
                    f.write(tail)
                os.chmod(CLIENT + '.tmp', 0o600)
                os.replace(CLIENT + '.tmp', CLIENT)
        except OSError:
            return {'ok': True, 'on': True, 'kept': 0, 'full': True}
    rows = []
    for e in events[:200]:
        if not isinstance(e, dict) or e.get('type') not in CLIENT_TYPES:
            continue
        t = e.get('t')
        row = {'t': round(float(t), 3) if isinstance(t, (int, float)) and abs(t - now) < 7 * 86400 else round(now, 3),
               'src': 'browser', 'kind': 'client', 'type': e['type']}
        for k, n in CLIENT_TEXT.items():
            v = e.get(k)
            if isinstance(v, (str, int, float)) and str(v) != '':
                v = re.sub(r'[\x00-\x08\x0b-\x1f\x7f]', ' ', str(v))
                if k in ('url', 'page'):
                    v = v.split('?', 1)[0].split('#', 1)[0]
                row[k] = scrub_text(v, n)
        for k in ('status', 'ms'):
            if isinstance(e.get(k), (int, float)):
                row[k] = round(float(e[k]), 1)
        rows.append(row)
    if rows:
        os.makedirs(DIR, mode=0o700, exist_ok=True)
        with open(LOCK, 'a') as lk:
            fcntl.flock(lk, fcntl.LOCK_EX)
            _append(CLIENT, ''.join(json.dumps(r, separators=(',', ':'), ensure_ascii=False) + '\n' for r in rows))
    return {'ok': True, 'on': True, 'kept': len(rows)}


EXPORT_NAME = re.compile(r'^unisense-devlog-\d{8}-\d{6}\.tar\.gz$')


def fetch(name, offset=0):
    """a piece of an export, for the API to hand to the browser (base64: configd answers in text;
    in pieces: an export can be large, and neither side should hold all of it)"""
    import base64
    name = str(name or '')
    path = os.path.join(EXPORTS, name)
    try:
        offset = max(0, int(offset or 0))
    except (TypeError, ValueError):
        return {'ok': False, 'error': 'bad offset'}
    if not EXPORT_NAME.match(name) or not os.path.isfile(path):
        return {'ok': False, 'error': 'no such export'}
    with open(path, 'rb') as f:
        f.seek(0, 2)
        size = f.tell()
        f.seek(offset)
        data = f.read(FETCH_CHUNK)
    return {'ok': True, 'name': name, 'size': size, 'offset': offset, 'next': offset + len(data),
            'data': base64.b64encode(data).decode()}


def set_size(mb, now=None):
    try:
        mb = int(mb)
    except (TypeError, ValueError):
        mb = -1
    if mb not in SIZES:
        return {'ok': False, 'error': 'size must be one of 20, 100, 500, 2000 MB or 0 (no limit)'}
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    with open(SETTINGS + '.tmp', 'w') as f:
        json.dump({'mb': mb}, f)
    os.replace(SETTINGS + '.tmp', SETTINGS)
    with open(LOCK, 'a') as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        prune(cap_bytes(mb))
    return status(now)


def start(hours, now=None):
    import platform
    now = time.time() if now is None else now
    try:
        hours = int(hours)
    except (TypeError, ValueError):
        return {'ok': False, 'error': 'hours must be one of 1, 6, 24'}
    if hours not in HOURS:
        return {'ok': False, 'error': 'hours must be one of 1, 6, 24'}
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    prev = read_flag()
    flag = {'until': now + hours * 3600, 'started': (prev or {}).get('started', now) if prev else now, 'hours': hours}
    tmp = FLAG + '.tmp'
    with open(tmp, 'w') as fh:
        json.dump(flag, fh)
    os.replace(tmp, FLAG)
    _log_direct('start', hours=hours, unisense=version(), opnsense=opnsense_version(),
                python=platform.python_version(), system=platform.system() + ' ' + platform.release())
    return status(now)


def stop(now=None):
    if os.path.exists(FLAG):
        try:
            os.unlink(FLAG)
        except OSError:
            pass
        _log_direct('stop', reason='stopped by hand')
    return status(now)


def clear(now=None):
    import shutil
    if job_state().get('running'):
        return dict(status(now), ok=False, error='an export is being prepared: wait for it to finish')
    for p in log_files() + [CLIENT, ERRORS]:
        try:
            os.unlink(p)
        except OSError:
            pass
    shutil.rmtree(EXPORTS, ignore_errors=True)
    return status(now)


# --------------------------------------------------------------- snapshot
def _run(args, timeout=5):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:  # noqa: BLE001
        return ''


def opnsense_version():
    for p in ('/usr/local/opnsense/version/core', '/usr/local/opnsense/version/opnsense'):
        try:
            with open(p) as f:
                d = json.load(f)
            v = d.get('product_version') or d.get('CORE_PKGVERSION')
            if v:
                return v
        except (OSError, ValueError):
            pass
    return _run(['opnsense-version', '-v']).strip()


def _tail(path, match=None, lines=150, chunk=2 * 1024 * 1024):
    try:
        with open(path, 'rb') as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - chunk))
            text = f.read().decode('utf-8', 'replace')
    except OSError:
        return []
    rows = text.splitlines()
    if match:
        rows = [r for r in rows if match.lower() in r.lower()]
    return [scrub_text(r, 500) for r in rows[-lines:]]


def _xml_dict(node):
    kids = list(node)
    if not kids:
        return (node.text or '').strip()
    out = {}
    for c in kids:
        v = _xml_dict(c)
        if c.tag in out:
            if not isinstance(out[c.tag], list):
                out[c.tag] = [out[c.tag]]
            out[c.tag].append(v)
        else:
            out[c.tag] = v
    return out


def snapshot():
    import platform
    import shutil
    snap = {'taken': int(time.time()), 'unisense': version(), 'opnsense': opnsense_version(),
            'python': platform.python_version(), 'system': platform.system() + ' ' + platform.release(),
            'machine': platform.machine()}
    sysctl = {}
    for key in ('hw.model', 'hw.ncpu', 'hw.physmem', 'hw.usermem', 'kern.boottime', 'vm.stats.vm.v_free_count',
                'hw.pagesize'):
        v = _run(['sysctl', '-n', key]).strip()
        if v:
            sysctl[key] = v
    snap['sysctl'] = sysctl
    try:
        snap['load'] = [round(x, 2) for x in os.getloadavg()]
    except OSError:
        pass
    disks = {}
    for p in ('/', '/var', DB_DIR):
        try:
            u = shutil.disk_usage(p)
            disks[p] = {'total_mb': u.total // 1048576, 'free_mb': u.free // 1048576}
        except OSError:
            pass
    snap['disk'] = disks
    files = []
    for top, dirs, names in os.walk(DB_DIR):
        if os.path.abspath(top).startswith(os.path.abspath(DIR)):
            dirs[:] = []
            continue
        for n in sorted(names):
            p = os.path.join(top, n)
            try:
                st = os.stat(p)
            except OSError:
                continue
            files.append({'file': os.path.relpath(p, DB_DIR), 'size': st.st_size, 'modified': int(st.st_mtime)})
            if len(files) >= 400:
                break
    snap['unisense_files'] = files
    try:
        with open(os.path.join(DB_DIR, 'update.json')) as f:
            snap['update'] = scrub(json.load(f))
    except (OSError, ValueError):
        pass
    try:                                        # access points: how each one does, without names or networks
        with open(os.path.join(DB_DIR, 'accesspoints', 'state.json')) as f:
            aps = json.load(f)['aps'].values()
        snap['access_points'] = []
        for a in aps:
            i = a.get('info') or {}
            snap['access_points'].append({
                'ok_ago_s': int(time.time() - a['ok_at']) if a.get('ok_at') else None, 'error': a.get('error') or a.get('names_error') or '',
                'model': i.get('model'), 'os': i.get('os'), 'uniwrt': i.get('uniwrt'), 'router': i.get('router'), 'addresses': len(i.get('macs') or []),
                'devices': len(a.get('sta') or []), 'without_signal': sum(1 for s in a.get('sta') or [] if s[4] is None),
                'radios': [[r.get('band'), r.get('channel'), r.get('busy'), r.get('up'), r.get('clients')] for r in i.get('radios') or []]})
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError):
        pass
    try:
        import xml.etree.ElementTree as ET
        root = ET.parse(CONFIG).getroot()
        node = root.find('OPNsense/unisense')
        if node is not None:
            snap['settings'] = scrub(_xml_dict(node))
        snap['theme'] = (root.findtext('theme') or '').strip()
        snap['webgui'] = {k: (root.findtext('system/webgui/' + k) or '').strip() for k in ('protocol', 'port', 'interfaces', 'disablehttpredirect')}
        # OPNsense only leaves a "nobind" address alone when its configuration has the loopback as an interface
        snap['loopback'] = {'interface': root.find('interfaces/lo0') is not None, 'nobind': [(v.findtext('nobind') or '').strip() for v in root.iterfind('virtualip/vip')
                                                                                         if (v.findtext('interface') or '').strip() == 'lo0']}
        snap['hostname'] = (root.findtext('system/hostname') or '').strip()
    except Exception:  # noqa: BLE001
        pass
    # who listens on the ports of the web GUI and the block page, and how the block page is
    snap['listeners'] = [' '.join([f[1], f[5]]) for f in (x.split() for x in _run(
        [os.environ.get('UNISENSE_SOCKSTAT', '/usr/bin/sockstat'), '-4', '-6', '-l', '-q', '-P', 'tcp', '-p', '80,443,18080,18443']).splitlines()) if len(f) >= 6][:40]
    try:
        snap['block_page'] = json.loads(_run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'blockpage.py'), 'status'], 15))
    except ValueError:
        snap['block_page'] = None
    # the cron model's jobs (UniSense's are there) go to the "nobody" tab; the legacy ones to "root"
    tabs = os.environ.get('UNISENSE_CRON_TABS', '/var/cron/tabs')
    snap['cron'] = []
    for tab in ('nobody', 'root'):
        try:
            with open(os.path.join(tabs, tab)) as f:
                snap['cron'] += [' '.join(line.split()) for line in f
                                 if 'unisense' in line.lower() and not line.lstrip().startswith('#')]
        except OSError:
            pass
    tables = _run(['pfctl', '-vvsTables'], timeout=10)
    if tables:
        keep, take = [], False
        for line in tables.splitlines():
            if not line.startswith((' ', '\t')):
                take = 'unisense' in line
            if take:
                keep.append(line.rstrip())
        snap['pf_tables'] = keep[:300]
    snap['update_log'] = _tail(os.path.join(DB_DIR, 'update.log'), lines=60)
    snap['configd_log'] = _tail('/var/log/configd/latest.log', 'unisense', 200)
    snap['php_errors'] = _tail('/tmp/PHP_errors.log', 'unisense', 100)
    snap['devlog'] = read_flag() or {}
    return snap


# --------------------------------------------------------------- anonymising
_V4 = re.compile(r'(?<![\d.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![\d.])')
# an address may stand beside a colon that isn't part of it: "dev:<mac>|", "ip:<v6>", "<mac>: timed out", "<mac>:386:-305" (a place on the map)
_FROM = r'(?:(?<![0-9A-Fa-f:])|(?<=[G-Zg-z]:))'
_TO = r'(?![0-9A-Fa-f]|:[0-9A-Fa-f:])'
_MAC = re.compile(_FROM + r'[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}(?:%s|(?=:-?\d{1,5}:-?\d{1,5}(?![\w:])))' % _TO)
_V6 = re.compile(_FROM + r'(?!:[^:])(?:[0-9A-Fa-f]{0,4}:){3,7}[0-9A-Fa-f]{1,4}' + _TO)
NAME_KEYS = {'name', 'label', 'host', 'hostname', 'device', 'descr', 'description', 'names'}
FIXED_KEYS = {'src', 'cmd', 'kind', 'fn', 'type', 'method', 'page', 't', 'pid'}   # the record's own structure
NO_NAME_KEYS = {'url', 'where', 'run', 'args', 'trace'}                       # addresses yes, names no
DOMAIN_KEYS = {'allow', 'allow_for', 'block', 'extras'}            # your own allowed and blocked sites: how many, not which
_FLUSH = re.compile(r'(flush:)([^,\s\'"]+)')
KEEP_IPS = {'0.0.0.0', '127.0.0.1', '255.255.255.255', '::1', '::'}


class Anon:
    """replaces addresses and device names by stable tokens: lan-ip-3, pub-ip-12, mac-2, name-5"""

    def __init__(self, hostname=''):
        self.seen = {}
        self.count = {}
        self.hostname = hostname
        self.names = []
        self.names_rx = None

    def learn(self, v, key=''):
        """collect the device names first, so they are also replaced inside messages"""
        if isinstance(v, dict):
            for k, x in v.items():
                self.learn(x, k)
        elif isinstance(v, list):
            for x in v:
                self.learn(x, key)
        elif isinstance(v, str) and key.lower() in NAME_KEYS:
            name = v.strip()
            if len(name) >= 3 and not _V4.fullmatch(name) and name not in self.names:
                self.names.append(name)

    def _names(self, s):
        if self.names and self.names_rx is None:
            # whole words only, and not inside a file name or a path (shield.py, /api/unisense/shield/)
            self.names_rx = re.compile('(?<![\\w./-])(?:%s)(?![\\w/-]|\\.\\w)' % '|'.join(
                re.escape(n) for n in sorted(self.names, key=len, reverse=True)), re.I)
        if self.names_rx is None:
            return s
        return self.names_rx.sub(lambda m: self.token('name', m.group(0)), s)

    def token(self, kind, value):
        key = (kind, value.lower())
        if key not in self.seen:
            self.count[kind] = self.count.get(kind, 0) + 1
            self.seen[key] = '%s-%d' % (kind, self.count[kind])
        return self.seen[key]

    def _ip(self, m):
        import ipaddress
        s = m.group(0)
        if s in KEEP_IPS:
            return s
        try:
            a = ipaddress.ip_address(s)
        except ValueError:
            return s
        kind = 'lan-ip' if (a.is_private or a.is_link_local) else 'pub-ip'
        return self.token(kind, s)

    def text(self, s, names=True):
        s = _FLUSH.sub(lambda m: m.group(1) + self.token('site', m.group(2)), s)
        s = _MAC.sub(lambda m: self.token('mac', m.group(0).replace('-', ':')), s)
        s = _V4.sub(self._ip, s)
        s = _V6.sub(self._ip, s)
        if self.hostname and len(self.hostname) > 2:
            s = re.sub('(?<![\\w-])%s(?![\\w-])' % re.escape(self.hostname), 'firewall', s, flags=re.I)
        return self._names(s) if names else s

    def __call__(self, v, key=''):
        k = str(key).lower()
        if isinstance(v, dict):
            return {self.text(kk, names=False) if isinstance(kk, str) and ':' in kk else kk: self(x, kk) for kk, x in v.items()}
        if isinstance(v, list):
            return [self(x, key) for x in v]
        if isinstance(v, str):
            if k in FIXED_KEYS:
                return v
            if k in DOMAIN_KEYS:
                n = len([x for x in re.split(r'[\s,]+', v) if x.strip()])
                return '(%d entr%s)' % (n, 'y' if n == 1 else 'ies')
            if k in NAME_KEYS and v.strip() and not _V4.fullmatch(v.strip()):
                return self.token('name', v.strip())
            return self.text(v, names=k not in NO_NAME_KEYS)
        return v


# --------------------------------------------------------------- summary
def _when(t):
    try:
        return time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(float(t)))
    except (TypeError, ValueError):
        return '?'


def _pct(values, p):
    if not values:
        return 0
    v = sorted(values)
    return v[min(len(v) - 1, int(round(p / 100.0 * (len(v) - 1))))]


class Summary:
    """the digest, built one event at a time (a long recording never has to fit in memory)"""

    def __init__(self):
        self.n = 0
        self.t0 = self.t1 = None
        self.versions = None
        self.seen_versions = []     # UniSense versions, oldest first
        self.recorded = 0.0         # seconds actually recorded (start → stop), over every recording
        self.on_since = None
        self.limit = 0.0
        self.recordings = 0
        self.groups = {}
        self.per = {}
        self.slow = []
        self.runs = 0
        self.ex = {}
        self.net = {}
        self.api = {}
        self.asleep = 0
        self.wifi = []
        self.fx = {}

    def _span(self, t):
        """the open recording's time up to t, at most its hours (one that ran out may leave no stop)"""
        d = max(0, t - self.on_since)
        return min(d, self.limit) if self.limit else d

    def _version(self, v):
        if v in self.seen_versions:
            self.seen_versions.remove(v)
        self.seen_versions.append(v)

    def add(self, r):
        import heapq
        self.n += 1
        t = r.get('t') or 0
        if r.get('src') == 'devlog' and r.get('reason') == 'time up' and self.on_since is not None and self.limit:
            t = min(t, self.on_since + self.limit)       # noticed only when somebody looked: it ended before that
        self.t0 = t if self.t0 is None or t < self.t0 else self.t0
        self.t1 = t if self.t1 is None or t > self.t1 else self.t1
        k = r.get('kind')
        if r.get('src') == 'devlog' and k == 'start':
            if self.on_since is not None:
                self.recorded += self._span(t)
            self.on_since = t
            self.limit = float(r.get('hours') or 0) * 3600   # it stops by itself then (0: until stopped)
            self.recordings += 1
            if r.get('unisense'):
                # the newest versions; earlier UniSense versions are named after them
                self.versions = (r.get('unisense'), r.get('opnsense') or '?', r.get('python') or '?', r.get('system') or '?')
                self._version(r['unisense'])
        elif r.get('src') == 'devlog' and k == 'stop' and self.on_since is not None:
            self.recorded += self._span(t)
            self.on_since = None
        elif r.get('src') == 'update' and k == 'exec' and r.get('rc') == 0 and self.versions:
            m = re.search(r' install --version (\d[\w.]*)', str(r.get('run')))
            if m:                                        # updated while recording
                self.versions = (m.group(1),) + self.versions[1:]
                self._version(m.group(1))
        bad = k in ERROR_KINDS or (k == 'end' and r.get('code') not in (0, None, False, 'crash')) or \
            (k == 'client' and r.get('type') in ('error', 'rejection', 'console'))
        if bad:
            msg = r.get('msg') or r.get('error') or r.get('text') or ('exit code %s' % r.get('code'))
            key = (r.get('src'), r.get('cmd') if k != 'client' else r.get('page'), k, str(msg)[:160])
            g = self.groups.get(key)
            if g is None:
                if len(self.groups) >= 5000:        # a flood of different messages: keep counting the known ones
                    return
                g = self.groups[key] = {'n': 0, 'first': t, 'last': t, 'trace': ''}
            g['n'] += 1
            g['first'] = min(g['first'], t)
            g['last'] = max(g['last'], t)
            if r.get('trace') and not g['trace']:
                g['trace'] = r['trace']
        if k == 'end':
            self.runs += 1
            ms = r.get('ms') or 0
            p = self.per.setdefault((r.get('src'), r.get('cmd')), {'ms': [], 'rss': 0, 'bad': 0})
            p['ms'].append(ms)
            p['rss'] = max(p['rss'], r.get('max_rss_kb') or 0)
            if r.get('code') not in (0, None, False):
                p['bad'] += 1
            item = (ms, t, r.get('src'), r.get('cmd'), r.get('cpu_ms') or 0)
            if len(self.slow) < 12:
                heapq.heappush(self.slow, item)
            elif item > self.slow[0]:
                heapq.heapreplace(self.slow, item)
            for f in r.get('functions') or []:
                x = self.fx.setdefault(f.get('fn'), {'total': 0.0, 'own': 0.0, 'runs': 0})
                x['total'] += f.get('total_ms') or 0
                x['own'] += f.get('own_ms') or 0
                x['runs'] += 1
        elif k == 'exec':
            words = str(r.get('run') or '').split()
            head = ' '.join([os.path.basename(words[0])] + words[1:2]) if words else '?'
            if r.get('error'):
                head += ' (could not start)'
            e = self.ex.setdefault(head, {'n': 0, 'sum': 0.0, 'max': 0.0, 'bad': 0})
            ms = r.get('ms') or 0
            e['n'] += 1
            e['sum'] += ms
            e['max'] = max(e['max'], ms)
            if r.get('rc') not in (0, None) or r.get('error'):
                e['bad'] += 1
        elif k in ('net', 'net-error'):
            m = re.match(r'^[a-z]+://([^/]+)', str(r.get('url') or ''), re.I)
            host = m.group(1) if m else str(r.get('url'))[:40]
            n = self.net.setdefault(host, {'n': 0, 'bad': 0, 'sum': 0.0, 'max': 0.0})
            ms = r.get('ms') or 0
            n['n'] += 1
            n['sum'] += ms
            n['max'] = max(n['max'], ms)
            if k == 'net-error':
                n['bad'] += 1
        elif k == 'note' and r.get('src') == 'wifi':
            self.wifi = (self.wifi + [(t, str(r.get('msg') or '')[:200])])[-40:]
        elif k == 'client' and r.get('type') == 'api' and (r.get('ms') or 0) > 600000:
            self.asleep += 1                            # no call takes ten minutes: the computer slept while it waited
        elif k == 'client' and r.get('type') == 'api':
            a = self.api.setdefault(str(r.get('url'))[:80], {'n': 0, 'bad': 0, 'none': 0, 'sum': 0.0, 'max': 0.0})
            ms = r.get('ms') or 0
            a['n'] += 1
            a['sum'] += ms
            a['max'] = max(a['max'], ms)
            try:
                st = int(r.get('status') or 0)
            except (TypeError, ValueError):
                st = -1
            if st == 0:
                # no answer: the page was left (or reloaded) while it waited, or the connection dropped
                a['none'] += 1
            elif not (200 <= st < 400):
                a['bad'] += 1

    def text(self):
        if not self.n:
            return 'UniSense dev log summary\n\nNothing was recorded.\n'
        lines = []
        w = lines.append
        w('UniSense dev log summary')
        rec = self.recorded + (self._span(self.t1) if self.on_since is not None else 0)
        if not self.recordings:
            rec = self.t1 - self.t0
        w('Recorded %s → %s: %.1f h recorded%s, %d events, %d tool runs' % (
            _when(self.t0), _when(self.t1), rec / 3600.0,
            ' in %d recordings' % self.recordings if self.recordings > 1 else '', self.n, self.runs))
        if self.versions:
            v = self.versions
            earlier = [x for x in self.seen_versions if x != v[0]]
            w('Versions: UniSense %s, OPNsense %s, Python %s, %s%s' % (
                v[0], v[1], v[2], v[3], ' (earlier: %s)' % ', '.join(earlier) if earlier else ''))
        w('')
        w('== Problems (%d)' % sum(g['n'] for g in self.groups.values()))
        if not self.groups:
            w('  none')
        for (src, cmd, kind, msg), g in sorted(self.groups.items(), key=lambda kv: -kv[1]['n'])[:40]:
            w('  %3d× %s %s [%s] %s' % (g['n'], src, cmd or '', kind, msg))
            w('       first %s, last %s' % (_when(g['first']), _when(g['last'])))
            if g['trace']:
                for tl in g['trace'].strip().splitlines()[-6:]:
                    w('       | ' + tl)
        w('')
        if self.wifi:
            w('== Wi-Fi changes on the access points, and how they ended')
            for t, said in self.wifi:
                w('  %s  %s' % (_when(t), said))
            w('')
        w('== Tool runs (count, average, 95th percentile, slowest, peak memory)')
        for (src, cmd), p in sorted(self.per.items(), key=lambda kv: -max(kv[1]['ms'])):
            ms = p['ms']
            w('  %-12s %-10s %5d runs  avg %7.0f ms  p95 %7.0f ms  max %7.0f ms  %6.1f MB%s' % (
                src, cmd or '-', len(ms), sum(ms) / len(ms), _pct(ms, 95), max(ms), p['rss'] / 1024.0,
                ('  (%d failed)' % p['bad']) if p['bad'] else ''))
        w('')
        w('== Slowest runs')
        for ms, t, src, cmd, cpu in sorted(self.slow, reverse=True):
            w('  %s  %-12s %-10s %8.0f ms  cpu %6.0f ms' % (_when(t), src, cmd or '-', ms, cpu))
        if self.ex:
            w('')
            w('== Commands run (count, average, slowest, non-zero exit)')
            for head, e in sorted(self.ex.items(), key=lambda kv: -kv[1]['sum'])[:25]:
                w('  %-40s %5d  avg %6.0f ms  max %6.0f ms  %s' % (head[:40], e['n'], e['sum'] / e['n'], e['max'], e['bad'] or ''))
        if self.net:
            w('')
            w('== Web requests (count, failed, average, slowest)')
            for host, n in sorted(self.net.items(), key=lambda kv: -kv[1]['n'])[:25]:
                w('  %-40s %5d  %3d failed  avg %6.0f ms  max %6.0f ms' % (host[:40], n['n'], n['bad'], n['sum'] / n['n'], n['max']))
        if self.api:
            w('')
            w('== Browser: API calls that failed or were slow (count, failed, no answer: the page was left, average, slowest)')
            for url, a in sorted(self.api.items(), key=lambda kv: (-kv[1]['bad'], -kv[1]['max']))[:25]:
                w('  %-60s %5d  %3d failed  %3d no answer  avg %6.0f ms  max %6.0f ms' % (
                    url, a['n'], a['bad'], a.get('none', 0), a['sum'] / a['n'], a['max']))
        if self.asleep:
            w('  (%d more were open while the computer slept: not counted)' % self.asleep)
        if self.fx:
            w('')
            w('== Where the time goes (functions, sampled, summed over runs: in the function itself, with what it called)')
            for fn, x in sorted(self.fx.items(), key=lambda kv: -kv[1]['own'])[:30]:
                w('  %-50s own %8.0f ms  total %8.0f ms  in %d runs' % (fn[:50], x['own'], x['total'], x['runs']))
        return '\n'.join(lines) + '\n'


def summarize(records):
    sm = Summary()
    for r in records:
        sm.add(r)
    return sm.text()


# --------------------------------------------------------------- export
README = """UniSense dev logs
=================

devlog.jsonl   one event per line, oldest first (tools on the firewall and the web pages)
snapshot.json  the firewall when the export was made: versions, hardware, UniSense
               settings (secrets removed), files, pf tables, recent configd lines
summary.txt    a digest: problems first, then timings

Passwords, API keys, tokens, notification topics and e-mail addresses were
masked when the events were recorded.%s

Event kinds: start/end (a tool run, with ms, cpu_ms, load_ms (starting Python), max_rss_kb, code and the
time spent in its functions), say (a tool's own warning line), exec (a command
it ran), net/net-error (a web request), mail/mail-error, span, error, crash
(with its traceback), client (the browser: error, rejection, console, api, page).
"""


class _Reader:
    """events from the log files, oldest first, counting the bytes read (for the progress)"""

    def __init__(self):
        self.read = 0

    def lines(self, path, client=False):
        try:
            f = open(path, 'rb')
        except OSError:
            return
        with f:
            for raw in f:
                self.read += len(raw)
                line = raw.strip()
                if not line:
                    continue
                try:
                    r = json.loads(line.decode('utf-8', 'replace'))
                except ValueError:
                    continue
                if not isinstance(r, dict):
                    continue
                if client:
                    r.setdefault('kind', 'client')
                    r.setdefault('src', 'browser')
                    r = scrub(r)
                yield r

    def server(self):
        for p in log_files():
            yield from self.lines(p)

    def events(self):
        import heapq
        return heapq.merge(self.server(), self.lines(CLIENT, True), key=lambda r: r.get('t') or 0)


def all_records():
    return list(_Reader().events())


def job_state(now=None):
    """the export being built in the background, if any"""
    try:
        with open(JOB) as f:
            j = json.load(f)
    except (OSError, ValueError):
        return {}
    if not isinstance(j, dict):
        return {}
    if j.get('running'):
        try:
            os.kill(int(j.get('pid')), 0)
        except (OSError, ValueError, TypeError):
            j.update(running=False, ok=False, error='the export stopped before it finished')
    return j


def _job(**fields):
    try:
        os.makedirs(EXPORTS, mode=0o700, exist_ok=True)
        with open(JOB + '.tmp', 'w') as f:
            json.dump(fields, f)
        os.replace(JOB + '.tmp', JOB)
    except OSError:
        pass


def export(anon=True, now=None, progress=None):
    """build the archive, streaming: the events are read twice (once to learn the device names when
    anonymising, once to write), never all held at once"""
    import io
    import tarfile
    now = time.time() if now is None else now
    expire(now)
    total = sum(_size(p) for p in log_files()) + _size(CLIENT)
    free, need = disk()
    if free is not None and free - total * 1.3 < need:
        return {'ok': False, 'error': 'not enough free disk space for the export (it needs about %d MB, and %d MB must stay free)'
                % (total * 1.3 // MB + 1, need // MB)}
    passes = 2 if anon else 1
    tick = [0.0]

    def report(rd, done_passes):
        if progress and time.time() - tick[0] > 0.5:
            tick[0] = time.time()
            progress(min(99, int(100 * (done_passes * total + rd.read) / max(1, passes * total))))

    snap = snapshot()
    a = None
    note = ''
    if anon:
        a = Anon(snap.get('hostname') or '')
        a.learn(snap)
        rd = _Reader()
        for r in rd.events():
            a.learn(r)
            report(rd, 0)
        snap = a(snap)
        note = ('\nDevice addresses, MAC addresses and names were replaced by tokens that stay the\n'
                'same within this export (lan-ip-3 is always the same device), and your own\n'
                'allowed and blocked sites by how many there are.')
    snap.pop('hostname', None)
    os.makedirs(EXPORTS, mode=0o700, exist_ok=True)
    name = 'unisense-devlog-%s.tar.gz' % time.strftime('%Y%m%d-%H%M%S', time.localtime(now))
    path = os.path.join(EXPORTS, name)
    body = path + '.jsonl.tmp'
    sm = Summary()
    rd = _Reader()
    try:
        with open(body, 'w', encoding='utf-8', errors='replace') as out:
            for r in rd.events():
                if a is not None:
                    r = a(r)
                sm.add(r)
                out.write(json.dumps(r, separators=(',', ':'), default=str, ensure_ascii=False) + '\n')
                report(rd, passes - 1)
        small = {
            'README.txt': (README % note).encode(),
            'summary.txt': sm.text().encode('utf-8', 'replace'),
            'snapshot.json': json.dumps(snap, indent=1, default=str, ensure_ascii=False).encode('utf-8', 'replace'),
        }
        tmp = path + '.tmp'
        with tarfile.open(tmp, 'w:gz', compresslevel=6) as tar:
            for n, data in small.items():
                ti = tarfile.TarInfo('unisense-devlog/' + n)
                ti.size = len(data)
                ti.mtime = int(now)
                ti.mode = 0o644
                tar.addfile(ti, io.BytesIO(data))
            ti = tar.gettarinfo(body, 'unisense-devlog/devlog.jsonl')
            ti.mtime, ti.mode, ti.uid, ti.gid, ti.uname, ti.gname = int(now), 0o644, 0, 0, '', ''
            with open(body, 'rb') as f:
                tar.addfile(ti, f)
        os.replace(tmp, path)
    finally:
        for p in (body, path + '.tmp'):
            try:
                os.unlink(p)
            except OSError:
                pass
    for old in exports()[KEEP_EXPORTS:]:
        try:
            os.unlink(os.path.join(EXPORTS, old['name']))
        except OSError:
            pass
    _log_direct('export', file=name, anon=bool(anon), events=sm.n)
    return {'ok': True, 'name': name, 'size': os.path.getsize(path), 'events': sm.n}


def export_start(anon=True):
    """for the page: build the export in the background (a long recording can take minutes),
    the page follows it in status()['job']"""
    if job_state().get('running'):
        return {'ok': True, 'started': False, 'busy': True, 'job': job_state()}
    os.makedirs(EXPORTS, mode=0o700, exist_ok=True)
    p = subprocess.Popen([sys.executable, os.path.abspath(__file__), 'export_job', '1' if anon else '0'],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True, close_fds=True)
    _job(running=True, pid=p.pid, started=int(time.time()), pct=0, anon=bool(anon))
    return {'ok': True, 'started': True, 'job': job_state()}


def export_job(anon=True):
    started = int(time.time())
    base = dict(running=True, pid=os.getpid(), started=started, anon=bool(anon))
    _job(pct=0, **base)
    try:
        out = export(anon, progress=lambda pct: _job(pct=pct, **base))
    except Exception as e:  # noqa: BLE001
        out = {'ok': False, 'error': 'could not build the export: %s' % e}
    _job(running=False, pid=os.getpid(), started=started, anon=bool(anon), pct=100, done=int(time.time()),
         ok=bool(out.get('ok')), name=out.get('name'), size=out.get('size'), error=out.get('error'))
    return out


def read_any(path):
    """records from a .jsonl log or an exported .tar.gz"""
    import tarfile
    if path.endswith(('.tar.gz', '.tgz')):
        with tarfile.open(path) as tar:
            for m in tar.getmembers():
                if m.name.endswith('devlog.jsonl'):
                    for line in tar.extractfile(m):
                        line = line.strip()
                        if line:
                            yield json.loads(line.decode('utf-8', 'replace'))
        return
    yield from _read_jsonl(path)


def main(argv):
    cmd = argv[1] if len(argv) > 1 else 'status'
    arg = argv[2] if len(argv) > 2 else ''
    if cmd == 'status':
        out = status()
    elif cmd == 'state':
        out = state()
    elif cmd == 'client':
        out = client(arg)
    elif cmd == 'fetch':
        out = fetch(arg, argv[3] if len(argv) > 3 else 0)
    elif cmd == 'size':
        out = set_size(arg)
    elif cmd == 'export_start':
        out = export_start(anon=(arg != '0'))
    elif cmd == 'export_job':
        return 0 if export_job(anon=(arg != '0')).get('ok') else 1
    elif cmd == 'start':
        out = start(arg)
    elif cmd == 'stop':
        out = stop()
    elif cmd == 'clear':
        out = clear()
    elif cmd == 'export':
        try:
            out = export(anon=(arg != '0'))
        except Exception as e:  # noqa: BLE001
            out = {'ok': False, 'error': 'could not build the export: %s' % e}
    elif cmd == 'note':
        out = note(arg, argv[3] if len(argv) > 3 else 0, argv[4] if len(argv) > 4 else 0,
                   argv[5] if len(argv) > 5 else '', argv[6:])
    elif cmd == 'summary':
        sys.stdout.write(summarize(read_any(arg) if arg else _Reader().events()))
        return 0
    else:
        print('usage: devlog.py status | state | start 1|6|24 | stop | clear | size MB | export 1|0 | export_start 1|0 |'
              ' fetch NAME [OFFSET] | client B64 | summary [FILE]',
              file=sys.stderr)
        return 2
    print(json.dumps(out))
    return 0 if out.get('ok') else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv))
