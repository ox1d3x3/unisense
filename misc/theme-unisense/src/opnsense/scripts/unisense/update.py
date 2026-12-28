#!/usr/local/bin/python3
"""
    UniSense updates (configd: "unisense update status|check|run <version>")

    update.py status      what is installed, the newest release, whether an update
                          is running and how the last one went; checks GitHub when
                          the last check is older than six hours
    update.py check       check GitHub now
    update.py auto on|off check GitHub by itself (four times a day) or only when asked
    update.py run X.Y.Z   start updating to release X.Y.Z in the background
    update.py apply X.Y.Z (the background job) download that release's installer,
                          check it against the release's SHA256SUMS and run it:
                          install.sh install --version X.Y.Z --no-activate --yes

    The installer is the one people already run from the shell: it downloads the
    release, checks it is complete and swaps the theme in one step, so a failed
    download never leaves half a theme behind. The job runs detached (daemon), so
    it survives the installer restarting configd.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import hashlib
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

REPO = 'ox1d3x3/unisense'
API = os.environ.get('UNISENSE_GH_API', 'https://api.github.com/repos/' + REPO)
RELEASES = os.environ.get('UNISENSE_RELEASES', 'https://github.com/' + REPO + '/releases')
DB_DIR = os.environ.get('UNISENSE_DB', '/var/db/unisense')
STATE = os.path.join(DB_DIR, 'update.json')
LOG = os.path.join(DB_DIR, 'update.log')
PID = os.environ.get('UNISENSE_UPDATE_PID', '/var/run/unisense-update.pid')
VERSION_FILE = os.environ.get('UNISENSE_VERSION_FILE', '/usr/local/opnsense/www/themes/unisense/VERSION')
CHECK_EVERY = 6 * 3600          # releases can come several a day: look four times a day
VERSION_RE = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}$')


def noted(where, e):
    """tell the dev logs (when they record) about an error handled here"""
    try:
        import devlog
        devlog.caught(where, e)
    except Exception:  # noqa: BLE001
        pass


def vtuple(v):
    v = str(v or '').strip().lstrip('v')
    return tuple(int(x) for x in v.split('.')) if VERSION_RE.match(v) else None


def is_newer(latest, current):
    a, b = vtuple(latest), vtuple(current)
    return bool(a and b and a > b)


def current_version(path=VERSION_FILE):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ''


def load(path=STATE):
    try:
        with open(path) as f:
            d = json.load(f)
        if not isinstance(d, dict):
            return {}
        if not isinstance(d.get('checked') or 0, (int, float)):
            d.pop('checked')
        if not isinstance(d.get('last') or {}, dict):
            d.pop('last')
        return d
    except (OSError, ValueError):
        return {}


def save(d, path=STATE):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix='.update.')
    with os.fdopen(fd, 'w') as f:
        json.dump(d, f)
    os.replace(tmp, path)


CA_FILES = ('/usr/local/etc/ssl/cert.pem', '/etc/ssl/cert.pem', '/usr/local/share/certs/ca-root-nss.crt')


def fetch(url, timeout=10):
    """HTTPS with the firewall's own certificate store; FreeBSD fetch(1) if Python's TLS can't"""
    ctx = None
    for ca in CA_FILES:
        if url.startswith('https') and os.path.exists(ca):
            ctx = ssl.create_default_context(cafile=ca)
            break
    req = urllib.request.Request(url, headers={'User-Agent': 'UniSense-updater', 'Accept': 'application/vnd.github+json'})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.read(2 * 1024 * 1024)
    except (urllib.error.URLError, ssl.SSLError, OSError):
        if not os.path.exists('/usr/bin/fetch'):
            raise
        r = subprocess.run(['/usr/bin/fetch', '-q', '-T', str(timeout), '-o', '-', url], capture_output=True, timeout=timeout + 5)
        if r.returncode != 0:
            raise
        return r.stdout[:2 * 1024 * 1024]


def check(st, now, get=fetch):
    """ask GitHub for the newest release; on failure keep what we knew and say why"""
    st['checked'] = int(now)
    try:
        rel = json.loads(get(API + '/releases/latest'))
        tag = str(rel.get('tag_name') or '').lstrip('v')
        if not vtuple(tag):
            raise ValueError('unexpected release name: %s' % tag[:40])
        st.update({'latest': tag, 'url': rel.get('html_url') or RELEASES + '/tag/v' + tag,
                   'published': rel.get('published_at') or '', 'error': None})
    except Exception as e:  # offline, rate limited, GitHub down: never fatal
        st['error'] = (str(getattr(e, 'reason', '') or e) or e.__class__.__name__)[:160]
        noted('update check', e)
    return st


def running(pid_path=PID):
    try:
        with open(pid_path) as f:
            pid = int(f.read().strip())
        os.kill(pid, 0)
        return True
    except (OSError, ValueError):
        return False


def log_tail(path=LOG, n=12):
    try:
        with open(path, errors='replace') as f:
            lines = [re.sub(r'\x1b\[[0-9;]*m', '', x.rstrip()) for x in f.readlines()]
        return [x for x in lines if x.strip()][-n:]
    except OSError:
        return []


def status(st, now, cur, busy):
    latest = st.get('latest')
    out = {'ok': True, 'current': cur, 'latest': latest, 'available': is_newer(latest, cur) and not busy,
           'url': st.get('url') or '', 'published': st.get('published') or '', 'checked': st.get('checked'),
           'error': st.get('error'), 'running': busy, 'last': st.get('last'), 'auto': st.get('auto', True) is not False}
    last = st.get('last') or {}
    if busy or (last.get('t') and now - last['t'] < 3600):
        out['log'] = log_tail()
    return out


def sums_for(text, name):
    """the sha256 for name in a SHA256SUMS file ("hash  name", "hash *name", "hash  ./name")"""
    for line in (text or '').splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[-1].lstrip('*').lstrip('./') == name and re.match(r'^[0-9a-f]{64}$', parts[0]):
            return parts[0]
    return None


def cmd_status(force=False):
    now = time.time()
    st = load()
    busy = running()
    auto = st.get('auto', True) is not False
    if not busy and (force or (auto and now - (st.get('checked') or 0) > CHECK_EVERY)):
        check(st, now)
        save(st)
    print(json.dumps(status(st, now, current_version(), busy), separators=(',', ':')))


def cmd_auto(value):
    st = load()
    if value in ('on', 'off'):
        st['auto'] = value == 'on'
        save(st)
        out = status(st, time.time(), current_version(), running())
    else:
        out = {'ok': False, 'error': 'on or off'}
    print(json.dumps(out, separators=(',', ':')))


def cmd_run(version):
    v = str(version or '').strip().lstrip('v')
    cur = current_version()
    if not vtuple(v):
        out = {'ok': False, 'error': 'not a version: %s' % v[:20]}
    elif running():
        out = {'ok': False, 'error': 'an update is already running'}
    elif not is_newer(v, cur):
        out = {'ok': False, 'error': 'UniSense %s is already installed' % cur}
    else:
        os.makedirs(DB_DIR, exist_ok=True)
        with open(LOG, 'w') as f:
            f.write('Updating UniSense %s to %s\n' % (cur, v))
        st = load()
        st['last'] = {'version': v, 'from': cur, 't': int(time.time()), 'ok': None}
        save(st)
        subprocess.Popen(['/usr/sbin/daemon', '-f', '-p', PID, '-o', LOG, sys.executable, os.path.abspath(__file__), 'apply', v],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
        out = {'ok': True, 'started': True, 'version': v}
    print(json.dumps(out))


def cmd_apply(version, get=fetch, run=subprocess.call):
    """the background job; everything it prints goes to the log the page shows"""
    v = str(version or '').strip().lstrip('v')
    st = load()
    last = st.get('last') or {'version': v, 'from': current_version(), 't': int(time.time())}
    ok, error = False, None
    try:
        if not vtuple(v):
            raise ValueError('not a version: %s' % v)
        base = '%s/download/v%s/' % (RELEASES, v)
        print('Downloading the installer of release %s' % v, flush=True)
        script = get(base + 'install.sh', 60)
        want = sums_for(get(base + 'SHA256SUMS', 30).decode('utf-8', 'replace'), 'install.sh')
        if not want or hashlib.sha256(script).hexdigest() != want:
            raise ValueError('the installer does not match the release checksums')
        print('Checksum OK', flush=True)
        fd, tmp = tempfile.mkstemp(prefix='unisense-install.', suffix='.sh')
        with os.fdopen(fd, 'wb') as f:
            f.write(script)
        try:
            rc = run(['/bin/sh', tmp, 'install', '--version', v, '--no-activate', '--yes'])
        finally:
            os.unlink(tmp)
        if rc != 0:
            raise RuntimeError('the installer stopped with an error (%s)' % rc)
        ok = current_version() == v
        if not ok:
            raise RuntimeError('the installer finished but %s is installed' % (current_version() or 'nothing'))
        print('UniSense %s is installed. Reload the page.' % v, flush=True)
    except Exception as e:
        error = str(e)[:200]
        print('Update failed: %s' % error, flush=True)
        noted('update to %s' % v, e)
    st = load()
    last.update({'version': v, 'ok': ok, 'error': error, 'done': int(time.time())})
    st['last'] = last
    past = st.get('history')
    st['history'] = (past if isinstance(past, list) else [])[-19:] + [dict(last)]        # for the Activity page
    save(st)
    return ok


if __name__ == '__main__':
    try:  # dev logs: records this run when turned on (see devlog.py)
        import devlog
        devlog.watch('update')
    except Exception:  # noqa: BLE001
        pass
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'status'
    arg = sys.argv[2] if len(sys.argv) > 2 else ''
    if cmd == 'status':
        cmd_status()
    elif cmd == 'check':
        cmd_status(force=True)
    elif cmd == 'auto':
        cmd_auto(arg)
    elif cmd == 'run':
        cmd_run(arg)
    elif cmd == 'apply':
        sys.exit(0 if cmd_apply(arg) else 1)
    else:
        print('usage: update.py status|check|auto on|off|run X.Y.Z', file=sys.stderr)
        sys.exit(2)
