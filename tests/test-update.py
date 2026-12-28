#!/usr/bin/env python3
"""UniSense update tests: version compare, the GitHub check (and when it fails),
the release checksum, the background job (wrong checksum, installer error,
success), status.

    python3 tests/test-update.py
"""
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
TMP = tempfile.mkdtemp()
os.environ['UNISENSE_DB'] = TMP
os.environ['UNISENSE_VERSION_FILE'] = os.path.join(TMP, 'VERSION')
os.environ['UNISENSE_UPDATE_PID'] = os.path.join(TMP, 'update.pid')
spec = importlib.util.spec_from_file_location('update', ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense/update.py')
up = importlib.util.module_from_spec(spec)
spec.loader.exec_module(up)

PASS = FAIL = 0


def t(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print('  ok  ', name)
    else:
        FAIL += 1
        print('  FAIL', name, detail)


def setv(v):
    with open(os.environ['UNISENSE_VERSION_FILE'], 'w') as f:
        f.write(v + '\n')


# ---- versions
t('the box looks for a new release every 6 hours (releases can come several a day)', up.CHECK_EVERY == 6 * 3600)
st6 = {'checked': 1000, 'latest': '1.20.0'}
t('…and an answer from 7 hours ago is old enough to ask again', 1000 + 7 * 3600 - (st6['checked']) > up.CHECK_EVERY)
t('versions: numeric, not text', up.is_newer('1.19.0', '1.18.1') and up.is_newer('1.10.0', '1.9.9') and not up.is_newer('1.18.1', '1.18.1'))
t('versions: a v prefix is fine, junk is never newer', up.is_newer('v2.0.0', '1.0.0') and not up.is_newer('main', '1.0.0') and not up.is_newer('1.2', '1.0.0'))
setv('1.18.1')
t('installed version from the theme', up.current_version() == '1.18.1')

# ---- the check
REL = {'tag_name': 'v1.19.0', 'html_url': 'https://github.com/ox1d3x3/unisense/releases/tag/v1.19.0', 'published_at': '2026-12-16T12:00:00Z'}
st = up.check({}, 1000, get=lambda url, timeout=10: json.dumps(REL).encode())
t('check: the newest release', st['latest'] == '1.19.0' and st['error'] is None and st['checked'] == 1000 and 'v1.19.0' in st['url'])


def offline(url, timeout=10):
    raise OSError('Network is unreachable')


st2 = up.check(dict(st), 2000, get=offline)
t('check offline: keeps what it knew, says why', st2['latest'] == '1.19.0' and 'unreachable' in st2['error'] and st2['checked'] == 2000)
st3 = up.check({}, 3000, get=lambda url, timeout=10: b'{"tag_name": "nightly"}')
t('check: an odd release name is not an update', 'latest' not in st3 and st3['error'])

s = up.status(st, 1000, '1.18.1', False)
t('status: update available', s['available'] and s['current'] == '1.18.1' and s['latest'] == '1.19.0')
t('status: not while one runs', not up.status(st, 1000, '1.18.1', True)['available'])
t('status: up to date', not up.status(st, 1000, '1.19.0', False)['available'])
t('not running without a pid', not up.running())

st['auto'] = False
t('status: says when the daily check is off', up.status(st, 1000, '1.18.1', False)['auto'] is False and up.status({}, 1, '1', False)['auto'] is True)

# ---- checksums
H = 'a' * 64
t('sums: the usual formats', up.sums_for(H + '  install.sh\n', 'install.sh') == H and up.sums_for(H + ' *install.sh', 'install.sh') == H and
  up.sums_for('b' * 64 + '  unisense.tar.gz\n' + H + '  ./install.sh', 'install.sh') == H)
t('sums: missing or malformed', up.sums_for('xyz  install.sh', 'install.sh') is None and up.sums_for('', 'install.sh') is None)

# ---- the background job
SCRIPT = b'#!/bin/sh\necho install\n'
GOOD = hashlib.sha256(SCRIPT).hexdigest()


def get_with(sums):
    def g(url, timeout=10):
        if url.endswith('/install.sh'):
            return SCRIPT
        if url.endswith('/SHA256SUMS'):
            return sums.encode()
        raise OSError('unexpected ' + url)
    return g


calls = []
setv('1.18.1')
ok = up.cmd_apply('1.19.0', get=get_with('0' * 64 + '  install.sh'), run=lambda a: calls.append(a) or 0)
last = up.load()['last']
t('job: wrong checksum, installer never runs', not ok and not calls and 'checksum' in last['error'] and last['ok'] is False)


def installer(args):
    calls.append(args)
    setv('1.19.0')
    return 0


ok = up.cmd_apply('1.19.0', get=get_with(GOOD + '  install.sh'), run=installer)
t('job: verified, runs the release installer for that version, keeps the selected theme',
  ok and calls[-1][2:] == ['install', '--version', '1.19.0', '--no-activate', '--yes'] and up.load()['last']['ok'] is True, calls)
setv('1.18.1')
ok = up.cmd_apply('1.19.0', get=get_with(GOOD + '  install.sh'), run=lambda a: 3)
t('each update is kept for the Activity page', [(x['version'], x['ok']) for x in up.load()['history']] == [('1.19.0', False), ('1.19.0', True), ('1.19.0', False)], up.load().get('history'))
t('job: installer error is reported', not ok and '(3)' in up.load()['last']['error'])
ok = up.cmd_apply('1.19.0', get=get_with(GOOD + '  install.sh'), run=lambda a: 0)
t('job: finished but the version did not change is a failure', not ok and '1.18.1 is installed' in up.load()['last']['error'])
ok = up.cmd_apply('../../x', get=get_with(GOOD + '  install.sh'), run=installer)
t('job: only real versions', not ok and 'not a version' in up.load()['last']['error'])

print(f'\n{PASS} passed, {FAIL} failed')
sys.exit(1 if FAIL else 0)
