#!/usr/bin/env python3
"""
Quick list updates (dnsbl_quick.py) against OPNsense's own blocklist builder.

Runs core's scripts/unbound/blocklists (the code `configctl unbound dnsbl` runs) with its paths
moved into a temporary folder: it builds dnsbl.json for one set of wildcards; dnsbl_quick.py then
edits that file to another set; core builds the second set from scratch; both must be the same.

    python3 tests/test-dnsbl-quick.py /path/to/opnsense-core     (a checkout, or a git repo of one)
"""
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
QUICK = ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense/dnsbl_quick.py'
PASS = FAIL = 0


def t(name, ok, detail=''):
    global PASS, FAIL
    if ok:
        PASS += 1
        print('  ok   %s' % name)
    else:
        FAIL += 1
        print('  FAIL %s %s' % (name, str(detail)[:600]))


def core_files(core, dest):
    """core's blocklists package, from a checkout or from its git HEAD"""
    rel = 'src/opnsense/scripts/unbound/blocklists'
    src = Path(core) / rel
    dest.mkdir(parents=True)
    if (src / '__init__.py').exists():
        for f in src.glob('*.py'):
            shutil.copy(f, dest / f.name)
        return True
    r = subprocess.run(['git', '-C', core, 'ls-tree', '--name-only', 'HEAD', rel + '/'], capture_output=True, text=True)
    names = [n for n in r.stdout.split() if n.endswith('.py')]
    for n in names:
        (dest / Path(n).name).write_text(subprocess.run(['git', '-C', core, 'show', 'HEAD:' + n],
                                                        capture_output=True, text=True).stdout)
    return bool(names)


def core_tree(core, rel, dest):
    """a folder of core (with its subfolders), from a checkout or from its git HEAD"""
    src = Path(core) / rel
    if src.is_dir() and any(src.glob('*.py')):
        shutil.copytree(src, dest)
        return True
    r = subprocess.run(['git', '-C', core, 'ls-tree', '-r', '--name-only', 'HEAD', rel + '/'], capture_output=True, text=True)
    names = [n for n in r.stdout.split() if n.endswith('.py')]
    for n in names:
        f = dest / Path(n).relative_to(rel)
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(subprocess.run(['git', '-C', core, 'show', 'HEAD:' + n], capture_output=True, text=True).stdout)
    return bool(names)


RUNNER = r'''
import builtins, os, sys, types
T = sys.argv[1]
MAP = [('/usr/local/etc/unbound/unbound-blocklists.conf', T + '/conf/unbound-blocklists.conf'),
       ('/var/unbound/data', T + '/data'), ('/tmp/bl_cache', T + '/bl_cache')]
def m(p):
    if isinstance(p, str):
        for a, b in MAP:
            if p.startswith(a):
                return b + p[len(a):]
    return p
_open = builtins.open
builtins.open = lambda p, *a, **k: _open(m(p), *a, **k)
for mod, names in ((os, ('stat', 'makedirs', 'replace', 'rename', 'remove')), (os.path, ('exists', 'isfile', 'getsize'))):
    for n in names:
        f = getattr(mod, n)
        if n in ('replace', 'rename'):
            setattr(mod, n, (lambda f: lambda a, b, *x, **k: f(m(a), m(b), *x, **k))(f))
        else:
            setattr(mod, n, (lambda f: lambda p, *x, **k: f(m(p), *x, **k))(f))
try:
    import ujson  # noqa: F401
except ImportError:
    import json
    sys.modules['ujson'] = json
req = types.ModuleType('requests')
def _nope(**k):
    raise RuntimeError('no downloads in this test')
req.get = _nope
sys.modules['requests'] = req
sys.path.insert(0, T + '/pkg')
from blocklists import BlocklistParser
BlocklistParser().update_blocklist()
'''

PRIO = ['a1111111-1111-4111-8111-111111111111', 'b2222222-2222-4222-8222-222222222222',
        'c3333333-3333-4333-8333-333333333333', 'd4444444-4444-4444-8444-444444444444']


def conf(lists, pols):
    """pols: [(uuid, description, source_nets, codes, patterns, wildcards)]"""
    out = ''
    for uuid, descr, nets, codes, pats, wild in pols:
        out += '[blocklist_%s]\ndescription=%s\nrcode=NOERROR\naddress=0.0.0.0\nsource_nets=%s\ncache_ttl=72000\n' % (
            uuid, descr, nets)
        for c in codes:
            out += 'blocklists.%s=%s\n' % (c, lists[c])
        out += 'excludes.default=.*localhost$\nexcludes.patterns=captive\\.apple\\.com\nincludes.patterns=%s\nincludes.wildcards=%s\n\n' % (
            ','.join(pats), ','.join(wild))
    return out


def build(T, text):
    (T / 'conf' / 'unbound-blocklists.conf').write_text(text)
    r = subprocess.run([sys.executable, '-c', RUNNER, str(T)], capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        raise RuntimeError(r.stderr[-1500:])
    return json.loads((T / 'data' / 'dnsbl.json').read_text())


def norm(d):
    """core joins each policy's allow list from a set: its order changes from run to run"""
    d = json.loads(json.dumps(d))
    for k, v in d.get('config', {}).items():
        if isinstance(v, dict) and 'passlist' in v:
            v['passlist'] = sorted(v['passlist'].split('|'))
    return d


def quick(T, q):
    (T / 'priv').mkdir(exist_ok=True)
    (T / 'priv' / 'quick.json').write_text(json.dumps(q))
    env = dict(os.environ, UNISENSE_DNSBL=str(T / 'data' / 'dnsbl.json'), UNISENSE_PRIVACY_DIR=str(T / 'priv'))
    r = subprocess.run([sys.executable, str(QUICK)], capture_output=True, text=True, env=env, timeout=120)
    return r.returncode, r.stdout + r.stderr


def main():
    core = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('UNISENSE_CORE', '')
    T = Path(tempfile.mkdtemp(prefix='usn-quick-'))
    if not core or not core_files(core, T / 'pkg' / 'blocklists'):
        print('no OPNsense core given (or no blocklists in it): skipped')
        return 0 if not os.environ.get('CI') else 1
    for d in ('conf', 'data', 'bl_cache'):
        (T / d).mkdir()
    rnd = random.Random(1217)
    names = ['site%d.example%d.com' % (i, i % 7) for i in range(3000)]
    svc = ['tiktok.com', 'tiktokv.com', 'youtube.com', 'ytimg.com', 'roblox.com', 'rbxcdn.com', 'snapchat.com',
           'instagram.com', 'cdninstagram.com', 'reddit.com']
    lists = {}
    for code, part in (('hgz003', names[:2000] + ['tiktok.com', 'reddit.com']), ('hgz011', names[1500:3000] + ['youtube.com']),
                       ('oisd2', names[2500:] + ['roblox.com'])):
        url = 'https://lists.example/%s.txt' % code
        lists[code] = url
        (T / 'bl_cache' / hashlib.md5(url.encode()).hexdigest()).write_text(
            '# list\n' + ''.join(('*.' if i % 5 == 0 else '0.0.0.0 ' if i % 7 == 0 else '') + d + '\n' for i, d in enumerate(part)))

    def pols(home_w, kid_w, kid6_w, other_w):
        return [(PRIO[0], 'UniSense Privacy', '', ['hgz003', 'hgz011'], ['typed.example.org'], home_w),
                (PRIO[1], 'UniSense profile: Kids', '10.10.0.50/32,10.10.0.51/32', ['hgz003', 'hgz011', 'oisd2'], [], kid_w),
                (PRIO[2], 'UniSense profile: Kids (IPv6)', '2001:db8::50/128', ['hgz003', 'oisd2'], [], kid6_w),
                (PRIO[3], 'My own policy', '10.10.0.0/24', ['hgz011'], ['mine.example.net'], other_w)]

    print('core\'s builder runs here')
    try:
        a = build(T, conf(lists, pols(['tiktok.com', 'mine.example.net'], ['youtube.com', 'ytimg.com'], [], ['site5.example5.com'])))
    except RuntimeError as e:
        t('core built a blocklist', False, e)
        return 1
    t('core built a blocklist (%d names, %d policies)' % (len(a['data']), len(a['config']) - 1), len(a['data']) > 2900)
    rounds = [
        # (what changed): (home, kids, kids6)
        ('a profile\'s hours start: TikTok and Roblox for the Kids, both families',
         (['tiktok.com', 'mine.example.net'], ['youtube.com', 'ytimg.com', 'tiktok.com', 'tiktokv.com', 'roblox.com', 'rbxcdn.com'],
          ['tiktok.com', 'tiktokv.com', 'roblox.com', 'rbxcdn.com'])),
        ('…and end', (['tiktok.com', 'mine.example.net'], ['youtube.com', 'ytimg.com'], [])),
        ('a service on for everyone (names also in a list, and in the Kids\' own)',
         (['tiktok.com', 'mine.example.net', 'youtube.com', 'reddit.com', 'site5.example5.com'], ['youtube.com', 'ytimg.com'], [])),
        ('everything off', ([], [], [])),
        ('a mix: some kept, some gone, some new, in another order',
         (['snapchat.com', 'tiktok.com', 'Instagram.COM', 'bad name', 'cdninstagram.com'], ['roblox.com'], ['reddit.com'])),
    ]
    prev = a
    for i in range(6):
        pick = lambda: rnd.sample(svc + names[:40], rnd.randint(0, 9))  # noqa: E731
        rounds.append(('random round %d' % (i + 1), (pick(), pick(), pick())))
    for label, (hw, kw, k6w) in rounds:
        base = T / 'data' / 'dnsbl.json'
        start = json.dumps(prev)
        truth = build(T, conf(lists, pols(hw, kw, k6w, ['site5.example5.com'])))
        base.write_text(start)
        rc, out = quick(T, {PRIO[0]: ','.join(hw), PRIO[1]: ','.join(kw), PRIO[2]: ','.join(k6w)})
        got = json.loads(base.read_text())
        same = norm(got) == norm(truth)
        if not same:
            diff = [d for d in set(got['data']) | set(truth['data']) if got['data'].get(d) != truth['data'].get(d)]
            detail = (rc, out, diff[:3], [(got['data'].get(d), truth['data'].get(d)) for d in diff[:2]],
                      got['config']['general'], truth['config']['general'])
        else:
            detail = ''
        t('%s: the edit equals core\'s full rebuild' % label, rc == 0 and same, detail)
        prev = truth

    print('anything unsure: a full rebuild')
    (T / 'data' / 'dnsbl.json').write_text(json.dumps(prev))
    before = (T / 'data' / 'dnsbl.json').read_text()
    rc, _ = quick(T, {'99999999-9999-4999-8999-999999999999': 'tiktok.com'})
    t('a policy the last rebuild did not know: exit 2, file untouched', rc == 2 and (T / 'data' / 'dnsbl.json').read_text() == before)
    (T / 'data' / 'dnsbl.json').write_text('{"data": {}, "config": {}}')
    rc, _ = quick(T, {PRIO[0]: 'tiktok.com'})
    t('an old-format file (no general section): exit 2', rc == 2)
    (T / 'data' / 'dnsbl.json').write_text('{not json')
    rc, _ = quick(T, {PRIO[0]: 'tiktok.com'})
    t('an unreadable file: exit 2', rc == 2)
    (T / 'data' / 'dnsbl.json').write_text(before)
    (T / 'priv' / 'quick.json').unlink(missing_ok=True)
    rc = subprocess.run([sys.executable, str(QUICK)], capture_output=True, text=True,
                        env=dict(os.environ, UNISENSE_DNSBL=str(T / 'data' / 'dnsbl.json'), UNISENSE_PRIVACY_DIR=str(T / 'priv'))).returncode
    t('nothing to do (no quick.json): exit 2', rc == 2)

    print('speed: a busy list')
    big = {'config': prev['config'], 'data': {('n%d.zone%d.example' % (i, i % 900)): [{'bl': 'hgz003', 'wildcard': False, 'idx': PRIO[0]}]
                                               for i in range(600000)}}
    (T / 'data' / 'dnsbl.json').write_text(json.dumps(big))
    t0 = time.time()
    rc, out = quick(T, {PRIO[1]: 'tiktok.com,tiktokv.com,roblox.com'})
    took = time.time() - t0
    t('600,000 names: edited in %.1f s (a full rebuild reads every list again)' % took, rc == 0 and took < 30, out)
    print('allows for one device or profile (1.41), through core\'s own matcher')
    M = T / 'match'
    if core_tree(core, 'src/opnsense/scripts/unbound-dnsbl', M):
        def pol(uuid, descr, nets, codes, allows):
            return ('[blocklist_%s]\ndescription=%s\nrcode=NOERROR\naddress=0.0.0.0\nsource_nets=%s\ncache_ttl=72000\n' % (uuid, descr, nets) +
                    ''.join('blocklists.%s=%s\n' % (c, lists[c]) for c in codes) +
                    'excludes.default=.*localhost$\nexcludes.patterns=%s\nincludes.patterns=\nincludes.wildcards=\n\n' %
                    ','.join('^(.+\\.)?%s$' % a.replace('.', '\\.') for a in allows))
        # as Privacy.php writes them: the device with its own allow has its own copy of its profile's policy,
        # and the profile's policy leaves it out; a device in no profile has a copy of the home one
        text = (pol(PRIO[0], 'UniSense Privacy', '', ['hgz003'], []) +
                pol(PRIO[1], 'UniSense profile: Kids', '10.10.0.51', ['hgz003', 'oisd2'], ['typed.example.org']) +
                pol(PRIO[2], 'UniSense device: aa:aa:aa:aa:aa:50', '10.10.0.50', ['hgz003', 'oisd2'], ['typed.example.org', 'roblox.com']) +
                pol(PRIO[3], 'UniSense device: aa:aa:aa:aa:aa:60', '10.10.0.60', ['hgz003'], ['reddit.com']))
        build(T, text)

        def verdict(src, dmn):
            r = subprocess.run([sys.executable, str(M / 'dnsbl_match.py'), '--src', src, '--domain', dmn, '--dnsbl_path',
                                str(T / 'data' / 'dnsbl.json')], capture_output=True, text=True, cwd=M, timeout=120)
            try:
                v = json.loads(r.stdout)
                v = v if 'action' in v else v[dmn]    # 25.7 and 26.1 answer for one domain, 26.7 per domain
            except (ValueError, KeyError):
                return 'error: ' + (r.stdout + r.stderr)[-300:]
            return v['action'] + ((' ' + v['policy'].get('description', '')) if v['action'] == 'Block' else '')
        got = {k: verdict(*k) for k in [('10.10.0.50', 'www.roblox.com'), ('10.10.0.51', 'www.roblox.com'), ('10.10.0.50', 'www.tiktok.com'),
                                         ('10.10.0.60', 'reddit.com'), ('10.10.0.61', 'reddit.com')]}
        t('the device with its own allow gets Roblox; its profile sibling does not', got[('10.10.0.50', 'www.roblox.com')] == 'Pass' and
          got[('10.10.0.51', 'www.roblox.com')] == 'Block UniSense profile: Kids', got)
        t('…and everything else stays blocked for it, by its own policy', got[('10.10.0.50', 'www.tiktok.com')] ==
          'Block UniSense device: aa:aa:aa:aa:aa:50', got)
        t('a device in no profile: allowed for it only, the home policy still blocks the rest',
          got[('10.10.0.60', 'reddit.com')] == 'Pass' and got[('10.10.0.61', 'reddit.com')] == 'Block UniSense Privacy', got)
    else:
        print('  (core\'s matcher is not in this checkout: skipped)')
    shutil.rmtree(T, ignore_errors=True)
    print('\n%d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
