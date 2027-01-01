#!/usr/bin/env python3
"""
A damaged state file (cut short, empty, or a part of the wrong kind) never stops a background job: that
part starts over. Every state file in turn, against every command that reads it; a healthy file keeps all
of its parts.
"""
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
S = ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense'
U = '11111111-2222-3333-4444-555555555555'
JOBS = [('profiles.py', 'tick'), ('profiles.py', 'status'), ('profiles.py', 'seen', 'aa:bb:cc:00:00:01'), ('internet.py', 'sample'),
        ('internet.py', 'status'), ('internet.py', 'ping'), ('trafficmap.py', 'sample'), ('trafficmap.py', 'history'), ('trafficmap.py', 'devices'),
        ('trafficmap.py', 'rates'), ('shield.py', 'status'), ('shield.py', 'alerts'), ('shield.py', 'apply'), ('update.py', 'status'),
        ('ports.py', 'history')]


def main():
    w = Path(tempfile.mkdtemp(prefix='usn-state-'))
    db = w / 'db'
    for d in ('profiles', 'shield', 'privacy', 'blockpage'):
        (db / d).mkdir(parents=True)

    def shim(name, body):
        (w / name).write_text('#!/bin/sh\n' + body)
        (w / name).chmod(0o755)
        return str(w / name)
    no, ok = shim('no', 'exit 1\n'), shim('ok', 'exit 0\n')
    arp = shim('arp', 'echo "? (10.0.0.5) at aa:bb:cc:00:00:01 on igc1 expires in 900 seconds [ethernet]"\n')
    ifc = shim('ifconfig', 'printf "igc1: flags=8863<UP> metric 0 mtu 1500\\n\\tinet 10.0.0.1 netmask 0xffffff00 broadcast 10.0.0.255\\n\\tether 7c:2b:e1:00:00:01\\n\\tmedia: Ethernet autoselect (1000baseT)\\n\\tstatus: active\\n"\n')
    (w / 'config.xml').write_text(f'''<opnsense><interfaces><lan><if>igc1</if><ipaddr>10.0.0.1</ipaddr><subnet>24</subnet><enable>1</enable></lan></interfaces>
<OPNsense><unisense><shield><enabled>1</enabled></shield><privacy><provider>unbound</provider></privacy><profiles><profiles>
<profile uuid="{U}"><name>Kids</name><enabled>1</enabled><devices>aa:bb:cc:00:00:01</devices><strict>1</strict></profile></profiles></profiles>
</unisense></OPNsense></opnsense>''')
    (w / 'states').write_text('')

    def env(d):
        return dict(os.environ, UNISENSE_DB=str(d), UNISENSE_DB_DIR=str(d), UNISENSE_CONFIG=str(w / 'config.xml'),
                    UNISENSE_CONFIG_XML=str(w / 'config.xml'), UNISENSE_ARP=arp, UNISENSE_NDP=ok, UNISENSE_PFCTL=ok, UNISENSE_IFCONFIG=ifc,
                    UNISENSE_CURL=no, UNISENSE_PRIVACY_PHP=no, UNISENSE_PRIVACY_PY=no, UNISENSE_FLOW_CACHE=str(d / 'flow.json'),
                    UNISENSE_RATES_CACHE=str(d / 'rates.json'), UNISENSE_STATES_FILE=str(w / 'states'), UNISENSE_BLOCKPAGE_DIR=str(d / 'blockpage'),
                    UNISENSE_FILTER_LOG_DIR=str(w), UNISENSE_RRD=str(w), UNISENSE_GH_API='http://127.0.0.1:1',
                    UNISENSE_PROFILES_STATE=str(d / 'profiles/state.json'))

    def run(job, d):
        r = subprocess.run([sys.executable, '-B', str(S / job[0])] + list(job[1:]), capture_output=True, text=True, env=env(d),
                           timeout=60, stdin=subprocess.DEVNULL)
        return r.stderr
    base = ''.join(run(j, db) for j in JOBS * 2)
    bad = [] if 'Traceback' not in base else [('healthy files', base[-300:])]
    dropped = 'dropped a damaged part' in base
    files = [p.relative_to(db) for p in db.rglob('*.json')]

    def damaged(txt):
        yield from (('empty', ''), ('list', '[]'), ('null', 'null'), ('cut', txt[:len(txt) // 2]))
        d = json.loads(txt)
        for k in d if isinstance(d, dict) else []:
            for name, v in (('null', None), ('text', 'x'), ('list', [1]), ('dict', {'a': 1})):
                x = copy.deepcopy(d)
                x[k] = v
                yield '%s=%s' % (k, name), json.dumps(x)

    def one(a):
        rel, name, txt = a
        d = Path(tempfile.mkdtemp(dir=w)) / 'db'
        shutil.copytree(db, d)
        (d / rel).write_text(txt)
        res = [(str(rel), name, ' '.join(j), e.strip().splitlines()[-1]) for j in JOBS for e in [run(j, d)] if 'Traceback' in e]
        shutil.rmtree(d.parent)
        return res
    todo = [(rel, n, x) for rel in files for n, x in damaged((db / rel).read_text())]
    with ThreadPoolExecutor(4) as pool:
        for r in pool.map(one, todo):
            bad += r
    shutil.rmtree(w)
    ok1, ok2 = not bad and len(files) >= 6, not dropped
    print('  %s %d damaged files, %d jobs each: none stops' % ('ok  ' if ok1 else 'FAIL', len(todo), len(JOBS)), bad[:3] if bad else '')
    print('  %s healthy files keep every part' % ('ok  ' if ok2 else 'FAIL'))
    print('\n%d passed, %d failed' % (ok1 + ok2, 2 - ok1 - ok2))
    return 0 if ok1 and ok2 else 1


if __name__ == '__main__':
    sys.exit(main())
