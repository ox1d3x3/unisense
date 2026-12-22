#!/usr/bin/env python3
"""
UniSense performance budgets: the heavy paths on busy-network sizes, each in its own process,
with its wall time and peak memory checked against a budget.

The budgets are about 3x what a 2-core sandbox measures, so a slow CI runner passes and a real
slowdown (an algorithm gone quadratic, a copy of a big list kept in memory) still fails.
A firewall's own numbers will differ (a Celeron N5105 is slower than the sandbox); the point
is to catch regressions, not to promise a time.

    python3 tests/test-perf.py
"""
import gzip
import json
import os
import random
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / 'misc/theme-unisense/src/opnsense/scripts/unisense'
sys.path.insert(0, str(Path(__file__).resolve().parent))

PASS = FAIL = 0


def t(name, ok, detail=''):
    global PASS, FAIL
    if ok:
        PASS += 1
        print('  ok   %s' % name)
    else:
        FAIL += 1
        print('  FAIL %s %s' % (name, detail))


def measure(code, env=None, timeout=600):
    """run python code in a fresh process -> (seconds, peak MB, stdout)"""
    wrapper = ('import resource, time, sys\n'
               't0 = time.time()\n' + code + '\n'
               'sys.stderr.write("PERF %.3f %d\\n" % (time.time() - t0, '
               'resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024))\n')
    r = subprocess.run([sys.executable, '-c', wrapper], capture_output=True, text=True, timeout=timeout,
                       env=dict(os.environ, **(env or {})), cwd=str(SCRIPTS))
    line = [ln for ln in r.stderr.splitlines() if ln.startswith('PERF ')]
    if r.returncode != 0 or not line:
        return None, None, r.stdout + r.stderr[-800:]
    _, secs, mb = line[-1].split()
    return float(secs), int(mb), r.stdout


def budget(name, secs, mb, max_secs, max_mb, out=''):
    if secs is None:
        t(name, False, out)
        return
    t('%s: %.2f s (budget %d s), %d MB peak (budget %d MB)' % (name, secs, max_secs, mb, max_mb),
      secs <= max_secs and mb <= max_mb)


def public_list(path, n, seed=7):
    """n public IPv4 addresses and /24s, as threat lists have them"""
    rnd = random.Random(seed)
    out = []
    while len(out) < n:
        a = rnd.getrandbits(32)
        if (a >> 24) in (0, 10, 100, 127, 169, 172, 192, 198, 203) or a >= 0xe0000000:
            continue
        if rnd.random() < .2:
            a &= 0xffffff00
            out.append('%d.%d.%d.%d/24' % (a >> 24, a >> 16 & 255, a >> 8 & 255, a & 255))
        else:
            out.append('%d.%d.%d.%d' % (a >> 24, a >> 16 & 255, a >> 8 & 255, a & 255))
    Path(path).write_text('\n'.join(out) + '\n')


def states(n, seed=3):
    """pfctl -vvs state for n LAN connections out to the Internet"""
    rnd = random.Random(seed)
    rows = []
    for i in range(n):
        lan = '10.10.%d.%d' % (rnd.randint(0, 3), rnd.randint(2, 254))
        rem = '%d.%d.%d.%d' % (rnd.choice([8, 23, 31, 45, 52, 77, 103, 142, 151, 185]), rnd.randint(0, 255),
                               rnd.randint(0, 255), rnd.randint(1, 254))
        sp, rp = rnd.randint(1024, 65000), rnd.choice([443, 80, 53, 3478, 27015])
        rows.append('all tcp 115.64.181.190:%d (%s:%d) -> %s:%d       ESTABLISHED:ESTABLISHED\n'
                    '   [1 + 1] wscale 8  [1 + 1] wscale 8\n'
                    '   age 00:01:%02d, expires in 23:59:00, 10:10 pkts, %d:%d bytes, rule 7\n'
                    '   id: %016x creatorid: 9dac8f5a\n' % (sp, lan, sp, rem, rp, i % 60, rnd.randint(100, 10 ** 7),
                                                           rnd.randint(100, 10 ** 8), i))
    return ''.join(rows)


def main():
    work = Path(tempfile.mkdtemp(prefix='usn-perf-'))
    print('Shield: threat lists (download check and table build)')
    for n, max_s, max_mb in ((300000, 9, 330), (1000000, 30, 900)):
        lst = work / ('list-%d.txt' % n)
        public_list(lst, n)
        secs, mb, out = measure(
            'import shield as sh\n'
            'feed = sh.parse_feed(open(%r).read())\n'
            'out = sh.ranges_to_entries(sh.lines_to_ranges(feed))\n'
            'print(len(out))' % str(lst))
        budget('%dk addresses' % (n // 1000), secs, mb, max_s, max_mb, out)
        if n == 300000:
            off_secs = secs
            # the same build while dev logs record (the tool's own hook, the sampler and the hooks on)
            dl = work / 'devlog-db'
            (dl / 'devlog').mkdir(parents=True, exist_ok=True)
            (dl / 'devlog' / 'on.json').write_text(json.dumps({'until': time.time() + 3600, 'started': time.time(), 'hours': 1}))
            secs, mb, out = measure(
                'import devlog\n'
                'devlog.watch("shield", ["update"])\n'
                'import shield as sh\n'
                'feed = sh.parse_feed(open(%r).read())\n'
                'out = sh.ranges_to_entries(sh.lines_to_ranges(feed))\n'
                'print(len(out))' % str(lst), {'UNISENSE_DB': str(dl)})
            budget('300k addresses while dev logs record', secs, mb, max_s, max_mb, out)
            if secs is not None and off_secs:
                t('…recording costs little: %.2f s against %.2f s (budget +25 %% + 0.3 s)' % (secs, off_secs),
                  secs <= off_secs * 1.25 + 0.3)
                ends = [json.loads(x) for x in open(dl / 'devlog' / 'devlog.jsonl') if '"kind":"end"' in x]
                own = sum(f['own_ms'] for f in ends[-1].get('functions') or []) if ends else 0
                t('…and says where the time went (the sampled functions add up to the run)',
                  ends and own >= ends[-1]['ms'] * 0.6, (ends[-1]['ms'] if ends else None, own))

    import importlib.util
    print('Traffic Map: a minute\'s sample on a busy network')
    spec = importlib.util.spec_from_file_location('tmt', str(ROOT / 'tests/test-trafficmap.py'))
    tmt = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tmt)
    asn_gz = work / 'asn.tsv.gz'
    with gzip.open(asn_gz, 'wt') as f:
        for r in tmt.ASN_ROWS:
            f.write('\t'.join(r) + '\n')
    geo = work / 'geo'
    geo.mkdir()
    month = time.strftime('%Y-%m', time.gmtime())
    with gzip.open(geo / ('dbip-country-lite-%s.csv.gz' % month), 'wt') as f:
        for r in tmt.GEO_ROWS:
            f.write('%s,%s,%s\n' % r)
    ifc = work / 'ifconfig'
    ifc.write_text('#!/bin/sh\ncat <<"EOF"\n' + tmt.IFCONFIG + 'EOF\n')
    ifc.chmod(0o755)
    env = {'UNISENSE_DB_DIR': str(work / 'db'), 'UNISENSE_FLOW_CACHE': str(work / 'cache.json'),
           'UNISENSE_ASN_URL': asn_gz.as_uri(), 'UNISENSE_GEO_URL': geo.as_uri() + '/dbip-country-lite-{month}.csv.gz',
           'UNISENSE_IFCONFIG': str(ifc), 'UNISENSE_STATES_FILE': str(work / 'states.txt'),
           'UNISENSE_CONFIG_XML': str(work / 'nope.xml'), 'UNISENSE_HISTORY': str(work / 'hist.json'),
           'UNISENSE_DEVICES': str(work / 'devices.json'), 'UNISENSE_HISTORY_FLUSH': '0'}
    r = subprocess.run([sys.executable, str(SCRIPTS / 'trafficmap.py'), 'update'], capture_output=True, text=True,
                       env=dict(os.environ, **env), timeout=300)
    t('databases built for the test', r.returncode == 0, r.stdout + r.stderr)
    for n, max_s, max_mb in ((5000, 3, 250), (20000, 6, 300)):
        (work / 'states.txt').write_text(states(n))
        for f in ('cache.json', 'hist.json', 'devices.json'):
            if (work / f).exists():
                (work / f).unlink()
        measure("import trafficmap as tm\ntm.cmd_sample()", env)   # first: baseline
        secs, mb, out = measure("import trafficmap as tm\ntm.cmd_sample()", env)
        budget('%dk connections' % (n // 1000), secs, mb, max_s, max_mb, out)
        # the Network Map's live speeds (1.39): polled every 4 s while the map is open
        renv = dict(env, UNISENSE_RATES_CACHE=str(work / ('rates-%d.json' % n)))
        measure("import trafficmap as tm\ntm.cmd_rates()", renv)            # first: its counters
        secs, mb, out = measure("import trafficmap as tm\ntm.cmd_rates()", renv)
        budget('%dk connections: live speeds per device' % (n // 1000), secs, mb, max_s / 2, max_mb, out)

    print('instant Why? (1.40): indexing a 600,000-name blocklist, in the background after each list change')
    # written by a child: a big dict in this process would count in every later child's peak memory
    subprocess.run([sys.executable, '-c', "import json, sys\nbl = {'data': {'n%06d.example.com' % i: [{'bl': 'hgz003', "
                    "'wildcard': i % 2 == 0, 'idx': 'u1'}] for i in range(600000)}, 'config': {'general': {'has_wildcards': True}, "
                    "'u1': {'source_nets': [], 'pass_regex': ''}}}\nopen(sys.argv[1], 'w').write(json.dumps(bl))",
                    str(work / 'dnsbl.json')], check=True, timeout=300)
    xenv = {'UNISENSE_DNSBL': str(work / 'dnsbl.json'), 'UNISENSE_DNSBL_INDEX': str(work / 'why' / 'dnsbl-index')}
    secs, mb, out = measure("import privacy as P\nP.load_dnsbl()", xenv)
    budget('the whole list, as every Why? click read it before 1.40', secs, mb, 10, 1200, out)
    secs, mb, out = measure("import privacy as P\nassert P.build_index()", xenv)
    budget('building the index (once per list change)', secs, mb, 20, 1200, out)
    secs, mb, out = measure("import privacy as P\nc, look = P.dnsbl_lookup()\nassert look('n000124.example.com')", xenv)
    budget('a Why? click with the index', secs, mb, 1, 150, out)

    print('Shield: reading a busy minute of the firewall log (every minute)')
    spec = importlib.util.spec_from_file_location('tst', str(ROOT / 'tests/test-shield.py'))
    tst = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tst)
    sw = work / 'shield'
    (sw / 'pf').mkdir(parents=True)
    (sw / 'log').mkdir()
    (sw / 'pfctl').write_text(tst.FAKE_PFCTL)
    (sw / 'pfctl').chmod(0o755)
    (sw / 'ifconfig.txt').write_text(tst.IFCONFIG)
    (sw / 'ifconfig').write_text('#!/bin/sh\ncat "%s"\n' % (sw / 'ifconfig.txt'))
    (sw / 'ifconfig').chmod(0o755)
    (sw / 'states.txt').write_text(tst.STATES)
    (sw / 'config.xml').write_text(tst.config_xml())
    tst.write_geo(sw / 'db')
    senv = {'FAKE_PF_DIR': str(sw / 'pf'), 'UNISENSE_PFCTL': str(sw / 'pfctl'), 'UNISENSE_IFCONFIG': str(sw / 'ifconfig'),
            'UNISENSE_DB_DIR': str(sw / 'db'), 'UNISENSE_SHIELD_DIR': str(sw / 'db/shield'),
            'UNISENSE_CONFIG_XML': str(sw / 'config.xml'), 'UNISENSE_STATES_FILE': str(sw / 'states.txt'),
            'UNISENSE_FILTER_LOG_DIR': str(sw / 'log'), 'UNISENSE_CURL': str(sw / 'no-curl'),
            'UNISENSE_FLOW_CACHE': str(sw / 'flow.json'), 'UNISENSE_RULES_DEBUG': str(sw / 'rules.debug'), 'TZ': 'Australia/Perth'}
    rnd = random.Random(9)
    import datetime
    perth = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8)))   # the log's own zone, any runner
    stamp = perth.strftime('%Y-%m-%dT%H:%M:')
    kinds = [k for k in tst.U if k.endswith('-out') or k.endswith('-in')]
    lines = []
    for i in range(2000):
        k = rnd.choice(kinds)
        if k.endswith('-in'):
            lines.append(tst.filterlog(stamp + '%02d+08:00' % (i % 60), tst.U[k], 'igc0', 'in',
                                       '%d.%d.%d.%d' % (rnd.choice([45, 77, 185]), rnd.randint(0, 255), rnd.randint(0, 255), rnd.randint(1, 254)),
                                       '115.64.181.190', str(rnd.randint(1024, 65000)), rnd.choice(['22', '23', '3389', '445'])))
        else:
            lines.append(tst.filterlog(stamp + '%02d+08:00' % (i % 60), tst.U[k], 'igc1', 'in', '10.10.0.%d' % rnd.randint(2, 60),
                                       '1.10.16.%d' % rnd.randint(1, 250)))
        lines.append(tst.filterlog(stamp + '%02d+08:00' % (i % 60), '99999999-9999-4999-8999-999999999999', 'igc0', 'in',
                                   '1.2.3.4', '115.64.181.190'))
    (sw / 'log' / ('filter_%s.log' % perth.strftime('%Y%m%d'))).write_text(''.join(lines))
    secs, mb, out = measure('import shield as S\nst = S.read_log(S.settings())\n'
                            'print(sum(v for d in st.get("days", {}).values() for k, v in d.items() if k in S.KINDS))', senv)
    budget('4,000 log lines (2,000 Shield blocks)', secs, mb, 3, 200, out)
    t('…and all 2,000 blocks were counted (the budget measured real work)', (out or '').strip().endswith('2000'), out)
    secs, mb, out = measure('import shield as S\nS.read_log(S.settings())', senv)
    budget('the next minute, nothing new', secs, mb, 1, 200, out)
    secs, mb, out = measure('import shield as S, io, contextlib, json\nb = io.StringIO()\n'
                            'with contextlib.redirect_stdout(b):\n    S.cmd_status()\n'
                            'd = json.loads(b.getvalue())\n'
                            'print(len(S.load_json(S.STATE_FILE, {})["devs"]), len(d["devices"]), '
                            'sum(h["in"] + h["out"] for h in d["timeline"]["hours"]), d["protection"]["max"])', senv)
    budget('the Shield page\'s status, with the score, the timeline and the devices', secs, mb, 2, 200, out)
    t('…the timeline holds the same 2,000 blocks, and the score is out of 100',
      (out or '').strip().endswith('2000 100'), out)
    nd = (out or '0 0').strip().split()
    t('…and each of the 59 devices was counted on its own (the page shows the top 20)',
      len(nd) == 4 and nd[0] == '59' and nd[1] == '20', out)

    print('Privacy: List health')
    try:
        import duckdb  # noqa: F401
        have_duck = True
    except ImportError:
        have_duck = False
    if not have_duck:
        t('List health (skipped: no duckdb here)', not os.environ.get('CI'))
    else:
        import hashlib
        cache = work / 'bl'
        cache.mkdir()
        conf = '[blocklist_a]\ndescription=UniSense Privacy\ncache_ttl=72000\n'
        rnd = random.Random(5)
        for k in range(3):
            url = 'https://lists.example/%d.txt' % k
            conf += 'blocklists.l%d=%s\n' % (k, url)
            with open(cache / hashlib.md5(url.encode()).hexdigest(), 'w') as f:
                for i in range(250000):
                    f.write('*.h%d.zone%d.example\n' % (rnd.randint(0, 400000), i % 900))
        (work / 'bl.conf').write_text(conf)
        lenv = {'UNISENSE_BL_CONF': str(work / 'bl.conf'), 'UNISENSE_BL_CACHE': str(cache),
                'UNISENSE_LISTS': str(work / 'lists.json'), 'UNISENSE_DNSBL': str(work / 'none')}
        secs, mb, out = measure('sys.argv = ["lists.py", "--force"]\nimport lists\nlists.main()', lenv)
        budget('750k list lines', secs, mb, 15, 500, out)
    print('Dev logs: exporting a long recording (anonymised, streamed: memory stays flat)')
    rnd = random.Random(1)
    for size_mb, max_s, max_mb in ((20, 20, 200), (100, 90, 200)):
        dl = work / ('devlog-%d' % size_mb)
        (dl / 'devlog').mkdir(parents=True)
        parts = [('devlog.jsonl.%d' % i, 0.8 * size_mb / 4) for i in (1, 2, 3)] + [('devlog.jsonl', 0.8 * size_mb / 4),
                                                                                    ('client.jsonl', 0.2 * size_mb)]
        i = 0
        for name, part_mb in parts:
            with open(dl / 'devlog' / name, 'w') as f:
                n = 0
                while n < part_mb * 1048576:
                    line = json.dumps({'t': time.time() - 86400 + i, 'src': rnd.choice(['shield', 'profiles', 'trafficmap']),
                                       'cmd': 'update', 'pid': 100 + i, 'kind': rnd.choice(['exec', 'say', 'net', 'end']),
                                       'run': 'pfctl -t unisense_threats -T replace -f /tmp/x', 'rc': 0, 'ms': 12.5,
                                       'text': 'device 192.168.1.%d talked to 45.33.%d.%d (aa:bb:cc:dd:ee:%02x) Kids tablet' % (
                                           i % 250, i % 200, i % 250, i % 250)}) + '\n'
                    f.write(line)
                    n += len(line)
                    i += 1
        secs, mb, out = measure('import devlog, json\nprint(json.dumps(devlog.export(True)))',
                                {'UNISENSE_DB': str(dl), 'UNISENSE_CONFIG': '/nonexistent', 'UNISENSE_DEVLOG_FREE_MIN': '0'})
        budget('%d MB of dev logs into one archive' % size_mb, secs, mb, max_s, max_mb, out)
        ok = '"ok": true' in (out or '')
        t('…every event is in it, from every part', ok and json.loads(out.strip().splitlines()[-1]).get('events', 0) > size_mb * 2500, out)

    print('\n%d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
