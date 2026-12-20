#!/usr/local/bin/python3
"""
    UniSense Privacy: the newest DNS lookups, straight from Unbound's query database (the one
    behind Reporting: Unbound DNS). Run by privacy.py ("log"). It is light enough for the page's
    live view to ask every few seconds: one indexed query, no pandas, only rows newer than the
    last ones the page has.

    Reads with core's DbConnection, so it waits for Unbound's logger instead of fighting it.

    querylog.py LIMIT [SINCE]
    prints {"ok": true, "rows": [{"t", "ip", "name", "type", "domain", "action", "source",
            "blocklist", "policy", "rcode", "ms"}, …]}   newest first

    querylog.py summary
    prints the numbers of Privacy's summary (the dashboard card polls it): the same totals as
    core's "stats.py totals" (all the database keeps) and a 24-hour chart and top devices in
    10-minute steps, from a few grouped queries in one run instead of three pandas runs.
"""
import json
import os
import sys

SITE = os.environ.get('UNISENSE_SITE_PYTHON', '/usr/local/opnsense/site-python')
DB = os.environ.get('UNISENSE_UNBOUND_DB', '/var/unbound/data/unbound.duckdb')
ACTION = {0: 'Pass', 1: 'Block', 2: 'Drop'}
SOURCE = {0: 'Recursion', 1: 'Local', 2: 'Local-data', 3: 'Cache'}
RCODE = {0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMPL', 5: 'REFUSED'}
DNSBL_SIZE = os.environ.get('UNISENSE_DNSBL_SIZE', '/var/unbound/data/dnsbl.size')
STEP = 600              # the chart's step: 10 minutes
STEPS = 144             # 24 hours


def list_size():
    try:
        with open(DNSBL_SIZE) as f:
            return int((f.readline() or '0').strip() or 0)
    except (OSError, ValueError):
        return 0


def summary(db, now, top=10):
    """core's totals (stats.py totals) plus the 24-hour chart and devices, from one connection"""
    con = db.connection
    total, blocked, passed = con.execute(
        'SELECT COUNT(*), COUNT(CASE action WHEN 1 THEN 1 END), COUNT(CASE action WHEN 0 THEN 1 END) FROM query').fetchone()
    start = con.execute('SELECT MIN(time) FROM query').fetchone()[0]
    top_domains = con.execute('SELECT domain, COUNT(*) AS n FROM query WHERE action = 0 AND domain IS NOT NULL '
                              'GROUP BY domain ORDER BY n DESC LIMIT ?', [top]).fetchall()
    top_blocked = con.execute('SELECT domain, COUNT(*) AS n, blocklist FROM query WHERE action = 1 AND domain IS NOT NULL '
                              'GROUP BY domain, blocklist ORDER BY n DESC LIMIT ?', [top]).fetchall()
    # the chart: the same 10-minute steps as core's v_time_series_10min (the newest is the one running now)
    last = int(now) - int(now) % STEP
    first = last - (STEPS - 1) * STEP
    steps = {first + i * STEP: [0, 0] for i in range(STEPS)}
    for b, n, nb in con.execute('SELECT time - time %% %d AS b, COUNT(*), COUNT(CASE action WHEN 1 THEN 1 END) FROM query '
                                'WHERE time >= ? AND time < ? GROUP BY b' % STEP, [first, last + STEP]).fetchall():
        if b in steps:
            steps[b] = [int(n), int(nb)]
    named = db.table_exists('client')
    devices = con.execute('SELECT q.client, %s, COUNT(*) AS n FROM query q %s WHERE q.time >= ? AND q.time < ? '
                          'GROUP BY q.client%s ORDER BY n DESC LIMIT ?' %
                          (('ANY_VALUE(c.hostname)', 'LEFT JOIN client c ON q.client = c.ipaddr', '') if named else ("''", '', '')),
                          [first, last + STEP, top]).fetchall()
    return {
        'ok': True, 'total': int(total), 'blocked': int(blocked), 'passed': int(passed),
        'since': int(start) if start is not None else int(now), 'listed': list_size(),
        'series': [{'t': b, 'total': v[0], 'blocked': v[1]} for b, v in sorted(steps.items())],
        'top_domains': [{'domain': str(d).rstrip('.'), 'count': int(n)} for d, n in top_domains],
        'top_blocked': [{'domain': str(d).rstrip('.'), 'count': int(n), 'blocklist': bl or ''} for d, n, bl in top_blocked],
        'top_clients': [{'client': str(ip or ''), 'name': str(nm or ''), 'count': int(n)} for ip, nm, n in devices],
    }


def open_db():
    """core's DbConnection, or (None, why)"""
    if not os.path.exists(DB):
        return None, ''
    sys.path.insert(0, SITE)
    try:
        from duckdb_helper import DbConnection
    except ImportError as e:
        return None, 'no DuckDB on this firewall (%s)' % e
    return DbConnection(DB, read_only=True), ''


def main_summary():
    db, why = open_db()
    if db is None:
        # nodb: Unbound has not made its database yet (nothing to fall back to either)
        print(json.dumps({'ok': False, 'missing': True, 'nodb': not why, 'error': why or 'Unbound has no query statistics yet'}))
        return 0
    import time
    res = None
    with db as d:
        if d is not None and d.connection is not None and d.table_exists('query'):
            res = summary(d, time.time())
    print(json.dumps(res or {'ok': False, 'missing': True, 'error': 'Unbound has no query statistics yet'}))
    return 0


def main(argv):
    if len(argv) > 1 and argv[1] == 'summary':
        return main_summary()
    try:
        limit = max(1, min(1000, int(argv[1]))) if len(argv) > 1 else 200
        since = max(0, int(argv[2])) if len(argv) > 2 else 0
    except ValueError:
        print(json.dumps({'ok': False, 'error': 'usage: querylog.py LIMIT [SINCE]'}))
        return 2
    if not os.path.exists(DB):
        print(json.dumps({'ok': False, 'missing': True, 'error': 'Unbound has no query statistics yet'}))
        return 0
    sys.path.insert(0, SITE)
    try:
        from duckdb_helper import DbConnection
    except ImportError as e:
        print(json.dumps({'ok': False, 'missing': True, 'error': 'no DuckDB on this firewall (%s)' % e}))
        return 0
    rows = []
    with DbConnection(DB, read_only=True) as db:
        if db is not None and db.connection is not None and db.table_exists('query'):
            has_clients = db.table_exists('client')
            sql = ('SELECT q.time, q.client, %s, q.type, q.domain, q.action, q.source, q.blocklist, CAST(q.uuid AS VARCHAR), '
                   'q.rcode, q.resolve_time_ms FROM query q %s WHERE q.time >= ? ORDER BY q.time DESC LIMIT ?' %
                   (('c.hostname', 'LEFT JOIN client c ON q.client = c.ipaddr') if has_clients else ("''", '')))
            rows = db.connection.execute(sql, [since, limit]).fetchall()
    out = []
    for t, ip, name, typ, dom, act, src, bl, uuid, rc, ms in rows:
        out.append({'t': int(t or 0), 'ip': str(ip or ''), 'name': str(name or ''), 'type': str(typ or ''),
                    'domain': str(dom or '').rstrip('.'), 'action': ACTION.get(act, 'Pass'), 'source': SOURCE.get(src, ''),
                    'blocklist': bl or '', 'policy': uuid or '', 'rcode': RCODE.get(rc, str(rc if rc is not None else '')),
                    'ms': int(ms or 0)})
    print(json.dumps({'ok': True, 'rows': out}))
    return 0


if __name__ == '__main__':
    try:  # dev logs: records this run when turned on (see devlog.py)
        import devlog
        devlog.watch('querylog', ['log'] + sys.argv[1:])     # a poll: kept only when slow or failing
    except Exception:  # noqa: BLE001
        pass
    sys.exit(main(sys.argv))
