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
"""
import json
import os
import sys

SITE = os.environ.get('UNISENSE_SITE_PYTHON', '/usr/local/opnsense/site-python')
DB = os.environ.get('UNISENSE_UNBOUND_DB', '/var/unbound/data/unbound.duckdb')
ACTION = {0: 'Pass', 1: 'Block', 2: 'Drop'}
SOURCE = {0: 'Recursion', 1: 'Local', 2: 'Local-data', 3: 'Cache'}
RCODE = {0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMPL', 5: 'REFUSED'}


def main(argv):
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
