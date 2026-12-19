#!/usr/local/bin/python3
"""
    UniSense Privacy: DNS lookups per device over the last 24 hours, from Unbound's own query
    database (the one behind Reporting: Unbound DNS). Run by privacy.py ("clients"), which caches it.

    Reads with core's DbConnection, so it waits for Unbound's logger instead of fighting it,
    and one grouped query does it all (no per-device queries, no rows copied out).

    prints {"ok": true, "since": <epoch>, "clients": {"10.10.0.20": {"total": 4210, "blocked": 312}}}
"""
import json
import os
import sys
import time

SITE = os.environ.get('UNISENSE_SITE_PYTHON', '/usr/local/opnsense/site-python')
DB = os.environ.get('UNISENSE_UNBOUND_DB', '/var/unbound/data/unbound.duckdb')
PERIOD = 86400


def main():
    since = int(time.time()) - PERIOD
    if not os.path.exists(DB):
        print(json.dumps({'ok': False, 'error': 'Unbound has no query statistics yet'}))
        return 0
    sys.path.insert(0, SITE)
    try:
        from duckdb_helper import DbConnection
    except ImportError as e:
        print(json.dumps({'ok': False, 'error': 'no DuckDB on this firewall (%s)' % e}))
        return 0
    rows = []
    with DbConnection(DB, read_only=True) as db:
        if db is not None and db.connection is not None and db.table_exists('query'):
            # action: 0 passed, 1 blocked, 2 dropped (core's logger)
            rows = db.connection.execute(
                'SELECT client, COUNT(*), COUNT(CASE WHEN action IN (1, 2) THEN 1 END) '
                'FROM query WHERE time >= ? GROUP BY client', [since]).fetchall()
    clients = {str(c): {'total': int(n), 'blocked': int(b)} for c, n, b in rows if c}
    print(json.dumps({'ok': True, 'since': since, 'period': PERIOD, 'clients': clients}))
    return 0


if __name__ == '__main__':
    try:  # dev logs: records this run when turned on (see devlog.py)
        import devlog
        devlog.watch('dnsclients')
    except Exception:  # noqa: BLE001
        pass
    sys.exit(main())
