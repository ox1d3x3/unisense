#!/usr/local/bin/python3
"""
    UniSense Privacy: the health of the blocklists UniSense's Unbound policies use.

    Reads Unbound's own copies of the lists (core downloads them into /tmp/bl_cache, named by
    the MD5 of the address) and the generated blocklist configuration, and says per list:
    how many domains, how many only it has, how much it shares with each other list, and when
    it was last downloaded (a copy older than its refresh time means downloads are failing).

    One pass in DuckDB (already on OPNsense for Unbound's statistics), in memory with a cap,
    spilling to disk if needed: a million domains take a few seconds, not a reload.
    The result is cached until a list file changes.

    lists.py [--force]   prints {"ok": true, "lists": [...], "total": n, "distinct": n, ...}

    Overlap counts identical names (as Unbound's lists do, before wildcards are applied).
"""
import configparser
import hashlib
import json
import os
import sys
import time

CONF = os.environ.get('UNISENSE_BL_CONF', '/usr/local/etc/unbound/unbound-blocklists.conf')
CACHE_DIR = os.environ.get('UNISENSE_BL_CACHE', '/tmp/bl_cache')
OUT = os.environ.get('UNISENSE_LISTS', '/var/db/unisense/privacy/lists.json')
DNSBL = os.environ.get('UNISENSE_DNSBL', '/var/unbound/data/dnsbl.json')
PREFIX = 'UniSense'                    # the policies UniSense made: "UniSense Privacy", "UniSense profile: …"
MEMORY = os.environ.get('UNISENSE_LISTS_MEMORY', '256MB')
STALE_GRACE = 6 * 3600                 # a copy this much older than its refresh time: downloads failing
# core's domain_pattern (blocklists/__init__.py), as a DuckDB regular expression
# (RE2 refuses core's nested repeat counts: open repeats here, the length is checked apart)
DOMAIN = r'^(\*\.)?([0-9a-z_][_0-9a-z-]*\.)*([0-9a-z][_0-9a-z-]*)?[0-9a-z]\.((xn--[a-z0-9]+)|([a-z0-9]{2,}))$'


def policies():
    """{url: {'code', 'ttl', 'policies': [...]}} for the lists of UniSense's policies"""
    cnf = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        cnf.read(CONF)
    except configparser.Error:
        return {}
    urls = {}
    for sec in cnf.sections():
        if not sec.startswith('blocklist_'):
            continue
        s = cnf[sec]
        descr = s.get('description', '')
        if not descr.startswith(PREFIX):
            continue
        try:
            ttl = float(s.get('cache_ttl', '72000'))
        except ValueError:
            ttl = 72000.0
        for k, url in s.items():
            if k.startswith('blocklists.') and url.strip():
                u = urls.setdefault(url.strip(), {'code': k[11:], 'ttl': ttl, 'policies': []})
                u['ttl'] = min(u['ttl'], ttl)
                if descr not in u['policies']:
                    u['policies'].append(descr)
    return urls


def cache_file(url):
    return os.path.join(CACHE_DIR, hashlib.md5(url.encode()).hexdigest())


def signature(urls):
    sig = []
    for url in sorted(urls):
        try:
            st = os.stat(cache_file(url))
            sig.append([url, st.st_mtime, st.st_size])
        except OSError:
            sig.append([url, 0, 0])
    return hashlib.sha1(json.dumps(sig).encode()).hexdigest()


def rebuilt_at():
    """when Unbound last rebuilt its blocklists (and so downloaded the lists that were due)"""
    try:
        return os.stat(DNSBL).st_mtime
    except OSError:
        return 0


def state(mtime, ttl, now, rebuilt):
    """ok; 'stale': a rebuild after the copy expired left it as it was (the download failed);
    'old': expired, but nothing has rebuilt the lists since (waiting for the daily refresh)"""
    if now - mtime <= ttl + STALE_GRACE:
        return 'ok'
    return 'stale' if rebuilt > mtime + ttl + 60 else 'old'


def analyse(urls, now):
    rebuilt = rebuilt_at()
    import duckdb
    con = duckdb.connect(':memory:')
    for q in ("SET memory_limit='%s'" % MEMORY, 'SET threads=2', "SET temp_directory='/tmp/unisense-lists.tmp'",
              'SET preserve_insertion_order=false'):
        try:
            con.execute(q)
        except duckdb.Error:
            pass
    con.execute('CREATE TABLE d (code VARCHAR, dom VARCHAR)')
    lists = []
    for url, u in sorted(urls.items(), key=lambda x: x[1]['code']):
        f = cache_file(url)
        item = {'code': u['code'], 'url': url, 'policies': u['policies'], 'ttl': int(u['ttl'])}
        try:
            st = os.stat(f)
        except OSError:
            item.update(state='missing', domains=0, unique=0)
            lists.append(item)
            continue
        item.update(bytes=st.st_size, updated=int(st.st_mtime))
        # each line: drop a comment, take the last word that isn't a sink address (core's parsing)
        con.execute("""
            INSERT INTO d
            SELECT ?, CASE WHEN starts_with(w, '*.') THEN substr(w, 3) ELSE w END
            FROM (SELECT lower(regexp_extract(trim(split_part(line, '#', 1)), '([^ \t]+)$', 1)) AS w
                  FROM read_csv(?, columns={'line': 'VARCHAR'}, header=false, delim=E'\\x1f', quote='', escape='',
                                auto_detect=false, ignore_errors=true, null_padding=true))
            WHERE w <> '' AND length(w) <= 255 AND w NOT IN ('127.0.0.1', '0.0.0.0', 'localhost') AND regexp_full_match(w, ?)
        """, [u['code'], f, DOMAIN])
        item['state'] = state(st.st_mtime, u['ttl'], now, rebuilt)
        lists.append(item)
    con.execute('CREATE TABLE u AS SELECT DISTINCT code, dom FROM d')
    con.execute('DROP TABLE d')
    counts = dict(con.execute('SELECT code, count(*) FROM u GROUP BY code').fetchall())
    only = dict(con.execute("""
        SELECT min(code), count(*) FROM (SELECT dom, min(code) AS code, count(*) AS n FROM u GROUP BY dom)
        WHERE n = 1 GROUP BY code""").fetchall())
    shared = {}
    for a, b, n in con.execute("""
            SELECT x.code, y.code, count(*) FROM u x JOIN u y ON x.dom = y.dom AND x.code <> y.code
            GROUP BY x.code, y.code""").fetchall():
        shared.setdefault(a, {})[b] = int(n)
    distinct, multi = con.execute('SELECT count(*), count(CASE WHEN n > 1 THEN 1 END) FROM '
                                  '(SELECT dom, count(*) AS n FROM u GROUP BY dom)').fetchone()
    con.close()
    for item in lists:
        c = item['code']
        if item.get('state') == 'missing':
            continue
        item['domains'] = int(counts.get(c, 0))
        item['unique'] = int(only.get(c, 0))
        item['shared'] = shared.get(c, {})
        if item['domains'] == 0 and item['state'] == 'ok':
            item['state'] = 'empty'
    total = sum(x.get('domains', 0) for x in lists)
    return {'ok': True, 'lists': lists, 'total': total, 'distinct': int(distinct), 'multi': int(multi or 0)}


def reload_info():
    try:
        with open(os.path.join(os.path.dirname(OUT), 'reload.json')) as f:
            r = json.load(f)
        return r if isinstance(r, dict) else None
    except (OSError, ValueError):
        return None


def main():
    force = '--force' in sys.argv
    now = time.time()
    urls = policies()
    if not urls:
        print(json.dumps({'ok': True, 'lists': [], 'total': 0, 'distinct': 0, 'reload': reload_info(),
                          'note': 'UniSense\'s Unbound policy has no lists yet'}))
        return 0
    sig = signature(urls)
    if not force:
        try:
            with open(OUT) as f:
                c = json.load(f)
            if c.get('sig') == sig:
                # states move with time even when files don't
                rebuilt = rebuilt_at()
                for item in c.get('lists', []):
                    if item.get('state') in ('ok', 'old', 'stale') and item.get('updated'):
                        item['state'] = state(item['updated'], item.get('ttl', 72000), now, rebuilt)
                c['reload'] = reload_info()
                print(json.dumps(c))
                return 0
        except (OSError, ValueError, AttributeError):
            pass
    t0 = time.time()
    try:
        res = analyse(urls, now)
    except ImportError:
        print(json.dumps({'ok': False, 'error': 'no DuckDB on this firewall'}))
        return 0
    except Exception as e:                       # duckdb errors, unreadable files
        print(json.dumps({'ok': False, 'error': 'could not read the lists (%s)' % str(e)[:200]}))
        return 0
    res.update(sig=sig, at=int(now), took=round(time.time() - t0, 2))
    try:
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        with open(OUT + '.new', 'w') as f:
            json.dump(res, f)
        os.replace(OUT + '.new', OUT)
    except OSError:
        pass
    res['reload'] = reload_info()
    print(json.dumps(res))
    return 0


if __name__ == '__main__':
    try:  # dev logs: records this run when turned on (see devlog.py)
        import devlog
        devlog.watch('lists')
    except Exception:  # noqa: BLE001
        pass
    sys.exit(main())
