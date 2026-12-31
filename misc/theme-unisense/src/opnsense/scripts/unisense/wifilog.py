#!/usr/local/bin/python3
"""
    UniSense Wi-Fi history: how each device's Wi-Fi was, and what happened

    Written once a minute by accesspoints.py (tick), read by the Wi-Fi page:

    wifilog.py history <mac> [hours]    one device: signal, speed, access point and band over time
    wifilog.py load [hours]             how busy each access point's channels were, and the access point itself
                                        (processor, memory, temperature)
    wifilog.py log [count]              what happened: joined, moved, left, access point off or back

    A day is kept by the minute, a week in steps of ten minutes, events for 30 days. SQLite comes with
    OPNsense (its NetFlow reports use it); without it there is no history and nothing else changes.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import json
import os
import re
import sys
import time

DIR = os.environ.get('UNISENSE_AP_DIR', '/var/db/unisense/accesspoints')
DB = os.path.join(DIR, 'wifi.db')
FINE = 86400                # by the minute
KEEP = 7 * 86400            # in steps of ten minutes
KEEP_EVENTS = 30 * 86400
MAX_EVENTS = 20000
LEFT = 180                  # a phone that sleeps for a moment has not left
MAC = re.compile(r'^([0-9a-f]{2}:){5}[0-9a-f]{2}$')
TABLES = """
CREATE TABLE IF NOT EXISTS sample (mac TEXT, t INTEGER, ap TEXT, band TEXT, sig INTEGER, down INTEGER, up INTEGER, PRIMARY KEY (mac, t)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS radio (ap TEXT, band TEXT, t INTEGER, ch INTEGER, busy INTEGER, n INTEGER, PRIMARY KEY (ap, band, t)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS machine (ap TEXT, t INTEGER, cpu INTEGER, mem INTEGER, temp INTEGER, PRIMARY KEY (ap, t)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS event (id INTEGER PRIMARY KEY, t INTEGER, kind TEXT, mac TEXT, ap TEXT, a TEXT, b TEXT);
CREATE INDEX IF NOT EXISTS sample_t ON sample (t);
CREATE INDEX IF NOT EXISTS radio_t ON radio (t);
CREATE INDEX IF NOT EXISTS machine_t ON machine (t);
"""


def connect(write=False):
    import sqlite3
    if not write and not os.path.exists(DB):
        return None
    if write and not os.path.exists(DB):
        os.makedirs(DIR, mode=0o700, exist_ok=True)
        os.close(os.open(DB, os.O_WRONLY | os.O_CREAT, 0o600))
    con = sqlite3.connect(DB, timeout=5)
    if write:
        con.executescript(TABLES)
        if con.execute('PRAGMA user_version').fetchone()[0] < 1:
            slower(con)
    return con


def slower(con):
    """1.46.0 wrote speeds a hundred times too high; once, and all or nothing"""
    with con:
        con.execute('BEGIN IMMEDIATE')
        if con.execute('PRAGMA user_version').fetchone()[0] < 1:
            con.execute('UPDATE sample SET down = round(down / 100.0), up = round(up / 100.0)')
            con.execute('PRAGMA user_version = 1')


def fresh(write):
    """runs write(con); a damaged file starts again, because history is not worth an error every minute"""
    import sqlite3
    for attempt in (0, 1):
        con = None
        try:
            con = connect(True)
            with con:
                write(con)
            return
        except sqlite3.DatabaseError as e:
            if attempt or isinstance(e, sqlite3.OperationalError) and 'locked' in str(e):
                raise
            print('Wi-Fi history: starting again (%s)' % e, file=sys.stderr)
            if con is not None:
                con.close()
                con = None
            for f in (DB, DB + '-journal'):
                if os.path.exists(f):
                    os.unlink(f)
        finally:
            if con is not None:
                con.close()


def add_event(con, t, kind, mac='', ap='', a='', b=''):
    con.execute('INSERT INTO event (t, kind, mac, ap, a, b) VALUES (?, ?, ?, ?, ?, ?)', (int(t), kind, mac, ap, a, b))


def event(kind, **kw):
    try:
        fresh(lambda con: add_event(con, time.time(), kind, **kw))
    except Exception as e:                      # noqa: BLE001 (see the module's text)
        print('Wi-Fi history: %s' % e, file=sys.stderr)


def changes(state, res, now):
    """what happened since the last minute; state['here'] keeps who was where"""
    off = {a['id'] for a in res['aps'] if not a['ok']}
    here, out, first = state['here'], [], not state.get('here_t')
    for mac, w in res['wifi'].items():
        if not w['now']:
            continue
        was = here.get(mac)
        if not (was and len(was) == 4):
            if not first:                       # the first minute knows everyone already
                out.append(('joined', mac, w['ap'], w['ssid'], w['band']))
        elif was[0] != w['ap']:
            out.append(('moved', mac, w['ap'], was[0], w['band']))
        elif was[2] != w['band']:
            out.append(('band', mac, w['ap'], was[2], w['band']))
        here[mac] = [w['ap'], w['ssid'], w['band'], 0]
    for mac, was in list(here.items()):
        w = res['wifi'].get(mac)
        if len(was) != 4 or was[0] not in {a['id'] for a in res['aps']}:
            del here[mac]
        elif not (w and w['now']) and was[0] not in off:        # its access point answers, without it
            if not was[3]:
                was[3] = int(now)
            elif now - was[3] >= LEFT:
                out.append(('left', mac, was[0], was[1], was[2]))
                del here[mac]
    state['here_t'] = int(now)
    return out


def minute(state, res, keep=True, now=None):
    now = time.time() if now is None else now
    t = int(now // 60 * 60)
    happened = changes(state, res, now)
    if not keep:
        return

    def write(con):
        con.executemany('INSERT OR REPLACE INTO sample VALUES (?, ?, ?, ?, ?, ?, ?)',
                        [(m, t, w['ap'], w['band'], w['signal'], w['down'], w['up']) for m, w in res['wifi'].items() if w['now']])
        con.executemany('INSERT OR REPLACE INTO radio VALUES (?, ?, ?, ?, ?, ?)', [
            (a['id'], b, t, max(r['channel'] for r in rs), max((r['busy'] for r in rs if r['busy'] is not None), default=None), sum(r['clients'] for r in rs))
            for a in res['aps'] if a['ok'] for b, rs in by_band(a).items()])
        con.executemany('INSERT OR REPLACE INTO machine VALUES (?, ?, ?, ?, ?)', [(a['id'], t) + m for a in res['aps'] if a['ok'] for m in [machine(a)] if any(v is not None for v in m)])
        for kind, mac, ap, a, b in happened:
            add_event(con, now, kind, mac, ap, a, b)
        if t % 3600 < 60 or t - state.get('pruned', 0) >= 3600:
            state['pruned'] = t
            prune(con, now)
    fresh(write)


def machine(a):
    """(processor %, memory used %, hottest sensor °C); None: it does not say"""
    y, mem = a.get('sys') or {}, a.get('mem') or [0, 0]
    return y.get('cpu'), round(100 * (1 - min(mem[1], mem[0]) / mem[0])) if mem[0] else None, y.get('temp') or None


def by_band(a):
    out = {}
    for r in a.get('radios') or []:
        out.setdefault(r['band'], []).append(r)
    return out


def prune(con, now):
    for table in ('sample', 'radio', 'machine'):
        con.execute('DELETE FROM %s WHERE t < ? OR (t < ? AND t %% 600 != 0)' % table, (now - KEEP, now - FINE))
    con.execute('DELETE FROM event WHERE t < ? OR id <= (SELECT max(id) FROM event) - ?', (now - KEEP_EVENTS, MAX_EVENTS))


def rows(sql, args):
    import sqlite3
    try:
        con = connect()
        if con is None:
            return []
        try:
            return [list(r) for r in con.execute(sql, args)]
        finally:
            con.close()
    except (ImportError, sqlite3.Error) as e:
        if 'no such table' in str(e):           # written by an older UniSense; the next minute adds it
            return []
        print('Wi-Fi history: %s' % e, file=sys.stderr)
        return []


def count(v, default, high):
    try:
        return max(1, min(high, int(v)))
    except (TypeError, ValueError):
        return default


def main(argv):
    cmd, arg = argv[0] if argv else '', argv[1] if len(argv) > 1 else None
    now = int(time.time())
    if cmd == 'history' and MAC.match(arg or ''):
        hours = count(argv[2] if len(argv) > 2 else None, 24, 168)
        res = {'ok': True, 't': now, 'step': 60 if hours <= 24 else 600,
               'rows': rows('SELECT t, ap, band, sig, down, up FROM sample WHERE mac = ? AND t >= ? AND (? <= 24 OR t % 600 = 0) ORDER BY t', (arg, now - hours * 3600, hours)),
               'events': rows('SELECT t, kind, mac, ap, a, b FROM event WHERE mac = ? AND t >= ? ORDER BY id DESC LIMIT 100', (arg, now - hours * 3600))}
    elif cmd == 'load':
        hours = count(arg, 24, 168)
        step = max(300, hours * 3600 // 288)
        res = {'ok': True, 't': now, 'step': step,
               'rows': rows('SELECT ap, band, t / ? * ? AS s, max(ch), round(avg(busy)), max(n) FROM radio WHERE t >= ? GROUP BY ap, band, s ORDER BY s', (step, step, now - hours * 3600)),
               'machine': rows('SELECT ap, t / ? * ? AS s, round(avg(cpu)), max(cpu), round(avg(mem)), max(temp) FROM machine WHERE t >= ? GROUP BY ap, s ORDER BY s', (step, step, now - hours * 3600))}
    elif cmd == 'log':
        res = {'ok': True, 't': now, 'events': rows('SELECT t, kind, mac, ap, a, b FROM event ORDER BY id DESC LIMIT ?', (count(arg, 200, 1000),))}
    else:
        res = {'ok': False, 'error': 'usage: wifilog.py history <mac> [hours] | load [hours] | log [count]'}
    json.dump(res, sys.stdout, separators=(',', ':'), ensure_ascii=False)
    return 0


if __name__ == '__main__':
    try:  # dev logs: records this run when turned on (see devlog.py)
        import devlog
        devlog.watch('wifilog')
    except Exception:  # noqa: BLE001
        pass
    sys.exit(main(sys.argv[1:]))
