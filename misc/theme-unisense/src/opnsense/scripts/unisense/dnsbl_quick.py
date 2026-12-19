#!/usr/local/bin/python3
"""
    UniSense Privacy: quick list updates. When a save changed only a policy's own wildcards
    (a blocked service, a block you typed, a profile's hours), edit Unbound's compiled blocklist
    (/var/unbound/data/dnsbl.json) in place instead of reading every list again. Unbound's
    blocklist module notices the new file within a minute and loads it.

    The edit gives what a full rebuild would (core's blocklists/__init__.py: entries per domain
    in policy order, a policy's own entries before its lists' ones, has_wildcards). Anything it
    is not sure about exits 2, and the caller rebuilds the usual way.

    dnsbl_quick.py        reads {policy uuid: "wildcards,csv"} from <privacy dir>/quick.json
    exit 0: done · 2: needs a full rebuild · 1: error
"""
import json
import os
import re
import sys

try:
    import ujson as fastjson          # what core writes it with
except ImportError:                   # tests without ujson
    fastjson = json

DNSBL = os.environ.get('UNISENSE_DNSBL', '/var/unbound/data/dnsbl.json')
QUICK = os.path.join(os.environ.get('UNISENSE_PRIVACY_DIR', '/var/db/unisense/privacy'), 'quick.json')
# core's domain_pattern (blocklists/__init__.py): what it accepts as a wildcard
DOMAIN = re.compile(
    r'^(\*\.){,1}(([\da-zA-Z_])([_\w-]{,62})\.){,127}(([\da-zA-Z])[_\w-]{,61})'
    r'?([\da-zA-Z]\.((xn\-\-[a-zA-Z\d]+)|([a-zA-Z\d]{2,})))$'
)


def wanted(csv):
    """the wildcards core would read from a policy's includes.wildcards, in order"""
    out = []
    for w in (x.strip() for x in csv.split(',')):
        if not w:
            continue
        e = w.rstrip().lower()
        if DOMAIN.match(e):
            out.append(e)
    return out


def is_own(meta, uuid):
    return meta.get('idx') == uuid and meta.get('bl') == 'Custom' and meta.get('wildcard') is True


def apply(dnsbl, quick):
    """-> True when edited; False when a full rebuild is needed"""
    cfg = dnsbl.get('config')
    data = dnsbl.get('data')
    if not isinstance(cfg, dict) or not isinstance(cfg.get('general'), dict) or not isinstance(data, dict):
        return False
    pos = {k: i for i, k in enumerate(cfg) if k != 'general'}
    for uuid in quick:
        if uuid not in pos:
            return False              # a policy the last rebuild did not know
    for uuid, csv in quick.items():
        want = wanted(csv)
        want_set = set(want)
        # take the policy's own wildcard entries out where no longer wanted
        have = set()
        for dom in [d for d, metas in data.items() if any(is_own(m, uuid) for m in metas)]:
            if dom in want_set:
                have.add(dom)
                continue
            data[dom] = [m for m in data[dom] if not is_own(m, uuid)]
            if not data[dom]:
                del data[dom]
        # and in where newly wanted: after the policy's typed blocks, before its lists' entries
        for dom in want:
            if dom in have:
                continue
            have.add(dom)
            metas = data.setdefault(dom, [])
            new = {'bl': 'Custom', 'wildcard': True, 'idx': uuid}
            at = len(metas)
            for i, m in enumerate(metas):
                p = pos.get(m.get('idx'), len(pos))
                if p > pos[uuid] or (p == pos[uuid] and m.get('bl') != 'Custom'):
                    at = i
                    break
            metas.insert(at, new)
    cfg['general']['has_wildcards'] = any(m.get('wildcard') for metas in data.values() for m in metas)
    return True


def main():
    try:
        with open(QUICK) as f:
            quick = json.load(f)
    except (OSError, ValueError):
        return 2
    if not isinstance(quick, dict):
        return 2
    if not quick:
        os.unlink(QUICK)
        print('nothing to change')       # only switched-off policies changed
        return 0
    try:
        with open(DNSBL) as f:
            dnsbl = fastjson.load(f)
    except (OSError, ValueError):
        return 2
    if not isinstance(dnsbl, dict) or not apply(dnsbl, quick):
        return 2
    try:
        st = os.stat(DNSBL)
        with open(DNSBL + '.new', 'w') as f:
            fastjson.dump(dnsbl, f)
        os.chmod(DNSBL + '.new', st.st_mode & 0o777)
        try:
            os.chown(DNSBL + '.new', st.st_uid, st.st_gid)
        except OSError:
            pass
        os.replace(DNSBL + '.new', DNSBL)   # atomically, as core does: Unbound picks it up
    except OSError as e:
        sys.stderr.write('dnsbl_quick: %s\n' % e)
        return 1
    os.unlink(QUICK)
    print('ok')
    return 0


if __name__ == '__main__':
    try:  # dev logs: records this run when turned on (see devlog.py)
        import devlog
        devlog.watch('dnsbl_quick')
    except Exception:  # noqa: BLE001
        pass
    sys.exit(main())
