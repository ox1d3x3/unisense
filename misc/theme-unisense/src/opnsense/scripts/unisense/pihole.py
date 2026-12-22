"""
    UniSense Privacy with Pi-hole (v6 and later, its REST API at /api): the same answers as for
    Unbound and AdGuard Home, so the Privacy page does not care which one runs.

    Pi-hole limits its API sessions (16 by default), and configd starts a new process for every
    call: the session is kept in a file (root only) and used again until Pi-hole drops it.

    What UniSense writes in Pi-hole carries a comment that starts with "UniSense", and only those
    entries are changed or removed again:
      - allow and block: wildcard rules "(\\.|^)example\\.com$" (the domain and its subdomains);
      - blocked services: one wildcard rule per domain of the service ("UniSense service: tiktok");
      - profiles: a group "UniSense profile: Kids", its devices as clients in that group (and the
        default one), the profile's blocked services and allows as rules for that group only;
      - an allow for one device: a group "UniSense device: <mac>" with the allow, the device's
        addresses in it as well.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

SESSION = os.environ.get('UNISENSE_PIHOLE_SESSION', '/var/db/unisense/privacy/pihole-session.json')
TAG = 'UniSense'
GROUP_PREFIX = 'UniSense profile: '
DEVICE_PREFIX = 'UniSense device: '
BLOCKED = {'GRAVITY', 'REGEX', 'DENYLIST', 'GRAVITY_CNAME', 'REGEX_CNAME', 'DENYLIST_CNAME',
           'EXTERNAL_BLOCKED_IP', 'EXTERNAL_BLOCKED_NULL', 'EXTERNAL_BLOCKED_NXRA', 'EXTERNAL_BLOCKED_EDE15',
           'SPECIAL_DOMAIN'}


class NotFound(IOError):
    pass


def wildcard(domain):
    """Pi-hole's own form for "this domain and its subdomains" (what its web page writes)"""
    return '(\\.|^)' + re.escape(domain.lower().strip('.')).replace('\\-', '-') + '$'


def wildcard_domain(rule):
    m = re.match(r'^\(\\\.\|\^\)(.+)\$$', rule or '')
    return m.group(1).replace('\\.', '.').replace('\\', '') if m else ''


class PiHole:
    def __init__(self, cfg):
        url = (cfg.get('url') or '').rstrip('/')
        if not re.match(r'^https?://', url):
            raise ValueError('Enter the Pi-hole address on the Privacy page.')
        if url.endswith('/admin'):
            url = url[:-6]
        self.base = url[:-4] if url.endswith('/api') else url
        self.password = cfg.get('password') or ''
        self.sid = None

    # ------------------------------------------------------------ sessions
    def _session(self):
        try:
            with open(SESSION) as f:
                s = json.load(f)
            if s.get('base') == self.base and s.get('until', 0) > time.time() + 30:
                return s.get('sid') or ''
        except (OSError, ValueError, AttributeError):
            pass
        return None

    def _login(self):
        try:
            d = self._raw('/api/auth', {'password': self.password}, auth=False)
        except NotFound:
            raise IOError('%s has no Pi-hole v6 API (Pi-hole 5 and older are not supported).' % self.base)
        s = d.get('session') or {}
        if not s.get('valid'):
            raise IOError('Pi-hole refused the password: use its web password or an app password '
                          '(Settings → Web interface / API → App password).')
        self.sid = s.get('sid') or ''          # no password set on the Pi-hole: no session needed
        try:
            os.makedirs(os.path.dirname(SESSION), exist_ok=True)
            fd = os.open(SESSION + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'w') as f:
                json.dump({'base': self.base, 'sid': self.sid, 'validity': int(s.get('validity') or 300), 'at': time.time(),
                           'until': time.time() + int(s.get('validity') or 300)}, f)
            os.replace(SESSION + '.tmp', SESSION)
        except OSError:
            pass

    def call(self, path, body=None, method=None, timeout=10):
        if self.sid is None:
            self.sid = self._session()
            if self.sid is None:
                self._login()
        try:
            res = self._raw('/api' + path, body, method, timeout=timeout)
        except PermissionError:
            self._login()                       # the session ran out or Pi-hole was restarted
            return self._raw('/api' + path, body, method, timeout=timeout)
        self._touch()
        return res

    def _touch(self):
        """Pi-hole extends a session each time it is used: so does the kept copy (at most once a minute),
        so UniSense keeps using one session instead of opening a new one every half hour"""
        if not self.sid or getattr(self, '_touched', False):
            return
        self._touched = True
        try:
            with open(SESSION) as f:
                s = json.load(f)
            if s.get('sid') == self.sid and time.time() - s.get('at', 0) > 60:
                s.update(at=time.time(), until=time.time() + int(s.get('validity') or 1800))
                with open(SESSION + '.tmp', 'w') as f:
                    json.dump(s, f)
                os.chmod(SESSION + '.tmp', 0o600)
                os.replace(SESSION + '.tmp', SESSION)
        except (OSError, ValueError, AttributeError):
            pass

    def _raw(self, path, body=None, method=None, auth=True, timeout=10):
        req = urllib.request.Request(self.base + path, method=method or ('POST' if body is not None else 'GET'),
                                     data=json.dumps(body).encode() if body is not None else None)
        req.add_header('Accept', 'application/json')
        if body is not None:
            req.add_header('Content-Type', 'application/json')
        if auth and self.sid:
            req.add_header('X-FTL-SID', self.sid)
        ctx = None
        if self.base.startswith('https'):
            ctx = ssl.create_default_context()      # usually a self-signed certificate on the LAN
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                data = resp.read().decode('utf-8', 'replace')
        except urllib.error.HTTPError as e:
            try:
                err = json.loads(e.read().decode('utf-8', 'replace') or '{}').get('error') or {}
            except ValueError:
                err = {}
            if e.code == 401 and auth:
                raise PermissionError('session')
            if e.code == 401:
                raise IOError('Pi-hole refused the password.')
            if e.code == 429 or err.get('key') == 'api_seats_exceeded':
                raise IOError('Pi-hole has no free API sessions left: raise webserver.api.max_sessions or wait a few minutes.')
            if e.code == 404:
                raise NotFound('Pi-hole has no %s' % path)
            raise IOError('Pi-hole: %s' % (err.get('message') or 'answered %d for %s' % (e.code, path)) +
                          (' (%s)' % err['hint'] if err.get('hint') else ''))
        except (urllib.error.URLError, OSError) as e:
            raise IOError('Cannot reach Pi-hole at %s (%s)' % (self.base, getattr(e, 'reason', e)))
        try:
            return json.loads(data) if data.strip() else {}
        except ValueError:
            return {}

    # ------------------------------------------------------------ domains
    def domains(self, typ=None):
        return list(self.call('/domains' + ('/' + typ if typ else '')).get('domains') or [])

    def add_domains(self, typ, kind, names, comment, groups=None):
        if not names:
            return
        body = {'domain': list(names), 'comment': comment, 'enabled': True}
        if groups is not None:
            body['groups'] = groups
        d = self.call('/domains/%s/%s' % (typ, kind), body)
        errs = (d.get('processed') or {}).get('errors') or []
        if errs:
            raise IOError('Pi-hole did not take %s: %s' % (errs[0].get('item', ''), errs[0].get('error', '')))

    def delete_domain(self, entry):
        try:
            self.call('/domains/%s/%s/%s' % (entry['type'], entry['kind'], urllib.parse.quote(entry['domain'], safe='')),
                      method='DELETE')
        except NotFound:
            pass


def delete(p, path):
    try:
        p.call(path, method='DELETE')
    except NotFound:
        pass                                     # already gone


def ours(entry, prefix=TAG):
    return str(entry.get('comment') or '').startswith(prefix)


# ---------------------------------------------------------------- reading
def test(cfg):
    p = PiHole(cfg)
    return {'ok': True, 'version': version(p), 'protection': p.call('/dns/blocking').get('blocking') == 'enabled'}


def version(p):
    try:
        v = p.call('/info/version').get('version') or {}
        return (v.get('core') or {}).get('local', {}).get('version') or (v.get('ftl') or {}).get('local', {}).get('version') or ''
    except IOError:
        return ''


def summary(cfg):
    p = PiHole(cfg)
    s = p.call('/stats/summary')
    q = s.get('queries') or {}
    total, blocked = int(q.get('total') or 0), int(q.get('blocked') or 0)
    hours = {}
    for h in p.call('/history').get('history') or []:        # 10-minute steps over 24 hours
        t = int(h.get('timestamp') or 0) // 3600 * 3600
        x = hours.setdefault(t, {'t': t, 'total': 0, 'blocked': 0})
        x['total'] += int(h.get('total') or 0)
        x['blocked'] += int(h.get('blocked') or 0)
    top = p.call('/stats/top_domains?count=10').get('domains') or []
    topb = p.call('/stats/top_domains?blocked=true&count=10').get('domains') or []
    topc = p.call('/stats/top_clients?count=10').get('clients') or []
    rt = q.get('reply_time') or (s.get('replies') or {}).get('time') or 0
    return {
        'ok': True, 'provider': 'pihole', 'protection': p.call('/dns/blocking').get('blocking') == 'enabled',
        'version': version(p), 'total': total, 'blocked': blocked,
        'pct': round(100.0 * blocked / total, 1) if total else 0.0,
        'ms': round(float(rt) * 1000, 1) if rt else None,
        'series': [hours[k] for k in sorted(hours)][-24:], 'units': 'hours', 'period': 86400,
        'top_domains': [{'domain': d.get('domain', ''), 'count': int(d.get('count') or 0)} for d in top],
        'top_blocked': [{'domain': d.get('domain', ''), 'count': int(d.get('count') or 0)} for d in topb],
        'top_clients': [{'client': c.get('ip', ''), 'name': c.get('name') or '', 'count': int(c.get('count') or 0)} for c in topc],
        'url': cfg.get('url', ''),
        'listed': int((s.get('gravity') or {}).get('domains_being_blocked') or 0),
    }


def clients(cfg):
    p = PiHole(cfg)
    allc = p.call('/stats/top_clients?count=200').get('clients') or []
    blk = {c.get('ip'): int(c.get('count') or 0) for c in p.call('/stats/top_clients?blocked=true&count=200').get('clients') or []}
    return {'ok': True, 'period': 86400, 'top_only': len(allc) >= 200,
            'clients': {c.get('ip', ''): {'total': int(c.get('count') or 0), 'blocked': blk.get(c.get('ip'), 0)} for c in allc}}


def why(status, entry, lists, cname=''):
    """why Pi-hole answered as it did, in the page's words"""
    via = ' (through %s)' % cname if cname and status.endswith('_CNAME') else ''
    base = status.replace('_CNAME', '')
    if base in ('DENYLIST', 'REGEX'):
        c = str((entry or {}).get('comment') or '')
        if c.startswith(TAG + ' service: '):
            return {'kind': 'service', 'why': 'Blocked service: %s%s' % (service_name(c.split(': ', 1)[1].split()[0]), via),
                    'rule': wildcard_domain(entry.get('domain', '')) or entry.get('domain', '')}
        rule = wildcard_domain((entry or {}).get('domain', '')) or (entry or {}).get('domain', '')
        return {'kind': 'custom', 'why': ('Your block list' if c.startswith(TAG) or base == 'DENYLIST' else
                                          'A block rule in Pi-hole') + via, 'rule': rule}
    if base == 'GRAVITY':
        lst = lists.get(entry) if isinstance(entry, int) else None
        return {'kind': 'list', 'why': 'On a blocklist%s' % via, 'list': lst or ''}
    if base.startswith('EXTERNAL_BLOCKED'):
        return {'kind': 'list', 'why': 'Blocked by the DNS server Pi-hole asks'}
    if base == 'SPECIAL_DOMAIN':
        return {'kind': 'local', 'why': 'A special name Pi-hole answers itself'}
    return {'kind': 'pass', 'why': 'Allowed'}


def log(cfg, n, since=0, macs=None, profs=None):
    p = PiHole(cfg)
    d = p.call('/queries?length=%d' % n)
    entries = {e.get('id'): e for e in p.domains()}
    lists = {}
    try:
        lists = {x.get('id'): x.get('address', '') for x in p.call('/lists').get('lists') or []}
    except IOError:
        pass
    allows = [e for e in entries.values() if e.get('type') == 'allow' and e.get('enabled', True)]
    macs, profs = macs or {}, profs or {}
    res = []
    for r in d.get('queries') or []:
        st = r.get('status') or ''
        blocked = st in BLOCKED
        lid = r.get('list_id')
        base = st.replace('_CNAME', '')
        entry = entries.get(lid) if base in ('DENYLIST', 'REGEX') else lid
        w = why(st, entry, lists, r.get('cname') or '')
        if base == 'GRAVITY' and w.get('list'):
            w['why'] = 'On the list %s' % w['list']
        dom = (r.get('domain') or '').rstrip('.')
        if not blocked:
            hit = next((e for e in allows if (e.get('kind') == 'exact' and e.get('domain') == dom) or
                        (e.get('kind') == 'regex' and safe_search(e.get('domain', ''), dom))), None)
            if hit:
                c = str(hit.get('comment') or '')
                w = {'kind': 'allow', 'why': 'Allowed for this device' if c.startswith(TAG + ' device allow') else
                     'Allowed for its profile' if c.startswith(TAG + ' profile allow') else 'Your allow list',
                     'rule': wildcard_domain(hit['domain']) or hit['domain']}
        ip = (r.get('client') or {}).get('ip') or ''
        mac = macs.get(ip.lower(), '')
        res.append({'t': int(r.get('time') or 0), 'client': (r.get('client') or {}).get('name') or ip, 'ip': ip, 'mac': mac,
                    'profiles': [{'uuid': u, 'name': nm} for u, (nm, ms) in profs.items() if mac and mac in ms],
                    'domain': dom, 'type': r.get('type', ''), 'blocked': blocked,
                    'list': w.get('rule') or w.get('list') or '', 'why': w, 'source': st,
                    'rcode': (r.get('reply') or {}).get('type', ''), 'ms': round(float((r.get('reply') or {}).get('time') or 0) * 1000, 2)})
    if since:
        res = [x for x in res if x['t'] >= since]
    return {'ok': True, 'rows': res, 'now': int(time.time())}


def safe_search(rx, name):
    try:
        return re.search(rx, name) is not None
    except re.error:
        return False


# ---------------------------------------------------------------- changing
def rule(cfg, action, domain):
    """allow, block or remove one domain (and its subdomains) for everyone"""
    p = PiHole(cfg)
    rx = wildcard(domain)
    for e in p.domains():
        # only the rule UniSense made for this name: your own rules in Pi-hole stay as they are
        if e.get('domain') in (domain, rx) and e.get('type') in ('allow', 'deny') and str(e.get('comment') or '') == TAG:
            p.delete_domain(e)
    have = {(e.get('type'), e.get('domain')) for e in p.domains()}
    if action in ('allow', 'block'):
        typ = 'allow' if action == 'allow' else 'deny'
        if (typ, rx) in have:
            return {'ok': True, 'note': 'Pi-hole already has this rule (one of your own)'}
        if typ == 'deny' and any(e.get('type') == 'allow' and e.get('domain') in (domain, rx) and str(e.get('comment') or '') != TAG
                                 for e in p.domains()):
            # in Pi-hole an allow beats a block: say so instead of a block that does nothing
            p.add_domains(typ, 'regex', [rx], TAG)
            return {'ok': True, 'note': 'Added, but an allow rule of your own in Pi-hole lets %s through: remove it there to block it.' % domain}

        p.add_domains(typ, 'regex', [rx], TAG)
    return {'ok': True}


def protection(cfg, on, seconds=None):
    PiHole(cfg).call('/dns/blocking', {'blocking': bool(on), 'timer': None if on or not seconds else int(seconds)})
    return {'ok': True}


def service_name(sid):
    import privacy
    s = privacy.SERVICE_BY_ID.get(sid)
    return s['name'] if s else sid


def services_domains(sid):
    import privacy
    s = privacy.SERVICE_BY_ID.get(sid)
    return s['domains'] if s else []


def gaming(cfg, names):
    p = PiHole(cfg)
    have = {e.get('domain') for e in p.domains('allow')}
    add = [wildcard(d) for d in names if wildcard(d) not in have]
    p.add_domains('allow', 'regex', add, TAG + ' gaming', groups=[0])
    return {'ok': True, 'added': len(add)}


def apply(cfg, profs=None, cfg_profiles=None, remove=False):
    """Everything UniSense keeps in Pi-hole besides your allow/block rules, in one pass:
      - everyone's blocked services: wildcard rules "UniSense service: <id>" in the default group;
      - per profile ("UniSense profile: Kids" group, its devices as clients in it and in the default group,
        so the home lists still apply): its blocked services in force now, and its own allows.
    Pi-hole keeps one entry per rule (type and domain) with the groups it applies to, so a rule two
    profiles (or everyone and a profile) share is one entry with all their groups. Stricter browsing has
    no Pi-hole equivalent (reported). A device you already made a client of in Pi-hole keeps it
    (reported); a device in two profiles goes with the first."""
    p = PiHole(cfg)
    res = {'ok': True, 'groups': [], 'conflicts': [], 'unsupported': [], 'shared': [], 'services': []}
    scoped = {} if remove else (cfg.get('allow_for') or {})
    profs = {} if remove else dict(profs or {})
    for key in scoped:
        uuid = key[5:] if key.startswith('prof:') else ''
        if uuid and uuid in (cfg_profiles or {}) and uuid not in profs:
            profs[uuid] = {'name': cfg_profiles[uuid][0], 'ips': [], 'strict': False, 'svc': []}
    want = {}
    used = set()
    for uuid, pr in sorted(profs.items()):
        if str(uuid).startswith('dev:') or not isinstance(pr, dict):
            continue
        if pr.get('strict'):
            res['unsupported'].append(pr.get('name') or uuid)
        allows = scoped.get('prof:' + uuid, [])
        if not (pr.get('svc') or allows):
            continue
        ips = sorted({str(i).lower() for i in pr.get('ips') or []})
        res['shared'] += [i for i in ips if i in used]
        ips = [i for i in ips if i not in used]
        used.update(ips)
        want[(GROUP_PREFIX + str(pr.get('name') or uuid))[:64]] = {'ips': ips, 'svc': list(pr.get('svc') or []), 'allow': list(allows)}
    # an allow for one device: a group of its own (its addresses are also in their profile's group)
    devs = [(k[4:], v) for k, v in sorted(scoped.items()) if k.startswith('dev:')]
    if devs:
        import privacy
        ips_of = privacy.mac_ips()
        for mac, allows in devs:
            ips = sorted({str(i).lower() for i in ips_of.get(mac, [])})
            if ips:
                want[(DEVICE_PREFIX + mac)[:64]] = {'ips': ips, 'svc': [], 'allow': list(allows), 'device': True}
    groups = {g.get('name'): g for g in p.call('/groups').get('groups') or []}
    for name in sorted(set(want) - set(groups)):
        d = p.call('/groups', {'name': name, 'comment': TAG, 'enabled': True})
        groups[name] = (d.get('groups') or [{}])[0]
    # the rules: (type, rule) -> (comment, groups)
    rules = {}
    if not remove:
        for sid in cfg.get('services') or []:
            for d in services_domains(sid):
                rules[('deny', wildcard(d))] = ['%s service: %s' % (TAG, sid), {0}]
        res['services'] = sorted(cfg.get('services') or [])
    for name, w in want.items():
        gid = groups[name].get('id')
        for sid in w['svc']:
            for d in services_domains(sid):
                rules.setdefault(('deny', wildcard(d)), ['%s service: %s' % (TAG, sid), set()])[1].add(gid)
        for d in w['allow']:
            rules.setdefault(('allow', wildcard(d)), ['%s %s allow' % (TAG, 'device' if w.get('device') else 'profile'), set()])[1].add(gid)
    for k, v in rules.items():
        if 0 in v[1]:
            v[1] = {0}                    # everyone's: the profiles are in the default group too
    entries = {(e.get('type'), e.get('domain')): e for e in p.domains()}
    managed = lambda e: str(e.get('comment') or '').startswith((TAG + ' service: ', TAG + ' profile allow', TAG + ' device allow'))  # noqa: E731
    for k, e in entries.items():
        if managed(e) and k not in rules:
            p.delete_domain(e)
    add = {}
    for (typ, rx), (comment, gids) in sorted(rules.items()):
        e = entries.get((typ, rx))
        if e is None:
            add.setdefault((typ, comment, tuple(sorted(gids))), []).append(rx)
        elif managed(e) and sorted(e.get('groups') or []) != sorted(gids):
            p.call('/domains/%s/regex/%s' % (typ, urllib.parse.quote(rx, safe='')),
                   {'groups': sorted(gids), 'comment': comment, 'enabled': True}, method='PUT')
        # an entry of your own with the same rule already does it: left alone
    for (typ, comment, gids), rxs in sorted(add.items()):
        p.add_domains(typ, 'regex', rxs, comment, groups=list(gids))
    # the devices, then the groups no profile needs any more
    clients = {str(c.get('client') or '').lower(): c for c in p.call('/clients').get('clients') or []}
    # a client of your own for the device itself (by its MAC) keeps it, as one by its address does
    mine_by_mac = {}
    if any(re.match(r'^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$', k) and not ours(c) for k, c in clients.items()):
        import privacy
        for ip, mac in privacy.ip_macs().items():
            c = clients.get(mac) or clients.get(mac.replace(':', '-'))
            if c and not ours(c):
                mine_by_mac[ip] = c
    gids_of = {}
    for name, w in sorted(want.items()):
        for ip in w['ips']:
            gids_of.setdefault(ip, {0}).add(groups[name].get('id'))
        res['groups'].append(name)
    for ip, gids in sorted(gids_of.items()):
        c = clients.get(ip)
        if (c and not ours(c)) or ip in mine_by_mac:
            res['conflicts'].append(ip)
        elif not c:
            p.call('/clients', {'client': ip, 'groups': sorted(gids), 'comment': TAG})
        elif sorted(c.get('groups') or []) != sorted(gids):
            p.call('/clients/%s' % urllib.parse.quote(str(c.get('client') or ip), safe=''), {'groups': sorted(gids), 'comment': TAG},
                   method='PUT')
    for ip, c in clients.items():
        if ours(c) and ip not in gids_of:
            delete(p, '/clients/%s' % urllib.parse.quote(str(c.get('client') or ip), safe=''))
    for name, g in groups.items():
        if name.startswith((GROUP_PREFIX, DEVICE_PREFIX)) and name not in want and ours(g):
            delete(p, '/groups/%s' % urllib.parse.quote(name, safe=''))
    return res
