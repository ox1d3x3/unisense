"""
    UniSense Privacy with Technitium DNS Server (its HTTP API at /api): the
    same answers as for Unbound, AdGuard Home and Pi-hole, so the Privacy page does not care which
    one runs.

    Sign-in: a user name and password (a session, kept in a file, root only, used again until
    Technitium drops it) or, with no user name, an API token in the password field. Every call is a
    POST form carrying the token both ways Technitium reads it (the Authorization header from 15.0,
    the "token" field before), so no password or token ever appears in an address (or a dev log).

    What UniSense writes in Technitium:
      - allow and block for everyone: Technitium's Allowed and Blocked zones (a zone covers the
        domain and all its subdomains). Those lists carry no comments, so UniSense remembers which
        names it added (TECH_STATE) and only ever removes those: a name that was already in your
        list stays yours;
      - blocked services for everyone and the gaming-safe names: the same, tagged in TECH_STATE;
      - profiles and allows for one device need the "Advanced Blocking" app (Technitium's own, from
        its App Store): a group "UniSense profile: Kids" (or "UniSense device: <name>") with the
        profile's blocked services, its allows and, for stricter browsing, hagezi's adult, gambling,
        social and VPN/proxy lists; its devices' addresses map to that group. The app gives a device
        one group only, so a UniSense group starts as a copy of the group the device would otherwise
        get (your own lists stay in force). Groups and map entries of your own are never changed; a
        device you mapped by its own address keeps your group.
    Technitium checks its Allowed zones (and the app's allows) before any block, so an allow always
    wins, for everyone or for that group.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import calendar
import fcntl
import ipaddress
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

import tlspin

SESSION = os.environ.get('UNISENSE_TECHNITIUM_SESSION', '/var/db/unisense/privacy/technitium-session.json')
TECH_STATE = os.environ.get('UNISENSE_TECHNITIUM_STATE', '/var/db/unisense/privacy/technitium.json')
APP = 'Advanced Blocking'
APP_CLASS = 'AdvancedBlocking.App'
PROFILE_PREFIX = 'UniSense profile: '
DEVICE_PREFIX = 'UniSense device: '
SESSION_IDLE = 1500                 # Technitium drops a session after 30 minutes without a call
# (its API manual calls the cached one CacheBlocked, its code answers UpstreamBlockedCached)
UPSTREAM = {'UpstreamBlocked', 'UpstreamBlockedCached', 'CacheBlocked'}
BLOCKED = {'Blocked'} | UPSTREAM
# stricter browsing (the app downloads these itself): the same kinds as the built-in blocking's
STRICT_LISTS = [
    'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/nsfw.txt',
    'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/gambling.txt',
    'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/social.txt',
    'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/doh-vpn-proxy-bypass.txt',
]
# how phones and PCs test a Wi-Fi for internet (same list as models/OPNsense/Unisense/Privacy.php)
CONNECTIVITY = [
    'connectivitycheck.gstatic.com', 'connectivitycheck.android.com', 'clients3.google.com',
    'captive.apple.com', 'msftconnecttest.com', 'msftncsi.com', 'nmcheck.gnome.org',
    'allawnos.com', 'allawntech.com', 'conn-service.coloros.com', 'connectivitycheck.platform.hicloud.com',
    'connectivitycheck.samsung.com', 'connect.rom.miui.com', 'detectportal.firefox.com',
]
# what a UniSense group copies from the group its devices would otherwise get
GROUP_LISTS = ['allowed', 'blocked', 'allowListUrls', 'blockListUrls', 'allowedRegex', 'blockedRegex',
               'regexAllowListUrls', 'regexBlockListUrls', 'adblockListUrls']
GROUP_FLAGS = ['enableBlocking', 'allowTxtBlockingReport', 'blockAsNxDomain', 'blockingAddresses']


class Technitium:
    def __init__(self, cfg):
        url = (cfg.get('url') or '').rstrip('/')
        if not re.match(r'^https?://', url):
            raise ValueError('Enter the Technitium address on the Privacy page (http://… :5380).')
        self.base = url[:-4] if url.endswith('/api') else url
        self.user = (cfg.get('user') or '').strip()
        self.password = cfg.get('password') or ''
        self.token = None

    # ------------------------------------------------------------ sign-in
    def _session(self):
        if not self.user:
            return self.password                # an API token: it does not expire
        try:
            with open(SESSION) as f:
                s = json.load(f)
            if s.get('base') == self.base and s.get('user') == self.user and time.time() - s.get('at', 0) < SESSION_IDLE:
                return s.get('token') or None
        except (OSError, ValueError, AttributeError):
            pass
        return None

    def _login(self):
        if not self.user:
            raise IOError('Technitium refused the API token: make a new one (your user menu → Create API Token) '
                          'or enter a user name and password.')
        d = self._raw('/api/user/login', form={'user': self.user, 'pass': self.password, 'includeInfo': 'false'}, auth=False)
        if d.get('status') == '2fa-required':
            raise IOError('This Technitium user has two-factor sign-in: make an API token for UniSense instead '
                          '(your user menu → Create API Token) and enter it as the password, with no user name.')
        if d.get('status') != 'ok' or not d.get('token'):
            raise IOError('Technitium refused the sign-in: %s' % (d.get('errorMessage') or 'check the user name and password'))
        self.token = d['token']
        self._keep()

    def _keep(self):
        if not self.user:
            return
        try:
            os.makedirs(os.path.dirname(SESSION), exist_ok=True)
            fd = os.open(SESSION + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'w') as f:
                json.dump({'base': self.base, 'user': self.user, 'token': self.token, 'at': time.time()}, f)
            os.replace(SESSION + '.tmp', SESSION)
        except OSError:
            pass

    def call(self, path, params=None, form=None, timeout=10, text=False):
        if self.token is None:
            self.token = self._session()
            if self.token is None:
                self._login()
        d = self._raw(path, params, form, timeout=timeout, text=text)
        if isinstance(d, dict) and d.get('status') == 'invalid-token':
            self._login()                       # the session ran out or Technitium was restarted
            d = self._raw(path, params, form, timeout=timeout, text=text)
            if isinstance(d, dict) and d.get('status') == 'invalid-token':
                raise IOError('Technitium refused the sign-in (session expired).')
        if text:
            return d
        if d.get('status') != 'ok':
            raise IOError('Technitium: %s' % (d.get('errorMessage') or d.get('status') or 'no answer for %s' % path))
        self._touched()
        return d.get('response') or {}

    def _touched(self):
        """each call keeps the session alive in Technitium: the kept copy too (at most once a minute)"""
        if not self.user or getattr(self, '_touch_done', False):
            return
        self._touch_done = True
        try:
            with open(SESSION) as f:
                s = json.load(f)
            if s.get('token') == self.token and time.time() - s.get('at', 0) > 60:
                self._keep()
        except (OSError, ValueError, AttributeError):
            pass

    def _raw(self, path, params=None, form=None, auth=True, timeout=10, text=False):
        fields = dict(params or {})
        fields.update(form or {})
        if auth and self.token:
            fields['token'] = self.token           # Technitium before 15.0 reads only this
        req = urllib.request.Request(self.base + path, data=urllib.parse.urlencode(fields).encode(), method='POST')
        req.add_header('Content-Type', 'application/x-www-form-urlencoded')
        if auth and self.token:
            req.add_header('Authorization', 'Bearer ' + self.token)
        try:
            with tlspin.urlopen(req, timeout=timeout) as resp:
                body = resp.read().decode('utf-8', 'replace')
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise IOError('%s is not a Technitium DNS Server (no %s): use its web console address, port 5380.' % (self.base, path))
            raise IOError('Technitium answered %d for %s' % (e.code, path))
        except (urllib.error.URLError, OSError) as e:
            raise IOError('Cannot reach Technitium at %s (%s)' % (self.base, getattr(e, 'reason', e)))
        if text:
            if body.lstrip().startswith('{'):           # an error comes as JSON, the lists as text
                try:
                    d = json.loads(body)
                except ValueError:
                    d = {}
                if d.get('status') == 'invalid-token':
                    return d
                if d.get('status') and d.get('status') != 'ok':
                    raise IOError('Technitium: %s' % (d.get('errorMessage') or d['status']))
            return body
        try:
            return json.loads(body) if body.strip() else {}
        except ValueError:
            raise IOError('%s did not answer like Technitium DNS Server.' % self.base)

    def text(self, path):
        body = self.call(path, text=True)
        if isinstance(body, dict):              # invalid-token after a fresh sign-in
            raise IOError('Technitium refused the sign-in.')
        return body

    # ------------------------------------------------------------ zones
    def zones(self, which):
        """your Allowed or Blocked zones (the domains only)"""
        return {x.strip().lower().rstrip('.') for x in self.text('/api/%s/export' % which).splitlines() if x.strip()}

    def zone(self, which, action, domain):
        self.call('/api/%s/%s' % (which, action), {'domain': domain})

    # ------------------------------------------------------------ apps
    def app_name(self):
        """the installed Advanced Blocking app's name (found by its class), or None"""
        for a in self.apps():
            if any(x.get('classPath') == APP_CLASS for x in a.get('dnsApps') or []) or a.get('name') == APP:
                return a.get('name') or APP
        return None

    def has_app(self):
        return self.app_name() is not None

    def apps(self):
        if not hasattr(self, '_apps'):
            self._apps = self.call('/api/apps/list').get('apps') or []
        return self._apps

    def app_config(self):
        """the Advanced Blocking app's config (None: the app is not installed)"""
        name = self.app_name()
        if name is None:
            return None
        raw = self.call('/api/apps/config/get', {'name': name}).get('config')
        try:
            c = json.loads(raw) if raw else {}
        except ValueError:
            raise IOError('The Advanced Blocking app\'s config in Technitium is not valid JSON: fix it there first.')
        return c if isinstance(c, dict) else {}

    def set_app_config(self, c):
        self.call('/api/apps/config/set', {'name': self.app_name() or APP}, form={'config': json.dumps(c, indent=2)}, timeout=30)

    def logger(self):
        """the first installed app whose query log can be read back (isQueryLogs, e.g. "Query Logs
        (Sqlite)"; a logger that only exports, like Log Exporter, cannot)"""
        for a in self.apps():
            for x in a.get('dnsApps') or []:
                if x.get('isQueryLogs'):
                    return a.get('name'), x.get('classPath')
        return None


# ---------------------------------------------------------------- what UniSense added
class Owned:
    """one writer at a time for the names UniSense added (the page and the minute's sync)"""
    def __enter__(self):
        os.makedirs(os.path.dirname(TECH_STATE), exist_ok=True)
        self.fh = open(TECH_STATE + '.lock', 'a')
        fcntl.flock(self.fh, fcntl.LOCK_EX)
        return self

    def __exit__(self, *a):
        fcntl.flock(self.fh, fcntl.LOCK_UN)
        self.fh.close()


def load_owned(base):
    try:
        with open(TECH_STATE) as f:
            s = json.load(f)
        o = s.get(base) if isinstance(s, dict) else None
    except (OSError, ValueError, AttributeError):
        o = None
    o = o if isinstance(o, dict) else {}
    return {'allowed': dict(o.get('allowed') or {}), 'blocked': dict(o.get('blocked') or {})}


def save_owned(base, owned):
    try:
        with open(TECH_STATE) as f:
            s = json.load(f)
        s = s if isinstance(s, dict) else {}
    except (OSError, ValueError):
        s = {}
    if owned['allowed'] or owned['blocked']:
        s[base] = owned
    else:
        s.pop(base, None)
    os.makedirs(os.path.dirname(TECH_STATE), exist_ok=True)
    fd = os.open(TECH_STATE + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(s, f, indent=1, sort_keys=True)
    os.replace(TECH_STATE + '.tmp', TECH_STATE)


def covered(domain, zones):
    """the zone in zones that covers domain (itself or a parent), or ''"""
    d = domain.lower().rstrip('.')
    while d:
        if d in zones:
            return d
        d = d.partition('.')[2]
    return ''


def reconcile(t, owned, which, want, have=None):
    """make UniSense's names in one zone list exactly want ({domain: tag}); your own names are never
    touched (a name you already had is left yours, not taken over). Returns the names it changed."""
    have = t.zones(which) if have is None else have
    mine = owned[which]
    changed = []
    for d in sorted(set(mine) - set(want)):
        if d in have:
            t.zone(which, 'delete', d)
            changed.append(d)
        mine.pop(d, None)
    for d, tag in sorted(want.items()):
        if d in mine:
            mine[d] = tag
            if d not in have:               # removed in Technitium itself: put back
                t.zone(which, 'add', d)
                changed.append(d)
        elif d not in have:
            t.zone(which, 'add', d)
            mine[d] = tag
            changed.append(d)
        # else: already in your list, so already in force: stays yours
    return changed


def tags(owned, which, prefix):
    return {d: tg for d, tg in owned[which].items() if tg.startswith(prefix)}


# ---------------------------------------------------------------- reading
def blocking_state(t):
    s = t.call('/api/settings/get')
    till = s.get('temporaryDisableBlockingTill') or ''
    return s, bool(s.get('enableBlocking')) and not till


def test(cfg):
    t = Technitium(cfg)
    s, on = blocking_state(t)
    return {'ok': True, 'version': s.get('version', ''), 'protection': on}


def _ts(label):
    """Technitium's UTC times ('2026-12-23T10:00:00Z', '…:00.0000000Z') as Unix time"""
    try:
        return calendar.timegm(time.strptime(label[:19], '%Y-%m-%dT%H:%M:%S'))
    except (ValueError, TypeError):
        return 0


def last_day(now=None):
    """the last 24 hours up to this minute. Technitium's own "LastDay" ends with the last full hour, so
    it would show nothing for up to an hour on a new server and always run that much behind"""
    hour = int(time.time() if now is None else now) // 3600 * 3600
    iso = lambda t: time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t))  # noqa: E731
    return {'type': 'Custom', 'start': iso(hour - 23 * 3600), 'end': iso(hour)}


def summary(cfg):
    t = Technitium(cfg)
    d = t.call('/api/dashboard/stats/get', dict(last_day(), utc='true'))
    st = d.get('stats') or {}
    total, blocked = int(st.get('totalQueries') or 0), int(st.get('totalBlocked') or 0)
    chart = d.get('mainChartData') or {}
    sets = {x.get('label'): x.get('data') or [] for x in chart.get('datasets') or []}
    def at(label, i):
        v = sets.get(label) or []
        return int(v[i] or 0) if i < len(v) else 0
    # a label is the end of its hour
    series = [{'t': _ts(lab) - 3600, 'total': at('Total', i), 'blocked': at('Blocked', i)}
              for i, lab in enumerate(chart.get('labels') or [])]
    s, on = blocking_state(t)
    return {
        'ok': True, 'provider': 'technitium', 'protection': on, 'version': s.get('version', ''),
        'total': total, 'blocked': blocked, 'pct': round(100.0 * blocked / total, 1) if total else 0.0,
        'ms': None, 'series': series[-24:], 'units': 'hours', 'period': 86400,
        'top_domains': [{'domain': x.get('name', ''), 'count': int(x.get('hits') or 0)} for x in d.get('topDomains') or []][:10],
        'top_blocked': [{'domain': x.get('name', ''), 'count': int(x.get('hits') or 0)} for x in d.get('topBlockedDomains') or []][:10],
        'top_clients': [{'client': x.get('name', ''), 'name': x.get('domain') or '', 'count': int(x.get('hits') or 0)}
                        for x in d.get('topClients') or []][:10],
        'url': cfg.get('url', ''),
        'listed': int(st.get('blockListZones') or 0) + int(st.get('blockedZones') or 0),
        'logs': bool(t.logger()), 'app': t.has_app(),
    }


def clients(cfg):
    t = Technitium(cfg)
    top = t.call('/api/dashboard/stats/getTop', dict(last_day(), statsType='TopClients', limit=1000, noReverseLookup='true'))
    rows = top.get('topClients') or []
    return {'ok': True, 'period': 86400, 'top_only': len(rows) >= 1000,
            'clients': {x.get('name', ''): {'total': int(x.get('hits') or 0), 'blocked': None} for x in rows}}


def service_of(domain, owned):
    """('tiktok', 'tiktok.com') when one of UniSense's service names covers domain"""
    hit = covered(domain, set(tags(owned, 'blocked', 'service:')))
    return (owned['blocked'][hit][8:], hit) if hit else (None, '')


def group_of(ip, conf):
    """the Advanced Blocking group that answers for ip (the most specific network, as the app picks)"""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    best, name = -1, None
    for net, g in ((conf or {}).get('networkGroupMap') or {}).items():
        try:
            n = ipaddress.ip_network(net.strip('[]').replace(']/', '/'), strict=False)
        except ValueError:
            continue
        if n.version == a.version and a in n and n.prefixlen > best:
            best, name = n.prefixlen, g
    return name


def label(gname, names=None):
    """'for the Kids profile' / 'for this device' from a UniSense group's name"""
    if str(gname).startswith(PROFILE_PREFIX):
        return 'for the %s profile' % gname[len(PROFILE_PREFIX):]
    return 'for this device'


def log(cfg, n, since=0, macs=None, profs=None):
    t = Technitium(cfg)
    lg = t.logger()
    if not lg:
        return {'ok': False, 'rows': [], 'error': 'Technitium keeps no query log yet: install the "Query Logs (Sqlite)" app '
                                                    'from its App Store (Apps → App Store), then the log shows here.'}
    d = t.call('/api/logs/query', {'name': lg[0], 'classPath': lg[1], 'pageNumber': 1, 'entriesPerPage': n,
                                   'descendingOrder': 'true'})
    owned = load_owned(t.base)
    allowed, blocked = t.zones('allowed'), t.zones('blocked')
    try:
        conf = t.app_config()
    except IOError:
        conf = None
    groups = {g.get('name'): g for g in (conf or {}).get('groups') or []}
    macs, profs = macs or {}, profs or {}
    import privacy
    res = []
    for r in d.get('entries') or []:
        dom = (r.get('qname') or '').rstrip('.').lower()
        ip = (r.get('clientIpAddress') or '').lower()
        rt = r.get('responseType') or ''
        isb = rt in BLOCKED
        gname = group_of(ip, conf)
        g = groups.get(gname) or {}
        if isb:
            sid, rule_ = service_of(dom, owned)
            hit = covered(dom, blocked)
            gsvc = next((s for s in privacy.SERVICES if covered(dom, set(s['domains'])) and
                         covered(dom, set(g.get('blocked') or []))), None) if str(gname or '').startswith(('UniSense ',)) else None
            if rt in UPSTREAM:
                w = {'kind': 'list', 'why': 'Blocked by the DNS server Technitium asks'}
            elif sid:
                w = {'kind': 'service', 'why': 'Blocked service: %s' % privacy.SERVICE_BY_ID.get(sid, {}).get('name', sid), 'rule': rule_,
                     'service': sid}
            elif hit:
                w = {'kind': 'rule' if owned['blocked'].get(hit) == 'rule' else 'custom',
                     'why': 'Your block list' if owned['blocked'].get(hit) == 'rule' else 'A blocked zone in Technitium', 'rule': hit}
            elif gsvc:
                w = {'kind': 'service', 'why': 'Blocked service: %s, %s' % (gsvc['name'], label(gname)),
                     'rule': covered(dom, set(gsvc['domains'])), 'service': gsvc['id'], 'scope': gname}
            elif gname:
                w = {'kind': 'list', 'why': 'Blocked for the group %s (Advanced Blocking) or a block list' % gname}
            else:
                w = {'kind': 'list', 'why': 'On a block list in Technitium'}
        else:
            hit = covered(dom, allowed)
            ghit = covered(dom, set(g.get('allowed') or [])) if str(gname or '').startswith('UniSense ') else ''
            if hit and owned['allowed'].get(hit) == 'gaming':
                w = {'kind': 'allow', 'why': 'Gaming-safe', 'rule': hit}
            elif hit:
                w = {'kind': 'allow', 'why': 'Your allow list', 'rule': hit}
            elif ghit:
                w = {'kind': 'allow', 'why': 'Allowed %s' % label(gname), 'rule': ghit}
            else:
                w = {'kind': 'pass', 'why': 'Allowed'}
        mac = macs.get(ip, '')
        res.append({'t': _ts(r.get('timestamp') or ''), 'client': ip, 'ip': ip, 'mac': mac,
                    'profiles': [{'uuid': u, 'name': nm} for u, (nm, ms) in profs.items() if mac and mac in ms],
                    'domain': dom, 'type': r.get('qtype', ''), 'blocked': isb,
                    'list': w.get('rule') or '', 'why': w, 'source': rt, 'rcode': r.get('rcode', ''),
                    'ms': round(float(r.get('responseRtt') or 0), 2)})
    if since:
        res = [x for x in res if x['t'] >= since]
    return {'ok': True, 'rows': res, 'now': int(time.time())}


# ---------------------------------------------------------------- changing
def rule(cfg, action, domain):
    with Owned():
        return _rule(cfg, action, domain)


def _rule(cfg, action, domain):
    """allow, block or remove one domain (and its subdomains) for everyone"""
    t = Technitium(cfg)
    owned = load_owned(t.base)
    note = None
    for which in ('allowed', 'blocked'):
        if owned[which].get(domain) == 'rule' and not ((which == 'allowed') == (action == 'allow')):
            t.zone(which, 'delete', domain)
            owned[which].pop(domain, None)
    if action in ('allow', 'block'):
        which = 'allowed' if action == 'allow' else 'blocked'
        have = t.zones(which)
        if domain in have and owned[which].get(domain) is None:
            note = 'Technitium already has %s in its %s zones (one of your own)' % (domain, which.capitalize())
        elif domain not in have:
            t.zone(which, 'add', domain)
            owned[which][domain] = 'rule'
        else:
            owned[which][domain] = 'rule'
        if action == 'block':
            mine = covered(domain, {d for d in t.zones('allowed') if owned['allowed'].get(d) != 'rule'})
            if mine:
                note = ('Added, but %s is in Technitium\'s Allowed zones (%s), and an allow wins there: '
                        'remove it there to block it.' % (domain, 'gaming-safe' if owned['allowed'].get(mine) == 'gaming' else
                                                          'one of your own' if mine not in owned['allowed'] else 'UniSense'))
    elif action == 'remove':
        for which in ('allowed', 'blocked'):
            if owned[which].get(domain) == 'rule':
                t.zone(which, 'delete', domain)
                owned[which].pop(domain, None)
    save_owned(t.base, owned)
    return dict({'ok': True}, **({'note': note} if note else {}))


def protection(cfg, on, seconds=None):
    t = Technitium(cfg)
    if on:
        t.call('/api/settings/set', {'enableBlocking': 'true'})
    elif seconds:
        t.call('/api/settings/temporaryDisableBlocking', {'minutes': max(1, int(seconds) // 60)})
    else:
        t.call('/api/settings/set', {'enableBlocking': 'false'})
    return {'ok': True}


def gaming(cfg, names):
    with Owned():
        return _gaming(cfg, names)


def _gaming(cfg, names):
    t = Technitium(cfg)
    owned = load_owned(t.base)
    want = {d: tg for d, tg in owned['allowed'].items() if tg != 'gaming'}
    for d in names:
        want.setdefault(d, 'gaming')
    added = reconcile(t, owned, 'allowed', want)
    save_owned(t.base, owned)
    return {'ok': True, 'added': len(added)}


def _group(name, base, svc_domains, allows, strict, gaming=True):
    g = {'name': name, 'enableBlocking': True, 'allowTxtBlockingReport': True, 'blockAsNxDomain': True,
         'blockingAddresses': ['0.0.0.0', '::']}
    for k in GROUP_FLAGS:
        if base and k in base:
            g[k] = base[k]
    for k in GROUP_LISTS:
        g[k] = list((base or {}).get(k) or [])
    g['enableBlocking'] = True
    g['blocked'] = sorted(set(g['blocked']) | set(svc_domains))
    import privacy
    # stricter browsing adds lists: phones' Wi-Fi checks and (gaming-safe) the game services stay allowed
    g['allowed'] = sorted(set(g['allowed']) | set(allows) | (set(CONNECTIVITY) if strict else set()) |
                          (set(privacy.GAMING) if strict and gaming else set()))
    if strict:
        have = {u.get('url') if isinstance(u, dict) else u for u in g['adblockListUrls']}
        g['adblockListUrls'] += [u for u in STRICT_LISTS if u not in have]
    return g


def apply(cfg, profs=None, cfg_profiles=None, remove=False):
    with Owned():
        return _apply(cfg, profs, cfg_profiles, remove)


def _apply(cfg, profs=None, cfg_profiles=None, remove=False):
    """Everything UniSense keeps in Technitium besides your allow/block rules, in one pass:
      - everyone's blocked services: Blocked zones tagged service:<id>;
      - with the Advanced Blocking app: a group per profile (and per device with allows of its own)
        whose devices' addresses map to it: the profile's blocked services in force now, its allows,
        stricter browsing's lists. Without the app, profiles are reported as needing it."""
    import privacy
    t = Technitium(cfg)
    owned = load_owned(t.base)
    res = {'ok': True, 'groups': [], 'conflicts': [], 'unsupported': [], 'shared': [], 'services': [], 'needs_app': False}
    # everyone's blocked services (Blocked zones; your own same names stay yours)
    want = {d: tg for d, tg in owned['blocked'].items() if tg == 'rule'}
    if not remove:
        for sid in cfg.get('services') or []:
            for d in (privacy.SERVICE_BY_ID.get(sid) or {}).get('domains') or []:
                want.setdefault(d, 'service:' + sid)
        res['services'] = sorted(cfg.get('services') or [])
    # (leaving: only the services go; your allow/block rules and the gaming-safe names stay)
    reconcile(t, owned, 'blocked', want)
    save_owned(t.base, owned)
    # profiles and allows for one device
    scoped = {} if remove else (cfg.get('allow_for') or {})
    profs = {} if remove else dict(profs or {})
    cfg_profiles = cfg_profiles or {}
    for key in scoped:
        uuid = key[5:] if key.startswith('prof:') else ''
        if uuid and uuid in cfg_profiles and uuid not in profs:
            profs[uuid] = {'name': cfg_profiles[uuid][0], 'ips': [], 'strict': False, 'svc': []}
    ips_of = privacy.mac_ips() if scoped or profs else {}
    groups_want = {}                      # name -> {ips, svc, allow, strict}
    used = {}
    for uuid, pr in sorted(profs.items()):
        if str(uuid).startswith('dev:') or not isinstance(pr, dict):
            continue
        allows = scoped.get('prof:' + uuid, [])
        if not (pr.get('svc') or allows or pr.get('strict')):
            continue
        ips = sorted({str(i).lower() for i in pr.get('ips') or []} |
                     {i for m in (cfg_profiles.get(uuid) or ('', []))[1] for i in ips_of.get(m, [])})
        res['shared'] += [i for i in ips if i in used]
        ips = [i for i in ips if i not in used]
        name = (PROFILE_PREFIX + str(pr.get('name') or uuid))[:64]
        for i in ips:
            used[i] = name
        svc = [d for sid in pr.get('svc') or [] for d in (privacy.SERVICE_BY_ID.get(sid) or {}).get('domains') or []]
        groups_want[name] = {'ips': ips, 'svc': svc, 'allow': list(allows), 'strict': bool(pr.get('strict'))}
    for key, allows in sorted(scoped.items()):
        if not key.startswith('dev:'):
            continue
        mac = key[4:]
        ips = ips_of.get(mac, [])
        if not ips:
            continue
        name = (DEVICE_PREFIX + mac)[:64]
        # the device keeps what its profile gives it, plus its own allows
        base = groups_want.get(used.get(ips[0], '')) or {'svc': [], 'allow': [], 'strict': False}
        groups_want[name] = {'ips': ips, 'svc': list(base['svc']), 'allow': sorted(set(base['allow']) | set(allows)),
                             'strict': base['strict']}
        for i in ips:
            if i in used and used[i] in groups_want:
                groups_want[used[i]]['ips'] = [x for x in groups_want[used[i]]['ips'] if x != i]
            used[i] = name
    conf = t.app_config()
    if conf is None:
        if groups_want:
            res['needs_app'] = True
            res['unsupported'] = sorted(n[len('UniSense '):] for n in groups_want)
        return res
    mine = lambda n: str(n or '').startswith((PROFILE_PREFIX, DEVICE_PREFIX))  # noqa: E731
    before = json.dumps(conf, sort_keys=True)
    conf.setdefault('enableBlocking', True)
    conf.setdefault('blockingAnswerTtl', 30)
    conf.setdefault('blockListUrlUpdateIntervalHours', 24)
    conf.setdefault('localEndPointGroupMap', {})
    nmap = {k: v for k, v in (conf.get('networkGroupMap') or {}).items() if not mine(v)}
    theirs = {g.get('name'): g for g in conf.get('groups') or [] if not mine(g.get('name'))}
    exact = {}
    for k, v in nmap.items():
        try:
            n = ipaddress.ip_network(k.strip('[]').replace(']/', '/'), strict=False)
            if n.prefixlen == n.max_prefixlen:
                exact[str(n.network_address)] = v
        except ValueError:
            pass
    own_conf = {'networkGroupMap': nmap}
    new_groups = []
    for name, w in sorted(groups_want.items()):
        ips = []
        for i in w['ips']:
            if i in exact:
                res['conflicts'].append(i)      # you mapped this device yourself: your group stays
            else:
                ips.append(i)
        if not ips:
            continue
        bases = {group_of(i, own_conf) for i in ips}
        base = theirs.get(sorted(b for b in bases if b)[0]) if any(bases) else None
        new_groups.append(_group(name, base, w['svc'], w['allow'], w['strict'], cfg.get('gaming', True)))
        for i in ips:
            nmap[i] = name
        res['groups'].append(name)
    conf['networkGroupMap'] = nmap
    conf['groups'] = [g for g in conf.get('groups') or [] if not mine(g.get('name'))] + new_groups
    if json.dumps(conf, sort_keys=True) != before:
        t.set_app_config(conf)
        res['written'] = True
    if not conf.get('enableBlocking', True) and new_groups:
        res['app_off'] = True               # the app is switched off in Technitium: its groups do nothing
    return res
