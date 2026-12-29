#!/usr/local/bin/python3
"""
    UniSense Privacy backend (configd: "unisense privacy ...")

    privacy.py summary              queries, blocked, 24 h series, top domains / blocked / clients (JSON)
    privacy.py log [n] [since]      the latest queries, each with why it was blocked or allowed (JSON)
    privacy.py explain DOMAIN IP    would DOMAIN be blocked for IP now: the entry, list and policy (JSON)
    privacy.py test                 can the provider be reached? (JSON)
    privacy.py rule <allow|block|remove> <domain>
                                    AdGuard Home: change one of your own rules
    privacy.py protection <on|off>  AdGuard Home: switch filtering
    privacy.py gaming               AdGuard Home: add the gaming-safe allow rules
    privacy.py clients              DNS lookups per device, last 24 hours (cached 5 minutes)
    privacy.py lists [force]        the blocklists' health: size, own domains, overlap, last download
    privacy.py sync DROP SAFE       AdGuard Home: blocked services (DROP: ids switched off, or -)
                                    and Safe Search (on, off or keep)
    privacy.py profiles < JSON      AdGuard Home: a persistent client per profile (blocked services, stricter browsing);
                                    Pi-hole: a group per profile (blocked services, its allows);
                                    Technitium: a group per profile in its Advanced Blocking app
    privacy.py leave PROVIDER       take UniSense's entries out of AdGuard Home, Pi-hole or Technitium (current: the one in use)
    privacy.py retrust              forget the remembered certificate of that server (see tlspin.py)

    One shape for every provider, so the page does not care which one runs:
      - built in: OPNsense's own Unbound statistics (scripts/unbound/stats.py,
        a DuckDB of every query), switched on by UniSense;
      - AdGuard Home: its HTTP API (/control/...), with the address and login
        saved on the Privacy page;
      - Pi-hole (v6 and later): its REST API (/api/...), see pihole.py;
      - Technitium DNS Server: its HTTP API (/api/...), see technitium.py.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import base64
import fcntl
import io
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
import zlib


CONFIG_XML = os.environ.get('UNISENSE_CONFIG_XML', '/conf/config.xml')
STATS = os.environ.get('UNISENSE_UNBOUND_STATS', '/usr/local/opnsense/scripts/unbound/stats.py')
UNBOUND_XML = os.environ.get('UNISENSE_UNBOUND_MODEL',
                             '/usr/local/opnsense/mvc/app/models/OPNsense/Unbound/Unbound.xml')
PYTHON = os.environ.get('UNISENSE_PYTHON', '/usr/local/bin/python3')
DNSCLIENTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'dnsclients.py')
LISTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'lists.py')
QUERYLOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'querylog.py')
DNSBL_JSON = os.environ.get('UNISENSE_DNSBL', '/var/unbound/data/dnsbl.json')
DNSBL_INDEX = os.environ.get('UNISENSE_DNSBL_INDEX', '/var/db/unisense/privacy/dnsbl-index')
INDEX_SHARDS = 256                 # Why? reads 1-5 small files instead of every name on the blocklist
USED_FOR = 86400                   # the minute tick keeps the index current for a day after the last Why?
CLIENTS_CACHE = os.environ.get('UNISENSE_DNS_CLIENTS', '/var/db/unisense/privacy/clients.json')
PROFILES_STATE = os.environ.get('UNISENSE_PROFILES_STATE', '/var/db/unisense/profiles/state.json')
EXT_LOCK = os.environ.get('UNISENSE_EXT_LOCK', os.path.join(os.path.dirname(CLIENTS_CACHE), 'ext.lock'))
EXT_LEFT = os.environ.get('UNISENSE_EXT_LEFT', os.path.join(os.path.dirname(CLIENTS_CACHE), 'ext-left.json'))
EXT_WAIT = 25                      # the page waits 30 seconds for an answer
LEFT_FOR = 120
CLIENTS_TTL = 300                  # per-device counts: at most one database query every 5 minutes

# same list as models/OPNsense/Unisense/Privacy.php (a test keeps them equal)
GAMING = [
    'xboxlive.com', 'xbox.com', 'playstation.com', 'playstation.net', 'sonyentertainmentnetwork.com',
    'steampowered.com', 'steamcommunity.com', 'steamserver.net', 'steamcontent.com', 'steamstatic.com',
    'battle.net', 'blizzard.com', 'ubi.com', 'ubisoft.com', 'ubisoftconnect.com',
    'activision.com', 'callofduty.com', 'demonware.net', 'ea.com', 'epicgames.com', 'unrealengine.com',
    'riotgames.com', 'battleye.com', 'easyanticheat.net', 'nintendo.net', 'nintendo.com',
    'discord.com', 'discord.gg', 'discord.media', 'discordapp.com', 'discordapp.net',
]
# blocked services: one switch blocks a whole app (same list as models/OPNsense/Unisense/Privacy.php,
# a test keeps them equal); 'agh' is AdGuard Home's own id for it. Gaming platforms are left out on
# purpose: the gaming-safe allow list would cancel them.
SERVICES = [
    {'id': 'tiktok', 'name': 'TikTok', 'group': 'social', 'agh': 'tiktok',
     'domains': ['tiktok.com', 'tiktokv.com', 'tiktokv.us', 'tiktokv.eu', 'tiktokcdn.com', 'tiktokcdn-us.com', 'tiktokcdn-eu.com', 'tiktokw.us', 'tiktokd.net', 'tiktokd.org', 'musical.ly', 'muscdn.com', 'ibytedtos.com', 'ibyteimg.com', 'byteoversea.com', 'ttwstatic.com', 'tik-tokapi.com', 'byteimg.com', 'tiktokrow-cdn.com', 'ttlivecdn.com', 'bytedapm.com']},
    {'id': 'instagram', 'name': 'Instagram', 'group': 'social', 'agh': 'instagram',
     'domains': ['instagram.com', 'cdninstagram.com', 'instagr.am', 'ig.me', 'igcdn.com', 'igtv.com']},
    {'id': 'facebook', 'name': 'Facebook', 'group': 'social', 'agh': 'facebook',
     'domains': ['facebook.com', 'facebook.net', 'fb.com', 'fb.me', 'fbcdn.net', 'fbsbx.com', 'messenger.com', 'm.me']},
    {'id': 'snapchat', 'name': 'Snapchat', 'group': 'social', 'agh': 'snapchat',
     'domains': ['snapchat.com', 'snap.com', 'sc-cdn.net', 'sc-static.net', 'snapkit.com', 'snap-dev.net', 'snapads.com', 'addlive.io']},
    {'id': 'twitter', 'name': 'X (Twitter)', 'group': 'social', 'agh': 'twitter',
     'domains': ['x.com', 'twitter.com', 'twimg.com', 't.co', 'twttr.com', 'twitter.co', 'periscope.tv', 'pscp.tv']},
    {'id': 'reddit', 'name': 'Reddit', 'group': 'social', 'agh': 'reddit',
     'domains': ['reddit.com', 'redd.it', 'redditmedia.com', 'redditstatic.com', 'reddituploads.com', 'redditspace.com']},
    {'id': 'pinterest', 'name': 'Pinterest', 'group': 'social', 'agh': 'pinterest',
     'domains': ['pinterest.com', 'pinimg.com', 'pin.it', 'pinterest.co.uk', 'pinterest.com.au', 'pinterest.ca', 'pinterest.de', 'pinterest.fr']},
    {'id': 'whatsapp', 'name': 'WhatsApp', 'group': 'messaging', 'agh': 'whatsapp',
     'domains': ['whatsapp.com', 'whatsapp.net', 'wa.me', 'whatsapp.biz', 'whatsapp.org', 'whatsapp.tv']},
    {'id': 'telegram', 'name': 'Telegram', 'group': 'messaging', 'agh': 'telegram',
     'domains': ['telegram.org', 'telegram.me', 't.me', 'telegra.ph', 'telesco.pe', 'tdesktop.com', 'cdn-telegram.org', 'telegram-cdn.org', 'telegram.space']},
    {'id': 'youtube', 'name': 'YouTube', 'group': 'video', 'agh': 'youtube',
     'domains': ['youtube.com', 'youtu.be', 'ytimg.com', 'googlevideo.com', 'youtube-nocookie.com', 'youtubei.googleapis.com', 'youtube.googleapis.com', 'youtubekids.com', 'yt.be']},
    {'id': 'netflix', 'name': 'Netflix', 'group': 'video', 'agh': 'netflix',
     'domains': ['netflix.com', 'netflix.net', 'nflxext.com', 'nflximg.com', 'nflximg.net', 'nflxso.net', 'nflxvideo.net']},
    {'id': 'disneyplus', 'name': 'Disney+', 'group': 'video', 'agh': 'disneyplus',
     'domains': ['disneyplus.com', 'disney-plus.net', 'dssott.com', 'bamgrid.com', 'disneystreaming.com']},
    {'id': 'twitch', 'name': 'Twitch', 'group': 'video', 'agh': 'twitch',
     'domains': ['twitch.tv', 'ttvnw.net', 'jtvnw.net', 'twitchcdn.net', 'twitchsvc.net', 'ext-twitch.tv']},
    {'id': 'roblox', 'name': 'Roblox', 'group': 'games', 'agh': 'roblox',
     'domains': ['roblox.com', 'rbxcdn.com', 'rbx.com', 'robloxlabs.com', 'roblox.qq.com', 'rbxcdn.net', 'rbxinfra.com', 'rbxinfra.net', 'robloxcdn.com']},
    {'id': 'chatgpt', 'name': 'ChatGPT', 'group': 'ai', 'agh': 'chatgpt',
     'domains': ['chatgpt.com', 'openai.com', 'oaistatic.com', 'oaiusercontent.com', 'chat.com']},
]
SERVICE_BY_ID = {x['id']: x for x in SERVICES}
DOMAIN = re.compile(r'^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$', re.I)


def out(obj):
    print(json.dumps(obj, separators=(',', ':')))
    return 0


def settings():
    try:
        root = ET.parse(CONFIG_XML).getroot()
    except (OSError, ET.ParseError):
        root = None
    node = root.find('OPNsense/unisense/privacy') if root is not None else None

    def text(path, default=''):
        el = node.find(path) if node is not None else None
        return (el.text or '').strip() if el is not None and el.text else default
    return {'provider': text('provider', 'off'), 'url': text('agh_url').rstrip('/'),
            'user': text('agh_user'), 'password': text('agh_pass'),
            'services': [x for x in text('services').split(',') if x in SERVICE_BY_ID],
            'safesearch': text('safesearch') == '1', 'gaming': text('gaming', '1') == '1',
            'allow': domains(text('allow')), 'block': domains(text('block')), 'root': root,
            'allow_for': allow_for(text('allow_for'))}


ALLOW_FOR = re.compile(r'^(dev:[0-9a-f]{2}(:[0-9a-f]{2}){5}|prof:[0-9a-f-]{36})\|([a-z0-9*_.-]+)$')


def allow_for(value):
    """the allows for one device or one profile: {'dev:<mac>' or 'prof:<uuid>': [domains]}"""
    res = {}
    for x in (value or '').split(','):
        m = ALLOW_FOR.match(x.strip().lower())
        if m:
            res.setdefault(m.group(1), [])
            if m.group(3).rstrip('.') not in res[m.group(1)]:
                res[m.group(1)].append(m.group(3).rstrip('.'))
    return res


def domains(value):
    """your allow / block lists: one domain per line (or comma separated), lower case"""
    return [d for d in (x.strip().lower().rstrip('.') for x in re.split(r'[\s,]+', value or '')) if d]


# ------------------------------------------------------------------ built in
KNOWN_LISTS = {
    'hgz001': 'hagezi Light', 'hgz002': 'hagezi Normal', 'hgz003': 'hagezi PRO', 'hgz004': 'hagezi PRO mini',
    'hgz005': 'hagezi PRO++', 'hgz006': 'hagezi PRO++ mini', 'hgz007': 'hagezi Ultimate', 'hgz009': 'hagezi Fake (scams)',
    'hgz010': 'hagezi Pop-up ads', 'hgz011': 'hagezi Threat intelligence', 'hgz013': 'hagezi Threat intelligence mini',
    'hgz014': 'hagezi DoH/VPN/Tor/Proxy bypass', 'hgz017': 'hagezi Badware hosters', 'hgz019': 'hagezi Gambling',
    'hgz022': 'hagezi Social networks', 'oisd1': 'OISD', 'oisd2': 'OISD NSFW (adult)',
}


def list_names():
    """blocklist code -> its name in Unbound's model ("[hagezi] Multi PRO - …" -> "hagezi PRO …")"""
    names = dict(KNOWN_LISTS, Custom='Your blocks')
    try:
        for el in ET.parse(UNBOUND_XML).getroot().iter('type'):
            ov = el.find('OptionValues')
            if ov is not None:
                for o in ov:
                    names[o.tag] = re.sub(r'^\[(\w+)\]\s*', r'\1 ', (o.text or o.tag).strip())
                break
    except (OSError, ET.ParseError):
        pass
    return names


def stats(*args):
    r = subprocess.run([PYTHON, STATS] + list(args), capture_output=True, text=True, timeout=60)
    try:
        return json.loads(r.stdout or 'null')
    except ValueError:
        return None


def unbound_summary():
    """the database reader (one light run); core's statistics script only when that can't run"""
    r = subprocess.run([PYTHON, QUERYLOG, 'summary'], capture_output=True, text=True, timeout=60)
    try:
        d = json.loads(r.stdout or 'null')
    except ValueError:
        d = None
    if isinstance(d, dict) and d.get('ok'):
        names = list_names()
        total, blocked = d['total'], d['blocked']
        return {
            'ok': True, 'provider': 'unbound', 'total': total, 'blocked': blocked,
            'pct': round(100.0 * blocked / total, 1) if total else 0.0,
            'listed': d['listed'], 'since': d['since'], 'series': d['series'],
            'top_domains': d['top_domains'],
            'top_blocked': [{'domain': x['domain'], 'count': x['count'], 'list': names.get(x['blocklist'], x['blocklist'])}
                            for x in d['top_blocked']],
            'top_clients': d['top_clients'],
        }
    if isinstance(d, dict) and d.get('nodb'):
        # no database yet: core's script would only find the same nothing, three slow runs later
        return {'ok': False, 'provider': 'unbound',
                'error': 'Unbound has no statistics yet. They start with the first query after Privacy is switched on.'}
    return unbound_summary_stats()


def unbound_summary_stats():
    names = list_names()
    tot = stats('totals', '--max', '10')
    if not isinstance(tot, dict):
        return {'ok': False, 'provider': 'unbound',
                'error': 'Unbound has no statistics yet. They start with the first query after Privacy is switched on.'}
    roll = stats('rolling', '--interval', '600', '--timeperiod', '24') or {}
    clients = stats('rolling', '--interval', '600', '--timeperiod', '24', '--clients') or {}
    series = [{'t': int(float(t)), 'total': int(v.get('total', 0)), 'blocked': int(v.get('blocked', 0))}
              for t, v in sorted(roll.items(), key=lambda kv: float(kv[0]))]
    per = {}
    for _t, cl in clients.items():
        for ip, v in (cl or {}).items():
            c = per.setdefault(ip, {'client': ip, 'name': v.get('hostname') or '', 'count': 0})
            c['count'] += int(v.get('count', 0))
    total = int(tot.get('total', 0))
    blocked = int((tot.get('blocked') or {}).get('total', 0))
    return {
        'ok': True, 'provider': 'unbound', 'total': total, 'blocked': blocked,
        'pct': round(100.0 * blocked / total, 1) if total else 0.0,
        'listed': int(tot.get('blocklist_size', 0)), 'since': int(tot.get('start_time', 0)),
        'series': series,
        'top_domains': [{'domain': d, 'count': int(v.get('total', 0))} for d, v in (tot.get('top') or {}).items()],
        'top_blocked': [{'domain': d, 'count': int(v.get('total', 0)),
                         'list': names.get(v.get('blocklist'), v.get('blocklist') or '')}
                        for d, v in (tot.get('top_blocked') or {}).items()],
        'top_clients': sorted(per.values(), key=lambda c: -c['count'])[:10],
    }


# ------------------------------------------------------------- why
def match_entry(domain, entries):
    """the entry that covers domain: itself or a parent (example.com covers ads.example.com)"""
    d = (domain or '').lower().rstrip('.')
    while d:
        if d in entries:
            return d
        if '.' not in d:
            return None
        d = d.split('.', 1)[1]
    return None


class Why:
    """turns what Unbound recorded for a lookup (its policy and list) into plain words"""
    PROFILE = re.compile(r'^UniSense profile: (.*?)( \(IPv6\))?$')
    DEVICE = re.compile(r'^UniSense device: (.*?)( \(IPv6\))?$')

    def __init__(self, cfg):
        root = cfg.get('root')
        self.lists = list_names()
        self.block = set(cfg.get('block') or [])
        self.allow = set(cfg.get('allow') or [])
        self.gaming = set(GAMING) if cfg.get('gaming', True) else set()
        self.home_services = list(cfg.get('services') or [])
        self.policies = {}
        self.policy_wild = {}
        self.profiles = {}
        self.mac_profiles = {}
        if root is not None:
            for b in root.findall('OPNsense/unboundplus/dnsbl/blocklist'):
                self.policies[b.get('uuid', '')] = (b.findtext('description') or '').strip()
                self.policy_wild[b.get('uuid', '')] = {x.strip().lower().lstrip('*.').rstrip('.') for x in
                                                       re.split(r'[\s,]+', b.findtext('wildcards') or '') if x.strip()}
            for p in root.findall('OPNsense/unisense/profiles/profiles/profile'):
                name = (p.findtext('name') or '').strip()
                self.profiles[name] = [x for x in (p.findtext('services') or '').split(',') if x in SERVICE_BY_ID]
                for mac in (p.findtext('devices') or '').lower().split(','):
                    if mac:
                        self.mac_profiles.setdefault(mac, []).append((p.get('uuid', ''), name))
        # the allows for one device or one profile, and whose address is whose (profiles.py, every minute)
        self.allow_for = cfg.get('allow_for') or {}
        self.ip_mac = ip_macs()
        self.svc_domains = {}
        for svc in SERVICES:
            for d in svc['domains']:
                self.svc_domains.setdefault(d, svc)

    def scope(self, uuid):
        """(kind, words): whose policy blocked it"""
        desc = self.policies.get(uuid or '', '')
        if desc == 'UniSense Privacy':
            return 'home', 'every device'
        m = self.PROFILE.match(desc)
        if m:
            return 'profile', '%s profile' % m.group(1)
        if self.DEVICE.match(desc):
            return 'device', 'this device'
        if desc:
            return 'policy', 'Unbound policy "%s"' % desc
        return 'policy', ''

    def blocked(self, domain, bl, uuid):
        kind, scope = self.scope(uuid)
        res = {'scope': scope}
        if bl == 'Custom' or not bl:
            rule = match_entry(domain, self.block)
            if rule:
                return dict(res, kind='rule', why='Your block list', rule=rule)
            ids = list(self.home_services)
            if kind == 'profile':
                ids = self.profiles.get(scope[:-len(' profile')], []) + ids
            hit = match_entry(domain, {d for d, svc in self.svc_domains.items() if svc['id'] in ids} or {})
            if hit:
                return dict(res, kind='service', why='Blocked service: %s' % self.svc_domains[hit]['name'], rule=hit,
                            service=self.svc_domains[hit]['id'])
            if kind == 'policy':
                # your own Unbound policy: the entry of its own domain list that matched
                hit = match_entry(domain, self.policy_wild.get(uuid or '', set()))
                if hit:
                    return dict(res, kind='custom', why='On the domain list of %s' % scope, rule=hit)
            return dict(res, kind='custom', why='Blocked by a rule of %s' % (scope or 'a blocklist policy'))
        name = self.lists.get(bl, bl)
        return dict(res, kind='list', why='On the %s list' % name, list=name)

    def passed(self, domain, source, ip=''):
        rule = match_entry(domain, self.allow)
        if rule:
            return {'kind': 'allow', 'why': 'Your allow list', 'rule': rule}
        mac = self.ip_mac.get((ip or '').lower())
        if mac:
            rule = match_entry(domain, set(self.allow_for.get('dev:' + mac) or []))
            if rule:
                return {'kind': 'allow', 'why': 'Allowed for this device', 'rule': rule, 'scope': 'this device'}
            for uuid, name in self.mac_profiles.get(mac, []):
                rule = match_entry(domain, set(self.allow_for.get('prof:' + uuid) or []))
                if rule:
                    return {'kind': 'allow', 'why': 'Allowed for the %s profile' % name, 'rule': rule,
                            'scope': '%s profile' % name}
        if match_entry(domain, self.gaming):
            return {'kind': 'gaming', 'why': 'Gaming-safe: never blocked'}
        if source == 'Local-data':
            return {'kind': 'local', 'why': 'Answered by the firewall (Safe Search or a host override)'}
        if source == 'Cache':
            return {'kind': 'cache', 'why': 'Allowed, from the cache'}
        return {'kind': 'pass', 'why': 'Allowed'}


def unbound_rows(n, since):
    """the newest lookups: the quick database reader, else core's statistics script"""
    r = subprocess.run([PYTHON, QUERYLOG, str(n), str(since)], capture_output=True, text=True, timeout=60)
    try:
        d = json.loads(r.stdout or 'null')
    except ValueError:
        d = None
    if isinstance(d, dict) and d.get('ok'):
        return d['rows']
    rows = stats('details', '--limit', str(n))
    if not isinstance(rows, list):
        return None
    return [{'t': int(x.get('time') or 0), 'ip': '', 'name': x.get('client') or '', 'type': x.get('type') or '',
             'domain': (x.get('domain') or '').rstrip('.'), 'action': x.get('action') or 'Pass', 'source': x.get('source') or '',
             'blocklist': x.get('blocklist') or '', 'policy': x.get('uuid') or '', 'rcode': x.get('rcode') or '',
             'ms': x.get('resolve_time_ms') or 0} for x in rows if int(x.get('time') or 0) >= since]


def unbound_log(n, since=0, cfg=None):
    rows = unbound_rows(n, since)
    if rows is None:
        return {'ok': False, 'error': 'no statistics yet'}
    why = Why(cfg or settings())
    res = []
    for r in rows:
        blocked = r['action'] in ('Block', 'Drop')
        w = why.blocked(r['domain'], r['blocklist'], r['policy']) if blocked else why.passed(r['domain'], r['source'], r['ip'])
        mac = why.ip_mac.get((r['ip'] or '').lower(), '')
        res.append({'t': r['t'], 'client': r['name'] or r['ip'], 'ip': r['ip'] or r['name'], 'name': r['name'],
                    'mac': mac, 'profiles': [{'uuid': u, 'name': n} for u, n in why.mac_profiles.get(mac, [])],
                    'domain': r['domain'], 'type': r['type'], 'blocked': blocked,
                    'list': w.get('list', '') if blocked else '', 'why': w,
                    'source': r['source'], 'rcode': r['rcode'], 'ms': r['ms']})
    return {'ok': True, 'rows': res, 'now': int(time.time())}


def load_dnsbl(path=None):
    try:
        import ujson as fastjson
    except ImportError:
        fastjson = json
    with open(path or DNSBL_JSON) as f:
        return fastjson.load(f)


def _shard(name):
    return zlib.crc32(name.encode()) % INDEX_SHARDS


def _stamp():
    st = os.stat(DNSBL_JSON)
    return [st.st_mtime_ns, st.st_size]


def _index_current(stamp):
    try:
        with open(os.path.join(DNSBL_INDEX, 'stamp.json')) as f:
            meta = json.load(f)
        return meta.get('stamp') == stamp and meta.get('shards') == INDEX_SHARDS
    except (OSError, ValueError):
        return False


def build_index(force=False):
    """split the compiled blocklist by name into INDEX_SHARDS files, once per change of the list; one builder
    at a time (it holds the whole list in memory), written beside the old copy and swapped in, so a reader
    never sees half of one"""
    parent = os.path.dirname(DNSBL_INDEX)
    base = os.path.basename(DNSBL_INDEX)
    try:
        os.makedirs(parent, exist_ok=True)
        lockf = open(os.path.join(parent, '.%s.lock' % base), 'w')
    except OSError:
        return False
    try:
        try:
            fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return False                        # another one is building it
        stamp = _stamp()
        if not force and _index_current(stamp):
            return False
        bl = load_dnsbl()
        _write_index(stamp, bl.get('data') or {}, bl.get('config') or {}, parent, base)
        return True
    except (OSError, ValueError):
        return False
    finally:
        lockf.close()


def _write_index(stamp, data, config, parent, base):
    try:
        for x in os.listdir(parent):           # leftovers of a build that was cut short
            if x.startswith(base + '.'):
                q = os.path.join(parent, x)
                if time.time() - os.path.getmtime(q) > 600:
                    _rmtree(q)
        tmp = '%s.new.%d' % (DNSBL_INDEX, os.getpid())
        os.makedirs(tmp)
        shards = [{} for _ in range(INDEX_SHARDS)]
        for name, metas in data.items():
            shards[_shard(name)][name] = metas
        for i, sh in enumerate(shards):
            with open(os.path.join(tmp, '%02x.json' % i), 'w') as f:
                json.dump(sh, f, separators=(',', ':'))
        del shards
        with open(os.path.join(tmp, 'config.json'), 'w') as f:
            json.dump(config, f, separators=(',', ':'))
        with open(os.path.join(tmp, 'stamp.json'), 'w') as f:
            json.dump({'stamp': stamp, 'shards': INDEX_SHARDS}, f)
        old = '%s.old.%d' % (DNSBL_INDEX, os.getpid())
        if os.path.isdir(DNSBL_INDEX):
            os.rename(DNSBL_INDEX, old)
        try:
            os.rename(tmp, DNSBL_INDEX)
        except OSError:                         # another Why? swapped its copy in first
            _rmtree(tmp)
        _rmtree(old)
    except OSError:
        _rmtree('%s.new.%d' % (DNSBL_INDEX, os.getpid()))


def _rmtree(path):
    if not os.path.isdir(path):
        return
    for x in os.listdir(path):
        try:
            os.unlink(os.path.join(path, x))
        except OSError:
            pass
    try:
        os.rmdir(path)
    except OSError:
        pass


def dnsbl_lookup():
    """(the blocklist's policies, lookup(name) -> its entries), from the index when it matches the list"""
    stamp = _stamp()
    config = None
    if _index_current(stamp):
        try:
            with open(os.path.join(DNSBL_INDEX, 'config.json')) as f:
                config = json.load(f)
        except (OSError, ValueError):
            config = None
    if config is None:
        # the list is new: answer from it as before, and index it in the background for the next clicks
        refresh_index()
        bl = load_dnsbl()
        data = bl.get('data') or {}
        return bl.get('config') or {}, lambda name: data.get(name) or []
    cache = {}

    def lookup(name):
        i = _shard(name)
        if i not in cache:
            try:
                with open(os.path.join(DNSBL_INDEX, '%02x.json' % i)) as f:
                    cache[i] = json.load(f)
                if not isinstance(cache[i], dict):
                    raise ValueError('not an index file')
            except (OSError, ValueError):
                # a copy being swapped, or cut short by a power cut: never guess "not blocked", read the list
                if 'all' not in cache:
                    cache['all'] = load_dnsbl().get('data') or {}
                    refresh_index(force=True)
                return cache['all'].get(name) or []
        return cache[i].get(name) or []
    return config, lookup


def _used_marker():
    return os.path.join(os.path.dirname(DNSBL_INDEX), '.%s.used' % os.path.basename(DNSBL_INDEX))


def mark_used():
    try:
        os.makedirs(os.path.dirname(DNSBL_INDEX), exist_ok=True)
        with open(_used_marker(), 'a'):
            pass
        os.utime(_used_marker(), None)
    except OSError:
        pass


def refresh_index(only_if_used=False, force=False):
    """index the blocklist in a process of its own when it changed (only_if_used: from the minute tick, only
    where Why? was used in the last day, so the first click after Unbound reloads its lists is instant too;
    the list changes with every profile sync, and an index nobody reads is not worth rebuilding)"""
    try:
        if only_if_used:
            try:
                if time.time() - os.path.getmtime(_used_marker()) > USED_FOR:
                    return False
            except OSError:
                return False
        if not force and _index_current(_stamp()):
            return False
        subprocess.Popen([sys.executable, os.path.abspath(__file__), 'dnsbl-index'] + (['force'] if force else []),
                         stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)
        return True
    except (OSError, ValueError):
        return False


def in_nets(client, nets):
    if not nets:
        return True
    try:
        ip = ipaddress.ip_address(client)
    except ValueError:
        return False
    for n in nets:
        try:
            if ip in ipaddress.ip_network(str(n), strict=False):
                return True
        except ValueError:
            continue
    return False


def unbound_explain(domain, client, cfg=None):
    """would domain be blocked for client right now, by which entry, list and policy (the walk core's
    blocklist module does: the name, then each parent for entries that cover subdomains)"""
    domain = (domain or '').lower().rstrip('.')
    if not DOMAIN.match(domain):
        return {'ok': False, 'error': 'not a domain name'}
    cfg = cfg or settings()
    why = Why(cfg)
    mark_used()
    try:
        config, lookup = dnsbl_lookup()
    except (OSError, ValueError):
        return {'ok': False, 'error': 'Unbound has no compiled blocklist yet'}
    wild = (config.get('general') or {}).get('has_wildcards', True)
    sub = domain
    while sub:
        for meta in lookup(sub):
            if sub != domain and not meta.get('wildcard'):
                continue
            pol = config.get(str(meta.get('idx'))) or {}
            if not pol:
                continue
            if not in_nets(client, pol.get('source_nets')):
                continue
            rx = pol.get('pass_regex')
            if rx:
                try:
                    if re.match(rx, domain):
                        w = why.passed(domain, '')
                        return {'ok': True, 'blocked': False, 'domain': domain, 'client': client, 'why': w,
                                'allowed_by': 'an allow rule of %s' % (why.scope(str(meta.get('idx')))[1] or 'a policy')}
                except re.error:
                    pass
            w = why.blocked(domain, meta.get('bl') or '', str(meta.get('idx')))
            return {'ok': True, 'blocked': True, 'domain': domain, 'client': client, 'entry': sub,
                    'covers_subdomains': bool(meta.get('wildcard')), 'why': w}
        if '.' not in sub or not wild:
            break
        sub = sub.split('.', 1)[1]
    return {'ok': True, 'blocked': False, 'domain': domain, 'client': client, 'why': why.passed(domain, '')}


def unbound_why(host, client):
    """the list that blocked host for client, from Unbound's query log"""
    rows = stats('details', '--client', client, '--limit', '300') if client else None
    host = host.lower().rstrip('.')
    for r in rows if isinstance(rows, list) else []:
        if (r.get('domain') or '').lower().rstrip('.') == host and r.get('action') in ('Block', 'Drop'):
            code = r.get('blocklist') or ''
            return {'ok': True, 'list': list_names().get(code, code)}
    return {'ok': True, 'list': ''}


# ------------------------------------------------------------- AdGuard Home
class NotFound(IOError):
    """AdGuard Home has no such API (an older version)"""


class AGH:
    def __init__(self, cfg):
        if not re.match(r'^https?://', cfg['url'] or ''):
            raise ValueError('Enter the AdGuard Home address on the Privacy page.')
        self.base = cfg['url']
        self.auth = None
        if cfg['user']:
            self.auth = 'Basic ' + base64.b64encode(('%s:%s' % (cfg['user'], cfg['password'])).encode()).decode()

    def call(self, path, body=None, timeout=10, method=None):
        import urllib.error                 # only with AdGuard Home: the page asks this tool every few seconds
        import urllib.request

        import tlspin
        req = urllib.request.Request(self.base + path, method=method or ('POST' if body is not None else 'GET'),
                                     data=json.dumps(body).encode() if body is not None else None)
        req.add_header('Accept', 'application/json')
        if body is not None:
            req.add_header('Content-Type', 'application/json')
        if self.auth:
            req.add_header('Authorization', self.auth)
        try:
            with tlspin.urlopen(req, timeout=timeout) as resp:
                data = resp.read().decode('utf-8', 'replace')
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise IOError('AdGuard Home refused the login: check the user name and password.')
            if e.code in (404, 405):
                raise NotFound('AdGuard Home has no %s' % path)
            raise IOError('AdGuard Home answered %d for %s' % (e.code, path))
        except (urllib.error.URLError, OSError) as e:
            raise IOError('Cannot reach AdGuard Home at %s (%s)' % (self.base, getattr(e, 'reason', e)))
        try:
            return json.loads(data) if data.strip() else {}
        except ValueError:
            return {}

    def rules(self):
        return list(self.call('/control/filtering/status').get('user_rules') or [])

    def set_rules(self, rules):
        self.call('/control/filtering/set_rules', {'rules': rules})


def pairs(items, key):
    """AdGuard's [{"example.com": 12}, …] -> [{key: "example.com", "count": 12}, …]"""
    res = []
    for it in items or []:
        if isinstance(it, dict):
            for k, v in it.items():
                res.append({key: k, 'count': int(v) if not isinstance(v, dict) else int(v.get('count', 0))})
    return res


def agh_summary(cfg):
    a = AGH(cfg)
    st = a.call('/control/status')
    s = a.call('/control/stats')
    total = int(s.get('num_dns_queries', 0))
    blocked = int(s.get('num_blocked_filtering', 0)) + int(s.get('num_replaced_safebrowsing', 0)) + \
        int(s.get('num_replaced_parental', 0))
    # AdGuard Home answers in hours or, with a longer statistics period, in days
    units = s.get('time_units') if s.get('time_units') in ('hours', 'days') else 'hours'
    step = 86400 if units == 'days' else 3600
    vals = s.get('dns_queries') or []
    blk = s.get('blocked_filtering') or []
    if units == 'days':
        lt = time.localtime()
        last = int(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1)))
    else:
        last = int(time.time()) // 3600 * 3600
    series = [{'t': last - (len(vals) - 1 - i) * step, 'total': int(v), 'blocked': int(blk[i]) if i < len(blk) else 0}
              for i, v in enumerate(vals)]
    clients = pairs(s.get('top_clients'), 'client')
    for c in clients:
        c['name'] = ''
    return {
        'ok': True, 'provider': 'adguard', 'protection': bool(st.get('protection_enabled')),
        'version': st.get('version', ''), 'total': total, 'blocked': blocked,
        'pct': round(100.0 * blocked / total, 1) if total else 0.0,
        'ms': round(float(s.get('avg_processing_time', 0)) * 1000, 1), 'series': series,
        'units': units, 'period': len(vals) * step if vals else 86400,
        'top_domains': pairs(s.get('top_queried_domains'), 'domain')[:10],
        'top_blocked': pairs(s.get('top_blocked_domains'), 'domain')[:10],
        'top_clients': clients[:10], 'url': cfg['url'],
    }


def list_health(force=False):
    """the blocklists' health (lists.py, cached until a list changes)"""
    try:
        r = subprocess.run([PYTHON, LISTS] + (['--force'] if force else []), capture_output=True, text=True, timeout=280)
        d = json.loads(r.stdout or 'null')
    except (OSError, subprocess.SubprocessError, ValueError):
        d = None
    return d if isinstance(d, dict) else {'ok': False, 'error': 'could not check the lists'}


def unbound_clients():
    try:
        r = subprocess.run([PYTHON, DNSCLIENTS], capture_output=True, text=True, timeout=120)
        d = json.loads(r.stdout or 'null')
    except (OSError, subprocess.SubprocessError, ValueError):
        d = None
    return d if isinstance(d, dict) else {'ok': False, 'error': 'could not read Unbound\'s query statistics'}


def agh_clients(cfg):
    """AdGuard Home only reports its busiest devices, and without a blocked share"""
    s = AGH(cfg).call('/control/stats')
    units = s.get('time_units') if s.get('time_units') in ('hours', 'days') else 'hours'
    n = len(s.get('dns_queries') or []) or 24
    return {'ok': True, 'period': n * (86400 if units == 'days' else 3600), 'top_only': True,
            'clients': {c['client']: {'total': c['count'], 'blocked': None} for c in pairs(s.get('top_clients'), 'client')}}


def ip_macs():
    """{address: mac} for the devices the profile checker sees (ARP and NDP, every minute)"""
    try:
        with open(PROFILES_STATE) as f:
            devs = json.load(f).get('devices') or {}
    except (OSError, ValueError, AttributeError):
        return {}
    res = {}
    for mac, d in devs.items() if isinstance(devs, dict) else []:
        for ip in (d.get('ips') or {}) if isinstance(d, dict) else []:
            res[str(ip).lower()] = str(mac).lower()
    return res


def mac_ips():
    res = {}
    for ip, mac in ip_macs().items():
        res.setdefault(mac, []).append(ip)
    return {m: sorted(v) for m, v in res.items()}


def by_mac(counts):
    """the counts per device (MAC): all its addresses, IPv6 too, as the profile checker sees them
    every minute (ARP and NDP)"""
    try:
        with open(PROFILES_STATE) as f:
            devs = json.load(f).get('devices') or {}
    except (OSError, ValueError, AttributeError):
        return {}
    res = {}
    for mac, d in devs.items():
        tot, blk, top_only = 0, 0, False
        hit = False
        for ip in (d.get('ips') or {}) if isinstance(d, dict) else []:
            c = counts.get(ip)
            if c:
                hit = True
                tot += int(c.get('total') or 0)
                if c.get('blocked') is None:
                    top_only = True
                else:
                    blk += int(c['blocked'])
        if hit:
            res[str(mac).lower()] = {'total': tot, 'blocked': None if top_only else blk}
    return res


def clients(cfg, ts=None):
    """DNS lookups per device address (Network Map), cached for a few minutes"""
    ts = time.time() if ts is None else ts
    prov = cfg['provider']
    try:
        with open(CLIENTS_CACHE) as f:
            c = json.load(f)
        if c.get('provider') == prov and ts - c.get('at', 0) < CLIENTS_TTL:
            return c
    except (OSError, ValueError, AttributeError):
        pass
    if prov == 'unbound':
        d = unbound_clients()
    elif prov == 'adguard':
        d = agh_clients(cfg)
    elif prov == 'pihole':
        d = PH().clients(cfg)
    elif prov == 'technitium':
        d = TD().clients(cfg)
    else:
        return {'ok': False, 'provider': 'off', 'clients': {}}
    d.update(provider=prov, at=int(ts))
    if d.get('ok'):
        d['macs'] = by_mac(d.get('clients') or {})
        try:
            os.makedirs(os.path.dirname(CLIENTS_CACHE), exist_ok=True)
            with open(CLIENTS_CACHE + '.new', 'w') as f:
                json.dump(d, f)
            os.replace(CLIENTS_CACHE + '.new', CLIENTS_CACHE)
        except OSError:
            pass
    return d


def agh_log(cfg, n, since=0):
    d = AGH(cfg).call('/control/querylog?limit=%d' % n)
    res = []
    macs = ip_macs()
    profs = config_profiles(cfg)
    for r in d.get('data') or []:
        q = r.get('question') or {}
        reason = r.get('reason') or ''
        try:
            t = int(time.mktime(time.strptime(r.get('time', '')[:19], '%Y-%m-%dT%H:%M:%S')) -
                    (time.altzone if time.daylight else time.timezone))
        except ValueError:
            t = 0
        rule = (r.get('rules') or [{}])[0].get('text', '') if r.get('rules') else r.get('rule', '')
        blocked = reason.startswith('Filtered') and 'Allowlist' not in reason
        cname = (r.get('client_info') or {}).get('name') or ''
        why = agh_why(reason, rule, r.get('service_name') or '')
        mac = macs.get((r.get('client') or '').lower(), '')
        if why['kind'] == 'allow' and '$client=' in rule:
            why.update(why='Allowed for this device' if "'" not in rule.split('$client=', 1)[1] else
                       'Allowed for the %s profile' % rule.split(AGH_PREFIX, 1)[-1].rstrip("'"))
        if cname.startswith(AGH_PREFIX):
            # one of UniSense's profile clients: the device keeps its own name, the line says whose profile
            if blocked:
                why['scope'] = '%s profile' % cname[len(AGH_PREFIX):]
            cname = ''
        res.append({'t': t, 'client': cname or r.get('client', ''), 'mac': mac,
                    'profiles': [{'uuid': u, 'name': n} for u, (n, ms) in profs.items() if mac and mac in ms],
                    'ip': r.get('client', ''), 'domain': (q.get('name') or '').rstrip('.'), 'type': q.get('type', ''),
                    'blocked': blocked, 'list': rule, 'why': why,
                    'source': reason, 'rcode': r.get('status', ''), 'ms': float(r.get('elapsedMs') or 0)})
    if since:
        res = [x for x in res if x['t'] >= since]
    return {'ok': True, 'rows': res, 'now': int(time.time())}


AGH_REASONS = {
    'FilteredBlackList': ('list', 'On a blocklist'),
    'FilteredBlockedService': ('service', 'Blocked service'),
    'FilteredSafeBrowsing': ('list', 'AdGuard Safe Browsing'),
    'FilteredParental': ('list', 'AdGuard Parental control'),
    'FilteredSafeSearch': ('local', 'Safe Search'),
    'FilteredInvalid': ('list', 'Not a valid name'),
    'NotFilteredWhiteList': ('allow', 'Your allow list'),
    'NotFilteredAllowList': ('allow', 'Your allow list'),
    'Rewrite': ('local', 'A DNS rewrite in AdGuard Home'),
    'RewriteEtcHosts': ('local', 'A hosts entry in AdGuard Home'),
    'RewriteRule': ('local', 'A rewrite rule in AdGuard Home'),
}


def agh_why(reason, rule, service):
    kind, words = AGH_REASONS.get(reason, ('pass', 'Allowed'))
    if kind == 'service' and service:
        words = 'Blocked service: %s' % service
    out = {'kind': kind, 'why': words}
    if rule:
        out['rule'] = rule
    return out


def rule_change(cfg, action, domain):
    domain = domain.strip().lower().rstrip('.')
    if not DOMAIN.match(domain):
        return {'ok': False, 'error': 'invalid domain'}
    a = AGH(cfg)
    rules = a.rules()
    allow, block = '@@||%s^' % domain, '||%s^' % domain
    rules = [r for r in rules if r not in (allow, block)]
    if action == 'allow':
        rules.append(allow)
    elif action == 'block':
        rules.append(block)
    a.set_rules(rules)
    return {'ok': True}


def agh_sync(cfg, drop=(), safe='keep', a=None):
    """AdGuard Home: the blocked services and Safe Search chosen on the Privacy page. Adds the
    services switched on and takes out only `drop` (switched off on the Privacy page), so ones
    picked in AdGuard Home itself stay. Safe Search: 'on', 'off' or 'keep'."""
    a = a or AGH(cfg)
    res = {'ok': True}
    ours = {SERVICE_BY_ID[x]['agh'] for x in drop if x in SERVICE_BY_ID}
    want = {SERVICE_BY_ID[x]['agh'] for x in cfg['services']}
    try:
        known = {s.get('id') for s in (a.call('/control/blocked_services/all').get('blocked_services') or [])}
    except NotFound:
        known = set()
    if known:
        missing = sorted(want - known)
        want &= known
        if missing:
            res['unknown'] = missing
    try:                                   # v0.107.56+: ids and a schedule
        cur = a.call('/control/blocked_services/get')
        ids = set(cur.get('ids') or [])
        body = {'ids': sorted((ids - ours) | want), 'schedule': cur.get('schedule') or {'time_zone': 'Local'}}
        if set(body['ids']) != ids:
            a.call('/control/blocked_services/update', body, method='PUT')
    except NotFound:                       # older: a plain list
        ids = set(a.call('/control/blocked_services/list') or [])
        new = sorted((ids - ours) | want)
        if set(new) != ids:
            a.call('/control/blocked_services/set', new)
    res['services'] = sorted(want)
    try:
        prof = agh_profiles_from_state(cfg, a)
        if prof['clients']:
            res['profiles'] = prof['clients']
    except NotFound:
        pass                               # an AdGuard Home without persistent clients
    if safe in ('on', 'off'):
        on = safe == 'on'
        try:
            ss = a.call('/control/safesearch/status')
        except NotFound:                   # older: enable / disable
            a.call('/control/safesearch/%s' % ('enable' if on else 'disable'), {})
        else:
            body = dict(ss, enabled=on)
            if on:
                body.update({k: True for k in ('bing', 'duckduckgo', 'ecosia', 'google', 'pixabay', 'yandex', 'youtube')})
            if body != ss:
                a.call('/control/safesearch/settings', body, method='PUT')
        res['safesearch'] = on
    return res


AGH_PREFIX = 'UniSense profile: '
SAFE_ENGINES = ('bing', 'duckduckgo', 'ecosia', 'google', 'pixabay', 'yandex', 'youtube')


def agh_global_services(a):
    try:
        return set(a.call('/control/blocked_services/get').get('ids') or [])
    except NotFound:
        return set(a.call('/control/blocked_services/list') or [])


def agh_profiles(cfg, profiles, a=None, remove=False):
    """AdGuard Home: one persistent client per profile ("UniSense profile: Kids"), its devices'
    addresses as ids. Its blocked services: everyone's plus the profile's own in force now (a client
    with its own list doesn't use the global one). Stricter browsing: AdGuard Home's Parental control,
    Safe Browsing and Safe Search for those devices. Only UniSense's clients are added, changed or
    removed; an address one of your own clients already has stays with it (reported). AdGuard Home
    takes an address in one client only: a device in two profiles goes with the first. remove: take
    everything UniSense made out (Privacy moved off AdGuard Home)."""
    a = a or AGH(cfg)
    res = {'ok': True, 'clients': [], 'conflicts': [], 'unknown': [], 'shared': []}
    scoped = {} if remove else (cfg.get('allow_for') or {})
    if remove:
        profiles = {}
    profs = config_profiles(cfg)
    ips_of = mac_ips() if scoped else {}
    profiles = dict(profiles or {})
    for key in scoped:
        # a profile with its own allows needs its client too
        uuid = key[5:] if key.startswith('prof:') else ''
        if uuid in profs:
            p = dict(profiles.get(uuid) or {'name': profs[uuid][0], 'strict': False, 'svc': [],
                                            'ips': sorted({i for m in profs[uuid][1] for i in ips_of.get(m, [])})})
            p['allow'] = True
            profiles[uuid] = p
    have = a.call('/control/clients').get('clients') or []
    ours = {c.get('name'): c for c in have if str(c.get('name', '')).startswith(AGH_PREFIX)}
    taken = {str(i).lower() for c in have if c.get('name') not in ours for i in (c.get('ids') or [])}
    # a client of your own made for the device itself (by its MAC) keeps it too; one for a whole network
    # (a CIDR) does not: AdGuard Home takes the most specific, so the profile's address wins there
    own_macs = {i for i in taken if re.match(r'^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$', i)}
    if own_macs:
        for ip, mac in ip_macs().items():
            if mac in own_macs or mac.replace(':', '-') in own_macs:
                taken.add(ip)
    try:
        known = {x.get('id') for x in (a.call('/control/blocked_services/all').get('blocked_services') or [])}
    except NotFound:
        known = set()
    glob = agh_global_services(a)
    want = {}
    used = set()
    for uuid, p in sorted((profiles or {}).items()):
        if not isinstance(p, dict) or str(uuid).startswith('dev:') or not (p.get('strict') or p.get('svc') or p.get('allow')):
            continue
        ids = sorted({str(i).lower() for i in (p.get('ips') or [])})
        res['conflicts'] += [i for i in ids if i in taken]
        ids = [i for i in ids if i not in taken]
        res['shared'] += [i for i in ids if i in used]
        ids = [i for i in ids if i not in used]
        used.update(ids)
        if not ids:
            continue
        svc = {SERVICE_BY_ID[x]['agh'] for x in (p.get('svc') or []) if x in SERVICE_BY_ID}
        if known:
            res['unknown'] += sorted(svc - known)
            svc &= known
        name = (AGH_PREFIX + str(p.get('name') or uuid))[:64]
        want[name] = {'ids': ids, 'strict': bool(p.get('strict')), 'svc': sorted(glob | svc)}
    strict_on = any(w['strict'] for w in want.values())
    gl = {}
    if strict_on:
        gl['filtering'] = bool(a.call('/control/filtering/status').get('enabled', True))
    for name in sorted(set(ours) - set(want)):   # first, so a renamed profile's addresses are free again
        a.call('/control/clients/delete', {'name': name})
    # then the clients that give addresses up, so another one can take them (a device moved between profiles)
    for name in sorted(set(ours) & set(want)):
        cur = ours[name]
        keep = sorted(set(cur.get('ids') or []) & set(want[name]['ids']))
        if set(cur.get('ids') or []) - set(keep):
            if keep:
                a.call('/control/clients/update', {'name': name, 'data': dict(cur, ids=keep)})
                ours[name] = dict(cur, ids=keep)
            else:
                a.call('/control/clients/delete', {'name': name})
                del ours[name]
    for name, w in sorted(want.items()):
        cur = ours.get(name) or {}
        body = dict(cur, name=name, ids=w['ids'], use_global_blocked_services=False, blocked_services=w['svc'],
                    use_global_settings=not w['strict'])
        body.setdefault('blocked_services_schedule', {'time_zone': 'Local'})
        for k, v in (('upstreams', []), ('tags', []), ('ignore_querylog', False), ('ignore_statistics', False)):
            body.setdefault(k, v)
        if w['strict']:
            body.update(filtering_enabled=gl['filtering'], parental_enabled=True, safebrowsing_enabled=True,
                        safesearch_enabled=True, safe_search=dict({k: True for k in SAFE_ENGINES}, enabled=True))
        else:
            body.setdefault('filtering_enabled', True)
        same = cur and sorted(cur.get('ids') or []) == w['ids'] and \
            sorted(cur.get('blocked_services') or []) == w['svc'] and \
            cur.get('use_global_blocked_services') is False and cur.get('use_global_settings') == (not w['strict']) and \
            (not w['strict'] or (cur.get('parental_enabled') and (cur.get('safe_search') or {}).get('enabled',
                                                                                              cur.get('safesearch_enabled'))))
        if not cur:
            a.call('/control/clients/add', body)
        elif not same:
            a.call('/control/clients/update', {'name': name, 'data': body})
        res['clients'].append(name)
    res['unknown'] = sorted(set(res['unknown']))
    res['rules'] = agh_scoped_rules(a, scoped, profs, ips_of, want)
    return res


AGH_RULES_START = '! UniSense: allows for one device or one profile (kept up to date by UniSense; edits here are replaced)'
AGH_RULES_END = '! UniSense: end'


def agh_scoped_rules(a, scoped, profs, ips_of, clients):
    """the allows for one device or one profile, as AdGuard Home rules with a $client modifier, in a block
    of your custom rules that only UniSense writes (a device's addresses follow it, every minute)"""
    lines = []
    for key, doms in sorted(scoped.items()):
        if key.startswith('prof:'):
            name = AGH_PREFIX + profs.get(key[5:], ('',))[0]
            if key[5:] not in profs or name not in clients:
                continue
            who = "'%s'" % name.replace('\\', '\\\\').replace("'", "\\'")   # AdGuard Home's escaping
        else:
            ips = ips_of.get(key[4:], [])
            if not ips:
                continue
            who = '|'.join(ips)
        lines += ['@@||%s^$client=%s' % (d, who) for d in doms if DOMAIN.match(d)]
    rules = a.rules()
    keep, inside = [], False
    for r in rules:
        if r == AGH_RULES_START:
            inside = True
        elif r == AGH_RULES_END and inside:
            inside = False
        elif not inside:
            keep.append(r)
    new = keep + ([AGH_RULES_START] + lines + [AGH_RULES_END] if lines else [])
    if new != rules:
        a.set_rules(new)
    return len(lines)


def config_profiles(cfg):
    """{uuid: (name, [macs])} of the device profiles"""
    root = cfg.get('root')
    res = {}
    for p in root.findall('OPNsense/unisense/profiles/profiles/profile') if root is not None else []:
        res[p.get('uuid', '').lower()] = ((p.findtext('name') or '').strip(),
                                          [m for m in (p.findtext('devices') or '').lower().split(',') if m])
    return res


def agh_profiles_from_state(cfg, a=None):
    """the profiles' clients again from what the profile checker last put in place (after the
    Privacy page changed everyone's services, so each profile's own list follows)"""
    try:
        with open(PROFILES_STATE) as f:
            strict = json.load(f).get('strict') or {}
    except (OSError, ValueError, AttributeError):
        strict = {}
    return agh_profiles(cfg, strict, a)


# ------------------------------------------------------------------ main
def PH():
    import pihole
    return pihole


def TD():
    import technitium
    return technitium


EXT = {'adguard': 'AdGuard Home', 'pihole': 'Pi-hole', 'technitium': 'Technitium'}


class Busy(IOError):
    pass


class ExtLock:
    """one change at a time on the DNS server elsewhere: the page's and the every-minute check's"""
    def __enter__(self):
        os.makedirs(os.path.dirname(EXT_LOCK), exist_ok=True)
        self.fh = open(EXT_LOCK, 'a')
        end = time.time() + EXT_WAIT
        while True:
            try:
                fcntl.flock(self.fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except OSError:
                if time.time() > end:
                    self.fh.close()
                    raise Busy('another change is still being sent to that server: try again in a minute')
                time.sleep(0.1)

    def __exit__(self, *a):
        self.fh.close()


def leaving(cfg, prov=None):
    """Privacy is moving off this server: note it, so the every-minute check does not put the profiles
    back between the clean-up and the save. leaving(cfg) asks; a sync for that server ends it"""
    if prov:
        with open(EXT_LEFT + '.tmp', 'w') as f:
            json.dump({'provider': prov, 'url': cfg['url'], 't': time.time()}, f)
        os.replace(EXT_LEFT + '.tmp', EXT_LEFT)
        return True
    try:
        with open(EXT_LEFT) as f:
            d = json.load(f)
        return d.get('provider') == cfg['provider'] and d.get('url') == cfg['url'] and abs(time.time() - d.get('t', 0)) < LEFT_FOR
    except (OSError, ValueError, AttributeError, TypeError):
        return False


def leave(cfg, left):
    """take UniSense's entries out of the server at the saved address"""
    if not cfg['url']:
        return {'ok': True, 'left': left, 'nothing': True}
    leaving(cfg, left)
    if left == 'pihole':
        res = PH().apply(cfg, {}, remove=True)
    elif left == 'technitium':
        res = TD().apply(cfg, {}, remove=True)
    else:
        res = agh_profiles(cfg, {}, remove=True)
    leaving(cfg, left)
    return dict(res, left=left)


def pihole_cmd(cmd, argv, cfg, ph=None):
    """Pi-hole and Technitium: the same commands as for AdGuard Home"""
    ph = ph or PH()
    if cmd == 'rule':
        domain = (argv[3] if len(argv) > 3 else '').strip().lower().rstrip('.')
        if not DOMAIN.match(domain):
            return out({'ok': False, 'error': 'invalid domain'})
        return out(ph.rule(cfg, argv[2] if len(argv) > 2 else '', domain))
    if cmd == 'protection':
        secs = int(argv[3]) if len(argv) > 3 and argv[3].isdigit() else None
        return out(ph.protection(cfg, (argv[2] if len(argv) > 2 else '') == 'on', secs))
    if cmd == 'gaming':
        return out(ph.gaming(cfg, GAMING))
    if cmd in ('sync', 'resync', 'profiles'):
        if cmd == 'profiles':
            try:
                profiles = json.loads(sys.stdin.read() or '{}')
            except ValueError:
                return out({'ok': False, 'error': 'not JSON'})
        else:
            try:
                with open(PROFILES_STATE) as f:
                    profiles = json.load(f).get('strict') or {}
            except (OSError, ValueError, AttributeError):
                profiles = {}
        res = ph.apply(cfg, profiles, config_profiles(cfg))
        if cmd == 'sync' and len(argv) > 3 and argv[3] in ('on', 'off'):
            res['safesearch'] = 'unsupported'      # neither has a Safe Search of its own
        return out(res)
    return out({'ok': False, 'error': 'not for ' + EXT.get(cfg.get('provider'), 'this provider')})


def main(argv):
    cmd = argv[1] if len(argv) > 1 else 'summary'
    if cmd == 'dnsbl-index':
        return out({'ok': True, 'built': build_index(len(argv) > 2 and argv[2] == 'force')})
    cfg = settings()
    if cmd in ('rule', 'sync', 'resync', 'profiles', 'leave', 'gaming') and (cfg['provider'] in EXT or cmd == 'leave'):
        if cmd == 'profiles':
            sys.stdin = io.StringIO(sys.stdin.read())       # all of it before the lock, not while holding it
        try:
            with ExtLock():
                return command(cmd, argv, cfg)
        except Busy as e:
            return out({'ok': False, 'error': str(e)})
    return command(cmd, argv, cfg)


def command(cmd, argv, cfg):
    prov = cfg['provider']
    try:
        if cmd == 'summary':
            if prov == 'unbound':
                return out(unbound_summary())
            if prov == 'adguard':
                return out(agh_summary(cfg))
            if prov == 'pihole':
                return out(PH().summary(cfg))
            if prov == 'technitium':
                return out(TD().summary(cfg))
            return out({'ok': False, 'provider': 'off'})
        if cmd == 'log':
            n = max(10, min(1000, int(argv[2]) if len(argv) > 2 and argv[2].isdigit() else 200))
            since = int(argv[3]) if len(argv) > 3 and argv[3].isdigit() else 0
            if prov == 'unbound':
                return out(unbound_log(n, since, cfg))
            if prov == 'adguard':
                return out(agh_log(cfg, n, since))
            if prov == 'pihole':
                return out(PH().log(cfg, n, since, ip_macs(), config_profiles(cfg)))
            if prov == 'technitium':
                return out(TD().log(cfg, n, since, ip_macs(), config_profiles(cfg)))
            return out({'ok': False, 'rows': []})
        if cmd == 'explain':
            if prov == 'unbound':
                return out(unbound_explain(argv[2] if len(argv) > 2 else '', argv[3] if len(argv) > 3 else '', cfg))
            return out({'ok': False, 'error': 'only for the built-in blocking (the other providers explain each line themselves)'})
        if cmd == 'why':
            if prov == 'unbound':
                return out(unbound_why(argv[2] if len(argv) > 2 else '', argv[3] if len(argv) > 3 else ''))
            return out({'ok': True, 'list': ''})
        if cmd == 'lists':
            return out(list_health(len(argv) > 2 and argv[2] == 'force'))
        if cmd == 'clients':
            return out(clients(cfg))
        if cmd == 'test':
            if prov == 'adguard':
                st = AGH(cfg).call('/control/status')
                return out({'ok': True, 'version': st.get('version', ''), 'protection': bool(st.get('protection_enabled'))})
            if prov == 'pihole':
                return out(PH().test(cfg))
            if prov == 'technitium':
                return out(TD().test(cfg))
            if prov == 'unbound':
                return out({'ok': os.path.exists(STATS)})
            return out({'ok': False, 'error': 'Privacy is off'})
        if cmd == 'leave':
            # Privacy is moving off AdGuard Home or Pi-hole (the page runs this before the new settings are
            # saved, so the address is still that server's): take out what UniSense put there
            # ("current": whichever is in use, for the uninstaller)
            left = argv[2] if len(argv) > 2 else ''
            if left == 'current':
                if prov not in EXT:
                    return out({'ok': True, 'nothing': True})
                left = prov
            if left not in EXT:
                return out({'ok': False, 'error': 'leave adguard, pihole or technitium'})
            return out(leave(cfg, left))
        if cmd == 'retrust':
            import tlspin
            tlspin.forget()
            return out({'ok': True})
        if cmd == 'profiles' and leaving(cfg):
            return out({'ok': False, 'error': 'Privacy is moving off this server'})
        if cmd in ('sync', 'resync', 'rule') and prov in EXT and os.path.exists(EXT_LEFT):
            os.unlink(EXT_LEFT)
        if prov == 'pihole':
            return pihole_cmd(cmd, argv, cfg)
        if prov == 'technitium':
            return pihole_cmd(cmd, argv, cfg, TD())
        if cmd == 'profiles' and prov != 'adguard':
            sys.stdin.read()
            return out({'ok': True, 'clients': []})     # nothing to keep in step without AdGuard Home
        if prov != 'adguard':
            return out({'ok': False, 'error': 'only for AdGuard Home, Pi-hole or Technitium'})
        if cmd == 'rule':
            return out(rule_change(cfg, argv[2] if len(argv) > 2 else '', argv[3] if len(argv) > 3 else ''))
        if cmd == 'sync':
            drop = [x for x in (argv[2] if len(argv) > 2 else '').split(',') if x in SERVICE_BY_ID]
            safe = argv[3] if len(argv) > 3 and argv[3] in ('on', 'off') else 'keep'
            return out(agh_sync(cfg, drop, safe))
        if cmd == 'profiles':
            # the profile checker's policies as JSON on stdin (they may be larger than one configd message)
            try:
                profiles = json.loads(sys.stdin.read() or '{}')
            except ValueError:
                return out({'ok': False, 'error': 'not JSON'})
            return out(agh_profiles(cfg, profiles))
        if cmd == 'resync':
            # after an allow for one device or profile changed (the page): the clients and the rules again
            return out(agh_profiles_from_state(cfg))
        if cmd == 'protection':
            AGH(cfg).call('/control/protection', {'enabled': (argv[2] if len(argv) > 2 else '') == 'on'})
            return out({'ok': True})
        if cmd == 'gaming':
            a = AGH(cfg)
            rules = a.rules()
            add = ['@@||%s^' % d for d in GAMING if '@@||%s^' % d not in rules]
            a.set_rules(rules + add)
            return out({'ok': True, 'added': len(add)})
    except (IOError, ValueError) as e:
        return out({'ok': False, 'error': str(e)})
    sys.stderr.write(__doc__)
    return 2


if __name__ == '__main__':
    try:  # dev logs: records this run when turned on (see devlog.py)
        import devlog
        devlog.watch('privacy')
    except Exception:  # noqa: BLE001
        pass
    sys.exit(main(sys.argv))
