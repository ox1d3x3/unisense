#!/usr/local/bin/python3
"""
    UniSense Privacy backend (configd: "unisense privacy ...")

    privacy.py summary              queries, blocked, 24 h series, top domains / blocked / clients (JSON)
    privacy.py log [n]              the latest queries (JSON)
    privacy.py test                 can the provider be reached? (JSON)
    privacy.py rule <allow|block|remove> <domain>
                                    AdGuard Home: change one of your own rules
    privacy.py protection <on|off>  AdGuard Home: switch filtering
    privacy.py gaming               AdGuard Home: add the gaming-safe allow rules
    privacy.py clients              DNS lookups per device, last 24 hours (cached 5 minutes)
    privacy.py lists [force]        the blocklists' health: size, own domains, overlap, last download
    privacy.py sync DROP SAFE       AdGuard Home: blocked services (DROP: ids switched off, or -)
                                    and Safe Search (on, off or keep)

    One shape for both providers, so the page does not care which one runs:
      - built in: OPNsense's own Unbound statistics (scripts/unbound/stats.py,
        a DuckDB of every query), switched on by UniSense;
      - AdGuard Home: its HTTP API (/control/...), with the address and login
        saved on the Privacy page.

    Copyright (c) 2026 Ox1d3x3 — BSD 2-Clause (see LICENSE)
"""
import base64
import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

CONFIG_XML = os.environ.get('UNISENSE_CONFIG_XML', '/conf/config.xml')
STATS = os.environ.get('UNISENSE_UNBOUND_STATS', '/usr/local/opnsense/scripts/unbound/stats.py')
UNBOUND_XML = os.environ.get('UNISENSE_UNBOUND_MODEL',
                             '/usr/local/opnsense/mvc/app/models/OPNsense/Unbound/Unbound.xml')
PYTHON = os.environ.get('UNISENSE_PYTHON', '/usr/local/bin/python3')
DNSCLIENTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'dnsclients.py')
LISTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'lists.py')
CLIENTS_CACHE = os.environ.get('UNISENSE_DNS_CLIENTS', '/var/db/unisense/privacy/clients.json')
PROFILES_STATE = os.environ.get('UNISENSE_PROFILES_STATE', '/var/db/unisense/profiles/state.json')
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
            'safesearch': text('safesearch') == '1'}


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


def unbound_log(n):
    names = list_names()
    rows = stats('details', '--limit', str(n))
    if not isinstance(rows, list):
        return {'ok': False, 'error': 'no statistics yet'}
    res = []
    for r in rows:
        res.append({'t': int(r.get('time') or 0), 'client': r.get('client') or '', 'domain': (r.get('domain') or '').rstrip('.'),
                    'type': r.get('type') or '', 'blocked': r.get('action') in ('Block', 'Drop'),
                    'list': names.get(r.get('blocklist'), r.get('blocklist') or '') if r.get('blocklist') else '',
                    'source': r.get('source') or '', 'rcode': r.get('rcode') or '', 'ms': r.get('resolve_time_ms') or 0})
    return {'ok': True, 'rows': res}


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
        req = urllib.request.Request(self.base + path, method=method or ('POST' if body is not None else 'GET'),
                                     data=json.dumps(body).encode() if body is not None else None)
        req.add_header('Accept', 'application/json')
        if body is not None:
            req.add_header('Content-Type', 'application/json')
        if self.auth:
            req.add_header('Authorization', self.auth)
        ctx = None
        if self.base.startswith('https'):
            # usually a self-signed certificate on the LAN
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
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


def agh_log(cfg, n):
    d = AGH(cfg).call('/control/querylog?limit=%d' % n)
    res = []
    for r in d.get('data') or []:
        q = r.get('question') or {}
        reason = r.get('reason') or ''
        try:
            t = int(time.mktime(time.strptime(r.get('time', '')[:19], '%Y-%m-%dT%H:%M:%S')) -
                    (time.altzone if time.daylight else time.timezone))
        except ValueError:
            t = 0
        rule = (r.get('rules') or [{}])[0].get('text', '') if r.get('rules') else r.get('rule', '')
        res.append({'t': t, 'client': (r.get('client_info') or {}).get('name') or r.get('client', ''),
                    'ip': r.get('client', ''), 'domain': (q.get('name') or '').rstrip('.'), 'type': q.get('type', ''),
                    'blocked': reason.startswith('Filtered') and 'Allowlist' not in reason,
                    'list': rule, 'source': reason, 'rcode': r.get('status', ''), 'ms': float(r.get('elapsedMs') or 0)})
    return {'ok': True, 'rows': res}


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


# ------------------------------------------------------------------ main
def main(argv):
    cmd = argv[1] if len(argv) > 1 else 'summary'
    cfg = settings()
    prov = cfg['provider']
    try:
        if cmd == 'summary':
            if prov == 'unbound':
                return out(unbound_summary())
            if prov == 'adguard':
                return out(agh_summary(cfg))
            return out({'ok': False, 'provider': 'off'})
        if cmd == 'log':
            n = max(10, min(1000, int(argv[2]) if len(argv) > 2 and argv[2].isdigit() else 200))
            if prov == 'unbound':
                return out(unbound_log(n))
            if prov == 'adguard':
                return out(agh_log(cfg, n))
            return out({'ok': False, 'rows': []})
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
            if prov == 'unbound':
                return out({'ok': os.path.exists(STATS)})
            return out({'ok': False, 'error': 'Privacy is off'})
        if prov != 'adguard':
            return out({'ok': False, 'error': 'only for AdGuard Home'})
        if cmd == 'rule':
            return out(rule_change(cfg, argv[2] if len(argv) > 2 else '', argv[3] if len(argv) > 3 else ''))
        if cmd == 'sync':
            drop = [x for x in (argv[2] if len(argv) > 2 else '').split(',') if x in SERVICE_BY_ID]
            safe = argv[3] if len(argv) > 3 and argv[3] in ('on', 'off') else 'keep'
            return out(agh_sync(cfg, drop, safe))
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
