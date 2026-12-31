/*
 * UniSense for OPNsense — Lobby: Shield
 * (c) Ox1d3x3 — BSD 2-Clause License
 *
 * Country blocking and automatically refreshed threat lists, with what they
 * blocked, alerts for devices that tried to reach a known-bad address, an
 * address check (lists, country, network and optional VirusTotal / AbuseIPDB
 * reputation) and a short security checkup.
 *
 * Data: /api/unisense/shield/* (models/OPNsense/Unisense/Shield.php for the
 * firewall rules, scripts/unisense/shield.py for the tables and the log).
 */
(function () {
    'use strict';

    var root = document.getElementById('ush');
    if (!root) {
        return;
    }

    var POLL_MS = 15000;
    var CH = window.UniSenseChart;
    var FLAG_DIR = '/ui/css/unisense/flags/';
    var API = '/api/unisense/shield/';

    /* ------------------------------------------------------------ strings */
    var T = {};
    Object.keys(root.dataset).forEach(function (k) {
        if (k.indexOf('t') === 0 && k.length > 1) {
            T[k.charAt(1).toLowerCase() + k.slice(2)] = root.dataset[k];
        }
    });
    function t(key, fallback) {
        return T[key] || fallback;
    }

    /* ------------------------------------------------------------ helpers */
    /* OPNsense's API HTML-escapes some text; undo that first so it is escaped exactly once */
    function unescape(v) {
        return String(v).replace(/&(lt|gt|quot|#39|#039|amp);/g, function (m, e) {
            return { lt: '<', gt: '>', quot: '"', '#39': "'", '#039': "'", amp: '&' }[e];
        });
    }

    function esc(v) {
        return unescape(v === undefined || v === null ? '' : v)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    function num(n) {
        n = +n || 0;
        return n >= 10000 ? (n / 1000).toFixed(n >= 100000 ? 0 : 1) + 'k' : String(n);
    }

    var regionNames = null;
    try {
        regionNames = new Intl.DisplayNames([document.documentElement.lang || navigator.language || 'en', 'en'], { type: 'region' });
    } catch (e) { /* older browsers: show the code */ }
    function countryName(cc) {
        if (!cc || cc === '??') {
            return 'Unknown';
        }
        try {
            return (regionNames && regionNames.of(cc)) || cc;
        } catch (e) {
            return cc;
        }
    }

    function flag(cc) {
        if (!/^[A-Z]{2}$/.test(cc || '')) {
            return '<span class="utm-flag utm-flag-none"><i class="fa fa-question"></i></span>';
        }
        if (/^(AQ|BQ|EH)$/.test(cc)) {       // the flag set has none for these three
            return '<span class="utm-flag utm-flag-none"><i class="fa fa-globe"></i></span>';
        }
        return '<img class="utm-flag" alt="" loading="lazy" src="' + FLAG_DIR + cc + '.svg">';
    }

    function setHtml(el, html) {
        if (el && el.__ushHtml !== html) {
            // a refresh must not throw people back to the top of a list they are scrolling through
            var keep = [].map.call(el.querySelectorAll('.utm-table-wrap'), function (w) {
                return w.scrollTop;
            });
            el.innerHTML = html;
            el.__ushHtml = html;
            [].forEach.call(el.querySelectorAll('.utm-table-wrap'), function (w, i) {
                if (keep[i]) {
                    w.scrollTop = keep[i];
                }
            });
        }
    }

    function ago(ts) {
        if (!ts) {
            return '';
        }
        var s = Math.max(0, Date.now() / 1000 - ts);
        if (s < 90) {
            return 'just now';
        }
        if (s < 5400) {
            return Math.round(s / 60) + ' min ago';
        }
        if (s < 129600) {
            return Math.round(s / 3600) + ' h ago';
        }
        return Math.round(s / 86400) + ' days ago';
    }

    function clock(ts) {
        var d = new Date(ts * 1000);
        var today = new Date();
        var hm = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
        return d.toDateString() === today.toDateString() ? hm : d.toLocaleDateString([], { day: 'numeric', month: 'short' }) + ' ' + hm;
    }

    /* OPNsense's API writes & < > as &amp; &lt; &gt; in every answer: read them back once, here */
    function plain(v) {
        if (typeof v === 'string') {
            return v.indexOf('&') === -1 ? v : v.replace(/&(amp|lt|gt);/g, function (m, e) { return { amp: '&', lt: '<', gt: '>' }[e]; });
        }
        if (Array.isArray(v)) {
            return v.map(plain);
        }
        if (v && typeof v === 'object') {
            var out = {};
            Object.keys(v).forEach(function (k) { out[plain(k)] = plain(v[k]); });
            return out;
        }
        return v;
    }

    /* one request, also when another tab of this page wants the same just now (press.js) */
    function fetchJson(url, timeoutMs) {
        return window.UniSenseAsk(url, timeoutMs || 30000).then(plain).then(window.UniSenseSettled);
    }

    /* POST through jQuery so OPNsense's CSRF header is added */
    var SAVE = { sent: 0, open: 0 };           // changes sent so far, and those not answered yet

    function post(url, body) {
        var change = !/\/(update|ack|dismiss\w*)$/.test(url) ? 1 : 0;
        SAVE.sent += change;
        SAVE.open += change;
        return new Promise(function (ready) {
            var resolve = function (d) {
                SAVE.open -= change;
                ready(d);
            };
            if (!window.jQuery) {
                resolve(null);
                return;
            }
            window.jQuery.ajax({
                url: url, type: 'POST', dataType: 'json', data: JSON.stringify(body || {}),
                contentType: 'application/json; charset=utf-8', global: false, timeout: 300000,
                success: function (d) { resolve(plain(d)); },
                error: function () { resolve(null); }
            });
        });
    }

    /* An answer that was asked for before a change was saved still has the old state: shown late, it would turn
       the switch back, and the next press would set the wrong thing. So it is asked for again, after the change. */
    function settled() {
        return new Promise(function (resolve) {
            (function wait() {
                if (SAVE.open) {
                    setTimeout(wait, 150);
                } else {
                    resolve();
                }
            }());
        });
    }

    function upToDate(question) {
        var n = SAVE.sent, was = SAVE.open;
        return question().then(function (d) {
            return was || n !== SAVE.sent ? settled().then(function () { return upToDate(question); }) : d;
        });
    }

    function q(name) {
        return root.querySelector('[data-ush="' + name + '"]');
    }

    /* every ISO 3166 country, for the "block a country" picker */
    var CODES = ('AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ ' +
        'CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB ' +
        'GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH ' +
        'KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX ' +
        'MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE ' +
        'SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC ' +
        'VE VG VI VN VU WF WS XK YE YT ZA ZM ZW').split(' ');

    var KIND = {
        'country-in': { icon: 'fa-earth-americas', label: 'Country', dir: 'in' },
        'country-out': { icon: 'fa-earth-americas', label: 'Country', dir: 'out' },
        'threat-in': { icon: 'fa-skull-crossbones', label: 'Threat list', dir: 'in' },
        'vpn-out': { icon: 'fa-user-secret', label: 'VPN service', dir: 'out' },
        'vpnport-out': { icon: 'fa-user-secret', label: 'VPN port', dir: 'out' },
        'threat-out': { icon: 'fa-skull-crossbones', label: 'Threat list', dir: 'out' },
        'scanner-in': { icon: 'fa-satellite-dish', label: 'Scanner list', dir: 'in' },
        /* blocks by other parts of this firewall (Q-Feeds, CrowdSec, your aliases); the hit names its source */
        'ext-in': { icon: 'fa-shield-virus', label: 'Firewall list', dir: 'in' },
        'ext-out': { icon: 'fa-shield-virus', label: 'Firewall list', dir: 'out' }
    };

    /* -------------------------------------------------------------- state */
    var S = {
        addons: null,       // Q-Feeds and CrowdSec, as their own settings have them
        addonMsg: {},
        addonBusy: {},
        settings: null,
        status: null,
        hits: null,
        alerts: null,
        checkup: null,
        tlAll: false,
        devOpen: '',
        devAll: false,
        dev: {},
        names: null,
        failed: false,
        busy: {},
        timer: null,
        check: null,
        checkIp: '',
        filter: 'all',
        dismissed: {},
        acked: 0
    };

    var menu = null;   /* the open "Allow for …" menu */
    var GRADE = { excellent: 'Excellent', good: 'Good', fair: 'Fair', risk: 'At risk' };

    /* ------------------------------------------------------------ skeleton */
    function card(name, title, sub, body, extraHead) {
        return '<div class="utm-card ush-card" data-ush="' + name + '-card">' +
            '<div class="utm-card-head"><b>' + esc(title) + '</b>' + (extraHead || '') + '</div>' +
            (sub ? '<p class="ush-help">' + esc(sub) + '</p>' : '') +
            '<div data-ush="' + name + '">' + (body || '') + '</div></div>';
    }

    function build() {
        root.innerHTML =
            '<div class="utm-head">' +
            '<span class="ush-state" data-ush="state"></span>' +
            '<span class="utm-db" data-ush="updated"></span>' +
            '<span class="utm-head-actions"><button type="button" class="btn btn-default btn-sm" data-ush-action="update">' +
            '<i class="fa fa-rotate fa-fw"></i> <span>' + esc(t('updateNow', 'Update lists now')) + '</span></button></span></div>' +
            '<div class="utm-banner is-error" data-ush="banner" hidden></div>' +
            '<div class="utm-stats ush-stats" data-ush="stats"></div>' +
            '<div class="utm-card ush-card ush-tl" data-ush="timeline-card" hidden>' +
            '<div class="utm-card-head"><b><i class="fa fa-chart-line"></i> ' + esc(t('timeline', 'Last 24 hours')) + '</b>' +
            '<span class="ush-tl-legend" data-ush="tl-legend"></span></div>' +
            '<div data-ush="timeline"></div></div>' +
            '<div class="ush-grid">' +
            '<div class="ush-col">' +
            '<div class="utm-card ush-card ush-alerts" data-ush="alerts-card" hidden>' +
            '<div class="utm-card-head"><b><i class="fa fa-triangle-exclamation"></i> ' + esc(t('alertsTitle', 'Security alerts')) + '</b>' +
            '<button type="button" class="btn btn-default btn-xs ush-head-btn" data-ush-action="ack" data-ush="ack">' + esc(t('markSeen', 'Mark as seen')) + '</button></div>' +
            '<p class="ush-help">' + esc(t('alertsHelp', 'A device that keeps coming back here may be infected: check it, update it, or scan it.')) + '</p>' +
            '<div data-ush="alerts"></div></div>' +
            '<div class="utm-card ush-card ush-devs" data-ush="devices-card" hidden>' +
            '<div class="utm-card-head"><b><i class="fa fa-laptop"></i> ' + esc(t('devices', 'Your devices this week')) + '</b></div>' +
            '<p class="ush-help">' + esc(t('devicesHelp', 'What Shield stopped for each device, and what was aimed at it from the Internet (a port forward). Open one for its week.')) + '</p>' +
            '<div data-ush="devices"></div></div>' +
            card('recent', t('recent', 'Recent blocks'), '', '',
                '<span class="ush-seg" role="tablist">' +
                '<button type="button" class="is-active" data-ush-filter="all">All</button>' +
                '<button type="button" data-ush-filter="out">Your devices</button>' +
                '<button type="button" data-ush-filter="in">From the Internet</button></span>') +
            card('check', t('check', 'Check an address'), t('checkHelp', 'Country, network, block lists and reputation of any IP address.'),
                '<form class="ush-check-form" data-ush="check-form"><input type="text" class="form-control" data-ush="check-ip" ' +
                'placeholder="203.0.113.7" aria-label="IP address" autocomplete="off" spellcheck="false">' +
                '<button type="submit" class="btn btn-primary btn-sm"><i class="fa fa-magnifying-glass fa-fw"></i> Check</button></form>' +
                '<div data-ush="check-result"></div>') +
            card('checkup', t('checkup', 'Protection score'), '', '') +
            '</div>' +
            '<div class="ush-col">' +
            card('lists', t('lists', 'Threat lists'), t('listsHelp', 'Free public lists of botnet servers, criminal networks and attackers, refreshed automatically.'), '',
                '<label class="ush-switch" title="Threat lists on or off"><input type="checkbox" data-ush="enabled"><span></span></label>') +
            card('vpn', t('vpn', 'VPN apps'), t('vpnHelp', 'Stops devices using commercial VPN services (NordVPN, PIA, ExpressVPN, Mullvad …) by their networks and the usual VPN ports. Xbox and PlayStation party chat ports stay open. Leave it off if you use a VPN yourself.'), '',
                '<label class="ush-switch" title="VPN apps blocked"><input type="checkbox" data-ush-feed="vpn"><span></span></label>') +
            card('addons', t('addons', 'Q-Feeds, CrowdSec and Suricata'), t('addonsHelp', 'Other protection on this firewall. Switch it here; everything else stays on its own page.'),
                '<ul class="ush-feeds" data-ush="addons"></ul>') +
            card('countries', t('countries', 'Blocked countries'), t('countriesHelp', 'Connections from these countries are dropped, and your devices cannot connect to them.'),
                '<div class="ush-chips" data-ush="chips"></div>' +
                '<form class="ush-add" data-ush="add-form"><input type="text" class="form-control" list="ush-cc" data-ush="add-cc" ' +
                'placeholder="' + esc(t('pickCountry', 'Country to block')) + '" aria-label="' + esc(t('pickCountry', 'Country to block')) + '" autocomplete="off">' +
                '<datalist id="ush-cc" data-ush="cc-list"></datalist>' +
                '<button type="submit" class="btn btn-default btn-sm"><i class="fa fa-ban fa-fw"></i> ' + esc(t('block', 'Block')) + '</button></form>' +
                '<div class="ush-msg" data-ush="add-msg"></div>') +
            card('allow', t('allow', 'Allowed addresses'), t('allowHelp', 'Addresses Shield lets through even when a list or a blocked country includes them. Use Allow on a block or alert for a set time; the box below is for addresses that should never be blocked (one per line).'),
                '<ul class="ush-allows" data-ush="allows"></ul>' +
                '<textarea class="form-control ush-textarea" rows="3" data-ush="allowlist" spellcheck="false" placeholder="203.0.113.7&#10;198.51.100.0/24"></textarea>' +
                '<div class="ush-row"><button type="button" class="btn btn-default btn-sm" data-ush-action="save-allow">' + esc(t('save', 'Save')) + '</button>' +
                '<span class="ush-msg" data-ush="allow-msg"></span></div>') +
            card('keys', t('keys', 'Reputation lookups'), t('keysHelp', 'Optional free API keys: the address check then also shows VirusTotal and AbuseIPDB scores. Keys stay on the firewall.'),
                '<label class="ush-field"><span>VirusTotal <a href="https://www.virustotal.com/gui/join-us" target="_blank" rel="noopener">get a free key</a></span>' +
                '<input type="password" class="form-control" data-ush="vtkey" autocomplete="off"></label>' +
                '<label class="ush-field"><span>AbuseIPDB <a href="https://www.abuseipdb.com/register" target="_blank" rel="noopener">get a free key</a></span>' +
                '<input type="password" class="form-control" data-ush="abuseipdbkey" autocomplete="off"></label>' +
                '<div class="ush-auto" data-ush="auto-row">' +
                '<label class="ush-switch ush-switch-sm"><input type="checkbox" data-ush="autolookup" aria-describedby="ush-auto-help"><span></span></label>' +
                '<span class="ush-feed-body"><span class="ush-feed-name"><b>' + esc(t('autoLookup', 'Look up alert addresses automatically')) + '</b></span>' +
                '<small id="ush-auto-help" data-ush="auto-help"></small></span></div>' +
                '<div class="ush-row"><button type="button" class="btn btn-default btn-sm" data-ush-action="save-keys">' + esc(t('save', 'Save')) + '</button>' +
                '<span class="ush-msg" data-ush="keys-msg"></span></div>') +
            '</div></div>';

        q('lists-card').insertAdjacentHTML('beforeend', '<div class="ush-msg" data-ush="lists-msg"></div>');
        q('addons-card').insertAdjacentHTML('beforeend', '<ul class="ush-feeds ush-ids" data-ush="ids"></ul><div class="ush-msg" data-ush="ids-msg"></div>');
        var list = q('cc-list');
        list.innerHTML = CODES.map(function (cc) {
            return '<option value="' + esc(countryName(cc) + ' (' + cc + ')') + '">';
        }).join('');

        root.addEventListener('click', onClick);
        root.addEventListener('keydown', function (e) {
            if ((e.key === 'Enter' || e.key === ' ') && e.target.matches && e.target.matches('[data-ush-dev]')) {
                e.preventDefault();
                toggleDevice(e.target.getAttribute('data-ush-dev'));
                return;
            }
            var sec = e.target.classList && e.target.classList.contains('utm-card-head') && e.target.closest('.ush-sec');
            if (sec && (e.key === 'Enter' || e.key === ' ')) {
                e.preventDefault();
                toggleSection(e.target);
            }
        });
        document.addEventListener('click', function (e) {
            if (menu && !root.contains(e.target)) {
                closeMenu();
            }
        });
        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape') {
                closeMenu();
            }
        });
        root.addEventListener('change', onChange);
        q('add-form').addEventListener('submit', function (e) {
            e.preventDefault();
            addCountry();
        });
        q('check-form').addEventListener('submit', function (e) {
            e.preventDefault();
            runCheck(q('check-ip').value.trim());
        });
        root.addEventListener('error', function (e) {
            if (e.target && e.target.classList && e.target.classList.contains('utm-flag')) {
                e.target.classList.add('is-missing');
            }
        }, true);
    }

    /* ------------------------------------------------------------ loading */
    function loadAddons() {
        return fetchJson(API + 'addons', 30000).then(function (d) {
            if (d && d.qfeeds && d.crowdsec && !Object.keys(S.addonBusy).length) {
                S.addons = d;
                renderAddons();
                renderSummaries();
            }
        });
    }

    function load() {
        if (!S.addons) {        // once here; again when Settings opens and after a switch (never every poll)
            loadAddons();
        }
        var ask = function () { return fetchJson(API + 'get', 60000); };
        return upToDate(ask).then(function (d) {
            if (!d || !d.settings) {
                S.failed = true;
                render();
                return;
            }
            S.failed = false;
            S.settings = d.settings;
            S.status = d.status && d.status.ok ? d.status : S.status;
            if (S.status && !S.status.protection && !S.checkup) {
                loadCheckup();                // an older backend: the plain checkup
            }
            render();
            /* allowed addresses show in these tables too */
            renderAlerts();
            renderRecent();
        });
    }

    function loadHits() {
        return fetchJson(API + 'hits', 60000).then(function (d) {
            if (d && d.ok) {
                S.hits = d.hits;
                renderRecent();
            }
        });
    }

    function loadAlerts() {
        return fetchJson(API + 'alerts', 60000).then(function (d) {
            if (d && d.ok) {
                if (S.acked && Date.now() - S.acked < 30000) {    // a cached answer from before "Mark as seen"
                    d.alerts.forEach(function (x) {
                        x['new'] = false;
                    });
                    d.unseen = 0;
                }
                S.alerts = d;
                renderAlerts();
                renderStats();
                renderTop();
            }
        });
    }

    function loadCheckup() {
        fetchJson(API + 'checkup', 30000).then(function (d) {
            if (d && d.ok) {
                S.checkup = d;
                renderCheckup();
            }
        });
    }

    /* device names: ARP + the Network Map's labels, like the Traffic Map */
    function loadNames() {
        Promise.all([
            fetchJson('/api/diagnostics/interface/get_arp', 20000),
            fetchJson('/api/unisense/networkmap/search_device')
        ]).then(function (r) {
            var labels = {};
            ((r[1] && r[1].rows) || []).forEach(function (l) {
                if (l && l.mac && l.name) {
                    labels[String(l.mac).toLowerCase()] = l.name;
                }
            });
            var names = {};
            (Array.isArray(r[0]) ? r[0] : ((r[0] && r[0].rows) || [])).forEach(function (a) {
                if (a && a.ip) {
                    var name = labels[String(a.mac || '').toLowerCase()] || a.hostname || a.manufacturer || '';
                    if (name && name !== '?') {
                        names[a.ip] = name;
                    }
                }
            });
            S.names = names;
            window.UniSense = window.UniSense || {};
            window.UniSense.deviceNames = names;
            renderRecent();
            renderAlerts();
            renderTimeline();
            renderDevices();
        });
    }

    window.UniSense = window.UniSense || {};
    window.UniSense.shieldRefresh = function () {
        Promise.all([load(), loadHits(), loadAlerts()]);
    };
    window.UniSense.shieldAddons = function () {
        return loadAddons();
    };
    document.addEventListener('click', function (e) {
        if (e.target.closest && e.target.closest('[data-ush-tab="settings"]')) {
            loadAddons();
        }
    });

    function poll() {
        clearTimeout(S.timer);
        S.timer = setTimeout(function () {
            if (document.hidden || root.offsetParent === null) {    // tab in the background, or another Shield tab
                poll();
                return;
            }
            Promise.all([load(), loadHits(), loadAlerts()]).then(poll);
        }, POLL_MS);
    }

    /* ------------------------------------------------------------- render */
    function render() {
        if (S.failed && !S.settings) {
            var b = q('banner');
            b.hidden = false;
            setHtml(b, '<i class="fa fa-triangle-exclamation"></i> ' + esc(t('error', 'Could not read Shield. Check your privileges or try again.')));
            return;
        }
        renderHead();
        renderStats();
        renderLists();
        renderCountries();
        renderForms();
        renderSummaries();
        renderTop();
        renderGames();
        renderTimeline();
        renderCheckup();
        renderDevices();
    }

    /* ------------------------------------------------------------ settings sections and the status card */
    var SECTIONS = ['lists', 'vpn', 'addons', 'countries', 'allow', 'keys'];

    function sections() {
        // the side column becomes Settings: each card folds, and says how it is set while folded
        SECTIONS.forEach(function (name) {
            var c = q(name + '-card');
            if (!c || c.classList.contains('ush-sec')) {
                return;
            }
            c.classList.add('ush-sec');
            var head = c.querySelector('.utm-card-head');
            head.setAttribute('role', 'button');
            head.setAttribute('tabindex', '0');
            head.setAttribute('aria-expanded', 'false');
            head.insertAdjacentHTML('beforeend', '<span class="ush-sec-sum" data-ush="' + name + '-sum"></span><i class="fa fa-chevron-down ush-sec-chev" aria-hidden="true"></i>');
        });
        var cols = root.querySelectorAll('.ush-grid > .ush-col');
        if (cols.length === 2) {
            cols[0].classList.add('ush-main');
            cols[1].classList.add('ush-side');
        }
    }

    function toggleSection(head, open) {
        var c = head.closest('.ush-sec');
        open = open === undefined ? !c.classList.contains('is-open') : open;
        c.classList.toggle('is-open', open);
        head.setAttribute('aria-expanded', open ? 'true' : 'false');
    }

    function renderSummaries() {
        var s = S.settings;
        if (!s) {
            return;
        }
        var lists = s.feeds.filter(function (f) {
            return f !== 'vpn';
        }).length;
        var allows = ((S.status || {}).allows || []).length + (s.allow || []).length;
        var sums = {
            lists: s.enabled ? lists + ' on' : 'off',
            vpn: s.enabled && s.feeds.indexOf('vpn') !== -1 ? 'blocked' : 'off',
            countries: s.countries.length ? s.countries.length + ' blocked' : 'none',
            allow: allows ? allows + ' allowed' : 'none',
            keys: s.vtkey || s.abuseipdbkey ? (s.autolookup === false ? 'set · manual only' : 'set · automatic') : 'not set',
            addons: addonsSummary()
        };
        Object.keys(sums).forEach(function (k) {
            var el = q(k + '-sum');
            if (el && el.textContent !== sums[k]) {
                el.textContent = sums[k];
            }
        });
    }

    var top = document.getElementById('ush-top');
    var PRESETS = [
        { id: 'home', icon: 'fa-house', name: 'Home', level: 'balanced', extras: ['scams', 'popups'] },
        { id: 'gaming', icon: 'fa-gamepad', name: 'Gaming', level: 'light', extras: ['scams'] },
        { id: 'family', icon: 'fa-users', name: 'Family', level: 'balanced', extras: ['scams', 'popups', 'gambling', 'adult'] },
        { id: 'strict', icon: 'fa-lock', name: 'Strict', level: 'strict', extras: null }
    ];

    function presetOf(p, avail) {
        if (!p || p.provider !== 'unbound') {
            return '';
        }
        var have = (p.extras || []).slice().sort().join(',');
        var hit = PRESETS.filter(function (x) {
            var want = (x.extras || avail).filter(function (e) {
                return avail.indexOf(e) !== -1;
            }).sort().join(',');
            return x.level === p.level && want === have && p.gaming;
        })[0];
        return hit ? hit.id : 'custom';
    }

    function renderTop() {
        if (!top || !S.settings) {
            return;
        }
        var s = S.settings;
        var st = S.status || {};
        var today = st.stats ? Object.keys(st.stats.today || {}).reduce(function (a, k) { return a + (st.stats.today[k] || 0); }, 0) : 0;
        var al = S.alerts || {};
        var pv = S.privacy;
        var avail = (S.privacyInfo && S.privacyInfo.extras) || [];
        var cur = presetOf(pv, avail);
        var bits = [num(today) + ' blocked today', plural(al.unseen || 0, 'new alert', 'new alerts')];
        if (al.requests) {
            bits.push(plural(al.requests, 'request', 'requests') + ' waiting');
        }
        var pr = st.protection;
        var html = '<div class="ush-top-row">' + (pr ? ringHtml(pr) :
            '<i class="fa ' + (s.enabled ? 'fa-shield-halved is-on' : 'fa-shield is-off') + ' ush-top-icon" aria-hidden="true"></i>') +
            '<div class="ush-top-text"><b>' + esc(s.enabled ? 'Protected' : 'Shield is off') +
            (pr ? ' <span class="ush-grade is-' + esc(pr.grade) + '">' + esc(GRADE[pr.grade] || pr.grade) + '</span>' : '') +
            '</b><small>' + esc(bits.join(' · ')) + '</small></div>' +
            '<label class="ush-switch" title="Shield on or off"><input type="checkbox" data-ush-top="enabled"' + (s.enabled ? ' checked' : '') + '><span></span></label></div>';
        if (pv && ['adguard', 'pihole', 'technitium'].indexOf(pv.provider) !== -1) {
            html += '<p class="utm-muted ush-top-note">Blocking levels are managed in ' +
                ({ adguard: 'AdGuard Home', pihole: 'Pi-hole', technitium: 'Technitium' })[pv.provider] + '.</p>';
        } else if (pv) {
            html += '<div class="ush-presets" role="radiogroup" aria-label="Protection preset">' + PRESETS.map(function (x) {
                return '<button type="button" role="radio" aria-checked="' + (cur === x.id) + '" class="ush-preset' + (cur === x.id ? ' is-on' : '') +
                    '" data-ush-preset="' + x.id + '"><i class="fa ' + x.icon + '" aria-hidden="true"></i> ' + esc(x.name) + '</button>';
            }).join('') + '</div>' + (cur === 'custom' ? '<p class="utm-muted ush-top-note">Custom: your own choice of lists in Privacy.</p>' :
                pv.provider === 'off' ? '<p class="utm-muted ush-top-note">Ad and tracker blocking is off: pick one to switch it on.</p>' : '') +
                '<div class="ush-msg" data-ush-top="msg"></div>';
        }
        if (top.__html !== html) {
            top.innerHTML = html;
            top.__html = html;
        }
    }

    /* Settings, beside the sections: does anything here get in the way of a game, and what to do when something does.
       Each line comes from how this firewall is set now: [look, title, text, link, button] */
    var games = document.getElementById('ush-games');
    var ELSEWHERE = { adguard: 'AdGuard Home', pihole: 'Pi-hole', technitium: 'Technitium' };

    function gameLines() {
        var s = S.settings, ids = (S.status || {}).ids || {}, pv = S.privacy, n = s.countries.length, out = [];
        if (ids.on && ids.ips) {
            out.push(['warn', 'Suricata looks into your traffic', 'It is set to block, so every packet passes through it. That can cost speed and ping on a fast line.', '/ui/ids', 'Open Suricata']);
        }
        out.push(['ok', 'Shield adds no lag', 'It compares addresses with its lists and opens nothing. Lists of scanners only stop what comes in from the Internet.']);
        if (pv && pv.provider === 'unbound') {
            out.push(pv.gaming ? ['ok', 'Game services are never blocked by name', 'Logins, stores, matchmaking, anti-cheat and voice stay open, whatever the ad lists say.'] :
                ['warn', 'Gaming-safe is off', 'An ad list may block a login or a store. Switch it on under Privacy.', '#privacy', 'Open Privacy']);
        } else if (pv && ELSEWHERE[pv.provider]) {
            out.push(['info', 'Names are blocked by ' + ELSEWHERE[pv.provider], 'Privacy can add the list of game services that must stay open.', '#privacy', 'Open Privacy']);
        }
        if (n) {
            var names = s.countries.slice(0, n > 3 ? 3 : n).map(countryName).concat(n > 3 ? [(n - 3) + ' more'] : []).join(', ').replace(/, ([^,]*)$/, ' and $1');
            out.push(['info', plural(n, 'country is', 'countries are') + ' blocked', 'Game servers and players in ' + names + ' can’t be reached.', 'countries', 'Change']);
        }
        if (s.enabled && s.feeds.indexOf('vpn') !== -1) {
            out.push(['info', 'VPN apps are blocked', 'Xbox and PlayStation party chat stays open. A gaming VPN will not connect.', 'vpn', 'Change']);
        }
        return out;
    }

    function renderGames() {
        if (!games || !S.settings) {
            return;
        }
        var lines = gameLines(), warn = lines.filter(function (l) { return l[0] === 'warn'; }).length;
        var ICON = { ok: 'fa-circle-check', warn: 'fa-triangle-exclamation', info: 'fa-circle-info' };
        var go = function (where, text) {
            return /^[#/]/.test(where) ? '<a href="' + esc(where) + '">' + esc(text) + '</a>' : '<button type="button" class="btn btn-link" data-ush-open="' + esc(where) + '">' + esc(text) + '</button>';
        };
        var html = '<div class="utm-card ush-games"><div class="utm-card-head"><b><i class="fa fa-gamepad" aria-hidden="true"></i> ' + esc(t('games', 'Shield and your games')) + '</b>' +
            '<span class="ush-games-sum is-' + (warn ? 'warn' : 'ok') + '">' + (warn ? 'look at this' : 'nothing in the way') + '</span></div><ul>' + lines.map(function (l) {
            return '<li class="is-' + l[0] + '"><i class="fa ' + ICON[l[0]] + '" aria-hidden="true"></i><div><b>' + esc(l[1]) + '</b><span>' + esc(l[2]) + (l[3] ? ' ' + go(l[3], l[4]) : '') + '</span></div></li>';
        }).join('') + '</ul><div class="ush-games-help"><div><b>A game won’t connect?</b><span>See what was stopped for your devices, and press <i>Allow</i> on the line that belongs to it.</span>' +
            '<button type="button" class="btn btn-default btn-sm" data-ush-open="stopped">What was stopped</button></div>' +
            '<div><b>The ping jumps?</b><span>Mostly that is a full line, not Shield. Test it, and let UniSense keep the ping low.</span><a class="btn btn-default btn-sm" href="/ui/unisense/linetest">Speed &amp; Ping</a></div></div></div>' +
            '<div class="utm-attrib">Lists: <a href="https://www.spamhaus.org/drop/" target="_blank" rel="noopener">Spamhaus DROP</a> · <a href="https://abuse.ch" target="_blank" rel="noopener">abuse.ch</a> · ' +
            '<a href="https://rules.emergingthreats.net/" target="_blank" rel="noopener">Emerging Threats</a> · <a href="https://cinsscore.com/" target="_blank" rel="noopener">CINS Army</a> · ' +
            '<a href="https://isc.sans.edu/" target="_blank" rel="noopener">DShield</a> · countries: <a href="https://db-ip.com" target="_blank" rel="noopener">DB-IP</a> (CC BY 4.0)</div>';
        if (games.__html !== html) {
            games.innerHTML = html;
            games.__html = html;
        }
    }

    if (games) {
        games.addEventListener('click', function (e) {
            var b = e.target.closest && e.target.closest('[data-ush-open]'), what = b && b.getAttribute('data-ush-open');
            if (!what) {
                return;
            }
            if (what === 'stopped') {
                document.querySelector('[data-ush-tab="overview"]').click();
                root.querySelector('[data-ush-filter="out"]').click();
                q('recent-card').scrollIntoView({ block: 'center' });
                return;
            }
            toggleSection(q(what + '-card').querySelector('.utm-card-head'), true);
            q(what + '-card').scrollIntoView({ block: 'nearest', behavior: 'smooth' });
        });
    }

    function loadPrivacy() {
        return fetchJson('/api/unisense/privacy/get').then(function (d) {
            if (d && d.settings) {
                S.privacy = d.settings;
                S.privacyInfo = d.info;
                renderTop();
                renderGames();
            }
        });
    }

    function applyPreset(id) {
        var x = PRESETS.filter(function (p) {
            return p.id === id;
        })[0];
        var avail = (S.privacyInfo && S.privacyInfo.extras) || [];
        var body = { level: x.level, gaming: '1', extras: (x.extras || avail).filter(function (e) {
            return avail.indexOf(e) !== -1;
        }) };
        if (!S.privacy || S.privacy.provider === 'off') {
            body.provider = 'unbound';
        }
        var before = S.privacy;
        S.privacy = Object.assign({}, S.privacy, body, { provider: body.provider || S.privacy.provider, gaming: true });
        renderTop();                       // show the choice at once
        post('/api/unisense/privacy/set', { privacy: body }).then(function (r) {
            var m = top.querySelector('[data-ush-top="msg"]');
            if (r && r.result === 'saved') {
                S.privacy = r.settings;
                renderTop();
                m = top.querySelector('[data-ush-top="msg"]');
                if (m) {
                    m.textContent = x.name + ' applied. Unbound picks it up in a few seconds.';
                    m.className = 'ush-msg is-ok';
                }
            } else {
                S.privacy = before;
                renderTop();
                window.alert((r && (r.message || r.error)) || 'Could not apply the preset.');
            }
        });
    }

    if (top) {
        top.addEventListener('click', function (e) {
            if (e.target.closest && e.target.closest('[data-ush-top="score"]')) {
                showScore();
                return;
            }
            var b = e.target.closest && e.target.closest('[data-ush-preset]');
            if (b) {
                applyPreset(b.getAttribute('data-ush-preset'));
            }
        });
        top.addEventListener('change', function (e) {
            if (e.target.getAttribute('data-ush-top') === 'enabled') {
                var sw = q('enabled');           // the same switch as in Settings: one way to save it
                sw.checked = e.target.checked;
                sw.dispatchEvent(new Event('change', { bubbles: true }));
            }
        });
    }

    function renderHead() {
        var s = S.settings;
        var st = S.status || {};
        var on = s.enabled;
        var nc = s.countries.length;
        var state = q('state');
        state.className = 'ush-state ' + (on ? 'is-on' : 'is-off');
        setHtml(state, '<i class="fa ' + (on ? 'fa-shield-halved' : 'fa-shield') + ' fa-fw"></i><span>' +
            esc(on ? t('on', 'Protected') : t('off', 'Threat lists off')) + '</span>' +
            (nc ? '<small>' + nc + ' ' + (nc === 1 ? 'country' : 'countries') + ' blocked</small>' : ''));
        setHtml(q('updated'), st.updated ? esc(t('updated', 'Lists updated') + ' ' + ago(st.updated) + ' · ' + t('schedule', 'checked every 15 minutes')) : '');
        var msgs = [];
        (st.errors || []).forEach(function (e) {
            msgs.push(e);
        });
        if (st.ok && !st.db && nc) {
            msgs.push('The IP-to-country database is not downloaded yet, so blocked countries are not enforced. Open the Traffic Map to download it.');
        }
        var banner = q('banner');
        banner.hidden = !msgs.length;
        setHtml(banner, msgs.map(function (m) {
            return '<div><i class="fa fa-triangle-exclamation"></i> ' + esc(m) + '</div>';
        }).join(''));
    }

    function plural(n, one, many) {
        return n + ' ' + (n === 1 ? one : many);
    }

    function stat(icon, title, value, sub, cls, bars) {
        return '<div class="utm-stat ush-stat ' + (cls || '') + '"><span class="utm-stat-icon"><i class="fa ' + icon + '"></i></span>' +
            '<span class="utm-stat-body"><span class="utm-stat-title">' + esc(title) + '</span>' +
            '<span class="utm-stat-value">' + esc(value) + '</span><span class="utm-stat-sub">' + esc(sub) + '</span></span>' +
            (bars || '') + '</div>';
    }

    function weekBars(days, kinds) {
        if (!days || !days.length) {
            return '';
        }
        var vals = days.map(function (d) {
            return kinds.reduce(function (a, k) { return a + ((d.counts || {})[k] || 0); }, 0);
        });
        return '<span class="ush-trend">' + CH.spark(vals, kinds.indexOf('threat-out') === -1 ? 'is-1' : 'is-warn') + '</span>';
    }

    function renderStats() {
        var st = S.status;
        if (!st || !st.stats) {
            setHtml(q('stats'), '');
            return;
        }
        var today = st.stats.today;
        var week = st.stats.week;
        var inK = ['country-in', 'threat-in', 'scanner-in', 'ext-in'];
        var outK = ['country-out', 'threat-out', 'vpn-out', 'vpnport-out', 'ext-out'];
        var sum = function (o, ks) {
            return ks.reduce(function (a, k) { return a + (o[k] || 0); }, 0);
        };
        var unseen = S.alerts ? S.alerts.unseen : st.alerts;
        var total = S.alerts ? S.alerts.alerts.length : st.alerts_total;
        var listed = 0;
        Object.keys(st.tables || {}).forEach(function (k) {
            listed += st.tables[k].entries || 0;
        });
        /* other blocking tables on this firewall (Q-Feeds, CrowdSec, aliases) protect you too */
        var ext = (st.external || []).filter(function (x) { return x.entries > 0; });
        ext.forEach(function (x) {
            listed += x.entries;
        });
        var extNames = ext.map(function (x) { return x.name; }).filter(function (n, i, a) { return a.indexOf(n) === i; });
        setHtml(q('stats'),
            stat('fa-shield-halved', t('attacks', 'Blocked from the Internet'), num(sum(today, inK)),
                num(sum(week, inK)) + ' ' + t('thisWeek', 'this week'), 'is-in', weekBars(st.stats.days, inK)) +
            stat('fa-ban', t('stopped', 'Your devices stopped'), num(sum(today, outK)),
                num(sum(week, outK)) + ' ' + t('thisWeek', 'this week'), 'is-out', weekBars(st.stats.days, outK)) +
            stat('fa-triangle-exclamation', t('alerts', 'Alerts'), String(unseen || 0),
                total ? total + ' device ' + (total === 1 ? 'alert' : 'alerts') + ' kept' : 'all clear', unseen ? 'is-alert' : 'is-clear') +
            stat('fa-list-check', t('listed', 'Addresses on block lists'), num(listed),
                plural(S.settings ? S.settings.feeds.length : 0, 'list', 'lists') + ' · ' +
                plural(S.settings ? S.settings.countries.length : 0, 'country', 'countries') +
                (extNames.length ? ' · + ' + extNames.join(', ') : ''), 'is-list'));
    }

    function renderLists() {
        var s = S.settings;
        var st = S.status || {};
        q('enabled').checked = !!s.enabled;
        var feeds = st.feeds || [];
        if (!feeds.length) {
            setHtml(q('lists'), '<div class="utm-empty">…</div>');
            return;
        }
        var vpn = feeds.filter(function (f) {
            return f.id === 'vpn';
        })[0];
        var vpnOn = s.feeds.indexOf('vpn') !== -1;
        var vin = root.querySelector('[data-ush-feed="vpn"]');
        if (vin) {
            vin.checked = vpnOn;
            vin.disabled = !s.enabled;
        }
        vpn = vpn || {};
        setHtml(q('vpn'), '<p class="utm-muted">' + (!s.enabled ? esc(t('vpnNeeds', 'Switch Shield on first.')) : vpnOn ?
            esc((vpn.entries ? num(vpn.entries) + ' VPN networks blocked' : 'Downloading the list…') + (vpn.updated ? ' · updated ' + ago(vpn.updated) : '')) :
            esc(t('vpnOff', 'Off: VPN apps work as normal.'))) + '</p>');
        feeds = feeds.filter(function (f) {
            return f.id !== 'vpn';
        });
        setHtml(q('lists'), '<ul class="ush-feeds' + (s.enabled ? '' : ' is-off') + '">' + feeds.map(function (f) {
            var on = s.feeds.indexOf(f.id) !== -1;
            var meta = [];
            if (on && f.entries) {
                meta.push(num(f.entries) + (f.entries === 1 ? ' network' : ' networks'));
            }
            if (on && f.updated) {
                meta.push('updated ' + ago(f.updated));
            }
            return '<li class="ush-feed' + (on ? ' is-on' : '') + '">' +
                '<label class="ush-switch ush-switch-sm"><input type="checkbox" data-ush-feed="' + esc(f.id) + '"' + (on ? ' checked' : '') +
                (s.enabled ? '' : ' disabled') + '><span></span></label>' +
                '<span class="ush-feed-body"><span class="ush-feed-name"><a href="' + esc(f.home) + '" target="_blank" rel="noopener">' + esc(f.name) + '</a>' +
                '<span class="ush-tag ' + (f.kind === 'threat' ? 'is-both' : 'is-in') + '">' +
                esc(f.kind === 'threat' ? t('both', 'Both ways') : f.kind === 'vpn' ? t('yourdevices', 'Your devices') : t('inbound', 'Inbound only')) + '</span>' +
                (f['default'] ? '' : '<span class="ush-tag">optional</span>') + '</span>' +
                '<small>' + esc(f.about) + '</small>' +
                (meta.length ? '<small class="ush-feed-meta">' + esc(meta.join(' · ')) + '</small>' : '') +
                (on && f.error ? '<small class="ush-err"><i class="fa fa-triangle-exclamation"></i> ' + esc(f.error) + '</small>' : '') +
                '</span></li>';
        }).join('') + '</ul>');
    }

    function renderCountries() {
        var s = S.settings;
        var home = (S.status || {}).home;
        setHtml(q('chips'), s.countries.length ? s.countries.map(function (cc) {
            return '<span class="ush-chip">' + flag(cc) + '<span>' + esc(countryName(cc)) + '</span>' +
                (cc === home ? '<small>your country</small>' : '') +
                '<button type="button" class="ush-chip-x" data-ush-unblock="' + esc(cc) + '" title="' + esc(t('unblock', 'Unblock') + ' ' + countryName(cc)) +
                '" aria-label="' + esc(t('unblock', 'Unblock') + ' ' + countryName(cc)) + '"><i class="fa fa-xmark"></i></button></span>';
        }).join('') : '<span class="utm-muted">' + esc(t('noCountries', 'No country is blocked.')) + '</span>');
    }

    function renderAllows() {
        var list = ((S.status && S.status.allows) || []).filter(function (a) {
            return !a.forever;
        });
        setHtml(q('allows'), list.map(function (a) {
            return '<li><code class="utm-addr">' + esc(a.addr) + '</code><span>' + esc(left(a)) + '</span>' +
                '<button type="button" class="ush-chip-x" data-ush-unallow="' + esc(a.net) + '" title="Block again" aria-label="Block ' + esc(a.addr) + ' again">' +
                '<i class="fa fa-xmark"></i></button></li>';
        }).join(''));
    }

    /* ------------------------------------------------------------ Q-Feeds and CrowdSec */
    var ADDONS = {
        qfeeds: {
            name: 'Q-Feeds', title: 'Q-Feeds domain blocking', short: 'Q-Feeds DNS', pkg: 'os-q-feeds-connector', page: '/ui/q_feeds/#settings', home: 'https://qfeeds.com/opnsense/',
            field: 'dns', switchTitle: 'Q-Feeds domain blocking',
            about: 'Blocks known malware and phishing domains in Unbound DNS, for every device.',
            set: '/api/q_feeds/settings/set', apply: '/api/q_feeds/settings/reconfigure',
            body: function (on) { return { connect: { general: { enable_unbound_bl: on ? '1' : '0' } } }; }
        },
        crowdsec: {
            name: 'CrowdSec', title: 'CrowdSec blocking', short: 'CrowdSec', pkg: 'os-crowdsec', page: '/ui/crowdsec/general/index', home: 'https://www.crowdsec.net/',
            field: 'bouncer', switchTitle: 'CrowdSec blocking',
            about: 'Its firewall bouncer drops addresses CrowdSec has banned: attackers seen in your logs and by its community.',
            set: '/api/crowdsec/general/set', apply: '/api/crowdsec/service/reconfigure',
            body: function (on) { return { general: { firewall_bouncer_enabled: on ? '1' : '0' } }; }
        }
    };

    function addonsSummary() {
        var a = S.addons;
        if (!a) {
            return '';
        }
        var parts = Object.keys(ADDONS).filter(function (k) { return a[k] && a[k].installed; }).map(function (k) {
            return ADDONS[k].short + ' ' + (a[k][ADDONS[k].field] ? 'on' : 'off');
        });
        var ids = (S.status || {}).ids;
        if (ids && ids.on) {
            parts.push('Suricata ' + (S.settings && S.settings.ids === 'off' ? 'hidden' : 'on'));
        }
        return parts.length ? parts.join(' · ') : 'not installed';
    }

    function extEntries(name) {
        return ((S.status || {}).external || []).filter(function (x) { return x.name === name; })
            .reduce(function (n, x) { return n + (x.entries || 0); }, 0);
    }

    function renderAddons() {
        var el = q('addons');
        var a = S.addons;
        if (!el || !a) {
            return;
        }
        S.addonMsg = S.addonMsg || {};
        S.addonBusy = S.addonBusy || {};
        setHtml(el, Object.keys(ADDONS).map(function (k) {
            var A = ADDONS[k];
            var x = a[k] || {};
            var working = S.addonBusy[k];
            var on = !!x[A.field];
            var meta = [];
            var note = '';
            var link = '';
            if (!x.installed) {
                note = t('notInstalled', 'Not installed. Add') + ' ' + A.pkg + ' ' + t('notInstalled2', 'under System → Firmware → Plugins to use it.');
                link = '<a href="/ui/core/firmware#plugins">' + esc(t('plugins', 'Plugins')) + '</a> · <a href="' + esc(A.home) + '" target="_blank" rel="noopener">' + esc(t('about', 'About')) + '</a>';
            } else {
                link = '<a href="' + esc(A.page) + '">' + esc(A.name + ' ' + t('settingsWord', 'settings')) + '</a>';
                var n = extEntries(A.name);
                if (k === 'qfeeds') {
                    if (!x.key) {
                        note = t('qfNoKey', 'Needs your free Q-Feeds key first: add it on its settings page.');
                    }
                    meta.push(n ? num(n) + ' ' + t('qfAddrs', 'addresses on its firewall lists (used by your own rules)') :
                        t('qfNoRules', 'Its address lists work through firewall rules you add on its page.'));
                } else {
                    if (on) {
                        meta.push(num(n) + ' ' + (n === 1 ? t('csBanned1', 'address banned right now') : t('csBanned', 'addresses banned right now')));
                    } else if (x.agent) {
                        note = t('csWatching', 'Off: CrowdSec still watches and reports, it just does not block.');
                    }
                }
            }
            var note2 = S.addonMsg[k] || null;
            return '<li class="ush-feed' + (on && x.installed ? ' is-on' : '') + (x.installed ? '' : ' is-missing') + '" data-ush-addon-row="' + k + '">' +
                '<label class="ush-switch ush-switch-sm" title="' + esc(t(k + 'Switch', A.switchTitle)) + '"><input type="checkbox" data-ush-addon="' + k + '"' +
                (on && x.installed ? ' checked' : '') + (!x.installed || working || (k === 'qfeeds' && !x.key) ? ' disabled' : '') +
                ' aria-label="' + esc(t(k + 'Switch', A.switchTitle)) + '"><span></span></label>' +
                '<span class="ush-feed-body"><span class="ush-feed-name"><b>' + esc(x.installed ? t(k + 'Title', A.title) : A.name) + '</b>' +
                (working ? '<span class="ush-tag"><i class="fa fa-spinner fa-pulse"></i> ' + esc(working === 'saving' ? t('saving', 'Saving…') : t('applying', 'Applying…')) + '</span>' : '') +
                '</span><small>' + esc(t(k + 'About', A.about)) + '</small>' +
                (note ? '<small>' + esc(note) + '</small>' : '') +
                (meta.length ? '<small class="ush-feed-meta">' + esc(meta.join(' · ')) + '</small>' : '') +
                (note2 ? '<small class="' + (note2.error ? 'ush-err' : 'ush-ok') + '">' + (note2.error ? '<i class="fa fa-triangle-exclamation"></i> ' : '<i class="fa fa-check"></i> ') + esc(note2.text) + '</small>' : '') +
                '<small class="ush-addon-link">' + link + '</small></span></li>';
        }).join(''));
    }

    /* Suricata (OPNsense's own Intrusion Detection): its alerts among Shield's */
    function renderIds() {
        var el = q('ids'), x = (S.status || {}).ids, s = S.settings;
        if (!el || !x || !s) {
            return;
        }
        var show = s.ids !== 'off';
        var meta = !x.on ? '' : show ? plural(x.today[0], 'alert', 'alerts') + ' today' + (x.today[1] ? ' · ' + x.today[1].toLocaleString() + ' left out: not a sign of infection or attack' : '') : '';
        setHtml(el, '<li class="ush-feed' + (x.on && show ? ' is-on' : '') + (x.on ? '' : ' is-missing') + '">' +
            '<label class="ush-switch ush-switch-sm" title="Suricata alerts here"><input type="checkbox" data-ush-ids="on"' + (x.on && show ? ' checked' : '') + (x.on ? '' : ' disabled') +
            ' aria-label="Suricata alerts here"><span></span></label>' +
            '<span class="ush-feed-body"><span class="ush-feed-name"><b>Suricata alerts</b>' + (x.on ? '<span class="ush-tag is-in">' + (x.ips ? 'Detects and blocks' : 'Detects only') + '</span>' : '') + '</span>' +
            '<small>What OPNsense\'s Intrusion Detection finds, among the security alerts, in Activity and on your phone.</small>' +
            (x.on ? '' : '<small>Intrusion Detection is off. It inspects all traffic, which takes memory and speed: turn it on only if your box has both to spare.</small>') +
            (meta ? '<small class="ush-feed-meta">' + esc(meta) + '</small>' : '') +
            (x.on && show ? '<label class="ush-ids-level"><select class="form-control" data-ush-ids="level" aria-label="Which Suricata alerts">' +
                '<option value="mine"' + (s.ids === 'mine' ? ' selected' : '') + '>Signs of infection or attack (recommended)</option>' +
                '<option value="all"' + (s.ids === 'all' ? ' selected' : '') + '>Everything Suricata reports</option></select></label>' : '') +
            (x.wan_only && show ? '<small>It listens on WAN only, where all devices share the firewall\'s address. Add LAN to its interfaces to always see which device it was.</small>' : '') +
            (x.muted.length ? '<span class="ush-chips ush-ids-muted">' + x.muted.filter(function (m) { return s.ids_mute.indexOf(String(m.sid)) !== -1; }).map(function (m) {
                return '<span class="ush-chip" title="Rule ' + esc(m.sid) + '"><i class="fa fa-bell-slash" aria-hidden="true"></i> ' + esc(m.name || 'Rule ' + m.sid) +
                    '<button type="button" class="ush-chip-x" data-ush-action="ids-unmute" data-sid="' + esc(m.sid) + '" aria-label="Show this rule again"><i class="fa fa-xmark"></i></button></span>';
            }).join('') + '</span>' : '') +
            '<small class="ush-addon-link"><a href="/ui/ids">Intrusion Detection</a></small></span></li>');
    }

    /* the plugin's own API: a POST that tells its status (403: no privilege, 404: not there) */
    function postStatus(url, body, timeoutMs) {
        return new Promise(function (resolve) {
            if (!window.jQuery) {
                resolve({ status: 0, data: null });
                return;
            }
            window.jQuery.ajax({
                url: url, type: 'POST', dataType: 'json', data: JSON.stringify(body || {}),
                contentType: 'application/json; charset=utf-8', global: false, timeout: timeoutMs || 300000,
                success: function (d, _s, xhr) { resolve({ status: xhr.status, data: plain(d) }); },
                error: function (xhr, why) { resolve({ status: why === 'timeout' ? -1 : xhr.status, data: plain(xhr.responseJSON || null) }); }
            });
        });
    }

    /* switch a plugin on or off: its own save, then its own Apply (as its page does) */
    function switchAddon(k, on) {
        var A = ADDONS[k];
        S.addonBusy[k] = 'saving';
        S.addonMsg[k] = null;
        renderAddons();
        var done = function (text, error) {
            delete S.addonBusy[k];
            S.addonMsg[k] = text ? { text: text, error: !!error } : null;
            renderAddons();
            loadAddons().then(function () {
                renderSummaries();
            });
        };
        var noRight = function (st) {
            return st === 403 || st === 401 ? t('addonNoRight', 'Your account may not change') + ' ' + A.name + ' ' + t('addonNoRight2', 'settings. Ask an administrator, or use its own page.') : '';
        };
        postStatus(A.set, A.body(on), 60000).then(function (r) {
            if (noRight(r.status)) {
                return done(noRight(r.status), true);
            }
            if (r.status === 404) {
                return done(A.name + ' ' + t('addonGone', 'does not answer here: is it still installed?'), true);
            }
            var d = r.data || {};
            if (d.result !== 'saved') {
                var v = d.validations ? Object.keys(d.validations).map(function (f) { return d.validations[f]; }).join(' ') : '';
                return done(v || d.error || d.errorMessage || t('saveError', 'Could not save. Try again.'), true);
            }
            S.addonBusy[k] = 'applying';
            S.addons[k][A.field] = on;
            renderAddons();
            postStatus(A.apply, {}, 300000).then(function (ra) {
                if (noRight(ra.status)) {
                    return done(noRight(ra.status), true);
                }
                if (ra.status === -1) {
                    return done(t('addonSlow', 'Saved. It is still applying in the background: give it a minute.'), false);
                }
                var da = ra.data || {};
                if (ra.status !== 200 || (da.status && String(da.status).toLowerCase() !== 'ok')) {
                    return done(t('addonApplyFailed', 'Saved, but') + ' ' + A.name + ' ' + t('addonApplyFailed2', 'reported a problem applying it:') + ' ' +
                        (da.status_msg || da.message || da.errorMessage || da.status || ra.status), true);
                }
                done(t(k + 'Title', A.title) + ' ' + (on ? t('addonOn', 'is on.') : t('addonOff', 'is off.')), false);
                load();
            });
        });
    }

    function renderForms() {
        renderAllows();
        renderAddons();
        renderIds();
        var s = S.settings;
        var ta = q('allowlist');
        if (document.activeElement !== ta && !ta.__dirty) {
            ta.value = s.allowlist.join('\n');
        }
        ['vtkey', 'abuseipdbkey'].forEach(function (k) {
            var el = q(k);
            el.placeholder = s[k] ? '•••••••• saved' : 'not set';
        });
        /* automatic lookups: only meaningful with a key; off keeps the keys for "Check an address" */
        var key = !!(s.vtkey || s.abuseipdbkey);
        var auto = q('autolookup');
        auto.checked = key && s.autolookup !== false;
        auto.disabled = !key;
        q('auto-row').classList.toggle('is-off', !key);
        var help = !key ? t('autoNoKey', 'Add a key above first.') :
            auto.checked ? t('autoOn', 'A few new alert addresses are scored every 15 minutes, so alerts show how bad an address is.') :
                t('autoOff', 'Off: your keys are only used when you press Check. Alerts show scores you already looked up.');
        if (q('auto-help').textContent !== help) {
            q('auto-help').textContent = help;
        }
    }

    function devName(ip) {
        return (S.names || {})[ip] || '';
    }

    function devHtml(ip) {
        var n = devName(ip);
        return '<span class="utm-dev"><b>' + esc(n || ip) + '</b>' + (n ? '<small>' + esc(ip) + '</small>' : '') + '</span>';
    }

    function remoteHtml(ip, cc, org) {
        var v6 = ip.indexOf(':') !== -1;
        return '<span class="ush-remote">' + flag(cc) + '<span><code class="utm-addr">' + esc(v6 ? '[' + ip + ']' : ip) + '</code>' +
            '<small>' + esc((cc ? countryName(cc) : '') + (org ? (cc ? ' · ' : '') + org : '')) + '</small></span></span>';
    }

    /* AbuseIPDB / VirusTotal scores Shield looked up for an alert (with a free API key) */
    function repHtml(r) {
        if (!r) {
            return '';
        }
        var out = '';
        if (r.abuse !== undefined) {
            out += '<span class="ush-rep is-' + (r.abuse >= 75 ? 'bad' : r.abuse >= 25 ? 'warn' : 'ok') + '" title="' +
                esc('AbuseIPDB: ' + r.abuse + '% confidence of abuse, ' + plural(r.reports || 0, 'report', 'reports') + ' in 90 days') + '">' +
                'AbuseIPDB ' + esc(r.abuse) + '%</span>';
        }
        if (r.vt !== undefined) {
            out += '<span class="ush-rep is-' + (r.vt >= 3 ? 'bad' : r.vt >= 1 ? 'warn' : 'ok') + '" title="' +
                esc('VirusTotal: ' + r.vt + ' of ' + r.vt_total + ' security vendors flag this address') + '">' +
                'VirusTotal ' + esc(r.vt) + '/' + esc(r.vt_total) + '</span>';
        }
        return out ? '<span class="ush-reps">' + out + '</span>' : '';
    }

    /* ------------------------------------------------------------ devices */
    function dayName(day) {
        var p = day.split('-');
        return new Date(+p[0], +p[1] - 1, +p[2]).toLocaleDateString([], { weekday: 'short' });
    }

    function sparkHtml(vals, kind) {
        return '<span class="ush-dev-spark' + (kind === 'in' ? ' is-in' : '') + '">' + CH.spark(vals, kind === 'in' ? 'is-1' : 'is-warn') + '</span>';
    }

    function devDetailHtml(ip) {
        var d = S.dev[ip];
        if (!d) {
            return '<p class="utm-muted"><i class="fa fa-spinner fa-spin"></i> Loading…</p>';
        }
        if (!d.ok) {
            return '<p class="utm-muted">' + esc(d.error || 'Could not load this device.') + '</p>';
        }
        var today = d.days.length - 1;
        var week = '<div class="ush-dev-week">' + CH.legend([['is-1', 'Aimed at it from the Internet'], ['is-2', 'Stopped'], ['is-bad', 'Known-bad']]) + CH.lines({
            id: 'dev-' + ip.replace(/[^0-9a-z]/gi, '-'), sofar: true, y: num, label: 'Its last seven days',
            series: [{ cls: 'is-1', vals: d.days.map(function (x) { return x['in']; }), area: true }, { cls: 'is-2', vals: d.days.map(function (x) { return x.out; }) }],
            dots: function (i) { return d.days[i].threat ? [['is-bad', d.days[i].out]] : []; },
            tip: function (i) {
                var x = d.days[i];
                return '<b>' + esc(i === today ? 'Today so far' : dayName(x.day)) + '</b>' + CH.row('is-1', num(x['in']), 'aimed at it') + CH.row('is-2', num(x.out), 'stopped') +
                    (x.threat ? CH.row('is-bad', num(x.threat), 'known-bad') : '');
            },
            ticks: d.days.map(function (x, i) { return [i, i === today ? 'today' : dayName(x.day)]; })
        }) + '</div>';
        var feeds = {};
        ((S.status || {}).feeds || []).forEach(function (f) {
            feeds[f.id] = f.name;
        });
        var to = d.to.length ? '<ul class="ush-dev-to">' + d.to.map(function (x) {
            var k = KIND[x.kind] || { icon: 'fa-ban', label: x.kind };
            var tags = x.kind === 'threat-out' && x.lists.length ? x.lists.map(function (l) {
                return '<span class="ush-tag is-both">' + esc(feeds[l] || l) + '</span>';
            }).join(' ') : x.source ? (x.bad ? '<span class="ush-tag is-both"><i class="fa fa-skull-crossbones"></i> Known-bad</span>' : '') :
                '<span class="ush-tag' + (x.bad ? ' is-both' : '') + '"><i class="fa ' + esc(k.icon) + '"></i> ' + esc(k.label) + '</span>';
            return '<li>' + remoteHtml(x.remote, x.cc, x.org) + '<span class="ush-dev-tags">' + tags +
                (x.port ? '<small class="ush-port">' + esc('port ' + x.port) + '</small>' : '') + '</span>' +
                '<span class="ush-dev-n"><b>' + esc(plural(x.count, 'try', 'tries')) + '</b><small>' + esc(ago(x.last)) + '</small></span>' +
                '<span class="ush-c-act">' + allowBtn(x.remote, x.source) + checkBtn(x.remote) + '</span></li>';
        }).join('') + '</ul>' : '<p class="utm-muted">' + esc('Nothing it tried was blocked this week.') + '</p>';
        return week + '<b class="ush-dev-h">' + esc('Where it tried to go') + '</b>' + to +
            '<p class="ush-dev-links"><a href="#privacy&dev=' + encodeURIComponent(ip) + '" data-ush-devdns="' + esc(ip) + '"><i class="fa fa-globe"></i> ' +
            esc('DNS for this device') + '</a></p>';
    }

    function renderDevices() {
        var c = q('devices-card');
        var rows = (S.status && S.status.devices) || [];
        if (!c) {
            return;
        }
        c.hidden = !rows.length;
        if (!rows.length) {
            return;
        }
        var shown = S.devAll ? rows : rows.slice(0, 8);
        var act = document.activeElement;
        var focusDev = act && act.getAttribute && root.contains(act) ? act.getAttribute('data-ush-dev') : null;
        function cell(label, html) {
            return '<span class="ush-dev-c" data-label="' + esc(label) + '">' + html + '</span>';
        }
        setHtml(q('devices'), '<div class="ush-dev-list"><div class="ush-dev-head" aria-hidden="true"><span>Device</span><span>Stopped</span>' +
            '<span>Known-bad</span><span>From the Internet</span><span>Last</span><span></span></div>' +
            shown.map(function (x) {
                var open = S.devOpen === x.device;
                return '<div class="ush-dev-item' + (open ? ' is-open' : '') + (x.threat ? ' is-bad' : '') + '">' +
                    '<div class="ush-dev-row" role="button" tabindex="0" aria-expanded="' + open + '" data-ush-dev="' + esc(x.device) + '">' +
                    '<span class="ush-dev-name">' + devHtml(x.device) + '</span>' +
                    cell('Stopped', (x.out ? sparkHtml(x.days) : '') + '<b>' + esc(num(x.out)) + '</b>') +
                    cell('Known-bad', x.threat ? '<span class="ush-pill is-bad">' + esc(num(x.threat)) + '</span>' : '<span class="utm-muted">0</span>') +
                    cell('From the Internet', (x['in'] ? sparkHtml(x.days_in || [], 'in') + '<b>' + esc(num(x['in'])) + '</b>' : '<span class="utm-muted">0</span>')) +
                    cell('Last', esc(ago(x.last))) +
                    '<i class="fa fa-chevron-' + (open ? 'up' : 'down') + ' ush-dev-chev" aria-hidden="true"></i></div>' +
                    (open ? '<div class="ush-dev-detail">' + devDetailHtml(x.device) + '</div>' : '') + '</div>';
            }).join('') + '</div>' +
            (rows.length > 8 ? '<button type="button" class="btn btn-default btn-xs" data-ush-action="devs-more">' +
                esc(S.devAll ? 'Show fewer' : 'Show all ' + rows.length) + '</button>' : ''));
        if (focusDev) {               // a redraw keeps the keyboard where it was
            var el = q('devices').querySelector('[data-ush-dev="' + focusDev.replace(/[^0-9a-fA-F:.]/g, '') + '"]');
            if (el) {
                el.focus();
            }
        }
    }

    function toggleDevice(ip) {
        S.devOpen = S.devOpen === ip ? '' : ip;
        if (S.devOpen) {
            delete S.dev[ip];
            fetchJson(API + 'device/' + encodeURIComponent(ip), 30000).then(function (d) {
                S.dev[ip] = d || { ok: false };
                renderDevices();
            });
        }
        renderDevices();
    }

    var DUR = [['1h', '1 hour'], ['6h', '6 hours'], ['24h', '24 hours'], ['1mo', '1 month'],
        ['restart', 'Until restart'], ['forever', 'Always']];

    function allowedEntry(ip) {
        var list = (S.status && S.status.allows) || [];
        for (var i = 0; i < list.length; i++) {
            if (list[i].addr === ip || list[i].net === ip) {
                return list[i];
            }
        }
        return null;
    }

    function left(a) {
        if (a.forever) {
            return 'always';
        }
        if (a.dur === 'restart') {
            return 'until restart';
        }
        var s = Math.max(0, a.until - Date.now() / 1000);
        if (s < 3600) {
            return Math.max(1, Math.round(s / 60)) + ' min left';
        }
        if (s < 172800) {
            return Math.round(s / 3600) + ' h left';
        }
        return Math.round(s / 86400) + ' days left';
    }

    /* "Allow" (opens the duration menu) or, once allowed, a tag with the time left */
    function allowBtn(ip, src) {
        if (src) {               // blocked by another part of the firewall: a Shield exception would not change it
            return '<span class="ush-tag ush-ext-tag" title="' + esc(t('extHelp', 'Blocked by %s on this firewall. Shield exceptions do not change it: allow it there.').replace('%s', src)) +
                '"><i class="fa fa-shield-virus"></i> ' + esc(src) + '</span>';
        }
        var a = allowedEntry(ip);
        if (a) {
            return '<span class="ush-allowed" title="Allowed ' + esc(left(a)) + '"><i class="fa fa-check"></i> ' + esc(left(a)) + '</span>';
        }
        return '<button type="button" class="btn btn-default btn-xs ush-allow-btn" data-ush-allow="' + esc(ip) + '" aria-haspopup="menu" ' +
            'title="' + esc(t('allowBtn', 'Allow this address…')) + '" aria-label="' + esc(t('allowBtn', 'Allow this address…')) + '">' +
            '<i class="fa fa-unlock"></i><i class="fa fa-caret-down ush-caret"></i></button>';
    }

    function checkBtn(ip) {
        return '<button type="button" class="btn btn-default btn-xs" data-ush-check="' + esc(ip) + '" title="Check this address">' +
            '<i class="fa fa-magnifying-glass"></i></button>';
    }

    function alertKey(x) {
        return x.device + '|' + (x.sid ? 's' + x.sid : x.remote);     // Suricata's: by the rule
    }

    /* Suricata: the rule's name, who was at the other end, and whether it was stopped */
    function idsRow(x) {
        var more = (x.others || []).length;
        return '<tr class="' + (x['new'] ? 'is-new' : '') + '" data-ush-sid="' + esc(x.sid) + '"><td>' + (x.door ? '<span class="utm-dev"><b>The firewall</b><small>or a device behind it</small></span>' : devHtml(x.device)) + '</td>' +
            '<td><b class="ush-sig" title="' + esc('Rule ' + x.sid + (x.cat ? ' · ' + x.cat : '')) + '">' + esc(x.sig) + '</b><span class="ush-sig-to"><em>' + (x.dir === 'in' ? 'from' : 'to') + '</em>' +
            (x.dir === 'lan' ? devHtml(x.remote) : remoteHtml(x.remote, x.cc, x.org)) + (x.port ? '<small class="ush-port">' + esc(String(x.proto || '').toUpperCase() + ' ' + x.port) + '</small>' : '') + '</span>' +
            (more ? '<small class="ush-port">and ' + (more >= 20 ? '20 or more' : more) + ' other ' + (more === 1 ? 'address' : 'addresses') + '</small>' : '') + (x.dir === 'lan' ? '' : repHtml(x.rep)) + '</td>' +
            '<td><span class="ush-tag"><i class="fa fa-magnifying-glass-chart"></i> Suricata</span> <span class="ush-tag ' + (x.stopped ? 'is-in">Blocked' : 'is-both">Not blocked') + '</span></td>' +
            '<td class="ush-nowrap">' + esc(ago(x.last)) + '<small>' + esc(plural(x.count, 'time', 'times')) + '</small></td>' +
            '<td class="ush-c-act">' + (x.dir === 'lan' ? '' : checkBtn(x.remote)) +
            '<button type="button" class="btn btn-default btn-xs ush-icon-btn" data-ush-action="ids-mute" data-sid="' + esc(x.sid) + '" title="Mute: never show this rule again (undo in Settings)" aria-label="Mute this rule"><i class="fa fa-bell-slash"></i></button>' +
            '<button type="button" class="btn btn-default btn-xs ush-icon-btn" data-ush-action="dismiss" data-device="' + esc(x.device) + '" data-remote="s' + esc(x.sid) +
            '" title="Dismiss: hide until it happens again" aria-label="Dismiss"><i class="fa fa-xmark"></i></button></td></tr>';
    }

    function setMuted(sid, on) {
        var list = ((S.settings || {}).ids_mute || []).filter(function (m) { return String(m) !== sid; });
        if (on) {
            list.push(sid);
            if (S.alerts) {
                S.alerts.alerts.forEach(function (x) {
                    if (String(x.sid) === sid) {
                        S.dismissed[alertKey(x)] = true;
                    }
                });
                renderAlerts();
            }
        } else {
            S.dismissed = Object.keys(S.dismissed).reduce(function (o, k) {
                if (k.slice(-sid.length - 2) !== '|s' + sid) {
                    o[k] = true;
                }
                return o;
            }, {});
        }
        save({ ids_mute: list }, 'ids-msg').then(loadAlerts);
    }

    function renderAlerts() {
        var a = S.alerts;
        var cardEl = q('alerts-card');
        var list = a ? a.alerts.filter(function (x) {
            return !S.dismissed[alertKey(x)];
        }) : [];
        if (!list.length) {
            cardEl.hidden = true;
            return;
        }
        cardEl.hidden = false;
        var fresh = list.filter(function (x) {
            return x['new'];
        });
        var earlier = list.filter(function (x) {
            return !x['new'];
        });
        cardEl.classList.toggle('has-new', fresh.length > 0);
        q('ack').hidden = !fresh.length;
        var feeds = {};
        ((S.status || {}).feeds || []).forEach(function (f) {
            feeds[f.id] = f.name;
        });
        function table(rows) {
            return '<div class="utm-table-wrap ush-alerts-wrap"><table class="utm-table ush-table"><thead><tr><th>Device</th><th>What</th>' +
                '<th>Found by</th><th>Seen</th><th></th></tr></thead><tbody>' +
                rows.map(function (x) {
                    if (x.sid) {
                        return idsRow(x);
                    }
                    return '<tr class="' + (x['new'] ? 'is-new' : '') + '"><td>' + devHtml(x.device) + '</td>' +
                        '<td>' + remoteHtml(x.remote, x.cc, x.org) + (x.port ? '<small class="ush-port">' + esc(x.proto.toUpperCase() + ' ' + x.port) + '</small>' : '') +
                        repHtml(x.rep) + '</td>' +
                        '<td>' + (x.source ? '<span class="ush-tag is-both"><i class="fa fa-shield-virus"></i> ' + esc(x.source) + '</span>' : '') +
                        (x.lists || []).map(function (l) {
                            return '<span class="ush-tag is-both">' + esc(feeds[l] || l) + '</span>';
                        }).join(' ') + '</td>' +
                        '<td class="ush-nowrap">' + esc(ago(x.last)) + '<small>' + esc(plural(x.count, 'try', 'tries')) + '</small></td>' +
                        '<td class="ush-c-act">' + (x.source ? '' : allowBtn(x.remote)) + checkBtn(x.remote) +
                        '<button type="button" class="btn btn-default btn-xs ush-icon-btn" data-ush-action="dismiss" data-device="' + esc(x.device) +
                        '" data-remote="' + esc(x.remote) + '" title="' + esc(t('dismiss', 'Dismiss: hide until this device tries again')) +
                        '" aria-label="Dismiss"><i class="fa fa-xmark"></i></button></td></tr>';
                }).join('') + '</tbody></table></div>';
        }
        var openEarlier = cardEl.querySelector('details.ush-earlier[open]') !== null;
        var shown = fresh.length + earlier.length;
        var all = shown > 1 ? '<div class="ush-row ush-dismiss-all"><button type="button" class="btn btn-default btn-xs" data-ush-action="dismiss-all">' +
            '<i class="fa fa-xmark"></i> ' + esc(t('dismissAll', 'Dismiss all') + ' (' + shown + ')') + '</button>' +
            '<small>' + esc(t('dismissAllHelp', 'Each comes back if its device tries again.')) + '</small></div>' : '';
        setHtml(q('alerts'), all + (fresh.length ? table(fresh) : '<p class="ush-help ush-allclear"><i class="fa fa-circle-check"></i> ' +
            esc(t('allSeen', 'Nothing new. Earlier alerts are kept below until you dismiss them.')) + '</p>') +
            (earlier.length ? '<details class="ush-earlier"' + (openEarlier ? ' open' : '') + '><summary>' +
                esc(t('earlier', 'Earlier alerts')) + ' (' + earlier.length + ')</summary>' + table(earlier) + '</details>' : ''));
    }

    function renderRecent() {
        var hits = S.hits;
        var el = q('recent');
        if (!hits) {
            setHtml(el, '<div class="utm-empty">…</div>');
            return;
        }
        var f = S.filter;
        var rows = hits.filter(function (h) {
            return f === 'all' || (KIND[h.kind] || {}).dir === f;
        }).slice(0, 100);
        if (!rows.length) {
            setHtml(el, '<div class="utm-empty">' + esc(t('noBlocks', 'Nothing blocked yet.')) + '</div>');
            return;
        }
        setHtml(el, '<div class="utm-table-wrap ush-recent-wrap"><table class="utm-table ush-table"><thead><tr><th>Time</th><th>Blocked</th>' +
            '<th>Address</th><th>Port</th><th class="utm-c-hide">Interface</th><th></th></tr></thead><tbody>' +
            rows.map(function (h) {
                var k = KIND[h.kind] || { icon: 'fa-ban', label: h.kind, dir: 'in' };
                var out = k.dir === 'out';
                return '<tr><td class="ush-nowrap utm-muted">' + esc(clock(h.ts)) + '</td>' +
                    '<td><span class="ush-kind ' + (out ? 'is-out' : 'is-in') + '"><i class="fa ' + k.icon + ' fa-fw"></i><span>' + esc(h.src || k.label) +
                    '<small>' + (out ? esc(devName(h.device) || h.device) : 'inbound') + '</small></span></span></td>' +
                    '<td>' + remoteHtml(h.remote, h.cc, h.org) + '</td>' +
                    '<td class="ush-nowrap">' + esc((h.proto || '').toUpperCase() + (h.port ? ' ' + h.port : '')) + '</td>' +
                    '<td class="utm-c-hide utm-muted">' + esc(h.iface || '') + '</td>' +
                    '<td class="ush-c-act">' + allowBtn(h.remote, h.src) + checkBtn(h.remote) + '</td></tr>';
            }).join('') + '</tbody></table></div>');
    }

    function ringHtml(pr) {
        var r = 19;
        var len = 2 * Math.PI * r;
        var part = Math.max(0, Math.min(1, pr.score / (pr.max || 100)));
        return '<button type="button" class="ush-ring is-' + esc(pr.grade) + '" data-ush-top="score" ' +
            'title="' + esc('Protection score ' + pr.score + ' of ' + (pr.max || 100) + ': what counts, and how to raise it') + '" ' +
            'aria-label="' + esc('Protection score ' + pr.score + ' of ' + (pr.max || 100)) + '">' +
            '<svg viewBox="0 0 44 44" aria-hidden="true"><circle class="ush-ring-bg" cx="22" cy="22" r="' + r + '"></circle>' +
            '<circle class="ush-ring-fg" cx="22" cy="22" r="' + r + '" stroke-dasharray="' + (len * part).toFixed(1) + ' ' + len.toFixed(1) + '"></circle></svg>' +
            '<b>' + esc(pr.score) + '</b></button>';
    }

    function showScore() {
        var tab = document.querySelector('[data-ush-tab="overview"]');
        var switched = tab && tab.getAttribute('aria-selected') !== 'true';
        if (switched) {
            tab.click();
        }
        var c = q('checkup-card');
        if (c) {
            // after a tab switch, let Overview lay out first (its new-devices box comes back)
            setTimeout(function () {
                c.scrollIntoView({ block: 'start', behavior: switched ? 'auto' : 'smooth' });
            }, switched ? 120 : 0);
        }
    }

    /* a fix that is on this page: do it, or take you to it */
    function fix(action) {
        if (action === 'update') {
            var b = root.querySelector('[data-ush-action="update"]');
            if (b && !b.disabled) {
                b.click();
            }
        } else if (action === 'alerts') {
            var a = q('alerts-card');
            if (a && !a.hidden) {
                a.scrollIntoView({ block: 'start', behavior: 'smooth' });
            }
        } else if (action === 'enable') {
            top.scrollIntoView({ block: 'start', behavior: 'smooth' });
            var sw = top.querySelector('[data-ush-top="enabled"]');
            if (sw) {
                sw.focus();
            }
        } else if (action === 'lists') {
            var tab = document.querySelector('[data-ush-tab="settings"]');
            if (tab) {
                tab.click();
            }
            var head = q('lists-card').querySelector('.utm-card-head');
            toggleSection(head, true);
            q('lists-card').scrollIntoView({ block: 'start', behavior: 'smooth' });
        }
    }

    function renderCheckup() {
        var pr = S.status && S.status.protection;
        if (pr) {
            renderScore(pr);
            return;
        }
        var c = S.checkup;
        if (!c) {
            return;
        }
        setHtml(q('checkup'), '<div class="ush-score"><b>' + c.score + '/' + c.total + '</b><span>checks passed</span></div>' +
            '<ul class="ush-checks">' + c.checks.map(function (x) {
                var icon = x.ok ? 'fa-circle-check' : (x.level === 'warn' ? 'fa-triangle-exclamation' : 'fa-circle-info');
                return '<li class="is-' + esc(x.level) + '"><i class="fa ' + icon + ' fa-fw"></i><span><b>' + esc(x.title) + '</b>' +
                    '<small>' + esc(x.detail) + '</small></span>' +
                    (x.ok ? '' : '<a class="btn btn-default btn-xs" href="' + esc(x.url) + '">Open</a>') + '</li>';
            }).join('') + '</ul>');
    }

    function renderScore(pr) {
        var todo = pr.items.filter(function (x) {
            return !x.ok && x.max > 0;
        }).sort(function (a, b) {
            return (b.max - b.got) - (a.max - a.got);
        });
        var note = pr.items.filter(function (x) {
            return !x.ok && x.max === 0;
        });
        var done = pr.items.filter(function (x) {
            return x.ok;
        });
        function row(x, kind) {
            var gain = x.max - x.got;
            var icon = kind === 'ok' ? 'fa-circle-check' : kind === 'note' ? 'fa-circle-info' : 'fa-triangle-exclamation';
            var btn = x.ok ? '' : x.action ? '<button type="button" class="btn btn-default btn-xs" data-ush-fix="' + esc(x.action) + '">' +
                esc({ update: 'Update now', alerts: 'Show', enable: 'Turn on', lists: 'Lists' }[x.action] || 'Fix') + '</button>' :
                x.url ? '<a class="btn btn-default btn-xs" href="' + esc(x.url) + '">Open</a>' : '';
            return '<li class="is-' + kind + '"><i class="fa ' + icon + ' fa-fw"></i><span><b>' + esc(x.title) + '</b>' +
                '<small>' + esc(x.detail) + '</small></span>' +
                (kind === 'todo' && gain > 0 ? '<em class="ush-gain">+' + gain + '</em>' : kind === 'note' ? '<em class="ush-gain is-free">no points</em>' : '') +
                btn + '</li>';
        }
        var pct = Math.round(100 * pr.score / (pr.max || 100));
        setHtml(q('checkup'), '<div class="ush-score is-' + esc(pr.grade) + '"><b>' + esc(pr.score) + '</b><span>/ ' + esc(pr.max) + '</span>' +
            '<span class="ush-grade is-' + esc(pr.grade) + '">' + esc(GRADE[pr.grade] || pr.grade) + '</span>' +
            '<i class="ush-score-bar" aria-hidden="true"><i style="width:' + pct + '%"></i></i></div>' +
            (todo.length ? '<p class="ush-help">' + esc(todo.length === 1 ? 'One thing would raise it:' : 'What would raise it, biggest first:') + '</p>' +
                '<ul class="ush-checks">' + todo.map(function (x) { return row(x, 'todo'); }).join('') + '</ul>' :
                '<p class="ush-help">' + esc('Everything that counts is in place.') + '</p>') +
            (note.length ? '<ul class="ush-checks">' + note.map(function (x) { return row(x, 'note'); }).join('') + '</ul>' : '') +
            (done.length ? '<details class="ush-done"><summary>' + esc(plural(done.length, 'thing', 'things') + ' already right') + '</summary>' +
                '<ul class="ush-checks">' + done.map(function (x) { return row(x, 'ok'); }).join('') + '</ul></details>' : ''));
    }

    /* ------------------------------------------------------------ timeline */
    function hourLabel(ts) {
        return new Date(ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    }

    function eventHtml(e) {
        var icon = 'fa-circle-info';
        var cls = 'is-info';
        var text = '';
        var act = '';
        if (e.kind === 'alert') {
            icon = 'fa-skull-crossbones';
            cls = 'is-bad';
            text = '<b>' + esc(devName(e.device) || e.device) + '</b> tried to reach a known-bad address ' +
                remoteHtml(e.remote, e.cc, e.org) + (e.source ? ' <span class="ush-pill is-bad">' + esc(e.source) + '</span>' : '');
            act = checkBtn(e.remote);
        } else if (e.kind === 'ids') {
            icon = 'fa-magnifying-glass-chart';
            cls = e.stopped ? 'is-warn' : 'is-bad';
            text = '<b>' + esc(e.door ? 'The firewall or a device behind it' : devName(e.device) || e.device) + '</b>: ' + esc(e.sig) + ' ' + remoteHtml(e.remote, e.cc, e.org) +
                ' <span class="ush-pill is-bad">Suricata</span>' + (e.stopped ? ' <small>blocked</small>' : '');
            act = e.dir === 'lan' ? '' : checkBtn(e.remote);
        } else if (e.kind === 'spike') {
            icon = 'fa-wave-square';
            cls = 'is-warn';
            var usual = (S.status.timeline || {}).usual || 0;
            text = '<b>' + esc('Unusual wave from the Internet: ' + num(e.count) + ' blocks between ' + hourLabel(e.ts) + ' and ' + hourLabel(e.ts + 3600)) + '</b>' +
                '<small>' + esc((usual ? 'A usual hour has about ' + num(usual) + '. ' : '') + 'Shield dropped them all; nothing to do unless it keeps going.') + '</small>';
        } else if (e.kind === 'list-error') {
            icon = 'fa-triangle-exclamation';
            cls = 'is-warn';
            text = '<b>' + esc(e.name + ' could not be refreshed') + '</b><small>' +
                esc(/previous/i.test(e.error || '') ? e.error : (e.error || '').replace(/\.?\s*$/, '.') + ' The previous copy stays in use.') + '</small>';
        } else if (e.kind === 'list-back') {
            icon = 'fa-circle-check';
            cls = 'is-good';
            text = '<b>' + esc(e.name + ' refreshes again') + '</b>';
        } else if (e.kind === 'tables-error') {
            icon = 'fa-circle-exclamation';
            cls = 'is-bad';
            text = '<b>' + esc('Block tables could not load') + '</b><small>' + esc(e.error) + '</small>';
        } else if (e.kind === 'tables-back') {
            icon = 'fa-circle-check';
            cls = 'is-good';
            text = '<b>' + esc('Block tables load again') + '</b>';
        } else {
            return '';
        }
        return '<li class="' + cls + '"><i class="fa ' + icon + ' fa-fw" aria-hidden="true"></i><span class="ush-tl-text">' + text + '</span>' +
            '<time datetime="' + new Date(e.ts * 1000).toISOString() + '" title="' + esc(clock(e.ts)) + '">' + esc(ago(e.ts)) + '</time>' +
            '<span class="ush-tl-act">' + act + '</span></li>';
    }

    /* the last 24 hours as two smooth lines on one scale; pointing at an hour shows its numbers */
    function hoursChart(hrs, spikes, since, said) {
        var last = hrs.length - 1, first = 0;
        while (first < last - 1 && hrs[first].t + 3600 <= since) {      // nothing is drawn for the hours before it counted
            first++;
        }
        return CH.lines({
            id: 'hours', first: first, sofar: true, y: num, label: said,
            series: [{ cls: 'is-1', vals: hrs.map(function (h) { return h['in']; }), area: true }, { cls: 'is-2', vals: hrs.map(function (h) { return h.out; }) }],
            dots: function (i) {
                var h = hrs[i];
                return (spikes[h.t] || i === last ? [['is-1' + (spikes[h.t] ? ' is-spike' : ''), h['in']]] : []).concat(h.threat ? [['is-bad', h.out]] : []);
            },
            tip: function (i) {
                var h = hrs[i];
                return '<b>' + esc(hourLabel(h.t) + ' – ' + (i === last ? 'now' : hourLabel(h.t + 3600))) + '</b>' + (i < first ? '<span>Not counted yet</span>' :
                    CH.row('is-1', num(h['in']), 'from the Internet') + CH.row('is-2', num(h.out), 'by your devices') +
                    (h.threat ? CH.row('is-bad', num(h.threat), 'known-bad') : '') + (spikes[h.t] ? '<span>Unusual wave</span>' : ''));
            },
            ticks: hrs.map(function (h, i) { return [i, i === last ? 'now' : hourLabel(h.t)]; }).filter(function (x) { return x[0] % 6 === 0 || x[0] === last; })
        });
    }

    function renderTimeline() {
        var tl = S.status && S.status.timeline;
        var c = q('timeline-card');
        if (!tl || !c) {
            return;
        }
        c.hidden = false;
        var hrs = tl.hours || [];
        var tot = { 'in': 0, out: 0, threat: 0 };
        hrs.forEach(function (h) {
            tot['in'] += h['in'];
            tot.out += h.out;
            tot.threat += h.threat;
        });
        var spikes = {};
        (tl.events || []).forEach(function (e) {
            if (e.kind === 'spike') {
                spikes[e.ts] = true;
            }
        });
        var nowTs = S.status.ts || Date.now() / 1000;
        var collecting = tl.since && nowTs - tl.since < 86400;
        var evs = (tl.events || []).map(eventHtml).filter(Boolean);
        var more = S.tlAll ? evs.length : 5;
        setHtml(q('tl-legend'), CH.legend([['is-1', num(tot['in']) + ' from the Internet'], ['is-2', num(tot.out) + ' by your devices'], ['is-bad', num(tot.threat) + ' known-bad']]));
        setHtml(q('timeline'), hoursChart(hrs, spikes, tl.since || 0,
            'Blocks per hour, last 24 hours: ' + num(tot['in']) + ' from the Internet, ' + num(tot.out) + ' by your devices') +
            (collecting ? '<p class="ush-help ush-tl-note"><i class="fa fa-hourglass-half"></i> ' +
                esc('Counting since ' + hourLabel(tl.since) + ': the chart fills in over the next hours.') + '</p>' : '') +
            '<div class="ush-tl-events"><b class="ush-tl-h">' + esc('What happened this week') + '</b>' +
            (evs.length ? '<ul>' + evs.slice(0, more).join('') + '</ul>' +
                (evs.length > 5 ? '<button type="button" class="btn btn-default btn-xs" data-ush-action="tl-more">' +
                    esc(S.tlAll ? 'Show fewer' : 'Show all ' + evs.length) + '</button>' : '') :
                '<p class="utm-muted ush-tl-quiet"><i class="fa fa-circle-check"></i> ' + esc('Nothing unusual: no new alerts, and every list and table working.') + '</p>') +
            '</div>');
    }

    /* "Q-Feeds and CrowdSec" from [{name}] (each name once) */
    function extList(xs) {
        var names = (xs || []).map(function (x) { return x.name; }).filter(function (n, i, a) { return a.indexOf(n) === i; });
        return names.length > 1 ? names.slice(0, -1).join(', ') + ' and ' + names[names.length - 1] : (names[0] || '');
    }

    function pill(on, yes, no) {
        return '<span class="ush-pill ' + (on ? 'is-bad' : 'is-good') + '">' + esc(on ? yes : no) + '</span>';
    }

    function renderCheck() {
        var el = q('check-result');
        var c = S.check;
        if (!c) {
            setHtml(el, '');
            return;
        }
        if (c.loading) {
            setHtml(el, '<div class="utm-empty"><i class="fa fa-spinner fa-pulse"></i></div>');
            return;
        }
        if (!c.ok) {
            setHtml(el, '<div class="ush-msg is-error">' + esc(c.error || 'Could not check this address.') + '</div>');
            return;
        }
        var rows = [];
        var al = allowedEntry(c.ip);
        rows.push(['Status', c.allowed ? '<span class="ush-pill is-good">Allowed · ' + esc(al ? left(al) : (c.allow_until === -1 ? 'always' : 'for now')) + '</span>' +
            (al ? ' <button type="button" class="btn btn-default btn-xs" data-ush-unallow="' + esc(al.net) + '">Block again</button>' : '') :
            (c.blocked ? pill(true, 'Blocked by Shield') + ' ' + allowBtn(c.ip) :
                (c.external || []).length ? pill(true, 'Blocked by ' + extList(c.external)) :
                    pill(false, '', c.public ? 'Not blocked' : 'Private address'))]);
        if (c.cc) {
            rows.push(['Country', flag(c.cc) + ' ' + esc(countryName(c.cc)) + (c.country_blocked ? ' <span class="ush-tag is-both">blocked country</span>' : '')]);
        }
        if (c.org || c.asn) {
            rows.push(['Network', esc(c.org || '') + (c.asn ? ' <small class="utm-muted">AS' + esc(c.asn) + '</small>' : '')]);
        }
        if ((c.external || []).length || ((S.status || {}).external || []).length) {
            rows.push(['On this firewall', (c.external || []).length ? c.external.map(function (x) {
                return '<span class="ush-tag is-both" title="' + esc('pf table ' + x.table) + '"><i class="fa fa-shield-virus"></i> ' + esc(x.name) + '</span>';
            }).join(' ') : '<span class="utm-muted">not in ' + esc(extList((S.status || {}).external)) + '</span>']);
        }
        rows.push(['Shield lists', c.lists.length ? c.lists.map(function (l) {
            return '<span class="ush-tag ' + (l.kind === 'threat' ? 'is-both' : 'is-in') + '">' + esc(l.name) + (l.enabled ? '' : ' (off)') + '</span>';
        }).join(' ') : '<span class="utm-muted">on none of the lists</span>']);
        if (c.virustotal) {
            var v = c.virustotal;
            rows.push(['VirusTotal', v.ok ? pill(v.malicious + v.suspicious > 0, v.malicious + ' malicious, ' + v.suspicious + ' suspicious',
                'clean (' + v.harmless + ' harmless)') + (v.owner ? ' <small class="utm-muted">' + esc(v.owner) + '</small>' : '') :
                '<span class="ush-err">' + esc(v.error) + '</span>']);
        }
        if (c.abuseipdb) {
            var a = c.abuseipdb;
            rows.push(['AbuseIPDB', a.ok ? pill(a.score >= 25, 'abuse score ' + a.score + '% · ' + a.reports + ' reports',
                'abuse score ' + a.score + '% · ' + a.reports + ' reports') +
                (a.usage || a.isp ? ' <small class="utm-muted">' + esc([a.usage, a.isp].filter(Boolean).join(' · ')) + '</small>' : '') +
                (a.tor ? ' <span class="ush-tag">Tor</span>' : '') : '<span class="ush-err">' + esc(a.error) + '</span>']);
        }
        var links = '';
        if (c.public) {
            links = '<div class="ush-links"><a class="btn btn-default btn-xs" href="' + esc(c.links.virustotal) + '" target="_blank" rel="noopener">' +
                '<i class="fa fa-arrow-up-right-from-square"></i> VirusTotal</a>' +
                '<a class="btn btn-default btn-xs" href="' + esc(c.links.abuseipdb) + '" target="_blank" rel="noopener">' +
                '<i class="fa fa-arrow-up-right-from-square"></i> AbuseIPDB</a></div>';
        }
        setHtml(el, '<div class="ush-check-head"><code class="utm-addr">' + esc(c.ip) + '</code></div>' +
            '<dl class="ush-dl">' + rows.map(function (r) {
                return '<dt>' + esc(r[0]) + '</dt><dd>' + r[1] + '</dd>';
            }).join('') + '</dl>' + links);
    }

    /* ------------------------------------------------------- allow menu */
    function closeMenu() {
        if (menu) {
            menu.remove();
            menu = null;
        }
    }

    function openMenu(btn) {
        closeMenu();
        var ip = btn.getAttribute('data-ush-allow');
        menu = document.createElement('div');
        menu.className = 'ush-menu';
        menu.setAttribute('role', 'menu');
        menu.innerHTML = '<div class="ush-menu-head">Allow ' + esc(ip) + ' for</div>' + DUR.map(function (d) {
            return '<button type="button" role="menuitem" data-ush-dur="' + d[0] + '">' + esc(d[1]) + '</button>';
        }).join('');
        menu.__ip = ip;
        root.appendChild(menu);
        var r = btn.getBoundingClientRect();
        var rr = root.getBoundingClientRect();
        var w = menu.offsetWidth;
        menu.style.left = Math.max(0, Math.min(r.right - rr.left - w, rr.width - w)) + 'px';
        menu.style.top = (r.bottom - rr.top + 4) + 'px';
        menu.querySelector('button').focus();
    }

    var DUR_S = { '1h': 3600, '6h': 21600, '24h': 86400, '1mo': 2592000 };

    /* show the new state at once; the firewall catches up in the background and its answer replaces it */
    function setAllows(list) {
        if (S.status) {
            S.status.allows = list;
            renderAllows();
            renderAlerts();
            renderRecent();
        }
    }

    function allow(ip, dur) {
        closeMenu();
        var before = ((S.status && S.status.allows) || []).slice();
        if (dur !== 'forever') {
            setAllows(before.concat([{ addr: ip, net: ip, dur: dur, forever: false,
                until: Math.round(Date.now() / 1000) + (DUR_S[dur] || 0), pending: true }]));
        }
        post(API + 'allow', { address: ip, duration: dur }).then(function (r) {
            if (r && r.ok !== false && (r.ok || r.result === 'saved')) {
                if (r.allows) {
                    setAllows(r.allows);
                } else {
                    load();
                }
                if (S.check && S.check.ip === ip) {
                    runCheck(ip);
                }
            } else {
                setAllows(before);
                window.alert((r && (r.error || (r.errors || []).join(' '))) || 'Could not allow this address.');
            }
        });
    }

    function unallow(net) {
        var before = ((S.status && S.status.allows) || []).slice();
        setAllows(before.filter(function (a) {
            return a.net !== net && a.addr !== net;
        }));
        post(API + 'unallow', { address: net }).then(function (r) {
            if (r && r.allows) {
                setAllows(r.allows);
            } else if (!r || r.ok === false) {
                setAllows(before);
            }
            if (S.check && S.check.ip) {
                runCheck(S.check.ip);
            }
        });
    }

    /* ------------------------------------------------------------- actions */
    function msg(name, text, cls) {
        var el = q(name);
        if (!el) {
            return;
        }
        el.className = 'ush-msg' + (cls ? ' ' + cls : '');
        el.textContent = text || '';
        if (text && cls === 'is-ok') {
            clearTimeout(el.__ushT);
            el.__ushT = setTimeout(function () {
                el.textContent = '';
            }, 4000);
        }
    }

    function validationText(r) {
        if (r && r.validations) {
            return Object.keys(r.validations).map(function (k) {
                return r.validations[k];
            }).join(' ');
        }
        return (r && r.error) || 'Could not save.';
    }

    function save(body, msgName) {
        msg(msgName, 'Saving…');
        return post(API + 'set', { shield: body }).then(function (r) {
            if (r && r.result === 'saved') {
                S.settings = r.settings;
                msg(msgName, t('saved', 'Saved'), 'is-ok');
                render();
                setTimeout(function () {
                    load();
                }, 1500);
                return true;
            }
            msg(msgName, validationText(r), 'is-error');
            render();
            return false;
        });
    }

    function busy(name, on) {
        S.busy[name] = on;
        root.classList.toggle('is-busy-' + name, on);
    }

    function addCountry() {
        var v = q('add-cc').value.trim();
        var m = v.match(/\(([A-Za-z]{2})\)\s*$/) || v.match(/^([A-Za-z]{2})$/);
        var cc = m ? m[1].toUpperCase() : '';
        if (!cc) {
            var low = v.toLowerCase();
            CODES.some(function (c) {
                if (countryName(c).toLowerCase() === low) {
                    cc = c;
                    return true;
                }
                return false;
            });
        }
        if (!cc || CODES.indexOf(cc) === -1) {
            msg('add-msg', 'Pick a country from the list.', 'is-error');
            return;
        }
        if (S.settings.countries.indexOf(cc) !== -1) {
            msg('add-msg', countryName(cc) + ' is already blocked.', 'is-error');
            return;
        }
        var home = (S.status || {}).home;
        if (cc === home && !window.confirm(countryName(cc) + ' is where this firewall is. Blocking it cuts off most local websites and services, ' +
            'and any remote access from inside the country. Block it anyway?')) {
            return;
        }
        msg('add-msg', 'Blocking ' + countryName(cc) + '…');
        post(API + 'block/' + cc, {}).then(function (r) {
            if (r && r.result === 'saved') {
                S.settings = r.settings;
                q('add-cc').value = '';
                var killed = r.apply && r.apply.killed;
                msg('add-msg', countryName(cc) + ' blocked' + (killed ? ' · ' + killed + ' open connection' + (killed === 1 ? '' : 's') + ' ended' : '') + '.', 'is-ok');
                render();
                load();
            } else {
                msg('add-msg', validationText(r), 'is-error');
            }
        });
    }

    function unblock(cc) {
        msg('add-msg', 'Unblocking ' + countryName(cc) + '…');
        post(API + 'unblock/' + cc, {}).then(function (r) {
            if (r && r.result === 'saved') {
                S.settings = r.settings;
                msg('add-msg', countryName(cc) + ' unblocked.', 'is-ok');
                render();
                load();
            } else {
                msg('add-msg', validationText(r), 'is-error');
            }
        });
    }

    function runCheck(ip) {
        if (!ip) {
            return;
        }
        if (!/^[0-9a-fA-F:.]+$/.test(ip)) {
            S.check = { ok: false, error: 'That is not an IP address.' };
            renderCheck();
            return;
        }
        S.checkIp = ip;
        q('check-ip').value = ip;
        S.check = { loading: true };
        renderCheck();
        fetchJson(API + 'check/' + encodeURIComponent(ip), 60000).then(function (d) {
            if (S.checkIp !== ip) {
                return;
            }
            S.check = d || { ok: false };
            renderCheck();
        });
    }

    function onChange(e) {
        var el = e.target;
        if (el === q('enabled')) {
            save({ enabled: el.checked ? '1' : '0' }, 'lists-msg').then(function () {
                if (el.checked) {
                    /* the first download runs in the background: show the numbers as they come */
                    setTimeout(load, 8000);
                    setTimeout(load, 25000);
                }
            });
            return;
        }
        var feed = el.getAttribute && el.getAttribute('data-ush-feed');
        if (feed) {
            var feeds = S.settings.feeds.filter(function (f) {
                return f !== feed;
            });
            if (el.checked) {
                feeds.push(feed);
            }
            save({ feeds: feeds }, 'lists-msg').then(function () {
                setTimeout(load, 8000);
            });
            return;
        }
        var ids = el.getAttribute && el.getAttribute('data-ush-ids');
        if (ids) {
            save({ ids: ids === 'on' ? (el.checked ? 'mine' : 'off') : el.value }, 'ids-msg').then(loadAlerts);
            return;
        }
        var addon = el.getAttribute && el.getAttribute('data-ush-addon');
        if (addon && ADDONS[addon] && S.addons && !(S.addonBusy || {})[addon]) {
            switchAddon(addon, el.checked);
            return;
        }
        if (el === q('autolookup')) {
            save({ autolookup: el.checked ? '1' : '0' }, 'keys-msg');
            return;
        }
        if (el === q('allowlist')) {
            el.__dirty = true;
        }
    }

    function onClick(e) {
        var sec = e.target.closest && e.target.closest('.ush-sec > .utm-card-head');
        if (sec && !(e.target.closest('label, a, input, button'))) {
            toggleSection(sec);
            return;
        }
        var ab = e.target.closest && e.target.closest('[data-ush-allow]');
        if (ab) {
            if (menu && menu.__ip === ab.getAttribute('data-ush-allow')) {
                closeMenu();
            } else {
                openMenu(ab);
            }
            return;
        }
        var du = e.target.closest && e.target.closest('[data-ush-dur]');
        if (du && menu) {
            allow(menu.__ip, du.getAttribute('data-ush-dur'));
            return;
        }
        closeMenu();
        var ua = e.target.closest && e.target.closest('[data-ush-unallow]');
        if (ua) {
            unallow(ua.getAttribute('data-ush-unallow'));
            return;
        }
        var a = e.target.closest && e.target.closest('[data-ush-action]');
        if (a) {
            var act = a.getAttribute('data-ush-action');
            if (act === 'update' && !S.busy.update) {
                busy('update', true);
                a.disabled = true;
                a.querySelector('span').textContent = t('updating', 'Updating…');
                post(API + 'update', {}).then(function () {
                    busy('update', false);
                    a.disabled = false;
                    a.querySelector('span').textContent = t('updateNow', 'Update lists now');
                    load();
                    loadHits();
                });
            } else if (act === 'devs-more') {
                S.devAll = !S.devAll;
                renderDevices();
            } else if (act === 'tl-more') {
                S.tlAll = !S.tlAll;
                renderTimeline();
            } else if (act === 'dismiss-all') {
                ((S.alerts && S.alerts.alerts) || []).forEach(function (x) { S.dismissed[alertKey(x)] = true; });
                renderAlerts();
                post(API + 'dismissAll', {}).then(function () { loadAlerts(); });
            } else if (act === 'ids-mute' || act === 'ids-unmute') {
                setMuted(a.getAttribute('data-sid'), act === 'ids-mute');
            } else if (act === 'dismiss') {
                var key = a.getAttribute('data-device') + '|' + a.getAttribute('data-remote');
                S.dismissed[key] = true;      // the alert list is cached for a few seconds: hide it here at once
                renderAlerts();
                post(API + 'dismiss', { device: a.getAttribute('data-device'), remote: a.getAttribute('data-remote') });
            } else if (act === 'ack') {
                if (S.alerts) {                // same: show it seen at once, the cached list catches up
                    S.alerts.alerts.forEach(function (x) {
                        x['new'] = false;
                    });
                    S.alerts.unseen = 0;
                    S.acked = Date.now();
                    renderAlerts();
                }
                post(API + 'ack', {}).then(function () {
                    if (window.UniSense && window.UniSense.shieldBadge) {
                        window.UniSense.shieldBadge(0);
                    }
                });
            } else if (act === 'save-allow') {
                var ta = q('allowlist');
                save({ allowlist: ta.value.split(/[\s,]+/).filter(Boolean) }, 'allow-msg').then(function (ok) {
                    if (ok) {
                        ta.__dirty = false;
                    }
                });
            } else if (act === 'save-keys') {
                var body = {};
                ['vtkey', 'abuseipdbkey'].forEach(function (k) {
                    var v = q(k).value.trim();
                    if (v) {
                        body[k] = v === '-' ? '' : v;
                    }
                });
                if (!Object.keys(body).length) {
                    msg('keys-msg', 'Paste a key first (or "-" to remove one).', 'is-error');
                    return;
                }
                save(body, 'keys-msg').then(function (ok) {
                    if (ok) {
                        q('vtkey').value = '';
                        q('abuseipdbkey').value = '';
                    }
                });
            }
            return;
        }
        var un = e.target.closest && e.target.closest('[data-ush-unblock]');
        if (un) {
            unblock(un.getAttribute('data-ush-unblock'));
            return;
        }
        var dns = e.target.closest && e.target.closest('[data-ush-devdns]');
        if (dns) {
            // the Privacy tab reads the device from the address when it starts
            e.preventDefault();
            location.hash = 'privacy&dev=' + dns.getAttribute('data-ush-devdns');
            location.reload();
            return;
        }
        var dv = e.target.closest && e.target.closest('[data-ush-dev]');
        if (dv && !(e.target.closest('button, a'))) {
            toggleDevice(dv.getAttribute('data-ush-dev'));
            return;
        }
        var fx = e.target.closest && e.target.closest('[data-ush-fix]');
        if (fx) {
            fix(fx.getAttribute('data-ush-fix'));
            return;
        }
        var ck = e.target.closest && e.target.closest('[data-ush-check]');
        if (ck) {
            runCheck(ck.getAttribute('data-ush-check'));
            q('check-card').scrollIntoView({ block: 'nearest', behavior: 'smooth' });
            return;
        }
        var fl = e.target.closest && e.target.closest('[data-ush-filter]');
        if (fl) {
            S.filter = fl.getAttribute('data-ush-filter');
            root.querySelectorAll('[data-ush-filter]').forEach(function (b) {
                b.classList.toggle('is-active', b === fl);
            });
            renderRecent();
        }
    }

    /* ------------------------------------------------------------- start */
    build();
    sections();
    Promise.all([load(), loadHits(), loadAlerts(), loadPrivacy()]).then(function () {
        poll();
        var m = /[#&]check=([0-9a-fA-F:.]+)/.exec(location.hash);
        if (m) {
            runCheck(m[1]);
            q('check-card').scrollIntoView({ block: 'start' });
        }
    });
    loadNames();
    document.addEventListener('visibilitychange', function () {
        if (!document.hidden) {
            load();
        }
    });
}());
