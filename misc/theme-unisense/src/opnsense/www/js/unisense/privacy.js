/*
 * UniSense for OPNsense — Lobby: Privacy
 * (c) Ox1d3x3 — BSD 2-Clause License
 *
 * Ad and tracker blocking for every device: built in (a policy in Unbound's
 * own blocklist, with its query statistics) or an AdGuard Home server. One
 * dashboard either way: queries, share blocked, the last 24 hours, top
 * blocked / domains / devices, the query log with allow / block buttons, the
 * blocking level, your own rules, and protection against devices that try to
 * use their own DNS.
 *
 * Data: /api/unisense/privacy/* (models/OPNsense/Unisense/Privacy.php,
 * scripts/unisense/privacy.py).
 */
(function () {
    'use strict';

    var root = document.getElementById('upv');
    if (!root) {
        return;
    }

    var API = '/api/unisense/privacy/';
    var POLL_MS = 20000;
    var CH = window.UniSenseChart;

    var T = {};
    Object.keys(root.dataset).forEach(function (k) {
        if (k.indexOf('t') === 0 && k.length > 1) {
            T[k.charAt(1).toLowerCase() + k.slice(2)] = root.dataset[k];
        }
    });
    function t(key, fallback) {
        return T[key] || fallback;
    }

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
        if (n >= 1000000) {
            return (n / 1000000).toFixed(1) + 'M';
        }
        return n >= 10000 ? (n / 1000).toFixed(n >= 100000 ? 0 : 1) + 'k' : String(n);
    }

    function setHtml(el, html) {
        if (el && el.__upvHtml !== html) {
            el.innerHTML = html;
            el.__upvHtml = html;
        }
    }

    function q(name) {
        return root.querySelector('[data-upv="' + name + '"]');
    }

    function clock(ts) {
        var d = new Date(ts * 1000);
        return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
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

    function fetchJson(url, timeoutMs) {
        var ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
        var timer = ctrl ? setTimeout(function () { ctrl.abort(); }, timeoutMs || 30000) : null;
        return fetch(url, { credentials: 'same-origin', headers: { 'Accept': 'application/json' }, signal: ctrl ? ctrl.signal : undefined })
            .then(function (r) {
                return r.ok ? r.json().then(plain).catch(function () { return null; }) : null;
            })
            .catch(function () { return null; })
            .then(function (v) {
                if (timer) {
                    clearTimeout(timer);
                }
                return v;
            }).then(window.UniSenseSettled);
    }

    /* POST through jQuery so OPNsense's CSRF header is added */
    var SAVE = { sent: 0, open: 0 };           // changes sent so far, and those not answered yet

    function post(url, body) {
        var change = 1;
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
                contentType: 'application/json; charset=utf-8', global: false, timeout: 120000,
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

    var LEVELS = [
        ['light', 'Light', 'Ads and trackers that are clearly bad, plus the worst malware. Almost nothing breaks.'],
        ['balanced', 'Balanced', 'Ads, trackers, telemetry and malware (hagezi Pro + threat feeds). Recommended.'],
        ['strict', 'Strict', 'Everything in Balanced plus aggressive tracking and badware hosters. Some sites may need an allow.']
    ];
    var EXTRAS = {
        scams: ['Scams and fake shops', 'Known scam, fake-shop and phishing domains.'],
        popups: ['Pop-up ads', 'Pop-under and pop-up ad networks.'],
        gambling: ['Gambling', 'Betting and casino sites.'],
        social: ['Social networks', 'Facebook, Instagram, TikTok, X and others, for the whole network.'],
        adult: ['Adult content', 'Adult sites (OISD NSFW).'],
        bypass: ['DNS-over-HTTPS, VPN and proxy services', 'Stops apps and browsers using their own encrypted DNS. Also blocks public VPN and proxy services: leave off if you use one.']
    };

    var S = { settings: null, info: null, sum: null, log: null, names: {}, filter: 'all', search: '', dev: '', timer: null, busy: false,
        live: false, liveTimer: null, fresh: {}, open: '', why: {}, shown: [] };
    var LIVE_MS = 3000;
    /* #privacy&dev=10.10.0.20 (from the Network Map): open the query log on that device */
    var hashDev = /[#&]dev=([0-9a-fA-F:.]{2,45})(?:&|$)/.exec(location.hash);
    if (hashDev) {
        S.dev = hashDev[1];
    }
    /* blocked services: generic icons per group (no brand logos) */
    var SVC_GROUPS = [['social', 'Social', 'fa-users'], ['messaging', 'Messaging', 'fa-comment'], ['video', 'Video and streaming', 'fa-play'],
        ['games', 'Games', 'fa-cubes'], ['ai', 'AI chat', 'fa-wand-magic-sparkles']];

    /* ------------------------------------------------------------ skeleton */
    function card(name, title, sub, body, head) {
        return '<div class="utm-card ush-card" data-upv="' + name + '-card"><div class="utm-card-head"><b>' + esc(title) + '</b>' + (head || '') + '</div>' +
            (sub ? '<p class="ush-help">' + esc(sub) + '</p>' : '') + '<div data-upv="' + name + '">' + (body || '') + '</div></div>';
    }

    function build() {
        root.innerHTML =
            '<div class="utm-head"><span class="ush-state" data-upv="state"></span><span class="utm-db" data-upv="sub"></span>' +
            '<span class="utm-head-actions"><a class="btn btn-default btn-sm" data-upv="agh-link" target="_blank" rel="noopener" hidden>' +
            '<i class="fa fa-arrow-up-right-from-square fa-fw"></i> <span>AdGuard Home</span></a></span></div>' +
            '<div class="utm-banner is-error" data-upv="banner" hidden></div>' +
            '<div data-upv="setup"></div>' +
            '<div data-upv="dash" hidden>' +
            '<div class="utm-stats ush-stats" data-upv="stats"></div>' +
            '<div class="utm-card upv-chart-card"><div class="utm-card-head"><b data-upv="period">' + esc(t('last24', 'last 24 hours')) + '</b>' +
            '<span class="upv-legend">' + CH.legend([['is-1', 'queries'], ['is-2', 'blocked']]) + '</span></div><div class="upv-chart" data-upv="chart"></div></div>' +
            '<div class="ush-grid"><div class="ush-col">' +
            '<div class="upv-pair">' + card('top-blocked', t('topBlocked', 'Top blocked'), '', '') + card('top-domains', t('topDomains', 'Top domains'), '', '') + '</div>' +
            card('log', t('log', 'Query log'), '', '',
                '<button type="button" class="btn btn-default btn-xs upv-live" data-upv-live aria-pressed="false" ' +
                'title="Show new lookups as they happen"><span class="upv-live-dot" aria-hidden="true"></span> Live</button>' +
                '<span class="ush-seg"><button type="button" class="is-active" data-upv-filter="all">All</button>' +
                '<button type="button" data-upv-filter="blocked">Blocked</button></span>' +
                '<select class="form-control upv-dev" data-upv="dev" aria-label="Show one device"><option value="">All devices</option></select>' +
                '<input type="search" class="form-control upv-search" data-upv="search" placeholder="Domain or device" aria-label="Filter the query log by domain or device">') +
            card('clients', t('topClient', 'Busiest device') + 's', '', '') +
            '</div><div class="ush-col">' +
            card('settings', t('blocking', 'Blocking'), '', '') +
            card('services', t('services', 'Blocked services'), 'Block a whole app on every device with one switch. Gaming platforms are never on this list.', '') +
            card('health', t('health', 'List health'), 'The lists Unbound blocks with: how big, what each adds of its own, and whether they still update.', '',
                '<button type="button" class="btn btn-default btn-xs" data-upv="health-check"><i class="fa fa-rotate"></i> Check again</button>') +
            card('rules', t('rules', 'Your rules'), 'Domains you allow are never blocked; domains you block are blocked with all their subdomains.', '') +
            card('bypass', t('bypass', 'Stop devices going around it'), 'Some devices and apps ignore your DNS: hard-coded servers (8.8.8.8), DNS-over-TLS, DNS-over-HTTPS.', '') +
            '</div></div></div>';
        root.addEventListener('click', onClick);
        root.addEventListener('change', function (e) {
            if (e.target === q('dev')) {
                S.dev = e.target.value;
                renderLog();
                return;
            }
            onChange(e);
        });
        root.addEventListener('input', function (e) {
            if (e.target === q('search')) {
                S.search = e.target.value.trim().toLowerCase();
                renderLog();
            }
        });
        /* on the way down (true): OPNsense's layout gives every form that is there when the page is ready a handler
           that stops the event. A form drawn just before that never let it bubble up to here: a dead button */
        root.addEventListener('submit', function (e) {
            e.preventDefault();
            var f = e.target.getAttribute('data-upv-form');
            if (f === 'rule') {
                var inp = e.target.querySelector('input');
                var act = (e.submitter && e.submitter.getAttribute('data-upv-act')) || 'block';
                domain(inp.value.trim(), act).then(function (ok) {
                    if (ok) {
                        inp.value = '';
                    }
                });
            } else if (f === 'bp') {
                save({ bp_address: e.target.bp_address.value.trim() }, 'bp-msg').then(loadBlockPage);
            } else if (f === 'agh') {
                saveAgh(e.target);
            }
        }, true);
    }

    /* ------------------------------------------------------------ loading */
    function load() {
        var ask = function () { return fetchJson(API + 'get', 30000); };
        return upToDate(ask).then(function (d) {
            if (!d || !d.settings) {
                var b = q('banner');
                b.hidden = false;
                setHtml(b, '<i class="fa fa-triangle-exclamation"></i> ' + esc(t('error', 'Could not read Privacy.')));
                return;
            }
            S.settings = d.settings;
            S.info = d.info;
            render();
        });
    }

    /* list health: worked out on the firewall once per list change (a few seconds the first time) */
    function loadHealth(force) {
        if (!S.settings || S.settings.provider !== 'unbound' || S.healthBusy) {
            return;
        }
        S.healthBusy = true;
        S.healthAt = Date.now();
        renderHealth();
        fetchJson(API + 'lists' + (force ? '?force=1' : ''), 300000).then(function (r) {
            S.healthBusy = false;
            S.health = r || { ok: false, error: 'Could not check the lists.' };
            renderHealth();
        });
    }

    function ago(ts) {
        var s = Math.max(0, Date.now() / 1000 - ts);
        if (s < 3600) {
            return Math.max(1, Math.round(s / 60)) + ' min ago';
        }
        return s < 172800 ? Math.round(s / 3600) + ' h ago' : Math.round(s / 86400) + ' days ago';
    }

    function renderHealth() {
        var c = q('health-card');
        if (!c) {
            return;
        }
        c.hidden = !S.settings || S.settings.provider !== 'unbound';
        var h = S.health;
        var btn = q('health-check');
        if (btn) {
            btn.disabled = !!S.healthBusy;
        }
        if (S.healthBusy && !h) {
            setHtml(q('health'), '<p class="upv-note"><i class="fa fa-spinner fa-spin"></i> Reading the lists (a few seconds)…</p>');
            return;
        }
        if (!h || !h.ok) {
            setHtml(q('health'), '<p class="upv-note">' + esc((h && h.error) || '') + '</p>');
            return;
        }
        var lists = (h.lists || []).slice().sort(function (a, b) { return (b.domains || 0) - (a.domains || 0); });
        if (!lists.length) {
            setHtml(q('health'), '<p class="upv-note">' + esc(h.note || 'No lists yet.') + '</p>');
            return;
        }
        var name = function (code) {
            var x = lists.filter(function (l) { return l.code === code; })[0];
            return x ? x.name || code : code;
        };
        var hn = function (n) {
            return n < 10000 ? Number(n || 0).toLocaleString() : num(n);
        };
        /* the share of blocked names that more than one list carries */
        var dup = h.distinct ? Math.round(100 * (h.multi || 0) / h.distinct) : 0;
        var html = '<div class="upv-health-sum"><span><b>' + esc(num(h.distinct)) + '</b> domains blocked</span>' +
            '<span>' + esc(lists.length) + (lists.length === 1 ? ' list' : ' lists') + (dup ? ', ' + dup + '% on more than one' : '') + '</span>' +
            (h.reload && h.reload.seconds !== undefined ? '<span>' + (h.reload.quick ? 'Last list update (quick edit): <b>' : 'Last rebuild of the lists: <b>') +
                esc(h.reload.seconds) + ' s</b>, ' + esc(ago(h.reload.at)) + '</span>' : '') +
            '</div>';
        var STATE = { ok: ['is-ok', 'Up to date'], old: ['is-old', 'Due for its daily refresh'], stale: ['is-warn', 'Not updating: the last download failed'],
            missing: ['is-bad', 'Never downloaded'], empty: ['is-bad', 'Empty'] };
        html += '<table class="upv-health"><thead><tr><th>List</th><th class="num">Domains</th><th class="num" title="Domains no other list has">Own</th><th>Updated</th></tr></thead><tbody>' +
            lists.map(function (l) {
                var st = STATE[l.state] || STATE.ok;
                return '<tr><td title="' + esc((l.name || l.code) + ' · ' + l.url) + '"><span class="upv-hdot ' + st[0] + '"></span>' + esc(l.name || l.code) + '</td>' +
                    '<td class="num">' + esc(hn(l.domains || 0)) + '</td><td class="num">' + esc(hn(l.unique || 0)) + '</td>' +
                    '<td class="upv-hwhen ' + (l.state !== 'ok' ? st[0] : '') + '" title="' + esc(st[1]) + '">' +
                    (l.state === 'missing' || l.state === 'empty' ? esc(st[1]) : l.updated ? esc(ago(l.updated)) : '&mdash;') + '</td></tr>';
            }).join('') + '</tbody></table>';
        /* a list (almost) inside the others only makes every reload heavier */
        /* only for lists an extra switch adds: the level's lists come back with every save */
        var tips = lists.filter(function (l) {
            return /^extra:/.test(l.from || '') && l.domains >= 1000 && lists.length > 1 && l.unique / l.domains < 0.05;
        }).map(function (l) {
            var best = Object.keys(l.shared || {}).sort(function (a, b) { return l.shared[b] - l.shared[a]; })[0];
            var pct = Math.floor(100 * (l.domains - l.unique) / l.domains);
            var extra = EXTRAS[l.from.slice(6)];
            return '<li><b>' + esc(l.name || l.code) + '</b> adds only ' + esc(hn(l.unique)) + ' domains of its own: ' + pct +
                '% of it is already in the other lists' + (best ? ' (most in ' + esc(name(best)) + ')' : '') + '. Switching off <b>' +
                esc(extra ? extra[0] : l.from.slice(6)) + '</b> under Blocking would make every rebuild lighter and block nearly the same.</li>';
        });
        var stale = lists.filter(function (l) { return l.state === 'stale'; });
        if (stale.length) {
            tips.unshift('<li><b>' + esc(stale.map(function (l) { return l.name || l.code; }).join(', ')) + '</b> could not be downloaded for a while; Unbound keeps using the last copy. Check the firewall can reach the list\'s address.</li>');
        }
        if (tips.length) {
            html += '<ul class="upv-health-tips">' + tips.join('') + '</ul>';
        }
        html += '<p class="upv-note">Counted by name, before wildcards. Checked ' + esc(ago(h.at)) + (h.took ? ' in ' + esc(h.took) + ' s' : '') + '.</p>';
        setHtml(q('health'), html);
    }

    function loadData() {
        if (!S.settings || S.settings.provider === 'off') {
            return Promise.resolve();
        }
        return Promise.all([fetchJson(API + 'summary', 60000), fetchJson(API + 'log/300', 60000)]).then(function (r) {
            // a refresh that failed keeps the last good numbers on screen (the error shows in the banner)
            var good = S.sum && S.sum.ok && S.sum.provider === S.settings.provider;
            S.sumError = r[0] && r[0].ok ? '' : ((r[0] && r[0].error) || 'Could not read the statistics.');
            S.sum = r[0] && r[0].ok ? r[0] : (good ? S.sum : r[0]);
            S.log = r[1] && r[1].ok ? r[1].rows : (S.log || []);
            S.newest = Math.max.apply(null, [S.newest || 0].concat((S.log || []).map(function (x) { return x.t || 0; })));
            renderDash();
        });
    }

    function loadBlockPage() {
        if (!S.settings || !S.settings.bp_enabled) {
            return Promise.resolve();
        }
        // it (re)starts in the background after a save: ask a few times until it answers
        var tries = 0;
        function ask() {
            return fetchJson(API + 'blockpage', 15000).then(function (d) {
                S.bp = d || {};
                renderBypass();
                if (S.settings.bp_enabled && !(d && d.running) && ++tries < 8) {
                    return new Promise(function (r) {
                        setTimeout(r, 1500);
                    }).then(ask);
                }
            });
        }
        return ask();
    }

    function loadNames() {
        Promise.all([fetchJson('/api/diagnostics/interface/get_arp', 20000), fetchJson('/api/unisense/networkmap/search_device')]).then(function (r) {
            var labels = {};
            ((r[1] && r[1].rows) || []).forEach(function (l) {
                if (l && l.mac && l.name) {
                    labels[String(l.mac).toLowerCase()] = l.name;
                }
            });
            (Array.isArray(r[0]) ? r[0] : ((r[0] && r[0].rows) || [])).forEach(function (a) {
                if (a && a.ip) {
                    var n = labels[String(a.mac || '').toLowerCase()] || a.hostname || '';
                    if (n && n !== '?') {
                        S.names[a.ip] = n;
                    }
                }
            });
            renderDash();
        });
    }

    /* Live: ask for the lookups since the newest shown, every 3 s, while the page is in view */
    function rowKey(r) {
        return r.t + ' ' + (r.ip || r.client) + ' ' + r.domain + ' ' + (r.type || '');
    }

    function liveTick() {
        clearTimeout(S.liveTimer);
        if (!S.live) {
            return;
        }
        if (document.hidden || root.offsetParent === null) {
            S.liveTimer = setTimeout(liveTick, LIVE_MS);
            return;
        }
        fetchJson(API + 'log/200/' + (S.newest || 0), 15000).then(function (d) {
            if (d && d.ok && d.rows && d.rows.length) {
                var have = {};
                (S.log || []).forEach(function (r) {
                    have[rowKey(r)] = 1;
                });
                var add = d.rows.filter(function (r) {
                    return !have[rowKey(r)];
                });
                if (add.length) {
                    S.fresh = {};
                    add.forEach(function (r) {
                        S.fresh[rowKey(r)] = 1;
                        S.newest = Math.max(S.newest || 0, r.t || 0);
                    });
                    S.log = add.concat(S.log || []).slice(0, 600);
                    renderLog();
                }
            }
            S.liveTimer = setTimeout(liveTick, LIVE_MS);
        });
    }

    function setLive(on) {
        S.live = on;
        var b = root.querySelector('[data-upv-live]');
        if (b) {
            b.classList.toggle('is-on', on);
            b.setAttribute('aria-pressed', on ? 'true' : 'false');
        }
        if (on) {
            liveTick();
        } else {
            clearTimeout(S.liveTimer);
        }
    }

    /* the reason under a result: what blocked it (or let it through) and for whom */
    function whyText(r) {
        var w = r.why || {};
        var bits = [];
        if (w.why && (r.blocked || ['allow', 'gaming', 'local'].indexOf(w.kind) !== -1)) {
            bits.push(w.why + (w.rule && w.rule !== r.domain && w.kind !== 'list' ? ' (' + w.rule + ')' : ''));
        }
        if (r.blocked && w.scope) {
            bits.push(w.scope);
        }
        if (!r.blocked && !bits.length) {
            bits.push((r.source || 'Allowed') + (r.ms ? ' · ' + r.ms + ' ms' : ''));
        }
        return bits.join(' · ');
    }

    /* "Why?": ask the firewall which entry, list and policy decide this name for this device now */
    function explain(r) {
        var key = rowKey(r);
        if (S.open === key) {
            S.open = '';
            renderLog();
            return;
        }
        S.open = key;
        var ip = /^[0-9.]+$|:/.test(r.ip || '') ? r.ip : '';
        if (!S.why[key] && S.settings && S.settings.provider === 'unbound') {
            S.why[key] = { loading: true };
            fetchJson(API + 'explain?domain=' + encodeURIComponent(r.domain) + '&client=' + encodeURIComponent(ip), 30000).then(function (d) {
                S.why[key] = d || { ok: false, error: 'No answer from the firewall.' };
                renderLog();
            });
        }
        renderLog();
    }

    function whyPanel(r) {
        var w = r.why || {};
        var e = S.why[rowKey(r)];
        var lines = [];
        var now = e && e.ok;
        var ww = now ? (e.why || {}) : w;
        lines.push('<b>' + esc(ww.why || (r.blocked ? 'Blocked' : 'Allowed')) + '</b>' + (ww.scope ? ' · ' + esc(ww.scope) : ''));
        if (e && e.loading) {
            lines.push('<span class="utm-muted"><i class="fa fa-spinner fa-pulse"></i> Checking the blocklist…</span>');
        } else if (now && e.blocked) {
            lines.push('Blocked for this device right now: it matches <code>' + esc(e.entry) + '</code>' +
                (e.covers_subdomains && e.entry !== e.domain ? ', which covers all of its subdomains' : '') + '.');
        } else if (now) {
            lines.push((r.blocked ? 'Not blocked any more for this device' : 'Not blocked for this device') +
                (ww.kind === 'allow' ? ': your allow list lets <code>' + esc(ww.rule || e.domain) + '</code> through' :
                    e.allowed_by ? ' (' + esc(e.allowed_by) + ')' : '') + '.');
        } else if (e && !e.ok) {
            lines.push('<span class="utm-muted">' + esc(e.error || 'Could not check.') + '</span>');
        }
        if (r.blocked && !(now && !e.blocked)) {
            var how = ww.kind === 'service' ? 'switch ' + (ww.why || '').replace('Blocked service: ', '') + ' off in Blocked services' +
                (ww.scope && ww.scope !== 'every device' ? ' (or in the ' + ww.scope + ')' : '') :
                ww.kind === 'rule' ? 'remove it from Your rules' : 'press Allow: it is then never blocked, on any device';
            lines.push('<span class="utm-muted">To let it through: ' + esc(how) + '.</span>');
        }
        return '<tr class="upv-why-row"><td colspan="5"><div class="upv-why-box">' + lines.map(function (l) {
            return '<div>' + l + '</div>';
        }).join('') + '</div></td></tr>';
    }

    function poll() {
        clearTimeout(S.timer);
        S.timer = setTimeout(function () {
            if (document.hidden || S.busy || root.offsetParent === null) {
                poll();
                return;
            }
            loadData().then(poll);
        }, POLL_MS);
    }

    /* AdGuard Home, Pi-hole and Technitium run on another machine; the page treats them alike */
    var EXT = { adguard: 'AdGuard Home', pihole: 'Pi-hole', technitium: 'Technitium' };

    function isExt(p) {
        return p === 'adguard' || p === 'pihole' || p === 'technitium';
    }

    /* ------------------------------------------------------------- render */
    function render() {
        var s = S.settings;
        var on = s.provider !== 'off';
        var st = q('state');
        st.className = 'ush-state ' + (on ? 'is-on' : 'is-off');
        setHtml(st, '<i class="fa ' + (on ? 'fa-user-shield' : 'fa-user') + ' fa-fw"></i><span>' +
            esc(on ? (s.provider === 'adguard' ? t('onAdguard', 'AdGuard Home') : s.provider === 'pihole' ? t('onPihole', 'Pi-hole') :
                s.provider === 'technitium' ? t('onTechnitium', 'Technitium DNS') :
                t('onUnbound', 'Blocking ads and trackers')) : t('off', 'Ad blocking off')) + '</span>' +
            (on && s.provider === 'unbound' ? '<small>' + esc(levelName(s.level)) + '</small>' : ''));
        var link = q('agh-link');
        link.hidden = !isExt(s.provider) || !s.agh_url;
        if (!link.hidden) {
            link.href = s.provider === 'pihole' && !/\/admin\/?$/.test(s.agh_url) ? s.agh_url.replace(/\/$/, '') + '/admin/' : s.agh_url;
            var lt = link.querySelector('span');
            if (lt) {
                lt.textContent = 'Open ' + EXT[s.provider];
            }
        }
        q('dash').hidden = !on;
        renderSetup();
        if (on) {
            renderSettings();
            renderServices();
            renderHealth();
            if (!S.healthAt) {
                loadHealth(false);
            }
            renderRules();
            renderBypass();
            renderDash();
        }
    }

    function levelName(l) {
        for (var i = 0; i < LEVELS.length; i++) {
            if (LEVELS[i][0] === l) {
                return LEVELS[i][1];
            }
        }
        return l;
    }

    /* the address and login of AdGuard Home, Pi-hole or Technitium (kind); the same three settings hold each */
    function aghFields(s, kind) {
        kind = kind || (isExt(s.provider) ? s.provider : 'adguard');
        var ph = kind === 'pihole', td = kind === 'technitium';
        var saved = s.provider === kind;
        return '<form class="upv-agh" data-upv-form="agh" data-upv-kind="' + kind + '">' +
            '<label class="ush-field"><span>Address</span><input class="form-control" name="agh_url" placeholder="' +
            (ph ? 'http://192.168.1.10' : td ? 'http://192.168.1.20:5380' : 'http://192.168.1.5:3000') + '" value="' + esc(saved || !isExt(s.provider) ? s.agh_url : '') + '"></label>' +
            '<div class="upv-two">' + (ph ? '' : '<label class="ush-field"><span>' + (td ? 'User name (none for an API token)' : 'User name') +
                '</span><input class="form-control" name="agh_user" autocomplete="off" value="' + esc(saved ? s.agh_user : '') + '"></label>') +
            '<label class="ush-field"><span>' + (ph ? 'Password or app password' : td ? 'Password or API token' : 'Password') +
            '</span><input class="form-control" type="password" name="agh_pass" autocomplete="new-password" placeholder="' +
            (s.agh_pass && saved ? '•••••••• saved' : '') + '"></label></div>' +
            (ph ? '<p class="upv-note">Pi-hole 6 or later. An app password (Pi-hole: Settings → Web interface / API) is best: it works even with two-factor sign-in.</p>' : '') +
            (td ? '<p class="upv-note">Its web console address (port 5380). An API token (your user menu → Create API Token) is best: leave the user name empty. ' +
                'Profiles and allows for one device use its “Advanced Blocking” app, the query log its “Query Logs (Sqlite)” app (both free, in Apps → App Store).</p>' : '') +
            '<div class="ush-row"><button type="submit" class="btn btn-primary btn-sm">Save and connect</button>' +
            '<span class="ush-msg" data-upv="agh-msg"></span></div></form>';
    }

    function renderSetup() {
        var s = S.settings;
        var el = q('setup');
        if (s.provider !== 'off') {
            setHtml(el, '');
            return;
        }
        var unboundOff = S.info && !S.info.unbound;
        setHtml(el, '<div class="utm-card ush-card upv-setup"><div class="utm-card-head"><b>' + esc(t('setup', 'Block ads and trackers for every device')) + '</b></div>' +
            '<p class="ush-help">' + esc(t('setupHelp', 'Choose where the blocking happens. Nothing changes in your DNS until you switch it on.')) + '</p>' +
            '<div class="upv-choices">' +
            '<div class="upv-choice is-recommended"><span class="upv-choice-tag">Recommended</span><b><i class="fa fa-shield-halved"></i> Built in</b>' +
            '<p>Blocking runs in this firewall\'s own DNS (Unbound): nothing to install, no extra box, a gaming-safe allow list, and a dashboard here.</p>' +
            (unboundOff ? '<p class="ush-err">Unbound DNS is switched off on this firewall: turn it on under Services: Unbound DNS first.</p>' : '') +
            '<button type="button" class="btn btn-primary btn-sm" data-upv-provider="unbound"' + (unboundOff ? ' disabled' : '') + '>Turn on</button></div>' +
            '<div class="upv-choice"><b><i class="fa fa-server"></i> AdGuard Home</b>' +
            '<p>Already run AdGuard Home on another machine? Connect it: its numbers, query log and allow / block show up here.</p>' + aghFields(s, 'adguard') + '</div>' +
            '<div class="upv-choice"><b><i class="fa fa-circle-nodes"></i> Pi-hole</b>' +
            '<p>Already run Pi-hole (6 or later)? Connect it: its numbers, query log, allow / block and blocked services show up here.</p>' + aghFields(s, 'pihole') + '</div>' +
            '<div class="upv-choice"><b><i class="fa fa-tower-broadcast"></i> Technitium DNS</b>' +
            '<p>Already run Technitium DNS Server? Connect it: its numbers, query log, allow / block, blocked services and profiles show up here.</p>' + aghFields(s, 'technitium') + '</div>' +
            '</div><div class="ush-msg" data-upv="setup-msg"></div></div>');
    }

    function stat(icon, title, value, sub, cls) {
        return '<div class="utm-stat ush-stat ' + (cls || '') + '"><span class="utm-stat-icon"><i class="fa ' + icon + '"></i></span>' +
            '<span class="utm-stat-body"><span class="utm-stat-title">' + esc(title) + '</span><span class="utm-stat-value">' + esc(value) + '</span>' +
            '<span class="utm-stat-sub">' + esc(sub) + '</span></span></div>';
    }

    function devLabel(c) {
        var ip = c.ip || c.client;
        var name = c.name || S.names[ip] || (c.client !== ip ? c.client : '');
        return '<span class="utm-dev"><b>' + esc(name || ip) + '</b>' + (name && ip ? '<small>' + esc(ip) + '</small>' : '') + '</span>';
    }

    /* the Filtering switch is drawn with the settings, before AdGuard Home has answered:
       keep it in step with what AdGuard Home says (without redrawing the form) */
    function syncProtection() {
        var d = S.sum;
        /* Technitium: which of its apps are missing (known once it has answered) */
        var apps = root.querySelector('[data-upv="ext-apps"]');
        if (apps && d && d.provider === 'technitium') {
            var need = (d.ok && d.app === false ? ' <b>Install its Advanced Blocking app (Apps → App Store) for profiles and allows for one device.</b>' : '') +
                (d.ok && d.logs === false ? ' Install its “Query Logs (Sqlite)” app for the query log.' : '');
            if (apps.innerHTML !== need) {
                apps.innerHTML = need;
            }
        }
        var el = root.querySelector('[data-upv-set="protection"]');
        if (!el || !d || !isExt(d.provider) || document.activeElement === el) {
            return;
        }
        el.checked = !!d.protection;
        el.disabled = !d.ok;
        var li = el.closest('.ush-feed');
        if (li) {
            li.classList.toggle('is-on', !!d.protection);
        }
    }

    function renderDash() {
        syncProtection();
        var s = S.settings;
        var d = S.sum;
        if (!s || s.provider === 'off') {
            return;
        }
        var banner = q('banner');
        if (d && (!d.ok || S.sumError)) {
            banner.hidden = false;
            setHtml(banner, '<i class="fa fa-circle-info"></i> ' + esc(S.sumError || d.error || 'No data yet.'));
        } else {
            banner.hidden = true;
        }
        if (!d || !d.ok) {
            setHtml(q('stats'), '');
            setHtml(q('chart'), '<div class="utm-empty">…</div>');
            return;
        }
        var top = (d.top_clients || [])[0];
        /* AdGuard Home counts over its own statistics period: hours (24 h or more) or days */
        var days = Math.round((d.period || 86400) / 86400);
        var period = days <= 1 ? t('last24', 'last 24 hours') : t('lastDays', 'last %s days').replace('%s', days);
        var pEl = q('period');
        if (pEl) {
            pEl.textContent = period;
        }
        setHtml(q('stats'),
            stat('fa-arrow-right-arrow-left', t('queries', 'DNS queries'), num(d.total), period, 'is-in') +
            stat('fa-ban', t('blocked', 'Blocked'), num(d.blocked), d.pct + '% of all queries', 'is-out') +
            (d.provider === 'unbound' ? stat('fa-list-check', t('listed', 'Domains on block lists'), num(d.listed), levelName(s.level), 'is-list') :
                d.provider === 'pihole' || d.provider === 'technitium' ? stat('fa-list-check', t('listed', 'Domains on block lists'), num(d.listed || 0), d.protection ? t('blockingOn', 'blocking on') : t('blockingOff', 'blocking OFF'),
                    d.protection ? 'is-list' : 'is-alert') :
                stat('fa-gauge-high', t('speed', 'Average answer'), d.ms === null || d.ms === undefined ? '–' : d.ms + ' ms', d.protection ? 'filtering on' : 'filtering OFF', d.protection ? 'is-list' : 'is-alert')) +
            stat('fa-laptop', t('topClient', 'Busiest device'), top ? (top.name || S.names[top.client] || top.client) : '–',
                top ? num(top.count) + ' queries' : '', 'is-clear'));
        setHtml(q('sub'), isExt(d.provider) ? EXT[d.provider] + ' ' + esc(d.version || '') : 'Unbound DNS · updated every ' + (POLL_MS / 1000) + ' s');
        // chart
        var ser = d.series || [];
        var when = function (x) {
            var at = new Date(x.t * 1000);
            return d.units === 'days' ? at.toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short' }) :
                (days > 1 ? at.toLocaleDateString([], { day: 'numeric', month: 'short' }) + ' ' : '') + at.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        };
        setHtml(q('chart'), ser.length ? CH.lines({
            id: 'dns', sofar: true, y: num, label: num(d.total) + ' DNS queries, ' + num(d.blocked) + ' blocked, ' + period,
            series: [{ cls: 'is-1', vals: ser.map(function (x) { return x.total; }), area: true }, { cls: 'is-2', vals: ser.map(function (x) { return x.blocked; }) }],
            tip: function (i) { return '<b>' + esc(when(ser[i])) + '</b>' + CH.row('is-1', num(ser[i].total), 'queries') + CH.row('is-2', num(ser[i].blocked), 'blocked'); },
            ticks: [0, 1, 2, 3, 4].map(function (n) {
                var i = Math.round(n * (ser.length - 1) / 4);
                return [i, n === 4 ? 'now' : d.units === 'days' ? new Date(ser[i].t * 1000).toLocaleDateString([], { day: 'numeric', month: 'short' }) : when(ser[i])];
            }).filter(function (x, i, all) { return !i || x[0] !== all[i - 1][0]; })
        }) : '<div class="utm-empty">No queries yet.</div>');
        // tops
        setHtml(q('clients'), (d.top_clients || []).length ? '<ul class="upv-list">' + d.top_clients.map(function (c) {
            return '<li>' + devLabel(c) + '<span class="upv-count">' + esc(num(c.count)) + '</span></li>';
        }).join('') + '</ul>' : '<div class="utm-empty">–</div>');
        renderLists();
    }

    /* the lists and the log only (after an Allow / Block), not the whole dashboard */
    function renderLists() {
        var d = S.sum;
        if (d && d.ok) {
            setHtml(q('top-blocked'), list(d.top_blocked, 'allow'));
            setHtml(q('top-domains'), list(d.top_domains, 'block'));
        }
        renderLog();
    }

    function actBtn(dom, act, compact) {
        var done = S.done && S.done[dom];
        if (done) {                      // just allowed / blocked here: say so instead of offering it again
            return '<span class="upv-done is-' + done + '"><i class="fa ' + (done === 'allow' ? 'fa-check' : 'fa-ban') + '"></i>' +
                (compact ? '' : (done === 'allow' ? ' Allowed' : ' Blocked')) + '</span>';
        }
        var label = (act === 'allow' ? 'Never block ' : 'Block ') + dom;
        return '<button type="button" class="btn btn-default btn-xs upv-act" data-upv-domain="' + esc(dom) + '" data-upv-act="' + act + '" title="' +
            esc(label) + '" aria-label="' + esc(label) + '">' + (act === 'allow' ? '<i class="fa fa-check"></i>' : '<i class="fa fa-ban"></i>') +
            (compact ? '' : (act === 'allow' ? ' Allow' : ' Block')) + '</button>';
    }

    /* a blocked line of a known device: allow for everyone, only this device, or its profile */
    function allowMenu(r, key) {
        var done = S.done && S.done[r.domain];
        if (done) {
            return actBtn(r.domain, 'allow', true);
        }
        var name = (r.name || S.names[r.ip] || r.ip || 'this device');
        var items = [['', 'For every device']].concat([['dev:' + r.mac, 'Only for ' + name]]).concat((r.profiles || []).map(function (p) {
            return ['prof:' + p.uuid, 'For the ' + p.name + ' profile'];
        }));
        var open = S.menu === key;
        return '<span class="usr-approve upv-allow-menu"><button type="button" class="btn btn-default btn-xs upv-act" data-upv-menu="' + esc(key) +
            '" aria-haspopup="menu" aria-expanded="' + open + '" title="Never block ' + esc(r.domain) + '…"><i class="fa fa-check"></i> <i class="fa fa-caret-down"></i></button>' +
            '<span class="usr-menu" role="menu"' + (open ? '' : ' hidden') + '>' + items.map(function (x) {
                return '<button type="button" role="menuitem" data-upv-domain="' + esc(r.domain) + '" data-upv-act="allow" data-upv-for="' + esc(x[0]) + '">' +
                    '<i class="fa fa-check"></i> ' + esc(x[1]) + '</button>';
            }).join('') + '</span></span>';
    }

    function list(items, act) {
        if (!items || !items.length) {
            return '<div class="utm-empty">–</div>';
        }
        var max = Math.max.apply(null, items.map(function (x) { return x.count; }).concat([1]));
        return '<ul class="upv-list">' + items.map(function (x) {
            return '<li><span class="upv-dom"><b>' + esc(x.domain) + '</b>' + (x.list ? '<small>' + esc(x.list) + '</small>' : '') +
                '<i class="upv-meter ' + (act === 'allow' ? 'is-blocked' : '') + '" style="width:' + Math.round(100 * x.count / max) + '%"></i></span>' +
                '<span class="upv-count">' + esc(num(x.count)) + '</span>' + actBtn(x.domain, act) + '</li>';
        }).join('') + '</ul>';
    }

    function renderLog() {
        renderDevPick();
        if (hashDev && S.log && !S.shown) {
            S.shown = true;                  // came for this device's queries: show them
            var lc = q('log-card');
            if (lc && lc.scrollIntoView) {
                lc.scrollIntoView({ block: 'start' });
            }
        }
        var rows = (S.log || []).filter(function (r) {
            if (S.filter === 'blocked' && !r.blocked) {
                return false;
            }
            if (S.dev && (r.ip || r.client) !== S.dev) {
                return false;
            }
            if (S.search) {
                var hay = (r.domain + ' ' + r.client + ' ' + (r.ip || '') + ' ' + (S.names[r.ip || r.client] || '') + ' ' + whyText(r)).toLowerCase();
                return hay.indexOf(S.search) !== -1;
            }
            return true;
        }).slice(0, 150);
        S.shown = rows;
        setHtml(q('log'), rows.length ? '<div class="utm-table-wrap upv-log-wrap"><table class="utm-table ush-table"><thead><tr><th>Time</th><th>Device</th>' +
            '<th>Domain</th><th>Result</th><th></th></tr></thead><tbody>' + rows.map(function (r, i) {
            var key = rowKey(r);
            var why = whyText(r);
            return '<tr class="' + (r.blocked ? 'is-blocked' : '') + (S.fresh[key] ? ' is-new' : '') + (S.open === key ? ' is-open' : '') + '">' +
                '<td class="ush-nowrap utm-muted">' + esc(clock(r.t)) + '</td>' +
                '<td>' + devLabel(r) + '</td><td class="upv-domain"><button type="button" class="upv-dom-btn" data-upv-why="' + i + '" aria-expanded="' +
                (S.open === key) + '" title="Why was this ' + (r.blocked ? 'blocked' : 'allowed') + '?">' + esc(r.domain) + '</button>' +
                (r.type ? '<small>' + esc(r.type) + '</small>' : '') + '</td>' +
                '<td>' + (r.blocked ? '<span class="ush-tag is-both">Blocked</span>' + (why ? '<small class="upv-why" title="' + esc(why) + '">' + esc(why) + '</small>' : '') :
                    '<span class="utm-muted upv-why-pass" title="' + esc(why) + '">' + esc(why) + '</span>') + '</td>' +
                '<td class="ush-c-act">' + (r.blocked && r.mac ? allowMenu(r, key) : actBtn(r.domain, r.blocked ? 'allow' : 'block', true)) + '</td></tr>' +
                (S.open === key ? whyPanel(r) : '');
        }).join('') + '</tbody></table></div>' : '<div class="utm-empty">No queries' + (S.search || S.dev || S.filter !== 'all' ? ' match.' : ' yet.') +
            (S.live ? ' Watching for new ones…' : '') + '</div>');
    }

    /* the device picker of the query log: every device seen in it, busiest first */
    function renderDevPick() {
        var sel = q('dev');
        if (!sel) {
            return;
        }
        var count = {};
        var names = {};
        (S.log || []).forEach(function (r) {
            var ip = r.ip || r.client;
            count[ip] = (count[ip] || 0) + 1;
            names[ip] = r.name || S.names[ip] || (r.client !== ip ? r.client : '') || names[ip] || '';
        });
        if (S.dev && !count[S.dev]) {
            count[S.dev] = 0;                // keep the choice while it has no queries in view
        }
        var ips = Object.keys(count).sort(function (a, b) {
            return count[b] - count[a] || (names[a] || a).localeCompare(names[b] || b);
        });
        var key = ips.join(',');
        if (sel.getAttribute('data-keys') !== key) {
            sel.setAttribute('data-keys', key);
            sel.innerHTML = '<option value="">All devices</option>' + ips.map(function (ip) {
                return '<option value="' + esc(ip) + '">' + esc(names[ip] ? names[ip] + ' (' + ip + ')' : ip) + '</option>';
            }).join('');
        }
        sel.value = S.dev;
        sel.classList.toggle('is-set', !!S.dev);
    }

    function svcName(id) {
        var x = ((S.info && S.info.services) || []).filter(function (v) {
            return v.id === id;
        })[0];
        return x ? x.name : id;
    }

    function renderServices() {
        var s = S.settings;
        var catalog = (S.info && S.info.services) || [];
        var on = s.services || [];
        var ph = s.provider === 'pihole' || s.provider === 'technitium';
        var html = '<ul class="ush-feeds"><li class="ush-feed' + (s.safesearch && !ph ? ' is-on' : '') + '">' + sw('safesearch', s.safesearch && !ph, ph) +
            '<span class="ush-feed-body"><span class="ush-feed-name"><i class="fa fa-magnifying-glass"></i> Safe Search</span><small>' +
            esc(s.provider === 'adguard' ? 'Google, Bing, DuckDuckGo and YouTube show family-safe results (set in AdGuard Home).' :
                ph ? EXT[s.provider] + ' has no Safe Search of its own: the built-in blocking and AdGuard Home have one.' :
                'Google, Bing, DuckDuckGo and YouTube show family-safe results, for every device.') + '</small></span></li></ul>';
        if (s.provider === 'unbound' && S.info && S.info.safesearch_core && !s.safesearch) {
            html += '<p class="upv-note">Safe Search is already on in Unbound\'s own settings.</p>';
        }
        if (s.provider === 'unbound' && on.indexOf('youtube') !== -1 && (s.safesearch || (S.info && S.info.safesearch_core))) {
            html += '<p class="upv-note">Safe Search answers www.youtube.com itself (with its family-safe version), so the YouTube website still opens. ' +
                'Switch Safe Search off to block YouTube completely.</p>';
        }
        html += SVC_GROUPS.map(function (g) {
            var items = catalog.filter(function (x) {
                return x.group === g[0];
            });
            return items.length ? '<div class="upv-svc-group"><span class="upv-svc-head">' + esc(g[1]) + '</span><div class="upv-svcs">' + items.map(function (x) {
                var is = on.indexOf(x.id) !== -1;
                return '<button type="button" class="upv-svc' + (is ? ' is-on' : '') + '" data-upv-svc="' + esc(x.id) + '" aria-pressed="' + is + '"' +
                    ' title="' + esc((is ? 'Blocked: ' : 'Block ') + x.name + ' (' + x.domains + ' domains)') + '">' +
                    '<i class="fa ' + g[2] + ' fa-fw"></i><span>' + esc(x.name) + '</span><i class="fa ' + (is ? 'fa-ban' : 'fa-plus') + ' upv-svc-state"></i></button>';
            }).join('') + '</div></div>' : '';
        }).join('');
        if (s.provider === 'adguard') {
            html += '<p class="upv-note">Set in AdGuard Home\'s Blocked services; ones you picked there yourself stay as they are.</p>';
        } else if (s.provider === 'technitium') {
            html += '<p class="upv-note">Added to Technitium\'s Blocked zones (each covers the domain and its subdomains); names you had there already stay yours.</p>';
        } else if (ph) {
            html += '<p class="upv-note">Added to Pi-hole as wildcard rules in its default group (comment “UniSense service: …”); your own rules there stay as they are.</p>';
        }
        setHtml(q('services'), html + '<div class="ush-msg" data-upv="svc-msg"></div>');
    }

    function sw(name, on, disabled, title) {
        return '<label class="ush-switch ush-switch-sm"' + (title ? ' title="' + esc(title) + '"' : '') + '><input type="checkbox" data-upv-set="' + name + '"' +
            (on ? ' checked' : '') + (disabled ? ' disabled' : '') + '><span></span></label>';
    }

    function renderSettings() {
        var s = S.settings;
        var info = S.info || { extras: [] };
        var html = '<div class="upv-provider"><span>Provider</span><span class="ush-seg">' +
            [['unbound', 'Built in'], ['adguard', 'AdGuard Home'], ['pihole', 'Pi-hole'], ['off', 'Off']].map(function (p) {
                return '<button type="button" data-upv-provider="' + p[0] + '"' + (s.provider === p[0] ? ' class="is-active"' : '') + '>' + p[1] + '</button>';
            }).join('') + '</span></div>';
        if (S.aghForm && s.provider !== S.aghForm) {
            html += '<p class="upv-note">Enter your ' + EXT[S.aghForm] + ' server. Blocking moves there when you save; until then nothing changes.</p>' + aghFields(s, S.aghForm);
        }
        if (s.provider === 'unbound') {
            html += '<div class="upv-levels">' + LEVELS.map(function (l) {
                return '<button type="button" class="upv-level' + (s.level === l[0] ? ' is-active' : '') + '" data-upv-level="' + l[0] + '"><b>' + esc(l[1]) + '</b><small>' + esc(l[2]) + '</small></button>';
            }).join('') + '</div>';
            html += '<ul class="ush-feeds">' + Object.keys(EXTRAS).filter(function (x) {
                return info.extras.indexOf(x) !== -1;
            }).map(function (x) {
                var on = s.extras.indexOf(x) !== -1;
                return '<li class="ush-feed' + (on ? ' is-on' : '') + '">' + sw('extra:' + x, on) +
                    '<span class="ush-feed-body"><span class="ush-feed-name">' + esc(EXTRAS[x][0]) + '</span><small>' + esc(EXTRAS[x][1]) + '</small></span></li>';
            }).join('') + '<li class="ush-feed' + (s.gaming ? ' is-on' : '') + '">' + sw('gaming', s.gaming) +
                '<span class="ush-feed-body"><span class="ush-feed-name"><i class="fa fa-gamepad"></i> Gaming-safe</span><small>' +
                esc(t('gaming', 'Logins, stores, matchmaking, anti-cheat and voice are never blocked.')) + '</small></span></li></ul>' +
                '<p class="upv-note">Shown in <i>Services: Unbound DNS: Blocklist</i> as the policy “UniSense Privacy”' +
                (S.info && S.info.policies > 1 ? '; your other policies there keep working.' : '.') + ' Lists are downloaded and refreshed by Unbound.</p>';
        } else if (isExt(s.provider)) {
            var d = S.sum || {};
            html += (S.aghForm && S.aghForm !== s.provider ? '' : aghFields(s)) +
                '<ul class="ush-feeds"><li class="ush-feed' + (d.protection ? ' is-on' : '') + '">' + sw('protection', !!d.protection, !d.ok) +
                '<span class="ush-feed-body"><span class="ush-feed-name">' + (s.provider === 'adguard' ? 'Filtering' : 'Blocking') + '</span><small>Switch ' +
                EXT[s.provider] + '\'s blocking on or off.</small></span></li></ul>' +
                '<div class="ush-row"><button type="button" class="btn btn-default btn-sm" data-upv-action="gaming"><i class="fa fa-gamepad"></i> Add the gaming-safe allow rules</button>' +
                '<span class="ush-msg" data-upv="gaming-msg"></span></div>' +
                '<p class="upv-note">Block lists are chosen in ' + EXT[s.provider] + ' itself.' +
                (s.provider === 'pihole' ? ' Profiles become Pi-hole groups (“UniSense profile: …”) with their devices as clients: their blocked services and allows apply there; stricter browsing needs the built-in blocking, AdGuard Home or Technitium.' : '') +
                (s.provider === 'technitium' ? ' Profiles and allows for one device become groups (“UniSense profile: …”, “UniSense device: …”) in its Advanced Blocking app, starting from the group the devices had: blocked services, allows and stricter browsing apply there.' +
                    '<span data-upv="ext-apps"></span>' : '') + '</p>';
        }
        setHtml(q('settings'), html + '<div class="ush-msg" data-upv="settings-msg"></div>');
    }

    function renderRules() {
        var s = S.settings;
        var chips = function (arr, act) {
            return arr.map(function (dmn) {
                return '<span class="ush-chip upv-chip is-' + act + '"><i class="fa ' + (act === 'allow' ? 'fa-check' : 'fa-ban') + '"></i><span>' + esc(dmn) + '</span>' +
                    '<button type="button" class="ush-chip-x" data-upv-domain="' + esc(dmn) + '" data-upv-act="remove" aria-label="Remove ' + esc(dmn) + '"><i class="fa fa-xmark"></i></button></span>';
            }).join('');
        };
        var aghNote = s.provider === 'adguard' ? '<p class="upv-note">With AdGuard Home, allow and block go into its own custom rules.</p>' :
            s.provider === 'pihole' ? '<p class="upv-note">With Pi-hole, allow and block go into its domain lists, as wildcards (the domain and its subdomains, comment “UniSense”).</p>' :
            s.provider === 'technitium' ? '<p class="upv-note">With Technitium, allow and block go into its Allowed and Blocked zones (the domain and its subdomains); only the names UniSense added are ever removed.</p>' : '';
        var names = s.allow_for_names || {};
        var scoped = (s.allow_for || []).map(function (item) {
            var p = item.split('|');
            var who = p[0], dmn = p[1] || '';
            var whom = names[who] || (who.indexOf('dev:') === 0 ? who.slice(4) : 'a profile');
            return '<span class="ush-chip upv-chip is-allow is-scoped"><i class="fa ' + (who.indexOf('prof:') === 0 ? 'fa-user-group' : 'fa-laptop') + '"></i>' +
                '<span>' + esc(dmn) + ' <small>· ' + esc(whom) + (who.indexOf('prof:') === 0 ? ' profile' : '') + '</small></span>' +
                '<button type="button" class="ush-chip-x" data-upv-domain="' + esc(dmn) + '" data-upv-act="remove" data-upv-for="' + esc(who) +
                '" aria-label="Remove ' + esc(dmn) + ' for ' + esc(whom) + '"><i class="fa fa-xmark"></i></button></span>';
        }).join('');
        setHtml(q('rules'), (s.provider === 'unbound' ? '<div class="ush-chips">' + (chips(s.allow, 'allow') + chips(s.block, 'block') + scoped ||
            '<span class="utm-muted">No rules yet. Use Allow or Block on a domain, or add one here.</span>') + '</div>' :
            aghNote + (scoped ? '<div class="ush-chips">' + scoped + '</div>' : '')) +
            '<form class="ush-add" data-upv-form="rule"><input type="text" class="form-control" placeholder="example.com" aria-label="Domain" autocomplete="off" spellcheck="false">' +
            '<button type="submit" class="btn btn-default btn-sm" data-upv-act="allow"><i class="fa fa-check"></i> Allow</button>' +
            '<button type="submit" class="btn btn-default btn-sm" data-upv-act="block"><i class="fa fa-ban"></i> Block</button></form>' +
            '<div class="ush-msg" data-upv="rules-msg"></div>');
    }

    function renderBypass() {
        var s = S.settings;
        var info = S.info || { interfaces: [] };
        var unb = s.provider === 'unbound';
        var noRdr = !info.redirect;
        setHtml(q('bypass'), '<div class="upv-ifs"><span>On</span>' + info.interfaces.map(function (i) {
            return '<label class="upv-if"><input type="checkbox" data-upv-if="' + esc(i.name) + '"' + (s.interfaces.indexOf(i.name) !== -1 ? ' checked' : '') + '> ' + esc(i.descr) + '</label>';
        }).join('') + '</div><ul class="ush-feeds">' +
            '<li class="ush-feed' + (s.redirect && unb ? ' is-on' : '') + '">' + sw('redirect', s.redirect && unb, !unb || noRdr) +
            '<span class="ush-feed-body"><span class="ush-feed-name">Send all plain DNS to this firewall</span><small>' +
            (noRdr ? 'Needs OPNsense 26.1 or newer.' : unb ? 'Devices that hard-code 8.8.8.8 or 1.1.1.1 are answered by this firewall instead, so blocking still applies.' :
                'Built in only: with AdGuard Home, point your DHCP DNS at it instead.') + '</small></span></li>' +
            '<li class="ush-feed' + (s.dot ? ' is-on' : '') + '">' + sw('dot', s.dot) +
            '<span class="ush-feed-body"><span class="ush-feed-name">Refuse DNS-over-TLS to other servers</span><small>Port 853 is only allowed to ' +
            (unb ? 'this firewall' : 'your AdGuard Home') + '. Phones (Android Private DNS) then fall back to your DNS.</small></span></li></ul>' +
            (unb ? '<p class="upv-note">DNS-over-HTTPS hides inside normal web traffic: switch on “DNS-over-HTTPS, VPN and proxy services” under Blocking to stop it.</p>' : '') + '<div class="ush-msg" data-upv="bypass-msg"></div>' +
            (unb ? blockPage() : ''));
    }

    function blockPage() {
        var s = S.settings;
        var info = S.info || {};
        var host = 'unblock.' + (info.domain || 'home.arpa');
        var st = S.bp || {};
        return '<div class="upv-bp"><h4><i class="fa fa-hand"></i> Block page</h4><ul class="ush-feeds">' +
            '<li class="ush-feed' + (s.bp_enabled ? ' is-on' : '') + '">' + sw('bp_enabled', s.bp_enabled) +
            '<span class="ush-feed-body"><span class="ush-feed-name">Show a page instead of a broken site</span><small>' +
            'Blocked websites show “Stopped by UniSense Shield”, the reason and a Request to unblock button. Requests arrive in the Requests tab.' +
            '</small></span></li></ul>' +
            (s.bp_enabled ? '<form class="upv-bp-form" data-upv-form="bp">' +
                '<label class="ush-field"><span>Address</span><input class="form-control" name="bp_address" value="' + esc(s.bp_address) + '" spellcheck="false">' +
                '<small>Only the firewall answers on it. Change it if it is on one of your networks.</small></label>' +
                '<label class="ush-field"><span>Certificate authority for HTTPS</span><select class="form-control" data-upv-ca>' +
                '<option value="">None: HTTP only (HTTPS sites show the browser\'s own error)</option>' +
                (info.cas || []).map(function (c) {
                    return '<option value="' + esc(c.refid) + '"' + (c.refid === s.bp_ca ? ' selected' : '') + '>' + esc(c.descr) + '</option>';
                }).join('') + '</select><small>Devices that trust this CA see the page on HTTPS sites too. Others see a certificate warning. ' +
                '<b>Its private key is kept for the block page</b>: best use a CA made only for this (System → Trust → Authorities → Add, “Create an internal Certificate Authority”), not the one that signs your VPN.</small></label>' +
                '<div class="ush-row"><button type="submit" class="btn btn-default btn-sm">Save address</button>' +
                '<a class="btn btn-default btn-sm" href="http://' + esc(host) + '/" target="_blank" rel="noopener"><i class="fa fa-arrow-up-right-from-square"></i> ' + esc(host) + '</a>' +
                '<span class="utm-muted upv-bp-status">' + (st.running ? '<i class="fa fa-circle is-ok"></i> running' + (st.https ? ', HTTP and HTTPS' : ', HTTP only') :
                    (st.ok ? '<i class="fa fa-circle is-off"></i> not running' + (st.taken_by ? ': ' + (st.taken_by === 'lighttpd' ? 'the web GUI of OPNsense' : esc(st.taken_by)) + ' uses this address' : '') : '')) + '</span></div></form>' : '') +
            '<div class="ush-msg" data-upv="bp-msg"></div></div>';
    }

    /* ------------------------------------------------------------- actions */
    function msg(name, text, cls) {
        var el = q(name);
        if (el) {
            el.className = 'ush-msg' + (cls ? ' ' + cls : '');
            el.textContent = text || '';
        }
    }

    function errText(r) {
        if (r && r.validations) {
            return Object.keys(r.validations).map(function (k) { return r.validations[k]; }).join(' ');
        }
        return (r && r.error) || 'Could not save.';
    }

    function save(body, where) {
        S.busy = true;
        msg(where, 'Saving…');
        return post(API + 'set', { privacy: body }).then(function (r) {
            S.busy = false;
            if (r && r.result === 'saved') {
                S.settings = r.settings;
                render();
                var missing = (r.adguard && r.adguard.unknown) || [];
                if (r.left && r.left.ok === false && r.left.left === S.settings.provider) {
                    /* a new address for the same provider: the old one may just have been mistyped */
                    msg(where, 'Saved. The old address could not be reached to take UniSense\'s entries out (' + errText(r.left) +
                        '). If it was mistyped, there is nothing to do; if not, remove the entries named UniSense there.', 'is-ok');
                } else if (r.left && r.left.ok === false) {
                    /* the provider it moved off could not be reached: what UniSense put there is still there */
                    msg(where, 'Saved, but ' + (EXT[r.left.left] || EXT[r.left.from] || 'the provider you left') +
                        ' could not be cleaned: ' + errText(r.left) + '. Remove the entries named UniSense there yourself, or switch back and off again once it is reachable.', 'is-error');
                } else if (r.adguard && r.adguard.ok === false) {
                    msg(where, 'Saved, but ' + (EXT[S.settings.provider] || 'it') + ' did not take it: ' + errText(r.adguard), 'is-error');
                } else if (missing.length) {
                    msg(where, 'Saved. This AdGuard Home version does not know ' + missing.map(svcName).join(', ') + ': update AdGuard Home to block it.', 'is-error');
                } else {
                    msg(where, r.quick ? 'Saved. Unbound picks it up within a minute.' :
                        (r.applied || []).indexOf('dnsbl') !== -1 ? 'Saved. Unbound is loading the lists (a minute the first time).' : 'Saved.', 'is-ok');
                    if ((r.applied || []).indexOf('dnsbl') !== -1) {
                        /* the lists changed: look at them again once Unbound has rebuilt them */
                        clearTimeout(S.healthTimer);
                        S.healthTimer = setTimeout(function () { loadHealth(false); }, 90000);
                    }
                }
                setTimeout(loadData, 1500);
                return true;
            }
            msg(where, errText(r), 'is-error');
            return false;
        });
    }

    function saveAgh(form) {
        var kind = form.getAttribute('data-upv-kind') || 'adguard';
        var body = { provider: kind, agh_url: form.agh_url.value.trim(), agh_user: form.agh_user ? form.agh_user.value.trim() : '' };
        if (form.agh_pass.value) {
            body.agh_pass = form.agh_pass.value;
        }
        msg('agh-msg', 'Connecting…');
        save(body, 'agh-msg').then(function (ok) {
            if (!ok) {
                return;
            }
            S.aghForm = false;
            fetchJson(API + 'test', 20000).then(function (r) {
                var m = root.querySelector('[data-upv-kind="' + kind + '"] [data-upv="agh-msg"]');
                var text = r && r.ok ? 'Connected to ' + EXT[kind] + ' ' + (r.version || '') + '.' : (r && r.error) || 'Could not connect.';
                if (m) {
                    m.textContent = text;
                    m.className = 'ush-msg ' + (r && r.ok ? 'is-ok' : 'is-error');
                } else {
                    msg('agh-msg', text, r && r.ok ? 'is-ok' : 'is-error');
                }
                loadData();
            });
        });
    }

    function domain(dmn, act, who) {
        if (!/^[a-z0-9_.-]+\.[a-z0-9-]{2,}$/i.test(dmn || '')) {
            msg('rules-msg', 'Type a domain such as example.com.', 'is-error');
            return Promise.resolve(false);
        }
        dmn = dmn.toLowerCase();
        if (who) {
            return scopedDomain(dmn, act, who);
        }
        // show it at once: the rule chips and the buttons for this domain; the firewall applies it in the background
        var before = { allow: (S.settings.allow || []).slice(), block: (S.settings.block || []).slice() };
        var without = function (arr) {
            return arr.filter(function (x) {
                return x !== dmn;
            });
        };
        if (S.settings.provider === 'unbound') {
            S.settings.allow = without(before.allow).concat(act === 'allow' ? [dmn] : []);
            S.settings.block = without(before.block).concat(act === 'block' ? [dmn] : []);
            renderRules();
        }
        S.done = S.done || {};
        if (act === 'remove') {
            delete S.done[dmn];
        } else {
            S.done[dmn] = act;
        }
        renderLists();
        msg('rules-msg', (act === 'allow' ? 'Allowing ' : act === 'block' ? 'Blocking ' : 'Removing ') + dmn + '…');
        return post(API + 'domain', { domain: dmn, action: act }).then(function (r) {
            if (r && r.ok) {
                if (r.settings) {
                    S.settings = r.settings;
                    renderRules();
                }
                if (r.note) {
                    msg('rules-msg', dmn + ': ' + r.note, /lets .* through/.test(r.note) ? 'is-error' : 'is-ok');
                    return true;
                }
                msg('rules-msg', dmn + (act === 'allow' ? ' allowed.' : act === 'block' ? ' blocked.' : ' removed.') +
                    (S.settings.provider === 'unbound' ? ' Unbound picks it up in a few seconds.' : ''), 'is-ok');
                return true;
            }
            S.settings.allow = before.allow;
            S.settings.block = before.block;
            delete S.done[dmn];
            renderRules();
            renderLists();
            msg('rules-msg', errText(r), 'is-error');
            return false;
        });
    }

    /* an allow for one device or one profile (or its removal) */
    function scopedDomain(dmn, act, who) {
        var names = S.settings.allow_for_names || {};
        var whom = names[who] ? (who.indexOf('prof:') === 0 ? 'the ' + names[who] + ' profile' : names[who]) :
            (who.indexOf('prof:') === 0 ? 'that profile' : 'that device');
        S.done = S.done || {};
        if (act === 'allow') {
            S.done[dmn] = 'allow';
        }
        renderLists();
        msg('rules-msg', (act === 'allow' ? 'Allowing ' : 'Removing ') + dmn + ' for ' + whom + '…');
        return post(API + 'domain', { domain: dmn, action: act, for: who }).then(function (r) {
            if (r && r.ok) {
                if (r.settings) {
                    S.settings = r.settings;
                    renderRules();
                }
                whom = (S.settings.allow_for_names || {})[who] || whom;
                msg('rules-msg', dmn + (act === 'allow' ? ' allowed for ' : ' no longer allowed for ') + whom + '.' +
                    (S.settings.provider === 'unbound' ? ' Unbound picks it up in a few seconds.' : ''), 'is-ok');
                return true;
            }
            delete S.done[dmn];
            renderLists();
            msg('rules-msg', errText(r), 'is-error');
            return false;
        });
    }

    function onChange(e) {
        var el = e.target;
        var set = el.getAttribute && el.getAttribute('data-upv-set');
        if (set) {
            if (set === 'protection') {
                post(API + 'protection', { on: el.checked ? 1 : 0 }).then(loadData);
            } else if (set.indexOf('extra:') === 0) {
                var x = set.slice(6);
                var ex = S.settings.extras.filter(function (v) { return v !== x; });
                if (el.checked) {
                    ex.push(x);
                }
                save({ extras: ex }, 'settings-msg');
            } else {
                var b = {};
                b[set] = el.checked ? '1' : '0';
                save(b, set === 'gaming' ? 'settings-msg' : set === 'safesearch' ? 'svc-msg' : set === 'bp_enabled' ? 'bp-msg' : 'bypass-msg').then(set === 'bp_enabled' ? loadBlockPage : null);
            }
            return;
        }
        if (el.hasAttribute && el.hasAttribute('data-upv-ca')) {
            save({ bp_ca: el.value }, 'bp-msg').then(loadBlockPage);
            return;
        }
        var ifn = el.getAttribute && el.getAttribute('data-upv-if');
        if (ifn) {
            var ifs = S.settings.interfaces.filter(function (v) { return v !== ifn; });
            if (el.checked) {
                ifs.push(ifn);
            }
            save({ interfaces: ifs }, 'bypass-msg');
        }
    }

    function onClick(e) {
        var c = function (sel) {
            return e.target.closest && e.target.closest(sel);
        };
        var p = c('[data-upv-provider]');
        if (p) {
            var prov = p.getAttribute('data-upv-provider');
            if (isExt(prov) && S.settings.provider !== prov) {
                // connect first (its address and login), instead of switching the blocking to nowhere
                S.aghForm = prov;
                renderSettings();
                var f = root.querySelector('[data-upv-form="agh"][data-upv-kind="' + prov + '"]');
                if (f) {
                    f.agh_url.focus();
                }
                return;
            }
            S.aghForm = false;
            if (prov === 'off' && !window.confirm('Switch ad blocking off? Your rules and settings are kept.')) {
                return;
            }
            save({ provider: prov }, S.settings.provider === 'off' ? 'setup-msg' : 'settings-msg').then(function () {
                loadData();
            });
            return;
        }
        var lv = c('[data-upv-level]');
        if (lv) {
            S.settings.level = lv.getAttribute('data-upv-level');      // highlight it at once
            renderSettings();
            save({ level: lv.getAttribute('data-upv-level') }, 'settings-msg');
            return;
        }
        if (c('[data-upv="health-check"]')) {
            S.health = null;
            loadHealth(true);
            return;
        }
        var sv = c('[data-upv-svc]');
        if (sv && !S.busy) {
            var id = sv.getAttribute('data-upv-svc');
            var cur = (S.settings.services || []).filter(function (v) {
                return v !== id;
            });
            if (!sv.classList.contains('is-on')) {
                cur.push(id);
            }
            S.settings.services = cur;               // show it at once
            renderServices();
            save({ services: cur }, 'svc-msg');
            return;
        }
        var lvb = c('[data-upv-live]');
        if (lvb) {
            setLive(!S.live);
            return;
        }
        var wy = c('[data-upv-why]');
        if (wy) {
            var row = S.shown[+wy.getAttribute('data-upv-why')];
            if (row) {
                explain(row);
            }
            return;
        }
        var mn = c('[data-upv-menu]');
        if (mn) {
            S.menu = S.menu === mn.getAttribute('data-upv-menu') ? null : mn.getAttribute('data-upv-menu');
            renderLog();
            var again = S.menu && root.querySelector('[data-upv-menu="' + S.menu.replace(/"/g, '') + '"]');
            var first = again && again.parentNode.querySelector('[role="menuitem"]');
            if (first) {
                first.focus();
            }
            return;
        }
        var dm = c('[data-upv-domain]');
        if (dm) {
            S.menu = null;
            domain(dm.getAttribute('data-upv-domain'), dm.getAttribute('data-upv-act'), dm.getAttribute('data-upv-for') || '');
            return;
        }
        if (S.menu) {
            S.menu = null;
            renderLog();
        }
        var fl = c('[data-upv-filter]');
        if (fl) {
            S.filter = fl.getAttribute('data-upv-filter');
            root.querySelectorAll('[data-upv-filter]').forEach(function (b) {
                b.classList.toggle('is-active', b === fl);
            });
            renderLog();
            return;
        }
        var a = c('[data-upv-action]');
        if (a && a.getAttribute('data-upv-action') === 'gaming') {
            msg('gaming-msg', 'Adding…');
            post(API + 'gaming', {}).then(function (r) {
                msg('gaming-msg', r && r.ok ? (r.added ? r.added + ' allow rules added.' : 'Already there.') : (r && r.error) || 'Could not add them.', r && r.ok ? 'is-ok' : 'is-error');
            });
        }
    }

    /* ------------------------------------------------------------- start */
    var started = false;

    function start() {
        if (started) {
            if (!S.busy) {
                load().then(loadData);   // back on the tab: settings (a preset may have changed them) and numbers
            }
            return;
        }
        started = true;
        build();
        load().then(function () {
            loadBlockPage();
            return loadData();
        }).then(poll);
        loadNames();
        document.addEventListener('visibilitychange', function () {
            if (!document.hidden && root.offsetParent !== null) {
                loadData();
            }
        });
    }

    // inside Shield's Privacy tab: start the first time the tab is opened
    window.UniSense = window.UniSense || {};
    window.UniSense.privacyStart = start;
    if (!root.closest('[data-ush-pane][hidden]')) {
        start();
    }
}());
