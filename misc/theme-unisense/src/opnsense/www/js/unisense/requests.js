/*
 * UniSense for OPNsense — Lobby: Shield, tabs and unblock requests
 * (c) Ox1d3x3 — BSD 2-Clause License
 *
 * Shield's page has five tabs: Overview (shield.js), Privacy (privacy.js,
 * started the first time its tab opens), Profiles (profiles.js), Settings and
 * Requests: what people asked for
 * from the block page, to approve for a while or for good, or decline.
 *
 * Data: /api/unisense/shield/requests, /api/unisense/shield/request.
 */
(function () {
    'use strict';

    var root = document.getElementById('usr');
    var tabs = document.querySelectorAll('[data-ush-tab]');
    if (!root || !tabs.length) {
        return;
    }
    var API = '/api/unisense/shield/';
    var POLL_MS = 30000;
    var DURS = [['1h', '1 hour'], ['24h', '24 hours'], ['1mo', '1 month'], ['forever', 'Always']];
    var S = { reqs: null, timer: null, busy: {} };

    function t(k, d) {
        var v = root.getAttribute('data-t-' + k);
        return v || d;
    }

    function esc(v) {
        return String(v === undefined || v === null ? '' : v)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    function ago(ts) {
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

    function left(until) {
        var s = until - Date.now() / 1000;
        if (s <= 0) {
            return 'ended';
        }
        return s < 5400 ? Math.max(1, Math.round(s / 60)) + ' min left' : s < 129600 ? Math.round(s / 3600) + ' h left' : Math.round(s / 86400) + ' days left';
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

    function fetchJson(url) {
        return fetch(url, { credentials: 'same-origin', headers: { 'Accept': 'application/json' } }).then(function (r) {
            return r.ok ? r.json().then(plain).catch(function () { return null; }) : null;
        }).catch(function () { return null; }).then(window.UniSenseSettled);
    }

    function post(url, body) {
        return new Promise(function (resolve) {
            if (!window.jQuery) {
                resolve(null);
                return;
            }
            window.jQuery.ajax({
                url: url, type: 'POST', dataType: 'json', data: JSON.stringify(body || {}),
                contentType: 'application/json; charset=utf-8', global: false, timeout: 180000,
                success: function (d) { resolve(plain(d)); },
                error: function () { resolve(null); }
            });
        });
    }

    /* ------------------------------------------------------------- tabs */
    function show(name, push) {
        var found = false;
        tabs.forEach(function (b) {
            var on = b.getAttribute('data-ush-tab') === name;
            found = found || on;
            b.setAttribute('aria-selected', on ? 'true' : 'false');
            b.classList.toggle('is-active', on);
        });
        if (!found) {
            return show('overview', push);
        }
        // Settings is Shield's own page with its settings shown instead of its activity
        var pane = name === 'settings' ? 'overview' : name;
        document.querySelectorAll('[data-ush-pane]').forEach(function (p) {
            p.hidden = p.getAttribute('data-ush-pane') !== pane;
        });
        var sh = document.getElementById('ush');
        if (sh) {
            sh.classList.toggle('is-settings', name === 'settings');
        }
        var U = window.UniSense || {};
        if (name === 'privacy' && U.privacyStart) {
            U.privacyStart();            // the first time; later it just refreshes
        }
        if ((name === 'overview' || name === 'settings') && push && U.shieldRefresh) {
            U.shieldRefresh();           // it paused while hidden
        }
        if (name === 'requests') {
            load();
        }
        if (name === 'profiles' && U.profilesShow) {
            U.profilesShow();
        }
        // new devices belong to Overview, notifications to Settings
        var nd = document.getElementById('upr-new');
        if (nd) {
            nd.classList.toggle('is-off', name !== 'overview');
        }
        var nf = document.getElementById('upr-notify');
        if (nf) {
            nf.classList.toggle('is-off', name !== 'settings');
        }
        if (push) {
            history.replaceState(null, '', name === 'overview' ? location.pathname : '#' + name);
        }
    }

    tabs.forEach(function (b) {
        b.addEventListener('click', function () {
            show(b.getAttribute('data-ush-tab'), true);
        });
    });
    window.addEventListener('hashchange', function () {
        show(location.hash.slice(1).split('&')[0] || 'overview', false);
    });

    /* ------------------------------------------------------------- requests */
    function badge(n) {
        var el = document.querySelector('[data-ush-req-badge]');
        if (el) {
            el.hidden = !n;
            el.textContent = n || '';
        }
    }

    function status(r) {
        if (r.status === 'approved') {
            return '<span class="usr-act"><span class="usr-st is-ok"><i class="fa fa-check"></i> ' + (r.dur === 'forever' ? 'always' : esc(left(r.until))) + '</span>' +
                (r.kind === 'domain' && r.until ? '<button type="button" class="btn btn-default btn-xs" data-usr-end="' + esc(r.site) + '" title="End this approval now">End</button>' : '') +
                '</span>';
        }
        if (r.status === 'declined') {
            return '<span class="usr-st is-off"><i class="fa fa-xmark"></i> declined</span>';
        }
        if (r.status === 'expired') {
            return '<span class="usr-st is-off"><i class="fa fa-clock"></i> ended</span>';
        }
        return '<span class="usr-act"><span class="usr-approve"><button type="button" class="btn btn-primary btn-xs" data-usr-menu="' + esc(r.id) + '" aria-haspopup="menu">' +
            '<i class="fa fa-check"></i> ' + esc(t('approve', 'Approve')) + ' <i class="fa fa-caret-down"></i></button>' +
            '<span class="usr-menu" role="menu" hidden>' + DURS.map(function (d) {
                return '<button type="button" role="menuitem" data-usr-approve="' + esc(r.id) + '" data-dur="' + d[0] + '">' + d[1] + '</button>';
            }).join('') + '</span></span>' +
            '<button type="button" class="btn btn-default btn-xs" data-usr-decline="' + esc(r.id) + '"><i class="fa fa-xmark"></i> ' + esc(t('decline', 'Decline')) + '</button></span>';
    }

    function render() {
        var d = S.reqs;
        var head = '<div class="utm-card ush-card"><div class="utm-card-head"><b><i class="fa fa-inbox"></i> ' + esc(t('title', 'Unblock requests')) + '</b></div>' +
            '<p class="ush-help">' + esc(t('help', '')) + '</p>';
        if (!d) {
            root.innerHTML = head + '<div class="utm-empty">…</div></div>';
            return;
        }
        if (!d.requests.length) {
            root.innerHTML = head + '<div class="utm-empty">' + esc(t('none', 'No requests yet.')) + '</div></div>';
            return;
        }
        var names = (window.UniSense && window.UniSense.deviceNames) || {};
        /* a redraw (a refresh, a save's answer) keeps the open Approve menu and the last message */
        var openMenu = root.querySelector('.usr-menu:not([hidden])');
        var openId = openMenu && openMenu.parentNode.querySelector('[data-usr-menu]') ?
            openMenu.parentNode.querySelector('[data-usr-menu]').getAttribute('data-usr-menu') : null;
        var oldMsg = root.querySelector('[data-usr="msg"]');
        var keep = oldMsg ? { text: oldMsg.textContent, cls: oldMsg.className } : null;
        var focusId = document.activeElement && root.contains(document.activeElement) ? document.activeElement.getAttribute('data-usr-approve') : null;
        var focusDur = focusId ? document.activeElement.getAttribute('data-dur') : null;
        root.innerHTML = head + '<div class="utm-table-wrap"><table class="utm-table ush-table usr-table"><thead><tr>' +
            '<th>Asked</th><th>Who</th><th>Website</th><th>Why</th><th></th></tr></thead><tbody>' +
            d.requests.map(function (r) {
                return '<tr data-usr-req="' + esc(r.id) + '" class="' + (r.status === 'pending' ? 'is-new' : '') + '">' +
                    '<td class="ush-nowrap utm-muted">' + esc(ago(r.t)) + '</td>' +
                    '<td><span class="utm-dev"><b>' + esc(r.name) + '</b><small>' + esc(names[r.ip] ? names[r.ip] + ' · ' + r.ip : r.ip) + '</small></span></td>' +
                    '<td><code class="usr-site">' + esc(r.site) + '</code></td>' +
                    '<td class="usr-why">' + esc(r.reason) + '</td>' +
                    '<td class="ush-c-act">' + status(r) + '</td></tr>';
            }).join('') + '</tbody></table></div><div class="ush-msg" data-usr="msg"></div></div>';
        if (keep && keep.text) {
            var m = root.querySelector('[data-usr="msg"]');
            m.textContent = keep.text;
            m.className = keep.cls;
        }
        if (openId) {
            var btn = root.querySelector('[data-usr-menu="' + openId.replace(/"/g, '') + '"]');
            var menu = btn && btn.parentNode.querySelector('.usr-menu');
            if (menu) {
                menu.hidden = false;
                var f = focusDur && menu.querySelector('[data-dur="' + focusDur + '"]');
                if (f) {
                    f.focus();
                }
            }
        }
    }

    function msg(text, cls) {
        var el = root.querySelector('[data-usr="msg"]');
        if (el) {
            el.textContent = text || '';
            el.className = 'ush-msg ' + (cls || '');
        }
    }

    function load() {
        return fetchJson(API + 'requests').then(function (d) {
            if (d && d.ok) {
                S.reqs = d;
                badge(d.pending);
                if (!root.closest('[hidden]')) {
                    render();
                }
            } else if (!S.reqs) {
                render();
            }
        });
    }

    function act(id, action, dur) {
        if (S.busy[id]) {
            return;
        }
        S.busy[id] = true;
        // show the outcome at once; the firewall applies it in the background
        var req = S.reqs && S.reqs.requests.filter(function (x) {
            return x.id === id;
        })[0];
        var prev = req ? { status: req.status, dur: req.dur, until: req.until } : null;
        if (req) {
            req.status = action === 'approve' ? 'approved' : 'declined';
            req.dur = dur || '';
            req.until = dur && dur !== 'forever' ? Math.round(Date.now() / 1000) + { '1h': 3600, '24h': 86400, '1mo': 2592000 }[dur] : 0;
            S.reqs.pending = S.reqs.requests.filter(function (x) {
                return x.status === 'pending';
            }).length;
            badge(S.reqs.pending);
            render();
        }
        msg(action === 'approve' ? 'Approving…' : 'Declining…');
        post(API + 'request', { id: id, action: action, duration: dur || '' }).then(function (r) {
            S.busy[id] = false;
            if (!(r && r.ok) && req && prev) {
                req.status = prev.status;
                req.dur = prev.dur;
                req.until = prev.until;
                render();
            }
            msg(r && r.ok ? (action === 'approve' ? 'Approved.' : 'Declined.') : (r && r.error) || 'Could not save.', r && r.ok ? 'is-ok' : 'is-error');
            load();
        });
    }

    function closeMenus() {
        root.querySelectorAll('.usr-menu').forEach(function (m) {
            m.hidden = true;
        });
    }

    root.addEventListener('click', function (e) {
        var c = function (sel) {
            return e.target.closest && e.target.closest(sel);
        };
        var m = c('[data-usr-menu]');
        if (m) {
            var menu = m.parentNode.querySelector('.usr-menu');
            var open = menu.hidden;
            closeMenus();
            menu.hidden = !open;
            return;
        }
        var a = c('[data-usr-approve]');
        if (a) {
            closeMenus();
            act(a.getAttribute('data-usr-approve'), 'approve', a.getAttribute('data-dur'));
            return;
        }
        var en = c('[data-usr-end]');
        if (en) {
            msg('Ending…');
            post(API + 'unallowdomain', { domain: en.getAttribute('data-usr-end') }).then(function (r) {
                msg(r && r.ok ? 'Ended. The site is blocked again.' : (r && r.error) || 'Could not end it.', r && r.ok ? 'is-ok' : 'is-error');
                load();
            });
            return;
        }
        var d = c('[data-usr-decline]');
        if (d) {
            act(d.getAttribute('data-usr-decline'), 'decline');
            return;
        }
        closeMenus();
    });
    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') {
            closeMenus();
        }
    });

    function poll() {
        clearTimeout(S.timer);
        S.timer = setTimeout(function () {
            if (!document.hidden) {
                load();
            }
            poll();
        }, POLL_MS);
    }

    show(location.hash.slice(1).split('&')[0] || 'overview', false);
    load().then(poll);
}());
