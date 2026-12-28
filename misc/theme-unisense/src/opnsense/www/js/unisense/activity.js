/*
 * UniSense for OPNsense — Lobby: Activity
 * (c) ox1d3x3 — BSD 2-Clause License
 *
 * What happened: outages, restarts, new devices, alerts, Wi-Fi changes and updates, from
 * /api/unisense/activity/list. Everything in it is already kept by UniSense; the page only asks
 * every 30 seconds while it is looked at.
 */
(function () {
    'use strict';
    var root = document.getElementById('uac');
    if (!root) {
        return;
    }
    var API = '/api/unisense/activity/list/', POLL_MS = 30000, SEEN = 'unisense-activity-seen';
    var S = { d: null, days: 7, show: 'all', failed: false, n: 0 };
    var RANGES = [[1, '24 hours'], [7, '7 days'], [30, '30 days']];
    var SHOW = [['all', 'Everything'], ['net', 'Connections'], ['dev', 'Devices'], ['sec', 'Security'], ['sys', 'System']];

    function esc(v) {
        return String(v === undefined || v === null ? '' : v)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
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

    function plural(n, one, many) {
        return n.toLocaleString() + ' ' + (n === 1 ? one : many);
    }

    function clock(t) {
        return new Date(t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    }

    /* the firewall's own calendar day is close enough to the browser's: both are at home */
    function dayKey(t) {
        var d = new Date(t * 1000);
        return d.getFullYear() + '-' + ('0' + (d.getMonth() + 1)).slice(-2) + '-' + ('0' + d.getDate()).slice(-2);
    }

    function when(t) {
        return dayKey(t) === dayKey(S.d.now) ? clock(t) : new Date(t * 1000).toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short' }) + ', ' + clock(t);
    }

    function long(secs) {
        var m = Math.max(1, Math.round(secs / 60)), h = Math.floor(m / 60), d = Math.floor(h / 24);
        return d ? d + ' d' + (h % 24 ? ' ' + h % 24 + ' h' : '') : h ? h + ' h' + (m % 60 ? ' ' + m % 60 + ' min' : '') : m + ' min';
    }

    function away(e) {
        return e.kind === 'internet' || e.kind === 'ap' || e.kind === 'gone';
    }

    function off(e) {
        return (e.end || S.d.now) - e.t;
    }

    var LANES = { internet: ['fa-globe', 'Internet'], firewall: ['fa-shield-halved', 'Firewall'], ap: ['fa-wifi', ''], device: ['fa-binoculars', ''] };
    /* kind: [filter, icon, colour, what happened, a line below it] */
    var KINDS = {
        internet: function (e) { return ['net', 'fa-globe', 'crit', e.end ? 'The Internet was down' : 'The Internet is down', '']; },
        ap: function (e) { return ['net', 'fa-wifi', 'crit', b(e.name) + (e.end ? ' was off the network' : ' is not answering'), e.end ? '' : 'Is it plugged in? UniSense looks again every minute.']; },
        gone: function (e) { return ['net', 'fa-binoculars', 'crit', b(e.name || e.mac) + (e.end ? ' was offline' : ' is offline'), e.end ? '' : 'You keep watch on it.']; },
        boot: function (e) { return ['sys', 'fa-power-off', 'warn', 'The firewall was restarted', 'It was away for about ' + esc(long(e.off)) + '.']; },
        'new': function (e) { return ['dev', 'fa-laptop', 'accent', b(e.name || e.mac) + ' joined your network for the first time', esc([e.ip, e.name ? e.mac : ''].filter(Boolean).join(' · '))]; },
        alert: function (e) {
            return ['sec', 'fa-triangle-exclamation', 'crit', b(e.name) + ' tried to reach a known-bad address, and was stopped',
                esc(e.remote + (e.org ? ' (' + e.org + (e.cc ? ', ' + e.cc : '') + ')' : '') + (e.source ? ' · on ' + e.source : ''))];
        },
        ids: function (e) {
            return ['sec', 'fa-magnifying-glass-chart', e.stopped ? 'warn' : 'crit', b(e.name || 'The firewall or a device behind it') + ': ' + esc(e.sig),
                esc((e.dir === 'in' ? 'From ' : 'To ') + e.remote + (e.org ? ' (' + e.org + ')' : '') + ' · Suricata, ' + (e.stopped ? 'blocked' : 'not blocked'))];
        },
        'list-error': function (e) { return ['sec', 'fa-rotate', 'warn', 'The block list ' + b(e.name) + ' could not be updated', 'The last good copy stays in use.']; },
        'list-back': function (e) { return ['sec', 'fa-check', 'ok', 'The block list ' + b(e.name) + ' is updating again', '']; },
        'tables-error': function () { return ['sec', 'fa-shield-halved', 'crit', 'Shield\'s block lists could not be loaded into the firewall', '']; },
        'tables-back': function () { return ['sec', 'fa-check', 'ok', 'Shield\'s block lists are loaded again', '']; },
        request: function (e) {
            return ['sec', 'fa-inbox', e.status === 'pending' ? 'warn' : 'accent', b(e.name || 'Someone') + ' asked to open a blocked website',
                e.status === 'pending' ? '<a href="/ui/unisense/shield#requests">Waiting for your answer</a>' : esc({ approved: 'You allowed it.', declined: 'You declined it.', denied: 'You declined it.' }[e.status] || '')];
        },
        update: function (e) {
            return e.ok ? ['sys', 'fa-circle-up', 'ok', 'UniSense was updated to ' + b(e.version), e.from ? 'From ' + esc(e.from) + '.' : ''] :
                ['sys', 'fa-circle-up', 'crit', 'The update to UniSense ' + b(e.version) + ' did not work', esc(e.error)];
        },
        wifi: function (e) {
            var ap = b(e.name), w = {
                changed: ['fa-pen', 'accent', 'Wi-Fi settings were changed on ' + ap], undone: ['fa-rotate-left', 'warn', 'A change on ' + ap + ' did not work and was undone'],
                restart: ['fa-power-off', 'accent', e.a === 'wifi' ? 'The Wi-Fi of ' + ap + ' was restarted from here' : ap + ' was restarted from here'],
                'restart-plan': ['fa-power-off', 'ok', ap + ' was restarted, as planned'], 'restart-late': ['fa-clock', 'warn', 'The weekly restart of ' + ap + ' was left out: it was busy or away'],
                update: ['fa-circle-up', 'accent', 'An update to UniWRT ' + b(e.a) + ' was started on ' + ap], backup: ['fa-download', 'accent', 'A backup of ' + ap + ' was downloaded'],
                'times-on': ['fa-clock', 'ok', b(e.a) + ' was switched on at ' + ap + ', as planned'], 'times-off': ['fa-clock', 'accent', b(e.a) + ' was switched off at ' + ap + ', as planned'],
                'times-failed': ['fa-clock', 'warn', b(e.a) + ' could not be switched as planned at ' + ap]
            }[e.what];
            return w ? ['sys', w[0], w[1], w[2], ''] : null;
        }
    };

    function b(s) {
        return '<b>' + esc(s) + '</b>';
    }

    function laneName(l) {
        return LANES[l.kind][1] || l.name || 'Access point';
    }

    /* one line for each thing that has to be up: green, with a mark where it was not */
    function laneRow(l) {
        var from = S.d.now - S.d.days * 86400, span = S.d.days * 86400;
        var x = function (t) { return Math.max(0, Math.min(100, 100 * (t - from) / span)); };
        var a = x(l.since), n = l.outs.length, lost = l.outs.reduce(function (s, o) { return s + ((o[1] || S.d.now) - Math.max(o[0], from)); }, 0);
        var word = l.kind === 'firewall' ? [n ? plural(n, 'restart', 'restarts') : 'No restart', 'ok'] :
            l.blocked ? ['Blocked', 'none'] : l['new'] ? ['Not seen yet', 'none'] :
            l.down ? [(l.kind === 'device' ? 'Offline for ' : 'Down for ') + long(S.d.now - l.down), 'crit'] : [n ? plural(n, 'outage', 'outages') + ', ' + long(lost) : 'No outage', n ? 'warn' : 'ok'];
        return '<li class="uac-lane"><span class="uac-lane-name"><i class="fa fa-fw ' + LANES[l.kind][0] + '" aria-hidden="true"></i><b title="' + esc(laneName(l)) + '">' + esc(laneName(l)) + '</b></span>' +
            '<span class="uac-bar" role="img" aria-label="' + esc(laneName(l) + ': ' + word[0]) + '"><span class="uac-up" style="left:' + a.toFixed(2) + '%"></span>' +
            l.outs.map(function (o) {
                var s = x(o[0]), w = x(o[1] || S.d.now) - s;
                return '<span class="uac-out' + (l.kind === 'firewall' ? ' is-boot' : '') + (s > 60 ? ' is-right' : '') + '" style="left:' + s.toFixed(2) + '%;width:' + w.toFixed(2) + '%"><span class="uac-tip"><b>' +
                    esc(l.kind === 'firewall' ? 'Restarted' : o[1] ? 'Down for ' + long(o[1] - o[0]) : 'Down since ' + when(o[0])) + '</b>' + (o[1] ? esc(when(o[0]) + ' – ' + (dayKey(o[0]) === dayKey(o[1]) ? clock(o[1]) : when(o[1]))) : '') + '</span></span>';
            }).join('') + '</span>' +
            '<span class="uac-pct">' + (l.up === null ? '–' : esc((l.up > 99.99 ? 100 : Math.min(99.9, Math.floor(l.up * 10) / 10)).toLocaleString()) + '%') + '</span><span class="uac-word is-' + word[1] + '">' + esc(word[0]) + '</span></li>';
    }

    function ticks() {
        var out = [], from = S.d.now - S.d.days * 86400, n = S.d.days === 1 ? 6 : S.d.days === 7 ? 7 : 6;
        for (var i = 0; i < n; i++) {
            var t = from + i * S.d.days * 86400 / n;
            out.push('<span style="left:' + (100 * i / n).toFixed(2) + '%">' + esc(S.d.days === 1 ? clock(t) : new Date(t * 1000).toLocaleDateString([], S.d.days === 7 ? { weekday: 'short' } : { day: 'numeric', month: 'short' })) + '</span>');
        }
        return '<li class="uac-ticks" aria-hidden="true"><span></span><span class="uac-tickline">' + out.join('') + '<span class="is-now">now</span></span></li>';
    }

    function seg(attr, all, cur, label) {
        return '<div class="ush-seg" role="group" aria-label="' + esc(label) + '">' + all.map(function (r) {
            return '<button type="button" data-uac-' + attr + '="' + r[0] + '" class="' + (r[0] === cur ? 'is-active' : '') + '" aria-pressed="' + (r[0] === cur) + '">' + esc(r[1]) + '</button>';
        }).join('') + '</div>';
    }

    function eventRow(e) {
        var k = KINDS[e.kind] && KINDS[e.kind](e);
        if (!k || (S.show !== 'all' && k[0] !== S.show)) {
            return '';
        }
        var gone = away(e);
        var time = gone && e.end ? clock(e.t) + ' – ' + (dayKey(e.t) === dayKey(e.end) ? clock(e.end) : when(e.end)) : clock(e.t);
        return '<li class="uac-ev is-' + k[2] + '"><span class="uac-ico"><i class="fa ' + k[1] + '" aria-hidden="true"></i></span><span class="uac-what"><span>' + k[3] + '</span>' + (k[4] ? '<small>' + k[4] + '</small>' : '') + '</span>' +
            (gone ? '<span class="uac-long">' + (e.end ? '' : 'for ') + esc(long(off(e))) + '</span>' : '') + '<time>' + esc(time) + '</time></li>';
    }

    function timeline() {
        var by = {}, order = [];
        S.d.events.forEach(function (e) {
            var row = eventRow(e), day = dayKey(Math.max(e.t, S.d.now - S.d.days * 86400));
            if (row) {
                if (!by[day]) {
                    by[day] = [];
                    order.push(day);
                }
                by[day].push(row);
            }
        });
        if (!order.length) {
            return '<div class="uac-calm"><i class="fa fa-circle-check" aria-hidden="true"></i><b>' + (S.show === 'all' ? 'All quiet' : 'Nothing here') + '</b><span>Nothing ' + (S.show === 'all' ? 'worth telling ' : 'of this kind ') + 'happened in the last ' + (S.d.days === 1 ? '24 hours' : S.d.days + ' days') + '.</span></div>';
        }
        var today = dayKey(S.d.now), yesterday = dayKey(S.d.now - 86400);
        return order.map(function (day) {
            var name = day === today ? 'Today' : day === yesterday ? 'Yesterday' : new Date(day + 'T12:00:00').toLocaleDateString([], { weekday: 'long', day: 'numeric', month: 'long' });
            return '<section class="uac-day"><h4>' + esc(name) + (S.d.blocked[day] ? '<small>' + esc(S.d.blocked[day].toLocaleString()) + ' blocked from the Internet</small>' : '') + '</h4><ul>' + by[day].join('') + '</ul></section>';
        }).join('') + (S.d.more ? '<p class="utm-muted">' + esc(plural(S.d.more, 'older entry is', 'older entries are')) + ' not shown.</p>' : '');
    }

    function facts() {
        var ev = S.d.events, count = function (k) { return ev.filter(function (e) { return e.kind === k; }).length; };
        var lost = ev.filter(away);
        var blocked = Object.keys(S.d.blocked).reduce(function (n, d) { return n + S.d.blocked[d]; }, 0);
        var longest = lost.slice().sort(function (x, y) { return off(y) - off(x); })[0];
        var rows = [['Outages', lost.length.toLocaleString(), longest ? 'longest ' + long(off(longest)) : 'none'], ['New devices', count('new').toLocaleString(), ''],
            ['Security alerts', (count('alert') + count('ids')).toLocaleString(), ''], ['Blocked from the Internet', blocked.toLocaleString(), '']];
        var kept = S.d.lanes.filter(function (l) { return l.kind === 'device'; }).length;
        return '<div class="utm-card uac-facts"><div class="utm-card-head"><b><i class="fa fa-list-check"></i> In short</b></div><dl>' + rows.map(function (r) {
            return '<div><dt>' + esc(r[0]) + '</dt><dd>' + esc(r[1]) + (r[2] ? '<small>' + esc(r[2]) + '</small>' : '') + '</dd></div>';
        }).join('') + '</dl></div>' +
            '<div class="utm-card uac-tell"><div class="utm-card-head"><b><i class="fa fa-bell"></i> On your phone</b></div><p>' + (S.d.channels.length ?
                'Alerts, new devices, and access points or watched devices that go away are sent by ' + esc(S.d.channels.join(' and ')) + '.' :
                'This page only helps when you look at it. UniSense can tell your phone when something goes away, a new device joins or one tries a known-bad address.') +
            '</p>' + (S.d.channels.length ? '<a class="btn btn-default btn-sm" href="/ui/unisense/shield#settings">Change what is sent</a>' :
                '<button type="button" class="btn btn-primary btn-sm" data-uac-open="phone"><i class="fa fa-qrcode"></i> Set it up</button><a class="btn btn-default btn-sm" href="/ui/unisense/shield#settings">By email</a>') + '</div>' +
            '<div class="utm-card uac-tell"><div class="utm-card-head"><b><i class="fa fa-binoculars"></i> Keep watch</b></div><p>' + (kept ?
                'On ' + esc(plural(kept, 'device', 'devices')) + ', every minute. Each has its own line above.' :
                'A camera, a server or a printer that should always be there: choose it, and you see and hear when it goes offline.') +
            '</p><button type="button" class="btn btn-default btn-sm" data-uac-open="watch">' + (kept ? 'Change' : 'Choose devices') + '</button></div>';
    }

    function part(name, html) {
        var el = root.querySelector('[data-uac="' + name + '"]');
        if (el && el.__html !== html) {          // only what changed: a refresh never takes a button from under a press
            el.__html = html;
            el.innerHTML = html;
        }
    }

    function draw() {
        if (!S.d) {
            root.innerHTML = '<div class="utm-banner is-error">' + esc('Activity could not be read' + (S.failed && S.failed !== true ? ': ' + S.failed : '') + '. It is tried again every 30 seconds.') + '</div>';
            return;
        }
        if (!root.querySelector('[data-uac]')) {
            root.innerHTML = '<div data-uac="note"></div><div class="utm-card uac-lanes"><div class="utm-card-head"><b data-uac="state"></b><span data-uac="range"></span></div><div data-uac="lanes"></div></div>' +
                '<div class="uac-split"><div class="utm-card"><div class="utm-card-head"><b><i class="fa fa-clock-rotate-left"></i> What happened</b><span data-uac="show"></span></div><div data-uac="line"></div></div><div class="uac-side" data-uac="facts"></div></div>';
        }
        var down = S.d.lanes.filter(function (l) { return l.down && l.kind !== 'firewall'; }).map(laneName);
        part('note', S.failed ? '<div class="utm-banner is-error">The firewall does not answer. Showing what was known at ' + esc(clock(S.d.now)) + '.</div>' :
            S.d.missing.length ? '<div class="utm-banner">Part of the history could not be read (' + esc(S.d.missing.join(', ')) + ').</div>' : '');
        part('state', down.length ? '<span class="uac-state is-crit"><i class="fa fa-triangle-exclamation"></i> ' + esc(down.join(' and ')) + (down.length === 1 ? ' is' : ' are') + ' down</span>' :
            '<span class="uac-state is-ok"><i class="fa fa-circle-check"></i> Everything is up</span>');
        part('range', seg('days', RANGES, S.days, 'How far back'));
        part('lanes', '<ul>' + S.d.lanes.map(laneRow).join('') + ticks() + '</ul>');
        part('show', seg('show', SHOW, S.show, 'What to show'));
        part('line', timeline());
        part('facts', facts());
    }

    function load() {
        var n = ++S.n;
        return fetch(API + S.days, { credentials: 'same-origin', headers: { 'Accept': 'application/json' } }).then(function (r) {
            return r.ok ? r.json().then(plain) : null;
        }).catch(function () { return null; }).then(function (d) {
            if (n !== S.n) {                    // another range was chosen meanwhile
                return;
            }
            if (d && d.ok) {
                S.d = d;
                S.failed = false;
                try {
                    localStorage.setItem(SEEN, String(d.now));      // the dashboard stops pointing here
                } catch (e) { /* private window */ }
            } else {
                S.failed = (d && d.error) || true;
            }
            draw();
        });
    }

    root.addEventListener('click', function (e) {
        var o = e.target.closest('[data-uac-open]');
        if (o) {
            window.UniSenseAlerts[o.getAttribute('data-uac-open')](load);
            return;
        }
        var x = e.target.closest('[data-uac-days], [data-uac-show]');
        if (!x) {
            return;
        }
        if (x.hasAttribute('data-uac-days')) {
            S.days = +x.getAttribute('data-uac-days');
            part('range', seg('days', RANGES, S.days, 'How far back'));
            load();
        } else {
            S.show = x.getAttribute('data-uac-show');
            draw();
        }
    });

    document.addEventListener('visibilitychange', function () {
        if (!document.hidden) {
            load();
        }
    });
    setInterval(function () {
        if (!document.hidden) {
            load();
        }
    }, POLL_MS);
    load();
}());
