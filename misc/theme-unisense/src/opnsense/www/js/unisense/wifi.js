/*
 * UniSense for OPNsense — Lobby: Wi-Fi
 * (c) ox1d3x3 — BSD 2-Clause License
 *
 * Runs your OpenWrt access points from the firewall: Wi-Fi networks (one card per name, whatever
 * number of access points and bands it is on), radios, devices and what happened. The access points
 * keep their own settings; this page reads them, sends changes in one piece and follows the job that
 * confirms or undoes them (scripts/unisense/wifi.py).
 * Names, networks and errors come from the air and from access points: all of it is escaped.
 */
(function () {
    'use strict';

    var root = document.getElementById('uwf');
    var U = window.UniSense || {};
    var AP = window.UniSenseAps, LIM = window.UniSenseLimits;
    if (!root || !AP) {
        return;
    }
    var API = '/api/unisense/wifi/';
    var POLL_MS = 30000, JOB_MS = 1500, SLOW_MS = 300000, WEAK = -75, HOT = 95, WIDE = 1000, WHO = 6;
    var S = { st: null, cfg: null, tab: 'networks', log: null, load: null, open: '', cur: '', hist: {}, histAt: {}, asked: {}, wide: false, usage: null, rates: null, hide: hiddenTips(), job: null, jobAt: 0, after: null, why: {}, blink: {}, vers: {}, going: {}, q: '', failed: false, note: null };
    var BANDS = ['2.4', '5', '6'], RATE_MS = 5000, MAP = '/api/unisense/networkmap/';
    var DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'], LONG_DAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];
    var LONG = [[3, '3 hours'], [8, '8 hours'], [24, '1 day'], [72, '3 days'], [168, '1 week'], [0, 'Until I switch it off']];
    var LIMITS = [0, 5, 10, 20, 50, 100];
    var SEC = {
        mixed: ['WPA2 and WPA3', 'Right for almost everyone: new devices use WPA3, older ones WPA2.'],
        wpa2: ['WPA2', 'For old devices (some printers, cameras and smart plugs) that do not find a WPA2/WPA3 network.'],
        wpa3: ['WPA3 only', 'The strongest. Devices from before about 2020 may not connect.'],
        open: ['Open, no password', 'Anyone nearby can join, and can read what is not encrypted.'],
        owe: ['Enhanced Open', 'No password, but encrypted. Only newer devices can join.'],
        old: ['WPA and WPA2 (out of date)', 'WPA is from 2003 and can be broken. Choose WPA2 and WPA3, or WPA2: the password stays the same.']        // shown where it is, never offered
    };
    var WHY = {
        ssid: 'The name must be 1 to 32 characters long (fewer with accents or emoji).', key: 'The password must have 8 to 63 letters, digits or simple symbols.',
        security: 'This access point does not know that kind of security.', wpa3: 'This access point cannot do WPA3. Install the package wpad-mbedtls (or wpad-openssl) on it, or choose WPA2.',
        '6ghz': '6 GHz only works with WPA3 or Enhanced Open.', lan: 'The access point has no network of that name.', special: 'This network has settings (RADIUS, for example) that can only be changed on the access point.',
        gone: 'It is no longer there. The page has been reloaded.', changed: 'The settings were changed on the access point in the meantime. The page has been reloaded: please check and save again.',
        busy: 'Another change is still being checked. Try again in a minute.', full: 'Eight networks on one radio is the most it can do.', channel: 'This channel is not possible.',
        width: 'This channel width is not possible.', power: 'This power is not possible.', country: 'Use the two letters of your country, like AU.',
        guest: 'The guest network on the access point was not ready. Try again in a moment.', 'no-guest': 'This access point has no nftables or dnsmasq, which a guest network needs.',
        'guest-rules': 'The access point could not load the rules that keep guests out of your network, so no guest Wi-Fi was made. Is the package kmod-nft-nat on it?',
        'guest-network': 'The guest network did not come up on the access point, so no guest Wi-Fi was made.', 'guest-addresses': 'The access point could not hand out addresses to guests (dnsmasq did not start), so no guest Wi-Fi was made.',
        home: 'The rules of the smart-home Wi-Fi were not in place. Try again in a moment.', 'home-rules': 'The access point could not load the rules that keep smart devices apart, so no smart-home Wi-Fi was made.',
        'home-bridger': 'The package bridger on this access point takes packets past the rules that keep smart devices apart. Remove it there first.',
        'home-bypass': 'Something on this access point takes packets past the rules that keep smart devices apart, so its smart-home Wi-Fi stays off.',
        'home-router': 'This only works on an access point that is part of your home network, not on one that is a router itself.',
        'home-lan': 'This Wi-Fi is on a network of its own on the access point already, so it stays as it is.',
        'no-backup': 'The access point could not make the file.', 'too-big': 'The settings of this access point are too big for this. Make the backup on its own page.', 'no-uniwrt': 'Only UniWRT can be updated from here.',
        'no-lights': 'OpenWrt can switch the lights only from 25.12 on.',
        'not-allowed': 'The access point no longer allows managing.', 'no-space': 'The access point has no room to save it.', 'no-save': 'The access point could not save it.'
    };

    /* why an update has to wait, in the updater's own reasons: [reason, a, b] */
    var WAIT = {
        hold: function (b) { return 'Its author has stopped this update for now: ' + b[1]; }, mixed: 'UniWRT is installed twice there, as a package and by itself.', unknown: 'It is not clear how UniWRT was installed there.',
        'too-old': function (b) { return 'UniWRT ' + b[1] + ' is too old to update itself. Install ' + b[2] + ' or newer by hand.'; }, openwrt: function (b) { return 'It is not made for OpenWrt ' + b[1] + '.'; },
        flash: 'There is not enough storage left.', ram: 'There is not enough memory free right now.', manifest: 'What is known about the new version is incomplete. Look again later.', volatile: 'The access point is still starting.',
        readonly: 'Its storage can not be written to.', busy: 'Something is being installed there already.', 'fw-device': function (b) { return 'There is no OpenWrt ' + b[2] + ' for this model yet.'; },
        'fw-package': 'UniWRT is installed as a package there, which the build server does not know. Its own page explains what to do.', 'fw-theme': function (b) { return 'Wait: UniWRT is not made for OpenWrt ' + b[1] + ' yet.'; }
    };

    function waits(block) {
        return block.map(function (b) { var w = WAIT[b[0]]; return typeof w === 'function' ? w(b) : w || 'It has to wait (' + b[0] + ').'; }).join(' ');
    }

    function esc(v) {
        return String(v === undefined || v === null ? '' : v)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    function plural(n, one, many) {
        return n + ' ' + (n === 1 ? one : many);
    }

    function list(a) {
        return a.length < 2 ? a.join('') : a.slice(0, -1).join(', ') + ' and ' + a[a.length - 1];
    }

    function cap(s) {
        s = String(s || '');
        return s.charAt(0).toUpperCase() + s.slice(1) + (/[.!?]$/.test(s) ? '' : '.');
    }

    function word(dbm) {
        return AP.word(dbm, function (k, d) { return d; });
    }

    function why(e) {
        return WHY[e] || cap(e || 'no answer');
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

    function get(url) {
        return fetch(url.charAt(0) === '/' ? url : API + url, { credentials: 'same-origin', headers: { 'Accept': 'application/json' } }).then(function (r) {
            return r.ok ? r.json().then(plain).catch(function () { return null; }) : null;
        }).catch(function () { return null; });
    }

    var SAVE = { sent: 0, open: 0 };           // changes sent so far, and those not answered yet

    function post(url, body) {
        var change = /^(options|times|care)$|\/block$/.test(url) ? 1 : 0;
        SAVE.sent += change;
        SAVE.open += change;
        return new Promise(function (ready) {
            var resolve = function (d) {
                SAVE.open -= change;
                ready(d);
            };
            window.jQuery.ajax({
                url: url.charAt(0) === '/' ? url : API + url, type: 'POST', dataType: 'json', data: JSON.stringify(body || {}),
                contentType: 'application/json; charset=utf-8', global: false, timeout: 100000,
                success: function (d) { resolve(plain(d)); }, error: function () { resolve(null); }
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

    /* ------------------------------------------------------------- what is known */
    function aps() {
        return S.st ? S.st.aps : [];
    }

    function apName(id) {
        var a = aps().filter(function (x) { return x.id === id; })[0];
        return a ? a.name : 'an access point';
    }

    function nameOf(mac) {
        var n = S.st.names[mac];
        return S.st.labels[mac] || n && n[0] || mac;
    }

    function devices() {
        return Object.keys(S.st ? S.st.wifi : {}).filter(function (m) { return S.st.wifi[m].now; });
    }

    /* suggestions this browser does not want to see again */
    function hiddenTips() {
        try {
            return JSON.parse(localStorage.getItem('unisense-wifi-hide')) || [];
        } catch (e) {
            return [];
        }
    }

    function hide(key) {
        S.hide = S.hide.concat(key).slice(-50);
        try {
            localStorage.setItem('unisense-wifi-hide', JSON.stringify(S.hide));
        } catch (e) { /* until the page is left, then */ }
    }

    function bytesText(n) {
        var u = ['B', 'KB', 'MB', 'GB', 'TB'], i = 0;
        n = +n || 0;
        while (n >= 1000 && i < u.length - 1) {
            n /= 1000;
            i++;
        }
        return (i && n < 10 ? n.toFixed(1) : Math.round(n)) + ' ' + u[i];
    }

    function speedText(bps) {
        return bps >= 1e6 ? (bps < 1e7 ? (bps / 1e6).toFixed(1) : Math.round(bps / 1e6)) + ' Mb/s' : bps >= 1000 ? Math.round(bps / 1000) + ' Kb/s' : '0';
    }

    /* the access points whose settings could be read */
    function managed() {
        return aps().filter(function (a) { return S.cfg && S.cfg[a.id] && S.cfg[a.id].ok; });
    }

    /* when a network is on, if it has times */
    function timeOf(ssid) {
        return (S.st.times || []).filter(function (t) { return t.ssid === ssid; })[0] || null;
    }

    function clock(t) {
        var d = new Date(t * 1000), now = new Date(), hm = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        return d.toDateString() === now.toDateString() ? hm : (d - now < 6 * 864e5 ? d.toLocaleDateString([], { weekday: 'short' }) : d.toLocaleDateString([], { day: 'numeric', month: 'short' })) + ' ' + hm;
    }

    function daysText(days) {
        return days === '1234567' ? 'every day' : days === '12345' ? 'Mon–Fri' : days === '67' ? 'Sat and Sun' : list(days.split('').map(function (d) { return DAYS[d - 1]; }));
    }

    /* "until 20:00", "07:00–23:00, Mon–Fri" */
    function timeChips(g) {
        var t = g.time, out = '', now = Date.now() / 1000;
        if (t && t.on) {
            out += chip('<i class="fa fa-clock"></i> ' + esc(t.on + '–' + t.off + ', ' + daysText(t.days)));
        }
        if (t && t.until) {
            out += t.until > now ? chip('<i class="fa fa-hourglass-half"></i> until ' + esc(clock(t.until)), g.on ? 'is-ok' : '') : g.on ? '' : chip('its time is over');
        }
        if (t && !g.on && t.next && t.next[1]) {
            out += chip('on again ' + esc(clock(t.next[0])));
        }
        return out;
    }

    /* one entry per network name: where it is, and how it is set up */
    function networks() {
        var by = {}, out = [];
        function into(ssid) {
            if (!Object.prototype.hasOwnProperty.call(by, ssid)) {
                by[ssid] = { ssid: ssid, members: [], live: [], n: 0 };
                out.push(by[ssid]);
            }
            return by[ssid];
        }
        aps().forEach(function (a) {
            var c = S.cfg && S.cfg[a.id];
            if (c && c.ok) {
                c.nets.forEach(function (n) {
                    var r = c.radios.filter(function (x) { return x.id === n.radio; })[0] || {};
                    into(n.ssid).members.push(Object.assign({}, n, { ap: a.id, band: r.band, up: n.on && !!r.on }));
                });
            }
            if (a.ok) {
                a.radios.forEach(function (r) { into(r.ssid).live.push(Object.assign({ ap: a.id }, r)); });
            }
        });
        devices().forEach(function (m) {
            into(S.st.wifi[m].ssid).n++;
        });
        out.forEach(function (g) {
            var main = g.members.filter(function (m) { return m.band !== '6'; })[0] || g.members[0];
            g.on = g.members.length ? g.members.some(function (m) { return m.up; }) : true;
            g.main = main;
            g.fixed = g.members.some(function (m) { return !m.simple; });
            g.guest = g.members.some(function (m) { return m.guest; }) || g.live.some(function (l) { return l.guest; });
            g.home = g.members.some(function (m) { return m.home; }) || g.live.some(function (l) { return l.home; });
            g.time = timeOf(g.ssid);
            g.bands = BANDS.filter(function (b) { return g.members.some(function (m) { return m.band === b && (m.up || !g.on); }) || g.live.some(function (l) { return l.band === b; }); });
        });
        return out.sort(function (a, b) { return b.on - a.on || b.n - a.n || a.ssid.localeCompare(b.ssid); });
    }

    /* ------------------------------------------------------------- loading */
    function load(all) {
        return upToDate(function () { return get('status'); }).then(function (d) {
            if (!d || !d.ok || !Array.isArray(d.aps)) {
                S.failed = true;
                draw();
                return;
            }
            S.failed = false;
            S.st = d;
            var can = d.aps.filter(function (a) { return a.ok && a.manage; });
            var missing = can.some(function (a) { return !S.cfg || !S.cfg[a.id]; });
            draw();
            if (can.length && (all || missing)) {
                return get('settings').then(function (c) {
                    S.cfg = c && c.ok ? c.aps : S.cfg || {};
                    draw();
                });
            }
        }).then(function () {
            if (S.st && (all || Date.now() - (S.versAt || 0) > 1800000) && S.st.aps.some(function (a) { return a.ok && a.manage && a.api >= 6 && !S.going[a.id]; })) {
                S.versAt = Date.now();
                readVersions();
            }
            return extra(all);
        });
    }

    /* what the open tab shows from the history. Beside the networks it is only a side note: every five minutes is enough */
    function extra(now) {
        var want = { activity: ['log'], points: ['load/24'], networks: ['log', 'load/24', MAP + 'usage'] }[S.tab] || [];
        if (S.week && want.indexOf('load/24') !== -1) {
            want.push('load/168');
        }
        want = want.filter(function (u) { return now || S.tab !== 'networks' || Date.now() - (S.asked[u] || 0) > SLOW_MS; });
        return Promise.all(want.map(function (u) {
            return get(u).then(function (d) {
                if (d && d.ok) {
                    S.asked[u] = Date.now();
                    S[{ log: 'log', 'load/24': 'load', 'load/168': 'weekLoad' }[u] || 'usage'] = d;
                }
            });
        })).then(function () {
            if (want.length) {
                draw();
            }
        });
    }

    /* ------------------------------------------------------------- a change and its job */
    function send(changes, say, after) {
        S.note = null;
        S.after = after || null;
        return post('apply', { aps: changes }).then(function (r) {
            if (r && r.ok) {
                S.job = r.job;
                S.jobAt = Date.now();
                follow();
                draw();
                return true;
            }
            // no answer can also mean: this browser is on the Wi-Fi that is restarting
            if (!r) {
                S.job = { aps: {}, waiting: true };
                S.jobAt = Date.now();
                follow();
                draw();
                return true;
            }
            S.after = null;
            if (after) {
                after(false, false);
            }
            say(why(r.error));
            if (r.error !== 'busy') {
                load(true);
            }
            return false;
        });
    }

    function follow() {
        clearTimeout(S.jobTimer);
        S.jobTimer = setTimeout(function () {
            get('check').then(function (d) {
                var j = d && d.job;
                S.jobAt = j ? Date.now() : S.jobAt;                     // how long it takes is its own business
                if (j && !j.done) {
                    S.job = j;
                    draw();
                }
                if (j && j.done && (!S.job || !S.job.id || j.id === S.job.id)) {
                    S.job = null;
                    S.note = result(j);
                    if (S.after) {
                        var held = Object.keys(j.aps).filter(function (id) { return j.aps[id].state === 'kept'; }).length;
                        S.after(held === Object.keys(j.aps).length, held > 0);       // on all of them, on one at least
                        S.after = null;
                    }
                    load(true);
                    setTimeout(load, 9000);     // by then every network is back on the air
                    draw();
                    return;
                }
                if (Date.now() - S.jobAt > 180000) {
                    S.job = null;
                    S.note = { bad: true, html: 'The firewall could not be asked how it went. If the change broke something, the access point has undone it by itself.' };
                    load(true);
                    draw();
                    return;
                }
                follow();
            });
        }, JOB_MS);
    }

    function result(j) {
        var bad = false, lines = Object.keys(j.aps).map(function (id) {
            var x = j.aps[id], who = '<b>' + esc(apName(id)) + '</b>: ';
            if (x.state === 'kept') {
                return who + 'saved, and its Wi-Fi is back' + (x.radar ? '. 5 GHz listens for radar for about ' + esc(Math.ceil(x.radar / 60)) + ' min first, then devices can use it again' : '') +
                    (x.still && x.still.length ? '. Still not on the air, as before: ' + esc(list(x.still)) : '') + '.';
            }
            bad = true;
            if (x.state === 'failed') {
                return who + 'nothing was changed. ' + esc(why(x.error));
            }
            return who + (x.missing && x.missing.length ? esc(list(x.missing)) + ' did not come back with these settings, so the access point went back to the old ones.' :
                'this could not be confirmed, so the access point goes back to the old settings by itself.');
        });
        return { bad: bad, html: lines.join('<br>') };
    }

    function progress() {
        var j = S.job;
        var parts = Object.keys(j.aps).map(function (id) {
            var x = j.aps[id];
            return '<li><i class="fa fa-fw ' + (x.state === 'kept' ? 'fa-check' : x.state === 'sending' || x.state === 'guest' || x.state === 'home' || x.state === 'waiting' ? 'fa-spinner fa-pulse' : 'fa-rotate-left') + '"></i> <b>' + esc(apName(id)) + '</b> ' +
                (x.state === 'sending' ? 'gets the change' : x.state === 'guest' ? 'makes the guest network and checks that its rules hold' : x.state === 'home' ? 'loads the rules that keep smart devices apart' : x.state === 'waiting' ? (x.missing && x.missing.length ? 'waiting for ' + esc(list(x.missing)) + (x.radar ? '. 5 GHz listens for radar before it starts, ' + (x.radar > 60 ? 'on this channel for up to ten minutes' : 'for about a minute') : '') : 'its Wi-Fi restarts') : x.state === 'kept' ? 'is done' : 'went back') + '</li>';
        }).join('');
        return '<div class="uwf-job" role="status"><b>Changing your Wi-Fi…</b><ul>' + (parts || '<li><i class="fa fa-fw fa-spinner fa-pulse"></i> Waiting for the firewall</li>') + '</ul>' +
            '<small>Wi-Fi devices drop off for a few seconds. If yours does too, this page carries on when it is back. A network that does not come back is undone.</small></div>';
    }

    /* ------------------------------------------------------------- drawing */
    function head() {
        var st = S.st, off = st.aps.filter(function (a) { return !a.ok; }).length;
        var weak = devices().filter(function (m) { return st.wifi[m].signal && st.wifi[m].signal < WEAK; }).length;
        return '<div class="utm-head"><span class="ush-state ' + (off ? 'is-off' : 'is-on') + '"><i class="fa fa-wifi"></i> ' +
            (off ? esc(plural(off, 'access point', 'access points')) + ' not answering' : 'Wi-Fi is up') + '</span>' +
            '<span class="utm-db">' + esc(plural(st.aps.length, 'access point', 'access points')) + ' · ' + esc(plural(devices().length, 'device', 'devices')) + (weak ? ' · ' + weak + ' with a weak signal' : '') + '</span>' +
            '<span class="utm-head-actions"><button type="button" class="btn btn-default btn-sm" data-uwf="aps"><i class="fa fa-plus"></i> Access points</button> ' +
            '<button type="button" class="btn btn-default btn-sm" data-uwf="refresh" aria-label="Refresh" title="Refresh"><i class="fa fa-rotate"></i></button></span></div>';
    }

    /* what stands in the way of managing, and how to fix it */
    function hints() {
        return aps().filter(function (a) { return a.ok && !a.manage; }).map(function (a) {
            var link = /^https?:\/\//.test(a.page) ? ' <a href="' + esc(a.page) + '" target="_blank" rel="noopener noreferrer">Open its page</a>' : '';
            var what = a.api < 2 ? (a.uniwrt ? 'has UniWRT ' + esc(a.uniwrt) + '. Update it to 2.3 or newer, then press <b>Allow managing</b> under System → UniWRT Theme → UniSense firewall.' :
                'can only be looked at. Run the connect script there again (press Access points here for the command) and paste the new code.') :
                !a.tls ? 'has no HTTPS, so it can only be looked at. Install the package <code>luci-ssl</code> on it, then connect it again.' :
                    a.uniwrt ? 'can only be looked at. On it, open System → UniWRT Theme → UniSense firewall and press <b>Allow managing</b>. Nothing else is needed.' :
                        'can only be looked at. Run the connect script there again without <code>--look</code> and paste the new code.';
            return '<div class="utm-banner"><i class="fa fa-lock"></i><span><b>' + esc(a.name) + '</b> ' + what + link + '</span></div>';
        }).join('') + aps().filter(function (a) { return a.ok && a.guest && !a.guest.ok && a.radios.some(function (r) { return r.guest; }); }).map(function (a) {
            return '<div class="utm-banner is-error"><i class="fa fa-triangle-exclamation"></i><span>The guest network on <b>' + esc(a.name) + '</b> lost ' + (a.guest.error === 'rules' ? 'its firewall rules' : a.guest.error === 'addresses' ? 'its address service' : 'its network') +
                '. UniSense asks for ' + (a.guest.error === 'rules' ? 'them' : 'it') + ' again every minute. If this stays, switch the guest Wi-Fi off and look at the log of the access point.</span></div>';
        }).join('') + aps().filter(function (a) { return a.ok && a.home && !a.home.ok; }).map(function (a) {
            return '<div class="utm-banner is-error"><i class="fa fa-triangle-exclamation"></i><span>The smart-home Wi-Fi on <b>' + esc(a.name) + '</b> is kept off. ' + esc(WHY['home-' + a.home.error] ? WHY['home-' + a.home.error].replace(/, so .*/, '.') : 'The rules that keep its devices apart are not in place.') +
                ' Switch it on on its card to try again.</span></div>';
        }).join('') + aps().filter(function (a) { return S.cfg && S.cfg[a.id] && !S.cfg[a.id].ok; }).map(function (a) {
            return '<div class="utm-banner is-warn"><i class="fa fa-triangle-exclamation"></i><span>The settings of <b>' + esc(a.name) + '</b> could not be read: ' + esc(why(S.cfg[a.id].error)) + '</span></div>';
        }).join('');
    }

    function welcome() {
        return '<div class="utm-card uwf-welcome"><span class="uwf-big"><i class="fa fa-wifi"></i></span><h3>Run your Wi-Fi from here</h3>' +
            '<p>Connect your OpenWrt access points once. Then you change Wi-Fi names, passwords and channels here, see how good every device\'s Wi-Fi is, and share a network with a QR code.</p>' +
            '<button type="button" class="btn btn-primary" data-uwf="aps"><i class="fa fa-plus"></i> Connect an access point</button></div>';
    }

    function chip(text, cls) {
        return '<span class="uwf-chip' + (cls ? ' ' + cls : '') + '">' + text + '</span>';
    }

    function places(g) {
        var ids = (g.members.length ? g.members.filter(function (m) { return m.up || !g.on; }) : g.live).map(function (m) { return m.ap; });
        return aps().filter(function (a) { return ids.indexOf(a.id) !== -1; }).map(function (a) { return a.name; });
    }

    function tile(icon, title, value, sub, cls) {
        return '<div class="utm-stat uwf-stat' + (cls ? ' ' + cls : '') + '"><span class="utm-stat-icon"><i class="fa ' + icon + '"></i></span><span class="utm-stat-body"><span class="utm-stat-title">' + title + '</span>' +
            '<span class="utm-stat-value">' + esc(value) + '</span><span class="utm-stat-sub">' + esc(sub) + '</span></span></div>';
    }

    function tiles() {
        var all = devices(), by = {}, how = {}, top = null, on = aps().filter(function (a) { return a.ok; });
        all.forEach(function (m) {
            var w = S.st.wifi[m];
            by[w.band] = (by[w.band] || 0) + 1;
            if (w.signal) {
                how[word(w.signal)] = (how[word(w.signal)] || 0) + 1;
            }
        });
        on.forEach(function (a) {
            a.radios.forEach(function (r) {
                if (r.busy !== null && r.busy !== undefined && (!top || r.busy > top.busy)) {
                    top = { busy: r.busy, band: r.band, channel: r.channel, ap: a.name };
                }
            });
        });
        var weak = all.filter(function (m) { return S.st.wifi[m].signal && S.st.wifi[m].signal < WEAK; }).length;
        var kinds = Object.keys(how).sort(function (a, b) { return how[b] - how[a]; });
        return '<div class="utm-stats uwf-stats">' +
            tile('fa-mobile-screen', 'Devices', all.length, BANDS.filter(function (b) { return by[b]; }).map(function (b) { return by[b] + ' on ' + b + ' GHz'; }).join(' · ') || 'Nobody is on the Wi-Fi') +
            tile('fa-signal', 'Signal', weak ? weak + ' weak' : kinds.length ? 'All fine' : '–', kinds.map(function (k) { return how[k] + ' ' + k; }).join(' · '), weak ? 'is-warn' : kinds.length ? 'is-ok' : '') +
            tile('fa-gauge-high', 'Busiest channel', top ? top.busy + '%' : '–', top ? top.band + ' GHz, channel ' + top.channel + (aps().length > 1 ? ', ' + top.ap : '') : 'Not reported', top && top.busy >= 70 ? 'is-warn' : '') +
            tile('fa-tower-broadcast', aps().length === 1 ? 'Access point' : 'Access points', aps().length === 1 ? on.length ? 'Online' : 'Offline' : on.length + ' of ' + aps().length + ' online',
                on.length ? 'Up ' + dur(Math.min.apply(null, on.map(function (a) { return a.uptime; }))) + (on.length > 1 ? ' or longer' : '') : 'Not answering', on.length === aps().length ? 'is-ok' : 'is-crit') + '</div>';
    }

    /* devices in short; a click opens one */
    function people(macs, most) {
        return '<ul class="uwf-who">' + macs.sort(function (a, b) { return nameOf(a).localeCompare(nameOf(b)); }).slice(0, most).map(function (m) {
            var w = S.st.wifi[m];
            return '<li><button type="button" data-uwf-go="' + esc(m) + '"><span>' + esc(nameOf(m)) + '</span>' + (w.down ? '<small>' + esc(w.down) + ' Mb/s</small>' : '') + (w.signal ? AP.bars(w.signal, w.signal + ' dBm') : '') + '</button></li>';
        }).join('') + '</ul>';
    }

    /* a network in short: who is on it, what they use. The table below has the details */
    function onNet(g) {
        var on = devices().filter(function (m) { return S.st.wifi[m].ssid === g.ssid; }), use = S.usage && S.usage.devices || {}, d = 0, u = 0;
        if (!on.length) {
            return '<p class="uwf-meta">' + (g.on ? 'No device is on it now.' : 'Switched off.') + '</p>';
        }
        on.forEach(function (m) {
            d += use[m] && use[m].day ? use[m].day[0] : 0;
            u += use[m] && use[m].day ? use[m].day[1] : 0;
        });
        on.sort(function (a, b) { return nameOf(a).localeCompare(nameOf(b)); });
        return '<dl class="uwf-facts"><div><dt>Devices</dt><dd>' + on.length + '</dd></div><div><dt>Now</dt><dd data-uwf-sum="' + esc(on.join(' ')) + '">' + sumText(on) + '</dd></div>' +
            (g.guest || !S.usage ? '' : '<div><dt>Last 24 hours</dt><dd>↓ ' + esc(bytesText(d)) + ' <small>↑ ' + esc(bytesText(u)) + '</small></dd></div>') + '</dl>' +
            '<p class="uwf-meta uwf-names">' + on.slice(0, WHO).map(function (m) { return '<button type="button" data-uwf-go="' + esc(m) + '">' + esc(nameOf(m)) + '</button>'; }).join(', ') + (on.length > WHO ? ' and ' + (on.length - WHO) + ' more' : '') + '</p>';
    }

    function sumText(macs) {
        var d = 0, u = 0;
        macs.forEach(function (m) {
            var r = S.rates && S.rates[m] || [0, 0];
            d += r[0];
            u += r[1];
        });
        return !S.rates ? '–' : d + u < 1000 ? 'quiet' : '↓ ' + esc(speedText(d)) + ' <small>↑ ' + esc(speedText(u)) + '</small>';
    }

    /* how the access points of a smart-home network have it: the first one that says so */
    function homeOf(g) {
        return aps().filter(function (a) { return a.home && (!g || g.members.concat(g.live).some(function (m) { return m.ap === a.id && m.home; })); }).map(function (a) { return a.home; })[0] || null;
    }

    function homeChips(g) {
        var h = g.home && homeOf(g);
        return !g.home ? '' : chip('smart home: only answers', 'is-ok') + (h ? chip(h.who === 'some' ? 'used by ' + (h.macs.length === 1 ? esc(nameOf(h.macs[0])) : esc(plural(h.macs.length, 'device', 'devices'))) : 'used by everyone at home') + (h.inet ? '' : chip('no Internet')) : '');
    }

    function limitChip(kind, who) {
        var x = LIM.of(kind, who);
        return x ? chip('<i class="fa fa-gauge"></i> ' + (x.off ? 'limit not in force' : 'limit ' + esc(LIM.text(x))), x.off ? 'is-warn' : '') : '';
    }

    function netCard(g, i) {
        var can = g.members.length > 0, m = g.main;
        var sec = m ? (SEC[m.security] ? SEC[m.security][0] : 'Set up on the access point') : '';
        return '<li class="utm-card uwf-net' + (g.on ? '' : ' is-off') + '"><div class="uwf-net-head"><span class="uwf-ico"><i class="fa ' + (g.guest ? 'fa-user-group' : g.home ? 'fa-plug' : 'fa-wifi') + '"></i></span><span class="uwf-net-name"><b>' + esc(g.ssid) + '</b><small>' +
            esc(places(g).join(', ')) + '</small></span>' +
            (can ? '<label class="ush-switch" title="' + (g.on ? 'On' : 'Off') + '"><input type="checkbox" data-uwf-net-on="' + i + '"' + (g.on ? ' checked' : '') + (S.job ? ' disabled' : '') + ' aria-label="' + esc(g.ssid) + ' on"><span></span></label>' : '') + '</div>' +
            '<div class="uwf-chips">' + (g.guest ? chip('guests: Internet only', 'is-ok') : '') + homeChips(g) + limitChip('wifi', g.ssid) + timeChips(g) + g.bands.map(function (b) { return chip(b + ' GHz'); }).join('') + (sec ? chip('<i class="fa ' + (m.security === 'open' ? 'fa-lock-open' : 'fa-lock') + '"></i> ' + esc(sec), m.security === 'open' || m.security === 'old' ? 'is-warn' : '') : '') +
            (m && m.hidden ? chip('hidden') : '') + (m && m.isolate && !g.guest ? chip('devices kept apart') : '') + '</div>' + onNet(g) +
            '<div class="uwf-net-foot"><button type="button" class="btn btn-link btn-sm" data-uwf-net-devices="' + i + '">' + (g.n > WHO ? 'All ' : '') + esc(plural(g.n, 'device', 'devices')) + '</button><span></span>' +
            (can && !g.fixed && g.on ? '<button type="button" class="btn btn-default btn-sm" data-uwf-share="' + i + '"><i class="fa fa-qrcode"></i> Share</button>' : '') +
            (can ? '<button type="button" class="btn btn-default btn-sm" data-uwf-edit="' + i + '"' + (S.job ? ' disabled' : '') + '><i class="fa fa-pen"></i> Edit</button>' : '') + '</div></li>';
    }

    function paneNetworks() {
        var nets = networks(), no = S.job ? ' disabled' : '';
        S.nets = nets;
        return tiles() + '<div class="uwf-split"><div class="uwf-main">' + checkup(nets) + '<div><ul class="uwf-nets">' + nets.map(netCard).join('') + '</ul>' +
            (managed().length ? '<div class="uwf-more-nets">' + (nets.some(function (g) { return g.guest; }) ? '' : '<button type="button" class="is-guest" data-uwf="guest"' + (hosts().length ? no : ' disabled') + '><i class="fa fa-user-group"></i><span><b>Guest Wi-Fi</b><small>' +
                (hosts().length ? 'One tap: Internet for visitors, and nothing of yours' : 'Update UniWRT to 2.3 on your access point for this') + '</small></span></button>') +
            (nets.some(function (g) { return g.home; }) ? '' : '<button type="button" class="is-guest" data-uwf="home"' + (houses().length ? no : ' disabled') + '><i class="fa fa-plug"></i><span><b>Smart-home Wi-Fi</b><small>' +
                (houses().length ? 'For TVs, plugs and cameras: they answer you, and can\'t reach your computers' : 'Update UniWRT to 2.6 on your access point for this') + '</small></span></button>') +
            '<button type="button" data-uwf="new"' + no + '><i class="fa fa-plus"></i><span><b>New Wi-Fi network</b><small>Another name for your own network</small></span></button></div>' : '') +
            (nets.length ? '' : '<div class="utm-empty">No access point is answering.</div>') + '</div>' + systemCard() + airCard() + busyDevices() + '</div><div class="uwf-side">' + beside() + '</div></div>';
    }

    /* what could be better, most important first. Only things a person can do something about here */
    function ideas(nets) {
        var out = [], o = S.st.options, all = devices();
        function add(key, cls, icon, title, text, button) {
            if (S.hide.indexOf(key) === -1) {
                out.push({ key: key, cls: cls, icon: icon, title: title, text: text, button: button });
            }
        }
        function btn(attr, label) {
            return '<button type="button" class="btn btn-default btn-sm" ' + attr + '>' + label + '</button>';
        }
        aps().filter(function (a) { return a.ok; }).forEach(function (a) {
            var c = S.cfg && S.cfg[a.id] && S.cfg[a.id].ok ? S.cfg[a.id] : null, go = c ? btn('data-uwf-radios="' + esc(a.id) + '"' + (S.job ? ' disabled' : ''), 'Radios') : '', at = aps().length > 1 ? ' at ' + a.name : '';
            (c ? c.radios : []).forEach(function (r) {
                var live = a.radios.filter(function (x) { return x.band === r.band; })[0], ch = live && live.channel, day = dayOf(a.id, r.band);
                if (!r.on || !live) {
                    return;
                }
                if (day && day.avg >= 50) {
                    add('busy:' + a.id + r.band, 'is-warn', 'fa-gauge-high', r.band + ' GHz is crowded' + at, 'Channel ' + ch + ' was busy ' + day.avg + '% of the last 24 hours. "Find a quiet channel" may know a better one.', go);
                }
                if (r.band === '2.4' && +r.width.replace(/\D/g, '') > 20) {
                    add('wide:' + a.id, 'is-warn', 'fa-arrows-left-right', '2.4 GHz uses 40 MHz' + at, 'That takes most of the band. With neighbours around, 20 MHz is usually faster and steadier.', go);
                } else if (r.band === '2.4' && ch && [1, 6, 11].indexOf(ch) === -1) {
                    add('between:' + a.id + ch, '', 'fa-sliders', 'Channel ' + ch + ' overlaps two others' + at, 'On 2.4 GHz, channels 1, 6 and 11 are the ones that stay out of each other\'s way.', go);
                }
                if (!r.country) {
                    add('country:' + a.id + r.id, '', 'fa-flag', 'No country set for ' + r.band + ' GHz' + at, 'It decides which channels and how much power are allowed. Without it a radio often sends weaker than it may.', go);
                }
            });
            var v = S.vers[a.id];
            if (v && v.update && !v.block.length && !S.going[a.id]) {
                add('uniwrt:' + a.id + v.latest, '', 'fa-circle-up', 'UniWRT ' + v.latest + ' is out' + at, v.notes[0] || 'It takes a minute or two, and the Wi-Fi stays on.', btn('data-uwf-update="' + esc(a.id) + '"' + (S.job ? ' disabled' : ''), 'Update'));
            }
            if (v && v.fw.latest && !v.fw.block.length) {
                add('openwrt:' + a.id + v.fw.latest, '', 'fa-circle-up', 'OpenWrt ' + v.fw.latest + ' is out' + at, v.fw.kind === 'service' ? 'With fixes for problems and security.' : 'A new series. Not urgent, and worth a quiet moment.', btn('data-uwf-firmware="' + esc(a.id) + '"', 'How'));
            }
            if (a.mem && a.mem[0] && 1 - a.mem[1] / a.mem[0] > 0.9) {
                add('memory:' + a.id, 'is-warn', 'fa-memory', 'Almost out of memory' + at, 'Only ' + bytesText(a.mem[1]) + ' is free. A restart helps for now; fewer packages help for longer.', a.manage ? btn('data-uwf-ask="reboot:' + esc(a.id) + '"', 'Restart') : '');
            }
        });
        aps().filter(function (a) { return a.ok && a.sys; }).forEach(function (a) {
            var at = aps().length > 1 ? ' at ' + a.name : '', cpu = (S.load && S.load.machine || []).filter(function (r) { return r[0] === a.id && r[2] !== null; }).map(function (r) { return r[2]; });
            var avg = cpu.length < 12 ? 0 : Math.round(cpu.reduce(function (x, v) { return x + v; }, 0) / cpu.length);
            if (a.sys.temp >= HOT) {
                add('hot:' + a.id, 'is-warn', 'fa-temperature-high', 'The access point is too hot' + at, a.sys.temp + ' °C. Give it air on all sides, away from the sun and other warm devices: heat makes the Wi-Fi slower and the device older.');
            }
            if (avg >= 75) {
                add('cpu:' + a.id, 'is-warn', 'fa-microchip', 'The access point is working at its limit' + at, 'Its processor was ' + avg + '% busy over the last 24 hours. Fewer packages on it, or another access point for some of the devices, makes the Wi-Fi faster.');
            }
        });
        all.filter(function (m) { return S.st.wifi[m].signal && S.st.wifi[m].signal < WEAK; }).slice(0, 2).forEach(function (m) {
            add('weak:' + m, 'is-warn', 'fa-signal', nameOf(m) + ' has a weak signal', S.st.wifi[m].signal + ' dBm on ' + S.st.wifi[m].band + ' GHz. Moving it or the access point helps more than any setting.', btn('data-uwf-go="' + esc(m) + '"', 'Look'));
        });
        nets.forEach(function (g, i) {
            if (!g.main || !g.on || g.fixed) {
                return;
            }
            var able = g.members.every(function (m) { return S.cfg[m.ap].sae; }), edit = btn('data-uwf-edit="' + i + '"' + (S.job ? ' disabled' : ''), 'Edit');
            if (g.main.security === 'old') {
                add('old:' + g.ssid, 'is-warn', 'fa-lock-open', g.ssid + ' still allows WPA', 'That is from 2003 and can be broken. Choose "WPA2 and WPA3" or WPA2; every device from the last 15 years knows them, and the password stays.', edit);
            } else if (g.main.security === 'open') {
                add('open:' + g.ssid, 'is-warn', 'fa-lock-open', g.ssid + ' has no password', 'Anyone nearby can join it' + (g.guest ? '.' : ' and reach your devices.'), edit);
            } else if (g.main.security === 'wpa2' && able && !g.home) {
                add('wpa3:' + g.ssid, '', 'fa-lock', g.ssid + ' could also offer WPA3', 'With "WPA2 and WPA3", newer devices are better protected and older ones go on with WPA2. Leave it for cameras and plugs that are fussy.', edit);
            }
        });
        if (o.channels.length && !o.ev_wifi) {
            add('alert', '', 'fa-bell', 'Hear about it when an access point is gone', 'By ' + list(o.channels) + ', after three minutes without an answer.', btn('data-uwf-see="activity"', 'Alerts'));
        }
        if (!o.roam && nets.some(function (g) { return !g.fixed && g.on && g.members.some(function (m) { return m.ap !== g.members[0].ap; }); })) {
            add('roam', '', 'fa-person-walking', 'Your access points could help devices to move', 'Phones often stay with a far one for too long. A list of the others helps them to choose sooner.', btn('data-uwf-see="points"', 'Look'));
        }
        if (S.st.blocked.length && !o.wifi_block && aps().some(function (a) { return a.manage; })) {
            add('block', '', 'fa-ban', 'Blocked devices can still join the Wi-Fi', plural(S.st.blocked.length, 'device has', 'devices have') + ' no Internet, but can still reach others at home.', btn('data-uwf-see="devices"', 'Devices'));
        }
        return out.sort(function (a, b) { return (b.cls === 'is-warn') - (a.cls === 'is-warn'); });
    }

    function checkup(nets) {
        var all = ideas(nets), some = S.allIdeas ? all : all.slice(0, 3);
        if (!managed().length && !all.length) {
            return '';
        }
        return '<div class="utm-card uwf-check-up' + (all.length ? '' : ' is-fine') + '"><div class="utm-card-head"><b><i class="fa ' + (all.length ? 'fa-lightbulb' : 'fa-circle-check') + '"></i> ' + (all.length ? 'Could be better' : 'Your Wi-Fi is set up well') + '</b>' +
            (all.length > 3 ? '<button type="button" class="btn btn-link btn-sm" data-uwf="ideas">' + (S.allIdeas ? 'Show less' : 'All ' + all.length) + '</button>' : '') +
            (!all.length && S.hide.length ? '<button type="button" class="btn btn-link btn-sm" data-uwf="unhide">Show hidden tips</button>' : '') + '</div>' +
            (some.length ? '<ul>' + some.map(function (x) {
                return '<li class="' + x.cls + '"><i class="fa fa-fw ' + x.icon + '"></i><span><b>' + esc(x.title) + '</b><small>' + esc(x.text) + '</small></span>' + (x.button || '') +
                    '<button type="button" class="close" data-uwf-hide="' + esc(x.key) + '" aria-label="Hide this tip" title="Hide this tip">&times;</button></li>';
            }).join('') + '</ul>' : '') + '</div>';
    }

    /* a radio's last 24 hours: rows of [ap, band, time, channel, busy, devices] */
    function dayRows(ap, band) {
        return S.load ? S.load.rows.filter(function (r) { return r[0] === ap && r[1] === band; }) : [];
    }

    function dayOf(ap, band) {
        var v = dayRows(ap, band).map(function (r) { return r[4]; }).filter(function (x) { return x !== null; });
        return v.length < 12 ? null : { avg: Math.round(v.reduce(function (a, b) { return a + b; }, 0) / v.length), top: Math.max.apply(null, v) };
    }

    /* how busy each radio's channel was, and how many devices were on it */
    function airCard() {
        var some = [];
        aps().forEach(function (a) {
            BANDS.forEach(function (b) {
                var live = a.radios.filter(function (r) { return r.band === b; })[0];
                if (a.ok && live && dayRows(a.id, b).length > 2) {
                    some.push({ a: a, b: b, ch: live.channel, busy: live.busy });
                }
            });
        });
        if (!some.length) {
            return '';
        }
        return '<div class="utm-card"><div class="utm-card-head"><b>The last 24 hours</b><span class="uwf-key-line"><i class="is-busy"></i> channel busy <i class="is-n"></i> devices</span></div><div class="uwf-airs">' + some.slice(0, 6).map(function (x) {
            var rows = dayRows(x.a.id, x.b), day = dayOf(x.a.id, x.b), W = 600, H = 100, from = S.load.t - 86400, most = Math.max(4, Math.max.apply(null, rows.map(function (r) { return r[5]; })));
            // pieces without a gap: [[x, busy or null, devices]]
            var pieces = [], last = 0;
            rows.forEach(function (r) {
                if (!pieces.length || r[2] - last > 3 * S.load.step) {
                    pieces.push([]);
                }
                pieces[pieces.length - 1].push([Math.max(0, (r[2] - from) / 86400 * W).toFixed(1), r[4] === null ? null : (H - r[4] / 100 * H).toFixed(1), (H - r[5] / most * H * 0.92).toFixed(1)]);
                last = r[2];
            });
            var line = '', area = '', n = '';
            pieces.forEach(function (p) {
                var b = p.filter(function (q) { return q[1] !== null; }), path = b.map(function (q) { return q[0] + ' ' + q[1]; }).join('L');
                if (b.length) {
                    line += 'M' + path;
                    area += 'M' + b[0][0] + ' ' + H + 'L' + path + 'L' + b[b.length - 1][0] + ' ' + H + 'z';
                }
                n += p.map(function (q, k) { return (k ? 'H' + q[0] + 'V' : 'M' + q[0] + ' ') + q[2]; }).join('');
            });
            var said = x.b + ' GHz' + (aps().length > 1 ? ' at ' + x.a.name : '');
            return '<div class="uwf-air" data-uwf-air="' + esc(x.a.id) + '" data-band="' + esc(x.b) + '"><div class="uwf-air-head"><b>' + esc(said) + '</b><span data-air-read>Channel ' + esc(x.ch) + (day ? ' · ' + esc(day.avg) + '% busy on average, ' + esc(day.top) + '% at most' : '') + '</span></div>' +
                '<div class="uwf-chart"><svg viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none" role="img" aria-label="' + esc(said) + ' in the last 24 hours' + (day ? ', busy ' + esc(day.avg) + '% on average' : '') + '"><path class="uwf-grid" d="M0 ' + H / 2 + 'H' + W + '"/><path class="uwf-area" d="' + area + '"/><path class="uwf-count" d="' + n + '"/><path class="uwf-line" d="' + line + '"/></svg>' +
                '<i class="uwf-cross" hidden></i><span class="uwf-ytop">100%</span><span class="uwf-ylow">0%</span></div><div class="uwf-x"><span>24 h ago</span><span>18 h</span><span>12 h</span><span>6 h</span><span>now</span></div>' + fullText(rows, x.b) + '</div>';
        }).join('') + '</div></div>';
    }

    /* when a channel was nearly full for half an hour or longer: [[from, to]] */
    function fullTimes(rows) {
        var out = [], cur = null;
        rows.forEach(function (r) {
            if (r[4] !== null && r[4] >= 75) {
                if (cur && r[2] - cur[1] <= 1800) {
                    cur[1] = r[2];
                } else {
                    cur = [r[2], r[2]];
                    out.push(cur);
                }
            }
        });
        return out.filter(function (x) { return x[1] - x[0] >= 1800; });
    }

    function fullText(rows, band) {
        var hm = function (t) { return new Date(t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }); }, f = fullTimes(rows);
        return !f.length ? '' : '<p class="uwf-full"><i class="fa fa-triangle-exclamation" aria-hidden="true"></i><span>Nearly full ' + esc(list(f.slice(-4).map(function (x) { return 'from ' + hm(x[0]) + ' to ' + hm(x[1]); }))) +
            ': everything on ' + esc(band) + ' GHz had to wait. Something was sending all that time, one of your devices or a neighbour. If it happens often, try another channel under Radios.</span></p>';
    }

    function rateText(mac) {
        var r = S.rates && S.rates[mac];
        return !S.rates ? '' : r && r[0] + r[1] >= 1000 ? '<b>↓ ' + esc(speedText(r[0])) + '</b><small>↑ ' + esc(speedText(r[1])) + '</small>' : '<small>quiet</small>';
    }

    /* everyone on the Wi-Fi, with what they use; the most data first */
    function busyDevices() {
        var use = S.usage && S.usage.devices || {}, most = 10;
        function day(m) {
            return use[m] && use[m].day || [0, 0];
        }
        var all = devices().sort(function (a, b) { return day(b)[0] + day(b)[1] - day(a)[0] - day(a)[1] || nameOf(a).localeCompare(nameOf(b)); });
        if (!all.length) {
            return '';
        }
        return '<div class="utm-card"><div class="utm-card-head"><b>Devices</b><button type="button" class="btn btn-link btn-sm" data-uwf-see="devices">' + (all.length > most ? 'All ' + all.length : 'Details') + '</button></div>' +
            '<div class="uwf-table" role="table" aria-label="Devices on the Wi-Fi"><div role="row" class="uwf-tr is-head"><span role="columnheader">Device</span><span role="columnheader">Network</span><span role="columnheader">Signal</span><span role="columnheader">Link</span><span role="columnheader">Now</span><span role="columnheader">Last 24 h</span></div>' +
            all.slice(0, most).map(function (m) {
                var w = S.st.wifi[m], n = S.st.names[m], d = day(m);
                return '<div role="row" class="uwf-tr"><span role="cell"><button type="button" data-uwf-go="' + esc(m) + '"><b>' + esc(nameOf(m)) + '</b><small>' + esc(n && n[1] ? n[1] : m) + '</small></button></span>' +
                    '<span role="cell">' + esc(w.ssid) + '<small>' + esc(w.band) + ' GHz' + (w.gen ? ' · Wi-Fi ' + esc(w.gen) : '') + (aps().length > 1 ? ' · ' + esc(apName(w.ap)) : '') + '</small></span>' +
                    '<span role="cell" class="uwf-t-sig">' + (w.signal ? AP.bars(w.signal, w.signal + ' dBm') + '<span>' + esc(word(w.signal)) + '<small>' + esc(w.signal) + ' dBm</small></span>' : '–') + '</span>' +
                    '<span role="cell">' + (w.down ? esc(w.down) + ' Mb/s<small>↑ ' + esc(w.up) + '</small>' : '–') + '</span><span role="cell" data-uwf-rate="' + esc(m) + '">' + rateText(m) + '</span>' +
                    '<span role="cell">' + (w.guest ? '<small>counted together</small>' : d[0] + d[1] ? '↓ ' + esc(bytesText(d[0])) + '<small>↑ ' + esc(bytesText(d[1])) + '</small>' : '–') + '</span></div>';
            }).join('') + '</div></div>';
    }

    /* live speeds: only while they can be seen, and written into their cells, not by drawing the page again */
    function liveSpeeds() {
        if (document.hidden || S.tab !== 'networks' || !S.st || !devices().length) {
            return;
        }
        get(MAP + 'rates').then(function (d) {
            if (!d || !d.ok || !d.macs) {
                return;
            }
            S.rates = d.interval ? d.macs : S.rates;
            root.querySelectorAll('[data-uwf-rate]').forEach(function (c) { c.innerHTML = rateText(c.getAttribute('data-uwf-rate')); });
            root.querySelectorAll('[data-uwf-sum]').forEach(function (c) { c.innerHTML = sumText(c.getAttribute('data-uwf-sum').split(' ')); });
        });
    }

    /* beside the networks: the access points with their health and controls, and what happened last */
    function beside() {
        var some = aps().slice(0, 3), ev = S.log ? S.log.events.slice(0, some.length > 1 ? 7 : 9) : [];
        return some.map(function (a) {
            return '<div class="utm-card uwf-mini"><div class="uwf-net-head"><span class="uwf-ico"><i class="fa fa-tower-broadcast"></i></span><span class="uwf-net-name"><b>' + esc(a.name) + '</b><small>' + about(a) + '</small></span>' + (a.ok ? chip('Online', 'is-ok') : chip('Not answering', 'is-crit')) + '</div>' +
                (a.ok ? upFor(a) + '<ul class="uwf-radios">' + radioRows(a) + '</ul>' + ports(a) + software(a) : '<p class="uwf-err">' + esc(cap(a.error || 'it has not answered yet')) + '</p>') + controls(a) + '</div>';
        }).join('') + (aps().length > 3 ? '<button type="button" class="btn btn-default" data-uwf-see="points">All ' + aps().length + ' access points</button>' : '') +
            settings() + (ev.length ? '<div class="utm-card"><div class="utm-card-head"><b>Lately</b><button type="button" class="btn btn-link btn-sm" data-uwf-see="activity">All</button></div><ul class="uwf-log is-side">' + ev.map(eventRow).join('') + '</ul></div>' : '');
    }

    /* the switches of this page, all in one place */
    function settings() {
        var o = S.st.options, can = aps().some(function (a) { return a.manage; });
        return '<div class="utm-card uwf-set"><div class="utm-card-head"><b>Settings</b></div>' +
            sw('ev_wifi', 'Tell me when an access point is gone', o.channels.length ? 'By ' + esc(list(o.channels)) + ', and when it is back.' : 'Set up ntfy or email first, in <a href="/ui/unisense/shield#settings">Shield, Settings</a>.', o.ev_wifi) +
            sw('wifi_block', 'Keep blocked devices off the Wi-Fi', can ? 'Not only off the Internet.' : 'Needs an access point that allows managing.', o.wifi_block, !can) +
            sw('history', 'Keep a Wi-Fi history', 'For the charts here. It stays on this firewall.', o.history) + '</div>';
    }

    function about(a) {
        return [a.model, a.uniwrt ? 'UniWRT ' + a.uniwrt : '', a.os].filter(Boolean).map(esc).join(' · ');
    }

    function careText(id) {
        var c = S.st.care && S.st.care[id] || {};
        return (c.dark ? ' · lights off ' + esc(c.dark[0]) + ' to ' + esc(c.dark[1]) : '') + (c.restart ? ' · restarts ' + LONG_DAYS[c.restart[0] - 1] + 's ' + esc(c.restart[1]) : '');
    }

    /* it hardly ever changes: a few words, that turn yellow when it gets tight */
    function storage(a) {
        var f = a.sys && a.sys.flash;
        return !f || !f[0] ? '' : f[1] / f[0] < 0.1 ? chip('only ' + esc(bytesText(f[1])) + ' storage free', 'is-warn') : esc(bytesText(f[1])) + ' of ' + esc(bytesText(f[0])) + ' storage free';
    }

    function upFor(a) {
        return '<p class="uwf-meta">Up for ' + esc(dur(a.uptime)) + (storage(a) ? ' · ' + storage(a) : '') + (!a.sys || a.sys.cpu === null || a.sys.cpu === undefined ? ' · load ' + esc(a.load) : '') + careText(a.id) + '</p>';
    }

    /* what the access point itself said of the last day or week: [average or null, most or null] for each piece of time */
    /* the time an access point's charts show: a day or a week, or what there is of it so far. A day of
       which three hours are known is not an empty chart with a little line at its end */
    function machineSpan(id) {
        var d = S.week ? S.weekLoad : S.load, span = S.week ? 604800 : 86400, mine = d && d.machine ? d.machine.filter(function (r) { return r[0] === id; }) : [];
        if (!mine.length) {
            return null;
        }
        var first = mine.reduce(function (a, r) { return Math.min(a, r[1]); }, d.t), all = first <= d.t - span * 0.94;
        var from = all ? d.t - span : Math.min(first, d.t - 3600);
        return { from: from, to: d.t, all: all, n: Math.max(8, Math.min(96, Math.floor((d.t - from) / Math.max(300, d.step)))) };
    }

    function machineRows(id, col, most, now) {
        var d = S.week ? S.weekLoad : S.load, w = machineSpan(id), out = [];
        if (!w) {
            return null;
        }
        for (var i = 0; i < w.n; i++) {
            out.push([]);
        }
        d.machine.forEach(function (r) {
            var at = Math.floor((r[1] - w.from) / (w.to - w.from) * w.n);
            if (r[0] === id && r[col] !== null && at >= 0) {
                out[Math.min(w.n - 1, at)].push([r[col], r[most]]);
            }
        });
        /* the end of the line is what the rings say now, so it moves with them between two looks at the history */
        if (now !== null && now !== undefined) {
            out[w.n - 1].push([now, now]);
        }
        var got = out.map(function (l) {
            return l.length ? [Math.round(l.reduce(function (a, x) { return a + x[0]; }, 0) / l.length), Math.max.apply(null, l.map(function (x) { return x[1]; }))] : null;
        });
        return got.map(function (x, k) {            // one missed reading is no gap in the line
            return x || !got[k - 1] || !got[k + 1] ? x : [Math.round((got[k - 1][0] + got[k + 1][0]) / 2), Math.max(got[k - 1][1], got[k + 1][1])];
        });
    }

    /* one figure of an access point: a ring with what it is now, a line of words, and its last day */
    function gauge(a, o) {
        var CH = window.UniSenseChart, rows = o.col ? machineRows(a.id, o.col, o.most, o.now) : null, seen = (rows || []).filter(Boolean), draws = CH && seen.length > 1, line = '', n = rows ? rows.length : 0;
        var top = seen.length ? Math.max.apply(null, seen.map(function (r) { return r[1]; })) : 0, avg = seen.length ? Math.round(seen.reduce(function (x, r) { return x + r[0]; }, 0) / seen.length) : 0;
        if (draws) {
            var w = machineSpan(a.id), low = Math.min.apply(null, seen.map(function (r) { return r[0]; }));
            var at = function (i) {
                var t = new Date((w.from + i * (w.to - w.from) / n) * 1000), hm = { hour: '2-digit', minute: '2-digit' };
                return w.to - w.from > 90000 ? t.toLocaleDateString([], { weekday: 'short', day: 'numeric' }) : t.toLocaleTimeString([], hm);
            };
            line = CH.lines({ id: 'ap-' + o.key + '-' + a.id, label: o.name + ' of ' + a.name + (S.week ? ', the last 7 days' : ', the last 24 hours') + ': ' + avg + o.unit + ' on average, ' + top + o.unit + ' at most', y: function (v) { return Math.round(v) + o.unit; },
                first: rows.findIndex(Boolean), series: [{ vals: rows.map(function (r) { return r && (o.peak ? r[1] : r[0]); }), cls: 'is-1', area: true }],
                range: o.near ? [Math.max(0, Math.floor((low - 4) / 10) * 10), Math.ceil((top + 4) / 10) * 10] : null,
                tip: function (i) {
                    var t = new Date((w.from + (i + 0.5) * (w.to - w.from) / n) * 1000), r = rows[i];
                    return '<b>' + esc(S.week ? t.toLocaleDateString([], { weekday: 'short', day: 'numeric' }) + ', ' : '') + esc(t.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })) + '</b>' +
                        (r ? CH.row('is-1', (o.peak ? r[1] : r[0]) + o.unit, o.peak ? 'at most' : 'average') + (!o.peak && r[1] > r[0] ? CH.row('', r[1] + o.unit, 'at most') : '') : '<span>no answer</span>');
                },
                ticks: w.all ? S.week ? [[0, '7 days ago'], [n - 1, 'now']] : [[0, '24 h ago'], [n / 2, '12 h'], [n - 1, 'now']] : [[0, at(0)], [n - 1, 'now']] });
        }
        return '<div class="uwf-gauge' + (o.hot ? ' is-' + o.hot : '') + '"><div class="uwf-gauge-now"><span class="uwf-dial"><svg viewBox="0 0 36 36" aria-hidden="true"><circle cx="18" cy="18" r="15"></circle>' +
            (o.pct > 0 ? '<circle class="is-now" cx="18" cy="18" r="15" pathLength="100" style="stroke-dasharray:' + Math.min(100, Math.round(o.pct)) + ' 100"></circle>' : '') + '</svg><b>' + esc(o.now) + '<small>' + esc(o.short) + '</small></b></span>' +
            '<span><b>' + o.name + '</b><small>' + esc(o.text) + '</small>' + (draws ? '<small>' + (o.peak ? 'Peak ' + top + o.unit : 'Average ' + avg + o.unit + ', peak ' + top + o.unit) + '</small>' : '') + '</span></div>' + line + '</div>';
    }

    /* how the access point itself does. Processor, storage and temperature need UniWRT 2.4 */
    function gauges(a) {
        var y = a.sys || {}, out = '', used;
        if (y.cpu !== null && y.cpu !== undefined) {
            out += gauge(a, { key: 'cpu', name: 'Processor', col: 2, most: 3, pct: y.cpu, now: y.cpu, short: '%', unit: '%', hot: y.cpu >= 95 ? 'warn' : '', text: y.cpu >= 80 ? 'Working hard' : y.cpu >= 40 ? 'Busy' : 'Plenty to spare' });
        }
        if (a.mem && a.mem[0]) {
            used = Math.round((1 - a.mem[1] / a.mem[0]) * 100);
            out += gauge(a, { key: 'mem', name: 'Memory', near: true, col: 4, most: 4, pct: used, now: used, short: '%', unit: '%', hot: used > 90 ? 'crit' : used >= 80 ? 'warn' : '', text: bytesText(a.mem[1]) + ' of ' + bytesText(a.mem[0]) + ' free' });
        }
        if (y.temp) {
            out += gauge(a, { key: 'temp', name: 'Temperature', near: true, col: 5, most: 5, peak: true, pct: y.temp, now: y.temp, short: '°', unit: '°', hot: y.temp >= HOT ? 'crit' : y.temp >= HOT - 10 ? 'warn' : '', text: y.temp >= HOT ? 'Too hot' : y.temp >= HOT - 10 ? 'Warm' : 'Fine' });
        }
        return out ? '<div class="uwf-gauges">' + out + '</div>' : '';
    }

    function weekSwitch() {
        return S.st.options.history ? '<span class="uwf-span" role="group" aria-label="Time shown">' + [['day', '24 h', !S.week], ['week', '7 days', S.week]].map(function (x) {
            return '<button type="button" data-uwf-span="' + x[0] + '" aria-pressed="' + (x[2] ? 'true' : 'false') + '">' + x[1] + '</button>';
        }).join('') + '</span>' : '';
    }

    /* the access points as machines, beside what they do for the Wi-Fi */
    function systemCard() {
        var on = aps().filter(function (a) { return a.ok; }), some = on.slice(0, 4), cards = some.map(function (a) { return [a, gauges(a)]; }).filter(function (x) { return x[1]; });
        if (!cards.length) {
            return '';
        }
        var d = S.week ? S.weekLoad : S.load, old = cards.filter(function (x) { return !x[0].sys; }), any = d && d.machine && d.machine.length > 2;
        return '<div class="utm-card uwf-system"><div class="utm-card-head"><b>System</b>' + (any || S.week ? weekSwitch() : '') + '</div><div class="uwf-machines">' + cards.map(function (x) {
            var a = x[0];
            return '<section aria-label="' + esc(a.name) + '"><h4>' + (aps().length > 1 ? esc(a.name) + ' <small>' : '<small>') + esc([a.model, 'up for ' + dur(a.uptime)].filter(Boolean).join(' · ')) + (storage(a) ? ' · ' + storage(a) : '') + '</small></h4>' + x[1] + '</section>';
        }).join('') + '</div>' + (!S.st.options.history ? '<p class="usn-hint">Turn on "Keep a Wi-Fi history" to see the last day and week here.</p>' : !any && !S.week ? '<p class="usn-hint">The charts begin in a few minutes: a reading is kept every minute from now on.</p>' : '') +
            (old.length ? '<p class="usn-hint">' + esc(list(old.map(function (x) { return x[0].name; }))) + ': processor, temperature and storage come with UniWRT 2.4 or newer.</p>' : '') +
            (on.length > some.length ? '<button type="button" class="btn btn-link btn-sm" data-uwf-see="points">All ' + on.length + ' access points</button>' : '') + '</div>';
    }

    function ports(a) {
        var p = a.sys && a.sys.ports || [], cable = S.st.cable || {};
        return p.length ? '<div class="uwf-ports"><h4>Network ports</h4><ul>' + p.map(function (x) {
            var on = Object.keys(cable).filter(function (m) { return cable[m].ap === a.id && cable[m].port === x[0]; });
            var who = on.length === 1 ? nameOf(on[0]) : on.length ? plural(on.length, 'device', 'devices') : '';
            return '<li class="' + (x[1] ? x[2] && x[2] < 1000 ? 'is-slow' : 'is-up' : '') + '" title="' + esc(x[0] + (x[1] ? ', ' + (x[2] ? x[2] + ' Mbit/s' : 'connected') : ', nothing plugged in') + (who ? ', ' + who : '')) + '"><i class="fa fa-ethernet"></i><b>' + esc(x[0]) + '</b><small>' + (x[1] ? esc(x[2] ? x[2] >= 1000 ? x[2] / 1000 + ' Gb/s' : x[2] + ' Mb/s' : 'up') : 'free') + '</small></li>';
        }).join('') + '</ul></div>' : '';
    }

    /* its software: what it runs, and what is new. UniWRT updates itself from here; OpenWrt is only told */
    function software(a) {
        var v = S.vers[a.id], go = S.going[a.id], fw, id = esc(a.id);
        if (!v || !a.ok) {
            return '';
        }
        fw = v.fw;
        function row(name, now, next, act) {
            return '<li' + (next ? ' class="is-new"' : '') + '><b>' + name + '</b><span>' + esc(now) + (next ? ' <i class="fa fa-arrow-right"></i> ' + esc(next) : '') + '</span>' + act + '</li>';
        }
        return '<div class="uwf-soft"><h4>Software</h4><ul>' +
            row('UniWRT', v.version, go || v.update ? v.latest : '', go ? '<small role="status"><i class="fa fa-spinner fa-pulse"></i> ' + esc({ check: 'Checking', download: 'Downloading', install: 'Installing', verify: 'Almost done' }[go.step] || 'Starting') + '</small>' :
                v.update ? v.block.length ? '<small>can\'t yet</small>' : '<button type="button" class="btn btn-primary btn-xs" data-uwf-update="' + id + '"' + (S.job ? ' disabled' : '') + '>Update</button>' : '<small>' + (v.latest ? 'up to date' : '') + '</small>') +
            row('OpenWrt', fw.version, fw.latest, fw.latest ? '<button type="button" class="btn btn-default btn-xs" data-uwf-firmware="' + id + '">How</button>' : '<small>' + (v.checked ? 'up to date' : '') + '</small>') + '</ul>' +
            (v.update && v.block.length ? '<p class="uwf-meta">' + esc(waits(v.block)) + '</p>' : '') +
            '<p class="uwf-meta">' + (v.checking ? 'Looking for updates…' : (v.error ? 'It could not look for updates: ' + esc(v.error) : v.checked ? 'Looked ' + esc(ago(v.checked)) : 'Not looked for updates yet') +
                '. <button type="button" class="btn btn-link btn-sm" data-uwf-look="' + id + '">Look again</button>') + '</p></div>';
    }

    function ago(t) {
        var s = Math.max(0, Date.now() / 1000 - t);
        return s < 120 ? 'just now' : dur(s).replace(/ \d+ (h|min)$/, '') + ' ago';
    }

    function readVersions() {
        return get('updates').then(function (d) {
            if (d && d.ok) {
                S.vers = d.aps;
                S.versAt = Date.now();
                Object.keys(d.aps).forEach(function (id) {
                    if (d.aps[id].run && d.aps[id].run.state === 'running' && !S.going[id]) {
                        updating(id, d.aps[id].run);
                    }
                });
                draw();
            }
        });
    }

    /* looks again; the access point does that by itself, a few seconds long */
    function lookAgain(id) {
        var end = Date.now() + 60000;
        function step(what) {
            post('update', { ap: id, 'do': what }).then(function (r) {
                if (r && r.ok) {
                    S.vers[id] = r;
                    draw();
                }
                if (r && r.ok && r.checking && Date.now() < end) {
                    setTimeout(function () { step('status'); }, 2500);
                } else if (!r || !r.ok) {
                    S.note = { bad: true, html: esc(why(r && r.error)) };
                    draw();
                }
            });
        }
        step('check');
    }

    /* an update that runs. In the middle of it the helper is replaced: no answer for a moment is no failure */
    function updating(id, run) {
        var end = Date.now() + 360000;
        S.going[id] = run || {};
        draw();
        function over(note) {
            delete S.going[id];
            S.note = note;
            load(true);
            readVersions();
        }
        (function step() {
            setTimeout(function () {
                post('update', { ap: id, 'do': 'status' }).then(function (r) {
                    var go = r && r.ok && r.run;
                    if (go && go.state === 'done') {
                        return over({ html: '<b>' + esc(apName(id)) + '</b> has UniWRT ' + esc(go.to) + ' now.' });
                    }
                    if (go && (go.state === 'failed' || go.state === 'interrupted')) {
                        return over({ bad: true, html: 'The update of <b>' + esc(apName(id)) + '</b> did not work: ' + esc(cap(go.line || 'it was interrupted')) });
                    }
                    if (Date.now() > end) {
                        return over({ bad: true, html: '<b>' + esc(apName(id)) + '</b> has not said how its update went. Look at its own page.' });
                    }
                    S.going[id] = go || S.going[id];
                    draw();
                    step();
                });
            }, 3000);
        })();
    }

    function askUpdate(id) {
        var v = S.vers[id];
        var el = dialog('Update UniWRT on ' + apName(id), '<p>UniWRT ' + esc(v.version) + ' becomes <b>' + esc(v.latest) + '</b>. It takes a minute or two. Wi-Fi and settings stay as they are.</p>' +
            (v.notes.length ? '<ul class="uwf-new">' + v.notes.map(function (n) { return '<li>' + esc(n) + '</li>'; }).join('') + '</ul>' : '') + '<div class="usn-dialog-msg" data-f="msg" role="alert"></div>',
            '<button type="button" class="btn btn-default" data-dismiss="modal">Cancel</button><button type="button" class="btn btn-primary" data-f="save">Update</button>');
        el.querySelector('[data-f="save"]').addEventListener('click', function (e) {
            e.target.disabled = true;
            post('update', { ap: id, 'do': 'start' }).then(function (r) {
                if (!r || !r.ok || !r.run || r.run.state !== 'running' && r.run.state !== 'done') {
                    e.target.disabled = false;
                    return el.say(r && r.ok ? r.block.length ? waits(r.block) : 'It did not start. Look again for updates first.' : why(r && r.error));
                }
                el.done();
                updating(id, r.run);
            });
        });
    }

    /* OpenWrt itself: a failed one can not be undone from here, so it is done on the access point's own page */
    function tellFirmware(id) {
        var v = S.vers[id].fw, a = aps().filter(function (x) { return x.id === id; })[0], can = !v.block.length;
        var el = dialog('OpenWrt ' + v.latest + ' for ' + a.name, '<p>' + (v.kind === 'service' ? 'An update of the version it runs now (' + esc(v.version) + '), with fixes for problems and security.' : 'A new series of OpenWrt; it runs ' + esc(v.version) + ' now. Not urgent, and worth a quiet moment.') + '</p>' +
            (can ? '<ol class="uwf-new"><li><b>Make a backup</b> here first.</li><li>Open the access point\'s own page and go to ' + (v.page ? '<b>System → Attended Sysupgrade</b>. It builds an image with your packages and keeps the settings.' : '<b>System → Backup / Flash Firmware</b>, with the image for your model from openwrt.org. Keep the settings.') +
                '</li><li>Its Wi-Fi is gone for about five minutes. Don\'t switch it off meanwhile.</li></ol><p class="usn-hint">UniSense does not install this itself: if something goes wrong, you want to be near the access point.</p>' :
                '<p class="uwf-warn">' + esc(waits(v.block)) + '</p>'),
            '<button type="button" class="btn btn-default" data-dismiss="modal">Close</button>' + (can ? '<button type="button" class="btn btn-default" data-f="backup">Backup</button>' : '') +
            (/^https?:\/\//.test(a.page) ? '<a class="btn btn-primary" href="' + esc(a.page) + '" target="_blank" rel="noopener noreferrer">Open its page</a>' : ''));
        if (can) {
            el.querySelector('[data-f="backup"]').addEventListener('click', function () {
                window.jQuery(el).on('hidden.bs.modal', function () { askBackup(id); });
                el.done();
            });
        }
    }

    /* the settings in a file, made by the access point and handed to this browser */
    function lastBackup(id, now) {
        var all = {};
        try {
            all = JSON.parse(localStorage.getItem('unisense-wifi-backup')) || {};
            if (now) {
                all[id] = now;
                localStorage.setItem('unisense-wifi-backup', JSON.stringify(all));
            }
        } catch (e) { /* then it is not remembered */ }
        return all[id];
    }

    function askBackup(id) {
        var last = lastBackup(id);
        var el = dialog('Backup of ' + apName(id), '<p>All settings of this access point in one file: networks, radios, addresses, and what else you changed.</p><p class="uwf-warn">It has your Wi-Fi passwords in it. Keep it where only you can get at it.</p>' +
            '<p class="usn-hint">The access point\'s own password and private keys are not in it. UniSense keeps no copy. To put it back, on the same model: its own page, System → Backup / Flash Firmware → Restore backup.</p>' +
            (last ? '<p class="usn-hint">The last one from this browser: ' + esc(new Date(last).toLocaleDateString([], { day: 'numeric', month: 'long', year: 'numeric' })) + '.</p>' : '') + '<div class="usn-dialog-msg" data-f="msg" role="alert"></div>',
            '<button type="button" class="btn btn-default" data-dismiss="modal">Cancel</button><button type="button" class="btn btn-primary" data-f="save"><i class="fa fa-download"></i> Download</button>');
        el.querySelector('[data-f="save"]').addEventListener('click', function (e) {
            var b = e.currentTarget;
            b.disabled = true;
            post('backup', { ap: id }).then(function (r) {
                var raw, a, url;
                b.disabled = false;
                if (!r || !r.ok) {
                    return el.say(why(r && r.error));
                }
                raw = atob(r.data);
                url = URL.createObjectURL(new Blob([Uint8Array.from(raw, function (c) { return c.charCodeAt(0); })], { type: 'application/gzip' }));
                a = document.createElement('a');
                a.href = url;
                a.download = 'backup-' + (apName(id).replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') || 'access-point') + '-' + new Date().toLocaleDateString('sv') + '.tar.gz';
                document.body.appendChild(a);
                a.click();
                a.remove();
                setTimeout(function () { URL.revokeObjectURL(url); }, 60000);
                lastBackup(id, Date.now());
                el.done();
                S.note = { html: 'The backup of <b>' + esc(apName(id)) + '</b> is with your downloads.' };
                draw();
            });
        });
    }

    /* what can be done with an access point from here */
    function controls(a) {
        var c = S.cfg && S.cfg[a.id] && S.cfg[a.id].ok, id = esc(a.id), no = S.job ? ' disabled' : '', y = a.sys || {}, more = a.api >= 4 && a.ok && a.manage;
        var page = /^https?:\/\//.test(a.page) ? '<a class="btn btn-default btn-sm" href="' + esc(a.page) + '" target="_blank" rel="noopener noreferrer"><i class="fa fa-arrow-up-right-from-square"></i> Its page</a>' : '';
        function sure(kind, text, label) {
            return '<div class="uwf-net-foot"><span>' + text + '</span><button type="button" class="btn btn-default btn-sm" data-uwf="no">Cancel</button><button type="button" class="btn btn-danger btn-sm" data-uwf-' + kind + '="' + id + '">' + label + '</button></div>';
        }
        function act(attr, icon, label, title) {
            return '<button type="button" class="btn btn-default btn-sm" ' + attr + ' title="' + title + '"><i class="fa ' + icon + '"></i> ' + label + '</button>';
        }
        if (S.ask === 'reboot:' + a.id) {
            return sure('reboot', 'Restart it? Its Wi-Fi is gone for a minute or two.', 'Restart');
        }
        if (S.ask === 'wifi:' + a.id) {
            return sure('rewifi', 'Restart its Wi-Fi? Every device drops off for a few seconds' + (c && S.cfg[a.id].radios.some(function (r) { return r.radar && r.on; }) ? ', and 5 GHz stays silent for a minute or more: it is on a radar channel' : '') + '.', 'Restart Wi-Fi');
        }
        return '<div class="uwf-acts">' + (c ? act('data-uwf-radios="' + id + '"' + no, 'fa-sliders', 'Radios', 'Channel, width, power, country and a search for a quiet channel') : '') +
            (more ? act('data-uwf-ask="wifi:' + id + '"' + no, 'fa-wifi', 'Restart Wi-Fi', 'Only the Wi-Fi; cables stay connected') + (y.lights === null || y.lights === undefined ? '' : act('data-uwf-tool="find" data-ap="' + id + '"' + (S.blink[a.id] > Date.now() ? ' disabled' : ''), 'fa-location-crosshairs', S.blink[a.id] > Date.now() ? 'Blinking…' : 'Find it', 'Its lights blink for 20 seconds') + act('data-uwf-tool="' + (y.lights ? 'dark' : 'lights') + '" data-ap="' + id + '"', y.lights ? 'fa-moon' : 'fa-lightbulb', y.lights ? 'Lights off' : 'Lights on', y.lights ? 'For the bedroom: all its lights go off and stay off' : 'Its lights show again what it does')) +
                act('data-uwf-care="' + id + '"', 'fa-clock', 'Night and restart', 'Lights off at night, and a restart once a week') + act('data-uwf-log="' + id + '"', 'fa-file-lines', 'Log', 'What the access point itself wrote down last') + (a.api >= 6 ? act('data-uwf-backup="' + id + '"', 'fa-download', 'Backup', 'All its settings in one file') : '') : '') +
            (c ? act('data-uwf-ask="reboot:' + id + '"' + no, 'fa-power-off', 'Restart', 'The whole access point') : '') + page + '</div>';
    }

    function tool(id, what, b) {
        b.disabled = true;
        return post('tool', { ap: id, 'do': what }).then(function (r) {
            b.disabled = false;
            S.note = r && r.ok ? { html: { find: 'The lights of <b>' + esc(apName(id)) + '</b> blink for 20 seconds.', dark: 'The lights of <b>' + esc(apName(id)) + '</b> are off now.', lights: 'The lights of <b>' + esc(apName(id)) + '</b> are on again.',
                wifi: '<b>' + esc(apName(id)) + '</b> restarts its Wi-Fi. Devices come back by themselves.' }[what] } : { bad: true, html: esc(why(r && r.error)) };
            if (r && r.ok && what === 'find') {         // once at a time: the end of one would cut the next one short
                var said = S.note;
                S.blink[id] = Date.now() + 21000;
                setTimeout(function () {
                    S.note = S.note === said ? null : S.note;
                    draw();
                }, 21100);
            }
            if (r && r.ok && (what === 'dark' || what === 'lights')) {
                aps().filter(function (a) { return a.id === id; }).forEach(function (a) { a.sys.lights = what === 'lights'; });
            }
            draw();
        });
    }

    function showLog(id) {
        var el = dialog('Log of ' + apName(id), '<input type="search" class="form-control" data-f="find" placeholder="Only lines with…" aria-label="Only lines with"><pre class="uwf-lines" data-f="lines" tabindex="0">Reading…</pre>',
            '<button type="button" class="btn btn-default" data-f="copy">Copy</button><button type="button" class="btn btn-default" data-f="again">Read again</button><button type="button" class="btn btn-primary" data-dismiss="modal">Close</button>');
        var box = el.querySelector('[data-f="lines"]'), lines = [];
        function paint() {
            var q = el.val('find').toLowerCase(), hit = lines.filter(function (l) { return l.toLowerCase().indexOf(q) !== -1; });
            box.textContent = hit.length ? hit.join('\n') : lines.length ? 'No line has that.' : 'The log is empty.';
            box.scrollTop = box.scrollHeight;
        }
        function read() {
            post('tool', { ap: id, 'do': 'log' }).then(function (r) {
                if (!r || !r.ok) {
                    box.textContent = why(r && r.error);
                    return;
                }
                lines = r.lines || [];
                paint();
            });
        }
        read();
        el.querySelector('[data-f="find"]').addEventListener('input', paint);
        el.querySelector('[data-f="again"]').addEventListener('click', read);
        el.querySelector('[data-f="copy"]').addEventListener('click', function (e) {
            (navigator.clipboard ? navigator.clipboard.writeText(box.textContent) : Promise.reject()).then(function () { e.target.textContent = 'Copied'; }, function () { window.getSelection().selectAllChildren(box); });
        });
    }

    function dur(s) {
        var d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
        return d ? d + ' d ' + h + ' h' : h ? h + ' h ' + m + ' min' : m + ' min';
    }

    /* how busy a channel was over the last day */
    function busyLine(ap, band) {
        if (!S.load) {
            return '';
        }
        var rows = S.load.rows.filter(function (r) { return r[0] === ap && r[1] === band && r[4] !== null; });
        if (rows.length < 3) {
            return '';
        }
        var from = S.load.t - 86400, d = '', last = 0, top = Math.max.apply(null, rows.map(function (r) { return r[4]; }));
        rows.forEach(function (r) {
            var x = Math.max(0, (r[2] - from) / 86400 * 100), y = 24 - r[4] / 100 * 23;
            d += (d && r[2] - last <= 3 * S.load.step ? 'L' : 'M') + x.toFixed(1) + ' ' + y.toFixed(1);
            last = r[2];
        });
        return '<span class="uwf-spark" title="How busy the channel was in the last 24 hours, up to ' + esc(top) + '%"><svg viewBox="0 0 100 25" preserveAspectRatio="none" aria-hidden="true"><path d="' + d + '"/></svg><small>24 h, up to ' + esc(top) + '%</small></span>';
    }

    /* the networks on one band of an access point */
    function onBand(a, band) {
        return a.radios.filter(function (x) { return x.band === band; }).map(function (x) { return x.ssid; }).filter(function (x, i, all) { return all.indexOf(x) === i; });
    }

    function radioRows(a) {
        var c = S.cfg && S.cfg[a.id] && S.cfg[a.id].ok ? S.cfg[a.id] : null;
        var rows = c ? c.radios.map(function (r) {
            var live = a.radios.filter(function (x) { return x.band === r.band; });
            return { band: r.band, on: r.on, channel: live[0] ? live[0].channel : 0, auto: r.channel === 'auto', width: r.width.replace(/\D/g, ''), busy: live[0] ? live[0].busy : null,
                wait: live[0] ? live[0].wait : 0, n: live.reduce(function (s, x) { return s + x.clients; }, 0), up: live.length > 0, radar: r.radar,
                used: c.nets.some(function (n) { return n.radio === r.id && n.on; }) };
        }) : BANDS.map(function (b) {
            var live = a.radios.filter(function (x) { return x.band === b; });
            return live.length && { band: b, on: true, up: true, channel: live[0].channel, busy: live[0].busy, wait: live[0].wait, n: live.reduce(function (s, x) { return s + x.clients; }, 0) };
        }).filter(Boolean);
        return rows.map(function (r) {
            return '<li' + (r.on && r.up ? '' : ' class="is-off"') + '><b>' + esc(r.band) + ' GHz</b><span>' + (r.on ? r.wait ? 'Listening for radar, ready in about ' + esc(Math.ceil(r.wait / 60)) + ' min' :
                r.up ? 'Channel ' + esc(r.channel) + (r.auto ? ' (automatic)' : '') + (r.width ? ' · ' + esc(r.width) + ' MHz' : '') + (r.busy === null || r.busy === undefined ? '' : ' · ' + esc(r.busy) + '% busy') :
                    r.used ? r.radar ? 'Not on the air yet: it listens for radar first' : 'Not on the air' : 'No network on it' : 'Off') + '<small>' + esc(onBand(a, r.band).join(', ')) + '</small></span>' +
                busyLine(a.id, r.band) + '<span class="uwf-n">' + esc(r.n) + '</span></li>';
        }).join('');
    }

    function apCard(a) {
        var cable = Object.keys(S.st.cable || {}).filter(function (m) { return S.st.cable[m].ap === a.id; });
        var here = devices().filter(function (m) { return S.st.wifi[m].ap === a.id; }), most = aps().length === 1 ? 24 : 8;
        return '<li class="utm-card uwf-ap" data-uwf-ap="' + esc(a.id) + '"><div class="uwf-ap-in"><div class="uwf-ap-about"><div class="uwf-net-head"><span class="uwf-ico"><i class="fa fa-tower-broadcast"></i></span><span class="uwf-net-name"><b>' + esc(a.name) + '</b><small>' + about(a) + '</small></span>' +
            (a.ok ? chip('Online', 'is-ok') : chip('Not answering', 'is-crit')) + '</div>' + (a.ok ? gauges(a) + upFor(a) + ports(a) + software(a) : '<p class="uwf-err">' + esc(cap(a.error || 'it has not answered yet')) + '</p>') + controls(a) + '</div>' +
            (a.ok ? '<ul class="uwf-radios">' + radioRows(a) + '</ul>' : '') + '</div>' +
            (a.ok && here.length ? '<div class="uwf-on"><h4>On its Wi-Fi</h4>' + people(here, most) + (here.length > most ? '<button type="button" class="btn btn-link btn-sm" data-uwf-ap-devices="' + esc(a.id) + '">All ' + esc(here.length) + ' devices</button>' : '') + '</div>' : '') +
            (a.ok && cable.length ? '<div class="uwf-on"><h4>Plugged into it</h4><ul class="uwf-who">' + cable.slice(0, most).map(function (m) {
                return '<li><a href="/ui/unisense/networkmap#' + esc(m) + '"><i class="fa fa-ethernet"></i><span>' + esc(nameOf(m)) + '</span><small>' + esc(S.st.cable[m].port) + '</small></a></li>';
            }).join('') + '</ul></div>' : '') + '</li>';
    }

    function panePoints() {
        return '<ul class="uwf-aps">' + aps().map(apCard).join('') + '</ul>' + (managed().length ? '<div class="utm-card uwf-roam">' + sw('roam', 'Help devices find the nearest access point',
            'A phone that looks for a better signal asks, and gets a list of your access points with the same Wi-Fi' + (aps().length === 1 ? ': with one access point, that is its other band' : '') + '. It decides by itself: nothing is moved or disconnected.', S.st.options.roam) + roamText() + '</div>' : '');
    }

    /* what came of it, for each access point */
    function roamText() {
        var r = S.st.roam || {}, rows = aps().filter(function (a) { return r[a.id]; });
        if (!S.st.options.roam) {
            return '';
        }
        return rows.length ? '<ul class="uwf-roams">' + rows.map(function (a) {
            var x = r[a.id], bad = { old: 'needs UniWRT 2.9: update it first', steered: 'has usteer or DAWN, which already does this' }[x.error] || (x.error ? why(x.error) : '');
            return '<li><i class="fa fa-fw ' + (bad ? 'fa-circle-info' : 'fa-circle-check is-ok') + '"></i><span><b>' + esc(a.name) + '</b> ' + (bad ? esc(bad) : x.n ? 'knows ' + esc(plural(x.n, 'place', 'places')) + ' on other access points' + (x.trans ? ', and advises a device that asks (802.11v)' : '') :
                x.nets > 1 ? 'tells devices about its other band' : 'has no other place to name yet') + '</span></li>';
        }).join('') + '</ul>' : '<p class="usn-hint">It starts within a minute.</p>';
    }

    /* ------------------------------------------------------------- devices */
    function chart(h) {
        var W = 600, H = 110, from = h.t - 86400, low = -90, high = -30;
        var rows = h.rows.filter(function (r) { return r[3]; });
        if (!rows.length) {
            return '<p class="uwf-meta">' + (h.rows.length ? 'This access point does not report how strong the signal is.' : 'No history yet. It is written once a minute from now on.') + '</p>';
        }
        function y(v) {
            return (1 - (Math.max(low, Math.min(high, v)) - low) / (high - low)) * H;
        }
        var d = '', last = 0, weak = 0, sum = 0;
        rows.forEach(function (r) {
            d += (d && r[0] - last <= 3 * h.step ? 'L' : 'M') + ((r[0] - from) / 86400 * W).toFixed(1) + ' ' + y(r[3]).toFixed(1);
            last = r[0];
            sum += r[3];
            weak += r[3] < WEAK ? h.step : 0;
        });
        var avg = Math.round(sum / rows.length), used = {};
        h.rows.forEach(function (r) { used[r[1]] = 1; });
        var at = [18, 12, 6, 0].map(function (n) {
            return '<span>' + (n ? n + ' h ago' : 'now') + '</span>';
        }).join('');
        return '<div class="uwf-chart" data-uwf-chart><svg viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none" role="img" aria-label="Signal in the last 24 hours, ' + esc(avg) + ' dBm on average">' +
            '<path class="uwf-weak" d="M0 ' + y(WEAK) + 'H' + W + 'V' + H + 'H0z"/><path class="uwf-grid" d="M0 ' + y(-45) + 'H' + W + 'M0 ' + y(-60) + 'H' + W + '"/><path class="uwf-line" d="' + d + '"/></svg>' +
            '<i class="uwf-cross" hidden></i><span class="uwf-ytop">strong</span><span class="uwf-ylow">weak</span></div><div class="uwf-x"><span>24 h ago</span>' + at + '</div>' +
            '<p class="uwf-meta" data-uwf-read>On average ' + esc(avg) + ' dBm, ' + esc(word(avg)) + (weak > 600 ? '. Weak for ' + esc(dur(weak)) : '') +
            (Object.keys(used).length > 1 ? '. Used ' + esc(list(Object.keys(used).map(apName))) : '') + '.' + (avg < WEAK ? ' It is far from its access point: moving either, or a second access point, helps more than any setting.' : '') + '</p>';
    }

    function panel(mac) {
        var h = S.hist[mac], w = S.st.wifi[mac], blocked = S.st.blocked.indexOf(mac) !== -1;
        var a = aps().filter(function (x) { return x.id === w.ap; })[0];
        return '<div class="uwf-panel">' + (LIM.of('device', mac) ? '<div class="uwf-chips">' + limitChip('device', mac) + '</div>' : '') + whyBox(mac) + (h ? h.ok ? chart(h) : '<p class="uwf-meta">' + esc(cap(h.error)) + '</p>' : '<div class="utm-loading"><i class="fa fa-spinner fa-pulse"></i></div>') +
            (h && h.ok && h.events.length ? '<ul class="uwf-log is-short">' + h.events.slice(0, 5).map(eventRow).join('') + '</ul>' : '') +
            '<div class="uwf-net-foot"><span class="uwf-msg" data-uwf-dev-msg></span>' + (S.why[mac] ? '' : '<button type="button" class="btn btn-default btn-sm" data-uwf-why="' + esc(mac) + '"><i class="fa fa-stethoscope"></i> Why is it slow?</button>') +
            (w.guest ? '' : '<button type="button" class="btn btn-default btn-sm" data-uwf-limit="' + esc(mac) + '"><i class="fa fa-gauge"></i> Speed limit</button>') +
            (w.guest ? '' : '<a class="btn btn-default btn-sm" href="/ui/unisense/networkmap#' + esc(mac) + '">On the map</a>') +
            (a && a.manage ? '<button type="button" class="btn btn-default btn-sm" data-uwf-kick="' + esc(mac) + '"><i class="fa fa-rotate"></i> Reconnect</button>' : '') +
            (w.guest ? '' : '<button type="button" class="btn btn-' + (blocked ? 'default' : 'danger') + ' btn-sm" data-uwf-block="' + esc(mac) + '" data-on="' + (blocked ? 0 : 1) + '"><i class="fa ' + (blocked ? 'fa-check' : 'fa-ban') + '"></i> ' + (blocked ? 'Allow' : 'Block') + '</button>') + '</div></div>';
    }

    /* "Why is it slow?": one answer, one thing to do, and what was looked at */
    function whyBox(mac) {
        var r = S.why[mac], act;
        if (!r) {
            return '';
        }
        if (r.busy) {
            return '<div class="uwf-why" role="status"><i class="fa fa-spinner fa-pulse"></i><div><b>Having a look…</b><p>Signal, channel, Internet line and ten pings. A few seconds.</p></div></div>';
        }
        if (!r.ok) {
            return '<div class="uwf-why is-bad" role="status"><i class="fa fa-triangle-exclamation"></i><div><b>That did not work</b><p>' + esc(r.error === 'gone' ? 'It is not on the Wi-Fi any more.' : cap(r.error || 'no answer')) + '</p></div></div>';
        }
        act = r.act === 'reconnect' ? '<button type="button" class="btn btn-primary btn-sm" data-uwf-kick="' + esc(mac) + '">Reconnect</button>' : r.act === 'radios' ? '<button type="button" class="btn btn-primary btn-sm" data-uwf-see="points">Access points</button>' :
            r.act === 'shield' ? '<a class="btn btn-primary btn-sm" href="/ui/unisense/shield#profiles">Shield, Profiles</a>' : '';
        var bad = r.checks.some(function (c) { return c[0] === 'bad'; }), warn = r.checks.some(function (c) { return c[0] === 'warn'; });
        return '<div class="uwf-why ' + (bad ? 'is-bad' : warn ? 'is-warn' : 'is-ok') + '" role="status"><i class="fa ' + (bad || warn ? 'fa-stethoscope' : 'fa-circle-check') + '"></i><div><b>' + esc(r.headline) + '</b><p>' + esc(r.tip) + '</p><ul>' + r.checks.map(function (c) {
            return '<li class="is-' + esc(c[0]) + '"><i class="fa fa-fw ' + ({ ok: 'fa-check', warn: 'fa-minus', bad: 'fa-xmark' }[c[0]] || 'fa-circle-info') + '"></i>' + esc(c[1]) + '</li>';
        }).join('') + '</ul><div class="uwf-why-foot">' + act + '<button type="button" class="btn btn-default btn-sm" data-uwf-why="' + esc(mac) + '">Look again</button></div></div></div>';
    }

    function ask(mac) {
        S.why[mac] = { busy: true };
        draw();
        post('why', { mac: mac }).then(function (r) {
            S.why[mac] = r || { ok: false };
            draw();
        });
    }

    function devRow(mac) {
        var w = S.st.wifi[mac], n = S.st.names[mac], open = S.cur === mac;
        return '<li class="uwf-dev' + (open ? ' is-open' : '') + '"><button type="button" data-uwf-dev="' + esc(mac) + '" ' + (S.wide ? 'aria-pressed' : 'aria-expanded') + '="' + open + '"><span class="uwf-dev-name"><b>' + esc(nameOf(mac)) + '</b><small>' + esc(n && n[1] ? n[1] : mac) + '</small></span>' +
            '<span class="uwf-dev-net">' + esc(w.ssid) + '<small>' + esc(apName(w.ap)) + '</small></span>' +
            '<span class="uwf-dev-sig">' + (w.signal ? AP.bars(w.signal, w.signal + ' dBm') + '<span>' + esc(word(w.signal)) + '</span>' : '&mdash;') + '<small>' + esc(w.band) + ' GHz' + (w.signal ? ' · ' + esc(w.signal) + ' dBm' : '') + '</small></span>' +
            '<span class="uwf-dev-speed">' + (w.down ? esc(w.down) + ' Mb/s' : '') + '<small>' + (w.down ? 'link speed' : '') + '</small></span><i class="fa fa-chevron-' + (S.wide ? 'right' : open ? 'up' : 'down') + '" aria-hidden="true"></i></button>' + (open && !S.wide ? panel(mac) : '') + '</li>';
    }

    function sw(key, title, help, on, off) {
        return '<div class="uwf-opt"><label class="ush-switch"><input type="checkbox" data-uwf-opt="' + key + '"' + (on ? ' checked' : '') + (off ? ' disabled' : '') + ' aria-label="' + esc(title) + '"><span></span></label><span><b>' + esc(title) + '</b><small>' + help + '</small></span></div>';
    }

    function paneDevices() {
        var q = S.q.toLowerCase(), all = devices();
        var hit = all.filter(function (m) {
            var w = S.st.wifi[m], n = S.st.names[m];
            return !q || [nameOf(m), m, n && n[1], w.ssid, apName(w.ap), w.band + ' ghz'].join(' ').toLowerCase().indexOf(q) !== -1;
        }).sort(function (a, b) { return nameOf(a).localeCompare(nameOf(b)); });
        var blocked = S.st.blocked, can = aps().some(function (a) { return a.manage; });
        // with room for it the details stand beside the list, and there is always a device to see
        S.cur = hit.indexOf(S.open) !== -1 ? S.open : S.wide && hit.length ? hit[0] : '';
        return '<div class="uwf-split"><div class="utm-card"><div class="uwf-find"><input type="search" class="form-control" data-uwf="find" placeholder="Name, address, network or access point" aria-label="Find a device" value="' + esc(S.q) + '"></div>' +
            '<ul class="uwf-devs">' + hit.map(devRow).join('') + '</ul>' + (hit.length ? '' : '<div class="utm-empty">' + (all.length ? 'No device matches.' : 'No device is on the Wi-Fi.') + '</div>') + '</div><div class="uwf-side">' +
            (S.wide && S.cur ? '<div class="utm-card uwf-one"><div class="uwf-net-head"><span class="uwf-ico"><i class="fa fa-mobile-screen"></i></span><span class="uwf-net-name"><b>' + esc(nameOf(S.cur)) + '</b><small>' + esc(S.cur) + '</small></span></div>' + panel(S.cur) + '</div>' : '') +
            '<div class="utm-card uwf-blocked"><div class="utm-card-head"><b>Blocked devices</b></div>' +
            sw('wifi_block', 'Keep blocked devices off the Wi-Fi too', can ? 'Without this a blocked device has no Internet but can still reach others on its own network. For a profile\'s bedtime there is a switch in Shield, Profiles.' :
                'Needs an access point that allows managing.', S.st.options.wifi_block, !can) +
            (blocked.length ? '<ul class="uwf-devs">' + blocked.map(function (m) {
                return '<li class="uwf-dev"><div><span class="uwf-dev-name"><b>' + esc(nameOf(m)) + '</b><small>' + esc(m) + '</small></span><span></span><button type="button" class="btn btn-default btn-sm" data-uwf-block="' + esc(m) + '" data-on="0">Allow</button></div></li>';
            }).join('') + '</ul>' : '') +
            aps().filter(function (a) { return a.bans_error; }).map(function (a) { return '<p class="uwf-err">' + esc(a.name) + ' could not be told who is blocked: ' + esc(why(a.bans_error)) + '</p>'; }).join('') + '</div></div></div>';
    }

    /* ------------------------------------------------------------- activity */
    function eventRow(e) {
        var kind = e[1], who = e[2] ? '<b>' + esc(nameOf(e[2])) + '</b> ' : '', ap = '<b>' + esc(apName(e[3])) + '</b>';
        var text = {
            joined: ['fa-right-to-bracket', who + 'joined ' + esc(e[4]) + ' (' + esc(e[5]) + ' GHz) at ' + ap], left: ['fa-right-from-bracket', who + 'left ' + esc(e[4])],
            moved: ['fa-person-walking', who + 'moved from <b>' + esc(apName(e[4])) + '</b> to ' + ap], band: ['fa-arrows-up-down', who + 'went from ' + esc(e[4]) + ' to ' + esc(e[5]) + ' GHz'],
            'ap-off': ['fa-triangle-exclamation is-crit', ap + ' stopped answering'], 'ap-on': ['fa-check is-ok', ap + ' is back'], changed: ['fa-pen', 'Wi-Fi settings changed on ' + ap],
            undone: ['fa-rotate-left is-crit', 'A change on ' + ap + ' did not work and was undone'], 'times-on': ['fa-clock is-ok', '<b>' + esc(e[4]) + '</b> switched on at ' + ap + ', as planned'],
            'times-off': ['fa-clock', '<b>' + esc(e[4]) + '</b> switched off at ' + ap + ', as planned'], 'times-failed': ['fa-triangle-exclamation is-crit', '<b>' + esc(e[4]) + '</b> could not be switched as planned at ' + ap], backup: ['fa-download', 'A backup of ' + ap + ' was downloaded'], update: ['fa-circle-up', 'UniWRT ' + esc(e[4]) + ' was started on ' + ap], 'restart-plan': ['fa-power-off', ap + ' was restarted, as planned'], 'restart-late': ['fa-clock', 'The weekly restart of ' + ap + ' was left out: it was busy or away'],
            restart: ['fa-power-off', e[4] === 'wifi' ? 'The Wi-Fi of ' + ap + ' was restarted from here' : ap + ' was restarted from here']
        }[kind];
        var t = new Date(e[0] * 1000), day = t.toDateString() === new Date().toDateString() ? '' : t.toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short' }) + ' ';
        return text ? '<li><i class="fa fa-fw ' + text[0] + '"></i><span>' + text[1] + '</span><time>' + esc(day + t.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })) + '</time></li>' : '';
    }

    function paneActivity() {
        var ev = S.log ? S.log.events.filter(function (e) { return !S.big || !e[2]; }) : [], o = S.st.options;
        return '<div class="uwf-split"><div class="utm-card"><div class="uwf-find"><div class="ush-seg" role="group" aria-label="Show"><button type="button" data-uwf-big="0" class="' + (S.big ? '' : 'is-active') + '">Everything</button>' +
            '<button type="button" data-uwf-big="1" class="' + (S.big ? 'is-active' : '') + '">Access points only</button></div></div>' +
            (S.log ? ev.length ? '<ul class="uwf-log">' + ev.map(eventRow).join('') + '</ul>' : '<div class="utm-empty">Nothing has happened yet.</div>' : '<div class="utm-loading"><i class="fa fa-spinner fa-pulse"></i></div>') + '</div>' +
            '<div class="uwf-side"><div class="utm-card">' + sw('ev_wifi', 'Tell me when an access point stops answering, and when it is back',
            o.channels.length ? 'By ' + esc(list(o.channels)) + ', after three minutes.' : 'Set up ntfy or email first, in <a href="/ui/unisense/shield#settings">Shield, Settings</a>.', o.ev_wifi) +
            sw('history', 'Keep a Wi-Fi history', 'Signal and speed of each device once a minute: a day in detail, a week in steps of ten minutes. It stays on this firewall.', o.history) + '</div></div></div>';
    }

    var PANES = { networks: paneNetworks, points: panePoints, devices: paneDevices, activity: paneActivity };

    /* a button that is replaced while it is pressed loses its click: new data waits until the finger is up */
    function release() {
        clearTimeout(S.pressed);
        if (S.down) {
            S.down = false;
            if (S.late) {
                setTimeout(draw, 0);            // after the click itself
            }
        }
    }

    root.addEventListener('pointerdown', function () {
        S.down = true;
        clearTimeout(S.pressed);
        S.pressed = setTimeout(release, 5000);  // some lists and menus of the system swallow the release
    });
    ['pointerup', 'pointercancel', 'blur'].forEach(function (k) { window.addEventListener(k, release); });
    window.addEventListener('pointermove', function (e) {
        if (S.down && !e.buttons) {             // let go outside the window
            release();
        }
    });

    function draw() {
        S.late = S.down;
        if (S.down) {
            return;
        }
        if (!S.st) {
            root.innerHTML = S.failed ? '<div class="utm-banner is-error"><i class="fa fa-triangle-exclamation"></i> Could not read your Wi-Fi. Check your privileges or try again. <button type="button" class="btn btn-default btn-xs" data-uwf="refresh">Try again</button></div>' :
                '<div class="utm-loading"><i class="fa fa-spinner fa-pulse fa-fw"></i></div>';
            return;
        }
        if (!aps().length) {
            root.innerHTML = welcome();
            return;
        }
        var act = document.activeElement, find = act && root.contains(act) && act.getAttribute('data-uwf') === 'find' ? [act.selectionStart, act.selectionEnd] : null;
        var focus = act && root.contains(act) && !find ? Array.prototype.filter.call(act.attributes, function (x) { return /^data-uwf/.test(x.name); })
            .map(function (x) { return '[' + x.name + '="' + x.value.replace(/["\\]/g, '\\$&') + '"]'; }).join('') : '';
        root.innerHTML = head() + (S.failed ? '<div class="utm-banner is-error"><i class="fa fa-triangle-exclamation"></i> No answer from the firewall just now. This is what it said last.</div>' : '') +
            (S.job ? progress() : '') + (S.note ? '<div class="utm-banner uwf-note' + (S.note.bad ? ' is-error' : ' is-done') + '" role="status"><i class="fa ' + (S.note.bad ? 'fa-rotate-left' : 'fa-check') + '"></i><span>' + S.note.html + '</span>' +
            '<button type="button" class="close" data-uwf="note" aria-label="Close">&times;</button></div>' : '') +
            '<nav class="ush-tabs" role="tablist" aria-label="Wi-Fi">' + [['networks', 'fa-wifi', 'Overview'], ['points', 'fa-tower-broadcast', 'Access points'], ['devices', 'fa-mobile-screen', 'Devices'], ['activity', 'fa-clock-rotate-left', 'Activity']].map(function (x) {
                return '<button type="button" role="tab" data-uwf-tab="' + x[0] + '" aria-selected="' + (S.tab === x[0]) + '"><i class="fa ' + x[1] + '"></i> ' + x[2] + '</button>';
            }).join('') + '</nav>' + (S.tab === 'networks' || S.tab === 'points' ? hints() : '') + '<section role="tabpanel">' + PANES[S.tab]() + '</section>';
        if (find) {
            var box = root.querySelector('[data-uwf="find"]');
            if (box) {
                box.focus();
                box.setSelectionRange(find[0], find[1]);
            }
        } else if (focus) {
            var again = root.querySelector(focus);
            if (again) {
                again.focus({ preventScroll: true });
            }
        }
        if (S.tab === 'devices' && S.cur) {
            look(S.cur);
        }
    }

    /* ------------------------------------------------------------- dialogs */
    function dialog(title, body, foot) {
        var el = document.createElement('div');
        el.className = 'modal fade usn-modal uwf-modal';
        el.tabIndex = -1;
        el.setAttribute('role', 'dialog');
        el.setAttribute('aria-labelledby', 'uwf-title');
        el.innerHTML = '<div class="modal-dialog"><div class="modal-content"><div class="modal-header"><button type="button" class="close" data-dismiss="modal" aria-label="Close"><span aria-hidden="true">&times;</span></button>' +
            '<h4 class="modal-title" id="uwf-title">' + esc(title) + '</h4></div><div class="modal-body">' + body + '</div><div class="modal-footer">' + foot + '</div></div></div>';
        document.body.appendChild(el);
        window.jQuery(el).on('hidden.bs.modal', function () { el.remove(); }).modal('show');
        el.say = function (text) {
            var m = el.querySelector('[data-f="msg"]');
            if (m) {
                m.textContent = text || '';
            }
        };
        el.done = function () { window.jQuery(el).modal('hide'); };
        el.val = function (k) {
            var x = el.querySelector('[data-f="' + k + '"]');
            return x ? x.type === 'checkbox' ? x.checked : x.value : undefined;
        };
        return el;
    }

    function bytes(s) {
        return new TextEncoder().encode(s).length;
    }

    /* easy to read out and to type on a TV: no 0/O, 1/l/I */
    function suggest() {
        var set = 'abcdefghjkmnpqrstuvwxyz23456789', r = new Uint32Array(15), out = '';
        window.crypto.getRandomValues(r);
        r.forEach(function (x, i) { out += (i && i % 5 === 0 ? '-' : '') + set.charAt(x % set.length); });
        return out;
    }

    /* the password, from a place that has this network now */
    function keyOf(g) {
        var m = g.members.filter(function (x) { return x.has_key && x.simple; })[0];
        return m ? post('key', { ap: m.ap, net: m.id }).then(function (r) { return r && r.ok ? r.key : null; }) : Promise.resolve('');
    }

    /* access points that can have a guest network */
    function hosts() {
        return managed().filter(function (a) { return S.cfg[a.id].guest; });
    }

    /* ... and a smart-home Wi-Fi */
    function houses() {
        return managed().filter(function (a) { return S.cfg[a.id].home; });
    }

    /* who may use the smart devices, and may they use the Internet */
    function homeBox(h) {
        var smart = devices().filter(function (m) { var w = S.st.wifi[m]; return w.guest || networks().some(function (g) { return g.home && g.ssid === w.ssid; }); });
        var all = Object.keys(S.st.names).concat(h.macs).filter(function (m, i, a) { return a.indexOf(m) === i && smart.indexOf(m) === -1; });
        var named = all.filter(function (m) { return nameOf(m) !== m || h.macs.indexOf(m) !== -1; }).sort(function (a, b) {
            return (h.macs.indexOf(b) !== -1) - (h.macs.indexOf(a) !== -1) || nameOf(a).localeCompare(nameOf(b));
        });
        return '<div class="uwf-f"><b>Who may use its devices</b><div class="uwf-long" role="radiogroup" aria-label="Who may use its devices">' + [['all', 'Everyone at home'], ['some', 'Only these']].map(function (x) {
            return '<label><input type="radio" name="uwf-mine" value="' + x[0] + '"' + (h.who === x[0] ? ' checked' : '') + '><span>' + x[1] + '</span></label>';
        }).join('') + '</div><div data-f="mine" class="uwf-mine"><input type="search" class="form-control" data-f="mine-find" placeholder="Find a device" aria-label="Find a device"><div class="uwf-mine-list">' + named.map(function (m) {
            return '<label><input type="checkbox" data-mine="' + esc(m) + '"' + (h.macs.indexOf(m) !== -1 ? ' checked' : '') + '><span>' + esc(nameOf(m)) + '<small>' + esc(S.st.names[m] && S.st.names[m][1] || m) + '</small></span></label>';
        }).join('') + '</div><small>Your phones and computers, and a server that records your cameras or runs your smart home.</small></div></div>' +
            '<label class="uwf-check"><input type="checkbox" data-f="inet"' + (h.inet ? ' checked' : '') + '><span>They may use the Internet<small>Most plugs, TVs and speakers need it for their app. Cameras that record at home do not.</small></span></label>';
    }

    function homeSaid(el) {
        var x = el.querySelector('input[name="uwf-mine"]:checked');
        return { inet: !!el.val('inet'), who: x ? x.value : 'all', macs: Array.prototype.filter.call(el.querySelectorAll('[data-mine]'), function (b) { return b.checked; }).map(function (b) { return b.getAttribute('data-mine'); }).sort() };
    }

    function homeHint(el) {
        var q = (el.val('mine-find') || '').toLowerCase();
        el.querySelector('[data-f="mine"]').hidden = homeSaid(el).who !== 'some';
        el.querySelectorAll('.uwf-mine-list label').forEach(function (l) { l.hidden = q && l.textContent.toLowerCase().indexOf(q) === -1; });
    }

    /* what is wrong with it, in words, or nothing */
    function homeWrong(h) {
        return h.who === 'some' && !h.macs.length ? 'Choose at least one device, or let everyone at home use them.' : h.macs.length > 64 ? 'Choose at most 64 devices, or let everyone at home use them.' : '';
    }

    function newHome() {
        var mine = networks().filter(function (g) { return !g.guest && g.members.length; }), first = mine.filter(function (g) { return g.on; })[0], name = (first ? first.ssid : 'My') + ' IoT';
        var some = mine.filter(function (g) { return g.members.every(function (m) { return houses().some(function (a) { return a.id === m.ap; }); }); }), left = managed().filter(function (a) { return !S.cfg[a.id].home; });
        var el = dialog('Smart-home Wi-Fi', '<p class="usn-hint">For TVs, plugs, cameras and speakers. They stay in your network and answer your devices, but can\'t open anything themselves: not your computers, not your phones, not this firewall. A hacked one stays on its own.</p>' +
            (some.length ? '<label class="uwf-f"><b>Which Wi-Fi</b><select class="form-control" data-f="from"><option value="">A new one</option>' + some.map(function (g, i) { return '<option value="' + (i + 1) + '">' + esc(g.ssid) + ' (' + esc(plural(g.n, 'device', 'devices')) + ')</option>'; }).join('') + '</select><small data-f="from-help"></small></label>' : '') +
            '<div data-f="new"><label class="uwf-f"><b>Name</b><input type="text" class="form-control" data-f="ssid" autocomplete="off" spellcheck="false" value="' + esc(bytes(name) > 32 ? 'IoT' : name) + '"></label>' +
            '<div class="uwf-f"><b><label for="uwf-key">Password</label></b><span class="uwf-key"><input type="text" id="uwf-key" class="form-control" data-f="key" maxlength="64" autocomplete="off" autocapitalize="off" spellcheck="false" value="' + esc(suggest()) + '">' +
            '<button type="button" class="btn btn-default" data-f="suggest">Another</button></span><small>WPA2, which every smart device understands. On 2.4 and 5 GHz.</small></div></div>' + homeBox({ who: 'all', inet: true, macs: [] }) +
            '<p class="usn-hint">Matter devices talk to your phone over IPv6, which this keeps out: leave those on your normal Wi-Fi.</p>' +
            (left.length ? '<p class="uwf-warn">Not on ' + esc(list(left.map(function (a) { return a.name; }))) + ': update UniWRT there to 2.6 first.</p>' : '') + '<p class="uwf-warn">Saving restarts the Wi-Fi: devices drop off for a few seconds. Not during a match.</p><div class="usn-dialog-msg" data-f="msg" role="alert"></div>',
            '<button type="button" class="btn btn-default" data-dismiss="modal">Cancel</button><button type="button" class="btn btn-primary" data-f="save">Create</button>');
        function hint() {
            var g = some[+el.val('from') - 1];
            homeHint(el);
            el.querySelector('[data-f="new"]').hidden = !!g;
            el.querySelector('[data-f="save"]').textContent = g ? 'Turn it into one' : 'Create';
            if (some.length) {
                el.querySelector('[data-f="from-help"]').textContent = g ? 'It keeps its name and password, so nothing has to be connected again. A phone or computer on it is kept apart too: put those on another Wi-Fi.' : 'Or choose one your smart devices are on already.';
            }
        }
        hint();
        el.addEventListener('input', function () { el.say(''); hint(); });
        el.addEventListener('change', hint);
        el.addEventListener('click', function (e) {
            var f = e.target.closest('[data-f]'), k = f && f.getAttribute('data-f');
            if (k === 'suggest') {
                el.querySelector('[data-f="key"]').value = suggest();
            } else if (k === 'save') {
                create(f);
            }
        });
        function create(b) {
            var g = some[+el.val('from') - 1], ssid = el.val('ssid'), key = el.val('key'), h = homeSaid(el), c = {}, bad = homeWrong(h);
            if (!g && (!ssid || bytes(ssid) > 32)) {
                return el.say(WHY.ssid);
            }
            if (!g && !goodKey(key)) {
                return el.say(WHY.key);
            }
            if (!g && networks().some(function (x) { return x.ssid === ssid; })) {
                return el.say('There is already a network with this name. Choose another.');
            }
            if (bad) {
                return el.say(bad);
            }
            houses().forEach(function (a) {
                var ops = g ? g.members.filter(function (m) { return m.ap === a.id; }).map(function (m) { return { op: 'net', id: m.id, home: true }; }) :
                    S.cfg[a.id].radios.filter(function (r) { return r.band !== '6' && r.on; }).map(function (r) { return { op: 'add', home: true, radio: r.id, ssid: ssid, security: 'wpa2', key: key }; });
                if (ops.length) {
                    c[a.id] = { rev: S.cfg[a.id].rev, home: h, ops: ops };
                }
            });
            if (!Object.keys(c).length) {
                return el.say('No radio is switched on.');
            }
            b.disabled = true;
            send(c, el.say, g ? null : function (all, ok) {
                if (ok) {
                    keyDialog(ssid, false, 'Connect your smart devices to it, one after the other.', Promise.resolve(key));
                }
            }).then(function (ok) {
                b.disabled = false;
                if (ok) {
                    el.done();
                }
            });
        }
    }

    function longBox(chosen) {
        return '<div class="uwf-long" role="radiogroup" aria-label="How long">' + LONG.map(function (x) {
            return '<label><input type="radio" name="uwf-long" value="' + x[0] + '"' + (x[0] === chosen ? ' checked' : '') + '><span>' + esc(x[1]) + '</span></label>';
        }).join('') + '</div>';
    }

    function longOf(el) {
        var x = el.querySelector('input[name="uwf-long"]:checked');
        return x ? +x.value : 0;
    }

    function limitBox(now) {
        return '<label class="uwf-f"><b>Speed limit for all guests together</b><select class="form-control" data-f="rate">' + LIMITS.concat(LIMITS.indexOf(now) === -1 ? [now] : []).map(function (n) {
            return '<option value="' + n + '"' + (n === now ? ' selected' : '') + '>' + (n ? n + ' Mbit/s' : 'No limit') + '</option>';
        }).join('') + '</select><small>With a limit, a guest\'s download cannot slow down your games or calls.</small></label>';
    }

    function goodKey(k) {
        return /^([ -~]{8,63}|[0-9A-Fa-f]{64})$/.test(k);
    }

    function newGuest() {
        var home = networks().filter(function (g) { return g.on && !g.guest; })[0], name = ((home ? home.ssid : 'My Wi-Fi') + ' Guest');
        var sae = hosts().every(function (a) { return S.cfg[a.id].sae; }), left = managed().filter(function (a) { return !S.cfg[a.id].guest; });
        var el = dialog('Guest Wi-Fi', '<p class="usn-hint">Visitors get the Internet, and nothing else: not your devices, not this firewall, not each other. Where this firewall answers DNS, Shield\'s filter counts for them too.</p>' +
            '<label class="uwf-f"><b>Name</b><input type="text" class="form-control" data-f="ssid" autocomplete="off" spellcheck="false" value="' + esc(bytes(name) > 32 ? 'Guest' : name) + '"></label>' +
            '<div class="uwf-f"><b><label for="uwf-key">Password</label></b><span class="uwf-key"><input type="text" id="uwf-key" class="form-control" data-f="key" maxlength="64" autocomplete="off" autocapitalize="off" spellcheck="false" value="' + esc(suggest()) + '">' +
            '<button type="button" class="btn btn-default" data-f="suggest">Another</button></span><small>They will not have to type it: you get a QR code next.</small></div>' +
            '<div class="uwf-f"><b>How long</b>' + longBox(24) + '</div>' + limitBox(0) +
            (left.length ? '<p class="uwf-warn">Not on ' + esc(list(left.map(function (a) { return a.name; }))) + ': update UniWRT there to 2.3 first.</p>' : '') + '<div class="usn-dialog-msg" data-f="msg" role="alert"></div>',
            '<button type="button" class="btn btn-default" data-dismiss="modal">Cancel</button><button type="button" class="btn btn-primary" data-f="save">Create</button>');
        el.addEventListener('click', function (e) {
            var f = e.target.closest('[data-f]'), k = f && f.getAttribute('data-f');
            if (k === 'suggest') {
                el.querySelector('[data-f="key"]').value = suggest();
            } else if (k === 'save') {
                create(f);
            }
        });
        el.addEventListener('input', function () { el.say(''); });
        function create(b) {
            var ssid = el.val('ssid'), key = el.val('key'), hours = longOf(el), c = {};
            if (!ssid || bytes(ssid) > 32) {
                return el.say(WHY.ssid);
            }
            if (!goodKey(key)) {
                return el.say(WHY.key);
            }
            if (networks().some(function (x) { return x.ssid === ssid; })) {
                return el.say('There is already a network with this name. Choose another.');
            }
            hosts().forEach(function (a) {
                var on = S.cfg[a.id].radios.filter(function (r) { return r.band !== '6' && r.on; });
                if (on.length) {
                    c[a.id] = { rev: S.cfg[a.id].rev, rate: +el.val('rate'), ops: on.map(function (r) {
                        return { op: 'add', guest: true, radio: r.id, ssid: ssid, security: sae ? 'mixed' : 'wpa2', key: key };
                    }) };
                }
            });
            if (!Object.keys(c).length) {
                return el.say('No radio is switched on.');
            }
            b.disabled = true;
            // its end first: a page that is closed now must not leave guests in for ever
            post('times', { ssid: ssid, hours: hours, wait: true }).then(function (r) {
                if (!r || !r.ok) {
                    b.disabled = false;
                    return el.say(why(r && r.error));
                }
                return send(c, el.say, function (all, some) {
                    if (!some) {
                        return post('times', { ssid: ssid });
                    }
                    show(ssid, key, false, hours ? 'It ends ' + clock(r.until) + ' by itself.' : '');
                }).then(function (ok) {
                    b.disabled = false;
                    if (ok) {
                        el.done();
                    }
                });
            });
        }
    }

    /* on again: for how long this time? */
    function guestAgain(g) {
        var el = dialog('Switch on ' + g.ssid, '<div class="uwf-f"><b>How long</b>' + longBox(24) + '</div><p class="usn-hint">Guests who know the password can use it again. For new faces, change the password first with Edit.</p><div class="usn-dialog-msg" data-f="msg" role="alert"></div>',
            '<button type="button" class="btn btn-default" data-dismiss="modal">Cancel</button><button type="button" class="btn btn-primary" data-f="save">Switch on</button>');
        window.jQuery(el).on('hidden.bs.modal', draw);           // the switch on the card shows again how it is
        el.querySelector('[data-f="save"]').addEventListener('click', function (e) {
            e.target.disabled = true;
            post('times', { ssid: g.ssid, hours: longOf(el), wait: true }).then(function (r) {
                if (!r || !r.ok) {
                    e.target.disabled = false;
                    return el.say(why(r && r.error));
                }
                el.done();
                toggle(g, true);
            });
        });
    }

    /* when it is on: always, at set hours, or until a moment */
    function whenBox(g) {
        var t = g && g.time, now = Date.now() / 1000, ends = t && t.until > now, kind = t && t.on ? 'hours' : ends ? 'until' : 'always';
        return '<div class="uwf-f"><label class="uwf-f"><b>When it is on</b><select class="form-control" data-f="when">' + [['always', 'Always'], ['hours', 'At set times'], ['until', 'For a limited time']].map(function (x) {
            return '<option value="' + x[0] + '"' + (x[0] === kind ? ' selected' : '') + '>' + x[1] + '</option>';
        }).join('') + '</select></label><div data-f="when-hours" class="uwf-when"><div class="uwf-days" role="group" aria-label="Days">' + DAYS.map(function (d, i) {
            return '<label><input type="checkbox" data-day="' + (i + 1) + '"' + (!t || !t.on || t.days.indexOf(String(i + 1)) !== -1 ? ' checked' : '') + '><span>' + d + '</span></label>';
        }).join('') + '</div><span class="uwf-hours">from <input type="time" class="form-control" data-f="on" aria-label="On from" value="' + esc(t && t.on || '07:00') + '"> to <input type="time" class="form-control" data-f="off" aria-label="Off at" value="' + esc(t && t.off || '23:00') + '"></span>' +
            '<small>By this firewall\'s clock. Other networks stay on when it switches.</small></div>' +
            '<div data-f="when-until" class="uwf-when">' + (ends ? '<label class="uwf-check"><input type="radio" name="uwf-long" value="-1" checked><span>Until ' + esc(clock(t.until)) + ', as it is</span></label>' : '') + longBox(ends ? -1 : 24) + '</div></div>';
    }

    /* what whenBox says now: { days, on, off } or { hours }; null: unchanged */
    function whenOf(el, g) {
        var t = g && g.time, kind = el.val('when'), out = {};
        if (kind === 'hours') {
            out = { days: Array.prototype.filter.call(el.querySelectorAll('[data-day]'), function (x) { return x.checked; }).map(function (x) { return x.getAttribute('data-day'); }).join(''), on: el.val('on'), off: el.val('off') };
            return t && t.on === out.on && t.off === out.off && t.days === out.days && !t.until ? null : out;
        }
        if (kind === 'until') {
            return longOf(el) === -1 ? null : longOf(el) ? { hours: longOf(el) } : t ? {} : null;
        }
        return t ? {} : null;
    }

    /* lights off at night, and a restart once a week */
    function askCare(id) {
        var a = aps().filter(function (x) { return x.id === id; })[0], c = S.st.care && S.st.care[id] || {}, d = c.dark, r = c.restart, can = a.sys && a.sys.lights !== null;
        function row(k, on, title, text, inside) {
            return '<div class="uwf-f"><label class="uwf-check"><input type="checkbox" data-f="' + k + '"' + (on ? ' checked' : '') + '><span>' + title + '<small>' + text + '</small></span></label><div class="uwf-when uwf-hours" data-f="' + k + '-box">' + inside + '</div></div>';
        }
        var el = dialog('Night and restart: ' + a.name, (can ? row('dark', d, 'Lights off at night', 'All lights of the access point. Its Wi-Fi goes on as before.', 'from <input type="time" class="form-control" data-f="from" aria-label="Off from" value="' + esc(d ? d[0] : '22:00') + '"> to <input type="time" class="form-control" data-f="to" aria-label="On again at" value="' + esc(d ? d[1] : '07:00') + '">') :
            '<p class="usn-hint">' + esc(WHY['no-lights']) + '</p>') +
            row('restart', r, 'Restart it once a week', 'Most never need it. It helps one that gets slower over the weeks. Its Wi-Fi is gone for a minute or two, so choose a time when nobody plays or streams.', '<select class="form-control" data-f="day" aria-label="Day">' + LONG_DAYS.map(function (n, i) {
                return '<option value="' + (i + 1) + '"' + ((r ? r[0] : 1) === i + 1 ? ' selected' : '') + '>' + n + '</option>';
            }).join('') + '</select> at <input type="time" class="form-control" data-f="at" aria-label="At" value="' + esc(r ? r[1] : '05:00') + '">') +
            '<p class="usn-hint">By this firewall\'s clock. If the access point is busy or away then, it is left out until the next week.</p><div class="usn-dialog-msg" data-f="msg" role="alert"></div>',
            '<button type="button" class="btn btn-default" data-dismiss="modal">Cancel</button><button type="button" class="btn btn-primary" data-f="save">Save</button>');
        function hint() {
            ['dark', 'restart'].forEach(function (k) {
                var box = el.querySelector('[data-f="' + k + '-box"]');
                if (box) {
                    box.hidden = !el.val(k);
                }
            });
        }
        hint();
        el.addEventListener('change', hint);
        el.addEventListener('click', function (e) {
            var b = e.target.closest('[data-f="save"]'), dark = can && el.val('dark'), again = el.val('restart');
            if (!b) {
                return;
            }
            b.disabled = true;
            post('care', { ap: id, dark_from: dark ? el.val('from') : '', dark_to: dark ? el.val('to') : '', restart_day: again ? el.val('day') : '', restart_at: again ? el.val('at') : '' }).then(function (res) {
                if (!res || !res.ok) {
                    b.disabled = false;
                    return el.say(why(res && res.error));
                }
                el.done();
                load(true);
            });
        });
    }

    function editNet(g) {
        var spots = [];
        var guest = !!(g && g.guest), home = !!(g && g.home), had = home && homeOf(g) || { who: 'all', inet: true, macs: [] };
        (guest ? hosts() : home ? houses() : managed()).forEach(function (a) {
            S.cfg[a.id].radios.filter(function (r) { return !guest || r.band !== '6'; }).forEach(function (r) {
                var m = g ? g.members.filter(function (x) { return x.ap === a.id && x.radio === r.id; })[0] : null;
                if (!m && g && g.fixed) {
                    return;                              // how it is secured is not known here: no copies of it
                }
                spots.push({ ap: a.id, name: a.name, radio: r.id, band: r.band, m: m, on: g ? !!(m && (m.up || !g.on && m.on)) : r.band !== '6' && r.on });
            });
        });
        var main = g ? g.main : null, fixed = g && g.fixed;
        var sae = managed().every(function (a) { return S.cfg[a.id].sae; }), owe = managed().every(function (a) { return S.cfg[a.id].owe; });
        var sec = main ? main.security : sae ? 'mixed' : 'wpa2';
        var lans = managed().map(function (a) { return S.cfg[a.id].lans; }).reduce(function (x, y) { return x.filter(function (n) { return y.indexOf(n) !== -1; }); });
        var lan = main ? main.lan : lans.indexOf('lan') !== -1 ? 'lan' : lans[0] || '';
        var many = managed().length > 1;
        var rate = guest ? Math.max.apply(null, [0].concat(aps().map(function (a) { return a.guest ? a.guest.rate : 0; }))) : 0;
        var radar = g && g.members.some(function (m) { return S.cfg[m.ap].radios.some(function (r) { return r.id === m.radio && r.radar; }); });
        var body = '<label class="uwf-f"><b>Name</b><input type="text" class="form-control" data-f="ssid" autocomplete="off" spellcheck="false" value="' + esc(g ? g.ssid : '') + '" placeholder="Home"></label>' +
            (fixed ? '<p class="usn-hint">' + esc(WHY.special) + '</p>' :
                '<label class="uwf-f"><b>Security</b><select class="form-control" data-f="security">' + Object.keys(SEC).filter(function (k) {
                    return k === sec || k !== 'old' && (k === 'wpa2' || k === 'open' || (k === 'owe' ? owe : sae));
                }).map(function (k) { return '<option value="' + k + '"' + (k === sec ? ' selected' : '') + '>' + esc(SEC[k][0]) + '</option>'; }).join('') + '</select><small data-f="sec-help"></small></label>' +
                '<div class="uwf-f" data-f="key-box"><b><label for="uwf-key">Password</label></b><span class="uwf-key"><input type="text" id="uwf-key" class="form-control" data-f="key" maxlength="64" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="' + (main && main.has_key ? 'Unchanged' : 'At least 8 characters') + '">' +
                (main && main.has_key ? '<button type="button" class="btn btn-default" data-f="show">Show</button>' : '') + '<button type="button" class="btn btn-default" data-f="suggest">Suggest</button></span></div>') +
            '<fieldset class="uwf-f"><legend>Where</legend><div class="uwf-spots">' + spots.map(function (s, i) {
                return '<label><input type="checkbox" data-spot="' + i + '"' + (s.on ? ' checked' : '') + '> ' + (many ? esc(s.name) + ' · ' : '') + esc(s.band) + ' GHz</label>';
            }).join('') + '</div>' + (spots.some(function (s) { return s.band === '6'; }) ? '<small>6 GHz always uses WPA3; only newer devices see it.</small>' : '') + '</fieldset>' +
            whenBox(g) + (g && !guest ? '<div class="uwf-f uwf-limit"><b>Speed limit</b><span>' + (LIM.of('wifi', g.ssid) ? esc(LIM.text(LIM.of('wifi', g.ssid))) + ' for everybody on it together' : 'None') + '</span><button type="button" class="btn btn-default btn-sm" data-f="limit">Change</button></div>' : '') + (guest ? limitBox(rate) : '') + (home ? homeBox(had) : '') +
            '<details class="uwf-more"><summary>More</summary><label class="uwf-check"><input type="checkbox" data-f="hidden"' + (main && main.hidden ? ' checked' : '') + '><span>Hide the name<small>People then have to type it. It does not make the network safer.</small></span></label>' +
            (home ? '<label class="uwf-check"><input type="checkbox" data-f="ordinary"><span>Make it an ordinary Wi-Fi again<small>Its devices can then reach everything in your network. Name and password stay.</small></span></label>' : '') +
            (guest || home ? '' : '<label class="uwf-check"><input type="checkbox" data-f="isolate"' + (main && main.isolate ? ' checked' : '') + '><span>Keep its devices apart<small>They reach the Internet but not each other over this Wi-Fi. Casting to a TV stops working.</small></span></label>') +
            (guest || home ? '' : lans.length > 1 || main && lans.indexOf(main.lan) === -1 ? '<label class="uwf-f"><b>Network on the access point</b><select class="form-control" data-f="lan">' + (lans.indexOf(lan) === -1 ? [lan].concat(lans) : lans).map(function (n) {
                return '<option' + (n === lan ? ' selected' : '') + '>' + esc(n) + '</option>';
            }).join('') + '</select></label>' : '') + '</details><p class="uwf-warn" data-f="warn"></p><div class="usn-dialog-msg" data-f="msg" role="alert"></div>';
        var el = dialog(g ? 'Edit ' + g.ssid : 'New Wi-Fi network', body, (g ? '<button type="button" class="btn btn-danger pull-left" data-f="del">Delete</button>' : '') +
            '<button type="button" class="btn btn-default" data-dismiss="modal">Cancel</button><button type="button" class="btn btn-primary" data-f="save">' + (g ? 'Save' : 'Create') + '</button>');
        var known = null, armed = false;

        function secured() {
            var s = el.val('security');
            return s === 'mixed' || s === 'wpa2' || s === 'wpa3' || s === 'old';
        }
        function hint() {
            var s = el.val('security'), n = g ? g.n : 0;
            if (!fixed) {
                el.querySelector('[data-f="sec-help"]').textContent = SEC[s][1];
                el.querySelector('[data-f="key-box"]').hidden = !secured();
            }
            ['hours', 'until'].forEach(function (k) { el.querySelector('[data-f="when-' + k + '"]').hidden = el.val('when') !== k; });
            if (home) {
                homeHint(el);
            }
            var renamed = g && el.val('ssid') !== g.ssid, rekeyed = g && secured() && el.val('key') && el.val('key') !== known;
            el.querySelector('[data-f="warn"]').textContent = renamed || rekeyed ? 'Every device has to be connected again with the new ' + (renamed && rekeyed ? 'name and password' : renamed ? 'name' : 'password') + (n ? ' (' + plural(n, 'device is', 'devices are') + ' on it now)' : '') + '.' :
                g && !Object.keys(changes(el.val('key'))).length ? (whenOf(el, g) && radar && el.val('when') !== 'always' ? 'Its 5 GHz radio is on a radar channel: where this is the only network on it, it is silent for a minute each time it comes on.' : '') :
                    restarts() ? 'Saving restarts the Wi-Fi: devices drop off for a few seconds. Not during a match.' : '';
        }
        hint();
        el.addEventListener('input', function () { el.say(''); hint(); });
        el.addEventListener('change', hint);

        /* who may use smart devices, or a limit, is changed without that */
        function restarts() {
            var c = changes(el.val('key'));
            return Object.keys(c).some(function (id) { return c[id].ops.length; });
        }

        function changes(key) {
            var out = {}, ssid = el.val('ssid'), s = el.val('security'), want = { hidden: !!el.val('hidden'), isolate: guest || !!el.val('isolate') }, limit = guest ? +el.val('rate') : 0, said = home ? homeSaid(el) : null, ordinary = !!el.val('ordinary');
            var differs = home && !ordinary && JSON.stringify([said.inet, said.who, said.macs]) !== JSON.stringify([had.inet, had.who, had.macs.slice().sort()]);
            spots.forEach(function (p, i) {
                var on = el.querySelector('[data-spot="' + i + '"]').checked, m = p.m, op = null;
                var sec6 = p.band === '6' ? (s === 'open' || s === 'owe' ? 'owe' : 'wpa3') : s, needs = sec6 !== 'open' && sec6 !== 'owe';
                if (!m && on) {
                    op = { op: 'add', radio: p.radio, ssid: ssid, security: sec6 === 'old' ? 'wpa2' : sec6, hidden: want.hidden, isolate: want.isolate, lan: el.val('lan') || lan };
                    if (guest) {
                        op = { op: 'add', guest: true, radio: p.radio, ssid: ssid, security: sec6, hidden: want.hidden };
                    }
                    if (home && !ordinary) {
                        op = { op: 'add', home: true, radio: p.radio, ssid: ssid, security: sec6, hidden: want.hidden };
                    }
                    if (needs) {
                        op.key = key;
                    }
                } else if (m && !on && (m.on || /^unisense\d+$/.test(m.id))) {
                    // what this page made it removes again; a network from the access point's own settings is only switched off
                    op = /^unisense\d+$/.test(m.id) ? { op: 'del', id: m.id } : { op: 'net', id: m.id, on: false };
                } else if (m && on) {
                    op = { op: 'net', id: m.id };
                    if (ssid !== m.ssid) {
                        op.ssid = ssid;
                    }
                    if (ordinary) {
                        op.home = false;
                    }
                    (guest || home ? ['hidden'] : ['hidden', 'isolate']).forEach(function (k) {
                        if (want[k] !== m[k]) {
                            op[k] = want[k];
                        }
                    });
                    if (el.val('lan') && el.val('lan') !== m.lan) {
                        op.lan = el.val('lan');
                    }
                    if (!fixed && sec6 !== m.security && sec6 !== 'old') {
                        op.security = sec6;
                    }
                    if (!fixed && needs && key && (key !== known || !m.has_key)) {
                        op.key = key;
                    }
                    if (!m.up) {
                        op.on = true;
                    }
                    op = Object.keys(op).length > 2 ? op : null;
                }
                if (op) {
                    (out[p.ap] = out[p.ap] || { rev: S.cfg[p.ap].rev, ops: [] }).ops.push(op);
                }
                if (guest && (m || on) && limit !== rate || op && op.guest) {
                    (out[p.ap] = out[p.ap] || { rev: S.cfg[p.ap].rev, ops: [] }).rate = limit;
                }
                if (home && (m || on) && (differs || op && op.home)) {
                    (out[p.ap] = out[p.ap] || { rev: S.cfg[p.ap].rev, ops: [] }).home = said;
                }
            });
            return out;
        }

        function save() {
            var ssid = el.val('ssid'), key = fixed ? '' : el.val('key'), b = el.querySelector('[data-f="save"]');
            if (!ssid || bytes(ssid) > 32) {
                return el.say(WHY.ssid);
            }
            if (!spots.some(function (p, i) { return el.querySelector('[data-spot="' + i + '"]').checked; })) {
                return el.say(g ? 'Choose where it should be, or switch it off with the switch on its card.' : 'Choose at least one place for it.');
            }
            if (!g && networks().some(function (x) { return x.ssid === ssid && x.members.length; })) {
                return el.say('There is already a network with this name. Edit that one.');
            }
            if (secured() && key && !goodKey(key) || secured() && !key && !(main && main.has_key)) {
                return el.say(WHY.key);
            }
            if (home && !el.val('ordinary') && homeWrong(homeSaid(el))) {
                return el.say(homeWrong(homeSaid(el)));
            }
            el.say('');
            b.disabled = true;
            // a new place for a network that keeps its password needs that password
            var copy = secured() && !key && spots.some(function (p, i) { return el.querySelector('[data-spot="' + i + '"]').checked && (!p.m || !p.m.has_key); });
            (copy ? keyOf(g) : Promise.resolve(key)).then(function (k) {
                if (copy && !k) {
                    b.disabled = false;
                    return el.say('Its password could not be read. Type it in to use the network in a new place.');
                }
                if (copy) {
                    known = k;
                }
                var c = changes(k), when = whenOf(el, g), moved = g && ssid !== g.ssid && g.time;
                if (when && when.on !== undefined && !when.days) {
                    b.disabled = false;
                    return el.say('Choose at least one day.');
                }
                // the times first, for the new name too; the old name's go when the change has held
                return (when ? post('times', Object.assign({ ssid: ssid, wait: !!Object.keys(c).length }, when)) : moved ? post('times', { ssid: ssid, from: g.ssid, wait: true }) : Promise.resolve({ ok: true })).then(function (r) {
                    if (!r || !r.ok) {
                        b.disabled = false;
                        return el.say(why(r && r.error));
                    }
                    if (!Object.keys(c).length) {
                        el.done();
                        return load();
                    }
                    return send(c, el.say, g && ssid !== g.ssid || when && !g ? function (all, some) {
                        if (all && g) {
                            limitMoves(ssid);
                        }
                        if (!moved && g) {
                            return;
                        }
                        if (moved && all) {
                            post('times', { ssid: g.ssid });
                        } else if (!some) {
                            post('times', { ssid: ssid });
                        }
                    } : null).then(function (ok) {
                        b.disabled = false;
                        if (ok) {
                            el.done();
                        }
                    });
                });
            });
        }

        /* its speed limit goes with the name */
        function limitMoves(ssid) {
            var x = g && ssid !== g.ssid && LIM.of('wifi', g.ssid);
            if (x) {
                (ssid ? LIM.set('wifi', ssid, x.down, x.up, ssid) : Promise.resolve()).then(function () { return LIM.set('wifi', g.ssid, 0, 0); }).then(draw);
            }
        }

        el.addEventListener('click', function (e) {
            var f = e.target.closest('[data-f]'), k = f && f.getAttribute('data-f');
            if (k === 'save') {
                save();
            } else if (k === 'limit') {
                window.jQuery(el).one('hidden.bs.modal', function () { LIM.open('wifi', g.ssid, g.ssid, draw); });
                el.done();
            } else if (k === 'suggest') {
                el.querySelector('[data-f="key"]').value = suggest();
                el.say('');
                hint();
            } else if (k === 'show') {
                f.disabled = true;
                keyOf(g).then(function (v) {
                    f.disabled = false;
                    if (v === null) {
                        return el.say('The access point did not say.');
                    }
                    known = v;
                    el.querySelector('[data-f="key"]').value = v;
                    hint();
                });
            } else if (k === 'del') {
                if (!armed) {
                    armed = true;
                    f.textContent = 'Really delete it?';
                    return;
                }
                var c = {};
                g.members.forEach(function (m) { (c[m.ap] = c[m.ap] || { rev: S.cfg[m.ap].rev, ops: [] }).ops.push({ op: 'del', id: m.id }); });
                send(c, el.say, function (ok) {
                    if (ok && g.time) {
                        post('times', { ssid: g.ssid });
                    }
                    if (ok) {
                        limitMoves('');
                    }
                }).then(function (ok) {
                    if (ok) {
                        el.done();
                    }
                });
            }
        });
        el.addEventListener('keydown', function (e) {
            if (e.key === 'Enter' && e.target.matches('input[type="text"]')) {
                e.preventDefault();
                save();
            }
        });
    }

    function toggle(g, on) {
        var c = {};
        g.members.forEach(function (m) {
            // on again: the places it had, or all of them when each was off by itself
            var had = g.members.some(function (x) { return x.on; });
            if (on ? !m.up && (m.on || !had) : m.on) {
                (c[m.ap] = c[m.ap] || { rev: S.cfg[m.ap].rev, ops: [] }).ops.push({ op: 'net', id: m.id, on: on });
            }
        });
        if (!Object.keys(c).length) {
            return draw();
        }
        send(c, function (text) {
            S.note = { bad: true, html: esc(text) };
            draw();
        });
    }

    function share(g) {
        var t = g.time;
        keyDialog(g.ssid, g.main.hidden, t && t.until > Date.now() / 1000 ? 'It ends ' + clock(t.until) + ' by itself.' : '', keyOf(g));
    }

    /* right after it was made: the password is still at hand */
    function show(ssid, key, hidden, line) {
        keyDialog(ssid, hidden, line, Promise.resolve(key));
    }

    function keyDialog(ssid, hidden, line, asked) {
        var el = dialog('Share ' + ssid, '<div class="uwf-share"><div data-f="qr"><div class="utm-loading"><i class="fa fa-spinner fa-pulse"></i></div></div><p>Point a phone\'s camera at it to join.' + (line ? '<br>' + esc(line) : '') + '</p><dl><dt>Name</dt><dd>' + esc(ssid) + '</dd><dt data-f="pl">Password</dt><dd data-f="pw"></dd></dl></div>',
            '<button type="button" class="btn btn-default" data-f="print"><i class="fa fa-print"></i> Print</button><button type="button" class="btn btn-default" data-f="copy">Copy password</button><button type="button" class="btn btn-primary" data-dismiss="modal">Done</button>');
        asked.then(function (key) {
            var box = el.querySelector('[data-f="qr"]');
            if (key === null) {
                box.innerHTML = '<p class="uwf-err">The access point did not say the password.</p>';
                return;
            }
            function q(s) {
                return s.replace(/([\\;,:"])/g, '\\$1');
            }
            box.innerHTML = U.qr('WIFI:T:' + (key ? 'WPA' : 'nopass') + ';S:' + q(ssid) + ';' + (key ? 'P:' + q(key) + ';' : '') + (hidden ? 'H:true;' : '') + ';');
            el.querySelector('[data-f="pw"]').textContent = key || 'none';
            el.querySelector('[data-f="copy"]').hidden = !key;
            el.querySelector('[data-f="copy"]').addEventListener('click', function (e) {
                var b = e.currentTarget;
                (navigator.clipboard ? navigator.clipboard.writeText(key) : Promise.reject()).then(function () { b.textContent = 'Copied'; }, function () {
                    window.getSelection().selectAllChildren(el.querySelector('[data-f="pw"]'));
                });
            });
        });
        el.querySelector('[data-f="print"]').addEventListener('click', function () {
            document.body.classList.add('uwf-print');
            window.print();
            document.body.classList.remove('uwf-print');
        });
    }

    function editRadios(id) {
        var c = S.cfg[id], a = aps().filter(function (x) { return x.id === id; })[0];
        var body = c.radios.map(function (r, i) {
            var w = r.width.replace(/\D/g, '');
            var ch = r.channels.map(function (x) { return x.n; }), known = r.channel === 'auto' || ch.indexOf(+r.channel) !== -1;
            return '<section class="uwf-radio" data-radio="' + i + '"><div class="uwf-net-head"><b>' + esc(r.band) + ' GHz</b><label class="ush-switch"><input type="checkbox" data-r="on"' + (r.on ? ' checked' : '') + ' aria-label="' + esc(r.band) + ' GHz on"><span></span></label></div>' +
                '<div class="uwf-3"><label><b>Channel</b><select class="form-control" data-r="channel"><option value="auto">Automatic</option>' + (known ? '' : '<option selected>' + esc(r.channel) + '</option>') + r.channels.map(function (x) {
                    return '<option value="' + esc(x.n) + '"' + (String(x.n) === r.channel ? ' selected' : '') + '>' + esc(x.n) + (x.dfs ? ' (radar)' : '') + '</option>';
                }).join('') + '</select></label><label><b>Width</b><select class="form-control" data-r="width">' + (r.widths[w] ? '' : '<option value="" selected>' + esc(r.width || 'Default') + '</option>') +
                Object.keys(r.widths).sort(function (x, y) { return x - y; }).map(function (k) { return '<option value="' + esc(r.widths[k]) + '"' + (k === w ? ' selected' : '') + '>' + esc(k) + ' MHz</option>'; }).join('') + '</select></label>' +
                '<label><b>Power</b><select class="form-control" data-r="power"><option value="auto">Highest allowed</option>' + (r.power !== null && r.powers.indexOf(r.power) === -1 ? '<option value="' + esc(r.power) + '" selected>' + esc(r.power) + ' dBm</option>' : '') +
                r.powers.slice().reverse().map(function (p) { return '<option value="' + esc(p) + '"' + (p === r.power ? ' selected' : '') + '>' + esc(p) + ' dBm</option>'; }).join('') + '</select></label></div>' +
                '<p class="usn-hint" data-r="hint"></p><button type="button" class="btn btn-default btn-sm" data-r="scan"' + (r.on ? '' : ' disabled') + '><i class="fa fa-magnifying-glass"></i> Find a quiet channel</button><div data-r="found"></div></section>';
        }).join('') + '<label class="uwf-f uwf-cc"><b>Country</b><input type="text" class="form-control" data-f="country" maxlength="2" value="' + esc((c.radios[0] || {}).country) + '"><small>Decides which channels and how much power the law allows.</small></label>' +
            (c.others ? '<p class="uwf-warn">This access point also uses its Wi-Fi to connect to another one. If that link is how UniSense reaches it, a change here can cut it off for a moment; it comes back or undoes the change by itself.</p>' : '') +
            '<p class="uwf-warn">Saving restarts the Wi-Fi: devices drop off for a few seconds. Not during a match.</p><div class="usn-dialog-msg" data-f="msg" role="alert"></div>';
        var el = dialog('Radios of ' + a.name, body, '<button type="button" class="btn btn-default" data-dismiss="modal">Cancel</button><button type="button" class="btn btn-primary" data-f="save">Save</button>');
        function part(i, k) {
            return el.querySelector('[data-radio="' + i + '"] [data-r="' + k + '"]');
        }
        function hint() {
            c.radios.forEach(function (r, i) {
                var ch = part(i, 'channel').value, w = part(i, 'width').value.replace(/\D/g, ''), x = r.channels.filter(function (y) { return String(y.n) === ch; })[0];
                part(i, 'hint').textContent = r.band === '2.4' && +w > 20 ? '40 MHz on 2.4 GHz takes most of the band: with neighbours around, 20 MHz is usually faster.' :
                    x && x.dfs ? 'Radar channel: 5 GHz is silent for ' + (+ch >= 116 && +ch <= 128 ? 'up to ten minutes' : 'a minute') + ' after each restart, and has to leave at once if it hears a radar. For gaming choose one without "radar".' :
                        r.band === '5' && +w >= 160 ? 'This width reaches into radar channels on 5 GHz. 80 MHz is steadier.' : '';
            });
        }
        hint();
        el.addEventListener('change', hint);
        el.addEventListener('click', function (e) {
            var b = e.target.closest('[data-r="scan"], [data-pick], [data-f="save"]');
            if (!b) {
                return;
            }
            var sec = b.closest('[data-radio]'), i = sec && +sec.getAttribute('data-radio');
            if (b.hasAttribute('data-pick')) {
                part(i, 'channel').value = b.getAttribute('data-pick');
                hint();
                return;
            }
            b.disabled = true;
            if (b.getAttribute('data-r') === 'scan') {
                b.innerHTML = '<i class="fa fa-spinner fa-pulse"></i> Listening…';
                post('scan', { ap: id, radio: c.radios[i].id }).then(function (d) {
                    b.disabled = false;
                    b.innerHTML = '<i class="fa fa-magnifying-glass"></i> Look again';
                    part(i, 'found').innerHTML = !d || !d.ok ? '<p class="uwf-err">' + esc(why(d && d.error)) + '</p>' :
                        '<p class="usn-hint">' + esc(d.found.length ? plural(d.found.length, 'network', 'networks') + ' nearby. Quietest first:' : 'No other network nearby: any channel is fine.') + '</p><div class="uwf-picks">' + d.advice.slice(0, 5).map(function (x) {
                            return '<button type="button" class="btn btn-default btn-sm" data-pick="' + esc(x[0]) + '"><b>' + esc(x[0]) + '</b> ' + (x[2] ? esc(plural(x[2], 'network', 'networks')) : 'free') + (x[3] ? ', radar' : '') + '</button>';
                        }).join('') + '</div>';
                });
                return;
            }
            var ops = [], cc = el.val('country').trim().toUpperCase();
            c.radios.forEach(function (r, n) {
                var op = { op: 'radio', id: r.id }, v = part(n, 'channel').value, p = part(n, 'power').value;
                if (v !== r.channel) {
                    op.channel = v === 'auto' ? v : +v;
                }
                if (part(n, 'width').value && part(n, 'width').value !== r.width) {
                    op.width = part(n, 'width').value;
                }
                if (p !== (r.power === null ? 'auto' : String(r.power))) {
                    op.power = p === 'auto' ? p : +p;
                }
                if (cc && cc !== r.country) {
                    op.country = cc;
                }
                if (part(n, 'on').checked !== r.on) {
                    op.on = part(n, 'on').checked;
                }
                if (Object.keys(op).length > 2) {
                    ops.push(op);
                }
            });
            if (!ops.length) {
                return el.done();
            }
            var all = {};
            all[id] = { rev: c.rev, ops: ops };
            send(all, el.say).then(function (ok) {
                b.disabled = false;
                if (ok) {
                    el.done();
                }
            });
        });
    }

    function openAps() {
        AP.open({
            t: function (k, d) { return d; }, post: post, aps: function () { return aps(); },
            copy: function (text) {              // refused: it can still be selected by hand
                return navigator.clipboard ? navigator.clipboard.writeText(text).then(function () { return true; }, function () { return false; }) : Promise.resolve(false);
            },
            use: function (d) { S.st = Object.assign(S.st || { names: {}, labels: {}, blocked: [], options: { channels: [] }, cable: {} }, d); load(true); draw(); },
            reload: function () { return load(true); }
        });
    }

    /* ------------------------------------------------------------- clicks */
    function look(mac) {
        if (Date.now() - (S.histAt[mac] || 0) < SLOW_MS) {
            return;
        }
        S.histAt[mac] = Date.now();
        get('history/' + mac.replace(/[^0-9a-f:]/g, '') + '/24').then(function (h) {
            S.hist[mac] = h || { ok: false, error: 'no answer' };
            if (S.cur === mac) {
                draw();
            }
        });
    }

    function showDevice(mac) {
        S.open = S.open === mac && !S.wide ? '' : mac;
        S.histAt[mac] = 0;
        draw();
    }

    root.addEventListener('click', function (e) {
        var b = e.target.closest('button');
        if (!b || !root.contains(b)) {
            return;
        }
        function at(k) {
            return b.getAttribute('data-uwf-' + k);
        }
        var what = b.getAttribute('data-uwf'), v;
        if (what === 'refresh') {
            load(true);
        } else if (what === 'aps') {
            openAps();
        } else if (what === 'new') {
            editNet(null);
        } else if (what === 'guest') {
            newGuest();
        } else if (what === 'home') {
            newHome();
        } else if (what === 'note') {
            S.note = null;
            draw();
        } else if (b.hasAttribute('data-uwf-span')) {
            S.week = b.getAttribute('data-uwf-span') === 'week';
            draw();
            if (S.week && !S.weekLoad) {
                extra(true);
            }
        } else if (what === 'ideas') {
            S.allIdeas = !S.allIdeas;
            draw();
        } else if (what === 'unhide') {
            S.hide = [];
            hide([]);
            draw();
        } else if ((v = at('hide'))) {
            hide(v);
            draw();
        } else if ((v = at('tool'))) {
            tool(b.getAttribute('data-ap'), v, b);
        } else if ((v = at('log'))) {
            showLog(v);
        } else if ((v = at('care'))) {
            askCare(v);
        } else if ((v = at('backup'))) {
            askBackup(v);
        } else if ((v = at('update'))) {
            askUpdate(v);
        } else if ((v = at('firmware'))) {
            tellFirmware(v);
        } else if ((v = at('look'))) {
            lookAgain(v);
        } else if ((v = at('rewifi'))) {
            S.ask = '';
            tool(v, 'wifi', b);
        } else if (what === 'no') {
            S.ask = '';
            draw();
        } else if ((v = at('tab') || at('see'))) {
            tab(v);
        } else if ((v = at('edit'))) {
            editNet(S.nets[+v]);
        } else if ((v = at('share'))) {
            share(S.nets[+v]);
        } else if ((v = at('net-devices'))) {
            S.q = S.nets[+v].ssid;
            tab('devices');
        } else if ((v = at('ap-devices'))) {
            S.q = apName(v);
            tab('devices');
        } else if ((v = at('radios'))) {
            editRadios(v);
        } else if ((v = at('ask'))) {
            S.ask = v;
            draw();
        } else if ((v = at('reboot'))) {
            S.ask = '';
            post('reboot', { ap: v }).then(function (r) {
                S.note = r && r.ok ? { html: '<b>' + esc(apName(v)) + '</b> restarts now. It is back in a minute or two.' } : { bad: true, html: esc(why(r && r.error)) };
                draw();
            });
        } else if ((v = at('go'))) {
            S.open = v;
            tab('devices');
        } else if ((v = at('dev'))) {
            showDevice(v);
        } else if ((v = at('why'))) {
            ask(v);
        } else if ((v = at('limit'))) {
            LIM.open('device', v, nameOf(v), draw);
        } else if ((v = at('kick'))) {
            b.disabled = true;
            post('kick', { mac: v }).then(function (r) {
                var m = root.querySelector('[data-uwf-dev-msg]');
                b.disabled = false;
                if (m) {
                    m.textContent = r && r.ok ? 'Disconnected. It connects again by itself.' : why(r && r.error);
                }
            });
        } else if ((v = at('block'))) {
            b.disabled = true;
            post('/api/unisense/profiles/block', { mac: v, on: b.getAttribute('data-on') }).then(function (r) {
                if (!r || r.result !== 'saved') {
                    S.note = { bad: true, html: esc(r && r.error || 'Could not change it. Check your privileges or try again.') };
                }
                load();
                setTimeout(load, 3000);         // the access points are told in the background
            });
        } else if ((v = at('big'))) {
            S.big = v === '1';
            draw();
        }
    });

    root.addEventListener('change', function (e) {
        var i = e.target.getAttribute('data-uwf-net-on'), k = e.target.getAttribute('data-uwf-opt');
        if (i !== null) {
            var g = S.nets[+i], over = g.time && g.time.until && g.time.until <= Date.now() / 1000;
            if (e.target.checked && g.guest && !(g.time && g.time.on && !over)) {      // with set hours: on until its next "off"
                guestAgain(g);
            } else if (e.target.checked && over) {
                post('times', { ssid: g.ssid, wait: true }).then(function () { toggle(g, true); });
            } else {
                toggle(g, e.target.checked);
            }
        } else if (k) {
            var body = {};
            body[k] = e.target.checked ? '1' : '0';
            S.st.options[k] = e.target.checked;
            post('options', body).then(function (r) {
                if (!r || !r.ok) {
                    S.note = { bad: true, html: 'Could not save it. ' + esc(why(r && r.error)) };
                }
                load();
            });
        }
    });

    root.addEventListener('input', function (e) {
        if (e.target.getAttribute('data-uwf') === 'find') {
            S.q = e.target.value;
            draw();
        }
    });

    /* the point under the finger or mouse, in words */
    /* the moment under the mouse, in words */
    root.addEventListener('pointermove', function (e) {
        var x = e.target.closest && e.target.closest('[data-uwf-air]'), p = x && x.querySelector('.uwf-chart');
        if (!x || !S.load) {
            return;
        }
        var at = p.getBoundingClientRect(), when = S.load.t - 86400 + (e.clientX - at.left) / at.width * 86400;
        var r = dayRows(x.getAttribute('data-uwf-air'), x.getAttribute('data-band')).reduce(function (a, b) { return !a || Math.abs(b[2] - when) < Math.abs(a[2] - when) ? b : a; }, null);
        if (!r || Math.abs(r[2] - when) > 1800) {
            return;
        }
        var bar = x.querySelector('.uwf-cross'), said = x.querySelector('[data-air-read]');
        x.said = x.said || said.textContent;
        bar.hidden = false;
        bar.style.left = Math.max(0, (r[2] - S.load.t + 86400) / 864) + '%';
        said.textContent = new Date(r[2] * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) + ': ' + (r[4] === null ? '' : r[4] + '% busy, ') + plural(r[5], 'device', 'devices') + ', channel ' + r[3];
    });

    root.addEventListener('pointerout', function (e) {
        var x = e.target.closest && e.target.closest('[data-uwf-air]');
        if (x && x.said && !x.contains(e.relatedTarget)) {
            x.querySelector('[data-air-read]').textContent = x.said;
            x.querySelector('.uwf-cross').hidden = true;
        }
    });

    root.addEventListener('pointermove', function (e) {
        var c = e.target.closest && e.target.closest('[data-uwf-chart]'), h = S.hist[S.cur];
        if (!c || !h || !h.rows) {
            return;
        }
        var box = c.getBoundingClientRect(), t = h.t - 86400 + (e.clientX - box.left) / box.width * 86400;
        var r = h.rows.filter(function (x) { return x[3]; }).reduce(function (a, b) { return !a || Math.abs(b[0] - t) < Math.abs(a[0] - t) ? b : a; }, null);
        if (!r || Math.abs(r[0] - t) > 1800) {
            return;
        }
        var line = c.querySelector('.uwf-cross');
        line.hidden = false;
        line.style.left = (r[0] - h.t + 86400) / 86400 * 100 + '%';
        root.querySelector('[data-uwf-read]').textContent = new Date(r[0] * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) + ': ' + r[3] + ' dBm, ' + word(r[3]) + ' · ' + r[2] + ' GHz at ' + apName(r[1]) + (r[4] ? ' · ' + r[4] + ' Mb/s' : '');
    });

    function tab(name) {
        S.tab = PANES[name] ? name : 'networks';
        if (S.tab !== 'devices') {
            S.q = '';
        }
        history.replaceState(null, '', '#' + S.tab);
        draw();
        extra();
    }

    /* side by side only where there is room: the page's own width counts, with or without the menu */
    function measure() {
        var wide = root.clientWidth >= WIDE;
        if (wide !== S.wide) {
            S.wide = wide;
            root.classList.toggle('is-wide', wide);
            return true;
        }
        return false;
    }

    LIM.load().then(draw);
    measure();
    window.addEventListener('resize', function () {
        if (measure()) {
            draw();
        }
    });
    if (window.ResizeObserver) {
        new ResizeObserver(function () {
            if (measure()) {
                draw();
            }
        }).observe(root);
    }

    S.tab = PANES[location.hash.slice(1)] ? location.hash.slice(1) : 'networks';
    draw();
    load(true);
    get('check').then(function (d) {            // a change that is still running, from before this page was opened
        if (d && d.job && !d.job.done) {
            S.job = d.job;
            S.jobAt = Date.now();
            follow();
            draw();
        }
    });
    setInterval(function () {
        if (!document.hidden && !S.job && !document.querySelector('.uwf-modal')) {
            load();
        }
    }, POLL_MS);
    liveSpeeds();
    (function again() {
        var fx = window.UniSense && window.UniSense.fx;         // Appearance > Fewer live updates
        setTimeout(function () {
            liveSpeeds();
            again();
        }, fx ? fx.every(RATE_MS) : RATE_MS);
    }());
})();
