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

/*
 * A button that a refresh replaces between press and release loses its click. These pages draw
 * themselves again when new data arrives, so while a button is held down, the data waits.
 *
 *     fetch(…).then(window.UniSenseSettled)
 *
 * Its tabs also want the same answers at the same moment (the devices, the settings, the
 * alerts): UniSenseAsk(url, ms) asks once and gives each of them the answer, null when there
 * is none. An answer that was on its way before a change is never given to anyone who asks
 * after it. Nobody may change what they get: it is the same object for all.
 */
(function () {
    'use strict';
    var down = false, waiting = [], timer = 0;

    function release() {
        var now = waiting;
        if (!down) {
            return;
        }
        down = false;
        clearTimeout(timer);
        waiting = [];
        setTimeout(function () {                // after the click itself
            now.forEach(function (go) { go(); });
        }, 0);
    }

    document.addEventListener('pointerdown', function () {
        down = true;
        clearTimeout(timer);
        timer = setTimeout(release, 5000);      // some lists and menus of the system swallow the release
    }, true);
    ['pointerup', 'pointercancel', 'blur'].forEach(function (k) { window.addEventListener(k, release, true); });
    window.addEventListener('pointermove', function (e) {
        if (down && !e.buttons) {               // let go outside the window
            release();
        }
    }, true);

    window.UniSenseSettled = function (v) {
        return down ? new Promise(function (resolve) {
            waiting.push(function () { resolve(v); });
        }) : v;
    };

    var asked = {};

    window.UniSenseAsk = function (url, ms) {
        if (!asked[url]) {
            var ctl = window.AbortController ? new AbortController() : null;
            var late = setTimeout(function () { if (ctl) { ctl.abort(); } }, ms || 30000);
            var mine = asked[url] = fetch(url, { credentials: 'same-origin', headers: { 'Accept': 'application/json' }, signal: ctl ? ctl.signal : undefined })
                .then(function (r) { return r.ok ? r.json() : null; })
                .catch(function () { return null; })
                .then(function (d) {
                    clearTimeout(late);
                    if (asked[url] === mine) {
                        delete asked[url];
                    }
                    return d;
                });
        }
        return asked[url];
    };

    function forget() {
        asked = {};
    }

    if (window.jQuery) {
        window.jQuery.ajaxPrefilter(function (o, own, xhr) {       // every change on this page goes through jQuery
            if (String(o.type || o.method || 'GET').toUpperCase() !== 'GET') {
                forget();
                xhr.always(forget);
            }
        });
    }
})();
