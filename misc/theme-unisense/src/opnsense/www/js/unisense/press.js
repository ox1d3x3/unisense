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
})();
