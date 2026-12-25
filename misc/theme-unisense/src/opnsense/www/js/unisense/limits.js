/*
 * UniSense for OPNsense — speed limits
 * (c) ox1d3x3 — BSD 2-Clause License
 *
 * The dialog for one device or one Wi-Fi network, used by the Wi-Fi page and the Network Map
 * (/api/unisense/limits). The limits themselves: scripts/unisense/limits.py.
 */
(function () {
    'use strict';

    var API = '/api/unisense/limits/', STEPS = [1, 2, 5, 10, 20, 50, 100, 200, 500], list = null;

    function esc(v) {
        return String(v === undefined || v === null ? '' : v)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    /* OPNsense writes & < > as &amp; &lt; &gt; in every answer (names of Wi-Fi networks here) */
    function plain(s) {
        return String(s).replace(/&(amp|lt|gt);/g, function (m, e) { return { amp: '&', lt: '<', gt: '>' }[e]; });
    }

    function take(d) {
        if (d && d.ok && Array.isArray(d.limits)) {
            list = d.limits.map(function (x) { return { kind: x.kind, who: plain(x.who), down: +x.down, up: +x.up, off: !!d.error }; });
        }
        return list;
    }

    function load() {
        return fetch(API + 'get', { credentials: 'same-origin', headers: { 'Accept': 'application/json' } }).then(function (r) {
            return r.ok ? r.json().then(take) : null;
        }).catch(function () { return null; });
    }

    function of(kind, who) {
        return (list || []).filter(function (x) { return x.kind === kind && x.who === who; })[0] || null;
    }

    /* "↓ 20 ↑ 5 Mbit/s" */
    function text(x) {
        return !x ? '' : (x.down ? '↓ ' + x.down : '') + (x.down && x.up ? ' ' : '') + (x.up ? '↑ ' + x.up : '') + ' Mbit/s';
    }

    function set(kind, who, down, up, name) {
        return new Promise(function (resolve) {
            window.jQuery.ajax({
                url: API + 'set', type: 'POST', dataType: 'json', data: JSON.stringify({ kind: kind, who: who, down: down, up: up, name: name || '' }), contentType: 'application/json; charset=utf-8',
                global: false, timeout: 240000, success: resolve, error: function () { resolve(null); }
            });
        }).then(function (r) {
            return load().then(function () { return r; });
        });
    }

    function choice(way, label, now) {
        var all = STEPS.indexOf(now) === -1 && now ? STEPS.concat(now).sort(function (a, b) { return a - b; }) : STEPS;
        return '<label class="usn-limit"><b>' + label + '</b><select class="form-control" data-l="' + way + '"><option value="0">No limit</option>' + all.map(function (n) {
            return '<option value="' + n + '"' + (n === now ? ' selected' : '') + '>' + n + ' Mbit/s</option>';
        }).join('') + '<option value="own">Other…</option></select><input type="number" class="form-control" data-l="' + way + '-own" min="1" max="4000" step="1" placeholder="Mbit/s" aria-label="' + label + ' in Mbit/s" hidden></label>';
    }

    /* kind: device | wifi. done(): something changed */
    function open(kind, who, name, done) {
        var now = of(kind, who), wifi = kind === 'wifi', el = document.createElement('div');
        el.className = 'modal fade usn-modal usn-limits';
        el.tabIndex = -1;
        el.setAttribute('role', 'dialog');
        el.setAttribute('aria-labelledby', 'usn-limits-title');
        el.innerHTML = '<div class="modal-dialog"><div class="modal-content"><div class="modal-header"><button type="button" class="close" data-dismiss="modal" aria-label="Close"><span aria-hidden="true">&times;</span></button>' +
            '<h4 class="modal-title" id="usn-limits-title">Speed limit for ' + esc(name) + '</h4></div><div class="modal-body">' +
            '<p class="usn-hint">' + (wifi ? 'For everybody on this Wi-Fi together. A device with a limit of its own keeps that one.' : 'So that it can not take all of your Internet, by cable or Wi-Fi.') + '</p>' +
            '<div class="usn-limit-row">' + choice('down', 'Download', now ? now.down : 0) + choice('up', 'Upload', now ? now.up : 0) + '</div>' +
            '<p class="usn-hint">It counts for the Internet, not between devices at home. Games and calls on ' + (wifi ? 'this Wi-Fi' : 'this device') + ' have to live with it too; nobody else notices anything. A new limit ends open connections once, so a running game or download starts again.</p>' +
            (now && now.off ? '<p class="usn-limit-warn">This limit is not in force: OPNsense\'s shaper did not start its pipes. Save it again to try once more.</p>' : '') +
            '<div class="usn-dialog-msg" data-l="msg" role="alert"></div></div><div class="modal-footer">' + (now ? '<button type="button" class="btn btn-danger pull-left" data-l="away">Remove limit</button>' : '') +
            '<button type="button" class="btn btn-default" data-dismiss="modal">Cancel</button><button type="button" class="btn btn-primary" data-l="save">Save</button></div></div></div>';
        document.body.appendChild(el);
        window.jQuery(el).on('hidden.bs.modal', function () { el.remove(); }).modal('show');
        function part(k) {
            return el.querySelector('[data-l="' + k + '"]');
        }
        function speed(way) {
            var v = part(way).value;
            return v === 'own' ? /^\d+$/.test(part(way + '-own').value) ? +part(way + '-own').value : -1 : +v;
        }
        function say(what) {
            part('msg').textContent = what;
        }
        el.addEventListener('change', function (e) {
            var way = e.target.getAttribute('data-l');
            if (way === 'down' || way === 'up') {
                part(way + '-own').hidden = e.target.value !== 'own';
                if (e.target.value === 'own') {
                    part(way + '-own').focus();
                }
            }
        });
        el.addEventListener('click', function (e) {
            var b = e.target.closest('[data-l="save"], [data-l="away"]'), d, u;
            if (!b) {
                return;
            }
            d = b.getAttribute('data-l') === 'away' ? 0 : speed('down');
            u = b.getAttribute('data-l') === 'away' ? 0 : speed('up');
            if (d < 0 || u < 0 || d > 4000 || u > 4000 || part('down').value === 'own' && !d || part('up').value === 'own' && !u) {
                return say('Use a number from 1 to 4000.');
            }
            if (!d && !u && !now) {
                return say('Choose at least one limit.');
            }
            say('');
            [].forEach.call(el.querySelectorAll('.modal-footer button'), function (x) { x.disabled = true; });
            b.innerHTML = '<i class="fa fa-spinner fa-pulse"></i> ' + (d || u ? 'Saving' : 'Removing');
            set(kind, who, d, u, name).then(function (r) {
                if (r && r.ok) {
                    window.jQuery(el).modal('hide');
                } else {
                    [].forEach.call(el.querySelectorAll('.modal-footer button'), function (x) { x.disabled = false; });
                    b.textContent = d || u ? 'Save' : 'Remove limit';
                    say(r && r.error === 'pipes' ? 'It was saved, but OPNsense\'s shaper did not start its pipes, so it is not in force. Nobody is cut off.' : r && r.error ? plain(r.error) : 'No answer. Check your privileges or try again.');
                }
                if (done) {
                    done(r);
                }
            });
        });
    }

    window.UniSenseLimits = { load: load, of: of, text: text, open: open, set: set };
})();
