/*
 * UniSense for OPNsense — phone alerts and keep watch
 * (c) ox1d3x3 — BSD 2-Clause License
 *
 * Two dialogs that Shield, Activity and the Network Map share (window.UniSenseAlerts):
 *   phone(done)  phone alerts with the free ntfy app: a secret address made here, a QR code for it, a test
 *   watch(done)  the devices that should always be there (scripts/unisense/watch.py)
 * done(answer) is called after something was saved.
 */
(function () {
    'use strict';

    var API = '/api/unisense/profiles/';
    var APPS = [['fa-android', 'Google Play', 'https://play.google.com/store/apps/details?id=io.heckel.ntfy'],
        ['fa-apple', 'App Store', 'https://apps.apple.com/app/id1625396347'], ['fa-box-open', 'F-Droid', 'https://f-droid.org/packages/io.heckel.ntfy/']];
    /* things that are always on, by the name you or they gave themselves: listed first */
    var ALWAYS = /cam\b|camera|doorbell|nvr|frigate|reolink|hikvision|dahua|\bnas\b|synology|qnap|truenas|proxmox|zima|server|\bsrv\b|printer|\bhub\b|bridge|home-?assistant|raspberry|switch/i;

    function esc(v) {
        return String(v === undefined || v === null ? '' : v)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    /* OPNsense's API writes & < > as &amp; &lt; &gt; in every answer: read them back once, here */
    function plain(v) {
        if (typeof v === 'string') {
            return v.replace(/&(amp|lt|gt);/g, function (m, e) { return { amp: '&', lt: '<', gt: '>' }[e]; });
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

    function get(what) {
        return fetch(API + what, { credentials: 'same-origin', headers: { 'Accept': 'application/json' } }).then(function (r) {
            return r.ok ? r.json().then(plain) : null;
        }).catch(function () { return null; });
    }

    function post(what, body) {
        return new Promise(function (ready) {
            window.jQuery.ajax({
                url: API + what, type: 'POST', dataType: 'json', contentType: 'application/json; charset=utf-8', data: JSON.stringify(body), global: false,
                success: function (d) { ready(plain(d)); }, error: function (x) { ready(plain((x && x.responseJSON) || null)); }
            });
        });
    }

    function why(r) {
        var v = r && r.validations;
        return (v && Object.keys(v).map(function (k) { return v[k]; }).join(' ')) || (r && (r.error || r.errorMessage)) || 'No answer. Check your privileges or try again.';
    }

    /* an empty dialog: part(name) finds what draw() put into it */
    function dialog(title, icon) {
        var el = document.createElement('div'), $ = window.jQuery;
        el.className = 'modal fade ual';
        el.tabIndex = -1;
        el.setAttribute('role', 'dialog');
        el.setAttribute('aria-label', title);
        el.innerHTML = '<div class="modal-dialog"><div class="modal-content"><div class="modal-header"><button type="button" class="close" data-dismiss="modal" aria-label="Close"><span aria-hidden="true">&times;</span></button>' +
            '<h4 class="modal-title"><i class="fa ' + icon + '" aria-hidden="true"></i> ' + esc(title) + '</h4></div><div class="modal-body" data-a="body"><p class="ual-wait"><i class="fa fa-spinner fa-pulse"></i></p></div>' +
            '<div class="modal-footer" data-a="foot"></div></div></div>';
        document.body.appendChild(el);
        $(el).on('hidden.bs.modal', function () { el.remove(); }).modal('show');
        return { el: el, part: function (k) { return el.querySelector('[data-a="' + k + '"]'); }, close: function () { $(el).modal('hide'); } };
    }

    function button(what, text, main) {
        return '<button type="button" class="btn ' + (main ? 'btn-primary' : 'btn-default') + '" data-a="' + what + '">' + text + '</button>';
    }

    var CLOSE = '<button type="button" class="btn btn-default" data-dismiss="modal">Close</button>';

    /* ------------------------------------------------------------- phone alerts */
    /* 80 random bits, in letters that can be read out and typed */
    function secret() {
        var abc = 'abcdefghjkmnpqrstuvwxyz23456789', out = '', box = new Uint8Array(1);
        while (out.length < 16) {
            window.crypto.getRandomValues(box);
            if ((box[0] & 31) < abc.length) {
                out += abc.charAt(box[0] & 31);
            }
        }
        return 'unisense-' + out.match(/.{4}/g).join('-');
    }

    /* an address -> {host, topic, own (server), link (what the Android app opens)}; null: not one the app can open by a link */
    function parse(url) {
        var m = /^(https?):\/\/([^/?#]+)\/([A-Za-z0-9_-]{1,64})\/?$/.exec(url || '');
        return m ? { server: m[1] + '://' + m[2], topic: m[3], own: m[2] !== 'ntfy.sh', link: 'ntfy://' + m[2] + '/' + m[3] + '?display=UniSense' + (m[1] === 'http' ? '&secure=false' : '') } : null;
    }

    function copy(text, from) {
        var done = function (ok) {
            from.innerHTML = ok ? '<i class="fa fa-check"></i> Copied' : 'Press and hold to copy';
        };
        if (navigator.clipboard && window.isSecureContext) {
            navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(false); });
        } else {
            done(false);
        }
    }

    function phone(done) {
        var d = dialog('Alerts on your phone', 'fa-mobile-screen'), url = '', saved = '', token = false, busy = false;

        function draw() {
            var a = parse(url), fresh = url !== saved, code = a && window.UniSense && window.UniSense.qr ? window.UniSense.qr(a.link) : '';
            d.part('body').innerHTML = (fresh ? '' : '<p class="ual-now"><i class="fa fa-circle-check" aria-hidden="true"></i> Alerts are on. Add another phone the same way.</p>') +
                '<ol class="ual-steps"><li><b>Install the free ntfy app</b><span class="ual-apps">' + APPS.map(function (x) {
                    return '<a href="' + x[2] + '" target="_blank" rel="noopener noreferrer"><i class="fa ' + (x[0] === 'fa-box-open' ? 'fa-solid ' : 'fa-brands ') + x[0] + '" aria-hidden="true"></i>' + x[1] + '</a>';
                }).join('') + '</span></li>' +
                '<li><b>Add this firewall in the app</b>' + (a ? '<div class="ual-add">' + (code ? '<span class="ual-qr">' + code + '</span>' : '') +
                    '<div><p><b>Android</b> Scan the code with the camera and open the link. On the phone itself: <a class="ual-open" href="' + esc(a.link) + '">open it in ntfy</a></p>' +
                    '<p><b>iPhone</b>, or if the camera only shows text: tap <b>+</b> in the app and enter this topic' + (a.own ? ', with <b>Use another server</b> <code>' + esc(a.server) + '</code>' : '') + ':</p>' +
                    '<p class="ual-topic"><code>' + esc(a.topic) + '</code><button type="button" class="btn btn-default btn-xs" data-a="copy"><i class="fa fa-copy"></i> Copy</button></p>' +
                    (token ? '<p>Your server asks for a sign-in: use the same one in the app.</p>' : '') + '</div></div>' :
                    '<p>In the app, subscribe to <code>' + esc(url) + '</code>.</p>') + '</li>' +
                '<li><b>Send a test</b><p class="ual-msg" data-a="msg" role="status">' + (fresh ? 'This also switches the alerts on.' : 'It should arrive within seconds.') + '</p></li></ol>' +
                '<p class="ual-note">' + (a && a.own ? 'Messages go through your own server. ' : 'ntfy.sh is a free service on the Internet: messages, with the names of your devices, pass through it. ') +
                'Anyone who knows the topic can read them, so keep it like a password.' + (fresh ? '' : ' <button type="button" class="ual-link" data-a="renew">Make a new one</button>') + '</p>';
            d.part('foot').innerHTML = CLOSE + button('test', '<i class="fa fa-paper-plane"></i> ' + (fresh ? 'I\'ve added it, send a test' : 'Send a test'), true);
        }

        function say(html, cls) {
            var m = d.part('msg');
            if (m) {
                m.className = 'ual-msg ' + (cls || '');
                m.innerHTML = html;
            }
        }

        function test() {
            var b = d.part('test'), first = url !== saved;
            busy = b.disabled = true;
            say('<i class="fa fa-spinner fa-pulse"></i> ' + (first ? 'Saving…' : 'Sending…'));
            /* a new address on ntfy.sh never gets the access token of the server used before */
            (first ? post('notify', { notify: { ntfy_url: url, clear_ntfy_token: 1 } }) : Promise.resolve({ result: 'saved' })).then(function (r) {
                if (!r || r.result !== 'saved') {
                    throw why(r);
                }
                if (first) {
                    saved = url;
                    token = false;
                    if (done) {
                        done(r);
                    }
                }
                return post('test', {});
            }).then(function (r) {
                var got = r && r.results && r.results.ntfy;
                if (got !== 'ok') {
                    throw got || why(r);
                }
                say('Sent. Did it arrive? <span>If not: allow notifications for ntfy, and on Android open the topic there and switch on <b>Instant delivery</b>.</span>', 'is-ok');
            }).catch(function (e) {
                say((saved === url && first ? 'The address is saved, but the test did not go out: ' : '') + esc(typeof e === 'string' ? e : 'could not send'), 'is-error');
            }).then(function () {
                busy = b.disabled = false;
                b.innerHTML = '<i class="fa fa-paper-plane"></i> ' + (saved === url ? 'Send again' : 'Try again');
            });
        }

        d.el.addEventListener('click', function (e) {
            var x = e.target.closest('[data-a]'), what = x && x.getAttribute('data-a');
            if (what === 'copy') {
                copy(parse(url).topic, x);
            } else if (what === 'test' && !busy) {
                test();
            } else if (what === 'renew' && !busy) {
                if (x.classList.contains('is-sure')) {
                    url = 'https://ntfy.sh/' + secret();
                    draw();
                } else {
                    x.classList.add('is-sure');
                    x.textContent = 'Phones that have the old one get nothing any more. Make a new one?';
                }
            }
        });
        get('get').then(function (r) {
            if (!r || !r.settings) {
                d.part('body').innerHTML = '<p>The settings could not be read. Phone alerts need the privilege for Shield.</p>';
                d.part('foot').innerHTML = CLOSE;
                return;
            }
            saved = r.settings.notify.ntfy_url || '';
            token = !!r.settings.notify.ntfy_token;
            url = saved || 'https://ntfy.sh/' + secret();
            draw();
        });
    }

    /* ------------------------------------------------------------- keep watch */
    function watch(done) {
        var d = dialog('Keep watch', 'fa-binoculars'), on = {}, all = [], most = 20, tells = false;

        function name(x) {
            return x.name || x.host || x.ip || x.mac;
        }

        function count() {
            var n = Object.keys(on).filter(function (m) { return on[m]; }).length;
            d.part('count').textContent = n + ' of ' + most;
            d.part('count').className = 'ual-count' + (n > most ? ' is-error' : '');
            d.part('save').disabled = n > most;
        }

        function draw(now) {
            var rank = function (x) { return on[x.mac] ? 0 : ALWAYS.test(x.name + ' ' + x.host) ? 1 : x.name ? 2 : x.host ? 3 : 4; };
            all.sort(function (x, y) { return rank(x) - rank(y) || name(x).localeCompare(name(y), undefined, { numeric: true }); });
            d.part('body').innerHTML = '<p>For things that should always be there: cameras, a server, a printer. UniSense looks every minute and tells you when one is away for three minutes, and when it is back.</p>' +
                '<div class="ual-bar"><input type="search" class="form-control" data-a="find" placeholder="Find a device" aria-label="Find a device"><span data-a="count"></span></div>' +
                (all.length ? '<ul class="ual-list">' + all.map(function (x) {
                    var more = [name(x) === x.ip ? '' : x.ip, x.mac, x.blocked ? 'blocked: not looked at' : x.last && now - x.last > 1800 ? 'not here now' : ''].filter(Boolean).join(' · ');
                    return '<li><label><input type="checkbox" data-a="dev" value="' + esc(x.mac) + '"' + (on[x.mac] ? ' checked' : '') + '><span><b>' + esc(name(x)) + '</b><small>' + esc(more) + '</small></span></label></li>';
                }).join('') + '</ul>' : '<p class="ual-note">No device was seen yet.</p>') +
                '<p class="ual-note">Phones and laptops sleep and leave the house, so they would only bother you.' + (tells ? '' : ' Messages need phone alerts first; without them, look at Activity.') + '</p><p class="ual-msg" data-a="msg" role="alert"></p>';
            d.part('foot').innerHTML = (tells ? '' : '<button type="button" class="btn btn-default pull-left" data-a="phone"><i class="fa fa-mobile-screen"></i> Phone alerts</button>') +
                '<button type="button" class="btn btn-default" data-dismiss="modal">Cancel</button>' + button('save', 'Save', true);
            count();
        }

        d.el.addEventListener('change', function (e) {
            if (e.target.getAttribute('data-a') === 'dev') {
                on[e.target.value] = e.target.checked;
                count();
            }
        });
        d.el.addEventListener('input', function (e) {
            if (e.target.getAttribute('data-a') === 'find') {
                var q = e.target.value.trim().toLowerCase();
                [].forEach.call(d.el.querySelectorAll('.ual-list li'), function (li) { li.hidden = !!q && li.textContent.toLowerCase().indexOf(q) === -1; });
            }
        });
        d.el.addEventListener('click', function (e) {
            var x = e.target.closest('button[data-a]'), what = x && x.getAttribute('data-a');
            if (what === 'phone') {
                window.jQuery(d.el).one('hidden.bs.modal', function () { phone(done); });
                d.close();
            } else if (what === 'save') {
                x.disabled = true;
                x.innerHTML = '<i class="fa fa-spinner fa-pulse"></i> Saving';
                post('watch', { macs: Object.keys(on).filter(function (m) { return on[m]; }) }).then(function (r) {
                    if (r && r.result === 'saved') {
                        d.close();
                        if (done) {
                            done(r);
                        }
                        return;
                    }
                    x.disabled = false;
                    x.textContent = 'Save';
                    d.part('msg').className = 'ual-msg is-error';
                    d.part('msg').textContent = why(r);
                });
            }
        });
        get('watched').then(function (r) {
            if (!r || !Array.isArray(r.devices) || !Array.isArray(r.watched)) {
                d.part('body').innerHTML = '<p>The devices could not be read. Choosing them needs the privilege for the Network Map.</p>';
                d.part('foot').innerHTML = CLOSE;
                return;
            }
            all = r.devices.slice();
            most = r.most || most;
            tells = !!r.tells;
            r.watched.forEach(function (m) {
                on[m] = true;
                if (!all.some(function (x) { return x.mac === m; })) {
                    all.push({ mac: m, name: '', host: '', ip: '', last: 1 });
                }
            });
            draw(Date.now() / 1000);
        });
    }

    window.UniSenseAlerts = { phone: phone, watch: watch };
}());
