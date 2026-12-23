/*
 * UniSense for OPNsense — access points on the Network Map
 * (c) ox1d3x3 — BSD 2-Clause License
 *
 * The dialog behind the map's "Access points" button: connect an OpenWrt access point with its
 * pairing code, see how each one is doing, disconnect it. The map itself (networkmap.js) reads
 * /api/unisense/accesspoints/status and places the Wi-Fi devices; this file only manages the list.
 * Everything an access point says (names, network names, errors) is escaped before it is shown.
 */
(function () {
    'use strict';

    var UNIWRT = 'https://github.com/ox1d3x3/uniwrt-luci';
    var SCRIPT = 'wget -T 20 -O /tmp/unisense-connect.sh ' + UNIWRT + '/releases/latest/download/unisense-connect.sh && sh /tmp/unisense-connect.sh';

    function esc(v) {
        return String(v === undefined || v === null ? '' : v)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    /* bars for a signal in dBm: 4 strong, 1 weak */
    function level(dbm) {
        return dbm >= -55 ? 4 : dbm >= -67 ? 3 : dbm >= -75 ? 2 : 1;
    }

    function word(dbm, t) {
        return [t('sigWeak', 'weak'), t('sigFair', 'fair'), t('sigGood', 'good'), t('sigStrong', 'strong')][level(dbm) - 1];
    }

    function bars(dbm, title) {
        var n = level(dbm);
        return '<span class="usn-sig is-' + n + '" role="img" aria-label="' + esc(title) + '" title="' + esc(title) + '"><i></i><i></i><i></i><i></i></span>';
    }

    function band(b) {
        return b ? b + ' GHz' : '';
    }

    function dur(s) {
        s = +s || 0;
        var d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
        return d ? d + ' d ' + h + ' h' : h ? h + ' h ' + m + ' min' : m + ' min';
    }

    var ctx = null;         // what the map gave: {t, post, aps(), reload(), copy}
    var el = null;
    var busy = false;
    var asking = '';        // the access point whose "Disconnect" waits for a yes

    function item(a, t) {
        var state = a.ok ? '<span class="usn-chip usn-chip-ok">' + esc(t('online', 'Online')) + '</span>' :
            '<span class="usn-chip usn-chip-crit">' + esc(t('apTrouble', 'Not answering')) + '</span>';
        var what = [a.model, a.uniwrt ? 'UniWRT ' + a.uniwrt : a.os].filter(Boolean).map(esc).join(' · ');
        var nets = (a.radios || []).map(function (r) {
            return '<li><b>' + esc(r.ssid) + '</b> ' + esc([band(r.band), r.channel ? t('channel', 'channel') + ' ' + r.channel : '',
                r.busy === null || r.busy === undefined ? '' : r.busy + '% ' + t('busy', 'busy')].filter(Boolean).join(' · ')) +
                '<span class="usn-ap-n">' + esc(r.clients) + '</span></li>';
        }).join('');
        return '<li class="usn-ap" data-ap="' + esc(a.id) + '"><div class="usn-ap-head"><span class="usn-tile-icon"><i class="fa fa-wifi" aria-hidden="true"></i></span>' +
            '<span class="usn-ap-name"><b>' + esc(a.name) + '</b><small>' + what + '</small></span>' + state + '</div>' +
            (a.ok ? '<ul class="usn-ap-nets">' + nets + '</ul>' : '<p class="usn-ap-err">' + esc(cap(a.error || t('apNever', 'It has not answered yet.'))) + '</p>') +
            (a.ok && !a.tls ? '<p class="usn-hint">' + esc(t('apPlain', 'No HTTPS on this access point: its key crosses your network unencrypted, so UniSense can only look at it, not manage it.')) + '</p>' : '') +
            (a.ok && a.router ? '<p class="usn-hint">' + esc(t('apRouter', 'It does its own routing, so the firewall sees it as one device. Devices are placed only when it runs as an access point.')) + '</p>' : '') +
            '<div class="usn-ap-foot">' + (asking === a.id ?
                '<span>' + esc(t('apSure', 'Disconnect it? Its devices go back to the network.')) + '</span>' +
                '<button type="button" class="btn btn-default btn-sm" data-ap-act="no">' + esc(t('cancel', 'Cancel')) + '</button>' +
                '<button type="button" class="btn btn-danger btn-sm" data-ap-act="yes">' + esc(t('apRemove', 'Disconnect')) + '</button>' :
                (a.ok ? '<span>' + esc(a.manage ? t('apManaged', 'Managed from UniSense') : t('apLook', 'Look only')) + '</span>' : '') +
                '<a class="btn btn-default btn-sm" href="' + esc(/^https?:\/\//.test(a.page) ? a.page : '#') + '" target="_blank" rel="noopener noreferrer">' + esc(t('apOpen', 'Open its page')) + '</a>' +
                '<button type="button" class="btn btn-default btn-sm" data-ap-act="ask">' + esc(t('apRemove', 'Disconnect')) + '</button>') +
            '</div></li>';
    }

    function cap(s) {
        s = String(s);
        return s.charAt(0).toUpperCase() + s.slice(1) + (/[.!?]$/.test(s) ? '' : '.');
    }

    function draw() {
        if (!el) {
            return;
        }
        var t = ctx.t;
        var list = ctx.aps();
        el.querySelector('[data-ap="list"]').innerHTML = list.length ? list.map(function (a) { return item(a, t); }).join('') : '';
        el.querySelector('[data-ap="intro"]').hidden = !!list.length;
    }

    /* top: beside the list (what happened to an access point), else by the form's button */
    function say(text, ok, top) {
        if (!el) {
            return;
        }
        ['msg', 'done'].forEach(function (k) {
            var m = el.querySelector('[data-ap="' + k + '"]');
            m.textContent = (k === 'done') === !!top ? text : '';
            m.classList.toggle('is-ok', !!ok);
        });
    }

    function connect() {
        var t = ctx.t;
        var box = el.querySelector('#usn-ap-code');
        var code = box.value.trim();
        if (busy) {
            return;
        }
        if (!code) {
            say(t('apPaste', 'Paste the pairing code first.'));
            box.focus();
            return;
        }
        busy = true;
        var b = el.querySelector('[data-ap-act="add"]');
        b.disabled = true;
        say(t('apTrying', 'Asking the access point…'), true);
        ctx.post('/api/unisense/accesspoints/add', { code: code }).then(function (r) {
            busy = false;
            if (r && r.result === 'saved') {
                ctx.use(r.status);
            }
            if (!el) {                          // closed meanwhile
                return;
            }
            b.disabled = false;
            if (r && r.result === 'saved') {
                box.value = '';
                draw();
                el.querySelector('details').open = false;
                var me = ctx.aps().filter(function (a) { return a.id === r.uuid; })[0];
                say((me ? me.name + ' ' : '') + t('apDone', 'is connected. Its Wi-Fi devices are on the map now.'), true, true);
                return;
            }
            say(r && r.reason === 'code' ? t('apBad', 'This is not a whole pairing code. Copy all of it, from USAP1. to the end.') :
                r && r.reason === 'answer' ? t('apSilent', 'The access point did not accept it, so nothing was saved:') + ' ' + cap(r.error || t('apNo', 'no answer')) +
                    ' (' + String(r.url || '').replace(/^https?:\/\/([^/]+).*$/, '$1') + ')' :
                (r && r.error) || t('apFail', 'Could not connect it. Check your privileges or try again.'));
        });
    }

    function remove(id) {
        busy = true;
        ctx.post('/api/unisense/accesspoints/del/' + encodeURIComponent(id), {}).then(function (r) {
            busy = false;
            asking = '';
            if (r && r.result === 'saved') {
                say(ctx.t('apGone', 'Disconnected. To remove the account there too, press Disconnect on the access point.'), true, true);
                ctx.reload().then(draw);
            } else {
                say((r && r.error) || ctx.t('apFail2', 'Could not disconnect it.'), false, true);
                draw();
            }
        });
    }

    function open(c) {
        ctx = c;
        asking = '';
        var t = c.t;
        if (el) {
            el.remove();
        }
        el = document.createElement('div');
        el.className = 'modal fade usn-modal';
        el.tabIndex = -1;
        el.setAttribute('role', 'dialog');
        el.setAttribute('aria-labelledby', 'usn-ap-title');
        el.innerHTML = '<div class="modal-dialog"><div class="modal-content"><div class="modal-header">' +
            '<button type="button" class="close" data-dismiss="modal" aria-label="' + esc(t('close', 'Close')) + '"><span aria-hidden="true">&times;</span></button>' +
            '<h4 class="modal-title" id="usn-ap-title">' + esc(t('aps', 'Access points')) + '</h4></div><div class="modal-body">' +
            '<p data-ap="intro">' + esc(t('apIntro', 'The firewall cannot see Wi-Fi. Connect your OpenWrt access points and every wireless device finds its own place on the map, with its Wi-Fi network, band and signal.')) + '</p>' +
            '<ul class="usn-aps" data-ap="list"></ul>' +
            '<div class="usn-dialog-msg usn-ap-done" data-ap="done" role="status"></div>' +
            '<details class="usn-p-card"' + (c.aps().length ? '' : ' open') + '><summary>' + esc(t('apAdd', 'Connect an access point')) + '</summary>' +
            '<ol class="usn-ap-how"><li><b>' + esc(t('apHow1', 'With UniWRT (easiest)')) + '</b>: ' + esc(t('apHow1b', 'on the access point open System → UniWRT Theme → UniSense firewall and press Connect and manage from UniSense. Its own map then shows your device names too.')) +
            ' <a href="' + UNIWRT + '" target="_blank" rel="noopener noreferrer">' + esc(t('apGet', 'Get UniWRT')) + '</a></li>' +
            '<li><b>' + esc(t('apHow2', 'OpenWrt without UniWRT')) + '</b>: ' + esc(t('apHow2b', 'run this on it over SSH (with --look at the end, UniSense can only look).')) +
            '<span class="usn-ap-cmd"><code>' + esc(SCRIPT) + '</code><button type="button" class="btn btn-default btn-sm" data-ap-act="copy">' + esc(t('copy', 'Copy')) + '</button></span></li></ol>' +
            '<label for="usn-ap-code">' + esc(t('apCode', 'Pairing code')) + '</label>' +
            '<textarea id="usn-ap-code" class="form-control" rows="3" spellcheck="false" autocomplete="off" autocapitalize="off" placeholder="USAP1.…"></textarea>' +
            '<small class="usn-hint">' + esc(t('apWhat', 'You decide on the access point whether UniSense may manage it or only look at who is connected, and you can change that there at any time.')) + '</small>' +
            '<div class="usn-dialog-msg" data-ap="msg" role="alert"></div>' +
            '<div class="usn-p-actions"><button type="button" class="btn btn-primary" data-ap-act="add">' + esc(t('apConnect', 'Connect')) + '</button></div></details>' +
            '</div></div></div>';
        document.body.appendChild(el);
        el.addEventListener('click', function (e) {
            var b = e.target.closest ? e.target.closest('[data-ap-act]') : null;
            if (!b) {
                return;
            }
            var act = b.getAttribute('data-ap-act');
            var li = b.closest('.usn-ap');
            if (act === 'add') {
                connect();
            } else if (act === 'copy') {
                c.copy(SCRIPT).then(function (ok) {
                    b.textContent = ok ? t('copied2', 'Copied') : t('copy', 'Copy');
                });
            } else if (!busy && li) {
                if (act === 'yes') {
                    b.disabled = true;
                    remove(li.getAttribute('data-ap'));
                    return;
                }
                asking = act === 'ask' ? li.getAttribute('data-ap') : '';
                draw();
            }
        });
        var $m = $(el);
        $m.on('hidden.bs.modal', function () {
            el.remove();
            el = null;
        });
        draw();
        $m.modal('show');
    }

    window.UniSenseAps = { open: open, draw: draw, bars: bars, word: word, band: band, dur: dur, level: level };
})();
