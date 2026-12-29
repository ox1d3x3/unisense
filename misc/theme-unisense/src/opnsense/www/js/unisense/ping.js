/*
 * UniSense for OPNsense — the ping, with a quiet line and with a busy one
 * (c) ox1d3x3 — BSD 2-Clause License
 *
 * UniSensePing.open() shows the last 24 hours: does the line answer slower as soon as
 * somebody downloads or uploads (games feel that as lag), and what helps. From
 * /api/unisense/internet/ping, which only reads the samples of every minute: nothing is
 * measured or loaded for it. Opened from the Network Map's Internet strip (#ping).
 */
(function () {
    'use strict';
    var GUIDE = 'https://docs.opnsense.org/manual/how-tos/shaper_bufferbloat.html';
    var WHEN = { down: 'While downloading', up: 'While uploading', both: 'Both at once' };
    var IN_WORDS = { down: 'while downloading', up: 'while uploading', both: 'while downloading and uploading' };

    function esc(s) {
        return String(s === null || s === undefined ? '' : s).replace(/[&<>"']/g, function (c) { return '&#' + c.charCodeAt(0) + ';'; });
    }

    /* OPNsense's API escapes & < > in every text: read them back */
    function plain(v) {
        return String(v || '').replace(/&(amp|lt|gt);/g, function (m, e) { return { amp: '&', lt: '<', gt: '>' }[e]; });
    }

    function ms(v) {
        return (v >= 20 ? Math.round(v) : Math.round(v * 10) / 10) + ' ms';
    }

    function bits(v) {
        return window.UniSenseSpeed.fmtBits(v);
    }

    function clock(t) {
        return new Date(t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    }

    function mins(n) {
        return n + (n === 1 ? ' minute' : ' minutes');
    }

    function most(d, way) {
        return Math.max.apply(null, d.busy.map(function (b) { return b[way]; }));
    }

    /* the answer in a sentence: [look, icon, title, text] */
    function answer(d) {
        var q = d.quiet, worst = (d.busy || []).slice().sort(function (a, b) { return b.more - a.more; })[0];
        if (!d.wan.monitored && d.verdict === 'soon') {
            return ['is-off', 'fa-stopwatch', 'OPNsense isn’t measuring your ping', 'Turn on monitoring for ' + (plain(d.wan.gateway) || 'your gateway') + ' under System › Gateways, then look here again after a day.'];
        }
        if (d.verdict === 'soon') {
            return ['is-off', 'fa-stopwatch', 'Still collecting', 'It takes an hour of measurements before there is something to compare.'];
        }
        if (d.verdict === 'idle') {
            return ['is-off', 'fa-stopwatch', ms(q.ms) + ' on a quiet line', 'Nobody used the line hard enough in the last 24 hours to tell what a busy one does to it. A big download or upload of a few minutes is enough.'];
        }
        var both = ms(q.ms) + ' on a quiet line, ' + ms(worst.ms) + ' ' + IN_WORDS[worst.kind] + '. ';
        return d.verdict === 'lots' ? ['is-bad', 'fa-gauge-high', 'Your ping jumps when the line is busy', both + 'Games and calls feel that as lag.'] :
            d.verdict === 'some' ? ['is-warn', 'fa-gauge', 'Your ping rises a little when the line is busy', both + 'Fast games may notice, calls won’t.'] :
                ['is-ok', 'fa-circle-check', 'Your ping stays steady when the line is busy', both + 'Seen with up to ↓ ' + bits(most(d, 'down')) + ' and ↑ ' + bits(most(d, 'up')) + ': if your line is much faster than that, it was never full.'];
    }

    function row(name, value, extra, more, cls) {
        return '<li class="' + cls + '"><span><b>' + esc(name) + '</b><small>' + esc(extra) + '</small></span><strong>' + esc(value) + '</strong><em>' + (more ? '+' + esc(ms(more)) : '') + '</em></li>';
    }

    function charts(d) {
        var C = window.UniSenseChart, s = d.slots, last = s.length - 1;
        if (!C || !s.some(function (x) { return x[1] !== null; })) {
            return '';
        }
        var ticks = [0, 24, 48, 72, last].map(function (i) { return [i, i === last ? 'now' : clock(s[i][0])]; });
        var span = function (x, i) { return '<b>' + esc(clock(x[0])) + ' – ' + esc(i === last ? 'now' : clock(x[0] + 900)) + '</b>'; };
        var none = '<span>no measurement</span>';
        var of = function (n) { return s.map(function (x) { return x[n]; }); };
        return '<div class="upg-head"><b>Ping</b>' + C.legend([['is-1', 'typical'], ['is-warn', 'slowest minute']]) + '</div>' +
            C.lines({ id: 'ping', label: 'Ping in the last 24 hours', ticks: ticks, y: function (v) { return v + ' ms'; },
                series: [{ cls: 'is-warn', vals: of(2) }, { cls: 'is-1', vals: of(1), area: true }],
                tip: function (i) {
                    var x = s[i];
                    return span(x, i) + (x[1] === null ? none : C.row('is-1', ms(x[1]), 'typical') + C.row('is-warn', ms(x[2]), 'slowest minute') + (x[3] ? C.row('is-bad', x[3] + '%', 'lost at worst') : ''));
                } }) +
            '<div class="upg-head"><b>Use of the line</b>' + C.legend([['is-1', 'download'], ['is-2', 'upload']]) + '</div>' +
            C.lines({ id: 'ping-use', label: 'Download and upload in the last 24 hours', ticks: ticks, y: function (v) { return bits(v).replace('.0 ', ' '); },
                series: [{ cls: 'is-1', vals: of(4), area: true }, { cls: 'is-2', vals: of(5) }],
                tip: function (i) {
                    var x = s[i];
                    return span(x, i) + (x[1] === null ? none : C.row('is-1', bits(x[4]), 'download') + C.row('is-2', bits(x[5]), 'upload'));
                } });
    }

    function draw(d) {
        var a = answer(d), q = d.quiet, html = '<div class="upg-top ' + a[0] + '"><i class="fa ' + a[1] + '" aria-hidden="true"></i><div><b>' + esc(a[2]) + '</b><p>' + esc(a[3]) + '</p></div></div>';
        if (q) {
            html += '<ul class="upg-rows">' + row('Quiet line', ms(q.ms), mins(q.n), 0, 'is-ok') + d.busy.map(function (b) {
                return row(WHEN[b.kind], ms(b.ms), (b.kind === 'down' ? '↓ ' + bits(b.down) : b.kind === 'up' ? '↑ ' + bits(b.up) : '↓ ' + bits(b.down) + ' ↑ ' + bits(b.up)) + ' · ' + mins(b.n) +
                    (b.loss >= 0.5 ? ' · ' + b.loss + '% lost' : ''), b.more, b.more >= 30 ? 'is-bad' : b.more >= 10 ? 'is-warn' : 'is-ok');
            }).join('') + '</ul>';
        }
        html += charts(d);
        if (d.verdict === 'lots' || d.verdict === 'some') {
            html += '<div class="upg-help"><b>What helps</b><p>Your modem or provider keeps a long queue as soon as the line is full. OPNsense’s shaper can keep that queue short instead:</p>' +
                '<ol><li>Run a speed test while nobody else uses the line.</li><li>Set the shaper’s download and upload to about 90% of what it shows, with FQ-CoDel, as in <a href="' + GUIDE + '" target="_blank" rel="noopener noreferrer">OPNsense’s guide</a>.</li>' +
                '<li>Look here again after a busy evening.</li></ol><p>Downloads get up to a tenth slower at full speed, and everything else stays quick meanwhile.</p></div>';
        }
        if (q && q.jumps) {
            html += '<p class="upg-note"><i class="fa fa-circle-info" aria-hidden="true"></i> It also jumped in ' + mins(q.jumps) + ' while hardly anyone used the line, up to ' + esc(ms(q.worst[1])) + ' at ' + esc(clock(q.worst[0])) +
                '. Your own traffic doesn’t explain that: the line, the modem or your provider does.</p>';
        }
        return html + '<p class="upg-foot">From OPNsense’s gateway monitoring, one average for each minute, so a spike of a second looks smaller here than it feels.</p>';
    }

    function open() {
        if (document.querySelector('.upg')) {
            return;
        }
        var el = document.createElement('div'), $ = window.jQuery;
        el.className = 'modal fade upg';
        el.tabIndex = -1;
        el.setAttribute('role', 'dialog');
        el.setAttribute('aria-label', 'Ping');
        el.innerHTML = '<div class="modal-dialog"><div class="modal-content"><div class="modal-header"><button type="button" class="close" data-dismiss="modal" aria-label="Close"><span aria-hidden="true">&times;</span></button>' +
            '<h4 class="modal-title"><i class="fa fa-stopwatch" aria-hidden="true"></i> Ping, last 24 hours</h4></div><div class="modal-body"><p class="upg-wait"><i class="fa fa-spinner fa-pulse"></i></p></div>' +
            '<div class="modal-footer"><button type="button" class="btn btn-default" data-dismiss="modal">Close</button></div></div></div>';
        document.body.appendChild(el);
        $(el).on('hidden.bs.modal', function () {
            el.remove();
            if (location.hash === '#ping') {
                history.replaceState(null, '', location.pathname + location.search);
            }
        }).modal('show');
        fetch('/api/unisense/internet/ping', { credentials: 'same-origin', headers: { Accept: 'application/json' } })
            .then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; }).then(function (d) {
                var ok = d && d.ok && Array.isArray(d.slots) && Array.isArray(d.busy) && d.wan;
                el.querySelector('.modal-body').innerHTML = ok ? draw(d) : '<p>No answer. Check your privileges or try again.</p>';
                if (ok && (d.verdict === 'lots' || d.verdict === 'some')) {
                    el.querySelector('.modal-footer').insertAdjacentHTML('beforeend', '<a class="btn btn-primary" href="/ui/trafficshaper">Open the shaper</a>');
                } else if (ok && !d.wan.monitored) {
                    el.querySelector('.modal-footer').insertAdjacentHTML('beforeend', '<a class="btn btn-primary" href="/ui/routing/configuration">Open Gateways</a>');
                }
            });
    }

    function look() {
        if (location.hash === '#ping') {
            open();
        }
    }

    window.UniSensePing = { open: open };
    window.addEventListener('hashchange', look);
    window.addEventListener('load', look);
}());
