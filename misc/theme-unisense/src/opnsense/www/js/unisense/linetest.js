/*
 * UniSense for OPNsense — Lobby: Speed & Ping
 * (c) ox1d3x3 — BSD 2-Clause License
 *
 * The line test (/api/unisense/linetest, scripts/unisense/linetest.py): is this connection good for games,
 * streaming and calls? And the low-ping mode, which it sets up and proves: test, switch on, test again, and
 * off again where it did not help. Nothing runs unless a button is pressed.
 */
(function () {
    'use strict';
    var root = document.getElementById('ult');
    if (!root) {
        return;
    }
    var API = '/api/unisense/linetest/', POLL_MS = 700, HELD = 0.9, HELD_MORE = 0.85;
    /* asked: a request is on its way; auto: the one-press set-up, {step, before, speeds, again}; home: this device to the firewall */
    var S = { d: null, mode: null, asked: false, auto: null, home: null, note: null, edit: false, see: 0, failed: false };
    var LOOK = ['ok', 'ok', 'warn', 'bad'], WORD = ['Excellent', 'Good', 'Fair', 'Poor'];
    var ERRORS = {
        'no-internet': 'The firewall has no way to the Internet right now.',
        'no-ping': 'No server answered a ping, so there is nothing to measure. Is ping blocked on the Internet side?',
        'no-server': 'The test server did not answer, so the line was never full. Try again in a minute.',
        failed: 'The test broke off. Try again; if it happens twice, record it with Dev Logs.',
        stopped: 'Stopped.',
        others: 'Firewall › Shaper has rules of your own for this connection, and two shapers for one line would fight. Press "Set it up for me instead", or remove them first.',
        'not-there': 'OPNsense did not load the queues, so it was switched off again. Nothing has changed.',
        'no-answer': 'The Internet did not answer with it, so it was switched off again. Nothing has changed.'
    };

    function esc(v) {
        return String(v === undefined || v === null ? '' : v).replace(/[&<>"']/g, function (c) { return '&#' + c.charCodeAt(0) + ';'; });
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
            Object.keys(v).forEach(function (k) { v[k] = plain(v[k]); });
        }
        return v;
    }

    function ms(v) {
        return v === null || v === undefined ? '–' : (v >= 20 ? Math.round(v) : Math.round(v * 10) / 10) + ' ms';
    }

    function mbit(b) {
        var m = b / 1e6;
        return (m >= 100 ? Math.round(m) : m >= 10 ? Math.round(m * 10) / 10 : Math.round(m * 100) / 100).toLocaleString() + ' Mb/s';
    }

    function data(b) {
        return b >= 1e9 ? (b / 1e9).toFixed(1) + ' GB' : Math.max(1, Math.round(b / 1e6)) + ' MB';
    }

    function when(t) {
        var d = new Date(t * 1000), c = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        return d.toDateString() === new Date().toDateString() ? 'today, ' + c : d.toLocaleDateString([], { day: 'numeric', month: 'short' }) + ', ' + c;
    }

    /* ------------------------------------------------------------ what a test says */
    function band(v, limits) {
        return limits.filter(function (x) { return v > x; }).length;
    }

    /* how much longer the slow tenth of the pings takes with a full line than a ping on a quiet one */
    function added(t) {
        var top = Math.max(t.down.p90 || 0, t.up.p90 || 0);
        return t.quiet.ms === null || !top ? null : Math.max(0, Math.round((top - t.quiet.ms) * 10) / 10);
    }

    function lost(t) {
        var all = [t.quiet, t.down, t.up], n = all.reduce(function (s, x) { return s + x.n; }, 0);
        return n ? Math.round(all.reduce(function (s, x) { return s + x.loss * x.n; }, 0) / n * 10) / 10 : 0;
    }

    /* each verdict: 0 (excellent) to 3, and why. UniSense's own limits, shown on the page (HOW) */
    function verdicts(t) {
        var more = added(t), gone = lost(t), pick = function (list) {
            return list.reduce(function (a, b) { return b[0] > a[0] ? b : a; });
        };
        var down = t.down.bits / 1e6, up = t.up.bits / 1e6, low = t.down.low / 1e6, four = Math.floor(down * 0.8 / 25);
        var busy = '+' + ms(more) + ' when the line is busy';
        var game = pick([[more === null ? 3 : band(more, [10, 30, 80]), more === null ? 'no ping came back while the line was busy' : more <= 10 ? 'the ping stays steady when the line is busy' : busy],
            [band(t.quiet.jitter || 0, [3, 8, 20]), 'the ping varies by ' + ms(t.quiet.jitter) + ' even on a quiet line'], [band(gone, [0.4, 1, 3]), gone + '% of the pings got lost']]);
        var watch = [down >= 62.5 ? 0 : down >= 31 ? 1 : down >= 10 ? 2 : 3, four >= 1 ? (four > 20 ? 'more than 20' : four) + (four === 1 ? ' stream' : ' streams') + ' in 4K at once' : down >= 10 ? 'enough for Full HD, not for 4K' : 'not enough for Full HD'];
        if (watch[0] < 2 && low < 25) {
            watch = [2, 'the speed dropped to ' + mbit(t.down.low) + ' at times'];
        }
        var live = pick([[up >= 12 ? 0 : up >= 8 ? 1 : up >= 4.5 ? 2 : 3, up >= 12 ? 'Full HD at 60 pictures, with room to play' : up >= 8 ? 'Full HD, little room beside it' : up >= 4.5 ? '720p' : mbit(t.up.bits) + ' upload is too little'],
            [band(gone, [1, 2, 5]), gone + '% of the pings got lost']]);
        var talk = pick([[Math.min(down, up) >= 6 ? 0 : Math.min(down, up) >= 3 ? 1 : Math.min(down, up) >= 1.5 ? 2 : 3, Math.min(down, up) >= 6 ? 'several calls at once' : mbit(Math.min(t.down.bits, t.up.bits)) + ' the slower way'],
            [more === null ? 3 : band(more, [50, 100, 200]), busy], [band(gone, [1, 2, 5]), gone + '% of the pings got lost']]);
        return [['fa-gamepad', 'Gaming', game], ['fa-tv', 'Watching', watch], ['fa-tower-broadcast', 'Streaming your game', live], ['fa-video', 'Video calls', talk]];
    }

    var HOW = [['Gaming', 'Added ping with a full line up to 10 / 30 / 80 ms, jitter up to 3 / 8 / 20 ms, loss up to 0.4 / 1 / 3 %. The worst of the three counts.'],
        ['Watching', '62.5 / 31 / 10 Mb/s download. One 4K stream needs about 25 Mb/s, and a fifth is kept free. Below 25 Mb/s at any second: fair at best.'],
        ['Streaming your game', '12 / 8 / 4.5 Mb/s upload. Full HD at 60 pictures takes about 6 Mb/s.'],
        ['Video calls', '6 / 3 / 1.5 Mb/s both ways, added ping up to 50 / 100 / 200 ms.']];

    /* ------------------------------------------------------------ boxes */
    function box(title, value, sub, look, wide) {
        return '<div class="ult-box' + (wide ? ' is-wide' : '') + (look ? ' is-' + look : '') + '"><small>' + esc(title) + '</small><b>' + esc(value) + '</b><span>' + esc(sub) + '</span></div>';
    }

    function drawLine(line) {
        var C = window.UniSenseChart, names = { q: 'quiet line', d: 'full download', u: 'full upload' };
        if (!C || !line || line.length < 3) {
            return '';
        }
        var ticks = [], seen = {};
        line.forEach(function (x, i) {
            if (!seen[x[0]]) {
                seen[x[0]] = true;
                ticks.push([i, { q: 'Quiet', d: 'Download', u: 'Upload' }[x[0]]]);
            }
        });
        return C.lines({ id: 'ult', label: 'Ping during the test', ticks: ticks, y: function (v) { return v + ' ms'; },
            series: [{ cls: 'is-1', vals: line.map(function (x) { return x[1]; }), area: true }],
            dots: function (i) { return line[i][2] ? [['is-bad', 0]] : []; },
            tip: function (i) {
                var x = line[i];
                return '<b>' + esc(names[x[0]]) + '</b>' + C.row('is-1', ms(x[1]), 'ping') + (x[2] ? C.row('is-bad', x[2], 'lost') : '') + '<span>↓ ' + esc(mbit(x[3])) + '</span><span>↑ ' + esc(mbit(x[4])) + '</span>';
            } });
    }

    var STEPS = { quiet: ['Listening on the quiet line', 0], regions: ['Asking the game regions', 1], download: ['Filling the download', 2], upload: ['Filling the upload', 3] };

    function running() {
        return S.asked || !!(S.d && S.d.running);
    }

    function hero(t) {
        var run = S.d.run || {}, step = STEPS[run.step] || STEPS.quiet, share = Math.min(98, Math.round(100 * (run.done || 0) / S.d.secs));
        if (running()) {
            var last = (run.line || [])[(run.line || []).length - 1];
            return '<div class="ult-box is-wide ult-hero is-run"><i class="fa fa-gauge-high" aria-hidden="true"></i><div><b>' + esc(step[0]) + '</b><span>' + (last ? esc(ms(last[1]) + ' · ↓ ' + mbit(last[3]) + ' · ↑ ' + mbit(last[4])) : 'Starting…') +
                '</span><span class="ult-bar" role="progressbar" aria-valuenow="' + share + '" aria-valuemin="0" aria-valuemax="100"><i style="width:' + share + '%"></i></span></div>' +
                '<button type="button" class="btn btn-default btn-sm" data-ult="stop">Stop</button></div>';
        }
        return '<div class="ult-box is-wide ult-hero"><i class="fa fa-gauge-high" aria-hidden="true"></i><div><b>' + (t ? 'Tested ' + esc(when(t.t)) : 'How good is your line?') + '</b><span>' +
            (t ? 'used ' + esc(data(t.bytes)) + (t.mode ? ' · low-ping mode was on' : '') : 'Games, streaming and calls, in about ' + S.d.secs + ' seconds') + '</span></div>' +
            '<button type="button" class="btn btn-primary btn-sm" data-ult="start">' + (t ? 'Test again' : 'Start') + '</button></div>';
    }

    function results(t) {
        if (!t) {
            return '';
        }
        var more = function (x) { return x.ms === null || t.quiet.ms === null ? null : Math.max(0, x.ms - t.quiet.ms); };
        var look = function (v) { return v === null ? 'bad' : ['', '', 'warn', 'bad'][band(v, [10, 30, 80])]; };
        var gone = lost(t);
        return '<div class="ult-grid">' + verdicts(t).map(function (v) {
            return '<div class="ult-box is-wide ult-verdict is-' + LOOK[v[2][0]] + '"><i class="fa ' + v[0] + '" aria-hidden="true"></i><div><small>' + esc(v[1]) + '</small><b>' + WORD[v[2][0]] + '</b><span>' + esc(v[2][1]) + '</span></div></div>';
        }).join('') +
            box('Ping', ms(t.quiet.ms), 'on a quiet line') +
            box('While downloading', ms(t.down.ms), t.down.ms === null ? 'no answer' : '+' + ms(more(t.down)) + ', at most ' + ms(t.down.max), look(more(t.down))) +
            box('While uploading', ms(t.up.ms), t.up.ms === null ? 'no answer' : '+' + ms(more(t.up)) + ', at most ' + ms(t.up.max), look(more(t.up))) +
            box('Jitter', '± ' + ms(t.quiet.jitter), 'from ping to ping') +
            box('Lost', gone + '%', 'of ' + (t.quiet.n + t.down.n + t.up.n) + ' pings', ['', '', 'warn', 'bad'][band(gone, [0.4, 1, 3])]) +
            box('Download', mbit(t.down.bits), 'never below ' + mbit(t.down.low)) +
            box('Upload', mbit(t.up.bits), 'never below ' + mbit(t.up.low)) +
            (S.home ? box('This device', ms(S.home.ms), S.home.p90 - S.home.ms > 10 ? 'to the firewall, but unsteady: up to ' + ms(S.home.p90) : 'to the firewall, steady', S.home.p90 - S.home.ms > 10 ? 'warn' : '') :
                box('Used', data(t.bytes), 'for this test')) + '</div>' +
            (t.others[0] + t.others[1] > 3e6 ? '<p class="ult-note"><i class="fa fa-circle-info" aria-hidden="true"></i> Somebody else was using the line: ↓ ' + esc(mbit(t.others[0])) + ' and ↑ ' + esc(mbit(t.others[1])) +
                ' before the test began. So “quiet” was not quite quiet.</p>' : '') +
            (t.down.error || t.up.error ? '<p class="ult-note"><i class="fa fa-triangle-exclamation" aria-hidden="true"></i> The test server broke off at times (' + esc(t.down.error || t.up.error) + '). The speeds may be too low.</p>' : '');
    }

    /* the newest test with the mode as it is now, and the newest without it before that */
    function pair() {
        var t = S.d.tests, now = t[0];
        if (!now || !now.mode) {
            return null;
        }
        var before = t.filter(function (x) { return !x.mode; })[0];
        return before ? [before, now] : null;
    }

    function form() {
        var m = S.mode, t = S.d.tests.filter(function (x) { return !x.mode; })[0], v = m.down && m.up ? [m.down, m.up] : t ? held(t, HELD) : [0, 0];
        return '<form class="ult-form" data-ult="form">' + [['down', 'Download'], ['up', 'Upload']].map(function (x, i) {
            return '<label>' + x[1] + '<input type="number" class="form-control" name="' + x[0] + '" min="0.5" max="4000" step="0.1" required value="' + (v[i] ? v[i] / 1000 : '') + '"><span>Mb/s</span></label>';
        }).join('') + '<button type="submit" class="btn btn-default btn-sm">' + (m.on ? 'Save' : 'Switch on') + '</button></form><p class="ult-dim">About 90% of what the line can do. If it is set higher than the line, it does nothing.</p>';
    }

    /* your own shaper rules: what each does, and why the ping jumps in spite of it */
    function ownRules(m) {
        var t = S.d.tests[0], list = m.found || [], a = t && added(t), WAY = { 'in': 'downloads', out: 'uploads', '': 'both ways' };
        var carried = function (r) { return !t ? 0 : r.way === 'in' ? t.down.bits : r.way === 'out' ? t.up.bits : Math.min(t.down.bits, t.up.bits); };
        var why = function (r) {
            return !r.queue ? 'It sends the traffic into a pipe itself, where everything waits in one line. It has to go to a queue.' :
                ['fq_codel', 'fq_pie'].indexOf(r.scheduler) === -1 ? 'Its pipe doesn’t use FQ-CoDel, so the queue isn’t kept short.' :
                    r.kbit && carried(r) && r.kbit * 1000 > carried(r) * 0.98 ? 'It allows as much as your line carries (' + mbit(carried(r)) + ') or more, so the queue still builds up in the modem.' : '';
        };
        var late = a !== null && a !== undefined && a > 30, up = late && t.up.ms !== null && t.up.ms - t.quiet.ms > 30, none = up && !list.some(function (r) { return r.way !== 'in'; });
        return '<div class="ult-say is-warn"><i class="fa fa-circle-info" aria-hidden="true"></i> ' + (late ? 'Your firewall has its own shaper rules, but a full line still adds ' + esc(ms(a)) + '. They don’t keep the ping low:' :
            'Your firewall has its own shaper rules for this connection. Two shapers for one line would fight, so only one can be on.') + '</div><ul class="ult-own">' + list.map(function (r) {
            var w = why(r);
            return '<li><b>' + esc(r.name || 'Rule without a name') + '</b><span>' + esc(WAY[r.way] || r.way) + (r.kbit ? ', ' + esc(mbit(r.kbit * 1000)) : '') + '</span>' + (w ? '<small>' + esc(w) + '</small>' : '') + '</li>';
        }).join('') + (none ? '<li><b>No rule for uploads</b><small>That is where your ping jumps.</small></li>' : '') + '</ul>' +
            '<p>UniSense can measure your line and use its own rules instead. Yours are switched off, not deleted. They come back if it doesn’t help, or when you switch low-ping mode off.</p>';
    }

    /* kbit/s to hold the line to: a share of the most it was seen to carry, in the test or in a whole minute today;
       now: of what the test found, for a line that does less in the evening */
    function held(t, rate, now) {
        return ['down', 'up'].map(function (k, i) {
            return Math.max(500, Math.min(4000000, Math.round(rate * Math.max(t[k].bits, now ? 0 : (S.mode.top || [])[i] || 0) / 1e5) * 100));
        });
    }

    function modeCard() {
        var m = S.mode, a = S.auto, busy = running() || !!a, two = pair(), html = '';
        if (!m) {
            return '';
        }
        var state = m.on ? (m.works === false ? ['bad', 'On, but not loaded'] : ['ok', 'On']) : ['off', 'Off'];
        html = '<div class="utm-card-head"><b><i class="fa fa-gauge" aria-hidden="true"></i> Low-ping mode</b><span class="ult-state is-' + state[0] + '">' + state[1] + '</span></div><div class="ult-body">';
        if (a) {
            var at = { before: 0, on: 1, after: 2 }[a.step];
            html += '<ol class="ult-steps">' + ['Measure the line as it is', 'Switch it on at ' + (a.speeds ? '↓ ' + mbit(a.speeds[0] * 1000) + ', ↑ ' + mbit(a.speeds[1] * 1000) : '90% of that'), 'Measure again, and keep it only if it helped'].map(function (x, i) {
                return '<li class="' + (i < at ? 'is-done' : i === at ? 'is-now' : '') + '">' + esc(x) + '</li>';
            }).join('') + '</ol>';
        } else {
            html += S.note ? '<p class="ult-say is-' + S.note[0] + '"><i class="fa ' + (S.note[0] === 'ok' ? 'fa-circle-check' : 'fa-circle-info') + '" aria-hidden="true"></i> ' + esc(S.note[1]) + '</p>' : '';
            html += two ? '<div class="ult-two">' + [['Before', two[0]], ['With it', two[1]]].map(function (x) {
                return '<div><small>' + x[0] + '</small><b>' + (added(x[1]) === null ? '–' : '+' + esc(ms(added(x[1])))) + '</b><span>added by a full line<br>↓ ' + esc(mbit(x[1].down.bits)) + ' · ↑ ' + esc(mbit(x[1].up.bits)) + '</span></div>';
            }).join('') + '</div>' : m.on ? '<p>Holds the line to ↓ ' + esc(mbit(m.down * 1000)) + ' and ↑ ' + esc(mbit(m.up * 1000)) + ', so the queue is kept short here. Test again to see what it does.</p>' :
                '<p>When somebody fills the line, your modem lets everything wait in one long queue: that is the lag. This keeps the queue in the firewall, short and fair, so a game’s packets pass the downloads. Big downloads get up to a tenth slower.</p>';
            if (m.others) {
                html += m.on ? '<p class="ult-say is-warn"><i class="fa fa-circle-info" aria-hidden="true"></i> Somebody switched on other shaper rules for this connection. Set it up again, and they wait until this is off.</p>' : ownRules(m);
            } else if (m.on && m.waiting) {
                html += '<p class="ult-dim">' + (m.waiting === 1 ? 'Your own shaper rule is' : 'Your ' + m.waiting + ' own shaper rules are') + ' switched off while this is on, and come back with “Switch off”.</p>';
            }
            html += '<div class="ult-acts">' + (m.on ? '<button type="button" class="btn btn-default btn-sm" data-ult="off">Switch off</button>' : '') +
                (m.others && !m.on ? '<button type="button" class="btn btn-primary btn-sm" data-ult="auto"' + (busy ? ' disabled' : '') + '>Set it up for me instead</button><a class="btn btn-default btn-sm" href="/ui/trafficshaper">Open the shaper</a>' : '<button type="button" class="btn ' + (m.on ? 'btn-default' : 'btn-primary') + ' btn-sm" data-ult="auto"' + (busy ? ' disabled' : '') + '>' +
                    (m.on ? 'Set it up again' : 'Set it up for me') + '</button><button type="button" class="btn btn-link btn-sm" data-ult="edit" aria-expanded="' + S.edit + '">Enter the speeds</button>') + '</div>' + (S.edit ? form() : '');
        }
        return html + '</div>';
    }

    function regionCard(t) {
        var list = (t && t.regions) || [];
        return '<div class="utm-card-head"><b><i class="fa fa-earth-asia" aria-hidden="true"></i> Game regions near you</b></div><div class="ult-body">' + (list.length ? '<ul class="ult-regions">' + list.map(function (r) {
            return '<li><span>' + esc(r[0]) + '</span><b class="is-' + ['ok', 'ok', 'warn', 'bad'][band(r[1], [40, 80, 150])] + '">' + esc(ms(r[1])) + '</b></li>';
        }).join('') + '</ul><p class="ult-dim">Distance to Amazon’s data centres, where many games rent servers. Not a game’s own servers: yours may stand somewhere else.</p>' :
            '<p>A test shows how far the nearest ones are.</p>') + '</div>';
    }

    function history() {
        var t = S.d.tests;
        return t.length < 2 ? '' : '<div class="utm-card"><div class="utm-card-head"><b><i class="fa fa-clock-rotate-left" aria-hidden="true"></i> Earlier tests</b></div><div class="ult-scroll"><table class="ult-table"><thead><tr><th>When</th><th>Gaming</th><th>Ping</th><th>Added when busy</th><th>Lost</th><th>Download</th><th>Upload</th><th>Low-ping mode</th></tr></thead><tbody>' +
            t.map(function (x, i) {
                var g = verdicts(x)[0][2][0];
                return '<tr class="' + (i === S.see ? 'is-on' : '') + '"><td><button type="button" class="btn btn-link btn-sm" data-ult-see="' + i + '">' + esc(when(x.t)) + '</button></td><td class="is-' + LOOK[g] + '">' + WORD[g] + '</td><td>' + esc(ms(x.quiet.ms)) +
                    '</td><td>' + (added(x) === null ? '–' : '+' + esc(ms(added(x)))) + '</td><td>' + lost(x) + '%</td><td>' + esc(mbit(x.down.bits)) + '</td><td>' + esc(mbit(x.up.bits)) + '</td><td>' + (x.mode ? 'on' : 'off') + '</td></tr>';
            }).join('') + '</tbody></table></div></div>';
    }

    function part(name, html) {
        var el = root.querySelector('[data-ult-part="' + name + '"]');
        if (el && el.__html !== html) {             // only what changed: a refresh never takes a button from under a press
            el.__html = html;
            el.innerHTML = html;
        }
    }

    function draw() {
        if (!S.d) {
            root.innerHTML = '<div class="utm-banner is-error">The firewall does not answer. Check your privileges or try again.</div>';
            return;
        }
        if (!root.querySelector('[data-ult-part]')) {
            root.innerHTML = '<div data-ult-part="note"></div><div class="utm-card ult-top"><div data-ult-part="hero"></div><div data-ult-part="line"></div><div data-ult-part="results"></div></div>' +
                '<div class="ult-split"><div class="utm-card" data-ult-part="mode"></div><div class="utm-card" data-ult-part="regions"></div></div><div data-ult-part="history"></div><div data-ult-part="foot"></div>';
        }
        var on = running(), t = S.d.tests[S.see] || S.d.tests[0], run = S.d.run || {};
        var wrong = !on && run.over && run.error && run.error !== 'stopped' && S.d.now - run.t < 900 ? run.error : '';
        part('note', S.failed ? '<div class="utm-banner is-error">The firewall does not answer.</div>' : wrong ? '<div class="utm-banner is-warn"><i class="fa fa-triangle-exclamation" aria-hidden="true"></i> ' + esc(ERRORS[wrong] || wrong) + '</div>' : '');
        part('hero', hero(t));
        part('line', drawLine(on ? run.line : t && t.line));
        part('results', on ? '' : results(t));
        part('mode', modeCard());
        part('regions', regionCard(t));
        part('history', history());
        part('foot', '<details class="ult-how"><summary>How this is judged, and what it uses</summary><dl>' + HOW.map(function (h) { return '<div><dt>' + esc(h[0]) + '</dt><dd>' + esc(h[1]) + '</dd></div>'; }).join('') +
            '</dl><p>The three numbers are the limits for excellent, good and fair: UniSense’s own, not a game’s or another test’s. The firewall measures by itself, so your Wi-Fi plays no part. “This device” is measured by this page, from here to the firewall.</p>' +
            '<p>The data comes from ' + esc(S.d.server) + ', and pings go to a public DNS server. They see your address, like any website does. A test takes as much data as the line carries in 20 seconds, 3 GB at most, and only runs when you press the button.</p></details>');
    }

    /* ------------------------------------------------------------ talking to the firewall */
    function call(name, body) {
        if (!body) {
            return fetch(API + name, { credentials: 'same-origin', headers: { Accept: 'application/json' } }).then(function (r) { return r.ok ? r.json() : null; }).then(plain).catch(function () { return null; });
        }
        return new Promise(function (done) {
            window.jQuery.ajax({ type: 'POST', url: API + name, dataType: 'json', contentType: 'application/json', data: JSON.stringify(body), timeout: 200000,
                success: function (d) { done(plain(d)); }, error: function () { done(null); } });
        });
    }

    function load() {
        return call('status').then(function (d) {
            S.failed = !(d && d.ok && Array.isArray(d.tests));
            if (!S.failed) {
                S.d = d;
            }
            draw();
        });
    }

    function loadMode() {
        return call('mode').then(function (d) {
            S.mode = d && d.ok ? d : S.mode;
            draw();
        });
    }

    function pause(t) {
        return new Promise(function (done) { setTimeout(done, t); });
    }

    /* this device to the firewall: how long a small file takes, over a connection that is already open */
    function atHome() {
        var got = [], one = function (n) {
            var a = performance.now();
            return fetch('/ui/css/unisense/linetest.css?ping=' + n, { cache: 'no-store', credentials: 'same-origin' }).then(function (r) { return r.text(); }).then(function () {
                if (n > 3) {
                    got.push(performance.now() - a);
                }
                return n < 28 ? pause(60).then(function () { return one(n + 1); }) : null;
            });
        };
        return one(0).then(function () {
            got.sort(function (a, b) { return a - b; });
            S.home = { ms: got[Math.floor(got.length / 2)], p90: got[Math.floor(got.length * 0.9)] };
        }).catch(function () { S.home = null; });
    }

    /* runs a test to its end; the finished test, or null */
    function test() {
        var newest = S.d.tests[0] ? S.d.tests[0].t : 0, misses = 0;
        S.asked = true;
        S.see = 0;
        S.d.run = null;
        draw();
        var watch = function () {
            return pause(POLL_MS).then(load).then(function () {
                misses = S.failed ? misses + 1 : 0;
                return (S.d.running || S.failed) && misses < 40 ? watch() : S.d.tests[0] && S.d.tests[0].t > newest ? S.d.tests[0] : null;
            });
        };
        return call('start', {}).then(function (r) {
            S.asked = false;
            if (!r || !r.ok) {
                S.failed = true;
                draw();
                return null;
            }
            S.d.running = true;
            atHome();
            return watch();
        });
    }

    function set(on, speeds, replace) {
        return call('set', { on: on ? 1 : 0, replace: replace ? 1 : 0, down: speeds ? speeds[0] : 0, up: speeds ? speeds[1] : 0 }).then(function (r) {
            return loadMode().then(function () { return r || { ok: false, error: 'The firewall does not answer.' }; });
        });
    }

    function say(look, text) {
        S.auto = null;
        S.note = [look, text];
        draw();
    }

    /* the one press: test, on, test again, and what the numbers say */
    function auto() {
        var before, replace = !!(S.mode.others || S.mode.waiting), off = function (text) {
            return set(false).then(function (r) { say(r.ok ? 'info' : 'warn', text + (r.ok ? '' : ' It could not be switched off: ' + (ERRORS[r.error] || r.error))); });
        };
        var trial = function (rate, again) {
            var speeds = held(before, rate, !again), top = (S.mode.top || [])[0] || 0;
            S.auto = { step: 'on', speeds: speeds };
            draw();
            return set(true, speeds, replace).then(function (r) {
                if (!r.ok) {
                    return say('warn', ERRORS[r.error] || r.error);
                }
                S.auto = { step: 'after', speeds: speeds };
                draw();
                return test().then(function (after) {
                    if (!after) {
                        return off('The second test did not finish, so it is off again.');
                    }
                    var a = added(before), b = added(after);
                    if (after.down.bits < 0.65 * speeds[0] * 1000 && after.down.bits < 0.65 * before.down.bits) {
                        return off('Downloads got much slower with it (' + mbit(after.down.bits) + '), so it is off again.');
                    }
                    if (b !== null && (b <= 15 || a === null || b <= a * 0.6)) {
                        return say('ok', 'It works: a full line now adds ' + ms(b) + ' to your ping' + (a === null ? '.' : ' instead of ' + ms(a) + '.') +
                            (!again && before.down.bits < 0.8 * top ? ' Your line carries less now than earlier today (' + mbit(before.down.bits) + ', then ' + mbit(top) + '), and it is held to that. Set it up again at a quiet hour for more speed.' : ''));
                    }
                    return again ? trial(HELD_MORE, false) : off('It did not make the ping steadier (' + (b === null ? 'no answer' : '+' + ms(b)) + ', before +' + ms(a) + '). The delay comes from somewhere the firewall can’t reach, such as your provider. It is off again.');
                });
            });
        };
        S.auto = { step: 'before' };
        S.note = null;
        S.edit = false;
        draw();
        (S.mode.on ? set(false) : Promise.resolve({ ok: true })).then(function (r) {
            if (!r.ok) {
                return say('warn', ERRORS[r.error] || r.error);
            }
            return test().then(function (t) {
                before = t;
                var a = t && added(t);
                if (!t) {
                    return say('warn', 'The first test did not finish, so nothing was changed.');
                }
                if (a !== null && a <= 10) {
                    return say('ok', 'Your ping already stays steady: a full line adds ' + ms(a) + '. You don’t need this.');
                }
                return loadMode().then(function () { return trial(HELD, true); });
            });
        });
    }

    root.addEventListener('click', function (e) {
        var x = e.target.closest('button[data-ult], [data-ult-see]');
        if (!x) {
            return;
        }
        var what = x.getAttribute('data-ult');
        if (!what) {
            S.see = +x.getAttribute('data-ult-see');
            draw();
            root.scrollIntoView({ block: 'start', behavior: 'smooth' });
        } else if (what === 'edit') {
            S.edit = !S.edit;
            draw();
        } else if (what === 'stop') {
            call('stop', {});
        } else if (!running() && !S.auto) {
            if (what === 'start') {
                S.note = null;
                test();
            } else if (what === 'auto') {
                auto();
            } else if (what === 'off') {
                x.disabled = true;
                set(false).then(function (r) { say(r.ok ? 'info' : 'warn', r.ok ? 'It is off.' : ERRORS[r.error] || r.error); });
            }
        }
    });

    root.addEventListener('submit', function (e) {
        var f = e.target.closest('[data-ult="form"]');
        if (!f) {
            return;
        }
        e.preventDefault();
        if (running() || S.auto) {
            return;
        }
        f.querySelector('button').disabled = true;
        set(true, [f.down, f.up].map(function (i) { return Math.round(parseFloat(i.value) * 1000) || 0; })).then(function (r) {
            S.edit = !r.ok;
            say(r.ok ? 'ok' : 'warn', r.ok ? 'It is on. Test again to see what it does.' : ERRORS[r.error] || r.error);
        });
    }, true);

    window.UniSenseLineTest = { state: S, verdicts: verdicts, added: added };
    Promise.all([load(), loadMode()]).then(function () {
        if (S.d && S.d.running) {                   // one that was started before this page was opened
            var again = function () {
                return pause(POLL_MS).then(load).then(function () { return S.d.running ? again() : null; });
            };
            again();
        }
    });
}());
