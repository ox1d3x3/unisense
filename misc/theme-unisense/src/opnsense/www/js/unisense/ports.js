/*
 * UniSense for OPNsense — what the firewall's ports did
 * (c) ox1d3x3 — BSD 2-Clause License
 *
 * UniSensePorts.open(o) shows the last 24 hours or 7 days of every port: links that were lost,
 * speed, data and damaged packets, from /api/unisense/networkmap/porthistory. Moving the time
 * line shows the box as it was then. Nothing is asked again while it is open.
 *
 *   o.art()     the drawn box, as HTML (each socket has data-usn-port)
 *   o.ports     [{ name, label, title, color }] in the order to list them
 *   o.port      the one to start with
 */
(function () {
    'use strict';
    var API = '/api/unisense/networkmap/', FLAP = 120;     // a link away for less than this was not pulled out by hand

    function esc(s) {
        return String(s === null || s === undefined ? '' : s).replace(/[&<>"']/g, function (c) { return '&#' + c.charCodeAt(0) + ';'; });
    }

    /* "1000baseT" -> 1000 (Mbit/s) */
    function mbit(s) {
        var m = /^(\d+)(G)?base/i.exec(s || '');
        return m ? +m[1] * (m[2] ? 1000 : 1) : 0;
    }

    function speed(s) {
        var v = mbit(s);
        return !v ? '' : v >= 1000 ? v / 1000 + ' Gb/s' : v + ' Mb/s';
    }

    function bits(v) {
        return window.UniSenseSpeed.fmtBits(v);
    }

    function span(s) {
        s = Math.max(1, Math.round(s));
        var m = Math.round(s / 60), h = Math.floor(m / 60);
        return s < 60 ? s + ' s' : m < 60 ? m + ' min' : h < 24 ? h + ' h' + (m % 60 ? ' ' + m % 60 + ' min' : '') : Math.floor(h / 24) + ' d' + (h % 24 ? ' ' + h % 24 + ' h' : '');
    }

    function when(t, days) {
        var d = new Date(t * 1000), o = { hour: '2-digit', minute: '2-digit' };
        if (days > 1 || d.toDateString() !== new Date().toDateString()) {
            o.weekday = 'short';
            o.day = 'numeric';
            o.month = 'short';
        }
        return d.toLocaleString([], o);
    }

    /* the answer, ready to draw: for each port its lost links [from, to (0: still)], its speeds and its graph */
    function read(d) {
        var start = Math.max(d.now - d.days * 86400, Math.min(d.since || d.now, d.now - 600)), step = d.days > 1 ? 3600 : 600;
        var n = Math.max(2, Math.ceil((d.now - start) / step)), ports = {};
        Object.keys(d.ports || {}).forEach(function (name) {
            var p = d.ports[name], outs = [], marks = [], up = !!p.first, from = up ? 0 : start;
            (Array.isArray(p.ev) ? p.ev : []).forEach(function (e) {
                if (e[0] < start) {
                    if (e[1] !== 'speed') {
                        up = e[1] === 'up';
                        from = start;
                    }
                } else if (e[1] === 'speed') {
                    marks.push({ t: e[0], was: String(e[2]).split('>')[0], is: String(e[2]).split('>')[1] || '' });
                } else if (e[1] === 'down' && up) {
                    up = false;
                    from = e[0];
                } else if (e[1] === 'up' && !up) {
                    up = true;
                    outs.push([from, e[0]]);
                }
            });
            if (!up) {
                outs.push([from, 0]);
            }
            var sum = [], errs = 0, rx = 0, tx = 0;
            (Array.isArray(p.rows) ? p.rows : []).forEach(function (r) {
                var i = Math.max(0, Math.min(n - 1, Math.floor((r[0] - 1 - start) / step)));
                var s = sum[i] = sum[i] || [0, 0, 0];
                s[0] += r[1];
                s[1] += r[2];
                s[2] += r[4];
                rx += r[1];
                tx += r[2];
                errs += r[3];
            });
            var vals = [];
            for (var i = 0; i < n; i++) {
                vals.push(sum[i] && sum[i][2] ? (sum[i][0] + sum[i][1]) * 8 / sum[i][2] : null);
            }
            ports[name] = { up: !!p.up, speed: String(p.speed || ''), outs: outs, marks: marks, vals: vals, errs: errs, rx: rx, tx: tx };
        });
        return { now: d.now, start: start, days: d.days, step: step, ports: ports, on: d.on !== false };
    }

    /* a port at a moment: { up, speed, rate } */
    function at(v, name, t) {
        var p = v.ports[name];
        if (!p) {
            return { up: false, speed: '', rate: null };
        }
        var up = !p.outs.some(function (o) { return o[0] <= t && (!o[1] || t < o[1]); }), sp = p.speed;
        p.marks.slice().reverse().some(function (m) {
            if (t >= m.t) {
                return true;
            }
            sp = m.was;
            return false;
        });
        return { up: up, speed: up ? sp : '', rate: p.vals[Math.max(0, Math.min(p.vals.length - 1, Math.floor((t - 1 - v.start) / v.step)))] };
    }

    /* what is worth doing something about, worst first: [[look, port, title, text]] */
    function advice(v, list) {
        var out = [], over = v.days > 1 ? 'in ' + v.days + ' days' : 'in 24 hours';
        list.forEach(function (p) {
            var x = v.ports[p.name];
            if (!x) {
                return;
            }
            var short = x.outs.filter(function (o) { return o[1] && o[1] - o[0] < FLAP; }).length;
            if (short >= 4) {
                out.push(['is-bad', p.name, p.label + ' keeps losing its link', short + ' times ' + over + ', for less than two minutes each. Try another cable first, then the other device’s port. A computer that goes to sleep can look like this too.']);
            }
            if (x.errs >= 100) {
                out.push(['is-warn', p.name, p.label + ' gets damaged packets', x.errs.toLocaleString() + ' ' + over + '. The cable or its plug is the usual cause.']);
            }
            if (x.up && mbit(x.speed) && mbit(x.speed) <= 100) {
                out.push(['is-warn', p.name, p.label + ' runs at ' + speed(x.speed) + ' only', 'Most often that is an old or damaged cable: try another one. Some computers do this on purpose while they sleep.']);
            }
        });
        return out.sort(function (a, b) { return a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0; });
    }

    function events(v, list, only) {
        var out = [];
        list.forEach(function (p) {
            var x = v.ports[p.name];
            if (!x || only && p.name !== only) {
                return;
            }
            x.outs.forEach(function (o) {
                if (o[0] > v.start) {
                    out.push([o[0], p, o[1] ? 'no link for ' + span(o[1] - o[0]) : 'no link since then', o[1] ? 'is-off' : 'is-bad']);
                }
            });
            x.marks.forEach(function (m) {
                out.push([m.t, p, (speed(m.was) || m.was) + ' → ' + (speed(m.is) || m.is), mbit(m.is) < mbit(m.was) ? 'is-warn' : 'is-ok']);
            });
        });
        return out.sort(function (a, b) { return b[0] - a[0]; });
    }

    function open(o) {
        if (document.querySelector('.upo')) {
            return;
        }
        var el = document.createElement('div'), $ = window.jQuery, V = null, S = { days: 1, pick: o.port || '', t: 0, all: false };
        el.className = 'modal fade usn-modal upo';
        el.tabIndex = -1;
        el.setAttribute('role', 'dialog');
        el.setAttribute('aria-label', 'Port history');
        el.innerHTML = '<div class="modal-dialog"><div class="modal-content"><div class="modal-header"><button type="button" class="close" data-dismiss="modal" aria-label="Close"><span aria-hidden="true">&times;</span></button>' +
            '<h4 class="modal-title"><i class="fa fa-clock-rotate-left" aria-hidden="true"></i> Port history</h4></div><div class="modal-body"><p class="upo-wait"><i class="fa fa-spinner fa-spin"></i></p></div>' +
            '<div class="modal-footer"><label class="upo-keep" title="The firewall looks at its ports once a minute and keeps a week. Switched off, the history is deleted."><input type="checkbox" data-po="keep"> <span>Keep a port history</span></label>' +
            '<button type="button" class="btn btn-default" data-dismiss="modal">Close</button></div></div></div>';
        document.body.appendChild(el);
        $(el).on('hidden.bs.modal', function () { el.remove(); }).modal('show');
        var body = el.querySelector('.modal-body'), keep = el.querySelector('[data-po="keep"]');
        keep.disabled = true;

        function q(k) {
            return el.querySelector('[data-po="' + k + '"]');
        }

        function load() {
            var days = S.days;
            return fetch(API + 'porthistory/' + days, { credentials: 'same-origin', headers: { Accept: 'application/json' } })
                .then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; }).then(function (d) {
                    if (days !== S.days) {
                        return;                  // the other range was asked for meanwhile
                    }
                    if (!d || !d.ok || typeof d.ports !== 'object') {
                        body.innerHTML = '<p>No answer. Check your privileges or try again.</p>';
                        return;
                    }
                    V = read(d);
                    S.t = V.now;
                    keep.disabled = false;
                    keep.checked = V.on;
                    draw();
                });
        }

        function rowHtml(p) {
            var x = V.ports[p.name], len = V.now - V.start, pc = function (t) { return (100 * (t - V.start) / len).toFixed(2); };
            return '<button type="button" class="upo-row" data-po-port="' + esc(p.name) + '" aria-pressed="' + (S.pick === p.name) + '"' + (p.color ? ' style="--upo-c:' + esc(p.color) + '"' : '') + '>' +
                '<span class="upo-name"><b>' + esc(p.label) + '</b><small>' + esc(p.title) + '</small></span>' +
                '<span class="upo-line">' + (x ? window.UniSenseChart.spark(x.vals, 'is-1') + x.outs.map(function (g) {
                    return '<i class="upo-gap' + (g[0] <= V.start && !g[1] ? ' is-all' : '') + '" style="left:' + pc(g[0]) + '%;width:' + Math.max(0, pc(g[1] || V.now) - pc(g[0])).toFixed(2) + '%"></i>';
                }).join('') : '') + '</span>' +
                '<span class="upo-then" data-po-then="' + esc(p.name) + '"></span></button>';
        }

        function draw() {
            var list = o.ports, tips = advice(V, list), quiet = !tips.length;
            var lost = list.reduce(function (n, p) { var x = V.ports[p.name]; return n + (x ? x.outs.filter(function (g) { return g[0] > V.start; }).length : 0); }, 0);
            var range = V.days > 1 ? 'the last 7 days' : 'the last 24 hours';
            if (V.now - V.start < V.days * 86400 - 3600) {
                range = 'the ' + span(V.now - V.start) + ' it has looked so far';
            }
            if (!V.on) {
                body.innerHTML = '<p class="upo-wait">No history is kept. Switch it on below: one small look a minute, and a week is kept.</p>';
                return;
            }
            body.innerHTML = '<div class="upo-top"><div class="upo-art">' + o.art() + '</div><div class="upo-sum"><div class="upo-range" role="group" aria-label="How far back">' +
                [[1, '24 hours'], [7, '7 days']].map(function (r) { return '<button type="button" data-po-days="' + r[0] + '" aria-pressed="' + (S.days === r[0]) + '">' + r[1] + '</button>'; }).join('') + '</div>' +
                '<b class="upo-time" data-po="time"></b><span class="upo-state" data-po="state"></span></div></div>' +
                (quiet ? '<p class="upo-tip is-ok"><i class="fa fa-circle-check" aria-hidden="true"></i><span>' + (lost ? '<b>Nothing to fix.</b> Links were lost ' + lost + (lost === 1 ? ' time' : ' times') + ' in ' + range + ', as happens when a device is switched off or restarts.' :
                    '<b>Every link held</b> for ' + range + '.') + '</span></p>' :
                    tips.slice(0, 3).map(function (a) {
                        return '<p class="upo-tip ' + a[0] + '"><i class="fa fa-triangle-exclamation" aria-hidden="true"></i><span><b>' + esc(a[2]) + '.</b> ' + esc(a[3]) + '</span></p>';
                    }).join('')) +
                '<div class="upo-lines" data-po="lines">' + list.map(rowHtml).join('') + '<div class="upo-slide"><span></span><input type="range" data-po="slide" min="0" max="1000" value="1000" aria-label="Look back in time">' +
                '<span class="upo-back"><button type="button" data-po="now" hidden>Back to now</button></span></div></div><div data-po="list"></div>';
            move();
            listHtml();
        }

        function listHtml() {
            var ev = events(V, o.ports, S.pick), n = S.all ? 60 : 5;
            q('list').innerHTML = ev.length ? '<h5 class="upo-h">What changed' + (S.pick ? ' on ' + esc(o.ports.filter(function (p) { return p.name === S.pick; }).map(function (p) { return p.label; })[0] || S.pick) : '') + '</h5><ul class="upo-ev">' +
                ev.slice(0, n).map(function (e) {
                    return '<li><button type="button" class="' + e[3] + '" data-po-go="' + e[0] + '"><i></i><b>' + esc(e[1].label) + '</b><span>' + esc(e[2]) + '</span><time>' + esc(when(e[0], V.days)) + '</time></button></li>';
                }).join('') + '</ul>' + (ev.length > n ? '<button type="button" class="btn btn-default btn-xs" data-po="all">Show ' + (S.all ? 'fewer' : Math.min(60, ev.length) + ' of ' + ev.length) + '</button>' :
                S.all && ev.length > 5 ? '<button type="button" class="btn btn-default btn-xs" data-po="all">Show fewer</button>' : '') : '';
        }

        /* the box and the words of the chosen moment; only classes and texts change */
        function move() {
            var now = S.t >= V.now, part = (S.t - V.start) / (V.now - V.start), pick = S.pick && at(V, S.pick, S.t), on = 0;
            o.ports.forEach(function (p) {
                var x = at(V, p.name, S.t), g = el.querySelector('.upo-art [data-usn-port="' + p.name + '"]'), then = el.querySelector('[data-po-then="' + p.name + '"]');
                on += x.up ? 1 : 0;
                if (g) {
                    g.classList.toggle('is-up', x.up);
                    g.classList.toggle('is-plugged', x.up);
                    g.classList.toggle('is-hl', S.pick === p.name);
                }
                var v = V.ports[p.name], never = !v || v.outs.length === 1 && v.outs[0][0] <= V.start && !v.outs[0][1];
                then.className = 'upo-then' + (x.up ? '' : never ? ' is-never' : ' is-off');
                then.innerHTML = '<b>' + (x.up ? esc(speed(x.speed) || 'connected') : 'no link') + '</b><small>' + (x.up && x.rate !== null && x.rate !== undefined ? esc(bits(x.rate)) : '') + '</small>';
            });
            body.classList.toggle('usn-port-focus', !!S.pick);
            q('time').textContent = now ? 'Now' : when(S.t, V.days);
            q('state').textContent = pick ? o.ports.filter(function (p) { return p.name === S.pick; })[0].label + ': ' + (pick.up ? speed(pick.speed) || 'connected' : 'no link') : on + ' of ' + o.ports.length + ' ports with a link';
            q('lines').style.setProperty('--upo-at', part.toFixed(4));
            q('now').hidden = now;
            if (+q('slide').value !== Math.round(part * 1000)) {
                q('slide').value = Math.round(part * 1000);
            }
        }

        el.addEventListener('input', function (e) {
            if (e.target === q('slide')) {
                S.t = Math.round(V.start + (V.now - V.start) * e.target.value / 1000);
                move();
            }
        });
        el.addEventListener('change', function (e) {
            if (e.target !== keep) {
                return;
            }
            keep.disabled = true;
            $.ajax({
                url: API + 'portkeep', type: 'POST', dataType: 'json', data: JSON.stringify({ on: keep.checked }), contentType: 'application/json; charset=utf-8', global: false, timeout: 30000,
                complete: load
            });
        });
        el.addEventListener('click', function (e) {
            var b = e.target.closest ? e.target.closest('button, .upo-art [data-usn-port]') : null;
            if (!b || !V) {
                return;
            }
            var port = b.getAttribute('data-po-port') || b.getAttribute('data-usn-port');
            if (port && V.ports[port]) {
                S.pick = S.pick === port ? '' : port;
                S.all = false;
                el.querySelectorAll('[data-po-port]').forEach(function (r) { r.setAttribute('aria-pressed', r.getAttribute('data-po-port') === S.pick); });
                move();
                listHtml();
            } else if (b.hasAttribute('data-po-days') && +b.getAttribute('data-po-days') !== S.days) {
                S.days = +b.getAttribute('data-po-days');
                el.querySelectorAll('[data-po-days]').forEach(function (r) { r.setAttribute('aria-pressed', r === b); });
                load();
            } else if (b.hasAttribute('data-po-go')) {
                S.t = Math.min(V.now, +b.getAttribute('data-po-go') + 1);
                move();
            } else if (b === q('now')) {
                S.t = V.now;
                move();
                q('slide').focus();
            } else if (b === q('all')) {
                S.all = !S.all;
                listHtml();
            }
        });
        load();
    }

    window.UniSensePorts = { open: open, read: read, at: at, advice: advice, span: span };
}());
