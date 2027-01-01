/*
 * UniSense for OPNsense — live Internet speed: the poller and the graph
 * (c) ox1d3x3 — BSD 2-Clause License
 *
 * Shared by the dashboard's Internet card and the Network Map's Internet strip.
 *
 *   UniSenseSpeed.counters(age)       the interface counters, at most `age` ms old: one
 *                                     request for everything on the page that wants them
 *   UniSenseSpeed.glide(el, bits)     a number that glides to its new value
 *   UniSenseSpeed.poll(key, onRate, graph)   reads /api/diagnostics/traffic/interface every
 *                                     second (every 3 s while the graph is out of sight)
 *                                     and reports the WAN's rates (bits/s); a counter
 *                                     that went down (PPPoE reconnected) is skipped
 *   new UniSenseSpeed.Graph(canvas)   a smooth, scrolling download/upload graph drawn
 *                                     on a canvas: monotone curves (no overshoot below
 *                                     zero), an eased scale, a hover read-out; it draws
 *                                     when the picture has moved by half a pixel, stops
 *                                     in a hidden tab or off screen, and only redraws on
 *                                     new data with reduced motion
 */
(function () {
    'use strict';
    var API = 3;                     /* bump when the interface changes: a page with an older copy loads this one */
    if (window.UniSenseSpeed && window.UniSenseSpeed.v >= API) {
        return;
    }

    function fmtBits(b, short) {
        var u = [' b/s', ' Kb/s', ' Mb/s', ' Gb/s'];
        var i = 0;
        b = Math.max(0, +b || 0);
        while (b >= 1000 && i < u.length - 1) {
            b /= 1000;
            i += 1;
        }
        var s = b >= 100 || i === 0 ? Math.round(b) : b.toFixed(1);
        return short ? s + u[i].trim().charAt(0) : s + u[i];
    }

    function fmtBytes(b) {
        var u = [' B', ' KB', ' MB', ' GB', ' TB'];
        var i = 0;
        b = Math.max(0, +b || 0);
        while (b >= 1000 && i < u.length - 1) {
            b /= 1000;
            i += 1;
        }
        return (b >= 100 || i === 0 ? Math.round(b) : b.toFixed(1)) + u[i];
    }

    function fmtDur(s) {
        s = Math.max(0, Math.round(+s || 0));
        var d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
        if (d) {
            return d + ' d ' + h + ' h';
        }
        if (h) {
            return h + ' h ' + m + ' min';
        }
        if (m) {
            return m + ' min';
        }
        return s + ' s';
    }

    /* ---------------------------------------------------------- counters
     * The interface counters, asked for once however many graphs and tables on the page want
     * them: an answer younger than `age` (ms) is used again, and one on its way is shared. */
    var last = { at: 0, d: null, ask: null };

    function counters(age) {
        if (last.d && Date.now() - last.at < age) {
            return Promise.resolve(last.d);
        }
        if (!last.ask) {
            last.ask = fetch('/api/diagnostics/traffic/interface', { credentials: 'same-origin', headers: { Accept: 'application/json' } })
                .then(function (r) { return r.ok ? r.json() : null; })
                .catch(function () { return null; })
                .then(function (d) {
                    last = { at: Date.now(), d: d && d.interfaces ? d : null, ask: null };
                    return last.d;
                });
        }
        return last.ask;
    }

    /* ------------------------------------------------------------ poller */
    function poll(key, onRate, graph) {
        var prev = null, timer = null, stopped = false, inflight = false;
        var tick = function () {
            if (stopped) {
                return;
            }
            var every = graph && !graph.visible ? 3000 : 1000;      // scrolled out of sight: the history goes on, with fewer questions
            if (window.UniSense && window.UniSense.fx) {
                every = Math.max(every, window.UniSense.fx.every(1000));      // Appearance > Fewer live updates
            }
            timer = setTimeout(tick, every);
            if (document.hidden || inflight) {
                return;
            }
            var k = typeof key === 'function' ? key() : key;
            if (!k) {
                return;
            }
            inflight = true;
            counters(every * 0.8)
                .then(function (d) {
                    inflight = false;
                    var row = d && d.interfaces && d.interfaces[k];
                    if (!row) {
                        return;
                    }
                    var t = (+d.time || Date.now() / 1000) * 1000;
                    var rx = +row['bytes received'], tx = +row['bytes transmitted'];
                    if (prev && prev.k === k && t > prev.t && rx >= prev.rx && tx >= prev.tx) {
                        var s = (t - prev.t) / 1000;
                        onRate(Date.now(), (rx - prev.rx) * 8 / s, (tx - prev.tx) * 8 / s);
                    }
                    prev = { k: k, t: t, rx: rx, tx: tx };
                });
        };
        tick();
        return function () {
            stopped = true;
            clearTimeout(timer);
        };
    }

    /* ------------------------------------------------------------- graph */
    function reduceMotion() {
        var fx = window.UniSense && window.UniSense.fx;     // Appearance > Effects, when the theme is on
        if (fx) {
            return fx.calm();
        }
        return !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
    }

    /* a pleasant top for the scale: 1, 2, 2.5 or 5 x 10^n */
    function niceMax(v) {
        if (v <= 0) {
            return 1e6;
        }
        var p = Math.pow(10, Math.floor(Math.log10(v)));
        var steps = [1, 2, 2.5, 5, 10];
        for (var i = 0; i < steps.length; i++) {
            if (steps[i] * p >= v) {
                return steps[i] * p;
            }
        }
        return 10 * p;
    }

    /* Fritsch–Carlson monotone cubic: smooth, and never dips below the points */
    function monotone(ctx, pts, move) {
        var n = pts.length;
        if (!n) {
            return;
        }
        if (move) {
            ctx.moveTo(pts[0][0], pts[0][1]);
        } else {
            ctx.lineTo(pts[0][0], pts[0][1]);
        }
        if (n < 3) {
            for (var a = 1; a < n; a++) {
                ctx.lineTo(pts[a][0], pts[a][1]);
            }
            return;
        }
        var dx = [], dy = [], m = [], tg = [];
        for (var i = 0; i < n - 1; i++) {
            dx[i] = pts[i + 1][0] - pts[i][0];
            dy[i] = pts[i + 1][1] - pts[i][1];
            m[i] = dx[i] ? dy[i] / dx[i] : 0;
        }
        tg[0] = m[0];
        tg[n - 1] = m[n - 2];
        for (var j = 1; j < n - 1; j++) {
            tg[j] = m[j - 1] * m[j] <= 0 ? 0 : (m[j - 1] + m[j]) / 2;
        }
        for (var k = 0; k < n - 1; k++) {
            if (!m[k]) {
                tg[k] = tg[k + 1] = 0;
                continue;
            }
            var al = tg[k] / m[k], be = tg[k + 1] / m[k], h = al * al + be * be;
            if (h > 9) {
                var s = 3 / Math.sqrt(h);
                tg[k] = s * al * m[k];
                tg[k + 1] = s * be * m[k];
            }
        }
        for (var q = 0; q < n - 1; q++) {
            var d3 = dx[q] / 3;
            ctx.bezierCurveTo(pts[q][0] + d3, pts[q][1] + d3 * tg[q], pts[q + 1][0] - d3, pts[q + 1][1] - d3 * tg[q + 1], pts[q + 1][0], pts[q + 1][1]);
        }
    }

    function Graph(canvas, opts) {
        this.c = canvas;
        this.o = opts || {};
        this.window = this.o.window || 90000;
        this.pts = [];
        this.max = this.o.max || 1e6;
        this.target = this.o.max || 1e6;
        this.hover = null;
        this.visible = true;
        this.raf = 0;
        this.colors = null;
        var self = this;
        this.timer = 0;
        this._frame = function () {
            self.raf = 0;
            self.draw();
            self.loop(true);
        };
        this._vis = function () {
            /* a new point slides in from the right edge: one reading and a bit behind the time */
            var fx = window.UniSense && window.UniSense.fx;
            self.lag = self.o.lag || (fx ? fx.every(1000) : 1000) + 300;
            self.loop();
        };
        this.lag = 1300;
        this._vis();
        document.addEventListener('visibilitychange', this._vis);
        window.addEventListener('unisense:fx', this._vis);
        if (window.IntersectionObserver) {
            this.io = new IntersectionObserver(function (e) {
                self.visible = e[0].isIntersecting;
                self.loop();
            });
            this.io.observe(canvas);
        }
        canvas.addEventListener('pointermove', function (e) {
            var r = canvas.getBoundingClientRect();
            self.hover = e.clientX - r.left;
            if (reduceMotion()) {
                self.draw();
            }
            self.loop();
        });
        canvas.addEventListener('pointerleave', function () {
            self.hover = null;
            if (self.o.onHover) {
                self.o.onHover(null);
            }
            if (reduceMotion()) {
                self.draw();
            }
            self.loop();
        });
        this.loop();
    }

    Graph.prototype.push = function (t, rx, tx) {
        this.pts.push({ t: t, rx: Math.max(0, rx), tx: Math.max(0, tx) });
        var cut = t - this.window - this.lag - 4000;
        while (this.pts.length > 2 && this.pts[1].t < cut) {
            this.pts.shift();
        }
        var top = 0;
        this.pts.forEach(function (p) {
            top = Math.max(top, p.rx, p.tx);
        });
        this.target = this.o.max || niceMax(top * 1.15);
        if (reduceMotion() || !(this.raf || this.timer)) {
            if (reduceMotion()) {
                this.max = this.target;
            }
            this.draw();
        }
        this.loop(!this.easing());
    };

    /* the scale is still moving to its new top, or the graph to its width */
    Graph.prototype.easing = function () {
        return Math.abs(this.target - this.max) > this.target * 0.004 || (this.win && Math.abs(this.want - this.win) > this.win * 0.02 + 400);
    };

    /* how long until the picture has moved by half a pixel of the screen: a minute across 300 px
       moves 5 px a second, so drawing it 60 times a second paints the same picture six times */
    Graph.prototype.pause = function () {
        if (this.easing()) {
            return 0;
        }
        var px = this.c.clientWidth * (window.devicePixelRatio || 1);
        return px ? Math.min(250, (this.win || this.window) / px / 2) : 250;
    };

    /* easy: the next picture can wait until it differs; without it, it is drawn at once */
    Graph.prototype.loop = function (easy) {
        var self = this;
        var run = !document.hidden && this.visible && !reduceMotion() && this.c.isConnected;
        if (!run) {
            cancelAnimationFrame(this.raf);
            clearTimeout(this.timer);
            this.raf = this.timer = 0;
            return;
        }
        if (this.raf || (easy && this.timer)) {
            return;
        }
        clearTimeout(this.timer);
        this.timer = 0;
        var wait = easy ? this.pause() - 8 : 0;         // a frame comes up to 16 ms after it is asked for
        if (wait > 8) {
            this.timer = setTimeout(function () {
                self.timer = 0;
                self.raf = requestAnimationFrame(self._frame);
            }, wait);
        } else {
            this.raf = requestAnimationFrame(this._frame);
        }
    };

    Graph.prototype.palette = function () {
        if (!this.colors || !this.colorsAt || Date.now() - this.colorsAt > 2000) {
            var cs = getComputedStyle(this.c);
            var pick = function (names, fb) {
                for (var i = 0; i < names.length; i++) {
                    var v = cs.getPropertyValue(names[i]).trim();
                    if (v) {
                        return v;
                    }
                }
                return fb;
            };
            this.colors = {
                dl: pick(['--usg-dl', '--us-accent'], '#006fff'),
                ul: pick(['--usg-ul', '--us-ok'], '#38cc65'),
                grid: pick(['--usg-grid', '--us-line'], 'rgba(128,128,128,.2)'),
                text: pick(['--usg-text', '--us-text-3'], '#8a919a')
            };
            this.colorsAt = Date.now();
        }
        return this.colors;
    };

    Graph.prototype.draw = function () {
        var c = this.c;
        var dpr = window.devicePixelRatio || 1;
        var w = c.clientWidth, h = c.clientHeight;
        if (!w || !h) {
            return;
        }
        if (c.width !== Math.round(w * dpr) || c.height !== Math.round(h * dpr)) {
            c.width = Math.round(w * dpr);
            c.height = Math.round(h * dpr);
        }
        var ctx = c.getContext('2d');
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        ctx.clearRect(0, 0, w, h);
        /* the scale eases to its new top, by the time that passed and not by the number of pictures */
        var clock = performance.now();
        var past = Math.min(1, (clock - (this.drawnAt || clock)) / 1000), dt = past;
        dt = dt > 0.04 ? 0.016 : dt;                    // the first picture after a pause: a glide begins, no jump
        this.drawnAt = clock;
        this.max += (this.target - this.max) * (reduceMotion() ? 1 : 1 - Math.exp(-5 * dt));
        var col = this.palette();
        var top = this.o.labels === false ? 3 : 16, bottom = h - 2, plotH = bottom - top;
        var max = this.max || 1;
        ctx.font = '600 10px system-ui, -apple-system, Segoe UI, sans-serif';
        ctx.textAlign = 'right';
        ctx.textBaseline = 'bottom';
        ctx.lineWidth = 1;
        (this.o.labels === false ? [] : [0.5, 1]).forEach(function (f) {
            var y = Math.round(bottom - plotH * f) + 0.5;
            ctx.strokeStyle = col.grid;
            ctx.setLineDash([3, 4]);
            ctx.beginPath();
            ctx.moveTo(0, y);
            ctx.lineTo(w, y);
            ctx.stroke();
            ctx.setLineDash([]);
            ctx.fillStyle = col.text;
            ctx.fillText(fmtBits(max * f, true), w - 2, y - 2);
        });
        var now = (this.pts.length && reduceMotion()) ? this.pts[this.pts.length - 1].t + this.lag : Date.now();
        /* a fresh graph fills the width with what it has, then widens to its full window */
        var have = this.pts.length ? now - this.pts[0].t - this.lag : 0;
        var want = Math.max(4000, Math.min(this.window, have));
        this.want = want;
        this.win = this.win ? this.win + (want - this.win) * (reduceMotion() ? 1 : 1 - Math.exp(-3 * past)) : want;
        var win = this.win, lag = this.lag;
        var xs = function (t) {
            return w - (now - lag - t) / win * w;
        };
        var series = function (key) {
            return this.pts.map(function (p) {
                return [xs(p.t), bottom - Math.min(1, p[key] / max) * plotH];
            });
        }.bind(this);
        /* nothing was measured for a while (the page was in the background): the line stops there and
           starts again, instead of a long slope between two points that say nothing about the time between */
        var all = this.pts, GAP = 6000;
        var pieces = function (pts) {
            var out = [], run = [];
            pts.forEach(function (p, i) {
                if (i && all[i].t - all[i - 1].t > GAP) {
                    out.push(run);
                    run = [];
                }
                run.push(p);
            });
            out.push(run);
            return out;
        };
        /* spikes (default): the true samples joined by straight lines, sharp peaks and drops;
           smooth: monotone curves; bars: one column per sample */
        var mode = this.o.style || 'spikes';
        var trace = function (pts, move) {
            if (mode === 'smooth') {
                monotone(ctx, pts, move);
                return;
            }
            pts.forEach(function (p, i) {
                if (i === 0 && move) {
                    ctx.moveTo(p[0], p[1]);
                } else {
                    ctx.lineTo(p[0], p[1]);
                }
            });
        };
        var paint = function (key, color, fillA) {
            var pts = series(key);
            if (pts.length < 2) {
                return;
            }
            if (mode === 'bars') {
                var bw = Math.max(2, Math.abs(pts[pts.length - 1][0] - pts[pts.length - 2][0]) - 2);
                ctx.fillStyle = hexA(color, key === 'rx' ? 0.85 : 0.9);
                pts.forEach(function (p) {
                    var bh = bottom - p[1];
                    var x = key === 'rx' ? p[0] - bw : p[0] - bw * 0.55;
                    var ww = key === 'rx' ? bw : bw * 0.55;
                    if (bh > 0.5) {
                        ctx.beginPath();
                        if (ctx.roundRect) {
                            ctx.roundRect(x, p[1], ww, bh, [2, 2, 0, 0]);
                        } else {
                            ctx.rect(x, p[1], ww, bh);
                        }
                        ctx.fill();
                    }
                });
                return;
            }
            var g = ctx.createLinearGradient(0, top, 0, bottom);
            g.addColorStop(0, hexA(color, fillA));
            g.addColorStop(1, hexA(color, 0));
            var parts = pieces(pts);
            ctx.beginPath();
            parts.forEach(function (run) {
                ctx.moveTo(run[0][0], bottom);
                trace(run, false);
                ctx.lineTo(run[run.length - 1][0], bottom);
                ctx.closePath();
            });
            ctx.fillStyle = g;
            ctx.fill();
            ctx.beginPath();
            parts.forEach(function (run) {
                trace(run, true);
            });
            ctx.strokeStyle = color;
            ctx.lineWidth = mode === 'smooth' ? 2.2 : 1.8;
            ctx.lineJoin = mode === 'smooth' ? 'round' : 'miter';
            ctx.miterLimit = 3;
            ctx.lineCap = 'round';
            ctx.stroke();
            /* a soft dot at the head */
            var hd = pts[pts.length - 1];
            if (hd[0] <= w + 1) {
                ctx.beginPath();
                ctx.arc(hd[0], hd[1], 3.2, 0, Math.PI * 2);
                ctx.fillStyle = color;
                ctx.fill();
            }
        };
        ctx.save();
        ctx.beginPath();
        ctx.rect(0, 0, w, h);
        ctx.clip();
        var only = this.o.series;
        var shows = function (k) {
            return !only || only.indexOf(k) !== -1;
        };
        if (mode === 'bars') {
            if (shows('rx')) {
                paint('rx', col.dl, 0.3);
            }
            if (shows('tx')) {
                paint('tx', col.ul, 0.16);
            }
        } else {
            if (shows('tx')) {
                paint('tx', col.ul, 0.16);
            }
            if (shows('rx')) {
                paint('rx', col.dl, 0.3);
            }
        }
        ctx.restore();
        /* hover: the nearest point */
        if (this.hover !== null && this.pts.length) {
            var hx = this.hover, best = null, bd = 1e9;
            this.pts.forEach(function (p) {
                var d = Math.abs(xs(p.t) - hx);
                if (d < bd) {
                    bd = d;
                    best = p;
                }
            });
            if (best) {
                var x = xs(best.t);
                ctx.strokeStyle = col.text;
                ctx.globalAlpha = 0.5;
                ctx.beginPath();
                ctx.moveTo(Math.round(x) + 0.5, top);
                ctx.lineTo(Math.round(x) + 0.5, bottom);
                ctx.stroke();
                ctx.globalAlpha = 1;
                [['rx', col.dl], ['tx', col.ul]].forEach(function (s) {
                    ctx.beginPath();
                    ctx.arc(x, bottom - Math.min(1, best[s[0]] / max) * plotH, 4, 0, Math.PI * 2);
                    ctx.fillStyle = s[1];
                    ctx.fill();
                    ctx.lineWidth = 2;
                    ctx.strokeStyle = getComputedStyle(c).getPropertyValue('--usg-bg').trim() || '#fff';
                    ctx.stroke();
                });
                if (this.o.onHover) {
                    this.o.onHover(best, x);
                }
            }
        }
    };

    Graph.prototype.setStyle = function (style) {
        this.o.style = style;
        this.draw();
    };

    Graph.prototype.destroy = function () {
        cancelAnimationFrame(this.raf);
        clearTimeout(this.timer);
        this.raf = this.timer = 0;
        document.removeEventListener('visibilitychange', this._vis);
        window.removeEventListener('unisense:fx', this._vis);
        if (this.io) {
            this.io.disconnect();
        }
        this.c = { isConnected: false };
    };

    /* #rrggbb / rgb() / named -> the same colour at alpha a */
    function hexA(c, a) {
        c = String(c).trim();
        var m = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(c);
        if (m) {
            var h = m[1].length === 3 ? m[1].replace(/./g, '$&$&') : m[1];
            return 'rgba(' + parseInt(h.slice(0, 2), 16) + ',' + parseInt(h.slice(2, 4), 16) + ',' + parseInt(h.slice(4, 6), 16) + ',' + a + ')';
        }
        var r = /^rgba?\(([^)]+)\)$/i.exec(c);
        if (r) {
            var p = r[1].split(/[\s,/]+/).filter(Boolean);
            return 'rgba(' + p[0] + ',' + p[1] + ',' + p[2] + ',' + a + ')';
        }
        return c;
    }

    /* the health words and the gateway state, the same everywhere */
    var GRADES = {
        excellent: 'Excellent', good: 'Good', unstable: 'Unstable', down: 'Down'
    };

    /* a speed that glides to its new value: some 12 steps, and the page is touched only when the text differs */
    function glide(el, to) {
        var from = el.__usgAt || 0, t0 = performance.now();
        var put = function (v) {
            var s = fmtBits(v);
            el.__usgAt = v;
            if (el.textContent !== s) {
                el.textContent = s;
            }
        };
        clearTimeout(el.__usgTimer);
        if (reduceMotion() || document.hidden) {
            put(to);
            return;
        }
        var step = function () {
            var u = Math.min(1, (performance.now() - t0) / 700);
            put(from + (to - from) * (1 - Math.pow(1 - u, 3)));
            if (u < 1) {
                el.__usgTimer = setTimeout(step, 60);
            }
        };
        step();
    }

    window.UniSenseSpeed = {
        v: API, counters: counters, glide: glide,
        poll: poll, Graph: Graph, fmtBits: fmtBits, fmtBytes: fmtBytes, fmtDur: fmtDur, GRADES: GRADES
    };
}());
