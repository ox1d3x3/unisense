/*
 * UniSense for OPNsense — the one look of every small chart
 * (c) ox1d3x3 — BSD 2-Clause License
 *
 * Slim, smooth lines on one scale, drawn once as SVG: no canvas, no timer. The
 * read-out of each point is plain CSS (css/unisense/chart.css), so a refresh
 * never takes it away from under the pointer.
 *
 *   UniSenseChart.lines(o)     a chart as HTML
 *       o.id       unique on the page (the fade needs a name)
 *       o.series   [{ cls: 'is-1', vals: [..], area: true }]; a value of null leaves a gap
 *       o.first    first point to draw (counting began there), o.sofar: the last one is not over yet
 *       o.tip(i)   the read-out of a point, as HTML
 *       o.dots(i)  [[class, value]] marks that always show; o.strip(i): class of a slim mark below
 *       o.range    [low, high]: the scale, for values that stay far from zero (left out: from 0 to a round top)
 *       o.y(n)     the text of a value on the scale (left out: no scale)
 *       o.ticks    [[point, text]] below the chart; o.label: what a screen reader says
 *   UniSenseChart.spark(vals, cls)      the tiny one, for a tile or a row
 *   UniSenseChart.row(cls, value, what) one line of a read-out
 *   UniSenseChart.legend([[cls, text]])
 */
(function () {
    'use strict';
    var API = 2;                     /* bump when the interface changes: a page with an older copy loads this one */
    if (window.UniSenseChart && window.UniSenseChart.v >= API) {
        return;
    }

    function esc(s) {
        return String(s === null || s === undefined ? '' : s).replace(/[&<>"']/g, function (c) { return '&#' + c.charCodeAt(0) + ';'; });
    }

    /* a round top for the scale whose half is a whole number too */
    function niceTop(v) {
        var p = Math.pow(10, Math.floor(Math.log10(Math.max(v, 4))));
        return [1, 2, 4, 6, 8, 10].map(function (n) { return n * p; }).filter(function (n) { return n >= v && n >= 4; })[0];
    }

    /* smooth curves through [x, y] points that never overshoot them: one "C" for each step */
    function curves(pts) {
        var m = pts.slice(1).map(function (b, i) { return (b[1] - pts[i][1]) / (b[0] - pts[i][0]); });
        var g = pts.map(function (p, i) {
            var l = m[i - 1], r = m[i];
            return l === undefined ? r : r === undefined ? l : l * r <= 0 ? 0 : 2 * l * r / (l + r);
        });
        return pts.slice(1).map(function (b, i) {
            var a = pts[i], d = (b[0] - a[0]) / 3;
            return 'C' + [a[0] + d, a[1] + g[i] * d, b[0] - d, b[1] - g[i + 1] * d, b[0], b[1]].map(function (n) { return +n.toFixed(2); }).join(' ');
        });
    }

    function at(p) {
        return p[0].toFixed(2) + ' ' + p[1].toFixed(2);
    }

    /* the paths of one series: { area, done, now }; a gap starts a new piece, "now" is the step to a point that is not over */
    function paths(vals, first, sofar, x, y) {
        var out = { area: '', done: '', now: '' }, run = [];
        var flush = function (end) {
            if (!run.length) {
                return;
            }
            var c = curves(run), cut = end && sofar && c.length > 0;
            out.area += 'M' + run[0][0].toFixed(2) + ' 100L' + at(run[0]) + c.join('') + 'V100z';
            if (!cut || c.length > 1) {
                out.done += 'M' + at(run[0]) + (c.length ? (cut ? c.slice(0, -1) : c).join('') : 'h0');
            }
            if (cut) {
                out.now = 'M' + at(run[run.length - 2]) + c[c.length - 1];
            }
            run = [];
        };
        vals.forEach(function (v, i) {
            if (i < first) {
                return;
            }
            if (v === null || v === undefined) {
                flush(false);
            } else {
                run.push([x(i), y(v)]);
            }
        });
        flush(true);
        return out;
    }

    function lines(o) {
        var n = o.series[0].vals.length, last = n - 1, first = Math.max(0, Math.min(o.first || 0, last - 1));
        var step = 100 / Math.max(1, last), fade = 'uch-' + o.id;
        var top = niceTop(Math.max.apply(null, o.series.reduce(function (a, s) { return a.concat(s.vals); }, []).map(Number).concat([0]))), low = 0;
        if (o.range) {
            low = o.range[0];
            top = o.range[1];
        }
        var x = function (i) { return i * step; };
        var y = function (v) { return 100 - 100 * (v - low) / (top - low); };
        var dot = function (cls, v) { return '<i class="uch-dot ' + cls + '" style="top:' + y(v).toFixed(2) + '%"></i>'; };
        var svg = '', cols = '', strip = '';
        o.series.forEach(function (s) {
            var p = paths(s.vals, first, o.sofar, x, y);
            svg += (s.area ? '<path class="uch-area" fill="url(#' + fade + ')" d="' + p.area + '"/>' : '') +
                (p.done ? '<path class="uch-line ' + s.cls + '" d="' + p.done + '"/>' : '') + (p.now ? '<path class="uch-line is-now ' + s.cls + '" d="' + p.now + '"/>' : '');
        });
        for (var i = 0; i < n; i++) {
            var left = x(i).toFixed(2), marks = '';
            if (i >= first) {
                marks = o.series.map(function (s) { return s.vals[i] === null || s.vals[i] === undefined ? '' : dot(s.cls, s.vals[i]); }).join('') +
                    ((o.dots && o.dots(i)) || []).map(function (d) { return dot('is-on ' + d[0], d[1]); }).join('');
            }
            cols += '<div class="uch-col" style="left:' + left + '%;width:' + step.toFixed(3) + '%">' + marks + '</div>' +
                '<div class="uch-tip' + (i > last / 2 ? ' is-right' : '') + '" style="--x:' + left + '%">' + o.tip(i) + '</div>';
            if (o.strip) {
                strip += '<i class="' + esc(o.strip(i)) + '" style="left:' + left + '%;width:' + step.toFixed(3) + '%"></i>';
            }
        }
        return '<div class="uch' + (o.y ? '' : ' is-bare') + '" role="img" aria-label="' + esc(o.label) + '">' +
            (o.y ? '<div class="uch-y" aria-hidden="true"><span>' + esc(o.y(top)) + '</span><span>' + esc(o.y((top + low) / 2)) + '</span><span>' + (low ? esc(o.y(low)) : 0) + '</span></div>' : '') +
            '<div class="uch-plot" aria-hidden="true"><svg viewBox="0 0 100 100" preserveAspectRatio="none"><defs><linearGradient id="' + fade + '" x1="0" y1="0" x2="0" y2="1">' +
            '<stop offset="0"/><stop offset="1"/></linearGradient></defs><path class="uch-grid" d="M0 100H100' + (o.y ? 'M0 0H100M0 50H100' : '') + '"/>' + svg + '</svg>' + cols + '</div>' +
            (strip ? '<div class="uch-strip" aria-hidden="true">' + strip + '</div>' : '') +
            (o.ticks ? '<div class="uch-x' + (o.ticks.reduce(function (a, t) { return a + t[1].length; }, 0) > 28 ? ' is-long' : '') + '" aria-hidden="true">' + o.ticks.map(function (t) {
                return t[0] === last ? '<span class="is-end">' + esc(t[1]) + '</span>' : '<span' + (t[0] ? '' : ' class="is-start"') + ' style="left:' + x(t[0]).toFixed(2) + '%">' + esc(t[1]) + '</span>';
            }).join('') + '</div>' : '') + '</div>';
    }

    function spark(vals, cls) {
        var top = Math.max.apply(null, vals.concat([1])), step = 100 / Math.max(1, vals.length - 1);
        var y = function (v) { return 96 - 92 * v / top; };
        var p = paths(vals, 0, false, function (i) { return i * step; }, y);
        return '<span class="uch-spark ' + esc(cls || 'is-1') + '" aria-hidden="true"><svg viewBox="0 0 100 100" preserveAspectRatio="none"><path class="uch-wash" d="' + p.area + '"/>' +
            '<path class="uch-line" d="' + p.done + '"/></svg>' + (vals.length ? '<i style="top:' + y(vals[vals.length - 1]).toFixed(1) + '%"></i>' : '') + '</span>';
    }

    function row(cls, value, what) {
        return '<span class="' + esc(cls) + '"><i></i><b>' + esc(value) + '</b> ' + esc(what) + '</span>';
    }

    function legend(items) {
        return '<span class="uch-legend">' + items.map(function (x) { return '<span class="' + esc(x[0]) + '"><i></i>' + esc(x[1]) + '</span>'; }).join('') + '</span>';
    }

    window.UniSenseChart = { v: API, lines: lines, spark: spark, row: row, legend: legend };
}());
