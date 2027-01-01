/*
 * UniSense for OPNsense — theme runtime
 * (c) ox1d3x3 — BSD 2-Clause License, see LICENSE
 *
 * Loaded synchronously in <head> by OPNsense on every page (MVC, legacy and
 * the login page), after the stylesheets and before <body> is parsed.
 *
 * Responsibilities (kept deliberately small and defensive):
 *   1. apply the saved colour mode (auto / light / dark) before first paint,
 *   2. apply the saved accent colour,
 *   3. add an appearance menu to the top bar,
 *   4. keep Chart.js dashboard widgets in step with the colour mode,
 *   5. motion helpers (smooth mode switch, no layout animation while loading),
 *   6. the author credit in the footer and the sign-in page polish.
 *
 * Nothing here is required for the GUI to work: with JavaScript disabled or
 * storage blocked the theme simply follows the operating system.
 */
/* global BaseGaugeWidget */
(function () {
    'use strict';

    var VERSION = '1.67.0';   /* stamped from VERSION by scripts/build.mjs */
    var REPO_URL = 'https://github.com/ox1d3x3/unisense';
    var MODE_KEY = 'unisense.mode';
    var MENU_KEY = 'unisense.menu';     /* 'expanded': every menu section stays open */
    var ACCENT_KEY = 'unisense.accent';
    var FX_KEY = 'unisense.effects';    /* 'light' or 'off'; nothing saved: full */
    var PACE_KEY = 'unisense.pace';     /* 'relaxed': live numbers are asked for less often */
    var MODES = ['auto', 'light', 'dark'];
    var ACCENTS = [
        { name: 'Blue', value: '#006fff' },
        { name: 'Teal', value: '#0aa5a5' },
        { name: 'Green', value: '#1fa74d' },
        { name: 'Purple', value: '#7b5cff' },
        { name: 'Pink', value: '#e5487f' },
        { name: 'Orange', value: '#f2700f' }
    ];
    var DEFAULT_ACCENT = ACCENTS[0].value;
    var root = document.documentElement;

    /* ---------------------------------------------------------- storage */
    function read(key) {
        try {
            return window.localStorage ? window.localStorage.getItem(key) : null;
        } catch (e) {
            return null;
        }
    }

    function write(key, value) {
        try {
            if (!window.localStorage) {
                return;
            }
            if (value === null) {
                window.localStorage.removeItem(key);
            } else {
                window.localStorage.setItem(key, value);
            }
        } catch (e) {
            /* storage disabled or full: preference simply isn't remembered */
        }
    }

    /* ------------------------------------------------------------- mode */
    function savedMode() {
        var m = read(MODE_KEY);
        return MODES.indexOf(m) === -1 ? 'auto' : m;
    }

    function systemPrefersDark() {
        try {
            return !!(window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
        } catch (e) {
            return false;
        }
    }

    function effectiveMode() {
        var m = savedMode();
        if (m === 'auto') {
            return systemPrefersDark() ? 'dark' : 'light';
        }
        return m;
    }

    function applyMode(m) {
        if (m === 'light' || m === 'dark') {
            root.setAttribute('data-us-theme', m);
        } else {
            root.removeAttribute('data-us-theme');
        }
    }

    /* ----------------------------------------------------------- accent */
    function validAccent(v) {
        return typeof v === 'string' && /^#[0-9a-fA-F]{6}$/.test(v);
    }

    function savedAccent() {
        var a = read(ACCENT_KEY);
        return validAccent(a) ? a.toLowerCase() : DEFAULT_ACCENT;
    }

    function applyAccent(a) {
        if (validAccent(a) && a.toLowerCase() !== DEFAULT_ACCENT) {
            root.style.setProperty('--us-accent', a);
        } else {
            root.style.removeProperty('--us-accent');
        }
    }

    /* ---------------------------------------------------------- effects
     * For slower computers, kept per browser. full: everything; light: nothing that moves
     * without an end (traffic, blinking lights, sliding graphs); off: nothing moves at all.
     * The pages ask UniSense.fx.calm() before they start an animation of their own and hear
     * 'unisense:fx' when it changes; the styles for it are in _motion.scss. */
    var EFFECTS = ['full', 'light', 'off'];

    function savedFx() {
        var v = read(FX_KEY);
        return EFFECTS.indexOf(v) === -1 ? 'full' : v;
    }

    function applyFx(v) {
        if (v === 'full') {
            root.removeAttribute('data-us-fx');
        } else {
            root.setAttribute('data-us-fx', v);
        }
        if (window.jQuery && window.jQuery.fx) {
            window.jQuery.fx.off = v === 'off';
        }
    }

    function fxChanged() {
        applyFx(savedFx());
        updateMenuState();
        window.dispatchEvent(new CustomEvent('unisense:fx'));
    }

    var Fx = {
        level: savedFx,
        calm: reducedMotion,
        /* how long to wait between two live readings: three times as long when relaxed */
        every: function (ms) { return read(PACE_KEY) === 'relaxed' ? ms * 3 : ms; },
        relaxed: function () { return read(PACE_KEY) === 'relaxed'; },
        set: function (v) {
            if (EFFECTS.indexOf(v) !== -1) {
                write(FX_KEY, v === 'full' ? null : v);
                fxChanged();
            }
        },
        setRelaxed: function (on) {
            write(PACE_KEY, on ? 'relaxed' : null);
            fxChanged();
        }
    };

    /* apply before first paint */
    applyFx(savedFx());
    installChartPlugin();
    patchSmoothie();
    applyMode(savedMode());
    applyAccent(savedAccent());
    root.classList.add('unisense');
    /* no layout animation (dashboard grid etc.) until the page has settled */
    root.classList.add('us-loading');

    /* ----------------------------------------------------------- charts */
    function cssVar(name) {
        try {
            return window.getComputedStyle(document.body || root).getPropertyValue(name).trim();
        } catch (e) {
            return '';
        }
    }

    /*
     * Core dashboard widgets hard-code a few colours (gauge orange #D94F00,
     * ARC green #A8C49B and a light grey track #E5E5E5). Map exactly those
     * onto theme tokens, in place and reversibly, so gauges follow the accent
     * colour and look right in dark mode. Any other colour is left untouched.
     */
    var CHART_MAP = {
        '#D94F00': '--us-chart-1', '#A8C49B': '--us-chart-2', '#E5E5E5': '--us-chart-track',
        /* tableau Classic10 (traffic, interface statistics, firewall) */
        '#1F77B4': '--us-series-1', '#FF7F0E': '--us-series-2', '#2CA02C': '--us-series-3', '#D62728': '--us-series-4',
        '#9467BD': '--us-series-5', '#8C564B': '--us-series-6', '#E377C2': '--us-series-7', '#7F7F7F': '--us-series-8',
        '#BCBD22': '--us-series-9', '#17BECF': '--us-series-10',
        /* Bootstrap status colours (thermal sensors) */
        '#28A745': '--us-ok', '#FFC107': '--us-warn', '#DC3545': '--us-crit'
    };
    var paletteCache = {};
    var meters = [];          /* live usage meters on the dashboard */
    var probe = null;

    /* computed colours come back as rgb()/rgba() or, for color-mix(), color(srgb r g b [/ a]) */
    function normalizeColor(c) {
        if (typeof c !== 'string') {
            return null;
        }
        if (c.indexOf('rgb') === 0) {
            return c;
        }
        var m = c.match(/^color\(srgb\s+([\d.e-]+)\s+([\d.e-]+)\s+([\d.e-]+)(?:\s*\/\s*([\d.e-]+))?\)$/);
        if (!m) {
            return null;
        }
        var ch = function (v) {
            return Math.max(0, Math.min(255, Math.round(parseFloat(v) * 255)));
        };
        if (m[4] !== undefined && parseFloat(m[4]) < 1) {
            return 'rgba(' + ch(m[1]) + ', ' + ch(m[2]) + ', ' + ch(m[3]) + ', ' + parseFloat(m[4]) + ')';
        }
        return 'rgb(' + ch(m[1]) + ', ' + ch(m[2]) + ', ' + ch(m[3]) + ')';
    }

    function resolveToken(name) {
        if (paletteCache[name] !== undefined) {
            return paletteCache[name];
        }
        var out = null;
        try {
            if (document.body) {
                if (!probe || !probe.parentNode) {
                    probe = document.createElement('span');
                    probe.setAttribute('aria-hidden', 'true');
                    probe.style.cssText = 'position:absolute;width:0;height:0;overflow:hidden;visibility:hidden;';
                    document.body.appendChild(probe);
                }
                probe.style.color = '';
                probe.style.color = 'var(' + name + ')';
                out = normalizeColor(window.getComputedStyle(probe).color);
            }
        } catch (e) {
            out = null;
        }
        paletteCache[name] = out;
        return out;
    }

    function mapColor(c) {
        if (typeof c !== 'string' || c.charAt(0) !== '#' || (c.length !== 7 && c.length !== 9)) {
            return c;
        }
        var token = CHART_MAP[c.slice(0, 7).toUpperCase()];
        if (!token) {
            return c;
        }
        var rgb = resolveToken(token);
        if (!rgb) {
            return c;
        }
        if (c.length === 9) {
            var a = parseInt(c.slice(7), 16);
            var m = rgb.match(/[\d.]+/g);
            if (!isNaN(a) && m && m.length >= 3) {
                return 'rgba(' + m[0] + ', ' + m[1] + ', ' + m[2] + ', ' + (a / 255).toFixed(3) + ')';
            }
        }
        return rgb;
    }

    /* remembers what we replaced so a later mode change can map it again */
    function recolorSlot(holder, key, rec) {
        var cur = holder[key];
        var r = rec[key];
        var orig = (r && cur === r.out) ? r.orig : cur;
        var out = mapColor(orig);
        if (out !== orig) {
            holder[key] = out;
            rec[key] = { orig: orig, out: out };
        } else if (r) {
            delete rec[key];
        }
    }

    function recolorDataset(ds) {
        if (!ds || typeof ds !== 'object') {
            return;
        }
        if (!ds.__unisense) {
            Object.defineProperty(ds, '__unisense', { value: {}, enumerable: false });
        }
        var store = ds.__unisense;
        ['backgroundColor', 'hoverBackgroundColor', 'borderColor', 'hoverBorderColor'].forEach(function (prop) {
            var v = ds[prop];
            if (Array.isArray(v)) {
                var rec = store[prop] || (store[prop] = {});
                for (var i = 0; i < v.length; i++) {
                    recolorSlot(v, i, rec);
                }
            } else if (typeof v === 'string') {
                recolorSlot(ds, prop, store.scalar || (store.scalar = {}));
            }
        });
    }

    /*
     * A modern look for core's dashboard charts, applied to each chart's
     * config before its first render: slim rounded gauges, ring charts with
     * gaps and dot legends, thin smooth lines with a light fill, flat bars.
     */
    function styleChart(chart) {
        var cfg = chart.config;
        var o = cfg && cfg.options;
        var type = cfg && cfg.type;
        var sets = (cfg && cfg.data && cfg.data.datasets) || [];
        if (!o) {
            return;
        }
        if (type === 'doughnut' || type === 'pie') {
            var gauge = o.circumference === 180;
            o.cutout = gauge ? '80%' : '70%';
            var arc = { borderWidth: gauge ? 0 : 2, borderRadius: gauge ? 6 : 5, hoverOffset: gauge ? 3 : 6, spacing: 0 };
            o.elements = o.elements || {};
            o.elements.arc = Object.assign(o.elements.arc || {}, arc);
            sets.forEach(function (ds) {
                Object.assign(ds, arc);
            });
            if (gauge) {
                /* room for the rounded ends and the hover offset */
                o.layout = Object.assign(o.layout || {}, { padding: { left: 8, right: 8, top: 6, bottom: 0 } });
            }
            o.plugins = o.plugins || {};
            if (!gauge && o.plugins.legend) {
                o.plugins.legend.labels = Object.assign(o.plugins.legend.labels || {}, {
                    usePointStyle: true, pointStyle: 'circle', boxWidth: 8, boxHeight: 8, padding: 12
                });
            }
        } else if (type === 'line') {
            o.elements = o.elements || {};
            o.elements.line = Object.assign(o.elements.line || {}, { borderWidth: 1.75, tension: 0.35 });
            o.elements.point = Object.assign(o.elements.point || {}, { radius: 0, hoverRadius: 3, hitRadius: 8 });
            /* live traffic graph: it scrolls about 20px a second, so 20 frames a
               second still move it one pixel per frame, for two thirds the work */
            if (o.plugins && o.plugins.streaming && (o.plugins.streaming.frameRate || 30) > 20) {
                o.plugins.streaming.frameRate = 20;
            }
            var scales = o.scales || {};
            Object.keys(scales).forEach(function (k) {
                var sc = scales[k];
                sc.border = Object.assign(sc.border || {}, { display: false });
                sc.grid = Object.assign(sc.grid || {}, { drawTicks: false });
                sc.ticks = Object.assign(sc.ticks || {}, { padding: 8 });
            });
        } else if (type === 'bar') {
            sets.forEach(function (ds) {
                ds.borderWidth = 0;
            });
            /* Thermal Sensors: slimmer pills over a track, theme status colours */
            var track = sets[1] && Array.isArray(sets[1].backgroundColor) && String(sets[1].backgroundColor[0]).toUpperCase() === '#E5E5E5';
            if (o.indexAxis === 'y' && track) {
                [sets[0], sets[1]].forEach(function (ds) {
                    ds.barPercentage = 0.62;
                    ds.borderRadius = 999;
                    ds.borderSkipped = 'middle';    /* round the two outer ends of the stack */
                });
                Object.keys(o.scales || {}).forEach(function (k) {
                    o.scales[k].border = Object.assign(o.scales[k].border || {}, { display: false });
                    o.scales[k].grid = Object.assign(o.scales[k].grid || {}, { display: false, drawBorder: false });
                });
                var pick = sets[0].backgroundColor;
                if (typeof pick === 'function' && !pick.__us) {
                    var wrapped = function (ctx) {
                        var v = pick.call(this, ctx);
                        return Array.isArray(v) ? v.map(mapColor) : mapColor(v);
                    };
                    wrapped.__us = true;
                    sets[0].backgroundColor = wrapped;
                }
            }
        }
    }

    /* ring charts with long labels (Firewall rule names): legend under the
       chart, where each label has the full width, instead of cut off beside it */
    function legendBelow(chart) {
        var cfg = chart.config;
        var lg = cfg && cfg.options && cfg.options.plugins && cfg.options.plugins.legend;
        if (!lg || (cfg.type !== 'doughnut' && cfg.type !== 'pie') || cfg.options.circumference === 180) {
            return;
        }
        var labels = (chart.data && chart.data.labels) || [];
        var long = labels.some(function (l) {
            return String(l).length > 24;
        });
        var want = long ? 'bottom' : 'left';
        if (lg.position !== want && (lg.position === 'left' || lg.position === 'bottom')) {
            lg.position = want;
            lg.align = long ? 'start' : 'center';
        }
    }

    /* line charts: a light wash under the line instead of a 50% fill */
    function softenFill(ds) {
        var c = ds.backgroundColor;
        if (typeof c !== 'string') {
            return;
        }
        var m = c.match(/^rgba\(\s*([\d.]+),\s*([\d.]+),\s*([\d.]+),\s*([\d.]+)\s*\)$/);
        if (m && parseFloat(m[4]) > 0.2) {
            ds.backgroundColor = 'rgba(' + m[1] + ', ' + m[2] + ', ' + m[3] + ', 0.16)';
            if (ds.__unisense && ds.__unisense.scalar && ds.__unisense.scalar.backgroundColor) {
                ds.__unisense.scalar.backgroundColor.out = ds.backgroundColor;
            }
        }
    }

    function installChartPlugin() {
        var C = window.Chart;
        if (!C || typeof C.register !== 'function' || installChartPlugin.done) {
            return;
        }
        installChartPlugin.done = true;
        try {
            C.register({
                id: 'unisenseColors',
                beforeInit: function (chart) {
                    try {
                        styleChart(chart);
                    } catch (e) { /* cosmetic only */ }
                },
                beforeUpdate: function (chart) {
                    try {
                        var sets = (chart && chart.data && chart.data.datasets) || [];
                        var line = chart.config && chart.config.type === 'line';
                        legendBelow(chart);
                        for (var i = 0; i < sets.length; i++) {
                            recolorDataset(sets[i]);
                            if (line) {
                                softenFill(sets[i]);
                            }
                        }
                    } catch (e) { /* cosmetic only */ }
                }
            });
        } catch (e) { /* ignore */ }
    }

    function patchSmoothie() {
        var S = window.SmoothieChart;
        if (!S || !S.prototype || S.prototype.__unisense) {
            return;
        }
        var orig = S.prototype.addTimeSeries;
        if (typeof orig !== 'function') {
            return;
        }
        S.prototype.__unisense = true;
        /* the CPU graph scrolls 1px every 50ms: 30 frames a second look the
           same as 60 and leave half the main thread for menus and scrolling */
        var streamTo = S.prototype.streamTo;
        if (typeof streamTo === 'function') {
            S.prototype.streamTo = function () {
                try {
                    if (this.options && !this.options.limitFPS) {
                        this.options.limitFPS = 30;
                    }
                } catch (e) { /* ignore */ }
                return streamTo.apply(this, arguments);
            };
        }
        S.prototype.addTimeSeries = function (ts, opts) {
            try {
                /* the dashboard CPU widget: remember which series is which */
                var m = this.canvas && /^cpu-usage-(total|user|sys|intr)$/.exec(this.canvas.id || '');
                if (m && ts) {
                    ts.__usCpu = m[1];
                    cpuPanel(this.canvas);
                }
            } catch (e) { /* ignore */ }
            try {
                if (opts && typeof opts === 'object') {
                    ['strokeStyle', 'fillStyle'].forEach(function (k) {
                        if (typeof opts[k] === 'string') {
                            var mapped = mapColor(opts[k]);
                            if (mapped !== opts[k]) {
                                opts[k] = mapped;
                            }
                        }
                    });
                }
            } catch (e) { /* ignore */ }
            return orig.apply(this, arguments);
        };
    }

    /*
     * CPU widget: a header over core's live graph with the current load in
     * large type, user / system / interrupt, the CPU temperature and the
     * one-minute average. Fed by the widget's own stream (TimeSeries.append),
     * so nothing extra is polled except the temperature, every 15 s.
     */
    var cpu = null;

    function cpuPanel(canvas) {
        var box = canvas.closest('.cpu-canvas-container');
        if (!box || (cpu && cpu.el.isConnected)) {
            return;
        }
        var node = document.createElement('div');
        node.className = 'us-cpu';
        node.innerHTML = '<div class="us-cpu-now"><span class="us-cpu-val">&ndash;</span><small>%</small></div>' +
            '<div class="us-cpu-facts">' +
            '<span><b data-us-cpu="user">&ndash;</b>User</span>' +
            '<span><b data-us-cpu="sys">&ndash;</b>System</span>' +
            '<span><b data-us-cpu="intr">&ndash;</b>Interrupt</span>' +
            '<span><b data-us-cpu="avg">&ndash;</b>1 min avg</span>' +
            '<span class="us-cpu-temp" hidden><b data-us-cpu="temp">&ndash;</b>Temperature</span>' +
            '</div>';
        box.parentNode.insertBefore(node, box);
        cpu = { el: node, last: {}, hist: [], shown: 0, tempAt: 0 };
        patchTimeSeries();
        cpuTemp();
    }

    function patchTimeSeries() {
        var T = window.TimeSeries;
        if (!T || !T.prototype || T.prototype.__unisense) {
            return;
        }
        T.prototype.__unisense = true;
        var append = T.prototype.append;
        T.prototype.append = function (ts, value) {
            var r = append.apply(this, arguments);
            if (this.__usCpu && cpu) {
                try {
                    cpuFeed(this.__usCpu, +value);
                } catch (e) { /* cosmetic only */ }
            }
            return r;
        };
    }

    function cpuFeed(key, v) {
        if (!isFinite(v)) {
            return;
        }
        cpu.last[key] = v;
        if (key === 'total') {
            cpu.hist.push(v);
            if (cpu.hist.length > 60) {
                cpu.hist.shift();
            }
        }
        var now = Date.now();
        if (now - cpu.shown < 900 || key !== 'total') {
            return;
        }
        cpu.shown = now;
        var panel = cpu.el;
        var set = function (sel, txt) {
            var n = panel.querySelector(sel);
            if (n && n.textContent !== txt) {
                n.textContent = txt;
            }
        };
        set('.us-cpu-val', String(Math.round(cpu.last.total)));
        ['user', 'sys', 'intr'].forEach(function (k) {
            if (cpu.last[k] !== undefined) {
                set('[data-us-cpu="' + k + '"]', Math.round(cpu.last[k]) + '%');
            }
        });
        var avg = cpu.hist.reduce(function (a, b) { return a + b; }, 0) / cpu.hist.length;
        set('[data-us-cpu="avg"]', Math.round(avg) + '%');
        panel.classList.toggle('is-warn', cpu.last.total >= 70 && cpu.last.total < 90);
        panel.classList.toggle('is-crit', cpu.last.total >= 90);
        if (now - cpu.tempAt > 15000) {
            cpuTemp();
        }
    }

    function cpuTemp() {
        if (!cpu || document.hidden || !window.fetch) {
            return;
        }
        cpu.tempAt = Date.now();
        fetch('/api/diagnostics/system/system_temperature', { credentials: 'same-origin', headers: { Accept: 'application/json' } })
            .then(function (r) { return r.ok ? r.json() : null; })
            .then(function (list) {
                if (!Array.isArray(list) || !list.length || !cpu) {
                    return;
                }
                var cpus = list.filter(function (x) { return x && x.type === 'cpu'; });
                var use = (cpus.length ? cpus : list).map(function (x) { return parseFloat(x.temperature); })
                    .filter(function (t) { return isFinite(t) && t > 0; });
                if (!use.length) {
                    return;
                }
                var avg = use.reduce(function (a, b) { return a + b; }, 0) / use.length;
                var max = Math.max.apply(null, use);
                var wrap = cpu.el.querySelector('.us-cpu-temp');
                wrap.hidden = false;
                wrap.querySelector('b').textContent = Math.round(avg) + '°C';
                wrap.title = 'Average ' + avg.toFixed(1) + '°C, hottest core ' + max.toFixed(1) + '°C';
                wrap.classList.toggle('is-warn', max >= 70 && max < 80);
                wrap.classList.toggle('is-crit', max >= 80);
            })
            .catch(function () { /* no sensors or no privilege: stays hidden */ });
    }

    function refreshCharts() {
        var C = window.Chart;
        if (!C || !C.defaults) {
            return;
        }
        try {
            var font = cssVar('--chart-js-font-color');
            var border = cssVar('--chart-js-border-color');
            var bg = cssVar('--chart-js-background-color');
            if (font) {
                C.defaults.color = font;
            }
            if (border) {
                C.defaults.borderColor = border;
            }
            if (bg) {
                C.defaults.backgroundColor = bg;
            }
            /* doughnut/gauge segment separators: card colour instead of white */
            var surface = resolveToken('--us-surface');
            if (surface && C.defaults.elements && C.defaults.elements.arc) {
                C.defaults.elements.arc.borderColor = surface;
            }
            meters.forEach(function (m) {
                m.draw(0);
            });
            var instances = C.instances || {};
            Object.keys(instances).forEach(function (k) {
                var chart = instances[k];
                if (chart && typeof chart.update === 'function') {
                    chart.update('none');
                }
            });
        } catch (e) {
            /* never let cosmetics break a page */
        }
    }

    /* --------------------------------------------------- live usage meters */
    /*
     * Core's Memory, Disk, Firewall States, Swap and MBUF widgets draw a half
     * doughnut gauge. UniSense shows them like the CPU widget instead: the
     * value in large type, a live area graph of the last minutes (auto-scaled,
     * so small changes are visible, with a hover read-out), a slim capacity
     * bar and a legend. The gauge chart keeps running, hidden, because widget
     * code reads from it; the meter is fed from the same updateChart() call.
     * History survives a page reload (sessionStorage).
     */
    var METER_TICK = { Memory: 5, FirewallStates: 10, Mbuf: 15, Swap: 15, Disk: 60 };
    var METER_POINTS = 90;

    function patchGauges() {
        if (typeof BaseGaugeWidget === 'undefined' || BaseGaugeWidget.prototype.__us) {
            return;
        }
        var P = BaseGaugeWidget.prototype;
        P.__us = true;
        var create = P.createGaugeChart;
        var update = P.updateChart;
        P.createGaugeChart = function (options) {
            create.call(this, options);
            try {
                mountMeter(this, options || {});
            } catch (e) { /* the gauge still works */ }
        };
        P.updateChart = function (data) {
            update.call(this, data);
            try {
                if (this.__usMeter) {
                    this.__usMeter.push(data);
                }
            } catch (e) { /* cosmetic only */ }
        };
    }

    function mountMeter(w, opts) {
        var canvas = document.getElementById(w.id + '-chart');
        var box = canvas && canvas.closest('.canvas-container');
        if (!box || box.style.display === 'none') {
            return;
        }
        var name = w.constructor && w.constructor.name;
        if (METER_TICK[name] && w.tickTimeout > METER_TICK[name]) {
            w.tickTimeout = METER_TICK[name];
        }
        box.classList.add('us-gauge-src');
        var node = document.createElement('div');
        node.className = 'us-meter';
        node.innerHTML =
            '<div class="us-meter-head"><span class="us-meter-value">&mdash;</span><span class="us-meter-sub"></span></div>' +
            '<div class="us-meter-graph"><canvas></canvas><span class="us-meter-hi"></span><span class="us-meter-lo"></span>' +
            '<span class="us-meter-tip" hidden></span></div>' +
            '<div class="us-meter-bar"></div><div class="us-meter-legend"></div>';
        box.parentNode.insertBefore(node, box.nextSibling);
        w.__usMeter = new Meter(w, opts, node);
        meters.push(w.__usMeter);
    }

    function Meter(w, opts, node) {
        var self = this;
        this.w = w;
        this.opts = opts;
        this.el = node;
        this.value = node.querySelector('.us-meter-value');
        this.sub = node.querySelector('.us-meter-sub');
        this.graph = node.querySelector('.us-meter-graph');
        this.canvas = node.querySelector('canvas');
        this.hiEl = node.querySelector('.us-meter-hi');
        this.loEl = node.querySelector('.us-meter-lo');
        this.tip = node.querySelector('.us-meter-tip');
        this.bar = node.querySelector('.us-meter-bar');
        this.legend = node.querySelector('.us-meter-legend');
        this.key = 'unisense.meter.' + w.id;
        this.hist = [];
        this.hover = -1;
        try {
            var saved = JSON.parse(window.sessionStorage.getItem(this.key) || '[]');
            /* forget history older than the graph spans */
            var since = Date.now() - METER_POINTS * (w.tickTimeout || 10) * 1000;
            this.hist = Array.isArray(saved) ? saved.filter(function (h) { return h && h.t > since; }) : [];
        } catch (e) { /* no storage */ }
        if (typeof ResizeObserver === 'function') {
            new ResizeObserver(function () {
                self.draw(0);
            }).observe(this.graph);
        }
        this.graph.addEventListener('mousemove', function (e) {
            self.hoverAt(e.clientX);
        });
        this.graph.addEventListener('mouseleave', function () {
            self.hover = -1;
            self.tip.hidden = true;
            self.draw(0);
        });
    }

    Meter.prototype.push = function (data) {
        var sum = 0;
        var i;
        for (i = 0; i < data.length; i++) {
            sum += +data[i] || 0;
        }
        if (!(sum > 0)) {
            return;
        }
        var vals = [];
        for (i = 0; i < data.length - 1; i++) {
            vals.push(Math.round((+data[i] || 0) / sum * 10000) / 100);
        }
        var ds = this.w.chart && this.w.chart.config.data.datasets[0];
        if (ds && ds.pct && isFinite(+ds.pct[0])) {
            vals[0] = +ds.pct[0];
        }
        var primary = this.opts.primaryText ? this.opts.primaryText(data, this.w.chart) :
            (data[0] / sum * 100).toFixed(2) + '%';
        var secondary = this.opts.secondaryText ? this.opts.secondaryText(data, this.w.chart) : '';
        var m = String(primary).match(/^\s*([\d.,]+)\s*%\s*$/);
        this.value.innerHTML = m ? escapeHtml(m[1]) + '<small>%</small>' : escapeHtml(String(primary));
        this.sub.textContent = secondary ? String(secondary).replace(/^\((.*)\)$/, '$1') : '';

        /* capacity bar + legend (all but the last value, which is "free") */
        var labels = this.opts.labels || [];
        var bar = '';
        var leg = '';
        for (i = 0; i < vals.length; i++) {
            bar += '<i class="us-s' + i + '" style="width:' + Math.max(0, Math.min(100, vals[i])) + '%"></i>';
            leg += '<span><b class="us-s' + i + '"></b>' + escapeHtml(labels[i] || '') + ' <em>' + vals[i].toFixed(vals[i] < 10 ? 2 : 1) + '%</em></span>';
        }
        if (labels[vals.length]) {
            var free = Math.max(0, 100 - vals.reduce(function (a, b) { return a + b; }, 0));
            leg += '<span><b class="us-free"></b>' + escapeHtml(labels[vals.length]) + ' <em>' + free.toFixed(free < 10 ? 2 : 1) + '%</em></span>';
        }
        this.bar.innerHTML = bar;
        if (this.legend.__last !== leg) {
            this.legend.__last = leg;
            this.legend.innerHTML = leg;
        }

        var last = this.hist[this.hist.length - 1];
        /* the hidden gauge may be redrawn with the same sample: ignore repeats within a second */
        if (last && Date.now() - last.t < 1000) {
            last.v = vals;
        } else {
            this.hist.push({ t: Date.now(), v: vals });
            if (this.hist.length > METER_POINTS) {
                this.hist.splice(0, this.hist.length - METER_POINTS);
            }
            this.slide();
        }
        try {
            window.sessionStorage.setItem(this.key, JSON.stringify(this.hist));
        } catch (e) { /* storage full or blocked */ }
        this.draw(0);
    };

    /*
     * Continuous scroll, like the CPU graph: the canvas is drawn one step
     * wider than the graph with the newest sample in that hidden step, then
     * moved left by one step over one refresh interval (a linear, composited
     * transform). When the next sample arrives the picture is redrawn one
     * step on and the move starts again, so the motion never stops or jumps.
     */
    Meter.prototype.slide = function () {
        var c = this.canvas;
        if (this.anim) {
            this.anim.cancel();
            this.anim = null;
        }
        var g = this.geometry();
        if (reducedMotion() || typeof c.animate !== 'function' || this.hist.length < 2) {
            c.style.transform = 'translate3d(' + (-g.stepX).toFixed(2) + 'px,0,0)';
            return;
        }
        c.style.transform = '';
        var ms = Math.max(1000, (this.w.tickTimeout || 5) * 1000);
        this.anim = c.animate([{ transform: 'translate3d(0,0,0)' }, { transform: 'translate3d(' + (-g.stepX).toFixed(2) + 'px,0,0)' }],
            { duration: ms, easing: 'linear', fill: 'forwards' });
    };

    /* how far the canvas has moved left right now */
    Meter.prototype.shift = function () {
        var a = this.anim;
        if (!a || !a.effect) {
            return this.geometry().stepX;
        }
        var t = a.effect.getComputedTiming();
        return (t.progress === null ? 1 : t.progress) * this.geometry().stepX;
    };

    /* the vertical range moves only when it has to, so the graph does not jump */
    Meter.prototype.range = function () {
        var lo = 100, hi = 0;
        this.hist.forEach(function (h) {
            var top = 0;
            h.v.forEach(function (v) {
                top += v;
            });
            lo = Math.min(lo, h.v[0]);
            hi = Math.max(hi, top);
        });
        if (lo > hi) {
            return [0, 100];
        }
        var pad = Math.max(1, (hi - lo) * 0.35);
        var a = Math.max(0, lo - pad), b = Math.min(100, hi + pad);
        if (b - a < 4) {
            var mid = (a + b) / 2;
            a = Math.max(0, mid - 2);
            b = Math.min(100, a + 4);
            a = Math.max(0, b - 4);
        }
        var nice = b - a > 20 ? 5 : 1;
        var want = [Math.floor(a / nice) * nice, Math.ceil(b / nice) * nice];
        var cur = this.rng;
        if (cur && lo >= cur[0] && hi <= cur[1] && (cur[1] - cur[0]) <= (want[1] - want[0]) * 2.5) {
            return cur;
        }
        this.rng = want;
        return want;
    };

    Meter.prototype.geometry = function () {
        var w = this.graph.clientWidth, h = this.graph.clientHeight;
        var n = this.hist.length;
        /* fixed spacing: the graph fills up from the right, like the CPU graph */
        var stepX = w / (METER_POINTS - 1);
        var W = w + stepX;
        return { w: w, W: W, h: h, n: n, stepX: stepX, x: function (i) { return W - (n - 1 - i) * stepX; } };
    };

    Meter.prototype.draw = function () {
        var c = this.canvas;
        var g = this.geometry();
        if (!g.w || !g.h) {
            return;
        }
        var dpr = Math.min(window.devicePixelRatio || 1, 2);
        if (c.width !== Math.round(g.W * dpr) || c.height !== Math.round(g.h * dpr)) {
            c.width = Math.round(g.W * dpr);
            c.height = Math.round(g.h * dpr);
            c.style.width = g.W.toFixed(2) + 'px';
            c.style.height = g.h + 'px';
        }
        var ctx = c.getContext('2d');
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        ctx.clearRect(0, 0, g.W, g.h);
        var r = this.range();
        this.hiEl.textContent = r[1] + '%';
        this.loEl.textContent = r[0] + '%';
        var top = 6, bottom = g.h - 2;
        var y = function (v) {
            return bottom - (v - r[0]) / (r[1] - r[0]) * (bottom - top);
        };
        /* grid */
        ctx.strokeStyle = cssVar('--us-line') || 'rgba(128,128,128,.2)';
        ctx.lineWidth = 1;
        ctx.setLineDash([3, 4]);
        ctx.beginPath();
        for (var gl = 0; gl <= 3; gl++) {
            var gy = Math.round(top + (bottom - top) * gl / 3) + 0.5;
            ctx.moveTo(0, gy);
            ctx.lineTo(g.W, gy);
        }
        ctx.stroke();
        ctx.setLineDash([]);
        if (g.n < 1) {
            return;
        }
        var hist = this.hist;
        var colors = [resolveToken('--us-chart-1') || '#006fff', resolveToken('--us-chart-2') || '#38cc65'];
        var series = hist[g.n - 1].v.length;
        ctx.save();
        /* stacked areas, top series first so the lower one is drawn over it */
        for (var s = Math.min(series, 2) - 1; s >= 0; s--) {
            var pts = [];
            for (var i = 0; i < g.n; i++) {
                pts.push([g.x(i), y(stackTop(hist[i], s))]);
            }
            if (pts.length === 1) {
                pts.unshift([pts[0][0] - g.stepX, pts[0][1]]);
            }
            ctx.beginPath();
            ctx.moveTo(pts[0][0], pts[0][1]);
            for (var j = 1; j < pts.length; j++) {
                /* smooth: quadratic segments through the midpoints */
                var mx = (pts[j - 1][0] + pts[j][0]) / 2, my = (pts[j - 1][1] + pts[j][1]) / 2;
                ctx.quadraticCurveTo(pts[j - 1][0], pts[j - 1][1], mx, my);
            }
            ctx.lineTo(pts[pts.length - 1][0], pts[pts.length - 1][1]);
            ctx.strokeStyle = colors[s];
            ctx.lineWidth = s === 0 ? 2 : 1.25;
            ctx.lineJoin = 'round';
            ctx.stroke();
            ctx.lineTo(pts[pts.length - 1][0], bottom + 2);
            ctx.lineTo(pts[0][0], bottom + 2);
            ctx.closePath();
            var grad = ctx.createLinearGradient(0, top, 0, bottom);
            grad.addColorStop(0, withAlpha(colors[s], s === 0 ? 0.32 : 0.22));
            grad.addColorStop(1, withAlpha(colors[s], 0.02));
            ctx.fillStyle = grad;
            ctx.fill();
        }
        /* the latest value */
        var lx = g.x(g.n - 1), ly = y(hist[g.n - 1].v[0]);
        ctx.fillStyle = withAlpha(colors[0], 0.22);
        ctx.beginPath();
        ctx.arc(lx - 1, ly, 6, 0, 6.2832);
        ctx.fill();
        ctx.fillStyle = colors[0];
        ctx.beginPath();
        ctx.arc(lx - 1, ly, 3, 0, 6.2832);
        ctx.fill();
        /* hover guide */
        if (this.hover >= 0 && this.hover < g.n) {
            var hx = Math.round(g.x(this.hover)) + 0.5;
            ctx.strokeStyle = withAlpha(colors[0], 0.5);
            ctx.beginPath();
            ctx.moveTo(hx, top);
            ctx.lineTo(hx, bottom);
            ctx.stroke();
            ctx.fillStyle = colors[0];
            ctx.beginPath();
            ctx.arc(hx, y(hist[this.hover].v[0]), 3, 0, 6.2832);
            ctx.fill();
        }
        ctx.restore();
    };

    Meter.prototype.hoverAt = function (clientX) {
        var g = this.geometry();
        if (!g.n) {
            return;
        }
        var rect = this.graph.getBoundingClientRect();
        var shift = this.shift();
        var i = Math.round(g.n - 1 - (g.W - (clientX - rect.left + shift)) / g.stepX);
        if (i < 0 || i >= g.n) {
            this.hover = -1;
            this.tip.hidden = true;
            this.draw(0);
            return;
        }
        this.hover = i;
        var h = this.hist[i];
        var labels = this.opts.labels || [];
        var d = new Date(h.t);
        var pad = function (v) { return (v < 10 ? '0' : '') + v; };
        this.tip.innerHTML = '<b>' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds()) + '</b>' +
            h.v.map(function (v, k) {
                return '<span><i class="us-s' + k + '"></i>' + escapeHtml(labels[k] || '') + ' ' + v.toFixed(2) + '%</span>';
            }).join('');
        this.tip.hidden = false;
        var x = g.x(i) - shift;
        this.tip.style.left = Math.max(4, Math.min(g.w - this.tip.offsetWidth - 4, x - this.tip.offsetWidth / 2)) + 'px';
        this.draw(0);
    };

    function stackTop(h, s) {
        var t = 0;
        for (var k = 0; k <= s; k++) {
            t += h.v[k] || 0;
        }
        return t;
    }

    function withAlpha(color, a) {
        var m = String(color).match(/^rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)/);
        if (m) {
            return 'rgba(' + m[1] + ',' + m[2] + ',' + m[3] + ',' + a + ')';
        }
        var hx = String(color).match(/^#([0-9a-f]{6})$/i);
        if (hx) {
            var n = parseInt(hx[1], 16);
            return 'rgba(' + (n >> 16) + ',' + ((n >> 8) & 255) + ',' + (n & 255) + ',' + a + ')';
        }
        return color;
    }

    /* OPNsense's API writes & < > as &amp; &lt; &gt; in every answer: read them back once, here */
    function plain(v) {
        if (typeof v === 'string') {
            return v.indexOf('&') === -1 ? v : v.replace(/&(amp|lt|gt);/g, function (m, e) { return { amp: '&', lt: '<', gt: '>' }[e]; });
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

    function escapeHtml(v) {
        return String(v).replace(/[&<>"']/g, function (ch) {
            return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch];
        });
    }

    function reducedMotion() {
        if (savedFx() !== 'full') {
            return true;
        }
        try {
            return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
        } catch (e) {
            return false;
        }
    }

    /* inside a colour switch: recolour synchronously so the new snapshot is right */
    /* the sidebar is light in light mode: the logo with dark lettering there
       (the sign-in page keeps its dark panel and the white logo) */
    function syncLogo() {
        if (!document.body || document.body.classList.contains('page-login')) {
            return;
        }
        var light = effectiveMode() === 'light';
        document.querySelectorAll('img.brand-logo').forEach(function (img) {
            var src = img.getAttribute('src') || '';
            if (!/\/themes\/unisense\/build\/images\/default-logo(-light)?\.svg/.test(src)) {
                return;
            }
            var want = src.replace(/default-logo(-light)?\.svg/, light ? 'default-logo-light.svg' : 'default-logo.svg');
            if (want !== src) {
                img.setAttribute('src', want);
            }
        });
    }

    function modeChangedNow() {
        syncLogo();
        paletteCache = {};
        refreshCharts();
        updateMenuState();
    }

    function modeChanged() {
        syncLogo();
        paletteCache = {};
        /* wait one frame so the new custom properties are computed */
        var raf = window.requestAnimationFrame || function (fn) { return setTimeout(fn, 16); };
        raf(function () {
            refreshCharts();
            updateMenuState();
        });
    }

    /*
     * Switching colours restyles every element. Rather than hundreds of
     * per-element colour transitions (janky on big pages) the change is
     * applied in one frame with transitions switched off. (A View Transitions
     * cross-fade was measured too: its snapshots cost more frames than the
     * single restyle itself.)
     */
    function switchSmoothly(change) {
        root.classList.add('us-switching');
        change();
        var raf = window.requestAnimationFrame || function (fn) { return setTimeout(fn, 16); };
        raf(function () {
            raf(function () {
                root.classList.remove('us-switching');
            });
        });
    }

    function setMode(m) {
        write(MODE_KEY, m === 'auto' ? null : m);
        switchSmoothly(function () {
            applyMode(m);
            modeChangedNow();
        });
    }

    function setAccent(a) {
        write(ACCENT_KEY, a === DEFAULT_ACCENT ? null : a);
        switchSmoothly(function () {
            applyAccent(a);
            modeChangedNow();
        });
    }

    /* system theme changes while in auto mode */
    try {
        var mq = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)');
        if (mq) {
            var onSystemChange = function () {
                if (savedMode() === 'auto') {
                    modeChanged();
                }
            };
            if (mq.addEventListener) {
                mq.addEventListener('change', onSystemChange);
            } else if (mq.addListener) {
                mq.addListener(onSystemChange);
            }
        }
    } catch (e) { /* ignore */ }

    /* keep other open tabs in sync */
    window.addEventListener('storage', function (e) {
        if (e.key === MODE_KEY) {
            applyMode(savedMode());
            modeChanged();
        } else if (e.key === ACCENT_KEY) {
            applyAccent(savedAccent());
            modeChanged();
        } else if (e.key === FX_KEY || e.key === PACE_KEY) {
            fxChanged();
        }
    });

    /* -------------------------------------------------- appearance menu */
    var ICONS = {
        auto: '<svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="7" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M10 3a7 7 0 0 1 0 14z" fill="currentColor"/></svg>',
        light: '<svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="3.6" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M10 1.8v2.2M10 16v2.2M1.8 10H4M16 10h2.2M4.2 4.2l1.6 1.6M14.2 14.2l1.6 1.6M4.2 15.8l1.6-1.6M14.2 5.8l1.6-1.6" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>',
        dark: '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M16.5 12.4A7 7 0 0 1 7.6 3.5a7 7 0 1 0 8.9 8.9z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/></svg>'
    };
    var LABELS = { auto: 'System', light: 'Light', dark: 'Dark' };

    var menuButton = null;
    var menuPanel = null;

    function el(tag, attrs, html) {
        var e = document.createElement(tag);
        Object.keys(attrs || {}).forEach(function (k) {
            e.setAttribute(k, attrs[k]);
        });
        if (html !== undefined) {
            e.innerHTML = html;
        }
        return e;
    }

    function updateMenuState() {
        if (!menuButton) {
            return;
        }
        var m = savedMode();
        menuButton.innerHTML = ICONS[effectiveMode()] || ICONS.light;
        menuButton.setAttribute('title', 'Appearance: ' + LABELS[m]);
        menuButton.setAttribute('aria-label', 'Appearance: ' + LABELS[m]);
        if (menuPanel) {
            var items = menuPanel.querySelectorAll('[data-us-mode]');
            for (var i = 0; i < items.length; i++) {
                var on = items[i].getAttribute('data-us-mode') === m;
                items[i].setAttribute('aria-checked', on ? 'true' : 'false');
                items[i].classList.toggle('is-active', on);
            }
            var mx = menuPanel.querySelector('[data-us-menu]');
            if (mx) {
                mx.setAttribute('aria-checked', menuExpanded() ? 'true' : 'false');
                mx.classList.toggle('is-active', menuExpanded());
            }
            menuPanel.querySelectorAll('[data-us-fx-set]').forEach(function (b) {
                var is = b.getAttribute('data-us-fx-set') === savedFx();
                b.setAttribute('aria-checked', is ? 'true' : 'false');
                b.classList.toggle('is-active', is);
            });
            var pace = menuPanel.querySelector('[data-us-pace]');
            if (pace) {
                pace.setAttribute('aria-checked', Fx.relaxed() ? 'true' : 'false');
                pace.classList.toggle('is-active', Fx.relaxed());
            }
            var acc = savedAccent();
            var sw = menuPanel.querySelectorAll('[data-us-accent]');
            for (var j = 0; j < sw.length; j++) {
                var hit = sw[j].getAttribute('data-us-accent') === acc;
                sw[j].setAttribute('aria-checked', hit ? 'true' : 'false');
                sw[j].classList.toggle('is-active', hit);
            }
        }
    }

    function closeMenu() {
        if (menuPanel && !menuPanel.hidden) {
            menuPanel.hidden = true;
            menuButton.setAttribute('aria-expanded', 'false');
        }
    }

    function openMenu() {
        if (!menuPanel) {
            return;
        }
        menuPanel.hidden = false;
        menuButton.setAttribute('aria-expanded', 'true');
        var first = menuPanel.querySelector('.is-active') || menuPanel.querySelector('button');
        if (first) {
            first.focus();
        }
    }

    function buildMenu() {
        var wrap = el('div', { 'class': 'us-appearance' });
        menuButton = el('button', {
            'type': 'button',
            'class': 'us-appearance-btn',
            'aria-haspopup': 'true',
            'aria-expanded': 'false'
        });
        menuPanel = el('div', { 'class': 'us-appearance-menu', 'role': 'menu' });
        menuPanel.hidden = true;

        var html = '<div class="us-appearance-title">Appearance</div><div class="us-appearance-modes">';
        MODES.forEach(function (m) {
            html += '<button type="button" role="menuitemradio" data-us-mode="' + m + '">' +
                ICONS[m] + '<span>' + LABELS[m] + '</span></button>';
        });
        html += '</div><div class="us-appearance-title">Accent</div><div class="us-appearance-accents">';
        ACCENTS.forEach(function (a) {
            html += '<button type="button" role="menuitemradio" data-us-accent="' + a.value + '" title="' + a.name +
                '" aria-label="' + a.name + '" style="--us-swatch:' + a.value + '"></button>';
        });
        html += '</div><div class="us-appearance-title">Effects</div><div class="us-appearance-modes is-text">' +
            [['full', 'Full', 'Everything moves'], ['light', 'Light', 'Nothing that moves all the time: for a slower computer'],
                ['off', 'Off', 'Nothing moves']].map(function (x) {
                return '<button type="button" role="menuitemradio" data-us-fx-set="' + x[0] + '" title="' + x[2] + '"><span>' + x[1] + '</span></button>';
            }).join('') + '</div>' +
            '<button type="button" class="us-appearance-switch" role="menuitemcheckbox" data-us-pace' +
            ' title="Live speeds and graphs ask the firewall a third as often: for a small firewall or a slow connection">' +
            '<span>Fewer live updates</span><i class="us-sw" aria-hidden="true"></i></button>' +
            '<div class="us-appearance-title us-appearance-gap">Menu</div>' +
            '<button type="button" class="us-appearance-switch" role="menuitemcheckbox" data-us-menu="expanded">' +
            '<span>Keep all sections open</span><i class="us-sw" aria-hidden="true"></i></button>' +
            '<div class="us-update" data-us-update hidden></div>';
        menuPanel.innerHTML = html;

        wrap.appendChild(menuButton);
        wrap.appendChild(menuPanel);

        menuButton.addEventListener('click', function (e) {
            e.preventDefault();
            e.stopPropagation();
            if (menuPanel.hidden) {
                openMenu();
            } else {
                closeMenu();
            }
        });
        menuPanel.addEventListener('click', function (e) {
            e.stopPropagation();
            var t = e.target.closest ? e.target.closest('button') : null;
            if (!t) {
                return;
            }
            if (t.hasAttribute('data-us-mode')) {
                setMode(t.getAttribute('data-us-mode'));
            } else if (t.hasAttribute('data-us-accent')) {
                setAccent(t.getAttribute('data-us-accent'));
            } else if (t.hasAttribute('data-us-fx-set')) {
                Fx.set(t.getAttribute('data-us-fx-set'));
            } else if (t.hasAttribute('data-us-pace')) {
                Fx.setRelaxed(!Fx.relaxed());
            } else if (t.hasAttribute('data-us-menu')) {
                setMenuExpanded(!menuExpanded());
            } else if (t.hasAttribute('data-us-update-go')) {
                window.UniSense.update.press(t);
            } else if (t.hasAttribute('data-us-update-reload')) {
                window.location.reload();
            } else if (t.hasAttribute('data-us-update-auto')) {
                window.UniSense.update.setAuto(t.getAttribute('aria-checked') !== 'true');
            } else if (t.hasAttribute('data-us-update-check')) {
                window.UniSense.update.check();
            }
        });
        document.addEventListener('click', closeMenu);
        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape' || e.keyCode === 27) {
                if (menuPanel && !menuPanel.hidden) {
                    closeMenu();
                    menuButton.focus();
                }
            }
        });
        return wrap;
    }

    /*
     * Regular pages: the control sits in the top bar's right-hand tools on
     * wide screens and next to the menu toggler on phones (core hides the
     * right-hand tools below 768px). Login page: floating in the corner.
     */
    var menuWrap = null;
    var menuItem = null;

    function placeMenu() {
        var header = document.querySelector('.page-head .navbar-header');
        var narrow = false;
        try {
            narrow = window.matchMedia('(max-width: 767px)').matches;
        } catch (e) {
            narrow = window.innerWidth < 768;
        }
        if (narrow && header) {
            var toggler = header.querySelector('.navbar-toggle');
            if (menuWrap.parentNode !== header) {
                header.insertBefore(menuWrap, toggler || null);
            }
        } else if (menuItem && menuWrap.parentNode !== menuItem) {
            menuItem.appendChild(menuWrap);
        }
    }

    function mountMenu() {
        if (document.querySelector('.us-appearance')) {
            return;
        }
        var navRight = document.querySelector('.page-head .navbar-right');
        if (navRight) {
            menuWrap = buildMenu();
            menuItem = el('li', { 'class': 'us-appearance-item' });
            navRight.insertBefore(menuItem, navRight.firstChild);
            placeMenu();
            try {
                var narrowMq = window.matchMedia('(max-width: 767px)');
                var onChange = function () {
                    closeMenu();
                    placeMenu();
                };
                if (narrowMq.addEventListener) {
                    narrowMq.addEventListener('change', onChange);
                } else if (narrowMq.addListener) {
                    narrowMq.addListener(onChange);
                }
            } catch (e) { /* ignore */ }
        } else if (document.body && document.body.classList.contains('page-login')) {
            menuWrap = buildMenu();
            menuWrap.classList.add('us-appearance-floating');
            document.body.appendChild(menuWrap);
        } else {
            return;
        }
        updateMenuState();
    }

    /* ------------------------------------------------ UniSense updates */
    /*
     * Is a newer UniSense out? Asks /api/unisense/update/status (the box checks
     * GitHub once a day) and remembers the answer for this browser tab for a
     * while. When there is one, the appearance button gets a dot and its menu an
     * "Update to X" button; the UniSense Dashboard card shows the same. One
     * click asks to confirm, a second starts the release's own installer on the
     * box; the progress comes from the same status call.
     */
    var Updater = (function () {
        var KEY = 'unisense-update';
        var state = null;
        var subs = [];
        var timer = null;
        var target = '';
        var started = 0;
        var armed = null;

        function esc(s) {
            return String(s === undefined || s === null ? '' : s).replace(/[&<>"']/g, function (c) {
                return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
            });
        }

        function ajax(type, url, data) {
            return new Promise(function (resolve, reject) {
                if (!window.jQuery) {
                    reject(new Error('no jQuery'));
                    return;
                }
                window.jQuery.ajax({ url: url, type: type, data: data, dataType: 'json', timeout: 40000 })
                    .done(function (d) { resolve(plain(d)); }).fail(function (x) { reject(new Error((x && x.status) || 'failed')); });
            });
        }

        function emit() {
            subs.forEach(function (fn) {
                try {
                    fn(state, view());
                } catch (e) { /* a listener's problem */ }
            });
            paintMenu();
        }

        /* the installer writes for a terminal: "==> Installing", " ✓ done"; here only the words */
        function words(line) {
            return String(line).replace(/\x1b\[[0-9;]*m/g, '').replace(/^\s*(==>|✓|!|error:)\s*/, '');
        }

        /* what to show: idle, available, confirm, running, done, failed */
        function view() {
            var s = state || {};
            var last = s.last || {};
            if (s.running || (target && timer)) {
                var log = s.log || [];
                return { mode: 'running', version: target || last.version, text: log.length ? words(log[log.length - 1]) : 'Starting…' };
            }
            if (last.version && last.done && last.version === target) {
                return last.ok ? { mode: 'done', version: last.version } : { mode: 'failed', version: last.version, text: words(last.error || 'Update failed') };
            }
            if (s.available) {
                return { mode: armed ? 'confirm' : 'available', version: s.latest, url: s.url };
            }
            return { mode: 'idle', version: s.current, error: s.error };
        }

        function remember() {
            try {
                sessionStorage.setItem(KEY, JSON.stringify({ t: Date.now(), s: state }));
            } catch (e) { /* private mode */ }
        }

        function load(force) {
            if (!force) {
                try {
                    var c = JSON.parse(sessionStorage.getItem(KEY) || 'null');
                    /* a copy from before an update (another version installed since) is stale */
                    if (c && c.s && Date.now() - c.t < 30 * 60 * 1000 && !c.s.running && c.s.current === VERSION) {
                        state = c.s;
                        emit();
                        return Promise.resolve(state);
                    }
                } catch (e) { /* ignore */ }
            }
            return ajax('GET', '/api/unisense/update/status').then(function (d) {
                if (d && d.ok) {
                    state = d;
                    remember();
                    emit();
                }
                return state;
            }).catch(function () {
                return state;
            });
        }

        function poll() {
            clearTimeout(timer);
            timer = setTimeout(function () {
                ajax('GET', '/api/unisense/update/status').then(function (d) {
                    if (d && d.ok) {
                        state = d;
                    }
                    var last = (state && state.last) || {};
                    if (state && !state.running && last.version === target && last.done) {
                        timer = null;
                        try {
                            sessionStorage.removeItem(KEY);
                        } catch (e) { /* ignore */ }
                        emit();
                        return;
                    }
                    emit();
                    poll();
                }).catch(function () {
                    /* the installer is swapping files: keep asking, for a while */
                    if (Date.now() - started < 10 * 60 * 1000) {
                        poll();
                    } else {
                        timer = null;
                        emit();
                    }
                });
            }, 2000);
        }

        function run(version) {
            target = version;
            started = Date.now();
            armed = null;
            timer = timer || 1;
            emit();
            return ajax('POST', '/api/unisense/update/run', { version: version }).then(function (d) {
                if (!d || !d.ok) {
                    timer = null;
                    state = state || {};
                    state.last = { version: version, done: 1, ok: false, error: (d && d.error) || 'could not start the update' };
                    emit();
                    return d;
                }
                poll();
                return d;
            }).catch(function (e) {
                timer = null;
                state = state || {};
                state.last = { version: version, done: 1, ok: false, error: 'could not start the update (' + e.message + ')' };
                emit();
            });
        }

        /* first click arms, the second (within 5 s) starts */
        function press(btn) {
            var v = view();
            if (v.mode === 'available') {
                armed = setTimeout(function () {
                    armed = null;
                    emit();
                }, 5000);
                emit();
            } else if (v.mode === 'confirm') {
                clearTimeout(armed);
                run(v.version);
            }
            if (btn && btn.blur) {
                btn.blur();
            }
        }

        /* ask GitHub now, whatever the last check said (the Check now buttons) */
        var checking = false;
        function check() {
            if (checking) {
                return Promise.resolve(state);
            }
            checking = true;
            emit();
            return ajax('POST', '/api/unisense/update/check').then(function (d) {
                checking = false;
                if (d && d.ok) {
                    state = d;
                    remember();
                }
                emit();
                return state;
            }).catch(function () {
                checking = false;
                emit();
                return state;
            });
        }

        /* "checked 3 h ago" */
        function checkedAgo() {
            var c = state && state.checked;
            if (!c) {
                return 'not checked yet';
            }
            var m = Math.max(0, Math.round((Date.now() / 1000 - c) / 60));
            return 'checked ' + (m < 1 ? 'just now' : m < 60 ? m + ' min ago' : m < 2880 ? Math.round(m / 60) + ' h ago' :
                Math.round(m / 1440) + ' days ago');
        }

        function setAuto(on) {
            return ajax('POST', '/api/unisense/update/auto', { auto: on ? '1' : '0' }).then(function (d) {
                if (d && d.ok) {
                    state = d;
                    remember();
                    emit();
                }
            }).catch(function () { /* stays as it was */ });
        }

        function paintMenu() {
            var box = menuPanel ? menuPanel.querySelector('[data-us-update]') : null;
            var v = view();
            var show = v.mode !== 'idle';
            if (menuButton) {
                menuButton.classList.toggle('has-update', v.mode === 'available' || v.mode === 'confirm' || v.mode === 'done');
            }
            if (!box) {
                return;
            }
            box.hidden = !state;
            if (!state) {
                return;
            }
            var html = '<div class="us-appearance-title">UniSense</div>';
            if (!show) {
                html += '<div class="us-update-row"><span>Version ' + esc(state.current) + '</span><em>' +
                    (checking ? 'Checking…' : state.error ? 'Could not check for updates' : 'Up to date') + '</em></div>' +
                    '<div class="us-update-row us-update-check"><small' + (state.error ? ' title="' + esc(state.error) + '"' : '') + '>' +
                    esc(checkedAgo()) + '</small><button type="button" class="us-update-link" data-us-update-check' +
                    (checking ? ' disabled' : '') + '>Check now</button></div>';
            } else if (v.mode === 'available' || v.mode === 'confirm') {
                html += '<div class="us-update-row"><span>' + esc(v.version) + ' is available</span>' +
                    (v.url ? '<a href="' + esc(v.url) + '" target="_blank" rel="noopener">What\'s new</a>' : '') + '</div>' +
                    '<button type="button" class="us-update-btn' + (v.mode === 'confirm' ? ' is-confirm' : '') + '" data-us-update-go>' +
                    (v.mode === 'confirm' ? 'Click again to update now' : 'Update to ' + esc(v.version)) + '</button>';
            } else if (v.mode === 'running') {
                html += '<div class="us-update-row is-busy"><span>Updating to ' + esc(v.version) + '…</span></div><em class="us-update-log">' + esc(v.text) + '</em>';
            } else if (v.mode === 'done') {
                html += '<div class="us-update-row is-ok"><span>Updated to ' + esc(v.version) + '</span></div>' +
                    '<button type="button" class="us-update-btn" data-us-update-reload>Reload the page</button>';
            } else {
                html += '<div class="us-update-row is-bad"><span>Update failed</span></div><em class="us-update-log">' + esc(v.text) + '</em>';
            }
            if (v.mode === 'idle' || v.mode === 'available' || v.mode === 'confirm') {
                html += '<button type="button" class="us-appearance-switch' + (state.auto !== false ? ' is-active' : '') +
                    '" role="menuitemcheckbox" data-us-update-auto aria-checked="' + (state.auto !== false) +
                    '"><span>Check for updates automatically</span><i class="us-sw" aria-hidden="true"></i></button>';
            }
            html += '<div class="us-update-row us-update-check"><small>Something not working?</small>' +
                '<a class="us-update-link" href="/ui/unisense/devlogs">Dev logs</a></div>';
            box.innerHTML = html;
        }

        return {
            load: load,
            run: run,
            check: check,
            checking: function () { return checking; },
            checkedAgo: checkedAgo,
            setAuto: setAuto,
            press: press,
            view: view,
            state: function () { return state; },
            on: function (fn) {
                subs.push(fn);
                if (state) {
                    fn(state, view());
                }
            }
        };
    })();

    /* ------------------------------------- collapsed rail: forgiving fly-outs */
    /*
     * Core opens a section's fly-out the moment the pointer touches its icon,
     * and closes everything the moment it leaves the menu. On the way from an
     * icon to its fly-out the pointer often brushes the next icon (which swaps
     * the fly-out) or overshoots an edge (which closes it). Two fixes, both
     * before core's own handlers see the events (capture phase):
     *  - aiming: while the pointer heads for the open fly-out, crossing other
     *    icons does nothing; resting on one for 200 ms opens it as usual;
     *  - leaving: 350 ms of grace to come back before the menu closes.
     */
    function mountRailAim() {
        var nav = document.getElementById('navigation');
        var menu = document.getElementById('mainmenu');
        var $ = window.jQuery;
        if (!nav || !menu || !$) {
            return;
        }
        var trail = [];
        var swap = null;
        var leave = null;
        var rail = function () { return nav.classList.contains('col-sidebar-left'); };
        var item = function (node) {
            return node && node.closest ? node.closest('#mainmenu > div > a.list-group-item') : null;
        };
        document.addEventListener('mousemove', function (e) {
            trail.push([e.clientX, e.clientY, e.timeStamp]);
            if (trail.length > 6) {
                trail.shift();
            }
        }, { passive: true });

        /* is the pointer moving into the triangle from where it was to the fly-out's
           left edge? (mouseover comes before its mousemove: the event's own point
           is the newest; points older than 300 ms say nothing about the direction) */
        function aiming(fly, e) {
            var pts = trail.filter(function (p) { return e.timeStamp - p[2] < 300; });
            pts.push([e.clientX, e.clientY]);
            if (pts.length < 2) {
                return false;
            }
            var r = fly.getBoundingClientRect();
            var a = pts[0];
            var b = pts[pts.length - 1];
            var dx = b[0] - a[0];
            if (dx <= 0 || b[0] > r.left + 4) {
                return false;
            }
            var slope = (b[1] - a[1]) / dx;
            var up = (r.top - 24 - a[1]) / Math.max(1, r.left - a[0]);
            var down = (r.bottom + 24 - a[1]) / Math.max(1, r.left - a[0]);
            return slope >= up && slope <= down;
        }

        menu.addEventListener('mouseover', function (e) {
            clearTimeout(leave);
            if (!rail()) {
                return;
            }
            var a = item(e.target);
            if (!a || a.contains(e.relatedTarget)) {
                return;
            }
            var fly = menu.querySelector(':scope > div > div.collapse.in');
            if (!fly || fly.previousElementSibling === a || !aiming(fly, e)) {
                return;
            }
            e.stopPropagation();
            clearTimeout(swap);
            swap = setTimeout(function () {
                if (a.matches(':hover')) {
                    $(a).trigger('mouseenter');
                }
            }, 200);
        }, true);

        nav.addEventListener('mouseout', function (e) {
            if (!rail() || !menu.contains(e.target) || menu.contains(e.relatedTarget)) {
                return;
            }
            e.stopPropagation();
            clearTimeout(leave);
            leave = setTimeout(function () {
                if (!menu.matches(':hover')) {
                    $(menu).trigger('mouseleave');
                    $('#navigation.col-sidebar-left').css('width', '70px');
                }
            }, 350);
        }, true);
    }

    /* ------------------------------------------------ dev logs (the browser's part) */
    /*
     * While dev logs are on (System: UniSense Dev Logs), every page also notes
     * what the browser saw: script errors, failed promises, console errors, API
     * calls that failed, answered ok:false or took over 2 s, and how long the
     * page took to load. They go to /api/unisense/devlog/client in batches. A
     * pill in the top bar shows that recording is on and how long is left.
     * Off, a page asks /api/unisense/devlog/state (one quick configd call) at
     * most every two minutes per tab.
     */
    var DevLog = (function () {
        var KEY = 'unisense-devlog';
        var STATE = '/api/unisense/devlog/state';
        var CLIENT = '/api/unisense/devlog/client';
        var on = false;
        var until = 0;
        var queue = [];
        var timer = null;
        var hooked = false;
        var item = null;
        var mini = null;
        var tick = null;
        var token = '';

        function now() {
            return Date.now();
        }

        function cached() {
            try {
                var c = JSON.parse(sessionStorage.getItem(KEY) || 'null');
                if (c && now() - c.t < (c.on ? 60000 : 120000)) {
                    return c;
                }
            } catch (e) { /* private mode */ }
            return null;
        }

        function store(d) {
            try {
                sessionStorage.setItem(KEY, JSON.stringify({ t: now(), on: !!d.on, until: d.until || 0 }));
            } catch (e) { /* private mode */ }
        }

        function left() {
            return Math.max(0, until - now());
        }

        function apply(d) {
            on = !!d.on && (d.until || 0) * 1000 > now();
            until = (d.until || 0) * 1000;
            if (on) {
                hook();
                if (!hooked.page) {
                    hooked.page = true;
                    pageLoad();
                }
            }
            paint();
        }

        function refresh(force) {
            var c = !force && cached();
            if (c) {
                apply(c);
                return;
            }
            if (!window.jQuery) {
                return;
            }
            window.jQuery.ajax({ url: STATE, type: 'GET', dataType: 'json', timeout: 10000, global: false })
                .done(function (d) {
                    if (d && d.ok) {
                        store(d);
                        apply(d);
                    }
                }).fail(function () {
                    store({ on: false });     /* no access to dev logs: ask again later */
                });
        }

        function text(v, max) {
            var s = v === undefined || v === null ? '' : String(v);
            return s.length > max ? s.slice(0, max) + '…' : s;
        }

        function push(e) {
            if (!on || left() <= 0) {
                return;
            }
            e.t = now();
            e.page = location.pathname;
            if (queue.length >= 300) {
                queue.shift();
            }
            queue.push(e);
            if (!timer) {
                timer = setTimeout(send, 15000);
            }
        }

        function send(leaving) {
            clearTimeout(timer);
            timer = null;
            if (!queue.length) {
                return;
            }
            var batch = queue.splice(0, 200);
            if (leaving) {
                /* the page is going away: a keepalive request outlives it */
                try {
                    var h = { 'Content-Type': 'application/x-www-form-urlencoded' };
                    if (token) {
                        h['X-CSRFToken'] = token;
                    }
                    window.fetch(CLIENT, { method: 'POST', keepalive: true, credentials: 'same-origin', headers: h,
                        body: 'events=' + encodeURIComponent(JSON.stringify(batch)) });
                } catch (e) { /* lost: the page is closing anyway */ }
                return;
            }
            if (!window.jQuery) {
                return;
            }
            window.jQuery.ajax({ url: CLIENT, type: 'POST', data: { events: JSON.stringify(batch) }, dataType: 'json',
                timeout: 20000, global: false })
                .done(function (d) {
                    if (d && d.on === false) {
                        on = false;
                        store({ on: false });
                        paint();
                    }
                });
            if (queue.length) {
                timer = setTimeout(send, 2000);
            }
        }

        function path(url) {
            try {
                return new URL(url, location.href).pathname;
            } catch (e) {
                return text(url, 200).split('?')[0];
            }
        }

        /* an API call worth keeping: failed, refused, answered ok:false, or slow */
        function noteApi(url, method, status, ms, body) {
            var p = path(url);
            if (p.indexOf('/api/') !== 0 || p.indexOf('/api/unisense/devlog/') === 0) {
                return;
            }
            var bad = !(status >= 200 && status < 400);
            var refused = body && typeof body === 'object' && body.ok === false;
            if (!bad && !refused && ms < 2000) {
                return;
            }
            push({ type: 'api', url: p, method: method, status: status, ms: Math.round(ms),
                msg: refused ? text(body.error || body.message || 'ok:false', 300) : '' });
        }

        function hook() {
            if (hooked) {
                return;
            }
            hooked = {};
            window.addEventListener('error', function (e) {
                if (e.target && e.target !== window && (e.target.src || e.target.href)) {
                    push({ type: 'error', msg: 'could not load ' + text(e.target.src || e.target.href, 200).split('?')[0] });
                    return;
                }
                push({ type: 'error', msg: text(e.message, 600), where: text((e.filename || '').split('?')[0], 200) + ':' +
                    (e.lineno || 0) + ':' + (e.colno || 0), trace: text(e.error && e.error.stack, 1500) });
            }, true);
            window.addEventListener('unhandledrejection', function (e) {
                var r = e.reason;
                push({ type: 'rejection', msg: text(r && r.message ? r.message : r, 600), trace: text(r && r.stack, 1500) });
            });
            if (window.console && console.error) {
                var real = console.error;
                console.error = function () {
                    try {
                        var parts = [];
                        var stack = '';
                        for (var i = 0; i < arguments.length && i < 4; i++) {
                            var a = arguments[i];
                            parts.push(a && a.message ? a.message : typeof a === 'object' ? JSON.stringify(a) : String(a));
                            stack = stack || (a && a.stack) || '';
                        }
                        push({ type: 'console', msg: text(parts.join(' '), 600), trace: text(stack, 1500) });
                    } catch (e) { /* never in the way */ }
                    return real.apply(console, arguments);
                };
            }
            /* core sets the CSRF header on every jQuery request: keep it for the keepalive send */
            var setHeader = XMLHttpRequest.prototype.setRequestHeader;
            XMLHttpRequest.prototype.setRequestHeader = function (name, value) {
                if (String(name).toLowerCase() === 'x-csrftoken') {
                    token = value;
                }
                return setHeader.apply(this, arguments);
            };
            if (window.jQuery) {
                window.jQuery(document).ajaxSend(function (ev, xhr) {
                    xhr.usDevlogT0 = now();
                }).ajaxComplete(function (ev, xhr, s) {
                    noteApi(s.url, s.type || 'GET', xhr.status, now() - (xhr.usDevlogT0 || now()), xhr.responseJSON);
                });
            }
            if (window.fetch) {
                var realFetch = window.fetch;
                window.fetch = function (input, init) {
                    var t0 = now();
                    var url = typeof input === 'string' ? input : (input && input.url) || '';
                    var method = (init && init.method) || (input && input.method) || 'GET';
                    return realFetch.apply(this, arguments).then(function (r) {
                        if (url.indexOf(CLIENT) === -1) {
                            noteApi(url, method, r.status, now() - t0, null);
                        }
                        return r;
                    }, function (err) {
                        if (url.indexOf(CLIENT) === -1) {
                            noteApi(url, method, 0, now() - t0, null);
                        }
                        throw err;
                    });
                };
            }
            window.addEventListener('pagehide', function () {
                send(true);
            });
            document.addEventListener('visibilitychange', function () {
                if (document.hidden) {
                    send(true);
                } else {
                    refresh(false);
                }
            });
        }

        function pageLoad() {
            var report = function () {
                try {
                    var nav = performance.getEntriesByType && performance.getEntriesByType('navigation')[0];
                    if (nav && nav.duration) {
                        push({ type: 'page', ms: Math.round(nav.duration) });
                    }
                } catch (e) { /* old browser */ }
            };
            if (document.readyState === 'complete') {
                setTimeout(report, 0);
            } else {
                window.addEventListener('load', function () {
                    setTimeout(report, 0);
                });
            }
        }

        function leftText() {
            var m = Math.ceil(left() / 60000);
            if (m >= 60) {
                var h = Math.floor(m / 60);
                return h + ' h' + (m % 60 ? ' ' + (m % 60) + ' min' : '') + ' left';
            }
            return m + ' min left';
        }

        function paint() {
            var navRight = document.querySelector('.page-head .navbar-right');
            if (!navRight) {
                return;
            }
            if (!item && on) {
                item = el('li', { 'class': 'us-devlog-item' });
                item.innerHTML = '<a class="us-devlog-pill" href="/ui/unisense/devlogs"><span class="us-devlog-dot" aria-hidden="true"></span>' +
                    '<span class="us-devlog-text"><b>Dev logs recording</b> <span class="us-devlog-left"></span></span></a>';
                navRight.insertBefore(item, navRight.firstChild);
            }
            /* phones: the top bar's right side folds into the menu, so a small dot beside the logo says it */
            var head = document.querySelector('.page-head .navbar-header');
            if (!mini && on && head) {
                mini = el('a', { 'class': 'us-devlog-mini', href: '/ui/unisense/devlogs' });
                mini.innerHTML = '<span class="us-devlog-dot" aria-hidden="true"></span><span>REC</span>';
                mini.setAttribute('aria-label', 'Dev logs recording');
                head.appendChild(mini);
            }
            if (mini) {
                mini.hidden = !on;
            }
            if (!item) {
                return;
            }
            item.hidden = !on;
            clearTimeout(tick);
            if (on) {
                var words = leftText();
                item.querySelector('.us-devlog-left').textContent = '· ' + words;
                item.firstChild.setAttribute('title', 'UniSense dev logs are recording (' + words + '). Open Dev Logs to stop or export.');
                tick = setTimeout(function () {
                    if (left() <= 0) {
                        refresh(true);
                    } else {
                        paint();
                    }
                }, 30000);
            }
        }

        return {
            refresh: refresh,
            set: function (d) {
                store(d);
                apply(d);
            },
            on: function () {
                return on;
            },
            note: push,
            flush: function () {
                send(false);
            }
        };
    })();

    function mountDevLog() {
        if (!document.querySelector('.page-head') || document.body.classList.contains('page-login')) {
            return;
        }
        DevLog.refresh(false);
    }

    function mountUpdater() {
        if (!document.querySelector('.page-head') || document.body.classList.contains('page-login')) {
            return;
        }
        Updater.load(false);
    }

    /* ------------------------------------------------- collapsed rail */
    /*
     * core opnsense_theme.js toggles .col-sidebar-left on #navigation; mirror
     * it on <html> so the top bar can follow with a plain class selector
     * (a body:has() selector is re-checked on every DOM change).
     */
    function mirrorRail() {
        var nav = document.getElementById('navigation');
        if (!nav) {
            return;
        }
        var wasRail = null;
        var sync = function () {
            var rail = nav.classList.contains('col-sidebar-left');
            root.classList.toggle('us-rail-collapsed', rail);
            if (wasRail !== null && wasRail !== rail) {
                applyMenuExpanded();
            }
            wasRail = rail;
        };
        sync();
        if (window.MutationObserver) {
            new MutationObserver(sync).observe(nav, { attributes: true, attributeFilter: ['class'] });
        }
    }

    /* ------------------------------------------------- expanded menu */
    /*
     * "Keep all sections open": every section and sub-section of the sidebar
     * is shown and the accordion links (data-parent) are set aside, so opening
     * one never closes another. Only in the full sidebar: the collapsed rail
     * uses the same panels as hover fly-outs (core closes them all on entry).
     */
    function menuExpanded() {
        return read(MENU_KEY) === 'expanded';
    }

    function railCollapsed() {
        var nav = document.getElementById('navigation');
        return !!(nav && nav.classList.contains('col-sidebar-left'));
    }

    function applyMenuExpanded() {
        var menu = document.getElementById('mainmenu');
        if (!menu) {
            return;
        }
        var on = menuExpanded() && !railCollapsed();
        root.classList.toggle('us-menu-expanded', on);
        var toggles = menu.querySelectorAll('a[data-toggle="collapse"]');
        for (var i = 0; i < toggles.length; i++) {
            var a = toggles[i];
            var target = document.querySelector(a.getAttribute('href') || '#none');
            if (on) {
                if (a.hasAttribute('data-parent')) {
                    a.setAttribute('data-us-parent', a.getAttribute('data-parent'));
                    a.removeAttribute('data-parent');
                }
                if (target) {
                    target.classList.add('in');
                    target.setAttribute('aria-expanded', 'true');
                    target.style.height = '';
                }
                a.classList.remove('collapsed');
                a.setAttribute('aria-expanded', 'true');
            } else if (a.hasAttribute('data-us-parent')) {
                /* back to the accordion: keep only the current page's sections open */
                a.setAttribute('data-parent', a.getAttribute('data-us-parent'));
                a.removeAttribute('data-us-parent');
                if (target && !target.querySelector('.active') && !target.classList.contains('active-menu')) {
                    target.classList.remove('in');
                    target.setAttribute('aria-expanded', 'false');
                    a.classList.add('collapsed');
                    a.setAttribute('aria-expanded', 'false');
                }
            }
        }
    }

    /*
     * Core's layout closes every open sub-section whenever a section header
     * is clicked (an accordion). With all sections kept open, a header click
     * should only fold or unfold its own section, so it is handled here, in
     * the capture phase, before core's and Bootstrap's handlers see it.
     */
    function guardMenuClicks() {
        var menu = document.getElementById('mainmenu');
        if (!menu || menu.__usGuard) {
            return;
        }
        menu.__usGuard = true;
        menu.addEventListener('click', function (e) {
            if (!root.classList.contains('us-menu-expanded')) {
                return;
            }
            var a = e.target.closest && e.target.closest('a[data-toggle="collapse"]');
            if (!a || !menu.contains(a)) {
                return;
            }
            var target = document.querySelector(a.getAttribute('href') || '#none');
            if (!target) {
                return;
            }
            e.preventDefault();
            e.stopImmediatePropagation();
            var open = !target.classList.contains('in');
            target.classList.toggle('in', open);
            target.style.height = '';
            target.setAttribute('aria-expanded', String(open));
            a.classList.toggle('collapsed', !open);
            a.setAttribute('aria-expanded', String(open));
            if (open) {
                target.classList.remove('us-sub-enter');
                void target.offsetWidth;
                target.classList.add('us-sub-enter');
                setTimeout(function () {
                    target.classList.remove('us-sub-enter');
                }, 260);
            }
        }, true);
    }

    function setMenuExpanded(on) {
        write(MENU_KEY, on ? 'expanded' : null);
        applyMenuExpanded();
        updateMenuState();
    }

    /* ------------------------------------------------- menu sections */
    /*
     * Bootstrap animates a section's height (350 ms) while the accordion
     * closes the previous one: two panels resize at once and the whole menu
     * slides under the pointer. Sections now open and close in one frame and
     * only the newly shown items fade/slide in (opacity + transform: GPU).
     */
    function smoothMenu() {
        var $ = window.jQuery;
        if (!$ || !$.fn || !$.fn.collapse || !$.fn.collapse.Constructor) {
            return;
        }
        $.fn.collapse.Constructor.TRANSITION_DURATION = 0;
        $(document).on('show.bs.collapse', '#mainmenu .collapse', function (e) {
            var panel = e.target;
            if (panel !== this) {
                return;
            }
            panel.classList.remove('us-sub-enter');
            void panel.offsetWidth;   /* restart the animation when reopened quickly */
            panel.classList.add('us-sub-enter');
            setTimeout(function () {
                panel.classList.remove('us-sub-enter');
            }, 260);
        });
    }

    /* ----------------------------------------------------------- credit */
    function creditHtml() {
        return 'Author <a href="' + REPO_URL + '" target="_blank" rel="noopener">Ox1d3x3</a>' +
            ' <span class="us-credit-x" aria-hidden="true">&times;</span> UniSense v' + VERSION;
    }

    function mountCredit() {
        if (document.querySelector('.us-credit')) {
            return;
        }
        var foot = document.querySelector('.page-foot > .container-fluid') || document.querySelector('.page-foot');
        var credit = el('span', { 'class': 'us-credit' }, creditHtml());
        if (foot) {
            foot.classList.add('us-foot');
            foot.appendChild(credit);
        } else if (document.body && document.body.classList.contains('page-login')) {
            credit.classList.add('us-credit-fixed');
            document.body.appendChild(credit);
        }
    }

    /* ---------------------------------------------------- sign-in page */
    var SVG_EYE = '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M1.8 10S4.8 4.2 10 4.2 18.2 10 18.2 10 15.2 15.8 10 15.8 1.8 10 1.8 10z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><circle cx="10" cy="10" r="2.6" fill="none" stroke="currentColor" stroke-width="1.5"/></svg>';
    var SVG_EYE_OFF = '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M3 3l14 14M8.2 4.5A8.6 8.6 0 0 1 10 4.2c5.2 0 8.2 5.8 8.2 5.8a14 14 0 0 1-2.4 3.1M5.6 6A13.6 13.6 0 0 0 1.8 10S4.8 15.8 10 15.8c1.4 0 2.6-.4 3.7-1M8.3 8.4a2.6 2.6 0 0 0 3.4 3.4" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>';

    var SVG_USER = '<svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="7" r="3.4" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M3.6 17c.9-3.2 3.4-5 6.4-5s5.5 1.8 6.4 5" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>';
    var SVG_LOCK = '<svg viewBox="0 0 20 20" aria-hidden="true"><rect x="4" y="8.6" width="12" height="8.4" rx="2" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M6.8 8.6V6.4a3.2 3.2 0 0 1 6.4 0v2.2" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>';

    /* wrap an input with an inline-SVG icon (no data: URLs: the sign-in page's CSP blocks them) */
    function fieldWrap(input, svg, extraClass) {
        var wrap = el('div', { 'class': 'us-field' + (extraClass ? ' ' + extraClass : '') });
        input.parentNode.insertBefore(wrap, input);
        wrap.appendChild(el('span', { 'class': 'us-field-icon' }, svg));
        wrap.appendChild(input);
        return wrap;
    }

    function enhanceLogin() {
        var card = document.querySelector('body.page-login .login-modal-container');
        var content = card && card.querySelector('.login-modal-content');
        var form = content && content.querySelector('form');
        if (!form || card.classList.contains('us-login-card')) {
            return;
        }
        card.classList.add('us-login-card');
        root.classList.add('us-login');

        /* brand block: app icon, product, the host being signed in to */
        var logo = card.querySelector('.login-modal-head img');
        var icon = logo ? logo.getAttribute('src').replace(/default-logo\.svg/, 'icon-logo.svg') : '';
        var host = (window.location && window.location.hostname) || '';
        var brand = el('div', { 'class': 'us-login-brand' });
        brand.innerHTML = (icon && icon.indexOf('icon-logo.svg') !== -1 ? '<img class="us-login-icon" alt="" src="' + icon.replace(/"/g, '&quot;') + '">' : '') +
            '<div class="us-login-title">UniSense</div>' +
            '<div class="us-login-sub"></div>';
        brand.querySelector('.us-login-sub').textContent = host ? 'Sign in to ' + host : 'Sign in to continue';
        content.insertBefore(brand, content.firstChild);

        /* the server-side error line: only show it when it has text */
        var errors = content.querySelector('#inputerrors');
        if (errors && (errors.textContent || '').replace(/\u00a0/g, ' ').trim()) {
            errors.classList.add('us-has-error');
        }

        /* password: show/hide and Caps Lock hint */
        var user = form.querySelector('#usernamefld');
        if (user && user.parentNode) {
            fieldWrap(user, SVG_USER);
        }
        var pwd = form.querySelector('#passwordfld');
        if (pwd && pwd.parentNode) {
            var wrap = fieldWrap(pwd, SVG_LOCK, 'us-pwd');
            var eye = el('button', { 'type': 'button', 'class': 'us-pwd-toggle', 'aria-label': 'Show password', 'tabindex': '3' }, SVG_EYE);
            wrap.appendChild(eye);
            eye.addEventListener('click', function () {
                var show = pwd.getAttribute('type') === 'password';
                pwd.setAttribute('type', show ? 'text' : 'password');
                eye.innerHTML = show ? SVG_EYE_OFF : SVG_EYE;
                eye.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
                pwd.focus();
            });
            var caps = el('div', { 'class': 'us-caps', 'aria-live': 'polite' }, 'Caps Lock is on');
            caps.hidden = true;
            wrap.parentNode.appendChild(caps);
            var onKey = function (e) {
                if (e.getModifierState) {
                    caps.hidden = !e.getModifierState('CapsLock');
                }
            };
            pwd.addEventListener('keydown', onKey);
            pwd.addEventListener('keyup', onKey);
            pwd.addEventListener('blur', function () {
                caps.hidden = true;
            });
        }

        /*
         * busy state on submit. The button is NOT disabled: a disabled submit
         * button is left out of the form data and core checks for "login".
         */
        form.addEventListener('submit', function () {
            var btn = form.querySelector('button[type="submit"]');
            if (btn) {
                btn.classList.add('us-busy');
                btn.setAttribute('aria-busy', 'true');
            }
        });
    }

    /* ------------------------------------------------------------- boot */
    try {
        patchGauges();    /* BaseGaugeWidget.js loads before this file on the dashboard */
    } catch (e) { /* cosmetic only */ }

    /*
     * Lobby: Shield — a red count on its menu entry while a device on the
     * network has tried to reach a known-bad address that nobody has looked at
     * yet. Polls every two minutes, only while the tab is visible, and stops
     * for accounts without the Shield privilege.
     */
    function shieldLinks() {
        /* the menu's entries only (not links to Shield on a page, like the dashboard widget's) */
        return document.querySelectorAll('#mainmenu a[href="/ui/unisense/shield"], .us-search-results a[href="/ui/unisense/shield"]');
    }

    function shieldBadge(n) {
        /* also a dot on the section (Lobby), which the collapsed rail shows */
        shieldLinks().forEach(function (a) {
            var panel = a.closest('.collapse, .list-group-submenu');
            var head = panel && panel.id ? document.querySelector('#mainmenu a[href="#' + panel.id + '"]') : null;
            if (head) {
                var dot = head.querySelector('.us-alert-dot');
                if (n > 0 && !dot) {
                    head.appendChild(el('span', { 'class': 'us-alert-dot', 'aria-hidden': 'true' }));
                } else if (!n && dot) {
                    dot.remove();
                }
            }
        });
        shieldLinks().forEach(function (a) {
            var b = a.querySelector('.us-alert-badge');
            if (n > 0) {
                if (!b) {
                    b = el('span', { 'class': 'us-alert-badge' });
                    a.appendChild(b);
                }
                b.textContent = n > 99 ? '99+' : String(n);
                a.setAttribute('title', n + (n === 1 ? ' new Shield alert' : ' new Shield alerts'));
            } else if (b) {
                b.remove();
                a.removeAttribute('title');
            }
        });
    }

    function watchShield() {
        if (!shieldLinks().length) {
            return;
        }
        function tick() {
            if (document.hidden) {
                setTimeout(tick, 60000);
                return;
            }
            fetch('/api/unisense/shield/alerts', { credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
                .then(function (r) {
                    if (r.status === 401 || r.status === 403) {
                        return 'stop';
                    }
                    return r.ok ? r.json().catch(function () { return null; }) : null;
                })
                .catch(function () { return null; })
                .then(function (d) {
                    if (d === 'stop') {
                        return;
                    }
                    if (d && d.ok) {
                        /* new alerts and unblock requests waiting */
                        shieldBadge((d.unseen || 0) + (d.requests || 0));
                        if (!d.enabled && !d.unseen && !d.requests && !d.blockpage) {
                            return;       /* threat lists off: no alerts can come; look again on the next page */
                        }
                    }
                    setTimeout(tick, 120000);
                });
        }
        setTimeout(tick, 2500);
    }

    /* ------------------------------------------------- Internet status
     * A pill in the top bar, "Status: Online": green while a gateway is up, amber
     * ("Unstable") when the best one is losing packets or slow, red ("Offline") when
     * none is up. From the gateway status that
     * OPNsense itself keeps (dpinger), every 20 seconds while the page is shown.
     * Hidden for accounts that may not read it. A click opens System > Gateways.
     */
    var netItem = null;
    var netTimer = null;

    function netState(items) {
        var best = 'down';
        items.forEach(function (g) {
            var raw = String(g.status || '').toLowerCase();
            var tr = String(g.status_translated || '').toLowerCase();
            var st = raw === 'down' || raw === 'force_down' || tr.indexOf('offline') !== -1 ? 'down' :
                raw === 'none' || raw === 'online' || tr === 'online' ? 'up' : 'warn';
            if (st === 'up' || (st === 'warn' && best === 'down')) {
                best = st;
            }
        });
        return best;
    }

    function pollNet() {
        clearTimeout(netTimer);
        if (!netItem) {
            return;
        }
        if (document.hidden) {
            netTimer = setTimeout(pollNet, 20000);
            return;
        }
        var done = function (data) {
            var items = data && Array.isArray(data.items) ? data.items : null;
            var a = netItem.querySelector('a');
            if (!items) {               // no privilege, no API: say nothing
                netItem.hidden = true;
            } else {
                var st = items.length ? netState(items) : 'down';
                var words = { up: 'Internet: connected', warn: 'Internet: unstable', down: 'Internet: not connected' }[st];
                var detail = items.map(function (g) {
                    return g.name + ': ' + (g.status_translated || g.status || '?') +
                        (g.delay && g.delay !== '~' ? ', ' + g.delay : '') + (g.loss && g.loss !== '~' && g.loss !== '0.0 %' ? ', ' + g.loss + ' loss' : '');
                }).join('\n');
                netItem.hidden = false;
                a.className = 'us-net is-' + st;
                a.querySelector('.us-net-word').textContent = { up: 'Online', warn: 'Unstable', down: 'Offline' }[st];
                a.setAttribute('title', words + (detail ? '\n' + detail : ''));
                a.setAttribute('aria-label', words);
            }
            netTimer = setTimeout(pollNet, 20000);
        };
        var x = new XMLHttpRequest();
        x.open('GET', '/api/routes/gateway/status');
        x.setRequestHeader('Accept', 'application/json');
        x.timeout = 15000;
        x.onload = function () {
            var d = null;
            try {
                d = x.status === 200 ? plain(JSON.parse(x.responseText)) : null;
            } catch (e) { /* not JSON: a login page */ }
            done(d);
        };
        x.onerror = x.ontimeout = function () {
            done({ items: [] });        // the firewall itself did not answer
        };
        x.send();
    }

    function placeNet() {
        if (!netItem) {
            return;
        }
        var header = document.querySelector('.page-head .navbar-header');
        var navRight = document.querySelector('.page-head .navbar-right');
        var narrow = false;
        try {
            narrow = window.matchMedia('(max-width: 767px)').matches;
        } catch (e) {
            narrow = window.innerWidth < 768;
        }
        if (narrow && header) {
            var anchor = header.querySelector('.us-appearance') || header.querySelector('.navbar-toggle');
            if (netItem.parentNode !== header) {
                header.insertBefore(netItem, anchor || null);
            }
        } else if (navRight && netItem.parentNode !== navRight) {
            var app = navRight.querySelector('.us-appearance-item');
            navRight.insertBefore(netItem, app ? app.nextSibling : navRight.firstChild);
        }
    }

    function mountNet() {
        var navRight = document.querySelector('.page-head .navbar-right');
        if (!navRight || document.querySelector('.us-net-item')) {
            return;
        }
        netItem = el('li', { 'class': 'us-net-item' });
        netItem.hidden = true;
        netItem.innerHTML = '<a class="us-net" href="/ui/routing/configuration" title="Internet"><span class="us-net-dot" aria-hidden="true"></span>' +
            '<span class="us-net-text" aria-hidden="true"><span class="us-net-key">Status: </span><b class="us-net-word">Online</b></span></a>';
        placeNet();
        try {
            var netMq = window.matchMedia('(max-width: 767px)');
            if (netMq.addEventListener) {
                netMq.addEventListener('change', placeNet);
            } else if (netMq.addListener) {
                netMq.addListener(placeNet);
            }
        } catch (e) { /* ignore */ }
        document.addEventListener('visibilitychange', function () {
            if (!document.hidden) {
                pollNet();
            }
        });
        pollNet();
    }

    function onReady() {
        try {
            syncLogo();
        } catch (e) { /* cosmetic only */ }
        installChartPlugin();
        try {
            patchGauges();
        } catch (e) { /* cosmetic only */ }
        patchSmoothie();
        refreshCharts();
        try {
            mountMenu();
        } catch (e) { /* cosmetic only */ }
        try {
            mirrorRail();
            smoothMenu();
            guardMenuClicks();
            applyMenuExpanded();
            mountCredit();
            enhanceLogin();
            watchShield();
        } catch (e) { /* cosmetic only */ }
        try {
            mountNet();
        } catch (e) { /* cosmetic only */ }
        try {
            mountUpdater();
        } catch (e) { /* never in the way */ }
        try {
            mountDevLog();
        } catch (e) { /* never in the way */ }
        try {
            mountRailAim();
        } catch (e) { /* core's behaviour stays */ }
    }

    /* the dashboard grid settles while widgets load: animate only afterwards */
    function settled() {
        setTimeout(function () {
            root.classList.remove('us-loading');
        }, 1500);
    }
    if (document.readyState === 'complete') {
        settled();
    } else {
        window.addEventListener('load', settled);
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', onReady);
    } else {
        onReady();
    }
    window.addEventListener('load', refreshCharts);

    /* small public API, e.g. for the browser console */
    window.UniSense = {
        getMode: savedMode,
        setMode: function (m) {
            if (MODES.indexOf(m) !== -1) {
                setMode(m);
            }
        },
        setAccent: function (a) {
            if (validAccent(a)) {
                setAccent(a.toLowerCase());
            }
        },
        fx: Fx,
        shieldBadge: shieldBadge,
        version: VERSION,
        update: Updater,
        devlog: DevLog
    };
})();
