/*
 * UniSense for OPNsense — System: UniSense Dev Logs
 * (c) Ox1d3x3 — BSD 2-Clause License
 *
 * Turns the troubleshooting recorder on for 1, 6 or 24 hours, shows the
 * latest problems it caught, and exports everything as one file to send to
 * whoever helps (device addresses and names replaced by tokens by default).
 *
 * Data: /api/unisense/devlog/* (controllers/OPNsense/Unisense/Api/DevlogController.php,
 * scripts/unisense/devlog.py).
 */
(function () {
    'use strict';

    var root = document.getElementById('udl');
    if (!root) {
        return;
    }

    var API = '/api/unisense/devlog/';
    var POLL_MS = 20000;
    var HOURS = [1, 6, 24];

    var T = {};
    Object.keys(root.dataset).forEach(function (k) {
        if (k.indexOf('t') === 0 && k.length > 1) {
            T[k.charAt(1).toLowerCase() + k.slice(2)] = root.dataset[k];
        }
    });
    function t(key, fallback) {
        return T[key] || fallback;
    }

    function esc(v) {
        return String(v === undefined || v === null ? '' : v)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    function size(b) {
        b = +b || 0;
        if (b < 1024) {
            return b + ' B';
        }
        if (b < 1048576) {
            return (b / 1024).toFixed(b < 10240 ? 1 : 0) + ' KB';
        }
        if (b < 1073741824) {
            return (b / 1048576).toFixed(b < 10485760 ? 1 : 0) + ' MB';
        }
        return (b / 1073741824).toFixed(b < 10737418240 ? 1 : 0) + ' GB';
    }

    function clock(sec) {
        var d = new Date(sec * 1000);
        var today = new Date();
        var hm = ('0' + d.getHours()).slice(-2) + ':' + ('0' + d.getMinutes()).slice(-2);
        if (d.toDateString() === today.toDateString()) {
            return hm;
        }
        return d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' }) + ' ' + hm;
    }

    function leftText(sec) {
        var m = Math.ceil(Math.max(0, sec) / 60);
        if (m >= 60) {
            var h = Math.floor(m / 60);
            return h + ' h' + (m % 60 ? ' ' + (m % 60) + ' min' : '');
        }
        return m + ' min';
    }

    function ago(sec) {
        var m = Math.max(0, Math.round((Date.now() / 1000 - sec) / 60));
        return m < 1 ? 'just now' : m < 60 ? m + ' min ago' : m < 2880 ? Math.round(m / 60) + ' h ago' : Math.round(m / 1440) + ' days ago';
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

    function ajax(type, url, data) {
        return new Promise(function (resolve, reject) {
            $.ajax({ url: API + url, type: type, data: data, dataType: 'json', timeout: 200000 })
                .done(function (d) { resolve(plain(d)); }).fail(function (x) {
                    reject(new Error((x && x.status) || 'failed'));
                });
        });
    }

    /* -------------------------------------------------------------- state */
    var S = {
        st: null,
        hours: 24,
        anon: true,
        busy: '',
        msg: '',
        bad: false,
        armed: null,
        waiting: false,
        jobTimer: null,
        failed: false,
        picked: false,
        at: 0
    };

    function q(name) {
        return root.querySelector('[data-ush="' + name + '"], [data-udl="' + name + '"]');
    }

    /* only touch what changed: a redraw every few seconds must not take the keyboard focus away */
    function put(el, html) {
        if (el && el.innerHTML !== html && el.getAttribute('data-html') !== html) {
            el.innerHTML = html;
            el.setAttribute('data-html', html);
        }
    }

    function card(name, icon, title, help, extraClass) {
        return '<div class="utm-card ush-card ' + (extraClass || '') + '" data-udl="' + name + '-card">' +
            '<div class="utm-card-head"><b><i class="fa ' + icon + '"></i> ' + esc(title) + '</b></div>' +
            (help ? '<p class="ush-help">' + esc(help) + '</p>' : '') +
            '<div data-ush="' + name + '"></div></div>';
    }

    function build() {
        root.innerHTML =
            '<div class="utm-head">' +
            '<span class="ush-state" data-udl="state"></span>' +
            '<span class="utm-db" data-udl="since"></span>' +
            '<span class="utm-head-actions"><button type="button" class="btn btn-default btn-sm" data-udl-act="stop" data-udl="head-stop" hidden>' +
            '<i class="fa fa-stop fa-fw"></i> ' + esc(t('stop', 'Stop now')) + '</button></span></div>' +
            '<div class="utm-banner is-error" data-udl="banner" hidden></div>' +
            '<div class="ush-grid"><div class="ush-col">' +
            card('record', 'fa-circle-dot', t('record', 'Record'), t('recordHelp',
                'Turn this on, then use the firewall as usual or repeat what goes wrong. Every UniSense tool notes what it does, how long it takes and every error. It switches itself off when the time is up.')) +
            card('problems', 'fa-triangle-exclamation', t('problems', 'Latest problems'), '') +
            '</div><div class="ush-col">' +
            card('export', 'fa-file-zipper', t('export', 'Export'), t('exportHelp',
                'One file with the logs, a short summary and the firewall details that matter. Send it to whoever helps you.')) +
            card('what', 'fa-circle-info', t('what', 'What is recorded'), '') +
            '</div></div>';
        q('what').innerHTML =
            '<ul class="udl-what">' +
            '<li>Each run of a UniSense tool (Shield, Privacy, profiles, notifications, updates, Traffic Map, Internet health …): when, how long, CPU and memory, and how it ended.</li>' +
            '<li>Errors and crashes, with the exact line they came from.</li>' +
            '<li>Commands the tools ran (pfctl, configctl …) and web requests (list downloads, update checks, lookups), with timings.</li>' +
            '<li>Where the time goes inside each tool, function by function.</li>' +
            '<li>From these pages: script errors, and API calls that failed or were slow.</li>' +
            '<li>At export: versions, hardware, disk space, UniSense settings, file sizes and firewall table sizes.</li>' +
            '</ul>' +
            '<p class="udl-note"><i class="fa fa-lock fa-fw"></i> Passwords, API keys, tokens, notification addresses, the mail sign-in and e-mail addresses are never written down. ' +
            'Nothing is sent anywhere: the file stays on the firewall until you download it. Recording does not touch traffic, so games and calls are not affected.</p>';
    }

    function seg() {
        return '<span class="ush-seg" role="radiogroup" aria-label="How long">' + HOURS.map(function (h) {
            return '<button type="button" role="radio" data-udl-hours="' + h + '" aria-checked="' + (S.hours === h) + '"' +
                (S.hours === h ? ' class="is-active"' : '') + '>' + h + (h === 1 ? ' hour' : ' hours') + '</button>';
        }).join('') + '</span>';
    }

    function sizes(st) {
        return '<span class="ush-seg" role="radiogroup" aria-label="Space for logs">' + (st.sizes || [20, 100, 500, 2000, 0]).map(function (mb) {
            var on = st.size_mb === mb;
            return '<button type="button" role="radio" data-udl-size="' + mb + '" aria-checked="' + on + '"' + (on ? ' class="is-active"' : '') +
                (S.busy ? ' disabled' : '') + '>' + (mb === 0 ? 'No limit' : mb >= 1000 ? (mb / 1000) + ' GB' : mb + ' MB') + '</button>';
        }).join('') + '</span>';
    }

    function render() {
        var st = S.st;
        var banner = q('banner');
        banner.hidden = !S.failed;
        banner.textContent = S.failed ? t('error', 'Could not read the dev logs. Check your privileges or try again.') : '';
        if (!st) {
            return;
        }
        var now = Date.now() / 1000;
        var left = st.on ? Math.max(0, st.until - now) : 0;
        var on = st.on && left > 0;

        var state = q('state');
        state.className = 'ush-state ' + (on ? 'is-rec' : 'is-off');
        state.innerHTML = on ? esc(t('recording', 'Recording')) + ' <small>· ' + esc(leftText(left)) + ' left</small>' :
            esc(t('off', 'Not recording'));
        q('since').textContent = on ? 'started ' + clock(st.started) + ', stops by itself at ' + clock(st.until) :
            st.recorded ? size(st.size) + ' recorded' : '';
        q('head-stop').hidden = !on;

        var busy = S.busy;
        var html = '';
        if (on) {
            var total = (st.until - st.started) || 1;
            var pct = Math.min(100, Math.max(0, (now - st.started) / total * 100));
            html += '<div class="udl-meter" style="margin-top:0"><div class="udl-meter-head"><span>' + esc(leftText(left)) +
                ' left</span><span>ends ' + esc(clock(st.until)) + '</span></div>' +
                '<div class="udl-meter-bar is-time"><i style="width:' + pct.toFixed(1) + '%"></i></div></div>' +
                '<div class="udl-row" style="margin-top:14px"><span class="udl-label">Record for</span>' + seg() +
                '<button type="button" class="btn btn-default btn-sm" data-udl-act="start"' + (busy ? ' disabled' : '') + '>' +
                '<i class="fa fa-rotate-right fa-fw"></i> ' + esc(t('restart', 'Restart the timer')) + '</button>' +
                '<button type="button" class="btn btn-default btn-sm" data-udl-act="stop"' + (busy ? ' disabled' : '') + '>' +
                '<i class="fa fa-stop fa-fw"></i> ' + esc(t('stop', 'Stop now')) + '</button></div>';
        } else {
            html += '<div class="udl-row"><span class="udl-label">Record for</span>' + seg() +
                '<button type="button" class="btn btn-primary btn-sm" data-udl-act="start"' + (busy ? ' disabled' : '') + '>' +
                '<i class="fa fa-circle fa-fw"></i> ' + esc(t('start', 'Start recording')) + '</button></div>';
        }
        html += '<div class="udl-row" style="margin-top:16px"><span class="udl-label">Space for logs</span>' + sizes(st) + '</div>';
        var room = st.cap || Math.max(1, (st.size || 0) + Math.max(0, (st.free || 0) - (st.keep_free || 0)));
        var used = Math.min(100, (st.size || 0) / room * 100);
        html += '<div class="udl-meter"><div class="udl-meter-head"><span>Space used</span><span>' + size(st.size) +
            (st.cap ? ' of ' + size(st.cap) + ' (oldest dropped first)' : ', no limit') + '</span></div>' +
            '<div class="udl-meter-bar"><i style="width:' + used.toFixed(1) + '%"></i></div>' +
            '<div class="udl-meter-head" style="margin-top:6px"><span>' + (st.free !== null && st.free !== undefined ?
                size(st.free) + ' free on the disk' : '') + '</span><span>always leaves ' + size(st.keep_free) + ' free</span></div></div>' +
            '<div class="udl-msg' + (S.bad ? ' is-bad' : '') + '" data-udl="msg">' + esc(S.msg) + '</div>';
        put(q('record'), html);

        var job = st.job || {};
        var ex = '<label class="udl-switch-row"><span class="ush-switch ush-switch-sm"><input type="checkbox" data-udl="anon"' +
            (S.anon ? ' checked' : '') + '><span></span></span><span>' + esc(t('anon', 'Hide device addresses and names')) +
            '<small>IP and MAC addresses and device names become tokens like lan-ip-3, and your own allowed and blocked sites become counts. ' +
            'Turn it off only for someone you trust.</small></span></label>' +
            '<div class="udl-row" style="margin-top:14px">' +
            '<button type="button" class="btn btn-primary btn-sm" data-udl-act="export"' + (busy || job.running || !st.recorded ? ' disabled' : '') + '>' +
            '<i class="fa ' + (busy === 'export' || job.running ? 'fa-spinner fa-pulse' : 'fa-download') + ' fa-fw"></i> ' +
            esc(job.running ? 'Preparing… ' + (job.pct || 0) + ' %' : busy === 'export' ? 'Preparing…' : t('download', 'Download dev logs')) + '</button>' +
            '<button type="button" class="btn btn-default btn-sm" data-udl-act="clear"' + (busy || job.running || (!st.recorded && !(st.exports || []).length) ? ' disabled' : '') + '>' +
            '<i class="fa fa-trash-can fa-fw"></i> ' + esc(S.armed ? 'Click again to delete' : t('clear', 'Clear logs')) + '</button></div>';
        if (!st.recorded && !on) {
            ex += '<p class="udl-note">Nothing recorded yet. Start recording first.</p>';
        }
        if ((st.exports || []).length) {
            ex += '<ul class="udl-exports">' + st.exports.map(function (e) {
                return '<li><i class="fa fa-file-zipper fa-fw"></i><span title="' + esc(e.name) + '">' + esc(e.name) + '</span>' +
                    '<small>' + esc(size(e.size)) + ' · ' + esc(ago(e.t)) + '</small>' +
                    '<a class="btn btn-default btn-xs" href="' + API + 'download/' + encodeURIComponent(e.name) + '" download>' +
                    '<i class="fa fa-download"></i><span class="sr-only"> Download</span></a></li>';
            }).join('') + '</ul>';
        }
        put(q('export'), ex);

        var errs = st.errors || [];
        put(q('problems'), errs.length ? '<ul class="udl-problems">' + errs.map(function (e) {
            return '<li><b>' + esc(e.src || '?') + (e.cmd ? ' ' + esc(e.cmd) : '') + '</b><small>' + esc(e.t ? ago(e.t) : '') + '</small>' +
                '<code>' + esc(String(e.msg || e.kind || '').slice(0, 400)) + '</code></li>';
        }).join('') + '</ul>' : '<p class="udl-empty">' + esc(t('noProblems', 'No problems recorded.')) + '</p>');
    }

    /* ------------------------------------------------------------- loading */
    function tellTheme(st) {
        try {
            if (window.UniSense && window.UniSense.devlog) {
                window.UniSense.devlog.set({ on: st.on, until: st.until });
            }
        } catch (e) { /* the pill catches up on its own */ }
    }

    function load() {
        return ajax('GET', 'status').then(function (d) {
            S.failed = !(d && d.ok);
            if (d && d.ok) {
                var was = S.st && S.st.on;
                if (d.on && !S.picked && HOURS.indexOf(d.hours) !== -1) {
                    S.hours = d.hours;          /* back on the page while recording: show what runs */
                }
                S.st = d;
                S.at = Date.now();
                if (was !== d.on) {
                    tellTheme(d);
                }
                follow(d.job || {});
            }
            render();
        }).catch(function () {
            S.failed = true;
            render();
        });
    }

    /* the export is built in the background: ask again every 1.5 s, then download it */
    function follow(job) {
        clearTimeout(S.jobTimer);
        if (job.running) {
            S.jobTimer = setTimeout(load, 1500);
            return;
        }
        if (S.waiting && job.done) {
            S.waiting = false;
            if (job.ok && job.name) {
                download(job.name);
                S.msg = 'Your download has started (' + size(job.size) + ').';
                S.bad = false;
            } else {
                S.msg = job.error || 'The export did not finish.';
                S.bad = true;
            }
            render();
        }
    }

    function act(name, data, okMsg) {
        S.busy = name;
        S.msg = '';
        S.bad = false;
        render();
        return ajax('POST', name, data).then(function (d) {
            S.busy = '';
            if (d && d.ok) {
                if (d.on !== undefined) {
                    S.st = d;
                    tellTheme(d);
                }
                S.msg = okMsg || '';
            } else {
                S.msg = (d && d.error) || 'That did not work.';
                S.bad = true;
            }
            render();
            return d;
        }).catch(function (e) {
            S.busy = '';
            S.msg = 'That did not work (' + e.message + ').';
            S.bad = true;
            render();
        });
    }

    function download(name) {
        var a = document.createElement('a');
        a.href = API + 'download/' + encodeURIComponent(name);
        a.setAttribute('download', name);
        a.hidden = true;
        document.body.appendChild(a);
        a.click();
        a.remove();
    }

    root.addEventListener('click', function (e) {
        var h = e.target.closest('[data-udl-hours]');
        if (h) {
            S.hours = +h.getAttribute('data-udl-hours');
            S.picked = true;
            render();
            var again = root.querySelector('[data-udl-hours="' + S.hours + '"]');
            if (again) {
                again.focus();
            }
            return;
        }
        var z = e.target.closest('[data-udl-size]');
        if (z) {
            if (z.disabled || !S.st || +z.getAttribute('data-udl-size') === S.st.size_mb) {
                return;
            }
            var mb = +z.getAttribute('data-udl-size');
            act('size', { mb: String(mb) }, mb === 0 ? 'No limit: the logs keep growing while recording, but always leave ' +
                size(S.st.keep_free) + ' free on the disk.' : 'The logs keep up to ' + (mb >= 1000 ? mb / 1000 + ' GB' : mb + ' MB') + '.');
            return;
        }
        var b = e.target.closest('[data-udl-act]');
        if (!b || b.disabled) {
            return;
        }
        var what = b.getAttribute('data-udl-act');
        if (what !== 'clear' && S.armed) {
            clearTimeout(S.armed);
            S.armed = null;
        }
        if (what === 'start') {
            act('start', { hours: String(S.hours) }, 'Recording for ' + S.hours + (S.hours === 1 ? ' hour.' : ' hours.') +
                ' Now repeat what goes wrong; it stops by itself.');
        } else if (what === 'stop') {
            act('stop', {}, 'Recording stopped. Download the logs below.');
        } else if (what === 'clear') {
            if (!S.armed) {
                S.armed = setTimeout(function () {
                    S.armed = null;
                    render();
                }, 5000);
                render();
                return;
            }
            clearTimeout(S.armed);
            S.armed = null;
            act('clear', {}, 'Logs deleted.');
        } else if (what === 'export') {
            act('export', { anon: S.anon ? '1' : '0' }).then(function (d) {
                if (d && d.ok) {
                    S.waiting = true;
                    S.msg = '';
                    load();
                }
            });
        }
    });

    root.addEventListener('change', function (e) {
        if (e.target.matches('[data-udl="anon"]')) {
            S.anon = e.target.checked;
        }
    });

    build();
    load();
    setInterval(function () {
        if (document.hidden) {
            return;
        }
        if (Date.now() - S.at > POLL_MS) {
            load();
        } else {
            render();
        }
    }, 10000);
    document.addEventListener('visibilitychange', function () {
        if (!document.hidden) {
            load();
        }
    });
})();
