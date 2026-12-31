/*
 * UniSense for OPNsense — firewall updates, without leaving the page (window.UniSenseFirmware)
 * (c) ox1d3x3 — BSD 2-Clause License
 *
 *   open()   a window that looks for updates, lists every package with its old and new version,
 *            and installs all of them on one confirmed press
 *
 * Only the window is UniSense's. The work is done by OPNsense's own updater through its own API
 * (core/firmware: the calls of System > Firmware), so signatures, the order of the steps and the
 * privilege are OPNsense's. Around it:
 *   before   a restore point (System > Snapshots, on ZFS); without the one you asked for, nothing starts
 *   during   what it is doing, in words; the web server and the firewall may restart meanwhile
 *   after    the version that runs now, and one more look for what is left
 * Closing the window stops nothing: opened again, it finds the update that is running.
 */
(function () {
    'use strict';

    var API = '/api/core/firmware/';
    var S = null;                           /* the open window */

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

    /* what one window waits for ends with it: an answer for a window that was closed goes nowhere */
    function mine(work) {
        var me = S;
        return new Promise(function (ready) {
            work(function (v) {
                if (S && S === me) {
                    ready(v);
                }
            });
        });
    }

    /* -> { ok, code, d }: code 0 is "no answer at all", which is normal while something restarts */
    function ask(url, body) {
        return mine(function (ready) {
            var o = { url: url, type: body ? 'POST' : 'GET', dataType: 'json', global: false, cache: false, timeout: body ? 60000 : 15000,
                success: function (d, s, x) { ready({ ok: true, code: x.status, d: plain(d) }); },
                error: function (x) { ready({ ok: false, code: x.status === 200 ? 401 : x.status, d: null }); } };     // 200 that is no JSON: the sign-in page
            if (body) {
                o.contentType = 'application/json; charset=utf-8';
                o.data = JSON.stringify(body);
            }
            window.jQuery.ajax(o);
        });
    }

    function wait(ms) {
        return mine(function (ready) { setTimeout(ready, ms); });
    }

    function values(v) {
        return v && typeof v === 'object' ? Object.keys(v).map(function (k) { return v[k]; }) : [];
    }

    function mins(ms) {
        var s = Math.round(ms / 1000);
        return s < 60 ? s + ' s' : Math.floor(s / 60) + ' min ' + (s % 60) + ' s';
    }

    /* ------------------------------------------------------------- the window */
    function css() {
        if (!document.getElementById('unisense-firmware-css')) {
            var l = document.createElement('link');
            l.id = 'unisense-firmware-css';
            l.rel = 'stylesheet';
            l.href = '/ui/css/unisense/firmware.css?v=' + ((window.UniSense && window.UniSense.version) || Date.now());
            document.head.appendChild(l);
        }
    }

    var CLOSE = '<button type="button" class="btn btn-default" data-dismiss="modal">Close</button>';

    function show(html, foot) {
        S.body.innerHTML = html;
        S.foot.innerHTML = foot || CLOSE;
    }

    function btn(what, text, cls) {
        return '<button type="button" class="btn ' + (cls || 'btn-default') + '" data-ufw="' + what + '">' + text + '</button>';
    }

    function head(cls, icon, title, text) {
        return '<div class="ufw-head is-' + cls + '"><i class="fa ' + icon + '" aria-hidden="true"></i><div><b>' + title + '</b>' + (text ? '<p>' + text + '</p>' : '') + '</div></div>';
    }

    function logBox(log) {
        return '<details class="ufw-log"><summary>What the updater says</summary><pre>' + esc(String(log || '').slice(-60000)) + '</pre></details>';
    }

    function refused(code) {
        show(code === 403 ? head('warn', 'fa-lock', 'You may not update this firewall', 'It needs the privilege <b>System: Firmware</b>. An administrator gives it under System → Access.') :
            code === 401 ? head('warn', 'fa-right-to-bracket', 'You were signed out', 'Reload the page and sign in again.') :
                head('crit', 'fa-plug-circle-xmark', 'The firewall does not answer', 'Try again in a moment.'),
        CLOSE + (code === 403 ? '' : btn('reload', 'Reload the page', 'btn-primary')));
    }

    /* ------------------------------------------------------------- following a job */
    /* the first two lines of the log name a job and when it began: an old log is not taken for the new job's */
    function mark(log) {
        return String(log || '').split('\n').slice(0, 2).join('|');
    }

    /* what the updater is at, from its last lines */
    function doing(log) {
        var t = String(log || '').replace(/\r/g, '\n'), l = t.split('\n').filter(function (x) { return x.trim(); }), last = l[l.length - 1] || '', n = null;
        l.forEach(function (x) {
            var m = /\[(\d+)\/(\d+)\]\s*(\w+)/.exec(x);
            if (m) {
                n = { i: +m[1], of: +m[2], what: m[3] };
            }
        });
        var has = function (r) { return r.test(l.slice(-6).join('\n')); };
        if (has(/Installing (kernel|base)|Extracting (kernel|base)/i)) {
            return { text: 'Installing the operating system', pct: null };
        }
        if (has(/Fetching (kernel|base)/i)) {
            return { text: 'Downloading the operating system', pct: null };
        }
        if (has(/rc\.restart_webgui|Restarting web GUI|Starting web GUI/i)) {
            return { text: 'Restarting the web page', pct: null };
        }
        if (n && n.of) {
            var fetching = /^Fetch/i.test(n.what);
            var pkg = /\]\s*\w+\s+([A-Za-z0-9_.+-]+)/.exec(last);
            return { text: (fetching ? 'Downloading' : 'Installing') + ' package ' + n.i + ' of ' + n.of, sub: pkg ? pkg[1] : '', pct: (fetching ? 0 : 40) + Math.round((fetching ? 40 : 60) * n.i / n.of) };
        }
        return { text: 'Working', pct: null };
    }

    /* until the job is over: { end: 'done' | 'reboot' | 'lost' | 'denied', log }. No answer is no failure: the web server restarts in every update */
    function follow(before, paint) {
        var from = Date.now(), silent = 0, log = '';
        var step = function () {
            return ask(API + 'upgradestatus').then(function (r) {
                if (r.code === 401 || r.code === 403) {
                    return { end: 'denied', code: r.code, log: log };
                }
                if (!r.ok || !r.d) {
                    silent = silent || Date.now();
                    paint(log, true);
                    if (Date.now() - silent > 240000) {
                        return { end: 'lost', log: log };
                    }
                    return wait(2500).then(step);
                }
                silent = 0;
                /* a job needs a moment to begin; after 20 s without a sign of it, the log that is there is all there is */
                var fresh = mark(r.d.log) !== before || r.d.status === 'running' || Date.now() - from > 20000;
                if (fresh) {
                    log = r.d.log || log;
                    paint(log, false);
                    if (r.d.status === 'done' || r.d.status === 'reboot') {
                        return { end: r.d.status, log: log };
                    }
                }
                return wait(1000).then(step);
            });
        };
        return step();
    }

    /* when it began and its restore point, for a window that is opened again in the middle (this tab only) */
    function note(v) {
        try {
            if (v) {
                sessionStorage.setItem('unisense-firmware', JSON.stringify(v));
                return v;
            }
            v = JSON.parse(sessionStorage.getItem('unisense-firmware') || 'null');
            return v && Date.now() - v.began < 7200000 ? v : null;
        } catch (e) {
            return null;                        // a private window
        }
    }

    function start(what) {
        return ask(API + 'upgradestatus').then(function (r) {
            var before = mark(r.d && r.d.log);
            return ask(API + what, {}).then(function (x) {
                return { ok: x.ok && x.d && x.d.status === 'ok', code: x.code, before: before };
            });
        });
    }

    /* ------------------------------------------------------------- looking for updates */
    function check(why) {
        var from = Date.now();
        show(head('busy', 'fa-arrows-rotate fa-spin', why || 'Looking for updates', '<span data-ufw="line">The firewall asks OPNsense\'s mirror. This takes up to a minute.</span>'));
        return start('check').then(function (j) {
            return j.ok ? look(j.before, from) : refused(j.code);
        });
    }

    function look(before, from) {
        return follow(before, function (log, silent) {
            var el = S.body.querySelector('[data-ufw="line"]');
            if (el) {
                el.textContent = silent ? 'Waiting for an answer…' : (Date.now() - from > 45000 ? 'Still looking. A slow mirror can take a few minutes.' : 'The firewall asks OPNsense\'s mirror. This takes up to a minute.');
            }
        }).then(function (r) {
            return r.end === 'denied' ? refused(r.code) : r.end === 'lost' ? refused(0) : result(r.log);
        });
    }

    var GROUPS = [
        ['gone', 'Will be removed', 'No longer needed or no longer offered. Look here before you go on.'],
        ['system', 'Operating system', ''], ['opnsense', 'OPNsense', ''], ['plugin', 'Plugins', ''], ['other', 'Other packages', '']];

    /* what a package is, by its name */
    function group(p) {
        return p.gone ? 'gone' : /^(base|kernel|packages)$/.test(p.name) ? 'system' : /^os-/.test(p.name) ? 'plugin' : /^opnsense/.test(p.name) ? 'opnsense' : 'other';
    }

    /* OPNsense's answer -> { kind: 'none' | 'update' | 'upgrade' | 'error', pkgs, ... } */
    function read(d) {
        var gone = {}, kind = d.status;
        values(d.remove_packages).forEach(function (p) { gone[p.name] = true; });
        var pkgs = values(kind === 'upgrade' ? d.all_sets : d.all_packages).map(function (p) {
            return { name: String(p.name), old: String(p.old || ''), now: String(p.new || ''), why: String(p.reason || ''), repo: String(p.repository || ''), gone: !!gone[p.name] };
        });
        var own = pkgs.filter(function (p) { return p.name === d.product_target || p.name === d.product_id; })[0];
        var prod = d.product || {};
        return { kind: kind, pkgs: pkgs, msg: d.status_msg || '', reboot: String(d.status_reboot) === '1', version: String(d.product_version || prod.product_version || ''),
            target: kind === 'upgrade' ? String(d.upgrade_major_version || '') : own && !own.gone ? own.now : '', note: String(d.upgrade_major_message || ''), checked: !!prod.product_check || !!d.last_check };
    }

    function result(log) {
        return ask(API + 'status').then(function (r) {
            if (!r.ok || !r.d) {
                return refused(r.code);
            }
            var u = S.u = read(r.d);
            told();
            if (u.kind === 'none' && u.checked) {
                show(head('ok', 'fa-circle-check', 'This firewall is up to date', 'OPNsense ' + esc(u.version) + ', every package at its newest version.' + (S.did ? ' ' + S.did : '')),
                    CLOSE + btn('check', '<i class="fa fa-arrows-rotate"></i> Check again'));
                return null;
            }
            if ((u.kind === 'update' || u.kind === 'upgrade') && u.pkgs.length) {
                return offer(u);
            }
            show(head('crit', 'fa-triangle-exclamation', 'Could not look for updates', esc(u.msg || 'The updater ended without an answer.') +
                ' Is the Internet up, and the mirror under <a href="/ui/core/firmware#settings">System → Firmware → Settings</a> right?') + logBox(log), CLOSE + btn('check', 'Try again', 'btn-primary'));
            return null;
        });
    }

    /* the dashboard card asks what is known, without a question to the firewall */
    function told() {
        document.dispatchEvent(new CustomEvent('unisense:firmware', { detail: { kind: S.u.kind, count: S.u.pkgs.length, target: S.u.target } }));
    }

    function row(p) {
        var tag = p.repo && !/^opnsense$/i.test(p.repo) ? '<em title="Not from OPNsense: from the repository ' + esc(p.repo) + '">' + esc(p.repo) + '</em>' : '';
        return '<li><b>' + esc(p.name) + tag + '</b><span>' + (p.gone ? esc(p.old) : p.old && p.old !== p.now && /\d/.test(p.old) ? esc(p.old) + ' <i class="fa fa-arrow-right" aria-label="to"></i> <strong>' + esc(p.now) + '</strong>' :
            '<strong>' + esc(p.now) + '</strong> <small>' + esc(p.why) + '</small>') + '</span></li>';
    }

    /* ------------------------------------------------------------- what there is, and the button */
    function offer(u) {
        var major = u.kind === 'upgrade', n = u.pkgs.length, bytes = /([\d.,]+)\s*([KMGT])i?B/.exec(u.msg);
        var by = {};
        u.pkgs.forEach(function (p) { (by[group(p)] = by[group(p)] || []).push(p); });
        S.armed = 0;
        show(head(major ? 'warn' : 'new', 'fa-circle-up', major ? 'OPNsense ' + esc(u.target) + ' is out: a new major version' : (u.target ? 'OPNsense ' + esc(u.target) + ': ' : '') + n + (n === 1 ? ' package to update' : ' packages to update'),
            'You have ' + esc(u.version) + '.' + (major ? ' The firewall downloads the whole system and restarts more than once.' :
                u.reboot ? ' The firewall restarts at the end: the Internet is away for a few minutes.' : ' No restart needed. The web page is away for a moment.')) +
            (major && u.note ? '<details class="ufw-notes" open><summary>Read this first</summary><div data-ufw="major"></div></details>' : '') +
            '<div data-ufw="safe"></div>' +
            (u.target ? '<details class="ufw-notes" data-ufw="notes"><summary>What is new in ' + esc(u.target) + '</summary><div data-ufw="changes"><i class="fa fa-spinner fa-pulse"></i></div></details>' : '') +
            '<div class="ufw-pkgs">' + GROUPS.filter(function (g) { return by[g[0]]; }).map(function (g) {
                return '<details class="is-' + g[0] + '" open><summary>' + g[1] + ' <span>' + by[g[0]].length + '</span></summary>' + (g[2] ? '<p>' + g[2] + '</p>' : '') +
                    '<ul>' + by[g[0]].map(row).join('') + '</ul></details>';
            }).join('') + '</div>',
        '<span class="ufw-size">' + (bytes ? bytes[1] + ' ' + bytes[2] + 'B to download' : '') + '</span>' + CLOSE + btn('go', major ? 'Upgrade to ' + esc(u.target) : 'Update everything', 'btn-primary'));
        if (major && u.note) {
            S.body.querySelector('[data-ufw="major"]').appendChild(clean(u.note));
        }
        var notes = S.body.querySelector('[data-ufw="notes"]');
        if (notes) {
            notes.addEventListener('toggle', function () {
                if (notes.open && !notes.dataset.asked) {
                    notes.dataset.asked = '1';
                    changes(u.target, notes.querySelector('[data-ufw="changes"]'));
                }
            });
        }
        return safe();
    }

    /* OPNsense's release notes are HTML: only text, lists, headings and links to websites get through */
    function clean(html) {
        var KEEP = /^(H[1-6]|P|UL|OL|LI|B|STRONG|I|EM|CODE|PRE|BR|BLOCKQUOTE|A)$/;
        var walk = function (from, to) {
            Array.prototype.forEach.call(from.childNodes, function (n) {
                if (n.nodeType === 3) {
                    to.appendChild(document.createTextNode(n.nodeValue));
                } else if (n.nodeType === 1 && !/^(SCRIPT|STYLE|TEMPLATE|IFRAME|OBJECT|SVG|MATH)$/i.test(n.nodeName)) {
                    var el = to;
                    if (KEEP.test(n.nodeName)) {
                        el = document.createElement(n.nodeName);
                        if (n.nodeName === 'A') {
                            var href = n.getAttribute('href') || '';
                            if (/^https?:\/\//i.test(href)) {
                                el.href = href;
                                el.target = '_blank';
                                el.rel = 'noopener noreferrer';
                            }
                        }
                        to.appendChild(el);
                    }
                    walk(n, el);
                }
            });
        };
        var out = document.createElement('div');
        walk(new DOMParser().parseFromString(String(html), 'text/html').body, out);
        return out;
    }

    function changes(version, el) {
        return ask(API + 'changelog/' + encodeURIComponent(version), {}).then(function (r) {
            el.textContent = '';
            if (r.d && r.d.status === 'ok' && r.d.html) {
                el.appendChild(clean(r.d.html));
            } else {
                el.innerHTML = 'No release notes for this version yet. <a href="https://forum.opnsense.org/index.php?board=11.0" target="_blank" rel="noopener noreferrer">OPNsense\'s announcements</a> may have them.';
            }
        });
    }

    /* ------------------------------------------------------------- the restore point */
    function safe() {
        return ask('/api/core/snapshots/is_supported').then(function (r) {
            var el = S.body.querySelector('[data-ufw="safe"]');
            el.innerHTML = r.d && r.d.supported ? '<label class="ufw-safe"><input type="checkbox" data-ufw="point" checked> <span><b>Make a restore point first</b>If the new version misbehaves, choose it under System → Snapshots and restart: everything is as it was before the update.</span></label>' :
                '<p class="ufw-safe is-none"><i class="fa fa-circle-info" aria-hidden="true"></i><span><b>No restore point on this firewall</b>' +
                (r.code === 403 ? 'Your account may not make one (System: Snapshots).' : 'It needs the ZFS file system.') + ' Keep a copy of your configuration: <a href="/ui/core/backup/restore" target="_blank" rel="noopener">System → Configuration → Backups</a>.</span></p>';
        });
    }

    function restorePoint(u) {
        var d = new Date(), two = function (n) { return (n < 10 ? '0' : '') + n; };
        var name = 'before-update-' + d.getFullYear() + two(d.getMonth() + 1) + two(d.getDate()) + '-' + two(d.getHours()) + two(d.getMinutes()) + two(d.getSeconds());
        return ask('/api/core/snapshots/add', { name: name, note: 'UniSense: OPNsense ' + u.version + ', before the update' + (u.target ? ' to ' + u.target : '') }).then(function () {
            return ask('/api/core/snapshots/search');           // believed when it is in the list
        }).then(function (r) {
            return r.d && (r.d.rows || []).some(function (x) { return x.name === name; }) ? name : '';
        });
    }

    /* ------------------------------------------------------------- installing */
    function steps(at, extra) {
        var u = S.u || {}, list = [];
        if (S.point !== undefined) {
            list.push(['point', 'Restore point', S.point || '']);
        }
        list.push(['install', 'Download and install', '']);
        if (u.reboot || S.reboots) {
            list.push(['restart', 'Restart', '']);
        }
        list.push(['verify', 'Check the result', '']);
        var now = list.map(function (x) { return x[0]; }).indexOf(at);
        return '<ol class="ufw-steps">' + list.map(function (x, i) {
            return '<li class="' + (i < now ? 'is-done' : i === now ? 'is-now' : '') + '"><i class="fa ' + (i < now ? 'fa-check' : i === now ? 'fa-spinner fa-pulse' : 'fa-circle') + '" aria-hidden="true"></i><div><b>' + x[1] + '</b>' +
                (i === now ? extra || '' : x[2] ? '<span>' + esc(x[2]) + '</span>' : '') + '</div></li>';
        }).join('') + '</ol>';
    }

    var LIVE = '<span data-ufw="line">Starting…</span><span class="ufw-bar" data-ufw="bar" role="progressbar" aria-label="Progress"><i></i></span>';
    var STAY = '<p class="ufw-stay">Keep the power on. You can close this window: the update goes on, and you find it here again.</p>';

    function go() {
        var u = S.u, box = S.body.querySelector('[data-ufw="point"]'), b = S.foot.querySelector('[data-ufw="go"]');
        if (!u || !b || b.disabled) {
            return null;
        }
        if (!S.armed || Date.now() - S.armed > 8000) {
            S.armed = Date.now();
            b.textContent = u.reboot || u.kind === 'upgrade' ? 'Restarts the firewall: press again' : 'Press again to start';
            b.className = 'btn btn-warning';
            setTimeout(function () {
                if (S && b.isConnected && Date.now() - S.armed >= 8000) {
                    b.textContent = u.kind === 'upgrade' ? 'Upgrade to ' + u.target : 'Update everything';
                    b.className = 'btn btn-primary';
                }
            }, 8100);
            return null;
        }
        b.disabled = true;
        S.began = Date.now();
        S.point = undefined;
        if (!box || !box.checked) {
            return install();
        }
        S.point = '';
        show(steps('point', '<span>Making it…</span>') + '<p class="ufw-stay">Leave this window open until the update has begun.</p>', CLOSE);
        return restorePoint(u).then(function (name) {
            if (!name) {
                show(head('crit', 'fa-triangle-exclamation', 'No restore point, so nothing was updated', 'OPNsense could not make it. Is the disk nearly full? Old ones can be deleted under <a href="/ui/core/snapshots">System → Snapshots</a>.'),
                    CLOSE + btn('check', 'Back to the list', 'btn-primary'));
                return null;
            }
            S.point = name;
            return install();
        });
    }

    function install() {
        var what = S.u.kind === 'upgrade' ? 'upgrade' : 'update';
        note({ began: S.began, point: S.point, reboot: S.u.reboot });
        show(steps('install', LIVE) + STAY + logBox(''), CLOSE);
        return start(what).then(function (j) {
            return j.ok ? track(j.before) : refused(j.code);
        });
    }

    function track(before) {
        return follow(before, function (log, silent) {
            var d = doing(log), bar = S.body.querySelector('[data-ufw="bar"]'), pre = S.body.querySelector('.ufw-log pre');
            S.body.querySelector('[data-ufw="line"]').textContent = silent ? 'The web page restarts, that is part of it…' : d.text + (d.sub ? ': ' + d.sub : '');
            bar.classList.toggle('is-vague', d.pct === null || silent);
            if (d.pct !== null) {
                bar.firstChild.style.transform = 'scaleX(' + d.pct / 100 + ')';
            }
            if (pre && pre.textContent !== log) {
                var low = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 4;
                pre.textContent = String(log).slice(-60000);
                if (low) {
                    pre.scrollTop = pre.scrollHeight;
                }
            }
        }).then(function (r) {
            if (r.end === 'denied') {
                return refused(r.code);
            }
            if (/Partial update failure detected|The upgrade was aborted/i.test(r.log)) {
                show(head('crit', 'fa-triangle-exclamation', 'The update stopped before the end', 'The firewall goes on with what it has. OPNsense advises to start the update again, which finishes most of these.' +
                    (S.point ? ' Your restore point is <b>' + esc(S.point) + '</b>.' : '')) + logBox(r.log), CLOSE + btn('check', 'Look again', 'btn-primary'));
                return null;
            }
            /* no answer for minutes: most likely it restarts already and the last word was missed */
            return r.end === 'done' ? verify() : restart(r.end === 'reboot');
        });
    }

    /* the firewall is on its way down: wait until it has been up for less time than we have been waiting */
    function restart(sure) {
        var from = Date.now();
        S.reboots = true;
        show(steps('restart', '<span data-ufw="line">The firewall restarts. The Internet is away until it is back.</span>') + '<p class="ufw-stay">Keep the power on. This window waits for the firewall.</p>', CLOSE);
        var line = function (t) {
            var el = S.body.querySelector('[data-ufw="line"]');
            if (el) {
                el.innerHTML = t;
            }
        };
        var step = function () {
            return ask('/api/diagnostics/system/system_time').then(function (r) {
                var up = r.d && r.d.uptime ? secs(r.d.uptime) : null, gone = (Date.now() - from) / 1000;
                if (r.code === 401 || (up !== null && up < gone + 60)) {
                    S.back = true;
                    return r.code === 401 ? signIn() : wait(4000).then(verify);
                }
                if (!sure && r.ok) {
                    return track('');               // it was only the web page that was away
                }
                if (gone > 900) {
                    line('Not back after 15 minutes. ' + (S.point ? 'Look at a screen on the firewall. Its start menu lists boot environments: <b>' + esc(S.point) + '</b> is the state before the update.' : 'Look at a screen on the firewall, or turn it off and on.'));
                } else if (gone > 240) {
                    line('Still waiting, ' + mins(Date.now() - from) + '. A big update takes its time, sometimes with a second restart.');
                }
                return wait(3000).then(step);
            });
        };
        return wait(8000).then(step);
    }

    /* "12 days 06:41:12", "00:01:12" */
    function secs(t) {
        var d = /(\d+)\s*day/.exec(t), h = /(\d+):(\d\d):(\d\d)/.exec(t);
        return h ? (d ? +d[1] * 86400 : 0) + +h[1] * 3600 + +h[2] * 60 + +h[3] : null;
    }

    function signIn() {
        show(head('ok', 'fa-circle-check', 'The firewall is back', 'You were signed out by the restart. Sign in, and press Check now once more to see whether anything is left.'), btn('reload', 'Sign in', 'btn-primary'));
    }

    function verify() {
        S.did = (S.began ? 'Updated in ' + mins(Date.now() - S.began) : 'Updated') + (S.point ? '. Restore point: ' + esc(S.point) + ' (System → Snapshots; delete it when all is well)' : '') + '.';
        return check('Installed. Looking whether anything is left');
    }

    /* ------------------------------------------------------------- open */
    function open() {
        if (S) {
            return;
        }
        css();
        var el = document.createElement('div'), $ = window.jQuery;
        el.className = 'modal fade ufw';
        el.tabIndex = -1;
        el.setAttribute('role', 'dialog');
        el.setAttribute('aria-label', 'Firewall updates');
        el.innerHTML = '<div class="modal-dialog"><div class="modal-content"><div class="modal-header"><button type="button" class="close" data-dismiss="modal" aria-label="Close"><span aria-hidden="true">&times;</span></button>' +
            '<h4 class="modal-title">Firewall updates</h4></div><div class="modal-body" aria-live="polite"></div><div class="modal-footer"></div></div></div>';
        document.body.appendChild(el);
        S = { el: el, body: el.querySelector('.modal-body'), foot: el.querySelector('.modal-footer') };
        el.addEventListener('click', function (e) {
            var b = e.target.closest('button[data-ufw]'), k = b && b.getAttribute('data-ufw');
            if (k === 'go') {
                go();
            } else if (k === 'check') {
                S.did = '';
                check();
            } else if (k === 'reload') {
                window.location.reload();
            }
        });
        $(el).on('hidden.bs.modal', function () { S = null; el.remove(); }).modal({ backdrop: 'static' });
        show(head('busy', 'fa-arrows-rotate fa-spin', 'Looking for updates', '<span data-ufw="line">One moment…</span>'));
        /* a job of OPNsense's updater that already runs is followed, not started again */
        ask(API + 'running').then(function (r) {
            if (!r.ok) {
                return refused(r.code);
            }
            if (!r.d || r.d.status !== 'busy') {
                return check();
            }
            return ask(API + 'upgradestatus').then(function (x) {
                var job = (/GOT REQUEST TO ([A-Z ]+?)\*/.exec((x.d && x.d.log) || '') || [])[1] || '';
                if (/^CHECK/.test(job)) {
                    return look('', Date.now());
                }
                var was = /^(UPDATE|UPGRADE)$/.test(job) ? note() : null;
                S.u = { kind: job === 'UPGRADE' ? 'upgrade' : 'update', pkgs: [], reboot: was ? was.reboot : false };
                S.began = was ? was.began : 0;
                S.point = was ? was.point : undefined;
                show((/^(UPDATE|UPGRADE)$/.test(job) ? '' : head('busy', 'fa-gears', 'OPNsense\'s updater is busy with something else', 'It is followed here until it is done.')) + steps('install', LIVE) + STAY + logBox(''), CLOSE);
                return track('');
            });
        });
    }

    window.UniSenseFirmware = { open: open, read: read, doing: doing, secs: secs, clean: clean };
}());
