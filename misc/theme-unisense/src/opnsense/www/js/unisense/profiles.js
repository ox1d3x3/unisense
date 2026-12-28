/*
 * UniSense for OPNsense — Lobby: Shield, device profiles, new devices and notifications
 * (c) Ox1d3x3 — BSD 2-Clause License
 *
 * Three places on Shield's page:
 *   - the Profiles tab: groups of devices (picked from the Network Map) with
 *     stricter browsing, a bedtime, and pause
 *   - Overview: a "New devices" card when something joins the network
 *   - Settings: Notifications (ntfy and email)
 *
 * Data: /api/unisense/profiles/*, names from ARP and the Network Map.
 */
(function () {
    'use strict';

    var root = document.getElementById('upr');
    var newBox = document.getElementById('upr-new');
    var notifyBox = document.getElementById('upr-notify');
    if (!root) {
        return;
    }
    var API = '/api/unisense/profiles/';
    var POLL_MS = 30000;
    var S = { data: null, arp: {}, labels: {}, edit: null, filter: '', timer: null, busy: false };

    function t(k, d) {
        return root.getAttribute('data-t-' + k) || d;
    }

    function esc(v) {
        return String(v === undefined || v === null ? '' : v)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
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

    function fetchJson(url, ms) {
        var ctl = window.AbortController ? new AbortController() : null;
        var timer = ctl ? setTimeout(function () { ctl.abort(); }, ms || 30000) : null;
        return fetch(url, { credentials: 'same-origin', headers: { 'Accept': 'application/json' }, signal: ctl ? ctl.signal : undefined })
            .then(function (r) {
                return r.ok ? r.json().then(plain).catch(function () { return null; }) : null;
            }).catch(function () { return null; }).then(function (d) {
                clearTimeout(timer);
                return d;
            }).then(window.UniSenseSettled);
    }

    var SAVE = { sent: 0, open: 0 };           // changes sent so far, and those not answered yet

    function post(url, body) {
        var change = !/\/(report|test)$/.test(url) ? 1 : 0;
        SAVE.sent += change;
        SAVE.open += change;
        return new Promise(function (ready) {
            var resolve = function (d) {
                SAVE.open -= change;
                ready(d);
            };
            if (!window.jQuery) {
                resolve(null);
                return;
            }
            window.jQuery.ajax({
                url: url, type: 'POST', dataType: 'json', data: JSON.stringify(body || {}),
                contentType: 'application/json; charset=utf-8', global: false, timeout: 120000,
                success: function (d) { resolve(plain(d)); },
                error: function () { resolve(null); }
            });
        });
    }

    /* An answer that was asked for before a change was saved still has the old state: shown late, it would turn
       the switch back, and the next press would set the wrong thing. So it is asked for again, after the change. */
    function settled() {
        return new Promise(function (resolve) {
            (function wait() {
                if (SAVE.open) {
                    setTimeout(wait, 150);
                } else {
                    resolve();
                }
            }());
        });
    }

    function upToDate(question) {
        var n = SAVE.sent, was = SAVE.open;
        return question().then(function (d) {
            return was || n !== SAVE.sent ? settled().then(function () { return upToDate(question); }) : d;
        });
    }

    function ago(ts) {
        var s = Math.max(0, Date.now() / 1000 - ts);
        return s < 90 ? 'just now' : s < 5400 ? Math.round(s / 60) + ' min ago' : s < 129600 ? Math.round(s / 3600) + ' h ago' : Math.round(s / 86400) + ' days ago';
    }

    function when(ts) {
        var d = new Date(ts * 1000);
        var today = new Date();
        var time = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        return d.toDateString() === today.toDateString() ? time : d.toLocaleDateString([], { weekday: 'short' }) + ' ' + time;
    }

    /* ------------------------------------------------------------- devices */
    function hasMenu(path) {
        return !!document.querySelector('#mainmenu a[href^="' + path + '"]');
    }

    function rows(r) {
        return Array.isArray(r) ? r : ((r && r.rows) || []);
    }

    /* names like the Network Map: its own labels, then DHCP leases (Kea, Dnsmasq, ISC), then ARP */
    function loadNames() {
        return Promise.all([
            fetchJson('/api/diagnostics/interface/get_arp', 20000),
            fetchJson('/api/unisense/networkmap/search_device'),
            hasMenu('/ui/kea/') ? fetchJson('/api/kea/leases4/search') : Promise.resolve(null),
            hasMenu('/ui/dnsmasq/') ? fetchJson('/api/dnsmasq/leases/search') : Promise.resolve(null),
            hasMenu('/ui/dhcpv4/leases') ? fetchJson('/api/dhcpv4/leases/search_lease') : Promise.resolve(null)
        ]).then(function (r) {
            var labels = {};
            rows(r[1]).forEach(function (l) {
                if (l && l.mac && l.name) {
                    labels[String(l.mac).toLowerCase()] = l.name;
                }
            });
            var arp = {};
            var add = function (mac, ip, host, vendor) {
                mac = String(mac || '').toLowerCase();
                if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac)) {
                    return;
                }
                var a = arp[mac] || (arp[mac] = { ip: '', host: '', vendor: '' });
                host = String(host || '').replace(/\.$/, '');
                a.ip = a.ip || ip || '';
                a.host = a.host || (host && host !== '?' && host !== '*' ? host : '');
                a.vendor = a.vendor || vendor || '';
            };
            rows(r[0]).forEach(function (a) {
                if (a && !a.permanent) {
                    add(a.mac, a.ip, a.hostname, a.manufacturer);
                }
            });
            rows(r[2]).concat(rows(r[3])).forEach(function (l) {
                add(l.hwaddr, l.address, l.hostname, l.mac_info);
            });
            rows(r[4]).forEach(function (l) {
                add(l.mac, l.address, l.hostname, l.man);
            });
            S.arp = arp;
            S.labels = labels;
        });
    }

    function ipOf(mac) {
        var a = S.arp[mac];
        if (a && a.ip) {
            return a.ip;
        }
        var d = S.data && S.data.status.devices && S.data.status.devices[mac];
        var ips = (d && d.ips) || [];
        return ips.filter(function (i) { return i.indexOf(':') === -1; })[0] || ips[0] || '';
    }

    function nameOf(mac) {
        var a = S.arp[mac] || {};
        return S.labels[mac] || a.host || a.vendor || mac;
    }

    function allDevices() {
        var macs = {};
        Object.keys(S.arp).forEach(function (m) { macs[m] = true; });
        Object.keys((S.data && S.data.status.devices) || {}).forEach(function (m) { macs[m] = true; });
        Object.keys(S.labels).forEach(function (m) { macs[m] = true; });
        return Object.keys(macs).sort(function (a, b) {
            return nameOf(a).toLowerCase() < nameOf(b).toLowerCase() ? -1 : 1;
        });
    }

    /* ------------------------------------------------------------- load */
    function load() {
        var ask = function () { return fetchJson(API + 'get'); };
        return upToDate(ask).then(function (d) {
            if (d && d.settings) {
                d.status = d.status && d.status.ok ? d.status : { profiles: [], devices: {}, new: [], channels: [] };
                S.data = d;
            }
            renderAll();
        });
    }

    function renderAll() {
        render();
        renderNew();
        renderNotify();
    }

    function stateOf(p) {
        return ((S.data && S.data.status.profiles) || []).filter(function (x) { return x.uuid === p.uuid; })[0] || { state: 'on' };
    }

    function badge(st) {
        if (st.state === 'paused') {
            return '<span class="upr-st is-paused"><i class="fa fa-pause"></i> Paused ' +
                (st.until === -1 ? 'until you resume' : 'until ' + esc(when(st.until))) + '</span>';
        }
        if (st.state === 'bedtime') {
            return '<span class="upr-st is-bed"><i class="fa fa-moon"></i> Bedtime</span>';
        }
        return '<span class="upr-st is-on"><i class="fa fa-circle-check"></i> Online</span>';
    }

    /* ------------------------------------------------------------- the Profiles tab */
    function profileCard(p) {
        var st = stateOf(p);
        var devs = p.devices.length ? p.devices.map(function (m) {
            return '<span class="ush-chip" title="' + esc(m + (ipOf(m) ? ' · ' + ipOf(m) : '')) + '">' + esc(nameOf(m)) + '</span>';
        }).join('') : '<span class="utm-muted">No devices yet</span>';
        var rules = [];
        if (p.strict) {
            rules.push('<i class="fa fa-filter"></i> Stricter browsing');
        }
        if ((p.services || []).length) {
            /* what the firewall has put in place, not just what the clock says */
            var on = (st.services_applied || []).length > 0;
            rules.push('<i class="fa fa-ban"></i> Blocks ' + esc(svcNames(p.services)) +
                (p.svc_hours ? ' ' + esc(p.svc_from) + '–' + esc(p.svc_to) : '') +
                (p.svc_hours && on ? ' <span class="upr-now">now</span>' : ''));
        }
        if (p.bedtime) {
            rules.push('<i class="fa fa-moon"></i> Bedtime ' + esc(p.wd_from) + '–' + esc(p.wd_to) + ' school nights, ' + esc(p.we_from) + '–' + esc(p.we_to) + ' weekends' + (p.wifi_off ? ', off the Wi-Fi too' : ''));
        }
        var pause = st.state === 'paused' ?
            '<button type="button" class="btn btn-primary btn-xs" data-upr-pause="resume" data-uuid="' + esc(p.uuid) + '"><i class="fa fa-play"></i> Resume</button>' :
            '<span class="usr-approve"><button type="button" class="btn btn-default btn-xs" data-upr-menu aria-haspopup="menu"><i class="fa fa-pause"></i> Pause <i class="fa fa-caret-down"></i></button>' +
            '<span class="usr-menu" role="menu" hidden>' + [['1h', 'For 1 hour'], ['tomorrow', 'Until tomorrow morning'], ['forever', 'Until I resume']].map(function (x) {
                return '<button type="button" role="menuitem" data-upr-pause="' + x[0] + '" data-uuid="' + esc(p.uuid) + '">' + x[1] + '</button>';
            }).join('') + '</span></span>';
        return '<div class="utm-card ush-card upr-prof" data-upr-prof="' + esc(p.uuid) + '">' +
            '<div class="utm-card-head"><b><i class="fa fa-user-group"></i> ' + esc(p.name) + '</b>' + badge(st) + '</div>' +
            '<div class="ush-chips upr-devs">' + devs + '</div>' +
            (rules.length ? '<div class="upr-rules">' + rules.join('<span class="upr-dot">·</span>') + '</div>' : '') +
            '<div class="ush-row upr-acts">' + pause +
            '<button type="button" class="btn btn-default btn-xs" data-upr-edit="' + esc(p.uuid) + '"><i class="fa fa-pen"></i> Edit</button>' +
            '<button type="button" class="btn btn-default btn-xs" data-upr-del="' + esc(p.uuid) + '"><i class="fa fa-trash"></i> Delete</button></div></div>';
    }

    function svcNames(ids) {
        var cat = (S.data && S.data.services) || [];
        var names = ids.map(function (id) {
            var x = cat.filter(function (c) { return c.id === id; })[0];
            return x ? x.name : id;
        });
        return names.length > 3 ? names.slice(0, 3).join(', ') + ' +' + (names.length - 3) : names.join(', ');
    }

    /* the profile's own blocked services: a tile per app, and the hours they apply */
    function svcEditor(p) {
        var cat = (S.data && S.data.services) || [];
        var prov = S.data && S.data.provider;
        return '<div class="ush-field upr-svc"><span>Blocked services <small class="utm-muted" data-upr="svc-count">' +
            (p.services.length ? p.services.length + ' chosen' : 'none') + '</small></span>' +
            '<small class="upr-svc-help">Apps blocked for these devices only, on top of the ones blocked for everyone.' +
            (prov === 'adguard' ? ' In AdGuard Home they appear as a client named “UniSense profile: ' + esc(p.name || '…') + '”.' :
                prov === 'pihole' ? ' In Pi-hole they appear as a group named “UniSense profile: ' + esc(p.name || '…') + '”, with these devices as its clients.' :
                prov === 'technitium' ? ' In Technitium they appear as a group named “UniSense profile: ' + esc(p.name || '…') + '” in its Advanced Blocking app.' :
                prov === 'unbound' ? '' : ' Needs Privacy blocking (Unbound, AdGuard Home, Pi-hole or Technitium).') + '</small>' +
            '<div class="upv-svcs">' + cat.map(function (x) {
                var is = p.services.indexOf(x.id) !== -1;
                return '<button type="button" class="upv-svc' + (is ? ' is-on' : '') + '" data-upr-svc="' + esc(x.id) + '" aria-pressed="' + is + '">' +
                    '<span>' + esc(x.name) + '</span><i class="fa ' + (is ? 'fa-ban' : 'fa-plus') + ' upv-svc-state"></i></button>';
            }).join('') + '</div>' +
            '<label class="upr-inline"><input type="checkbox" data-upr-f="svc_hours"' + (p.svc_hours ? ' checked' : '') + '> Only between</label>' +
            '<div class="upr-svc-times"' + (p.svc_hours ? '' : ' hidden') + '>' + timeField('svc_from', 'From', p.svc_from) + timeField('svc_to', 'Until', p.svc_to) + '</div>' +
            '<small class="upr-svc-help">Every day; a time past midnight (21:00 until 07:00) runs into the next morning. Apps already open may keep working until they look up a new address, and a device can remember a blocked answer for up to an hour after the end.</small></div>';
    }

    function strictHelp() {
        var prov = S.data && S.data.provider;
        if (prov === 'adguard') {
            return 'Turns on AdGuard Home\'s Parental control (adult sites), Safe Browsing and Safe Search for these devices, on top of your home blocking. Games stay online.';
        }
        if (prov === 'pihole') {
            return 'Pi-hole has no stricter browsing of its own: this needs the built-in blocking, AdGuard Home or Technitium. Blocked services and allows still work with Pi-hole.';
        }
        if (prov === 'technitium') {
            return 'Adds hagezi\'s adult, gambling, social media and VPN / proxy lists to these devices\' group in Technitium\'s Advanced Blocking app, on top of your home blocking. Games stay online.';
        }
        return 'Also blocks adult sites, gambling, social media, and VPN or proxy apps, on top of your home blocking. Games stay online.' +
            (prov === 'unbound' ? '' : ' Needs Privacy blocking (Unbound, AdGuard Home or Technitium).');
    }

    function timeField(key, label, value) {
        return '<label class="ush-field upr-time"><span>' + label + '</span><input type="time" class="form-control" data-upr-f="' + key + '" value="' + esc(value) + '"></label>';
    }

    function editor() {
        var p = S.edit;
        var q = S.filter.toLowerCase();
        var list = allDevices().filter(function (m) {
            return !q || (nameOf(m) + ' ' + m + ' ' + ipOf(m)).toLowerCase().indexOf(q) !== -1 || p.devices.indexOf(m) !== -1;
        });
        return '<div class="utm-card ush-card upr-edit" data-upr="editor">' +
            '<div class="utm-card-head"><b><i class="fa fa-user-group"></i> ' + (p.uuid ? 'Edit profile' : 'New profile') + '</b></div>' +
            '<label class="ush-field"><span>Name</span><input type="text" class="form-control" maxlength="40" data-upr-f="name" value="' + esc(p.name) + '" placeholder="Kids"></label>' +
            '<div class="ush-field"><span>Devices <small class="utm-muted">' + p.devices.length + ' chosen</small></span>' +
            '<input type="search" class="form-control" data-upr="filter" placeholder="Find a device" value="' + esc(S.filter) + '">' +
            '<div class="upr-picker">' + (list.length ? list.map(function (m) {
                return '<label class="upr-pick"><input type="checkbox" data-upr-dev="' + esc(m) + '"' + (p.devices.indexOf(m) !== -1 ? ' checked' : '') + '>' +
                    '<span><b>' + esc(nameOf(m)) + '</b><small>' + esc(m) + (ipOf(m) ? ' · ' + esc(ipOf(m)) : '') + '</small></span></label>';
            }).join('') : '<div class="utm-empty">No devices found.</div>') + '</div></div>' +
            '<label class="upr-opt"><input type="checkbox" data-upr-f="strict"' + (p.strict ? ' checked' : '') + '><span><b>Stricter browsing</b>' +
            '<small>' + strictHelp() + '</small></span></label>' +
            svcEditor(p) +
            '<label class="upr-opt"><input type="checkbox" data-upr-f="bedtime"' + (p.bedtime ? ' checked' : '') + '><span><b>Bedtime</b>' +
            '<small>No Internet between these times.</small></span></label>' +
            '<div class="upr-times"' + (p.bedtime ? '' : ' hidden') + '>' +
            '<div><b class="upr-tlabel">School nights (Sun–Thu)</b>' + timeField('wd_from', 'From', p.wd_from) + timeField('wd_to', 'Until', p.wd_to) + '</div>' +
            '<div><b class="upr-tlabel">Weekends (Fri–Sat)</b>' + timeField('we_from', 'From', p.we_from) + timeField('we_to', 'Until', p.we_to) + '</div>' +
            (S.data.wifi || p.wifi_off ? '<label class="upr-opt upr-wifi"><input type="checkbox" data-upr-f="wifi_off"' + (p.wifi_off ? ' checked' : '') + '><span><b>Off the Wi-Fi too</b>' +
                '<small>They are disconnected and cannot join until the time is over. Needs an access point that UniSense may manage (Lobby, Wi-Fi).</small></span></label>' : '') + '</div>' +
            '<div class="ush-row"><button type="button" class="btn btn-primary btn-sm" data-upr="save"><i class="fa fa-check"></i> Save</button>' +
            '<button type="button" class="btn btn-default btn-sm" data-upr="cancel">Cancel</button><span class="ush-msg" data-upr="edit-msg"></span></div></div>';
    }

    function render() {
        var d = S.data;
        if (!d) {
            root.innerHTML = '<div class="utm-loading"><i class="fa fa-spinner fa-pulse fa-fw"></i></div>';
            return;
        }
        if (S.edit && root.querySelector('[data-upr="editor"]')) {
            return;                         // never rebuild a form while it is being filled in
        }
        var profs = d.settings.profiles;
        var html = '<div class="utm-card ush-card"><div class="utm-card-head"><b><i class="fa fa-user-group"></i> ' + esc(t('title', 'Profiles')) + '</b>' +
            '<button type="button" class="btn btn-primary btn-xs" data-upr="new"><i class="fa fa-plus"></i> New profile</button></div>' +
            '<p class="ush-help">' + esc(t('help', '')) + '</p>' +
            (profs.length || S.edit ? '' : '<div class="utm-empty">' + esc(t('none', 'No profiles yet.')) + '</div>') +
            '<div class="ush-msg" data-upr="msg"></div></div>';
        if (S.edit) {
            html += editor();
        }
        html += profs.map(profileCard).join('');
        var quar = d.settings.quarantine;
        if (quar.length) {
            html += '<div class="utm-card ush-card"><div class="utm-card-head"><b><i class="fa fa-ban"></i> Quarantined devices</b></div>' +
                '<p class="ush-help">These devices cannot reach the Internet until you let them back on.</p>' +
                quar.map(function (m) {
                    return '<div class="upr-line"><span class="utm-dev"><b>' + esc(nameOf(m)) + '</b><small>' + esc(m) + (ipOf(m) ? ' · ' + esc(ipOf(m)) : '') + '</small></span>' +
                        '<button type="button" class="btn btn-default btn-xs" data-upr-quar="' + esc(m) + '" data-on="0"><i class="fa fa-unlock"></i> Let back on</button></div>';
                }).join('') + '</div>';
        }
        var blocked = d.settings.blocked || [];
        if (blocked.length) {
            html += '<div class="utm-card ush-card"><div class="utm-card-head"><b><i class="fa fa-lock"></i> Blocked devices</b></div>' +
                '<p class="ush-help">Blocked from the Network Map: nothing gets through the firewall to or from these devices.</p>' +
                blocked.map(function (m) {
                    return '<div class="upr-line"><span class="utm-dev"><b>' + esc(nameOf(m)) + '</b><small>' + esc(m) + (ipOf(m) ? ' · ' + esc(ipOf(m)) : '') + '</small></span>' +
                        '<button type="button" class="btn btn-default btn-xs" data-upr-unblock="' + esc(m) + '"><i class="fa fa-lock-open"></i> Allow</button></div>';
                }).join('') + '</div>';
        }
        /* a refresh must not close a Pause menu the user has open */
        var open = root.querySelector('.upr-prof .usr-menu:not([hidden])');
        var openId = open && open.closest('[data-upr-prof]') ? open.closest('[data-upr-prof]').getAttribute('data-upr-prof') : '';
        root.innerHTML = html;
        if (openId) {
            var again = root.querySelector('[data-upr-prof="' + openId + '"] .usr-menu');
            if (again) {
                again.hidden = false;
            }
        }
    }

    function msg(text, cls, which) {
        var el = document.querySelector('[data-upr="' + (which || 'msg') + '"]');
        if (el) {
            el.textContent = text || '';
            el.className = 'ush-msg ' + (cls || '');
        }
    }

    function readEditor() {
        var p = S.edit;
        root.querySelectorAll('[data-upr-f]').forEach(function (el) {
            var k = el.getAttribute('data-upr-f');
            p[k] = el.type === 'checkbox' ? el.checked : el.value;
        });
        return p;
    }

    function saveProfile() {
        var p = readEditor();
        if (!p.name.trim()) {
            msg('Give the profile a name.', 'is-error', 'edit-msg');
            return;
        }
        msg('Saving…', '', 'edit-msg');
        post(API + 'save', { profile: p }).then(function (r) {
            if (r && r.result === 'saved') {
                S.edit = null;
                S.data.settings = r.settings;
                render();
                msg('Saved.', 'is-ok');
                setTimeout(load, 2500);      // the firewall applies it in the background
                return;
            }
            var v = r && r.validations ? Object.keys(r.validations).map(function (k) { return r.validations[k]; }).join(' ') : '';
            msg(v || (r && r.error) || 'Could not save.', 'is-error', 'edit-msg');
        });
    }

    function call(url, done, body) {
        if (S.busy) {
            return;
        }
        S.busy = true;
        msg('Saving…');
        post(url, body || {}).then(function (r) {
            S.busy = false;
            if (r && r.result === 'saved') {
                S.data.settings = r.settings;
                msg(done, 'is-ok');
                setTimeout(load, 1500);
            } else {
                msg((r && r.error) || 'Could not save.', 'is-error');
            }
            load();
        });
    }

    function closeMenus() {
        document.querySelectorAll('.upr-prof .usr-menu').forEach(function (m) { m.hidden = true; });
    }

    root.addEventListener('click', function (e) {
        var c = function (sel) { return e.target.closest && e.target.closest(sel); };
        var b;
        if ((b = c('[data-upr-menu]'))) {
            var menu = b.parentNode.querySelector('.usr-menu');
            var open = menu.hidden;
            closeMenus();
            menu.hidden = !open;
            return;
        }
        closeMenus();
        if (c('[data-upr="new"]')) {
            S.edit = { name: '', devices: [], strict: true, bedtime: false, wifi_off: false, wd_from: '21:00', wd_to: '06:30', we_from: '22:30', we_to: '08:00',
                services: [], svc_hours: false, svc_from: '21:00', svc_to: '07:00' };
            S.filter = '';
            render();
            root.querySelector('[data-upr-f="name"]').focus();
        } else if ((b = c('[data-upr-edit]'))) {
            var p = S.data.settings.profiles.filter(function (x) { return x.uuid === b.getAttribute('data-upr-edit'); })[0];
            S.edit = JSON.parse(JSON.stringify(p));
            S.edit.services = S.edit.services || [];
            S.filter = '';
            render();
        } else if ((b = c('[data-upr-svc]'))) {
            var id = b.getAttribute('data-upr-svc');
            var at = S.edit.services.indexOf(id);
            if (at === -1) {
                S.edit.services.push(id);
            } else {
                S.edit.services.splice(at, 1);
            }
            var is = at === -1;
            b.classList.toggle('is-on', is);
            b.setAttribute('aria-pressed', String(is));
            b.querySelector('.upv-svc-state').className = 'fa ' + (is ? 'fa-ban' : 'fa-plus') + ' upv-svc-state';
            root.querySelector('[data-upr="svc-count"]').textContent = S.edit.services.length ? S.edit.services.length + ' chosen' : 'none';
        } else if (c('[data-upr="cancel"]')) {
            S.edit = null;
            render();
        } else if (c('[data-upr="save"]')) {
            saveProfile();
        } else if ((b = c('[data-upr-del]'))) {
            if (b.getAttribute('data-sure') !== '1') {          // a second click deletes
                b.setAttribute('data-sure', '1');
                b.classList.add('upr-danger');
                b.innerHTML = '<i class="fa fa-trash"></i> Delete for good?';
                return;
            }
            call(API + 'del/' + encodeURIComponent(b.getAttribute('data-upr-del')), 'Deleted.');
        } else if ((b = c('[data-upr-pause]'))) {
            var mode = b.getAttribute('data-upr-pause');
            call(API + 'pause/' + encodeURIComponent(b.getAttribute('data-uuid')) + '/' + mode, mode === 'resume' ? 'Resumed.' : 'Paused.');
        } else if ((b = c('[data-upr-unblock]'))) {
            call(API + 'block', 'Allowed.', { mac: b.getAttribute('data-upr-unblock'), on: '0' });
        } else if ((b = c('[data-upr-quar]'))) {
            call(API + 'quarantine', 'Done.', { mac: b.getAttribute('data-upr-quar'), on: b.getAttribute('data-on') });
        }
    });
    root.addEventListener('change', function (e) {
        if (!S.edit) {
            return;
        }
        var dev = e.target.getAttribute('data-upr-dev');
        if (dev) {
            var i = S.edit.devices.indexOf(dev);
            if (e.target.checked && i === -1) {
                S.edit.devices.push(dev);
            } else if (!e.target.checked && i !== -1) {
                S.edit.devices.splice(i, 1);
            }
            var n = root.querySelector('[data-upr="editor"] .ush-field small');
            if (n) {
                n.textContent = S.edit.devices.length + ' chosen';
            }
        }
        if (e.target.getAttribute('data-upr-f') === 'bedtime') {
            root.querySelector('.upr-times').hidden = !e.target.checked;
        }
        if (e.target.getAttribute('data-upr-f') === 'svc_hours') {
            root.querySelector('.upr-svc-times').hidden = !e.target.checked;
        }
    });
    root.addEventListener('input', function (e) {
        if (e.target.getAttribute('data-upr') === 'filter') {
            readEditor();
            S.filter = e.target.value;
            var pos = e.target.selectionStart;
            var ed = root.querySelector('[data-upr="editor"]');
            var tmp = document.createElement('div');
            tmp.innerHTML = editor();
            ed.querySelector('.upr-picker').replaceWith(tmp.querySelector('.upr-picker'));
            e.target.setSelectionRange(pos, pos);
        }
    });

    /* ------------------------------------------------------------- new devices (Overview) */
    function renderNew() {
        if (!newBox || !S.data) {
            return;
        }
        var list = (S.data.status.new || []).slice().reverse();
        newBox.hidden = !list.length;
        if (!list.length) {
            newBox.innerHTML = '';
            return;
        }
        newBox.innerHTML = '<div class="utm-card ush-card upr-newcard"><div class="utm-card-head"><b><i class="fa fa-bell"></i> New devices</b>' +
            (list.length > 1 ? '<button type="button" class="btn btn-default btn-xs" data-upr-ack="all">All are mine</button>' : '') + '</div>' +
            '<p class="ush-help">These joined your network. If you do not know one, quarantine it: it stays on the Wi-Fi but cannot reach the Internet.</p>' +
            list.map(function (n) {
                var ip = ipOf(n.mac) || (n.ips || [])[0] || '';
                return '<div class="upr-line"><span class="utm-dev"><b>' + esc(nameOf(n.mac)) + '</b><small>' + esc(n.mac) + (ip ? ' · ' + esc(ip) : '') + ' · ' + esc(ago(n.t)) + '</small></span>' +
                    '<span class="usr-act"><button type="button" class="btn btn-default btn-xs" data-upr-ack="' + esc(n.mac) + '"><i class="fa fa-check"></i> It\'s mine</button>' +
                    '<button type="button" class="btn btn-default btn-xs upr-danger" data-upr-q="' + esc(n.mac) + '"><i class="fa fa-ban"></i> Quarantine</button></span></div>';
            }).join('') + '<div class="ush-msg" data-upr="new-msg"></div></div>';
    }

    if (newBox) {
        newBox.addEventListener('click', function (e) {
            var a = e.target.closest && e.target.closest('[data-upr-ack]');
            var q = e.target.closest && e.target.closest('[data-upr-q]');
            if (!a && !q) {
                return;
            }
            var mac = (a || q).getAttribute(a ? 'data-upr-ack' : 'data-upr-q');
            S.data.status.new = mac === 'all' ? [] : S.data.status.new.filter(function (n) { return n.mac !== mac; });
            renderNew();                     // at once; saved in the background
            post(API + (a ? 'ack' : 'quarantine'), a ? { mac: mac } : { mac: mac, on: '1' }).then(function (r) {
                load().then(function () {
                    if (!(r && (r.ok || r.result === 'saved'))) {
                        msg((r && r.error) || 'Could not save. Try again.', 'is-error');
                    }
                });
            });
        });
    }

    /* ------------------------------------------------------------- notifications (Settings) */
    function renderNotify() {
        if (!notifyBox || !S.data || notifyBox.querySelector('.upr-notify.is-open')) {
            return;                          // never rebuild the form while it is open
        }
        var n = S.data.settings.notify;
        var ch = S.data.status.channels || [];
        var field = function (key, label, type, ph) {
            return '<label class="ush-field"><span>' + label + '</span><input type="' + (type || 'text') + '" class="form-control" data-upr-n="' + key + '"' +
                (type === 'password' ? ' value="" autocomplete="new-password" placeholder="' + (n[key] ? 'saved (type to change)' : esc(ph || '')) + '"' :
                    ' value="' + esc(n[key]) + '" placeholder="' + esc(ph || '') + '"') + '></label>';
        };
        var sw = function (key, label) {
            return '<label class="upr-opt"><input type="checkbox" data-upr-n="' + key + '"' + (n[key] ? ' checked' : '') + '><span><b>' + label + '</b></span></label>';
        };
        notifyBox.innerHTML = '<div class="utm-card ush-card ush-sec upr-notify">' +
            '<div class="utm-card-head" role="button" tabindex="0" aria-expanded="false"><b><i class="fa fa-bell"></i> Notifications</b>' +
            '<span class="ush-sec-sum">' + (ch.length ? esc(ch.join(' + ')) : 'off') + '</span><i class="fa fa-chevron-down ush-sec-chev" aria-hidden="true"></i></div>' +
            '<p class="ush-help">Get a message on your phone or by email. At most one message per kind each hour; more are grouped. That something went offline, or is back, comes within minutes. The weekly report goes out once on its day.</p>' +
            '<div class="upr-ev">' + sw('ev_alerts', 'Security alerts: a known-bad address, or Suricata') + sw('ev_requests', 'Someone asked to unblock a website') +
            sw('ev_devices', 'A new device joined') + sw('newdevices', 'Watch for new devices (Overview card)') + '</div>' +
            '<div class="upr-weekly">' + sw('ev_weekly', 'Weekly report') +
            '<label class="ush-field upr-day"><span>Every</span><select class="form-control" data-upr-n="weekly_day" aria-label="Weekly report day">' +
            [['mon', 'Monday'], ['tue', 'Tuesday'], ['wed', 'Wednesday'], ['thu', 'Thursday'], ['fri', 'Friday'], ['sat', 'Saturday'], ['sun', 'Sunday']].map(function (o) {
                return '<option value="' + o[0] + '"' + ((n.weekly_day || 'mon') === o[0] ? ' selected' : '') + '>' + o[1] + '</option>';
            }).join('') + '</select></label><small class="utm-muted">at 08:00: the protection score, the week in numbers, devices to look at and what happened.</small>' +
            '<span class="upr-weekly-btns"><button type="button" class="btn btn-default btn-xs" data-upr="npreview"><i class="fa fa-eye"></i> Preview</button>' +
            '<button type="button" class="btn btn-default btn-xs" data-upr="nreport"><i class="fa fa-paper-plane"></i> Send it now</button></span></div>' +
            '<pre class="upr-report" data-upr="nreport-text" hidden></pre>' +
            '<h4 class="upr-h">Your phone <small class="utm-muted">with the free ntfy app</small></h4>' +
            '<div class="ush-row upr-phone"><button type="button" class="btn btn-' + (n.ntfy_url ? 'default' : 'primary') + ' btn-sm" data-upr="nphone"><i class="fa fa-mobile-screen"></i> ' +
            (n.ntfy_url ? 'Add another phone' : 'Set it up with a QR code') + '</button>' +
            '<button type="button" class="btn btn-default btn-sm" data-upr="nwatch"><i class="fa fa-binoculars"></i> Keep watch on devices</button></div>' +
            '<div class="upr-grid">' + field('ntfy_url', 'Topic address', 'url', 'https://ntfy.sh/your-secret-topic') + field('ntfy_token', 'Access token (optional)', 'password', 'tk_…') + '</div>' +
            '<h4 class="upr-h">Email</h4>' +
            '<div class="upr-grid">' + field('smtp_host', 'Mail server', 'text', 'smtp.gmail.com') + field('smtp_port', 'Port', 'number', '587') +
            '<label class="ush-field"><span>Security</span><select class="form-control" data-upr-n="smtp_security">' +
            [['starttls', 'STARTTLS'], ['ssl', 'SSL/TLS'], ['none', 'None']].map(function (o) {
                return '<option value="' + o[0] + '"' + (n.smtp_security === o[0] ? ' selected' : '') + '>' + o[1] + '</option>';
            }).join('') + '</select></label>' +
            field('smtp_user', 'User name', 'text', 'you@example.com') + field('smtp_pass', 'Password', 'password', 'app password') +
            field('smtp_from', 'From', 'email', 'firewall@example.com') + field('smtp_to', 'Send to', 'text', 'you@example.com') + '</div>' +
            '<div class="ush-row"><button type="button" class="btn btn-primary btn-sm" data-upr="nsave"><i class="fa fa-check"></i> Save</button>' +
            '<button type="button" class="btn btn-default btn-sm" data-upr="ntest"><i class="fa fa-paper-plane"></i> Send test</button>' +
            '<span class="ush-msg" data-upr="nmsg"></span></div></div>';
    }

    if (notifyBox) {
        notifyBox.addEventListener('click', function (e) {
            var head = e.target.closest && e.target.closest('.upr-notify > .utm-card-head');
            if (head) {
                var card = head.parentNode;
                var open = !card.classList.contains('is-open');
                card.classList.toggle('is-open', open);
                head.setAttribute('aria-expanded', open ? 'true' : 'false');
                return;
            }
            if (e.target.closest('[data-upr="nwatch"]')) {
                window.UniSenseAlerts.watch();
            } else if (e.target.closest('[data-upr="nphone"]')) {
                window.UniSenseAlerts.phone(function (r) {
                    /* the form may be open with changes not saved yet: only what the dialog saved is put into it */
                    var ch = S.data.status.channels || [];
                    S.data.settings = r.settings;
                    S.data.status.channels = ch.indexOf('ntfy') === -1 ? ch.concat('ntfy').sort() : ch;
                    notifyBox.querySelector('[data-upr-n="ntfy_url"]').value = r.settings.notify.ntfy_url;
                    notifyBox.querySelector('[data-upr-n="ntfy_token"]').placeholder = 'tk_…';
                    notifyBox.querySelector('.ush-sec-sum').textContent = S.data.status.channels.join(' + ');
                });
            } else if (e.target.closest('[data-upr="nsave"]')) {
                var body = {};
                notifyBox.querySelectorAll('[data-upr-n]').forEach(function (el) {
                    var k = el.getAttribute('data-upr-n');
                    body[k] = el.type === 'checkbox' ? el.checked : el.value;
                });
                msg('Saving…', '', 'nmsg');
                post(API + 'notify', { notify: body }).then(function (r) {
                    if (r && r.result === 'saved') {
                        S.data.settings = r.settings;
                        msg('Saved. Send a test to check it.', 'is-ok', 'nmsg');
                        notifyBox.querySelectorAll('input[type="password"]').forEach(function (el) {
                            el.value = '';
                            el.placeholder = 'saved (type to change)';
                        });
                        return;
                    }
                    var v = r && r.validations ? Object.keys(r.validations).map(function (k) { return r.validations[k]; }).join(' ') : '';
                    msg(v || (r && r.error) || 'Could not save.', 'is-error', 'nmsg');
                });
            } else if (e.target.closest('[data-upr="npreview"]')) {
                var pre = notifyBox.querySelector('[data-upr="nreport-text"]');
                if (!pre.hidden) {
                    pre.hidden = true;
                    return;
                }
                msg('Building the report…', '', 'nmsg');
                post(API + 'report', { send: 0 }).then(function (r) {
                    if (r && r.ok && r.body) {
                        pre.textContent = r.body;
                        pre.hidden = false;
                        msg('', '', 'nmsg');
                    } else {
                        msg((r && r.error) || 'Could not build the report.', 'is-error', 'nmsg');
                    }
                });
            } else if (e.target.closest('[data-upr="nreport"]')) {
                msg('Sending the report…', '', 'nmsg');
                post(API + 'report', { send: 1 }).then(function (r) {
                    if (r && r.results) {
                        msg(Object.keys(r.results).map(function (k) {
                            return k + ': ' + (r.results[k] === 'ok' ? 'sent' : r.results[k]);
                        }).join(' · '), r.ok ? 'is-ok' : 'is-error', 'nmsg');
                    } else {
                        msg((r && r.error) || 'Could not send.', 'is-error', 'nmsg');
                    }
                });
            } else if (e.target.closest('[data-upr="ntest"]')) {
                msg('Sending…', '', 'nmsg');
                post(API + 'test', {}).then(function (r) {
                    if (r && r.results) {
                        msg(Object.keys(r.results).map(function (k) {
                            return k + ': ' + (r.results[k] === 'ok' ? 'sent' : r.results[k]);
                        }).join(' · '), r.ok ? 'is-ok' : 'is-error', 'nmsg');
                    } else {
                        msg((r && r.error) || 'Could not send.', 'is-error', 'nmsg');
                    }
                });
            }
        });
        notifyBox.addEventListener('keydown', function (e) {
            if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('.upr-notify > .utm-card-head')) {
                e.preventDefault();
                e.target.click();
            }
        });
    }

    /* ------------------------------------------------------------- start */
    function poll() {
        clearTimeout(S.timer);
        S.timer = setTimeout(function () {
            if (!document.hidden && !S.edit) {
                load();
            }
            poll();
        }, POLL_MS);
    }

    window.UniSense = window.UniSense || {};
    window.UniSense.profilesShow = function () {
        loadNames().then(load);
    };

    loadNames().then(load).then(poll);
}());
