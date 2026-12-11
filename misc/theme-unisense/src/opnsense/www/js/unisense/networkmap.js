/*
 * UniSense for OPNsense — Lobby: Network Map
 * (c) ox1d3x3 — BSD 2-Clause License
 *
 * Builds a live topology (internet -> firewall -> networks -> devices) from
 * core APIs only:
 *   /api/interfaces/overview/interfaces_info   interfaces, addresses, gateways
 *   /api/routes/gateway/status                 gateway health
 *   /api/diagnostics/interface/get_arp         who is online (IPv4)
 *   /api/kea/leases4/search                    hostnames (Kea, optional)
 *   /api/dnsmasq/leases/search                 hostnames (Dnsmasq, optional)
 *   /api/dhcpv4/leases/search_lease            hostnames (ISC DHCP, optional)
 *   /api/diagnostics/traffic/top/<ifs>         live per-host traffic (optional)
 *   /api/unisense/networkmap/*                 custom device names and icons
 *
 * Optional sources are read with fetch() so a missing service or plugin never
 * triggers the GUI's global ajax error dialog. Every value from the network
 * (hostnames, labels, vendors) is HTML-escaped before it is rendered.
 */
(function () {
    'use strict';

    var root = document.getElementById('usn');
    if (!root) {
        return;
    }

    /* ------------------------------------------------------------ strings */
    var T = {};
    Object.keys(root.dataset).forEach(function (k) {
        if (k.indexOf('t') === 0 && k.length > 1) {
            var key = k.charAt(1).toLowerCase() + k.slice(2);
            T[key] = root.dataset[k];
        }
    });
    function t(key, fallback) {
        return T[key] || fallback;
    }

    /* -------------------------------------------------------------- icons */
    var ICONS = {
        laptop: 'fa-laptop',
        desktop: 'fa-desktop',
        mobile: 'fa-mobile-screen-button',
        tablet: 'fa-tablet-screen-button',
        tv: 'fa-tv',
        game: 'fa-gamepad',
        server: 'fa-server',
        nas: 'fa-hard-drive',
        printer: 'fa-print',
        camera: 'fa-video',
        ap: 'fa-wifi',
        switch: 'fa-network-wired',
        router: 'fa-route',
        iot: 'fa-lightbulb',
        speaker: 'fa-volume-high',
        watch: 'fa-clock',
        car: 'fa-car',
        other: 'fa-circle-question'
    };
    var ICON_LABELS = {
        laptop: 'Laptop', desktop: 'Desktop', mobile: 'Phone', tablet: 'Tablet', tv: 'TV / media',
        game: 'Console', server: 'Server', nas: 'NAS', printer: 'Printer', camera: 'Camera',
        ap: 'Access point', switch: 'Switch', router: 'Router', iot: 'Smart home', speaker: 'Speaker',
        watch: 'Wearable', car: 'Car', other: 'Other'
    };

    /* first match wins; tested against "hostname vendor" (lower case) */
    var GUESS = [
        [/iphone|android|pixel|galaxy|oneplus|redmi|xiaomi.*(phone|mi)|huawei-p|oppo|vivo|motorola|moto[- ]/, 'mobile'],
        [/ipad|tab[- ]?s\d|kindle|fire[- ]?tab|surface go/, 'tablet'],
        [/watch|fitbit|garmin/, 'watch'],
        [/macbook|laptop|thinkpad|notebook|xps|zenbook|surface/, 'laptop'],
        [/imac|mac[- ]?mini|mac[- ]?studio|desktop|-pc\b|\bpc\b|workstation/, 'desktop'],
        [/xbox|playstation|ps[45]\b|nintendo|switch-?oled|steamdeck|steam-deck|sony interactive/, 'game'],
        [/apple[- ]?tv|appletv|roku|chromecast|shield|firetv|fire[- ]?tv|bravia|webos|lg[- ]?tv|samsung[- ]?tv|tizen|\btv\b|hisense|tcl/, 'tv'],
        [/sonos|homepod|echo|alexa|nest[- ]?(mini|audio|hub)|bose|speaker/, 'speaker'],
        [/printer|laserjet|officejet|deskjet|epson|brother|canon|lexmark|kyocera|xerox|ricoh/, 'printer'],
        [/synology|qnap|\bnas\b|truenas|unraid|asustor|terramaster|zimaos|casaos/, 'nas'],
        [/cam\b|camera|hikvision|dahua|reolink|amcrest|axis comm|wyze|eufy|arlo|doorbell|nvr|frigate/, 'camera'],
        [/\bap\b|access[- ]?point|unifi|ubiquiti|aruba|ruckus|eap\d|deco|omada|mikrotik/, 'ap'],
        [/switch|netgear|tp-?link|d-?link|zyxel|cisco/, 'switch'],
        [/router|openwrt|gl-?inet|fritz|asus-?rt/, 'router'],
        [/espressif|tuya|shelly|sonoff|tasmota|hue|philips lighting|lifx|wiz|nest|ring|ecobee|smart|esp32|esp8266|home[- ]?assistant|zigbee|tado/, 'iot'],
        [/proxmox|esxi|vmware|server|srv|docker|kube|raspberry|pi-?hole|nuc/, 'server'],
        [/tesla|car\b/, 'car'],
        [/apple/, 'laptop']
    ];

    function guessIcon(dev) {
        var hay = ((dev.hostname || '') + ' ' + (dev.vendor || '')).toLowerCase();
        for (var i = 0; i < GUESS.length; i++) {
            if (GUESS[i][0].test(hay)) {
                return GUESS[i][1];
            }
        }
        return 'other';
    }

    /* ------------------------------------------------------------ helpers */
    function esc(v) {
        return String(v === undefined || v === null ? '' : v)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    function normMac(m) {
        m = String(m || '').trim().toLowerCase().replace(/-/g, ':');
        return /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(m) ? m : '';
    }

    function ipSortKey(ip) {
        var p = String(ip || '').split('.');
        if (p.length !== 4) {
            return Number.MAX_SAFE_INTEGER;
        }
        return ((+p[0] * 256 + +p[1]) * 256 + +p[2]) * 256 + +p[3];
    }

    function fmtBits(bits) {
        bits = +bits || 0;
        var units = ['b/s', 'Kb/s', 'Mb/s', 'Gb/s'];
        var i = 0;
        while (bits >= 1000 && i < units.length - 1) {
            bits /= 1000;
            i++;
        }
        return (i === 0 ? Math.round(bits) : bits.toFixed(bits >= 100 ? 0 : 1)) + ' ' + units[i];
    }

    /* compact form for tiles: 42.5M, 820K */
    function fmtBitsShort(bits) {
        bits = +bits || 0;
        var units = ['', 'K', 'M', 'G'];
        var i = 0;
        while (bits >= 1000 && i < units.length - 1) {
            bits /= 1000;
            i++;
        }
        return (i === 0 ? Math.round(bits) : bits.toFixed(bits >= 100 ? 0 : 1)) + units[i];
    }

    /*
     * Write markup only when it changed: periodic refreshes then cost nothing
     * when the network is unchanged, and hover/focus stay where they are.
     */
    function setHtml(el, html) {
        if (el && el.__usnHtml !== html) {
            el.innerHTML = html;
            el.__usnHtml = html;
            return true;
        }
        return false;
    }

    function rows(data) {
        if (!data) {
            return [];
        }
        if (Array.isArray(data)) {
            return data;
        }
        if (Array.isArray(data.rows)) {
            return data.rows;
        }
        if (Array.isArray(data.items)) {
            return data.items;
        }
        return [];
    }

    function fetchJson(url, timeoutMs) {
        var ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
        var timer = ctrl ? setTimeout(function () { ctrl.abort(); }, timeoutMs || 20000) : null;
        return fetch(url, {
            credentials: 'same-origin',
            headers: { 'Accept': 'application/json' },
            signal: ctrl ? ctrl.signal : undefined
        }).then(function (r) {
            if (!r.ok) {
                return null;
            }
            return r.json().catch(function () { return null; });
        }).catch(function () {
            return null;
        }).then(function (v) {
            if (timer) {
                clearTimeout(timer);
            }
            return v;
        });
    }

    function postJson(url, payload) {
        return new Promise(function (resolve) {
            $.ajax({
                url: url,
                type: 'POST',
                dataType: 'json',
                contentType: 'application/json; charset=utf-8',
                data: JSON.stringify(payload || {}),
                global: false,
                success: function (data) { resolve(data || {}); },
                error: function (xhr) { resolve((xhr && xhr.responseJSON) || { result: 'failed' }); }
            });
        });
    }

    /* -------------------------------------------------------------- state */
    var S = {
        interfaces: [],     // assigned, enabled interfaces
        gateways: [],
        devices: {},        // mac -> device
        labels: {},         // mac -> {uuid, name, icon}
        system: null,
        rates: {},          // ip -> {in, out}
        filter: 'all',
        query: '',
        showOffline: true,
        live: true,
        loaded: false,
        failed: false,
        updated: null,
        blocked: {},        // mac -> true: blocked completely (Profiles model, "blocked")
        canBlock: false,    // the block API answered (privilege, UniSense 1.10+)
        self: null,         // the MAC of the device this page runs on: never offered for blocking
        pending: {},        // mac -> true (on) / false (off) while a block or allow is being saved
        anim: {},           // mac -> {kind: 'cut' | 'join', t: ms}
        kids: {},           // mac -> [mac, ...] drawn under it (its subtree's traffic runs on its wire)
        collapsed: {},      // node id -> true: its connected devices folded away
        layout: null,
        mobile: false,      // the phone view (a vertical tree)
        group: true,        // devices of several networks in groups (false: one list)
        netOnCard: false,
        view: null,         // {x, y, k}: where the map is panned and zoomed to
        viewReady: false,
        suppressClick: false,
        selected: null,     // the device whose panel is open
        panelTab: 'overview',
        panelMsg: '',
        rules: null         // its profiles (Shield), null: not asked yet, false: not available
    };

    try {
        var pref = JSON.parse(window.localStorage.getItem('unisense.netmap') || '{}');
        if (typeof pref.showOffline === 'boolean') {
            S.showOffline = pref.showOffline;
        }
        if (typeof pref.live === 'boolean') {
            S.live = pref.live;
        }
        if (typeof pref.group === 'boolean') {
            S.group = pref.group;
        }
        var view = JSON.parse(window.localStorage.getItem('unisense.netmap.view2') || 'null');
        if (view && isFinite(view.x) && isFinite(view.y) && isFinite(view.k) && view.k >= 0.3 && view.k <= 2) {
            S.view = { x: +view.x, y: +view.y, k: +view.k };
        }
        if (pref.collapsed && typeof pref.collapsed === 'object') {
            Object.keys(pref.collapsed).forEach(function (k) {
                if (pref.collapsed[k] === true) {
                    S.collapsed[k] = true;
                }
            });
        }
    } catch (e) { /* storage unavailable */ }

    function savePrefs() {
        try {
            window.localStorage.setItem('unisense.netmap', JSON.stringify({ showOffline: S.showOffline, live: S.live, group: S.group, collapsed: S.collapsed }));
        } catch (e) { /* ignore */ }
    }

    function isUplink(ifc) {
        var lt = String(ifc.link_type || '').toLowerCase();
        return (Array.isArray(ifc.gateways) && ifc.gateways.length > 0) ||
            ['dhcp', 'pppoe', 'pptp', 'l2tp', 'ppp'].indexOf(lt) !== -1 ||
            ifc.identifier === 'wan';
    }

    /* optional DHCP services: only ask the ones present in this GUI's menu */
    function hasMenu(path) {
        return !!document.querySelector('#mainmenu a[href^="' + path + '"]');
    }

    /* --------------------------------------------------------------- load */
    function load() {
        return Promise.all([
            fetchJson('/api/interfaces/overview/interfaces_info'),
            fetchJson('/api/routes/gateway/status'),
            fetchJson('/api/diagnostics/interface/get_arp', 30000),
            hasMenu('/ui/kea/') ? fetchJson('/api/kea/leases4/search') : Promise.resolve(null),
            hasMenu('/ui/dnsmasq/') ? fetchJson('/api/dnsmasq/leases/search') : Promise.resolve(null),
            hasMenu('/ui/dhcpv4/leases') ? fetchJson('/api/dhcpv4/leases/search_lease') : Promise.resolve(null),
            fetchJson('/api/unisense/networkmap/search_device'),
            S.system ? Promise.resolve(S.system) : fetchJson('/api/diagnostics/system/system_information'),
            fetchJson('/api/unisense/profiles/blocked')
        ]).then(function (res) {
            var ifRows = rows(res[0]);
            if (!res[0] || (!ifRows.length && !rows(res[2]).length)) {
                S.failed = !S.loaded;
            } else {
                S.failed = false;
            }

            /* interfaces */
            var ifaces = [];
            var byDevice = {};
            ifRows.forEach(function (r) {
                if (!r || !r.identifier || r.enabled === false) {
                    return;
                }
                var ifc = {
                    id: String(r.identifier),
                    name: String(r.description || r.identifier).trim(),
                    device: String(r.device || r.ifname || ''),
                    status: String(r.status || ''),
                    addr4: String(r.addr4 || ''),
                    addr6: String(r.addr6 || ''),
                    mac: normMac(r.macaddr),
                    link_type: r.link_type,
                    gateways: Array.isArray(r.gateways) ? r.gateways : [],
                    identifier: String(r.identifier),
                    vlan: r.vlan_tag || null
                };
                /* loopback (lo0, 127.0.0.1) never has clients: leave it off the map */
                if (/^lo\d*$/.test(ifc.device) || /^127\./.test(ifc.addr4)) {
                    return;
                }
                ifc.uplink = isUplink(ifc);
                ifaces.push(ifc);
                if (ifc.device) {
                    byDevice[ifc.device] = ifc;
                }
            });
            S.interfaces = ifaces;
            S.gateways = rows(res[1]).filter(function (g) { return g && g.name; });

            var ownMacs = {};
            ifaces.forEach(function (i) {
                if (i.mac) {
                    ownMacs[i.mac] = true;
                }
            });

            /* devices: ARP = online */
            var devices = {};
            function devFor(mac) {
                if (!devices[mac]) {
                    devices[mac] = {
                        mac: mac, ips: [], hostname: '', vendor: '', ifname: '', ifid: '',
                        online: false, lease: false
                    };
                }
                return devices[mac];
            }
            function addIp(d, ip) {
                if (ip && d.ips.indexOf(ip) === -1) {
                    d.ips.push(ip);
                }
            }

            rows(res[2]).forEach(function (a) {
                var mac = normMac(a && a.mac);
                if (!mac || ownMacs[mac] || a.permanent === true || a.expired === true) {
                    return;
                }
                var d = devFor(mac);
                d.online = true;
                addIp(d, a.ip);
                d.hostname = d.hostname || String(a.hostname || '');
                d.vendor = d.vendor || String(a.manufacturer || '');
                if (a.intf && byDevice[a.intf]) {
                    d.ifid = byDevice[a.intf].id;
                }
                d.ifname = d.ifname || String(a.intf_description || a.intf || '');
            });

            /* leases: names, and devices that are currently offline */
            function applyLease(l, macKey, ipKey, hostKey, ifKey, ifDescrKey, vendorKey) {
                var mac = normMac(l && l[macKey]);
                if (!mac || ownMacs[mac]) {
                    return;
                }
                var known = !!devices[mac];
                var d = devFor(mac);
                d.lease = true;
                if (!known) {
                    addIp(d, l[ipKey]);
                }
                if (l[hostKey] && !d.hostname) {
                    d.hostname = String(l[hostKey]).replace(/\.$/, '');
                }
                if (vendorKey && l[vendorKey] && !d.vendor) {
                    d.vendor = String(l[vendorKey]);
                }
                if (!d.ifid) {
                    var dev = l[ifKey] && byDevice[l[ifKey]];
                    if (dev) {
                        d.ifid = dev.id;
                    } else if (l[ifDescrKey]) {
                        var hit = ifaces.filter(function (i) { return i.name === l[ifDescrKey]; })[0];
                        if (hit) {
                            d.ifid = hit.id;
                        }
                    }
                }
                d.ifname = d.ifname || String(l[ifDescrKey] || '');
            }
            rows(res[3]).forEach(function (l) { applyLease(l, 'hwaddr', 'address', 'hostname', 'if', 'if_descr', 'mac_info'); });
            rows(res[4]).forEach(function (l) { applyLease(l, 'hwaddr', 'address', 'hostname', 'if', 'if_descr', 'mac_info'); });
            rows(res[5]).forEach(function (l) { applyLease(l, 'mac', 'address', 'hostname', 'if', 'if_descr', 'man'); });

            /* assign by subnet when ARP/lease did not tell us the interface */
            Object.keys(devices).forEach(function (mac) {
                var d = devices[mac];
                if (!d.ifid && d.ips.length) {
                    var hit = ifaces.filter(function (i) { return inSubnet(d.ips[0], i.addr4); })[0];
                    if (hit) {
                        d.ifid = hit.id;
                    }
                }
                d.ips.sort(function (a, b) { return ipSortKey(a) - ipSortKey(b); });
            });
            S.devices = devices;

            /* labels */
            if (res[6]) {
                var labels = {};
                rows(res[6]).forEach(function (r) {
                    var mac = normMac(r && r.mac);
                    if (mac) {
                        labels[mac] = { uuid: r.uuid, name: String(r.name || ''), icon: String(r.icon || ''), parent: normMac(r.parent) || '',
                            link: String(r.link || '') };
                    }
                });
                S.labels = labels;
            }

            if (res[7] && typeof res[7] === 'object') {
                S.system = res[7];
            }
            if (res[8] && Array.isArray(res[8].blocked)) {
                var blocked = {};
                res[8].blocked.forEach(function (m) {
                    m = normMac(m);
                    if (m) {
                        blocked[m] = true;
                    }
                });
                /* a block or allow still being saved wins over what the server knew a moment ago */
                Object.keys(S.pending).forEach(function (m) {
                    if (S.pending[m]) {
                        blocked[m] = true;
                    } else {
                        delete blocked[m];
                    }
                });
                S.blocked = blocked;
                S.self = normMac(res[8].self) || null;
                S.canBlock = true;
            }
            S.loaded = true;
            S.updated = new Date();
        });
    }

    function inSubnet(ip, cidr) {
        var m = /^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/.exec(String(cidr || ''));
        if (!m || !/^\d+\.\d+\.\d+\.\d+$/.test(ip)) {
            return false;
        }
        var bits = +m[2];
        if (bits <= 0) {
            return true;
        }
        var mask = bits >= 32 ? 0xffffffff : (~((1 << (32 - bits)) - 1)) >>> 0;
        return ((ipSortKey(ip) & mask) >>> 0) === ((ipSortKey(m[1]) & mask) >>> 0);
    }

    /* ------------------------------------------------------- live traffic */
    var trafficTimer = null;
    var trafficBusy = false;

    function lanIds() {
        return S.interfaces.filter(function (i) { return !i.uplink && i.status === 'up'; })
            .map(function (i) { return i.id; });
    }

    function pollTraffic() {
        clearTimeout(trafficTimer);
        trafficTimer = null;
        if (!S.live || trafficBusy) {
            return;
        }
        var ids = lanIds();
        if (!ids.length || document.hidden) {
            trafficTimer = setTimeout(pollTraffic, 5000);
            return;
        }
        trafficBusy = true;
        fetchJson('/api/diagnostics/traffic/top/' + ids.map(encodeURIComponent).join(','), 30000).then(function (data) {
            var rates = {};
            if (data && typeof data === 'object') {
                Object.keys(data).forEach(function (intf) {
                    var recs = (data[intf] && data[intf].records) || [];
                    recs.forEach(function (r) {
                        if (r && r.address) {
                            var cur = rates[r.address] || { in: 0, out: 0 };
                            cur.in += +r.rate_bits_in || 0;
                            cur.out += +r.rate_bits_out || 0;
                            rates[r.address] = cur;
                        }
                    });
                });
            }
            S.rates = rates;
            updateRates();
            pulseLive();
        }).then(function () {
            trafficBusy = false;
            if (S.live) {
                trafficTimer = setTimeout(pollTraffic, 4000);
            }
        });
    }

    function pulseLive() {
        var dot = root.querySelector('.usn-live-dot');
        var reduce = false;
        try {
            reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
        } catch (e) { /* ignore */ }
        if (dot && typeof dot.animate === 'function' && !reduce) {
            dot.animate([{ opacity: 0.2 }, { opacity: 1 }], { duration: 700, easing: 'ease-out' });
        }
    }

    function deviceRate(d) {
        var r = { in: 0, out: 0 };
        d.ips.forEach(function (ip) {
            var x = S.rates[ip];
            if (x) {
                r.in += x.in;
                r.out += x.out;
            }
        });
        return r;
    }

    function rateHtml(r, short) {
        if (!r || (!r.in && !r.out)) {
            return '';
        }
        var f = short ? fmtBitsShort : fmtBits;
        return '<span class="usn-rate" title="' + esc(fmtBits(r.in) + ' / ' + fmtBits(r.out)) + '">' +
            '<span class="usn-rate-dl"><i class="fa fa-arrow-down"></i>' + esc(f(r.in)) + '</span> ' +
            '<span class="usn-rate-ul"><i class="fa fa-arrow-up"></i>' + esc(f(r.out)) + '</span></span>';
    }

    function updateRates() {
        var total = { in: 0, out: 0 };
        root.querySelectorAll('[data-mac]').forEach(function (el) {
            var d = S.devices[el.getAttribute('data-mac')];
            var slot = el.querySelector('.usn-tile-rate');
            if (!d || !slot) {
                return;
            }
            var r = deviceRate(d);
            setHtml(slot, S.live ? rateHtml(r, true) : '');
            el.classList.toggle('is-active', !!S.live && d.online && (r.in + r.out) > 16000);
        });
        Object.keys(S.devices).forEach(function (mac) {
            var r = deviceRate(S.devices[mac]);
            total.in += r.in;
            total.out += r.out;
        });
        var tot = root.querySelector('[data-usn-total]');
        if (tot) {
            setHtml(tot, S.live ? ('<span class="usn-nw">' + esc(fmtBits(total.in)) + '</span> <small>/</small> <span class="usn-nw">' + esc(fmtBits(total.out)) + '</span>') : '&mdash;');
        }
        var perNet = {};
        var other = { in: 0, out: 0 };
        var lan = {};
        S.interfaces.forEach(function (i) {
            if (!i.uplink) {
                lan[i.id] = true;
            }
        });
        Object.keys(S.devices).forEach(function (mac) {
            var d = S.devices[mac];
            var x = deviceRate(d);
            var bucket = lan[d.ifid] ? (perNet[d.ifid] = perNet[d.ifid] || { in: 0, out: 0 }) : other;
            bucket.in += x.in;
            bucket.out += x.out;
        });
        root.querySelectorAll('[data-usn-net-rate]').forEach(function (el) {
            setHtml(el, S.live ? rateHtml(perNet[el.getAttribute('data-usn-net-rate')] || { in: 0, out: 0 }) : '');
        });
        var fwRate = root.querySelector('[data-usn-total-rate]');
        if (fwRate) {
            setHtml(fwRate, S.live ? rateHtml(total) : '');
        }
        updateFlows(total, perNet, other);
        updatePanelRate();
        root.classList.toggle('usn-live', !!S.live);
    }

    /* ------------------------------------------------------------- render */
    function label(d) {
        var l = S.labels[d.mac];
        return (l && l.name) || d.hostname || d.vendor || d.ips[0] || d.mac;
    }

    function iconKey(d) {
        var l = S.labels[d.mac];
        if (l && l.icon && l.icon !== 'auto' && ICONS[l.icon]) {
            return l.icon;
        }
        return guessIcon(d);
    }

    function matches(d) {
        if (!S.showOffline && !d.online && !S.blocked[d.mac]) {
            return false;
        }
        if (S.filter === 'blocked') {
            if (!S.blocked[d.mac]) {
                return false;
            }
        } else if (S.filter !== 'all' && d.ifid !== S.filter) {
            return false;
        }
        if (!S.query) {
            return true;
        }
        var hay = [label(d), d.hostname, d.vendor, d.mac, d.ips.join(' '), d.ifname].join(' ').toLowerCase();
        return S.query.split(/\s+/).every(function (w) { return hay.indexOf(w) !== -1; });
    }

    function gwState(g) {
        var st = String(g.status_translated || g.status || '').toLowerCase();
        var raw = String(g.status || '').toLowerCase();
        if (raw === 'down' || raw === 'force_down' || st.indexOf('offline') !== -1) {
            return 'crit';
        }
        return raw !== 'none' && raw !== 'online' && st !== 'online' ? 'warn' : 'ok';
    }

    function renderShell() {
        root.innerHTML =
            '<div class="usn-toolbar">' +
            '  <div class="usn-search"><i class="fa fa-magnifying-glass" aria-hidden="true"></i>' +
            '    <input type="search" class="form-control" data-usn="query" placeholder="' + esc(t('search', 'Search')) + '" aria-label="' + esc(t('search', 'Search')) + '"></div>' +
            '  <div class="usn-filters" data-usn="filters" role="tablist"></div>' +
            '  <div class="usn-tools">' +
            '    <label class="usn-switch"><input type="checkbox" data-usn="offline"> <span>' + esc(t('showOffline', 'Show offline')) + '</span></label>' +
            '    <label class="usn-switch"><input type="checkbox" data-usn="live"> <span>' + esc(t('live', 'Live traffic')) + '</span></label>' +
            '    <label class="usn-switch" title="' + esc(t('groupHint', 'Off: one list, with each device\'s network on its card')) + '"><input type="checkbox" data-usn="group"> <span>' +
            esc(t('group', 'Group by network')) + '</span></label>' +
            '    <button type="button" class="btn btn-default btn-sm" data-usn="refresh" title="' + esc(t('refresh', 'Refresh')) + '" aria-label="' + esc(t('refresh', 'Refresh')) + '"><i class="fa fa-arrows-rotate"></i></button>' +
            '  </div>' +
            '</div>' +
            '<div class="usn-stats" data-usn="stats"></div>' +
            '<div class="usn-topo" data-usn="topo" tabindex="0" role="group" aria-label="' + esc(t('mapLabel', 'Network map: drag to move, scroll to zoom')) + '">' +
            '  <div class="usn-world" data-usn="world"><svg class="usn-wires" data-usn="wires" aria-hidden="true"></svg>' +
            '    <div class="usn-nodes" data-usn="map"></div></div>' +
            '  <div class="usn-zoom" data-usn="zoom">' +
            '    <button type="button" data-usn-zoom="fit" title="' + esc(t('fit', 'Show everything')) + '" aria-label="' + esc(t('fit', 'Show everything')) + '"><i class="fa fa-crosshairs"></i></button>' +
            '    <span class="usn-zoom-pair"><button type="button" data-usn-zoom="in" title="' + esc(t('zoomIn', 'Zoom in')) + '" aria-label="' + esc(t('zoomIn', 'Zoom in')) + '"><i class="fa fa-plus"></i></button>' +
            '    <button type="button" data-usn-zoom="out" title="' + esc(t('zoomOut', 'Zoom out')) + '" aria-label="' + esc(t('zoomOut', 'Zoom out')) + '"><i class="fa fa-minus"></i></button></span>' +
            '  </div>' +
            '</div>' +
            '<div class="usn-legend" aria-hidden="true">' +
            '  <span class="is-cable"><i></i>' + esc(t('link_cable', 'Cable')) + '</span>' +
            '  <span class="is-wifi"><i></i>' + esc(t('link_wifi', 'Wi-Fi')) + '</span>' +
            '  <span class="is-net"><i></i>' + esc(t('link_net', 'Through the network')) + '</span></div>' +
            '<aside class="usn-panel" data-usn="panel" role="dialog" aria-hidden="true"></aside>';

        var q = root.querySelector('[data-usn="query"]');
        q.addEventListener('input', function () {
            S.query = q.value.trim().toLowerCase();
            renderMap();
        });
        var off = root.querySelector('[data-usn="offline"]');
        off.checked = S.showOffline;
        off.addEventListener('change', function () {
            S.showOffline = off.checked;
            savePrefs();
            renderAll();
        });
        var grp = root.querySelector('[data-usn="group"]');
        grp.checked = S.group;
        grp.addEventListener('change', function () {
            S.group = grp.checked;
            savePrefs();
            renderMap();
        });
        var live = root.querySelector('[data-usn="live"]');
        live.checked = S.live;
        live.addEventListener('change', function () {
            S.live = live.checked;
            savePrefs();
            if (S.live) {
                pollTraffic();
            } else {
                clearTimeout(trafficTimer);
                trafficTimer = null;
                S.rates = {};
            }
            updateRates();
        });
        root.querySelector('[data-usn="refresh"]').addEventListener('click', function () {
            refresh(true);
        });
        root.querySelector('[data-usn="filters"]').addEventListener('click', function (e) {
            var b = e.target.closest ? e.target.closest('button[data-filter]') : null;
            if (b) {
                S.filter = b.getAttribute('data-filter');
                renderAll();
            }
        });
        root.querySelector('[data-usn="topo"]').addEventListener('click', function (e) {
            if (S.suppressClick) {          // the end of a drag, not a click
                S.suppressClick = false;
                e.stopPropagation();
                return;
            }
            if (!root.contains(e.target) || (e.target.closest && e.target.closest('[data-usn="zoom"]'))) {
                return;
            }
            var lock = e.target.closest ? e.target.closest('[data-usn-block]') : null;
            if (lock) {
                e.stopPropagation();
                toggleBlock(lock.getAttribute('data-usn-block'));
                return;
            }
            var fold = e.target.closest ? e.target.closest('[data-usn-fold]') : null;
            if (fold) {
                var id = fold.getAttribute('data-usn-fold');
                if (S.collapsed[id]) {
                    delete S.collapsed[id];
                } else {
                    S.collapsed[id] = true;
                }
                savePrefs();
                renderMap();
                return;
            }
            var hitTile = e.target.closest ? e.target.closest('[data-mac]') : null;
            if (hitTile) {
                e.stopPropagation();
                openDevice(hitTile.getAttribute('data-mac'));
            }
        });
        bindCanvas();
        bindPanel();
        /* a click anywhere else closes the panel */
        document.addEventListener('click', function (e) {
            var p = panelEl();
            if (S.selected && p && document.contains(e.target) && !p.contains(e.target) &&
                    !(e.target.closest && e.target.closest('[data-mac], .usn-toast, .modal'))) {
                closePanel();
            }
        });
        if (window.ResizeObserver) {         // the page got narrower or wider (sidebar folded)
            new ResizeObserver(function () {
                if (!S.mobile && S.view && !viewShowsSomething()) {
                    fitView(false);
                }
            }).observe(root.querySelector('[data-usn="topo"]'));
        }
        var resizeTimer = null;
        window.addEventListener('resize', function () {
            clearTimeout(resizeTimer);
            resizeTimer = setTimeout(function () {
                if (isMobile() !== S.mobile) {
                    renderMap();            // phone <-> desktop: the other view
                } else {
                    sizeCanvas();
                }
            }, 120);
        });
        root.querySelector('[data-usn="topo"]').addEventListener('keydown', function (e) {
            if ((e.key === 'Enter' || e.key === ' ') && e.target.hasAttribute && e.target.hasAttribute('data-mac')) {
                e.preventDefault();
                openDevice(e.target.getAttribute('data-mac'));
            }
        });
    }

    function renderFilters() {
        var box = root.querySelector('[data-usn="filters"]');
        if (!box) {
            return;
        }
        var lans = S.interfaces.filter(function (i) { return !i.uplink; });
        var nBlocked = blockedCount();
        if (S.filter !== 'all' && !(S.filter === 'blocked' && nBlocked) && !S.interfaces.some(function (i) { return i.id === S.filter; })) {
            S.filter = 'all';
        }
        var html = '<button type="button" role="tab" data-filter="all" class="' + (S.filter === 'all' ? 'is-active' : '') +
            '" aria-selected="' + (S.filter === 'all') + '">' + esc(t('all', 'All')) + '</button>';
        lans.forEach(function (i) {
            var on = S.filter === i.id;
            html += '<button type="button" role="tab" data-filter="' + esc(i.id) + '" class="' + (on ? 'is-active' : '') +
                '" aria-selected="' + on + '">' + esc(i.name) + '</button>';
        });
        if (nBlocked) {
            html += '<button type="button" role="tab" data-filter="blocked" class="usn-filter-blocked' + (S.filter === 'blocked' ? ' is-active' : '') +
                '" aria-selected="' + (S.filter === 'blocked') + '"><i class="fa fa-lock" aria-hidden="true"></i> ' +
                esc(t('blocked', 'Blocked')) + ' ' + nBlocked + '</button>';
        }
        setHtml(box, html);
    }

    function blockedCount() {
        return Object.keys(S.blocked).filter(function (m) { return S.blocked[m]; }).length;
    }

    function renderStats() {
        var box = root.querySelector('[data-usn="stats"]');
        if (!box) {
            return;
        }
        var macs = Object.keys(S.devices);
        var online = macs.filter(function (m) { return S.devices[m].online; }).length;
        var lans = S.interfaces.filter(function (i) { return !i.uplink; });
        var gwOk = S.gateways.filter(function (g) {
            var s = String(g.status || '').toLowerCase();
            return s === 'none' || s === 'online';
        }).length;
        setHtml(box,
            stat('fa-laptop', t('devices', 'Devices'), online + ' <small>' + esc(t('online', 'online').toLowerCase()) + '</small>',
                (macs.length - online) + ' ' + esc(t('offline', 'offline').toLowerCase()) +
                (blockedCount() ? ' · <span class="usn-stat-blocked"><i class="fa fa-lock" aria-hidden="true"></i> ' + blockedCount() + ' ' +
                    esc(t('blocked', 'Blocked').toLowerCase()) + '</span>' : '')) +
            stat('fa-sitemap', t('networks', 'Networks'), String(lans.length),
                lans.map(function (i) { return esc(i.name); }).join(' · ')) +
            stat('fa-globe', t('gateways', 'Gateways'), S.gateways.length ? (gwOk + ' <small>/ ' + S.gateways.length + '</small>') : '&mdash;',
                S.gateways.map(function (g) { return esc(g.name); }).join(' · ')) +
            stat('fa-gauge-high', t('traffic', 'Traffic'), '<span data-usn-total>&mdash;</span>',
                '<i class="fa fa-arrow-down"></i> / <i class="fa fa-arrow-up"></i>' +
                (S.updated ? ' · ' + esc(t('updated', 'Updated')) + ' ' + esc(S.updated.toLocaleTimeString()) : ''), 'usn-stat-traffic'));
        updateRates();
    }

    function stat(icon, title, value, sub, cls) {
        return '<div class="usn-stat' + (cls ? ' ' + cls : '') + '"><div class="usn-stat-icon"><i class="fa ' + icon + '" aria-hidden="true"></i></div>' +
            '<div class="usn-stat-body"><div class="usn-stat-title">' + esc(title) +
            (cls === 'usn-stat-traffic' ? '<span class="usn-live-dot" aria-hidden="true"></span>' : '') + '</div>' +
            '<div class="usn-stat-value">' + value + '</div><div class="usn-stat-sub">' + (sub || '&nbsp;') + '</div></div></div>';
    }

    /*
     * Connectors are small SVGs laid over the board, one per link, each on its
     * own compositor layer so a moving link repaints only its own few pixels:
     *   Internet -> firewall, firewall -> each network card (a curve), and
     *   network card -> its device lane.
     * Live data flow is a "string" of dots along each link: download dots
     * (accent) travel towards the devices, upload dots (green) travel back.
     * The dots move by animating stroke-dashoffset with the Web Animations
     * API; the traffic rate sets the speed through updatePlaybackRate(), so a
     * speed change never makes the string jump. Idle links stay a plain line.
     */
    var DOT_GAP = 30;          /* px from streak to streak along a lane (dash + gap in the CSS) */
    var LANE = 2.6;            /* px from the centre line to each lane */

    function flowSpeed(bps) {
        if (!(bps > 8000)) {
            return 0;
        }
        /* 10 kbit/s ~0.75x, 1 Mbit/s ~2.25x, 100 Mbit/s ~3.75x */
        return Math.max(0.5, Math.min(4, Math.log10(bps / 1000) * 0.75));
    }

    function reduceMotion() {
        try {
            return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
        } catch (e) {
            return false;
        }
    }

    /* fwd: dots travel along the path (towards the devices) or back */
    function drivePath(path, bps, fwd) {
        var speed = S.live ? flowSpeed(bps) : 0;
        path.classList.toggle('is-on', speed > 0);
        if (reduceMotion() || typeof path.animate !== 'function') {
            return;
        }
        if (!path.__usnAnim) {
            var off = fwd ? [0, -DOT_GAP] : [0, DOT_GAP];
            path.__usnAnim = path.animate([{ strokeDashoffset: off[0] }, { strokeDashoffset: off[1] }],
                { duration: 520, iterations: Infinity });
            path.__usnAnim.pause();
        }
        var a = path.__usnAnim;
        if (speed > 0) {
            if (typeof a.updatePlaybackRate === 'function') {
                a.updatePlaybackRate(speed);
            } else {
                a.playbackRate = speed;
            }
            if (a.playState !== 'running') {
                a.play();
            }
        } else if (a.playState === 'running') {
            a.pause();
        }
    }

    function updateFlows(total, perNet, other) {
        root.querySelectorAll('[data-usn-wire]').forEach(function (w) {
            var key = w.getAttribute('data-usn-wire');
            var r = key === 'other' ? other :
                key.indexOf('dev:') === 0 ? treeRate(key.slice(4)) :
                    key.indexOf('net:') === 0 ? (perNet[key.slice(4)] || { in: 0, out: 0 }) : total;
            var p = w.querySelectorAll('.usn-link-flow');
            if (p.length === 2) {
                drivePath(p[0], r.in, true);
                drivePath(p[1], r.out, false);
            }
            w.classList.toggle('is-busy', !!S.live && (r.in + r.out) > 8000 && !w.classList.contains('is-blocked'));
        });
    }

    /* a polyline shifted sideways by off px (left of the direction of travel) */
    function poly(pts, off) {
        var out = [];
        for (var i = 0; i < pts.length; i++) {
            var a = pts[Math.max(0, i - 1)], b = pts[Math.min(pts.length - 1, i + 1)];
            var dx = b[0] - a[0], dy = b[1] - a[1];
            var len = Math.sqrt(dx * dx + dy * dy) || 1;
            out.push((i ? 'L' : 'M') + (pts[i][0] - dy / len * off).toFixed(1) + ' ' + (pts[i][1] + dx / len * off).toFixed(1));
        }
        return out.join('');
    }

    function animClass(mac) {
        var a = S.anim[mac];
        if (!a) {
            return '';
        }
        if (Date.now() - a.t > 1600) {
            delete S.anim[mac];
            return '';
        }
        return a.kind === 'cut' ? ' is-cutting' : ' is-joining';
    }

    function lockButton(d, blocked) {
        if (!S.canBlock) {
            return '';
        }
        var mine = d.mac === S.self;
        var what = blocked ? t('allow', 'Allow') : t('block', 'Block');
        var title = mine && !blocked ? t('selfDevice', 'This is the device you are using') : what + ' ' + label(d);
        return '<button type="button" class="usn-lock" data-usn-block="' + esc(d.mac) + '" aria-pressed="' + blocked + '"' +
            (mine && !blocked ? ' disabled' : '') + ' title="' + esc(title) + '" aria-label="' + esc(title) + '">' +
            '<i class="fa ' + (blocked ? 'fa-lock' : 'fa-lock-open') + '" aria-hidden="true"></i></button>';
    }

    function tile(d, up, pos, fold) {
        var k = iconKey(d);
        var blocked = !!S.blocked[d.mac];
        var netName = '';
        if (S.netOnCard) {
            var ifc = S.interfaces.filter(function (i) { return i.id === d.ifid; })[0];
            netName = ifc ? ifc.name : t('upstream', 'Other');
        }
        var meta = [netName, d.ips[0] || '', d.vendor || ''].filter(Boolean).map(esc).join(' · ');
        return '<div class="usn-tile' + (d.online ? '' : ' is-offline') + (blocked ? ' is-blocked' : '') +
            (d.mac in S.pending ? ' is-pending' : '') + (S.selected === d.mac ? ' is-selected' : '') + animClass(d.mac) +
            '" data-mac="' + esc(d.mac) + '" data-usn-up="' + esc(up || '') + '"' + (pos ? ' style="' + pos + '"' : '') +
            ' role="button" tabindex="0" aria-haspopup="dialog"' +
            ' title="' + esc(label(d)) + '">' +
            '<span class="usn-tile-icon"><i class="fa ' + ICONS[k] + '" aria-hidden="true"></i></span>' +
            '<span class="usn-tile-text"><span class="usn-tile-name"><span class="usn-tile-label">' + esc(label(d)) + '</span>' +
            '<span class="usn-live-ind' + (d.online ? ' is-on' : '') + '" role="img" aria-label="' +
            esc(d.online ? t('online', 'Online') : t('offline', 'Offline')) + '">' +
            (d.online && !blocked ? '<span class="usn-ripple" aria-hidden="true"></span>' : '') +
            '<span class="usn-dot' + (d.online && !blocked ? ' is-on' : '') + '"></span></span>' +
            (blocked ? '<span class="usn-blocked-tag"><i class="fa fa-lock" aria-hidden="true"></i>' + esc(t('blocked', 'Blocked')) + '</span>' : '') +
            '</span>' +
            '<span class="usn-tile-meta">' + (blocked ? esc(d.ips[0] || d.mac) : (meta || esc(d.mac))) + '</span></span>' +
            '<span class="usn-tile-rate"></span>' + lockButton(d, blocked) + (fold || '') +
            '</div>';
    }

    /* ---------------------------------------------------------- the map
     * One chain, read left to right: Internet (your WAN, its public address) -> the firewall
     * (your networks' gateway) -> its devices; a device connected through another one (an
     * access point, a switch: "Connected via", set in its panel) hangs off that one. Every
     * device has its own wire. With devices on more than one network they come in groups,
     * each under a small heading. Drawn on a plain canvas that pans (drag) and zooms (wheel,
     * pinch, buttons), so a big network still has room; phones get a vertical tree instead.
     */
    var NODE_W = 204, NODE_H = 46, COL = 280, ROW = 66, HEAD = 0.62, PAD = 28;
    var ZOOM_MIN = 0.3, ZOOM_MAX = 2;

    function parentOf(mac) {
        var l = S.labels[mac];
        return l && l.parent && l.parent !== mac ? l.parent : '';
    }

    /* the devices under mac, all the way down (from the saved links, whatever is shown) */
    function descendants(mac) {
        var out = {};
        var walk = function (m) {
            Object.keys(S.labels).forEach(function (c) {
                if (parentOf(c) === m && !out[c] && c !== mac) {
                    out[c] = true;
                    walk(c);
                }
            });
        };
        walk(mac);
        return out;
    }

    function ancestors(mac) {
        var out = {};
        var m = parentOf(mac);
        while (m && !out[m] && m !== mac) {
            out[m] = true;
            m = parentOf(m);
        }
        return out;
    }

    /* cable | wifi | net ("through the network": the firewall cannot see how) */
    function autoLink(up) {
        var k = up && S.devices[up] ? iconKey(S.devices[up]) : '';
        return k === 'ap' ? 'wifi' : k === 'switch' ? 'cable' : 'net';
    }

    function linkType(mac, up) {
        var l = mac ? S.labels[mac] : null;
        if (l && (l.link === 'cable' || l.link === 'wifi')) {
            return l.link;
        }
        return autoLink(up);
    }

    var LINK_NAMES = { cable: 'Cable', wifi: 'Wi-Fi', net: 'Through the network' };

    function sortDevices(list) {
        return list.sort(function (a, b) {
            if (a.online !== b.online) {
                return a.online ? -1 : 1;
            }
            return ipSortKey(a.ips[0]) - ipSortKey(b.ips[0]) || label(a).localeCompare(label(b));
        });
    }

    /* the devices of one network (in order) -> their tree; S.kids gets who hangs off whom */
    function deviceNodes(list) {
        var shown = {};
        list.forEach(function (d) { shown[d.mac] = true; });
        var up = {};
        list.forEach(function (d) {
            var p = parentOf(d.mac);
            up[d.mac] = p && shown[p] ? p : '';     // its parent is hidden (search, filter): from the network
        });
        list.forEach(function (d) {                   // a loop of links: cut it here
            var seen = {};
            var m = d.mac;
            while (up[m]) {
                if (seen[m]) {
                    up[d.mac] = '';
                    break;
                }
                seen[m] = true;
                m = up[m];
            }
        });
        list.forEach(function (d) {
            if (up[d.mac]) {
                (S.kids[up[d.mac]] = S.kids[up[d.mac]] || []).push(d.mac);
            }
        });
        var node = function (d) {
            return {
                id: 'dev:' + d.mac, kind: 'dev', d: d, up: up[d.mac], link: linkType(d.mac, up[d.mac]),
                kids: (S.kids[d.mac] || []).map(function (m) { return node(S.devices[m]); })
            };
        };
        return list.filter(function (d) { return !up[d.mac]; }).map(node);
    }

    /* a device's wire carries its own traffic and everything connected through it */
    function treeRate(mac, seen) {
        seen = seen || {};
        if (seen[mac] || !S.devices[mac]) {
            return { in: 0, out: 0 };
        }
        seen[mac] = true;
        var r = deviceRate(S.devices[mac]);
        (S.kids[mac] || []).forEach(function (k) {
            var x = treeRate(k, seen);
            r.in += x.in;
            r.out += x.out;
        });
        return r;
    }

    /* phones (and small touch screens): the vertical tree */
    function isMobile() {
        try {
            return window.matchMedia('(max-width: 767px)').matches ||
                window.matchMedia('(pointer: coarse) and (max-width: 1024px)').matches;
        } catch (e) {
            return false;
        }
    }

    function buildTree() {
        S.kids = {};
        var macs = Object.keys(S.devices).filter(function (m) { return matches(S.devices[m]); });
        var lanSet = {};
        S.interfaces.forEach(function (i) {
            if (!i.uplink) {
                lanSet[i.id] = true;
            }
        });
        /* only networks with devices to show: an empty bridge port draws nothing */
        var groups = S.interfaces.filter(function (i) {
            return !i.uplink && (S.filter === 'all' || S.filter === 'blocked' || i.id === S.filter);
        }).map(function (n) {
            var all = Object.keys(S.devices).filter(function (m) { return S.devices[m].ifid === n.id; });
            var list = sortDevices(macs.filter(function (m) { return S.devices[m].ifid === n.id; }).map(function (m) { return S.devices[m]; }));
            return { id: 'net:' + n.id, net: n, online: all.filter(function (m) { return S.devices[m].online; }).length,
                total: all.length, kids: deviceNodes(list) };
        }).filter(function (g) { return g.kids.length; });
        /* devices on an uplink (e.g. the ISP router) or on no known network */
        var unassigned = macs.filter(function (m) { return !lanSet[S.devices[m].ifid]; });
        if (unassigned.length && (S.filter === 'all' || S.filter === 'blocked')) {
            groups.push({ id: 'other', net: null, online: unassigned.length, total: unassigned.length,
                kids: deviceNodes(sortDevices(unassigned.map(function (m) { return S.devices[m]; }))) });
        }
        /* one list instead of groups: every device on its own, its network on its card */
        S.netOnCard = !S.group && groups.length > 1;
        if (!S.group && groups.length > 1) {
            var flat = [];
            groups.forEach(function (g) {
                g.kids.forEach(function (k) { flat.push(k); });
            });
            flat.sort(function (a, b) {
                if (a.d.online !== b.d.online) {
                    return a.d.online ? -1 : 1;
                }
                return ipSortKey(a.d.ips[0]) - ipSortKey(b.d.ips[0]) || label(a.d).localeCompare(label(b.d));
            });
            var online = 0, total = 0;
            groups.forEach(function (g) {
                online += g.online;
                total += g.total;
            });
            groups = [{ id: 'all', net: null, online: online, total: total, kids: flat, nets: groups }];
        }
        var fw = { id: 'fw', kind: 'fw', link: 'cable', groups: groups, kids: [] };
        groups.forEach(function (g) { fw.kids = fw.kids.concat(g.kids); });
        return { id: 'internet', kind: 'internet', kids: [fw] };
    }

    function countAll(n) {
        return n.kids.reduce(function (s, k) { return s + 1 + countAll(k); }, 0);
    }

    /* columns by depth; leaves one under the other; a parent in the middle of its children */
    /* columns by depth; leaves one under the other; a parent in the middle of its children;
       a heading above each group when there is more than one */
    function layoutTree(top) {
        var slot = 0;
        var depthMax = 0;
        var nodes = [];
        var links = [];
        var heads = [];
        var place = function (n, depth, parent) {
            n.x = PAD + depth * COL;
            depthMax = Math.max(depthMax, depth);
            nodes.push(n);
            if (parent) {
                links.push([parent, n]);
            }
            var open = n.kids.length && !(n.kind === 'dev' && S.collapsed[n.id]);
            if (open && n.groups && n.groups.length > 1) {
                n.groups.forEach(function (g, i) {
                    slot += HEAD + (i ? 0.25 : 0);
                    heads.push({ g: g, x: PAD + (depth + 1) * COL, y: PAD + slot * ROW - 22 });
                    g.kids.forEach(function (k) { place(k, depth + 1, n); });
                });
                n.y = (n.kids[0].y + n.kids[n.kids.length - 1].y) / 2;
            } else if (open) {
                n.kids.forEach(function (k) { place(k, depth + 1, n); });
                n.y = (n.kids[0].y + n.kids[n.kids.length - 1].y) / 2;
            } else {
                n.y = PAD + slot * ROW;
                slot += 1;
            }
        };
        place(top, 0, null);
        return { nodes: nodes, links: links, heads: heads, w: PAD * 2 + depthMax * COL + NODE_W,
            h: Math.max(NODE_H + PAD * 2, PAD + (slot - 1) * ROW + NODE_H + 26 + PAD) };
    }

    function headHtml(h, style) {
        var g = h.g;
        var name = g.net ? g.net.name : t('upstream', 'Other');
        var sub = g.net ? (g.net.addr4 || g.net.addr6 || g.net.device || '') + (g.net.vlan ? ' · VLAN ' + g.net.vlan : '') : t('upstreamSub', 'outside your networks');
        return '<div class="usn-group-head" data-usn-group="' + esc(g.id) + '"' + (style ? ' style="' + style + '"' : '') + '>' +
            '<b>' + esc(name) + '</b><span>' + esc(sub) + '</span><span class="usn-n-count">' + g.online + '/' + g.total + '</span>' +
            (g.net ? '<span class="usn-n-rate" data-usn-net-rate="' + esc(g.net.id) + '"></span>' : '') + '</div>';
    }

    function wanText() {
        var wans = S.interfaces.filter(function (i) { return i.uplink; });
        return wans.map(function (u) { return u.name + ' · ' + (u.addr4 || u.addr6 || u.status); }).join(' · ');
    }

    /* the firewall is the gateway of your networks: their addresses, not the WAN's */
    function lanText(fw) {
        var nets = [];
        fw.groups.forEach(function (g) {
            (g.nets || [g]).forEach(function (x) {
                if (x.net) {
                    nets.push(x.net);
                }
            });
        });
        if (!nets.length) {
            nets = S.interfaces.filter(function (i) { return !i.uplink && (i.addr4 || i.addr6); });
        }
        if (nets.length === 1) {
            return nets[0].addr4 || nets[0].addr6 || nets[0].name;
        }
        return nets.map(function (n) { return n.name + ' ' + (n.addr4 || n.addr6 || ''); }).join(' · ');
    }

    function nodeHtml(n, style) {
        if (n.kind === 'dev') {
            return tile(n.d, n.up, style, foldButton(n));
        }
        var icon, name, sub, extra = '', rate = '';
        if (n.kind === 'internet') {
            var gw = S.gateways[0];
            icon = 'fa-globe';
            name = t('internet', 'Internet');
            sub = esc(wanText() || (gw ? gw.name : t('noGateway', 'no gateway'))) +
                (gw && gw.delay && gw.delay !== '~' ? ' · ' + esc(gw.delay) : '');
            extra = gw ? '<span class="usn-dot usn-gw-' + gwState(gw) + (gwState(gw) === 'ok' ? ' is-on' : '') + '" title="' +
                esc((gw.name || '') + ': ' + (gw.status_translated || gw.status || '')) + '"></span>' : '';
        } else {
            var sys = S.system || {};
            icon = 'fa-shield-halved';
            name = String(sys.name || '').trim() || 'OPNsense';
            sub = esc(lanText(n));
            rate = '<span class="usn-n-rate" data-usn-total-rate></span>';
        }
        return '<div class="usn-n usn-n-' + n.kind + '" data-usn-node="' + esc(n.id) + '"' + (style ? ' style="' + style + '"' : '') + '>' +
            '<span class="usn-n-icon"><i class="fa ' + icon + '" aria-hidden="true"></i></span>' +
            '<span class="usn-n-text"><b>' + esc(name) + '</b><small>' + sub + '</small></span>' + extra + rate + '</div>';
    }

    function foldButton(n) {
        if (!n.kids.length) {
            return '';
        }
        var shut = !!S.collapsed[n.id];
        var count = countAll(n);
        return '<button type="button" class="usn-fold' + (shut ? ' is-shut' : '') + '" data-usn-fold="' + esc(n.id) + '" aria-expanded="' + !shut + '" title="' +
            esc((shut ? t('expand', 'Show') : t('collapse', 'Hide')) + ' ' + count + ' ' + t('connected', 'connected')) + '">' +
            (shut ? '<span>' + count + '</span>' : '') + '</button>';
    }

    function wirePoints(p, c) {
        var x1 = p.x + NODE_W, y1 = p.y + NODE_H / 2, x2 = c.x, y2 = c.y + NODE_H / 2;
        var pts = [[x1, y1]];
        var a = x1 + 26, b = x2 - 40;
        if (Math.abs(y2 - y1) < 0.5) {
            return [[x1, y1], [x2, y2]];
        }
        pts.push([a, y1]);
        for (var i = 1; i < 24; i++) {
            var u = i / 24, v = 1 - u;
            var cx1 = a + (b - a) * 0.5, cx2 = b - (b - a) * 0.5;
            pts.push([v * v * v * a + 3 * v * v * u * cx1 + 3 * v * u * u * cx2 + u * u * u * b,
                v * v * v * y1 + 3 * v * v * u * y1 + 3 * v * u * u * y2 + u * u * u * y2]);
        }
        pts.push([b, y2], [x2, y2]);
        return pts;
    }

    function wireHtml(link) {
        var p = link[0], c = link[1];
        var key = c.kind === 'dev' ? 'dev:' + c.d.mac : 'wan';
        var mac = c.kind === 'dev' ? c.d.mac : '';
        var cls = ' is-' + (c.link || 'cable') + (mac && S.blocked[mac] ? ' is-blocked' : '') +
            (mac && !c.d.online ? ' is-off' : '') + (mac && S.selected === mac ? ' is-selected' : '');
        var pts = wirePoints(p, c);
        var d = poly(pts, 0);
        return '<g class="usn-link' + cls + '" data-usn-wire="' + esc(key) + '">' +
            '<path class="usn-link-track" d="' + d + '"/><path class="usn-link-base" d="' + d + '"/>' +
            '<path class="usn-link-flow usn-link-dl" d="' + poly(pts, LANE) + '"/>' +
            '<path class="usn-link-flow usn-link-ul" d="' + poly(pts, -LANE) + '"/></g>';
    }

    /* phones: Internet, the firewall, then each device as a full-width card, indented under
       what it connects through, with a line down the left */
    function mobileHtml(top) {
        var fw = top.kids[0];
        var branch = function (n) {
            var shut = S.collapsed[n.id];
            return '<div class="usn-mb is-' + n.link + (n.d && S.blocked[n.d.mac] ? ' is-blocked' : '') + '">' + nodeHtml(n, '') +
                (n.kids.length && !shut ? '<div class="usn-mkids">' + n.kids.map(branch).join('') + '</div>' : '') + '</div>';
        };
        var html = '<div class="usn-mlist">' + nodeHtml(top, '') + '<div class="usn-mkids usn-mroot"><div class="usn-mb is-cable">' + nodeHtml(fw, '') +
            '<div class="usn-mkids">';
        fw.groups.forEach(function (g) {
            if (fw.groups.length > 1) {
                html += headHtml({ g: g }, '');
            }
            html += g.kids.map(branch).join('');
        });
        return html + '</div></div></div></div>';
    }

    function renderMap() {
        var map = root.querySelector('[data-usn="map"]');
        var wires = root.querySelector('[data-usn="wires"]');
        var world = root.querySelector('[data-usn="world"]');
        var box = root.querySelector('[data-usn="topo"]');
        if (!map || !wires || !world || !box) {
            return;
        }
        if (S.failed) {
            setHtml(map, '<div class="alert alert-warning">' + esc(t('error', 'Could not load network data.')) + '</div>');
            wires.innerHTML = '';
            world.style.width = world.style.height = '';
            world.style.transform = '';
            return;
        }
        var top = buildTree();
        var mobile = isMobile();
        S.mobile = mobile;
        box.classList.toggle('is-mobile', mobile);
        var none = !Object.keys(S.devices).some(function (m) { return matches(S.devices[m]); });
        var empty = none ? '<div class="usn-empty">' + esc(S.query ? t('noMatch', 'No devices match your search.') : t('noDevices', 'No devices found.')) + '</div>' : '';
        var focused = document.activeElement && map.contains(document.activeElement) ?
            document.activeElement.getAttribute('data-mac') : null;
        var changed;
        if (mobile) {
            S.layout = null;
            wires.innerHTML = '';
            wires.__usnSig = '';
            world.style.width = world.style.height = '';
            world.style.transform = '';
            S.viewReady = false;            // back on a wide screen: look again
            changed = setHtml(map, mobileHtml(top) + empty);
        } else {
            var L = layoutTree(top);
            S.layout = L;
            var html = L.nodes.map(function (n) { return nodeHtml(n, 'left:' + n.x + 'px;top:' + n.y + 'px'); }).join('') +
                L.heads.map(function (h) { return headHtml(h, 'left:' + h.x + 'px;top:' + h.y + 'px'); }).join('');
            world.style.width = L.w + 'px';
            world.style.height = L.h + 'px';
            wires.setAttribute('width', L.w);
            wires.setAttribute('height', L.h);
            wires.setAttribute('viewBox', '0 0 ' + L.w + ' ' + L.h);
            var w = L.links.map(wireHtml).join('');
            if (wires.__usnSig !== w) {
                wires.__usnSig = w;
                wires.innerHTML = w;
            }
            changed = setHtml(map, html + (empty ? '<div class="usn-n-msg" style="left:' + (PAD + 2 * COL) + 'px;top:' + PAD + 'px">' + empty + '</div>' : ''));
            sizeCanvas();
            if (!S.viewReady && S.loaded) {
                S.viewReady = true;
                if (!S.view || !viewShowsSomething()) {
                    firstView();
                } else {
                    applyView(false);
                }
            } else {
                applyView(false);
            }
        }
        if (changed && focused) {
            var again = map.querySelector('[data-mac="' + focused.replace(/"/g, '') + '"]');
            if (again) {
                again.focus({ preventScroll: true });
            }
        }
        updateRates();
    }

    /* --------------------------------------------------- pan and zoom */
    function canvasEl() {
        return root.querySelector('[data-usn="topo"]');
    }

    /* the canvas fills the window down to just above the page's own bottom bar */
    function sizeCanvas() {
        var c = canvasEl();
        if (!c) {
            return;
        }
        if (S.mobile) {
            c.style.height = '';
            return;
        }
        var top = c.getBoundingClientRect().top + window.pageYOffset;
        var foot = document.querySelector('.page-foot, footer');
        var fh = foot && /fixed|sticky/.test(getComputedStyle(foot).position) ? foot.offsetHeight : 0;
        var legend = root.querySelector('.usn-legend');
        var lh = legend ? legend.offsetHeight + 8 : 0;
        c.style.height = Math.max(460, Math.round(window.innerHeight - top - fh - lh - 16)) + 'px';
    }

    function applyView(animate) {
        var c = canvasEl();
        var world = root.querySelector('[data-usn="world"]');
        if (!c || !world || !S.view || S.mobile) {
            return;
        }
        var v = S.view;
        world.classList.toggle('is-gliding', !!animate && !reduceMotion());
        world.style.transform = 'translate(' + v.x.toFixed(1) + 'px,' + v.y.toFixed(1) + 'px) scale(' + v.k.toFixed(4) + ')';
        /* the dot grid moves and scales with the map */
        var g = 24 * v.k;
        c.style.backgroundSize = g.toFixed(2) + 'px ' + g.toFixed(2) + 'px';
        c.style.backgroundPosition = (v.x % g).toFixed(1) + 'px ' + (v.y % g).toFixed(1) + 'px';
        clearTimeout(S.viewSave);
        S.viewSave = setTimeout(function () {
            try {
                window.localStorage.setItem('unisense.netmap.view2', JSON.stringify(S.view));
            } catch (e) { /* ignore */ }
        }, 400);
    }

    function viewShowsSomething() {
        var c = canvasEl();
        var L = S.layout;
        if (!c || !L || !S.view) {
            return false;
        }
        var r = c.getBoundingClientRect();
        var v = S.view;
        return v.x + L.w * v.k > 40 && v.y + L.h * v.k > 40 && v.x < r.width - 40 && v.y < r.height - 40;
    }

    /* the whole map in view (never bigger than life) */
    function fitView(animate) {
        var c = canvasEl();
        var L = S.layout;
        if (!c || !L) {
            return;
        }
        var r = c.getBoundingClientRect();
        if (!r.width || !r.height) {
            return;
        }
        var k = Math.max(ZOOM_MIN, Math.min(1, (r.width - 32) / L.w, (r.height - 32) / L.h));
        S.view = { x: (r.width - L.w * k) / 2, y: Math.max(16, (r.height - L.h * k) / 2), k: k };
        applyView(animate);
    }

    function firstView() {
        fitView(false);
        var c = canvasEl();
        var L = S.layout;
        if (!S.view || S.view.k >= 0.6 || !c || !L) {
            return;
        }
        /* a big network: readable, from the top, Internet on the left; drag for the rest */
        var r = c.getBoundingClientRect();
        var k = 0.6;
        S.view = { x: L.w * k <= r.width ? (r.width - L.w * k) / 2 : 12, y: 12, k: k };
        applyView(false);
    }

    function zoomAt(factor, cx, cy, animate) {
        var v = S.view;
        if (!v) {
            return;
        }
        var k = Math.max(ZOOM_MIN, Math.min(ZOOM_MAX, v.k * factor));
        S.view = { x: cx - (cx - v.x) * (k / v.k), y: cy - (cy - v.y) * (k / v.k), k: k };
        applyView(animate);
    }

    function zoomCentre(factor) {
        var r = canvasEl().getBoundingClientRect();
        zoomAt(factor, r.width / 2, r.height / 2, true);
    }

    function bindCanvas() {
        var c = canvasEl();
        var pts = {};
        var drag = null;
        var pinch = null;
        var count = function () { return Object.keys(pts).length; };
        c.addEventListener('pointerdown', function (e) {
            if (S.mobile || (e.pointerType === 'mouse' && e.button !== 0)) {
                return;
            }
            if (e.target.closest && e.target.closest('button, input, select, a, textarea, [data-usn="panel"], [data-usn="zoom"]')) {
                return;
            }
            pts[e.pointerId] = { x: e.clientX, y: e.clientY };
            if (count() === 1) {
                drag = { id: e.pointerId, x: e.clientX, y: e.clientY, vx: S.view ? S.view.x : 0, vy: S.view ? S.view.y : 0, moved: false };
            } else if (count() === 2) {
                var p = Object.keys(pts).map(function (k) { return pts[k]; });
                var r = c.getBoundingClientRect();
                pinch = { d: Math.hypot(p[0].x - p[1].x, p[0].y - p[1].y) || 1, k: S.view.k, x: S.view.x, y: S.view.y,
                    cx: (p[0].x + p[1].x) / 2 - r.left, cy: (p[0].y + p[1].y) / 2 - r.top };
                drag = null;
            }
        });
        c.addEventListener('pointermove', function (e) {
            if (!pts[e.pointerId] || !S.view) {
                return;
            }
            pts[e.pointerId] = { x: e.clientX, y: e.clientY };
            if (pinch && count() === 2) {
                var p = Object.keys(pts).map(function (k) { return pts[k]; });
                var r = c.getBoundingClientRect();
                var k = Math.max(ZOOM_MIN, Math.min(ZOOM_MAX, pinch.k * (Math.hypot(p[0].x - p[1].x, p[0].y - p[1].y) / pinch.d)));
                var mx = (p[0].x + p[1].x) / 2 - r.left, my = (p[0].y + p[1].y) / 2 - r.top;
                S.view = { x: mx - (pinch.cx - pinch.x) * (k / pinch.k), y: my - (pinch.cy - pinch.y) * (k / pinch.k), k: k };
                S.suppressClick = true;
                applyView(false);
                return;
            }
            if (!drag || drag.id !== e.pointerId) {
                return;
            }
            var dx = e.clientX - drag.x, dy = e.clientY - drag.y;
            if (!drag.moved && Math.abs(dx) + Math.abs(dy) < 5) {
                return;
            }
            if (!drag.moved) {
                drag.moved = true;
                c.classList.add('is-panning');
                try {
                    c.setPointerCapture(e.pointerId);
                } catch (err) { /* ignore */ }
            }
            S.view = { x: drag.vx + dx, y: drag.vy + dy, k: S.view.k };
            applyView(false);
        });
        var end = function (e) {
            if (!pts[e.pointerId]) {
                return;
            }
            delete pts[e.pointerId];
            if (drag && drag.moved) {
                S.suppressClick = true;
                setTimeout(function () { S.suppressClick = false; }, 0);
            }
            if (pinch) {
                setTimeout(function () { S.suppressClick = false; }, 0);
            }
            if (!count()) {
                drag = null;
                pinch = null;
                c.classList.remove('is-panning');
            }
        };
        c.addEventListener('pointerup', end);
        c.addEventListener('pointercancel', end);
        c.addEventListener('wheel', function (e) {
            if (!S.view || S.mobile) {
                return;
            }
            e.preventDefault();
            var r = c.getBoundingClientRect();
            /* trackpad pinch arrives as ctrl+wheel with small steps */
            zoomAt(Math.exp(-e.deltaY * (e.ctrlKey ? 0.01 : 0.0016)), e.clientX - r.left, e.clientY - r.top, false);
        }, { passive: false });
        c.addEventListener('keydown', function (e) {
            if (e.target !== c || S.mobile) {
                return;
            }
            var step = 60;
            var v = S.view;
            if (!v) {
                return;
            }
            if (e.key === '+' || e.key === '=') {
                zoomCentre(1.2);
            } else if (e.key === '-' || e.key === '_') {
                zoomCentre(1 / 1.2);
            } else if (e.key === '0') {
                fitView(true);
            } else if (e.key.indexOf('Arrow') === 0) {
                S.view = { x: v.x + (e.key === 'ArrowLeft' ? step : e.key === 'ArrowRight' ? -step : 0),
                    y: v.y + (e.key === 'ArrowUp' ? step : e.key === 'ArrowDown' ? -step : 0), k: v.k };
                applyView(true);
            } else {
                return;
            }
            e.preventDefault();
        });
        root.querySelector('[data-usn="zoom"]').addEventListener('click', function (e) {
            var b = e.target.closest ? e.target.closest('button[data-usn-zoom]') : null;
            if (!b) {
                return;
            }
            var z = b.getAttribute('data-usn-zoom');
            if (z === 'in') {
                zoomCentre(1.25);
            } else if (z === 'out') {
                zoomCentre(1 / 1.25);
            } else {
                fitView(true);
            }
        });
    }

    function renderAll() {
        renderFilters();
        renderStats();
        renderMap();
        renderPanel(false);
    }

    /* -------------------------------------------------------- block / allow */
    var toastTimer = null;

    function toast(text, kind, undoMac) {
        var el = root.querySelector('.usn-toast');
        if (!el) {
            el = document.createElement('div');
            el.className = 'usn-toast';
            el.setAttribute('role', 'status');
            el.setAttribute('aria-live', 'polite');
            root.appendChild(el);
            el.addEventListener('click', function (e) {
                var b = e.target.closest ? e.target.closest('[data-usn-undo]') : null;
                if (b) {
                    el.classList.remove('is-on');
                    toggleBlock(b.getAttribute('data-usn-undo'));
                }
            });
        }
        var icon = kind === 'blocked' ? 'fa-lock' : kind === 'allowed' ? 'fa-lock-open' : kind === 'info' ? 'fa-copy' : 'fa-triangle-exclamation';
        el.className = 'usn-toast is-' + kind;
        el.innerHTML = '<i class="fa ' + icon + '" aria-hidden="true"></i><span></span>' +
            (undoMac ? '<button type="button" data-usn-undo="' + esc(undoMac) + '">' + esc(t('undo', 'Undo')) + '</button>' : '');
        el.querySelector('span').textContent = text;
        void el.offsetWidth;            // restart the slide-in
        el.classList.add('is-on');
        clearTimeout(toastTimer);
        toastTimer = setTimeout(function () { el.classList.remove('is-on'); }, kind === 'error' ? 6000 : 4500);
    }

    /* block or allow at once on screen (the animation runs while the firewall saves it) */
    function toggleBlock(mac) {
        var d = S.devices[mac];
        if (!d || !S.canBlock || mac in S.pending) {
            return;
        }
        var on = !S.blocked[mac];
        var name = label(d);
        if (on && mac === S.self) {
            toast(t('selfDevice', 'This is the device you are using') + ': ' + t('selfBlock', 'blocking it would lock you out.'), 'error');
            return;
        }
        S.pending[mac] = on;
        S.anim[mac] = { kind: on ? 'cut' : 'join', t: Date.now() };
        if (on) {
            S.blocked[mac] = true;
        } else {
            delete S.blocked[mac];
        }
        renderAll();
        postJson('/api/unisense/profiles/block', { mac: mac, on: on ? '1' : '0' }).then(function (res) {
            delete S.pending[mac];
            if (res && res.result === 'saved') {
                if (res.settings && Array.isArray(res.settings.blocked)) {
                    var blocked = {};
                    res.settings.blocked.forEach(function (m) {
                        blocked[normMac(m)] = true;
                    });
                    Object.keys(S.pending).forEach(function (m) {
                        if (S.pending[m]) {
                            blocked[m] = true;
                        } else {
                            delete blocked[m];
                        }
                    });
                    S.blocked = blocked;
                }
                toast(on ? name + ' ' + t('isBlocked', 'is blocked: nothing gets through the firewall.') :
                    name + ' ' + t('isAllowed', 'is allowed again.'), on ? 'blocked' : 'allowed', mac);
            } else {
                /* back to how it was, without a show */
                delete S.anim[mac];
                if (on) {
                    delete S.blocked[mac];
                } else {
                    S.blocked[mac] = true;
                }
                toast((res && (res.error || res.errorMessage)) || t('blockError', 'Could not save. Try again.'), 'error');
            }
            renderAll();
        });
        /* drop the animation class once it has played, so a later render never replays it */
        setTimeout(function () {
            var a = S.anim[mac];
            if (a && Date.now() - a.t >= 1500) {
                delete S.anim[mac];
                var el = root.querySelector('.usn-tile[data-mac="' + mac + '"]');
                if (el) {
                    el.classList.remove('is-cutting', 'is-joining');
                }
            }
        }, 1650);
    }

    /* -------------------------------------------------------- device panel
     * Click a device: a panel on the right (a sheet from the bottom on a phone) with
     * Overview, Settings (name, icon, connected via, link, what connects through it) and
     * Rules (block / allow, the profiles it is in).
     */
    function panelEl() {
        return root.querySelector('[data-usn="panel"]');
    }

    function openDevice(mac, tab) {
        if (!S.devices[mac]) {
            return;
        }
        var same = S.selected === mac;
        S.selected = mac;
        S.panelTab = tab || (same ? S.panelTab : 'overview') || 'overview';
        S.panelMsg = '';
        if (!same) {
            S.rules = null;
        }
        renderPanel(true);
        renderMap();
        var p = panelEl();
        if (p) {
            var first = p.querySelector('[data-usn-tab="' + S.panelTab + '"]');
            if (first) {
                first.focus({ preventScroll: true });
            }
        }
    }

    function closePanel() {
        var mac = S.selected;
        S.selected = null;
        var p = panelEl();
        if (p) {
            p.classList.remove('is-open');
            p.setAttribute('aria-hidden', 'true');
        }
        renderMap();
        var el = mac && root.querySelector('.usn-tile[data-mac="' + mac + '"]');
        if (el) {
            el.focus({ preventScroll: true });
        }
    }

    function infoRows(rowsList) {
        return '<table class="usn-info"><tbody>' + rowsList.map(function (r) {
            return '<tr><th>' + esc(r[0]) + '</th><td>' + r[1] + '</td></tr>';
        }).join('') + '</tbody></table>';
    }

    function panelOverview(d) {
        var mac = d.mac;
        var net = S.interfaces.filter(function (i) { return i.id === d.ifid; })[0];
        var up = parentOf(mac);
        var lt = linkType(mac, up && S.devices[up] ? up : '');
        return '<div class="usn-p-chips"><span class="usn-chip usn-chip-' + (d.online ? 'ok' : 'neutral') + '">' +
            esc(d.online ? t('online', 'Online') : t('offline', 'Offline')) + '</span>' +
            (S.blocked[mac] ? '<span class="usn-chip usn-chip-crit"><i class="fa fa-lock"></i> ' + esc(t('blocked', 'Blocked')) + '</span>' : '') +
            '<span class="usn-chip usn-chip-neutral usn-chip-link is-' + lt + '">' + esc(t('link_' + lt, LINK_NAMES[lt])) + '</span></div>' +
            '<div class="usn-p-rate" data-usn-panel-rate></div>' +
            infoRows([
                [t('ip', 'IP address'), d.ips.length ? d.ips.map(esc).join('<br>') : '&mdash;'],
                [t('mac', 'MAC address'), '<code>' + esc(mac) + '</code>'],
                [t('vendor', 'Vendor'), esc(d.vendor) || '&mdash;'],
                [t('hostname', 'Hostname'), esc(d.hostname) || '&mdash;'],
                [t('network', 'Network'), esc(net ? net.name : d.ifname) || '&mdash;'],
                [t('via', 'Connected via'), up && S.devices[up] ? '<a href="#" data-usn-goto="' + esc(up) + '">' + esc(label(S.devices[up])) + '</a>' :
                    esc(t('viaNetwork', 'Directly to') + ' ' + (net ? net.name : t('network', 'the network')))],
                [t('throughThis', 'Through this'), (S.kids[mac] || []).length ? String(countUnder(mac)) + ' ' + esc(t('devices', 'devices').toLowerCase()) : '&mdash;']
            ]);
    }

    function countUnder(mac) {
        return (S.kids[mac] || []).reduce(function (n, m) { return n + 1 + countUnder(m); }, 0);
    }

    function panelSettings(d) {
        var mac = d.mac;
        var l = S.labels[mac] || null;
        var current = (l && l.icon && ICONS[l.icon]) ? l.icon : 'auto';
        var guess = guessIcon(d);
        var net = S.interfaces.filter(function (i) { return i.id === d.ifid; })[0];
        var icons = '<button type="button" class="usn-icon-opt" data-icon="auto" aria-pressed="' + (current === 'auto') + '" title="Auto">' +
            '<i class="fa ' + ICONS[guess] + '"></i><span>Auto</span></button>';
        Object.keys(ICONS).forEach(function (k) {
            icons += '<button type="button" class="usn-icon-opt" data-icon="' + k + '" aria-pressed="' + (current === k) + '" title="' + esc(ICON_LABELS[k]) + '">' +
                '<i class="fa ' + ICONS[k] + '"></i><span>' + esc(ICON_LABELS[k]) + '</span></button>';
        });
        var link = l && l.link ? l.link : '';
        var up = parentOf(mac);
        var auto = autoLink(up && S.devices[up] ? up : '');
        var seg = [['', t('linkAuto', 'Auto') + ' (' + t('link_' + auto, LINK_NAMES[auto]) + ')'], ['cable', t('link_cable', 'Cable')], ['wifi', t('link_wifi', 'Wi-Fi')]]
            .map(function (o) {
                return '<label class="usn-seg-opt"><input type="radio" name="usn-link" value="' + o[0] + '"' + (link === o[0] ? ' checked' : '') + '><span>' + esc(o[1]) + '</span></label>';
            }).join('');
        return '<div class="usn-p-form">' +
            '<div class="form-group"><label for="usn-name">' + esc(t('name', 'Name')) + '</label>' +
            '<input id="usn-name" type="text" class="form-control" maxlength="64" autocomplete="off" value="' + esc(l && l.name ? l.name : '') +
            '" placeholder="' + esc(d.hostname || d.vendor || d.ips[0] || d.mac) + '"></div>' +
            '<div class="form-group"><label>' + esc(t('icon', 'Icon')) + '</label><div class="usn-icon-grid">' + icons + '</div></div>' +
            viaHtml(d, net) +
            '<div class="form-group"><label>' + esc(t('link', 'Connection')) + '</label><div class="usn-seg" role="radiogroup">' + seg + '</div>' +
            '<small class="usn-hint">' + esc(t('linkHint', 'How its wire is drawn. Under an access point it is Wi-Fi, under a switch a cable, otherwise "through the network".')) + '</small></div>' +
            '<div class="usn-dialog-msg" role="alert">' + esc(S.panelMsg || '') + '</div>' +
            '<div class="usn-p-actions">' +
            (l && (l.name || l.icon) ? '<button type="button" class="btn btn-default" data-usn-act="reset">' + esc(t('reset', 'Reset name and icon')) + '</button>' : '') +
            '<button type="button" class="btn btn-primary" data-usn-act="save">' + esc(t('save', 'Save')) + '</button></div></div>';
    }

    function panelRules(d) {
        var mac = d.mac;
        var blocked = !!S.blocked[mac];
        var mine = mac === S.self;
        var html = '<section class="usn-p-card' + (blocked ? ' is-blocked' : '') + '"><h4><i class="fa fa-' + (blocked ? 'lock' : 'lock-open') + '"></i> ' +
            esc(blocked ? t('blocked', 'Blocked') : t('allowed', 'Allowed')) + '</h4><p>' +
            esc(blocked ? t('blockedText', 'Nothing gets through the firewall to or from this device.') :
                t('allowedText', 'Block it to cut it off completely: no Internet, no other networks, not even the firewall.')) + '</p>';
        if (!S.canBlock) {
            html += '<p class="usn-hint">' + esc(t('noBlock', 'Blocking needs UniSense 1.10 and the Network Map privilege.')) + '</p>';
        } else if (mine && !blocked) {
            html += '<p class="usn-hint">' + esc(t('selfDevice', 'This is the device you are using')) + '.</p>';
        } else {
            html += '<button type="button" class="btn ' + (blocked ? 'btn-success' : 'btn-danger') + '" data-usn-act="block">' +
                '<i class="fa fa-' + (blocked ? 'lock-open' : 'lock') + '"></i> ' + esc(blocked ? t('allowDevice', 'Allow device') : t('blockDevice', 'Block device')) + '</button>';
        }
        html += '</section><section class="usn-p-card"><h4><i class="fa fa-user-group"></i> ' + esc(t('profiles', 'Profiles')) + '</h4>';
        if (S.rules === null) {
            html += '<p class="usn-hint"><i class="fa fa-spinner fa-pulse"></i></p>';
            loadRules();
        } else if (S.rules === false) {
            html += '<p>' + esc(t('rulesShield', 'Pause, bedtime and stricter browsing are set in profiles, in Shield.')) + '</p>';
        } else {
            var mineProfiles = S.rules.profiles.filter(function (p) { return p.devices.indexOf(mac) !== -1; });
            var state = {};
            (S.rules.states || []).forEach(function (x) { state[x.uuid] = x; });
            html += mineProfiles.length ? '<ul class="usn-p-list">' + mineProfiles.map(function (p) {
                var st = state[p.uuid] || {};
                var what = [p.strict ? t('strict', 'Stricter browsing') : '', p.bedtime ? t('bedtime', 'Bedtime') + ' ' + p.wd_from + '–' + p.wd_to : '']
                    .filter(Boolean).join(' · ');
                return '<li><b>' + esc(p.name) + '</b>' + (st.state === 'paused' ? ' <span class="usn-chip usn-chip-warn">' + esc(t('paused', 'Paused')) + '</span>' :
                    st.state === 'bedtime' ? ' <span class="usn-chip usn-chip-neutral">' + esc(t('bedtime', 'Bedtime')) + '</span>' : '') +
                    (what ? '<small>' + esc(what) + '</small>' : '') + '</li>';
            }).join('') + '</ul>' : '<p>' + esc(t('noProfile', 'Not in any profile.')) + '</p>';
            if (S.rules.quarantine.indexOf(mac) !== -1) {
                html += '<p><span class="usn-chip usn-chip-warn">' + esc(t('quarantined', 'Quarantined')) + '</span></p>';
            }
        }
        html += '<a class="btn btn-default btn-sm" href="/ui/unisense/shield#profiles">' + esc(t('openProfiles', 'Open profiles')) + ' <i class="fa fa-arrow-right"></i></a></section>';
        return html;
    }

    /* the address of a page, as this GUI's own menu has it (so only what is installed and allowed) */
    function menuLink(prefix) {
        var a = document.querySelector('#mainmenu a[href^="' + prefix + '"]');
        return a ? a.getAttribute('href') : '';
    }

    /* where in OPNsense to change things about this device: each says where it goes; what the
       page needs (the MAC, the IP) is copied first */
    function manageActions(d) {
        var ip4 = d.ips.filter(function (i) { return i.indexOf(':') === -1; })[0] || '';
        var ip = ip4 || d.ips[0] || '';
        var host = (S.labels[d.mac] && S.labels[d.mac].name) || d.hostname || '';
        var out = [];
        var add = function (icon, title, where, href, copy, note) {
            if (href) {
                out.push({ icon: icon, title: title, where: where, href: href, copy: copy || '', note: note || '' });
            }
        };
        var res = t('reserve', 'Give it a fixed IP address');
        var resText = t('reserveText', 'Add a reservation with its MAC address');
        if (menuLink('/ui/kea/')) {
            add('fa-thumbtack', res, 'Services › Kea DHCP › Kea DHCPv4 › Reservations', menuLink('/ui/kea/dhcp/v4') && '/ui/kea/dhcp/v4#reservations', d.mac, resText);
        }
        if (menuLink('/ui/dnsmasq/')) {
            add('fa-thumbtack', res, 'Services › Dnsmasq DNS & DHCP › Hosts', '/ui/dnsmasq/settings#hosts', d.mac, resText);
        }
        if (menuLink('/services_dhcp.php')) {
            add('fa-thumbtack', res, 'Services › ISC DHCPv4 › ' + (d.ifname || 'LAN') + ' › static mapping',
                '/services_dhcp_edit.php?if=' + encodeURIComponent(d.ifid || 'lan') + '&mac=' + encodeURIComponent(d.mac) +
                (host ? '&hostname=' + encodeURIComponent(host.replace(/[^A-Za-z0-9-]/g, '-')) : ''), d.mac, resText);
        }
        add('fa-signature', t('dnsName', 'Give it a name in local DNS'), 'Services › Unbound DNS › Overrides', menuLink('/ui/unbound/overrides'), ip,
            t('dnsText', 'Other devices then find it by name'));
        add('fa-list-check', t('fwRules', 'Firewall rules for it'), 'Firewall › Rules', menuLink('/ui/firewall/filter') || menuLink('/firewall_rules.php'), ip,
            t('fwText', 'Allow or block single ports or services'));
        add('fa-gauge', t('shaper', 'Limit its speed'), 'Firewall › Shaper', menuLink('/ui/trafficshaper'), ip,
            t('shaperText', 'A pipe and a rule with its address'));
        add('fa-power-off', t('wol', 'Wake it up'), 'Services › Wake on LAN', menuLink('/ui/wol'), d.mac, t('wolText', 'Wake on LAN with its MAC address'));
        add('fa-satellite-dish', t('ping', 'Ping it'), 'Interfaces › Diagnostics › Ping', menuLink('/ui/diagnostics/ping'), ip);
        add('fa-route', t('trace', 'Trace the route to it'), 'Interfaces › Diagnostics › Trace Route', menuLink('/ui/diagnostics/traceroute'), ip);
        add('fa-table-list', t('leases', 'DHCP leases'), 'Services › DHCP › Leases',
            menuLink('/ui/kea/dhcp/leases4') || menuLink('/ui/dnsmasq/leases') || menuLink('/status_dhcp_leases.php'), d.mac);
        add('fa-network-wired', t('arp', 'ARP table'), 'Interfaces › Diagnostics › ARP Table', menuLink('/ui/diagnostics/interface/arp'), d.mac);
        return out;
    }

    function panelManage(d) {
        var acts = manageActions(d);
        S.manage = acts;
        return '<p class="usn-hint usn-p-lead">' + esc(t('manageLead', 'Change this device in OPNsense. Each opens the right page in a new tab; what it needs is copied first.')) + '</p>' +
            (acts.length ? '<div class="usn-acts">' + acts.map(function (a, i) {
                return '<a class="usn-act" href="' + esc(a.href) + '" target="_blank" rel="noopener" data-usn-manage="' + i + '">' +
                    '<span class="usn-act-icon"><i class="fa ' + a.icon + '" aria-hidden="true"></i></span>' +
                    '<span class="usn-act-text"><b>' + esc(a.title) + '</b><small>' + esc(a.where) + '</small>' +
                    (a.copy ? '<small class="usn-act-copy"><i class="fa fa-copy"></i> ' + esc(a.copy) + (a.note ? ' · ' + esc(a.note) : '') + '</small>' : '') +
                    '</span><i class="fa fa-arrow-up-right-from-square usn-act-go" aria-hidden="true"></i></a>';
            }).join('') + '</div>' : '<p>' + esc(t('noManage', 'Nothing to manage here with your privileges.')) + '</p>');
    }

    function copyText(text) {
        if (!text) {
            return Promise.resolve(false);
        }
        try {
            if (navigator.clipboard && window.isSecureContext) {
                return navigator.clipboard.writeText(text).then(function () { return true; }, function () { return false; });
            }
        } catch (e) { /* fall through */ }
        var ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        var ok = false;
        try {
            ok = document.execCommand('copy');
        } catch (e) { /* ignore */ }
        document.body.removeChild(ta);
        return Promise.resolve(ok);
    }

    /* the profiles (Shield privilege): asked once per opened device */
    function loadRules() {
        if (S.rulesLoading) {
            return;
        }
        S.rulesLoading = true;
        fetchJson('/api/unisense/profiles/get').then(function (r) {
            S.rulesLoading = false;
            S.rules = r && r.settings ? { profiles: r.settings.profiles || [], quarantine: r.settings.quarantine || [],
                states: (r.status && r.status.profiles) || [] } : false;
            if (S.panelTab === 'rules') {
                renderPanel(true);
            }
        });
    }

    function renderPanel(force) {
        var p = panelEl();
        if (!p) {
            return;
        }
        var d = S.selected && S.devices[S.selected];
        if (!d) {
            if (S.selected) {
                closePanel();
            }
            return;
        }
        /* a form being filled in is never rebuilt by a refresh */
        if (!force && S.panelTab === 'settings') {
            return;
        }
        var k = iconKey(d);
        var up = parentOf(d.mac);
        var lt = linkType(d.mac, up && S.devices[up] ? up : '');
        var tabs = [['overview', 'fa-eye', t('overview', 'Overview')], ['settings', 'fa-gear', t('settings', 'Settings')],
            ['rules', 'fa-shield-halved', t('rules', 'Rules')], ['manage', 'fa-sliders', t('manage', 'Manage')]];
        var body = S.panelTab === 'settings' ? panelSettings(d) : S.panelTab === 'rules' ? panelRules(d) :
            S.panelTab === 'manage' ? panelManage(d) : panelOverview(d);
        var scroll = p.querySelector('.usn-p-body') ? p.querySelector('.usn-p-body').scrollTop : 0;
        p.innerHTML = '<header class="usn-p-head"><span class="usn-tile-icon"><i class="fa ' + ICONS[k] + '" aria-hidden="true"></i></span>' +
            '<span class="usn-p-title"><b id="usn-p-name">' + esc(label(d)) + '</b><small>' + esc(t('link_' + lt, LINK_NAMES[lt])) +
            (up && S.devices[up] ? ' · ' + esc(label(S.devices[up])) : '') + ' · ' + esc(d.ips[0] || d.mac) + '</small></span>' +
            '<button type="button" class="usn-p-close" data-usn-act="close" aria-label="' + esc(t('close', 'Close')) + '"><i class="fa fa-xmark"></i></button></header>' +
            '<nav class="usn-p-tabs" role="tablist">' + tabs.map(function (x) {
                return '<button type="button" role="tab" data-usn-tab="' + x[0] + '" aria-selected="' + (S.panelTab === x[0]) + '"><i class="fa ' + x[1] + '"></i> ' + esc(x[2]) + '</button>';
            }).join('') + '</nav><div class="usn-p-body" role="tabpanel">' + body + '</div>';
        p.querySelector('.usn-p-body').scrollTop = force ? 0 : scroll;
        /* below the page's own top bar, whatever theme draws it */
        var bar = document.querySelector('.navbar-fixed-top, .page-head');
        var top = bar && getComputedStyle(bar).position === 'fixed' ? Math.max(0, Math.round(bar.getBoundingClientRect().bottom)) : 0;
        p.style.setProperty('--usn-top', top + 'px');
        p.classList.add('is-open');
        p.setAttribute('aria-hidden', 'false');
        p.setAttribute('aria-labelledby', 'usn-p-name');
        updatePanelRate();
    }

    function updatePanelRate() {
        var el = root.querySelector('[data-usn-panel-rate]');
        var d = S.selected && S.devices[S.selected];
        if (el && d) {
            var r = deviceRate(d);
            setHtml(el, S.live && (r.in || r.out) ? '<span class="usn-p-dl"><i class="fa fa-arrow-down"></i>' + esc(fmtBits(r.in)) + '</span>' +
                '<span class="usn-p-ul"><i class="fa fa-arrow-up"></i>' + esc(fmtBits(r.out)) + '</span>' : '');
        }
    }

    function bindPanel() {
        var p = panelEl();
        p.addEventListener('click', function (e) {
            e.stopPropagation();            // never a click on the canvas behind it
            var m = e.target.closest ? e.target.closest('[data-usn-manage]') : null;
            if (m) {                        // copy what the page needs; the link opens it
                var a = (S.manage || [])[+m.getAttribute('data-usn-manage')];
                if (a && a.copy) {
                    copyText(a.copy).then(function (ok) {
                        if (ok) {
                            toast(a.copy + ' ' + t('copied', 'copied: paste it on the page that opened.'), 'info');
                        }
                    });
                }
                return;
            }
            var b = e.target.closest ? e.target.closest('[data-usn-tab], [data-usn-act], [data-usn-goto], .usn-icon-opt') : null;
            if (!b) {
                return;
            }
            if (b.hasAttribute('data-usn-tab')) {
                S.panelTab = b.getAttribute('data-usn-tab');
                S.panelMsg = '';
                renderPanel(true);
                var tb = p.querySelector('[data-usn-tab="' + S.panelTab + '"]');
                if (tb) {
                    tb.focus({ preventScroll: true });
                }
            } else if (b.hasAttribute('data-usn-goto')) {
                e.preventDefault();
                openDevice(b.getAttribute('data-usn-goto'), 'overview');
            } else if (b.classList.contains('usn-icon-opt')) {
                p.querySelectorAll('.usn-icon-opt').forEach(function (x) { x.setAttribute('aria-pressed', 'false'); });
                b.setAttribute('aria-pressed', 'true');
            } else {
                var act = b.getAttribute('data-usn-act');
                if (act === 'close') {
                    closePanel();
                } else if (act === 'save') {
                    save(S.selected, false);
                } else if (act === 'reset') {
                    save(S.selected, true);
                } else if (act === 'block') {
                    toggleBlock(S.selected);
                }
            }
        });
        p.addEventListener('input', function (e) {
            if (e.target.classList && e.target.classList.contains('usn-through-find')) {
                var q = String(e.target.value || '').toLowerCase();
                p.querySelectorAll('.usn-through-opt').forEach(function (o) {
                    o.hidden = !!q && o.textContent.toLowerCase().indexOf(q) === -1 && !o.querySelector('input').checked;
                });
            }
        });
        p.addEventListener('keydown', function (e) {
            if (e.key === 'Enter' && e.target.id === 'usn-name') {
                e.preventDefault();
                save(S.selected, false);
            }
        });
        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape' && S.selected && !document.querySelector('.modal.in')) {
                closePanel();
            }
        });
    }

    /* "Connected via" and "Connected through this device" in a device's window */
    function viaHtml(d, net) {
        var mac = d.mac;
        var below = descendants(mac);
        var above = ancestors(mac);
        var same = Object.keys(S.devices).filter(function (m) {
            return m !== mac && S.devices[m].ifid === d.ifid;
        });
        var infra = function (m) {
            return ['ap', 'switch', 'router'].indexOf(iconKey(S.devices[m])) !== -1 ? 0 : 1;
        };
        var byName = function (a, b) {
            return infra(a) - infra(b) || label(S.devices[a]).localeCompare(label(S.devices[b]));
        };
        var cur = parentOf(mac);
        var opts = '<option value="">' + esc(t('viaNetwork', 'Directly to') + ' ' + (net ? net.name : t('network', 'the network'))) + '</option>' +
            same.filter(function (m) { return !below[m]; }).sort(byName).map(function (m) {
                var o = S.devices[m];
                return '<option value="' + esc(m) + '"' + (m === cur ? ' selected' : '') + '>' + esc(label(o)) +
                    (o.ips[0] ? ' · ' + esc(o.ips[0]) : '') + '</option>';
            }).join('');
        var kids = same.filter(function (m) { return !above[m]; }).sort(function (a, b) {
            var ka = parentOf(a) === mac ? 0 : 1, kb = parentOf(b) === mac ? 0 : 1;
            return ka - kb || label(S.devices[a]).localeCompare(label(S.devices[b]));
        });
        var nKids = kids.filter(function (m) { return parentOf(m) === mac; }).length;
        var open = nKids || infra(mac) === 0;
        return '<div class="form-group usn-via"><label for="usn-via">' + esc(t('via', 'Connected via')) + '</label>' +
            '<select id="usn-via" class="form-control">' + opts + '</select>' +
            '<small class="usn-hint">' + esc(t('viaHint', 'An access point or switch it connects through. The firewall cannot see this, so it is up to you; its wire on the map starts there.')) + '</small></div>' +
            (kids.length ? '<details class="usn-through"' + (open ? ' open' : '') + '><summary>' +
                esc(t('through', 'Devices connected through this')) + ' <span class="usn-chip">' + nKids + '</span></summary>' +
                (kids.length > 6 ? '<input type="search" class="form-control input-sm usn-through-find" placeholder="' + esc(t('find', 'Find a device')) + '">' : '') +
                '<div class="usn-through-list">' + kids.map(function (m) {
                    var o = S.devices[m];
                    var p = parentOf(m);
                    var elsewhere = p && p !== mac && S.devices[p] ? ' · ' + esc(t('now', 'now via')) + ' ' + esc(label(S.devices[p])) : '';
                    return '<label class="usn-through-opt"><input type="checkbox" value="' + esc(m) + '"' + (p === mac ? ' checked' : '') + '>' +
                        '<i class="fa ' + ICONS[iconKey(o)] + '" aria-hidden="true"></i><span><b>' + esc(label(o)) + '</b><small>' +
                        esc(o.ips[0] || m) + elsewhere + '</small></span></label>';
                }).join('') + '</div></details>' : '');
    }

    /* save one device's label: what is not given stays as it was; nothing left: removed */
    function putLabel(mac, patch) {
        var l = S.labels[mac];
        var next = { name: l ? l.name : '', icon: l ? l.icon : '', parent: l ? (l.parent || '') : '', link: l ? (l.link || '') : '' };
        Object.keys(patch).forEach(function (k) {
            next[k] = patch[k];
        });
        var req;
        var empty = !next.name && !next.icon && !next.parent && !next.link;
        if (empty) {
            req = l ? postJson('/api/unisense/networkmap/del_device/' + encodeURIComponent(l.uuid), {}) :
                Promise.resolve({ result: 'deleted' });
        } else {
            var body = { device: { mac: mac, name: next.name, icon: next.icon, parent: next.parent, link: next.link } };
            req = l ? postJson('/api/unisense/networkmap/set_device/' + encodeURIComponent(l.uuid), body) :
                postJson('/api/unisense/networkmap/add_device', body);
        }
        return req.then(function (res) {
            if (res && (res.result === 'saved' || res.result === 'deleted')) {
                if (empty) {
                    delete S.labels[mac];
                } else {
                    S.labels[mac] = { uuid: res.uuid || (l && l.uuid) || '', name: next.name, icon: next.icon, parent: next.parent, link: next.link };
                }
            }
            return res;
        });
    }

    /* save the panel's settings; reset: only the name and icon go back to what was detected */
    function save(mac, reset) {
        var p = panelEl();
        var d = S.devices[mac];
        if (!p || !d) {
            return;
        }
        var msg = function (text, ok) {
            var el = p.querySelector('.usn-dialog-msg');
            if (el) {
                el.textContent = text;
                el.classList.toggle('is-ok', !!ok);
            }
        };
        var nameEl = p.querySelector('#usn-name');
        var name = reset || !nameEl ? '' : String(nameEl.value || '').trim();
        var pressed = p.querySelector('.usn-icon-opt[aria-pressed="true"]');
        var icon = reset || !pressed ? '' : pressed.getAttribute('data-icon');
        msg('');
        if (name.length > 64 || /[<>\x00-\x1f\x7f]/.test(name)) {
            msg(t('nameError', 'Use up to 64 characters (no < or >).'));
            return;
        }
        if (icon === 'auto') {
            icon = '';
        }
        var own = { name: name, icon: icon };
        var changes = [];
        if (!reset) {
            var via = p.querySelector('#usn-via');
            if (via) {
                own.parent = normMac(via.value) || '';
            }
            var lk = p.querySelector('input[name="usn-link"]:checked');
            own.link = lk ? lk.value : '';
            /* devices ticked (or unticked) under "connected through this" */
            p.querySelectorAll('.usn-through-list input[type="checkbox"]').forEach(function (cb) {
                var m = normMac(cb.value);
                if (!m || m === own.parent) {
                    return;
                }
                var was = parentOf(m) === mac;
                if (cb.checked !== was) {
                    changes.push([m, { parent: cb.checked ? mac : '' }]);
                }
            });
        }
        changes.unshift([mac, own]);
        var buttons = p.querySelectorAll('.usn-p-actions .btn');
        buttons.forEach(function (b) { b.disabled = true; });
        /* one after the other: each is a configuration save */
        var chain = Promise.resolve(null);
        var failed = null;
        changes.forEach(function (c) {
            chain = chain.then(function () {
                if (failed) {
                    return null;
                }
                return putLabel(c[0], c[1]).then(function (res) {
                    if (!(res && (res.result === 'saved' || res.result === 'deleted'))) {
                        failed = res || {};
                    }
                });
            });
        });
        chain.then(function () {
            buttons.forEach(function (b) { b.disabled = false; });
            if (!failed) {
                S.panelMsg = t('saved', 'Saved.');
                renderAll();
                renderPanel(true);
                var el = p.querySelector('.usn-dialog-msg');
                if (el) {
                    el.classList.add('is-ok');
                }
                /* sync uuids with the server */
                fetchJson('/api/unisense/networkmap/search_device').then(function (data) {
                    if (data) {
                        var labels = {};
                        rows(data).forEach(function (r) {
                            var m = normMac(r && r.mac);
                            if (m) {
                                labels[m] = { uuid: r.uuid, name: String(r.name || ''), icon: String(r.icon || ''),
                                    parent: normMac(r.parent) || '', link: String(r.link || '') };
                            }
                        });
                        S.labels = labels;
                        renderAll();
                    }
                });
                return;
            }
            var text = t('saveError', 'Could not save the device label.');
            if (failed.validations && typeof failed.validations === 'object') {
                var v = Object.keys(failed.validations).map(function (k) { return failed.validations[k]; });
                if (v.length) {
                    text = v.join(' ');
                }
            } else if (failed.errorMessage) {
                text = failed.errorMessage;
            }
            msg(text);
        });
    }

    /* ---------------------------------------------------------- lifecycle */
    var refreshTimer = null;
    var refreshing = false;

    function refresh(manual) {
        if (refreshing) {
            return;
        }
        refreshing = true;
        clearTimeout(refreshTimer);
        var btn = root.querySelector('[data-usn="refresh"] i');
        if (btn && manual) {
            btn.classList.add('fa-spin');
        }
        load().catch(function () {
            S.failed = !S.loaded;
        }).then(function () {
            refreshing = false;
            if (btn) {
                btn.classList.remove('fa-spin');
            }
            renderAll();
            if (S.live && !trafficTimer && !trafficBusy) {
                pollTraffic();
            }
            refreshTimer = setTimeout(function () { refresh(false); }, 30000);
        });
    }

    document.addEventListener('visibilitychange', function () {
        if (!document.hidden) {
            refresh(false);
            if (S.live) {
                pollTraffic();
            }
        }
    });

    function start() {
        renderShell();
        refresh(false);   /* starts live traffic once the interfaces are known */
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', start);
    } else {
        start();
    }

    /* exposed for tests */
    window.UniSenseNetworkMap = { guessIcon: guessIcon, inSubnet: inSubnet, state: S };
})();
