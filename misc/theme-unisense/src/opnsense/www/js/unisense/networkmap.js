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
 *   /api/unisense/networkmap/rates             live speed per device (pf counters)
 *   /api/diagnostics/traffic/top/<ifs>         live per-host traffic (only if the above fails)
 *   /api/unisense/networkmap/*                 custom device names and icons
 *   /api/unisense/accesspoints/status          which access point each Wi-Fi device is on (OpenWrt, optional)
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

    /* cable colours: yours, or its socket's */
    /* what a device that gives no name is called in the leases and the neighbour table */
    function hostOf(v) {
        var h = String(v === undefined || v === null ? '' : v).trim().replace(/\.$/, '');
        return /^([*?\-]|unknown|localhost|\(null\))$/i.test(h) ? '' : h;
    }

    var CABLE_COLORS = { blue: '#3b82f6', purple: '#a855f7', teal: '#14b8a6', amber: '#f59e0b', pink: '#ec4899',
        green: '#22c55e', red: '#ef4444', slate: '#64748b' };
    var CABLE_NAMES = { blue: 'Blue', purple: 'Purple', teal: 'Teal', amber: 'Amber', pink: 'Pink', green: 'Green', red: 'Red', slate: 'Slate' };
    var AUTO_COLORS = ['blue', 'purple', 'teal', 'amber', 'pink', 'green', 'red'];   /* one per cable, in lane order */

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

    /* bytes, short: 812K, 4.3M, 1.2G, 2.1T */
    function fmtBytesShort(b) {
        b = +b || 0;
        var units = ['B', 'K', 'M', 'G', 'T'];
        var i = 0;
        while (b >= 1000 && i < units.length - 1) {
            b /= 1000;
            i++;
        }
        return (i === 0 ? Math.round(b) : b.toFixed(b >= 10 ? 0 : 1)) + units[i];
    }

    /* bytes, long: 812 B, 4.3 MB, 1.2 GB */
    function fmtBytesLong(b) {
        return fmtBytesShort(b).replace(/^([\d.]+)([KMGT]?)B?$/, function (m, n, u) { return n + ' ' + u + 'B'; });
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
            return r.json().then(plain).catch(function () { return null; });
        }).catch(function () {
            return null;
        }).then(function (v) {
            if (timer) {
                clearTimeout(timer);
            }
            return v;
        });
    }

    /* when names, positions and the forgotten list were read, and when this page last changed something */
    var FRESH = { slow: 0, changed: 0 };

    function postJson(url, payload) {
        return new Promise(function (ready) {
            /* something changed: the next refresh asks for everything, names and positions too */
            var resolve = function (v) {
                FRESH.slow = 0;
                FRESH.changed = Date.now();
                ready(v);
            };
            $.ajax({
                url: url,
                type: 'POST',
                dataType: 'json',
                contentType: 'application/json; charset=utf-8',
                data: JSON.stringify(payload || {}),
                global: false,
                success: function (data) { resolve(plain(data || {})); },
                error: function (xhr) { resolve(plain((xhr && xhr.responseJSON) || { result: 'failed' })); }
            });
        });
    }

    /* -------------------------------------------------------------- state */
    /* a forgotten device counts as back when the every-minute job saw it this long after it was
       forgotten: longer than an ARP entry outlives a device that just left (20 minutes on FreeBSD) */
    var BACK_AFTER = 22 * 60;

    var S = {
        interfaces: [],     // assigned, enabled interfaces
        gateways: [],
        devices: {},        // mac -> device
        labels: {},         // mac -> {uuid, name, icon}
        forgotten: {},      // mac -> when it was forgotten (kept off the map while offline)
        forgetting: {},     // mac -> when: being saved
        unforgetting: {},   // mac -> true: Undo or "came back" being saved
        forgetAsk: '',      // the device whose "Forget this device" is waiting for a yes
        pins: {},           // mac -> [dx, dy]: moved by hand, from the top-left of what it connects through
        pinsDirty: false,   // moved since the last save (saved when Arrange is switched off)
        arrange: false,     // Arrange: dragging a device moves it, not the map
        drag: null,         // {mac, pin}: the device being dragged (the layout reads it)
        system: null,
        rates: {},          // ip -> {in, out}
        filter: 'all',
        query: '',
        showOffline: true,
        nat: true,          // look for a second router in front of the firewall (double NAT)
        ownNat: true,       // this firewall translates addresses itself
        wanKey: '',         // the interface with the default route (from the Internet strip)
        live: true,
        loaded: false,
        failed: false,
        updated: null,
        blocked: {},        // mac -> true: blocked completely (Profiles model, "blocked")
        watched: null,      // mac -> true: keep watch (Profiles model, "watched"); null: not known
        watching: {},       // mac -> being saved
        canBlock: false,    // the block API answered (privilege, UniSense 1.10+)
        self: null,         // the MAC of the device this page runs on: never offered for blocking
        pending: {},        // mac -> true (on) / false (off) while a block or allow is being saved
        anim: {},           // mac -> {kind: 'cut' | 'join', t: ms}
        kids: {},           // mac -> [mac, ...] drawn under it (its subtree's traffic runs on its wire)
        collapsed: {},      // node id -> true: its connected devices folded away
        layout: null,
        mobile: false,      // the phone view (a vertical tree)
        group: true,        // devices of several networks in groups (false: one list)
        ports: [],          // the firewall's physical ports, in order: ETH0, ETH1...
        uplinks: null,      // the interfaces on the Internet's side, as the firewall knows them
        behind: {},         // address of a router of yours -> the networks behind it
        portMacs: {},       // mac -> port, learned by the bridges
        pop: null,          // the open popover: {kind: 'cable'|'port', key}
        stories: {},        // mac -> its last 24 hours, {at, d}: asked for when its panel opens
        hint: '',           // the port you point at: on the box, in a card or in the device's settings
        inet: null,         // the Internet strip's data (false: not available here)
        netOnCard: false,
        view: null,         // {x, y, k}: where the map is panned and zoomed to
        viewReady: false,
        suppressClick: false,
        selected: null,     // the device whose panel is open
        panelTab: 'overview',
        panelMsg: '',
        aps: [],            // connected OpenWrt access points (accesspoints.js)
        wifi: {},           // mac -> {ap, ssid, band, signal, now...}: what they say about their devices
        apNode: {},         // access point id -> its device on the map
        apOf: {},           // mac of that device -> the access point
        rules: null         // its profiles (Shield), null: not asked yet, false: not available
    };

    try {
        var pref = JSON.parse(window.localStorage.getItem('unisense.netmap') || '{}');
        if (typeof pref.showOffline === 'boolean') {
            S.showOffline = pref.showOffline;
        }
        if (typeof pref.nat === 'boolean') {
            S.nat = pref.nat;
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
            window.localStorage.setItem('unisense.netmap', JSON.stringify({ showOffline: S.showOffline, nat: S.nat, live: S.live, group: S.group, collapsed: S.collapsed }));
        } catch (e) { /* ignore */ }
    }

    /* on the Internet's side? The firewall's own answer (ports.py, uplinks), which knows a router inside
       the house from a provider's. Without it: WAN, a provider's address, or the default route */
    function isUplink(ifc) {
        if (S.uplinks) {
            return S.uplinks.indexOf(ifc.identifier) !== -1;
        }
        var lt = String(ifc.link_type || '').toLowerCase();
        return ['dhcp', 'pppoe', 'pptp', 'l2tp', 'ppp'].indexOf(lt) !== -1 || ifc.identifier === 'wan' ||
            (Array.isArray(ifc.routes) ? ifc.routes.indexOf('default') !== -1 : ifc.gateways.length > 0);
    }

    function labelFrom(r) {
        return { uuid: r.uuid, name: String(r.name || ''), icon: String(r.icon || ''), parent: normMac(r.parent) || '',
            link: String(r.link || ''), port: String(r.port || ''), color: String(r.color || ''), made: String(r.made || '') };
    }

    /* switches the firewall can't see, added by hand: labels with the network they are in */
    function placeMade() {
        Object.keys(S.devices).forEach(function (m) {
            if (S.devices[m].made && !(S.labels[m] && S.labels[m].made)) {
                delete S.devices[m];
            }
        });
        Object.keys(S.labels).forEach(function (m) {
            var net = S.labels[m].made;
            if (net && (!S.devices[m] || S.devices[m].made)) {
                S.devices[m] = { mac: m, ips: [], hostname: '', vendor: '', ifname: '', ifid: net, online: true, lease: false, made: true };
            }
        });
    }

    /* the networks behind a router of yours, or null when it is none */
    function netsBehind(d) {
        var hit = d.ips.filter(function (ip) { return S.behind[ip]; })[0];
        return hit ? S.behind[hit] : null;
    }

    /* optional DHCP services: only ask the ones present in this GUI's menu */
    function hasMenu(path) {
        return !!document.querySelector('#mainmenu a[href^="' + path + '"]');
    }

    /* --------------------------------------------------------------- load */
    /* names, positions and the forgotten list change by hand, mostly on this page, which knows it
       at once: after a change here, or every 150 s to notice another browser. The rest each time. */
    var SLOW = 150000;

    function load(all) {
        var now = Date.now(), slow = all || !FRESH.slow || now - FRESH.slow > SLOW;
        var ask = function (url) { return slow ? fetchJson(url) : Promise.resolve(null); };
        return Promise.all([
            fetchJson('/api/interfaces/overview/interfaces_info'),
            fetchJson('/api/routes/gateway/status'),
            fetchJson('/api/diagnostics/interface/get_arp', 30000),
            hasMenu('/ui/kea/') ? fetchJson('/api/kea/leases4/search') : Promise.resolve(null),
            hasMenu('/ui/dnsmasq/') ? fetchJson('/api/dnsmasq/leases/search') : Promise.resolve(null),
            hasMenu('/ui/dhcpv4/leases') ? fetchJson('/api/dhcpv4/leases/search_lease') : Promise.resolve(null),
            ask('/api/unisense/networkmap/search_device'),
            S.system ? Promise.resolve(S.system) : fetchJson('/api/diagnostics/system/system_information'),
            fetchJson('/api/unisense/profiles/blocked'),
            fetchJson('/api/unisense/networkmap/ports'),
            fetchJson('/api/unisense/networkmap/usage', 30000),
            ask('/api/unisense/networkmap/forgotten' + (slow && (S.loads = (S.loads || 0) + 1) % 2 ? '?seen=1' : '')),
            ask('/api/unisense/networkmap/layout')
        ]).then(function (res) {
            if (slow && res[6] && !(FRESH.changed >= now)) {
                FRESH.slow = now;
            }
            if (res[12] && typeof res[12].nat === 'boolean') {
                S.ownNat = res[12].nat;
            }
            /* the saved arrangement; never over moves not saved yet */
            if (res[12] && res[12].layout && typeof res[12].layout === 'object' && !S.pinsDirty && !S.arrange) {
                var pins = {};
                Object.keys(res[12].layout).forEach(function (m) {
                    var v = res[12].layout[m], mm = normMac(m);
                    if (mm && Array.isArray(v) && v.length >= 2 && isFinite(v[0]) && isFinite(v[1])) {
                        pins[mm] = [+v[0], +v[1]];
                    }
                });
                S.pins = pins;
            }
            loadDns();
            /* Internet data per device (24 hours, all time); kept when one poll fails */
            if (res[10] && res[10].ok && res[10].devices) {
                S.usage = res[10].devices;
                S.usageSince = res[10].since || 0;
            }
            var ifRows = rows(res[0]);
            if (!res[0] || (!ifRows.length && !rows(res[2]).length)) {
                S.failed = !S.loaded;
            } else {
                S.failed = false;
            }

            if (res[9] && Array.isArray(res[9].uplinks)) {
                S.uplinks = res[9].uplinks.map(String);
                S.behind = {};
                Object.keys(res[9].behind || {}).forEach(function (ip) {
                    S.behind[ip] = Array.isArray(res[9].behind[ip]) ? res[9].behind[ip].map(String) : [];
                });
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
                    routes: r.routes,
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
                d.hostname = d.hostname || hostOf(a.hostname);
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
                d.hostname = d.hostname || hostOf(l[hostKey]);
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
            /* forgotten devices (one-time visitors) stay off the map while offline; one that
               connects again is simply back, and leaves the list */
            if (res[11] && Array.isArray(res[11].forgotten)) {
                var fg = {};
                res[11].forgotten.forEach(function (x) {
                    var m = normMac(x && x.mac);
                    if (!m || m in S.unforgetting) {
                        return;
                    }
                    if ((+x.seen || 0) > (+x.t || 0) + BACK_AFTER) {
                        cameBack(m);           // it connected again while the map was closed
                    } else {
                        fg[m] = +x.t || 0;
                    }
                });
                Object.keys(S.forgetting).forEach(function (m) {
                    fg[m] = S.forgetting[m];
                });
                S.forgotten = fg;
            }
            Object.keys(S.forgotten).forEach(function (m) {
                var d = devices[m];
                if (!d) {
                    return;
                }
                if (d.online) {
                    cameBack(m);
                } else {
                    delete devices[m];
                }
            });
            S.devices = devices;

            /* labels */
            if (res[6]) {
                var labels = {};
                rows(res[6]).forEach(function (r) {
                    var mac = normMac(r && r.mac);
                    if (mac) {
                        labels[mac] = labelFrom(r);
                    }
                });
                S.labels = labels;
            }
            placeMade();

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
                takeWatched(res[8]);
                S.self = normMac(res[8].self) || null;
                S.canBlock = true;
            }
            /* the firewall's own ports: what runs over each, and who was learned behind which */
            if (res[9] && Array.isArray(res[9].ports)) {
                S.ports = res[9].ports.filter(function (p) { return p && /^[a-z][a-z0-9_]*\d$/.test(String(p.name)); }).map(function (p, i) {
                    return { name: String(p.name), label: 'ETH' + i, up: !!p.up, speed: String(p.speed || ''),
                        carries: Array.isArray(p.carries) ? p.carries.map(String) : [String(p.name)] };
                });
                var pm = {};
                Object.keys(res[9].macs || {}).forEach(function (m) {
                    var k = normMac(m);
                    if (k) {
                        pm[k] = String(res[9].macs[m]);
                    }
                });
                S.portMacs = pm;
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

    /* ------------------------------------------------------ access points
     * Asked beside the map's own data, never before it: one that is off must not hold the map up.
     */
    var AP = window.UniSenseAps || null;

    function useAps(d) {
        if (!d || !d.ok || !Array.isArray(d.aps) || !d.wifi || typeof d.wifi !== 'object') {
            return false;
        }
        var wifi = {};
        Object.keys(d.wifi).forEach(function (m) {
            if (normMac(m) && d.wifi[m]) {
                wifi[normMac(m)] = d.wifi[m];
            }
        });
        S.aps = d.aps.filter(function (a) { return a && a.id; });
        S.wifi = wifi;
        S.cable = {};
        Object.keys(d.cable && typeof d.cable === 'object' ? d.cable : {}).forEach(function (m) {
            if (normMac(m) && d.cable[m]) {
                S.cable[normMac(m)] = d.cable[m];
            }
        });
        S.apsNow = +d.t || Date.now() / 1000;       // the firewall's clock: a phone's may be wrong
        placeAps();
        return true;
    }

    /* which device on the map is which access point: the one with one of its addresses */
    function placeAps() {
        S.apNode = {};
        S.apOf = {};
        S.aps.forEach(function (a) {
            var hit = (a.macs || []).map(normMac).filter(function (m) { return m && S.devices[m] && !S.apOf[m]; })[0];
            if (hit) {
                S.apNode[a.id] = hit;
                S.apOf[hit] = a;
            }
        });
    }

    /* one that is slow must not have the next refresh ask on top of it; after a change (fresh) an
       answer from before it is dropped */
    function loadAps(fresh) {
        if (S.apsAsked && !fresh) {
            return S.apsAsked;
        }
        var me = fetchJson('/api/unisense/accesspoints/status', 30000).then(function (d) {
            if (S.apsAsked !== me) {
                return false;
            }
            S.apsAsked = null;
            S.canAps = !!(d && d.ok);
            return useAps(d);
        });
        S.apsAsked = me;
        return me;
    }

    /* a device that is on now but on none of them has moved to one that is not connected here (or to
       a cable): the last place holds for as long as the firewall itself takes to notice it left */
    var LAST_FOR = 20 * 60;

    function wifiOf(mac) {
        var w = S.wifi[mac];
        var d = S.devices[mac];
        if (!w || (!w.now && d && d.online && S.apsNow - w.t > LAST_FOR)) {
            return null;
        }
        return w;
    }

    /* its Wi-Fi; for an access point linked over Wi-Fi its radio's, which is the other's device */
    function wifiLink(mac) {
        var w = wifiOf(mac);
        if (!w && S.apOf[mac]) {
            (S.apOf[mac].macs || []).some(function (m) {
                w = S.wifi[m] && S.wifi[m].now && S.wifi[m].ap !== S.apOf[mac].id ? S.wifi[m] : null;
                return !!w;
            });
        }
        return w;
    }

    /* what the access points say a device connects through, or '' */
    function autoParent(mac) {
        var w = wifiLink(mac);
        var c = w ? null : (S.cable || {})[mac];          // plugged in behind it: it knows from its switch
        var node = w ? S.apNode[w.ap] : c ? S.apNode[c.ap] : '';
        return node && node !== mac ? node : '';
    }

    /* what you set by hand; "via this access point" only until the access points know better */
    function handParent(mac) {
        var l = S.labels[mac];
        var p = l && l.parent && l.parent !== mac ? l.parent : '';
        return p && S.apOf[p] && autoParent(mac) ? '' : p;
    }

    /* ------------------------------------------------------- live traffic */
    var trafficTimer = null;
    var trafficBusy = false;

    function lanIds() {
        return S.interfaces.filter(function (i) { return !i.uplink && i.status === 'up'; })
            .map(function (i) { return i.id; });
    }

    /* Appearance > Fewer live updates */
    function pace(ms) {
        return window.UniSense && window.UniSense.fx ? window.UniSense.fx.every(ms) : ms;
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
        var again = pace(4000);
        liveRates(ids).then(function (rates) {
            if (rates === null) {
                again = 1200;           // a first reading: nothing to compare with yet; keep what is shown
                return;
            }
            S.rates = rates;
            updateRates();
            pulseLive();
        }).then(function () {
            trafficBusy = false;
            if (S.live) {
                trafficTimer = setTimeout(pollTraffic, again);
            }
        });
    }

    /* live speeds per address {in, out} (bits/s; in = download). UniSense's own reader of pf's
       connection counters, about 0.2 s; core's iftop sampler (4 s a time) only when that fails */
    function liveRates(ids) {
        if (S.ownRates === false) {
            return coreRates(ids);
        }
        return fetchJson('/api/unisense/networkmap/rates', 15000).then(function (d) {
            if (!d || !d.ok || !d.rates || typeof d.rates !== 'object') {
                S.ownRates = (S.ownRates || 0) - 1;
                if (S.ownRates <= -3) {
                    S.ownRates = false;    // three misses in a row: core's sampler for this visit
                }
                return coreRates(ids);
            }
            S.ownRates = 1;
            if (!d.interval) {
                return null;
            }
            var byMac = {};
            Object.keys(d.macs || {}).forEach(function (m) {
                var v = d.macs[m], mm = normMac(m);
                if (mm && Array.isArray(v)) {
                    byMac[mm] = { in: +v[0] || 0, out: +v[1] || 0 };
                }
            });
            S.macRates = byMac;
            var rates = {};
            Object.keys(d.rates).forEach(function (ip) {
                var v = d.rates[ip];
                if (Array.isArray(v)) {
                    rates[ip] = { in: +v[0] || 0, out: +v[1] || 0 };
                }
            });
            return rates;
        });
    }

    function coreRates(ids) {
        S.macRates = null;               // core's sampler answers per address only
        return fetchJson('/api/diagnostics/traffic/top/' + ids.map(encodeURIComponent).join(','), 30000).then(function (data) {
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
            return rates;
        });
    }

    function pulseLive() {
        var dot = root.querySelector('.usn-live-dot');
        if (dot && typeof dot.animate === 'function' && !reduceMotion()) {
            dot.animate([{ opacity: 0.2 }, { opacity: 1 }], { duration: 700, easing: 'ease-out' });
        }
    }

    function deviceRate(d) {
        var m = S.macRates && S.macRates[d.mac];
        if (m) {                         // per device: its IPv4 and IPv6 traffic together
            return { in: m.in, out: m.out };
        }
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
        var total = { in: 0, out: 0 }, busy = [];
        root.querySelectorAll('[data-mac]').forEach(function (el) {
            var d = S.devices[el.getAttribute('data-mac')];
            var slot = el.querySelector('.usn-tile-rate');
            if (!d || !slot) {
                return;
            }
            var r = deviceRate(d);
            setHtml(slot, S.live ? rateHtml(r, true) : '');
            var active = !!S.live && d.online && (r.in + r.out) > 16000;
            el.classList.toggle('is-active', active);
            if (active) {
                busy.push([r.in + r.out, el]);
            }
        });
        /* each ripple is a picture of its own for the browser: with many busy devices only the busiest twelve have one */
        busy.sort(function (a, b) { return b[0] - a[0]; });
        busy.forEach(function (x, i) { x[1].classList.toggle('is-calm', i >= 12); });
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
        updateHardware();
        updatePanelRate();
        root.classList.toggle('usn-live', !!S.live);
    }

    /* ------------------------------------------------------------- render */
    function label(d) {
        var l = S.labels[d.mac];
        return (l && l.name) || (S.apOf[d.mac] ? S.apOf[d.mac].name : '') || d.hostname || d.vendor || d.ips[0] || (d.made ? t('switch', 'Switch') : d.mac);
    }

    function iconKey(d) {
        var l = S.labels[d.mac];
        if (l && l.icon && l.icon !== 'auto' && ICONS[l.icon]) {
            return l.icon;
        }
        return S.apOf[d.mac] ? 'ap' : d.made ? 'switch' : netsBehind(d) ? 'router' : guessIcon(d);
    }

    function matches(d) {
        if (!S.showOffline && !d.online && !S.blocked[d.mac] && !(S.watched && S.watched[d.mac])) {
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
        var hay = [label(d), d.hostname, d.vendor, d.mac, d.ips.join(' '), d.ifname, (netsBehind(d) || []).join(' ')].join(' ').toLowerCase();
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

    function openAps() {
        if (!AP) {
            return;
        }
        AP.open({
            t: t, post: postJson, copy: copyText,
            aps: function () {                  // by the name it has on the map, when it has one of its own there
                return S.aps.map(function (a) {
                    var l = S.labels[S.apNode[a.id]];
                    return l && l.name ? Object.assign({}, a, { name: l.name }) : a;
                });
            },
            use: function (d) {                 // just connected: a device moved by hand was moved from its old place
                var was = {};
                Object.keys(S.pins).forEach(function (m) { was[m] = drawnUnder(m); });
                S.apsAsked = null;
                useAps(d);
                var moved = Object.keys(was).filter(function (m) { return drawnUnder(m) !== was[m]; });
                moved.forEach(function (m) { delete S.pins[m]; });
                if (moved.length) {
                    S.pinsDirty = true;
                    if (!S.arrange) {
                        saveLayout();
                    }
                }
                renderAll();
            },
            reload: function () { return loadAps(true).then(renderAll); }
        });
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
            '    <label class="usn-switch" title="' + esc(t('natHint', 'Look for a second router in front of this firewall, which translates addresses too')) + '"><input type="checkbox" data-usn="nat"> <span>' +
            esc(t('natCheck', 'Detect double NAT')) + '</span></label>' +
            '    <button type="button" class="btn btn-default btn-sm usn-arrange-undo" data-usn="arrange-undo" hidden title="' +
            esc(t('undoMoveHint', 'Undo the last move (Ctrl+Z)')) + '"><i class="fa fa-arrow-rotate-left"></i> ' + esc(t('undoMove', 'Undo')) + '</button>' +
            '    <button type="button" class="btn btn-default btn-sm usn-arrange-reset" data-usn="arrange-reset" hidden>' +
            '<i class="fa fa-rotate-left"></i> ' + esc(t('resetLayout', 'Reset layout')) + '</button>' +
            '    <button type="button" class="btn btn-default btn-sm usn-arrange-btn" data-usn="arrange" aria-pressed="false" title="' +
            esc(t('arrangeHint', 'Move devices on the map: drag them, or use the arrow keys')) + '"><i class="fa fa-up-down-left-right"></i> <span>' +
            esc(t('arrange', 'Arrange')) + '</span></button>' +
            (window.UniSensePorts ? '    <button type="button" class="btn btn-default btn-sm usn-aps-btn" data-usn="ports" hidden><i class="fa fa-clock-rotate-left" aria-hidden="true"></i> ' +
                esc(t('portHistory', 'Port history')) + '</button>' : '') +
            '    <button type="button" class="btn btn-default btn-sm usn-aps-btn" data-usn="aps" hidden title="' +
            esc(t('apsHint', 'Connect OpenWrt access points: Wi-Fi devices then find their own place')) + '"><i class="fa fa-wifi"></i> <span>' + esc(t('aps', 'Access points')) + '</span></button>' +
            '    <button type="button" class="btn btn-default btn-sm" data-usn="refresh" title="' + esc(t('refresh', 'Refresh')) + '" aria-label="' + esc(t('refresh', 'Refresh')) + '"><i class="fa fa-arrows-rotate"></i></button>' +
            '  </div>' +
            '</div>' +
            '<div class="usn-stats" data-usn="stats"><div class="usn-stats-tiles" data-usn="stats-tiles"></div>' + inetHtml() + '</div>' +
            '<div class="usn-topo" data-usn="topo" tabindex="0" role="group" aria-label="' + esc(t('mapLabel', 'Network map: drag to move, scroll to zoom')) + '">' +
            '  <div class="usn-world" data-usn="world"><svg class="usn-wires" data-usn="wires" aria-hidden="true"></svg>' +
            '    <canvas class="usn-flows" data-usn="flows" width="0" height="0" aria-hidden="true"></canvas>' +
            '    <div class="usn-nodes" data-usn="map"></div></div>' +
            '  <div class="usn-pop" data-usn="pop" role="dialog" hidden></div>' +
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
        var nat = root.querySelector('[data-usn="nat"]');
        nat.checked = S.nat;
        nat.addEventListener('change', function () {
            S.nat = nat.checked;
            savePrefs();
            if (!S.nat && S.pop && S.pop.kind === 'nat') {
                closePop();
            }
            renderMap();
            if (S.nat && S.loaded) {
                natResult();
            }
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
                S.macRates = null;
            }
            updateRates();
        });
        root.querySelector('[data-usn="refresh"]').addEventListener('click', function () {
            refresh(true);
        });
        root.querySelector('[data-usn="aps"]').addEventListener('click', openAps);
        if (window.UniSensePorts) {
            root.querySelector('[data-usn="ports"]').addEventListener('click', function () { openPorts(''); });
        }
        root.querySelector('[data-usn="arrange"]').addEventListener('click', function () {
            setArrange(!S.arrange);
        });
        root.querySelector('[data-usn="arrange-undo"]').addEventListener('click', undoMove);
        document.addEventListener('keydown', function (e) {
            if (S.arrange && !S.mobile && (e.ctrlKey || e.metaKey) && !e.shiftKey && (e.key === 'z' || e.key === 'Z') &&
                    !(e.target.closest && e.target.closest('input, textarea, select'))) {
                e.preventDefault();
                undoMove();
            }
        });
        root.querySelector('[data-usn="arrange-reset"]').addEventListener('click', function () {
            if (!Object.keys(S.pins).length) {
                return;
            }
            pushUndo();
            S.pins = {};
            S.pinsDirty = true;
            renderMap();
            arrangeUi();
        });
        window.addEventListener('beforeunload', function (e) {
            if (S.pinsDirty) {             // moves not saved yet: the browser asks before leaving
                e.preventDefault();
                e.returnValue = '';
            }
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
            var pop = e.target.closest ? e.target.closest('[data-usn="pop"]') : null;
            if (pop) {
                e.stopPropagation();
                popClick(e);
                return;
            }
            closePop();
            var natTag = e.target.closest ? e.target.closest('[data-usn-nat]') : null;
            if (natTag) {
                e.stopPropagation();
                if (S.pop && S.pop.kind === 'nat') {
                    closePop();
                } else {
                    openNatCard(e, natTag);
                }
                return;
            }
            var sock = e.target.closest ? e.target.closest('[data-usn-port]') : null;
            if (sock) {
                e.stopPropagation();
                openPortCard(sock.getAttribute('data-usn-port'), e);
                return;
            }
            var cab = e.target.closest && e.target.classList.contains('usn-link-hit') ? e.target.closest('[data-usn-cable]') : null;
            if (cab) {
                e.stopPropagation();
                openCableMenu(cab.getAttribute('data-usn-cable'), e);
                return;
            }
            var hitTile = e.target.closest ? e.target.closest('[data-mac]') : null;
            if (hitTile) {
                e.stopPropagation();
                openDevice(hitTile.getAttribute('data-mac'));
            }
        });
        ['pointerover', 'focusin', 'change'].forEach(function (ev) {
            root.addEventListener(ev, function (e) {
                var tl = !S.drag && ev === 'pointerover' && e.pointerType !== 'touch' && e.target.closest ? e.target.closest('[data-usn="map"] .usn-tile[data-mac]') : null;
                hintPort(portUnder(e.target), tl ? tl.getAttribute('data-mac') : '');
            });
        });
        root.addEventListener('pointerleave', function () { hintPort('', ''); });
        root.querySelector('[data-usn="topo"]').addEventListener('keydown', function (e) {
            var sock = e.target.closest ? e.target.closest('[data-usn-port]') : null;
            if (sock && (e.key === 'Enter' || e.key === ' ')) {
                e.preventDefault();
                e.stopPropagation();
                openPortCard(sock.getAttribute('data-usn-port'), null);
            } else if (e.key === 'Escape' && S.pop) {
                e.stopPropagation();
                closePop(true);
            } else if (S.arrange && !S.mobile && e.key.indexOf('Arrow') === 0) {
                var tl = e.target.closest ? e.target.closest('.usn-tile[data-mac]') : null;
                if (tl) {
                    e.preventDefault();
                    e.stopPropagation();
                    keyMove(tl.getAttribute('data-mac'), e.key, e.shiftKey);
                }
            }
        });
        document.addEventListener('click', function (e) {
            if (S.pop && !(e.target.closest && e.target.closest('[data-usn="pop"]')) && !root.querySelector('[data-usn="topo"]').contains(e.target)) {
                closePop();
            }
        });
        document.addEventListener('visibilitychange', function () {
            root.classList.toggle('usn-paused', document.hidden);
            flowsChanged();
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
                /* the view nobody moved yet follows the canvas (the Internet strip
                   arrives after the first view and takes some of its height) */
                if (!S.mobile && S.view && S.view === S.autoView) {
                    firstView();
                } else if (!S.mobile && S.view && !viewShowsSomething()) {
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
        var box = root.querySelector('[data-usn="stats-tiles"]');
        if (!box) {
            return;
        }
        var macs = Object.keys(S.devices).filter(function (m) { return !S.devices[m].made; });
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
            (S.inet !== false ? '' : stat('fa-globe', t('gateways', 'Gateways'), S.gateways.length ? (gwOk + ' <small>/ ' + S.gateways.length + '</small>') : '&mdash;',
                S.gateways.map(function (g) { return esc(g.name); }).join(' · ')) +
            stat('fa-gauge-high', t('traffic', 'Traffic'), '<span data-usn-total>&mdash;</span>',
                '<i class="fa fa-arrow-down"></i> / <i class="fa fa-arrow-up"></i>' +
                (S.updated ? ' · ' + esc(t('updated', 'Updated')) + ' ' + esc(S.updated.toLocaleTimeString()) : ''), 'usn-stat-traffic')));
        updateRates();
    }


    /* ------------------------------------------------------------ Internet strip
     * The top of the map: how the Internet is doing (the same grade as the dashboard's
     * Internet card), the live speed with a small moving graph, and the day: data, peak,
     * uptime and last reboot, connections, blocked, outages. From /api/unisense/internet/
     * status (every 30 s) and the core's interface counters (every second, speedgraph.js).
     * Without that API (an older install, no privilege) the old Gateways and Traffic
     * tiles stay.
     */
    function inetHtml() {
        var fact = function (k, icon, name, href) {
            return '<a class="usn-fact" data-usn-i="' + k + '" href="' + href + '"><i class="fa ' + icon + '" aria-hidden="true"></i>' +
                '<span><small>' + esc(name) + '</small><b>&ndash;</b></span></a>';
        };
        return '<section class="usn-inet is-unknown" data-usn="inet" aria-label="' + esc(t('internet', 'Internet')) + '">' +
            '<a class="usn-inet-health" href="/ui/routing/configuration"><span class="usn-inet-orb"><i class="fa fa-globe" aria-hidden="true"></i></span>' +
            '<span class="usn-inet-word"><small>' + esc(t('internet', 'Internet')) + '</small><b data-usn-i="grade">&hellip;</b><em data-usn-i="sub"></em></span></a>' +
            '<div class="usn-inet-live"><div class="usn-inet-rates">' +
            '<span class="is-dl"><i class="fa fa-arrow-down" aria-hidden="true"></i><b data-usn-i="rx">&ndash;</b></span>' +
            '<span class="is-ul"><i class="fa fa-arrow-up" aria-hidden="true"></i><b data-usn-i="tx">&ndash;</b></span></div>' +
            '<canvas class="usn-inet-spark" aria-hidden="true"></canvas></div>' +
            '<div class="usn-inet-facts">' +
            fact('today', 'fa-cloud-arrow-down', t('data24', 'Data, 24 h'), '/ui/diagnostics/systemhealth') +
            fact('alltime', 'fa-database', t('allTime', 'All time'), '/ui/diagnostics/systemhealth') +
            fact('peak', 'fa-bolt', t('peak', 'Peak'), '/ui/diagnostics/systemhealth') +
            fact('latency', 'fa-stopwatch', t('latency', 'Latency'), '#ping') +
            fact('uptime', 'fa-power-off', t('uptime', 'Uptime'), '/ui/core/dashboard') +
            fact('states', 'fa-arrow-right-arrow-left', t('connections', 'Connections'), '/ui/diagnostics/firewall/states') +
            fact('blocked', 'fa-shield-halved', t('blocked24', 'Blocked, 24 h'), '/ui/diagnostics/firewall/log') +
            fact('outages', 'fa-plug-circle-xmark', t('outages', 'Outages, 24 h'), '/ui/diagnostics/systemhealth') +
            '</div></section>';
    }

    var inet = { graph: null, stop: null, key: '', timer: null };

    function inetStart() {
        var U = window.UniSenseSpeed;
        var el = root.querySelector('[data-usn="inet"]');
        if (!el || inet.timer) {
            return;
        }
        var pull = function () {
            if (document.hidden) {
                return;
            }
            fetchJson('/api/unisense/internet/status').then(function (d) {
                if (!d || !d.ok) {
                    if (S.inet !== false) {
                        S.inet = false;
                        el.hidden = true;
                        renderStats();
                    }
                    return;
                }
                var back = S.inet === false;
                S.inet = d;
                el.hidden = false;
                if (back) {
                    renderStats();
                }
                inetPaint(d);
                if (U && !inet.graph) {
                    var c = el.querySelector('canvas');
                    inet.graph = new U.Graph(c, { labels: false, window: 60000 });
                    inet.stop = U.poll(function () { return inet.key; }, function (tm, rx, tx) {
                        inet.graph.push(tm, rx, tx);
                        inetTween('rx', rx);
                        inetTween('tx', tx);
                        el.classList.add('is-live');
                    }, inet.graph);
                }
            });
        };
        pull();
        inet.timer = setInterval(pull, 30000);
        document.addEventListener('visibilitychange', function () {
            if (!document.hidden) {
                pull();
            }
        });
    }

    function inetTween(k, to) {
        var b = root.querySelector('[data-usn-i="' + k + '"]');
        if (b) {
            window.UniSenseSpeed.glide(b, to);
        }
    }

    function inetPaint(d) {
        var U = window.UniSenseSpeed || { fmtBytes: String, fmtBits: String, fmtDur: String };
        var el = root.querySelector('[data-usn="inet"]');
        var q = function (k) { return el.querySelector('[data-usn-i="' + k + '"]'); };
        var setFact = function (k, val, title, cls) {
            var a = q(k);
            if (!a) {
                return;
            }
            a.querySelector('b').textContent = val;
            a.title = title || '';
            a.classList.remove('is-ok', 'is-warn', 'is-crit');
            if (cls) {
                a.classList.add(cls);
            }
        };
        var h = d.health || {}, day = d.day || {}, wan = d.wan || {}, fw = d.firewall || {}, sys = d.system || {};
        inet.key = wan.if || '';
        if (S.wanKey !== inet.key) {        // which interface that is decides the double NAT mark
            S.wanKey = inet.key;
            if (S.loaded) {
                renderMap();
            }
        }
        var grade = h.grade || 'unknown';
        ['excellent', 'good', 'online', 'unstable', 'down', 'unknown'].forEach(function (g) { el.classList.toggle('is-' + g, g === grade); });
        var words = { excellent: t('gExcellent', 'Excellent'), good: t('gGood', 'Good'), online: t('gOnline', 'Online'), unstable: t('gUnstable', 'Unstable'), down: t('gDown', 'Down') };
        q('grade').textContent = words[grade] || t('checking', 'Checking…');
        var sub = [wan.name || wan.dev || ''];
        if (h.delay !== null && h.delay !== undefined) {
            sub.push(h.delay + ' ms');
        }
        if (h.loss !== null && h.loss !== undefined) {
            sub.push(h.loss + '% ' + t('lossShort', 'loss'));
        }
        q('sub').textContent = sub.filter(Boolean).join(' · ');
        /* down is the figure, up sits by the label: both fit a quarter of the strip */
        var upBy = function (k, name, tx) {
            var a = q(k);
            if (a) {
                a.querySelector('small').textContent = name + (tx === null ? '' : ' · ↑ ' + U.fmtBytes(tx));
            }
        };
        setFact('today', '↓ ' + U.fmtBytes(day.rx), t('data24Tip', 'Downloaded and uploaded in the last 24 hours'));
        upBy('today', t('data24', 'Data, 24 h'), day.tx || 0);
        var tot = d.total;
        if (tot) {
            var since = tot.since ? new Date(tot.since * 1000).toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' }) : '';
            upBy('alltime', t('allTime', 'All time'), tot.tx);
            setFact('alltime', '↓ ' + U.fmtBytes(tot.rx),
                (tot.source === 'history' ? t('allTimeHistory', 'Since %s, from Reporting › Health history') : t('allTimeOwn', 'Since %s, counted by UniSense')).replace('%s', since));
        } else {
            setFact('alltime', '–', t('allTimeSoon', 'Starts with the next sample'));
        }
        var dly = day.delay_avg;
        var full = day.busy || {}, slow = full.verdict === 'lots' || full.verdict === 'some';
        setFact('latency', dly !== null && dly !== undefined ? dly + ' ms' : '–',
            (dly !== null && dly !== undefined ? t('avg24', 'Average, last 24 hours') : (wan.monitored === false ? t('turnOnMonitor', 'Turn on gateway monitoring') : '')) +
            (slow ? ' · ' + t('pingBusy', '%s ms while the line is busy').replace('%s', Math.round(full.ms)) : ''), full.verdict === 'lots' ? 'is-warn' : '');
        var pk = day.peak_rx || {};
        setFact('peak', U.fmtBits(pk.bps), pk.t ? t('peakAt', 'Busiest minute') + ': ' + new Date(pk.t * 1000).toLocaleString() : '');
        setFact('uptime', sys.uptime ? U.fmtDur(sys.uptime) : '–', sys.boot ? t('lastReboot', 'Last reboot') + ': ' + new Date(sys.boot * 1000).toLocaleString() : '');
        var pct = fw.limit ? fw.states / fw.limit * 100 : 0;
        setFact('states', fw.states !== null && fw.states !== undefined ? Number(fw.states).toLocaleString() : '–',
            fw.limit ? (pct < 0.1 ? '<0.1' : pct.toFixed(1)) + '% ' + t('ofLimit', 'of the limit') + ' · ' + (fw.new_per_s || 0) + ' ' + t('newPerS', 'new / s') : '');
        setFact('blocked', Number(fw.blocked_24h || 0).toLocaleString(), t('blockedTip', 'Packets the firewall blocked in the last 24 hours'));
        var outs = Array.isArray(day.outages) ? day.outages : [];
        setFact('outages', String(outs.length), outs.length ? U.fmtDur(day.outage_secs) + ' ' + t('offline', 'offline').toLowerCase() : t('noOutage', 'Always online'),
            outs.length ? 'is-crit' : 'is-ok');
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
        var fx = window.UniSense && window.UniSense.fx;     // Appearance > Effects, when the theme is on
        if (fx) {
            return fx.calm();
        }
        try {
            return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
        } catch (e) {
            return false;
        }
    }

    /* ------------------------------------------------ the moving traffic
     * One canvas between the cables and the devices draws every lane. Animating each lane as an
     * SVG path of its own made the browser restyle and repaint the whole map for every picture
     * (200 devices kept it busy all the time). Lanes of one direction and speed are one stroke;
     * what is out of sight is left out; a computer that can't keep up gets every other picture.
     * Without it (Effects, phones, no live traffic) the lanes are the still dashes of the SVG. */
    var flow = { lanes: [], sets: [], phase: {}, dirty: true, raf: 0, every: 0, last: 0, ema: 16, half: false, until: 0, skip: false, look: null };

    function flowCanvas() {
        return root.querySelector('[data-usn="flows"]');
    }

    function flowing() {
        return !!(S.live && !S.mobile && !document.hidden && window.Path2D && !reduceMotion() && S.view);
    }

    /* a lane's speed as one of eight steps, so that many lanes are one stroke */
    function driveLane(path, bps) {
        var speed = S.live ? flowSpeed(bps) : 0;
        path.classList.toggle('is-on', speed > 0);
        path.__usnStep = speed > 0 ? Math.max(1, Math.round(speed * 2)) : 0;
    }

    /* the cables, their state or the view changed: gather again what has to move */
    function flowsChanged() {
        flow.dirty = true;
        var on = flowing();
        root.classList.toggle('usn-flowing', on);
        if (on && !flow.raf) {
            flow.last = 0;
            flow.raf = requestAnimationFrame(flowFrame);
        } else if (!on && flow.lanes.length) {
            flow.lanes = [];
            flow.sets = [];
            var c = flowCanvas();
            if (c) {
                c.width = c.height = 0;
            }
        }
    }

    function laneBox(d) {
        var n = d.match(/-?[\d.]+/g) || [], b = [1e9, 1e9, -1e9, -1e9];
        for (var i = 0; i + 1 < n.length; i += 2) {
            b[0] = Math.min(b[0], +n[i]);
            b[1] = Math.min(b[1], +n[i + 1]);
            b[2] = Math.max(b[2], +n[i]);
            b[3] = Math.max(b[3], +n[i + 1]);
        }
        return b;
    }

    function gatherFlows(c) {
        var box = canvasEl(), v = S.view, r = Math.min(2, window.devicePixelRatio || 1);
        var w = box.clientWidth, h = box.clientHeight;
        var x0 = -v.x / v.k, y0 = -v.y / v.k, x1 = x0 + w / v.k, y1 = y0 + h / v.k;
        var dim = root.classList.contains('usn-port-focus') ? 0.2 : root.classList.contains('usn-spot') ? 0.45 : 1;
        var sets = {}, area = [1e9, 1e9, -1e9, -1e9];
        flow.lanes = [];
        root.querySelectorAll('.usn-link-flow.is-on').forEach(function (p) {
            var g = p.parentNode, d = p.getAttribute('d');
            if (!p.__usnStep || g.classList.contains('is-blocked')) {
                return;
            }
            if (p.__usnD !== d) {
                p.__usnD = d;
                p.__usnBox = laneBox(d);
                p.__usnPath = new Path2D(d);
            }
            var b = p.__usnBox;
            if (b[2] < x0 || b[0] > x1 || b[3] < y0 || b[1] > y1) {
                return;
            }
            area = [Math.min(area[0], b[0]), Math.min(area[1], b[1]), Math.max(area[2], b[2]), Math.max(area[3], b[3])];
            var down = p.classList.contains('usn-link-dl'), alpha = dim === 1 || g.classList.contains('is-port-hl') ? 1 : dim;
            var key = (down ? 'd' : 'u') + p.__usnStep + '/' + alpha;
            var set = sets[key] = sets[key] || { down: down, step: p.__usnStep, alpha: alpha, path: new Path2D() };
            set.path.addPath(p.__usnPath);
            flow.lanes.push(key);
        });
        flow.sets = Object.keys(sets).map(function (k) { return sets[k]; });
        /* the canvas is as big as the lanes in sight, not as the map: every pixel of it is work */
        x0 = Math.max(x0, area[0] - 4);
        y0 = Math.max(y0, area[1] - 4);
        var W = Math.max(0, Math.ceil((Math.min(x1, area[2] + 4) - x0) * v.k * r)), H = Math.max(0, Math.ceil((Math.min(y1, area[3] + 4) - y0) * v.k * r));
        if (c.width !== W || c.height !== H) {
            c.width = W;
            c.height = H;
            c.style.width = W / r + 'px';
            c.style.height = H / r + 'px';
        }
        /* only as many pictures as the fastest lane needs: two pixels a step look smooth, more often is wasted work */
        var fast = flow.sets.reduce(function (a, s) { return Math.max(a, s.step); }, 1);
        flow.every = Math.min(50, 2000 / (fast * DOT_GAP / 2 / 0.52 * v.k));
        flow.scale = r * v.k;
        flow.at = [-x0 * flow.scale, -y0 * flow.scale];
        c.style.transform = 'translate(' + x0.toFixed(2) + 'px,' + y0.toFixed(2) + 'px) scale(' + (1 / v.k).toFixed(5) + ')';
        if (!flow.look) {
            var ink = function (cls, or) {
                var e = root.querySelector(cls);
                return e ? getComputedStyle(e).stroke : or;
            };
            flow.look = { dl: ink('.usn-link-dl', '#006fff'), ul: ink('.usn-link-ul', '#38cc65') };
        }
    }

    function flowFrame(ts) {
        flow.raf = 0;
        var c = flowCanvas();
        if (!c || !flowing()) {
            flowsChanged();
            return;
        }
        var gap = flow.last ? Math.min(100, ts - flow.last) : 16;
        flow.last = ts;
        flow.ema += (gap - flow.ema) * 0.08;
        if (!flow.half && flow.ema > 20) {
            flow.half = true;
            flow.until = ts + 8000;
        } else if (flow.half && ts > flow.until && flow.ema < 18) {
            flow.half = false;
        }
        flow.due = (flow.due || 0) + gap;
        flow.skip = flow.half && !flow.skip || flow.due < flow.every - 6;
        if (!flow.skip || flow.dirty) {
            if (flow.dirty) {
                flow.dirty = false;
                gatherFlows(c);
            }
            var x = c.getContext('2d');
            x.setTransform(1, 0, 0, 1, 0, 0);
            x.clearRect(0, 0, c.width, c.height);
            x.setTransform(flow.scale, 0, 0, flow.scale, flow.at[0], flow.at[1]);
            x.lineWidth = 2.4;
            x.lineCap = 'round';
            for (var i = 1; i <= 8; i++) {             // a step is half of the slowest speed: 29 px a second
                flow.phase[i] = ((flow.phase[i] || 0) + flow.due / 520 * DOT_GAP * i / 2) % DOT_GAP;
            }
            flow.due = 0;
            flow.sets.forEach(function (s) {
                x.globalAlpha = s.alpha;
                x.strokeStyle = s.down ? flow.look.dl : flow.look.ul;
                x.setLineDash(s.down ? [14, 16] : [6, 24]);
                x.lineDashOffset = s.down ? -flow.phase[s.step] : 9 + flow.phase[s.step];
                x.stroke(s.path);
            });
        }
        if (flow.lanes.length || flow.dirty) {
            flow.raf = requestAnimationFrame(flowFrame);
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
                driveLane(p[0], r.in);
                driveLane(p[1], r.out);
            }
            w.classList.toggle('is-busy', !!S.live && (r.in + r.out) > 8000 && !w.classList.contains('is-blocked'));
        });
        flowsChanged();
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
        if (!S.canBlock || d.made) {
            return '';
        }
        var mine = d.mac === S.self;
        var what = blocked ? t('allow', 'Allow') : t('block', 'Block');
        var title = mine && !blocked ? t('selfDevice', 'This is the device you are using') : what + ' ' + label(d);
        return '<button type="button" class="usn-lock" data-usn-block="' + esc(d.mac) + '" aria-pressed="' + blocked + '"' +
            (mine && !blocked ? ' disabled' : '') + ' title="' + esc(title) + '" aria-label="' + esc(title) + '">' +
            '<i class="fa ' + (blocked ? 'fa-lock' : 'fa-lock-open') + '" aria-hidden="true"></i></button>';
    }

    /* the row at the bottom of a device: Internet data in the last 24 hours and all time */
    function useHtml(mac) {
        if (!S.usage) {
            return '';
        }
        var u = S.usage[mac] || { day: [0, 0], all: [0, 0] };
        var cell = function (cls, name, v, tip) {
            return '<span class="usn-use ' + cls + '" title="' + esc(tip) + '"><em>' + esc(name) + '</em>' +
                '<span class="usn-use-dl">↓' + esc(fmtBytesShort(v[0])) + '</span><span class="usn-use-ul">↑' + esc(fmtBytesShort(v[1])) + '</span></span>';
        };
        var since = u.first || S.usageSince;
        return cell('is-day', t('use24', '24 h'), u.day || [0, 0], t('use24Tip', 'Internet data, the last 24 hours') + ': ↓ ' + fmtBytesLong((u.day || [])[0]) + '  ↑ ' + fmtBytesLong((u.day || [])[1])) +
            cell('is-all', t('useAll', 'All'), u.all || [0, 0], t('useAllTip', 'Internet data since') + ' ' +
                (since ? new Date(since * 1000).toLocaleDateString() : '') + ': ↓ ' + fmtBytesLong((u.all || [])[0]) + '  ↑ ' + fmtBytesLong((u.all || [])[1]));
    }

    function sigText(w) {
        return w.ssid + (w.signal ? ' · ' + w.signal + ' dBm, ' + AP.word(w.signal, t) : '');
    }

    function tile(d, up, pos, fold) {
        var k = iconKey(d);
        var blocked = !!S.blocked[d.mac];
        var netName = '';
        if (S.netOnCard || (S.away && S.away[d.mac])) {
            var ifc = netOf(d);
            netName = ifc ? ifc.name : t('upstream', 'Other');
        }
        var nets = netsBehind(d);
        var meta = [netName, d.ips[0] || '', d.made ? t('madeBy', 'Added by you') : nets && nets.length ? t('routerFor', 'Router for') + ' ' + (nets.length > 1 ? nets.length + ' ' + t('networks', 'networks').toLowerCase() : nets[0]) :
            d.vendor || ''].filter(Boolean).map(esc).join(' · ');
        var w = AP && wifiOf(d.mac);
        if (w && w.now) {
            meta = (w.signal ? AP.bars(w.signal, sigText(w)) : '') + [esc(AP.band(w.band)), meta].filter(Boolean).join(' · ');
        }
        var kept = !!(S.watched && S.watched[d.mac]), missing = kept && !d.online && !blocked;
        var tw = sameName(d);
        var twin = tw.length ? t('twinSame', 'Same name as') + ' ' + tw.map(label).join(', ') : '';
        return '<div class="usn-tile' + (d.online ? '' : ' is-offline') + (blocked ? ' is-blocked' : '') + (missing ? ' is-missing' : '') +
            (d.mac in S.pending ? ' is-pending' : '') + (S.selected === d.mac ? ' is-selected' : '') + animClass(d.mac) +
            '" data-mac="' + esc(d.mac) + '" data-usn-up="' + esc(up || '') + '"' + (pos ? ' style="' + pos + '"' : '') +
            ' role="button" tabindex="0" aria-haspopup="dialog"' +
            ' title="' + esc(label(d)) + '">' +
            '<span class="usn-tile-icon"><i class="fa ' + ICONS[k] + '" aria-hidden="true"></i></span>' +
            '<span class="usn-tile-text"><span class="usn-tile-name"><span class="usn-tile-label">' + esc(label(d)) + '</span>' +
            (d.made ? '' : '<span class="usn-live-ind' + (d.online ? ' is-on' : '') + '" role="img" aria-label="' +
            esc(d.online ? t('online', 'Online') : t('offline', 'Offline')) + '">' +
            (d.online && !blocked ? '<span class="usn-ripple" aria-hidden="true"></span>' : '') +
            '<span class="usn-dot' + (d.online && !blocked ? ' is-on' : '') + '"></span></span>') +
            (blocked ? '<span class="usn-blocked-tag"><i class="fa fa-lock" aria-hidden="true"></i>' + esc(t('blocked', 'Blocked')) + '</span>' : '') +
            (missing ? '<span class="usn-blocked-tag"><i class="fa fa-binoculars" aria-hidden="true"></i>' + esc(t('offline', 'Offline')) + '</span>' :
                kept ? '<i class="fa fa-binoculars usn-twin-mark" role="img" aria-label="' + esc(t('watchOn', 'You keep watch on it')) + '" title="' + esc(t('watchOn', 'You keep watch on it')) + '"></i>' : '') +
            (twin ? '<i class="fa fa-clone usn-twin-mark" role="img" aria-label="' + esc(twin) + '" title="' + esc(twin) + '"></i>' : '') +
            '</span>' +
            '<span class="usn-tile-meta">' + (blocked ? esc(d.ips[0] || d.mac) : (meta || esc(d.mac))) + '</span></span>' +
            '<span class="usn-tile-rate"></span>' + lockButton(d, blocked) + (fold || '') +
            (S.usage && !d.made ? '<span class="usn-tile-use">' + useHtml(d.mac) + '</span>' : '') +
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
    var NODE_W = 236, NODE_H = 66, COL = 312, ROW = 86, HEAD = 0.62, PAD = 28;
    /* the two drawn devices: a label on top, the drawing under it */
    var HW_HEAD = 54, GW_W = 196, GW_H = HW_HEAD + 80, FW_W = 240, FW_H = HW_HEAD + 90;
    var LANE_GAP = 9;          /* px between the cables running under the firewall */
    var ZOOM_MIN = 0.3, ZOOM_MAX = 2;

    function parentOf(mac) {
        return handParent(mac) || autoParent(mac);
    }

    function netOf(d) {
        return S.interfaces.filter(function (i) { return i.id === d.ifid; })[0] || null;
    }

    /* can one be connected through the other? A switch or access point managed in one VLAN carries
       others too, so any of your networks will do; only what is on the Internet side stays apart */
    function linkable(a, b) {
        var out = function (d) { var n = netOf(d); return !!(n && n.uplink); };
        return a.ifid === b.ifid || !(out(a) || out(b));
    }

    /* what its wire starts at on the map. What you set by hand is drawn as you said, across networks
       too; what only an access point tells about a device on another VLAN leaves it in its own
       network's group */
    function drawnUnder(mac) {
        var p = parentOf(mac);
        var a = S.devices[mac], b = p && S.devices[p];
        if (!p || !a || !b || a.ifid === b.ifid) {
            return p;
        }
        return S.labels[mac] && S.labels[mac].parent && linkable(a, b) ? p : '';
    }

    /* the devices under mac, all the way down (from the saved links, whatever is shown) */
    function descendants(mac) {
        var out = {};
        var linked = Object.keys(S.labels).concat(Object.keys(S.wifi).filter(function (m) { return !S.labels[m]; }),
            Object.keys(S.apOf).filter(function (m) { return !S.labels[m] && !S.wifi[m]; }),
            Object.keys(S.cable || {}).filter(function (m) { return !S.labels[m] && !S.wifi[m] && !S.apOf[m]; }));
        var walk = function (m) {
            linked.forEach(function (c) {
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
        /* on Wi-Fi, also when its access point is drawn in another network's group (an SSID on a VLAN) */
        if (mac && autoParent(mac) && (!up || autoParent(mac) === up)) {
            return 'wifi';
        }
        if (!up && mac && (isOwnCable(mac) || S.devices[mac] && S.devices[mac].made)) {
            return 'cable';
        }
        return autoLink(up);
    }

    var LINK_NAMES = { cable: 'Cable', wifi: 'Wi-Fi', net: 'Through the network' };

    /* ------------------------------------------------ the firewall's ports */
    function portByName(name) {
        return S.ports.filter(function (p) { return p.name === name; })[0] || null;
    }

    /* the port a device's cable is in, and how we know: set (by you), learned (the bridge
       saw it there) or network (its network runs over only that port); null: not known */
    function portOf(mac) {
        var d = S.devices[mac];
        if (!d || !S.ports.length) {
            return null;
        }
        var l = S.labels[mac];
        if (l && l.port && portByName(l.port)) {
            return { p: portByName(l.port), how: 'set' };
        }
        return detectedPort(d);
    }

    function detectedPort(d) {
        if (S.portMacs[d.mac] && portByName(S.portMacs[d.mac])) {
            return { p: portByName(S.portMacs[d.mac]), how: 'learned' };
        }
        var ifc = S.interfaces.filter(function (i) { return i.id === d.ifid; })[0];
        if (ifc && ifc.device) {
            var hit = S.ports.filter(function (p) { return p.carries.indexOf(ifc.device) !== -1; });
            if (hit.length === 1) {               // a bridge over several ports: can't tell which
                return { p: hit[0], how: 'network' };
            }
        }
        return null;
    }

    /* one socket, one cable: a device is drawn as a cable when you said which port it is in,
       or when it is the only one found on its port. Several on one port (a switch, the access
       point's Wi-Fi clients) stay "through the network" until you tell. */
    function isOwnCable(mac) {
        var po = portOf(mac);
        if (!po) {
            return false;
        }
        if (po.how === 'set') {
            return true;
        }
        var n = 0;
        Object.keys(S.devices).forEach(function (m) {
            if (!(parentOf(m) && S.devices[parentOf(m)])) {
                var x = portOf(m);
                if (x && x.p === po.p) {
                    n += 1;
                }
            }
        });
        return n === 1;
    }

    /* the port your Internet comes in on */
    function wanPort() {
        var devs = S.interfaces.filter(function (i) { return i.uplink && i.device; }).map(function (i) { return i.device; });
        return S.ports.filter(function (p) {
            return p.carries.some(function (c) { return devs.indexOf(c) !== -1; });
        })[0] || null;
    }

    function portIndex(p) {
        return S.ports.indexOf(p);
    }

    function portTitle(p) {
        var on = p.up ? t('portUp', 'connected') : t('portDown', 'no cable');
        return p.label + ' · ' + p.name + ' · ' + on + (p.speed ? ' · ' + speedText(p.speed) : '');
    }

    function speedText(sp) {
        var m = /^(\d+)(G)?base/i.exec(sp);
        if (!m) {
            return sp;
        }
        var mb = +m[1] * (m[2] ? 1000 : 1);
        return mb >= 1000 ? (mb / 1000) + ' Gb/s' : mb + ' Mb/s';
    }

    function sortDevices(list) {
        return list.sort(function (a, b) {
            if (a.online !== b.online) {
                return a.online ? -1 : 1;
            }
            return ipSortKey(a.ips[0]) - ipSortKey(b.ips[0]) || label(a).localeCompare(label(b));
        });
    }

    /* the devices to show, of all networks (in order) -> their trees; S.kids gets who hangs off whom,
       S.away the ones drawn in another network's group (their card says which network is theirs) */
    function deviceNodes(list) {
        var shown = {};
        list.forEach(function (d) { shown[d.mac] = true; });
        var up = {};
        list.forEach(function (d) {
            var p = drawnUnder(d.mac);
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
        var node = function (d, top) {
            top = top || d;
            if (d.ifid !== top.ifid) {
                S.away[d.mac] = true;
            }
            return {
                id: 'dev:' + d.mac, kind: 'dev', d: d, up: up[d.mac], link: linkType(d.mac, up[d.mac]),
                kids: (S.kids[d.mac] || []).map(function (m) { return node(S.devices[m], top); })
            };
        };
        return list.filter(function (d) { return !up[d.mac]; }).map(function (d) { return node(d); });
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
        S.away = {};
        var trees = deviceNodes(sortDevices(Object.keys(S.devices).map(function (m) { return S.devices[m]; }).filter(matches)));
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
            var all = Object.keys(S.devices).filter(function (m) { return S.devices[m].ifid === n.id && !S.devices[m].made; });
            return { id: 'net:' + n.id, net: n, online: all.filter(function (m) { return S.devices[m].online; }).length,
                total: all.length, kids: trees.filter(function (k) { return k.d.ifid === n.id; }) };
        }).filter(function (g) { return g.kids.length; });
        /* devices on an uplink (e.g. the ISP router) or on no known network */
        var unassigned = trees.filter(function (k) { return !lanSet[k.d.ifid]; });
        if (unassigned.length && (S.filter === 'all' || S.filter === 'blocked')) {
            groups.push({ id: 'other', net: null, online: unassigned.length, total: unassigned.length, kids: unassigned });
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
        /* cables never cross: devices in the order of their sockets (ETH0 sits rightmost, so
           its cables take the top lanes), the rest after them in their own order */
        groups.forEach(function (g) {
            g.kids = g.kids.map(function (k, i) {
                var po = portOf(k.d.mac);
                return { k: k, i: i, p: po ? portIndex(po.p) : 9999 };
            }).sort(function (a, b) { return a.p - b.p || a.i - b.i; }).map(function (x) { return x.k; });
        });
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
    function nodeSize(n) {
        return n.kind === 'internet' ? [GW_W, GW_H] : n.kind === 'fw' ? [FW_W, FW_H] : [NODE_W, NODE_H];
    }

    /* columns: the gateway, the firewall (wider, with room for its cables), then the devices */
    function colX(depth) {
        var dev = PAD + GW_W + 90 + FW_W + 120;
        return depth === 0 ? PAD : depth === 1 ? PAD + GW_W + 90 : dev + (depth - 2) * COL;
    }

    function layoutTree(top) {
        var slot = 0;
        var nodes = [];
        var links = [];
        var heads = [];
        var place = function (n, depth, parent) {
            n.parent = parent;
            n.x = colX(depth);
            var sz = nodeSize(n);
            n.w = sz[0];
            n.h = sz[1];
            nodes.push(n);
            if (parent) {
                links.push([parent, n]);
            }
            var open = n.kids.length && !(n.kind === 'dev' && S.collapsed[n.id]);
            if (open && n.groups && n.groups.length > 1) {
                n.groups.forEach(function (g, i) {
                    slot += HEAD + (i ? 0.25 : 0);
                    heads.push({ g: g, x: colX(depth + 1), y: PAD + slot * ROW - 22, k0: g.kids[0] });
                    g.kids.forEach(function (k) { place(k, depth + 1, n); });
                });
            } else if (open) {
                n.kids.forEach(function (k) { place(k, depth + 1, n); });
            }
            if (open) {
                var a = n.kids[0], b = n.kids[n.kids.length - 1];
                if (n.kind === 'internet') {
                    n.y = a.y + a.h - n.h;          // the two drawings stand on the same line
                } else {
                    n.y = (a.y + b.y + b.h) / 2 - n.h / 2;
                }
            } else {
                n.y = PAD + slot * ROW;
                slot += 1;
            }
            if (n.kind !== 'dev') {
                n.y = Math.max(PAD, n.y);
            }
        };
        place(top, 0, null);
        arrangeNodes(nodes, heads);
        var w = 0, h = 0;
        nodes.forEach(function (n) {
            w = Math.max(w, n.x + n.w);
            h = Math.max(h, n.y + n.h + (n.kind === 'dev' ? 26 : 0) + (n.kind === 'fw' ? 24 : 0));
        });
        heads.forEach(function (hd) {
            w = Math.max(w, hd.x + NODE_W);
        });
        var L = { nodes: nodes, links: links, heads: heads, w: w + PAD, h: h + PAD };
        L.lanes = cableLanes(L);
        var fwn = nodes.filter(function (n) { return n.kind === 'fw'; })[0];
        if (fwn && L.lanes.depth) {
            L.h = Math.max(L.h, fwn.y + FW_H + 30 + L.lanes.depth * LANE_GAP + PAD);
        }
        return L;
    }

    /* ------------------------------------------------ Arrange: devices moved by hand
     * After the automatic layout (which never sees them), top-down: a moved device sits at its
     * offset from what it connects through; any other device moves along with that parent, so
     * moving a switch carries its devices. A device is kept to the right of its parent (its
     * cable runs that way), and one that was not moved never lands on one that was.
     */
    var GRID = 10;            /* the snap of a move, in map pixels */
    var PIN_GAP = 40;         /* the least room between a device and what it connects through */

    function pinOf(n) {
        if (n.kind !== 'dev') {
            return null;
        }
        if (S.drag && S.drag.mac === n.d.mac) {
            return S.drag.pin;
        }
        /* pinned under its switch/AP: not while that one is hidden (search, a filter, Show offline)
           and it is drawn straight from the network instead */
        if (!n.up && drawnUnder(n.d.mac)) {
            return null;
        }
        return S.pins[n.d.mac] || null;
    }

    /* the left edge a device may go to: right of what it connects through; for the firewall,
       right of the cables that rise beside it (the automatic column) */
    function minX(p) {
        return p.kind === 'fw' ? colX(2) : p.x + p.w + PIN_GAP;
    }

    function arrangeNodes(nodes, heads) {
        nodes.forEach(function (n) {
            n.ax = n.x;
            n.ay = n.y;
        });
        var anyPin = Object.keys(S.pins).length || S.drag;
        if (!anyPin) {
            return;
        }
        /* 1: where everything goes (preorder: a parent is final before its devices) */
        nodes.forEach(function (n) {
            var p = n.parent;
            if (!p || n.kind !== 'dev') {
                return;
            }
            var pin = pinOf(n);
            n.pinned = !!pin;
            n.moved = n.pinned || !!p.moved;           // moved by hand, itself or with its parent
            if (pin) {
                n.x = p.x + pin[0];
                n.y = p.y + pin[1];
            } else {
                n.x = n.ax + (p.x - p.ax);
                n.y = n.ay + (p.y - p.ay);
            }
            n.x = Math.max(n.x, minX(p));
            n.y = Math.max(PAD, n.y);
        });
        /* 2: a device that was not moved never sits on one that was: it goes to the nearest free row,
           down or up (never above what it connects through), and its devices go with it */
        var placed = nodes.filter(function (n) { return n.kind === 'dev' && n.moved; });
        var done = [];                         // devices not moved, already in their final place
        var clash = function (n, o) {
            return o !== n && n.x < o.x + o.w + 8 && n.x + n.w + 8 > o.x && n.y < o.y + o.h + 8 && n.y + n.h + 8 > o.y;
        };
        var hits = function (n) {
            return placed.some(function (o) { return clash(n, o); }) || done.some(function (o) { return clash(n, o); });
        };
        nodes.forEach(function (n) {
            if (n.kind !== 'dev') {
                return;
            }
            var down = n.parent && n.parent.down ? n.parent.down : 0;
            n.y += down;
            if (!n.moved && hits(n)) {
                var y0 = n.y;
                var top = Math.max(PAD, n.parent ? n.parent.y : PAD);
                for (var i = 1; i < 400; i++) {
                    var dy = (i % 2 ? (i + 1) / 2 : -i / 2) * ROW;   // +1, -1, +2, -2 … rows
                    if (y0 + dy < top) {
                        continue;
                    }
                    n.y = y0 + dy;
                    if (!hits(n)) {
                        break;
                    }
                }
                down += n.y - y0;
            }
            if (!n.moved) {
                done.push(n);
            }
            n.down = down;
        });
        /* a network's heading: just above its devices that were not moved (else above all of them) */
        heads.forEach(function (hd) {
            var ids = {};
            (hd.g.kids || []).forEach(function (k) { ids[k.id] = true; });
            var mine = nodes.filter(function (n) {
                for (var m = n; m; m = m.parent) {
                    if (ids[m.id]) {
                        return true;
                    }
                }
                return false;
            });
            var still = mine.filter(function (n) { return !n.moved; });
            var use = still.length ? still : mine;
            if (use.length) {
                hd.y = Math.min.apply(null, use.map(function (n) { return n.y; })) - 22;
                hd.x = Math.min.apply(null, use.map(function (n) { return n.x; }));
            }
        });
    }

    /* every cable gets its own lane under the box, so no two ever share a line: the Internet's
       first (going left), then by socket from the right (ETH0 is rightmost), then top to bottom.
       Several cords from one socket leave it side by side, the top one on the right. */
    function cableLanes(L) {
        var fw = L.nodes.filter(function (n) { return n.kind === 'fw'; })[0];
        var lanes = { cables: {} };
        if (!fw || !S.ports.length) {
            return lanes;
        }
        var base = fw.y + FW_H + 14;
        var wan = wanPort();
        var rank = 0;
        if (wan) {
            lanes.wan = { y: base, p: wan };
            rank = 1;
        }
        var list = [];
        L.links.forEach(function (lk) {
            if (lk[0] === fw && lk[1].kind === 'dev') {
                var po = portOf(lk[1].d.mac);
                if (po) {
                    list.push({ n: lk[1], p: po.p });
                }
            }
        });
        list.sort(function (x, y) { return portIndex(x.p) - portIndex(y.p) || x.n.y - y.n.y; });
        var perPort = {};
        list.forEach(function (c) {
            (perPort[c.p.name] = perPort[c.p.name] || []).push(c);
        });
        list.forEach(function (c) {
            var mates = perPort[c.p.name];
            var j = mates.indexOf(c), m = mates.length;
            var g = portGeom(portIndex(c.p));
            var step = Math.min(3.4, (g.w - 8) / Math.max(1, m - 1));
            lanes.cables[c.n.d.mac] = { y: base + rank * LANE_GAP, jx: fw.x + fw.w + 16 + Math.min(rank, 12) * 8,
                dx: ((m - 1) / 2 - j) * step, p: c.p, color: AUTO_COLORS[(rank - (wan ? 1 : 0)) % AUTO_COLORS.length] };
            rank += 1;
        });
        lanes.depth = rank;
        return lanes;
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

    /* ------------------------------------------------ double NAT
     * Told by the address the firewall has on the Internet side: one that can't be on the Internet means
     * somebody in front of it translates addresses too: your own modem or router, or the provider (CGNAT).
     * Nothing is sent anywhere for it.
     */
    function natKind(addr) {
        var m = /^(\d+)\.(\d+)\.(\d+)\.\d+/.exec(addr || '');
        if (!m) {
            return '';
        }
        var a = +m[1], b = +m[2];
        return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ? 'router' :
            (a === 100 && b >= 64 && b <= 127) || (a === 192 && b === 0 && +m[3] === 0) ? 'cgnat' : 'public';
    }

    /* the interface that carries the Internet: where the default route goes (the strip above the map knows),
       else the one called WAN. Not any with a gateway: a VPN, or a LAN with a route behind it, has a private
       address by design */
    function internetIf() {
        var own = S.interfaces.filter(function (i) { return i.uplink && !/^(wg|ovpn|tun|tap|gif|gre|ipsec|enc|zt|tailscale)/.test(i.device); });
        var by = function (id) { return own.filter(function (i) { return id && i.id === id; })[0]; };
        return by(S.wanKey) || by('wan') || own.filter(function (i) { return /^(dhcp|pppoe|pptp|l2tp|ppp)$/i.test(i.link_type || ''); })[0] || null;
    }

    function doubleNat() {
        if (!S.nat || !S.ownNat) {
            return null;
        }
        var wan = internetIf(), kind = wan ? natKind(wan.addr4) : '';
        return kind === 'router' || kind === 'cgnat' ? { kind: kind, wan: wan, ip: wan.addr4.split('/')[0] } : null;
    }

    /* switched on: say what came out, also when all is well */
    function natResult() {
        var hit = doubleNat(), wan = internetIf(), pub = wan && natKind(wan.addr4) === 'public' ? wan : null;
        toast(hit ? t('natFound', 'Double NAT found: see the mark at Internet.') :
            !S.ownNat ? t('natOwnOff', 'This firewall does not translate addresses itself, so there is no double NAT here.') :
                pub ? t('natNone', 'No double NAT:') + ' ' + pub.name + ' ' + t('natNone2', 'has a public address.') :
                    t('natUnknown', 'The Internet side has no IPv4 address to judge by.'), hit ? 'error' : 'ok');
    }

    function openNatCard(e, anchor) {
        var n = doubleNat(), el = popEl();
        if (!n || !el) {
            return;
        }
        closePop();
        S.pop = { kind: 'nat', key: 'nat' };
        var gw = (n.wan.gateways || []).map(String).filter(function (g) { return natKind(g) === 'router'; })[0];
        var mine = n.kind === 'router';
        el.setAttribute('aria-label', t('nat', 'Double NAT'));
        el.innerHTML = '<header class="usn-pop-head"><span class="usn-pop-sock is-nat"><i class="fa fa-layer-group" aria-hidden="true"></i></span><span><b>' + esc(t('nat', 'Double NAT')) + '</b><small>' +
            esc(n.wan.name + ' · ' + n.ip) + '</small></span><button type="button" class="usn-pop-x" data-usn-pop="close" aria-label="' + esc(t('close', 'Close')) + '"><i class="fa fa-xmark"></i></button></header>' +
            '<div class="usn-nat"><p>' + esc(mine ? t('natRouter', 'This is a private address, so your modem or another router in front of the firewall translates addresses too.') :
                t('natCgnat', 'Your provider shares one public address between several customers (CGNAT).')) + '</p>' +
            '<p>' + esc(t('natMeans', 'Browsing is fine. Port forwards, a VPN into your home and some games (strict NAT) can have trouble with it.')) + '</p>' +
            '<b>' + esc(t('natFix', 'What helps')) + '</b><ul>' + (mine ?
                '<li>' + esc(t('natBridge', 'Best: set the modem to bridge mode, so the firewall gets the public address.')) + '</li>' +
                '<li>' + esc(t('natDmz', 'Or make the firewall its DMZ (exposed host):')) + ' <code>' + esc(n.ip) + '</code></li>' :
                '<li>' + esc(t('natAsk', 'Ask your provider for a public IPv4 address. Nothing at home can change this.')) + '</li>' +
                '<li>' + esc(t('natTunnel', 'To get in from outside without one: IPv6, or a VPN that connects outwards, like Tailscale.')) + '</li>') + '</ul>' +
            (/^[23]/.test(n.wan.addr6 || '') ? '<p>' + esc(t('natSix', 'Your IPv6 is not affected.')) + '</p>' : '') +
            (gw && mine ? '<a class="btn btn-default btn-sm" href="http://' + esc(gw) + '/" target="_blank" rel="noopener noreferrer"><i class="fa fa-arrow-up-right-from-square"></i> ' + esc(t('natOpen', 'Open the modem') + ' (' + gw + ')') + '</a>' : '') +
            '</div><p class="usn-pop-tip">' + esc(t('natOff', 'Meant to be like this? Switch off "Detect double NAT" above the map.')) + '</p>';
        placePop(el, e, anchor);
        if (!e || !e.clientX) {
            el.querySelector('.usn-pop-x').focus({ preventScroll: true });
        }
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
        var name, sub, extra = '', rate = '', art, nat;
        if (n.kind === 'internet') {
            var gw = S.gateways[0];
            name = t('internet', 'Internet');
            sub = esc(wanText() || (gw ? gw.name : t('noGateway', 'no gateway'))) +
                (gw && gw.delay && gw.delay !== '~' ? ' · ' + esc(gw.delay) : '');
            extra = gw ? '<span class="usn-dot usn-gw-' + gwState(gw) + (gwState(gw) === 'ok' ? ' is-on' : '') + '" title="' +
                esc((gw.name || '') + ': ' + (gw.status_translated || gw.status || '')) + '"></span>' : '';
            nat = doubleNat();
            if (nat) {
                extra += '<button type="button" class="usn-nat-tag" data-usn-nat title="' + esc(t('natTag', 'What it means, and what helps')) + '">' + esc(t('nat', 'Double NAT')) + '</button>';
            }
            art = gatewaySvg();
        } else {
            var sys = S.system || {};
            name = String(sys.name || '').trim() || 'OPNsense';
            sub = esc(lanText(n));
            rate = '<span class="usn-n-rate" data-usn-total-rate></span>';
            art = boxSvg();
        }
        return '<div class="usn-n usn-hw usn-n-' + n.kind + '" data-usn-node="' + esc(n.id) + '"' + (style ? ' style="' + style + '"' : '') + '>' +
            '<span class="usn-hw-head"><span class="usn-n-text"><b>' + esc(name) + extra + '</b><small>' + sub + '</small>' + rate + '</span></span>' +
            art + '</div>';
    }

    /* ------------------------------------------------ the drawn devices
     * Markup that never changes with the data (so its animations never restart);
     * state goes on as classes in updateHardware().
     */
    function gatewaySvg() {
        var vents = '';
        for (var i = 0; i < 6; i++) {
            vents += '<rect class="usn-gw-vent" x="' + (124 + i * 9) + '" y="44" width="4" height="18" rx="2"/>';
        }
        return '<svg class="usn-hw-art usn-gw-art" viewBox="0 0 196 80" aria-hidden="true" focusable="false">' +
            '<g class="usn-gw-waves"><path d="M17 9a9 9 0 0 0 0 13"/><path d="M12 5a15 15 0 0 0 0 21"/>' +
            '<path d="M179 9a9 9 0 0 1 0 13"/><path d="M184 5a15 15 0 0 1 0 21"/></g>' +
            '<rect class="usn-gw-ant" x="20" y="3" width="6" height="36" rx="3" transform="rotate(-6 23 39)"/>' +
            '<rect class="usn-gw-ant" x="170" y="3" width="6" height="36" rx="3" transform="rotate(6 173 39)"/>' +
            '<rect class="usn-gw-body" x="6" y="32" width="184" height="42" rx="13"/>' +
            '<rect class="usn-gw-lip" x="18" y="35" width="160" height="2" rx="1"/>' +
            '<circle class="usn-gw-led is-pwr" cx="30" cy="51" r="3.5"/>' +
            '<circle class="usn-gw-led is-net" cx="54" cy="51" r="3.5"/>' +
            '<circle class="usn-gw-led is-lan" cx="78" cy="51" r="3.5"/>' +
            '<text class="usn-hw-txt" x="30" y="66" text-anchor="middle">PWR</text>' +
            '<text class="usn-hw-txt" x="54" y="66" text-anchor="middle">NET</text>' +
            '<text class="usn-hw-txt" x="78" y="66" text-anchor="middle">LAN</text>' +
            vents + '<rect class="usn-hw-sock" x="184" y="52" width="8" height="10" rx="1.5"/></svg>';
    }

    /* the sockets as printed on a mini PC: the highest number on the left, ETH0 on the right */
    function portGeom(i) {
        var n = S.ports.length || 1;
        var pitch = Math.max(16, Math.min(40, 170 / n));
        var w = pitch - 6;
        var x = 12 + (n - 1 - i) * pitch;
        return { x: x, w: w, cx: x + w / 2, cy: 54 };
    }

    function boxSvg() {
        var fins = '';
        for (var fx = 12; fx <= 224; fx += 8) {
            if (fx < 104 || fx > 132) {
                fins += '<rect class="usn-fw-fin" x="' + fx + '" y="6" width="4" height="22" rx="1"/>';
            }
        }
        var wan = wanPort();
        var ports = S.ports.map(function (p, i) {
            var g = portGeom(i);
            var x = g.x.toFixed(1), w = g.w.toFixed(1);
            var sc = p === wan ? 'slate' : socketColor(p);
            return '<g class="usn-port' + (p === wan ? ' is-wan' : '') + '"' + (sc ? ' style="--usn-sock:' + CABLE_COLORS[sc] + '"' : '') + ' data-usn-port="' + esc(p.name) + '" tabindex="0" role="button" aria-label="' +
                esc(portTitle(p)) + '"><title>' + esc(portTitle(p) + (p === wan ? ' · WAN' : '')) + '</title>' +
                '<g class="usn-port-glow" aria-hidden="true">' + [[6, .2], [3.5, .38], [1.5, .9]].map(function (o) {
                    return '<rect x="' + (g.x - o[0]).toFixed(1) + '" y="' + (44 - o[0]) + '" width="' + (g.w + 2 * o[0]).toFixed(1) + '" height="' + (24 + 2 * o[0]) +
                        '" rx="' + (2.5 + o[0]) + '" opacity="' + o[1] + '"/>';
                }).join('') + '</g>' +
                '<rect class="usn-port-ping" x="' + x + '" y="44" width="' + w + '" height="24" rx="2.5" aria-hidden="true"/>' +
                '<text class="usn-hw-txt usn-port-label" x="' + g.cx.toFixed(1) + '" y="41" text-anchor="middle">' + esc(p.label) + '</text>' +
                '<rect class="usn-port-hole" x="' + x + '" y="44" width="' + w + '" height="24" rx="2.5"/>' +
                '<rect class="usn-port-jack" x="' + (g.x + 3).toFixed(1) + '" y="48" width="' + (g.w - 6).toFixed(1) + '" height="11" rx="1"/>' +
                '<rect class="usn-port-cord" x="' + (g.cx - 2).toFixed(1) + '" y="64" width="4" height="26"/>' +
                '<rect class="usn-port-plug" x="' + (g.x + 3).toFixed(1) + '" y="47" width="' + (g.w - 6).toFixed(1) + '" height="18" rx="2"/>' +
                '<rect class="usn-port-link" x="' + (g.x + 2).toFixed(1) + '" y="63" width="5" height="3" rx="1"/>' +
                '<rect class="usn-port-act" x="' + (g.x + g.w - 7).toFixed(1) + '" y="63" width="5" height="3" rx="1"/></g>';
        }).join('');
        return '<svg class="usn-hw-art usn-fw-art" viewBox="0 0 240 90" aria-hidden="false" focusable="false">' +
            '<defs><clipPath id="usn-fw-fins"><rect x="8" y="4" width="224" height="26"/></clipPath></defs>' +
            '<rect class="usn-fw-top" x="3" y="2" width="234" height="32" rx="8"/>' + fins +
            '<rect class="usn-fw-ridge" x="106" y="2" width="28" height="30" rx="2"/>' +
            '<g clip-path="url(#usn-fw-fins)"><rect class="usn-fw-heat" x="-60" y="4" width="46" height="26"/></g>' +
            '<rect class="usn-fw-face" x="3" y="30" width="234" height="58" rx="8"/>' +
            '<rect class="usn-fw-seam" x="10" y="33" width="220" height="1.5" rx=".75"/>' + ports +
            '<circle class="usn-fw-led is-pwr" cx="196" cy="46" r="3"/>' +
            '<circle class="usn-fw-led is-disk" cx="196" cy="58" r="3"/>' +
            '<circle class="usn-fw-jack" cx="219" cy="52" r="8"/><circle class="usn-fw-jack-in" cx="219" cy="52" r="3"/>' +
            '<text class="usn-hw-txt" x="219" y="74" text-anchor="middle">DC-12V</text></svg>';
    }

    /* a port's socket on the map (world coordinates) */
    function socketAt(fw, p) {
        var g = portGeom(portIndex(p));
        return [fw.x + g.cx, fw.y + FW_H];        // where its cord leaves the box
    }

    /* lights: the gateway's from its status, each port's from what is plugged in and its traffic */
    function updateHardware() {
        var gw = root.querySelector('[data-usn-node="internet"]');
        if (gw) {
            var best = S.gateways.map(gwState).sort(function (a, b) {
                return ['ok', 'warn', 'crit'].indexOf(a) - ['ok', 'warn', 'crit'].indexOf(b);
            })[0] || 'crit';
            ['ok', 'warn', 'crit'].forEach(function (k) { gw.classList.toggle('is-' + k, best === k); });
        }
        var fw = root.querySelector('[data-usn-node="fw"]');
        var tot = { in: 0, out: 0 };
        Object.keys(S.devices).forEach(function (m) {
            var r = deviceRate(S.devices[m]);
            tot.in += r.in;
            tot.out += r.out;
        });
        setBusy(gw, tot);
        setBusy(fw, tot);
        if (!fw) {
            return;
        }
        var per = {};
        var plugged = {};
        Object.keys(S.devices).forEach(function (m) {
            if (S.devices[drawnUnder(m)]) {
                return;
            }
            var po = portOf(m);
            if (po) {
                var r = treeRate(m);
                var x = per[po.p.name] = per[po.p.name] || { in: 0, out: 0 };
                x.in += r.in;
                x.out += r.out;
                plugged[po.p.name] = true;
            }
        });
        var wan = wanPort();
        if (wan) {
            per[wan.name] = tot;
            plugged[wan.name] = true;
        }
        S.portRates = per;
        updatePortCard();
        fw.querySelectorAll('[data-usn-port]').forEach(function (g) {
            var p = portByName(g.getAttribute('data-usn-port'));
            if (!p) {
                return;
            }
            g.classList.toggle('is-up', p.up);
            g.classList.toggle('is-plugged', p.up || !!plugged[p.name]);
            setBusy(g, per[p.name] || { in: 0, out: 0 });
        });
    }

    /* traffic -> how fast a light blinks (three steps, so a busy light never restarts) */
    function setBusy(el, r) {
        if (!el) {
            return;
        }
        var b = r.in + r.out;
        var lvl = !S.live || b < 8000 ? 0 : b < 1e6 ? 1 : b < 5e7 ? 2 : 3;
        for (var i = 1; i <= 3; i++) {
            el.classList.toggle('is-busy-' + i, lvl === i);
        }
    }

    /* ------------------------------------------------ cables and ports: click to change */
    function popEl() {
        return root.querySelector('[data-usn="pop"]');
    }

    function closePop(focusBack) {
        var el = popEl();
        if (!el || !S.pop) {
            return;
        }
        var was = S.pop;
        S.pop = null;
        el.hidden = true;
        el.innerHTML = '';
        S.hint = S.hintMac = '';
        markPop();
        if (focusBack && was.kind === 'port') {
            var g = root.querySelector('[data-usn-port="' + was.key.replace(/"/g, '') + '"]');
            if (g && g.focus) {
                g.focus({ preventScroll: true });
            }
        }
    }

    /* next to where it was opened, kept inside the map */
    function placePop(el, e, anchor) {
        var c = canvasEl().getBoundingClientRect();
        var x, y;
        if (e && e.clientX) {
            x = e.clientX - c.left + 12;
            y = e.clientY - c.top + 12;
        } else if (anchor) {
            var a = anchor.getBoundingClientRect();
            x = a.right - c.left + 8;
            y = a.top - c.top;
        } else {
            x = y = 16;
        }
        el.hidden = false;
        var w = el.offsetWidth, h = el.offsetHeight;
        el.style.left = Math.max(8, Math.min(x, c.width - w - 8)) + 'px';
        el.style.top = Math.max(8, Math.min(y, c.height - h - 8)) + 'px';
    }

    /* a port's card goes under the box and its cables, or to its left, so the cable that glows stays in sight */
    function underBox(el) {
        var fw = root.querySelector('[data-usn-node="fw"]');
        if (!fw) {
            return false;
        }
        var c = canvasEl().getBoundingClientRect(), b = fw.getBoundingClientRect();
        el.hidden = false;
        var w = el.offsetWidth, h = el.offsetHeight;
        var y = b.bottom - c.top + 72 * S.view.k;
        var x = Math.max(8, Math.min(b.left - c.left, c.width - w - 8));
        if (y + h > c.height - 8) {         // no room there: beside the box, over the Internet's side
            x = b.left - c.left - w - 14;
            y = Math.max(8, Math.min(b.top - c.top + (b.height - h) / 2, c.height - h - 8));
        }
        if (x < 8) {
            return false;
        }
        el.style.left = x + 'px';
        el.style.top = y + 'px';
        return true;
    }

    function rootDevicesOn(p) {
        return Object.keys(S.devices).filter(function (m) {
            if (S.devices[drawnUnder(m)]) {
                return false;
            }
            var po = portOf(m);
            return po && po.p === p;
        }).map(function (m) { return S.devices[m]; });
    }

    function ifNames(p) {
        var names = [];
        p.carries.forEach(function (dev) {
            S.interfaces.forEach(function (i) {
                if (i.device === dev && names.indexOf(i.name) === -1) {
                    names.push(i.name);
                }
            });
        });
        return names;
    }

    /* a socket: what it is, what runs over it, what is plugged in (each opens its panel) */
    function openPortCard(name, e) {
        var p = portByName(name);
        var el = popEl();
        if (!p || !el) {
            return;
        }
        S.pop = { kind: 'port', key: name };
        var wan = wanPort() === p;
        var devs = sortDevices(rootDevicesOn(p));
        var nets = ifNames(p);
        el.setAttribute('aria-label', p.label);
        el.innerHTML = '<header class="usn-pop-head"><span class="usn-pop-sock' + (p.up ? ' is-up' : '') + '">' + esc(p.label) + '</span>' +
            '<span><b>' + esc(wan ? t('portWan', 'Internet (WAN)') : (nets.join(' · ') || t('portFree', 'Not in use'))) + '</b><small>' +
            esc(p.name + ' · ' + (p.up ? t('portUp', 'connected') : t('portDown', 'no cable')) + (p.speed ? ' · ' + speedText(p.speed) : '')) + '</small></span>' +
            '<button type="button" class="usn-pop-x" data-usn-pop="close" aria-label="' + esc(t('close', 'Close')) + '"><i class="fa fa-xmark"></i></button></header>' +
            '<div class="usn-pop-facts" data-usn="port-facts">' + portFacts(p, wan, devs) + '</div>' +
            (devs.length ? '<div class="usn-pop-list is-port">' + devs.map(function (d) {
                var more = countUnder(d.mac);
                return '<button type="button" data-usn-goto="' + esc(d.mac) + '"><i class="fa ' + ICONS[iconKey(d)] + '" aria-hidden="true"></i>' +
                    '<span>' + esc(label(d)) + '</span><small>' + esc(more ? t('portBehind', '%s behind it').replace('%s', more) : d.ips[0] || d.mac) + '</small></button>';
            }).join('') + '</div>' : '<p class="usn-pop-empty">' + esc(wan ? t('portWanHint', 'Your gateway (modem) is plugged in here.') :
                p.up ? t('portUnknown', 'Something is plugged in. Pick this port for a device in its panel, or click its cable.') :
                    t('portEmpty', 'Nothing is plugged in here.')) + '</p>') +
            '<p class="usn-pop-tip">' + esc(slowPort(p) ? t('portSlow', 'This link runs at %s only. Most often that is an old or damaged cable: try another one. Some computers do this on purpose while they sleep.').replace('%s', speedText(p.speed)) :
                t('portTip', 'Moved a cable? Click it on the map to pick its new port.')) + '</p>' +
            (window.UniSensePorts ? '<div class="usn-pop-acts"><button type="button" class="usn-pop-btn" data-usn-pop="history"><i class="fa fa-clock-rotate-left" aria-hidden="true"></i>' +
                esc(t('portHistory', 'Port history')) + '</button></div>' : '');
        var g = root.querySelector('[data-usn-port="' + name.replace(/"/g, '') + '"]');
        markPop();
        if (S.mobile || !underBox(el)) {
            placePop(el, e, g);
        }
        var first = el.querySelector('button[data-usn-goto], .usn-pop-x');
        if (first && !e) {
            first.focus({ preventScroll: true });
        }
    }

    /* what every port did, with the box as it was at any moment (ports.js) */
    function openPorts(name) {
        var wan = wanPort();
        window.UniSensePorts.open({
            port: name, art: boxSvg,
            ports: S.ports.map(function (p) {
                var devs = sortDevices(rootDevicesOn(p)), c = p === wan ? '' : socketColor(p);
                return { name: p.name, label: p.label, color: c ? CABLE_COLORS[c] : '', title: p === wan ? t('internet', 'Internet') : devs.length === 1 ? label(devs[0]) : ifNames(p).join(' · ') || t('portFree', 'Not in use') };
            })
        });
    }

    /* 10 or 100 Mb/s on a port: a cable with a broken pair, or a very old device */
    function slowPort(p) {
        return p.up && /^10(0)?base/i.test(p.speed);
    }

    function portFacts(p, wan, devs) {
        var r = (S.portRates || {})[p.name] || { in: 0, out: 0 };
        var n = wan ? 0 : devs.reduce(function (s, d) { return s + 1 + countUnder(d.mac); }, 0);
        var day = [0, 0];
        var add = function (m) {
            var u = (S.usage || {})[m];
            day[0] += u && u.day ? +u.day[0] || 0 : 0;
            day[1] += u && u.day ? +u.day[1] || 0 : 0;
        };
        if (wan) {
            Object.keys(S.usage || {}).forEach(add);
        } else {
            behind(devs).forEach(add);
        }
        var cell = function (name, v) {
            return '<span><small>' + esc(name) + '</small><b>' + v + '</b></span>';
        };
        var two = function (a, b) {
            return '<em class="is-dl">↓ ' + esc(a) + '</em> <em class="is-ul">↑ ' + esc(b) + '</em>';
        };
        return cell(t('portNow', 'Right now'), S.live ? two(fmtBits(r.in), fmtBits(r.out)) : '–') +
            (S.usage ? cell(t('portDay', 'Internet, 24 h'), two(fmtBytesLong(day[0]), fmtBytesLong(day[1]))) : '') +
            (n > 1 ? cell(t('devices', 'Devices'), String(n)) : '');
    }

    /* the speeds in an open port card follow the map's */
    function updatePortCard() {
        var p = S.pop && S.pop.kind === 'port' ? portByName(S.pop.key) : null;
        if (p) {
            setHtml(root.querySelector('[data-usn="port-facts"]'), portFacts(p, wanPort() === p, rootDevicesOn(p)));
        }
    }

    /* these devices and everything that connects through them */
    function behind(devs) {
        var out = [], seen = {};
        var walk = function (m) {
            if (!seen[m] && S.devices[m]) {
                seen[m] = true;
                out.push(m);
                (S.kids[m] || []).forEach(walk);
            }
        };
        devs.forEach(function (d) { walk(d.mac); });
        return out;
    }

    /* a cable: its colour, the port it is in, disconnect / reconnect, the device */
    function openCableMenu(mac, e) {
        var d = S.devices[mac];
        var el = popEl();
        if (!d || !el) {
            return;
        }
        S.pop = { kind: 'cable', key: mac };
        el.setAttribute('aria-label', t('cable', 'Cable') + ': ' + label(d));
        el.innerHTML = cableCard(d);
        markPop();
        placePop(el, e, null);
        var first = el.querySelector('[data-usn-color][aria-pressed="true"]') || el.querySelector('button');
        if (first) {
            first.focus({ preventScroll: true });
        }
    }

    /* What glows. Picked (its card is open, or its cable's): the port, its cable and all that
       connects over it, the rest steps back. Pointed at: the port and its cable, a little.
       Only classes change, so it costs no redraw; every redraw of the map asks for it again. */
    function markPop() {
        var pop = S.pop && S.pop.kind !== 'nat' ? S.pop : null;
        var mac = pop && pop.kind === 'cable' ? pop.key : '';
        var po = mac && !S.devices[drawnUnder(mac)] ? portOf(mac) : null;
        var port = pop && pop.kind === 'port' ? portByName(pop.key) : po && po.p;
        var hint = S.hint && portByName(S.hint) && !(port && port.name === S.hint) ? S.hint : '';
        var lit = {}, soft = {};
        /* a device whose panel is open: the way from the firewall to it */
        var spot = !pop && S.selected && S.devices[S.selected] ? wayTo(S.selected) : null;
        if (spot) {
            spot.macs.forEach(function (m) { lit[m] = true; });
            port = spot.port;
            mac = spot.macs[spot.macs.length - 1];
        }
        /* a device under the pointer: the same way, a little */
        var over = S.hintMac && S.hintMac !== S.selected && !pop ? wayTo(S.hintMac) : null;
        if (over) {
            over.macs.forEach(function (m) { soft[m] = true; });
            hint = over.port && !(port && port.name === over.port.name) ? over.port.name : hint;
        }
        if (spot) {
            /* lit above */
        } else if (mac) {
            lit[mac] = true;
        } else if (port) {
            behind(rootDevicesOn(port)).forEach(function (m) { lit[m] = true; });
        }
        var wan = !!port && !mac && port === wanPort();
        root.classList.toggle('usn-port-focus', !!pop);
        root.classList.toggle('usn-spot', !!spot);
        var c = port && (port === wanPort() ? '' : mac ? cableColor(mac) : socketColor(port));
        if (c) {
            root.style.setProperty('--usn-lit', CABLE_COLORS[c]);
        } else {
            root.style.removeProperty('--usn-lit');
        }
        root.querySelectorAll('[data-usn-port]').forEach(function (g) {
            var n = g.getAttribute('data-usn-port');
            g.classList.toggle('is-hl', !!port && n === port.name);
            g.classList.toggle('is-hint', n === hint);
        });
        root.querySelectorAll('.usn-link').forEach(function (w) {
            var of = w.getAttribute('data-usn-port-of'), k = w.getAttribute('data-usn-wire') || '';
            w.classList.toggle('is-port-hl', k.indexOf('dev:') === 0 ? !!lit[k.slice(4)] : k === 'wan' && wan);
            w.classList.toggle('is-port-hint', over ? k.indexOf('dev:') === 0 && !!soft[k.slice(4)] : !!hint && of === hint);
        });
        root.querySelectorAll('[data-usn="map"] [data-mac]').forEach(function (e) {
            e.classList.toggle('is-lit', !!lit[e.getAttribute('data-mac')]);
        });
        var gw = root.querySelector('[data-usn-node="internet"]');
        if (gw) {
            gw.classList.toggle('is-lit', wan);
        }
        flowsChanged();
    }

    /* the devices between the firewall and this one (itself first), and the port they use */
    function wayTo(mac) {
        var macs = [], m = mac;
        while (m && S.devices[m] && macs.indexOf(m) === -1) {
            macs.push(m);
            m = drawnUnder(m);
        }
        var po = portOf(macs[macs.length - 1]);
        return { macs: macs, port: po ? po.p : null };
    }

    /* the port under the pointer or the keyboard's focus: a socket, a choice in a cable's card,
       or the list in the device's settings; '' when it is none of them */
    function portUnder(el) {
        if (!el || !el.closest) {
            return '';
        }
        var x = el.closest('[data-usn-port], [data-usn-setport], #usn-port');
        if (!x) {
            return '';
        }
        if (x.hasAttribute('data-usn-port')) {
            return x.getAttribute('data-usn-port');
        }
        var mac = x.id ? S.selected : S.pop && S.pop.key;
        var auto = mac && S.devices[mac] ? detectedPort(S.devices[mac]) : null;
        return (x.id ? x.value : x.getAttribute('data-usn-setport')) || (auto ? auto.p.name : '');
    }

    function hintPort(name, mac) {
        if (S.hint !== name || S.hintMac !== mac) {
            S.hint = name;
            S.hintMac = mac;
            markPop();
        }
    }

    function cableCard(d) {
        var mac = d.mac;
        var l = S.labels[mac];
        var up = parentOf(mac);
        var onFw = !(up && S.devices[up]);
        var lane = S.layout && S.layout.lanes && S.layout.lanes.cables[mac];
        var po = onFw ? portOf(mac) : null;
        var own = l && l.color && CABLE_COLORS[l.color] ? l.color : '';
        var auto = lane ? lane.color : '';
        var lt = linkType(mac, onFw ? '' : up);
        var blocked = !!S.blocked[mac];
        var head = '<header class="usn-pop-head"><span class="usn-pop-dev" style="' + ((own || auto) ? '--usn-cable:' + CABLE_COLORS[own || auto] : '') + '">' +
            '<i class="fa ' + ICONS[iconKey(d)] + '" aria-hidden="true"></i></span><span><b>' + esc(label(d)) + '</b><small>' +
            esc([d.ips[0] || d.mac, t('link_' + lt, LINK_NAMES[lt]), po ? po.p.label : (onFw ? '' : t('via', 'via') + ' ' + label(S.devices[up]))].filter(Boolean).join(' · ')) +
            '</small></span><button type="button" class="usn-pop-x" data-usn-pop="close" aria-label="' + esc(t('close', 'Close')) + '"><i class="fa fa-xmark"></i></button></header>';
        var colors = '<div class="usn-pop-sec"><span class="usn-pop-lbl">' + esc(t('cableColor', 'Colour')) + '</span><div class="usn-swatches" role="radiogroup">' +
            '<button type="button" class="usn-swatch is-auto" data-usn-color="" aria-pressed="' + !own + '" title="' + esc(t('colorAuto', 'Auto: a colour of its own')) + '"' +
            (auto ? ' style="--usn-sw:' + CABLE_COLORS[auto] + '"' : '') + '><span>A</span></button>' +
            Object.keys(CABLE_COLORS).map(function (k) {
                return '<button type="button" class="usn-swatch" data-usn-color="' + k + '" aria-pressed="' + (own === k) + '" title="' + esc(t('color_' + k, CABLE_NAMES[k])) +
                    '" aria-label="' + esc(t('color_' + k, CABLE_NAMES[k])) + '" style="--usn-sw:' + CABLE_COLORS[k] + '"></button>';
            }).join('') + '</div></div>';
        var ports = '';
        if (onFw && S.ports.length) {
            var set = l && l.port && portByName(l.port) ? l.port : '';
            var det = detectedPort(d);
            var wan = wanPort();
            ports = '<div class="usn-pop-sec"><span class="usn-pop-lbl">' + esc(t('pluggedInto', 'Plugged into')) + '</span><div class="usn-chips" role="radiogroup">' +
                '<button type="button" class="usn-chip-port is-auto" data-usn-setport="" aria-pressed="' + !set + '" title="' +
                esc(det ? t('portDetected', 'detected') + ': ' + det.p.label : t('portNotDetected', 'not detected')) + '">' + esc(t('portAuto', 'Auto')) +
                (det ? ' <small>' + esc(det.p.label) + '</small>' : '') + '</button>' +
                S.ports.map(function (p) {
                    return '<button type="button" class="usn-chip-port' + (p.up ? ' is-up' : '') + '" data-usn-setport="' + esc(p.name) + '" aria-pressed="' + (set === p.name) +
                        '" title="' + esc(portTitle(p) + (p === wan ? ' · WAN' : '')) + '"><i></i>' + esc(p.label) + '</button>';
                }).join('') + '</div></div>';
        }
        var acts = '<div class="usn-pop-acts">';
        if (S.canBlock) {
            var self = mac === S.self;
            acts += blocked ?
                '<button type="button" class="usn-pop-btn is-ok" data-usn-cut="0"><i class="fa fa-plug-circle-check" aria-hidden="true"></i>' + esc(t('reconnect', 'Reconnect')) + '</button>' :
                '<button type="button" class="usn-pop-btn is-crit" data-usn-cut="1"' + (self ? ' disabled title="' + esc(t('selfDevice', 'This is the device you are using')) + '"' : ' title="' +
                    esc(t('disconnectTip', 'Cuts it off: nothing gets through the firewall until you reconnect it')) + '"') +
                '><i class="fa fa-scissors" aria-hidden="true"></i>' + esc(t('disconnect', 'Disconnect')) + '</button>';
        }
        acts += '<button type="button" class="usn-pop-btn" data-usn-goto="' + esc(mac) + '"><i class="fa fa-sliders" aria-hidden="true"></i>' + esc(t('details', 'Details')) + '</button></div>';
        return head + colors + ports + acts;
    }

    function refreshPop() {
        var el = popEl();
        if (!el || !S.pop || S.pop.kind !== 'cable' || !S.devices[S.pop.key]) {
            return;
        }
        var f = document.activeElement && el.contains(document.activeElement) ? document.activeElement : null;
        var key = f ? ['data-usn-color', 'data-usn-setport', 'data-usn-cut'].filter(function (a) { return f.hasAttribute(a); })[0] : null;
        var val = key ? f.getAttribute(key) : null;
        el.innerHTML = cableCard(S.devices[S.pop.key]);
        var again = key === 'data-usn-cut' ? el.querySelector('[data-usn-cut]') : key ? el.querySelector('[' + key + '="' + String(val).replace(/"/g, '') + '"]') : null;
        if (again) {
            again.focus({ preventScroll: true });
        }
    }

    function popClick(e) {
        var b = e.target.closest('button');
        if (!b || b.disabled) {
            return;
        }
        if (b.getAttribute('data-usn-pop') === 'close') {
            closePop(true);
        } else if (b.getAttribute('data-usn-pop') === 'history') {
            var of = S.pop && S.pop.key;
            closePop();
            openPorts(of);
        } else if (b.hasAttribute('data-usn-goto')) {
            var m = b.getAttribute('data-usn-goto');
            closePop();
            openDevice(m);
        } else if (S.pop && S.pop.kind === 'cable') {
            var mac = S.pop.key;
            if (b.hasAttribute('data-usn-setport')) {
                saveCable(mac, { port: b.getAttribute('data-usn-setport') }, 'port');
            } else if (b.hasAttribute('data-usn-color')) {
                saveCable(mac, { color: b.getAttribute('data-usn-color') }, 'color');
            } else if (b.hasAttribute('data-usn-cut')) {
                toggleBlock(mac);
                setTimeout(refreshPop, 30);
            }
        }
    }

    /* a cable's colour or port, saved in the configuration; the card stays open */
    function saveCable(mac, patch, what) {
        var d = S.devices[mac];
        var l = S.labels[mac] || {};
        var k = Object.keys(patch)[0];
        if (!d || (l[k] || '') === patch[k]) {
            return;
        }
        putLabel(mac, patch).then(function (res) {
            if (res && (res.result === 'saved' || res.result === 'deleted')) {
                renderAll();
                refreshPop();
                if (what === 'port') {
                    var po = portOf(mac);
                    toast(label(d) + ' · ' + (po ? po.p.label : t('portNotDetected', 'not detected')) +
                        (patch.port ? '' : ' (' + t('portAuto', 'Auto').toLowerCase() + ')'), 'cable');
                }
                if (S.selected === mac) {
                    renderPanel(true);
                }
            } else {
                toast(t('saveError', 'Could not save the device label.'), 'error');
            }
        });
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

    /* an S-shaped run from (x1, y1) to (x2, y2), left to right */
    function sCurve(x1, y1, x2, y2, pts) {
        pts = pts || [[x1, y1]];
        if (Math.abs(y2 - y1) < 0.5) {
            pts.push([x2, y2]);
            return pts;
        }
        var a = x1 + Math.min(26, (x2 - x1) * 0.2), b = x2 - Math.min(40, (x2 - x1) * 0.3);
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

    /* soften square corners (cords under the box) */
    function rounded(pts, r) {
        var out = [pts[0]];
        for (var i = 1; i < pts.length - 1; i++) {
            var a = pts[i - 1], v = pts[i], b = pts[i + 1];
            var d1 = Math.hypot(v[0] - a[0], v[1] - a[1]), d2 = Math.hypot(b[0] - v[0], b[1] - v[1]);
            var turn = d1 && d2 ? Math.abs(((v[0] - a[0]) * (b[0] - v[0]) + (v[1] - a[1]) * (b[1] - v[1])) / (d1 * d2)) : 1;
            if (turn > 0.7 || d1 < 2 || d2 < 2) {
                out.push(v);
                continue;
            }
            var k = Math.min(r, d1 / 2, d2 / 2);
            var p0 = [v[0] - (v[0] - a[0]) / d1 * k, v[1] - (v[1] - a[1]) / d1 * k];
            var p2 = [v[0] + (b[0] - v[0]) / d2 * k, v[1] + (b[1] - v[1]) / d2 * k];
            for (var j = 0; j <= 4; j++) {
                var u = j / 4, w = 1 - u;
                out.push([w * w * p0[0] + 2 * w * u * v[0] + u * u * p2[0], w * w * p0[1] + 2 * w * u * v[1] + u * u * p2[1]]);
            }
        }
        out.push(pts[pts.length - 1]);
        return out;
    }

    /* where a wire runs: from the gateway into the Internet port; from a port to a device;
       from a device to what connects through it */
    function wirePoints(p, c) {
        var L = S.layout || { lanes: { cables: {} } };
        var lanes = L.lanes || { cables: {} };
        if (p.kind === 'internet') {
            var x0 = p.x + p.w - 4, y0 = p.y + HW_HEAD + 57;
            if (!lanes.wan) {
                return sCurve(x0, y0, c.x, c.y + HW_HEAD + 60);
            }
            var s0 = socketAt(c, lanes.wan.p), ly = lanes.wan.y;
            var pts = sCurve(x0, y0, c.x - 14, ly);
            pts.push([s0[0], ly], s0);
            return rounded(pts, 7);
        }
        var y2 = c.y + NODE_H / 2;
        if (p.kind === 'fw') {
            var lane = c.kind === 'dev' ? lanes.cables[c.d.mac] : null;
            if (lane) {
                var s1 = socketAt(p, lane.p);
                var x1 = s1[0] + lane.dx;
                return rounded(sCurve(lane.jx, lane.y, c.x, y2, [[x1, s1[1]], [x1, lane.y]]), 6);
            }
            return sCurve(p.x + p.w, p.y + HW_HEAD + 52, c.x, y2);
        }
        return sCurve(p.x + NODE_W, p.y + NODE_H / 2, c.x, y2);
    }

    /* yours, or one of its own (every cable from the firewall gets a different colour) */
    function cableColor(mac) {
        var l = S.labels[mac];
        if (l && l.color && CABLE_COLORS[l.color]) {
            return l.color;
        }
        var lane = S.layout && S.layout.lanes && S.layout.lanes.cables && S.layout.lanes.cables[mac];
        return lane ? lane.color : '';
    }

    /* a socket takes its cable's colour when it holds one */
    function socketColor(p) {
        var lanes = S.layout && S.layout.lanes && S.layout.lanes.cables;
        if (!lanes) {
            return '';
        }
        var on = Object.keys(lanes).filter(function (m) { return lanes[m].p === p; });
        return on.length === 1 ? cableColor(on[0]) : '';
    }

    /* a polyline cut at a fraction of its length: [before, after, the cut point] */
    function cutAt(pts, frac, gap) {
        var len = 0, seg = [];
        for (var i = 1; i < pts.length; i++) {
            var d = Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]);
            seg.push(d);
            len += d;
        }
        var at = len * frac, a = [pts[0]], b = [], acc = 0, cut = pts[0];
        for (var j = 1; j < pts.length; j++) {
            var from = acc, to = acc + seg[j - 1];
            var pt = function (dist) {
                var u = seg[j - 1] ? (dist - from) / seg[j - 1] : 0;
                return [pts[j - 1][0] + (pts[j][0] - pts[j - 1][0]) * u, pts[j - 1][1] + (pts[j][1] - pts[j - 1][1]) * u];
            };
            if (to < at - gap) {
                a.push(pts[j]);
            } else if (from >= at + gap) {
                b.push(pts[j]);
            } else {
                if (from < at - gap) {
                    a.push(pt(at - gap));
                }
                if (from <= at && to >= at) {
                    cut = pt(at);
                }
                if (to > at + gap) {
                    b.push(pt(Math.max(from, at + gap)), pts[j]);
                }
            }
            acc = to;
        }
        return [a, b, cut];
    }

    function wireHtml(link) {
        var p = link[0], c = link[1];
        var key = c.kind === 'dev' ? 'dev:' + c.d.mac : 'wan';
        var mac = c.kind === 'dev' ? c.d.mac : '';
        var lanes = (S.layout && S.layout.lanes) || { cables: {} };
        var inPort = mac ? (lanes.cables[mac] ? lanes.cables[mac].p : null) : (lanes.wan ? lanes.wan.p : null);
        var color = mac ? cableColor(mac) : (inPort ? 'slate' : '');
        var blocked = mac && S.blocked[mac];
        var anim = mac ? animClass(mac) : '';
        var cls = ' is-' + (c.link || 'cable') + (blocked ? ' is-blocked is-cut' : '') +
            (mac && !c.d.online ? ' is-off' : '') + (mac && S.selected === mac ? ' is-selected' : '') + (inPort ? ' is-port' : '') +
            (color ? ' has-color' : '') + anim;
        var pts = wirePoints(p, c);
        var d = poly(pts, 0);
        var body;
        if (blocked || anim === ' is-joining') {
            /* cut near the device: two ends with a gap, a spark where the blade went through */
            var parts = cutAt(pts, 0.72, blocked ? 7 : 0.01);
            var cx = parts[2][0].toFixed(1), cy = parts[2][1].toFixed(1);
            body = (inPort ? '<path class="usn-link-case" d="' + d + '"/>' : '') +
                (blocked ? '<path class="usn-link-base usn-cut-a" d="' + poly(parts[0], 0) + '"/><path class="usn-link-base usn-cut-b" d="' + poly(parts[1], 0) + '"/>' +
                    '<circle class="usn-cut-end" cx="' + parts[0][parts[0].length - 1][0].toFixed(1) + '" cy="' + parts[0][parts[0].length - 1][1].toFixed(1) + '" r="2.4"/>' +
                    '<circle class="usn-cut-end" cx="' + parts[1][0][0].toFixed(1) + '" cy="' + parts[1][0][1].toFixed(1) + '" r="2.4"/>' :
                    '<path class="usn-link-track" d="' + d + '"/><path class="usn-link-base" d="' + d + '"/>' +
                    '<path class="usn-link-join" pathLength="100" d="' + d + '"/>') +
                '<path class="usn-link-flow usn-link-dl" d="' + poly(pts, LANE) + '"/><path class="usn-link-flow usn-link-ul" d="' + poly(pts, -LANE) + '"/>' +
                '<g class="usn-cut-mark" transform="translate(' + cx + ' ' + cy + ')">' +
                '<circle class="usn-cut-ring" r="9"/><g class="usn-cut-spark"><path d="M0 -12V-6M0 6V12M-12 0H-6M6 0H12M-8.5 -8.5L-4.5 -4.5M4.5 4.5L8.5 8.5M-8.5 8.5L-4.5 4.5M4.5 -4.5L8.5 -8.5"/></g>' +
                (blocked ? '<g class="usn-cut-icon"><circle r="7.5"/><path d="M-3 -3L3 3M3 -3L-3 3"/></g>' : '') + '</g>';
        } else {
            body = (inPort ? '<path class="usn-link-case" d="' + d + '"/>' : '') +
                '<path class="usn-link-track" d="' + d + '"/><path class="usn-link-base" d="' + d + '"/>' +
                '<path class="usn-link-flow usn-link-dl" d="' + poly(pts, LANE) + '"/>' +
                '<path class="usn-link-flow usn-link-ul" d="' + poly(pts, -LANE) + '"/>';
        }
        return '<g class="usn-link' + cls + '" data-usn-wire="' + esc(key) + '"' + (inPort ? ' data-usn-port-of="' + esc(inPort.name) + '"' : '') +
            (mac ? ' data-usn-cable="' + esc(mac) + '"' : '') + (color ? ' style="--usn-cable:' + CABLE_COLORS[color] + '"' : '') + '>' + body +
            (mac ? '<path class="usn-link-hit" d="' + d + '"><title>' + esc(label(c.d) + ' · ' + t('cableTip', 'click for its cable: colour, port, disconnect')) +
                '</title></path>' : '') + '</g>';
    }

    /* phones: Internet, the firewall, then each device as a full-width card, indented under
       what it connects through, with a line down the left */
    /* phones: the box's sockets are too small to tap, so they get a row of buttons of their own */
    function mobilePorts() {
        if (!S.ports || !S.ports.length) {
            return '';
        }
        var wan = wanPort();
        return '<div class="usn-mports" role="group" aria-label="' + esc(t('ports', 'Ports')) + '">' + S.ports.map(function (p) {
            var sc = p === wan ? 'slate' : socketColor(p);
            return '<button type="button" class="usn-mport' + (p.up ? ' is-up' : '') + (p === wan ? ' is-wan' : '') + '" data-usn-port="' + esc(p.name) + '"' +
                (sc ? ' style="--usn-sock:' + CABLE_COLORS[sc] + '"' : '') + ' title="' + esc(portTitle(p)) + '"><i aria-hidden="true"></i>' +
                esc(p.label) + (p === wan ? ' <small>WAN</small>' : '') + '</button>';
        }).join('') + '</div>';
    }

    function mobileHtml(top) {
        var fw = top.kids[0];
        var branch = function (n) {
            var shut = S.collapsed[n.id];
            return '<div class="usn-mb is-' + n.link + (n.d && S.blocked[n.d.mac] ? ' is-blocked' : '') + '">' + nodeHtml(n, '') +
                (n.kids.length && !shut ? '<div class="usn-mkids">' + n.kids.map(branch).join('') + '</div>' : '') + '</div>';
        };
        var html = '<div class="usn-mlist">' + nodeHtml(top, '') + '<div class="usn-mkids usn-mroot"><div class="usn-mb is-cable">' + nodeHtml(fw, '') +
            mobilePorts() + '<div class="usn-mkids">';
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
            markPop();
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
        if (mobile) {
            markPop();
        }
        if (mobile && S.arrange) {
            S.arrange = false;              // phones keep their list; moves made so far stay unsaved until Done
        }
        arrangeUi();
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
        flowsChanged();
        world.classList.toggle('is-gliding', !!animate && !reduceMotion());
        world.style.transform = 'translate(' + v.x.toFixed(1) + 'px,' + v.y.toFixed(1) + 'px) scale(' + v.k.toFixed(4) + ')';
        /* the dot grid moves and scales with the map */
        var g = 24 * v.k;
        c.style.backgroundSize = g.toFixed(2) + 'px ' + g.toFixed(2) + 'px';
        c.style.backgroundPosition = (v.x % g).toFixed(1) + 'px ' + (v.y % g).toFixed(1) + 'px';
        clearTimeout(S.viewSave);
        S.viewSave = setTimeout(function () {
            try {
                window.localStorage.setItem('unisense.netmap.view2', JSON.stringify(S.aside && S.aside.to === S.view ? S.aside.from : S.view));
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
        S.autoView = S.view;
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
        S.autoView = S.view;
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

    /* Arrange on: dragging a device moves it. Off: the moves are saved, in one go */
    function arrangeUi() {
        var b = root.querySelector('[data-usn="arrange"]');
        var r = root.querySelector('[data-usn="arrange-reset"]');
        var c = canvasEl();
        if (!b || !r || !c) {
            return;
        }
        b.hidden = !!S.mobile;
        b.classList.toggle('is-on', S.arrange);
        b.classList.toggle('btn-primary', S.arrange);
        b.setAttribute('aria-pressed', S.arrange ? 'true' : 'false');
        b.querySelector('span').textContent = S.arrange ? t('arrangeDone', 'Done') : t('arrange', 'Arrange');
        r.hidden = !S.arrange || S.mobile;
        r.disabled = !Object.keys(S.pins).length;
        var u = root.querySelector('[data-usn="arrange-undo"]');
        if (u) {
            u.hidden = !S.arrange || S.mobile;
            u.disabled = !(S.undo && S.undo.length);
        }
        c.classList.toggle('is-arranging', S.arrange && !S.mobile);
    }

    function setArrange(on) {
        if (on === S.arrange) {
            return;
        }
        if (on) {
            S.arrange = true;
            S.undo = [];
            S.keyRun = null;
            arrangeUi();
            toast(t('arrangeOn', 'Drag devices to move them (a switch or access point brings its devices). Arrow keys move the one in focus. Done saves.'), 'info');
            return;
        }
        if (!S.pinsDirty) {
            S.arrange = false;
            arrangeUi();
            return;
        }
        saveLayout().then(function (ok) {
            if (ok) {
                S.arrange = false;
                arrangeUi();
                toast(t('layoutSaved', 'Layout saved.'), 'info');
            }
        });
    }

    function saveLayout() {
        var sent = JSON.parse(JSON.stringify(S.pins));
        return postJson('/api/unisense/networkmap/saveLayout', { layout: sent }).then(function (res) {
            if (!res || res.result !== 'saved') {
                toast((res && (res.error || res.errorMessage)) || t('saveError', 'Could not save. Try again.'), 'error');
                return false;
            }
            if (JSON.stringify(sent) === JSON.stringify(S.pins)) {
                S.pinsDirty = false;
            }
            return true;
        });
    }

    function nodeOf(mac) {
        var L = S.layout;
        return L ? L.nodes.filter(function (n) { return n.kind === 'dev' && n.d.mac === mac; })[0] : null;
    }

    /* move one device by hand: its new top-left, snapped, kept clear of its parent */
    function pinAt(n, x, y) {
        var p = n.parent;
        x = Math.round(x / GRID) * GRID;
        y = Math.round(y / GRID) * GRID;
        x = Math.max(x, minX(p));
        y = Math.max(PAD, y);
        return [Math.round(x - p.x), Math.round(y - p.y)];
    }

    /* during a drag: nodes and their wires move in place (no re-render, so no animation restarts) */
    var dragRaf = 0;
    function dragFrame() {
        dragRaf = 0;
        var map = root.querySelector('[data-usn="map"]');
        var wires = root.querySelector('[data-usn="wires"]');
        var world = root.querySelector('[data-usn="world"]');
        if (!map || !wires || !S.drag || S.mobile) {
            return;
        }
        var L = layoutTree(buildTree());
        S.layout = L;
        wires.__usnSig = '';           // the drop's render redraws them whatever they look like
        L.nodes.forEach(function (n) {
            var el = n.kind === 'dev' ? map.querySelector('.usn-tile[data-mac="' + n.d.mac + '"]') :
                map.querySelector('[data-usn-node="' + n.id + '"]');
            if (el) {
                el.style.left = n.x + 'px';
                el.style.top = n.y + 'px';
                el.classList.toggle('is-moving', n.kind === 'dev' && n.d.mac === S.drag.mac);
            }
        });
        L.heads.forEach(function (hd) {
            var el = map.querySelector('[data-usn-group="' + hd.g.id + '"]');
            if (el) {
                el.style.left = hd.x + 'px';
                el.style.top = hd.y + 'px';
            }
        });
        L.links.forEach(function (lk) {
            var c = lk[1];
            var key = c.kind === 'dev' ? 'dev:' + c.d.mac : 'wan';
            var g = wires.querySelector('[data-usn-wire="' + key + '"]');
            if (!g) {
                return;
            }
            if (g.querySelector('.usn-cut-a') || g.querySelector('.usn-link-join')) {
                g.outerHTML = wireHtml(lk);          // a cut wire: redrawn whole (rare)
                return;
            }
            var pts = wirePoints(lk[0], c);
            var d0 = poly(pts, 0);
            g.querySelectorAll('.usn-link-case, .usn-link-track, .usn-link-base, .usn-link-hit').forEach(function (el) {
                el.setAttribute('d', d0);
            });
            var dl = g.querySelector('.usn-link-dl'), ul = g.querySelector('.usn-link-ul');
            if (dl) {
                dl.setAttribute('d', poly(pts, LANE));
            }
            if (ul) {
                ul.setAttribute('d', poly(pts, -LANE));
            }
        });
        flowsChanged();
        if (world && (L.w > parseFloat(world.style.width) || L.h > parseFloat(world.style.height))) {
            world.style.width = L.w + 'px';
            world.style.height = L.h + 'px';
            wires.setAttribute('width', L.w);
            wires.setAttribute('height', L.h);
            wires.setAttribute('viewBox', '0 0 ' + L.w + ' ' + L.h);
        }
    }

    /* the arrow keys move the device in focus while arranging (Shift: further) */
    function keyMove(mac, key, far) {
        var n = nodeOf(mac);
        if (!n || !n.parent) {
            return;
        }
        var step = far ? 5 * GRID : GRID;
        var dx = key === 'ArrowLeft' ? -step : key === 'ArrowRight' ? step : 0;
        var dy = key === 'ArrowUp' ? -step : key === 'ArrowDown' ? step : 0;
        /* a run of key presses on one device is one step to undo */
        var now = Date.now();
        if (!S.keyRun || S.keyRun.mac !== mac || now - S.keyRun.t > 800) {
            pushUndo();
        }
        S.keyRun = { mac: mac, t: now };
        S.pins[mac] = pinAt(n, n.x + dx, n.y + dy);
        S.pinsDirty = true;
        renderMap();
        arrangeUi();
    }

    /* Arrange keeps the layout before each move, so the last ones can be taken back one by one */
    function pushUndo() {
        S.undo = S.undo || [];
        S.undo.push(JSON.stringify(S.pins));
        if (S.undo.length > 50) {
            S.undo.shift();
        }
    }

    function undoMove() {
        if (!S.arrange || !S.undo || !S.undo.length) {
            return;
        }
        S.pins = JSON.parse(S.undo.pop());
        S.keyRun = null;
        S.pinsDirty = true;
        renderMap();
        arrangeUi();
    }

    function wheelHint() {
        var c = canvasEl();
        var h = c && c.querySelector('.usn-wheel-hint');
        if (!c) {
            return;
        }
        if (!h) {
            h = document.createElement('div');
            h.className = 'usn-wheel-hint';
            h.setAttribute('aria-hidden', 'true');
            h.textContent = t('wheelHint', 'Click the map, or hold Ctrl (⌘ on a Mac), to zoom with the wheel');
            c.appendChild(h);
        }
        h.classList.add('is-on');
        clearTimeout(S.wheelHintT);
        S.wheelHintT = setTimeout(function () { h.classList.remove('is-on'); }, 1400);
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
            var tileEl = S.arrange && e.target.closest ? e.target.closest('.usn-tile[data-mac]') : null;
            var tn = tileEl ? nodeOf(tileEl.getAttribute('data-mac')) : null;
            if (count() === 1 && tn && tn.parent && S.view) {
                drag = { id: e.pointerId, x: e.clientX, y: e.clientY, moved: false, node: tn.d.mac, nx: tn.x, ny: tn.y };
            } else if (count() === 1) {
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
                closePop();
                c.classList.add(drag.node ? 'is-moving' : 'is-panning');
                try {
                    c.setPointerCapture(e.pointerId);
                } catch (err) { /* ignore */ }
            }
            if (drag.node) {
                var n = nodeOf(drag.node);
                if (n && n.parent) {
                    /* screen pixels to map pixels: the map is zoomed by k */
                    S.drag = { mac: drag.node, pin: pinAt(n, drag.nx + dx / S.view.k, drag.ny + dy / S.view.k) };
                    if (!dragRaf) {
                        dragRaf = requestAnimationFrame(dragFrame);
                    }
                }
                return;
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
            if (drag && drag.node && S.drag) {
                if (dragRaf) {
                    cancelAnimationFrame(dragRaf);
                    dragRaf = 0;
                }
                if (JSON.stringify(S.pins[S.drag.mac] || null) !== JSON.stringify(S.drag.pin)) {
                    pushUndo();
                }
                S.pins[S.drag.mac] = S.drag.pin;
                S.drag = null;
                S.pinsDirty = true;
                c.classList.remove('is-moving');
                renderMap();
                arrangeUi();
            }
            if (pinch) {
                setTimeout(function () { S.suppressClick = false; }, 0);
            }
            if (!count()) {
                drag = null;
                pinch = null;
                c.classList.remove('is-panning', 'is-moving');
            }
        };
        c.addEventListener('pointerup', end);
        c.addEventListener('pointercancel', end);
        /* the wheel zooms the map, except while the page itself scrolls and the map was not clicked:
           then the page scrolls, and a hint says how to zoom */
        c.addEventListener('pointerdown', function () { S.mapActive = true; });
        c.addEventListener('pointerleave', function () { S.mapActive = false; });
        c.addEventListener('wheel', function (e) {
            if (!S.view || S.mobile) {
                return;
            }
            var de = document.documentElement;
            if (!e.ctrlKey && !e.metaKey && !S.mapActive && de.scrollHeight > window.innerHeight + 2) {
                wheelHint();
                return;
            }
            e.preventDefault();
            closePop();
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
            closePop();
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
                    var um = b.getAttribute('data-usn-undo');
                    if (el.classList.contains('is-forgot')) {
                        unforgetDevice(um, S.undo && S.undo.mac === um ? S.undo.label : null, S.undo && S.undo.mac === um ? S.undo.pin : null);
                    } else {
                        toggleBlock(um);
                    }
                }
            });
        }
        var icon = kind === 'blocked' ? 'fa-lock' : kind === 'allowed' ? 'fa-lock-open' : kind === 'info' ? 'fa-copy' : kind === 'cable' ? 'fa-ethernet' :
            kind === 'forgot' ? 'fa-eraser' : 'fa-triangle-exclamation';
        el.className = 'usn-toast is-' + kind;
        el.innerHTML = '<i class="fa ' + icon + '" aria-hidden="true"></i><span></span>' +
            (undoMac ? '<button type="button" data-usn-undo="' + esc(undoMac) + '">' + esc(t('undo', 'Undo')) + '</button>' : '');
        el.querySelector('span').textContent = text;
        void el.offsetWidth;            // restart the slide-in
        el.classList.add('is-on');
        clearTimeout(toastTimer);
        toastTimer = setTimeout(function () { el.classList.remove('is-on'); }, kind === 'error' ? 6000 : kind === 'forgot' ? 8000 : 4500);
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
            refreshPop();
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
                renderMap();          // the cable drops its animation too
                refreshPop();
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
            S.forgetAsk = '';
            S.forgetMsg = '';
        }
        renderPanel(true);
        renderMap();
        if (!(S.devices[mac] && S.devices[mac].made)) {
            loadStory(mac);
        }
        clearOfPanel(mac);
        var p = panelEl();
        if (p) {
            var first = p.querySelector('[data-usn-tab="' + S.panelTab + '"]');
            if (first) {
                first.focus({ preventScroll: true });
            }
        }
    }

    /* the panel lies over the right side of the map: a device under it glides into sight */
    function clearOfPanel(mac) {
        var p = panelEl(), el = root.querySelector('.usn-tile[data-mac="' + mac + '"]');
        if (!p || !el || S.mobile || !S.view) {
            return;
        }
        var edge = window.innerWidth - p.offsetWidth - 20, a = el.getBoundingClientRect(), c = canvasEl().getBoundingClientRect();
        var by = Math.min(a.right - edge, a.left - c.left - 12);       // never out on the left instead
        if (by > 0) {
            var was = S.view;
            S.view = { x: was.x - by, y: was.y, k: was.k };
            S.aside = { from: S.aside && S.aside.to === was ? S.aside.from : was, to: S.view };
            applyView(true);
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
        if (S.aside && S.aside.to === S.view) {         // the map was not moved since: back to where it was
            S.view = S.aside.from;
            applyView(true);
        }
        S.aside = null;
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

    /* its Wi-Fi, as its access point sees it */
    function wifiRows(mac) {
        var w = AP && wifiOf(mac);
        if (!w) {
            return [];
        }
        var net = '<b>' + esc(w.ssid) + '</b>' + (w.band ? ' · ' + esc(AP.band(w.band)) : '') + (w.now && w.channel ? ' · ' + esc(t('channel', 'channel') + ' ' + w.channel) : '');
        if (!w.now) {
            return [[t('wifi', 'Wi-Fi'), net + ' <small>' + esc(t('lastOn', 'last seen') + ' ' + new Date(w.t * 1000).toLocaleString()) + '</small>']];
        }
        return [
            [t('wifi', 'Wi-Fi'), net],
            [t('signal', 'Signal'), !w.signal ? '&mdash;' : AP.bars(w.signal, sigText(w)) + ' ' + esc(w.signal + ' dBm') + ' <small>' + esc(AP.word(w.signal, t)) + '</small>'],
            [t('linkSpeed', 'Wi-Fi link'), w.down || w.up ? '↓ ' + esc(w.down) + ' · ↑ ' + esc(w.up) + ' Mb/s' : '&mdash;']
        ];
    }

    /* an access point: how it is doing */
    function apCard(mac) {
        var a = S.apOf[mac];
        if (!a || !AP) {
            return '';
        }
        var head = '<section class="usn-p-card usn-ap-card"><h4><i class="fa fa-wifi" aria-hidden="true"></i> ' + esc(t('ap', 'Access point')) + '</h4>';
        if (!a.ok) {
            return head + '<p class="usn-ap-err">' + esc(a.error) + '</p><button type="button" class="btn btn-default btn-sm" data-usn-act="aps">' + esc(t('aps', 'Access points')) + '</button></section>';
        }
        var memPct = a.mem && a.mem[0] ? Math.round(100 * (1 - a.mem[1] / a.mem[0])) + '%' : '';
        return head + '<ul class="usn-ap-nets">' + (a.radios || []).map(function (r) {
            return '<li><b>' + esc(r.ssid) + '</b> ' + esc([AP.band(r.band), r.channel ? t('channel', 'channel') + ' ' + r.channel : '',
                r.busy === null || r.busy === undefined ? '' : r.busy + '% ' + t('busy', 'busy')].filter(Boolean).join(' · ')) + '<span class="usn-ap-n">' + esc(r.clients) + '</span></li>';
        }).join('') + '</ul>' + infoRows([
            [t('model', 'Model'), esc(a.model) || '&mdash;'],
            [t('firmware', 'Firmware'), esc(a.os) + (a.uniwrt ? '<br>UniWRT ' + esc(a.uniwrt) : '')],
            [t('upFor', 'Running for'), esc(AP.dur(a.uptime))],
            [t('loadMem', 'Load · memory'), esc([a.load, memPct].filter(function (x) { return x !== ''; }).join(' · '))]
        ]) + '<p><a class="btn btn-default btn-sm" href="/ui/unisense/wifi#points">' + esc(t('apWifi', a.manage ? 'Wi-Fi settings' : 'Wi-Fi page')) + '</a></p></section>';
    }

    function panelOverview(d) {
        var mac = d.mac;
        var net = S.interfaces.filter(function (i) { return i.id === d.ifid; })[0];
        var up = parentOf(mac);
        var lt = linkType(mac, up && S.devices[up] ? up : '');
        var nets = netsBehind(d);
        var through = [t('throughThis', 'Through this'), (S.kids[mac] || []).length ? String(countUnder(mac)) + ' ' + esc(t('devices', 'devices').toLowerCase()) : '&mdash;'];
        var netRow = [t('network', 'Network'), (esc(net ? net.name : d.ifname) || '&mdash;') + (net && net.vlan ? ' <small>VLAN ' + esc(net.vlan) + '</small>' : '')];
        if (d.made) {
            return wayHtml(d) + infoRows([netRow, through]) + forgetCard(d);
        }
        return '<div class="usn-p-chips"><span class="usn-chip usn-chip-' + (d.online ? 'ok' : 'neutral') + '">' +
            esc(d.online ? t('online', 'Online') : t('offline', 'Offline')) + '</span>' +
            (S.blocked[mac] ? '<span class="usn-chip usn-chip-crit"><i class="fa fa-lock"></i> ' + esc(t('blocked', 'Blocked')) + '</span>' : '') +
            '<span class="usn-chip usn-chip-neutral usn-chip-link is-' + lt + '">' + esc(t('link_' + lt, LINK_NAMES[lt])) + '</span></div>' +
            '<div class="usn-p-rate" data-usn-panel-rate></div><div data-usn="story">' + storyHtml(mac) + '</div>' + apCard(mac) + wayHtml(d) +
            infoRows(wifiRows(mac).concat(nets && nets.length ? [[t('behindIt', 'Networks behind it'), nets.map(esc).join('<br>')]] : [], [
                [t('ip', 'IP address'), d.ips.length ? d.ips.map(esc).join('<br>') : '&mdash;'],
                [t('mac', 'MAC address'), '<code>' + esc(mac) + '</code>'],
                [t('vendor', 'Vendor'), esc(d.vendor) || '&mdash;'],
                [t('data24', 'Data, 24 h'), S.usage ? '↓ ' + esc(fmtBytesLong(((S.usage[mac] || {}).day || [0])[0])) + ' · ↑ ' +
                    esc(fmtBytesLong(((S.usage[mac] || {}).day || [0, 0])[1])) : '&mdash;'],
                [t('dataAll', 'Data, all time'), S.usage ? '↓ ' + esc(fmtBytesLong(((S.usage[mac] || {}).all || [0])[0])) + ' · ↑ ' +
                    esc(fmtBytesLong(((S.usage[mac] || {}).all || [0, 0])[1])) +
                    ((S.usage[mac] || {}).first ? ' <small>' + esc(t('since', 'since') + ' ' + new Date(S.usage[mac].first * 1000).toLocaleDateString()) + '</small>' : '') : '&mdash;'],
                [t('dns24', 'DNS lookups, 24 h'), dnsHtml(d)],
                [t('hostname', 'Hostname'), esc(d.hostname) || '&mdash;'],
                netRow, through
            ])) + twinsRow(d) + watchCard(d) + forgetCard(d);
    }

    /* ------------------------------------------------ a device's last 24 hours
     * Read from what is kept anyway (data by the hour, the Wi-Fi history, alerts), once when its
     * panel opens and again when that is five minutes old. */
    function loadStory(mac) {
        var s = S.stories[mac];
        if (!window.UniSenseChart || s && (!s.at || Date.now() - s.at < 300000)) {
            return;
        }
        S.stories[mac] = { at: 0, d: s ? s.d : null };
        fetchJson('/api/unisense/networkmap/story/' + encodeURIComponent(mac), 30000).then(function (d) {
            S.stories[mac] = { at: Date.now(), d: d && d.ok && Array.isArray(d.data) && Array.isArray(d.signal) && Array.isArray(d.events) ? d : null };
            var el = S.selected === mac && root.querySelector('[data-usn="story"]');
            if (el) {
                setHtml(el, storyHtml(mac));
            }
        });
    }

    function storyEvent(e) {
        /* OPNsense writes & < > as &amp; &lt; &gt; in every answer; an access point's or a network's name can have them */
        var text = function (v) { return String(v || '').replace(/&(amp|lt|gt);/g, function (m, x) { return { amp: '&', lt: '<', gt: '>' }[x]; }); };
        var band = /^(2\.4|5|6|60)$/.test(e.band) ? e.band + ' GHz' : '';
        return e.kind === 'joined' ? ['fa-wifi', 'joined ' + (text(e.from) || 'the Wi-Fi') + (band ? ', ' + band : '')] :
            e.kind === 'moved' ? ['fa-person-walking', 'moved to ' + (text(e.ap) || 'another access point')] :
                e.kind === 'band' ? ['fa-arrows-up-down', 'changed to ' + (band || 'another band')] :
                    e.kind === 'left' ? ['fa-right-from-bracket', 'left the Wi-Fi'] :
                        e.kind === 'gone' ? ['fa-circle-xmark', e.end ? 'offline for ' + agoSpan(e.end - e.t) : 'offline since then'] :
                            e.kind === 'new' ? ['fa-star', 'seen here for the first time'] : e.kind === 'alert' ? ['fa-shield-halved', 'an alert in Shield'] : null;
    }

    function agoSpan(s) {
        var m = Math.max(1, Math.round(s / 60));
        return m < 60 ? m + ' min' : Math.floor(m / 60) + ' h' + (m % 60 ? ' ' + m % 60 + ' min' : '');
    }

    function storyHtml(mac) {
        var s = S.stories[mac], d = s && s.d, C = window.UniSenseChart;
        if (!d || !C) {
            return '';
        }
        var clock = function (x) { return new Date(x * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }); };
        var used = d.data.some(function (x) { return x[1] + x[2] > 0; });
        var ev = d.events.map(function (e) { var x = storyEvent(e); return x && [e.t].concat(x); }).filter(Boolean);
        var sig = d.signal.filter(Boolean);
        if (!used && !ev.length && !sig.length) {
            return '';
        }
        var html = '<section class="usn-p-card usn-story"><h4><i class="fa fa-clock-rotate-left"></i> ' + esc(t('last24', 'Last 24 hours')) + '</h4>';
        if (used) {
            var last = d.data.length - 1;
            html += C.lines({
                id: 'story', label: t('dataByHour', 'Internet data by the hour'), sofar: true,
                series: [{ cls: 'is-1', vals: d.data.map(function (x) { return x[1]; }), area: true }, { cls: 'is-2', vals: d.data.map(function (x) { return x[2]; }) }],
                ticks: [0, 8, 16, last].map(function (i) { return [i, i === last ? 'now' : clock(d.data[i][0])]; }),
                tip: function (i) {
                    return '<b>' + esc(clock(d.data[i][0])) + '</b>' + C.row('is-1', '↓ ' + fmtBytesLong(d.data[i][1]), '') + C.row('is-2', '↑ ' + fmtBytesLong(d.data[i][2]), '');
                }
            });
        }
        if (sig.length) {
            var low = Math.min.apply(null, sig.map(function (x) { return x[1]; })), avg = Math.round(sig.reduce(function (a, x) { return a + x[0]; }, 0) / sig.length);
            html += '<p class="usn-story-sig"><b>' + esc(t('signal', 'Signal')) + ' ' + avg + ' dBm</b> ' + esc((AP ? AP.word(avg, t) + ', ' : '') + 'weakest ' + low + ' dBm') +
                (sig.filter(function (x) { return x[0] < -75; }).length > 1 ? '. ' + esc(t('signalWeak', 'For more than an hour it was too far from the access point for calls and games.')) : '') + '</p>';
        }
        if (ev.length) {
            html += '<ul>' + ev.slice(0, 6).map(function (e) {
                return '<li><i class="fa ' + e[1] + '" aria-hidden="true"></i><span>' + esc(e[2]) + '</span><time>' + esc(clock(e[0])) + '</time></li>';
            }).join('') + '</ul>' + (ev.length > 6 ? '<p class="usn-hint">' + esc('and ' + (ev.length - 6) + ' more') + '</p>' : '');
        }
        return html + '</section>';
    }

    /* ------------------------------------------------ keep watch: tell me when it goes offline */
    function takeWatched(r) {
        if (!r || !Array.isArray(r.watched)) {
            return;
        }
        var w = {};
        r.watched.forEach(function (m) { w[normMac(m)] = true; });
        /* a switch still being saved wins over what the server knew a moment ago */
        Object.keys(S.watching).forEach(function (m) { w[m] = S.watching[m]; });
        S.watched = w;
        S.tells = r.tells === undefined ? S.tells : !!r.tells;
    }

    function watchCard(d) {
        var mac = d.mac, on = S.watched && !!S.watched[mac];
        if (!S.watched || !window.UniSenseAlerts || (S.aps || []).some(function (a) { return normMac(a.mac) === mac; })) {
            return '';                          // an access point is watched already (Lobby: Wi-Fi)
        }
        return '<section class="usn-p-card" data-usn="watch"><h4><i class="fa fa-binoculars"></i> ' + esc(t('watch', 'Keep watch')) + '</h4>' +
            '<label class="usn-watch"><input type="checkbox" data-usn-watch="' + esc(mac) + '"' + (on ? ' checked' : '') + (mac in S.watching ? ' disabled' : '') + '> <span>' +
            esc(t('watchTell', 'Tell me when it goes offline')) + '</span></label><p class="usn-hint">' +
            esc(on && S.blocked[mac] ? t('watchBlocked', 'It is blocked, so UniSense can\'t tell whether it is there.') :
                on ? t('watchHow', 'Looked at every minute. After three minutes away you hear about it, and when it is back.') : t('watchFor', 'For things that should always be there, like a camera or a printer.')) +
            '</p>' + (on && S.tells === false ? '<button type="button" class="btn btn-default btn-sm" data-usn-act="phone"><i class="fa fa-mobile-screen"></i> ' + esc(t('phoneAlerts', 'Set up phone alerts')) + '</button>' : '') + '</section>';
    }

    function toggleWatch(mac, on) {
        S.watching[mac] = on;
        S.watched[mac] = on;
        renderAll();
        renderPanel(true);
        postJson('/api/unisense/profiles/watch', { mac: mac, on: on ? '1' : '0' }).then(function (res) {
            delete S.watching[mac];
            if (res && res.result === 'saved') {
                takeWatched(res.settings);
            } else {
                S.watched[mac] = !on;
                toast((res && (res.error || res.errorMessage)) || t('saveError', 'Could not save. Try again.'), 'error');
            }
            renderAll();
            renderPanel(true);
        });
    }

    /* ------------------------------------------------ the same name on two devices
     * A computer with Ethernet and Wi-Fi gives the same hostname on both, so it shows as two
     * devices. Only a hint: blocks, profiles and the layout stay per MAC. Generic names
     * ("iPhone", "android", "*") prove nothing and never match.
     */
    var GENERIC_HOSTS = /^(|\*|localhost|unknown|none|android|android-[0-9a-f]+|iphone|ipad|ipod|macbook|macbook-air|macbook-pro|imac|galaxy|phone|tablet|laptop|desktop|pc|computer|host|client|device|raspberrypi|ubuntu|debian|espressif|esp[-_]?[0-9a-f]*|wlan0|eth0|dhcp|amazon|echo|chromecast|google-home|tv|smarttv)$/;

    function nameKey(name) {
        var h = String(name || '').trim().toLowerCase().replace(/\.$/, '').split('.')[0];
        return GENERIC_HOSTS.test(h) || !/[a-z]/.test(h) ? '' : h;
    }

    /* a MAC the device made up for one network (phones' "private Wi-Fi address"): second hex digit 2, 6, A or E */
    function privateMac(mac) {
        return /^.[26ae]/i.test(String(mac || ''));
    }

    var nameIdx = { of: null, by: {} };     /* name -> MACs, built once per set of devices */

    function sameName(d, devices) {
        var k = nameKey(d && d.hostname);
        if (!k) {
            return [];
        }
        devices = devices || S.devices;
        if (nameIdx.of !== devices) {
            nameIdx = { of: devices, by: {} };
            Object.keys(devices).forEach(function (m) {
                var x = nameKey(devices[m].hostname);
                if (x) {
                    (nameIdx.by[x] = nameIdx.by[x] || []).push(m);
                }
            });
        }
        return (nameIdx.by[k] || []).filter(function (m) {
            var o = devices[m];
            /* two phones of one model share a name: two private addresses online at once are two devices */
            return m !== d.mac && o && !(d.online && o.online && privateMac(d.mac) && privateMac(m));
        }).map(function (m) { return devices[m]; });
    }

    function twinsRow(d) {
        var tw = sameName(d);
        if (!tw.length) {
            return '';
        }
        var links = tw.map(function (o) {
            var how = [o.online ? t('online', 'Online').toLowerCase() : t('offline', 'Offline').toLowerCase(), o.ips[0] || ''].filter(Boolean).join(', ');
            return '<a href="#" data-usn-goto="' + esc(o.mac) + '">' + esc(label(o)) + '</a> <small>(' + esc(how) + ')</small>';
        }).join(', ');
        var why = privateMac(d.mac) || tw.some(function (o) { return privateMac(o.mac); }) ?
            t('twinPrivate', 'probably the same device on a private Wi-Fi address (phones make up a new one per network)') :
            t('twinAdapter', 'probably the same computer\'s other network adapter (Wi-Fi and Ethernet)');
        return '<p class="usn-twins" data-usn="twins"><i class="fa fa-clone" aria-hidden="true"></i> ' +
            esc(t('twinSame', 'Same name as')) + ' ' + links + ': ' + esc(why) + '.</p>';
    }

    /* "Forget this device": for an offline device the user knows is gone (a visitor's phone) */
    function forgetCard(d) {
        if (d.online && !d.made) {
            return '';
        }
        var mac = d.mac;
        var l = S.labels[mac];
        var named = !!(l && (l.name || (l.icon && l.icon !== 'auto')));
        var html = '<section class="usn-p-card usn-forget" data-usn="forget"><h4><i class="fa fa-eraser"></i> ' +
            esc(d.made ? t('madeRemove', 'Remove this switch') : t('forgetTitle', 'Forget this device')) + '</h4>';
        if (S.blocked[mac]) {
            return html + '<p class="usn-hint">' + esc(t('forgetBlocked', 'It is blocked, so it stays on the map. Allow it first if it is gone for good.')) + '</p></section>';
        }
        if (S.watched && S.watched[mac]) {
            return html + '<p class="usn-hint">' + esc(t('forgetWatched', 'You keep watch on it. Switch that off first if it is gone for good.')) + '</p></section>';
        }
        if (S.forgetAsk === mac) {
            return html + '<p>' + esc(t('forgetAsk', 'Remove') + ' ' + label(d) + ' ' + t('forgetAsk2', 'from the map?') + ' ' +
                (d.made ? t('madeRemoveText', 'What connects through it then connects where the switch did.') : (named ? t('forgetNamed', 'Its name and icon go too.') + ' ' : '') +
                t('forgetBack', 'If it ever connects again, it comes back as a new device.'))) + '</p>' +
                '<div class="usn-p-actions"><button type="button" class="btn btn-default" data-usn-act="forget-no">' + esc(t('cancel', 'Cancel')) + '</button>' +
                '<button type="button" class="btn btn-danger" data-usn-act="forget-yes"><i class="fa fa-eraser"></i> ' + esc(t('forget', 'Forget')) + '</button></div>' +
                '<div class="usn-dialog-msg" role="alert">' + esc(S.forgetMsg || '') + '</div></section>';
        }
        return html + '<p>' + esc(t('forgetText', 'Gone for good, like a guest\'s phone? Remove it from the map. Everything else stays as it is, and it comes back if it connects again.')) + '</p>' +
            '<button type="button" class="btn btn-default btn-sm" data-usn-act="forget"><i class="fa fa-eraser"></i> ' + esc(t('forgetTitle', 'Forget this device')) + '</button>' +
            '<div class="usn-dialog-msg" role="alert">' + esc(S.forgetMsg || '') + '</div></section>';
    }

    var FORGET_REASONS = {
        blocked: 'It is blocked, so it stays on the map. Allow it first.',
        watched: 'You keep watch on it. Switch that off first.',
        quarantine: 'It is quarantined after a new-device alert. Release or block it in Shield first.',
        profile: 'It is in a profile. Take it out of the profile in Shield first.'
    };

    function forgetDevice(mac) {
        var d = S.devices[mac];
        if (!d || d.online || mac in S.forgetting) {
            return;
        }
        var name = label(d);
        var when = Math.floor(Date.now() / 1000);
        S.forgetMsg = '';
        S.forgetting[mac] = when;
        postJson('/api/unisense/networkmap/forget', { mac: mac }).then(function (res) {
            delete S.forgetting[mac];
            if (!res || res.result !== 'saved') {
                S.forgetMsg = res && res.reason ? t('forgetWhy_' + res.reason, FORGET_REASONS[res.reason] || '') :
                    (res && (res.error || res.errorMessage)) || t('saveError', 'Could not save. Try again.');
                S.forgetAsk = '';
                renderPanel(true);
                return;
            }
            S.forgotten[mac] = when;
            delete S.labels[mac];
            delete S.devices[mac];
            S.forgetAsk = '';
            S.undo = { mac: mac, label: res.label || null, pin: res.pin || null };
            delete S.pins[mac];
            if (S.selected === mac) {
                closePanel();
            }
            renderAll();
            toast(name + ' ' + t('isForgotten', 'is forgotten. It comes back if it connects again.'), 'forgot', mac);
        });
    }

    /* Undo: the device and its name are back as they were */
    function unforgetDevice(mac, labelData, pin) {
        S.unforgetting[mac] = true;
        delete S.forgotten[mac];
        if (pin) {
            S.pins[mac] = pin;
        }
        postJson('/api/unisense/networkmap/unforget', { mac: mac, label: labelData || null, pin: pin || null }).then(function (res) {
            delete S.unforgetting[mac];
            if (!res || res.result !== 'saved') {
                toast((res && (res.error || res.errorMessage)) || t('saveError', 'Could not save. Try again.'), 'error');
            }
            refresh(false);
        });
    }

    /* a forgotten device connected again: it is shown as it is now, and leaves the list (once) */
    function cameBack(mac) {
        if (mac in S.unforgetting) {
            return;
        }
        S.unforgetting[mac] = true;
        delete S.forgotten[mac];
        postJson('/api/unisense/networkmap/unforget', { mac: mac }).then(function () {
            delete S.unforgetting[mac];
        });
    }

    /*
     * DNS lookups per device (Privacy's statistics). Never holds up the map: asked on its own,
     * at most once a minute (the firewall counts every 5 minutes), whatever the answer was
     * (no Privacy privilege, AdGuard Home away); the open panel is redrawn when it lands.
     */
    function loadDns() {
        if (Date.now() - (S.dnsAt || 0) < 60000) {
            return;
        }
        S.dnsAt = Date.now();
        fetchJson('/api/unisense/privacy/clients', 30000).then(function (r) {
            if (r && r.ok && r.clients) {
                S.dns = r;
                if (S.selected) {
                    renderPanel();
                }
            }
        });
    }

    /* DNS lookups of the device (by MAC: all its addresses, IPv6 too), with the share blocked */
    function dnsHtml(d) {
        if (!S.dns) {
            return '&mdash;';
        }
        var tot = 0;
        var blk = 0;
        var seen = false;
        var m = S.dns.macs && S.dns.macs[d.mac];
        if (m) {
            seen = true;
            tot = m.total || 0;
            blk = m.blocked || 0;
        }
        (m ? [] : d.ips).forEach(function (ip) {
            var c = S.dns.clients[ip];
            if (c) {
                seen = true;
                tot += c.total || 0;
                blk += c.blocked || 0;
            }
        });
        var link = d.ips.length ? ' <a class="usn-p-dnslink" href="/ui/unisense/shield#privacy&dev=' + encodeURIComponent(d.ips[0]) + '">' +
            esc(t('dnsLog', 'Query log')) + ' <i class="fa fa-arrow-right"></i></a>' : '';
        if (!seen) {
            return esc(S.dns.top_only ? t('dnsNotTop', 'not among the busiest') : t('dnsNone', 'none')) + link;
        }
        var nf = function (n) { return Number(n).toLocaleString(); };
        return esc(nf(tot)) + (S.dns.top_only ? '' : ' <small class="usn-p-dnsblk' + (blk ? ' is-blocked' : '') + '">· ' + esc(nf(blk)) + ' ' +
            esc(t('dnsBlocked', 'blocked')) + (tot ? ' (' + Math.round(100 * blk / tot) + '%)' : '') + '</small>') + link;
    }

    /* how it connects, hop by hop down to the firewall, and how each step is known */
    var KNOWN = { sure: 'confirmed', hand: 'set by you', old: 'last known', guess: 'not known' };

    function hopOf(m, p) {
        if (p) {
            var w = wifiLink(m), auto = autoParent(m) === p && handParent(m) === '', ok = S.apOf[p] && S.apOf[p].ok && S.devices[m].online;
            if (!auto) {
                return [t('link_' + linkType(m, p), LINK_NAMES[linkType(m, p)]), 'hand'];
            }
            if (!w) {
                return [t('link_cable', 'Cable'), ok ? 'sure' : 'old'];
            }
            return [[t('link_wifi', 'Wi-Fi'), w.ssid, AP ? AP.band(w.band) : '', w.now && w.down ? w.down + ' Mb/s' : ''].filter(Boolean).join(' · '), w.now && ok ? 'sure' : 'old'];
        }
        var po = portOf(m);
        return po ? [po.p.label + ' · ' + po.p.name + (po.p.up && po.p.speed ? ' · ' + speedText(po.p.speed) : ''), po.how === 'set' ? 'hand' : 'sure'] :
            [t('link_net', LINK_NAMES.net), 'guess'];
    }

    function wayHtml(d) {
        var html = '', m = d.mac, seen = {};
        while (m && !seen[m]) {
            seen[m] = true;
            var p = parentOf(m), x;
            p = p && S.devices[p] && !seen[p] ? p : '';
            x = hopOf(m, p);
            html += '<li><i class="fa ' + ICONS[iconKey(S.devices[m])] + '" aria-hidden="true"></i>' + (m === d.mac ? '<b>' + esc(label(d)) + '</b>' :
                '<a href="#" data-usn-goto="' + esc(m) + '">' + esc(label(S.devices[m])) + '</a>') +
                '<span class="usn-way-hop is-' + x[1] + '">' + esc(x[0]) + ' <small>' + esc(t('known_' + x[1], KNOWN[x[1]])) + '</small></span></li>';
            m = p;
        }
        return '<section class="usn-p-card"><h4><i class="fa fa-route"></i> ' + esc(t('way', 'How it connects')) + '</h4><ol class="usn-way">' + html +
            '<li><i class="fa fa-shield-halved" aria-hidden="true"></i><b>' + esc(t('firewall', 'Firewall')) + '</b></li></ol></section>';
    }

    function countUnder(mac) {
        return (S.kids[mac] || []).reduce(function (n, m) { return n + (S.devices[m].made ? 0 : 1) + countUnder(m); }, 0);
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
        var auto = up && S.devices[up] ? (autoParent(mac) === up ? 'wifi' : autoLink(up)) : isOwnCable(mac) ? 'cable' : 'net';
        var seg = [['', t('linkAuto', 'Auto') + ' (' + t('link_' + auto, LINK_NAMES[auto]) + ')'], ['cable', t('link_cable', 'Cable')], ['wifi', t('link_wifi', 'Wi-Fi')]]
            .map(function (o) {
                return '<label class="usn-seg-opt"><input type="radio" name="usn-link" value="' + o[0] + '"' + (link === o[0] ? ' checked' : '') + '><span>' + esc(o[1]) + '</span></label>';
            }).join('');
        return '<div class="usn-p-form">' +
            '<div class="form-group"><label for="usn-name">' + esc(t('name', 'Name')) + '</label>' +
            '<input id="usn-name" type="text" class="form-control" maxlength="64" autocomplete="off" value="' + esc(l && l.name ? l.name : '') +
            '" placeholder="' + esc(d.hostname || d.vendor || d.ips[0] || d.mac) + '"></div>' +
            '<div class="form-group"><label>' + esc(t('icon', 'Icon')) + '</label><div class="usn-icon-grid">' + icons + '</div></div>' +
            viaHtml(d, net) + portSelect(d) +
            '<div class="form-group"><label>' + esc(t('link', 'Connection')) + '</label><div class="usn-seg" role="radiogroup">' + seg + '</div>' +
            '<small class="usn-hint">' + esc(t('linkHint', 'How its wire is drawn. Under an access point it is Wi-Fi, under a switch a cable, otherwise "through the network".')) + '</small></div>' +
            '<div class="usn-dialog-msg" role="alert">' + esc(S.panelMsg || '') + '</div>' +
            '<div class="usn-p-actions">' +
            (l && (l.name || l.icon) && !d.made ? '<button type="button" class="btn btn-default" data-usn-act="reset">' + esc(t('reset', 'Reset name and icon')) + '</button>' : '') +
            '<button type="button" class="btn btn-primary" data-usn-act="save">' + esc(t('save', 'Save')) + '</button></div></div>';
    }

    /* which of the firewall's ports its cable is in (for what plugs straight into it) */
    function portSelect(d) {
        if (!S.ports.length) {
            return '';
        }
        var l = S.labels[d.mac];
        var set = l && l.port && portByName(l.port) ? l.port : '';
        var det = detectedPort(d);
        var wan = wanPort();
        return '<div class="form-group"><label for="usn-port">' + esc(t('port', 'Firewall port')) + '</label>' +
            '<select id="usn-port" class="form-control"><option value="">' + esc(t('portAuto', 'Auto') + ' (' +
                (det ? t('portDetected', 'detected') + ': ' + det.p.label : t('portNotDetected', 'not detected')) + ')') + '</option>' +
            S.ports.map(function (p) {
                return '<option value="' + esc(p.name) + '"' + (set === p.name ? ' selected' : '') + '>' +
                    esc(p.label + ' · ' + p.name + (p === wan ? ' · WAN' : '') + ' · ' + (p.up ? t('portUp', 'connected') : t('portDown', 'no cable'))) + '</option>';
            }).join('') + '</select>' +
            '<small class="usn-hint">' + esc(t('portHint', 'Where its cable goes into the firewall, when it plugs straight in (not through an access point or switch). Moved it? Pick the new port, or click its cable on the map.')) + '</small></div>';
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
        html += '</section>';
        if (S.canBlock && window.UniSenseLimits && !(S.aps || []).some(function (a) { return normMac(a.mac) === mac; })) {
            var lim = window.UniSenseLimits.of('device', mac);
            html += '<section class="usn-p-card"><h4><i class="fa fa-gauge"></i> ' + esc(t('limit', 'Speed limit')) + '</h4><p>' +
                esc(lim ? window.UniSenseLimits.text(lim) + (lim.off ? ' (' + t('limitOff', 'not in force') + ')' : '') : t('limitNone', 'None: it may use all of your Internet.')) + '</p>' +
                '<button type="button" class="btn btn-default" data-usn-act="limit">' + esc(lim ? t('change', 'Change') : t('limitSet', 'Set a limit')) + '</button></section>';
        }
        html += '<section class="usn-p-card"><h4><i class="fa fa-user-group"></i> ' + esc(t('profiles', 'Profiles')) + '</h4>';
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
        if (d.made && S.panelTab !== 'settings') {
            S.panelTab = 'overview';
        }
        var k = iconKey(d);
        var up = parentOf(d.mac);
        var lt = linkType(d.mac, up && S.devices[up] ? up : '');
        var tabs = [['overview', 'fa-eye', t('overview', 'Overview')], ['settings', 'fa-gear', t('settings', 'Settings')],
            ['rules', 'fa-shield-halved', t('rules', 'Rules')], ['manage', 'fa-sliders', t('manage', 'Manage')]].slice(0, d.made ? 2 : 4);
        var body = S.panelTab === 'settings' ? panelSettings(d) : S.panelTab === 'rules' ? panelRules(d) :
            S.panelTab === 'manage' ? panelManage(d) : panelOverview(d);
        var scroll = p.querySelector('.usn-p-body') ? p.querySelector('.usn-p-body').scrollTop : 0;
        p.innerHTML = '<header class="usn-p-head"><span class="usn-tile-icon"><i class="fa ' + ICONS[k] + '" aria-hidden="true"></i></span>' +
            '<span class="usn-p-title"><b id="usn-p-name">' + esc(label(d)) + '</b><small>' + esc(t('link_' + lt, LINK_NAMES[lt])) +
            (up && S.devices[up] ? ' · ' + esc(label(S.devices[up])) : '') + ' · ' + esc(d.ips[0] || (d.made ? t('madeBy', 'Added by you') : d.mac)) + '</small></span>' +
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
                } else if (act === 'aps') {
                    openAps();
                } else if (act === 'block') {
                    toggleBlock(S.selected);
                } else if (act === 'phone') {
                    window.UniSenseAlerts.phone(function () {
                        S.tells = true;
                        renderPanel(true);
                    });
                } else if (act === 'limit') {
                    var who = S.selected;
                    window.UniSenseLimits.open('device', who, label(S.devices[who] || { mac: who }), function () { renderPanel(true); });
                } else if (act === 'forget') {
                    S.forgetAsk = S.selected;
                    S.forgetMsg = '';
                    renderPanel(true);
                    var yes = p.querySelector('[data-usn-act="forget-yes"]');
                    if (yes) {
                        yes.focus({ preventScroll: true });
                    }
                } else if (act === 'forget-no') {
                    S.forgetAsk = '';
                    renderPanel(true);
                } else if (act === 'forget-yes') {
                    if (S.devices[S.selected] && S.devices[S.selected].made) {
                        removeMade(S.selected);
                    } else {
                        forgetDevice(S.selected);
                    }
                }
            }
        });
        p.addEventListener('change', function (e) {
            if (e.target.id === 'usn-via') {
                var nw = p.querySelector('#usn-via-new');
                nw.hidden = e.target.value !== 'new';
                if (!nw.hidden) {
                    nw.focus();
                }
            }
            if (e.target.hasAttribute && e.target.hasAttribute('data-usn-watch')) {
                toggleWatch(e.target.getAttribute('data-usn-watch'), e.target.checked);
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
        var any = Object.keys(S.devices).filter(function (m) {
            return m !== mac && linkable(d, S.devices[m]);
        });
        var far = function (m) { return S.devices[m].ifid === d.ifid ? 0 : 1; };       // this network's first
        var netName = function (o) {
            var n = far(o.mac) ? netOf(o) : null;
            return n || far(o.mac) ? ' · ' + esc(n ? n.name : o.ifname || t('upstream', 'Other')) : '';
        };
        var infra = function (m) {
            return ['ap', 'switch', 'router'].indexOf(iconKey(S.devices[m])) !== -1 ? 0 : 1;
        };
        var byName = function (a, b) {
            return infra(a) - infra(b) || far(a) - far(b) || label(S.devices[a]).localeCompare(label(S.devices[b]));
        };
        var own = autoParent(mac);
        /* an access point of another network that you picked yourself: drawn there, so it says so */
        var cur = handParent(mac) || (own && S.devices[own] && far(own) && S.labels[mac] && S.labels[mac].parent ? own : '');
        var opts = '<option value="">' + esc(own && S.devices[own] ? t('viaAuto', 'Automatic') + ' (' + label(S.devices[own]) + ')' :
            t('viaNetwork', 'Directly to') + ' ' + (net ? net.name : t('network', 'the network'))) + '</option>' +
            any.filter(function (m) { return !below[m]; }).sort(byName).map(function (m) {
                var o = S.devices[m];
                return '<option value="' + esc(m) + '"' + (m === cur ? ' selected' : '') + '>' + esc(label(o)) +
                    (o.ips[0] ? ' · ' + esc(o.ips[0]) : '') + netName(o) + '</option>';
            }).join('');
        var kids = any.filter(function (m) { return !above[m]; }).sort(function (a, b) {
            var ka = parentOf(a) === mac ? 0 : 1, kb = parentOf(b) === mac ? 0 : 1;
            return ka - kb || far(a) - far(b) || label(S.devices[a]).localeCompare(label(S.devices[b]));
        });
        var nKids = kids.filter(function (m) { return parentOf(m) === mac; }).length;
        var open = nKids || infra(mac) === 0;
        if (net && !net.uplink) {
            opts += '<option value="new">' + esc(t('viaNew', 'A switch that is not on the map: add it')) + '</option>';
        }
        return '<div class="form-group usn-via"><label for="usn-via">' + esc(t('via', 'Connected via')) + '</label>' +
            '<select id="usn-via" class="form-control">' + opts + '</select>' +
            '<input id="usn-via-new" type="text" class="form-control" maxlength="64" autocomplete="off" hidden placeholder="' + esc(t('madeName', 'Name of the switch, like "Office switch"')) +
            '" aria-label="' + esc(t('madeName', 'Name of the switch')) + '">' +
            '<small class="usn-hint">' + esc(own ? t('viaApHint', 'Its access point says it is connected there. Pick something else only if that is wrong.') : t('viaHint', 'An access point or switch it connects through. The firewall cannot see this, so it is up to you; its wire on the map starts there.')) + '</small></div>' +
            (kids.length ? '<details class="usn-through"' + (open ? ' open' : '') + '><summary>' +
                esc(t('through', 'Devices connected through this')) + ' <span class="usn-chip">' + nKids + '</span></summary>' +
                (kids.length > 6 ? '<input type="search" class="form-control input-sm usn-through-find" placeholder="' + esc(t('find', 'Find a device')) + '">' : '') +
                '<div class="usn-through-list">' + kids.map(function (m) {
                    var o = S.devices[m];
                    var p = parentOf(m);
                    var elsewhere = p && p !== mac && S.devices[p] ? ' · ' + esc(t('now', 'now via')) + ' ' + esc(label(S.devices[p])) : '';
                    var auto = autoParent(m) && handParent(m) === '';      // its access point tells: nothing to set here
                    return '<label class="usn-through-opt' + (auto ? ' is-auto' : '') + '"><input type="checkbox" value="' + esc(m) + '"' + (p === mac ? ' checked' : '') + (auto ? ' disabled' : '') + '>' +
                        '<i class="fa ' + ICONS[iconKey(o)] + '" aria-hidden="true"></i><span><b>' + esc(label(o)) + '</b><small>' +
                        esc(o.ips[0] || m) + netName(o) + elsewhere + (auto && p === mac ? ' · ' + esc(t('byWifi', 'on its Wi-Fi')) : '') + '</small></span></label>';
                }).join('') + '</div></details>' : '');
    }

    /* save one device's label: what is not given stays as it was; nothing left: removed */
    function putLabel(mac, patch) {
        var l = S.labels[mac];
        var next = { name: l ? l.name : '', icon: l ? l.icon : '', parent: l ? (l.parent || '') : '', link: l ? (l.link || '') : '',
            port: l ? (l.port || '') : '', color: l ? (l.color || '') : '', made: l ? (l.made || '') : '' };
        Object.keys(patch).forEach(function (k) {
            next[k] = patch[k];
        });
        var req;
        var empty = !next.name && !next.icon && !next.parent && !next.link && !next.port && !next.color && !next.made;
        if (empty) {
            req = l ? postJson('/api/unisense/networkmap/del_device/' + encodeURIComponent(l.uuid), {}) :
                Promise.resolve({ result: 'deleted' });
        } else {
            var body = { device: { mac: mac, name: next.name, icon: next.icon, parent: next.parent, link: next.link, port: next.port, color: next.color, made: next.made } };
            req = l ? postJson('/api/unisense/networkmap/set_device/' + encodeURIComponent(l.uuid), body) :
                postJson('/api/unisense/networkmap/add_device', body);
        }
        return req.then(function (res) {
            if (res && (res.result === 'saved' || res.result === 'deleted')) {
                if (S.pins[mac] && ((l && l.parent) || '') !== (next.parent || '')) {
                    /* it connects through something else now: where it was moved to meant the old one */
                    delete S.pins[mac];
                    S.pinsDirty = true;
                    if (!S.arrange) {
                        saveLayout();
                    }
                }
                if (empty) {
                    delete S.labels[mac];
                } else {
                    S.labels[mac] = { uuid: res.uuid || (l && l.uuid) || '', name: next.name, icon: next.icon, parent: next.parent, link: next.link,
                        port: next.port, color: next.color, made: next.made };
                }
                placeMade();
            }
            return res;
        });
    }

    /* a switch added by hand goes: what was behind it connects where it did */
    function removeMade(mac) {
        var l = S.labels[mac] || {};
        var todo = Object.keys(S.labels).filter(function (m) { return S.labels[m].parent === mac; }).map(function (m) {
            return [m, { parent: l.parent || '', port: l.parent ? '' : l.port || '' }];
        });
        todo.push([mac, { name: '', icon: '', parent: '', link: '', port: '', color: '', made: '' }]);
        S.forgetAsk = '';
        todo.reduce(function (chain, x) {
            return chain.then(function (ok) {
                return ok && putLabel(x[0], x[1]).then(function (r) { return !!r && (r.result === 'saved' || r.result === 'deleted'); });
            });
        }, Promise.resolve(true)).then(function (ok) {
            if (ok) {
                closePanel();
            } else {
                S.forgetAsk = mac;
                S.forgetMsg = t('saveError', 'Could not save the device label.');
                renderPanel(true);
            }
            renderAll();
        });
    }

    /* an address for it that no device has: marked as made up (02:...), and free here */
    function madeMac() {
        for (;;) {
            var m = '02:55:4e' + [0, 0, 0].map(function () { return ':' + ('0' + Math.floor(Math.random() * 256).toString(16)).slice(-2); }).join('');
            if (!S.devices[m] && !S.labels[m]) {
                return m;
            }
        }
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
            var added = via && via.value === 'new' ? { name: String(p.querySelector('#usn-via-new').value || '').trim(), icon: 'switch', made: d.ifid, parent: handParent(mac) } : null;
            if (added && (!added.name || /[<>\x00-\x1f\x7f]/.test(added.name))) {
                msg(added.name ? t('nameError', 'Use up to 64 characters (no < or >).') : t('madeNoName', 'Give the switch a name.'));
                return;
            }
            var lk = p.querySelector('input[name="usn-link"]:checked');
            own.link = lk ? lk.value : '';
            var pt = p.querySelector('#usn-port');
            if (pt) {
                own.port = own.parent ? '' : pt.value;   // a port only for what plugs into the firewall
            }
            if (added) {                                 // it goes into the cable: between this and what it was on
                own.parent = madeMac();
                added.port = added.parent ? '' : own.port || '';
                own.port = '';
                changes.push([own.parent, added]);
            }
            /* devices ticked (or unticked) under "connected through this" */
            p.querySelectorAll('.usn-through-list input[type="checkbox"]').forEach(function (cb) {
                var m = normMac(cb.value);
                if (!m || m === own.parent || cb.disabled) {
                    return;
                }
                var was = parentOf(m) === mac;
                if (cb.checked !== was) {
                    changes.push([m, { parent: cb.checked ? mac : '' }]);
                }
            });
        }
        changes.splice(!reset && added ? 1 : 0, 0, [mac, own]);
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
                                labels[m] = labelFrom(r);
                            }
                        });
                        S.labels = labels;
                        placeMade();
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
        var aps = loadAps();
        load(manual).catch(function () {
            S.failed = !S.loaded;
        }).then(function () {
            placeAps();
            aps.then(function (ok) {
                if (window.UniSensePorts) {
                    root.querySelector('[data-usn="ports"]').hidden = !S.ports.length;
                }
                root.querySelector('[data-usn="aps"]').hidden = !(AP && S.canAps);
                if (ok && S.aps.length) {
                    renderAll();
                }
                if (AP) {
                    AP.draw();
                }
            });
            refreshing = false;
            if (btn) {
                btn.classList.remove('fa-spin');
            }
            renderAll();
            if (S.loaded && S.goTo) {           // a link from the Wi-Fi page: networkmap#aa:bb:…
                var there = normMac(S.goTo);
                S.goTo = '';
                if (S.devices[there]) {
                    openDevice(there);
                }
            }
            if (S.live && !trafficTimer && !trafficBusy) {
                pollTraffic();
            }
            refreshTimer = setTimeout(function () { refresh(false); }, 30000);
        });
    }

    /* the colours of the lanes follow the theme's mode and accent */
    if (window.MutationObserver) {
        new MutationObserver(function () {
            flow.look = null;
            flow.dirty = true;
        }).observe(document.documentElement, { attributes: true, attributeFilter: ['data-us-theme', 'style', 'class'] });
    }
    window.addEventListener('unisense:fx', function () {
        if (S.loaded) {
            updateRates();
        }
    });

    document.addEventListener('visibilitychange', function () {
        if (!document.hidden) {
            refresh(false);
            if (S.live) {
                pollTraffic();
            }
        }
    });

    function start() {
        S.goTo = /^#([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(location.hash) ? location.hash.slice(1) : '';
        renderShell();
        refresh(false);   /* starts live traffic once the interfaces are known */
        inetStart();
        if (window.UniSenseLimits) {
            window.UniSenseLimits.load().then(function () { if (S.selected) { renderPanel(true); } });
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', start);
    } else {
        start();
    }

    /* exposed for tests */
    window.UniSenseNetworkMap = { guessIcon: guessIcon, inSubnet: inSubnet, state: S, fresh: FRESH, sameName: sameName, privateMac: privateMac,
        way: function (m) { return S.devices[m] ? wayHtml(S.devices[m]) : ''; },
        lanes: function () { return flow.raf ? flow.lanes.length : 0; } };
})();
