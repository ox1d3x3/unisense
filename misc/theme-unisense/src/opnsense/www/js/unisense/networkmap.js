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
        kids: {}            // mac -> [mac, ...] drawn under it (its subtree's traffic runs on its wire)
    };

    try {
        var pref = JSON.parse(window.localStorage.getItem('unisense.netmap') || '{}');
        if (typeof pref.showOffline === 'boolean') {
            S.showOffline = pref.showOffline;
        }
        if (typeof pref.live === 'boolean') {
            S.live = pref.live;
        }
    } catch (e) { /* storage unavailable */ }

    function savePrefs() {
        try {
            window.localStorage.setItem('unisense.netmap', JSON.stringify({ showOffline: S.showOffline, live: S.live }));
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
                        labels[mac] = { uuid: r.uuid, name: String(r.name || ''), icon: String(r.icon || ''), parent: normMac(r.parent) || '' };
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

    function gatewayChip(g) {
        var st = String(g.status_translated || g.status || '').toLowerCase();
        var raw = String(g.status || '').toLowerCase();
        var cls = 'ok';
        if (raw === 'down' || raw === 'force_down' || st.indexOf('offline') !== -1) {
            cls = 'crit';
        } else if (raw !== 'none' && raw !== 'online' && st !== 'online') {
            cls = 'warn';
        }
        return '<span class="usn-chip usn-chip-' + cls + '">' + esc(g.status_translated || g.status || '') + '</span>';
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
            '    <button type="button" class="btn btn-default btn-sm" data-usn="refresh" title="' + esc(t('refresh', 'Refresh')) + '" aria-label="' + esc(t('refresh', 'Refresh')) + '"><i class="fa fa-arrows-rotate"></i></button>' +
            '  </div>' +
            '</div>' +
            '<div class="usn-stats" data-usn="stats"></div>' +
            '<div class="usn-map" data-usn="map"></div>';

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
        root.querySelector('[data-usn="map"]').addEventListener('click', function (e) {
            var lock = e.target.closest ? e.target.closest('[data-usn-block]') : null;
            if (lock) {
                e.stopPropagation();
                toggleBlock(lock.getAttribute('data-usn-block'));
                return;
            }
            var hitTile = e.target.closest ? e.target.closest('[data-mac]') : null;
            if (hitTile) {
                openDevice(hitTile.getAttribute('data-mac'));
            }
        });
        root.querySelector('[data-usn="map"]').addEventListener('keydown', function (e) {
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

    /* draw the connectors from where the cards actually are */
    function layoutLinks() {
        var board = root.querySelector('[data-usn-board]');
        var layer = board && board.querySelector('.usn-links');
        if (!layer) {
            return;
        }
        var b = board.getBoundingClientRect();
        var box = function (el) {
            var r = el.getBoundingClientRect();
            return { l: r.left - b.left, t: r.top - b.top, r: r.right - b.left, b: r.bottom - b.top, w: r.width, h: r.height };
        };
        var links = [];
        var inet = board.querySelector('.usn-node-internet');
        var fw = board.querySelector('.usn-node-fw');
        if (inet && fw) {
            var i = box(inet), f = box(fw);
            /* narrow boards stack (CSS container query): networks under the core */
            var rowsEl = board.querySelector('.usn-rows');
            var stacked = rowsEl ? box(rowsEl).t >= Math.max(i.b, f.b) - 1 : true;
            if (f.t >= i.b - 1) {
                links.push(['wan', i.l + i.w / 2, i.b, f.l + f.w / 2, f.t]);
            } else {
                links.push(['wan', i.r, i.t + i.h / 2, f.l, f.t + f.h / 2]);
            }
            board.querySelectorAll('[data-usn-row]').forEach(function (row) {
                var key = row.getAttribute('data-usn-row');
                var card = box(row.querySelector('.usn-netcard'));
                if (!stacked) {
                    links.push([key, f.r, f.t + f.h / 2, card.l, card.t + card.h / 2, 'curve', '']);
                }
                /* one wire per device: from its network, or from what it is connected through */
                row.querySelectorAll('.usn-tile[data-mac]').forEach(function (el) {
                    var mac = el.getAttribute('data-mac');
                    var up = el.getAttribute('data-usn-up');
                    var srcEl = up ? row.querySelector('.usn-tile[data-mac="' + up + '"]') : null;
                    var a = srcEl ? box(srcEl) : card;
                    var c = box(el);
                    var cls = (S.blocked[mac] ? ' is-blocked' : '') + (S.devices[mac] && !S.devices[mac].online ? ' is-off' : '') +
                        (up ? ' is-via' : '');
                    if (c.l > a.r + 12) {            // side by side: a curve, like the networks
                        links.push(['dev:' + mac, a.r, a.t + a.h / 2, c.l, c.t + c.h / 2, 'curve', cls]);
                    } else {                          // stacked (narrow screens): down the left, then across
                        links.push(['dev:' + mac, a.l + 22, a.b, c.l, c.t + c.h / 2, 'elbow', cls]);
                    }
                });
            });
        }
        var sig = JSON.stringify(links.map(function (x) {
            return x.map(function (v) { return typeof v === 'number' ? Math.round(v) : v; });
        }));
        if (layer.__usnSig === sig) {
            return;
        }
        layer.__usnSig = sig;
        var pad = 9;
        layer.innerHTML = links.map(function (k) {
            var x1 = k[1], y1 = k[2], x2 = k[3], y2 = k[4];
            var left = Math.min(x1, x2) - pad, top = Math.min(y1, y2) - pad;
            var w = Math.max(1, Math.abs(x2 - x1)) + pad * 2, h = Math.max(1, Math.abs(y2 - y1)) + pad * 2;
            var ax = x1 - left, ay = y1 - top, bx = x2 - left, by = y2 - top;
            /* the centre line, sampled (curves) so the two lanes can run parallel to it */
            var pts = [];
            if (k[5] === 'elbow') {
                var rad = Math.min(10, Math.abs(by - ay) / 2, Math.abs(bx - ax) / 2);
                pts.push([ax, ay], [ax, by - rad]);
                for (var ci = 1; ci <= 6; ci++) {
                    var th = (Math.PI / 2) * (ci / 6);
                    pts.push([ax + rad - rad * Math.cos(th), by - rad + rad * Math.sin(th)]);
                }
                pts.push([bx, by]);
            } else if (k[5] === 'curve') {
                var c1x = ax + (bx - ax) * 0.55, c2x = bx - (bx - ax) * 0.55;
                for (var si = 0; si <= 40; si++) {
                    var u = si / 40, v = 1 - u;
                    pts.push([v * v * v * ax + 3 * v * v * u * c1x + 3 * v * u * u * c2x + u * u * u * bx,
                        v * v * v * ay + 3 * v * v * u * ay + 3 * v * u * u * by + u * u * u * by]);
                }
            } else {
                pts = [[ax, ay], [bx, by]];
            }
            var d = poly(pts, 0);
            return '<svg class="usn-link' + (k[6] || '') + '" data-usn-wire="' + esc(k[0]) + '" width="' + w.toFixed(1) + '" height="' + h.toFixed(1) +
                '" viewBox="0 0 ' + w.toFixed(1) + ' ' + h.toFixed(1) + '" style="left:' + left.toFixed(1) + 'px;top:' + top.toFixed(1) + 'px">' +
                '<path class="usn-link-track" d="' + d + '"/><path class="usn-link-base" d="' + d + '"/>' +
                '<path class="usn-link-flow usn-link-dl" d="' + poly(pts, LANE) + '"/>' +
                '<path class="usn-link-flow usn-link-ul" d="' + poly(pts, -LANE) + '"/></svg>';
        }).join('');
        updateRates();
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

    function tile(d, up) {
        var k = iconKey(d);
        var blocked = !!S.blocked[d.mac];
        var meta = [d.ips[0] || '', d.vendor || ''].filter(Boolean).map(esc).join(' · ');
        return '<div class="usn-tile' + (d.online ? '' : ' is-offline') + (blocked ? ' is-blocked' : '') +
            (d.mac in S.pending ? ' is-pending' : '') + animClass(d.mac) + '" data-mac="' + esc(d.mac) + '" data-usn-up="' + esc(up || '') +
            '" role="button" tabindex="0"' +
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
            '<span class="usn-tile-rate"></span>' + lockButton(d, blocked) +
            '</div>';
    }

    /* ---------------------------------------------------------- the tree
     * Every device has its own card and its own wire: from its network card, or from the
     * device it is connected through ("Connected via" in its window: an access point, a
     * switch...). The firewall cannot see Wi-Fi or switch ports, so that link is yours to set.
     */
    function parentOf(mac) {
        var l = S.labels[mac];
        return l && l.parent && l.parent !== mac ? l.parent : '';
    }

    /* the devices drawn under mac, all the way down (from the saved links, whatever is shown) */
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

    /* list: the devices shown on one network, in order -> html of their tree */
    function treeHtml(list) {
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
        var branch = function (d) {
            var kids = S.kids[d.mac] || [];
            return '<div class="usn-branch' + (kids.length ? ' has-kids' : '') + '">' + tile(d, up[d.mac]) +
                (kids.length ? '<div class="usn-kids">' + kids.map(function (m) { return branch(S.devices[m]); }).join('') + '</div>' : '') +
                '</div>';
        };
        return list.filter(function (d) { return !up[d.mac]; }).map(branch).join('');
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

    function renderMap() {
        var map = root.querySelector('[data-usn="map"]');
        if (!map) {
            return;
        }
        S.kids = {};
        if (S.failed) {
            setHtml(map, '<div class="alert alert-warning">' + esc(t('error', 'Could not load network data.')) + '</div>');
            return;
        }

        /* left column: Internet above the firewall */
        var uplinks = S.interfaces.filter(function (i) { return i.uplink; });
        var sys = S.system || {};
        var host = String(sys.name || '').trim() || 'OPNsense';
        var ver = Array.isArray(sys.versions) ? String(sys.versions[0] || '') : '';

        var html = '<div class="usn-board" data-usn-board><div class="usn-links" aria-hidden="true"></div><div class="usn-core">';
        html += '<div class="usn-node usn-node-internet"><span class="usn-node-icon"><i class="fa fa-globe" aria-hidden="true"></i></span>' +
            '<b class="usn-node-name">' + esc(t('internet', 'Internet')) + '</b>';
        if (S.gateways.length) {
            html += '<span class="usn-gws">' + S.gateways.map(function (g) {
                var delay = g.delay && g.delay !== '~' ? ' · ' + esc(g.delay) : '';
                return '<span class="usn-gw"><span class="usn-gw-name">' + esc(g.name) + ' ' + gatewayChip(g) + '</span>' +
                    '<small>' + esc(g.address && g.address !== '~' ? g.address : '') + delay + '</small></span>';
            }).join('') + '</span>';
        }
        html += '</div>';
        html += '<div class="usn-node usn-node-fw"><span class="usn-node-icon"><i class="fa fa-shield-halved" aria-hidden="true"></i></span>' +
            '<b class="usn-node-name">' + esc(host) + '</b><small class="usn-node-sub">' + esc(ver || t('firewall', 'Firewall')) + '</small>';
        if (uplinks.length) {
            html += '<span class="usn-wans">' + uplinks.map(function (u) {
                return '<span class="usn-wan"><span class="usn-dot ' + (u.status === 'up' ? 'is-on' : '') + '"></span>' +
                    esc(u.name) + ' <small>' + esc(u.addr4 || u.addr6 || u.status) + '</small></span>';
            }).join('') + '</span>';
        }
        html += '<span class="usn-node-rate" data-usn-total-rate></span></div></div>';

        /* right: one row per network — its card, then its devices */
        var macs = Object.keys(S.devices).filter(function (m) { return matches(S.devices[m]); });
        var nets = S.interfaces.filter(function (i) {
            if (i.uplink) {
                return false;
            }
            if (S.filter === 'blocked') {    // only the networks that have a blocked device
                return macs.some(function (m) { return S.devices[m].ifid === i.id; });
            }
            return S.filter === 'all' || i.id === S.filter;
        });
        /* devices on an uplink (e.g. the ISP router) or on no known network */
        var lanSet = {};
        S.interfaces.forEach(function (i) {
            if (!i.uplink) {
                lanSet[i.id] = true;
            }
        });
        var unassigned = macs.filter(function (m) { return !lanSet[S.devices[m].ifid]; });

        function row(key, icon, name, sub, list, down, rateKey) {
            var online = list.filter(function (d) { return d.online; }).length;
            var r = '<div class="usn-row' + (down ? ' is-down' : '') + '" data-usn-row="' + esc(key) + '">' +
                '<section class="usn-netcard"><span class="usn-net-icon"><i class="fa ' + icon + '" aria-hidden="true"></i></span>' +
                '<span class="usn-net-title"><b>' + esc(name) + '</b><small>' + sub + '</small>' +
                '<span class="usn-net-meta"><span class="usn-chip">' + online + ' / ' + list.length + '</span>' +
                (rateKey ? '<span class="usn-net-rate" data-usn-net-rate="' + esc(rateKey) + '"></span>' : '') + '</span></span></section>' +
                '<div class="usn-lane usn-tree' + (list.length ? '' : ' is-empty') + '">';
            r += list.length ? treeHtml(list) :
                '<span class="usn-empty">' + esc(S.query ? t('noMatch', 'No devices match your search.') : t('noDevices', 'No devices')) + '</span>';
            return r + '</div></div>';
        }

        html += '<div class="usn-rows">';
        var shown = 0;
        nets.forEach(function (n) {
            var list = macs.filter(function (m) { return S.devices[m].ifid === n.id; }).map(function (m) { return S.devices[m]; });
            list.sort(function (a, b) {
                if (a.online !== b.online) {
                    return a.online ? -1 : 1;
                }
                return ipSortKey(a.ips[0]) - ipSortKey(b.ips[0]) || label(a).localeCompare(label(b));
            });
            shown += list.length;
            html += row('net:' + n.id, 'fa-network-wired', n.name,
                esc(n.addr4 || n.addr6 || n.device) + (n.vlan ? ' · VLAN ' + esc(n.vlan) : ''), list, n.status !== 'up', n.id);
        });
        if (unassigned.length && (S.filter === 'all' || S.filter === 'blocked')) {
            shown += unassigned.length;
            html += row('other', 'fa-ethernet', t('upstream', 'Other'), esc(t('upstreamSub', 'outside your networks')),
                unassigned.map(function (m) { return S.devices[m]; }), false, '');
        }
        html += '</div></div>';
        if (!nets.length && !shown) {
            html += '<div class="usn-empty">' + esc(t('noDevices', 'No devices found.')) + '</div>';
        }
        var focused = document.activeElement && map.contains(document.activeElement) ?
            document.activeElement.getAttribute('data-mac') : null;
        if (setHtml(map, html)) {
            if (focused) {
                var again = map.querySelector('[data-mac="' + focused.replace(/"/g, '') + '"]');
                if (again) {
                    again.focus({ preventScroll: true });
                }
            }
            var board = map.querySelector('[data-usn-board]');
            if (board && window.ResizeObserver) {
                S.ro = S.ro || new ResizeObserver(function () {
                    layoutLinks();
                });
                S.ro.disconnect();
                S.ro.observe(board);
            }
            layoutLinks();
        }
        updateRates();
    }

    function renderAll() {
        renderFilters();
        renderStats();
        renderMap();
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
        var icon = kind === 'blocked' ? 'fa-lock' : kind === 'allowed' ? 'fa-lock-open' : 'fa-triangle-exclamation';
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

    /* -------------------------------------------------------- device dialog */
    function openDevice(mac) {
        var d = S.devices[mac];
        if (!d) {
            return;
        }
        var l = S.labels[mac] || null;
        var current = (l && l.icon && ICONS[l.icon]) ? l.icon : 'auto';
        var guess = guessIcon(d);
        var r = deviceRate(d);
        var net = S.interfaces.filter(function (i) { return i.id === d.ifid; })[0];

        var info = [
            [t('status', 'Status'), '<span class="usn-chip usn-chip-' + (d.online ? 'ok' : 'neutral') + '">' + esc(d.online ? t('online', 'Online') : t('offline', 'Offline')) + '</span>' +
                (S.blocked[mac] ? ' <span class="usn-chip usn-chip-crit"><i class="fa fa-lock"></i> ' + esc(t('blocked', 'Blocked')) + '</span>' : '')],
            [t('ip', 'IP address'), d.ips.length ? d.ips.map(esc).join('<br>') : '&mdash;'],
            [t('mac', 'MAC address'), '<code>' + esc(d.mac) + '</code>'],
            [t('vendor', 'Vendor'), esc(d.vendor) || '&mdash;'],
            [t('hostname', 'Hostname'), esc(d.hostname) || '&mdash;'],
            [t('network', 'Network'), esc(net ? net.name : d.ifname) || '&mdash;']
        ];
        if (S.live && (r.in || r.out)) {
            info.push([t('traffic', 'Traffic'), rateHtml(r)]);
        }

        var icons = '<button type="button" class="usn-icon-opt" data-icon="auto" aria-pressed="' + (current === 'auto') + '" title="Auto">' +
            '<i class="fa ' + ICONS[guess] + '"></i><span>Auto</span></button>';
        Object.keys(ICONS).forEach(function (k) {
            icons += '<button type="button" class="usn-icon-opt" data-icon="' + k + '" aria-pressed="' + (current === k) + '" title="' + esc(ICON_LABELS[k]) + '">' +
                '<i class="fa ' + ICONS[k] + '"></i><span>' + esc(ICON_LABELS[k]) + '</span></button>';
        });

        var $body = $('<div class="usn-dialog"></div>');
        $body.html(
            '<table class="table table-condensed usn-info"><tbody>' +
            info.map(function (row) { return '<tr><th>' + esc(row[0]) + '</th><td>' + row[1] + '</td></tr>'; }).join('') +
            '</tbody></table>' +
            '<div class="form-group"><label for="usn-name">' + esc(t('name', 'Name')) + '</label>' +
            '<input id="usn-name" type="text" class="form-control" maxlength="64" autocomplete="off"></div>' +
            '<div class="form-group"><label>' + esc(t('icon', 'Icon')) + '</label><div class="usn-icon-grid">' + icons + '</div></div>' +
            viaHtml(d, net) +
            '<div class="usn-dialog-msg text-danger" role="alert"></div>'
        );
        var $name = $body.find('#usn-name');
        $name.val(l && l.name ? l.name : '');
        $name.attr('placeholder', d.hostname || d.vendor || d.ips[0] || d.mac);
        var chosen = current;
        $body.on('input', '.usn-through-find', function () {
            var q = String(this.value || '').toLowerCase();
            $body.find('.usn-through-opt').each(function () {
                this.hidden = !!q && this.textContent.toLowerCase().indexOf(q) === -1 && !this.querySelector('input').checked;
            });
        });
        $body.on('click', '.usn-icon-opt', function () {
            chosen = $(this).attr('data-icon');
            $body.find('.usn-icon-opt').attr('aria-pressed', 'false');
            $(this).attr('aria-pressed', 'true');
        });

        var buttons = [];
        if (S.canBlock && !(mac === S.self && !S.blocked[mac])) {
            var isBlocked = !!S.blocked[mac];
            buttons.push({
                label: isBlocked ? t('allowDevice', 'Allow device') : t('blockDevice', 'Block device'),
                icon: 'fa fa-' + (isBlocked ? 'lock-open' : 'lock'),
                cssClass: (isBlocked ? 'btn-success' : 'btn-danger') + ' pull-left usn-block-btn',
                action: function (dlg) {
                    dlg.close();
                    setTimeout(function () { toggleBlock(mac); }, 180);   // after the window has gone
                }
            });
        }
        if (l) {
            buttons.push({
                label: t('reset', 'Reset'),
                cssClass: 'btn-default pull-left',
                action: function (dlg) {
                    save(d.mac, '', 'auto', dlg, $body, true);
                }
            });
        }
        buttons.push({
            label: t('cancel', 'Cancel'),
            cssClass: 'btn-default',
            action: function (dlg) { dlg.close(); }
        });
        buttons.push({
            label: t('save', 'Save'),
            cssClass: 'btn-primary',
            hotkey: 13,
            action: function (dlg) {
                save(d.mac, String($name.val() || '').trim(), chosen, dlg, $body);
            }
        });

        var title = label(d);
        if (typeof BootstrapDialog === 'undefined') {
            return;
        }
        BootstrapDialog.show({
            title: $('<span></span>').text(title),
            message: $body,
            type: BootstrapDialog.TYPE_DEFAULT,
            cssClass: 'usn-modal',
            buttons: buttons,
            onshown: function () { $name.trigger('focus'); }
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
        var next = { name: l ? l.name : '', icon: l ? l.icon : '', parent: l ? (l.parent || '') : '' };
        Object.keys(patch).forEach(function (k) {
            next[k] = patch[k];
        });
        var req;
        if (!next.name && !next.icon && !next.parent) {
            req = l ? postJson('/api/unisense/networkmap/del_device/' + encodeURIComponent(l.uuid), {}) :
                Promise.resolve({ result: 'deleted' });
        } else {
            var body = { device: { mac: mac, name: next.name, icon: next.icon, parent: next.parent } };
            req = l ? postJson('/api/unisense/networkmap/set_device/' + encodeURIComponent(l.uuid), body) :
                postJson('/api/unisense/networkmap/add_device', body);
        }
        return req.then(function (res) {
            if (res && (res.result === 'saved' || res.result === 'deleted')) {
                if (!next.name && !next.icon && !next.parent) {
                    delete S.labels[mac];
                } else {
                    S.labels[mac] = { uuid: res.uuid || (l && l.uuid) || '', name: next.name, icon: next.icon, parent: next.parent };
                }
            }
            return res;
        });
    }

    function save(mac, name, icon, dlg, $body, keepLinks) {
        var $msg = $body.find('.usn-dialog-msg');
        $msg.text('');
        if (name.length > 64 || /[<>\x00-\x1f\x7f]/.test(name)) {
            $msg.text('Use up to 64 characters (no < or >).');
            return;
        }
        if (icon === 'auto') {
            icon = '';
        }
        var own = { name: name, icon: icon };
        var changes = [];
        if (!keepLinks) {
            var $via = $body.find('#usn-via');
            if ($via.length) {
                own.parent = normMac($via.val()) || '';
            }
            /* devices ticked (or unticked) under "connected through this" */
            $body.find('.usn-through-list input[type="checkbox"]').each(function () {
                var m = normMac(this.value);
                if (!m || m === own.parent) {
                    return;
                }
                var was = parentOf(m) === mac;
                if (this.checked !== was) {
                    changes.push([m, { parent: this.checked ? mac : '' }]);
                }
            });
        }
        changes.unshift([mac, own]);
        dlg.enableButtons(false);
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
            dlg.enableButtons(true);
            var res = failed ? failed : { result: 'saved' };
            if (!failed) {
                dlg.close();
                renderAll();
                /* sync uuids and validation state with the server */
                fetchJson('/api/unisense/networkmap/search_device').then(function (data) {
                    if (data) {
                        var labels = {};
                        rows(data).forEach(function (r) {
                            var m = normMac(r && r.mac);
                            if (m) {
                                labels[m] = { uuid: r.uuid, name: String(r.name || ''), icon: String(r.icon || ''), parent: normMac(r.parent) || '' };
                            }
                        });
                        S.labels = labels;
                        renderAll();
                    }
                });
                return;
            }
            var msg = t('saveError', 'Could not save the device label.');
            if (res && res.validations && typeof res.validations === 'object') {
                var v = Object.keys(res.validations).map(function (k) { return res.validations[k]; });
                if (v.length) {
                    msg = v.join(' ');
                }
            } else if (res && res.errorMessage) {
                msg = res.errorMessage;
            }
            $msg.text(msg);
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
