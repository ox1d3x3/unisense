/*
 * UniSense for OPNsense: the UniSense Dashboard card (widget id: unisenseinternet)
 * (c) Ox1d3x3, BSD 2-Clause License
 *
 * How your Internet is doing now (a health grade from the gateway's latency,
 * jitter and loss), a live speed graph, the last 24 hours (data down and up,
 * the busiest minute, latency, loss, outages, an hour-by-hour strip), the
 * firewall (connections, new per second, blocked) and how long the box has
 * been up; and the system: CPU (live), memory, disk, swap, temperatures, load;
 * about this firewall (versions, updates, the last configuration change, the
 * clock and UniSense's own version, with a one-click update); the interfaces
 * (up or down, address, link speed, live in and out, errors); the gateways
 * (latency, loss); the services (stopped ones first) and the firewall's mbufs.
 * Sections are chosen with the card's gear (the dashboard's widget options), and
 * so is the graph's style (spikes, bars or smooth).
 * The live graph polls the core's interface counters every 2 s; the Internet
 * figures come from /api/unisense/internet/status, the system from the core's
 * own endpoints (the same ones its CPU, Memory, Disk and Thermal widgets use).
 */

const LIB = 3;              /* the speedgraph.js interface this card needs */

/* the shared chart (js/unisense/chart.js), once for the whole dashboard; without it the card goes on, without the chart */
const chart = () => {
    window.UniSenseChartReady = window.UniSenseChartReady || import('/ui/js/unisense/chart.js?v=1.' + Date.now()).catch(() => null);
    return window.UniSenseChartReady.then(() => window.UniSenseChart || null);
};

/* OPNsense writes & < > as &amp; &lt; &gt; in every answer: read them back once, here; esc() makes them safe to show */
const plain = (v) => {
    if (typeof v === 'string') {
        return v.replace(/&(amp|lt|gt);/g, (m, e) => ({ amp: '&', lt: '<', gt: '>' }[e]));
    }
    if (Array.isArray(v)) {
        return v.map(plain);
    }
    return v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [plain(k), plain(x)])) : v;
};
const safe = (v) => String(v === undefined || v === null ? '' : v).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

/* two cards often want the same answer, and OPNsense draws each card twice when the dashboard opens:
   what came in the last 3 seconds is used again (never the dashboard's own settings) */
const once = (url, ask) => {
    const on = window.UniSenseOnce = window.UniSenseOnce || new Map();
    if (!on.has(url)) {
        const p = ask();
        const off = () => on.get(url) === p && on.delete(url);
        on.set(url, p);
        p.then(() => setTimeout(off, url.startsWith('/api/core/dashboard/') ? 0 : 3000), off);
    }
    return on.get(url);
};

/* OPNsense measures a card before its numbers are there. Whenever the content's height changes, it
   measures again: no blank space, nothing cut off. A height you set by hand stays the most it takes. */
const fit = (el) => {
    let timer = null;
    let was = 0;
    const seen = new ResizeObserver(() => {
        clearTimeout(timer);
        timer = setTimeout(() => {
            const item = el.closest('.grid-stack-item');
            const grid = item && item.closest('.grid-stack') && item.closest('.grid-stack').gridstack;
            if (!grid || !el.offsetHeight || Math.abs(el.offsetHeight - was) < 3 || item.matches('.ui-resizable-resizing, .ui-draggable-dragging')) {
                return;
            }
            was = el.offsetHeight;
            grid.resizeToContent(item);
        }, 250);
    });
    seen.observe(el);
    return () => {
        clearTimeout(timer);
        seen.disconnect();
    };
};

export default class UnisenseInternet extends BaseWidget {
    static get ALL() {
        return ['internet', 'shield', 'system', 'netmap', 'info', 'interfaces', 'gateways', 'services', 'firewall'];
    }

    /* the stock widgets each section already shows ("Tidy my dashboard" offers to remove them) */
    static get COVERS() {
        return {
            traffic: ['internet', 'Traffic Graph'], cpu: ['system', 'CPU'], memory: ['system', 'Memory'], disk: ['system', 'Disk'],
            swap: ['system', 'Swap'], thermalsensors: ['system', 'Thermal Sensors'], systeminformation: ['info', 'System Information'],
            interfaces: ['interfaces', 'Interfaces'], interfacestatistics: ['interfaces', 'Interface Statistics'],
            gateways: ['gateways', 'Gateways'], services: ['services', 'Services'], firewallstates: ['firewall', 'Firewall States'],
            mbuf: ['firewall', 'Mbuf Usage']
        };
    }

    /* the order kept in this browser before 1.41 (Arrange): only to carry it over to the dashboard */
    static savedOrder() {
        try {
            const o = JSON.parse(localStorage.getItem('unisense-card-order') || '[]');
            return Array.isArray(o) ? o.filter((x) => UnisenseInternet.ALL.indexOf(x) !== -1) : [];
        } catch (e) {
            return [];
        }
    }

    /* the order of the sections: the shown ones as this dashboard keeps them (in the card's own
       settings, saved with the dashboard), then the hidden ones */
    order() {
        const shown = (this.sections || []).filter((x) => UnisenseInternet.ALL.indexOf(x) !== -1);
        return shown.concat(UnisenseInternet.ALL.filter((x) => shown.indexOf(x) === -1));
    }

    constructor(config) {
        super(config);
        this.tickTimeout = 30;
        this.graph = null;
        this.stopPoll = null;
        this.wanKey = '';
        this.configurable = true;
        this.sections = UnisenseInternet.ALL.slice();
        this.ifPrev = null;
        this.ifTimer = null;
        this.infoAt = 0;
        this.style = 'spikes';
        this.cpuGraph = null;
        this.cpuType = '';
        this.density = 'expanded';
        this.shieldAt = 0;
        this.nmAt = 0;
        this.arranging = false;
    }

    async getWidgetOptions() {
        const T = (k, f) => this.t(k, f);
        return {
            /* "parts", not 1.18's "sections": the dashboard saved 1.18's default
               (internet, system, firewall), which would hide every new section */
            parts: {
                id: `usi-parts-${this.id}`,     /* 25.7/26.1 read each option back by its id */
                title: T('sections', 'Show'),
                type: 'select_multiple',
                /* listed in the card's order, so what the gear sends back keeps it */
                options: ((labels) => this.order().map((value) => ({ value, label: labels[value] })))({
                    internet: T('secInternet', 'Internet'), shield: T('secShield', 'Shield: score, blocks, alerts'),
                    system: T('secSystem', 'System: CPU, memory, disk, temperatures'), netmap: T('secNetmap', 'Network Map: devices online, top data users'),
                    info: T('secInfo', 'About this firewall: versions, updates, clock'), interfaces: T('secInterfaces', 'Interfaces'),
                    gateways: T('secGateways', 'Gateways'), services: T('secServices', 'Services'), firewall: T('secFirewall', 'Firewall') }),
                default: UnisenseInternet.ALL.slice()
            },
            density: {
                id: `usi-density-${this.id}`,     /* 25.7/26.1 read each option back by its id */
                title: T('density', 'Layout'),
                type: 'select',
                options: [['expanded', T('expanded', 'Expanded')], ['compact', T('compact', 'Compact')]].map(([value, label]) => ({ value, label })),
                default: 'expanded'
            },
            graph: {
                id: `usi-graph-${this.id}`,     /* 25.7/26.1 read each option back by its id */
                title: T('graphStyle', 'Speed graph'),
                type: 'select',
                options: [['spikes', T('styleSpikes', 'Spikes')], ['bars', T('styleBars', 'Bars')], ['smooth', T('styleSmooth', 'Smooth')]]
                    .map(([value, label]) => ({ value, label })),
                default: 'spikes'
            }
        };
    }

    async onWidgetOptionsChanged(options) {
        this.applyConfig(options || await this.getWidgetConfig());
    }

    applyConfig(cfg) {
        const root = $(`#usi-${this.id}`);
        const saved = (this.config && this.config.widget) || {};
        this.sections = UnisenseInternet.pick(cfg, saved);
        /* an order arranged in this browser before 1.41, on a card never arranged since: carried over once */
        const old = UnisenseInternet.savedOrder();
        const deflt = UnisenseInternet.ALL.filter((x) => this.sections.indexOf(x) !== -1);
        if (old.length && this.config && JSON.stringify(this.sections) === JSON.stringify(deflt)) {
            const moved = old.filter((x) => this.sections.indexOf(x) !== -1);
            this.sections = moved.concat(this.sections.filter((x) => moved.indexOf(x) === -1));
            if (JSON.stringify(this.sections) !== JSON.stringify(deflt)) {
                this.setWidgetConfig(Object.assign({}, saved, { parts: this.sections.slice() }));
            }
        }
        /* 25.7/26.1 stored the gear's choices wrongly before 1.32: anything unknown is the default */
        this.style = ['spikes', 'bars', 'smooth'].indexOf(cfg.graph) !== -1 ? cfg.graph : 'spikes';
        this.density = cfg.density === 'compact' ? 'compact' : 'expanded';
        if (this.config && !('density' in saved)) {
            /* a card saved before 1.32: write what it now shows into its own settings, so the gear,
               the dashboard's Save and the next load all agree */
            this.setWidgetConfig(Object.assign({}, saved, { parts: this.sections.slice(), density: this.density, graph: this.style }));
        }
        root.toggleClass('is-compact', this.density === 'compact');
        root.find('[data-usd-sec]').each((i, el) => {
            el.hidden = this.sections.indexOf(el.getAttribute('data-usd-sec')) === -1;
        });
        this.applyOrder(root);
        if (this.graph && typeof this.graph.setStyle === 'function') {
            this.graph.setStyle(this.style);
        }
        if (this.sections.indexOf('system') !== -1) {
            this.startCpu();
        } else {
            this.closeEventSource();
        }
        this.startIfRates();
        this.extrasTick();
    }

    /* the sections to show; a card saved by 1.18 keeps what it hid, and shows what is new.
       A card saved before 1.32 (no "density" yet) shows the new Shield and Network Map sections too. */
    static pick(cfg, saved) {
        const all = UnisenseInternet.ALL;
        if (!(Array.isArray(saved.parts) && saved.parts.length) && Array.isArray(saved.sections) && saved.sections.length) {
            const hidden = ['internet', 'system', 'firewall'].filter((x) => saved.sections.indexOf(x) === -1);
            return all.filter((x) => hidden.indexOf(x) === -1);
        }
        if (!(Array.isArray(cfg.parts) && cfg.parts.length)) {
            return all.slice();
        }
        if (Array.isArray(saved.parts) && saved.parts.length && !('density' in saved)) {
            const shieldCard = $('[id^="close-handle-unisenseshield"]').length > 0;
            return all.filter((x) => cfg.parts.indexOf(x) !== -1 || (x === 'shield' && !shieldCard) || x === 'netmap');
        }
        return cfg.parts.slice();
    }

    /* ---------------------------------------------------------------- arrange
     * The order of the sections, kept with this dashboard: Arrange puts ↑ ↓ on each one, and Done saves. */
    applyOrder(root) {
        const box = root.find('[data-usd="secs"]');
        this.order().forEach((sec) => {
            box.append(root.find(`[data-usd-sec="${sec}"]`));
        });
    }

    arrange(root, on) {
        const T = (k, f) => this.t(k, f);
        this.arranging = on;
        root.toggleClass('is-arranging', on);
        root.find('[data-usd="arrange"]').html(`<i class="fa fa-${on ? 'check' : 'arrow-down-up-across-line'}" aria-hidden="true"></i> ` +
            this.esc(on ? T('done', 'Done') : T('arrange', 'Arrange'))).attr('aria-pressed', on ? 'true' : 'false');
        root.find('.usd-move').remove();
        if (!on) {
            if (this.orderDirty) {
                this.orderDirty = false;
                this.saveOrder(root);
            }
            return;
        }
        const names = { internet: T('secInternetShort', 'Internet'), shield: T('shield', 'Shield'), system: T('system', 'System'),
            netmap: T('netmap', 'Network Map'), info: T('about', 'About this firewall'), interfaces: T('interfaces', 'Interfaces'),
            gateways: T('gateways', 'Gateways'), services: T('services', 'Services'), firewall: T('firewall', 'Firewall') };
        root.find('[data-usd-sec]').each((i, el) => {
            const sec = el.getAttribute('data-usd-sec');
            $(el).prepend(`<div class="usd-move"><b>${this.esc(names[sec] || sec)}</b>` +
                `<button type="button" data-usd-move="-1" aria-label="${this.esc(T('moveUp', 'Move up'))}: ${this.esc(names[sec] || sec)}"><i class="fa fa-arrow-up"></i></button>` +
                `<button type="button" data-usd-move="1" aria-label="${this.esc(T('moveDown', 'Move down'))}: ${this.esc(names[sec] || sec)}"><i class="fa fa-arrow-down"></i></button></div>`);
        });
    }

    move(root, sec, step) {
        const shown = this.sections.slice();
        const i = shown.indexOf(sec);
        const j = i + step;
        if (i < 0 || j < 0 || j >= shown.length) {
            return;
        }
        [shown[i], shown[j]] = [shown[j], shown[i]];
        this.sections = shown;
        const saved = (this.config && this.config.widget) || {};
        this.setWidgetConfig(Object.assign({}, saved, { parts: shown.slice(), density: this.density, graph: this.style }));
        this.orderDirty = true;
        try {
            localStorage.removeItem('unisense-card-order');      // the dashboard keeps it now
        } catch (e) { /* private window */ }
        this.applyOrder(root);
        const btn = root.find(`[data-usd-sec="${sec}"] [data-usd-move="${step}"]`)[0];
        if (btn) {
            btn.focus();
        }
    }

    /* Done: the dashboard's own Save keeps the order with this dashboard (every browser) */
    async saveOrder(root) {
        const T = (k, f) => this.t(k, f);
        const save = $('#save-grid');
        if (!save.length) {
            return;
        }
        save.prop('disabled', false).trigger('click');
        let ok = false;
        for (let i = 0; i < 12 && !ok; i++) {
            await new Promise((r) => setTimeout(r, 400));
            const d = await this.get('/api/core/dashboard/get_dashboard');
            const ws = d && d.dashboard && Array.isArray(d.dashboard.widgets) ? d.dashboard.widgets : [];
            const me = ws.filter((w) => (w.id || '').indexOf('unisenseinternet') === 0)[0];
            ok = !!me && me.widget && JSON.stringify(me.widget.parts) === JSON.stringify(this.sections);
        }
        const box = root.find('[data-usd="tidy-ask"]');
        box.prop('hidden', false).html(ok ? `<p class="is-ok"><i class="fa fa-check"></i> ${this.esc(T('orderSaved', 'Order saved with this dashboard.'))}</p>` :
            `<p>${this.esc(T('orderUnsaved', 'Press the dashboard\'s Save button to keep this order.'))}</p>`);
        setTimeout(() => box.prop('hidden', true).empty(), ok ? 3000 : 8000);
    }

    /* ---------------------------------------------------------------- tidy
     * The stock widgets on this dashboard that show what this card shows; removed with
     * the dashboard's own close buttons, then saved with its own Save button. */
    covered() {
        const cov = UnisenseInternet.COVERS;
        const res = [];
        $('[id^="close-handle-"]').each((i, el) => {
            const id = el.id.slice('close-handle-'.length);
            const type = id.split('-')[0];
            if (cov[type] && this.sections.indexOf(cov[type][0]) !== -1) {
                res.push({ id, name: cov[type][1] });
            }
        });
        return res;
    }

    paintTidy(root) {
        const T = (k, f) => this.t(k, f);
        const list = this.covered();
        root.find('[data-usd="tidy"]').prop('hidden', !list.length)
            .html(`<i class="fa fa-broom" aria-hidden="true"></i> ${this.esc(T('tidy', 'Tidy my dashboard'))} (${list.length})`)
            .attr('title', list.map((x) => x.name).join(', '));
    }

    tidyAsk(root) {
        const T = (k, f) => this.t(k, f);
        const list = this.covered();
        if (!list.length) {
            return;
        }
        root.find('[data-usd="tidy-ask"]').prop('hidden', false).html(
            `<p>${this.esc(T('tidyAsk', 'Remove these stock widgets? This card already shows the same.'))}</p>` +
            `<ul>${list.map((x) => `<li>${this.esc(x.name)}</li>`).join('')}</ul>` +
            `<small>${this.esc(T('tidyBack', 'You can add any of them back with the dashboard\'s + button.'))}</small>` +
            `<div><button type="button" class="btn btn-primary btn-xs" data-usd="tidy-go">${this.esc(T('tidyGo', 'Remove and save'))}</button>` +
            `<button type="button" class="btn btn-default btn-xs" data-usd="tidy-no">${this.esc(T('cancel', 'Cancel'))}</button></div>`);
        root.find('[data-usd="tidy-go"]').focus();
    }

    async tidyGo(root) {
        const T = (k, f) => this.t(k, f);
        const list = this.covered();
        root.find('[data-usd="tidy-go"], [data-usd="tidy-no"]').prop('disabled', true);
        list.forEach((x) => {
            $(document.getElementById('close-handle-' + x.id)).trigger('click');
        });
        /* 26.7 removes a widget asynchronously: save once they are really gone */
        for (let i = 0; i < 40 && list.some((x) => document.getElementById('close-handle-' + x.id)); i++) {
            await new Promise((r) => setTimeout(r, 100));
        }
        await new Promise((r) => setTimeout(r, 150));
        const save = $('#save-grid');
        if (save.length) {
            save.trigger('click');
        }
        /* saved only when the stored dashboard no longer has them */
        let ok = false;
        for (let i = 0; i < 12 && !ok; i++) {
            await new Promise((r) => setTimeout(r, 500));
            const d = await this.get('/api/core/dashboard/get_dashboard');
            const ws = d && d.dashboard && Array.isArray(d.dashboard.widgets) ? d.dashboard.widgets : null;
            ok = !!ws && !ws.some((w) => list.some((x) => (w.id || '') === x.id));
        }
        root.find('[data-usd="tidy-ask"]').prop('hidden', false).html(ok ?
            `<p class="is-ok"><i class="fa fa-check"></i> ${this.esc(list.length + ' ' + T('tidyDone', 'removed, and the dashboard saved.'))}</p>` :
            `<p>${this.esc(T('tidyUnsaved', 'Removed from this page, but the dashboard did not save. Press the dashboard\'s Save button to keep it.'))}</p>`);
        setTimeout(() => {
            root.find('[data-usd="tidy-ask"]').prop('hidden', true).empty();
            this.paintTidy(root);
        }, ok ? 4000 : 9000);
        this.paintTidy(root);
    }

    /* ---------------------------------------------------------------- Shield, Network Map */
    async shieldTick(root) {
        const T = (k, f) => this.t(k, f);
        if (Date.now() - this.shieldAt < 55000) {
            return;
        }
        this.shieldAt = Date.now();
        const d = await this.get('/api/unisense/shield/status');
        const box = root.find('[data-usd="shield"]');
        if (!d || !d.ok) {
            box.html(`<span class="usd-none">${T('noAccess', 'not available')}</span>`);
            return;
        }
        const pr = d.protection;
        const today = d.stats && d.stats.today ? Object.values(d.stats.today).reduce((a, b) => a + (+b || 0), 0) : 0;
        const bad = (d.devices || []).reduce((a, x) => a + (x.threat || 0), 0);
        const alerts = d.alerts || 0;
        const hrs = (d.timeline && d.timeline.hours) || [];
        const CH = await chart();
        const clock = (ts) => new Date(ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        const end = hrs.length - 1;
        const grade = { excellent: T('excellent', 'Excellent'), good: T('good', 'Good'), fair: T('fair', 'Fair'), risk: T('risk', 'At risk') };
        const r = 15;
        const len = 2 * Math.PI * r;
        const part = pr ? Math.max(0, Math.min(1, pr.score / (pr.max || 100))) : 0;
        box.html(
            `<a class="usd-sh-main is-${this.esc(pr ? pr.grade : 'off')}" href="/ui/unisense/shield">` +
            (pr ? `<span class="usd-ring" title="${this.esc(T('score', 'Protection score') + ' ' + pr.score + '/' + (pr.max || 100))}">` +
                `<svg viewBox="0 0 36 36" aria-hidden="true"><circle class="usd-ring-bg" cx="18" cy="18" r="${r}"></circle>` +
                `<circle class="usd-ring-fg" cx="18" cy="18" r="${r}" stroke-dasharray="${(len * part).toFixed(1)} ${len.toFixed(1)}"></circle></svg>` +
                `<b>${this.esc(pr.score)}</b></span>` : '') +
            `<span class="usd-sh-state"><b>${this.esc(d.enabled ? T('protected', 'Protected') : T('shieldOff', 'Shield is off'))}</b>` +
            `<small>${pr ? this.esc(T('score', 'Protection score') + ': ' + (grade[pr.grade] || pr.grade)) : ''}</small></span></a>` +
            `<div class="usd-sh-nums">` +
            `<a href="/ui/unisense/shield"><b>${this.esc(today.toLocaleString())}</b><small>${this.esc(T('blockedToday', 'blocked today'))}</small></a>` +
            `<a href="/ui/unisense/shield" class="${bad ? 'is-bad' : ''}"><b>${this.esc(bad.toLocaleString())}</b><small>${this.esc(T('knownBad', 'known-bad, 7 d'))}</small></a>` +
            `<a href="/ui/unisense/shield" class="${alerts ? 'is-bad' : ''}"><b>${this.esc(alerts.toLocaleString())}</b><small>${this.esc(T('newAlerts', 'new alerts'))}</small></a></div>` +
            (CH && hrs.length ? '<div class="usd-sh-hours">' + CH.lines({
                id: 'usd-' + this.id, sofar: true, label: T('blocks24', 'Blocks per hour, last 24 hours'),
                series: [{ cls: 'is-1', vals: hrs.map((h) => h.in + h.out), area: true }],
                dots: (i) => (hrs[i].threat ? [['is-bad', hrs[i].in + hrs[i].out]] : []),
                tip: (i) => `<b>${this.esc(clock(hrs[i].t))} – ${this.esc(i === end ? T('now', 'now') : clock(hrs[i].t + 3600))}</b>` + CH.row('is-1', (hrs[i].in + hrs[i].out).toLocaleString(), T('blockedWord', 'blocked')) +
                    (hrs[i].threat ? CH.row('is-bad', hrs[i].threat.toLocaleString(), T('knownBadShort', 'known-bad')) : ''),
                ticks: hrs.map((h, i) => [i, i === end ? T('now', 'now') : clock(h.t)]).filter((x) => x[0] === end || x[0] % 6 === 0)
            }) + '</div>' : ''));
    }

    async netmapTick(root) {
        const T = (k, f) => this.t(k, f);
        if (Date.now() - this.nmAt < 55000) {
            return;
        }
        this.nmAt = Date.now();
        const [arp, use, names, prof] = await Promise.all([
            this.get('/api/diagnostics/interface/get_arp'), this.get('/api/unisense/networkmap/usage'),
            this.get('/api/unisense/networkmap/search_device'), this.get('/api/unisense/profiles/get')]);
        const box = root.find('[data-usd="netmap"]');
        const rows = Array.isArray(arp) ? arp : ((arp && arp.rows) || null);
        if (!rows && !(use && use.devices)) {
            box.html(`<span class="usd-none">${T('noAccess', 'not available')}</span>`);
            return;
        }
        const label = {};
        ((names && names.rows) || []).forEach((n) => {
            if (n && n.mac && n.name) {
                label[String(n.mac).toLowerCase()] = n.name;
            }
        });
        const host = {};
        (rows || []).forEach((a) => {
            if (a && a.mac) {
                host[String(a.mac).toLowerCase()] = a.hostname && a.hostname !== '?' ? a.hostname : (a.manufacturer || '');
            }
        });
        /* as the Network Map counts them: not the firewall's own (permanent), not expired */
        const online = rows ? new Set(rows.filter((a) => a && a.mac && a.permanent !== true && a.expired !== true)
            .map((a) => String(a.mac).toLowerCase())).size : null;
        const fresh = prof && Array.isArray(prof.new) ? prof.new.length : null;
        const fmt = (b) => {
            const u = ['B', 'KB', 'MB', 'GB', 'TB'];
            let i = 0;
            let v = b;
            while (v >= 1000 && i < u.length - 1) {
                v /= 1000;
                i++;
            }
            return (v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)) + ' ' + u[i];
        };
        const top = Object.entries((use && use.devices) || {}).map(([mac, e]) => ({ mac: mac.toLowerCase(), ip: e.ip || '', d: (e.day || [0, 0])[0], u: (e.day || [0, 0])[1] }))
            .filter((x) => x.d + x.u > 0).sort((a, b) => (b.d + b.u) - (a.d + a.u)).slice(0, 3);
        const most = top.length ? top[0].d + top[0].u : 1;
        box.html(
            `<div class="usd-sh-nums">` +
            `<a href="/ui/unisense/networkmap"><b>${online === null ? '–' : this.esc(online)}</b><small>${this.esc(T('online', 'devices online'))}</small></a>` +
            (fresh === null ? '' : `<a href="/ui/unisense/shield" class="${fresh ? 'is-warn' : ''}"><b>${this.esc(fresh)}</b><small>${this.esc(T('newDevices', 'new devices'))}</small></a>`) +
            `</div>` +
            (top.length ? '<div class="usd-list usd-nm-top" role="list">' +
                top.map((x) => `<a class="usd-row" role="listitem" href="/ui/unisense/networkmap" title="${this.esc(x.mac)}">` +
                    `<small class="usd-nm-h">${this.esc(T('top24', 'Most data, 24 h'))}</small><span class="usd-name"><b>${this.esc(label[x.mac] || host[x.mac] || x.ip || x.mac)}</b><small>${this.esc(x.ip || x.mac)}</small></span>` +
                    `<span class="usd-nm-bar"><i style="width:${Math.max(3, Math.round(100 * (x.d + x.u) / most))}%"></i></span>` +
                    `<span class="usd-num"><b>↓ ${this.esc(fmt(x.d))}</b><small>↑ ${this.esc(fmt(x.u))}</small></span></a>`).join('') + '</div>' : ''));
    }

    getGridOptions() {
        return { minW: 2 };         // no sizeToContent: OPNsense would keep the height of the day the layout was saved, and cut the card there
    }

    async ajaxCall(...args) {
        if (args.length > 1 && window.UniSenseOnce) {
            window.UniSenseOnce.clear();            // a change: nobody gets an answer from before it
        }
        return plain(await (args.length === 1 ? once(args[0], () => super.ajaxCall(...args)) : super.ajaxCall(...args)));
    }

    t(key, fallback) {
        return plain((this.translations && this.translations[key]) || fallback);
    }

    getMarkup() {
        const T = (k, f) => this.t(k, f);
        return $(`
        <div class="widget-content usi" id="usi-${this.id}">
          <div class="usd-foot">
              <button type="button" class="usd-link" data-usd="tidy" hidden></button>
              <button type="button" class="usd-link" data-usd="arrange" aria-pressed="false"><i class="fa fa-arrow-down-up-across-line" aria-hidden="true"></i> ${T('arrange', 'Arrange')}</button>
          </div>
          <div class="usd-tidy" data-usd="tidy-ask" hidden></div>
          <div class="usd-secs" data-usd="secs">
          <section class="usd-sec" data-usd-sec="internet">
            <div class="usd-head"><span><i class="fa fa-globe" aria-hidden="true"></i>${T('secInternetShort', 'Internet')}</span></div>
            <div class="usi-box">
            <a class="usi-hero" href="/ui/routing/configuration" data-usi="hero">
                <span class="usi-orb"><i class="fa fa-globe" aria-hidden="true"></i></span>
                <span class="usi-hero-main"><b class="usi-grade">…</b><small class="usi-hero-sub"></small></span>
                <span class="usi-hero-since"></span>
            </a>
            <a class="usi-lately" href="/ui/unisense/activity" data-usi="lately" hidden><i class="fa" aria-hidden="true"></i><span></span><small></small><i class="fa fa-arrow-right" aria-hidden="true"></i></a>
            <div class="usi-live">
                <div class="usi-rate is-dl"><small><i class="fa fa-arrow-down" aria-hidden="true"></i> ${T('down', 'Download')}</small><b data-usi="rx">–</b></div>
                <div class="usi-rate is-ul"><small><i class="fa fa-arrow-up" aria-hidden="true"></i> ${T('up', 'Upload')}</small><b data-usi="tx">–</b></div>
            </div>
            <div class="usi-graph"><small>${T('live90', 'Last 90 seconds')}</small><canvas aria-label="${T('graph', 'Live Internet speed, the last 90 seconds')}" role="img"></canvas><span class="usi-tip" hidden></span></div>
            <div class="usi-tiles">
                <a class="usi-tile" href="/ui/diagnostics/systemhealth" data-usi="data"><small>${T('data', 'Data, 24 h')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/diagnostics/systemhealth" data-usi="alltime"><small>${T('allTime', 'All time')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/diagnostics/systemhealth" data-usi="peak"><small>${T('peak', 'Peak')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/unisense/networkmap#ping" data-usi="latency"><small>${T('latency', 'Latency')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/routing/configuration" data-usi="jitter"><small>${T('jitter', 'Jitter')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/routing/configuration" data-usi="loss"><small>${T('loss', 'Packet loss')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/diagnostics/systemhealth" data-usi="outages"><small>${T('outages', 'Outages, 24 h')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/core/dashboard" data-usi="uptime"><small>${T('uptime', 'Uptime')}</small><b>–</b><span></span></a>
            </div>
            <div class="usi-day">
                <div class="usi-day-head"><small>${T('day', 'Last 24 hours')}</small><span class="uch-legend"><span class="is-1"><i></i>${T('down', 'Download')}</span><span class="is-2"><i></i>${T('up', 'Upload')}</span><span class="is-warn"><i></i>${T('unstable', 'Unstable')}</span><span class="is-bad"><i></i>${T('downKey', 'Down')}</span></span></div>
                <div class="usi-hours"></div>
            </div>
            </div>
          </section>
          <section class="usd-sec" data-usd-sec="shield">
            <div class="usd-head"><span><i class="fa fa-shield-halved" aria-hidden="true"></i>${T('shield', 'Shield')}</span>
                <a class="usd-chip" href="/ui/unisense/shield">${T('open', 'Open')}</a></div>
            <div class="usd-shield" data-usd="shield"><span class="usd-none">…</span></div>
          </section>
          <section class="usd-sec" data-usd-sec="netmap">
            <div class="usd-head"><span><i class="fa fa-diagram-project" aria-hidden="true"></i>${T('netmap', 'Network Map')}</span>
                <a class="usd-chip" href="/ui/unisense/networkmap">${T('open', 'Open')}</a></div>
            <div class="usd-netmap" data-usd="netmap"><span class="usd-none">…</span></div>
          </section>
          <section class="usd-sec usd-system" data-usd-sec="system">
            <div class="usd-head"><span><i class="fa fa-microchip" aria-hidden="true"></i>${T('system', 'System')}</span>
                <a href="/ui/core/dashboard" class="usd-chip" data-usd="uptime" hidden></a><span class="usd-chip" data-usd="load" hidden></span></div>
            <div class="usd-grid">
                <a class="usd-tile usd-cpu" href="/ui/diagnostics/activity">
                    <div class="usd-top"><small>${T('cpu', 'CPU')}</small><span class="usd-temp" data-usd="temp" hidden></span></div>
                    <b data-usd="cpu">–</b>
                    <canvas class="usd-spark" aria-hidden="true"></canvas>
                    <span data-usd="cpu-sub"></span>
                </a>
                <a class="usd-tile" href="/ui/diagnostics/activity">
                    <div class="usd-top"><small>${T('memory', 'Memory')}</small></div>
                    <b data-usd="mem">–</b>
                    <i class="usd-bar"><i data-usd="mem-used"></i><i data-usd="mem-arc" class="is-arc"></i></i>
                    <span data-usd="mem-sub"></span>
                </a>
                <a class="usd-tile" href="/ui/diagnostics/systemhealth">
                    <div class="usd-top"><small>${T('disk', 'Disk')}</small></div>
                    <b data-usd="disk">–</b>
                    <i class="usd-bar"><i data-usd="disk-used"></i></i>
                    <span data-usd="disk-sub"></span>
                </a>
                <a class="usd-tile" href="/ui/diagnostics/systemhealth" data-usd="sensors-tile">
                    <div class="usd-top"><small>${T('temps', 'Temperatures')}</small></div>
                    <div class="usd-sensors" data-usd="sensors"></div>
                    <span data-usd="swap-sub"></span>
                </a>
            </div>
          </section>
          <section class="usd-sec" data-usd-sec="info">
            <div class="usd-head"><span><i class="fa fa-circle-info" aria-hidden="true"></i>${T('about', 'About this firewall')}</span></div>
            <div class="usd-info">
                <div class="usd-kv"><small>${T('hostName', 'Name')}</small><b data-usd="host">–</b></div>
                <a class="usd-kv" href="/ui/core/firmware"><small>OPNsense</small><b data-usd="os">–</b><span data-usd="base"></span></a>
                <a class="usd-kv" href="/ui/core/firmware#checkupdate"><small>${T('updates', 'Updates')}</small><b data-usd="updates">–</b></a>
                <a class="usd-kv" href="/ui/core/backup/history/this"><small>${T('configChanged', 'Last configuration change')}</small><b data-usd="config">–</b></a>
                <div class="usd-kv"><small>${T('clock', 'Date and time')}</small><b data-usd="clock">–</b></div>
                <div class="usd-kv usd-uni" data-usd="uni"><small>UniSense</small><b data-usd="uni-ver">–</b><span data-usd="uni-sub"></span>
                    <button type="button" class="usd-uni-btn" data-usd="uni-go" hidden></button></div>
                <a class="usd-kv usd-devlogs" href="/ui/unisense/devlogs" data-usd="devlogs"><small>${T('devlogs', 'Dev logs')}</small>
                    <b data-usd="devlogs-state">${T('devlogsOff', 'Off: record when something misbehaves')}</b></a>
            </div>
          </section>
          <section class="usd-sec" data-usd-sec="interfaces">
            <div class="usd-head"><span><i class="fa fa-ethernet" aria-hidden="true"></i>${T('interfaces', 'Interfaces')}</span><span class="usd-chip" data-usd="if-count" hidden></span></div>
            <div class="usd-list usd-ifs" data-usd="ifs" role="list"></div>
          </section>
          <section class="usd-sec" data-usd-sec="gateways">
            <div class="usd-head"><span><i class="fa fa-route" aria-hidden="true"></i>${T('gateways', 'Gateways')}</span></div>
            <div class="usd-list usd-gws" data-usd="gws" role="list"></div>
          </section>
          <section class="usd-sec" data-usd-sec="services">
            <div class="usd-head"><span><i class="fa fa-gears" aria-hidden="true"></i>${T('services', 'Services')}</span>
                <a class="usd-chip" href="/ui/core/service" data-usd="svc-count" hidden></a></div>
            <div class="usd-svcs" data-usd="svcs"></div>
          </section>
          <section class="usd-sec" data-usd-sec="firewall">
            <div class="usd-head"><span><i class="fa fa-fire-flame-curved" aria-hidden="true"></i>${T('firewall', 'Firewall')}</span></div>
            <div class="usi-fw">
                <div class="usi-fw-row">
                    <a href="/ui/diagnostics/firewall/states" data-usi="states"><b>–</b><small>${T('states', 'connections')}</small><i class="usi-meter"><i></i></i></a>
                    <a href="/ui/diagnostics/firewall/pf_top" data-usi="newps"><b>–</b><small>${T('newps', 'new / s')}</small></a>
                    <a href="/ui/diagnostics/firewall/log" data-usi="blocked"><b>–</b><small>${T('blocked24', 'blocked, 24 h')}</small></a>
                    <a href="/ui/diagnostics/systemhealth" data-usi="mbuf"><b>–</b><small>${T('mbufs', 'mbufs used')}</small><i class="usi-meter"><i></i></i></a>
                </div>
            </div>
          </section>
          </div>
            <div class="usi-note" hidden></div>
        </div>`);
    }

    /* the shared graph code; never a copy the browser kept from an older UniSense
       (1.18.0 failed to load where 1.17's speedgraph.js was still cached) */
    loadLib() {
        if (window.UniSenseSpeed && window.UniSenseSpeed.v >= LIB) {
            return Promise.resolve(window.UniSenseSpeed);
        }
        if (!UnisenseInternet.lib) {
            UnisenseInternet.lib = new Promise((resolve, reject) => {
                const s = document.createElement('script');
                s.src = '/ui/js/unisense/speedgraph.js?v=' + LIB + '.' + Date.now();
                s.onload = () => (window.UniSenseSpeed && window.UniSenseSpeed.v >= LIB ?
                    resolve(window.UniSenseSpeed) : reject(new Error('speedgraph.js is out of date')));
                s.onerror = reject;
                document.head.appendChild(s);
            });
        }
        return UnisenseInternet.lib;
    }

    bindFoot() {
        const root = $(`#usi-${this.id}`);
        root.on('click', '[data-usd="arrange"]', () => this.arrange(root, !this.arranging));
        root.on('click', '[data-usd-move]', (e) => {
            const b = e.currentTarget;
            this.move(root, $(b).closest('[data-usd-sec]').attr('data-usd-sec'), parseInt(b.getAttribute('data-usd-move'), 10));
        });
        root.on('click', '[data-usd="tidy"]', () => this.tidyAsk(root));
        root.on('click', '[data-usd="tidy-no"]', () => root.find('[data-usd="tidy-ask"]').prop('hidden', true).empty());
        root.on('click', '[data-usd="tidy-go"]', () => this.tidyGo(root));
    }

    async onMarkupRendered() {
        this.bindFoot();
        this.unfit = fit(document.getElementById(`usi-${this.id}`));
        let S;
        try {
            S = await this.loadLib();
        } catch (e) {
            S = null;
        }
        if (!S) {
            this.applyConfig(await this.getWidgetConfig());
            this.systemTick();
            return;
        }
        const root = $(`#usi-${this.id}`);
        const canvas = root.find('canvas')[0];
        const tip = root.find('.usi-tip');
        if (!canvas) {
            return;
        }
        const cfg = await this.getWidgetConfig();
        this.graph = new S.Graph(canvas, {
            style: cfg.graph || 'spikes',
            onHover: (p, x) => {
                if (!p) {
                    tip.prop('hidden', true);
                    return;
                }
                const ago = Math.max(0, Math.round((Date.now() - p.t) / 1000));
                tip.html(`<span class="is-dl">↓ ${S.fmtBits(p.rx)}</span><span class="is-ul">↑ ${S.fmtBits(p.tx)}</span><small>${ago ? ago + ' s ' + this.t('ago', 'ago') : this.t('now', 'now')}</small>`)
                    .prop('hidden', false);
                const tw = tip.outerWidth() || 160;
                tip.css('left', Math.max(0, Math.min(x - tw / 2, canvas.clientWidth - tw)) + 'px');
            }
        });
        this.stopPoll = S.poll(() => this.wanKey, (t, rx, tx) => {
            this.graph.push(t, rx, tx);
            this.tween('rx', rx);
            this.tween('tx', tx);
            root.find('.usi-live').addClass('is-on');
        }, this.graph);
        const spark = root.find('.usd-spark')[0];
        if (spark) {
            this.cpuGraph = new S.Graph(spark, { labels: false, window: 60000, lag: 1200, series: ['rx'], max: 100, style: 'spikes' });
        }
        this.applyConfig(cfg);
        this.systemTick();
    }

    /* CPU: the core's own stream, once a second: total, user, system, interrupt */
    startCpu() {
        if (this.eventSource || !this.cpuGraph) {
            return;
        }
        const root = $(`#usi-${this.id}`);
        if (!this.cpuType) {
            this.ajaxCall('/api/diagnostics/cpu_usage/getcputype').then((d) => {
                this.cpuType = String(d || '');
            }).catch(() => null);
        }
        this.openEventSource('/api/diagnostics/cpu_usage/stream', (event) => {
            if (!event) {
                this.closeEventSource();
                return;
            }
            let d;
            try {
                d = JSON.parse(event.data);
            } catch (e) {
                return;
            }
            const total = Math.max(0, Math.min(100, +d.total || 0));
            this.cpuGraph.push(Date.now(), total, 0);
            root.find('[data-usd="cpu"]').html(`${Math.round(total)}<small>%</small>`);
            root.find('[data-usd="cpu-sub"]').text(`${this.t('user', 'user')} ${d.user}% · ${this.t('sys', 'system')} ${d.sys}% · ${this.t('intr', 'interrupt')} ${d.intr}%`)
                .attr('title', this.cpuType);
            root.find('.usd-cpu').toggleClass('is-hot', total >= 85);
        });
    }

    /* memory, disk, swap, temperatures, uptime and load: the core's endpoints */
    async systemTick() {
        if (this.sections.indexOf('system') === -1) {
            return;
        }
        const root = $(`#usi-${this.id}`);
        const get = async (u) => {
            try {
                return await this.ajaxCall(u);
            } catch (e) {
                return null;
            }
        };
        const [res, disk, swap, temp, time] = await Promise.all([
            get('/api/diagnostics/system/system_resources'), get('/api/diagnostics/system/system_disk'),
            get('/api/diagnostics/system/system_swap'), get('/api/diagnostics/system/system_temperature'),
            get('/api/diagnostics/system/system_time')
        ]);
        const pct = (a, b) => b ? Math.round(a / b * 1000) / 10 : 0;
        const gb = (mb) => mb >= 1024 ? (mb / 1024).toFixed(1) + ' GB' : Math.round(mb) + ' MB';
        const mem = res && res.memory;
        if (mem && mem.total_frmt) {
            const total = +mem.total_frmt, used = +mem.used_frmt, arc = +(mem.arc_frmt || 0);
            const usedOnly = Math.max(0, used - arc);
            root.find('[data-usd="mem"]').html(`${pct(used, total)}<small>%</small>`);
            root.find('[data-usd="mem-used"]').css('width', pct(usedOnly, total) + '%');
            root.find('[data-usd="mem-arc"]').css('width', pct(arc, total) + '%');
            root.find('[data-usd="mem-sub"]').text(`${gb(used)} / ${gb(total)}${arc ? ` · ARC ${gb(arc)}` : ''}`);
        }
        const devs = (disk && Array.isArray(disk.devices)) ? disk.devices : [];
        const rootfs = devs.filter((x) => x.mountpoint === '/')[0] || devs[0];
        if (rootfs) {
            root.find('[data-usd="disk"]').html(`${rootfs.used_pct}<small>%</small>`);
            root.find('[data-usd="disk-used"]').css('width', Math.max(1, +rootfs.used_pct) + '%').toggleClass('is-hot', +rootfs.used_pct >= 85);
            root.find('[data-usd="disk-sub"]').text(`${rootfs.used} / ${rootfs.blocks}`).attr('title', devs.map((x) => `${x.mountpoint}: ${x.used_pct}%`).join('\n'));
        }
        const sens = Array.isArray(temp) ? temp.filter((x) => x && x.temperature !== undefined) : [];
        const cpuT = sens.filter((x) => x.type === 'cpu').map((x) => +x.temperature);
        const hot = cpuT.length ? Math.max(...cpuT) : (sens.length ? Math.max(...sens.map((x) => +x.temperature)) : null);
        const tchip = root.find('[data-usd="temp"]');
        if (hot !== null) {
            tchip.prop('hidden', false).text(`${Math.round(hot)}°C`).toggleClass('is-hot', hot >= 80).toggleClass('is-warm', hot >= 65 && hot < 80);
        }
        const shown = sens.slice(0, 6);
        root.find('[data-usd="sensors"]').html(shown.length ? shown.map((x) => {
            const v = +x.temperature;
            const cls = v >= 80 ? 'is-hot' : v >= 65 ? 'is-warm' : '';
            const name = `${x.type_translated || x.type || ''} ${x.device_seq !== undefined ? x.device_seq : ''}`.trim();
            return `<span class="usd-sensor ${cls}" title="${safe(x.device || name)}"><em>${safe(name)}</em>` +
                `<i class="usd-tbar"><i style="width:${Math.max(4, Math.min(100, v))}%"></i></i><b>${Math.round(v)}°</b></span>`;
        }).join('') : `<span class="usd-none">${this.t('noSensors', 'No sensors')}</span>`);
        let st = 0, su = 0;
        ((swap && swap.swap) || []).forEach((x) => {
            st += parseInt(x.total, 10) || 0;
            su += parseInt(x.used, 10) || 0;
        });
        root.find('[data-usd="swap-sub"]').text(st ? `${this.t('swap', 'Swap')} ${pct(su, st)}% · ${gb(su / 1024)} / ${gb(st / 1024)}` : '');
        if (time && time.uptime) {
            root.find('[data-usd="uptime"]').prop('hidden', false).text(`${this.t('upFor', 'up')} ${time.uptime.replace(/,? \d\d:\d\d:\d\d$/, '')}`)
                .attr('title', time.datetime || '');
        }
        if (time && time.loadavg) {
            root.find('[data-usd="load"]').prop('hidden', false).text(`${this.t('loadAvg', 'load')} ${time.loadavg}`);
        }
    }

    /* ---------------------------------------------------------------- extras
     * About this firewall, interfaces, gateways, services, mbufs: the core's own
     * endpoints (the ones its System Information, Interfaces, Gateways, Services
     * and Mbuf widgets use). A section whose endpoint is refused stays empty and
     * says so; the rest of the card carries on. */
    has(sec) {
        return this.sections.indexOf(sec) !== -1;
    }

    async get(u) {
        try {
            return await this.ajaxCall(u);
        } catch (e) {
            return null;
        }
    }

    esc(v) {
        return safe(v);
    }

    /* one line when something important happened in the last day, until the Activity page was opened */
    async latelyTick(root) {
        if (Date.now() - (this.latelyAt || 0) < 55000) {
            return;
        }
        this.latelyAt = Date.now();
        const T = (k, f) => this.t(k, f);
        const S = window.UniSenseSpeed;
        const line = root.find('[data-usi="lately"]');
        const d = await this.get('/api/unisense/activity/list/1');
        if (!d || !d.ok || !S) {
            line.prop('hidden', true);          // no privilege for that page, or an older firewall part: say nothing
            return;
        }
        let seen = 0;
        try {
            seen = Number(localStorage.getItem('unisense-activity-seen')) || 0;
        } catch (e) { /* private window */ }
        const clock = (ts) => new Date(ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        const gone = (e) => e.kind === 'internet' || e.kind === 'ap' || e.kind === 'gone';
        const news = (d.events || []).filter((e) => (gone(e) && (!e.end || e.end > seen)) || (e.kind === 'boot' && e.t > seen) || (e.kind === 'update' && !e.ok && e.t > seen));
        const e = news.find((x) => gone(x) && !x.end) || news[0];
        if (!e) {
            line.prop('hidden', true);
            return;
        }
        const name = e.kind === 'ap' ? e.name || T('anAp', 'An access point') : e.kind === 'gone' ? e.name || e.mac : 'Internet';
        const text = e.kind === 'boot' ? T('wasBooted', 'The firewall was restarted') : e.kind === 'update' ? T('updateFailed', 'Update failed') :
            e.end ? `${name}: ${e.kind === 'gone' ? T('wasOffline', 'was offline for') : T('wasDown', 'was down for')} ${S.fmtDur(e.end - e.t)}` : `${name}: ${e.kind === 'gone' ? T('isOffline', 'offline for') : T('isDown', 'not answering for')} ${S.fmtDur(d.now - e.t)}`;
        const more = news.length > 1 ? ` · +${news.length - 1}` : '';
        line.toggleClass('is-crit', gone(e) && !e.end).prop('hidden', false);
        line.find('.fa').first().attr('class', `fa ${e.kind === 'ap' ? 'fa-wifi' : e.kind === 'gone' ? 'fa-binoculars' : e.kind === 'internet' ? 'fa-globe' : e.kind === 'boot' ? 'fa-power-off' : 'fa-circle-up'}`);
        line.find('span').text(text);
        line.find('small').text((gone(e) && e.end ? `${clock(e.t)} – ${clock(e.end)}` : clock(e.t)) + more);
    }

    async extrasTick() {
        const root = $(`#usi-${this.id}`);
        if (!root.length) {
            return;
        }
        const jobs = [];
        if (this.has('internet')) {
            jobs.push(this.latelyTick(root));
        }
        if (this.has('info')) {
            jobs.push(this.infoTick(root));
        }
        if (this.has('interfaces')) {
            jobs.push(this.ifTick(root));
        }
        if (this.has('gateways')) {
            jobs.push(this.gwTick(root));
        }
        if (this.has('services')) {
            jobs.push(this.svcTick(root));
        }
        if (this.has('firewall')) {
            jobs.push(this.mbufTick(root));
        }
        if (this.has('shield')) {
            jobs.push(this.shieldTick(root));
        }
        if (this.has('netmap')) {
            jobs.push(this.netmapTick(root));
        }
        this.paintTidy(root);
        await Promise.all(jobs);
    }

    async infoTick(root) {
        const T = (k, f) => this.t(k, f);
        const now = Date.now();
        const [info, time] = await Promise.all([
            now - this.infoAt > 600000 ? this.get('/api/diagnostics/system/system_information') : null,
            this.get('/api/diagnostics/system/system_time')
        ]);
        if (info) {
            this.infoAt = now;
            const vers = Array.isArray(info.versions) ? info.versions : [];
            const os = vers.filter((x) => /^OPNsense/i.test(x))[0] || vers[0] || '';
            root.find('[data-usd="host"]').text(info.name || '–').attr('title', info.name || '');
            root.find('[data-usd="os"]').text(os.replace(/^OPNsense\s*/i, '') || '–');
            root.find('[data-usd="base"]').text(vers.filter((x) => x !== os).join(' · ')).attr('title', vers.join('\n'));
            const upd = String(info.updates || '');
            root.find('[data-usd="updates"]').text(upd || '–').attr('title', upd)
                .toggleClass('is-warn', /available|update[s]? to|reboot/i.test(upd) && !/check for updates/i.test(upd));
        }
        if (time) {
            root.find('[data-usd="config"]').text(time.config || '–').attr('title', time.config || '');
            root.find('[data-usd="clock"]').text(time.datetime || '–').attr('title', time.datetime || '');
        }
        this.paintUpdate(root);
        if (!info && !time && !this.infoAt) {
            root.find('[data-usd="host"]').text(T('noAccess', 'not available'));
        }
    }

    /* dev logs: a way in from the dashboard, and whether they are recording */
    paintDevlogs(root) {
        const T = (k, f) => this.t(k, f);
        const D = window.UniSense && window.UniSense.devlog;
        const on = !!(D && typeof D.on === 'function' && D.on());
        root.find('[data-usd="devlogs"]').toggleClass('is-rec', on);
        root.find('[data-usd="devlogs-state"]').text(on ? T('devlogsOn', 'Recording') : T('devlogsOff', 'Off: record when something misbehaves'));
    }

    /* UniSense's own version and the one-click update (shared with the top bar) */
    paintUpdate(root) {
        this.paintDevlogs(root);
        const T = (k, f) => this.t(k, f);
        const U = window.UniSense && window.UniSense.update;
        const ver = root.find('[data-usd="uni-ver"]');
        const sub = root.find('[data-usd="uni-sub"]');
        const btn = root.find('[data-usd="uni-go"]');
        const box = root.find('[data-usd="uni"]');
        if (!U) {
            ver.text('–');
            return;
        }
        if (!this.updSub) {
            this.updSub = true;
            U.on(() => this.paintUpdate(root));
            btn.on('click', (e) => {
                e.preventDefault();
                if (U.view().mode === 'idle' && U.check) {
                    U.check();             // up to date or never checked: ask GitHub now
                } else {
                    U.press(e.currentTarget);
                }
            });
        }
        const st = U.state() || {};
        const v = U.view();
        ver.text((window.UniSense && window.UniSense.version) || st.current || '–');
        box.removeClass('is-new is-busy is-ok is-bad');
        btn.prop('hidden', true).prop('disabled', false).removeClass('is-confirm is-check');
        if (v.mode === 'available' || v.mode === 'confirm') {
            box.addClass('is-new');
            sub.text(`${v.version} ${T('available', 'available')}`);
            btn.prop('hidden', false).toggleClass('is-confirm', v.mode === 'confirm')
                .text(v.mode === 'confirm' ? T('confirmUpdate', 'Click again to update') : `${T('updateTo', 'Update to')} ${v.version}`);
        } else if (v.mode === 'running') {
            box.addClass('is-busy');
            sub.text(v.text || T('updating', 'Updating…'));
        } else if (v.mode === 'done') {
            box.addClass('is-ok');
            sub.text(`${T('updatedTo', 'Updated to')} ${v.version}`);
            btn.prop('hidden', false).text(T('reload', 'Reload the page')).off('click.reload').one('click.reload', () => window.location.reload());
        } else if (v.mode === 'failed') {
            box.addClass('is-bad');
            sub.text(v.text || T('updateFailed', 'Update failed'));
        } else {
            const checking = U.checking && U.checking();
            const when = U.checkedAgo ? U.checkedAgo() : '';
            sub.text(checking ? T('updChecking', 'checking…') :
                (st.error ? T('cantCheck', 'could not check for updates') : (st.current ? T('upToDate', 'up to date') : '')) +
                (when ? ' · ' + when : ''));
            sub.attr('title', st.error || '');
            if (st.current && U.check) {
                btn.prop('hidden', false).prop('disabled', !!checking).addClass('is-check').text(T('checkNow', 'Check now'));
            }
        }
    }

    static speed(media) {
        const m = String(media || '');
        if (/no carrier/i.test(m)) {
            return { text: 'no cable', down: true };
        }
        const g = m.match(/(\d+(?:\.\d+)?)\s*G(?:base|bE)/i);
        if (g) {
            return { text: `${+g[1]} Gbps` };
        }
        const b = m.match(/(\d+)base/i);
        if (b) {
            const n = +b[1];
            return { text: n >= 1000 ? `${n / 1000} Gbps` : `${n} Mbps` };
        }
        return { text: m.replace(/\s*<.*$/, '').replace(/^Ethernet\s+/i, '').trim() };
    }

    async ifTick(root) {
        const T = (k, f) => this.t(k, f);
        const d = await this.get('/api/interfaces/overview/interfaces_info');
        const rows = d && Array.isArray(d.rows) ? d.rows : null;
        const list = root.find('[data-usd="ifs"]');
        if (!rows) {
            list.html(`<span class="usd-none">${T('noAccess', 'not available')}</span>`);
            return;
        }
        const shown = rows.filter((x) => x && x.config && x.enabled !== false && !(x.config.virtual === '1') &&
            x.identifier !== 'lo0' && !/^lo\d/.test(x.device || ''));
        const up = shown.filter((x) => x.status === 'up').length;
        root.find('[data-usd="if-count"]').prop('hidden', !shown.length).text(`${up} / ${shown.length} ${T('up_', 'up')}`);
        const keep = {};
        list.children('[data-if]').each((i, el) => {
            keep[el.getAttribute('data-if')] = el;
        });
        const frag = shown.map((x) => {
            const sp = UnisenseInternet.speed(x.media || x.cell_mode);
            const isUp = x.status === 'up' && !sp.down;
            const addr = [x.addr4, x.addr6].filter(Boolean);
            const html = `<a class="usd-row usd-if ${isUp ? 'is-up' : 'is-down'}" role="listitem" data-if="${this.esc(x.identifier)}" href="/interfaces.php?if=${encodeURIComponent(x.identifier)}">` +
                `<i class="usd-dot" title="${this.esc(x.status)}"></i>` +
                `<span class="usd-name"><b>${this.esc(x.description || x.identifier)}</b><small>${this.esc(x.device || '')}${x.vlan_tag ? ' · VLAN ' + this.esc(x.vlan_tag) : ''}</small></span>` +
                `<span class="usd-addr" title="${this.esc(addr.join('\n'))}">${this.esc(addr[0] || '–')}${addr.length > 1 ? '<small>' + this.esc(addr[1]) + '</small>' : ''}</span>` +
                `<span class="usd-speed">${this.esc(sp.text || '–')}</span>` +
                `<span class="usd-rates" data-ifr="${this.esc(x.identifier)}"><em class="is-dl">↓ –</em><em class="is-ul">↑ –</em></span>` +
                `<span class="usd-err" data-ife="${this.esc(x.identifier)}" hidden></span></a>`;
            return html;
        });
        const prevRates = {};
        list.find('[data-ifr]').each((i, el) => {
            prevRates[el.getAttribute('data-ifr')] = el.innerHTML;
        });
        list.html(frag.join('') || `<span class="usd-none">${T('noIfs', 'No interfaces')}</span>`);
        Object.keys(prevRates).forEach((k) => list.find(`[data-ifr="${k}"]`).html(prevRates[k]));
        this.ifRates();
    }

    startIfRates() {
        const want = this.has('interfaces') && this.visible !== false;
        if (want && !this.ifTimer) {
            this.ifTimer = setInterval(() => this.ifRates(), 3000);
        } else if (!want && this.ifTimer) {
            clearInterval(this.ifTimer);
            this.ifTimer = null;
            this.ifPrev = null;
        }
    }

    /* live in and out per interface, from the core's interface counters */
    async ifRates() {
        const root = $(`#usi-${this.id}`);
        const S = window.UniSenseSpeed;
        const d = S ? await S.counters(2500) : await this.get('/api/diagnostics/traffic/interface');
        if (!d || !d.interfaces) {
            return;
        }
        const fmt = (b) => (S ? S.fmtBits(b) : Math.round(b) + ' b/s');
        const now = (+d.time || Date.now() / 1000) * 1000;        // when they were read, which can be a moment ago
        const prev = this.ifPrev;
        if (prev && now <= prev.t) {
            return;
        }
        this.ifPrev = { t: now, v: d.interfaces };
        Object.keys(d.interfaces).forEach((k) => {
            const c = d.interfaces[k] || {};
            const errs = (parseInt(c['input errors'], 10) || 0) + (parseInt(c['output errors'], 10) || 0);
            root.find(`[data-ife="${k}"]`).prop('hidden', !errs).text(errs ? `${errs.toLocaleString()} ${this.t('errors', 'errors')}` : '')
                .attr('title', errs ? `${this.t('inErr', 'in')} ${c['input errors']} · ${this.t('outErr', 'out')} ${c['output errors']}` : '');
            if (!prev || !prev.v[k]) {
                return;
            }
            const dt = Math.max(0.5, (now - prev.t) / 1000);
            const p = prev.v[k];
            const rate = (a, b) => {
                const x = (+a || 0) - (+b || 0);
                return x >= 0 ? x * 8 / dt : 0;
            };
            const rx = rate(c['bytes received'], p['bytes received']);
            const tx = rate(c['bytes transmitted'], p['bytes transmitted']);
            root.find(`[data-ifr="${k}"]`).html(`<em class="is-dl">↓ ${fmt(rx)}</em><em class="is-ul">↑ ${fmt(tx)}</em>`);
        });
    }

    async gwTick(root) {
        const T = (k, f) => this.t(k, f);
        const d = await this.get('/api/routing/settings/search_gateway');
        const list = root.find('[data-usd="gws"]');
        const rows = d && Array.isArray(d.rows) ? d.rows : null;
        if (!rows) {
            list.html(`<span class="usd-none">${T('noAccess', 'not available')}</span>`);
            return;
        }
        if (!rows.length) {
            list.html(`<a class="usd-none" href="/ui/routing/configuration">${T('noGws', 'No gateways set up')}</a>`);
            return;
        }
        list.html(rows.map((g) => {
            const st = String(g.status || '').toLowerCase();
            const cls = st.includes('offline') || st === 'down' ? 'is-down' : (st.startsWith('online') || st === 'none' ? 'is-up' : 'is-warn');
            const delay = g.delay && g.delay !== '~' ? g.delay : '–';
            const loss = g.loss && g.loss !== '~' ? g.loss : '–';
            return `<a class="usd-row usd-gw ${cls}" role="listitem" href="/ui/routing/configuration" title="${this.esc(g.status)}">` +
                `<i class="usd-dot"></i><span class="usd-name"><b>${this.esc(g.name)}${g.defaultgw ? ` <em class="usd-tag">${T('default', 'default')}</em>` : ''}</b>` +
                `<small>${this.esc(g.gateway || g.address || '')}</small></span>` +
                `<span class="usd-num"><b>${this.esc(delay)}</b><small>${T('latencyShort', 'latency')}</small></span>` +
                `<span class="usd-num"><b>${this.esc(loss)}</b><small>${T('lossShort', 'loss')}</small></span>` +
                `<span class="usd-state">${this.esc(g.status || '')}</span></a>`;
        }).join(''));
    }

    async svcTick(root) {
        const T = (k, f) => this.t(k, f);
        const box = root.find('[data-usd="svcs"]');
        // asking every service takes the firewall two seconds of work: every two minutes is enough
        if (box.children('.usd-svc').length && Date.now() - (this.svcAt || 0) < 115000) {
            return;
        }
        this.svcAt = Date.now();
        const d = await this.get('/api/core/service/search');
        const rows = d && Array.isArray(d.rows) ? d.rows.slice() : null;
        if (!rows) {
            box.html(`<span class="usd-none">${T('noAccess', 'not available')}</span>`);
            return;
        }
        const stopped = rows.filter((x) => !x.running);
        rows.sort((a, b) => (a.running ? 1 : 0) - (b.running ? 1 : 0) || String(a.description).localeCompare(String(b.description)));
        root.find('[data-usd="svc-count"]').prop('hidden', !rows.length).toggleClass('is-bad', stopped.length > 0)
            .text(stopped.length ? `${stopped.length} ${T('stopped', 'stopped')}` : `${rows.length} ${T('running', 'running')}`);
        box.html(rows.map((x) => `<a class="usd-svc ${x.running ? 'is-up' : 'is-down'}" href="/ui/core/service" title="${this.esc(x.description)} (${x.running ? T('running', 'running') : T('stopped', 'stopped')})">` +
            `<i class="usd-dot"></i>${this.esc(x.description || x.name)}</a>`).join('') || `<span class="usd-none">${T('noSvcs', 'No services')}</span>`);
    }

    async mbufTick(root) {
        const d = await this.get('/api/diagnostics/system/system_mbuf');
        const m = d && d['mbuf-statistics'];
        const el = root.find('[data-usi="mbuf"]');
        if (!m) {
            el.prop('hidden', true);
            return;
        }
        const cur = parseInt(m['cluster-total'], 10) || 0;
        const max = parseInt(m['cluster-max'], 10) || 0;
        const pct = max ? cur / max * 100 : 0;
        el.prop('hidden', false).attr('title', `${cur.toLocaleString()} / ${max.toLocaleString()} ${this.t('clusters', 'clusters')}`);
        el.find('b').text(max ? `${pct < 1 ? pct.toFixed(1) : Math.round(pct)}%` : '–');
        el.find('.usi-meter > i').css('width', Math.min(100, Math.max(pct, 1.5)) + '%');
        el.toggleClass('is-hot', pct >= 80);
    }

    /* the big numbers glide to their new value */
    tween(key, to) {
        const el = $(`#usi-${this.id} [data-usi="${key}"]`)[0];
        if (el) {
            window.UniSenseSpeed.glide(el, to);
        }
    }

    async onWidgetTick() {
        // the dashboard fits the card to its content when this is done, so all of it is waited for
        await Promise.all([this.systemTick(), this.extrasTick(), this.internetTick()]);
    }

    async internetTick() {
        if (this.sections.indexOf('internet') === -1 && this.sections.indexOf('firewall') === -1) {
            return;
        }
        let d = null;
        try {
            d = await this.ajaxCall('/api/unisense/internet/status');
        } catch (e) {
            d = null;
        }
        const root = $(`#usi-${this.id}`);
        const T = (k, f) => this.t(k, f);
        const S = window.UniSenseSpeed || { fmtBytes: (b) => b + ' B', fmtBits: (b) => b + ' b/s', fmtDur: (s) => s + ' s' };
        const esc = safe;
        const note = root.find('.usi-note');
        if (!d || !d.ok) {
            note.text(T('unavailable', 'Internet health is not available') + (d && d.error ? ': ' + d.error : '')).prop('hidden', false);
            root.find('.usi-grade').text('–');
            return;
        }
        note.prop('hidden', !(d.note || d.collecting)).text(d.note || T('collecting', 'Collecting: the 24-hour figures fill in over the next hours.'));
        const wan = d.wan || {};
        this.wanKey = wan.if || '';
        const h = d.health || {};
        const grade = h.grade || 'unknown';
        const hero = root.find('.usi-hero');
        hero.removeClass('is-excellent is-good is-online is-unstable is-down is-unknown').addClass('is-' + grade);
        root.find('.usi-grade').text(grade === 'unknown' ? T('checking', 'Checking…') : T('g_' + grade, (S.GRADES || {})[grade] || grade));
        const bits = [wan.name || wan.dev || ''];
        if (wan.gateway && wan.gateway !== wan.name) {
            bits.push(wan.gateway);
        }
        if (wan.monitored === false) {
            bits.push(T('notMonitored', 'gateway monitoring is off'));
        }
        if (h.delay !== null && h.delay !== undefined) {
            bits.push(`${h.delay} ms`);
        }
        if (h.jitter !== null && h.jitter !== undefined) {
            bits.push(`± ${h.jitter} ms`);
        }
        if (h.loss !== null && h.loss !== undefined) {
            bits.push(`${h.loss}% ${T('lossShort', 'loss')}`);
        }
        root.find('.usi-hero-sub').text(bits.filter(Boolean).join(' · '));
        root.find('.usi-hero-since').text(h.since ? `${T('for', 'for')} ${S.fmtDur(d.now - h.since)}` : '');

        const day = d.day || {};
        const set = (k, main, sub, cls) => {
            const el = root.find(`[data-usi="${k}"]`);
            el.find('b').text(main);
            el.find('span').text(sub || '');
            el.removeClass('is-warn is-crit is-good').addClass(cls || '');
        };
        const clock = (ts) => ts ? new Date(ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '';
        set('data', S.fmtBytes(day.rx), `↑ ${S.fmtBytes(day.tx)} ${T('upShort', 'up')}`);
        const tot = d.total;
        if (tot) {
            const day0 = tot.since ? new Date(tot.since * 1000).toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' }) : '';
            set('alltime', S.fmtBytes(tot.rx), `↑ ${S.fmtBytes(tot.tx)} ${T('upShort', 'up')} · ${T('since', 'since')} ${day0}`);
            root.find('[data-usi="alltime"]').attr('title', (tot.source === 'history' ?
                T('allTimeHistory', 'Since %s, from Reporting › Health history') : T('allTimeOwn', 'Since %s, counted by UniSense')).replace('%s', day0));
        } else {
            set('alltime', '–', T('allTimeSoon', 'starts with the next sample'));
        }
        set('peak', S.fmtBits((day.peak_rx || {}).bps), (day.peak_rx || {}).t ? `${T('at', 'at')} ${clock(day.peak_rx.t)} · ${T('minuteAvg', '1-min avg')}` : '');
        if (day.delay_avg !== null && day.delay_avg !== undefined) {
            const load = day.busy || {};
            const slow = load.verdict === 'lots' || load.verdict === 'some';
            set('latency', `${day.delay_avg} ms`, slow ? T('pingBusy', '%s ms while the line is busy').replace('%s', Math.round(load.ms)) : h.delay !== null && h.delay !== undefined ? `${T('now', 'now')} ${h.delay} ms · ${T('avg24', 'average, 24 h')}` : T('avg24', 'average, 24 h'), load.verdict === 'lots' ? 'is-warn' : '');
        } else {
            set('latency', '–', wan.monitored === false ? T('turnOnMonitor', 'turn on gateway monitoring') : T('avg24', 'average, 24 h'));
        }
        const jit = h.jitter !== null && h.jitter !== undefined;
        set('jitter', jit ? `± ${h.jitter} ms` : '–', jit ? T('jitterSub', 'how much the ping varies now') : '');
        const lossMin = day.loss_minutes || 0;
        set('loss', lossMin ? `${day.loss_avg}%` : T('clean', 'None'), lossMin ? `${lossMin} ${T('minWithLoss', 'min with loss')} · ${T('max', 'max')} ${day.loss_max}%` : T('noLoss', 'no packets lost'),
            lossMin ? 'is-warn' : 'is-good');
        const outs = Array.isArray(day.outages) ? day.outages : [];
        set('outages', String(outs.length), outs.length ? `${S.fmtDur(day.outage_secs)} ${T('total', 'in total')} · ${T('last', 'last')} ${clock(outs[outs.length - 1].from)}` : T('noOutage', 'always online'),
            outs.length ? 'is-crit' : 'is-good');
        const sys = d.system || {};
        set('uptime', sys.uptime ? S.fmtDur(sys.uptime) : '–', sys.boot ? `${T('since', 'since')} ${new Date(sys.boot * 1000).toLocaleString([], { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })}` : '');

        /* hour by hour: the data as two lines, and below them the worst state of each hour */
        const hours = Array.isArray(day.hours) ? day.hours : [];
        const CH = await chart();
        const state = (x) => (!x.n ? 'none' : x.state === 2 ? 'bad' : x.state === 1 || x.loss > 0 ? 'warn' : 'ok');
        const end = hours.length - 1;
        root.find('.usi-hours').html(CH && hours.length ? CH.lines({
            id: 'usi-' + this.id, sofar: true, label: `${T('day', 'Last 24 hours')}: ↓ ${S.fmtBytes(day.rx)} ↑ ${S.fmtBytes(day.tx)}`,
            series: [{ cls: 'is-1', vals: hours.map((x) => (x.n ? x.rx : null)), area: true }, { cls: 'is-2', vals: hours.map((x) => (x.n ? x.tx : null)) }],
            y: (v) => S.fmtBytes(v).replace('.0 ', ' '),
            strip: (i) => 'is-' + state(hours[i]),
            tip: (i) => {
                const x = hours[i], st = state(x);
                return `<b>${esc(clock(x.t))} – ${esc(i === end ? T('now', 'now') : clock(x.t + 3600))}</b>` + (x.n ? CH.row('is-1', S.fmtBytes(x.rx), T('down', 'Download')) + CH.row('is-2', S.fmtBytes(x.tx), T('up', 'Upload')) +
                    (st === 'ok' ? '' : CH.row('is-' + st, st === 'bad' ? T('downKey', 'Down') : T('unstable', 'Unstable'), x.loss ? `${T('max', 'max')} ${x.loss}% ${T('lossShort', 'loss')}` : '')) :
                    `<span>${esc(T('noData', 'no data'))}</span>`);
            },
            ticks: hours.map((x, i) => [i, i === end ? T('now', 'now') : clock(x.t)]).filter((x) => x[0] === end || (x[0] % 6 === 0))
        }) : '');

        /* the firewall */
        const fw = d.firewall || {};
        const pct = fw.limit ? (fw.states / fw.limit * 100) : 0;
        root.find('[data-usi="states"] b').text(fw.states !== null && fw.states !== undefined ? Number(fw.states).toLocaleString() : '–')
            .attr('title', fw.limit ? `${pct < 0.1 ? '<0.1' : pct.toFixed(1)}% ${T('ofLimit', 'of the limit')} (${Number(fw.limit).toLocaleString()})` : '');
        root.find('[data-usi="states"] .usi-meter > i').css('width', Math.min(100, Math.max(pct, 1.5)) + '%');
        root.find('[data-usi="newps"] b').text(fw.new_per_s !== null && fw.new_per_s !== undefined ? Number(fw.new_per_s).toLocaleString(undefined, { maximumFractionDigits: 1 }) : '–');
        root.find('[data-usi="blocked"] b').text(Number(fw.blocked_24h || 0).toLocaleString());
    }

    onVisibilityChanged(visible) {
        [this.graph, this.cpuGraph].forEach((g) => {
            if (g) {
                g.visible = visible;
                g.loop();
            }
        });
        if (visible && this.sections.indexOf('system') !== -1) {
            this.startCpu();
        } else if (!visible) {
            this.closeEventSource();
        }
        this.visible = visible;
        this.startIfRates();
    }

    onWidgetClose() {
        if (this.stopPoll) {
            this.stopPoll();
        }
        [this.graph, this.cpuGraph].forEach((g) => {
            if (g) {
                g.destroy();
            }
        });
        clearInterval(this.ifTimer);
        this.ifTimer = null;
        if (this.unfit) {
            this.unfit();
        }
        super.onWidgetClose();
    }
}
