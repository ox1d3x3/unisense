/*
 * UniSense for OPNsense: the UniSense Dashboard card (widget id: unisenseinternet)
 * (c) Ox1d3x3, BSD 2-Clause License
 *
 * Panels: how your Internet is doing (a health grade, the live speed, the last 24
 * hours), the system (CPU live, memory, disk, temperatures), Shield, the ten devices
 * that used most data, the ten countries your network talks to most, what happened
 * lately, the firewall, the ports (interfaces and gateways), the services and about
 * this firewall (with UniSense's one-click update).
 * Panels stand in as many columns as fit (arrange()): each in the shortest one, so
 * nothing is stretched and nothing is left empty. "Customise" moves, removes and adds
 * back panels and the single boxes in them; the dashboard keeps it.
 * The live graph polls the core's interface counters every second; the Internet
 * figures come from /api/unisense/internet/status, the system from the core's
 * own endpoints (the same ones its CPU, Memory, Disk and Thermal widgets use).
 */

const LIB = 3;              /* the speedgraph.js interface this card needs */

/* the shared files, kept by the browser until UniSense itself is another version */
const stamp = () => (window.UniSense && window.UniSense.version) || Date.now();

/* the shared chart (js/unisense/chart.js), once for the whole dashboard; without it the card goes on, without the chart */
const chart = () => {
    window.UniSenseChartReady = window.UniSenseChartReady || import('/ui/js/unisense/chart.js?v=1.' + stamp()).catch(() => null);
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
   measures again: no blank space, nothing cut off, no scrolling inside the card. A height saved on the
   day the card was dragged is not a limit: what is in the card changes with the screen and the day. */
const fit = (el) => {
    let timer = null;
    let was = '';
    const item = el.closest('.grid-stack-item');
    const seen = new ResizeObserver(() => {
        clearTimeout(timer);
        timer = setTimeout(() => {
            const grid = item && item.closest('.grid-stack') && item.closest('.grid-stack').gridstack;
            const now = item ? Math.round(el.offsetHeight / 3) + '/' + Math.round(item.offsetHeight / 3) : '';
            if (!grid || !el.offsetHeight || now === was || item.matches('.ui-resizable-resizing, .ui-draggable-dragging')) {
                return;
            }
            if (item.gridstackNode && typeof item.gridstackNode.sizeToContent === 'number') {
                item.gridstackNode.sizeToContent = true;
            }
            grid.resizeToContent(item);
            was = Math.round(el.offsetHeight / 3) + '/' + Math.round(item.offsetHeight / 3);
        }, 200);
    });
    seen.observe(el);
    if (item) {
        seen.observe(item);
    }
    return () => {
        clearTimeout(timer);
        seen.disconnect();
    };
};

export default class UnisenseInternet extends BaseWidget {
    static get ALL() {
        return ['internet', 'system', 'shield', 'netmap', 'countries', 'interfaces', 'activity', 'firewall', 'services', 'info'];
    }

    /* the panels that came after 1.59: a card saved before shows them, each behind the one named here */
    static get ADDED() {
        return { countries: 'netmap', activity: 'countries' };
    }

    /* boxes that say what another box already says: there to add, not shown until you do */
    static get SPARE() {
        return ['jitter', 'uptime', 'clock'];
    }

    /* the stock widgets each section already shows ("Tidy my dashboard" offers to remove them) */
    static get COVERS() {
        return {
            traffic: ['internet', 'Traffic Graph'], cpu: ['system', 'CPU'], memory: ['system', 'Memory'], disk: ['system', 'Disk'],
            swap: ['system', 'Swap'], thermalsensors: ['system', 'Thermal Sensors'], systeminformation: ['info', 'System Information'],
            interfaces: ['interfaces', 'Interfaces'], interfacestatistics: ['interfaces', 'Interface Statistics'],
            gateways: ['interfaces', 'Gateways'], services: ['services', 'Services'], firewallstates: ['firewall', 'Firewall States'],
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
        this.off = UnisenseInternet.SPARE.slice();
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

    /* what the gear knows, and what only Customise does: OPNsense saves what this answers */
    async getWidgetConfig(...args) {
        const cfg = await super.getWidgetConfig(...args);
        const saved = (this.config && this.config.widget) || {};
        ['off', 'known'].forEach((k) => {
            if (Array.isArray(saved[k])) {
                cfg[k] = saved[k].slice();
            }
        });
        return cfg;
    }

    keep() {
        this.setWidgetConfig({ parts: this.sections.slice(), density: this.density, graph: this.style, off: this.off.slice(), known: UnisenseInternet.ALL.slice() });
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
                    countries: T('secCountries', 'Countries: the ten you connect to most'), activity: T('secActivity', 'Activity: what happened lately'),
                    info: T('secInfo', 'About this firewall: versions, updates, clock'), interfaces: T('secInterfaces', 'Interfaces and gateways'),
                    services: T('secServices', 'Services'), firewall: T('secFirewall', 'Firewall') }),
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
        if (options && this.config) {
            /* the gear sends back only what it shows: what Customise removed stays removed */
            this.setWidgetConfig(Object.assign({}, options, { off: this.off.slice(), known: UnisenseInternet.ALL.slice() }));
        }
        this.applyConfig(options ? Object.assign({}, options, { off: this.off.slice(), known: UnisenseInternet.ALL.slice() }) : await this.getWidgetConfig());
    }

    applyConfig(cfg) {
        const root = $(`#usi-${this.id}`);
        const saved = (this.config && this.config.widget) || {};
        this.sections = UnisenseInternet.pick(cfg, saved);
        const known = Array.isArray(cfg.known) ? cfg.known : null;
        this.off = Array.isArray(cfg.off) ? cfg.off.filter((x) => /^[a-z0-9]+$/.test(x)) : UnisenseInternet.SPARE.slice();
        if (!known && Array.isArray(saved.parts) && saved.parts.length && 'density' in saved && saved.parts.indexOf('gateways') === -1 && saved.parts.indexOf('interfaces') !== -1) {
            this.off.push('gws');           // the gateways were a panel of their own, and hidden
        }
        /* an order arranged in this browser before 1.41, on a card never arranged since: carried over once */
        const old = UnisenseInternet.savedOrder();
        const deflt = UnisenseInternet.ALL.filter((x) => this.sections.indexOf(x) !== -1);
        if (old.length && this.config && JSON.stringify(this.sections) === JSON.stringify(deflt)) {
            const moved = old.filter((x) => this.sections.indexOf(x) !== -1);
            this.sections = moved.concat(this.sections.filter((x) => moved.indexOf(x) === -1));
            if (JSON.stringify(this.sections) !== JSON.stringify(deflt)) {
                this.keep();
            }
        }
        /* 25.7/26.1 stored the gear's choices wrongly before 1.32: anything unknown is the default */
        this.style = ['spikes', 'bars', 'smooth'].indexOf(cfg.graph) !== -1 ? cfg.graph : 'spikes';
        this.density = cfg.density === 'compact' ? 'compact' : 'expanded';
        if (this.config && !known) {
            /* a card saved by an older UniSense: write what it now shows into its own settings, so the
               gear, the dashboard's Save and the next load all agree */
            this.keep();
        }
        root.toggleClass('is-compact', this.density === 'compact');
        root.find('[data-usd-sec]').each((i, el) => {
            el.hidden = this.sections.indexOf(el.getAttribute('data-usd-sec')) === -1;
        });
        this.applyOff(root);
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
            return all.filter((x) => cfg.parts.indexOf(x) !== -1 || (x === 'shield' && !shieldCard) || x === 'netmap' || x in UnisenseInternet.ADDED);
        }
        const shown = cfg.parts.filter((x, i, l) => all.indexOf(x) !== -1 && l.indexOf(x) === i);
        if (!Array.isArray(cfg.known) && Array.isArray(saved.parts) && saved.parts.length) {
            Object.entries(UnisenseInternet.ADDED).forEach(([x, after]) => {
                if (shown.indexOf(x) === -1) {
                    shown.splice(shown.indexOf(after) + 1 || shown.length, 0, x);
                }
            });
        }
        return shown;
    }

    /* ---------------------------------------------------------------- columns
     * As many columns as fit, each panel in the shortest one, in your order; the last five where they
     * make the columns end closest together. What is still missing below a column goes to the panels
     * that can use it: a graph gets taller, a list breathes. */
    columns(root) {
        const box = root.find('[data-usd="secs"]')[0];
        if (!box || !box.clientWidth) {
            return;
        }
        const GAP = this.density === 'compact' ? 8 : 12;
        const W = box.clientWidth;
        const els = [...box.children].filter((x) => x.matches('[data-usd-sec]') && !x.hidden);
        const count = (w) => Math.max(1, Math.min(w >= 3200 ? 5 : 4, els.length || 1, Math.floor((w + GAP) / (440 + GAP))));
        /* a scrollbar that comes and goes must not change the number of columns */
        const n = this.colN && (count(W - 18) === this.colN || count(W + 18) === this.colN) ? this.colN : count(W);
        this.colN = n;
        root.toggleClass('is-one', n === 1).toggleClass('is-many', n > 1);
        els.forEach((x) => {
            x.style.minHeight = '';
            x.style.removeProperty('--usd-more');
            x.style.width = n > 1 ? `calc((100% - ${(n - 1) * GAP}px) / ${n})` : '';
        });
        if (n === 1) {
            box.style.height = '';
            els.forEach((x) => {
                x.style.transform = '';
                x.style.left = '';
            });
            return;
        }
        const h = els.map((x) => x.offsetHeight);
        const put = (at) => {
            const end = Array(n).fill(0);
            at.forEach((c, i) => {
                end[c] += h[i] + GAP;
            });
            return end;
        };
        const low = (end) => end.indexOf(Math.min(...end));
        const at = [];
        const end = Array(n).fill(0);
        const free = Math.min(5, Math.max(0, els.length - n));
        h.slice(0, h.length - free).forEach((x) => {
            const c = low(end);
            at.push(c);
            end[c] += x + GAP;
        });
        let best = null;
        const cost = (e) => Math.max(...e) * 1e4 + e.reduce((a, x) => a + x * x, 0) / 1e4;
        for (let k = 0; k < n ** free; k++) {
            const t = at.concat(Array.from({ length: free }, (_, i) => Math.floor(k / n ** i) % n));
            const c = cost(put(t));
            if (!best || c < best.c) {
                best = { c, t };
            }
        }
        /* a panel changes its column only when that is worth it: numbers that come and go must not make them jump */
        const key = els.map((x) => x.getAttribute('data-usd-sec')).join() + n;
        const top = (t) => Math.max(...put(t));
        const spread = (t) => top(t) - Math.min(...put(t));
        if (this.colAt && this.colAt.key === key && top(this.colAt.t) - top(best.t) < 90 && spread(this.colAt.t) - spread(best.t) < 90) {
            best.t = this.colAt.t;
        }
        this.colAt = { key, t: best.t };
        const ends = put(best.t);
        const tall = Math.max(...ends);
        const more = Array(els.length).fill(0);
        for (let c = 0; c < n; c++) {
            let gap = tall - ends[c];
            const mine = els.map((x, i) => i).filter((i) => best.t[i] === c);
            const give = (list, most) => {
                list.forEach((i, k) => {
                    const g = Math.min(Math.ceil(gap / (list.length - k)), Math.round(most(h[i])));
                    more[i] += g;
                    gap -= g;
                });
            };
            give(mine.filter((i) => els[i].querySelector('canvas')), (x) => x * .4);
            give(mine.filter((i) => els[i].querySelector('.usd-rows')), (x) => x * .3);
            give(mine.slice(-1), () => 28);
        }
        const y = Array(n).fill(0);
        els.forEach((x, i) => {
            const c = best.t[i];
            x.style.minHeight = more[i] ? h[i] + more[i] + 'px' : '';
            x.style.setProperty('--usd-more', Math.round(more[i] * .45) + 'px');
            x.style.left = `calc((100% + ${GAP}px) / ${n} * ${c})`;
            x.style.transform = `translateY(${y[c]}px)`;
            y[c] += h[i] + more[i] + GAP;
        });
        box.style.height = Math.max(...y) - GAP + 'px';
    }

    watchColumns(root) {
        const box = root.find('[data-usd="secs"]')[0];
        let raf = 0;
        this.colSeen = new ResizeObserver(() => {
            cancelAnimationFrame(raf);
            raf = requestAnimationFrame(() => this.columns(root));
        });
        this.colSeen.observe(box);
        [...box.children].forEach((x) => this.colSeen.observe(x));
    }

    /* ---------------------------------------------------------------- customise
     * Every panel can be moved (arrows, or dragged) and removed, every box in it removed; what is
     * removed waits above the panels to be added back. Kept with this dashboard: Done saves. */
    applyOrder(root) {
        const box = root.find('[data-usd="secs"]')[0];
        this.order().forEach((sec, i) => {
            const el = root.find(`[data-usd-sec="${sec}"]`)[0];
            if (el && box.children[i] !== el) {
                box.insertBefore(el, box.children[i] || null);
            }
        });
        this.columns(root);
    }

    applyOff(root) {
        root.find('[data-box]').each((i, el) => {
            el.classList.toggle('is-off', this.off.indexOf(el.getAttribute('data-box')) !== -1);
        });
    }

    secNames() {
        const T = (k, f) => this.t(k, f);
        return { internet: T('secInternetShort', 'Internet'), shield: T('shield', 'Shield'), system: T('system', 'System'),
            netmap: T('netmap', 'Network Map'), countries: T('countries', 'Top countries'), activity: T('activity', 'Activity'), info: T('about', 'About this firewall'),
            interfaces: T('ports', 'Ports and gateways'), services: T('services', 'Services'), firewall: T('firewall', 'Firewall') };
    }

    boxName(el) {
        const s = el.querySelector('small');
        return el.getAttribute('data-name') || (s ? s.textContent.trim() : el.getAttribute('data-box'));
    }

    arrange(root, on) {
        const T = (k, f) => this.t(k, f);
        this.arranging = on;
        root.toggleClass('is-arranging', on);
        root.find('[data-usd="arrange"]').html(`<i class="fa fa-${on ? 'check' : 'sliders'}" aria-hidden="true"></i> ` +
            this.esc(on ? T('done', 'Done') : T('customise', 'Customise'))).attr('aria-pressed', on ? 'true' : 'false');
        root.find('.usd-move, .usd-x').remove();
        root.find('[data-usd-sec]').attr('draggable', on ? 'true' : null);
        if (!on) {
            root.find('[data-usd="tray"]').prop('hidden', true).empty();
            if (this.orderDirty) {
                this.orderDirty = false;
                this.saveOrder(root);
            }
            this.columns(root);
            return;
        }
        const names = this.secNames();
        root.find('[data-usd-sec]').each((i, el) => {
            const sec = el.getAttribute('data-usd-sec');
            const name = this.esc(names[sec] || sec);
            $(el).prepend(`<div class="usd-move"><i class="fa fa-grip-vertical" aria-hidden="true"></i><b>${name}</b>` +
                `<button type="button" data-usd-move="-1" aria-label="${this.esc(T('moveUp', 'Move up'))}: ${name}"><i class="fa fa-arrow-up"></i></button>` +
                `<button type="button" data-usd-move="1" aria-label="${this.esc(T('moveDown', 'Move down'))}: ${name}"><i class="fa fa-arrow-down"></i></button>` +
                `<button type="button" class="is-x" data-usd-drop="${sec}" aria-label="${this.esc(T('remove', 'Remove'))}: ${name}"><i class="fa fa-xmark"></i></button></div>`);
        });
        root.find('[data-box]').each((i, el) => {
            const name = this.esc(`${T('remove', 'Remove')}: ${this.boxName(el)}`);
            $(el).append(`<button type="button" class="usd-x" data-usd-off="${this.esc(el.getAttribute('data-box'))}" aria-label="${name}" title="${name}"><i class="fa fa-xmark"></i></button>`);
        });
        this.paintTray(root);
        this.columns(root);
    }

    /* what is not on the card, ready to be added */
    paintTray(root) {
        const T = (k, f) => this.t(k, f);
        const names = this.secNames();
        const chip = (k, id, icon, text) => `<button type="button" data-usd-${k}="${this.esc(id)}"><i class="fa fa-plus" aria-hidden="true"></i>${this.esc(text)}${icon ? `<small>${this.esc(icon)}</small>` : ''}</button>`;
        const secs = UnisenseInternet.ALL.filter((x) => !this.has(x)).map((x) => chip('add', x, T('panel', 'panel'), names[x]));
        const boxes = root.find('[data-box].is-off').toArray().filter((el) => this.has($(el).closest('[data-usd-sec]').attr('data-usd-sec')))
            .map((el) => chip('on', el.getAttribute('data-box'), names[$(el).closest('[data-usd-sec]').attr('data-usd-sec')], this.boxName(el)));
        const any = secs.length + boxes.length;
        root.find('[data-usd="tray"]').prop('hidden', false).html(
            `<p>${this.esc(any ? T('trayAdd', 'Not on your dashboard. Press one to add it:') : T('trayAll', 'Everything is on your dashboard.'))}</p>` +
            (any ? `<div>${secs.concat(boxes).join('')}</div>` : '') +
            `<small>${this.esc(T('trayHow', 'Press × on a panel or a box to remove it, drag a panel or use its arrows to move it. Done saves.'))}` +
            ` <button type="button" class="usd-link" data-usd="reset">${this.esc(T('trayReset', 'Back to the standard layout'))}</button></small>`);
    }

    /* a change made in Customise: shown at once, saved with Done */
    changed(root) {
        this.keep();
        this.orderDirty = true;
        try {
            localStorage.removeItem('unisense-card-order');      // the dashboard keeps it now
        } catch (e) { /* private window */ }
        root.find('[data-usd-sec]').each((i, el) => {
            el.hidden = !this.has(el.getAttribute('data-usd-sec'));
        });
        this.applyOff(root);
        this.applyOrder(root);
        this.paintTray(root);
    }

    async customise(root, what, id) {
        const box = (x) => root.find(`[data-box="${x}"]`);
        const inside = (sec) => root.find(`[data-usd-sec="${sec}"] [data-box]`).toArray().map((x) => x.getAttribute('data-box'));
        if (what === 'off') {
            const sec = box(id).closest('[data-usd-sec]').attr('data-usd-sec');
            this.off.push(id);
            /* the last box of a panel takes the panel with it; added back, it has its boxes again */
            if (inside(sec).every((x) => this.off.indexOf(x) !== -1)) {
                what = 'drop';
                this.off = this.off.filter((x) => inside(sec).indexOf(x) === -1 || UnisenseInternet.SPARE.indexOf(x) !== -1);
                id = sec;
            }
        }
        if (what === 'drop') {
            this.sections = this.sections.filter((x) => x !== id);
        } else if (what === 'on') {
            this.off = this.off.filter((x) => x !== id);
        } else if (what === 'add') {
            this.sections = this.sections.concat(id);
        } else if (what === 'reset') {
            this.sections = UnisenseInternet.ALL.filter((x) => x !== 'shield' || !$('[id^="close-handle-unisenseshield"]').length);
            this.off = UnisenseInternet.SPARE.slice();
        }
        this.changed(root);
        if (what === 'add' || what === 'reset') {
            /* a panel that was hidden has asked for nothing yet */
            this.portsAt = this.mbufAt = this.diskAt = this.shieldAt = this.nmAt = this.landAt = this.latelyAt = this.svcAt = this.infoAt = 0;
            if (this.has('system')) {
                this.startCpu();
            }
            this.startIfRates();
            await this.onWidgetTick();
        }
        if (!this.has('system')) {
            this.closeEventSource();
        }
    }

    move(root, sec, step) {
        const i = this.sections.indexOf(sec);
        const j = i + step;
        if (i < 0 || j < 0 || j >= this.sections.length) {
            return;
        }
        this.moveTo(root, sec, j);
        const btn = root.find(`[data-usd-sec="${sec}"] [data-usd-move="${step}"]`)[0];
        if (btn) {
            btn.focus();
        }
    }

    moveTo(root, sec, j) {
        const rest = this.sections.filter((x) => x !== sec);
        rest.splice(j, 0, sec);
        if (rest.join() !== this.sections.join()) {
            this.sections = rest;
            this.changed(root);
        }
    }

    /* a panel dragged over another takes its place */
    bindDrag(root) {
        let held = '';
        root.on('dragstart', '[data-usd-sec]', (e) => {
            held = this.arranging ? e.currentTarget.getAttribute('data-usd-sec') : '';
            if (held) {
                e.originalEvent.dataTransfer.effectAllowed = 'move';
                e.originalEvent.dataTransfer.setData('text/plain', held);
                $(e.currentTarget).addClass('is-held');
            }
        });
        root.on('dragover', '[data-usd="secs"]', (e) => held && e.preventDefault());
        root.on('drop', '[data-usd="secs"]', (e) => {
            const over = $(e.target).closest('[data-usd-sec]').attr('data-usd-sec');
            if (held) {
                e.preventDefault();
                if (over && over !== held) {
                    this.moveTo(root, held, this.sections.indexOf(over));
                }
            }
        });
        root.on('dragend', '[data-usd-sec]', () => {
            held = '';
            root.find('.is-held').removeClass('is-held');
        });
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
            ok = !!me && me.widget && JSON.stringify([me.widget.parts, me.widget.off]) === JSON.stringify([this.sections, this.off]);
        }
        const box = root.find('[data-usd="tidy-ask"]');
        box.prop('hidden', false).html(ok ? `<p class="is-ok"><i class="fa fa-check"></i> ${this.esc(T('orderSaved', 'Saved with this dashboard.'))}</p>` :
            `<p>${this.esc(T('orderUnsaved', 'Press the dashboard\'s Save button to keep this.'))}</p>`);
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

    /* names: yours, then the lease's, then the maker's, in words */
    static maker(v) {
        const s = String(v || '').replace(/[\s,.]*\b(co|ltd|inc|llc|gmbh|corp|corporation|incorporated|limited|company|s\.?a|b\.?v)\b\.?(?=$|[\s,.])/gi, '').replace(/[\s,.]+$/, '');
        return s === s.toUpperCase() ? s.toLowerCase().replace(/(^|[\s-])\S/g, (c) => c.toUpperCase()) : s;
    }

    static icon(text) {
        const hit = [
            [/iphone|android|pixel|galaxy|oneplus|redmi|xiaomi|huawei|oppo|vivo|motorola|phone/, 'mobile-screen-button'], [/ipad|tablet|kindle/, 'tablet-screen-button'],
            [/macbook|laptop|thinkpad|notebook|surface/, 'laptop'], [/xbox|playstation|ps[345]\b|nintendo|switch-?oled|steam-?deck|sony interactive/, 'gamepad'],
            [/\btv\b|roku|chromecast|shield|bravia|webos|hisense|tcl/, 'tv'], [/sonos|homepod|echo|alexa|speaker/, 'volume-high'],
            [/printer|laserjet|officejet|epson|brother|canon/, 'print'], [/synology|qnap|\bnas\b|truenas|unraid|zimaos|casaos|diskstation/, 'hard-drive'],
            [/\bcam|camera|hikvision|dahua|reolink|doorbell|nvr/, 'video'], [/\bap\b|access[- ]?point|unifi|ubiquiti|openwrt|uniwrt|u6-/, 'wifi'],
            [/espressif|tuya|shelly|sonoff|tasmota|hue|smart|esp32/, 'lightbulb'], [/proxmox|esxi|vmware|server|docker|raspberry/, 'server'],
            [/desktop|-pc\b|\bpc\b|workstation|giga-?byte|asus|micro-star|\bmsi\b|asrock/, 'desktop']
        ].filter((x) => x[0].test(String(text || '').toLowerCase()))[0];
        return hit ? hit[1] : 'circle-nodes';
    }

    async netmapTick(root) {
        const T = (k, f) => this.t(k, f);
        const now = Date.now();
        if (now - this.nmAt < 55000) {
            return;
        }
        this.nmAt = now;
        /* names seldom change: asked for every five minutes, and a DHCP server that is not there never again */
        const ask = (u) => (this.noLeases && this.noLeases[u] ? null : this.get(u).then((d) => {
            if (!d) {
                (this.noLeases = this.noLeases || {})[u] = true;
            }
            return d;
        }));
        if (now - (this.namesAt || 0) > 290000) {
            this.namesAt = now;
            this.names = Promise.all([this.get('/api/unisense/networkmap/search_device'), this.get('/api/unisense/profiles/get'),
                ask('/api/dnsmasq/leases/search'), ask('/api/kea/leases4/search')]);
        }
        const [arp, use, [names, prof, dns, kea]] = await Promise.all([
            this.get('/api/diagnostics/interface/get_arp'), this.get('/api/unisense/networkmap/usage'), this.names]);
        const box = root.find('[data-usd="netmap"]');
        const rows = Array.isArray(arp) ? arp : ((arp && arp.rows) || null);
        if (!rows && !(use && use.devices)) {
            box.html(`<span class="usd-none">${T('noAccess', 'not available')}</span>`);
            return;
        }
        const low = (v) => String(v || '').toLowerCase();
        const yours = {}, lease = {}, maker = {}, macOf = {}, icons = {};
        ((names && names.rows) || []).forEach((n) => {
            if (n && n.mac) {
                yours[low(n.mac)] = n.name || '';
                icons[low(n.mac)] = n.icon || '';
            }
        });
        [dns, kea].forEach((d) => ((d && d.rows) || []).forEach((l) => {
            if (l && l.hwaddr && l.hostname && l.hostname !== '*') {
                lease[low(l.hwaddr)] = String(l.hostname).replace(/\.$/, '');
            }
            if (l && l.hwaddr && l.address) {
                macOf[low(l.address)] = low(l.hwaddr);
            }
        }));
        (rows || []).forEach((a) => {
            if (a && a.mac) {
                if (a.hostname && a.hostname !== '?' && !lease[low(a.mac)]) {
                    lease[low(a.mac)] = a.hostname;
                }
                maker[low(a.mac)] = UnisenseInternet.maker(a.manufacturer);
                macOf[low(a.ip)] = low(a.mac);
            }
        });
        /* as the Network Map counts them: not the firewall's own (permanent), not expired */
        const online = rows ? new Set(rows.filter((a) => a && a.mac && a.permanent !== true && a.expired !== true).map((a) => low(a.mac))).size : null;
        const review = (prof && prof.status) || prof || {};
        const fresh = Array.isArray(review.new) ? review.new.length : 0;
        root.find('[data-usd="nm-online"]').prop('hidden', online === null).text(`${online} ${T('onlineNow', 'online')}`);
        root.find('[data-usd="nm-new"]').prop('hidden', !fresh).text(`${fresh} ${T('newShort', 'new to review')}`);
        const S = window.UniSenseSpeed;
        const CH = await chart();
        const fmt = (b) => (S ? S.fmtBytes(b) : Math.round(b / 1e6) + ' MB');
        /* data counted under an address, before its device was known, belongs to that device */
        const all = {};
        Object.entries((use && use.devices) || {}).forEach(([key, e]) => {
            const mac = key.indexOf('ip:') === 0 ? macOf[low(key.slice(3))] || low(key) : low(key);
            const x = all[mac] = all[mac] || { mac, ip: e.ip || '', d: 0, u: 0, h: Array(24).fill(0) };
            x.d += (e.day || [0, 0])[0];
            x.u += (e.day || [0, 0])[1];
            (Array.isArray(e.hours) ? e.hours : []).slice(0, 24).forEach((v, i) => {
                x.h[i] += +v || 0;
            });
        });
        const list = Object.values(all).filter((x) => x.d + x.u > 0).sort((a, b) => (b.d + b.u) - (a.d + a.u));
        const sum = list.reduce((a, x) => a + x.d + x.u, 0) || 1;
        const top = list.slice(0, 10);
        const real = (x) => (x.mac.indexOf('ip:') === 0 ? '' : x.mac);
        box.html(top.length ? `<div class="usd-cap"><small>${this.esc(T('top24', 'Most data, 24 h'))}</small><small>${this.esc(fmt(sum))} ${this.esc(T('total', 'in total'))}</small></div>` +
            '<div class="usd-rows usd-nm-top" role="list">' + top.map((x, i) => {
            const name = yours[x.mac] || lease[x.mac] || maker[x.mac] || '';
            const pct = Math.round(100 * (x.d + x.u) / sum);
            const kinds = { laptop: 'laptop', desktop: 'desktop', mobile: 'mobile-screen-button', tablet: 'tablet-screen-button', tv: 'tv', game: 'gamepad', server: 'server', nas: 'hard-drive',
                printer: 'print', camera: 'video', ap: 'wifi', switch: 'network-wired', router: 'route', iot: 'lightbulb', speaker: 'volume-high', watch: 'clock', car: 'car' };
            const icon = kinds[icons[x.mac]] || UnisenseInternet.icon(`${name} ${maker[x.mac] || ''}`);
            const sub = [name ? x.ip : '', yours[x.mac] || lease[x.mac] ? '' : T('noName', 'no name yet')].filter(Boolean).join(' · ') || real(x);
            return `<a class="usd-item" role="listitem" href="/ui/unisense/networkmap" title="${this.esc([name, x.ip, real(x), maker[x.mac]].filter(Boolean).join(' · '))}">` +
                `<em>${i + 1}</em><i class="usd-ic fa fa-${icon}" aria-hidden="true"></i><span class="usd-name"><b>${this.esc(name || x.ip || x.mac)}</b><small>${this.esc(sub)}</small></span>` +
                (CH && x.h.some((v) => v) ? CH.spark(x.h, 'is-1') : '<span></span>') +
                `<span class="usd-num"><b>${this.esc(fmt(x.d + x.u))}</b><small>↓ ${this.esc(fmt(x.d))} ↑ ${this.esc(fmt(x.u))}</small></span><span class="usd-pct">${pct < 1 ? '&lt;1' : pct}%</span></a>`;
        }).join('') + '</div>' : `<span class="usd-none">${this.esc(T('noUse', 'The data of each device is counted from now on: look again in a few minutes.'))}</span>`);
    }

    /* the ten countries your network opened most connections to (Traffic Map, counted every minute) */
    async landsTick(root) {
        const T = (k, f) => this.t(k, f);
        if (Date.now() - (this.landAt || 0) < 115000) {
            return;
        }
        this.landAt = Date.now();
        const d = await this.get('/api/unisense/trafficmap/history');
        const box = root.find('[data-usd="countries"]');
        const chip = root.find('[data-usd="land-count"]');
        if (!d || !d.ok) {
            chip.prop('hidden', true);
            box.html(`<span class="usd-none">${T('noAccess', 'not available')}</span>`);
            return;
        }
        const all = (d.countries || []).filter((c) => c && /^[A-Z]{2}$/.test(c.cc) && c.conns > 0).sort((a, b) => b.conns - a.conns || b.bytes_in - a.bytes_in);
        chip.prop('hidden', !all.length).text(`${all.length} ${T('countriesWord', 'countries')}`);
        if (!all.length) {
            box.html(`<a class="usd-none" href="/ui/unisense/trafficmap">${this.esc(T('noLands', 'Nothing counted yet. Open the Traffic Map once: it fetches the list of which address is in which country.'))}</a>`);
            return;
        }
        const S = window.UniSenseSpeed;
        const fmt = (b) => (S ? S.fmtBytes(b) : Math.round(b / 1e6) + ' MB');
        const sum = all.reduce((a, c) => a + c.conns, 0);
        let names = null;
        try {
            names = new Intl.DisplayNames([document.documentElement.lang || 'en', 'en'], { type: 'region' });
        } catch (e) { /* an older browser: the two letters do */ }
        const day = d.since ? new Date(d.since * 1000).toLocaleDateString([], { day: 'numeric', month: 'short' }) : '';
        const flagless = /^(AQ|BQ|EH)$/;
        box.html(`<div class="usd-cap"><small>${this.esc(T('mostConns', 'Most connections'))}${day ? ' ' + this.esc(T('since', 'since')) + ' ' + this.esc(day) : ''}</small></div><div class="usd-rows usd-lands" role="list">` +
            all.slice(0, 10).map((c, i) => {
                let name = c.cc;
                try {
                    name = (names && names.of(c.cc)) || c.cc;
                } catch (e) { /* not a country it knows */ }
                const pct = Math.round(100 * c.conns / sum);
                return `<a class="usd-item" role="listitem" href="/ui/unisense/trafficmap" title="${this.esc(name)}"><em>${i + 1}</em>` +
                    (flagless.test(c.cc) ? '<i class="usd-ic fa fa-globe" aria-hidden="true"></i>' : `<img class="usd-flag" src="/ui/css/unisense/flags/${c.cc}.svg" alt="" loading="lazy">`) +
                    `<span class="usd-name"><b>${this.esc(name)}</b><small>${this.esc(fmt(c.bytes_in + c.bytes_out))}</small></span>` +
                    `<span class="usd-num"><b>${this.esc(Number(c.conns).toLocaleString())}</b><small>${pct < 1 ? '&lt;1' : pct}%</small></span></a>`;
            }).join('') + '</div>');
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

    /* a small ring with its number in the middle */
    static dial(k) {
        return `<span class="usd-dial"><svg viewBox="0 0 36 36" aria-hidden="true"><circle class="is-bg" cx="18" cy="18" r="15"></circle>` +
            `<circle class="is-arc" data-usd="${k}-arc" cx="18" cy="18" r="15" pathLength="100"></circle><circle data-usd="${k}-used" cx="18" cy="18" r="15" pathLength="100"></circle></svg><b data-usd="${k}">–</b></span>`;
    }

    static turn(root, k, pct, hot) {
        const c = root.find(`[data-usd="${k}"]`);
        c.css('stroke-dasharray', `${Math.max(0, Math.min(100, pct))} 100`).toggleClass('is-hot', hot === 'hot').toggleClass('is-warm', hot === 'warm').toggleClass('is-cool', hot === 'cool').toggleClass('is-none', !(pct > 0));
    }

    getMarkup() {
        const T = (k, f) => this.t(k, f);
        return $(`
        <div class="widget-content usi" id="usi-${this.id}">
          <div class="usd-foot">
              <button type="button" class="usd-link" data-usd="tidy" hidden></button>
              <button type="button" class="usd-link" data-usd="arrange" aria-pressed="false"><i class="fa fa-sliders" aria-hidden="true"></i> ${T('customise', 'Customise')}</button>
          </div>
          <div class="usd-tidy" data-usd="tidy-ask" hidden></div>
          <div class="usd-tray" data-usd="tray" hidden></div>
          <div class="usd-secs" data-usd="secs">
          <section class="usd-sec" data-usd-sec="internet">
            <div class="usd-head"><span><i class="fa fa-globe" aria-hidden="true"></i>${T('secInternetShort', 'Internet')}</span><a class="usd-chip" href="/ui/unisense/linetest">${T('testIt', 'Speed & Ping')}</a></div>
            <a class="usi-hero" href="/ui/routing/configuration" data-usi="hero">
                <span class="usi-orb"><i class="fa fa-globe" aria-hidden="true"></i></span>
                <span class="usi-hero-main"><b class="usi-grade">…</b><small class="usi-hero-sub"></small></span>
                <span class="usi-hero-since"></span>
            </a>
            <a class="usi-lately" href="/ui/unisense/activity" data-usi="lately" hidden><i class="fa" aria-hidden="true"></i><span></span><small></small><i class="fa fa-arrow-right" aria-hidden="true"></i></a>
            <div class="usi-now" data-box="live" data-name="${T('live90', 'Last 90 seconds')}">
                <div class="usi-live">
                    <div class="usi-rate is-dl"><small><i class="fa fa-arrow-down" aria-hidden="true"></i> ${T('down', 'Download')}</small><b data-usi="rx">–</b></div>
                    <div class="usi-rate is-ul"><small><i class="fa fa-arrow-up" aria-hidden="true"></i> ${T('up', 'Upload')}</small><b data-usi="tx">–</b></div>
                </div>
                <div class="usi-graph"><canvas aria-label="${T('graph', 'Live Internet speed, the last 90 seconds')}" role="img"></canvas><span class="usi-tip" hidden></span></div>
            </div>
            <div class="usi-tiles">
                <a class="usi-tile" href="/ui/diagnostics/systemhealth" data-usi="data" data-box="data"><small>${T('data', 'Data, 24 h')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/diagnostics/systemhealth" data-usi="alltime" data-box="alltime"><small>${T('allTime', 'All time')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/diagnostics/systemhealth" data-usi="peak" data-box="peak"><small>${T('peak', 'Peak')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/unisense/networkmap#ping" data-usi="latency" data-box="latency"><small>${T('latency', 'Latency')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/routing/configuration" data-usi="jitter" data-box="jitter"><small>${T('jitter', 'Jitter')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/routing/configuration" data-usi="loss" data-box="loss"><small>${T('loss', 'Packet loss')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/unisense/activity" data-usi="outages" data-box="outages"><small>${T('outages', 'Outages, 24 h')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/core/dashboard" data-usi="uptime" data-box="uptime"><small>${T('uptime', 'Uptime')}</small><b>–</b><span></span></a>
            </div>
            <div class="usi-day" data-box="day">
                <div class="usi-day-head"><small>${T('day', 'Last 24 hours')}</small><span class="uch-legend"><span class="is-1"><i></i>${T('down', 'Download')}</span><span class="is-2"><i></i>${T('up', 'Upload')}</span><span class="is-warn"><i></i>${T('unstable', 'Unstable')}</span><span class="is-bad"><i></i>${T('downKey', 'Down')}</span></span></div>
                <div class="usi-hours"></div>
            </div>
          </section>
          <section class="usd-sec usd-system" data-usd-sec="system">
            <div class="usd-head"><span><i class="fa fa-microchip" aria-hidden="true"></i>${T('system', 'System')}</span>
                <a href="/ui/core/dashboard" class="usd-chip" data-usd="uptime" hidden></a><span class="usd-chip" data-usd="load" hidden></span></div>
            <a class="usd-cpu" href="/ui/diagnostics/activity" data-box="cpu">
                <span class="usd-top"><small>${T('cpu', 'CPU')}</small><span class="usd-temp" data-usd="temp" hidden></span></span>
                <b data-usd="cpu">–</b>
                <span class="usd-cpu-sub" data-usd="cpu-sub"></span>
                <span class="usd-sparkbox"><canvas class="usd-spark" aria-hidden="true"></canvas></span>
            </a>
            <div class="usd-grid">
                <a class="usd-tile" href="/ui/diagnostics/activity" data-box="mem">${UnisenseInternet.dial('mem')}
                    <small>${T('memory', 'Memory')}</small><span data-usd="mem-sub"></span><span data-usd="swap-sub"></span></a>
                <a class="usd-tile" href="/ui/diagnostics/systemhealth" data-box="disk">${UnisenseInternet.dial('disk')}
                    <small>${T('disk', 'Disk')}</small><span data-usd="disk-sub"></span></a>
                <a class="usd-tile" href="/ui/diagnostics/systemhealth" data-box="temps" data-usd="sensors-tile">${UnisenseInternet.dial('heat')}
                    <small>${T('temps', 'Temperatures')}</small><span data-usd="sensors"></span></a>
            </div>
          </section>
          <section class="usd-sec" data-usd-sec="shield">
            <div class="usd-head"><span><i class="fa fa-shield-halved" aria-hidden="true"></i>${T('shield', 'Shield')}</span>
                <a class="usd-chip" href="/ui/unisense/shield">${T('open', 'Open')}</a></div>
            <div class="usd-shield" data-usd="shield"><span class="usd-none">…</span></div>
          </section>
          <section class="usd-sec" data-usd-sec="netmap">
            <div class="usd-head"><span><i class="fa fa-diagram-project" aria-hidden="true"></i>${T('netmap', 'Network Map')}</span>
                <a class="usd-chip is-warn" href="/ui/unisense/shield" data-usd="nm-new" hidden></a><a class="usd-chip is-ok" href="/ui/unisense/networkmap" data-usd="nm-online" hidden></a>
                <a class="usd-chip" href="/ui/unisense/networkmap">${T('open', 'Open')}</a></div>
            <div class="usd-netmap" data-usd="netmap"><span class="usd-none">…</span></div>
          </section>
          <section class="usd-sec" data-usd-sec="countries">
            <div class="usd-head"><span><i class="fa fa-earth-americas" aria-hidden="true"></i>${T('countries', 'Top countries')}</span>
                <span class="usd-chip" data-usd="land-count" hidden></span><a class="usd-chip" href="/ui/unisense/trafficmap">${T('open', 'Open')}</a></div>
            <div class="usd-netmap" data-usd="countries"><span class="usd-none">…</span></div>
          </section>
          <section class="usd-sec" data-usd-sec="interfaces">
            <div class="usd-head"><span><i class="fa fa-ethernet" aria-hidden="true"></i>${T('ports', 'Ports and gateways')}</span><span class="usd-chip" data-usd="if-count" hidden></span></div>
            <div class="usd-rows usd-gws" data-usd="gws" role="list" data-box="gws" data-name="${T('gateways', 'Gateways')}"></div>
            <div class="usd-rows usd-ifs" data-usd="ifs" role="list" data-box="ifs" data-name="${T('interfaces', 'Interfaces')}"></div>
          </section>
          <section class="usd-sec" data-usd-sec="activity">
            <div class="usd-head"><span><i class="fa fa-clock-rotate-left" aria-hidden="true"></i>${T('activity', 'Activity')}</span>
                <a class="usd-chip" href="/ui/unisense/activity">${T('open', 'Open')}</a></div>
            <div class="usd-netmap" data-usd="activity"><span class="usd-none">…</span></div>
          </section>
          <section class="usd-sec" data-usd-sec="firewall">
            <div class="usd-head"><span><i class="fa fa-fire-flame-curved" aria-hidden="true"></i>${T('firewall', 'Firewall')}</span></div>
            <div class="usi-tiles usi-fw-row">
                <a class="usi-tile" href="/ui/diagnostics/firewall/states" data-usi="states" data-box="states"><small>${T('states', 'connections')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/diagnostics/firewall/pf_top" data-usi="newps" data-box="newps"><small>${T('newps', 'new / s')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/diagnostics/firewall/log" data-usi="blocked" data-box="blocked"><small>${T('blocked24', 'blocked, 24 h')}</small><b>–</b><span></span></a>
                <a class="usi-tile" href="/ui/diagnostics/systemhealth" data-usi="mbuf" data-box="mbuf"><small>${T('mbufs', 'mbufs used')}</small><b>–</b><span></span></a>
            </div>
          </section>
          <section class="usd-sec" data-usd-sec="services">
            <div class="usd-head"><span><i class="fa fa-gears" aria-hidden="true"></i>${T('services', 'Services')}</span>
                <a class="usd-chip" href="/ui/core/service" data-usd="svc-count" hidden></a></div>
            <div class="usd-svcs" data-usd="svcs"></div>
          </section>
          <section class="usd-sec" data-usd-sec="info">
            <div class="usd-head"><span><i class="fa fa-circle-info" aria-hidden="true"></i>${T('about', 'About this firewall')}</span></div>
            <div class="usd-info">
                <div class="usd-kv" data-box="host"><small>${T('hostName', 'Name')}</small><b data-usd="host">–</b><span data-usd="domain"></span></div>
                <a class="usd-kv" href="/ui/core/firmware" data-box="os"><small>OPNsense</small><b data-usd="os">–</b><span data-usd="base"></span></a>
                <div class="usd-kv" data-box="updates"><small>${T('updates', 'Updates')}</small><b data-usd="updates">–</b>
                    <button type="button" class="usd-uni-btn is-check" data-usd="fw-go">${T('checkNow', 'Check now')}</button></div>
                <a class="usd-kv" href="/ui/core/backup/history/this" data-box="config"><small>${T('configChanged', 'Last configuration change')}</small><b data-usd="config">–</b></a>
                <div class="usd-kv" data-box="clock"><small>${T('clock', 'Date and time')}</small><b data-usd="clock">–</b></div>
                <div class="usd-kv usd-uni" data-usd="uni" data-box="uni"><small>UniSense</small><b data-usd="uni-ver">–</b><span data-usd="uni-sub"></span>
                    <button type="button" class="usd-uni-btn" data-usd="uni-go" hidden></button></div>
                <a class="usd-kv usd-devlogs" href="/ui/unisense/devlogs" data-usd="devlogs" data-box="devlogs"><small>${T('devlogs', 'Dev logs')}</small>
                    <b data-usd="devlogs-state">${T('devlogsOff', 'Off')}</b></a>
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
                s.src = '/ui/js/unisense/speedgraph.js?v=' + LIB + '.' + stamp();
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
        ['off', 'drop', 'on', 'add'].forEach((k) => root.on('click', `[data-usd-${k}]`, (e) => {
            e.preventDefault();
            e.stopPropagation();
            this.customise(root, k, e.currentTarget.getAttribute(`data-usd-${k}`));
        }));
        root.on('click', '[data-usd="reset"]', () => this.customise(root, 'reset', ''));
        /* while customising, a box is something to move or remove, not a link */
        root.on('click', '[data-usd-sec] a', (e) => {
            if (this.arranging) {
                e.preventDefault();
            }                       // and answer nothing: jQuery takes "false" for "swallow this click"
        });
        this.bindDrag(root);
        root.on('click', '[data-usd="fw-go"]', (e) => {
            if (!this.arranging) {
                this.openFirmware(e.currentTarget);
            }
        });
        this.onFirmware = (e) => {
            this.fw = e.detail;
            this.paintFirmware(root, e.detail);
        };
        document.addEventListener('unisense:firmware', this.onFirmware);
        this.onFx = () => {                    // Appearance > Fewer live updates
            clearInterval(this.ifTimer);
            this.ifTimer = null;
            this.startIfRates();
        };
        window.addEventListener('unisense:fx', this.onFx);
        root.on('click', '[data-usd="tidy"]', () => this.tidyAsk(root));
        root.on('click', '[data-usd="tidy-no"]', () => root.find('[data-usd="tidy-ask"]').prop('hidden', true).empty());
        root.on('click', '[data-usd="tidy-go"]', () => this.tidyGo(root));
    }

    async onMarkupRendered() {
        this.bindFoot();
        this.unfit = fit(document.getElementById(`usi-${this.id}`));
        this.watchColumns($(`#usi-${this.id}`));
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
        const slow = Date.now() - (this.diskAt || 0) > 290000;       // disk and swap: every five minutes
        this.diskAt = slow ? Date.now() : this.diskAt;
        const [res, disk, swap, temp, time] = await Promise.all([
            get('/api/diagnostics/system/system_resources'), slow ? get('/api/diagnostics/system/system_disk') : null,
            slow ? get('/api/diagnostics/system/system_swap') : null, get('/api/diagnostics/system/system_temperature'),
            get('/api/diagnostics/system/system_time')
        ]);
        const pct = (a, b) => b ? Math.round(a / b * 1000) / 10 : 0;
        const gb = (mb) => mb >= 1024 ? (mb / 1024).toFixed(1) + ' GB' : Math.round(mb) + ' MB';
        const mem = res && res.memory;
        if (mem && mem.total_frmt) {
            const total = +mem.total_frmt, used = +mem.used_frmt, arc = +(mem.arc_frmt || 0);
            const usedOnly = Math.max(0, used - arc);
            const share = pct(used, total);
            root.find('[data-usd="mem"]').html(`${Math.round(share)}<small>%</small>`);
            UnisenseInternet.turn(root, 'mem-used', pct(usedOnly, total), share >= 90 ? 'hot' : '');
            UnisenseInternet.turn(root, 'mem-arc', share, '');
            root.find('[data-usd="mem-sub"]').text(`${gb(used)} / ${gb(total)}`).attr('title', arc ? `ARC ${gb(arc)}` : '');
        }
        const devs = (disk && Array.isArray(disk.devices)) ? disk.devices : [];
        const rootfs = devs.filter((x) => x.mountpoint === '/')[0] || devs[0];
        if (rootfs) {
            root.find('[data-usd="disk"]').html(`${rootfs.used_pct}<small>%</small>`);
            UnisenseInternet.turn(root, 'disk-used', +rootfs.used_pct, +rootfs.used_pct >= 85 ? 'hot' : '');
            root.find('[data-usd="disk-sub"]').text(`${rootfs.used} / ${rootfs.blocks}`).attr('title', devs.map((x) => `${x.mountpoint}: ${x.used_pct}%`).join('\n'));
        }
        const sens = Array.isArray(temp) ? temp.filter((x) => x && x.temperature !== undefined) : [];
        const cpuT = sens.filter((x) => x.type === 'cpu').map((x) => +x.temperature);
        const hot = cpuT.length ? Math.max(...cpuT) : (sens.length ? Math.max(...sens.map((x) => +x.temperature)) : null);
        const heat = (v) => (v >= 80 ? 'hot' : v >= 65 ? 'warm' : '');
        const tchip = root.find('[data-usd="temp"]');
        if (hot !== null) {
            tchip.prop('hidden', false).text(`${Math.round(hot)}°C`).toggleClass('is-hot', heat(hot) === 'hot').toggleClass('is-warm', heat(hot) === 'warm');
            const most = Math.max(...sens.map((x) => +x.temperature));
            root.find('[data-usd="heat"]').html(`${Math.round(most)}<small>°</small>`);
            UnisenseInternet.turn(root, 'heat-used', most, heat(most) || 'cool');
        }
        /* a dot for each sensor (its reading on hover), and one line for each kind */
        const kinds = {};
        sens.forEach((x) => {
            const k = x.type_translated || x.type || '';
            (kinds[k] = kinds[k] || []).push(Math.round(+x.temperature));
        });
        root.find('[data-usd="sensors"]').html(sens.length ? `<span class="usd-dots">${sens.slice(0, 32).map((x) => {
            const v = +x.temperature;
            const name = `${x.type_translated || x.type || ''} ${x.device_seq !== undefined ? x.device_seq : ''}`.trim();
            return `<i class="usd-sensor${heat(v) ? ' is-' + heat(v) : ''}" title="${safe(name)}: ${Math.round(v)}°"></i>`;
        }).join('')}</span>` + Object.entries(kinds).slice(0, 2).map(([k, l]) => {
            const a = Math.min(...l), z = Math.max(...l);
            return safe(`${k} ${a === z ? a : a + '–' + z}°`);
        }).join(' · ') : `<span class="usd-none">${this.t('noSensors', 'No sensors')}</span>`);
        let st = 0, su = 0;
        ((swap && swap.swap) || []).forEach((x) => {
            st += parseInt(x.total, 10) || 0;
            su += parseInt(x.used, 10) || 0;
        });
        if (swap) {
            root.find('[data-usd="swap-sub"]').text(st ? `${this.t('swap', 'Swap')} ${pct(su, st)}%` : '').attr('title', st ? `${gb(su / 1024)} / ${gb(st / 1024)}` : '');
        }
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
        const list = this.has('activity');
        const d = await this.get(`/api/unisense/activity/list/${list ? 7 : 1}`);
        if (list) {
            this.paintActivity(root, d);
        }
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
        /* the panel asked for a week; this line is about the last day */
        const recent = (d.events || []).filter((e) => (gone(e) ? e.end || d.now : e.t) > d.now - 86400);
        const news = recent.filter((e) => (gone(e) && (!e.end || e.end > seen)) || (e.kind === 'boot' && e.t > seen) || (e.kind === 'update' && !e.ok && e.t > seen));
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

    /* the last things that happened, in a few words each; the Activity page has the rest */
    paintActivity(root, d) {
        const T = (k, f) => this.t(k, f);
        const S = window.UniSenseSpeed;
        const box = root.find('[data-usd="activity"]');
        if (!d || !d.ok || !S) {
            box.html(`<span class="usd-none">${T('noAccess', 'not available')}</span>`);
            return;
        }
        const away = (icon, name) => (e) => [icon, 'crit', name || e.name || e.mac, e.end ? `${T('wasOffline', 'was offline for')} ${S.fmtDur(e.end - e.t)}` : `${T('isOffline', 'offline for')} ${S.fmtDur(d.now - e.t)}`];
        const says = {
            internet: away('globe', 'Internet'), ap: away('wifi'), gone: away('binoculars'),
            boot: () => ['power-off', 'warn', T('wasBooted', 'The firewall was restarted'), ''],
            'new': (e) => ['laptop', 'accent', e.name || e.mac, T('evNew', 'joined your network for the first time')],
            alert: (e) => ['triangle-exclamation', 'crit', e.name, `${T('evAlert', 'stopped from reaching a known-bad address')}${e.source ? ' · ' + e.source : ''}`],
            ids: (e) => ['magnifying-glass-chart', e.stopped ? 'warn' : 'crit', e.name || 'Suricata', e.sig],
            'list-error': (e) => ['rotate', 'warn', e.name, T('evListBad', 'block list could not be updated')],
            'list-back': (e) => ['check', 'ok', e.name, T('evListOk', 'block list is updating again')],
            'tables-error': () => ['shield-halved', 'crit', T('shield', 'Shield'), T('evTablesBad', 'block lists could not be loaded')],
            'tables-back': () => ['check', 'ok', T('shield', 'Shield'), T('evTablesOk', 'block lists are loaded again')],
            request: (e) => ['inbox', e.status === 'pending' ? 'warn' : 'accent', e.name || T('evSomeone', 'Someone'), T('evAsked', 'asked to open a blocked website')],
            update: (e) => ['circle-up', e.ok ? 'ok' : 'crit', `UniSense ${e.version || ''}`, e.ok ? T('evUpdated', 'installed') : T('updateFailed', 'Update failed')],
            wifi: (e) => ['wifi', 'accent', e.name, T('evWifi', 'Wi-Fi changed or restarted from here')]
        };
        const day = new Date(d.now * 1000).toDateString();
        const when = (ts) => {
            const x = new Date(ts * 1000);
            return x.toDateString() === day ? x.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : x.toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short' });
        };
        const rows = (d.events || []).filter((e) => e && says[e.kind]).slice(0, 7).map((e) => {
            const [icon, cls, name, text] = says[e.kind](e);
            return `<a class="usd-item is-${cls}" role="listitem" href="/ui/unisense/activity"><i class="usd-ic fa fa-${icon}" aria-hidden="true"></i>` +
                `<span class="usd-name"><b>${this.esc(name)}</b><small>${this.esc(text)}</small></span><span class="usd-when">${this.esc(when(e.t))}</span></a>`;
        });
        box.html(rows.length ? `<div class="usd-rows usd-acts" role="list">${rows.join('')}</div>` : `<span class="usd-none">${this.esc(T('quiet', 'Nothing happened in the last 7 days.'))}</span>`);
    }

    async extrasTick() {
        const root = $(`#usi-${this.id}`);
        if (!root.length) {
            return;
        }
        const jobs = [];
        if (this.has('internet') || this.has('activity')) {
            jobs.push(this.latelyTick(root));
        }
        if (this.has('info')) {
            jobs.push(this.infoTick(root));
        }
        if (this.has('interfaces')) {
            jobs.push(this.ifTick(root));
        }
        if (this.has('interfaces')) {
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
        if (this.has('countries')) {
            jobs.push(this.landsTick(root));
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
            const [own, ...rest] = String(info.name || '–').split('.');
            root.find('[data-usd="host"]').text(own).attr('title', info.name || '');
            root.find('[data-usd="domain"]').text(rest.join('.'));
            root.find('[data-usd="os"]').text(os.replace(/^OPNsense\s*/i, '').replace(/-(amd64|arm64|aarch64)$/, '') || '–');
            root.find('[data-usd="base"]').text(vers.filter((x) => x !== os).join(' · ')).attr('title', vers.join('\n'));
            const upd = String(info.updates || '');
            /* OPNsense says one of two sentences; what the update window found since is newer */
            if (!this.fw) {
                const waits = /pending|available|reboot/i.test(upd);
                this.paintFirmware(root, waits ? { kind: 'update' } : /check for updates/i.test(upd) ? { kind: 'unknown' } : { kind: 'text', text: upd });
            }
        }
        if (time) {
            /* "Thu Dec 31 14:23:03 AWST 2026": the day and the time are enough, the rest on hover */
            const short = (v) => String(v || '–').replace(/^(\w{3}) (\w{3}) +(\d+) (\d+:\d+):\d+ .*$/, '$1 $3 $2, $4');
            root.find('[data-usd="config"]').text(short(time.config)).attr('title', time.config || '');
            root.find('[data-usd="clock"]').text(short(time.datetime)).attr('title', time.datetime || '');
        }
        this.paintUpdate(root);
        if (!info && !time && !this.infoAt) {
            root.find('[data-usd="host"]').text(T('noAccess', 'not available'));
        }
    }

    /* OPNsense's own updates: what waits, and the window that installs it (js/unisense/firmware.js) */
    paintFirmware(root, u) {
        const T = (k, f) => this.t(k, f);
        const waits = u.kind === 'update' || u.kind === 'upgrade';
        const n = u.count || 0;
        root.find('[data-usd="updates"]').toggleClass('is-warn', waits).text(u.kind === 'none' ? T('fwNone', 'Up to date') : u.kind === 'upgrade' ? `${u.target} ${T('available', 'available')}` :
            waits ? (n ? `${n} ${n === 1 ? T('fwOne', 'package') : T('fwMany', 'packages')}` : T('fwWaiting', 'Available')) : u.text || T('fwUnknown', 'None waiting'));
        root.find('[data-usd="fw-go"]').toggleClass('is-check', !waits).text(waits ? T('fwSee', 'See and install') : T('checkNow', 'Check now'));
    }

    async openFirmware(btn) {
        btn.disabled = true;
        try {
            await import('/ui/js/unisense/firmware.js?v=' + stamp());
            window.UniSenseFirmware.open();
        } catch (e) {
            window.location.href = '/ui/core/firmware#checkupdate';         // OPNsense's own page does the same
        }
        btn.disabled = false;
    }

    /* dev logs: a way in from the dashboard, and whether they are recording */
    paintDevlogs(root) {
        const T = (k, f) => this.t(k, f);
        const D = window.UniSense && window.UniSense.devlog;
        const on = !!(D && typeof D.on === 'function' && D.on());
        root.find('[data-usd="devlogs"]').toggleClass('is-rec', on).attr('title', on ? '' : T('devlogsHint', 'Record when something misbehaves'));
        root.find('[data-usd="devlogs-state"]').text(on ? T('devlogsOn', 'Recording') : T('devlogsOff', 'Off'));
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
        if (Date.now() - (this.portsAt || 0) < 55000) {
            return;                 // a whole ifconfig on the firewall: once a minute; the speeds beside the names are live
        }
        this.portsAt = Date.now();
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
        const frag = shown.map((x) => {
            const sp = UnisenseInternet.speed(x.media || x.cell_mode);
            const isUp = x.status === 'up' && !sp.down;
            const addr = [x.addr4, x.addr6].filter(Boolean);
            const sub = [x.device || '', x.vlan_tag ? `VLAN ${x.vlan_tag}` : '', sp.text].filter(Boolean).join(' · ');
            const html = `<a class="usd-item usd-if ${isUp ? 'is-up' : 'is-down'}" role="listitem" data-if="${this.esc(x.identifier)}" href="/interfaces.php?if=${encodeURIComponent(x.identifier)}">` +
                `<i class="usd-dot" title="${this.esc(x.status)}"></i>` +
                `<span class="usd-name"><b>${this.esc(x.description || x.identifier)}</b><small class="usd-speed">${this.esc(sub)}</small></span>` +
                `<span class="usd-addr" title="${this.esc(addr.join('\n'))}">${this.esc(addr[0] || '')}</span>` +
                `<span class="usd-err" data-ife="${this.esc(x.identifier)}" hidden></span>` +
                `<span class="usd-rates" data-ifr="${this.esc(x.identifier)}"><em class="is-dl">↓ –</em><em class="is-ul">↑ –</em></span></a>`;
            return html;
        });
        const prevRates = {};
        list.find('[data-ifr]').each((i, el) => {
            prevRates[el.getAttribute('data-ifr')] = el.innerHTML;
        });
        list.html(frag.join('') || `<span class="usd-none">${T('noIfs', 'No interfaces')}</span>`);
        Object.keys(prevRates).forEach((k) => list.find(`[data-ifr="${k}"]`).html(prevRates[k]));
        this.paintErrors(root);
        this.ifRates();
    }

    startIfRates() {
        const want = this.has('interfaces') && this.visible !== false;
        if (want && !this.ifTimer) {
            const fx = window.UniSense && window.UniSense.fx;       // Appearance > Fewer live updates
            this.ifTimer = setInterval(() => this.ifRates(), fx ? fx.every(3000) : 3000);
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
            /* the counters run since the firewall started, and an old number is no news: only errors that
               come in while you look are worth a word (for ten minutes after the last one) */
            const errs = (parseInt(c['input errors'], 10) || 0) + (parseInt(c['output errors'], 10) || 0);
            const e = (this.ifErrs = this.ifErrs || {})[k] = (this.ifErrs || {})[k] || { from: errs, at: 0 };
            if (errs < e.from) {
                e.from = errs;
            }
            if (e.n !== undefined && errs > e.n) {
                e.at = Date.now();
            }
            e.n = errs;
            e.title = `${this.t('inErr', 'in')} ${c['input errors']} · ${this.t('outErr', 'out')} ${c['output errors']}`;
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
        this.paintErrors(root);
    }

    paintErrors(root) {
        Object.entries(this.ifErrs || {}).forEach(([k, e]) => {
            const now = Date.now() - e.at < 600000 ? e.n - e.from : 0;
            root.find(`[data-ife="${k}"]`).prop('hidden', !now).text(now ? `+${now.toLocaleString()} ${this.t('errors', 'errors')}` : '')
                .attr('title', now ? `${this.t('errHow', 'Errors since you opened this page: check the cable and the speed of this port.')} ${e.title}` : '');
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
            return `<a class="usd-item usd-gw ${cls}" role="listitem" href="/ui/routing/configuration" title="${this.esc(g.status)}">` +
                `<i class="usd-dot"></i><span class="usd-name"><b>${this.esc(g.name)}${g.defaultgw ? ` <em class="usd-tag">${T('default', 'default')}</em>` : ''}</b>` +
                `<small>${this.esc([T('gateway', 'Gateway'), g.gateway || g.address].filter(Boolean).join(' · '))}</small></span>` +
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
        if (Date.now() - (this.mbufAt || 0) < 55000) {
            return;
        }
        this.mbufAt = Date.now();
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
        el.find('span').text(max ? `${cur.toLocaleString()} ${this.t('of', 'of')} ${max.toLocaleString()}` : '');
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
        const root = $(`#usi-${this.id}`);
        if (!this.shownOnce && root.length) {
            /* the first numbers are in: from now on a panel that moves glides there */
            this.shownOnce = true;
            this.columns(root);
            setTimeout(() => root.addClass('is-set'), 700);
        }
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
        root.find('[data-usi="states"] span').text(fw.limit ? `${pct < 0.1 ? '<0.1' : pct.toFixed(1)}% ${T('ofLimit', 'of the limit')}` : '');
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
        document.removeEventListener('unisense:firmware', this.onFirmware);
        window.removeEventListener('unisense:fx', this.onFx);
        if (this.colSeen) {
            this.colSeen.disconnect();
        }
        super.onWidgetClose();
    }
}
