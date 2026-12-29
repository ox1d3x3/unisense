/*
 * UniSense for OPNsense: the Shield card for the dashboard
 * (c) Ox1d3x3, BSD 2-Clause License
 *
 * One look at Shield: is it on, what needs you (unblock requests, new devices,
 * alerts, quarantined devices), what it blocked today (threats and scans from
 * the Internet, your devices reaching bad addresses, ads and trackers), the
 * last seven days, and your profiles. Every part opens the page it is about.
 * Four small requests every 30 s; a source that is off or not allowed is left out.
 */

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

export default class UnisenseShield extends BaseWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 30;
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
        <div class="widget-content uss-widget" id="uss-${this.id}">
            <div class="uss-body">
            <a class="uss-state" href="/ui/unisense/shield">
                <span class="uss-shield"><i class="fa fa-shield-halved" aria-hidden="true"></i></span>
                <span class="uss-state-main"><b class="uss-state-text">…</b><small class="uss-state-sub"></small></span>
                <i class="fa fa-chevron-right uss-go" aria-hidden="true"></i>
            </a>
            <div class="uss-todo" role="list"></div>
            <div class="uss-grid">
                <a class="uss-cell" href="/ui/unisense/shield" data-uss="threats">
                    <small>${T('blocked', 'Blocked today')}</small><b class="uss-today">–</b><span class="uss-split"></span>
                </a>
                <a class="uss-cell" href="/ui/unisense/shield#privacy" data-uss="dns">
                    <small>${T('dns', 'Ads and trackers')}</small><b class="uss-dns">–</b><span class="uss-dns-sub"></span>
                </a>
                <a class="uss-cell" href="/ui/unisense/shield" data-uss="alerts">
                    <small>${T('alerts', 'New alerts')}</small><b class="uss-alerts">–</b><span class="uss-alerts-sub"></span>
                </a>
                <a class="uss-cell" href="/ui/unisense/shield#requests" data-uss="requests">
                    <small>${T('requests', 'Waiting requests')}</small><b class="uss-requests">–</b><span class="uss-requests-sub"></span>
                </a>
            </div>
            <a class="uss-week" href="/ui/unisense/shield" aria-label="${T('week', 'Last 7 days')}">
                <span class="uss-week-head"><small>${T('week', 'Last 7 days')}</small><span class="uss-week-total"></span></span>
                <span class="uss-bars"></span>
            </a>
            <div class="uss-foot">
                <a href="/ui/unisense/shield#profiles" class="uss-profiles"></a>
                <a href="/ui/unisense/shield#settings" class="uss-lists"></a>
            </div>
            </div>
        </div>`);
    }

    async get(url) {
        try {
            return await this.ajaxCall(url);
        } catch (e) {
            return null;
        }
    }

    async onMarkupRendered() {
        this.unfit = fit(document.getElementById(`uss-${this.id}`));
    }

    onWidgetClose() {
        if (this.unfit) {
            this.unfit();
        }
        super.onWidgetClose();
    }

    async onWidgetTick() {
        const [st, al, pv, pr] = await Promise.all([
            this.get('/api/unisense/shield/status'),
            this.get('/api/unisense/shield/alerts'),
            this.get('/api/unisense/privacy/summary'),
            this.get('/api/unisense/profiles/get')
        ]);
        const root = $(`#uss-${this.id}`);
        const T = (k, f) => this.t(k, f);
        const fmt = (n) => Number(n || 0).toLocaleString();
        const esc = safe;
        if (!st || !st.ok) {
            root.find('.uss-state-text').text('–');
            root.find('.uss-state-sub').text(T('unavailable', 'Shield status is not available'));
            return;
        }

        /* today: from the Internet (scans, threats, countries) and from your devices */
        const today = (st.stats && st.stats.today) || {};
        const sum = (c, keys) => keys.reduce((a, k) => a + ((c || {})[k] || 0), 0);
        const IN = ['country-in', 'threat-in', 'scanner-in', 'ext-in'];
        const OUT = ['country-out', 'threat-out', 'vpn-out', 'vpnport-out', 'ext-out'];
        const inb = sum(today, IN), out = sum(today, OUT);
        root.find('.uss-today').text(fmt(inb + out));
        root.find('.uss-split').text(`${fmt(inb)} ${T('inbound', 'in')} · ${fmt(out)} ${T('outbound', 'out')}`).attr('title', `${fmt(inb)} ${T('internet', 'from the Internet')} · ${fmt(out)} ${T('devices', 'your devices')}`);

        /* ads and trackers (Privacy): 24 hours */
        const dns = root.find('[data-uss="dns"]');
        if (pv && pv.ok) {
            dns.removeClass('is-off');
            root.find('.uss-dns').text(fmt(pv.blocked));
            root.find('.uss-dns-sub').text(`${pv.pct}% ${T('ofQueries', 'of DNS queries')}`);
        } else {
            dns.addClass('is-off');
            root.find('.uss-dns').text(T('offShort', 'Off'));
            root.find('.uss-dns-sub').text(T('dnsOff', 'Turn on ad blocking'));
        }

        /* alerts and requests */
        const unseen = (al && al.unseen) || 0;
        const total = (al && Array.isArray(al.alerts)) ? al.alerts.length : 0;
        const reqs = (al && al.requests) || 0;
        root.find('.uss-alerts').text(fmt(unseen)).toggleClass('is-alert', unseen > 0);
        root.find('.uss-alerts-sub').text(total ? `${fmt(total)} ${T('inList', 'in the list')}` : T('none', 'none'));
        root.find('.uss-requests').text(fmt(reqs)).toggleClass('is-alert', reqs > 0);
        root.find('.uss-requests-sub').text(reqs ? T('toReview', 'to review') : T('none', 'none'));

        /* what needs you */
        const status = (pr && pr.status) || {};
        const settings = (pr && pr.settings) || {};
        const fresh = Array.isArray(status.new) ? status.new.length : 0;
        const quar = Array.isArray(settings.quarantine) ? settings.quarantine.length : 0;
        const blockedDev = Array.isArray(settings.blocked) ? settings.blocked.length : 0;
        const todo = [];
        if (!st.enabled) {
            todo.push(['crit', 'fa-power-off', T('isOff', 'Shield is off: nothing is being blocked'), '/ui/unisense/shield#settings']);
        }
        if (reqs) {
            todo.push(['warn', 'fa-inbox', `${fmt(reqs)} ${reqs === 1 ? T('reqOne', 'unblock request waiting') : T('reqMany', 'unblock requests waiting')}`, '/ui/unisense/shield#requests']);
        }
        if (fresh) {
            todo.push(['warn', 'fa-laptop', `${fmt(fresh)} ${fresh === 1 ? T('newOne', 'new device to review') : T('newMany', 'new devices to review')}`, '/ui/unisense/shield']);
        }
        if (unseen) {
            todo.push(['crit', 'fa-triangle-exclamation', `${fmt(unseen)} ${unseen === 1 ? T('alertOne', 'security alert to check') : T('alertMany', 'security alerts to check')}`, '/ui/unisense/shield']);
        }
        if (quar) {
            todo.push(['info', 'fa-ban', `${fmt(quar)} ${T('quarantined', 'in quarantine')}`, '/ui/unisense/shield#profiles']);
        }
        if (Array.isArray(st.errors) && st.errors.length) {
            todo.push(['warn', 'fa-rotate', T('listErrors', 'A blocklist could not be updated'), '/ui/unisense/shield#settings']);
        }
        root.find('.uss-todo').html(todo.length ? todo.map(([k, icon, text, href]) =>
            `<a role="listitem" class="uss-todo-item is-${k}" href="${href}"><i class="fa ${icon}" aria-hidden="true"></i><span>${esc(text)}</span><i class="fa fa-arrow-right" aria-hidden="true"></i></a>`).join('') :
            `<span class="uss-clear"><i class="fa fa-circle-check" aria-hidden="true"></i>${esc(T('allClear', 'All clear: nothing needs you'))}</span>`);

        /* the header */
        const state = root.find('.uss-state');
        const attention = todo.some(([k]) => k === 'crit' || k === 'warn');
        state.toggleClass('is-off', !st.enabled).toggleClass('is-attention', !!st.enabled && attention);
        root.find('.uss-state-text').text(st.enabled ? (attention ? T('needsYou', 'Protected · needs a look') : T('protected', 'Protected')) : T('off', 'Shield is off'));
        const countries = Array.isArray(st.countries) ? st.countries.length : 0;
        const bits = [];
        if (countries) {
            bits.push(`${fmt(countries)} ${countries === 1 ? T('countryOne', 'country blocked') : T('countryMany', 'countries blocked')}`);
        }
        if (blockedDev) {
            bits.push(`${fmt(blockedDev)} ${blockedDev === 1 ? T('devOne', 'device blocked') : T('devMany', 'devices blocked')}`);
        }
        const tables = st.tables || {};
        const listed = ((tables.threat || {}).entries || 0) + ((tables.scanner || {}).entries || 0);
        if (listed) {
            bits.push(`${fmt(listed)} ${T('badAddr', 'bad addresses on watch')}`);
        }
        root.find('.uss-state-sub').text(bits.join(' · '));

        /* the last seven days */
        const days = (st.stats && Array.isArray(st.stats.days)) ? st.stats.days.slice(-7) : [];
        const CH = await chart();
        const vals = days.map((d) => sum(d.counts, IN) + sum(d.counts, OUT));
        const wk = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
        const names = days.map((d) => {
            const day = new Date(String(d.day) + 'T12:00:00');
            return isNaN(day) ? '' : T('d' + day.getDay(), wk[day.getDay()]);
        });
        root.find('.uss-bars').html(CH && days.length ? CH.lines({
            id: 'uss-' + this.id, sofar: true, label: `${T('week', 'Last 7 days')}: ${vals.map((v, i) => names[i] + ' ' + fmt(v)).join(', ')}`,
            series: [{ cls: 'is-1', vals: vals, area: true }],
            dots: (i) => (i === vals.length - 1 ? [['is-1', vals[i]]] : []),
            tip: (i) => `<b>${esc(names[i])}</b>` + CH.row('is-1', fmt(vals[i]), T('blockedWord', 'blocked')) +
                `<span>${esc(`${fmt(sum(days[i].counts, IN))} ${T('internet', 'from the Internet')} · ${fmt(sum(days[i].counts, OUT))} ${T('devices', 'your devices')}`)}</span>`,
            ticks: names.map((n, i) => [i, n])
        }) : '');
        root.find('.uss-week-total').text(vals.length ? fmt(vals.reduce((a, b) => a + b, 0)) : '');
        root.find('.uss-week').toggle(days.length > 0);

        /* profiles and lists */
        const profs = Array.isArray(settings.profiles) ? settings.profiles.length : 0;
        const paused = Array.isArray(status.profiles) ? status.profiles.filter((p) => p.state === 'paused').length : 0;
        root.find('.uss-profiles').html(`<i class="fa fa-user-group" aria-hidden="true"></i>${esc(profs ?
            `${fmt(profs)} ${profs === 1 ? T('profOne', 'profile') : T('profMany', 'profiles')}${paused ? ` · ${fmt(paused)} ${T('paused', 'paused')}` : ''}` :
            T('noProfiles', 'No profiles yet'))}`).toggle(!!pr);
        const feeds = Array.isArray(st.feeds) ? st.feeds.filter((f) => f.enabled).length : 0;
        let ago = '';
        if (st.updated && st.ts) {
            const m = Math.max(0, Math.round((st.ts - st.updated) / 60));
            ago = m < 60 ? `${m} min` : m < 1440 ? `${Math.round(m / 60)} h` : `${Math.round(m / 1440)} d`;
        }
        root.find('.uss-lists').html(`<i class="fa fa-list-check" aria-hidden="true"></i>${esc(`${fmt(feeds)} ${T('lists', 'lists')}${ago ? ` · ${T('updated', 'updated')} ${ago} ${T('ago', 'ago')}` : ''}`)}`);
    }
}
