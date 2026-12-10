/*
 * UniSense for OPNsense: the Shield widget for the dashboard
 * (c) Ox1d3x3, BSD 2-Clause License
 *
 * Today's blocks (from the Internet / your devices), new alerts and waiting
 * unblock requests, with a link to Lobby: Shield. Two small requests every 30 s.
 */

export default class UnisenseShield extends BaseWidget {
    constructor() {
        super();
        this.tickTimeout = 30;
    }

    getGridOptions() {
        return { minW: 2 };
    }

    getMarkup() {
        return $(`
        <div class="widget-content uss-widget" id="uss-${this.id}">
            <div class="uss-state"><i class="fa fa-shield-halved"></i> <b class="uss-state-text">…</b></div>
            <div class="uss-grid">
                <a class="uss-cell" href="/ui/unisense/shield"><small>${this.translations.blocked}</small><b class="uss-today">–</b><span class="uss-split"></span></a>
                <a class="uss-cell" href="/ui/unisense/shield"><small>${this.translations.alerts}</small><b class="uss-alerts">–</b></a>
                <a class="uss-cell" href="/ui/unisense/shield#requests"><small>${this.translations.requests}</small><b class="uss-requests">–</b></a>
            </div>
        </div>`);
    }

    async onWidgetTick() {
        const [st, al] = await Promise.all([
            this.ajaxCall('/api/unisense/shield/status'),
            this.ajaxCall('/api/unisense/shield/alerts')
        ]);
        const root = $(`#uss-${this.id}`);
        if (!st || !st.ok) {
            root.find('.uss-state-text').text('–');
            return;
        }
        const today = (st.stats && st.stats.today) || {};
        const sum = (keys) => keys.reduce((a, k) => a + (today[k] || 0), 0);
        const inb = sum(['country-in', 'threat-in', 'scanner-in']);
        const out = sum(['country-out', 'threat-out', 'vpn-out', 'vpnport-out']);
        const fmt = (n) => Number(n).toLocaleString();
        root.find('.uss-state').toggleClass('is-off', !st.enabled);
        root.find('.uss-state-text').text(st.enabled ? this.translations.protected : this.translations.off);
        root.find('.uss-today').text(fmt(inb + out));
        root.find('.uss-split').text(`${fmt(inb)} ${this.translations.internet} · ${fmt(out)} ${this.translations.devices}`);
        const unseen = (al && al.unseen) || 0;
        const reqs = (al && al.requests) || 0;
        root.find('.uss-alerts').text(fmt(unseen)).toggleClass('is-alert', unseen > 0);
        root.find('.uss-requests').text(fmt(reqs)).toggleClass('is-alert', reqs > 0);
    }
}
