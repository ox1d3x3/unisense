<div align="center">

<img src="misc/theme-unisense/src/opnsense/www/themes/unisense/build/images/icon-logo.svg" width="84" alt="UniSense logo">

# UniSense

**A clean, controller-style theme for the OPNsense web GUI.**

Dark navigation rail · card layout · live dashboard meters · light, dark and auto modes · six accent colours · effects you can turn down · **Network Map** · **Traffic Map** · no external requests from the GUI.

[![Release](https://img.shields.io/github/v/release/ox1d3x3/unisense?color=006fff)](https://github.com/ox1d3x3/unisense/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/ox1d3x3/unisense/total?color=006fff&label=downloads)](https://github.com/ox1d3x3/unisense/releases)
[![Stars](https://img.shields.io/github/stars/ox1d3x3/unisense?color=006fff)](https://github.com/ox1d3x3/unisense/stargazers)
[![CI](https://github.com/ox1d3x3/unisense/actions/workflows/ci.yml/badge.svg)](https://github.com/ox1d3x3/unisense/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/ox1d3x3/unisense?color=blue)](./LICENSE)
![OPNsense](https://img.shields.io/badge/OPNsense-25.7%20%7C%2026.1%20%7C%2026.7-d94f00)

[Screenshots](#screenshots) · [Install](#installation) · [Network Map](#network-map) · [Traffic Map](#traffic-map) · [Use](#using-the-theme) · [FAQ](#faq) · [Build](#building-from-source) · [Releases](https://github.com/ox1d3x3/unisense/releases/latest)

<br>

<img src="docs/screenshots/dashboard-dark.png" width="100%" alt="UniSense dashboard in dark mode">

</div>

### Quick install

On the firewall, as root (console **option 8 – Shell**, or SSH), paste one line:

```sh
fetch -o - https://raw.githubusercontent.com/ox1d3x3/unisense/main/install.sh | sh
```

That's it: the theme, the Network Map and the Traffic Map are installed and the GUI switches to UniSense. Reload the browser tab (Ctrl+F5). Run the same line again any time to update, or use the one-click update: when a new release is out, the appearance button in the top bar gets a dot and its menu shows **Update to X**.

UniSense survives OPNsense firmware updates: it checks itself after every update and at boot, and puts back anything that went missing (see the [FAQ](#faq)).

---

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/dashboard-light.png" alt="Dashboard in light mode"></td>
    <td width="50%"><img src="docs/screenshots/sidebar-collapsed.png" alt="Collapsed icon rail with fly-out menus"></td>
  </tr>
  <tr>
    <td align="center"><sub><b>Light mode</b></sub></td>
    <td align="center"><sub><b>Collapsed icon rail with fly-out menus</b></sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/networkmap-port.png" alt="A port picked on the Network Map, with its cables and devices lit"></td>
    <td width="50%"><img src="docs/screenshots/port-history.png" alt="Port history"></td>
  </tr>
  <tr>
    <td align="center"><sub><b>Network Map: pick a port and see what is behind it</b></sub></td>
    <td align="center"><sub><b>Port history: lost links, speeds and damaged packets</b></sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/networkmap-dark.png" alt="Network Map"></td>
    <td width="50%"><img src="docs/screenshots/networkmap-device.png" alt="A device's panel on the Network Map"></td>
  </tr>
  <tr>
    <td align="center"><sub><b>Network Map: your network as a live topology</b></sub></td>
    <td align="center"><sub><b>Click a device: overview, settings and rules</b></sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/trafficmap-dark.png" alt="Traffic Map"></td>
    <td width="50%"><img src="docs/screenshots/trafficmap-light.png" alt="Traffic Map, top 20 countries"></td>
  </tr>
  <tr>
    <td align="center"><sub><b>Traffic Map: live traffic by country</b></sub></td>
    <td align="center"><sub><b>Top 20 countries and their networks</b></sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/shield-dark.png" alt="Shield"></td>
    <td width="50%"><img src="docs/screenshots/trafficmap-block.png" alt="Blocking a country from the Traffic Map"></td>
  </tr>
  <tr>
    <td align="center"><sub><b>Shield: threat lists, blocks and alerts</b></sub></td>
    <td align="center"><sub><b>Block a country right from its connections</b></sub></td>
  </tr>
  <tr>
    <td colspan="2"><img src="docs/screenshots/profiles-dark.png" alt="Shield: device profiles"></td>
  </tr>
  <tr>
    <td colspan="2" align="center"><sub><b>Profiles: stricter browsing, bedtime and pause for chosen devices</b></sub></td>
  </tr>
  <tr>
    <td colspan="2"><img src="docs/screenshots/privacy-dark.png" alt="Privacy: ad and tracker blocking"></td>
  </tr>
  <tr>
    <td colspan="2" align="center"><sub><b>Privacy: ad and tracker blocking, gaming-safe, with a query log</b></sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/blockpage.png" alt="Block page"></td>
    <td><img src="docs/screenshots/requests-dark.png" alt="Unblock requests"></td>
  </tr>
  <tr>
    <td align="center"><sub><b>The block page, with Request to unblock</b></sub></td>
    <td align="center"><sub><b>Requests: approve for a while or for good</b></sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/grid-light.png" alt="A data grid page"></td>
    <td width="50%"><img src="docs/screenshots/dialog-light.png" alt="An edit dialog"></td>
  </tr>
  <tr>
    <td align="center"><sub><b>Data grids</b></sub></td>
    <td align="center"><sub><b>Edit dialogs</b></sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/legacy-dark.png" alt="A classic settings page in dark mode"></td>
    <td width="50%"><img src="docs/screenshots/login-dark.png" alt="Sign-in page"></td>
  </tr>
  <tr>
    <td align="center"><sub><b>Classic (PHP) pages styled too</b></sub></td>
    <td align="center"><sub><b>Sign-in page</b></sub></td>
  </tr>
  <tr>
    <td width="50%" align="center"><img src="docs/screenshots/mobile-dashboard.png" width="45%" alt="Dashboard on a phone"> <img src="docs/screenshots/mobile-menu.png" width="45%" alt="Menu on a phone"></td>
    <td width="50%"><img src="docs/screenshots/appearance.png" alt="Appearance menu"></td>
  </tr>
  <tr>
    <td align="center"><sub><b>Phones and tablets</b></sub></td>
    <td align="center"><sub><b>Appearance menu: mode, accent and effects</b></sub></td>
  </tr>
</table>

---

## Features

**Look**
- Dark navigation rail in both modes, with an accent marker on the current page and a guide line for open sections
- Pages laid out as cards; dividers instead of zebra stripes; sentence-case column headings that wrap instead of being cut off
- Rounded inputs, selects, tokens and buttons with a soft focus ring
- Real on/off switches (36 × 20) for every setting in MVC forms and edit dialogs, the *advanced mode* / *full help* toggles and the grid *Enabled* columns; checkboxes and radios elsewhere in the accent colour
- Status shown as soft chips (labels, alerts, gateway and service states)

**Modes and colours**
- **Light**, **Dark** or **System** (follows your OS, live) — switched from the moon/sun button in the top bar, no reload
- Six accent colours: Blue, Teal, Green, Purple, Pink, Orange
- Your choice is remembered per browser; with JavaScript off the theme still follows the OS
- **Internet status** in the top bar: a pill that says **Status: Online** (green) while a gateway is up, **Status: Unstable** (amber) when it loses packets or is slow, **Status: Offline** (red) when none is; on phones just the dot and the word. Hover for each gateway's status, click for *System › Gateways*. Checked every 20 seconds (paused in background tabs); hidden for users who may not see gateways
- **Keep all sections open**: an option in the same menu that shows every menu section at once (clicking a header still folds just that one)

**Dev logs** (System → UniSense Dev Logs)
- Record what every UniSense tool and page does for 1, 6 or 24 hours, then download one file to send for troubleshooting, with secrets masked and device addresses and names hidden by default

**Network Map** (Lobby → Network Map)
- **Ports that glow**: point at a port on the firewall, or click it, and the port, its cable and every device behind it light up; its card has the speed right now and the last 24 hours
- **Port history**: what each port did in the last 24 hours or 7 days (lost links, speed, data, damaged packets) and what to try; move the time line to see the firewall as it was then
- **A device's way and its day**: point at a device and its way to the firewall lights up; open it for its last 24 hours: data by the hour, Wi-Fi signal, when it joined, moved or left
- **How it connects**: each device's path to the firewall, hop by hop (Wi-Fi network, access point, switch, port and speed), marked *confirmed*, *set by you*, *last known* or *not known*
- **Switches the firewall can't see** can be added by hand, and **routers inside your network** show the private networks behind them
- An **Internet strip** at the top: the health grade, live download and upload with a small moving graph, data in the last 24 hours, peak, uptime (hover for the last reboot), connections, packets blocked and outages, each a link
- **Does your ping jump when somebody downloads?** Click *Latency*: the ping of quiet and of busy minutes over the last 24 hours, and what helps when games lag
- A live topology you can drag and zoom: Internet (a drawn gateway with live status lights) → the firewall (drawn as a fanless box with a socket for each of its ports) → its devices, left to right, every device with its own wire; devices of several networks come in groups under small headings, or in one list with the network on each card (*Group by network*); phones get a vertical tree
- **Run your OpenWrt access points' [Wi-Fi](#wi-fi) from the firewall**: networks, passwords, channels, QR codes, each device's signal over the day
- **OpenWrt access points tell it who is on their Wi-Fi** ([connect them](#access-points-openwrt-and-uniwrt) with a pairing code): wireless devices place themselves, with network, band and signal bars, and follow when they move
- Tell it what a device connects through (an access point, a switch) and it hangs off that one; wires show **cable**, **Wi-Fi** or **through the network**; fold an access point's devices away with its dot
- Every device that is online (ARP) or has a DHCP lease (Kea, Dnsmasq or ISC), grouped by network, with vendor and hostname
- Live per-device download/upload rates (from pf's connection counters, per device: its IPv4 and IPv6 traffic together, including traffic between your own networks), network totals, search, per-network filters, hide offline devices
- **Same name, two devices:** when two devices give the same hostname (a computer's Wi-Fi and Ethernet), each panel says so, with a link to the other. Only a hint: nothing is merged
- **Arrange**: move devices on the map yourself. Drag a device, or focus it and use the arrow keys (Shift moves further). A switch or access point brings the devices connected through it, and the firewall stays where it is. **Undo** (or Ctrl+Z) takes back the last move, one at a time (a run of arrow-key presses is one move). A device that wasn't moved never sits under one that was: it takes the nearest free row, above or below. **Done** saves the layout on the firewall in one go, and **Reset layout** puts the map back to automatic. Big screens only; phones keep their list
- **Forget this device** in an offline device's panel: a one-time visitor (a guest's phone) leaves the map, with its name and icon, after a yes, and with **Undo** right after. If it ever connects again it comes back as a new device, even if that happens while nobody has the map open. A device that is blocked, quarantined or in a profile can't be forgotten until it is taken out of that
- Click a device for its side panel: overview, settings (name, icon, connected via, cable or Wi-Fi), rules (block, its profiles) and **Manage**: the exact OPNsense page for a fixed IP, a local DNS name, firewall rules, speed limits, ping and more — stored in the OPNsense configuration, so every browser and admin sees it (and it is included in backups)
- Icons are guessed automatically (phones, laptops, TVs, consoles, cameras, NAS, access points, smart-home…)
- Live data flow: a busy connector becomes a soft cable with two lanes — download (blue streaks) towards the devices, upload (green dashes) back — at a speed that follows the traffic; idle links stay a plain line
- A live dot right after each device's name, which ripples while the device is busy
- **Cables you can follow**: each device plugged straight into the firewall gets its cable from its own socket (ETH0, ETH1…), in a lane of its own and a colour of its own; click any cable to change its colour, the port it is in, or to **Disconnect** it (the cable is cut on the map) and **Reconnect** it
- **Block or allow any device with one click**: the lock on its card (or in its panel) cuts it off completely, with a short animation; *Undo* is right there

**Speed & Ping** (Lobby → Speed & Ping)
- **Your own line test** for games, streaming and calls: four plain verdicts with their reasons, the ping drawn while the line is full, the nearest game regions, and earlier tests to compare
- **Low-ping mode in one press**: test, switch on OPNsense's shaper, test again, and keep it only if it helped

**Activity** (Lobby → Activity)
- One timeline of what happened on your network: when the Internet or an access point was away and for how long, restarts of the firewall, devices that joined for the first time, security alerts, block lists that failed, Wi-Fi changes and updates
- A slim line for each thing that has to be up (Internet, firewall, each access point), over 24 hours, 7 or 30 days
- The dashboard card says so in one line when something important happened, until you have looked
- **Keep watch** on cameras, a server or a printer: choose up to 20 devices, see each on a line of its own, and get a message when one goes offline and when it is back
- Nothing to set up for the rest, and nothing new runs for it: it reads what UniSense already keeps

**Traffic Map** (Lobby → Traffic Map)
- World map of where your traffic goes right now: countries shaded by traffic, arcs from your firewall with streaks of light (download towards you, upload away); speeds glide and arcs fade in and out between refreshes
- Live download/upload sparklines; the table updates in place and rows slide to their new rank
- Top 20 countries with live download/upload, share, connections, data transferred and the networks (e.g. GOOGLE, AMAZON-02) behind them
- **All countries**: every country your network has talked to, recorded every minute even while the page is closed — downloaded, uploaded, connections, when it was last seen; sortable and searchable
- **Connections**: open a country (or the *Connections* card for everything) to see each connection — which device, the remote address and port, the service (HTTPS, DNS, NTP, Steam, …), the network behind it, live rate, data transferred and how long it has been open; filterable
- Hover a country for details, click a row for its top networks, pause/resume
- IP-to-country data is downloaded to the firewall and refreshed daily at 01:00 — lookups never leave your network

**Shield** (Lobby → Shield)
- **One clean page**: a status card (protected or not, blocked today, new alerts, waiting requests, one switch) with four presets, **Home**, **Gaming**, **Family** and **Strict**, then tabs: *Overview* (activity), *Privacy*, *Profiles*, *Requests* and *Settings*, where every setting folds away and says how it is set
- **Device profiles**: pick devices from the Network Map, then add **stricter browsing** (adult, gambling, social, VPN/proxy), **blocked services** of their own (always, or e.g. TikTok 21:00–07:00), a **bedtime** (school nights and weekends) or **pause** them (1 hour, until tomorrow, until you resume). Followed by MAC address, so new IPs change nothing
- **New-device alerts**: a device UniSense has never seen shows on Overview: *It's mine* or *Quarantine* (no Internet)
- **Notifications** to your phone (scan a **QR code** with the free [ntfy](https://ntfy.sh) app, no account) and/or by email: bad-address alerts (with the device's name), unblock requests, new devices, an access point or a **watched device** that goes offline, at most one message per kind each hour (offline and back: within minutes), and a **weekly report**
- **Block VPN apps** (optional): known VPN networks and the usual VPN ports, with Xbox and PlayStation party chat left alone
- **The UniSense Dashboard card** (Lobby → Dashboard → add *UniSense Dashboard*; its gear chooses the panels, the layout (*Expanded* or *Compact*: every number, without the hour-by-hour strips) and the graph style: spikes, bars or smooth). Panels stand in as many columns as fit your screen, one to five, and end on one line. **Customise** (top of the card) puts × on every panel and every box to remove it, + to add it back, and arrows (or dragging) to move a panel; **Done** saves it with the dashboard, so every browser sees it. **Tidy my dashboard** appears when stock widgets repeat what the card shows (Traffic Graph, CPU, Memory, Disk, Swap, Thermal Sensors, System Information, Interfaces, Interface Statistics, Gateways, Services, Firewall States, Mbuf Usage, for the sections you show): it names them, asks first, then removes them with the dashboard's own buttons and saves; add any back with the dashboard's + button. **Shield:** the protection score, blocked today, known-bad tries this week, new alerts and the last 24 hours. **Network Map:** devices online, new devices, and the ten devices that used the most data in 24 hours, by name, each with its share and its day as a small line. **Top countries:** the ten countries your network connects to most (counted by the Traffic Map). **Activity:** the last things that happened. **System:** live CPU with a tall graph and the hottest core's temperature, memory and swap, disk, every temperature sensor, uptime and load. **Internet:** a health grade (*Excellent*, *Good*, *Unstable*, *Down*; *Online* when gateway monitoring is off) from the gateway's latency, jitter and loss, and how long it has been that way; live download and upload on a moving graph of the true samples, every second (hover for any moment); the last 24 hours: data down and up, the peak (the busiest minute), average latency, packet loss, outages, the data hour by hour with each hour's health below; the firewall's connections (and how full the state table is), new connections per second and packets blocked in 24 h; the box's uptime and last reboot. **All time:** total download and upload since UniSense started counting (from Reporting › Health's traffic history when there is one); reboots and PPPoE reconnects don't reset it. **About this firewall:** name, OPNsense and FreeBSD versions, updates, the last configuration change, date and time, the UniSense version with a one-click update, and Dev logs (a way in, and whether they are recording). **Ports and gateways:** every gateway with latency, loss and status; every interface up or down, address, link speed, live in and out, and errors when they are coming in now. **Services:** stopped ones first, in red. **Firewall:** mbufs used. Every part opens the matching OPNsense page. A small UniSense job samples the connection once a minute and keeps 24 hours on the firewall; the figures fill in over the first hours

  <p align="center"><img src="docs/screenshots/dashboard-card-dark.png" alt="The UniSense Dashboard and UniSense Shield cards on one screen" width="840"></p>
- **Firewall updates without leaving the dashboard** (*Updates* on the UniSense Dashboard card): it asks OPNsense's mirror, then lists **every package** with its old and new version, what would be removed, packages from other repositories, whether the firewall restarts, and the release notes. **Update everything** makes a restore point first (System → Snapshots, on ZFS), installs, waits for the restart and looks once more whether anything is left. A new major version is offered on its own, with OPNsense's instructions first. The installing is done by OPNsense's own updater, the one behind System → Firmware, with its signatures and its privilege (*System: Firmware*); closing the window stops nothing
- **A Shield card for the dashboard** (Lobby → Dashboard → add *UniSense Shield*): whether you're protected, **what needs you** (unblock requests, new devices to review, security alerts, devices in quarantine, a list that failed to update, Shield switched off), what was blocked today (in from the Internet / out from your devices), ads and trackers blocked by Privacy, the last 7 days as a chart, your blocklists and profiles. Every part opens the right Shield tab
- **Block countries** from the Traffic Map (one click on a country's connections) or the Shield page: connections from them are dropped and your devices get an instant refusal, so nothing hangs; open connections end straight away
- **Threat lists that update themselves** — free public feeds of botnet command servers, hijacked/criminal networks and active attackers (Spamhaus DROP, abuse.ch Feodo Tracker, Emerging Threats, CINS Army, DShield; blocklist.de and Tor exits optional), checked every 15 minutes
- **Alerts** when a device on your network tries to reach a known-bad address — usually the first sign of an infected device — with a red count on the menu
- Live counters, the latest blocks, an **address check** (country, network, which lists, and VirusTotal / AbuseIPDB scores with a free API key), a **protection score** out of 100 with what would raise it, a **24-hour timeline** of blocks and what happened, and **each device's week**: what it tried, what was known-bad, and where it was going
- **Gaming-safe**: just firewall table lookups (no packet inspection, no added latency), and scanner lists only ever block inbound

- **Alerts you can clear**: *Mark as seen* folds them into "Earlier alerts"; *Dismiss* hides one until that device tries again, and *Dismiss all* hides them all at once

**Block page and unblock requests** (Lobby → Shield)
- A blocked website shows **"Stopped by UniSense Shield"**, the reason, and a **Request to unblock** button, instead of a broken page
- People ask with their name and why (100 words max), on the page or at `http://unblock.<your domain>`; you **Approve** for 1 hour, 24 hours, 1 month or always, or **Decline**, in the *Requests* tab, with a count on the menu
- HTTPS sites show the page on devices that trust a CA you choose from *System → Trust → Authorities*

**Privacy** (Lobby → Shield → Privacy)
- **Ad and tracker blocking for every device**, like Pi-hole or AdGuard, built into the firewall: one switch, three levels (Light, Balanced, Strict) on the hagezi lists that ship with OPNsense, plus scams, pop-ups, gambling, social networks, adult content and DNS-over-HTTPS / VPN services
- **Gaming-safe** by default: logins, stores, matchmaking, anti-cheat and voice for PlayStation, Xbox, Steam, Battle.net, Ubisoft, Activision, EA, Epic, Riot and Discord are never blocked
- **Blocked services**: one switch blocks a whole app (TikTok, Instagram, YouTube, Netflix, Roblox and more) and **Safe Search** for Google, Bing, DuckDuckGo and YouTube
- **List health**: each list's size, the domains only it has, how much it overlaps the others, when it was last downloaded, and how long the last rebuild took. An extra that adds almost nothing, and a list whose download is failing, are pointed out. A daily job (04:17) keeps the lists fresh.
- **DNS per device** in the Network Map's device panel: lookups in the last 24 hours and how many were blocked, with a link to that device's query log
- A dashboard: queries and share blocked, the last 24 hours, top blocked domains, top domains, busiest devices, and a searchable query log with **Allow / Block** on every line
- **Live query log with why:** switch on **Live** to watch lookups as they happen. Every line says why it was blocked or let through, and for whom (*Blocked service: TikTok · Kids profile*, *On the hagezi PRO list · every device*, *Your allow list*, *Gaming-safe*). Click a domain for the exact entry that matched and how to let it through
- **Already run AdGuard Home, Pi-hole or Technitium DNS?** Connect it instead: the same dashboard, allow / block and its blocking switch
- **Stops devices going around it**: sends hard-coded DNS (8.8.8.8) to the firewall and refuses DNS-over-TLS to other servers

**Coverage**
- Every MVC page: forms, tabs, data grids (Tabulator), edit dialogs, dropdowns, tooltips, popovers, the status dialog
- Dashboard widgets as cards. The CPU widget gets a taller live graph with the load in large type, user / system / interrupt, a one-minute average and the CPU temperature. Memory, Disk, Firewall States, Swap and Mbuf become live meters: the value in large type, a live graph of the last minutes, a capacity bar and a legend. Ring charts with dot legends, thin smooth traffic lines, pill-shaped thermal bars, a modern series palette — all follow the accent colour and recolour when you switch modes
- Classic PHP pages (bare inputs, `opnsense_standard_table_form` tables), the date picker, tokenizer, jqTree and nv.d3 charts
- Collapsed sidebar (core's icon rail with hover fly-outs) and the phone drawer
- Sign-in page: app-icon card, show-password button, Caps Lock hint, busy state while signing in

**Smooth on big screens**
- Motion only on transform and opacity (GPU-composited); menu highlights are instant, so nothing trails the pointer
- Opaque top bar (no backdrop blur), no fixed backgrounds, compressed CSS
- Light/dark switches in a single frame instead of hundreds of colour fades; dashboard widgets no longer slide around while they load
- Network Map tiles keep their size while traffic comes and goes, and periodic refreshes only touch what changed
- Honours *reduce motion* in the OS; measured with `tests/harness/perf.py` against the stock theme

**Safe by design**
- CSS and one small, defensive script only — no core files are modified, no templates are overridden
- All colours are CSS custom properties: one stylesheet serves light and dark; a lint step fails the build if any hard-coded colour slips in
- No fonts, images or scripts are loaded from the internet

---

## Installation

### One line (recommended)

```sh
fetch -o - https://raw.githubusercontent.com/ox1d3x3/unisense/main/install.sh | sh
```

The installer downloads the latest release (or the `main` branch until the first release is published), checks it is complete, installs the theme in one step so a failed download never leaves half a theme behind, adds the Network Map page, refreshes the GUI's menu and caches, and selects the UniSense theme. Running it again updates everything.

### Menu

Download the installer and run it in a terminal to get a menu (install, install without switching theme, status, uninstall):

```sh
fetch -o /tmp/unisense.sh https://raw.githubusercontent.com/ox1d3x3/unisense/main/install.sh
sh /tmp/unisense.sh
```

### Options

| Command | What it does |
| --- | --- |
| `sh install.sh` | menu in a terminal; otherwise install/update and select the theme |
| `sh install.sh install --no-activate` | install/update but keep the current theme |
| `sh install.sh --status` | installed version, active theme, Network Map |
| `sh install.sh --uninstall` | switch back to the default theme and remove everything |
| `sh install.sh --version 1.0.0` | install a specific release |
| `sh install.sh --branch main` | install the current state of a branch |
| `sh install.sh --local DIR` | install from an extracted archive or a clone of this repository |
| `sh install.sh --url URL` | install from a `.tar.gz` at any URL (for example a CI artifact) |

Options can be passed through the one-liner too: `fetch -o - …/install.sh | sh -s -- --no-activate`.

**Installing from a private fork?** `fetch` cannot sign in to GitHub. Use a token with read access; the installer then downloads with `curl` and the token:

```sh
export GITHUB_TOKEN=github_pat_xxx
curl -fsSL -H "Authorization: Bearer $GITHUB_TOKEN" https://raw.githubusercontent.com/ox1d3x3/unisense/main/install.sh | sh
```

### Manual install

1. Download `unisense.tar.gz` from the [latest release](https://github.com/ox1d3x3/unisense/releases/latest) and copy it to the firewall.
2. `tar -xzf unisense.tar.gz && sh unisense/install.sh`

### As an OPNsense plugin package

`misc/theme-unisense` follows the layout of the [opnsense/plugins](https://github.com/opnsense/plugins) repository. To build `os-theme-unisense` on a FreeBSD/OPNsense build machine, copy that directory into `plugins/misc/` and run `make package` there.

---

## Network Map

Every device card shows its **Internet data**: the last 24 hours and all time, download and upload. UniSense counts it per device from the firewall's connection table (read every minute, matched to devices by MAC address); traffic between your own devices isn't counted.

**Lobby → Network Map** shows your network the way a controller does: a live topology, read left to right.

- **The chain:** the Internet (your WAN, its public address, the gateway's status and latency), then the firewall, shown as what it is to your devices: the gateway of your networks (10.10.0.1/24, with total traffic), then the devices. Every device has its own wire, with live download and upload under it. Networks with no devices (an empty bridge port) aren't drawn; with devices on more than one network (VLANs) they come in groups, each under a small heading with its subnet, count and traffic. Turn off **Group by network** for one list instead: every device straight from the firewall, its network named on its card.
- **The gateway and the firewall are drawn:** a modem whose *NET* light breathes green while your Internet is up (amber when it loses packets, red and blinking when it's down) and whose *LAN* light flickers with your traffic; and the firewall as a fanless box with one socket per network port (ETH0, ETH1… as printed on the box, ETH0 on the right). A socket's green light is on when a cable is plugged in, its amber light blinks with that port's traffic, and the box's disk light flickers now and then. The lights pause in a background tab and hold still with *reduce motion*.
- **Cables into the right port:** the Internet cable goes into the port your WAN runs on (for PPPoE, the port it dials over), and each device plugged straight into the firewall gets its cable from its own port. The port is worked out from the network a device is on (when that network runs over one port) or from where your bridge saw it (a LAN bridged over several ports). One socket holds one cable: a device is drawn as a cable when it's the only one found on its port, or when you picked the port. Several on one port (behind a switch, or Wi-Fi clients your bridge saw on the access point's port) leave that socket dotted, *through the network*, until you tell the map more. Put Wi-Fi devices under your access point with *Connected via*.
- **Click any cable** for its card: its **colour** (every cable from the firewall gets a colour of its own; pick another, or *Auto*), the **port** it is plugged into (for a device straight on the firewall; *Auto* goes back to the detected one), **Disconnect** (the cable is cut on the map, with a spark, and the device is blocked for real: nothing gets through the firewall) or **Reconnect** (the ends join again with a green pulse), and **Details** for its panel. Every cable from the firewall runs in a lane of its own under the box, so none share a line. Colours and ports are saved in the configuration. Click a socket to see what runs over it and what is plugged in. On a phone, use **Firewall port** in the device's *Settings* and its lock to disconnect.
- **Connected via:** the firewall can't see Wi-Fi or switch ports. Wi-Fi devices place themselves once their [access point is connected](#access-points-openwrt-and-uniwrt); for the rest, tell it: in a device's panel, pick what it connects through (an access point, a switch). It then hangs off that one, and that device's wire carries the traffic of everything behind it. From an access point or switch you can tick all its devices at once, from any of your networks: one managed in its own VLAN can have the devices of all the others behind it. A device drawn in another network's group has its own network on its card. Loops are refused.
- **Ping, with a quiet line and a busy one:** click *Latency* in the Internet strip (or on the dashboard's card). Many modems and providers keep a long queue as soon as the line is full, so the ping jumps while somebody downloads or uploads, and games and calls lag. The page compares the quiet minutes of the last 24 hours with the busy ones, download and upload apart, shows the day as two charts, and leads to what helps: low-ping mode under [Speed & Ping](#speed--ping). It also counts jumps while hardly anyone used the line; those come from the line, the modem or the provider. Nothing is measured or downloaded for it: it reads the minute samples from OPNsense's *gateway monitoring* (which must be on), so a spike of a second looks smaller than it feels, and a line that was never full can't be judged.

  <p align="center"><img src="docs/screenshots/ping-dark.png" alt="The ping of quiet and busy minutes, with the last 24 hours as two charts" width="560"></p>
- **Double NAT:** a **Double NAT** mark at *Internet* says that somebody in front of the firewall translates addresses too: your own modem or router, or your provider (CGNAT). Click it for what that means (port forwards, a VPN into your home, strict NAT in games) and what helps (bridge mode, DMZ, asking the provider). It is told by the address your WAN has, so nothing is sent anywhere. The setting **Detect double NAT** above the map switches it off if you want it that way; switch it on again and it says what it found. It can't see a second router *behind* the firewall, nor a provider that translates a public address.
- **Wires by kind:** solid for **cable**, dashed for **Wi-Fi**, dotted for **through the network** (not known). A device under something with the access-point icon is Wi-Fi, under a switch a cable; you can set it yourself. The key is in the corner.
- **Move around:** a dotted canvas with room to grow, sized to end above the page's bottom bar: drag it, scroll (or pinch) to zoom (when the page itself scrolls, click the map first or hold Ctrl / ⌘, and a hint says so), **+ / −**, and the target button to see everything again. It remembers where you left it. With the map focused: arrow keys move, + and − zoom, 0 shows everything.
- **On a phone** the map is a vertical tree instead: Internet, the firewall, then each device as a full-width card, indented under what it connects through; tap a device for its panel. The firewall's ports get a row of buttons under it: tap one to see what is plugged in there.
- **Fold:** the dot on the right of an access point, a switch or a network hides what hangs off it (and shows how many); click it again to open.
- **Click a device** for its panel (a sheet from the bottom on a phone):
  - **Overview:** status, live traffic, IP, MAC, vendor, hostname, network, what it connects through;
  - **Settings:** name, icon, *Connected via*, cable or Wi-Fi, and the devices connected through it. *Reset* returns to the detected name and the automatic icon;
  - **Rules:** block or allow it, and the Shield profiles it is in;
  - **Manage:** where in OPNsense to change it — a fixed IP (a reservation in Kea, Dnsmasq or ISC DHCP, whichever you use), a name in local DNS, firewall rules, a speed limit, Wake on LAN (with the plugin), ping, trace route, leases, ARP. Each says where it goes and opens that page in a new tab; what the page needs (its MAC or IP) is copied first. Only what your GUI has (and your account may open) is offered.

**Block / allow.** Hover a device and click its lock (on a phone the lock is always there), or use **Block device** in its panel (*Rules*). The card is cut through, greys out and shows **Blocked**; click the lock again (or *Undo*) and it lights back up.

<p align="center"><img src="docs/screenshots/networkmap-block.gif" alt="Blocking and allowing a device on the Network Map" width="524"></p>

- **A blocked device gets nothing through the firewall, in either direction:** no Internet, no other networks or VLANs, not even the firewall itself (DNS, the web GUI). Its open connections end at once.
- **What the firewall can't stop:** the device stays connected to your Wi-Fi or switch, and it can still talk to devices on the *same* network, because that traffic never passes the firewall. OPNsense's own built-in rules (DHCP, and the anti-lockout rule for the web GUI if it is on) also come first.
- **Blocks follow the MAC address,** so a new IP address changes nothing.
- **You can't block the device you are using,** so you can't lock yourself out.
- **Finding blocked devices:** a **Blocked** filter shows only them, the device count says how many there are, and *Shield → Profiles* lists them with an *Allow* button.
- **On the firewall:** this uses the table `unisense_blocked` and two floating rules, **UniSense: blocked devices (nothing out / nothing in)**. Saving a block also needs the Network Map privilege.

Everything comes from OPNsense itself — interfaces, gateways, the ARP table, DHCP leases and the built-in traffic monitor; nothing is installed or running in the background. Live traffic samples the LAN interfaces every few seconds while the page is open (the same tool as *Reporting → Traffic*); untick **Live traffic** to turn it off. Device names live in the configuration under *UniSense*, are part of configuration backups, and can be used by any administrator.

Access is a normal privilege, **Lobby: Network Map**, so you can grant it to other users in *System → Access → Groups*. Those users also need the privileges for the data sources they should see (for example *Diagnostics: ARP Table* and *Interfaces: Overview*).

---

### Access points (OpenWrt and UniWRT)

A firewall can't see Wi-Fi: every device behind an access point looks the same to it. Connect your OpenWrt access points and each wireless device finds its own place on the map, under the right access point, with its Wi-Fi network, band and signal. When someone walks from one access point to another, the map follows.

<p align="center"><img src="docs/screenshots/networkmap-aps.png" alt="Wi-Fi devices under their access point, with signal bars" width="760"></p>

| | OpenWrt | OpenWrt with [UniWRT](https://github.com/ox1d3x3/uniwrt-luci) 2.2+ |
|---|---|---|
| To connect | One command over SSH | One button on its page |
| Devices, signal and access point health on this map | ✅ | ✅ |
| Your device names and addresses on the access point's own map | | ✅ |

1. **Get a pairing code.** With UniWRT: *System → UniWRT Theme → UniSense firewall → Connect and manage from UniSense* (or *look only*). Without: the *Access points* dialog shows the command to run.
2. **Paste it** in *Lobby → Wi-Fi → Access points* and press **Connect**. Repeat for each access point (up to 16).

- **Works with** OpenWrt 23.05, 24.10 and 25.12 running as an access point (same network as the firewall). One that does its own routing hides its devices from the firewall, so only its own health shows.
- **What you set by hand** through a switch or another device stays. *Connected via* an access point follows the device to the next one.
- **VLANs:** a device on a Wi-Fi network of its own VLAN stays in that network's group; its panel shows the access point and signal. To draw it under the access point instead, pick that one yourself in *Connected via*.
- **The access point's account** can read who is connected and pass on device names. Only if you allow managing on the access point can it do what the [Wi-Fi page](#wi-fi) does. The key is kept in this firewall's configuration (and its backups), like your other service passwords, and never sent to the browser.
- **Over HTTPS** UniSense accepts only the certificate in the pairing code. If the router makes a new one, connect it again with a new code.
- **Load:** each access point is asked once a minute for the Wi-Fi history, and every 30 seconds while the map or the Wi-Fi page is open.

### Wi-Fi

*Lobby → Wi-Fi* runs your OpenWrt access points from the firewall. You allow it once on each access point; after that you rarely need its own page.

The **overview** shows all of it at once: the networks with who is on them and what they use now, tips on what could be better (each with a button), a **System** card with each access point's processor, memory and temperature (now, average, peak, and a chart of the last 24 hours or 7 days), how busy the air was, every device with its signal, speed and data, and beside that the access point's controls.

<p align="center"><img src="docs/screenshots/wifi-networks.png" alt="The Wi-Fi overview: networks, tips, the last 24 hours, devices, and the access point with its health and controls" width="100%"></p>

- **Networks:** one card for each Wi-Fi name, however many access points and bands it is on. Change the name, password or security, switch it on and off, or **share** it with a QR code (made in your browser).
- **Guest Wi-Fi in one tap:** visitors get the Internet and nothing else: not your devices, not the firewall, not each other. Choose how long (3 hours to a week, or until you switch it off) and, if you like, a speed limit for all guests together. Then a QR code to join.

<p align="center"><img src="docs/screenshots/wifi-guest.png" alt="Making a guest Wi-Fi: name, password, how long and a speed limit" width="100%"></p>

- **Smart-home Wi-Fi in one tap** (UniWRT 2.6): TVs, plugs, cameras and speakers on a Wi-Fi of their own. Your devices use them as before, but they can't open anything on your computers, phones or this firewall. Choose who may use them and whether they may use the Internet, or turn a Wi-Fi you already have into one.

<p align="center"><img src="docs/screenshots/wifi-smart-home.png" alt="Making a smart-home Wi-Fi: name, password, who may use its devices, and Internet on or off" width="100%"></p>

- **On and off times:** under *Edit*, choose days and hours for a network, or let it end after some hours. Good for a children's network at bedtime, or guests off at night.
- **Health and controls of the access point** (UniWRT 2.4): processor, memory, storage, temperature and the speed of each network port. Restart only the Wi-Fi, make its lights blink to find it, switch the lights off for the night (OpenWrt 25.12), or read its log.
- **Speed limits:** for one device (also by cable, from the Network Map) or for everybody on a Wi-Fi together. They count for the Internet only, use OPNsense's own shaper, and nobody else notices them: devices without a limit don't go through it at all.
- **Roaming help** (UniWRT 2.9): a device that looks for a better signal can ask, and gets a list of your access points with the same Wi-Fi (802.11k, and 802.11v where the access point has it). It decides by itself; nothing is moved. Off until you turn it on.
- **Night and restart:** switch the lights of an access point off between two times, and let it restart once a week if it needs that. Both are off until you turn them on.
- **Backup and updates** (UniWRT 2.7): download all settings of an access point as one file, see what is new, and install a new UniWRT with one press. New versions of OpenWrt are only announced, with how to install them on the access point's own page.
- **Access points:** channel, width and power of each radio, how busy the channel was in the last 24 hours, and a search for the quietest channel. Radar channels are marked, because they can interrupt a match.
- **Devices:** signal, link speed and access point of each device, and its last 24 hours as a graph. **Reconnect** or **block** it from there.
- **Why is it slow?** One button on a device. UniSense looks at its signal, band, channel, link speed, your Internet line and who is using it, pings the device ten times, and gives you one answer and one thing to do.
- **Activity:** who joined, left or moved, and when an access point stopped answering. With ntfy or email set up you get a message too.
- **Blocked devices** can be kept off the Wi-Fi as well, not only off the Internet (a switch on *Devices*, off by default). A profile's bedtime has the same option.

<p align="center"><img src="docs/screenshots/wifi-devices.png" alt="Why is it slow: one answer and what was checked, above the signal of the last 24 hours" width="100%"></p>

**If a change goes wrong.** UniSense waits until every network is back on the air and then confirms the change. If one does not come back, the old settings are restored. The access point also does this by itself after 90 seconds (longer on radar channels, where 5 GHz has to listen first), so it works even when it can't be reached any more. Every change to Wi-Fi settings restarts the Wi-Fi for a few seconds. Nothing changes a channel or moves a device by itself.

**How the guest Wi-Fi keeps guests out.** The guest network lives inside the access point and has its own addresses and firewall rules, so you need no VLAN and nothing changes in OPNsense. The access point sends guests to the Internet only and refuses every private address. A guest Wi-Fi goes on the air only after the access point has shown that these rules are loaded; UniSense checks them again every minute. Some things to know: guests appear in OPNsense as the access point's own address, so they are listed on the Wi-Fi page and not one by one on the Network Map; they have IPv4 only; and pages at home, your printer included, are out of their reach.

**How the smart-home Wi-Fi keeps its devices apart.** They stay in your home network, with addresses from this firewall, so Shield, profiles and the Network Map know each one. The access point filters what passes between them and everything else: they get an address, names and (if you allow it) the Internet, and at home they may only answer, for example a phone that casts to a TV. They can't pretend to be the firewall or another device. If those rules are not in place, the access point switches this Wi-Fi off, and the page says why. Some things to know: phones and computers on it would be kept apart too; IPv6 is kept out, so leave Matter devices on your normal Wi-Fi; and smart devices on different access points can't start a connection to each other.

**Times** follow this firewall's clock. A network you switch by hand stays that way until its next switching time. The other networks stay on the air while one switches. Only on a radar channel, where the network is the only one on its radio, does it take about a minute to come on.

**What it needs:** OpenWrt 23.05, 24.10 or 25.12 with UniWRT 2.3 (or the connect script), and HTTPS on the access point. With UniWRT 2.2 everything but the guest Wi-Fi works; health, ports, lights and log need 2.4, the smart-home Wi-Fi 2.6, backup and updates 2.7, changing a network that still allows WPA 2.8, roaming help 2.9. **Where things are kept:** the settings and Wi-Fi passwords stay on the access point; a password is read only when you press *Show* or *Share*, or use a network in a new place. A backup has them too: it goes straight to your browser, and UniSense keeps no copy. The page has a privilege of its own, *Lobby: Wi-Fi*.

## Speed & Ping

**Lobby → Speed & Ping** answers "is my line good for games and streaming?", and fixes the usual reason why it isn't.

<p align="center"><img src="docs/screenshots/linetest-dark.png" alt="Speed and Ping: a finished test with its verdicts, the low-ping mode before and with it, and the nearest game regions" width="100%"></p>

- **The test** takes about 35 seconds and only runs when you press *Start*. The firewall itself pings ten times a second: first on the quiet line, then while the download is full, then while the upload is. The speed is read from the Internet interface's own counters, so others at home count too (and the page says when they were busy).
- **Gaming, Watching, Streaming your game, Video calls:** excellent, good, fair or poor, with the reason. The limits are UniSense's own and stand at the bottom of the page.
- **Game regions:** the distance to Amazon's data centres, where many games rent servers. Not a game's own servers.
- **This device:** the way from your browser to the firewall. If that is unsteady, it is your Wi-Fi, not your line.
- **Low-ping mode:** when the line is full, most modems let everything wait in one long queue, and that is the lag. The mode holds the line a little below its speed with OPNsense's own shaper (two pipes, queues and rules marked *UniSense low ping* under *Firewall → Shaper*), so the queue builds up in the firewall, where FQ-CoDel keeps it short and fair. *Set it up for me* tests, switches it on, tests again, and switches it off where it didn't help. *Enter the speeds* does it by hand.
- **When it can't help:** if the delay comes from behind your line (a crowded provider), no queue at home cures it. The second test shows that, and the mode goes off again.
- **What it uses:** as much data as your line carries in 20 seconds, 3 GB at most, from `speed.cloudflare.com`; pings go to `1.1.1.1`, `8.8.8.8` or `9.9.9.9`. They see your address, like any website. Nothing runs on a schedule.

Access is a separate privilege, **Lobby: Speed and Ping**.

## Activity

**Lobby → Activity** answers "what happened while I was away?".

<p align="center"><img src="docs/screenshots/activity-dark.png" alt="Activity: the Internet, the firewall and an access point over a week, and a timeline of what happened" width="760"></p>

- **The lines at the top** show the Internet, the firewall and each connected access point. Red is an outage, amber a restart; point at a mark for its times. The percentage counts from the day UniSense began to watch.
- **What happened** lists it by day, newest first. *Connections*, *Devices*, *Security* and *System* narrow it down.
- **How exact it is:** UniSense looks once a minute, so times are right to about a minute, and an outage shorter than that can be missed. An access point counts as away after three minutes.
- **How long it goes back:** 30 days. Outages of the Internet and restarts are kept from UniSense 1.55 on; before that, only the last 24 hours are known.
- **What it leaves out:** phones that come and go on the Wi-Fi (*Lobby → Wi-Fi → Activity* has those), and which website someone asked to open (that is in Shield's Requests).
- **On your phone:** the page helps when you look at it. *Set it up* on this page gives you alerts on your phone (see [Phone alerts](#phone-alerts)).

### Keep watch

For things that should always be there. *Choose devices* on this page lists them all, cameras and servers first; or switch on *Tell me when it goes offline* in a device's panel on the Network Map. Up to 20.

- **How it looks:** one ping a minute to each chosen device, and nobody else. A device on the Wi-Fi of a connected access point counts as there, also when it sleeps.
- **When you hear about it:** after three minutes away, once, and when it is back. A device that never answers a ping (many Windows PCs) is noticed later, after up to 25 minutes, because the firewall remembers its address that long.
- **What it leaves alone:** a blocked device is not looked at, because the firewall can't reach it either. If the firewall itself was off, it counts from its start.
- **Not for phones and laptops:** they sleep and leave the house.
- A watched device stays on the Network Map when offline devices are hidden, and can't be forgotten there until you switch this off.

Access is a separate privilege, **Lobby: Activity**. The dashboard's line needs it too, and stays away without it.

## Traffic Map

The map is a fine grid of dots: countries with traffic light up in the accent colour (home in green, blocked in red), and it is never taller than 640 pixels, however big the screen.

**Lobby → Traffic Map** shows which countries your network is talking to, live.

- **Map:** every country your firewall has connections with is shaded by how much traffic it carries; arcs run from your firewall's country to the busiest ones, with streaks of light flowing in (download) and out (upload) at a speed that follows the traffic. Hover a country for its rates, connections and networks.
- **Top 20 countries:** download and upload now, share of all traffic, open connections, data transferred over those connections, and the networks (autonomous systems) behind them. Click a row for its top five networks.
- **Connections:** click *Show the connections* under a country (or a country in *All countries*, or the *Connections* card for every country). Each line shows the device on your network (its Network Map name or hostname), the remote address and port, the service, the network (AS) it belongs to, the live download/upload, the data transferred so far and how long the connection has been open. The busiest 300 are listed; type to filter by device, address, service or network.
- **All countries:** every country your network has talked to since the history started, with data downloaded and uploaded, connections, and when it was last seen ("now" with the live rate if it is active). Sort by any column, search by name; *Clear history* starts afresh. Countries not seen for 90 days are dropped. Clicking the *Countries* card opens this list.

**Where the data comes from.** The page reads the firewall's state table (`pfctl`), the same connections *Firewall → Diagnostics → States* lists, and merges the LAN and NAT copies of each connection. Rates are the change in byte counters between two reads (every 3 seconds while the page is open). For the *All countries* history a second cron job, **UniSense: record Traffic Map history**, reads the state table once a minute, also while the page is closed; it adds only what moved since the previous read, and keeps the totals in `/var/db/unisense/trafficmap-history.json` (written at most once a minute). Connections that start and end between two reads are not counted.

**IP databases.** Two free databases are stored on the firewall in `/var/db/unisense` (about 40 MB) and looked up locally — no address is ever sent to a web service:

| Database | What it gives | Licence | Refreshed |
|---|---|---|---|
| [DB-IP IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite) | the country an address is **located** in | CC BY 4.0 | monthly release |
| [iptoasn.com](https://iptoasn.com) `ip2asn-combined` | the **network** (AS number and organisation), and its registration country as a fallback | public domain | daily |

The installer downloads them once and adds a cron job, **UniSense: update IP-to-country databases**, that runs daily at **01:00** (change the time in *System → Settings → Cron*). *Update now* on the page refreshes them on demand.

**Your firewall's country** comes from its own public address. Behind CGNAT or another router (no public address on the firewall), the country of the time zone set in *System → Settings → General* is used instead.

Access is a separate privilege, **Lobby: Traffic Map**.

---

## Shield

Shield also sees the rest of your firewall: block rules on tables such as **Q-Feeds**, **CrowdSec** or your own aliases show up in Check (with which table lists the address), in recent blocks, in the counts and as alerts, named by their source.

**Suricata.** With OPNsense's *Intrusion Detection* on, its alerts stand among Shield's security alerts, with the rule's name, the device, and whether it was **blocked** or only reported. They count for the badge in the menu and the dashboard, show in Activity, and go to your phone like the others.
- **Which ones:** by default signs that a device of yours is **infected or attacks others**: malware and its control servers, stolen logins, exploits, scans from inside; and what *worked* through a port forward. It goes by what a rule reports, not by its priority, so rules about games, torrents, chat or streaming stay out, although Suricata gives some of them priority 1. Those, and scans of the firewall itself, are only counted. *Settings → Q-Feeds, CrowdSec and Suricata* has *Everything*, and the switch to turn them off.
- **One line per device and rule,** however many addresses. The bell mutes a rule for good (undo it in the same settings), the cross dismisses it until it happens again.
- **Which device?** On WAN every device has the firewall's address. UniSense then asks the firewall's connection table which one it was; if that connection is gone already, the alert says *the firewall or a device behind it*. Add LAN to Suricata's interfaces to always know.
- UniSense only reads Suricata's log. It doesn't switch it on: inspecting all traffic takes memory and speed.
- The protection score stays about Shield's own lists.

**Q-Feeds and CrowdSec switches.** If those plugins are installed, Shield's Settings show how each is set and switch it on or off through the plugin's own API, exactly as its own page does (save, then its Apply): **Q-Feeds** domain blocking in Unbound (it needs its key; its address lists keep working through your own firewall rules) and **CrowdSec** blocking (its firewall bouncer; CrowdSec keeps watching and reporting when it is off). Everything else stays on their own pages. A plugin that isn't installed is named, with where to add it.

**Lobby → Shield** blocks countries and known-bad addresses for every device on your network, and tells you when one of them tries to reach something it shouldn't.

**Blocking a country.** On the Traffic Map, open a country's connections and click **Block** (it warns first if games or voice chat are using that country right now), or add it on the Shield page. Connections *from* that country are dropped; connections *to* it from your devices are refused at once (an immediate error instead of a time-out), and the ones already open are ended. Blocked countries are shaded red on the map. Countries come from the same DB-IP database as the Traffic Map, so it must be downloaded first.

**Presets.** The card at the top of Shield sets ad and tracker blocking in one click:

| Preset | Privacy level | Extras |
|---|---|---|
| Home | Balanced | scams, pop-up ads |
| Gaming | Light | scams |
| Family | Balanced | scams, pop-up ads, gambling, adult content |
| Strict | Strict | every extra |

Gaming-safe stays on in all four. **Shield and your games**, beside the settings, says whether anything on this firewall gets in the way of a game (Suricata set to block, a blocked country, gaming-safe switched off) and what to do when a game won't connect or the ping jumps. Changing a setting yourself shows *Custom*. Everything else lives in the **Settings** tab: each section folds and shows how it is set while folded.

**VPN apps.** In *Settings → VPN apps*: devices can no longer reach known VPN networks ([X4BNet's VPN list](https://github.com/X4BNet/lists_vpn), refreshed daily) or the usual VPN ports (OpenVPN, WireGuard, PPTP, L2TP and PIA's own). Party chat ports for Xbox and PlayStation (UDP 500, 3544 and 4500) stay open, and blocks show as *VPN service* / *VPN port* under Recent blocks, not as alerts. Leave it off if you use a VPN yourself. A VPN that runs over port 443 to an unlisted server can still get through; the *DNS-over-HTTPS, VPN and proxy services* Privacy extra catches many of those by name.

**Threat lists.** Switch them on with the switch on the *Threat lists* card; each list can be turned on or off:

| List | What it contains | Blocks | Default |
|---|---|---|---|
| [Spamhaus DROP](https://www.spamhaus.org/drop/) | hijacked and criminal networks | both ways | on |
| [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) | active botnet command servers (Emotet, QakBot, …) — often only a few at a time | both ways | on |
| [Emerging Threats](https://rules.emergingthreats.net/) compromised hosts | hosts attacking others | inbound | on |
| [CINS Army](https://cinsscore.com/) | scanners and attackers | inbound | on |
| [DShield](https://isc.sans.edu/) top attackers | the networks attacking the most | inbound | on |
| [blocklist.de](https://www.blocklist.de/) | SSH/mail/web attackers, last 48 h | inbound | off |
| [Tor exit nodes](https://www.torproject.org/) | connections from the Tor network | inbound | off |

"Both ways" lists are high-confidence: your devices cannot reach them either, and every attempt becomes an **alert**. Scanner lists only block traffic coming in, so even if one wrongly lists a game server, your outgoing connections are never affected. A cron job, **UniSense: refresh the Shield threat lists**, runs every 15 minutes. Feodo Tracker is refreshed every 15 minutes, the others hourly (Spamhaus every 6 hours, as it asks). Most of the "both ways" protection comes from Spamhaus DROP (about 1,500 hijacked and criminal networks); Feodo Tracker lists active botnet servers only while a campaign runs, so it is often nearly empty. A download that fails or looks wrong never replaces the last good copy. *Update lists now* fetches everything on demand.

**What it changes in your firewall.** Shield adds *External* aliases (`unisense_geoblock`, `unisense_threats`, `unisense_scanners`, `unisense_vpn`, and `unisense_paused` for profiles) and floating block rules named **UniSense Shield: …**, visible under *Firewall → Rules* (*Automation* on 25.7). The rules match traffic entering any interface: from the Internet with a listed source (dropped), or from your devices to a listed destination (refused). Every rule logs, which is how the counters and alerts are made. Private, CGNAT, link-local and loopback ranges, the firewall's own addresses and every **allowed address** are always exempt (a list entry that overlaps them is dropped, and they are added to every table as exceptions). pf empties tables at boot; UniSense fills them again automatically.

**Allowing an address.** Lists are sometimes wrong — a hosting range gets listed and a legitimate site with it. Click the 🔓 button on an alert, a block or an address check and choose how long to let it through: **1 hour, 6 hours, 24 hours, 1 month, until the firewall restarts, or always**. It takes effect at once; timed ones end by themselves and are listed with their time left under *Allowed addresses*, where × blocks it again. "Always" adds it to the permanent list below them.

**Your devices this week.** Every device Shield stopped something for, known-bad first: how much it tried that was blocked, how much of that was known-bad, and what was aimed at it from the Internet (only a device behind a port forward, such as a console; never the firewall's own WAN address). Open one for its week day by day and **where it tried to go**: up to 12 places, most-tried first, with the reason (a threat list, a blocked country, a VPN port, or the firewall table that blocked it, such as Q-Feeds), Check and Allow buttons as on alerts, and a link to that device's DNS queries in Privacy. Up to 64 devices are kept for 7 days; a known-bad place is never pushed out by ordinary ones.

**Address check.** Type any IP (or click 🔍 next to a block or connection): its country and network, the lists it is on, and whether Shield blocks it. Add a free [VirusTotal](https://www.virustotal.com/gui/join-us) or [AbuseIPDB](https://www.abuseipdb.com/register) API key under *Reputation lookups* to see their scores too. With a key, the addresses in your **alerts** from the last week are looked up by the 15-minute background job and their scores shown on the alert (*AbuseIPDB 100%*, *VirusTotal 9/94*): 3 addresses per run, each once a day, which stays inside VirusTotal's free 500 a day and 4 a minute. Other lookups happen only when you click. Switch off **Look up alert addresses automatically** to keep your keys for the manual check only, or remove a key to stop its lookups. Keys stay in the configuration.

**Protection score.** The ring on the card at the top of Shield is a score out of 100; click it for what counts and what would raise it, biggest gain first, each with a button that fixes it or opens the page where it is set:

| Counts | Points |
|---|---|
| Shield on with threat lists | 25 |
| No device tried to reach a known-bad address (in the last 24 h: none; earlier this week: half) | 20 |
| Every list refreshed on time | 10 |
| Block tables loaded | 10 |
| A DNS blocklist for malware domains (Lobby: Privacy, or AdGuard Home) | 10 |
| A scanner list on | 5 |
| HTTPS for the GUI · no SSH root password login · private/bogon blocking on WAN · DNSSEC | 5 each |

What is open to the whole Internet (port forwards, WAN pass rules) is shown but costs nothing: a console's port forward is a choice. More blocks never raise the score. *Excellent* is 90 or more, *Good* 75, *Fair* 50, below that *At risk*.

**Last 24 hours.** Blocks per hour from the Internet, by your devices and to known-bad addresses (hover an hour for its numbers), and **what happened this week**: a device trying a known-bad address, an unusual wave from the Internet (an hour with at least 200 blocks and five times the usual hour, once a full day has been counted), a list that stopped refreshing and when it came back, block tables that could not load. Only changes are recorded, so a list failing for a day is one line, not a hundred. On a fresh install it says when counting began and fills in over the day.

**Profiles.** The *Profiles* tab groups devices you pick from the Network Map (for example the tablets your kids use). A profile can have:

- **Stricter browsing:** on top of your home blocking, it also blocks adult sites, gambling, social media, and VPN or proxy apps, for those devices only. Gaming services and the phone/PC connectivity checks stay allowed. With Privacy's built-in blocking (Unbound) it is one more Unbound blocklist policy per profile, named **UniSense profile: …**, for the profile's addresses only. With AdGuard Home it turns on AdGuard Home's Parental control (adult sites), Safe Browsing and Safe Search for those devices.
- **Blocked services:** apps blocked for those devices only (TikTok, YouTube, Roblox …), on top of the ones blocked for everyone. Always, or only between two times each day (21:00 until 07:00 runs into the morning). The profile card shows *now* while they are blocked. Works with Unbound and with AdGuard Home. With Unbound, at the start and end of the hours Unbound reloads its lists (about a minute) and clears its cache; an app that is already open may keep working until it looks up a new address.
- **With AdGuard Home**, each profile that blocks services or has stricter browsing becomes a persistent client in AdGuard Home named **UniSense profile: …**, with its devices' addresses (IPv4 and IPv6, kept up to date every minute). Its blocked services are everyone's plus the profile's own, and follow the Privacy page when you change everyone's. Only UniSense's clients are added, changed or removed; an address that already belongs to one of your own clients stays with it (the system log says which). When Privacy moves off AdGuard Home, UniSense's clients are taken out of it.
- **Bedtime:** no Internet between two times, with separate times for school nights (Sunday to Thursday) and weekends (Friday and Saturday). A window can run past midnight.
- **Pause:** for 1 hour, until tomorrow morning (06:00), or until you resume.
- **A device in two profiles** with AdGuard Home, Pi-hole or Technitium goes with the first one (they keep an address in one client only); the system log says so. A client of your own for that device, by its address or (with Pi-hole or AdGuard Home) its MAC, keeps it.
- **With Pi-hole**, each profile that blocks services becomes a group named **UniSense profile: …** with its blocked services, and its devices become clients in that group (and in Pi-hole's default group, so your lists still apply).
- **With Technitium**, each profile becomes a group in its Advanced Blocking app (see Privacy below); without that app, the system log says profiles need it.
- **HTTPS to AdGuard Home, Pi-hole or Technitium:** a certificate your firewall trusts is checked as usual. A self-signed one is remembered the first time, and from then on UniSense sends nothing (no password, no token) to a server that shows another one. If you replaced the certificate yourself, press *Save and connect* again.
- **A new address** for AdGuard Home, Pi-hole or Technitium: UniSense takes its entries out of the old server first (if it can reach it), then sets up the new one.

Devices on your own networks are followed by their MAC address (ARP and NDP, every minute), so a new IP address changes nothing; DHCP reservations are not needed. The block page knows these devices too, so it never tells them a site is unblocked when only their profile blocks it. A paused device stays on the Wi-Fi and can still reach the firewall itself (DNS, the block page), but nothing else, and its open connections are ended. This is one more floating rule, **UniSense: paused devices (no Internet)**, using the `unisense_paused` table.

**New devices.** For its first day, UniSense learns the devices on your network without alerting (devices named on the Network Map are known from the start). After that, a device it has never seen shows in a *New devices* card on Overview: **It's mine**, or **Quarantine** (no Internet until you let it back on from the Profiles tab).

<a id="phone-alerts"></a>**Phone alerts.** *Settings → Notifications → Set it up with a QR code* (also on the Activity page): install the free [ntfy](https://ntfy.sh) app, scan the code with an Android phone's camera and open the link (or tap *open it in ntfy* on the phone itself), press *send a test*. On an iPhone, or when the camera only shows text, tap **+** in the app and enter the topic shown. No account. The topic is made in your browser, long and random, and saved with the test. ntfy.sh is a service on the Internet: messages, with the names of your devices, pass through it, and anyone who knows the topic can read them, so keep it like a password; *Make a new one* replaces it. Open the same dialog again to add another phone. Messages late on Android? Open the topic in the app and switch on *Instant delivery*.

**Notifications.** In *Settings → Notifications*: push to your phone with [ntfy](https://ntfy.sh) (as above, or the topic address of your own server, and an access token if it needs one) and/or email over SMTP (STARTTLS, SSL/TLS or none). Choose what to hear about: a device tried to reach a known-bad address, someone asked to unblock a website, a new device joined. You get at most one message per kind each hour; more are grouped into the next one. An access point or a watched device that goes offline or is back is told within minutes. *Send test* checks both channels. Passwords and tokens are never sent back to the browser. Messages name the device (*Kid tablet (10.10.0.50) tried to reach …*): its Network Map name if you gave it one, else its name in your DHCP server (a reservation's description or host name, else the name the device sent: dnsmasq, Kea and ISC dhcpd are all read), else its address. The same names are used in new-device messages and the weekly report.

**Weekly report.** On by default (it only goes out once ntfy or email is set up and Shield is on), every Monday at 08:00, or the day you choose: your protection score and what would raise it, the 7 days before in numbers (blocked from the Internet, the busiest day, stopped from your devices and how many to known-bad addresses), the devices to look at by name, what happened (a list that could not be refreshed and for how long, unusual waves, block tables that failed, new alerts) and whether the lists are up to date. *Preview* shows it in the page; *Send it now* sends it straight away. If every channel is down at 08:00 it is tried again each hour that day.

A cron job, **UniSense: device profiles, new devices and notifications**, runs every minute.

Access is a separate privilege, **Lobby: Shield**. Uninstalling UniSense removes the Shield and profile rules, policies and aliases.

## Privacy

**Lobby → Shield → Privacy** blocks ads, trackers and malware domains for every device on the network. Pick where the blocking happens:

- **Built in (recommended).** The firewall's own DNS (Unbound) does it, so there is nothing to install. UniSense adds one policy, **UniSense Privacy**, to *Services → Unbound DNS → Blocklist* (any policies of your own keep working) and switches on Unbound's query statistics for the dashboard. Lists come with OPNsense:

  | Level | Lists | Good for |
  |---|---|---|
  | Light | hagezi LIGHT + threat feeds (mini) | almost nothing breaks |
  | **Balanced** | hagezi PRO + threat feeds | recommended |
  | Strict | hagezi PRO++ + threat feeds + badware hosters | the odd site may need an Allow |

  Extras: scams and fake shops, pop-up ads, gambling, social networks (26.1+), adult content, and DNS-over-HTTPS / VPN / proxy services.
- **AdGuard Home.** If you already run it on another machine, enter its address and login. UniSense shows its numbers and query log, and Allow / Block go into its custom rules. Lists stay managed in AdGuard Home.
- **Pi-hole** (version 6 or later). Enter its address and its password (or an app password from Pi-hole's *Settings → Web interface / API*). UniSense shows its numbers and query log with the reason for each block, and Allow / Block become Pi-hole domain rules commented **UniSense**; your own rules in Pi-hole are never changed. Blocked services become deny rules (**UniSense service: …**), and profiles become Pi-hole groups (**UniSense profile: …**) with their devices as clients. UniSense keeps one login session and reuses it. An allow for one device becomes a small group of its own (**UniSense device: …**) with that device in it as well as in its profile's group. What Pi-hole can't do here: stricter browsing for a profile and Safe Search. When Privacy moves off Pi-hole, UniSense's groups, clients and service rules are taken out; your Allow / Block rules stay.
- **Technitium DNS Server.** Enter its web console address (port 5380) and either a user name and password or, with no user name, an API token (your user menu → *Create API Token*; best, and it works with two-factor sign-in). UniSense shows its numbers and, with its free **Query Logs (Sqlite)** app, the query log with the reason for each block. Allow / Block go into Technitium's **Allowed** and **Blocked** zones (each covers the domain and its subdomains), and blocked services and the gaming-safe names go there too. Those lists have no comments, so UniSense remembers which names it added and only ever removes those: a name you already had stays yours. Profiles and allows for one device use Technitium's free **Advanced Blocking** app: a group **UniSense profile: …** (or **UniSense device: …**) that starts as a copy of the group the devices already had, plus the profile's blocked services, its allows and, for stricter browsing, hagezi's adult, gambling, social and VPN / proxy lists (game services and phones' Wi-Fi checks stay allowed). Your own groups and map entries are never changed; a device you mapped by its own address keeps your group. No Safe Search. When Privacy moves off Technitium, UniSense's groups and service names are taken out; your Allow / Block rules and the gaming-safe names stay.

**Gaming-safe** (on by default) keeps logins, stores, matchmaking, anti-cheat and voice working for PlayStation, Xbox, Steam, Battle.net, Ubisoft, Activision, EA, Epic, Riot and Discord, whatever the lists say. With AdGuard Home, one button adds the same allow rules there.

**Quick list updates.** Switching a service, typing a block or a profile's hours starting or ending changes only UniSense's own wildcards, so UniSense edits Unbound's compiled blocklist in place (as a full rebuild would make it) and Unbound picks it up within a minute; only changing the lists themselves (the level, an extra) reads every list again.

**Blocked services.** One switch per app blocks every domain it uses, for every device: TikTok, Instagram, Facebook, Snapchat, X, Reddit, Pinterest, WhatsApp, Telegram, YouTube, Netflix, Disney+, Twitch, Roblox and ChatGPT. Built in, they go into the **UniSense Privacy** policy; with AdGuard Home, into its own *Blocked services* (ones you picked there yourself stay). Gaming platforms are left off the list on purpose.

**Safe Search** makes Google, Bing, DuckDuckGo and YouTube show family-safe results. Built in, it uses Unbound's own Safe Search switch (if you had it on already, UniSense leaves it on); with AdGuard Home, its Safe Search setting.

**Allow and block.** Every line of the top lists and the query log has an Allow or Block button; *Your rules* lists them, and you can type a domain. On a blocked line of a device the firewall knows, Allow opens a menu: **for every device**, **only for this device**, or **for its profile** (Kids …). With Unbound, a device with an allow of its own gets a blocklist policy of its own (**UniSense device: …**, a copy of its profile's or the home one, plus its allows) and its profile's policy leaves it out; a profile's allows go into its policy. With AdGuard Home they become rules with `$client` in a block of your custom rules that only UniSense writes (a device's addresses kept up to date every minute; a profile by its client's name), and they also let through what the profile's blocked services would stop. The query log says when a line was *Allowed for this device* or *for the Kids profile*; a block by an Unbound policy of your own names the entry of its domain list. A blocked domain includes all its subdomains. The query log can be narrowed to blocked queries, a search (domains, devices and reasons), or one device.

**Live and why.** **Live** in the query log's header shows new lookups at the top as they happen, every 3 seconds, only while the page is open and in view. Each line's result says why:
- *Your block list* or *Your allow list*, with the rule that matched (a rule for a domain covers its subdomains);
- *Blocked service: TikTok*;
- *On the hagezi PRO list*;
- *Gaming-safe: never blocked*;
- *Answered by the firewall* (Safe Search or a host override).

Blocked lines also say for whom: *every device*, or *Kids profile*. Click the domain to check it again right now for that device: you get the exact entry in Unbound's blocklist that matched (*tiktok.com, which covers all of its subdomains*), and what to change to let it through. The answer is instant: UniSense keeps an index of Unbound's blocklist, split by name into small files, so a click reads one or two of them instead of every name on the list. After the list changes, the first click reads the whole list as before (a second or two) while the index is rebuilt in the background; for a day after you last used it, the every-minute job keeps it current. Reasons come from what Unbound recorded for each lookup (its policy and list). The live view reads only the new rows from Unbound's own database, so it stays light. With AdGuard Home, the reasons come from AdGuard Home's own log.

**Stop devices going around it.** Some devices use their own DNS. Choose the interfaces (LAN, IoT, Guest …), then:
- *Send all plain DNS to this firewall* (built in, OPNsense 26.1+): a port forward answers hard-coded 8.8.8.8 / 1.1.1.1 queries from the firewall, so blocking still applies;
- *Refuse DNS-over-TLS to other servers*: phones using "Private DNS" fall back to yours;
- DNS-over-HTTPS hides in normal web traffic: switch on the *DNS-over-HTTPS, VPN and proxy services* extra (it also blocks public VPN services, so leave it off if you use one).

**Block page.** Under *Stop devices going around it*, switch on *Show a page instead of a broken site*. Blocked names then point at a private address only the firewall answers on (198.18.0.80 by default: change it if it is on one of your networks), where a small UniSense server shows "Stopped by UniSense Shield", the reason and a **Request to unblock** form. On 26.1 and later, web visits to Shield's known-bad addresses show it too, and the firewall forwards all visits to two ports of its own (18080 and 18443), so it never gets in the way of the web GUI.

- **HTTPS**: a page for `https://` sites needs a certificate for each site. Choose a CA from *System → Trust → Authorities* (for example the one your firewall's own GUI certificate comes from) and devices that trust it see the page; other devices see the browser's certificate warning instead, and can still ask at `http://unblock.<your domain>`. Without a CA, HTTPS visits fail at once, as before.
- **Requests** arrive in *Lobby → Shield → Requests*: who, from which device, which website and why. **Approve** for 1 hour, 24 hours, 1 month or always (a website goes on the Privacy allow list for that time; an address gets a Shield allow), or **Decline**. Each device can send 5 requests an hour.
- Only page visits get the page: ads, scripts and images that a page loads are answered empty, so a page full of blocked ads costs nothing. Apps and games never show it: they just can't connect, as before.

Privacy now lives in Shield; the separate **Lobby: Privacy** privilege still covers just Privacy. Switching Privacy off disables the policy and removes the rules; uninstalling UniSense removes the policy, the rule and the port forwards.

---

## Dev logs

**System → UniSense Dev Logs.** If something in UniSense misbehaves, turn on **Record** for 1, 6 or 24 hours, use the firewall as usual or repeat what goes wrong, then **Download dev logs** and send the file to whoever helps you (or attach it to an issue). Recording switches itself off when the time is up, and a red **Dev logs recording** pill in the top bar shows while it runs (a small **REC** mark on phones); the UniSense Dashboard card links here too.

![Dev logs](docs/screenshots/devlogs-dark.png)

**What is recorded**
- Every run of a UniSense tool that configd or cron starts (Shield, Privacy, device profiles and notifications, updates, Traffic Map, Internet health, ports, the block page): when it ran, how long, CPU and peak memory, how it ended, any crash with its traceback, and the warnings it printed.
- The commands each tool ran (pfctl, configctl …) and its web requests (list downloads, update checks, AbuseIPDB / VirusTotal, ntfy, email), with exit codes and timings.
- Where the time goes inside each tool, function by function (sampled every 5 ms, so recording costs about 1 %).
- From the web pages: script errors, and API calls that failed, answered with an error or took over 2 seconds.
- The PHP setup scripts (Privacy and Shield setup, cron jobs, the theme) and the self-repair hook that runs after firmware updates and at boot: what they were asked, how long, their exit code and what they printed.
- In the export: versions, hardware, disk space, UniSense settings (secrets removed), UniSense's cron jobs, file sizes, the UniSense firewall tables, and recent UniSense lines from configd's log.

The every-minute jobs and the pages' frequent polls only keep a one-line timing when they went fine and fast, and keep everything when they were slow, printed a warning, went online (an update check, a list download, a notification) or failed.

**Privacy**
- Passwords, API keys, tokens, notification topics, the path of your ntfy address, the mail sign-in and sender/recipient, and email addresses are masked before anything is written.
- **Hide device addresses and names** (on by default) replaces IP and MAC addresses, device names and the firewall's name with tokens such as `lan-ip-3` that stay the same throughout one export, so a device can still be followed. The sites in your own Privacy allow and block lists become counts, and sites cleared from the DNS cache become tokens.
- Nothing is sent anywhere: the logs stay on the firewall (`/var/db/unisense/devlog`) until you download them. **Clear logs** deletes them and the exports.

**Space:** choose **20 MB, 100 MB (default), 500 MB, 2 GB or No limit** under *Space for logs*. The log is kept in parts, and the oldest part goes first once it's full. Whatever you choose, recording always leaves at least 1 GB, or 5 % of the disk if that's more, free. If the disk gets that full anyway, the oldest parts go, and recording stops itself and notes why. A long recording exports fine: the archive is built in the background (the button shows its progress), reading the log as it goes, so memory stays flat even for gigabytes.

**Cost:** off, a tool loads one small module and checks for one file (a few milliseconds). On, events are written once at the end of each run, nothing touches traffic, and a CI budget checks that recording slows the heaviest list build by under 25 %. The page talks to the recorder only through configd, so it also works when the GUI runs as a non-root user.

The archive holds `summary.txt` (problems first, then the slowest runs, commands, web requests and functions), `devlog.jsonl` (every event), `snapshot.json` and a README. `devlog.py summary FILE` on the firewall prints the same summary for any export.

## Using the theme

1. The installer selects the theme for you. To switch by hand: **System → Settings → General → Theme** → **unisense** → **Save**.
2. Pick light, dark or system mode and an accent colour from the **sun/moon button** in the top bar (on phones it sits next to the menu button).

Each browser keeps its own choice. To reset it, choose **System** and **Blue**, or run `localStorage.clear()` in the browser console on the firewall's GUI.

### Uninstalling

```sh
fetch -o - https://raw.githubusercontent.com/ox1d3x3/unisense/main/install.sh | sh -s -- --uninstall
```

The GUI is switched back to the default **opnsense** theme first, then the Shield rules and aliases, every UniSense file, the IP databases and the scheduled jobs are removed. If Privacy uses AdGuard Home, Pi-hole or Technitium, UniSense's profiles, groups and blocked services are taken out of that server too (your Allow and Block rules stay there). Device names stay in the configuration, so a reinstall picks them up again.

---

## FAQ

**How do updates work?**
The firewall asks GitHub for the newest release every 6 hours at most (only when someone with the *Lobby: UniSense updates* privilege opens the GUI); **Check now** on the UniSense Dashboard card or in the top bar's appearance menu asks at once, and both say when it last looked. When there is a newer release, the top bar and the card show **Update to X**. Clicking it twice downloads that release's `install.sh`, checks it against the release's `SHA256SUMS`, and runs `install.sh install --version X --no-activate --yes` in the background (which checks the release archive against the same `SHA256SUMS` before installing anything); the page shows progress and then a Reload button. Nothing is installed without your click, and the selected theme is left as it is. The log is in `/var/db/unisense/update.log`. To stop the automatic check, switch off **Check for updates automatically** in the top bar's appearance menu (Check now still works).

<details>
<summary><b>Does it survive OPNsense updates?</b></summary>

Yes. UniSense's files live in their own directories, which firmware updates do not touch. If a future OPNsense release changes its page layout, update UniSense by running the one-liner again.
</details>

<details>
<summary><b>Which OPNsense versions are supported?</b></summary>

UniSense is tested against the GUI markup of OPNsense **25.7, 26.1 and 26.7** (see [Testing](#testing)). It only adds CSS and a small script, so it does not affect how the firewall works — if something looks off after an update, switch back to the **opnsense** theme and [open an issue](https://github.com/ox1d3x3/unisense/issues).
</details>

<details>
<summary><b>Which browsers?</b></summary>

Current Chrome, Edge, Firefox and Safari (desktop and mobile). The theme uses `color-mix()` and `:has()`, available in all of them since 2023.
</details>

<details>
<summary><b>The page still looks like the old theme after updating.</b></summary>

The installer refreshes OPNsense's cache key so browsers fetch new files. If you copied files by hand, run `touch /usr/local/opnsense/www/index.php`, or force-reload the page (Ctrl+F5 / Cmd+Shift+R).
</details>

<details>
<summary><b>Some charts use orange/blue/green.</b></summary>

Dashboard meters and the CPU graph follow your accent colour. Multi-series charts (traffic, interface statistics, firewall rules) keep OPNsense's categorical palette so their series stay distinguishable.
</details>

<details>
<summary><b>Will a firmware update break or remove the theme?</b></summary>

No. OPNsense updates replace only the files of their own packages; UniSense's files are left alone. On top of that the installer adds a self-check (`/usr/local/opnsense/scripts/unisense/heal.sh`) that OPNsense runs after every firmware update and at every boot. It verifies every installed file against the installer's list, restores anything missing or empty from a copy of the same release kept in `/var/db/unisense/keep`, and clears the menu cache so the Lobby pages appear under the new core. It never changes your selected theme or cron jobs, and does nothing when all is in place (`sh install.sh --status` shows "Self-repair"). Each release is tested against OPNsense 25.7, 26.1 and 26.7 before it is published.
</details>

<details>
<summary><b>The firewall on the Network Map has no ports, or a cable is in the wrong one.</b></summary>

The sockets come from the firewall's own network ports (the *Lobby: Network Map* privilege reads them through configd). With UniSense 1.14 they didn't show on a real firewall; update to 1.15 or later (run the install line again). A device's port is worked out from its network, or from where your bridge last saw it; if that's wrong, or it says *not detected*, click its cable and pick the port (or use *Firewall port* in its *Settings*). Your choice is kept until you set it back to *Auto*.
</details>

<details>
<summary><b>The Network Map shows a device in the wrong place or without a name.</b></summary>

Devices are grouped by the interface they were seen on (ARP) or, for DHCP-only devices, by their lease. Names come from DHCP leases; devices with a static IP and no lease show their vendor or IP — click them to give them a name. Devices that are only reachable through another router (e.g. behind a mesh in router mode) cannot be seen by the firewall and are not listed.
</details>

<details>
<summary><b>Why does the Traffic Map show my own country so high?</b></summary>

Big services (Netflix, YouTube, Cloudflare, game and update servers) answer from caches close to you, often inside your ISP. The Traffic Map shows where the server you are talking to **is**, so that traffic counts for your own country — which is correct, even if the company is American.
</details>

<details>
<summary><b>The Traffic Map says the database is missing.</b></summary>

The first download runs in the background after installing and takes about a minute. If the firewall could not reach `iptoasn.com` or `download.db-ip.com` then, click **Download now**, or run `configctl unisense geoip update` in a shell. Errors are shown under *IP database* on the page and in the system log.
</details>

<details>
<summary><b>Will Shield slow down my games?</b></summary>

No. Shield only adds lookups in pf's address tables (a radix tree: microseconds, the same mechanism as any alias). Nothing is inspected, proxied or queued. The scanner lists only block traffic coming in, so they can never touch an outgoing game connection. The one thing to think about is **blocking a country**: game servers and matchmaking often run in nearby countries (for Australia, often Singapore or Japan). The Traffic Map warns you when games or voice chat are using a country right now.
</details>

<details>
<summary><b>Something stopped working after I turned Shield on.</b></summary>

Open **Lobby → Shield → Recent blocks**, find the address and click 🔍 to see which list or country blocked it. Then click 🔓 to allow it (for an hour, a day, a month or always), unblock the country, or switch that list off. To switch everything off at once, turn the *Threat lists* switch off and remove the blocked countries; the rules stay but match nothing.
</details>

<details>
<summary><b>A site or app stopped working after I turned on Privacy.</b></summary>

Open **Lobby → Shield → Privacy**, filter the query log to *Blocked* and type part of the site's name or the device (or switch on **Live** and load the site again). The line says what blocked it; click the domain for the exact entry and the fix, or click **Allow**. If several domains are involved, step the level down to *Balanced* or *Light*. Games should not be affected (gaming-safe is on by default); if one is, tell me which so it can be added.
</details>

<details>
<summary><b>Why does my phone show a certificate warning instead of the block page?</b></summary>

For an `https://` site the browser expects that site's own certificate, and only the real site has it. UniSense can show its page there only on devices that trust the CA you chose for the block page (on a PC: import the CA into the system's trusted roots). Everyone else gets the browser's warning, which is still a block. They can ask for the site at `http://unblock.<your domain>`.
</details>

<details>
<summary><b>The VPN extra is on, but my VPN app still connects.</b></summary>

Privacy blocks names. A VPN app that has its servers' addresses built in never asks for a name, so DNS blocking can't stop it; the extra stops VPN websites, sign-ups and apps that look up their servers.
</details>

<details>
<summary><b>Why not IDS/IPS (Suricata) or a paid feed?</b></summary>

They complement each other. Suricata inspects every packet, which costs CPU and some latency on small boxes; Shield is the cheap first layer that drops known-bad addresses before anything else looks at them. If you want more, OPNsense's own *Intrusion Detection* (Suricata, ET Open rules) and the CrowdSec plugin work alongside Shield.
</details>

<details>
<summary><b>Can I change the logo or colours?</b></summary>

Logos are in `build/images/` (`default-logo.svg`, `icon-logo.svg`, `favicon.png`). Colours are design tokens in `assets/stylesheets/config/_tokens.scss` — change them and run `npm run build`.
</details>

---

## Building from source

Requirements: Node.js 18 or newer.

```sh
npm ci
npm run build      # compile assets/stylesheets -> build/css
npm run lint       # stylesheet checks (parse, colour tokens, url()) + ESLint on the browser scripts
npm test           # build check + lint + installer tests (tests/test-install.sh)
sudo sh tests/test-real-php.sh /path/to/opnsense-core   # settheme, migrations and the Network Map model run for real (PHP + phalcon; needs root)
sh scripts/check-plugin.sh   # PHP syntax, XML, model masks, Volt helpers
sh scripts/package.sh   # dist/unisense.tar.gz + install.sh + SHA256SUMS
```

```
misc/theme-unisense/                       plugin directory (opnsense/plugins layout)
└─ src/opnsense/www/themes/unisense/
   ├─ assets/stylesheets/                  SCSS sources
   │  ├─ config/_tokens.scss               light / dark / common design tokens
   │  ├─ config/_bootstrap-vars.scss       Bootstrap 3 variables mapped to tokens
   │  ├─ config/_compat.scss               darken()/rgba()… shims that work on CSS variables
   │  ├─ core/_layout.scss                 upstream OPNsense layout rules (tokenised)
   │  ├─ unisense/                         the UniSense design layer
   │  └─ main.scss, dashboard.scss, …      one entry per stylesheet OPNsense loads
   └─ build/                               what OPNsense serves (css, js/theme.js, images)
```

### Testing

`tests/harness` renders **real OPNsense core templates** (the layout, menu, forms, grids and dialogs from a checkout of [opnsense/core](https://github.com/opnsense/core)) with the theme applied, serves them with canned API responses, and drives them in Chromium:

```sh
pip install playwright jinja2 pillow && playwright install chromium
git clone --depth 1 -b stable/26.7 https://github.com/opnsense/core /tmp/core
cd tests/harness
python3 render.py   --core /tmp/core      # build the pages
python3 shoot.py    --core /tmp/core      # screenshots, light/dark, desktop/phone; fails on JS errors or missing files
python3 interact.py --core /tmp/core      # appearance menu, accents, charts, selects, dialogs, drawer, tablet widths, Network Map, sign-in, footer
python3 perf.py     --core /tmp/core      # frame times, style/layout/paint cost while scrolling, hovering, toggling the rail, switching modes
```

CI runs all of this against OPNsense 25.7, 26.1 and 26.7 on every push and uploads the screenshots as an artifact.

**Releasing:** bump `misc/theme-unisense/src/opnsense/www/themes/unisense/VERSION`, add `.github/release-notes/<version>.md` and push to `main`. When every check passes, CI tags the commit `v<version>` and publishes the release with `unisense.tar.gz`, `install.sh` and `SHA256SUMS`. A version that is already released is skipped.

---

## Contributing

Issues and pull requests are welcome. For visual bugs, please include the OPNsense version, the page (menu path), light or dark mode, your browser, and a screenshot.

## Changelog

Release notes are on the [Releases](https://github.com/ox1d3x3/unisense/releases) page.

---

<div align="center">

Made by [ox1d3x3](https://github.com/ox1d3x3) · Licensed under [BSD 2-Clause](./LICENSE) · Sibling of [UniWRT](https://github.com/ox1d3x3/uniwrt-luci) for OpenWrt

Traffic Map: IP to Country Lite by [DB-IP](https://db-ip.com) (CC BY 4.0) · networks by [iptoasn.com](https://iptoasn.com) · map data [Natural Earth](https://www.naturalearthdata.com) · flags [FlagKit](https://github.com/madebybowtie/FlagKit) (MIT) — see [THIRD-PARTY.md](./THIRD-PARTY.md)

UniSense is an independent project and is not affiliated with or endorsed by Deciso B.V., the OPNsense project or Ubiquiti Inc.

If UniSense is useful to you, a ⭐ helps others find it.

</div>
