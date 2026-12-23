# UniSense 1.46 + UniWRT 2.2: manage OpenWrt access points from UniSense

**Why:** Mahabub's AP is connected. He wants to run it completely from the UniSense GUI, as easily as UniFi:
create and change Wi-Fi networks, see how Wi-Fi is doing, block and schedule devices. LuCI should be needed once.

## Rules that stay
- Gaming is never touched: nothing changes a channel, moves or drops a device unless the user asks (or a block/bedtime he set does).
- The AP stays the source of truth: settings are read from it and written to it, so LuCI edits keep working. No Wi-Fi password is kept on the firewall.
- Managing is a separate permission given ON THE AP (two clear choices when pairing; an "Allow managing" switch for an AP paired before). Without it everything works as in 1.45.
- Managing needs HTTPS (pinned certificate). Refused by both ends otherwise.
- The helper never calls rpcd's own objects. It edits UCI through ucode's own cursor.

## AP side: unisense.ap (role unisense-ap-manage, own ACL group)
- status gains: manage (bool), proto features, wired: [[mac, port]] from the bridge's forwarding table (not Wi-Fi ports, not the uplink).
- wifi: radios {id, band, channel, width, power, country, on, channels[], widths[]}, networks {id, radio, ssid, security, hidden, isolate, on, lan, has_key, simple}, lans[], wpa3, rev. Never a password.
- wifi_set {rev, ops[]}: radio / net / add / del. Everything validated first, all or nothing. Refused when rev is stale. Backs up /etc/config/wireless, commits, reloads, and arms an undo on the AP itself (90 s, detached shell: survives rpcd restarts) unless wifi_keep comes. On boot with a leftover backup: nothing (tmpfs is gone, the saved config stands).
- wifi_keep / wifi_undo. wifi_key {id}: ONE password, only when asked (Show / Share QR).
- block {macs[], secs}: the whole list; hostapd del_client with ban_time (<= 30 min: the C code overflows above 35), renewed every minute, lifted with ban_time 0 for those no longer listed. Firewall gone: bans run out by themselves.
- kick {mac}, scan {dev}, rename {host}, reboot.

## Firewall side
- wifi.py: read all APs, apply (set, wait until hostapd shows every expected network or a DFS wait, keep; else undo and say why), key, kick, scan, reboot, rename.
- Secrets never on a command line or in configd's log: PHP writes a 0600 temp file, the script opens it without following links and deletes it.
- Api/WifiController + own privilege "Lobby: Wi-Fi" (Network Map privilege alone must not allow managing).
- Minute job: profiles tick spawns accesspoints.py tick, only when an AP is connected: one status call per AP, history, block list, alerts. A slow AP never delays pausing.
- history: SQLite, one row a minute per Wi-Fi device, 7 days; events (joined, left, moved, AP offline/online, settings changed) 30 days.
- settings: wifi_block (blocked + quarantined devices also at Wi-Fi level, off by default), profile field wifi_off ("Wi-Fi off at bedtime", off by default), ev_wifi (AP offline/online notification).

## Page: Lobby > Wi-Fi
Tabs: Overview (APs, channel load), Networks (cards by name across APs: on/off, edit, share QR, delete, new), Devices (signal, speed, history graph, reconnect, block), Activity. Radio settings per AP. First visit with an AP that does not allow managing: one card that says exactly what to press.
A password change says who will drop off. If the browser itself is on that Wi-Fi, the page waits and picks up the result.

## Not now (1.47)
Guest network in one click (VLAN on both ends + firewall rules + time limit), roaming help, several-AP templates.
