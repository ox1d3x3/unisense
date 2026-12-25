# Five releases: smart-home network, backup and updates, speed limits, night and weekly restart, roaming

He chose all five ("add all of them 1 by 1 dont stop"), one release each, report after the fifth. Standing rules: his
gaming devices are never slowed or touched, nothing changes a radio by itself unless he scheduled it, everything new is off
until he switches it on, passwords never in a log.

UniWRT is at 2.5.0 (his other chat): `whole()` for every check of text, the way back of a change also on the flash.
Always fetch and rebase there first.

## 1. Smart-home network (UniSense 1.49.0, UniWRT 2.6.0, helper API 5)
**A Wi-Fi of its own in the same network, kept apart on the access point by a bridge filter.** Not a second subnet like
guests: chosen devices would need a route, NAT and an mDNS relay, OPNsense would see one address, and casting would break.
- Its interfaces have fixed names (`option ifname 'ushome<N>'`, honoured by 23.05 - 25.12), so `ushome*` is the filter's match.
- nft table `bridge unisense_home`. No conntrack: with it every bridged packet of the access point would be tracked.
  Conversations are remembered in dynamic sets, only for packets that go to `ushome*`. First rule: neither side is `ushome*` -> accept.
- Smart device to home, allowed: DHCP, DNS (port 53), ping and NTP to the gateway; answers to what one of your devices asked
  (TCP that is not a new connection; UDP from the set `talk`; answers to a broadcast or multicast question from the set
  `asked`, 15 s); its own announcements (mDNS, SSDP), limited in rate. Public addresses when "Internet" is on. All else dropped,
  IPv6 too (their own Wi-Fi among themselves keeps it).
- Not allowed even so: ARP for the gateway's address or for an address a home device answers for, DHCP answers, the gateway's MAC.
- Home to smart device: everybody, or only the chosen devices (by MAC) and the gateway.
- To the access point itself: nothing but ARP, DHCP and DNS.
- **Fails closed:** loaded before the network at boot. When the rules can't be loaded, its Wi-Fi is switched off in the settings.
  A watcher looks every 5 s ("firewall restart" flushes every table) and loads again, or takes `ushome*` down.
- Module: tried without `kmod-nft-bridge` first; else installed with the router's own package manager; else error `module`.
- Settings in `/etc/config/unisense` (`unisense.home`: on, inet, who, list mac), which a firmware upgrade keeps.
- Only on an access point (not where it is the router itself): error `router`.
- Page: one tap beside Guest Wi-Fi: name, password, "Who may use them" (all my devices / only these), Internet on or off. WPA2, 2.4 and 5 GHz.

## 2. Backup and updates (1.50.0 / 2.7.0, API 6)
- Backup: what `sysupgrade -l` lists, **without** logins and private keys (shadow, rpcd, dropbear, uhttpd's key), from the
  access point straight to the browser. Nothing kept or logged on the firewall. Putting it back: on the access point's own page.
- Updates: UniWRT with its own tested updater, on a press. OpenWrt: said when there is a newer one of the same series, with a
  link to its page. Flashing firmware from here is left out on purpose: it can't be undone or tested here.

## 3. Speed limits (1.51.0, UniWRT only if a network's limit needs it)
Per device and per Wi-Fi network, both on the firewall (cable and Wi-Fi alike), so no new UniWRT. A guest network keeps its
own limit on the access point. As built: any device can get one, and the dialog says that its games and calls live with it
too. Devices without a limit never pass a pipe. OPNsense's own shaper has the pipes, a small plugin file adds pf "match"
rules. A rule without its pipe would cut a device off, so pipes come first and the rules go when a pipe is missing.
Tried on FreeBSD 14.3 and 15.0 in CI (tests/freebsd).

## 4. Night and weekly restart (1.52.0 / UniWRT with the psk-mixed change)
Lights off between two times; a restart on a chosen day and time, once; `psk-mixed` becomes changeable, never offered.

## 5. Roaming help (1.53.0 / UniWRT 2.9.0, API 7)
802.11k, and v where hostapd has it, one switch, off. Nothing in the settings: `rrm_nr_set` and `bss_mgmt_enable` while it
runs, so no device notices; a restart of the Wi-Fi forgets it, UniSense repeats it every ten minutes and after a change.
Each network gets the others with its name, other access points first, then its own other band. No device is ever told to
move. usteer and DAWN keep it to themselves. Tried on real OpenWrt with a real client on simulated radios (uniwrt-luci,
tests/roaming), not between two real access points.
