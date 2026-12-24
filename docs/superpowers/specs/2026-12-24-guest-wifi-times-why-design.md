# 1.47: guest Wi-Fi, on/off times, "Why is it slow?" (with UniWRT 2.3)

Approved by Mahabub on 2026-12-24 (three features, one release). His line is about 50 Mbit/s down, one access point
(Xiaomi AX6S, OpenWrt 25.12), OPNsense in front. Gaming must not suffer.

## Approaches for the guest network
| | what | why (not) |
|---|---|---|
| A | VLAN on both ends (interface, DHCP and rules on OPNsense) | real per-guest view on the firewall; but every switch between must pass tags, and it rewires a running firewall. Not testable here |
| B | same network, bridge rules on the access point (UniFi's way) | needs `kmod-nft-bridge`, which OpenWrt does not install |
| **C** | **a network of its own inside the access point, translated behind its address** | only the access point changes, any switch, any number of access points, testable with real packets |

Chosen: C. Price: the firewall sees guests as the access point's one address (no guest on the Network Map; the Wi-Fi page lists them).

## Access point (UniWRT 2.3, helper API 3)
- `network.usguest` (bridge `br-usguest`, an IPv4 /24 the access point has no route for), Wi-Fi networks on it with `isolate` and `bridge_isolate`.
- `/etc/init.d/unisense-guest`: its own table `inet unisense_guest` (loaded in one piece, never taken away while a guest network could exist) and its own
  dnsmasq process on that bridge only. UCI's dhcp and firewall settings are not touched: starting the system's dnsmasq on a "dumb" access point could
  hand out addresses on the home network. fw4, where it runs, lets marked guest packets pass (`/usr/share/nftables.d/chain-pre`); only our table sets the mark, so
  without it fw4 refuses them.
- Guests reach: the Internet over IPv4, DNS (every query to port 53 is answered by our dnsmasq, which asks the firewall when that answers DNS), DHCP, ping to the
  bridge. Not: private, link-local, shared and multicast ranges, the access point itself, each other, IPv6.
- **Order: the network, rules and DHCP first and proven (`status.guest.ok`), then the Wi-Fi name.** `wifi_set` refuses a guest network while that is not so.
- Optional limit for all guests of one access point together (policing in nft, each direction).

## Times
- In the settings (AccessPoints model): per network name: days, on, off (firewall time), and/or an end ("for 8 hours").
- The every-minute check acts when what should be differs from what it last put through: a switch by hand holds until the next switching moment. It uses the page's job
  (with the undo), never while another change runs, and tries again each minute until the access point shows it (10 times, then an event).
- OpenWrt 23.05, 24.10 and 25.12 add and remove one network in place (`iface_reload_config`); a radio restarts only when its first network appears or in special
  setups. The page says so, and warns where the radio is on a radar channel.

## Why is it slow?
`wifi.py why <mac>`: signal now and over the day, band (and whether the device has been on 5 GHz here), channel use, link speed against the Internet line, Wi-Fi
generation, a pause/bedtime/block, how busy the line is, and 10 pings from the firewall. Answer: one headline, one tip, and the list of what was checked.

## Not in it
VLAN networks, a portal page, vouchers, per-guest view on the firewall, roaming help.
