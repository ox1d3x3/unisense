#!/bin/sh
# Keep watch on a real FreeBSD (.github/workflows/freebsd.yml): ping, and how long the ARP table remembers a device
# that is gone while it is still being asked for. The devices are jails with their own network.
set -u
exec 2>&1 < /dev/null
cd "$(dirname "$0")" || exit 1
fails=0
ok() { echo "  ok    $1"; }
bad() { echo "  FAIL  $1  ($2)"; fails=$((fails + 1)); }
echo "Keep watch, FreeBSD $(freebsd-version)"
kldload -n pf if_epair ipfw 2> /dev/null
W=/tmp/watch; rm -rf "$W"; mkdir -p "$W"
export UNISENSE_DB="$W" UNISENSE_CONFIG_XML="$W/config.xml" UNISENSE_CONFIG="$W/config.xml" UNISENSE_PROFILES_DIR="$W/profiles" \
	UNISENSE_SHIELD_DIR="$W/shield" UNISENSE_AP_DIR="$W/ap" PYTHONDONTWRITEBYTECODE=1
TOOL=../../misc/theme-unisense/src/opnsense/scripts/unisense/watch.py
for n in 1 2; do
	e="$(ifconfig epair create)"; e="${e%a}"
	jail -c name="dev$n" vnet persist vnet.interface="${e}b"
	ifconfig "${e}a" inet "192.168.7$n.1/24" up
	jexec "dev$n" ifconfig "${e}b" inet "192.168.7$n.2/24" up
	eval "IF$n=${e}a; IN$n=${e}b; MAC$n=$(jexec "dev$n" ifconfig "${e}b" | awk '/ether/ { print $2 }')"
done
# the second one never answers a ping, like a PC with its own firewall
jexec dev2 sysctl net.inet.icmp.icmplim > /dev/null
jexec dev2 pfctl -qe 2> /dev/null
printf 'block drop quick inet proto icmp all\npass all\n' | jexec dev2 pfctl -qf - || bad "a device that drops pings" "no pf in the jail"
cat > "$W/config.xml" <<X
<?xml version="1.0"?><opnsense><interfaces><lan><if>$IF1</if></lan><opt1><if>$IF2</if></opt1></interfaces><OPNsense><unisense>
<profiles><watched>$MAC1,$MAC2</watched></profiles></unisense></OPNsense></opnsense>
X
state() { python3 -c "import json,sys; d=json.load(open('$W/watch.json'))['devs'][sys.argv[1]]; o=d.get('outs') or []; print(d.get('by','arp'), 'off' if o and not o[-1][1] else 'here' if d.get('ok') else 'new')" "$1"; }
# looks a minute apart by the tool's clock, without waiting for it
look() { python3 -c "import sys; sys.path.insert(0, '$(dirname "$TOOL")'); import watch; watch.tick(float(sys.argv[1]))" "$1" || bad "it runs" "$1"; }
now=$(date +%s)
ping -c 1 -t 2 192.168.71.2 > /dev/null; ping -c 1 -t 1 192.168.72.2 > /dev/null && bad "a device that drops pings" "it answered"
look "$now"
[ "$(state "$MAC1")" = "ping here" ] && ok "a device that answers" || bad "a device that answers" "$(state "$MAC1")"
[ "$(state "$MAC2")" = "arp here" ] && ok "one that never answers a ping, known from the ARP table" || bad "one that never answers" "$(state "$MAC2"); $(arp -an)"
# the times in the ARP table made short: 20 s in place of 20 min
sysctl net.link.ether.inet.max_age=20 > /dev/null
arp -d 192.168.71.2 > /dev/null; arp -d 192.168.72.2 > /dev/null
look $((now + 60))
[ "$(state "$MAC1") $(state "$MAC2")" = "ping here arp here" ] && ok "found again when the table was emptied" || bad "found again" "$(state "$MAC1") $(state "$MAC2")"
jexec dev1 ifconfig "$IN1" down; jexec dev2 ifconfig "$IN2" down
s=$(date +%s)
look $((now + 120))
e=$(($(date +%s) - s))
[ "$e" -le 5 ] && ok "a look with both away takes $e s" || bad "a look with both away" "$e s"
[ "$(state "$MAC1")" = "ping here" ] && ok "one missed answer is no news" || bad "one missed answer" "$(state "$MAC1")"
i=0
while arp -an | grep -qi "$MAC2" && [ $i -lt 60 ]; do ping -c 1 -t 1 192.168.72.2 > /dev/null; sleep 1; i=$((i + 2)); done
arp -an | grep -qi "$MAC2" && bad "the ARP table forgets a device that is asked for but gone" "$(arp -an)" || ok "the ARP table forgets it although it is asked for all the time (after about $i s)"
for m in 180 240 300; do look $((now + m)); done
[ "$(state "$MAC1") $(state "$MAC2")" = "ping off arp off" ] && ok "both are reported away" || bad "both are reported away" "$(state "$MAC1") $(state "$MAC2")"
jexec dev1 ifconfig "$IN1" up; jexec dev2 ifconfig "$IN2" up; sleep 1
look $((now + 360))
[ "$(state "$MAC1") $(state "$MAC2")" = "ping here arp here" ] && ok "both are back, also the one that never answers" || bad "both are back" "$(state "$MAC1") $(state "$MAC2"); $(arp -an)"
sysctl net.link.ether.inet.max_age=1200 > /dev/null
for n in 1 2; do jail -r "dev$n"; done
ifconfig "$IF1" destroy; ifconfig "$IF2" destroy
echo "$fails failed"
[ "$fails" -eq 0 ]
