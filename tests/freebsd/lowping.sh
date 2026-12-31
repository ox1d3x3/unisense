#!/bin/sh
# The line test and the low-ping mode on a real FreeBSD (.github/workflows/freebsd.yml). This machine is the
# firewall; a device at home and "the Internet" are jails with their own network. Between the firewall and the
# Internet stands modem.py: 20 Mbit/s down, 5 up, and one long queue each way, as in a home's modem.
#   linetest.py runs for real (ping, counters, load); lowping.py loads what OPNsense's templates write.
set -u
exec 2>&1 < /dev/null
cd "$(dirname "$0")" || exit 1
fails=0
ok() { echo "  ok    $1"; }
bad() { echo "  FAIL  $1  ($2)"; fails=$((fails + 1)); }
echo "FreeBSD $(freebsd-version)"
kenv net.inet.ip.fw.default_to_accept=1 > /dev/null         # as OPNsense's own; without it ipfw closes this machine
kldload -n pf dummynet if_epair if_tuntap ipfw
sysctl net.inet.ip.forwarding=1 net.inet.ip.dummynet.io_fast=1 > /dev/null
e="$(ifconfig epair create)"; e="${e%a}"
jail -c name=lphome vnet persist vnet.interface="${e}b"
ifconfig "${e}a" inet 192.168.77.1/24 up
jexec lphome ifconfig lo0 127.0.0.1 up; jexec lphome ifconfig "${e}b" inet 192.168.77.10/24 up; jexec lphome route -q add default 192.168.77.1
wan="$(ifconfig tun create)"; far="$(ifconfig tun create)"
jail -c name=lpinet vnet persist vnet.interface="$far"
python3 modem.py "$wan" "$far" 20 5 300 5 > /tmp/modem.log 2>&1 & modem=$!
sleep 1
ifconfig "$wan" inet 203.0.113.1 203.0.113.10 mtu 1500 up
jexec lpinet ifconfig lo0 127.0.0.1 up; jexec lpinet ifconfig "$far" inet 203.0.113.10 203.0.113.1 mtu 1500 up
jexec lpinet python3 "$PWD/load.py" serve 5001 > /dev/null 2>&1 & s1=$!
jexec lpinet python3 "$PWD/load.py" http 5002 > /dev/null 2>&1 & s2=$!
sleep 1
W=/tmp/lp; mkdir -p "$W/db"
cat > /tmp/route <<X
#!/bin/sh
printf '    gateway: 203.0.113.10\n  interface: $wan\n'
X
chmod +x /tmp/route
printf 'nat on %s inet from 192.168.77.0/24 to any -> (%s)\npass all flags S/SA keep state\n' "$wan" "$wan" | pfctl -qf - ; pfctl -qe
export UNISENSE_CONFIG_XML="$W/config.xml" UNISENSE_CONFIG="$W/config.xml" UNISENSE_DB_DIR="$W/db" UNISENSE_DB="$W/db" UNISENSE_CONFIGCTL="$W/configctl" UNISENSE_ROUTE=/tmp/route \
	UNISENSE_LINETEST_SERVER=http://203.0.113.10:5002 UNISENSE_LINETEST_PING=203.0.113.99,203.0.113.10 UNISENSE_LINETEST_REGION=203.0.113.10:5002 PYTHONDONTWRITEBYTECODE=1
T=../../misc/theme-unisense/src/opnsense/scripts/unisense
config() { # <on> <down> <up>
	{ echo "<opnsense><interfaces><wan><if>$wan</if><descr>WAN</descr></wan></interfaces><OPNsense>"
	[ "$1" = 1 ] && echo '<TrafficShaper><pipes/><queues><queue uuid="a"><number>10001</number><enabled>1</enabled><description>UniSense low ping (download)</description></queue><queue uuid="b"><number>10002</number><enabled>1</enabled><description>UniSense low ping (upload)</description></queue></queues></TrafficShaper>'
	echo "<unisense><lowping><on>$1</on><down>$2</down><up>$3</up><since>0</since></lowping></unisense></OPNsense></opnsense>"; } > "$W/config.xml"
	# what the templates make of LowPing.php's pipes, queues and rules: compared with core's own in tests/test-linetest.py
	sed -e "s/@DOWN@/$2/;s/@UP@/$3/" lowping-dnctl.conf > "$W/dnctl.conf"
	if [ "$1" = 1 ]; then sed "s/@WAN@/$wan/" lowping-ipfw.conf > "$W/ipfw.rules"; else : > "$W/ipfw.rules"; fi
}
cat > "$W/configctl" <<X
#!/bin/sh
echo "\$*" >> $W/calls
case "\$1 \$2" in
	"shaper reload") [ -e $W/broken ] || dnctl $W/dnctl.conf ;;
	"ipfw reload") if [ -s $W/ipfw.rules ]; then ipfw -q $W/ipfw.rules; else ipfw -q -f flush; fi ;;
esac
X
chmod +x "$W/configctl"
finish() { for _ in $(seq 90); do sleep 1; s="$(python3 "$T/linetest.py" status)"; case "$s" in *'"running":false'*) return ;; esac; done; }
get() { python3 -c "import json,sys; d=json.load(open('$W/db/linetest/tests.json'))[-1]; print($1)"; }
is() { if [ "$(get "$2")" = True ]; then ok "$1"; else bad "$1" "$(get "{k: d[k] for k in ('quiet', 'down', 'up', 'mode', 'others', 'regions')}")"; fi; }
near() { p="$(jexec lphome ping -c 40 -i 0.1 -q 203.0.113.10 | tail -2 | tr '\n' ' ')"; echo "$p" | sed -n 's/.*= [0-9.]*\/\([0-9.]*\)\/.*/\1/p'; }
under() { [ "$(echo "${1:-9999} $2" | awk '{ print ($1 < $2) }')" = 1 ]; }

config 0 0 0
python3 "$T/linetest.py" start; echo; finish; echo "$s" | cut -c1-200
is "the test measures the line: about 20 down, 5 up" "17e6 < d['down']['bits'] < 21.5e6 and 4e6 < d['up']['bits'] < 5.4e6"
is "a quiet ping of about 11 ms, nothing lost" "10 < d['quiet']['ms'] < 15 and d['quiet']['loss'] == 0"
is "... which a full line makes a long one" "d['down']['p90'] > 80 and d['up']['p90'] > 80"
is "the first ping target is silent: it took the next" "d['target'] == '203.0.113.10' and d['mode'] is None"
is "the regions, from a handshake" "len(d['regions']) == 6 and all(8 < r[1] < 20 for r in d['regions'])"
get "{k: d[k] for k in ('quiet', 'down', 'up', 'others', 'bytes', 'secs')}"

# switched on while a device at home downloads as much as it can
jexec lphome python3 "$PWD/load.py" down 203.0.113.10 5001 6 25 > /tmp/rate 2>&1 & l=$!
sleep 4; off="$(near)"
config 1 18000 4500; : > "$W/calls"
r="$(python3 "$T/lowping.py" apply)"; tr '\n' ';' < "$W/calls"; echo
[ "$r" = '{"ok":true}' ] && ok "lowping.py puts it in force" || bad "lowping.py apply" "$r"
sleep 2; on="$(near)"
if under "$on" 45 && ! under "$off" 90; then ok "a download that runs: the ping falls at once, from $off to $on ms"; else bad "the ping under a download" "$off, then $on ms"; fi
wait $l; under 14 "$(cat /tmp/rate)" && ok "and the download went on, at $(cat /tmp/rate) Mbit/s" || bad "the download" "$(cat /tmp/rate)"
dnctl sched show | grep -A3 "sched 1000[12]"; dnctl sched show | grep -c "type FQ_CODEL"
[ "$(dnctl sched show | grep -c 'sched 1000[12] type FQ_CODEL')" = 2 ] && ok "the queues are FQ_CODEL's" || bad "the scheduler" "$(dnctl sched show)"
python3 "$T/lowping.py" status; echo
python3 "$T/linetest.py" start > /dev/null; finish
is "tested again: the speeds it is held to" "15.5e6 < d['down']['bits'] < 18.8e6 and 3.6e6 < d['up']['bits'] < 4.8e6 and d['mode'] == [18000, 4500]"
is "... and the ping hardly moves, nothing lost" "d['down']['p90'] < 45 and d['up']['p90'] < 45 and d['down']['loss'] + d['up']['loss'] <= 2.6"
get "{k: d[k] for k in ('quiet', 'down', 'up', 'bytes', 'secs')}"

# a test that is stopped
python3 "$T/linetest.py" start > /dev/null; sleep 3; python3 "$T/linetest.py" stop > /dev/null; finish
echo "$s" | grep -q '"error":"stopped"' && ! pgrep -f "linetest.py load" > /dev/null && ok "stopped: nothing goes on in the background" || bad "stop" "$s"

# the queues do not come: it says so (the page's API then takes the rules out again)
ipfw -q -f flush; for n in 10001 10002; do dnctl queue $n delete; dnctl pipe $n delete; done; touch "$W/broken"
r="$(python3 "$T/lowping.py" apply)"
echo "$r" | grep -q '"undo":true' && ok "without its queues it asks to be taken back: $r" || bad "broken" "$r"
rm "$W/broken"; config 0 0 0; : > "$W/calls"; python3 "$T/lowping.py" apply; echo
grep -n reload "$W/calls" | grep -v template | tr '\n' ' ' | grep -q "1*:*ipfw reload.*shaper reload" && ok "switched off: the rules go before the queues" || bad "order" "$(cat "$W/calls")"
under "$(near)" 20 && ok "and the Internet is as it was" || bad "after it" "no answer"
kill $modem $s1 $s2 2>/dev/null
echo "$fails failed"
[ "$fails" = 0 ]
