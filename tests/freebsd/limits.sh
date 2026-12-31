#!/bin/sh
# Speed limits on a real FreeBSD (.github/workflows/freebsd.yml): pf and dummynet do what Limits.php counts on.
# This machine is the firewall; a limited device, one without a limit and "the Internet" are jails with their own
# network. Rules like the ones OPNsense writes from unisense.inc: tests/freebsd/limits.conf.
set -u
exec 2>&1 < /dev/null
cd "$(dirname "$0")" || exit 1
fails=0
ok() { echo "  ok    $1"; }
bad() { echo "  FAIL  $1  ($2)"; fails=$((fails + 1)); }
echo "FreeBSD $(freebsd-version)"
kldload -n pf dummynet if_epair
sysctl net.inet.ip.forwarding=1 net.inet.ip.dummynet.io_fast=1 > /dev/null
kldstat -q -m ipfw && bad "ipfw is not needed" "it is loaded" || ok "ipfw is not loaded"

host() { # name, its address, this machine's address there
	e="$(ifconfig epair create)"; e="${e%a}"
	jail -c name="$1" vnet persist vnet.interface="${e}b"
	ifconfig "${e}a" inet "$3/24" up
	jexec "$1" ifconfig lo0 127.0.0.1 up
	jexec "$1" ifconfig "${e}b" inet "$2/24" up
	jexec "$1" route -q add default "$3" > /dev/null
	eval "if_$1=${e}a"
}
host slow 192.168.1.10 192.168.1.1
host free 192.168.2.10 192.168.2.1
host nas 192.168.3.10 192.168.3.1
host inet 198.51.100.10 198.51.100.1

# as OPNsense's own template writes them, and as its rc.d/dnctl loads them
cat > /tmp/dnctl.conf <<'X'
pipe 10001 config bw 20Mbit/s type fq_codel noecn
pipe 10002 config bw 4Mbit/s type fq_codel noecn
queue 10001 config pipe 10001 weight 100
queue 10002 config pipe 10002 weight 100
X
dnctl /tmp/dnctl.conf && ok "dummynet takes the pipes" || bad "dummynet takes the pipes" "see above"
pfctl -nf limits.conf && ok "pf takes the rules" || bad "pf takes the rules" "see above"
pfctl -qe; pfctl -qf limits.conf
pfctl -q -t unisense_limit_1 -T replace 192.168.1.10

now() { python3 -c 'import time; print(time.time())'; }
# Mbit/s of N megabytes from one to the other. $5: who opens the connection
speed() { # from to address MB [who]
	jexec "$2" timeout 90 sh -c "nc -l 5001 > /dev/null" &
	sleep 1
	a="$(now)"
	jexec "$1" timeout 90 sh -c "dd if=/dev/zero bs=1m count=$4 2>/dev/null | nc -N -w 60 $3 5001"
	wait $!
	b="$(now)"
	echo "$a $b $4" | awk '{ printf "%.1f", $3 * 8.388608 / ($2 - $1) }'
}
down() { # the device asks, the Internet sends
	jexec inet timeout 90 sh -c "dd if=/dev/zero bs=1m count=$2 2>/dev/null | nc -N -l 5002" &
	sleep 1
	a="$(now)"; jexec "$1" timeout 90 sh -c "nc -d -w 60 198.51.100.10 5002 > /dev/null"; b="$(now)"
	wait $!
	echo "$a $b $2" | awk '{ printf "%.1f", $3 * 8.388608 / ($2 - $1) }'
}
between() { echo "$1 $2 $3" | awk '{ exit !($1 >= $2 && $1 <= $3) }'; }
is() { if between "$2" "$3" "$4"; then ok "$1: $2 Mbit/s"; else bad "$1" "$2 Mbit/s, wanted $3 to $4"; fi; }

is "upload of the limited device (4)" "$(speed slow inet 198.51.100.10 3)" 2.5 4.6
is "its download (20)" "$(down slow 10)" 14 22
is "started from outside (a port forward): download (20)" "$(speed inet slow 192.168.1.10 10)" 14 22
is "to its own NAS it is not limited" "$(speed slow nas 192.168.3.10 200)" 100 99999
is "a device without a limit: upload" "$(speed free inet 198.51.100.10 200)" 100 99999
is "its download" "$(down free 200)" 100 99999

# the other one plays while the limited one downloads as much as it can
jexec inet timeout 60 sh -c "dd if=/dev/zero bs=1m count=30 2>/dev/null | nc -N -l 5003" &
sleep 1
jexec slow timeout 60 sh -c "nc -d -w 60 198.51.100.10 5003 > /dev/null" &
sleep 2
p="$(jexec free ping -c 40 -i 0.05 -q 198.51.100.10)"; echo "$p" | tail -2
avg="$(echo "$p" | sed -n 's/.*= [0-9.]*\/\([0-9.]*\)\/.*/\1/p')"
if between "${avg:-99}" 0 3 && echo "$p" | grep -q ' 0.0% packet loss'; then ok "meanwhile a game elsewhere: $avg ms, nothing lost"; else bad "a game meanwhile" "$avg ms"; fi
q="$(dnctl pipe show | grep -c '^1000.: ')"; dnctl pipe show
[ "$q" = 2 ] && ok "only its two pipes" || bad "only its two pipes" "$q"
kill %1 %2 2>/dev/null

# the device itself stays usable while it downloads
jexec inet timeout 60 sh -c "dd if=/dev/zero bs=1m count=30 2>/dev/null | nc -N -l 5004" &
sleep 1
jexec slow timeout 60 sh -c "nc -d -w 60 198.51.100.10 5004 > /dev/null" &
sleep 2
p="$(jexec slow ping -c 20 -i 0.1 -q 198.51.100.10 | tail -2 | tr '\n' ' ')"
avg="$(echo "$p" | sed -n 's/.*= [0-9.]*\/\([0-9.]*\)\/.*/\1/p')"
between "${avg:-999}" 0 25 && echo "$p" | grep -q " 0.0% packet loss" && ok "and the limited one answers in $avg ms while it does" || bad "the limited device while it downloads" "$p"
kill %1 %2 2>/dev/null; sleep 1

# ---- UniSense's own tool, with this machine's pf, dummynet and ARP table. Only configd is made up
W=/tmp/us; mkdir -p "$W/profiles" "$W/plug"
grep -v dnqueue limits.conf > "$W/none.conf"
mac="$(arp -an | sed -n 's/^? (192.168.1.10) at \([0-9a-f:]*\) .*/\1/p')"
config() { # <limit> or nothing
	cat > "$W/config.xml" <<X
<opnsense><OPNsense><TrafficShaper><pipes><pipe uuid="d"><number>10001</number><enabled>1</enabled></pipe><pipe uuid="u"><number>10002</number><enabled>1</enabled></pipe></pipes><queues><queue uuid="qd"><number>10001</number><enabled>1</enabled></queue><queue uuid="qu"><number>10002</number><enabled>1</enabled></queue></queues></TrafficShaper>
<unisense><limits><limits>$1</limits></limits><profiles/></unisense></OPNsense></opnsense>
X
}
cat > "$W/configctl" <<X
#!/bin/sh
echo "\$*" >> $W/calls
case "\$1 \$2" in
	"shaper reload") [ -e $W/broken ] || dnctl /tmp/dnctl.conf ;;
	"filter reload") if [ -e $W/plug/unisense.inc ]; then pfctl -qf $PWD/limits.conf; else pfctl -qf $W/none.conf; fi ;;
esac
X
chmod +x "$W/configctl"
export UNISENSE_CONFIG_XML="$W/config.xml" UNISENSE_CONFIG="$W/config.xml" UNISENSE_PROFILES_DIR="$W/profiles" UNISENSE_DB_DIR="$W" UNISENSE_CONFIGCTL="$W/configctl" UNISENSE_PLUGIN="$W/plug/unisense.inc" PYTHONDONTWRITEBYTECODE=1
TOOL=../../misc/theme-unisense/src/opnsense/scripts/unisense/limits.py
pfctl -qf "$W/none.conf"; pfctl -q -k 192.168.1.10; for n in 10001 10002; do dnctl queue $n delete; dnctl pipe $n delete; done
LIMIT="<limit uuid=\"x\"><slot>1</slot><kind>device</kind><who>$mac</who><down>20</down><up>4</up><pipe_down>d</pipe_down><pipe_up>u</pipe_up><queue_down>qd</queue_down><queue_up>qu</queue_up></limit>"
is "no limit yet" "$(down slow 200)" 100 99999
# a download that is running when the limit comes
jexec inet timeout 60 sh -c "dd if=/dev/zero bs=1m count=100000 2>/dev/null | nc -N -l 5005" &
sleep 1
jexec slow timeout 60 sh -c "nc -d -w 5 198.51.100.10 5005 > /dev/null" &
sleep 1
config "$LIMIT"
out="$(python3 "$TOOL" apply)"; echo "$out"; cat "$W/calls"
[ "$out" = '{"ok":true,"error":""}' ] && ok "limits.py puts it in force" || bad "limits.py apply" "$out"
[ "$(pfctl -q -t unisense_limit_1 -T show | tr -d ' ')" = 192.168.1.10 ] && ok "the device's address, from its MAC" || bad "its table" "$(pfctl -t unisense_limit_1 -T show)"
pfctl -ss | grep -q "192.168.1.10.*5005" && bad "a download that ran before does not go on without the limit" "$(pfctl -ss | grep 5005)" || ok "a download that ran before does not go on without the limit"
kill %1 %2 2>/dev/null
is "its download now (20)" "$(down slow 10)" 14 22
python3 "$TOOL" status; echo
# a limit in one direction only: the other one has a pipe too (4000 Mbit/s, Limits.php), and has to stay open
sends() { # the device sends to the Internet
	jexec inet timeout 90 sh -c "nc -d -l 5006 > /dev/null" &
	sleep 1
	a="$(now)"; jexec "$1" timeout 90 sh -c "dd if=/dev/zero bs=1m count=$2 2>/dev/null | nc -N -w 60 198.51.100.10 5006"; wait $!; b="$(now)"
	echo "$a $b $2" | awk '{ printf "%.1f", $3 * 8.388608 / ($2 - $1) }'
}
cp /tmp/dnctl.conf /tmp/dnctl.both
is "both ways: it sends (4)" "$(sends slow 3)" 2.5 4.6
sed 's/bw 4Mbit/bw 4000Mbit/' /tmp/dnctl.both > /tmp/dnctl.conf
python3 "$TOOL" apply; echo
is "download only: it downloads (20)" "$(down slow 10)" 14 22
is "download only: it sends as fast as it can" "$(sends slow 400)" 400 99999
sed 's/bw 20Mbit/bw 4000Mbit/' /tmp/dnctl.both > /tmp/dnctl.conf
python3 "$TOOL" apply; echo
is "upload only: it sends (4)" "$(sends slow 3)" 2.5 4.6
is "upload only: it downloads as fast as it can" "$(down slow 400)" 150 99999       # its answers go through the 4 Mbit/s: they are enough for about 230
cp /tmp/dnctl.both /tmp/dnctl.conf
config ""
python3 "$TOOL" apply; echo
[ ! -e "$W/plug/unisense.inc" ] && ok "taken away: OPNsense gets no rules from UniSense any more" || bad "the plugin file" "is still there"
is "full speed again" "$(down slow 200)" 100 99999
# pipes that do not come: never a rule without its pipe
for n in 10001 10002; do dnctl queue $n delete; dnctl pipe $n delete; done 2>/dev/null; touch "$W/broken"; config "$LIMIT"
out="$(python3 "$TOOL" apply)"; echo "$out"
[ "$out" = '{"ok":false,"error":"pipes"}' ] && ok "without its pipes it says so" || bad "without its pipes" "$out"
is "…and the device is not cut off" "$(down slow 200)" 100 99999

# what other parts of UniSense ask FreeBSD
timeout 20 nc -l 127.0.0.1 8443 & sleep 0.5
s="$(sockstat -4 -6 -l -q -P tcp -p 8443)"; echo "$s"
echo "$s" | awk '$2 == "nc" && $6 == "127.0.0.1:8443" { f = 1 } END { exit !f }' && ok "sockstat tells who listens, in the columns we read" || bad "sockstat" "$s"
kill $! 2>/dev/null
echo "$fails failed"
exit "$fails"
