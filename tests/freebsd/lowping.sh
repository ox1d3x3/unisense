#!/bin/sh
# EXPERIMENT (lab/lowping): which way of shaping keeps the ping of a home low, alone and beside a speed limit
set -u
exec 2>&1 < /dev/null
cd "$(dirname "$0")" || exit 1
echo "FreeBSD $(freebsd-version)"
kenv net.inet.ip.fw.default_to_accept=1 > /dev/null
kldload -n pf dummynet if_epair if_tuntap ipfw
sysctl net.inet.ip.forwarding=1 net.inet.ip.dummynet.io_fast=1 net.inet.ip.fw.enable kern.hz net.inet.tcp.sendbuf_max
e="$(ifconfig epair create)"; e="${e%a}"
jail -c name=home vnet persist vnet.interface="${e}b"
ifconfig "${e}a" inet 192.168.1.1/24 up
jexec home ifconfig lo0 127.0.0.1 up; jexec home ifconfig "${e}b" inet 192.168.1.10/24 up; jexec home route -q add default 192.168.1.1
ifconfig tun0 create; ifconfig tun1 create
jail -c name=inet vnet persist vnet.interface=tun1
python3 modem.py tun0 tun1 20 5 400 5 & 
sleep 1
ifconfig tun0 inet 198.51.100.1 198.51.100.10 mtu 1500 up
jexec inet ifconfig lo0 127.0.0.1 up; jexec inet ifconfig tun1 inet 198.51.100.10 198.51.100.1 mtu 1500 up
jexec inet python3 "$PWD/load.py" serve 5001 &
sleep 1
rules() { # <match lines of the WAN> <limit?>
	{ echo 'table <unisense_local> { 10.0.0.0/8, 192.168.0.0/16 }'; echo 'table <unisense_limit_1> persist { 192.168.1.10 }'
	echo 'nat on tun0 inet from 192.168.1.0/24 to any -> (tun0)'
	[ "$2" = limit ] && { echo 'match in inet from {<unisense_limit_1>} to {!<unisense_local>} dnqueue (10002, 10001)'; echo 'match out inet from {!<unisense_local>} to {<unisense_limit_1>} dnqueue (10001, 10002)'; }
	[ -n "$1" ] && printf '%s\n' "$1"
	echo 'pass all flags S/SA keep state'; } > /tmp/pf.conf
	pfctl -qf /tmp/pf.conf || cat /tmp/pf.conf; pfctl -q -F states
}
pfctl -qe
dnctl pipe 10001 config bw 10Mbit/s type fq_codel noecn; dnctl pipe 10002 config bw 2Mbit/s type fq_codel noecn
dnctl pipe 10003 config bw 18Mbit/s type fq_codel ecn; dnctl pipe 10004 config bw 4500Kbit/s type fq_codel ecn
for n in 10001 10002 10003 10004; do dnctl queue $n config pipe $n weight 100; done
dnctl queue show; dnctl sched show
measure() { # name
	echo "== $1"
	for k in down up; do
		jexec home python3 "$PWD/load.py" $k 198.51.100.10 5001 6 10 > /tmp/rate &
		l=$!; sleep 3
		p="$(jexec home ping -c 50 -i 0.1 -q 198.51.100.10 | tail -2 | tr '\n' ' ')"
		f="$(ping -c 10 -i 0.1 -q 198.51.100.10 | tail -1)"
		wait $l
		echo "$k $(cat /tmp/rate) Mbit/s | home: $p | firewall: $f"
	done
}
rules '' no; echo "idle: $(jexec home ping -c 20 -i 0.1 -q 198.51.100.10 | tail -1)"
measure "nothing"
rules 'match out on tun0 inet all dnqueue (10004, 10003)
match in on tun0 inet all dnqueue (10003, 10004)' no; measure "pf match on the WAN"
rules 'match out on tun0 inet all dnqueue (10004, 10003)
match in on tun0 inet all dnqueue (10003, 10004)' limit; measure "pf match on the WAN + limit 10/2"
rules '' limit; measure "limit alone"
cat > /tmp/ipfw.rules <<'X'
flush
add 200 skipto 60000 ipv4 from 127.0.0.0/8 to any
add 60000 return via any
add 60001 queue 10003 ip from any to any src-port any dst-port any in via tun0
add 60002 queue 10004 ip from any to any src-port any dst-port any out via tun0
add 65533 pass ip from any to any
X
sed -i '' 's/ src-port any dst-port any//' /tmp/ipfw.rules
sysctl net.inet.ip.fw.one_pass
ipfw -q /tmp/ipfw.rules; ipfw show; pfilctl heads
[ -e sync.py ] && python3 sync.py; pfilctl heads
rules '' no; measure "ipfw as OPNsense does it"; ipfw show
rules '' limit; measure "ipfw + limit 10/2 through pf"; ipfw show
dnctl sched show
jexec home python3 "$PWD/load.py" down 198.51.100.10 5001 6 10 > /tmp/rate & l=$!
sleep 3; for i in 1 2 3; do dnctl pipe 10003 config bw 18Mbit/s type fq_codel ecn; dnctl queue 10003 config pipe 10003 weight 100; sleep 1; done
echo "configured again under load: $(jexec home ping -c 20 -i 0.1 -q 198.51.100.10 | tail -2 | tr '\n' ' ')"; wait $l; cat /tmp/rate
# switching on while a download runs: does it act at once, does the download live?
ipfw -q -f flush; rules '' no
jexec home python3 "$PWD/load.py" down 198.51.100.10 5001 6 14 > /tmp/rate & l=$!
sleep 5; echo "running, off: $(jexec home ping -c 20 -i 0.1 -q 198.51.100.10 | tail -1)"; ipfw -q /tmp/ipfw.rules; sleep 2
echo "running, on (ipfw): $(jexec home ping -c 30 -i 0.1 -q 198.51.100.10 | tail -1)"; wait $l; echo "download went on: $(cat /tmp/rate) Mbit/s"
echo "a rule whose queue is not there:"; dnctl queue 10003 delete
jexec home ping -c 5 -i 0.2 -q 198.51.100.10 | tail -2
ipfw -q -f flush; jexec home ping -c 5 -i 0.2 -q 198.51.100.10 | tail -2
# speed: how much goes through a queue of 3000 Mbit/s between two jails
e2="$(ifconfig epair create)"; e2="${e2%a}"; jail -c name=nas vnet persist vnet.interface="${e2}b"
ifconfig "${e2}a" inet 203.0.113.1/24 up; jexec nas ifconfig "${e2}b" inet 203.0.113.10/24 up; jexec nas route -q add default 203.0.113.1
jexec nas python3 "$PWD/load.py" serve 5001 &
sleep 1; dnctl pipe 10005 config bw 3000Mbit/s type fq_codel ecn; dnctl queue 10005 config pipe 10005 weight 100
echo "nothing: $(jexec home python3 "$PWD/load.py" down 203.0.113.10 5001 6 8) Mbit/s"
printf 'match in on %sa inet all dnqueue (10005, 10005)\nmatch out on %sa inet all dnqueue (10005, 10005)\npass all flags S/SA keep state\n' "$e2" "$e2" | pfctl -qf -; pfctl -q -F states
echo "pf queue: $(jexec home python3 "$PWD/load.py" down 203.0.113.10 5001 6 8) Mbit/s"
echo 'pass all flags S/SA keep state' | pfctl -qf -; pfctl -q -F states
ipfw -q add 100 queue 10005 ip from any to any via "${e2}a"
echo "ipfw queue: $(jexec home python3 "$PWD/load.py" down 203.0.113.10 5001 6 8) Mbit/s"
kill %1 %2; exit 0
