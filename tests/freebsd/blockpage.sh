#!/bin/sh
# The block page on a real FreeBSD (.github/workflows/freebsd.yml), on a firewall whose web GUI holds ports 80 and 443
# of the block page's address, as OPNsense's does with chosen "Listen Interfaces". The forwards are the ones OPNsense
# writes: tests/freebsd/blockpage.conf. The device is a jail with its own network.
set -u
exec 2>&1 < /dev/null
cd "$(dirname "$0")" || exit 1
fails=0
ok() { echo "  ok    $1"; }
bad() { echo "  FAIL  $1  ($2)"; fails=$((fails + 1)); }
echo "Block page, FreeBSD $(freebsd-version)"
kldload -n pf if_epair
W=/tmp/bpage; mkdir -p "$W/bp" "$W/www" "$W/scripts"
cp ../../misc/theme-unisense/src/opnsense/scripts/unisense/*.py "$W/scripts/"
chmod 755 "$W" "$W/scripts"; chmod 700 "$W/bp"
e="$(ifconfig epair create)"; e="${e%a}"
ifconfig "${e}a" name em1 > /dev/null
jail -c name=device vnet persist vnet.interface="${e}b"
ifconfig em1 inet 192.168.1.1/24 up
ifconfig lo0 alias 198.18.0.80/32
jexec device ifconfig "${e}b" inet 192.168.1.10/24 up
jexec device route -q add default 192.168.1.1 > /dev/null

# the web GUI: a program named lighttpd on each address of the loopback and the LAN
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=UniSense test CA" -addext "basicConstraints=critical,CA:TRUE" -keyout "$W/bp/ca.key" -out "$W/bp/ca.crt" 2> /dev/null
cp "$W/bp/ca.crt" "$W/ca.pem"; chmod 644 "$W/ca.pem"
cat > "$W/gui.py" <<'P'
import http.server, threading, time
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b'the web GUI')
    def log_message(self, *a): pass
for a in ('127.0.0.1', '198.18.0.80', '192.168.1.1'):
    for p in (80, 443):
        threading.Thread(target=http.server.ThreadingHTTPServer((a, p), H).serve_forever, daemon=True).start()
print('up', flush=True); time.sleep(600)
P
python3 "$W/gui.py" > "$W/gui.out" & gui=$!
for i in 1 2 3 4 5 6 7 8 9 10; do grep -q up "$W/gui.out" && break; sleep 0.5; done

cat > "$W/ask.py" <<'P'
import socket, ssl, sys
where, port, name = sys.argv[1], int(sys.argv[2]), sys.argv[3]
try:
    s = socket.create_connection((where, port), timeout=5)
    if port == 443:
        s = ssl.create_default_context(cafile='/tmp/bpage/ca.pem').wrap_socket(s, server_hostname=name)
    s.sendall(('GET / HTTP/1.1\r\nHost: %s\r\nAccept: text/html\r\nSec-Fetch-Dest: document\r\nConnection: close\r\n\r\n' % name).encode())
    b = b''
    while True:
        x = s.recv(65536)
        if not x: break
        b += x
    t = b.decode('utf-8', 'replace')
    print('GUI' if 'the web GUI' in t else 'PAGE' if 'UniSense' in t and name in t else 'other: ' + t[:200].replace('\r\n', ' | '))
except ssl.SSLError as e:
    print('no TLS: %s' % e)
except OSError as e:
    print('nobody: %s' % e)
P
ask() { jexec device python3 "$W/ask.py" "$@"; }
is() { case "$2" in "$3"*) ok "$1" ;; *) bad "$1" "$2" ;; esac; }
export UNISENSE_BLOCKPAGE_DIR="$W/bp" UNISENSE_BLOCKPAGE_WWW="$W/www" UNISENSE_CONFIG_XML="$W/config.xml" PYTHONDONTWRITEBYTECODE=1
echo '<opnsense><system><webgui><interfaces>lan</interfaces></webgui></system></opnsense>' > "$W/config.xml"
conf() { echo "{\"enabled\":true,\"address\":\"198.18.0.80\",\"domain\":\"lan.internal\",\"ca\":$1,\"ca_refid\":\"x\",\"forward\":$2}" > "$W/bp/conf.json"; }
bp() { python3 "$W/scripts/blockpage.py" "$1"; }
site=testing-blocked-website.example

sed '/^rdr/d; s/^block in.*$/pass in all flags S\/SA keep state/' blockpage.conf > "$W/before.conf"
pfctl -qe; pfctl -qf "$W/before.conf"
conf true false
out="$(bp restart)"; echo "$out"
case "$out" in *'"running": false'*) ok "as in 1.53: the GUI has the address, so the block page can't start" ;; *) bad "as in 1.53" "$out" ;; esac
is "…and a visit shows the web GUI" "$(ask 198.18.0.80 80 $site)" GUI

pfctl -nf blockpage.conf && ok "pf takes OPNsense's forwards" || bad "pf takes OPNsense's forwards" "see above"
pfctl -qf blockpage.conf
conf true true
out="$(bp restart)"; echo "$out"
case "$out" in *'"running": true'*) ok "it runs beside the GUI" ;; *) bad "it runs beside the GUI" "$out" ;; esac
is "http shows the block page" "$(ask 198.18.0.80 80 $site)" PAGE
is "https shows it too, with a certificate this device trusts" "$(ask 198.18.0.80 443 $site)" PAGE
is "the web GUI answers on the LAN address as before" "$(ask 192.168.1.1 80 $site)" GUI
is "its own ports can't be asked from outside the forwards" "$(ask 198.18.0.80 18080 $site)" nobody
[ "$(ps -o user= -p "$(echo "$out" | sed 's/.*"pid": \([0-9]*\).*/\1/')" | tr -d ' ')" = www ] && ok "it runs as www" || bad "it runs as www" "$(ps aux | grep blockpage)"
sockstat -4 -l -P tcp -p 80,443,18080,18443
kill $gui; sleep 1
python3 "$W/gui.py" > "$W/gui.out" & gui=$!
sleep 2
grep -q up "$W/gui.out" && ok "the GUI can start again at any time: the block page holds nothing it wants" || bad "the GUI starts again" "it did not"
conf false true
bp restart > /dev/null
is "without a CA: https gets no answer, not the web GUI" "$(ask 198.18.0.80 443 $site)" "no"
is "…and http works" "$(ask 198.18.0.80 80 $site)" PAGE
bp stop > /dev/null; kill $gui
pfctl -qd; pfctl -qF all; jail -r device; ifconfig em1 destroy; ifconfig lo0 198.18.0.80 -alias
echo "$fails failure(s)"
[ $fails = 0 ]
