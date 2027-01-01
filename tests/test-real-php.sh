#!/bin/sh
# Run the installer's PHP parts for real — settheme.php, run_migrations.php and
# the Network Map model — against an OPNsense core checkout, with PHP 8 on Linux.
#
#   tests/test-real-php.sh CORE_DIR [PLUGINS_DIR]
#
# PLUGINS_DIR (optional) is a checkout of opnsense/plugins: Shield's Q-Feeds and
# CrowdSec switches are then also checked against those plugins' real models.
# CORE_DIR is a checkout of opnsense/core with at least src/opnsense/mvc and
# src/etc. OPNsense code uses absolute paths, so this needs root: it links
# /usr/local/opnsense and creates /conf for the duration of the test and
# refuses to run if either already exists for real.
# shellcheck disable=SC2016,SC2034  # assertions are evaluated later, on purpose
set -eu
cd "$(dirname "$0")/.."
CORE="$(cd "${1:?usage: $0 CORE_DIR [PLUGINS_DIR]}" && pwd)"
PLUGINS="${2:-}"
[ -f "$CORE/src/opnsense/mvc/script/load_phalcon.php" ] || { echo "$CORE is not an OPNsense core checkout"; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "needs root (uses /usr/local/opnsense and /conf)"; exit 2; }
for p in /usr/local/opnsense /conf; do
	if [ -e "$p" ] && [ ! -L "$p" ] && [ ! -f "$p/.unisense-test" ]; then
		echo "$p exists — refusing to touch a real system"; exit 2
	fi
done
command -v php >/dev/null || { echo "php is required"; exit 2; }
php -m | grep -qi '^phalcon$' || { echo "the phalcon PHP extension is required (OPNsense's MVC uses it)"; exit 2; }

PASS=0
FAIL=0
# t NAME ASSERTION [show]: with "show", print $out when the assertion fails
t() {
	if eval "$2"; then PASS=$((PASS + 1)); echo "  ok   $1"; return 0; fi
	FAIL=$((FAIL + 1)); echo "  FAIL $1"
	[ "${3:-}" != show ] || printf '%s\n' "$out" | sed 's/^/       | /'
}

S="$(mktemp -d)"
MADE=""
cleanup() {
	[ -n "${CONFIGD_PID:-}" ] && kill "$CONFIGD_PID" 2>/dev/null
	rm -f /var/run/configd.socket
	rm -f /usr/local/opnsense
	rm -rf /conf "$S"
	rm -f /var/lib/php/tmp/configdmodelfield.data
	for d in $MADE; do rm -rf "$d"; done
}
trap cleanup EXIT

# a minimal /usr/local/opnsense: the real mvc tree plus an empty web root
mkdir -p "$S/opnsense/www/themes/opnsense/build/css"
cp -R "$CORE/src/opnsense/mvc" "$S/opnsense/mvc"
echo '<?php' > "$S/opnsense/www/index.php"
mkdir -p /usr/local
ln -sfn "$S/opnsense" /usr/local/opnsense
mkdir -p /conf/backup
touch /conf/.unisense-test
for d in /var/lib/php/tmp /var/lib/php/cache; do
	[ -d "$d" ] || { mkdir -p "$d"; MADE="$MADE $d"; }
done
cp "$CORE/src/etc/config.xml.sample" /conf/config.xml
grep -q '<theme>' /conf/config.xml || sed -i 's:</opnsense>:  <theme>opnsense</theme>\n</opnsense>:' /conf/config.xml
cp /conf/config.xml "$S/config.orig.xml"

# php with OPNsense's include path (see /usr/local/etc/php.ini on a firewall)
cat > "$S/php" <<EOF
#!/bin/sh
exec php -d include_path=".:/usr/local/opnsense/mvc:$CORE/src/etc/inc:/usr/local/opnsense/contrib" -d error_reporting=E_ALL -d display_errors=stderr "\$@"
EOF
chmod +x "$S/php"
PHP="$S/php"
# configd stand-ins: record what the installer asks for
printf '#!/bin/sh\necho "service $*" >> "%s/calls"\n' "$S" > "$S/service"
printf '#!/bin/sh\necho "configctl $*" >> "%s/calls"\n' "$S" > "$S/configctl"
chmod +x "$S/service" "$S/configctl"
export UNISENSE_SERVICE="$S/service" UNISENSE_CONFIGCTL="$S/configctl"
# the cron model validates commands against configd's action list; core
# caches that list here until configd restarts (no socket here: never stale)
printf '%s' '{"unisense geoip update": {"description": "UniSense: update IP-to-country databases (Traffic Map)"}, "unisense trafficmap sample": {"description": "UniSense: record Traffic Map history (every minute)"}, "unisense shield update": {"description": "UniSense: refresh the Shield threat lists (every 15 minutes)"}, "unisense profiles tick": {"description": "UniSense: device profiles, new devices and notifications (every minute)"}, "unisense internet sample": {"description": "UniSense: record Internet health (every minute)"}, "unisense privacy refresh": {"description": "UniSense: refresh the Privacy blocklists (daily)"}, "firmware poll": {"description": "Firmware update check"}}' \
    > /var/lib/php/tmp/configdmodelfield.data
SETUPCRON=/usr/local/opnsense/scripts/unisense/setup_cron.php
SETTHEME=/usr/local/opnsense/scripts/unisense/settheme.php
theme() { sed -n 's:.*<theme>\([^<]*\)</theme>.*:\1:p' /conf/config.xml; }
# the config minus the parts a save is expected to touch
stable() { sed -e '/<theme>/d' -e '/<revision>/,/<\/revision>/d' -e '/<OPNsense>/,/<\/OPNsense>/d' "$1"; }

echo "install (real php)"
out="$(UNISENSE_PREFIX=/ UNISENSE_PHP="$PHP" sh install.sh --local . --yes 2>&1)" || true
t "installer finishes without warnings" '! printf "%s" "$out" | grep -q -E "^ ! |Fatal|Warning|Deprecated"' show
t "theme set to unisense" '[ "$(theme)" = unisense ]'
t "revision written" 'grep -q "<description>GUI theme set to unisense</description>" /conf/config.xml'
t "backup made" '[ -n "$(ls /conf/backup)" ]'
t "nothing else in the config changed" 'stable "$S/config.orig.xml" | diff -q - "$(stable /conf/config.xml > "$S/now.xml"; echo "$S/now.xml")" >/dev/null'
t "network map config section created" 'grep -q "<unisense>" /conf/config.xml'

echo "dashboard: core's own DashboardController loads every widget"
# 1.28.0 shipped a widget whose texts core could not translate, and the whole
# Lobby: Dashboard failed with "Unexpected error". Run core's real loader on
# core's widgets plus ours (only the login check is stubbed).
mkdir -p "$S/opnsense/www/js/widgets/Metadata"
cp -n "$CORE"/src/opnsense/www/js/widgets/*.js "$S/opnsense/www/js/widgets/" 2>/dev/null || true
cp -n "$CORE"/src/opnsense/www/js/widgets/Metadata/*.xml "$S/opnsense/www/js/widgets/Metadata/" 2>/dev/null || true
cat > "$S/dash.php" <<'PHP'
<?php
require_once 'script/load_phalcon.php';
class UsDash extends \OPNsense\Core\Api\DashboardController
{
    public function getUserName() { return 'root'; }
}
$c = (new ReflectionClass('UsDash'))->newInstanceWithoutConstructor();
$p = new ReflectionProperty('OPNsense\Core\Api\DashboardController', 'acl');

$p->setValue($c, new class { public function isPageAccessible($u, $e) { return true; } });
if (property_exists('OPNsense\Core\Api\DashboardController', 'usermdl')) {        // 26.1 and later: no saved dashboard
    $u = new ReflectionProperty('OPNsense\Core\Api\DashboardController', 'usermdl');

    $u->setValue($c, new class { public function getUserByName($n) { return null; } });
}
try {
    if (method_exists('OPNsense\Core\Api\DashboardController', 'getAvailableModules')) {   // 26.7 and later
        $m = new ReflectionMethod('OPNsense\Core\Api\DashboardController', 'getAvailableModules');

        $mods = $m->invoke($c);
    } else {                                                                                   // 25.7, 26.1
        $mods = $c->getDashboardAction()['modules'];
    }
} catch (Throwable $e) {
    echo 'ERROR ', get_class($e), ': ', $e->getMessage(), "\n";
    exit(1);
}
foreach ($mods as $mod) {
    if (stripos($mod['id'], 'unisense') === 0) {
        $bad = array_filter($mod['translations'], function ($v) { return !is_string($v); });
        echo $mod['id'], ' ', count($mod['translations']), ($bad ? ' NONSTRING' : ''), "\n";
    }
}
echo 'modules ', count($mods), "\n";
PHP
out="$(cd /usr/local/opnsense/mvc && "$PHP" "$S/dash.php" 2>&1)" || true
t "core's DashboardController loads all widgets without an error" '! printf "%s" "$out" | grep -q -E "ERROR|Fatal|Warning|Deprecated"' show
t "UniSense widgets are offered, every text a plain string" 'printf "%s" "$out" | grep -q "^unisenseinternet [0-9]" && printf "%s" "$out" | grep -q "^unisenseshield [0-9]" && ! printf "%s" "$out" | grep -q NONSTRING' show

echo "Traffic Map cron jobs (real cron model)"
t "configd restarted for the new actions" 'grep -q "service configd restart" "$S/calls"'
t "cron job saved" 'grep -q "<command>unisense geoip update</command>" /conf/config.xml && grep -q "<origin>UniSense</origin>" /conf/config.xml'
t "IP database at 01:00" '"$PHP" "$SETUPCRON" 2>&1 | grep -qx "0 1 \* \* \* unisense geoip update"' show
t "Shield lists refreshed every 15 minutes" '"$PHP" "$SETUPCRON" 2>&1 | grep -qx "\*/15 \* \* \* \* unisense shield update"' show
t "history sampled every minute" '"$PHP" "$SETUPCRON" 2>&1 | grep -qx "\* \* \* \* \* unisense trafficmap sample"' show
t "Internet health sampled every minute" '"$PHP" "$SETUPCRON" 2>&1 | grep -qx "\* \* \* \* \* unisense internet sample"' show
t "Privacy blocklists refreshed daily at 04:17" '"$PHP" "$SETUPCRON" 2>&1 | grep -qx "17 4 \* \* \* unisense privacy refresh"' show
t "crontab regenerated" 'grep -q "configctl cron restart" "$S/calls"'
t "first download started in the background" 'grep -q "configctl -dq unisense geoip update" "$S/calls"'
t "second install keeps the existing jobs" '[ "$("$PHP" "$SETUPCRON" install 2>&1)" = exists ] && [ "$(grep -c "<command>unisense geoip update</command>" /conf/config.xml)" = 1 ] && [ "$(grep -c "<command>unisense trafficmap sample</command>" /conf/config.xml)" = 1 ] && [ "$(grep -c "<command>unisense shield update</command>" /conf/config.xml)" = 1 ]'

echo "settheme.php"
t "prints the current theme" '[ "$("$PHP" "$SETTHEME" 2>&1)" = unisense ]'
t "setting the same theme is a no-op" '[ "$("$PHP" "$SETTHEME" unisense 2>&1)" = unchanged ]'
t "unknown theme is refused" '! "$PHP" "$SETTHEME" nope >/dev/null 2>&1 && [ "$(theme)" = unisense ]'
t "bad theme name is refused" '! "$PHP" "$SETTHEME" "../x" >/dev/null 2>&1'
sed -i '/<theme>/d' /conf/config.xml
t "missing <theme> reads as opnsense" '[ "$("$PHP" "$SETTHEME" 2>&1)" = opnsense ]'
t "missing <theme> can be set" '[ "$("$PHP" "$SETTHEME" unisense 2>&1)" = ok ] && [ "$(theme)" = unisense ]'

echo "network map model (real BaseModel)"
cat > "$S/model.php" <<'PHP'
<?php
require_once('script/load_phalcon.php');
$m = new \OPNsense\Unisense\NetworkMap();
$check = function ($mac, $name, $icon, $parent = '', $link = '', $port = '', $color = '') use ($m) {
    $d = $m->devices->device->Add();
    $d->setNodes(['mac' => $mac, 'name' => $name, 'icon' => $icon, 'parent' => $parent, 'link' => $link, 'port' => $port, 'color' => $color]);
    $n = count($m->performValidation());
    $m->devices->device->del($d->getAttributes()['uuid']);
    return $n === 0 ? 'valid' : 'invalid';
};
echo $check('aa:bb:cc:dd:ee:01', 'Living room TV', 'tv'), "\n";
echo $check('aa:bb:cc:dd:ee:02', '<script>', 'tv'), "\n";
echo $check('aa:bb:cc:dd:ee:03', 'NAS', 'rocket'), "\n";
echo $check('not-a-mac', 'x', 'auto'), "\n";
echo $check('aa:bb:cc:dd:ee:05', '', '', 'aa:bb:cc:dd:ee:09'), "\n";
echo $check('aa:bb:cc:dd:ee:06', '', '', 'nope'), "\n";
echo $check('aa:bb:cc:dd:ee:07', '', '', '', 'wifi'), "\n";
echo $check('aa:bb:cc:dd:ee:08', '', '', '', 'fibre'), "\n";
echo $check('aa:bb:cc:dd:ee:0a', '', '', '', '', 'igc3'), "\n";
echo $check('aa:bb:cc:dd:ee:0b', '', '', '', '', 'igc3; rm -rf /'), "\n";
echo $check('aa:bb:cc:dd:ee:0c', '', '', '', '', '', 'teal'), "\n";
echo $check('aa:bb:cc:dd:ee:0d', '', '', '', '', '', '#ff0000'), "\n";
$d = $m->devices->device->Add();
$d->setNodes(['mac' => 'aa:bb:cc:dd:ee:04', 'name' => 'Kitchen speaker', 'icon' => 'speaker', 'parent' => 'aa:bb:cc:dd:ee:09', 'port' => 'igc2']);
$m->serializeToConfig();
\OPNsense\Core\Config::getInstance()->save();
echo "saved\n";
PHP
out="$("$PHP" "$S/model.php" 2>&1)" || true
t "model loads and validates a good device" '[ "$(printf "%s\n" "$out" | sed -n 1p)" = valid ]' show
t "HTML in a name is rejected" '[ "$(printf "%s\n" "$out" | sed -n 2p)" = invalid ]'
t "unknown icon is rejected" '[ "$(printf "%s\n" "$out" | sed -n 3p)" = invalid ]'
t "bad MAC is rejected" '[ "$(printf "%s\n" "$out" | sed -n 4p)" = invalid ]'
t "connected via: a MAC address (no name or icon needed)" '[ "$(printf "%s\n" "$out" | sed -n 5p)" = valid ] && [ "$(printf "%s\n" "$out" | sed -n 6p)" = invalid ]' show
t "link: cable, Wi-Fi or guessed" '[ "$(printf "%s\n" "$out" | sed -n 7p)" = valid ] && [ "$(printf "%s\n" "$out" | sed -n 8p)" = invalid ]' show
t "port: one of the firewall's ports, or detected" '[ "$(printf "%s\n" "$out" | sed -n 9p)" = valid ] && [ "$(printf "%s\n" "$out" | sed -n 10p)" = invalid ]' show
t "cable colour: one of the palette, or the port's" '[ "$(printf "%s\n" "$out" | sed -n 11p)" = valid ] && [ "$(printf "%s\n" "$out" | sed -n 12p)" = invalid ]' show
t "device saved to config" 'grep -q "Kitchen speaker" /conf/config.xml && grep -q "<parent>aa:bb:cc:dd:ee:09</parent>" /conf/config.xml && grep -q "<port>igc2</port>" /conf/config.xml'

echo "Network Map: forget a device (real models, one save each)"
cat > "$S/forget.php" <<'PHP'
<?php
ini_set('display_errors', 'stderr');
require_once('script/load_phalcon.php');
$c = new \OPNsense\Unisense\Api\NetworkmapController();
$call = function ($name, ...$args) use ($c) {
    $m = new ReflectionMethod($c, $name);

    return $m->invoke($c, ...$args);
};
$rev = function () { clearstatcache(); return count(glob('/conf/backup/config-*.xml')); };
// a profile, a quarantine and a block, so the guards have something to refuse
$p = new \OPNsense\Unisense\Profiles();
$n = $p->profiles->profile->Add();
$n->setNodes(['name' => 'Kids', 'devices' => 'aa:bb:cc:dd:ee:41']);
$p->setNodes(['quarantine' => 'aa:bb:cc:dd:ee:42', 'blocked' => 'aa:bb:cc:dd:ee:43', 'watched' => 'aa:bb:cc:dd:ee:44']);
$p->serializeToConfig();
\OPNsense\Core\Config::getInstance()->save();
$r0 = $rev();
$r = $call('forget', 'AA-BB-CC-DD-EE-04');
echo 'forget ', $r['result'], ' ', $r['label']['name'] ?? '-', ' ', $r['label']['parent'] ?? '-', ' ', implode(',', array_keys($call('forgottenList'))), ' revs+', $rev() - $r0, "\n";
echo 'label gone ', strpos(file_get_contents('/conf/config.xml'), 'Kitchen speaker') === false ? 'yes' : 'no', "\n";
$r = $call('forget', 'aa:bb:cc:dd:ee:77');
echo 'unnamed ', $r['result'], ' ', json_encode($r['label']), ' ', implode(',', array_keys($call('forgottenList'))), "\n";
foreach (['aa:bb:cc:dd:ee:41', 'aa:bb:cc:dd:ee:42', 'aa:bb:cc:dd:ee:43', 'aa:bb:cc:dd:ee:44'] as $m) {
    $r = $call('forget', $m);
    echo 'guard ', $r['result'], ' ', $r['reason'] ?? '', "\n";
}
$r = $call('forget', 'nope; rm -rf /');
echo 'bad ', $r['result'], "\n";
$r0 = $rev();
$r = $call('unforget', 'aa:bb:cc:dd:ee:04', ['name' => 'Kitchen speaker', 'icon' => 'speaker', 'parent' => 'aa:bb:cc:dd:ee:09', 'port' => 'igc2', 'link' => '', 'color' => '']);
echo 'undo ', $r['result'], ' ', implode(',', array_keys($call('forgottenList'))), ' revs+', $rev() - $r0, "\n";
echo 'label back ', preg_match('~<mac>aa:bb:cc:dd:ee:04</mac>\s*<name>Kitchen speaker</name>~', file_get_contents('/conf/config.xml')) ? 'yes' : 'no', "\n";
$r = $call('unforget', 'aa:bb:cc:dd:ee:77', null);
echo 'back ', $r['result'], ' ', count($call('forgottenList')), "\n";
$r = $call('unforget', 'aa:bb:cc:dd:ee:77', null);
echo 'again ', $r['result'], "\n";
$r = $call('unforget', 'aa:bb:cc:dd:ee:04', ['name' => '<script>']);
echo 'twice ', $r['result'], ' ', substr_count(file_get_contents('/conf/config.xml'), '<mac>aa:bb:cc:dd:ee:04</mac>'), "\n";
// the arrangement (1.38): where moved devices sit, relative to what they connect through; one save
$r0 = $rev();
$r = $call('saveLayout', ['aa:bb:cc:dd:ee:04' => [340, -86], 'AA-BB-CC-DD-EE-05' => ['20', '10'], 'nope' => [1, 2], 'aa:bb:cc:dd:ee:06' => [99999, 0]]);
echo 'layout ', $r['result'], ' ', json_encode($call('layoutList')), ' revs+', $rev() - $r0, "\n";
$r = $call('forget', 'aa:bb:cc:dd:ee:04');
echo 'forget pin ', json_encode($r['pin'] ?? null), ' ', json_encode($call('layoutList')), "\n";
$call('unforget', 'aa:bb:cc:dd:ee:04', $r['label'], $r['pin']);
echo 'undo pin ', json_encode($call('layoutList')), "\n";
$r = $call('saveLayout', []);
echo 'reset ', $r['result'], ' ', json_encode($call('layoutList')), "\n";
// does this firewall translate addresses itself (one half of a double NAT)?
$cnf = \OPNsense\Core\Config::getInstance()->object();
$had = isset($cnf->nat) ? (string)$cnf->nat->outbound->mode : '';
$nat = [];
foreach (['disabled', 'automatic', 'hybrid', ''] as $mode) {
    if (!isset($cnf->nat)) {
        $cnf->addChild('nat');
    }
    if (!isset($cnf->nat->outbound)) {
        $cnf->nat->addChild('outbound');
    }
    $cnf->nat->outbound->mode = $mode;
    $nat[] = $c->layoutAction()['nat'];
}
unset($cnf->nat->outbound);
$nat[] = $c->layoutAction()['nat'];
$keep = dom_import_simplexml($cnf->nat)->cloneNode(true);
unset($cnf->nat);
$nat[] = $c->layoutAction()['nat'];
dom_import_simplexml($cnf)->appendChild($keep);
$cnf->nat->addChild('outbound')->addChild('mode', $had);
echo 'nat ', json_encode($nat), "\n";
// leave the profiles as the later sections expect them
$p = new \OPNsense\Unisense\Profiles();
$p->profiles->profile->del($n->getAttributes()['uuid']);
$p->setNodes(['quarantine' => '', 'blocked' => '']);
$p->serializeToConfig();
\OPNsense\Core\Config::getInstance()->save();
PHP
out="$(cd /usr/local/opnsense/mvc && "$PHP" "$S/forget.php" 2>&1)" || true
t "forget: the named device's label is removed and it is listed as forgotten, in one save" 'printf "%s\n" "$out" | grep -qx "forget saved Kitchen speaker aa:bb:cc:dd:ee:09 aa:bb:cc:dd:ee:04 revs+1" && printf "%s\n" "$out" | grep -qx "label gone yes"' show
t "forget: a device without a name (an old lease) is just listed" 'printf "%s\n" "$out" | grep -qxE "unnamed saved null (aa:bb:cc:dd:ee:04,aa:bb:cc:dd:ee:77|aa:bb:cc:dd:ee:77,aa:bb:cc:dd:ee:04)"' show
t "forget: refused for a device in a profile, quarantined, blocked or watched" '[ "$(printf "%s\n" "$out" | grep -c "^guard failed \(profile\|quarantine\|blocked\|watched\)$")" = 4 ]' show
t "forget: anything but a MAC address is refused" 'printf "%s\n" "$out" | grep -qx "bad failed"' show
t "Undo: the label comes back as it was and the device is no longer forgotten, in one save" 'printf "%s\n" "$out" | grep -qx "undo saved aa:bb:cc:dd:ee:77 revs+1" && printf "%s\n" "$out" | grep -qx "label back yes"' show
t "comes back online: removed from the list; asking twice is harmless" 'printf "%s\n" "$out" | grep -qx "back saved 0" && printf "%s\n" "$out" | grep -qx "again saved"' show
t "Undo never adds a second label for the same device" 'printf "%s\n" "$out" | grep -qx "twice saved 1"' show
t "layout: moved devices saved in one go (MACs normalised, junk and far-off positions left out)" 'printf "%s\n" "$out" | grep -qx "layout saved {\"aa:bb:cc:dd:ee:04\":\[340,-86\],\"aa:bb:cc:dd:ee:05\":\[20,10\]} revs+1"' show
t "Forget takes the device's place on the map with it, Undo brings it back" 'printf "%s\n" "$out" | grep -qx "forget pin \[340,-86\] {\"aa:bb:cc:dd:ee:05\":\[20,10\]}" && printf "%s\n" "$out" | grep -qx "undo pin {\"aa:bb:cc:dd:ee:05\":\[20,10\],\"aa:bb:cc:dd:ee:04\":\[340,-86\]}"' show
t "double NAT: this firewall's own NAT, off only when it is switched off (also without the setting)" 'printf "%s\n" "$out" | grep -qxF "nat [false,true,true,true,true,true]"' show
t "Reset layout: nothing moved any more" 'printf "%s\n" "$out" | grep -qx "reset saved \[\]"' show
t "nothing else written by forget (no warnings)" '! printf "%s\n" "$out" | grep -qE "Warning|Fatal|Deprecated|Exception"' show

echo "Shield (real Alias / Filter models)"
# some firewall model fields list their choices through configd: a stand-in
# that answers every query with an empty JSON object
[ -e /var/run/configd.socket ] && { echo "/var/run/configd.socket exists — refusing"; exit 2; }
mkdir -p "$S/dldb"
python3 - "$S/configd.log" "$S/dldb" "$(pwd)/misc/theme-unisense/src/opnsense/scripts/unisense/devlog.py" <<'PY' &
import os, shlex, socket, subprocess, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind('/var/run/configd.socket')
s.listen(8)
while True:
    c, _ = s.accept()
    cmd = c.recv(4096).decode()      # like configd: one message of at most 4 KB
    open(sys.argv[1], 'a').write(cmd + '\n')
    if cmd.startswith('unisense devlog '):
        # the real recorder, on a scratch folder
        r = subprocess.run([sys.executable, sys.argv[3]] + shlex.split(cmd)[2:], capture_output=True, timeout=120,
                           env=dict(os.environ, UNISENSE_DB=sys.argv[2], UNISENSE_CONFIG='/conf/config.xml',
                                    UNISENSE_DEVLOG_CHUNK='1000000'))   # 1 MB pieces: a download takes several
        c.sendall(r.stdout + b'\0\0\0')
    elif cmd.startswith('unisense accesspoints '):
        r = subprocess.run([sys.executable, sys.argv[3].replace('devlog.py', 'accesspoints.py')] + shlex.split(cmd)[2:], capture_output=True, timeout=60,
                           env=dict(os.environ, UNISENSE_DB=sys.argv[2], UNISENSE_AP_DIR=sys.argv[2] + '/ap', UNISENSE_CONFIG_XML='/conf/config.xml'))
        c.sendall(r.stdout + b'\0\0\0')
    elif cmd.startswith('unisense activity '):
        r = subprocess.run([sys.executable, sys.argv[3].replace('devlog.py', 'activity.py')] + shlex.split(cmd)[2:], capture_output=True, timeout=60,
                           env=dict(os.environ, UNISENSE_DB=sys.argv[2], UNISENSE_AP_DIR=sys.argv[2] + '/ap', UNISENSE_CONFIG_XML='/conf/config.xml'))
        c.sendall(r.stdout + b'\0\0\0')
    elif cmd.startswith('unisense wifi '):
        w = shlex.split(cmd)[2:]
        r = subprocess.run([sys.executable, sys.argv[3].replace('devlog.py', 'wifilog.py' if w[0] in ('history', 'load', 'log') else 'wifi.py')] + w, capture_output=True, timeout=60,
                           env=dict(os.environ, UNISENSE_DB=sys.argv[2], UNISENSE_AP_DIR=sys.argv[2] + '/ap', UNISENSE_CONFIG_XML='/conf/config.xml', UNISENSE_PROFILES_DIR=sys.argv[2] + '/pr'))
        c.sendall(r.stdout + b'\0\0\0')
    elif cmd == 'unisense trafficmap rates':
        c.sendall(b'{"ok": true, "interval": 4.0, "rates": {"10.10.0.20": [2800000, 4800]}}' + b'\0\0\0')
    elif cmd.startswith('unisense profiles seen'):
        c.sendall(b'{"ok": true, "seen": {"aa:bb:cc:dd:ee:77": 2000000000}}' + b'\0\0\0')
    elif cmd.startswith('unisense privacy leave'):
        # 1.43: the leave talks to the old server, so it must run outside OPNsense's config lock
        # (an flock on config.xml) and while the saved settings are still the old ones
        import fcntl, re as _re
        with open('/conf/config.xml') as fh:
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fh, fcntl.LOCK_UN)
                lk = 'free'
            except OSError:
                lk = 'held'
            m = _re.search(r'<unisense[^>]*>.*?<privacy[^>]*>.*?<provider>([^<]*)</provider>', fh.read(), _re.S)
        open(sys.argv[1], 'a').write('leave-seen lock=%s saved=%s\n' % (lk, m.group(1) if m else '?'))
        c.sendall(b'{"ok": true}' + b'\0\0\0')
    elif cmd.startswith('unisense privacy lists'):
        c.sendall(b'{"ok": true, "lists": [{"code": "hgz003", "url": "https://x/pro.txt"}, '
                  b'{"code": "custom1", "url": "https://lists.example/mine.txt"}]}' + b'\0\0\0')
    else:
        c.sendall(b'{}' + b'\0\0\0')
    c.close()
PY
CONFIGD_PID=$!
sleep 1
SETUPSHIELD=/usr/local/opnsense/scripts/unisense/setup_shield.php
cat > "$S/shield.php" <<'PHP'
<?php
require_once('script/load_phalcon.php');
use OPNsense\Core\Config;
$m = new \OPNsense\Unisense\Shield();
$cmd = $argv[1];
if ($cmd === 'valid') {
    $m->setNodes([$argv[2] => $argv[3]]);
    $errs = [];
    foreach ($m->performValidation() as $e) {
        $errs[] = $e->getField();
    }
    echo count($errs) ? 'invalid' : 'valid', "\n";
    if (count($errs) && getenv('SHOW')) {
        foreach ($m->performValidation() as $e) {
            fwrite(STDERR, $e->getField() . ': ' . $e->getMessage() . "\n");
        }
    }
    exit(0);
}
if ($cmd === 'set') {
    $set = [];
    for ($i = 2; $i + 1 < count($argv); $i += 2) {
        $set[$argv[$i]] = $argv[$i + 1];
    }
    $m->setNodes($set);
    if (count($m->performValidation())) {
        echo "invalid\n";
        exit(1);
    }
    $m->serializeToConfig();
    Config::getInstance()->save();
    echo "saved\n";
    exit(0);
}
if ($cmd === 'pf') {
    // render the Shield rules the way the firewall does
    $filter = new \OPNsense\Firewall\Filter();
    $ifs = [];
    $gws = [];
    foreach ($m->ruleIds() as $kind => $uuid) {
        $node = $filter->getNodeByReference('rules.rule.' . $uuid);
        $r = new \OPNsense\Firewall\FilterRule($ifs, $gws, $node->serialize());
        echo $kind, ' ', trim(preg_replace('/\s+/', ' ', (string)$r)), "\n";
    }
    exit(0);
}
if ($cmd === 'delrule') {
    $filter = new \OPNsense\Firewall\Filter();
    $filter->rules->rule->del($m->ruleIds()[$argv[2]]);
    $filter->serializeToConfig(false, true);
    Config::getInstance()->save();
    echo "deleted\n";
}
PHP
sh_() { "$PHP" "$S/shield.php" "$@" 2>&1; }
t "no Shield rules before it is used" '"$PHP" "$SETUPSHIELD" 2>&1 | grep -q "\"rules\":\[\]"' show
t "country codes validated" '[ "$(sh_ valid countries CN,RU)" = valid ] && [ "$(sh_ valid countries china)" = invalid ] && [ "$(sh_ valid countries cn)" = invalid ]'
t "threat lists validated" '[ "$(sh_ valid feeds spamhaus,feodo,tor)" = valid ] && [ "$(sh_ valid feeds spamhaus,evil)" = invalid ]'
out="$(SHOW=1 sh_ valid allowlist 1.2.3.4,10.0.0.0/8,2001:db8::/32) $(sh_ valid allowlist nope) $(sh_ valid allowlist any)"
t "allow list validated" '[ "$out" = "valid invalid invalid" ]' show
t "API keys validated" '[ "$(sh_ valid vtkey abcDEF0123)" = valid ] && [ "$(sh_ valid vtkey "a b;rm")" = invalid ]'
out="$(sh_ set countries CN,RU enabled 1)"
t "settings saved" '[ "$out" = saved ]' show
out="$("$PHP" "$SETUPSHIELD" sync 2>&1)" || true
t "aliases and rules created" '[ "$out" = changed ]' show
st="$("$PHP" "$SETUPSHIELD" 2>&1)"
t "three External aliases" 'printf "%s" "$st" | grep -q "\"unisense_geoblock\":\"external\",\"unisense_threats\":\"external\",\"unisense_scanners\":\"external\""' show
t "eight rules on (five Shield rules, the paused-devices rule, two blocked-devices rules)" '[ "$(printf "%s" "$st" | grep -o "\"enabled\":true" | wc -l)" -eq 8 ]'
out="$(sh_ pf)"
t "pf: drop countries from the Internet" 'printf "%s\n" "$out" | grep -E "^country-in block in log quick inet(46)? from \\\$unisense_geoblock to \\{any\\} label" >/dev/null' show
t "pf: refuse your devices reaching them" 'printf "%s\n" "$out" | grep -E "^country-out block return in log quick inet(46)? from \\{any\\} to \\\$unisense_geoblock label" >/dev/null' show
t "pf: threat lists both ways, scanners inbound only" 'printf "%s\n" "$out" | grep -qE "^threat-in block in .*from \\\$unisense_threats to \\{any\\}" && printf "%s\n" "$out" | grep -qE "^threat-out block return in .*to \\\$unisense_threats" && printf "%s\n" "$out" | grep -qE "^scanner-in block in .*from \\\$unisense_scanners to \\{any\\}" && ! printf "%s\n" "$out" | grep -q "to \\\$unisense_scanners"' show
t "pf: every Shield rule labelled with its id (for the block counters)" '[ "$(printf "%s\n" "$out" | grep -v "^[a-z-]* #" | grep -c "label \"[0-9a-f-]\{36\}\"")" -eq 8 ]' show
t "pf: blocked devices get nothing out (the firewall included) and nothing in, not logged" 'printf "%s\n" "$out" | grep -qF "block-from block return in quick inet from \$unisense_blocked to {any} label" && printf "%s\n" "$out" | grep -qF "block-to block in quick inet from {any} to \$unisense_blocked label" && ! printf "%s\n" "$out" | grep -E "^block-(from|to)" | grep -q " log "' show
t "pf: paused devices refused everything but the firewall itself, not logged" 'printf "%s\n" "$out" | grep -qF "pause-out block return in quick inet from \$unisense_paused to {!(self)} label" && ! printf "%s\n" "$out" | grep -E "^pause-out" | grep -q " log "' show
t "pf: VPN rules there but off until switched on" 'printf "%s\n" "$out" | grep -qE "^vpn-out # block return" && printf "%s\n" "$out" | grep -qE "^vpnport-out # block return in log quick inet proto \{tcp udp\} from \{any\} to \{any\} port \\\$unisense_vpn_ports"' show
t "second sync changes nothing" '[ "$("$PHP" "$SETUPSHIELD" sync 2>&1)" = unchanged ]'
sh_ set enabled 0 >/dev/null
out="$("$PHP" "$SETUPSHIELD" sync 2>&1)"
st="$("$PHP" "$SETUPSHIELD" 2>&1)"
t "lists off: their rules off, country rules stay on" '[ "$out" = changed ] && [ "$(printf "%s" "$st" | grep -o "\"enabled\":true" | wc -l)" -eq 5 ]' show
sh_ delrule country-out >/dev/null
t "a deleted rule is put back" '[ "$("$PHP" "$SETUPSHIELD" sync 2>&1)" = changed ] && [ "$("$PHP" "$SETUPSHIELD" 2>&1 | grep -o "\"uuid\"" | wc -l)" -eq 10 ]'
sh_ set feeds spamhaus,vpn enabled 1 >/dev/null
"$PHP" "$SETUPSHIELD" sync >/dev/null 2>&1 || true
out="$(sh_ pf)"
t "VPN apps on: devices refused VPN networks and the VPN ports (not 500 / 4500 / 3544)" 'printf "%s\n" "$out" | grep -qF "vpn-out block return in log quick inet from {any} to \$unisense_vpn label" && printf "%s\n" "$out" | grep -qF "vpnport-out block return in log quick inet proto {tcp udp} from {any} to {any} port \$unisense_vpn_ports" && python3 -c "
import sys, xml.etree.ElementTree as E
a = [x for x in E.parse(\"/conf/config.xml\").iter(\"alias\") if x.findtext(\"name\") == \"unisense_vpn_ports\"][0]
p = set(a.findtext(\"content\").split())
sys.exit(0 if a.findtext(\"type\") == \"port\" and {\"1194\", \"51820\", \"1337\"} <= p and not p & {\"500\", \"4500\", \"3544\"} else 1)
"' show
sh_ set feeds spamhaus,feodo,et,cins,dshield enabled 0 >/dev/null
"$PHP" "$SETUPSHIELD" sync >/dev/null 2>&1 || true
sh_ set countries "" >/dev/null
"$PHP" "$SETUPSHIELD" sync >/dev/null 2>&1
t "no countries: country rules off (the paused and blocked device rules stay)" '[ "$("$PHP" "$SETUPSHIELD" 2>&1 | grep -o "\"enabled\":true" | wc -l)" -eq 3 ]'
sh_ set countries CN >/dev/null
"$PHP" "$SETUPSHIELD" sync >/dev/null 2>&1

echo "Network Map: forgotten devices with when they were last seen (configd stand-in)"
cat > "$S/seen.php" <<'PHP'
<?php
ini_set('display_errors', 'stderr');
require_once('script/load_phalcon.php');
$c = new \OPNsense\Unisense\Api\NetworkmapController();
$m = new \OPNsense\Unisense\NetworkMap();
$m->setNodes(['forgotten' => $argv[1]]);
$m->serializeToConfig();
\OPNsense\Core\Config::getInstance()->save();
$f = new ReflectionMethod($c, 'forgottenWith');

echo json_encode($f->invoke($c, !empty($argv[2]))), "\n";
PHP
: > "$S/configd.log"
out="$(cd /usr/local/opnsense/mvc && "$PHP" "$S/seen.php" 'aa:bb:cc:dd:ee:77@1000,aa:bb:cc:dd:ee:78@1000' 2>&1)" || true
t "not asked (an ordinary refresh): no configd call, no last-seen" '! grep -q "profiles seen" "$S/configd.log" && printf "%s\n" "$out" | grep -qF "\"seen\":0"' show
: > "$S/configd.log"
out="$(cd /usr/local/opnsense/mvc && "$PHP" "$S/seen.php" 'aa:bb:cc:dd:ee:77@1000,aa:bb:cc:dd:ee:78@1000' ask 2>&1)" || true
t "forgotten devices come with when each was last seen (one configd call)" 'printf "%s\n" "$out" | grep -qF "{\"mac\":\"aa:bb:cc:dd:ee:77\",\"t\":1000,\"seen\":2000000000}" && printf "%s\n" "$out" | grep -qF "{\"mac\":\"aa:bb:cc:dd:ee:78\",\"t\":1000,\"seen\":0}" && [ "$(grep -c "^unisense profiles seen" "$S/configd.log")" = 1 ]' show
: > "$S/configd.log"
out="$(cd /usr/local/opnsense/mvc && "$PHP" "$S/seen.php" '' ask 2>&1)" || true
t "nothing forgotten: no configd call at all" 'printf "%s\n" "$out" | grep -qx "{\"forgotten\":\[\]}" && ! grep -q "profiles seen" "$S/configd.log"' show

out="$(cd /usr/local/opnsense/mvc && "$PHP" -r 'require_once("script/load_phalcon.php"); echo json_encode((new \OPNsense\Unisense\Api\NetworkmapController())->ratesAction());' 2>&1)" || true
t "live speeds per device come from UniSense's own reader through configd" 'printf "%s\n" "$out" | grep -qF "\"rates\":{\"10.10.0.20\":[2800000,4800]}"' show

echo "Shield API controller (real models, configd stand-in)"
cat > "$S/api.php" <<'PHP'
<?php
require_once('script/load_phalcon.php');
// the controller's save path without an HTTP request
$c = new \OPNsense\Unisense\Api\ShieldController();
$change = new ReflectionMethod($c, 'change');

$run = function ($fn) use ($c, $change) {
    $r = $change->invoke($c, $fn, 'test');
    return ($r['result'] ?? '') . (isset($r['validations']) ? ':' . implode(',', array_keys($r['validations'])) : '') .
        (isset($r['settings']) ? ' ' . implode(',', $r['settings']['countries']) . ' ' . implode(',', $r['settings']['feeds']) .
        ' ' . ($r['settings']['enabled'] ? 'on' : 'off') : '');
};
echo $run(function ($s) { $s['countries'][] = 'ru'; return $s; }), "\n";
echo $run(function ($s) { $s['countries'][] = 'Atlantis'; return $s; }), "\n";
echo $run(function ($s) { $s['countries'] = array_diff($s['countries'], ['CN']); return $s; }), "\n";
echo $run(function ($s) { $s['feeds'] = ['spamhaus', 'tor']; $s['enabled'] = '1'; return $s; }), "\n";
echo $run(function ($s) { $s['vtkey'] = 'abc123'; return $s; }), "\n";
echo $run(function ($s) { $s['feeds'] = []; return $s; }), "\n";
echo json_encode($c->deviceAction('not-an-address; rm -rf /')), "\n";
$c->deviceAction('192.168.1.42');
$r = $change->invoke($c, function ($s) { $s['autolookup'] = '0'; return $s; }, 'test');
echo 'auto ', $r['result'], ' ', var_export($r['settings']['autolookup'], true), ' ', $r['settings']['vtkey'] ? 'key' : 'nokey', ' ',
    strpos(file_get_contents('/conf/config.xml'), '<autolookup>0</autolookup>') !== false ? 'stored0' : 'not-stored', "\n";
$r = $change->invoke($c, function ($s) { $s['autolookup'] = true; return $s; }, 'test');
echo 'auto ', $r['result'], ' ', var_export($r['settings']['autolookup'], true), "\n";
// Suricata's alerts: which, and the muted rules; saving them leaves pf alone (no apply)
$get = new \ReflectionMethod($c, 'settings');
$first = $get->invoke($c);
$post = function ($shield) use ($c) {
    $_SERVER['REQUEST_METHOD'] = 'POST';
    $_POST = ['shield' => $shield];
    $c->request = new \OPNsense\Mvc\Request();
    $c->response = new \OPNsense\Mvc\Response();
    return $c->setAction();
};
$a = $post(['ids' => 'all', 'ids_mute' => ['2001569', '2045001']]);
$b = $post(['ids' => 'loud']);
$d = $post(['ids_mute' => ['2001569', '$(id)']]);
$e = $post(['ids_mute' => [], 'ids' => 'mine']);
echo 'ids ', json_encode([$first['ids'], $first['ids_mute'], $a['result'], $a['apply'], $a['settings']['ids'], $a['settings']['ids_mute'], $b['result'], $d['result'], $e['settings']['ids'], $e['settings']['ids_mute'],
    $e['settings']['vtkey'] === $first['vtkey'] && $e['settings']['feeds'] === $first['feeds']]), "\n";
PHP
: > "$S/configd.log"
out="$("$PHP" "$S/api.php" 2>&1)" || true
t "block: code upper-cased and saved, rules updated" '[ "$(printf "%s\n" "$out" | sed -n 1p)" = "saved CN,RU spamhaus,feodo,et,cins,dshield off" ]' show
t "invalid country refused, nothing saved" '[ "$(printf "%s\n" "$out" | sed -n 2p)" = "failed:shield.countries" ] && [ "$(printf "%s\n" "$out" | sed -n 3p)" = "saved RU spamhaus,feodo,et,cins,dshield off" ]' show
t "unblock" '[ "$(printf "%s\n" "$out" | sed -n 3p)" = "saved RU spamhaus,feodo,et,cins,dshield off" ]' show
t "lists switched on with a choice of lists" '[ "$(printf "%s\n" "$out" | sed -n 4p)" = "saved RU spamhaus,tor on" ]' show
t "API key saved, never sent back" '[ "$(printf "%s\n" "$out" | sed -n 5p)" = "saved RU spamhaus,tor on" ] && grep -q "<vtkey>abc123</vtkey>" /conf/config.xml' show
t "every list off is saved as empty" '[ "$(printf "%s\n" "$out" | sed -n 6p)" = "saved RU  on" ] && grep -qE "<feeds */>|<feeds></feeds>" /conf/config.xml' show
t "firewall reloaded and tables loaded through configd" 'grep -q "^filter reload" "$S/configd.log" && grep -q "^unisense shield apply kill" "$S/configd.log"' show
t "list download started when the lists were switched on" 'grep -q "unisense shield update" "$S/configd.log"' show
t "alert lookups switched off: saved as 0, the key kept" 'printf "%s\n" "$out" | grep -qx "auto saved false key stored0"' show
t "Suricata's alerts: saved on their own, nonsense refused, nothing else touched" 'printf "%s\n" "$out" | grep -qxF "ids [\"mine\",[],\"saved\",null,\"all\",[\"2001569\",\"2045001\"],\"failed\",\"failed\",\"mine\",[],true]"' show
t "…and back on" 'printf "%s\n" "$out" | grep -qx "auto saved true" && grep -q "<autolookup>1</autolookup>" /conf/config.xml' show
t "device view: anything but an address is refused before configd" 'printf "%s\n" "$out" | sed -n 7p | grep -q "invalid address" && ! grep -q "not-an-address" "$S/configd.log"' show
t "device view: an address is passed to configd" 'grep -qE "^unisense shield device [\"'\'']?192\.168\.1\.42" "$S/configd.log"' show
out="$(cd /usr/local/opnsense/mvc && "$PHP" -r 'require_once("script/load_phalcon.php"); $c = new \OPNsense\Unisense\Api\NetworkmapController(); $c->porthistoryAction("9; id"); $c->porthistoryAction("7"); echo json_encode($c->storyAction("aa:bb:cc:00:00:01;id")), json_encode($c->storyAction("aa:bb:cc:00:00:01\n")); $c->storyAction("AA%3Abb:cc:00:00:02");' 2>&1)" || true
t "port history: one to seven days, anything else is a day" 'grep -qE "^unisense networkmap porthistory [\"'\'']?7" "$S/configd.log" && grep -qE "^unisense networkmap porthistory [\"'\'']?1" "$S/configd.log" && ! grep -q "porthistory.*9" "$S/configd.log"' show
out="$(cd /usr/local/opnsense/mvc && "$PHP" -r 'require_once("script/load_phalcon.php"); foreach (["opt1", "", "<b>x"] as $net) { $m = new \OPNsense\Unisense\NetworkMap(); $d = $m->devices->device->Add(); $d->setNodes(["mac" => "02:55:4e:00:00:01", "name" => "Office switch", "icon" => "switch", "made" => $net]); echo (string)$d->made, "|", count($m->performValidation()), "\n"; }' 2>&1)"
t "a switch added by hand is saved with its network, and only with a network" '[ "$(printf "%s\n" "$out" | head -2 | tr "\n" " ")" = "opt1|0 |0 " ] && printf "%s\n" "$out" | tail -1 | grep -q "|1$"' show
t "a device's last 24 hours: only a MAC address gets to configd" 'grep -qE "^unisense activity device [\"'\'']?aa:bb:cc:00:00:02" "$S/configd.log" && ! grep -q "activity device.*00:00:01" "$S/configd.log"' show

echo "Shield: the Q-Feeds and CrowdSec add-ons (their own models, read only)"
cat > "$S/addons.php" <<'PHP'
<?php
ini_set('display_errors', 'stderr');
require_once('script/load_phalcon.php');
$c = new \OPNsense\Unisense\Api\ShieldController();
$a = $c->addonsAction();
$f = function ($x) { return $x === true ? 'y' : ($x === false ? 'n' : (string)$x); };
foreach (['qfeeds', 'crowdsec'] as $k) {
    echo $k, ' ', implode(' ', array_map(function ($kk) use ($a, $k, $f) { return $kk . '=' . $f($a[$k][$kk]); }, array_keys($a[$k]))), "\n";
}
if (!empty($argv[1])) {        // a partial save, as the page sends it to the plugin's own API: nothing else changes
    $q = new \OPNsense\QFeeds\Connector();
    $q->setNodes(['general' => ['apikey' => 'tip_test123'], 'unbound' => ['nxdomain' => '1']]);
    $q->serializeToConfig();
    \OPNsense\Core\Config::getInstance()->save();
    $q = new \OPNsense\QFeeds\Connector();
    $q->setNodes(['general' => ['enable_unbound_bl' => '1']]);
    // 25.7's Q-Feeds has no Unbound options yet: nothing there to keep
    echo 'qfeeds partial ', count($q->performValidation()), ' ', (string)$q->general->apikey, ' ', $q->unbound !== null ? (string)$q->unbound->nxdomain : '1', "\n";
    $q->serializeToConfig();
    \OPNsense\Core\Config::getInstance()->save();
    $cs = new \OPNsense\CrowdSec\General();
    $cs->setNodes(['firewall_bouncer_enabled' => '0']);
    echo 'crowdsec partial ', count($cs->performValidation()), ' ', (string)$cs->agent_enabled, (string)$cs->lapi_enabled, (string)$cs->rules_enabled, "\n";
    $cs->serializeToConfig();
    \OPNsense\Core\Config::getInstance()->save();
    $a = $c->addonsAction();
    echo 'after ', $f($a['qfeeds']['key']), $f($a['qfeeds']['dns']), ' ', $f($a['crowdsec']['bouncer']), $f($a['crowdsec']['agent']), "\n";
    echo 'no key in answer ', strpos(json_encode($a), 'tip_test123') === false ? 'yes' : 'no', "\n";
}
PHP
out="$(cd /usr/local/opnsense/mvc && "$PHP" "$S/addons.php" 2>&1)" || true
t "neither plugin installed: both say so, nothing breaks" 'printf "%s\n" "$out" | grep -q "^qfeeds installed=n" && printf "%s\n" "$out" | grep -q "^crowdsec installed=n" && ! printf "%s\n" "$out" | grep -qE "Fatal|Warning|Exception"' show
if [ -n "$PLUGINS" ] && [ -d "$PLUGINS/security/crowdsec" ] && [ -d "$PLUGINS/security/q-feeds-connector" ]; then
	cp -R "$PLUGINS/security/q-feeds-connector/src/opnsense/mvc/app/models/OPNsense/QFeeds" "$S/opnsense/mvc/app/models/OPNsense/QFeeds"
	cp -R "$PLUGINS/security/crowdsec/src/opnsense/mvc/app/models/OPNsense/CrowdSec" "$S/opnsense/mvc/app/models/OPNsense/CrowdSec"
	out="$(cd /usr/local/opnsense/mvc && "$PHP" "$S/addons.php" partial 2>&1)" || true
	t "installed, never set up: Q-Feeds has no key and DNS blocking off; CrowdSec blocks by default (its own default)" 'printf "%s\n" "$out" | grep -qx "qfeeds installed=y key=n dns=n" && printf "%s\n" "$out" | grep -qx "crowdsec installed=y bouncer=y agent=y"' show
	t "a save with only the switch keeps every other setting (Q-Feeds key and NXDOMAIN; CrowdSec agent, LAPI, rules)" 'printf "%s\n" "$out" | grep -qx "qfeeds partial 0 tip_test123 1" && printf "%s\n" "$out" | grep -qx "crowdsec partial 0 111"' show
	t "the switches read back as saved: Q-Feeds key set, DNS on; CrowdSec blocking off, its agent still on" 'printf "%s\n" "$out" | grep -qx "after yy ny"' show
	t "the Q-Feeds key itself never goes to the browser" 'printf "%s\n" "$out" | grep -qx "no key in answer yes"' show
	rm -rf "$S/opnsense/mvc/app/models/OPNsense/QFeeds" "$S/opnsense/mvc/app/models/OPNsense/CrowdSec"
else
	echo "  skip the plugins' own models (no opnsense/plugins checkout given)"
fi

echo "Privacy (real Unbound / Filter / NAT models)"
SETUPPRIV=/usr/local/opnsense/scripts/unisense/setup_privacy.php
cat > "$S/priv.php" <<'PHP'
<?php
ini_set('display_errors', 'stderr');
require_once('script/load_phalcon.php');
use OPNsense\Core\Config;
$m = new \OPNsense\Unisense\Privacy();
$cmd = $argv[1];
if ($cmd === 'set') {
    $set = [];
    for ($i = 2; $i + 1 < count($argv); $i += 2) {
        $set[$argv[$i]] = $argv[$i + 1];
    }
    $m->setNodes($set);
    $errs = [];
    foreach ($m->performValidation() as $e) {
        $errs[] = $e->getField();
    }
    if (count($errs)) {
        echo 'invalid:', implode(',', $errs), "\n";
        exit(0);
    }
    $m->serializeToConfig();
    Config::getInstance()->save();
    echo "saved\n";
} elseif ($cmd === 'policy') {
    $u = new \OPNsense\Unbound\Unbound();
    $id = $m->managedIds()['policy'] ?? '';
    $n = $id ? $u->getNodeByReference('dnsbl.blocklist.' . $id) : null;
    echo json_encode($n === null ? null : [
        'enabled' => (string)$n->enabled, 'type' => (string)$n->type, 'allow' => (string)$n->allowlists,
        'wildcards' => (string)$n->wildcards, 'descr' => (string)$n->description, 'stats' => (string)$u->general->stats,
        'safe' => \OPNsense\Unisense\Privacy::unboundSafeSearch($u) ? '1' : '0', 'safemark' => isset($m->managedIds()['safesearch']),
    ]), "\n";
} elseif ($cmd === 'coresafe') {
    $u = new \OPNsense\Unbound\Unbound();
    \OPNsense\Unisense\Privacy::unboundSafeSearch($u, $argv[2] === '1');
    $u->serializeToConfig();
    Config::getInstance()->save();
    echo "ok\n";
} elseif ($cmd === 'pf') {
    $filter = new \OPNsense\Firewall\Filter();
    $id = $m->managedIds()['dot'] ?? '';
    $n = $id ? $filter->getNodeByReference('rules.rule.' . $id) : null;
    if ($n === null) {
        echo "none\n";
        exit(0);
    }
    $ifs = ['lan' => ['if' => 'em1', 'descr' => 'LAN']];
    $gws = [];
    echo trim(preg_replace('/\s+/', ' ', (string)(new \OPNsense\Firewall\FilterRule($ifs, $gws, $n->serialize())))), "\n";
} elseif ($cmd === 'nat') {
    if (!class_exists('\OPNsense\Firewall\DNat')) {
        echo "n/a\n";
        exit(0);
    }
    $nat = new \OPNsense\Firewall\DNat();
    $out = [];
    foreach ($m->managedIds() as $k => $id) {
        if (strpos($k, 'rdr-') === 0) {
            $n = $nat->getNodeByReference('rule.' . $id);
            $out[] = $n === null ? "$k:missing" : "$k:" . (string)$n->interface . ' ' . (string)$n->protocol . ' !' .
                (string)$n->destination->network . ':' . (string)$n->destination->port . ' -> ' . (string)$n->target . ':' .
                (string)$n->{'local-port'};
        }
    }
    echo count($out) ? implode(';', $out) : 'none', "\n";
} elseif ($cmd === 'bp') {
    $ids = $m->managedIds();
    $o = [];
    $vip = new \OPNsense\Interfaces\Vip();
    $n = isset($ids['bp-vip']) ? $vip->getNodeByReference('vip.' . $ids['bp-vip']) : null;
    $o[] = 'vip=' . ($n === null ? 'none' : (string)$n->interface . ':' . (string)$n->subnet . '/' . (string)$n->subnet_bits . ((string)$n->nobind === '1' ? ' reserved' : ''));
    $o[] = 'vips=' . count(iterator_to_array($vip->vip->iterateItems()));
    $f = new \OPNsense\Firewall\Filter();
    foreach (['bp-http', 'bp-https'] as $k) {
        $r = isset($ids[$k]) ? $f->getNodeByReference('rules.rule.' . $ids[$k]) : null;
        $o[] = $k . '=' . ($r === null ? 'none' : (string)$r->action . ':' . (string)$r->destination_net . ':' . (string)$r->destination_port);
    }
    $u = new \OPNsense\Unbound\Unbound();
    $h = isset($ids['bp-host']) ? $u->getNodeByReference('hosts.host.' . $ids['bp-host']) : null;
    $o[] = 'host=' . ($h === null ? 'none' : (string)$h->hostname . '.' . (string)$h->domain . '>' . (string)$h->server);
    $p = isset($ids['policy']) ? $u->getNodeByReference('dnsbl.blocklist.' . $ids['policy']) : null;
    $o[] = 'address=' . ($p === null ? '' : (string)$p->address);
    $thr = array_filter(array_keys($ids), function ($k) { return strpos($k, 'bp-thr-') === 0; });
    $o[] = 'thr=' . (class_exists('\OPNsense\Firewall\DNat') ? implode('+', $thr) : 'n/a');
    $web = [];
    foreach ($ids as $k => $id) {
        if (class_exists('\OPNsense\Firewall\DNat') && preg_match('/^bp-(web|thr)-/', $k)) {
            $n = (new \OPNsense\Firewall\DNat())->getNodeByReference('rule.' . $id);
            $web[] = substr($k, 3) . ':' . (string)$n->destination->network . ':' . (string)$n->destination->port . '>' . (string)$n->target . ':' . (string)$n->{'local-port'};
        }
    }
    $o[] = 'web=' . (class_exists('\OPNsense\Firewall\DNat') ? implode('+', $web) : 'n/a');
    echo implode(' ', $o), "\n";
} elseif ($cmd === 'bprdr') {
    /* OPNsense's own writer, as filter.lib.inc calls it */
    if (!class_exists('\OPNsense\Firewall\DNat')) {
        echo "n/a\n";
        exit(0);
    }
    $fw = new \OPNsense\Firewall\Plugin();
    $map = ['lan' => ['if' => 'em1', 'ifconfig' => ['ipv4' => [['ipaddr' => '192.168.1.1']]]]];
    $fw->setInterfaceMapping($map);
    foreach ((new \OPNsense\Firewall\DNat())->rule->sortedBy(['sequence']) as $rule) {
        if (strpos((string)$rule->descr, 'UniSense: block page') === 0) {
            $fw->registerForwardRule(600, array_merge($rule->getNodeContent(), ["local-port" => (string)$rule->{"local-port"}]));
        }
    }
    echo $fw->outputNatRules();
}
PHP
pv() { "$PHP" "$S/priv.php" "$@" 2>>"$S/priv.err"; }
out="$("$PHP" "$SETUPPRIV" sync 2>>"$S/priv.err")"
t "nothing made before Privacy is used" '[ "$out" = unchanged ] && [ "$(pv policy)" = null ]' show
t "settings validated" '[ "$(pv set level extreme)" = invalid:level ] && [ "$(pv set extras gambling,evil)" = invalid:extras ] && [ "$(pv set agh_url "javascript:x")" = invalid:agh_url ] && [ "$(pv set allow "a b")" = invalid:allow ]' show
out="$(pv set provider unbound level balanced extras gambling,bypass,social allow gigabyte.com block tiktok.com dot 1 redirect 1 interfaces lan)"
t "settings saved" '[ "$out" = saved ]' show
out="$("$PHP" "$SETUPPRIV" sync 2>>"$S/priv.err")"
t "built in: policy, statistics, firewall rule (and port forward where supported) created" 'printf "%s" "$out" | grep -q "dnsbl" && printf "%s" "$out" | grep -q "stats" && printf "%s" "$out" | grep -q "filter"' show
pol="$(pv policy)"
t "policy: hagezi PRO + threat intel + extras this core has" 'printf "%s" "$pol" | grep -q "\"type\":\"hgz003,hgz011,hgz019,hgz014" && printf "%s" "$pol" | grep -q "\"enabled\":\"1\""' show
t "policy: gaming-safe and your allows as patterns; your blocks as wildcards" 'printf "%s" "$pol" | grep -q "xboxlive" && printf "%s" "$pol" | grep -qF "^(.+\\\\.)?gigabyte\\\\.com$" && printf "%s" "$pol" | grep -q "\"wildcards\":\"tiktok.com\""' show
# Unbound's dnsbl joins the allow patterns with "|" and tests them with re.match (anchored at the start)
printf "%s" "$pol" > "$S/pol.json"
pv set services youtube,instagram safesearch 1 >/dev/null
out="$("$PHP" "$SETUPPRIV" sync 2>>"$S/priv.err")"
pol2="$(pv policy)"
t "blocked services: their domains join your blocks; Safe Search on in Unbound (restart)" 'printf "%s" "$pol2" | grep -q "\"wildcards\":\"tiktok.com,youtube.com,youtu.be,.*cdninstagram.com" && printf "%s" "$pol2" | grep -q "\"safe\":\"1\",\"safemark\":true" && printf "%s" "$out" | grep -q stats' show
t "unknown service refused" '[ "$(pv set services youtube,evil-app)" = invalid:services ] || [ "$(pv set services "youtube;x")" = invalid:services ]' show
pv set services "" safesearch 0 >/dev/null
"$PHP" "$SETUPPRIV" sync >/dev/null 2>>"$S/priv.err" || true
pol2="$(pv policy)"
t "switched off: service domains gone, Safe Search back off (UniSense had turned it on)" 'printf "%s" "$pol2" | grep -q "\"wildcards\":\"tiktok.com\"" && printf "%s" "$pol2" | grep -q "\"safe\":\"0\",\"safemark\":false"' show
pv coresafe 1 >/dev/null
"$PHP" "$SETUPPRIV" sync >/dev/null 2>>"$S/priv.err" || true
t "Safe Search switched on in Unbound itself is left on" 'pv policy | grep -q "\"safe\":\"1\",\"safemark\":false"' show
pv coresafe 0 >/dev/null
t "allow patterns match subdomains the way Unbound's blocklist tests them" 'python3 -c "
import json, re, sys
p = json.load(open(sys.argv[1]))[\"allow\"]
r = re.compile(\"|\".join([\".*localhost$\"] + p.split(\",\")), re.I)
ok = all(r.match(d) for d in (\"gigabyte.com\", \"www.gigabyte.com\", \"store.steampowered.com\", \"xboxlive.com\", \"conn-service-us-04.allawnos.com\", \"connectivitycheck.gstatic.com\", \"www.msftconnecttest.com\"))
bad = any(r.match(d) for d in (\"www.ox1de.xyz\", \"notgigabyte.com\", \"gigabyte.com.evil.net\"))
sys.exit(0 if ok and not bad else 1)
" "$S/pol.json"' show
t "Unbound statistics switched on for the dashboard" 'printf "%s" "$pol" | grep -q "\"stats\":\"1\""'
pf="$(pv pf)"
t "pf: DNS-over-TLS to anything but the firewall refused on LAN" 'printf "%s" "$pf" | grep -E "block return in quick on em1 inet proto (tcp|\{ ?tcp udp ?\}|\{ ?tcp,? ?udp ?\})" >/dev/null && printf "%s" "$pf" | grep -qE "to ! ?\(self\)|to \{ ?! ?\(self\)" && printf "%s" "$pf" | grep -q "port 853\|port = 853\|port {853}"' show
nat="$(pv nat)"
out="$nat"
t "plain DNS on LAN goes to the firewall (26.1 and later)" '[ "$nat" = n/a ] || [ "$nat" = "rdr-lan:lan tcp/udp !lanip:53 -> 127.0.0.1:53" ]' show
t "second sync changes nothing" '[ "$("$PHP" "$SETUPPRIV" sync 2>>"$S/priv.err")" = unchanged ]'
# quick list updates: only a policy's wildcards changed -> edit Unbound's compiled list in place
mkdir -p "$S/privq"
pv set services tiktok >/dev/null
out="$(UNISENSE_PRIVACY_DIR="$S/privq" "$PHP" "$SETUPPRIV" sync 2>>"$S/priv.err")"
t "a service switched on: only wildcards changed, so a quick edit is prepared for that policy" '[ "$out" = dnsbl ] && python3 -c "
import json, sys
q = json.load(open(sys.argv[1]))
assert len(q) == 1 and list(q.values())[0].startswith(\"tiktok.com,tiktokv.com\")
" "$S/privq/quick.json"' show
pv set level strict >/dev/null
UNISENSE_PRIVACY_DIR="$S/privq" "$PHP" "$SETUPPRIV" sync >/dev/null 2>>"$S/priv.err" || true
t "the lists changed (a level): no quick edit, the full rebuild" '[ ! -e "$S/privq/quick.json" ]'
pv set level balanced services "" >/dev/null
UNISENSE_PRIVACY_DIR="$S/privq" "$PHP" "$SETUPPRIV" sync >/dev/null 2>>"$S/priv.err" || true
printf '#!/bin/sh\necho quick >> "%s/quick.log"\nexit 0\n' "$S" > "$S/quick-ok"; printf '#!/bin/sh\nexit 2\n' > "$S/quick-no"; chmod +x "$S/quick-ok" "$S/quick-no"
: > "$S/configd.log"
UNISENSE_DNSBL_QUICK="$S/quick-ok" UNISENSE_PRIVACY_DIR="$S/privq" UNISENSE_UNBOUND_CONTROL=/bin/true "$PHP" "$SETUPPRIV" apply dnsbl,quick >/dev/null 2>>"$S/priv.err"
out="$(cat "$S/configd.log")"
t "quick edit done: Unbound's lists are not read again (no unbound dnsbl), timed as quick" '[ -s "$S/quick.log" ] && ! grep -q "^unbound dnsbl" "$S/configd.log" && grep -q "\"quick\":true" "$S/privq/reload.json"' show
: > "$S/configd.log"
UNISENSE_DNSBL_QUICK="$S/quick-no" UNISENSE_PRIVACY_DIR="$S/privq" UNISENSE_UNBOUND_CONTROL=/bin/true "$PHP" "$SETUPPRIV" apply dnsbl,quick >/dev/null 2>>"$S/priv.err"
out="$(cat "$S/configd.log")"
t "quick edit unsure (exit 2): the full rebuild instead" 'grep -q "^unbound dnsbl" "$S/configd.log" && grep -q "\"quick\":false" "$S/privq/reload.json"' show
pv set services tiktok >/dev/null
UNISENSE_PRIVACY_DIR="$S/privq" "$PHP" "$SETUPPRIV" sync >/dev/null 2>>"$S/priv.err"
mkdir -p "$S/ubdata"
python3 - "$S/privq/quick.json" "$S/ubdata/dnsbl.json" <<'PY'
import json, sys
uuid = list(json.load(open(sys.argv[1])))[0]
json.dump({'data': {'ads.example': [{'bl': 'hgz003', 'wildcard': False, 'idx': uuid}]},
           'config': {'general': {'has_wildcards': False}, uuid: {'source_nets': [], 'passlist': '', 'address': '0.0.0.0'}}},
          open(sys.argv[2], 'w'))
PY
printf '#!/bin/sh\necho "$*" >> "%s/uc.log"\n' "$S" > "$S/unbound-control"; chmod +x "$S/unbound-control"
: > "$S/configd.log"; : > "$S/uc.log"
UNISENSE_DNSBL="$S/ubdata/dnsbl.json" UNISENSE_PYTHON="$(command -v python3)" UNISENSE_PRIVACY_DIR="$S/privq" UNISENSE_REFLUSH_SECONDS=1 \
    UNISENSE_UNBOUND_CONTROL="$S/unbound-control" "$PHP" "$SETUPPRIV" apply dnsbl,quick,flush:tiktok.com >/dev/null 2>>"$S/priv.err"
out="$(cat "$S/configd.log" "$S/ubdata/dnsbl.json")"
t "the installed dnsbl_quick.py, run by PHP: TikTok's names in Unbound's list, no rebuild" 'python3 -c "
import json, sys
d = json.load(open(sys.argv[1]))
assert d[\"data\"][\"tiktok.com\"][0][\"wildcard\"] is True and d[\"config\"][\"general\"][\"has_wildcards\"] is True
assert d[\"data\"][\"ads.example\"][0][\"bl\"] == \"hgz003\"
" "$S/ubdata/dnsbl.json" && ! grep -q "^unbound dnsbl" "$S/configd.log" && [ ! -e "$S/privq/quick.json" ]' show
sleep 3
out="$(cat "$S/uc.log")"
t "its names are cleared from the cache now, and again a minute later (when Unbound has loaded the list)" '[ "$(grep -c "flush_zone tiktok.com$" "$S/uc.log")" = 2 ]' show
pv set services "" >/dev/null
UNISENSE_PRIVACY_DIR="$S/privq" "$PHP" "$SETUPPRIV" sync >/dev/null 2>>"$S/priv.err" || true
pv set provider off >/dev/null
out="$("$PHP" "$SETUPPRIV" sync 2>>"$S/priv.err")"
t "off: policy kept but disabled, rules removed" 'printf "%s" "$(pv policy)" | grep -q "\"enabled\":\"0\"" && [ "$(pv pf)" = none ] && { [ "$(pv nat)" = n/a ] || [ "$(pv nat)" = none ]; }' show
out="$(pv set provider adguard agh_url http://192.168.1.5:3000) / $("$PHP" "$SETUPPRIV" sync 2>>"$S/priv.err")" || true
t "AdGuard Home settings applied" 'printf "%s" "$out" | grep -q "^saved / filter"' show
pf="$(pv pf)"
t "AdGuard Home: DNS-over-TLS allowed only to that server" 'printf "%s" "$pf" | grep -q "192.168.1.5" && { [ "$(pv nat)" = n/a ] || [ "$(pv nat)" = none ]; }' show
out="$(pv set provider pihole agh_url http://192.168.1.10/admin) / $("$PHP" "$SETUPPRIV" sync 2>>"$S/priv.err")" || true
t "Pi-hole (1.42): settings saved (an address ending in /admin), like AdGuard Home: no Unbound policy of its own" 'printf "%s" "$out" | grep -q "^saved / " && printf "%s" "$(pv policy)" | grep -q "\"enabled\":\"0\"" && printf "%s" "$(pv pf)" | grep -q "192.168.1.10"' show
pv set provider unbound >/dev/null
"$PHP" "$SETUPPRIV" sync >/dev/null 2>&1 || true

echo "Profiles: stricter browsing per device (real Unbound model)"
export UNISENSE_PROFILES_DIR="$S/profiles"
mkdir -p "$S/profiles"
cat > "$S/prof.php" <<'PHP'
<?php
ini_set('display_errors', 'stderr');
require_once('script/load_phalcon.php');
use OPNsense\Core\Config;
$m = new \OPNsense\Unisense\Profiles();
$cmd = $argv[1];
if ($cmd === 'add' || $cmd === 'valid') {
    $n = $m->profiles->profile->Add();
    $set = [];
    for ($i = 2; $i + 1 < count($argv); $i += 2) {
        $set[$argv[$i]] = $argv[$i + 1];
    }
    $n->setNodes($set);
    $errs = [];
    foreach ($m->performValidation() as $e) {
        $errs[] = basename(str_replace('.', '/', $e->getField()));
    }
    if ($cmd === 'valid' || count($errs)) {
        echo count($errs) ? 'invalid:' . implode(',', $errs) : 'valid', "\n";
        exit(0);
    }
    $m->serializeToConfig();
    Config::getInstance()->save();
    echo $n->getAttribute('uuid'), "\n";
} elseif ($cmd === 'del') {
    $m->profiles->profile->del($argv[2]);
    $m->serializeToConfig();
    Config::getInstance()->save();
    echo "deleted\n";
} elseif ($cmd === 'policy') {
    $p = new \OPNsense\Unisense\Privacy();
    $u = new \OPNsense\Unbound\Unbound();
    $id = $p->managedIds()[($argv[3] ?? 'prof-') . $argv[2]] ?? '';
    $n = $id ? $u->getNodeByReference('dnsbl.blocklist.' . $id) : null;
    echo json_encode($n === null ? null : ['enabled' => (string)$n->enabled, 'type' => (string)$n->type,
        'src' => (string)$n->source_nets, 'allow' => (string)$n->allowlists, 'descr' => (string)$n->description,
        'address' => (string)$n->address, 'wild' => (string)$n->wildcards]), "\n";
}
PHP
pr() { "$PHP" "$S/prof.php" "$@" 2>>"$S/priv.err"; }
t "profile fields validated" '[ "$(pr valid name Kids devices aa:aa:aa:aa:aa:01 wd_from 21:00)" = valid ] && [ "$(pr valid name "<b>")" = invalid:name ] && [ "$(pr valid name Kids devices nope)" = invalid:devices ] && [ "$(pr valid name Kids wd_from 25:00)" = invalid:wd_from ]' show
uuid="$(pr add name Kids devices aa:aa:aa:aa:aa:01,aa:aa:aa:aa:aa:02 strict 1)"
out="$("$PHP" "$SETUPPRIV" sync 2>>"$S/priv.err")"
pol="$(pr policy "$uuid")"
t "no address known yet: the profile policy is there but off (it would cover everyone)" 'printf "%s" "$pol" | grep -q "\"enabled\":\"0\"" && printf "%s" "$pol" | grep -q "\"src\":\"\""' show
pv set block "tiktok.com,nowhere.example" >/dev/null
UNISENSE_PRIVACY_DIR="$S/privq" "$PHP" "$SETUPPRIV" sync >/dev/null 2>>"$S/priv.err" || true
t "a block typed while a profile policy is off: the edit covers the policies Unbound has, not the switched-off one" 'python3 -c "
import json, sys
q = json.load(open(sys.argv[1]))
assert sys.argv[2] not in q and len(q) == 1, q
" "$S/privq/quick.json" "$uuid"' show
pv set block "tiktok.com" >/dev/null
"$PHP" "$SETUPPRIV" sync >/dev/null 2>>"$S/priv.err" || true
printf '{"devices":{"aa:aa:aa:aa:aa:01":{"ips":{"10.0.0.50":1,"2001:db8::50":1}},"aa:aa:aa:aa:aa:02":{"ips":{"10.0.0.51":1,"bogus":1}}}}' > "$S/profiles/state.json"
out="$("$PHP" "$SETUPPRIV" sync 2>&1)" || true
pol="$(pr policy "$uuid")"
pol6="$(pr policy "$uuid" prof6-)"
t "addresses known: policy on, for those addresses only (one policy per IP family, as Unbound wants)" 'printf "%s" "$out" | grep -q dnsbl && printf "%s" "$pol" | grep -q "\"enabled\":\"1\"" && printf "%s" "$pol" | grep -qF "\"src\":\"10.0.0.50,10.0.0.51\"" && printf "%s" "$pol6" | grep -qF "\"src\":\"2001:db8::50\"" && printf "%s" "$pol6" | grep -q "(IPv6)"' show
t "stricter: home lists plus adult, gambling and VPN/proxy (social where the core has it)" 'printf "%s" "$pol" | grep -q "hgz011" && printf "%s" "$pol" | grep -q "oisd2" && printf "%s" "$pol" | grep -q "hgz019" && printf "%s" "$pol" | grep -q "hgz014"' show
t "games and connectivity checks stay allowed; same block page" 'printf "%s" "$pol" | grep -q "xboxlive" && printf "%s" "$pol" | grep -q "allawnos" && printf "%s" "$pol" | grep -q "\"descr\":\"UniSense profile: Kids\""' show
t "second sync changes nothing" '[ "$("$PHP" "$SETUPPRIV" sync 2>>"$S/priv.err")" = unchanged ]'
t "profile devices get your blocks too (they take the profile policy, not the home one)" 'printf "%s" "$pol" | grep -q "\"wild\":\"tiktok.com\""' show
pv set services roblox >/dev/null
"$PHP" "$SETUPPRIV" sync >/dev/null 2>>"$S/priv.err" || true
t "and the blocked services, on both IP families" 'pr policy "$uuid" | grep -q "\"wild\":\"tiktok.com,roblox.com" && pr policy "$uuid" prof6- | grep -q "roblox.com"' show
pv set services "" >/dev/null
"$PHP" "$SETUPPRIV" sync >/dev/null 2>>"$S/priv.err" || true
pr del "$uuid" >/dev/null
out="$("$PHP" "$SETUPPRIV" sync 2>>"$S/priv.err")"
t "profile deleted: its policies go too" 'printf "%s" "$out" | grep -q dnsbl && [ "$(pr policy "$uuid")" = null ] && [ "$(pr policy "$uuid" prof6-)" = null ] && ! grep -q "UniSense profile: Kids" /conf/config.xml' show
uuid="$(pr add name "Mum & Dad's" devices aa:aa:aa:aa:aa:01 strict 1)"
out="$("$PHP" "$SETUPPRIV" sync 2>&1)" || true
t "a name with & and an apostrophe goes through Unbound's model" 'printf "%s" "$out" | grep -q dnsbl && printf "%s" "$(pr policy "$uuid")" | grep -qF "UniSense profile: Mum & Dad'"'"'s"' show
pr del "$uuid" >/dev/null
ALLSVC=tiktok,instagram,facebook,snapchat,twitter,reddit,pinterest,whatsapp,telegram,youtube,netflix,disneyplus,twitch,roblox,chatgpt
uuid="$(pr add name Teens devices aa:aa:aa:aa:aa:01 strict 0 services $ALLSVC)"
out="$("$PHP" "$SETUPPRIV" sync 2>>"$S/priv.err")"
pol="$(pr policy "$uuid")"
t "blocked services only (no stricter browsing): a policy with the home lists, your blocks and all 15 services" 'printf "%s" "$out" | grep -q dnsbl && printf "%s" "$pol" | grep -q "\"enabled\":\"1\"" && ! printf "%s" "$pol" | grep -q "oisd2" && printf "%s" "$pol" | grep -q "hgz011" && printf "%s" "$pol" | grep -q "\"wild\":\"tiktok.com,tiktokv.com" && printf "%s" "$pol" | grep -q "chatgpt.com" && printf "%s" "$pol" | grep -q "rbxinfra.net"' show
pr del "$uuid" >/dev/null
uuid="$(pr add name Teens devices aa:aa:aa:aa:aa:01 strict 0 services tiktok svc_hours 1 svc_from 21:00 svc_to 07:00)"
"$PHP" "$SETUPPRIV" sync >/dev/null 2>>"$S/priv.err" || true
t "with hours, outside them: the policy stays, without the service" 'pr policy "$uuid" | grep -q "\"wild\":\"tiktok.com\"" && pr policy "$uuid" | grep -q "\"enabled\":\"1\""' show
python3 - "$S/profiles/state.json" "$uuid" <<'PY'
import json, sys
st = json.load(open(sys.argv[1])); st['svc_active'] = {sys.argv[2]: ['tiktok']}; json.dump(st, open(sys.argv[1], 'w'))
PY
printf '#!/bin/sh\necho "$*" >> "%s/uc.log"\n' "$S" > "$S/unbound-control"; chmod +x "$S/unbound-control"
: > "$S/uc.log"; : > "$S/configd.log"; rm -f "$S/privdir/reload.json"
out="$(UNISENSE_UNBOUND_CONTROL="$S/unbound-control" UNISENSE_PRIVACY_DIR="$S/privdir" "$PHP" "$SETUPPRIV" sync apply svc:tiktok 2>>"$S/priv.err")"
t "inside the hours (profiles.py says so): the service is added; only the policy changes, no Unbound restart" 'pr policy "$uuid" | grep -q "\"wild\":\"tiktok.com,tiktokv.com" && [ "$out" = dnsbl ] && ! grep -q "unbound restart" "$S/configd.log"' show
out="$(cat "$S/uc.log")"
t "…and Unbound's cache loses only TikTok's names, not everything" 'grep -q "flush_zone tiktok.com$" "$S/uc.log" && grep -q "flush_zone tiktokv.com$" "$S/uc.log" && ! grep -q "flush_zone \.$" "$S/uc.log"' show
pv set allow gigabyte.com,approved.example >/dev/null
python3 - "$S/profiles/state.json" "$uuid" <<'PY'
import json, sys
st = json.load(open(sys.argv[1])); st['svc_active'] = {sys.argv[2]: []}; json.dump(st, open(sys.argv[1], 'w'))
PY
: > "$S/uc.log"
UNISENSE_UNBOUND_CONTROL="$S/unbound-control" UNISENSE_PRIVACY_DIR="$S/privdir" "$PHP" "$SETUPPRIV" sync apply svc:tiktok >/dev/null 2>>"$S/priv.err"
out="$(cat "$S/uc.log")"
t "but if the allow list changed in the same sync (an approval started or ended), everything is cleared as before" 'grep -q "flush_zone \.$" "$S/uc.log"' show
pv set allow gigabyte.com >/dev/null
"$PHP" "$SETUPPRIV" sync >/dev/null 2>>"$S/priv.err" || true
ndnsbl="$(grep -c "^unbound dnsbl" "$S/configd.log")"
out="$(UNISENSE_PRIVACY_DIR="$S/privdir" "$PHP" "$SETUPPRIV" refresh 2>>"$S/priv.err")"
t "daily refresh: with built-in blocking, Unbound rebuilds its lists (downloading the ones due)" '[ "$out" = refreshed ] && [ "$(grep -c "^unbound dnsbl" "$S/configd.log")" = $((ndnsbl + 1)) ]' show
t "the list reload is timed for the List health card" 'grep -q "^unbound dnsbl" "$S/configd.log" && python3 -c "import json,sys; r=json.load(open(sys.argv[1])); assert r[\"seconds\"] >= 0 and r[\"at\"] > 0" "$S/privdir/reload.json"' show
pr del "$uuid" >/dev/null
"$PHP" "$SETUPPRIV" sync >/dev/null 2>>"$S/priv.err" || true
uuid="$(pr add name "Mum & Dad's" devices aa:aa:aa:aa:aa:01 strict 1)"

echo "Allows for one device or one profile (1.41)"
t "allow_for validated" '[ "$(pv set allow_for "dev:nope|x.com")" = invalid:allow_for ] && [ "$(pv set allow_for "prof:$uuid|a b")" = invalid:allow_for ]' show
pv set allow_for "dev:aa:aa:aa:aa:aa:01|testing-blocked-website.example,prof:$uuid|roblox.com,dev:aa:aa:aa:aa:aa:02|ads.example" >/dev/null
out="$("$PHP" "$SETUPPRIV" sync 2>>"$S/priv.err")"
d1="$(pr policy aaaaaaaaaa01 dev-)"; d16="$(pr policy aaaaaaaaaa01 dev6-)"; d2="$(pr policy aaaaaaaaaa02 dev-)"; pp="$(pr policy "$uuid")"
t "a device with its own allow: a policy of its own, a copy of its profile's (stricter lists, the profile's allows) plus its own" 'printf "%s" "$out" | grep -q dnsbl && printf "%s" "$d1" | grep -qF "\"src\":\"10.0.0.50\"" && printf "%s" "$d1" | grep -q oisd2 && printf "%s" "$d1" | grep -q "testing.*blocked.*website" && printf "%s" "$d1" | grep -q "roblox" && printf "%s" "$d1" | grep -q "UniSense device: aa:aa:aa:aa:aa:01" && printf "%s" "$d16" | grep -qF "2001:db8::50"' show
t "…and its profile's policy leaves its addresses out (off when none are left)" 'printf "%s" "$pp" | grep -q "\"enabled\":\"0\"" && printf "%s" "$pp" | grep -q "\"src\":\"\"" && printf "%s" "$pp" | grep -q roblox' show
t "a device in no profile: a copy of the home policy plus its allow" 'printf "%s" "$d2" | grep -qF "\"src\":\"10.0.0.51\"" && ! printf "%s" "$d2" | grep -q oisd2 && printf "%s" "$d2" | grep -q "ads.*example" && [ "$(pr policy aaaaaaaaaa02 dev6-)" = null ]' show
t "second sync changes nothing" '[ "$("$PHP" "$SETUPPRIV" sync 2>>"$S/priv.err")" = unchanged ]'
pv set allow_for "" >/dev/null
"$PHP" "$SETUPPRIV" sync >/dev/null 2>>"$S/priv.err" || true
t "allows taken away: the device policies go, the profile has its addresses back" '[ "$(pr policy aaaaaaaaaa01 dev-)" = null ] && [ "$(pr policy aaaaaaaaaa02 dev-)" = null ] && pr policy "$uuid" | grep -qF "\"src\":\"10.0.0.50\"" && ! grep -q "UniSense device:" /conf/config.xml' show

echo "Profiles API controller (real models, configd stand-in)"
cat > "$S/prapi.php" <<'PHP'
<?php
ini_set('display_errors', 'stderr');
require_once('script/load_phalcon.php');
$c = new \OPNsense\Unisense\Api\ProfilesController();
$change = new ReflectionMethod($c, 'change');

$r = $change->invoke($c, function ($m) {
    $n = $m->profiles->profile->Add();
    $n->setNodes(['name' => 'Kids', 'devices' => 'aa:aa:aa:aa:aa:03', 'bedtime' => '1']);
    return null;
}, 't');
echo $r['result'], ' ', count($r['settings']['profiles']), ' ', json_encode(end($r['settings']['profiles'])['bedtime']), "\n";
$r = $change->invoke($c, function ($m) {
    $m->setNodes(['ntfy_url' => 'https://ntfy.sh/unisense-test', 'smtp_pass' => 'secret1', 'smtp_to' => 'a@example.com']);
    return null;
}, 't');
echo $r['result'], ' ', json_encode($r['settings']['notify']['smtp_pass']), ' ', $r['settings']['notify']['ntfy_url'], "\n";
$r = $change->invoke($c, function ($m) {
    $m->setNodes(['ev_weekly' => '0', 'weekly_day' => 'fri']);
    return null;
}, 't');
echo 'weekly ', $r['result'], ' ', json_encode($r['settings']['notify']['ev_weekly']), ' ', $r['settings']['notify']['weekly_day'], "\n";
$r = $change->invoke($c, function ($m) {
    $m->setNodes(['weekly_day' => 'someday']);
    return null;
}, 't');
echo 'weekly ', $r['result'], ' ', implode(',', array_keys($r['validations'] ?? [])), "\n";
$r = $change->invoke($c, function ($m) {
    $m->setNodes(['ntfy_url' => 'javascript:alert(1)']);
    return null;
}, 't');
echo $r['result'], ' ', implode(',', array_keys($r['validations'] ?? [])), "\n";
$r = $change->invoke($c, function ($m) {
    $m->blocked = 'aa:aa:aa:aa:aa:09';
    return null;
}, 't', true);
echo $r['result'], ' ', implode(',', $r['settings']['blocked']), "\n";
$r = $change->invoke($c, function ($m) {
    $m->blocked = 'nope';
    return null;
}, 't', true);
echo $r['result'], "\n";
$r = $change->invoke($c, function ($m) {
    $n = $m->profiles->profile->Add();
    $n->setNodes(['name' => 'Teens', 'devices' => 'aa:aa:aa:aa:aa:04', 'services' => 'tiktok,youtube', 'svc_hours' => '1']);
    return null;
}, 't');
$p = end($r['settings']['profiles']);
echo 'svc ', $r['result'], ' ', implode(',', $p['services']), ' ', json_encode($p['svc_hours']), ' ', $p['svc_from'], '-', $p['svc_to'], ' ', count($c->getAction()['services']), "\n";
// keep watch: one device, a list, and what is refused
$req = function ($method, $post = []) use ($c) {
    $_SERVER['REQUEST_METHOD'] = $method;
    $_POST = $post;
    $c->request = new \OPNsense\Mvc\Request();
    $c->response = new \OPNsense\Mvc\Response();
};
$watch = function ($post, $method = 'POST') use ($req, $c) {
    $req($method, $post);
    $r = $c->watchAction();
    return isset($r['settings']) ? $r['settings']['watched'] : ($r['error'] ?? $r['validations']);
};
$many = array_map(function ($i) { return sprintf('aa:aa:aa:aa:ab:%02x', $i); }, range(1, 21));
$watch(['macs' => []]);
echo 'watch ', json_encode([$watch(['mac' => 'AA:AA:AA:AA:AA:05', 'on' => '1']), $watch(['mac' => 'aa:aa:aa:aa:aa:06']), $watch(['mac' => 'aa:aa:aa:aa:aa:05', 'on' => '0']),
    $watch(['mac' => 'nope']), $watch(['mac' => 'aa:aa:aa:aa:aa:07'], 'GET'), $watch(['macs' => $many]), count($watch(['macs' => array_slice($many, 1)])), $watch(['mac' => 'aa:aa:aa:aa:aa:07']),
    $watch(['macs' => ['aa:aa:aa:aa:aa:03', 'rm -rf /', '<b>']])]), "\n";
$req('GET');
$b = $c->blockedAction();
$w = $c->watchedAction();
echo 'watched ', json_encode([$b['watched'], $b['tells'], $w['watched'], $w['most'], is_array($w['devices'])]), "\n";
$set = function ($fields) use ($req, $c) { $req('POST', ['notify' => $fields]); return $c->notifyAction()['result']; };
$set(['ntfy_url' => 'https://push.example.net/a', 'ntfy_token' => 'tk_old_server']);
$had = strpos(file_get_contents('/conf/config.xml'), 'tk_old_server') !== false;
echo 'phone ', json_encode([$had, $set(['ntfy_url' => 'https://ntfy.sh/unisense-abcd-efgh-jkmn-pqrs', 'clear_ntfy_token' => 1]), strpos(file_get_contents('/conf/config.xml'), 'tk_old_server')]), "\n";
$set(['ntfy_url' => 'https://ntfy.sh/unisense-test']);
PHP
sh_ delrule pause-out >/dev/null
sh_ delrule block-to >/dev/null
: > "$S/configd.log"
out="$("$PHP" "$S/prapi.php" 2>>"$S/priv.err")" || true
t "profile saved through the controller" '[ "$(printf "%s\n" "$out" | sed -n 1p)" = "saved 2 true" ]' show
t "the paused and blocked device rules are put back when missing, and the firewall reloaded" '"$PHP" "$SETUPSHIELD" 2>&1 | grep -q "\"pause-out\":{" && "$PHP" "$SETUPSHIELD" 2>&1 | grep -q "\"block-to\":{" && grep -q "^filter reload" "$S/configd.log"' show
t "the tick runs in the background after a save" 'grep -q "unisense profiles tick" "$S/configd.log"' show
t "a profile's blocked services and hours saved; the catalogue offered" 'printf "%s\n" "$out" | grep -q "^svc saved tiktok,youtube true 21:00-07:00 15$"' show
t "keep watch: a device, a list, twenty at most; nonsense and GET refused" 'printf "%s\n" "$out" | grep -qxF "watch [[\"aa:aa:aa:aa:aa:05\"],[\"aa:aa:aa:aa:aa:05\",\"aa:aa:aa:aa:aa:06\"],[\"aa:aa:aa:aa:aa:06\"],\"POST a MAC address\",\"POST a MAC address\",\"Up to 20 devices can be watched.\",20,\"Up to 20 devices can be watched.\",[\"aa:aa:aa:aa:aa:03\"]]"' show
t "…and the map and the list to choose from know it" 'printf "%s\n" "$out" | grep -qxF "watched [[\"aa:aa:aa:aa:aa:03\"],true,[\"aa:aa:aa:aa:aa:03\"],20,true]"' show
t "a new topic on ntfy.sh: the token of the server before is gone" 'printf "%s\n" "$out" | grep -qxF "phone [true,\"saved\",false]"' show
t "email password saved, never sent back" '[ "$(printf "%s\n" "$out" | sed -n 2p)" = "saved true https://ntfy.sh/unisense-test" ] && grep -q "<smtp_pass>secret1</smtp_pass>" /conf/config.xml' show
t "weekly report: switch and day saved" 'printf "%s\n" "$out" | grep -qx "weekly saved false fri" && grep -q "<weekly_day>fri</weekly_day>" /conf/config.xml' show
t "weekly report: an unknown day refused" 'printf "%s\n" "$out" | grep -qx "weekly failed profiles.weekly_day"' show
t "a bad ntfy address refused" '[ "$(printf "%s\n" "$out" | grep -v "^weekly" | sed -n 3p)" = "failed profiles.ntfy_url" ]' show
t "block: saved, and the tables filled before answering" '[ "$(printf "%s\n" "$out" | grep -v "^weekly" | sed -n 4p)" = "saved aa:aa:aa:aa:aa:09" ] && grep -q "^unisense profiles tables" "$S/configd.log"' show
t "block: only MAC addresses" '[ "$(printf "%s\n" "$out" | grep -v "^weekly" | sed -n 5p)" = "failed" ]' show

echo "Block page (real Vip / Filter / Unbound / NAT models)"
# a real firewall has the loopback interface and, here, a CA with its key
grep -q "<lo0>" /conf/config.xml || sed -i 's:</interfaces>:<lo0><internal_dynamic>1</internal_dynamic><descr>Loopback</descr><enable>1</enable><if>lo0</if><ipaddr>127.0.0.1</ipaddr><subnet>8</subnet><type>none</type><virtual>1</virtual></lo0></interfaces>:' /conf/config.xml
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=x1wall -keyout "$S/ca.key" -out "$S/ca.crt" >/dev/null 2>&1
sed -i "s:</opnsense>:<ca><refid>6a1b2c3d4e5f6</refid><descr>x1wall CA</descr><crt>$(base64 -w0 < "$S/ca.crt")</crt><prv>$(base64 -w0 < "$S/ca.key")</prv></ca></opnsense>:" /conf/config.xml
export UNISENSE_BLOCKPAGE_DIR="$S/bp" UNISENSE_BLOCKPAGE_WWW="$S/www"
mkdir -p "$S/www"
t "block page address validated" '[ "$(pv set bp_address 10.0.0.0/24)" = invalid:bp_address ] && [ "$(pv set bp_ca "x;y")" = invalid:bp_ca ]' show
out="$(pv set bp_enabled 1 bp_ca 6a1b2c3d4e5f6) / $("$PHP" "$SETUPPRIV" sync 2>>"$S/priv.err")" || true
t "block page on: applied" 'printf "%s" "$out" | grep -q "^saved / .*vip"' show
t "the block page knows which devices have stricter browsing (the firewall's own lookups are not theirs)" 'python3 -c "
import json, sys
d = json.load(open(sys.argv[1]))
sys.exit(0 if \"10.0.0.50\" in d[\"ips\"] and \"2001:db8::50\" in d[\"ips\"] and \"xboxlive.com\" in d[\"allow\"] else 1)
" "$S/www/profiles.json"' show
out="$(pv bp)"
t "address on the loopback, rules to it on 80 and 443, unblock.<domain>, Unbound answers with it" 'printf "%s" "$out" | grep -q "vip=lo0:198.18.0.80/32 reserved" && printf "%s" "$out" | grep -q "bp-http=pass:198.18.0.80:80" && printf "%s" "$out" | grep -q "bp-https=pass:198.18.0.80:443" && printf "%s" "$out" | grep -qE "host=unblock\.[a-z.]+>198.18.0.80" && printf "%s" "$out" | grep -q "address=198.18.0.80"' show
t "known-bad sites sent to the page on 26.1+, not offered on 25.7" 'printf "%s" "$out" | grep -qE "thr=(n/a|bp-thr-lan-80\+bp-thr-lan-443)( |$)"' show
t "its settings file, and the CA key for root only (the block page reads it before it runs as www)" 'grep -q "\"enabled\":true" "$S/bp/conf.json" && grep -q "\"ca\":true" "$S/bp/conf.json" && cmp -s "$S/bp/ca.crt" "$S/ca.crt" && [ "$(stat -c %a "$S/bp/ca.key")" = 600 ] && [ "$(stat -c %a "$S/bp")" = 700 ]' show
pv bprdr | sed -n 's/  */ /g; s/ $//; /^rdr/p' > "$S/rdr" || true
[ -z "${SHOW_RDR:-}" ] || cat "$S/rdr"
t "26.1+: visits to it go to ports of its own, written by OPNsense as they were tried on a real FreeBSD" 'if printf "%s" "$out" | grep -q "web=n/a"; then grep -q "\"forward\":false" "$S/bp/conf.json"; else printf "%s" "$out" | grep -qF "web-lan-80:198.18.0.80:80>198.18.0.80:18080" && printf "%s" "$out" | grep -qF "web-lan-443:198.18.0.80:443>198.18.0.80:18443" && grep -q "\"forward\":true" "$S/bp/conf.json" && [ "$(wc -l < "$S/rdr")" = 2 ] && grep "^rdr" tests/freebsd/blockpage.conf | diff - "$S/rdr"; fi' show
t "second sync changes nothing" '[ "$("$PHP" "$SETUPPRIV" sync 2>>"$S/priv.err")" = unchanged ]'
# as a firewall that updates from 1.53: known-bad sites still go to port 80 and 443 themselves
sed -i 's:<local-port>18080</local-port>:<local-port>80</local-port>:; s:<local-port>18443</local-port>:<local-port>443</local-port>:' /conf/config.xml
out="$("$PHP" "$SETUPPRIV" sync 2>>"$S/priv.err")" || true
t "an update moves the older forwards to those ports" '! pv bp | grep -qE ">198.18.0.80:(80|443)([+ ]|$)" && { pv bp | grep -q "web=n/a" || printf "%s" "$out" | grep -q "nat"; }' show
sed -i 's:<nobind>1</nobind>:<nobind>0</nobind>:' /conf/config.xml
out="$("$PHP" "$SETUPPRIV" sync 2>>"$S/priv.err")"
t "an address from before 1.48.1 gets reserved at the update, and the block page starts again" 'printf "%s" "$out" | grep -qE "^vip blockpage$" && pv bp | grep -q "vip=lo0:198.18.0.80/32 reserved vips=1" && [ "$("$PHP" "$SETUPPRIV" sync 2>>"$S/priv.err")" = unchanged ]' show
pv set bp_address 198.18.0.81 >/dev/null
"$PHP" "$SETUPPRIV" sync >/dev/null 2>>"$S/priv.err" || true
out="$(pv bp)"
t "address change: the old one is queued for removal from lo0, like the core's Virtual IPs page" 'grep -qx 198.18.0.80 /tmp/delete_vip_*.todo'
rm -f /tmp/delete_vip_*.todo
t "address change: still one address, moved" 'printf "%s" "$out" | grep -q "vip=lo0:198.18.0.81/32 reserved vips=1" && printf "%s" "$out" | grep -q "address=198.18.0.81" && printf "%s" "$out" | grep -q ">198.18.0.81"' show
pv set bp_enabled 0 >/dev/null
"$PHP" "$SETUPPRIV" sync >/dev/null 2>>"$S/priv.err" || true
out="$(pv bp)"
t "block page off: address, rules, unblock name and redirects gone; Unbound back to 0.0.0.0" 'printf "%s" "$out" | grep -q "vip=none vips=0 bp-http=none bp-https=none host=none address= thr=\(n/a\|\) web=\(n/a\|\)$" && grep -q "\"enabled\":false" "$S/bp/conf.json"' show
pv set bp_enabled 1 >/dev/null
"$PHP" "$SETUPPRIV" sync >/dev/null 2>>"$S/priv.err" || true

echo "Privacy API controller (real models, configd stand-in)"
cat > "$S/papi.php" <<'PHP'
<?php
ini_set('display_errors', 'stderr');
require_once('script/load_phalcon.php');
$c = new \OPNsense\Unisense\Api\PrivacyController();
$change = new ReflectionMethod($c, 'change');

$get = $c->getAction();
echo json_encode(['extras' => $get['info']['extras'], 'ifs' => array_column($get['info']['interfaces'], 'name'),
    'redirect' => $get['info']['redirect'], 'services' => count($get['info']['services'])]), "\n";
$r = $change->invoke($c, function ($s) { $s['allow'][] = 'Example.COM.'; $s['level'] = 'strict'; return $s; }, 't');
echo $r['result'], ' ', implode(',', $r['settings']['allow']), ' ', $r['settings']['level'], ' ', implode('+', $r['applied']), "\n";
$r = $change->invoke($c, function ($s) { $s['level'] = 'insane'; return $s; }, 't');
echo $r['result'], ' ', implode(',', array_keys($r['validations'] ?? [])), "\n";
$r = $change->invoke($c, function ($s) { $s['agh_pass'] = 'pw1'; return $s; }, 't');
echo $r['result'], ' ', json_encode($r['settings']['agh_pass']), "\n";
$r = $change->invoke($c, function ($s) { $s['block'][] = 'www.ox1de.xyz'; return $s; }, 't');
echo $r['result'], "\n";
$r = $change->invoke($c, function ($s) { $s['services'] = ['tiktok']; $s['safesearch'] = true; return $s; }, 't');
echo $r['result'], ' ', implode(',', $r['settings']['services']), ' ', json_encode($r['settings']['safesearch']), "\n";
echo 'core-safe ', json_encode($c->getAction()['info']['safesearch_core']), "\n";
$lh = new ReflectionMethod($c, 'listHealth');

echo 'lists ', implode(' | ', array_column($lh->invoke($c, false)['lists'] ?? [], 'name')), "\n";
$r = $change->invoke($c, function ($s) { $s['provider'] = 'adguard'; $s['agh_url'] = 'http://192.168.1.5:3000'; return $s; }, 't');
echo 'agh-move ', $r['result'], ' ', isset($r['adguard']) ? 'synced' : 'not', "\n";
$r = $change->invoke($c, function ($s) { $s['services'] = ['youtube']; return $s; }, 't');
echo 'agh-svc ', $r['result'], "\n";
$r = $change->invoke($c, function ($s) { $s['level'] = 'light'; return $s; }, 't');
echo 'agh-other ', isset($r['adguard']) ? 'synced' : 'not', "\n";
$r = $change->invoke($c, function ($s) { $s['provider'] = 'unbound'; $s['services'] = []; $s['safesearch'] = false; return $s; }, 't');
echo 'back ', $r['result'], "\n";
PHP
: > "$S/configd.log"
out="$("$PHP" "$S/papi.php" 2>>"$S/priv.err")" || true
printf "%s\n" "$out" > "$S/papi.out"
t "what this core offers: extras, LAN interfaces, port forwards from 26.1" 'printf "%s\n" "$out" | sed -n 1p | grep -q "\"ifs\":\[\"lan\"\]" && printf "%s\n" "$out" | sed -n 1p | grep -q "\"bypass\""' show
t "save: domain cleaned, level changed, Unbound policy updated" 'printf "%s\n" "$out" | sed -n 2p | grep -q "^saved gigabyte.com,example.com strict dnsbl"' show
t "invalid level refused" '[ "$(printf "%s\n" "$out" | sed -n 3p)" = "failed privacy.level" ]' show
t "password saved, never sent back" '[ "$(printf "%s\n" "$out" | sed -n 4p)" = "saved true" ] && grep -q "<agh_pass>pw1</agh_pass>" /conf/config.xml' show
out="$(cat "$S/configd.log")"
t "Unbound is reloaded in the background (one configd call, the save never waits)" 'grep -qE "unisense privacy apply .*dnsbl" "$S/configd.log" && ! grep -q "template reload OPNsense/Unbound" "$S/configd.log"' show
t "a level change clears Unbound's whole cache (full rebuild); a new block is a quick edit and clears just that name" 'grep -qE "unisense privacy apply .?dnsbl.*,flushall" "$S/configd.log" && grep -qE "unisense privacy apply .?dnsbl,quick,flush:www.ox1de.xyz.?$" "$S/configd.log" && ! grep -q "flush:youtube.com" "$S/configd.log"' show
t "AdGuard Home: chosen -> services and Safe Search sent; a switch off sends only that one; other changes send nothing" 'grep -q "^agh-move saved synced$" "$S/papi.out" && grep -qE "unisense privacy sync .?-.? .?on" "$S/configd.log" && grep -qE "unisense privacy sync .?tiktok.? .?keep" "$S/configd.log" && grep -q "^agh-other not$" "$S/papi.out" && [ "$(grep -c "privacy sync" "$S/configd.log")" = 2 ]' show
out="$(grep -iE "(warning|notice|deprecated|fatal).*unisense" "$S/priv.err" || true; cat "$S/papi.out")"
t "List health: names as Unbound shows them; your own list by its address" 'grep -qE "^lists .*PRO.* \| https://lists.example/mine.txt$" "$S/papi.out" && grep -q "unisense privacy lists" "$S/configd.log"' show
t "Unbound Safe Search state offered; no PHP warnings from Privacy" 'grep -q "^core-safe true$" "$S/papi.out" && ! grep -qiE "(warning|notice|deprecated|fatal).*unisense" "$S/priv.err"' show
t "a blocked service: saved, catalogue offered, just its names cleared from the cache" 'grep -q "^saved tiktok true$" "$S/papi.out" && grep -q "\"services\":15" "$S/papi.out" && grep -qE "unisense privacy apply .?dnsbl,stats,flush:tiktok.com,flush:tiktokv.com" "$S/configd.log"' show

cat > "$S/papi2.php" <<'PHP'
<?php
ini_set('display_errors', 'stderr');
require_once('script/load_phalcon.php');
$c = new \OPNsense\Unisense\Api\PrivacyController();
$change = new ReflectionMethod($c, 'change');

$r = $change->invoke($c, function ($s) { $s['provider'] = 'pihole'; $s['agh_url'] = 'http://192.168.1.10'; return $s; }, 't');
echo 'ph-move ', $r['result'], ' ', isset($r['adguard']) ? 'synced' : 'not', "\n";
$r = $change->invoke($c, function ($s) { $s['services'] = ['roblox']; return $s; }, 't');
echo 'ph-svc ', isset($r['adguard']) ? 'synced' : 'not', "\n";
$r = $change->invoke($c, function ($s) { $s['level'] = 'strict'; return $s; }, 't');
echo 'ph-other ', isset($r['adguard']) ? 'synced' : 'not', "\n";
$r = $change->invoke($c, function ($s) { $s['provider'] = 'adguard'; $s['agh_url'] = 'http://192.168.1.5:3000'; return $s; }, 't');
echo 'ph-to-agh ', isset($r['left']) ? 'left' : 'not', "\n";
$r = $change->invoke($c, function ($s) { $s['agh_url'] = 'http://192.168.1.6:3000'; return $s; }, 't');
echo 'agh-new-address ', isset($r['left']) ? 'left' : 'not', ' ', isset($r['adguard']) ? 'synced' : 'not', "\n";
$r = $change->invoke($c, function ($s) { $s['agh_user'] = 'someone'; return $s; }, 't');
echo 'agh-same-address ', isset($r['left']) ? 'left' : 'not', "\n";
$r = $change->invoke($c, function ($s) { $s['provider'] = 'technitium'; $s['agh_url'] = 'not an address'; return $s; }, 't');
echo 'td-invalid ', $r['result'], ' ', isset($r['left']) ? 'left' : 'not', "\n";
$r = $change->invoke($c, function ($s) { $s['provider'] = 'technitium'; $s['agh_url'] = 'http://192.168.1.20:5380'; $s['agh_user'] = ''; return $s; }, 't');
echo 'agh-to-td ', $r['result'], ' ', isset($r['left']) ? 'left' : 'not', ' ', isset($r['adguard']) ? 'synced' : 'not', "\n";
$r = $change->invoke($c, function ($s) { $s['allow_for'] = ['dev:aa:bb:cc:00:00:50|roblox.com']; return $s; }, 't');
echo 'td-dev-allow ', $r['result'], ' ', isset($r['adguard']) ? 'synced' : 'not', "\n";
echo 'td-dns ', (new \OPNsense\Unisense\Privacy())->dnsServer(), "\n";
$r = $change->invoke($c, function ($s) { $s['provider'] = 'unbound'; $s['services'] = []; $s['allow_for'] = []; return $s; }, 't');
echo 'td-to-unbound ', isset($r['left']) ? 'left' : 'not', "\n";
PHP
: > "$S/configd.log"
out="$("$PHP" "$S/papi2.php" 2>>"$S/priv.err")" || true
t "Pi-hole: chosen or services changed -> one sync; other changes none" 'printf "%s" "$out" | grep -q "^ph-move saved synced" && printf "%s" "$out" | grep -q "^ph-svc synced" && printf "%s" "$out" | grep -q "^ph-other not"' show
t "moving between providers (one address setting): the one left is cleaned first, each time" 'printf "%s" "$out" | grep -q "^ph-to-agh left" && printf "%s" "$out" | grep -q "^agh-to-td saved left synced" && printf "%s" "$out" | grep -q "^td-to-unbound left" && [ "$(grep -oE "unisense privacy leave .?[a-z]+" "$S/configd.log" | sed "s/.* .\?//" | tr "\n" " ")" = "pihole adguard adguard technitium " ]' show
t "1.43: a new address for the same provider: the old server is cleaned first, then the new one synced; other login changes leave nothing" 'printf "%s" "$out" | grep -q "^agh-new-address left synced" && printf "%s" "$out" | grep -q "^agh-same-address not"' show
t "1.43: the leave runs outside the config lock, while the old settings are still saved" '[ "$(grep -c "^leave-seen lock=free" "$S/configd.log")" = 4 ] && ! grep -q "^leave-seen lock=held" "$S/configd.log" && grep "^leave-seen" "$S/configd.log" | sed "s/.*saved=//" | tr "\n" " " | grep -q "^pihole adguard adguard technitium "' show
t "1.43: settings that would be refused: nothing is left (the leave waits for valid settings)" 'printf "%s" "$out" | grep -q "^td-invalid failed not"' show
t "1.43: Technitium: saved, synced, its address is the DNS server; an allow for one device is accepted and synced" 'printf "%s" "$out" | grep -q "^td-dev-allow saved synced" && printf "%s" "$out" | grep -q "^td-dns 192.168.1.20"' show

cat > "$S/papi3.php" <<'PHP'
<?php
ini_set('display_errors', 'stderr');
require_once('script/load_phalcon.php');
$c = new \OPNsense\Unisense\Api\PrivacyController();
$change = new ReflectionMethod($c, 'change');

/* 1.44: the save fails after the old server was cleaned: its entries are put back */
$change->invoke($c, function ($s) { $s['provider'] = 'pihole'; $s['agh_url'] = 'http://192.168.1.10'; return $s; }, 't');
$calls = 0;
$r = $change->invoke($c, function ($s) use (&$calls) {
    if (++$calls > 1) { throw new \Exception('disk full'); }
    $s['provider'] = 'unbound';
    return $s;
}, 't');
echo 'save-failed ', $r['result'], ' still ', (string)(new \OPNsense\Unisense\Privacy())->provider, "\n";
$change->invoke($c, function ($s) { $s['provider'] = 'unbound'; return $s; }, 't');
/* the block page's address: not on one of your own networks */
$ifs = \OPNsense\Core\Config::getInstance()->object()->interfaces;
$lan = null;
foreach ($ifs->children() as $k => $if) { if (ip2long((string)$if->ipaddr) !== false && (string)$k !== 'lo0') { $lan = (string)$if->ipaddr; break; } }
$near = long2ip(ip2long($lan) ^ 1);
$r = $change->invoke($c, function ($s) use ($near) { $s['bp_address'] = $near; return $s; }, 't');
echo 'bp-own ', $r['result'], ' ', isset($r['validations']['privacy.bp_address']) ? 'said' : 'not', "\n";
$r = $change->invoke($c, function ($s) { $s['bp_address'] = '198.18.0.81'; return $s; }, 't');
echo 'bp-free ', $r['result'], "\n";
$change->invoke($c, function ($s) { $s['bp_address'] = '198.18.0.80'; return $s; }, 't');
PHP
: > "$S/configd.log"
out="$("$PHP" "$S/papi3.php" 2>>"$S/priv.err")" || true
got="$(grep -oE "unisense privacy (leave|sync)" "$S/configd.log" | sed "s/.* //" | tr "\n" " ")"
t "1.44: a save that fails after the old server was cleaned: still that server, its entries put back" 'printf "%s" "$out" | grep -q "^save-failed failed still pihole" && [ "$got" = "sync leave sync leave " ]' show
t "1.44: the block page address may not be on one of your own networks" 'printf "%s" "$out" | grep -q "^bp-own failed said" && printf "%s" "$out" | grep -q "^bp-free saved"' show

echo "Privacy query log: why and the live view (real controller)"
cat > "$S/qlog.php" <<'PHP'
<?php
require_once('script/load_phalcon.php');
$c = new \OPNsense\Unisense\Api\PrivacyController();
$c->response = new \OPNsense\Mvc\Response();
$ask = function ($get) use ($c) {
    $_SERVER['REQUEST_METHOD'] = 'GET';
    $_GET = $get;
    $_REQUEST = $get;
    $c->request = new \OPNsense\Mvc\Request();
    return json_encode($c->explainAction());
};
echo 'bad-domain ', $ask(['domain' => 'x; rm -rf /', 'client' => '10.0.0.1']), "\n";
echo 'bad-client ', $ask(['domain' => 'www.tiktok.com', 'client' => '10.0.0.1; ls']), "\n";
echo 'good ', $ask(['domain' => 'WWW.TikTok.com', 'client' => '192.168.1.42']), "\n";
echo 'log ', json_encode($c->logAction('5000', '1797600000')), "\n";
PHP
: > "$S/configd.log"
out="$("$PHP" "$S/qlog.php" 2>&1)" || true
t "Why?: anything but a domain or an address is refused before configd" 'printf "%s\n" "$out" | grep -q "^bad-domain .*not a domain" && printf "%s\n" "$out" | grep -q "^bad-client .*not an address" && ! grep -q "rm -rf\|; ls" "$S/configd.log"' show
t "Why?: the domain (lower case) and the device go to configd" 'grep -qE "^unisense privacy explain .?www\.tiktok\.com.? .?192\.168\.1\.42" "$S/configd.log"' show
t "live: the newest lookups since a time, at most 1000" 'grep -qE "^unisense privacy log .?1000.? .?1797600000" "$S/configd.log"' show
t "no PHP warnings from the query log" '! printf "%s" "$out" | grep -qiE "warning|notice|deprecated|fatal"' show

echo "Dev logs API (real controller, through configd)"
cat > "$S/dl.php" <<'PHP'
<?php
require_once('script/load_phalcon.php');
$c = new \OPNsense\Unisense\Api\DevlogController();
$req = function ($method, $post = []) use ($c) {
    $_SERVER['REQUEST_METHOD'] = $method;
    $_POST = $post;
    $c->request = new \OPNsense\Mvc\Request();
    $c->response = new \OPNsense\Mvc\Response();
};
$req('GET');
echo 'state-off ', json_encode($c->stateAction()), "\n";
echo 'start-get ', json_encode($c->startAction()), "\n";
$req('POST', ['hours' => '3']);
echo 'start-bad ', json_encode($c->startAction()), "\n";
$req('POST', ['hours' => '1']);
$r = $c->startAction();
echo 'start ', json_encode(['on' => $r['on'] ?? null, 'hours' => $r['hours'] ?? null]), "\n";
$req('GET');
echo 'state-on ', json_encode($c->stateAction()), "\n";
// 60 events, some long and in several scripts: they must cross configd in 4 KB pieces
$ev = [];
for ($i = 0; $i < 60; $i++) {
    $ev[] = ['type' => 'error', 'msg' => "testing dev logs $i: x is undefined in the Shield card", 'trace' => str_repeat("at f (shield.js:1:2)\n", 8),
             'where' => 'a.js:1:2', 't' => 1797600000000, 'page' => '/ui/unisense/shield?q=1'];
}
// one huge event (long text in several scripts): shortened to fit one configd message, not dropped
$ev[] = ['type' => 'error', 'msg' => 'testing dev logs huge ' . str_repeat('ü€"', 600), 'trace' => str_repeat("at f (\"x\")\n", 400)];
$ev[] = ['type' => 'api', 'url' => '/api/unisense/shield/status?token=abc', 'status' => 500, 'ms' => 2500, 'method' => 'GET'];
$ev[] = ['type' => 'nonsense', 'msg' => 'dropped'];
$req('POST', ['events' => json_encode($ev)]);
echo 'client ', json_encode($c->clientAction()), "\n";
$req('GET');
$st = $c->statusAction();
$msgs = implode(' | ', array_column($st['errors'] ?? [], 'msg'));
echo 'problems ', count(array_filter($st['errors'] ?? [], function ($e) { return $e['src'] === 'browser'; })), ' ',
    strpos($msgs, 'testing dev logs') !== false ? 'has-errors' : 'no-errors', ' ',
    strpos($msgs, 'GET /api/unisense/shield/status → 500') !== false ? 'has-api' : 'no-api', ' ',
    strpos($msgs, 'token=abc') !== false ? 'leaks-query' : 'no-query', "\n";
// the page's export: started in the background, followed through status until it is done
$export = function ($anon) use ($c, $req) {
    $req('POST', ['anon' => $anon]);
    $r = $c->exportAction();
    if (empty($r['started'])) {
        return ['ok' => false, 'name' => null, 'started' => $r];
    }
    for ($i = 0; $i < 240; $i++) {
        usleep(250000);
        $req('GET');
        $job = $c->statusAction()['job'] ?? [];
        if (empty($job['running'])) {
            return ['ok' => $job['ok'] ?? false, 'name' => $job['name'] ?? null];
        }
    }
    return ['ok' => false, 'name' => null];
};
$ex = $export('1');
echo 'export ', json_encode(['ok' => $ex['ok'] ?? null, 'name' => $ex['name'] ?? null]), "\n";
$req('GET');
echo 'size-get ', json_encode($c->sizeAction()), "\n";
$req('POST', ['mb' => '7']);
echo 'size-bad ', json_encode($c->sizeAction()), "\n";
$req('POST', ['mb' => '0']);
$r = $c->sizeAction();
echo 'size-none ', json_encode(['mb' => $r['size_mb'] ?? null, 'cap' => $r['cap'] ?? null, 'keep' => ($r['keep_free'] ?? 0) >= 1073741824]), "\n";
$req('POST', ['mb' => '500']);
$r = $c->sizeAction();
echo 'size-500 ', json_encode(['mb' => $r['size_mb'] ?? null]), "\n";
// a big export (a few MB that do not compress): through configd and out of the real Response::send()
$fill = fopen($argv[1] . '/devlog/devlog.jsonl', 'a');
for ($i = 0; $i < 40000; $i++) {
    fwrite($fill, json_encode(['t' => time() - 3600 + $i / 100, 'src' => 'shield', 'cmd' => 'update', 'pid' => 1, 'kind' => 'say',
        'text' => bin2hex(random_bytes(60))]) . "\n");
}
fclose($fill);
$ex = $export('0');
echo 'export ', json_encode(['ok' => $ex['ok'] ?? null, 'name' => $ex['name'] ?? null]), "\n";
file_put_contents($argv[1] . '/big-export-name', $ex['name'] ?? 'x');
$req('GET');
echo 'download-bad ', json_encode($c->downloadAction('../../../etc/passwd')), "\n";
$req('GET');
echo 'download-missing ', json_encode($c->downloadAction('unisense-devlog-20261219-081530.tar.gz')), "\n";
$req('POST');
$r = $c->stopAction();
echo 'stop ', json_encode(['on' => $r['on'] ?? null]), "\n";
$req('POST', ['events' => json_encode([['type' => 'error', 'msg' => 'after stop']])]);
echo 'client-off ', json_encode($c->clientAction()), "\n";
PHP
: > "$S/configd.log"
out="$("$PHP" "$S/dl.php" "$S/dldb" 2>&1)" || true
# the download as a request would send it: its own process, core's real Response::send(), bytes to a file
cat > "$S/dl2.php" <<'PHP'
<?php
require_once('script/load_phalcon.php');
$c = new \OPNsense\Unisense\Api\DevlogController();
$_SERVER['REQUEST_METHOD'] = 'GET';
$c->request = new \OPNsense\Mvc\Request();
$c->response = new \OPNsense\Mvc\Response();
$c->downloadAction($argv[1]);
$c->response->send();
PHP
big="$(cat "$S/dldb/big-export-name" 2>/dev/null || echo x)"
"$PHP" "$S/dl2.php" "$big" > /tmp/unisense-dl-test.tar.gz 2> "$S/dl2.err" || true
if [ -s /tmp/unisense-dl-test.tar.gz ] && cmp -s /tmp/unisense-dl-test.tar.gz "$S/dldb/devlog/exports/$big"; then
	out="$out
download $(wc -c < /tmp/unisense-dl-test.tar.gz | tr -d ' ') gzip same-bytes"
fi
out="$out
$(cat "$S/dl2.err")"
printf "%s\n" "$out" > "$S/dl.out"
t "state: off before anything is started" 'grep -q "^state-off {\"ok\":true,\"on\":false" "$S/dl.out"' show
t "start: POST only, and only 1, 6 or 24 hours" 'grep -q "^start-get .*POST only" "$S/dl.out" && grep -q "^start-bad .*1, 6 or 24" "$S/dl.out" && grep -q "^start {\"on\":true,\"hours\":1}" "$S/dl.out"' show
t "state: on, with the time left (asked through configd)" 'grep -qE "^state-on .*\"on\":true.*\"left\":(3[5-9][0-9][0-9]|3600)" "$S/dl.out" && grep -q "^unisense devlog state" "$S/configd.log"' show
t "browser events: 62 of 63 kept (one unknown kind), sent in pieces that each fit configd's 4 KB" 'grep -q "^client {\"ok\":true,\"on\":true,\"kept\":62}" "$S/dl.out" && [ "$(grep -c "^unisense devlog client" "$S/configd.log")" -ge 4 ] && [ "$(grep "^unisense devlog client" "$S/configd.log" | awk "length > 4000" | wc -l)" -eq 0 ]' show
t "browser events: query strings gone, the browser's errors among the latest problems" 'grep -qE "^problems [1-8] has-errors has-api no-query" "$S/dl.out" && ! grep -rq --include="*.jsonl*" "token=abc\|q=1" "$S/dldb"' show
t "export built in the background and downloaded through configd as one archive" 'grep -qE "^export {\"ok\":true,\"name\":\"unisense-devlog-[0-9]{8}-[0-9]{6}\.tar\.gz\"}" "$S/dl.out" && grep -qE "^download [0-9]{7,} gzip same-bytes" "$S/dl.out" && tar tzf /tmp/unisense-dl-test.tar.gz | grep -q "unisense-devlog/summary.txt" && tar xzOf /tmp/unisense-dl-test.tar.gz unisense-devlog/devlog.jsonl | grep -q "testing dev logs 59" && tar xzOf /tmp/unisense-dl-test.tar.gz unisense-devlog/devlog.jsonl | grep -q "testing dev logs huge"' show
t "export: the settings in it keep no keys or passwords (the real config's vtkey and agh_pass)" 'tar xzOf /tmp/unisense-dl-test.tar.gz unisense-devlog/snapshot.json | grep -q "\"vtkey\": \"\*\*\*\"" && ! tar xzOf /tmp/unisense-dl-test.tar.gz unisense-devlog/snapshot.json | grep -qE "abc123|pw1\b"' show
t "space: POST only; 20, 100, 500, 2000 MB or no limit; the free-space guard stays" 'grep -q "^size-get .*POST only" "$S/dl.out" && grep -q "^size-bad .*must be" "$S/dl.out" && grep -q "^size-none {\"mb\":0,\"cap\":0,\"keep\":true}" "$S/dl.out" && grep -q "^size-500 {\"mb\":500}" "$S/dl.out"' show
t "download: the archive crosses configd in several pieces" '[ "$(grep -c "^unisense devlog fetch" "$S/configd.log")" -ge 3 ]' show
t "download: a path or a missing export is refused" 'grep -q "^download-bad .*no such export" "$S/dl.out" && grep -q "^download-missing .*no such export" "$S/dl.out" && ! grep -q "etc/passwd" "$S/configd.log"' show
t "stop: off, and the browser's events are no longer kept" 'grep -q "^stop {\"on\":false}" "$S/dl.out" && grep -q "^client-off {\"ok\":true,\"on\":false,\"kept\":0}" "$S/dl.out"' show
t "the controller never opens the recorder's folder itself (the GUI may run as non-root)" '! grep -qP "file_get_contents|file_put_contents|fopen\((?!.php://temp)|is_file|filesize|/var/db" misc/theme-unisense/src/opnsense/mvc/app/controllers/OPNsense/Unisense/Api/DevlogController.php' show
t "no PHP warnings from the dev logs controller" '! grep -qiE "warning|notice|deprecated|fatal" "$S/dl.out"' show
rm -f /tmp/unisense-dl-test.tar.gz

echo "access points (real model and controller, accesspoints.py for real, a stand-in access point)"
python3 - "$S/ap.port" <<'PY' &
import http.server, json, sys
K = 'a' * 48
names = []
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        sid, obj, method, args = json.loads(self.rfile.read(int(self.headers['Content-Length'])))['params']
        if method == 'login':
            r = [0, {'ubus_rpc_session': '1' * 32}] if args.get('password') == K else [6]
        elif method == 'names':
            r = [0, {'ok': True, 'kept': len(args['names'])}]
        else:
            r = [0, {'v': 1, 'uniwrt': None, 'host': 'Attic', 'model': 'AP', 'ap': True, 'macs': [], 'stations': [['aa:bb:cc:00:00:01', 'w0', -50, 1000, 1000, 1, 1]],
                     'radios': [{'dev': 'w0', 'ssid': 'Home', 'band': '5', 'channel': 36, 'busy': 1, 'up': True, 'clients': 1}], 'names_sig': ''}]
        body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'result': r}).encode()
        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
s = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
open(sys.argv[1], 'w').write(str(s.server_port))
s.serve_forever()
PY
AP_PID=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "$S/ap.port" ] && break; sleep 0.3; done
cat > "$S/ap.php" <<'PHP'
<?php
ini_set('display_errors', 'stderr');
require_once('script/load_phalcon.php');
$url = 'http://127.0.0.1:' . trim(file_get_contents($argv[1])) . '/ubus';
$c = new \OPNsense\Unisense\Api\AccesspointsController();
$req = function ($method, $post = []) use ($c) {
    $_SERVER['REQUEST_METHOD'] = $method;
    $_POST = $post;
    $c->request = new \OPNsense\Mvc\Request();
    $c->response = new \OPNsense\Mvc\Response();
};
$code = function ($o) { return 'USAP1.' . base64_encode(json_encode($o)); };
$good = ['v' => 1, 'u' => $url, 'k' => str_repeat('a', 48), 'f' => '', 'n' => 'Attic <AP>'];
$add = function ($v) use ($c, $req) { $req('POST', ['code' => $v]); return $c->addAction(); };
$n = function () { return count(iterator_to_array((new \OPNsense\Unisense\AccessPoints())->aps->ap->iterateItems())); };
$say = function ($k, $v) { echo $k, ' ', json_encode($v), "\n"; };
$req('GET', ['code' => $code($good)]);
$say('get', $c->addAction());
$say('bad', array_map(function ($v) use ($add) { return ($r = $add($v))['reason'] ?? $r['error'] ?? '?'; }, [
    '', 'hello', 'USAP1.', 'USAP1.!!!', 'USAP1.' . base64_encode('[1]'), $code(['u' => 'x']), $code(['u' => ['a']] + $good), $code(['u' => 'https://192.168.1.2/ubus'] + $good)]));
$say('invalid', array_map(function ($v) use ($add, $code, $good) { return $add($code($v + $good))['result']; }, [
    ['k' => 'short'], ['u' => 'ftp://x/ubus'], ['u' => 'http://a@evil/ubus'], ['u' => 'http://x/ubus?a=1'], ['u' => "http://x/ubus\n"], ['f' => 'zz']]));
$say('none', $n());
$say('refused', array_intersect_key($add($code(['k' => str_repeat('b', 48)] + $good)), ['result' => 1, 'reason' => 1, 'error' => 1]));
$say('none', $n());
$r = $add(chunk_split($code($good), 40, "\r\n  "));
$say('added', [$r['result'], $r['again'] ?? null, $r['status']['aps'][0]['name'] ?? null, array_keys($r['status']['wifi'] ?? [])]);
$say('leak', strpos(json_encode($r), str_repeat('a', 48)) !== false);
$id = $r['uuid'];
$r = $add($code($good));
$say('again', [$r['result'], $r['again'] ?? null, $n()]);
$r = $add($code(['k' => str_repeat('c', 48)] + $good));
$say('kept', [$r['result'], $n()]);
$req('GET');
$st = $c->statusAction();
$say('status', [$st['ok'], count($st['aps']), $st['aps'][0]['ok'] ?? null, strpos(json_encode($st), str_repeat('a', 48)) !== false]);
$req('POST', ['name' => 'Roof']);
$say('rename', [$c->renameAction($id)['result'], $c->renameAction('nope')['result']]);
$req('POST', ['name' => '<b>']);
$say('rename-bad', $c->renameAction($id)['result']);
$req('GET');
$say('del-get', $c->delAction($id)['result']);
$req('POST');
$say('del-unknown', $c->delAction('nope; id')['result']);
$say('del', [$c->delAction($id)['result'], $n()]);
$r = $add($code($good));
$say('stay', $r['result']);
PHP
: > "$S/configd.log"
(cd /usr/local/opnsense/mvc && "$PHP" "$S/ap.php" "$S/ap.port") > "$S/ap.out" 2>&1 || true
out="$(cat "$S/ap.out")"
ap() { grep -qxF "$1" "$S/ap.out"; }
t "access points: POST only" 'grep -q "^get .*POST required" "$S/ap.out"' show
t "damaged or foreign codes are refused before anything is saved" 'ap "bad [\"code\",\"code\",\"code\",\"code\",\"code\",\"code\",\"code\",\"code\"]" && ap "none 0"' show
t "a code with a wrong key, address or certificate format too" 'ap "invalid [\"failed\",\"failed\",\"failed\",\"failed\",\"failed\",\"failed\"]"' show
t "a key the access point refuses: explained, and nothing stays" 'grep -q "^refused .*\"reason\":\"answer\".*new code" "$S/ap.out" && [ "$(grep -cx "none 0" "$S/ap.out")" = 2 ]' show
t "a good code connects (line breaks in it do no harm), with its devices" 'ap "added [\"saved\",false,\"Attic AP\",[\"aa:bb:cc:00:00:01\"]]"' show
t "the key never goes to the browser" 'ap "leak false"' show
t "the same access point again: its new key, not a second one" 'ap "again [\"saved\",true,1]"' show
t "a new key that does not work: the old connection stays" 'ap "kept [\"failed\",1]" && ap "status [true,1,true,false]"' show
t "rename (checked like any name)" 'ap "rename [\"saved\",\"failed\"]" && ap "rename-bad \"failed\""' show
t "disconnect: POST only, a known one only" 'ap "del-get \"failed\"" && ap "del-unknown \"failed\"" && ap "del [\"saved\",0]" && ! grep -q "accesspoints leave.*nope" "$S/configd.log"' show
t "no key on configd's command line, where the log would keep it" '! grep -q "aaaaaaaaaaaaaaaa" "$S/configd.log" && grep -q "^unisense accesspoints test" "$S/configd.log"' show
t "no PHP warnings" '! grep -qiE "warning|notice|deprecated|fatal" "$S/ap.out"' show
kill "$AP_PID" 2>/dev/null || true

echo "Activity (real controller, activity.py for real)"
cat > "$S/activity.php" <<'EOF'
<?php
require_once('script/load_phalcon.php');
$c = new \OPNsense\Unisense\Api\ActivityController();
foreach (['7', '30', '99', '0', '7; id', '-1', 'x'] as $d) {
    $r = $c->listAction($d);
    echo $d, ' ', json_encode([$r['ok'] ?? null, $r['days'] ?? null, array_column($r['lanes'] ?? [], 'kind')]), "\n";
}
EOF
out="$(cd /usr/local/opnsense/mvc && "$PHP" "$S/activity.php" 2>&1)" || true
t "7 and 30 days, never more, and nothing but a number reaches the firewall" '[ "$(printf "%s\n" "$out" | grep -c "\[true,\(7\|30\|1\),\[\"internet\",\"firewall\"")" = 7 ] && ! grep -q "unisense activity.*id" "$S/configd.log" && grep -qE "^unisense activity list .?30" "$S/configd.log"' show
t "seeing it needs its own privilege, which opens nothing else" 'python3 -c "
import sys, xml.etree.ElementTree as E
r = E.parse(sys.argv[1]).getroot()
who = {p.tag for p in r for x in p.iter(\"pattern\") if \"activity\" in x.text}
sys.exit(who != {\"page-unisense-activity\"} or len(r.find(\"page-unisense-activity/patterns\")) != 2)" misc/theme-unisense/src/opnsense/mvc/app/models/OPNsense/Unisense/ACL/ACL.xml'

echo "Wi-Fi page (real controller and models, wifi.py for real, a fake access point)"
python3 - "$S/wf" <<'PY' &
import base64, json, os, sys, time
sys.path.insert(0, 'tests')
from fakeap import FakeAP, net, radio
a = FakeAP('Loft', [radio('radio0', '2.4', 6)], [net('default_radio0', 'radio0', 'Home')], [['aa:bb:cc:00:00:01', 'Home', '2.4', -50, 1, 1]])
open(sys.argv[1] + '.code', 'w').write('USAP1.' + base64.b64encode(json.dumps({'v': 1, 'u': a.url, 'k': a.key, 'f': a.fp, 'n': 'Loft'}).encode()).decode())
while True:
    json.dump({'nets': a.nets, 'calls': [c[0] for c in a.calls]}, open(sys.argv[1] + '.new', 'w'))
    os.replace(sys.argv[1] + '.new', sys.argv[1] + '.json')
    time.sleep(0.1)
PY
WF_PID=$!
for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do [ -s "$S/wf.json" ] && break; sleep 0.3; done
cat > "$S/wf.php" <<'PHP'
<?php
ini_set('display_errors', 'stderr');
require_once('script/load_phalcon.php');
$ap = new \OPNsense\Unisense\Api\AccesspointsController();
$c = new \OPNsense\Unisense\Api\WifiController();
$req = function ($method, $post = []) use ($c, $ap) {
    $_SERVER['REQUEST_METHOD'] = $method;
    $_POST = $post;
    foreach ([$c, $ap] as $x) {
        $x->request = new \OPNsense\Mvc\Request();
        $x->response = new \OPNsense\Mvc\Response();
    }
};
$say = function ($k, $v) { echo $k, ' ', json_encode($v), "\n"; };
foreach (iterator_to_array((new \OPNsense\Unisense\AccessPoints())->aps->ap->iterateItems()) as $id => $x) {
    $req('POST');
    $ap->delAction($id);
}
$req('POST', ['code' => file_get_contents($argv[1] . '.code')]);
$id = $ap->addAction()['uuid'];
$req('GET');
$say('post-only', array_map(function ($a) use ($c) { return $c->$a()['error'] ?? 'no'; }, ['applyAction', 'keyAction', 'kickAction', 'scanAction', 'rebootAction', 'optionsAction', 'timesAction', 'whyAction', 'toolAction', 'careAction']));
$s = $c->statusAction();
$say('status', [$s['ok'], $s['aps'][0]['name'], $s['aps'][0]['manage'], array_keys($s['wifi']), $s['options']['wifi_block']]);
$g = $c->settingsAction();
$say('settings', [$g['ok'], $g['aps'][$id]['nets'][0]['ssid'], strpos(json_encode($g), 'correct horse') === false]);
$req('POST', ['mac' => 'aa:bb:cc:00:00:01']);
$say('kick', $c->kickAction());
$req('POST', ['aps' => [$id => ['rev' => $g['aps'][$id]['rev'], 'ops' => [['op' => 'net', 'id' => 'default_radio0', 'ssid' => 'Loft "2"', 'key' => 'only-in-the-file-77', 'hidden' => true]]]]]);
$r = $c->applyAction();
$say('apply', $r['ok']);
$req('GET');
for ($i = 0; $i < 40; $i++) {
    $j = $c->checkAction()['job'];
    if ($j['done']) {
        break;
    }
    sleep(1);
}
$say('job', $j['aps'][$id]['state'] ?? $j);
$say('left', count(glob('/tmp/unisense-wifi-*')));
$req('POST', ['aps' => 'x']);
$say('nonsense', $c->applyAction()['ok']);
$req('POST', ['aps' => []]);
$say('empty', $c->applyAction()['ok']);
$req('POST', ['ap' => $id, 'net' => 'default_radio0']);
$say('key', $c->keyAction());
$req('POST', ['ap' => $id . ' x; id', 'net' => ['a']]);
$say('key-bad', $c->keyAction()['ok']);
$req('POST', ['ap' => $id, 'radio' => 'radio0']);
$say('scan', $c->scanAction()['ok']);
$req('POST', ['wifi_block' => '1', 'ev_wifi' => '0']);
$say('options', $c->optionsAction());
$req('POST', ['roam' => true]);
$say('roam', [$c->optionsAction()['ok'], (string)(new \OPNsense\Unisense\AccessPoints())->roam, (string)(new \OPNsense\Unisense\AccessPoints())->wifi_block]);
$m = new \OPNsense\Unisense\AccessPoints();
$say('saved', [(string)$m->wifi_block, (string)$m->history, (string)(new \OPNsense\Unisense\Profiles())->ev_wifi, count(iterator_to_array($m->aps->ap->iterateItems()))]);
$req('GET');
$say('reads', [$c->historyAction('aa:bb:cc:00:00:01', '24')['ok'], $c->historyAction("x' OR 1", '9;id')['ok'], $c->loadAction('24')['ok'], $c->logAction()['ok']]);
$times = function ($post) use ($req, $c) {
    $req('POST', $post);
    return $c->timesAction();
};
$rows = function () {
    $out = [];
    foreach ((new \OPNsense\Unisense\AccessPoints())->times->time->iterateItems() as $x) {
        $out[] = [(string)$x->ssid, (string)$x->days, (string)$x->on, (string)$x->off, (string)$x->until === '' ? 0 : (abs((int)(string)$x->until - time() - 28800) < 60 ? '8h' : (string)$x->until)];
    }
    sort($out);
    return $out;
};
$say('times-set', [$times(['ssid' => 'Loft "2"', 'days' => '12345', 'on' => '07:00', 'off' => '23:00'])['ok'], $times(['ssid' => 'Gäste & <Co>', 'hours' => 8])['ok'], $rows()]);
$say('times-bad', array_map(function ($x) use ($times) { return $times($x)['error'] ?? 'no'; }, [['ssid' => ''], ['ssid' => str_repeat('x', 40), 'hours' => 1], ['ssid' => 'a', 'on' => '07:00', 'off' => '23:00'],
    ['ssid' => 'a', 'days' => '1', 'on' => '25:00', 'off' => '23:00'], ['ssid' => 'a', 'days' => '1', 'on' => '07:00'], ['ssid' => 'a', 'days' => '9', 'on' => '07:00', 'off' => '08:00'], ['ssid' => 'a', 'hours' => 99999999]]));
$say('times-rename', [$times(['ssid' => 'New', 'from' => 'Loft "2"'])['ok'], count($rows()), $times(['ssid' => 'Loft "2"'])['ok'], $times(['ssid' => 'x', 'from' => 'nobody'])['ok'], $rows()]);
$req('GET');
$say('times-page', array_map(function ($x) { return [$x['ssid'], $x['on']]; }, $c->statusAction()['times']));
$say('times-kept', count(iterator_to_array((new \OPNsense\Unisense\AccessPoints())->aps->ap->iterateItems())));
$times(['ssid' => 'New']);
$times(['ssid' => 'Gäste & <Co>']);
$say('times-clear', $rows());
$ticks = function () use ($argv) { return substr_count(file_get_contents(dirname($argv[1]) . '/configd.log'), 'unisense profiles tick'); };
$n = $ticks();
$times(['ssid' => 'Soon', 'hours' => 1, 'wait' => true]);
$waited = $ticks() - $n;
$times(['ssid' => 'Soon']);
$say('times-tick', [$waited, $ticks() - $n]);
$care = function ($post) use ($req, $c, $id) {
    $req('POST', $post + ['ap' => $id]);
    $r = $c->careAction();
    $req('GET');
    return [$r['ok'] ? 'ok' : $r['error'], $c->statusAction()['care'] ?? null];
};
$say('care', [$care(['dark_from' => '22:00', 'dark_to' => '07:00', 'restart_day' => '7', 'restart_at' => '05:00'])[1][$id] ?? null, $care(['restart_day' => '1', 'restart_at' => '04:30'])[1][$id] ?? null,
    array_map(function ($x) use ($care) { return $care($x)[0]; }, [['dark_from' => '22:00'], ['dark_from' => '22:00', 'dark_to' => '22:00'], ['dark_from' => '22:00', 'dark_to' => '25:00'], ['restart_day' => '8', 'restart_at' => '05:00'], ['ap' => 'x']]), $care([])]);
$req('POST', ['mac' => 'aa:bb:cc:00:00:77']);
$say('why', $c->whyAction());
$apid = array_key_first(iterator_to_array((new \OPNsense\Unisense\AccessPoints())->aps->ap->iterateItems()));
$tool = function ($post) use ($req, $c) { $req('POST', $post); return $c->toolAction(); };
$log = $tool(['ap' => $apid, 'do' => 'log']);
$say('tool', [$tool(['ap' => $apid, 'do' => 'find']), count($log['lines'] ?? []), strpos($tool(['ap' => $apid, 'do' => 'rm -rf'])['error'] ?? '', 'usage') === 0]);
$req('GET');
$p = new \OPNsense\Unisense\Api\ProfilesController();
$p->request = new \OPNsense\Mvc\Request();
$say('profiles', $p->getAction()['wifi']);
PHP
: > "$S/configd.log"
(cd /usr/local/opnsense/mvc && "$PHP" "$S/wf.php" "$S/wf") > "$S/wf.out" 2>&1 || true
out="$(cat "$S/wf.out")"
wf() { grep -qxF "$1" "$S/wf.out"; }
t "changes and passwords: POST only" 'wf "post-only [\"POST required\",\"POST required\",\"POST required\",\"POST required\",\"POST required\",\"POST required\",\"POST required\",\"POST required\",\"POST required\",\"POST required\"]"' show
t "the page's data" 'wf "status [true,\"Loft\",true,[\"aa:bb:cc:00:00:01\"],false]" && wf "settings [true,\"Home\",true]"' show
t "a change goes through the controller to the access point, and is confirmed" 'wf "apply true" && wf "job \"kept\"" && grep -q "Loft .*2" "$S/wf.json" && grep -q "only-in-the-file-77" "$S/wf.json"' show
t "its password is not on configd's command line, and the file is gone" '! grep -q "only-in-the-file" "$S/configd.log" && grep -qE "^unisense wifi apply ./tmp/unisense-wifi-" "$S/configd.log" && wf "left 0"' show
t "nonsense is refused before anything runs" 'wf "nonsense false" && wf "empty false" && wf "key-bad false"' show
t "a password on request, reconnect, scan" 'wf "key {\"ok\":true,\"key\":\"only-in-the-file-77\"}" && wf "kick {\"ok\":true}" && wf "scan true"' show
t "the page's switches are saved, the access points stay" 'wf "options {\"ok\":true}" && wf "saved [\"1\",\"1\",\"0\",1]"' show
t "history, channel load and log" 'wf "reads [true,false,true,true]" && wf "profiles true"' show
t "when a network is on: days and hours, or for some hours" 'wf "times-set [true,true,[[\"G\u00e4ste & <Co>\",\"\",\"\",\"\",\"8h\"],[\"Loft \\\"2\\\"\",\"12345\",\"07:00\",\"23:00\",0]]]"' show
t "…nonsense is explained" 'wf "times-bad [\"nothing to change\",\"A network name has 1 to 32 characters.\",\"Choose at least one day.\",\"Use a time like 07:00.\",\"Choose both times.\",\"Choose at least one day.\",\"nothing to change\"]"' show
t "…they move with a network's name" 'wf "times-rename [true,3,true,true,[[\"G\u00e4ste & <Co>\",\"\",\"\",\"\",\"8h\"],[\"New\",\"12345\",\"07:00\",\"23:00\",0]]]"' show
t "…and reach the page; the access points stay" 'grep -q "^times-page .*\[\"New\",\"07:00\"\]" "$S/wf.out" && wf "times-kept 1" && wf "times-clear []"' show
t "roaming help is a switch of its own" 'wf "roam [true,\"1\",\"1\"]"' show
t "lights at night and the weekly restart: saved, changed, refused, cleared" 'wf "care [{\"dark\":[\"22:00\",\"07:00\"],\"restart\":[7,\"05:00\"]},{\"dark\":null,\"restart\":[1,\"04:30\"]},[\"Choose both times.\",\"Choose two different times.\",\"Use a time like 07:00.\",\"Choose a day.\",\"unknown access point\"],[\"ok\",[]]]"' show
t "…put through at once, except where the page does it itself" 'wf "times-tick [0,1]"' show
t "small things on the access point: only the known ones" 'wf "tool [{\"ok\":true},10,true]"' show
t "why is it slow: for a device that is not here" 'wf "why {\"ok\":false,\"error\":\"gone\"}"' show
t "no PHP warnings" '! grep -qiE "warning|notice|deprecated|fatal" "$S/wf.out"' show
kill "$WF_PID" 2>/dev/null || true
t "seeing the Network Map does not include managing the Wi-Fi" 'python3 -c "
import sys, xml.etree.ElementTree as E
r = E.parse(sys.argv[1]).getroot()
who = [p.tag for p in r for x in p.iter(\"pattern\") if x.text.startswith((\"api/unisense/wifi\", \"ui/unisense/wifi\"))]
sys.exit(sorted(set(who)) != [\"page-unisense-wifi\"])" misc/theme-unisense/src/opnsense/mvc/app/models/OPNsense/Unisense/ACL/ACL.xml'

echo "speed limits (real models, core's own rule writer)"
cat > "$S/lim.php" <<'PHP'
<?php
ini_set('display_errors', 'stderr');
require_once('script/load_phalcon.php');
$c = new \OPNsense\Unisense\Api\LimitsController();
$say = function ($k, $v) { echo $k, ' ', json_encode($v), "\n"; };
$set = function ($post, $method = 'POST') use ($c) {
    $_SERVER['REQUEST_METHOD'] = $method;
    $_POST = $post;
    $c->request = new \OPNsense\Mvc\Request();
    $c->response = new \OPNsense\Mvc\Response();
    return $c->setAction();
};
$rows = function () {
    return array_map(function ($r) { return [$r['slot'], $r['kind'], $r['who'], $r['down'], $r['up']]; }, array_values((new \OPNsense\Unisense\Limits())->rows()));
};
$pipes = function () {
    $out = [];
    foreach ((new \OPNsense\TrafficShaper\TrafficShaper())->pipes->pipe->iterateItems() as $p) {
        $out[] = [(string)$p->number, (string)$p->bandwidth . (string)$p->bandwidthMetric, (string)$p->scheduler, (string)$p->description];
    }
    return $out;
};
$aliases = function () {
    $out = [];
    foreach ((new \OPNsense\Firewall\Alias())->aliases->alias->iterateItems() as $a) {
        if (preg_match('/^unisense_(limit|local)/', (string)$a->name)) {
            $out[(string)$a->name] = (string)$a->type;
        }
    }
    ksort($out);
    return $out;
};
$written = function () {
    // what OPNsense does: load the plugin file, ask it for its rules, write them
    require_once('/usr/local/opnsense/scripts/unisense/plugin.inc');
    $fw = new \OPNsense\Firewall\Plugin();
    unisense_firewall($fw);
    return $fw->outputFilterRules();
};
$own = (new \OPNsense\TrafficShaper\TrafficShaper());        // a pipe of the person's own
$node = $own->pipes->pipe->Add();
$node->setNodes(['number' => '10000', 'bandwidth' => '50', 'bandwidthMetric' => 'Mbit', 'description' => 'my own']);
$q = $own->queues->queue->Add();
$q->setNodes(['number' => '10000', 'pipe' => $node->getAttribute('uuid'), 'weight' => '100', 'description' => 'my own']);
$own->serializeToConfig(false, true);
\OPNsense\Core\Config::getInstance()->save();
$say('post-only', $set([], 'GET')['error']);
$say('bad', array_map(function ($x) use ($set) { return $set($x)['error'] ?? 'no'; }, [['kind' => 'device', 'who' => 'x', 'down' => 5, 'up' => 5], ['kind' => 'device', 'who' => "aa:bb:cc:00:00:01\n", 'down' => 5, 'up' => 5],
    ['kind' => 'device', 'who' => 'aa:bb:cc:00:00:01', 'down' => '5; id', 'up' => 5], ['kind' => 'device', 'who' => 'aa:bb:cc:00:00:01', 'down' => 5000, 'up' => 5], ['kind' => 'wifi', 'who' => str_repeat('x', 33), 'down' => 5, 'up' => 5], ['kind' => 'all', 'who' => 'x', 'down' => 5, 'up' => 5]]));
$say('none-yet', [$rows(), $aliases(), $written()]);
$say('set', [$set(['kind' => 'device', 'who' => 'AA:BB:CC:00:00:01', 'down' => 20, 'up' => 4, 'name' => "Sam's \"TV\" <b>"])['ok'] ?? null, $set(['kind' => 'wifi', 'who' => 'Gäste & Co', 'down' => 50, 'up' => 0])['ok'] ?? null]);
$say('rows', $rows());
$say('pipes', $pipes());
$say('aliases', $aliases());
echo $written();
$say('change', [$set(['kind' => 'device', 'who' => 'aa:bb:cc:00:00:01', 'down' => 30, 'up' => 4])['ok'] ?? null, $rows()[0], $pipes()[1]]);
$say('away', [$set(['kind' => 'device', 'who' => 'aa:bb:cc:00:00:01', 'down' => 0, 'up' => 0])['ok'] ?? null, $rows(), count($pipes()), $aliases()]);
$say('slot', [$set(['kind' => 'device', 'who' => 'aa:bb:cc:00:00:07', 'down' => 9, 'up' => 9])['ok'] ?? null, $rows()[0][0]]);
$queues = function () {
    $s = new \OPNsense\TrafficShaper\TrafficShaper();
    $of = [];
    foreach ($s->pipes->pipe->iterateItems() as $uuid => $p) {
        $of[$uuid] = (string)$p->number;
    }
    $out = [];
    foreach ($s->queues->queue->iterateItems() as $q) {
        $out[] = [(string)$q->number, $of[(string)$q->pipe] ?? 'none', (string)$q->description];
    }
    return $out;
};
$say('queues', $queues());
PHP
out="$("$PHP" "$S/lim.php" 2>&1 || true)"
lm() { printf '%s\n' "$out" | grep -qxF "$1"; }
t "POST only, and nonsense is explained" 'lm "post-only \"POST required\"" && printf "%s" "$out" | grep "^bad " | grep -vq "\"no\""' show
t "without a limit there is nothing: no alias, no rule" 'lm "none-yet [[],[],\"\"]"' show
t "a device and a Wi-Fi network" 'lm "rows [[1,\"device\",\"aa:bb:cc:00:00:01\",20,4],[2,\"wifi\",\"G\u00e4ste & Co\",50,0]]"' show
t "two pipes each, with a name in Firewall > Shaper; the person's own stays" 'lm "pipes [[\"10000\",\"50Mbit\",\"\",\"my own\"],[\"10001\",\"20Mbit\",\"fq_codel\",\"UniSense: Sams TV b (download)\"],[\"10002\",\"4Mbit\",\"fq_codel\",\"UniSense: Sams TV b (upload)\"],[\"10003\",\"50Mbit\",\"fq_codel\",\"UniSense: G\u00e4ste Co (download)\"],[\"10004\",\"4000Mbit\",\"fq_codel\",\"UniSense: G\u00e4ste Co (upload)\"]]"' show
t "a table each, and one for home" 'lm "aliases {\"unisense_limit_1\":\"external\",\"unisense_limit_2\":\"external\",\"unisense_local\":\"network\"}"' show
printf '%s\n' "$out" | sed -n '/^match .*speed limit 1$/s/label "[0-9a-f]*"/label "limit"/p' > "$S/match"
t "OPNsense writes exactly the rules that were tried on a real FreeBSD" 'grep "^match " tests/freebsd/limits.conf | diff - "$S/match" && [ "$(printf "%s\n" "$out" | grep -c "^match .*speed limit 2$")" = 4 ]' show
t "none of them is commented out" '! printf "%s" "$out" | grep -qE "^# *(match|debug)|^#debug"' show
t "another speed: the same pipes" 'printf "%s\n" "$out" | grep -qF "[1,\"device\",\"aa:bb:cc:00:00:01\",30,4],[\"10001\",\"30Mbit\",\"fq_codel\",\"UniSense: Sams TV b (download)\"]"' show
t "taken away: its pipes and table go, the others stay" 'printf "%s\n" "$out" | grep -qF "[[2,\"wifi\",\"G\u00e4ste & Co\",50,0]],3,{\"unisense_limit_2\":\"external\",\"unisense_local\":\"network\"}"' show
t "a queue in each pipe, and the rules name the queues: only there is FQ-CoDel at work" 'printf "%s\n" "$out" | grep "^queues " | grep -qF "[\"UniSense: aa bb cc 00 00 07 (download)\"]" || [ "$(printf "%s\n" "$out" | grep "^queues " | grep -o "UniSense: " | wc -l)" = 4 ] && ! printf "%s\n" "$out" | grep "^queues " | grep -q none && ! printf "%s" "$out" | grep -q dnpipe' show
t "its place is used again" 'printf "%s\n" "$out" | grep -q "^slot .*,1\]$"' show
t "no PHP warnings" '! printf "%s" "$out" | grep -qiE "warning|notice|deprecated|fatal"' show
mkdir -p "$S/plug" && cp misc/theme-unisense/src/opnsense/scripts/unisense/plugin.inc "$S/plug/unisense.inc"

echo "low-ping mode (real models, core's own templates)"
cat > "$S/low.php" <<'PHP'
<?php
ini_set('display_errors', 'stderr');
require_once('script/load_phalcon.php');
use OPNsense\Core\Config;
use OPNsense\TrafficShaper\TrafficShaper;
use OPNsense\Unisense\Limits;
use OPNsense\Unisense\LowPing;
$say = function ($k, $v) { echo $k, ' ', json_encode($v), "\n"; };
$c = new \OPNsense\Unisense\Api\LinetestController();
$post = function ($what, $post, $method = 'POST') use ($c) {
    $_SERVER['REQUEST_METHOD'] = $method;
    $_POST = $post;
    $c->request = new \OPNsense\Mvc\Request();
    $c->response = new \OPNsense\Mvc\Response();
    return $c->{$what . 'Action'}();
};
$have = function () {
    $s = new TrafficShaper();
    $n = [];
    foreach (['pipes' => 'pipe', 'queues' => 'queue', 'rules' => 'rule'] as $box => $item) {
        foreach ($s->$box->$item->iterateItems() as $x) {
            $k = strpos((string)$x->description, LowPing::MARK) === 0 ? 'low' : (strpos((string)$x->description, 'UniSense: ') === 0 ? 'limits' : 'own');
            $n[$k][$box] = ($n[$k][$box] ?? 0) + 1;
        }
    }
    return $n;
};
$limit = function ($down) {
    $m = new Limits();
    $m->put('device', 'aa:bb:cc:00:00:09', $down, $down);
    return $m->syncAndSave()['errors'];
};
foreach (['start', 'stop', 'set'] as $x) {
    $say('get-' . $x, $post($x, [], 'GET')['error']);
}
$say('before', $have());
$say('nonsense', [count((new LowPing())->put(true, 100, 5000, 'wan')), count((new LowPing())->put(true, 5000, 5000000, 'wan')), count((new LowPing())->put(true, 5000, 5000, 'no-such')), $have()]);
$say('on', [(new LowPing())->put(true, 48000, 17000, 'wan'), $have()]);
$say('then-limit', [$limit(7), $have()]);
$say('again', [(new LowPing())->put(true, 40000, 3000, 'wan'), $have(), LowPing::others('wan'), LowPing::others('lan')]);
$say('limit-gone', [$limit(0), $have()]);
copy('/conf/config.xml', $argv[1]);
$s = new TrafficShaper();
$own = $s->rules->rule->Add();
$own->setNodes(['interface' => 'wan', 'sequence' => '9', 'target' => array_key_first(iterator_to_array($s->pipes->pipe->iterateItems())), 'description' => 'my own rule']);
$s->serializeToConfig(false, true);
Config::getInstance()->save();
$say('others', [LowPing::others('wan'), LowPing::others('lan')]);
$say('found', [LowPing::found('wan'), LowPing::found('lan')]);
$mine = function () {
    foreach ((new TrafficShaper())->rules->rule->iterateItems() as $x) {
        if ((string)$x->description === 'my own rule') {
            return (string)$x->enabled;
        }
    }
    return 'gone';
};

$m = new LowPing();
$r = [$m->put(true, 40000, 3000, 'wan', true), $mine(), LowPing::others('wan'), (new LowPing())->waiting()];
$m = new LowPing();
$r2 = [$m->put(true, 38000, 2800, 'wan', true), $mine(), (new LowPing())->waiting()];
$m = new LowPing();
$say('replace', [$r, $r2, $m->put(false, 0, 0, ''), $mine(), (new LowPing())->waiting(), LowPing::there()]);
$m = new LowPing();
$m->put(true, 40000, 3000, 'wan');
$m = new LowPing();
$say('off', [$m->put(false, 0, 0, ''), $have(), (string)$m->on, (string)$m->down, LowPing::there()]);
$s = new TrafficShaper();
foreach (iterator_to_array($s->rules->rule->iterateItems()) as $uuid => $x) {
    $s->rules->rule->del($uuid);
}
$s->serializeToConfig(false, true);
Config::getInstance()->save();
$say('on-at-the-end', [(new LowPing())->put(true, 48000, 17000, 'wan'), $have()]);
// limits as 1.51 to 1.58 made them: without queues
$cnf = Config::getInstance()->object();
foreach ($cnf->OPNsense->unisense->limits->limits->limit as $n) {
    $n->queue_down = '';
    $n->queue_up = '';
}
$q = $cnf->OPNsense->TrafficShaper->queues;
for ($i = count($q->queue) - 1; $i >= 0; $i--) {
    if (strpos((string)$q->queue[$i]->description, 'UniSense: ') === 0) {
        unset($q->queue[$i]);
    }
}
Config::getInstance()->save();
$say('old-limits', [$have(), array_values(array_unique(array_map(function ($r) use ($cnf) { return count((new TrafficShaper())->getNodeByReference('pipes.pipe.' . $r['shaper1']) === null ? [] : [1]); }, (new Limits())->rules())))]);
PHP
out="$("$PHP" "$S/low.php" "$S/low.xml" 2>&1 || true)"
t "start, stop and set are POST only" '[ "$(printf "%s\n" "$out" | grep -c "^get-.*POST required")" = 3 ]' show
L2='"own":{"pipes":1,"queues":1},"limits":{"pipes":4,"queues":4}'
t "speeds and interfaces that make no sense change nothing" 'lm "nonsense [1,1,2,{$L2}]" || printf "%s\n" "$out" | grep -qE "^nonsense \[1,1,[1-9],\{\"own\":\{\"pipes\":1,\"queues\":1\},\"limits\":\{\"pipes\":4,\"queues\":4\}\}\]$"' show
t "on: a pipe, a queue and a rule each way" 'lm "on [[],{$L2,\"low\":{\"pipes\":2,\"queues\":2,\"rules\":2}}]"' show
t "a speed limit set after it leaves it alone" 'printf "%s\n" "$out" | grep "^then-limit \[\[\]," | grep "\"limits\":{\"pipes\":6,\"queues\":6}" | grep -q "\"low\":{\"pipes\":2,\"queues\":2,\"rules\":2}"' show
t "other speeds: made again, not twice; its own rules are not somebody else's" 'printf "%s\n" "$out" | grep "^again \[\[\]," | grep "\"limits\":{\"pipes\":6,\"queues\":6}" | grep -q "\"low\":{\"pipes\":2,\"queues\":2,\"rules\":2}},0,0\]"' show
t "... and a limit taken away too" 'printf "%s\n" "$out" | grep "^limit-gone \[\[\]," | grep "\"limits\":{\"pipes\":4,\"queues\":4}" | grep -q "\"low\":{\"pipes\":2,\"queues\":2,\"rules\":2}"' show
t "a rule of the person's own for this interface is noticed" 'lm "others [1,0]"' show
t "what each of them does is told" 'printf "%s\n" "$out" | grep "^found " | grep -q "\"name\":\"my own rule\",\"way\":\"\",\"queue\":false" && printf "%s\n" "$out" | grep "^found " | grep -q ",\[\]\]$"' show
t "set up instead: theirs waits, twice as well, and comes back with off" 'lm "replace [[[],\"0\",0,1],[[],\"0\",1],[],\"1\",0,false]"' show
t "off: all of it goes, the person's own rule stays, the speeds are remembered" 'printf "%s\n" "$out" | grep "^off \[\[\]," | grep "\"own\":{\"pipes\":1,\"queues\":1,\"rules\":1}" | grep -v "\"low\"" | grep -q "\"0\",\"40000\",false\]"' show
t "limits from before 1.59 work on, with their pipes" 'printf "%s\n" "$out" | grep "^old-limits " | grep "\"limits\":{\"pipes\":4}" | grep -q "\[1\]\]$"' show
t "no PHP warnings" '! printf "%s" "$out" | grep -qiE "warning|notice|deprecated|fatal"' show
if [ -d "$CORE/src/opnsense/service/modules" ] && python3 -c "import jinja2" 2>/dev/null; then
	# what OPNsense itself writes for dnctl and ipfw, against what tests/freebsd/lowping.sh loads
	mkdir -p "$S/tpl"
	python3 - "$CORE/src/opnsense/service" "$S/low.xml" "$S/tpl" > "$S/tpl.log" 2>&1 <<'PY' || true
import sys, xml.etree.ElementTree as ET
sys.path.insert(0, sys.argv[1])
r = ET.parse(sys.argv[2])
i = r.getroot().find('interfaces')
i = ET.SubElement(r.getroot(), 'interfaces') if i is None else i
w = i.find('wan')
w = ET.SubElement(i, 'wan') if w is None else w
for k, v in (('if', 'igc0'), ('enable', '1')):
    e = w.find(k)
    (ET.SubElement(w, k) if e is None else e).text = v
r.write(sys.argv[2])
from modules import config, template
t = template.Template(sys.argv[3])                      # its templates are found beside its modules
t.set_config(config.Config(sys.argv[2]).get())
print(t.generate('OPNsense/Shaper'), t.generate('OPNsense/IPFW'))
PY
	squeeze() { sed -e 's/#.*//;s,//.*,,' "$1" | tr -s ' \t' ' ' | sed 's/^ //;s/ $//' | grep .; }
	low="$(squeeze "$S/tpl/usr/local/etc/dnctl.conf" | grep -A1 "bw \(40000\|3000\)Kbit")"
	t "core's template: two FQ-CoDel pipes, packets marked only on the faster one" 'printf "%s\n" "$low" | grep -q "^pipe 1[0-9]* config bw 40000Kbit/s type fq_codel ecn$" && printf "%s\n" "$low" | grep -q "^pipe 1[0-9]* config bw 3000Kbit/s type fq_codel noecn$"' 'cat "$S/tpl.log"; squeeze "$S/tpl/usr/local/etc/dnctl.conf"'
	squeeze "$S/tpl/usr/local/etc/ipfw.rules" | grep "^add 6000[12] " | sed 's/queue [0-9]*/queue N/;s/igc0/@WAN@/' > "$S/ipfw.is"
	squeeze tests/freebsd/lowping-ipfw.conf | grep "^add 6000[12] " | sed 's/queue [0-9]*/queue N/' > "$S/ipfw.want"
	t "core's template: exactly the rules that were tried on a real FreeBSD" 'diff "$S/ipfw.want" "$S/ipfw.is"' 'cat "$S/tpl.log"; squeeze "$S/tpl/usr/local/etc/ipfw.rules"'
	t "... and they name queues that are there" '[ "$(for n in $(squeeze "$S/tpl/usr/local/etc/ipfw.rules" | sed -n "s/^add 6000[12] queue \([0-9]*\) .*/\1/p"); do squeeze "$S/tpl/usr/local/etc/dnctl.conf" | grep "^queue $n config pipe"; done | wc -l)" = 2 ]'
	t "core's template switches the shaper on" 'grep -q "firewall_enable=\"YES\"" "$S/tpl/etc/rc.conf.d/ipfw" && grep -q "dnctl_enable=\"YES\"" "$S/tpl/etc/rc.conf.d/dnctl"' 'cat "$S/tpl/etc/rc.conf.d/"*'
else
	echo "  --   core's templates: not in this checkout, or no jinja2"
fi
out="$("$PHP" misc/theme-unisense/src/opnsense/scripts/unisense/setup_limits.php update 2>&1)|$("$PHP" misc/theme-unisense/src/opnsense/scripts/unisense/setup_limits.php update 2>&1)"
t "an update gives them their queues, once" '[ "$out" = "changed|none" ] && [ "$(grep -c "<description>UniSense: .*load)</description>" /conf/config.xml)" = 8 ]' show

echo "uninstall (real php)"
out="$(UNISENSE_PLUGIN="$S/plug/unisense.inc" UNISENSE_PREFIX=/ UNISENSE_PHP="$PHP" sh install.sh --uninstall --yes 2>&1)" || true
t "speed limits removed: rules, tables and our pipes only" '[ ! -e "$S/plug/unisense.inc" ] && ! grep -q "<description>UniSense.*load)</description>" /conf/config.xml && ! grep -q "unisense_l" /conf/config.xml && grep -q "<description>my own</description>" /conf/config.xml'
t "uninstall finishes without warnings" '! printf "%s" "$out" | grep -q -E "^ ! |Fatal|Warning|Deprecated"' show
t "theme switched back to opnsense" '[ "$(theme)" = opnsense ]'
t "device labels kept in config" 'grep -q "Kitchen speaker" /conf/config.xml'
t "access points kept in config" 'grep -q "<accesspoints" /conf/config.xml'
t "cron jobs removed" '! grep -q "unisense geoip update" /conf/config.xml && ! grep -q "unisense trafficmap sample" /conf/config.xml && ! grep -q "unisense shield update" /conf/config.xml && ! grep -q "unisense profiles tick" /conf/config.xml'
t "profile policies removed" '! grep -q "UniSense profile:" /conf/config.xml'
t "Privacy policy and rules removed" '! grep -q "UniSense Privacy" /conf/config.xml || ! grep -q "<description>UniSense Privacy</description>" /conf/config.xml'
t "block page address, rules and unblock name removed" '! grep -q "UniSense block page" /conf/config.xml && ! grep -q "UniSense: block page" /conf/config.xml && ! grep -q "UniSense: unblock requests" /conf/config.xml'
t "Shield rules and aliases removed" '! grep -q "<name>unisense_" /conf/config.xml && ! grep -q "UniSense Shield: blocked countries (" /conf/config.xml && ! grep -q "unisense_geoblock" /conf/config.xml'
t "firewall reloaded after removing them" 'grep -q "configctl filter reload" "$S/calls"' show

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
