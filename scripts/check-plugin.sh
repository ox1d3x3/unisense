#!/bin/sh
# Static checks for the OPNsense side of the plugin: PHP syntax, XML well-formedness,
# model masks compile, and the Volt view only uses functions core provides.
set -eu
cd "$(dirname "$0")/.."
TREE=misc/theme-unisense/src/opnsense
fail=0
find "$TREE" \( -name '*.php' -o -name '*.inc' \) > /tmp/unisense-php.txt
while IFS= read -r f; do
	php -l "$f" >/dev/null || { echo "✗ php syntax: $f"; fail=1; }
done < /tmp/unisense-php.txt
find "$TREE" -name '*.xml' > /tmp/unisense-xml.txt
while IFS= read -r f; do
	python3 -c 'import sys, xml.etree.ElementTree as E; E.parse(sys.argv[1])' "$f" || { echo "✗ xml: $f"; fail=1; }
done < /tmp/unisense-xml.txt
# every <Mask> in the model must be a valid PCRE
python3 - "$TREE"/mvc/app/models/OPNsense/Unisense/*.xml <<'PY' > /tmp/unisense-masks.txt
import sys, xml.etree.ElementTree as E
for f in sys.argv[1:]:
    for m in E.parse(f).iter('Mask'):
        print(m.text)
PY
while IFS= read -r mask; do
	# shellcheck disable=SC2016
	php -r 'exit(@preg_match($argv[1], "") === false ? 1 : 0);' "$mask" || { echo "✗ invalid mask: $mask"; fail=1; }
done < /tmp/unisense-masks.txt
# Volt: only functions/filters available in OPNsense 25.7+
if grep -nE '\{\{[^}]*\b(escape_js|url\(|static_url|assets)\b' "$TREE"/mvc/app/views/OPNsense/Unisense/*.volt; then
	echo "✗ unsupported volt helper"; fail=1
fi
# helper scripts keep their shebangs (configd and the installer run them directly)
for f in settheme.php setup_cron.php setup_shield.php setup_privacy.php; do
	head -n 1 "$TREE/scripts/unisense/$f" | grep -qx '#!/usr/local/bin/php' || { echo "✗ $f shebang"; fail=1; }
done
for f in trafficmap.py shield.py privacy.py dnsclients.py lists.py dnsbl_quick.py blockpage.py ports.py internet.py update.py devlog.py hostnames.py querylog.py accesspoints.py wifi.py wifilog.py limits.py activity.py watch.py linetest.py lowping.py; do
	head -n 1 "$TREE/scripts/unisense/$f" | grep -qx '#!/usr/local/bin/python3' || { echo "✗ $f shebang"; fail=1; }
	python3 -m py_compile "$TREE/scripts/unisense/$f" || { echo "✗ $f syntax"; fail=1; }
done
rm -rf "$TREE/scripts/unisense/__pycache__"
# widget metadata: a repeated tag inside a widget becomes a list in core's
# DashboardController, and gettext() on it breaks the whole dashboard
python3 - "$TREE" <<'PY' || fail=1
import glob, os, sys
import xml.etree.ElementTree as ET
bad = 0
for f in glob.glob(os.path.join(sys.argv[1], 'www/js/widgets/Metadata/*.xml')):
    for w in ET.parse(f).getroot():
        for node in [w] + w.findall('translations'):
            tags = [c.tag for c in node]
            for t in sorted(set(x for x in tags if tags.count(x) > 1)):
                print('✗ %s: <%s> repeats <%s> (breaks the dashboard)' % (os.path.basename(f), node.tag, t)); bad = 1
sys.exit(bad)
PY
# configd actions: every command must exist in the plugin, flows must stay quiet (no log line per poll)
python3 - "$TREE" <<'PY' || fail=1
import configparser, os, sys
tree = sys.argv[1]
c = configparser.ConfigParser(delimiters=(':',), interpolation=None)
c.read(os.path.join(tree, 'service/conf/actions.d/actions_unisense.conf'))
ok = True
for sec in c.sections():
    cmd = c[sec]['command'].split()[0]
    rel = cmd.replace('/usr/local/opnsense/', '')
    if not os.path.exists(os.path.join(tree, rel)):
        print('✗ configd action %s: %s is not in the plugin' % (sec, cmd)); ok = False
if 'message' in c['trafficmap.flows']:
    print('✗ trafficmap.flows must not log a message (it runs every 3 s)'); ok = False
for sec in ('geoip.update', 'trafficmap.sample', 'shield.update', 'internet.sample'):
    if 'description' not in c[sec]:
        print('✗ %s needs a description to be selectable in cron' % sec); ok = False
for sec in ('shield.status', 'shield.alerts', 'shield.hits', 'privacy.summary', 'privacy.log', 'shield.requests', 'blockpage.status', 'accesspoints.status', 'wifi.status', 'wifi.get', 'wifi.check', 'wifi.history', 'wifi.load', 'wifi.log', 'activity.list', 'linetest.status', 'lowping.status', 'devlog.status', 'devlog.state', 'devlog.client', 'devlog.fetch'):
    if 'message' in c[sec]:
        print('✗ %s must not log a message (the pages poll it)' % sec); ok = False
# every "unisense <a> <b>" the PHP side runs must name an action ([a.b]; configd splits on dots)
import glob, re
for f in glob.glob(os.path.join(tree, 'mvc/**/*.php'), recursive=True) + glob.glob(os.path.join(tree, 'scripts/unisense/*.php')):
    for m in re.finditer(r"['\"]unisense ([a-z0-9_. ]+)['\"]", open(f).read()):
        name = m.group(1).strip()
        words = name.split()
        if name.endswith('...'):
            continue
        # configd takes the longest known action; the words after it are parameters
        if '.' in name or not any('.'.join(words[:i]) in c.sections() for i in range(1, len(words) + 1)):
            print('✗ %s runs "unisense %s": no such configd action (write "unisense a b" for [a.b])' % (os.path.basename(f), name)); ok = False
sys.exit(0 if ok else 1)
PY
[ "$fail" -eq 0 ] && echo "plugin checks: OK"
exit "$fail"
