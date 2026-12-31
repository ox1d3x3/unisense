#!/bin/sh
#
# UniSense for OPNsense — installer, updater and uninstaller
# https://github.com/ox1d3x3/unisense
#
# Easiest: run this on the firewall as root (Shell, option 8):
#
#   fetch -o - https://raw.githubusercontent.com/ox1d3x3/unisense/main/install.sh | sh
#
# It installs (or updates) the theme and the Network Map page and switches the
# GUI to UniSense. Run the script in a terminal without options for a menu.
#
# Options:
#   install            install or update, and select the theme (default)
#   --no-activate      install or update without changing the selected theme
#   --uninstall        switch back to the default theme and remove everything
#   --status           show what is installed
#   --version X.Y.Z    install a specific release instead of the latest
#   --branch NAME      install the current state of a git branch (e.g. main)
#   --local DIR        install from an extracted archive or a repository clone
#   --url URL          install from a .tar.gz archive at URL
#   --yes              do not ask questions
#
# Private repository: export GITHUB_TOKEN=<token with read access> first.

set -eu

REPO="ox1d3x3/unisense"
# UNISENSE_PREFIX is only used to test the installer outside OPNsense
PREFIX="${UNISENSE_PREFIX:-}"
BASE="${PREFIX}/usr/local/opnsense"
THEME_DIR="${BASE}/www/themes/unisense"
MANIFEST="${THEME_DIR}/.files"
INDEX="${BASE}/www/index.php"
CACHE_DIR="${PREFIX}/var/lib/php/tmp"
CONFIG="${PREFIX}/conf/config.xml"
PHP="${UNISENSE_PHP:-/usr/local/bin/php}"
PYTHON="${UNISENSE_PYTHON:-/usr/local/bin/python3}"
# download locations (overridable only for the installer tests)
RELEASES="${UNISENSE_RELEASES:-https://github.com/${REPO}/releases}"
CODELOAD="${UNISENSE_CODELOAD:-https://codeload.github.com/${REPO}/tar.gz}"
GH_API="${UNISENSE_GH_API:-https://api.github.com/repos/${REPO}}"
SETTHEME="${BASE}/scripts/unisense/settheme.php"
SETUPCRON="${BASE}/scripts/unisense/setup_cron.php"
TRAFFICMAP="${BASE}/scripts/unisense/trafficmap.py"
HEAL="${BASE}/scripts/unisense/heal.sh"
SHIELD="${BASE}/scripts/unisense/shield.py"
SETUPSHIELD="${BASE}/scripts/unisense/setup_shield.php"
SETUPPRIVACY="${BASE}/scripts/unisense/setup_privacy.php"
SETUPLIMITS="${BASE}/scripts/unisense/setup_limits.php"
PRIVACY="${BASE}/scripts/unisense/privacy.py"
DB_DIR="${PREFIX}/var/db/unisense"
SYSHOOK_DIR="${PREFIX}/usr/local/etc/rc.syshook.d"
CONFIGCTL="${UNISENSE_CONFIGCTL:-/usr/local/sbin/configctl}"
SERVICE="${UNISENSE_SERVICE:-/usr/sbin/service}"
MIGRATE="${BASE}/mvc/script/run_migrations.php"

ACTION=""
ACTIVATE=1
ASSUME_YES=0
VERSION="latest"
BRANCH=""
LOCAL=""
URL=""
TMP=""

if [ -t 1 ]; then
	B="$(printf '\033[1m')"; G="$(printf '\033[32m')"; Y="$(printf '\033[33m')"
	R="$(printf '\033[31m')"; D="$(printf '\033[2m')"; N="$(printf '\033[0m')"
else
	B=""; G=""; Y=""; R=""; D=""; N=""
fi

say()  { printf '%s\n' "$*"; }
step() { printf '%s==>%s %s\n' "$B" "$N" "$*"; }
ok()   { printf '%s ✓%s %s\n' "$G" "$N" "$*"; }
warn() { printf '%s !%s %s\n' "$Y" "$N" "$*" >&2; }
die()  { printf '%serror:%s %s\n' "$R" "$N" "$*" >&2; exit 1; }

cleanup() {
	if [ -n "$TMP" ] && [ -d "$TMP" ]; then
		rm -rf "$TMP"
	fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT TERM

usage() {
	cat <<'USAGE'
UniSense for OPNsense — installer, updater and uninstaller

  fetch -o - https://raw.githubusercontent.com/ox1d3x3/unisense/main/install.sh | sh

Usage: sh install.sh [install|--uninstall|--status] [options]

  install            install or update, and select the theme (default)
  --no-activate      install or update without changing the selected theme
  --uninstall        switch back to the default theme and remove everything
  --status           show what is installed
  --version X.Y.Z    install a specific release instead of the latest
  --branch NAME      install the current state of a git branch (e.g. main)
  --local DIR        install from an extracted archive or a repository clone
  --url URL          install from a .tar.gz archive at URL
  --yes              do not ask questions

Without options in a terminal, a menu is shown.
Private repository: export GITHUB_TOKEN=<token with read access> first.
USAGE
}

# ------------------------------------------------------------------ options
while [ $# -gt 0 ]; do
	case "$1" in
	install|--install|-i) ACTION="install"; shift ;;
	uninstall|--uninstall|remove|-u) ACTION="uninstall"; shift ;;
	status|--status|-s) ACTION="status"; shift ;;
	--no-activate) ACTIVATE=0; shift ;;
	--activate) ACTIVATE=1; shift ;;
	--version|-v) [ $# -ge 2 ] || die "--version needs a value"; VERSION="${2#v}"; shift 2 ;;
	--branch|-b) [ $# -ge 2 ] || die "--branch needs a value"; BRANCH="$2"; shift 2 ;;
	--local|-l) [ $# -ge 2 ] || die "--local needs a directory"; LOCAL="$2"; shift 2 ;;
	--url) [ $# -ge 2 ] || die "--url needs a value"; URL="$2"; shift 2 ;;
	--yes|-y|--force|-f) ASSUME_YES=1; shift ;;
	--help|-h) usage; exit 0 ;;
	*) usage; die "unknown option: $1" ;;
	esac
done

if [ -z "$PREFIX" ] && [ "$(id -u)" != "0" ]; then
	die "run this as root (OPNsense console: option 8, Shell)"
fi
[ -d "${BASE}/www/themes" ] || die "${BASE}/www/themes not found — is this an OPNsense system?"

# ----------------------------------------------------------------- helpers
installed_version() {
	if [ -f "${THEME_DIR}/VERSION" ]; then
		cat "${THEME_DIR}/VERSION"
	elif [ -d "$THEME_DIR" ]; then
		echo "unknown"
	else
		echo ""
	fi
}

current_theme() {
	if [ -x "$PHP" ] && [ -f "$SETTHEME" ]; then
		"$PHP" "$SETTHEME" 2>/dev/null && return 0
	fi
	# fallback for when the helper is not installed yet
	if [ -f "$CONFIG" ]; then
		sed -n 's:.*<theme>\([^<]*\)</theme>.*:\1:p' "$CONFIG" | head -n 1
	fi
}

set_theme() {
	if [ ! -x "$PHP" ] || [ ! -f "$SETTHEME" ]; then
		warn "cannot change the theme automatically; select it in System > Settings > General"
		return 1
	fi
	out="$("$PHP" "$SETTHEME" "$1" 2>&1)" || {
		warn "could not select theme $1 automatically — select it in System > Settings > General"
		printf '%s\n' "$out" | sed -n '1,6s/^/     /p' >&2
		return 1
	}
	return 0
}

refresh_gui() {
	# menu / ACL caches (new pages and privileges) and the asset cache key
	rm -f "${CACHE_DIR}/opnsense_menu_cache.xml" "${CACHE_DIR}/opnsense_acl_cache.json"
	if [ -f "$INDEX" ]; then
		touch "$INDEX"
	fi
}

backend_on() {
	# configd must load actions_unisense.conf before the cron job can name it
	if [ -x "$SERVICE" ]; then
		"$SERVICE" configd restart >/dev/null 2>&1 || warn "could not restart configd (Traffic Map data needs: service configd restart)"
	fi
	if [ -x "$PHP" ] && [ -f "$SETUPCRON" ]; then
		if out="$("$PHP" "$SETUPCRON" install 2>&1)"; then
			[ -x "$CONFIGCTL" ] && "$CONFIGCTL" cron restart >/dev/null 2>&1
			[ "$out" = "ok" ] && ok "Daily IP database update scheduled for 01:00 (System > Settings > Cron)"
		else
			warn "could not schedule the daily IP database update — add it in System > Settings > Cron"
			printf '%s\n' "$out" | sed -n '1,4s/^/     /p' >&2
		fi
	fi
	# Privacy: bring Unbound's policy in line with this release (e.g. corrected allow patterns) and apply it
	if [ -x "$PHP" ] && [ -f "$SETUPPRIVACY" ]; then
		out="$("$PHP" "$SETUPPRIVACY" sync apply 2>&1)" || warn "could not update the Privacy policy (Lobby > Shield > Privacy: save once)"
		case "$out" in *dnsbl*) ok "Privacy: Unbound's blocklist policy updated" ;; esac
	fi
	# the block page: (re)start it with this release's script when it is switched on
	if [ -x "$CONFIGCTL" ] && grep -q '"enabled": *true' /var/db/unisense/blockpage/conf.json 2>/dev/null; then
		case "$("$CONFIGCTL" unisense blockpage restart 2>&1)" in
			*'"running": true'*) ;;
			*) warn "the block page did not start (try: configctl unisense blockpage restart)" ;;
		esac
	fi
	# first download in the background (about 40 MB on disk; takes a minute)
	if [ ! -f "${DB_DIR}/meta.json" ] && [ -x "$CONFIGCTL" ]; then
		"$CONFIGCTL" -dq unisense geoip update >/dev/null 2>&1 && \
			ok "Downloading the IP-to-country databases in the background"
	fi
}

keep_copy() {
	# a copy of this release for scripts/unisense/heal.sh, which runs after
	# every firmware update and at boot and puts back anything missing
	mkdir -p "${DB_DIR}/keep"
	if tar -czf "${DB_DIR}/keep/unisense.tar.gz.new" -C "$SRC" . 2>/dev/null; then
		mv -f "${DB_DIR}/keep/unisense.tar.gz.new" "${DB_DIR}/keep/unisense.tar.gz"
		cp "${THEME_DIR}/.files" "${DB_DIR}/keep/files"
	else
		rm -f "${DB_DIR}/keep/unisense.tar.gz.new"
		warn "could not keep a repair copy in ${DB_DIR}/keep"
	fi
	[ -f "$HEAL" ] && chmod 755 "$HEAL"
	for lvl in update start; do
		d="${SYSHOOK_DIR}/$lvl"
		mkdir -p "$d"
		printf '#!/bin/sh\n# UniSense: check the theme files after firmware updates and at boot\n[ -x %s ] && exec %s\nexit 0\n' \
			"/usr/local/opnsense/scripts/unisense/heal.sh" "/usr/local/opnsense/scripts/unisense/heal.sh" > "$d/50-unisense"
		chmod 755 "$d/50-unisense"
	done
}

backend_off() {
	if [ -x "$PHP" ] && [ -f "$SETUPCRON" ]; then
		"$PHP" "$SETUPCRON" remove >/dev/null 2>&1 && [ -x "$CONFIGCTL" ] && "$CONFIGCTL" cron restart >/dev/null 2>&1
	fi
	[ -x "$CONFIGCTL" ] && "$CONFIGCTL" unisense blockpage stop >/dev/null 2>&1
	# Privacy with AdGuard Home, Pi-hole or Technitium: take UniSense's clients, groups and services out of it
	if [ -x "$PYTHON" ] && [ -f "$PRIVACY" ]; then
		out="$("$PYTHON" "$PRIVACY" leave current 2>/dev/null)" || out=""
		case "$out" in
		*'"nothing":true'*|"") ;;
		*'"ok":true'*) ok "UniSense's profiles and blocked services taken out of your DNS server (your allow and block rules stay)" ;;
		*) warn "could not reach your DNS server (AdGuard Home, Pi-hole or Technitium); delete the entries named \"UniSense\" there by hand" ;;
		esac
	fi
	# Privacy: take UniSense's Unbound policy, DNS rules and port forwards out
	if [ -x "$PHP" ] && [ -f "$SETUPPRIVACY" ]; then
		if out="$("$PHP" "$SETUPPRIVACY" remove 2>&1)"; then
			case "$out" in
			*dnsbl*) [ -x "$CONFIGCTL" ] && { "$CONFIGCTL" template reload "OPNsense/Unbound/*" >/dev/null 2>&1; "$CONFIGCTL" unbound dnsbl >/dev/null 2>&1; } ;;
			esac
			case "$out" in
			*filter*|*nat*) [ -x "$CONFIGCTL" ] && "$CONFIGCTL" filter reload >/dev/null 2>&1 ;;
			esac
			case "$out" in
			*vip*) [ -x "$CONFIGCTL" ] && "$CONFIGCTL" interface vip configure >/dev/null 2>&1 ;;
			esac
			[ "$out" != "none" ] && ok "Privacy policy and DNS rules removed"
		else
			warn "could not remove the Privacy settings; delete the \"UniSense Privacy\" blocklist policy and rules by hand"
		fi
	fi
	# Shield: empty its tables, then take its rules and aliases out of the firewall
	if [ -x "$CONFIGCTL" ] && [ -f "$SHIELD" ]; then
		"$CONFIGCTL" unisense shield clear >/dev/null 2>&1 || true
	fi
	if [ -x "$PHP" ] && [ -f "$SETUPLIMITS" ]; then
		if out="$("$PHP" "$SETUPLIMITS" remove 2>&1)"; then
			if [ "$out" = "changed" ] && [ -x "$CONFIGCTL" ]; then
				# the rules first: one without its pipe would stop a device
				"$CONFIGCTL" template reload OPNsense/Filter >/dev/null 2>&1
				"$CONFIGCTL" filter reload >/dev/null 2>&1
				"$CONFIGCTL" template reload OPNsense/IPFW >/dev/null 2>&1
				"$CONFIGCTL" ipfw reload >/dev/null 2>&1
				"$CONFIGCTL" template reload OPNsense/Shaper >/dev/null 2>&1
				"$CONFIGCTL" shaper reload >/dev/null 2>&1
				ok "speed limits and low-ping mode removed from the firewall"
			fi
		else
			warn "could not remove the speed limits; delete the \"UniSense\" rules, queues and pipes under Firewall > Shaper by hand"
		fi
	fi
	if [ -x "$PHP" ] && [ -f "$SETUPSHIELD" ]; then
		if out="$("$PHP" "$SETUPSHIELD" remove 2>&1)"; then
			if [ "$out" = "changed" ] && [ -x "$CONFIGCTL" ]; then
				"$CONFIGCTL" template reload OPNsense/Filter >/dev/null 2>&1
				"$CONFIGCTL" filter reload >/dev/null 2>&1
				ok "Shield rules and aliases removed from the firewall"
			fi
		else
			warn "could not remove the Shield firewall rules; delete the \"UniSense Shield\" rules and aliases by hand"
		fi
	fi
}

download() {
	# download URL FILE
	if [ -n "${GITHUB_TOKEN:-}" ]; then
		command -v curl >/dev/null 2>&1 || die "GITHUB_TOKEN needs curl"
		curl -fsSL --retry 2 --max-time 120 -H "Authorization: Bearer ${GITHUB_TOKEN}" \
		    -H "Accept: application/vnd.github+json" -o "$2" "$1"
	elif command -v fetch >/dev/null 2>&1; then
		fetch -q -T 60 -o "$2" "$1"
	elif command -v curl >/dev/null 2>&1; then
		curl -fsSL --retry 2 --max-time 120 -o "$2" "$1"
	else
		die "neither fetch nor curl is available"
	fi
}

sha256_of() {
	if command -v sha256 >/dev/null 2>&1; then
		sha256 -q "$1"
	elif command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	elif command -v openssl >/dev/null 2>&1; then
		openssl dgst -sha256 "$1" | sed 's/.*= *//'
	fi
}

# a published release: the archive must match the checksum published with it
verify_release() {
	# verify_release SUMS_URL FILE
	if ! download "$1" "$TMP/SHA256SUMS" 2>/dev/null || [ ! -s "$TMP/SHA256SUMS" ]; then
		warn "this release has no SHA256SUMS; the download is not checked"
		return 0
	fi
	want="$(sed -n 's/^\([0-9a-fA-F]\{64\}\)[[:space:]][[:space:]]*[*]*\(\.\/\)*unisense\.tar\.gz$/\1/p' "$TMP/SHA256SUMS" | head -n 1 | tr 'A-F' 'a-f')"
	have="$(sha256_of "$2" | tr 'A-F' 'a-f')"
	if [ -z "$want" ] || [ -z "$have" ]; then
		warn "could not check the download against SHA256SUMS"
		return 0
	fi
	[ "$want" = "$have" ] || die "the download does not match the release's SHA256SUMS (damaged or changed); nothing was installed"
	step "Checksum OK"
}

confirm() {
	# confirm QUESTION — default yes; non-interactive runs answer yes
	if [ "$ASSUME_YES" -eq 1 ] || [ ! -t 0 ]; then
		return 0
	fi
	printf '%s [Y/n] ' "$1"
	read -r answer || answer=""
	case "$answer" in
	n|N|no|NO|No) return 1 ;;
	*) return 0 ;;
	esac
}

# locate the "opnsense" tree (mirror of /usr/local/opnsense) inside DIR;
# with a second argument "shallow" only the usual layouts are checked
find_tree() {
	# the directory itself, plus (unless shallow) every top-level folder in
	# it: GitHub source tarballs wrap the repository in "<repo>-<ref>/"
	roots="$1"
	if [ "${2:-}" != "shallow" ]; then
		for d in "$1"/*/; do
			[ -d "$d" ] && roots="$roots
${d%/}"
		done
	fi
	old_ifs="$IFS"
	IFS='
'
	for r in $roots; do
		for c in "$r" "$r/opnsense" "$r/unisense/opnsense" "$r/misc/theme-unisense/src/opnsense"; do
			if [ -f "$c/www/themes/unisense/build/css/main.css" ]; then
				IFS="$old_ifs"
				(cd "$c" && pwd)
				return 0
			fi
		done
	done
	IFS="$old_ifs"
	[ "${2:-}" != "shallow" ] || return 1
	hit="$(find "$1" -maxdepth 14 -type f -path '*/www/themes/unisense/build/css/main.css' 2>/dev/null | head -n 1)"
	if [ -n "$hit" ]; then
		(cd "$(dirname "$hit")/../../../../.." && pwd)
		return 0
	fi
	return 1
}

validate_tree() {
	for f in www/themes/unisense/build/css/main.css www/themes/unisense/build/js/theme.js \
	    www/themes/unisense/build/images/default-logo.svg www/themes/unisense/build/images/default-logo-light.svg www/themes/unisense/build/images/favicon.png \
	    www/themes/unisense/VERSION www/js/unisense/networkmap.js www/css/unisense/networkmap.css \
	    mvc/app/models/OPNsense/Unisense/NetworkMap.xml mvc/app/views/OPNsense/Unisense/networkmap.volt \
	    scripts/unisense/settheme.php scripts/unisense/setup_cron.php scripts/unisense/trafficmap.py \
	    service/conf/actions.d/actions_unisense.conf www/js/unisense/trafficmap.js www/js/unisense/worldmap.json \
	    www/css/unisense/trafficmap.css www/css/unisense/flags/US.svg mvc/app/views/OPNsense/Unisense/trafficmap.volt \
	    scripts/unisense/heal.sh scripts/unisense/internet.py scripts/unisense/ports.py scripts/unisense/update.py; do
		[ -s "$1/$f" ] || die "the download is incomplete ($f is missing)"
	done
}

fetch_source() {
	TMP="$(mktemp -d "${TMPDIR:-/tmp}/unisense.XXXXXX")"
	if [ -n "$LOCAL" ]; then
		[ -d "$LOCAL" ] || die "$LOCAL is not a directory"
		SRC="$(find_tree "$LOCAL")" || die "no UniSense files found in $LOCAL"
		return 0
	fi

	# running from an extracted release: use the files next to this script
	case "$0" in
	*/install.sh|install.sh)
		here="$(cd "$(dirname "$0")" 2>/dev/null && pwd || true)"
		if [ -n "$here" ] && [ -z "$BRANCH$URL" ] && [ "$VERSION" = "latest" ] && SRC="$(find_tree "$here" shallow)"; then
			step "Using the files next to the installer"
			return 0
		fi
		;;
	esac

	if [ -n "$URL" ]; then
		step "Downloading $URL"
		download "$URL" "$TMP/src.tar.gz" || die "download failed: $URL"
	elif [ -n "${GITHUB_TOKEN:-}" ]; then
		ref="${BRANCH:-main}"
		if [ "$VERSION" != "latest" ]; then
			ref="v${VERSION}"
		elif [ -z "$BRANCH" ] && download "${GH_API}/releases/latest" "$TMP/release.json" 2>/dev/null; then
			tag="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$TMP/release.json" | head -n 1)"
			[ -z "$tag" ] || ref="$tag"
		fi
		url="${GH_API}/tarball/${ref}"
		step "Downloading ${REPO}@${ref} (authenticated)"
		download "$url" "$TMP/src.tar.gz" || die "download failed — check GITHUB_TOKEN and the repository name"
	elif [ -n "$BRANCH" ]; then
		url="${CODELOAD}/refs/heads/${BRANCH}"
		step "Downloading branch ${BRANCH}"
		download "$url" "$TMP/src.tar.gz" || die "download failed: $url"
	else
		if [ "$VERSION" = "latest" ]; then
			url="${RELEASES}/latest/download/unisense.tar.gz"
		else
			url="${RELEASES}/download/v${VERSION}/unisense.tar.gz"
		fi
		step "Downloading UniSense ${VERSION}"
		if download "$url" "$TMP/src.tar.gz" 2>/dev/null; then
			verify_release "${url%/unisense.tar.gz}/SHA256SUMS" "$TMP/src.tar.gz"
		else
			[ "$VERSION" = "latest" ] || die "release v${VERSION} not found"
			warn "no published release yet — installing the main branch"
			download "${CODELOAD}/refs/heads/main" "$TMP/src.tar.gz" ||
			    die "download failed (is the repository private? then export GITHUB_TOKEN)"
		fi
	fi
	mkdir -p "$TMP/x"
	tar -xzf "$TMP/src.tar.gz" -C "$TMP/x" || die "the downloaded archive is damaged"
	SRC="$(find_tree "$TMP/x")" || die "the downloaded archive does not contain UniSense"
}

# --------------------------------------------------------------- actions
do_status() {
	v="$(installed_version)"
	say "${B}UniSense${N}"
	if [ -n "$v" ]; then
		say "  Installed:    $v"
	else
		say "  Installed:    no"
	fi
	say "  GUI theme:    $(current_theme)"
	if [ -f "${BASE}/mvc/app/views/OPNsense/Unisense/networkmap.volt" ]; then
		say "  Network Map:  Lobby > Network Map"
	else
		say "  Network Map:  not installed"
	fi
	if [ -f "${SYSHOOK_DIR}/update/50-unisense" ] && [ -f "${DB_DIR}/keep/unisense.tar.gz" ]; then
		say "  Self-repair:  after firmware updates and at boot"
	fi
}

do_install() {
	fetch_source
	validate_tree "$SRC"
	new="$(cat "$SRC/www/themes/unisense/VERSION")"
	old="$(installed_version)"

	step "Installing UniSense $new"

	# 1. theme: staged next to the target and swapped in one step
	rm -rf "${THEME_DIR}.new" "${THEME_DIR}.old"
	cp -R "$SRC/www/themes/unisense" "${THEME_DIR}.new"

	# 2. everything else (Network Map page, API, model, menu, helper script)
	list="${THEME_DIR}.new/.files"
	: > "$list"
	(cd "$SRC" && find . -type f ! -path './www/themes/*' ! -path '*/__pycache__/*' ! -name '*.pyc' | sed 's:^\./::' | sort) > "$TMP/files"
	while IFS= read -r f; do
		mkdir -p "$(dirname "${BASE}/$f")"
		cp "$SRC/$f" "${BASE}/$f.unisense-new"
		mv -f "${BASE}/$f.unisense-new" "${BASE}/$f"
		printf '%s\n' "$f" >> "$list"
	done < "$TMP/files"

	# files from an older version that are no longer shipped
	if [ -f "$MANIFEST" ]; then
		while IFS= read -r f; do
			case "$f" in ''|*..*|/*) continue ;; esac
			grep -qxF "$f" "$list" || rm -f "${BASE}/$f"
		done < "$MANIFEST"
	fi

	if [ -z "$PREFIX" ]; then
		chown -R 0:0 "${THEME_DIR}.new"
		while IFS= read -r f; do chown 0:0 "${BASE}/$f"; done < "$list"
	fi
	find "${THEME_DIR}.new" -type d -exec chmod 755 {} +
	find "${THEME_DIR}.new" -type f -exec chmod 644 {} +
	while IFS= read -r f; do chmod 644 "${BASE}/$f"; done < "$list"
	chmod 755 "$SETTHEME"
	[ -f "$SETUPCRON" ] && chmod 755 "$SETUPCRON"
	[ -f "$TRAFFICMAP" ] && chmod 755 "$TRAFFICMAP"
	[ -f "$SHIELD" ] && chmod 755 "$SHIELD"
	[ -f "$SETUPSHIELD" ] && chmod 755 "$SETUPSHIELD"
	[ -f "$SETUPPRIVACY" ] && chmod 755 "$SETUPPRIVACY"
	[ -f "$PRIVACY" ] && chmod 755 "$PRIVACY"
	# every UniSense script (the block page server and any added later), not only the ones named above
	find "${BASE}/scripts/unisense" -type f \( -name '*.py' -o -name '*.php' -o -name '*.sh' \) -exec chmod 755 {} +

	if [ -d "$THEME_DIR" ]; then
		mv "$THEME_DIR" "${THEME_DIR}.old"
	fi
	mv "${THEME_DIR}.new" "$THEME_DIR"
	rm -rf "${THEME_DIR}.old"

	# 3. register the model version (what an OPNsense plugin package does)
	if [ -x "$PHP" ] && [ -f "$MIGRATE" ]; then
		if ! out="$("$PHP" "$MIGRATE" OPNsense/Unisense 2>&1)"; then
			warn "model migration reported a problem (device names may not save until the next reboot)"
			printf '%s\n' "$out" | sed -n '1,6s/^/     /p' >&2
		fi
	fi
	refresh_gui
	backend_on
	keep_copy
	# speed limits from before 1.59 get the queues their rules name now
	if [ -x "$PHP" ] && [ -f "$SETUPLIMITS" ] && [ "$("$PHP" "$SETUPLIMITS" update 2>/dev/null)" = "changed" ] && [ -x "$CONFIGCTL" ]; then
		"$CONFIGCTL" unisense limits apply >/dev/null 2>&1 || true
		ok "speed limits brought up to date"
	fi

	if [ -z "$old" ]; then
		ok "UniSense $new installed"
	elif [ "$old" = "$new" ]; then
		ok "UniSense $new reinstalled"
	else
		ok "UniSense updated: $old -> $new"
	fi
	[ -n "$old" ] || ok "Pages added under Lobby: Network Map, Wi-Fi, Traffic Map, Shield, Speed & Ping, Activity"

	if [ "$ACTIVATE" -eq 1 ]; then
		if [ "$(current_theme)" = "unisense" ]; then
			ok "UniSense is the active theme"
		elif set_theme unisense; then
			ok "GUI theme switched to UniSense"
		fi
	elif [ "$(current_theme)" != "unisense" ]; then
		say "   Select it in System > Settings > General > Theme when you are ready."
	fi
	say ""
	say "   Reload the web GUI in your browser (Ctrl+F5) to see it."
}

do_uninstall() {
	if [ ! -d "$THEME_DIR" ] && [ ! -f "$SETTHEME" ]; then
		ok "UniSense is not installed"
		return 0
	fi
	confirm "Remove UniSense, its Lobby pages and the Shield firewall rules?" || { say "Nothing changed."; return 0; }

	if [ "$(current_theme)" = "unisense" ]; then
		if set_theme opnsense; then
			ok "GUI theme switched back to opnsense"
		else
			die "could not switch the GUI theme; select another theme first (System > Settings > General)"
		fi
	fi

	backend_off
	rm -f "${SYSHOOK_DIR}/update/50-unisense" "${SYSHOOK_DIR}/start/50-unisense"
	if [ -f "$MANIFEST" ]; then
		while IFS= read -r f; do
			case "$f" in ''|*..*|/*) continue ;; esac
			rm -f "${BASE}/$f"
		done < "$MANIFEST"
	fi
	rm -rf "$DB_DIR" "${DB_DIR}-blockpage" "${PREFIX}/tmp/unisense-trafficmap.json" "${BASE}/scripts/unisense/__pycache__"
	[ -x "$SERVICE" ] && "$SERVICE" configd restart >/dev/null 2>&1
	# remove the directories we created, if they are now empty
	for d in mvc/app/views/OPNsense/Unisense mvc/app/models/OPNsense/Unisense/ACL \
	    mvc/app/models/OPNsense/Unisense/Menu mvc/app/models/OPNsense/Unisense \
	    mvc/app/controllers/OPNsense/Unisense/Api mvc/app/controllers/OPNsense/Unisense \
	    www/js/unisense www/css/unisense/flags www/css/unisense scripts/unisense; do
		rmdir "${BASE}/$d" 2>/dev/null || true
	done
	rm -rf "$THEME_DIR" "${THEME_DIR}.new" "${THEME_DIR}.old"
	refresh_gui
	ok "UniSense removed (saved device names stay in the configuration for a reinstall)"
}

menu() {
	v="$(installed_version)"
	say ""
	say "  ${B}UniSense for OPNsense${N}  ${D}${v:+installed: $v}${N}"
	say ""
	say "  1) Install or update, and use the UniSense theme"
	say "  2) Install or update only"
	say "  3) Status"
	say "  4) Uninstall"
	say "  q) Quit"
	say ""
	printf '  Choose [1]: '
	read -r choice || choice="q"
	case "${choice:-1}" in
	1) ACTIVATE=1; do_install ;;
	2) ACTIVATE=0; do_install ;;
	3) do_status ;;
	4) do_uninstall ;;
	*) say "Nothing changed." ;;
	esac
}

# ------------------------------------------------------------------- main
if [ -z "$ACTION" ]; then
	if [ -t 0 ] && [ -t 1 ] && [ -z "$LOCAL$BRANCH$URL" ] && [ "$VERSION" = "latest" ] && [ "$ASSUME_YES" -eq 0 ]; then
		menu
		exit 0
	fi
	ACTION="install"
fi

case "$ACTION" in
install) do_install ;;
uninstall) do_uninstall ;;
status) do_status ;;
esac
