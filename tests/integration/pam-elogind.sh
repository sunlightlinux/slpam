#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# pam_elogind.so, as a half-migrated system still loads it, against the
# slinit-logind binary given: the logins it makes must all get a session.
# slinit-logind checks CreateSession's arguments as systemd-logind does
# (after 4.7.0); this shows it refuses nothing elogind 252's module sends.
# Runs in a throwaway privileged Alpine container (Alpine packages
# elogind 252); nothing on the host is touched.
#
#   tests/integration/pam-elogind.sh /path/to/slinit-logind

set -eu

logind=${1:?usage: pam-elogind.sh /path/to/slinit-logind}
here=$(cd "$(dirname "$0")" && pwd)

docker run --rm --privileged --cgroupns=private \
	-v "$here/../e2e/pamapp.c:/pamapp.c:ro" \
	-v "$(realpath "$logind"):/usr/local/bin/slinit-logind:ro" \
	alpine:3.22 sh -c '
		set -e
		apk add --no-cache build-base linux-pam-dev dbus elogind >/dev/null
		# The package would have dbus-daemon start elogind itself on the
		# first call: then the module talks to elogind, and every login
		# passes whatever slinit-logind does.
		rm -f /usr/share/dbus-1/system-services/org.freedesktop.login1.service
		mkdir -p /run/dbus && dbus-daemon --system --fork
		/usr/local/bin/slinit-logind > /tmp/logind.log 2>&1 &
		daemon=$!
		owner=
		for i in $(seq 50); do
			owner=$(dbus-send --system --print-reply --dest=org.freedesktop.DBus / \
				org.freedesktop.DBus.GetConnectionUnixProcessID \
				string:org.freedesktop.login1 2>/dev/null | awk "/uint32/ {print \$2}")
			[ -n "$owner" ] && break
			sleep 0.1
		done
		if [ "$owner" != "$daemon" ]; then
			echo "FAIL org.freedesktop.login1 is owned by pid ${owner:-nobody}, not slinit-logind ($daemon)"
			cat /tmp/logind.log
			exit 1
		fi
		cc -O1 -o /tmp/pamapp /pamapp.c -lpam
		mkdir -p /tmp/pamd
		echo "session required /usr/lib/security/pam_elogind.so" > /tmp/pamd/svc
		fail=0
		login() {
			name=$1; shift
			: > /tmp/r
			/tmp/pamapp root /tmp/pamd /tmp/r "$@" >/dev/null 2>&1 || true
			if grep -qx "open 0" /tmp/r && grep -q "^env XDG_SESSION_ID=" /tmp/r; then
				echo "ok   $name: $(grep -E "XDG_SESSION_(ID|CLASS)=|XDG_VTNR=" /tmp/r | tr "\n" " ")"
			else
				echo "FAIL $name: $(tr "\n" " " < /tmp/r)"
				fail=1
			fi
		}
		login "console on tty3" --tty tty3
		login "greeter on tty7" --tty tty7 --env XDG_SESSION_CLASS=greeter --env XDG_SEAT=seat0 --env XDG_VTNR=7
		login "user on the greeter VT" --tty tty7 --env XDG_SEAT=seat0 --env XDG_VTNR=7 \
			--env XDG_SESSION_TYPE=wayland --env XDG_SESSION_DESKTOP=KDE
		login "ssh" --tty ssh --rhost 10.0.0.5
		login "X display on VT 2" --display :0 --env XDG_SEAT=seat0 --env XDG_VTNR=2
		login "incomplete" --tty tty4 --env XDG_SESSION_INCOMPLETE=1
		if [ "$fail" -ne 0 ]; then
			echo "--- slinit-logind:"; cat /tmp/logind.log
			exit 1
		fi'
