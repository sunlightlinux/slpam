#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# A configuration file the audit may not read is a part of the system it
# did not check: an error, not silence. Git cannot store a mode that stops
# the reader, so the tree is made here; as root, which reads anything, the
# audit runs as nobody. Usage: unreadable.sh path/to/slpam-audit

audit=${1:?usage: unreadable.sh path/to/slpam-audit}
work=$(mktemp -d) || exit 2
trap 'chmod -R u+rwX "$work"; rm -rf "$work"' EXIT
cp "$audit" "$work/audit"
as=
if [ "$(id -u)" = 0 ]; then
	as="setpriv --reuid=65534 --regid=65534 --clear-groups"
	# Not just any setpriv: BusyBox's cannot change the user.
	$as true 2>/dev/null || { echo "skip: unreadable files (root, and no setpriv that changes the user)"; exit 0; }
fi
chmod 755 "$work" "$work/audit"
fail=0

# $1 names the case, $2 is what to make unreadable, the rest is what must be printed.
check() {
	name=$1 hide=$2
	shift 2
	r="$work/$name"
	mkdir -p "$r/etc/pam.d" "$r/etc/ssh/sshd_config.d"
	printf '%s\n' 'session optional pam_slinit.so' 'auth required pam_permit.so' \
		'account required pam_permit.so' > "$r/etc/pam.d/login"
	printf 'Include sshd_config.d/*.conf\nUsePAM yes\n' > "$r/etc/ssh/sshd_config"
	printf 'AcceptEnv XDG_SEAT\n' > "$r/etc/ssh/sshd_config.d/seat.conf"
	chmod -R a+rX,go-w "$r"
	chmod 0 "$r/$hide"
	# shellcheck disable=SC2086
	got=$($as "$work/audit" --root "$r" --quiet 2>&1)
	rc=$?
	if [ "$rc" != 1 ] || [ "$got" != "$*" ]; then
		echo "FAIL $name (exit $rc, want 1)"
		printf '%s\n' "$got" | sed 's/^/    /'
		fail=1
	fi
}

check pam etc/pam.d/login \
	'/etc/pam.d/login:0: error: cannot read: Permission denied; it was not checked [login]
/etc/ssh/sshd_config.d/seat.conf:1: error: AcceptEnv XDG_SEAT lets a client send XDG_SEAT'
check sshd etc/ssh/sshd_config \
	'/etc/ssh/sshd_config:0: error: cannot read: Permission denied; it was not checked'
check sshd-include etc/ssh/sshd_config.d/seat.conf \
	'/etc/ssh/sshd_config.d/seat.conf:0: error: cannot read: Permission denied; it was not checked'
check sshd-include-dir etc/ssh/sshd_config.d \
	'/etc/ssh/sshd_config:1: error: cannot read the directory of Include sshd_config.d/*.conf; what it includes was not checked'

[ "$fail" -eq 0 ] && echo "ok: what cannot be read is reported"
exit "$fail"
