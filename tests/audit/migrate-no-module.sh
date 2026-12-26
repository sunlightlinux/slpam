#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# --migrate with no pam_slinit.so on the system: no patch that would refuse
# every login, and a note when the lines it changes would only lose their
# session. Usage: migrate-no-module.sh path/to/slpam-audit

audit=${1:?usage: migrate-no-module.sh path/to/slpam-audit}
work=$(mktemp -d) || exit 2
trap 'rm -rf "$work"' EXIT
fail=0

# $1 the control, $2 the exit status, $3 "diff" or "none".
check() {
	r="$work/$1"
	mkdir -p "$r/etc/pam.d" "$r/usr/lib/security"
	: > "$r/usr/lib/security/pam_elogind.so"
	printf 'session %s pam_elogind.so\n' "$1" > "$r/etc/pam.d/login"
	out=$("$audit" --root "$r" --migrate 2>"$work/err")
	rc=$?
	got="none"
	[ -n "$out" ] && got="diff"
	if [ "$rc" != "$2" ] || [ "$got" != "$3" ] || ! grep -q 'pam_slinit.so is not installed' "$work/err"; then
		echo "FAIL $1 (exit $rc, want $2; got $got, want $3)"
		sed 's/^/    /' "$work/err"
		fail=1
	fi
}

check required 1 none
check optional 0 diff

[ "$fail" -eq 0 ] && echo "ok: --migrate and a missing pam_slinit.so"
exit "$fail"
