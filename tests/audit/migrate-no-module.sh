#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# --migrate with no pam_slinit.so on the system: no patch that would refuse
# every login, and a note when the lines it changes would only lose their
# session. What counts is the stack, not the line: `optional` lets nobody in
# where no other line succeeds. Usage: migrate-no-module.sh path/to/slpam-audit

audit=${1:?usage: migrate-no-module.sh path/to/slpam-audit}
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d) || exit 2
trap 'rm -rf "$work"' EXIT
fail=0

# $1 the control, $2 the exit status, $3 "diff" or "none", $4 the line before.
check() {
	r="$work/$1${4:+-after}"
	mkdir -p "$r/etc/pam.d" "$r/usr/lib/security"
	# What stands in for a module in the fixtures: a file libpam would not turn down.
	for m in elogind permit; do
		cp "$here/stack-outcomes/root/usr/lib/security/pam_permit.so" "$r/usr/lib/security/pam_$m.so"
	done
	printf '%ssession %s pam_elogind.so\n' "${4:+$4
}" "$1" > "$r/etc/pam.d/login"
	printf '%s required pam_permit.so\n' auth account >> "$r/etc/pam.d/login"
	out=$("$audit" --root "$r" --migrate 2>"$work/err")
	rc=$?
	got="none"
	[ -n "$out" ] && got="diff"
	if [ "$rc" != "$2" ] || [ "$got" != "$3" ] || ! grep -q 'pam_slinit.so is not installed' "$work/err"; then
		echo "FAIL $1${4:+ after $4} (exit $rc, want $2; got $got, want $3)"
		sed 's/^/    /' "$work/err"
		fail=1
	fi
}

check required 1 none
check optional 1 none
check required 1 none 'session required pam_permit.so'
check optional 0 diff 'session required pam_permit.so'
check required 0 diff 'session sufficient pam_permit.so'

[ "$fail" -eq 0 ] && echo "ok: --migrate and a missing pam_slinit.so"
exit "$fail"
