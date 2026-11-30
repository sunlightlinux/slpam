#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# slpam-audit --migrate's diff, applied with patch(1) as an administrator
# would, must turn each unmigrated tree into its hand-migrated twin, and
# a second run on the result must find nothing more to change.
# Usage: migrate-apply.sh path/to/slpam-audit

audit=${1:?usage: migrate-apply.sh path/to/slpam-audit}
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0

command -v patch >/dev/null 2>&1 || { echo "skip: no patch(1)"; exit 0; }

# Ubuntu's runuser-l keeps a -session pam_systemd.so the hand migration
# left alone, so only the Void pair is compared whole.
for pair in void; do
	cp -a "$here/$pair-unmigrated/root" "$work/$pair"
	if ! "$audit" --root "$work/$pair" --migrate 2>/dev/null | patch -s -d "$work/$pair" -p1; then
		echo "FAIL $pair: the diff does not apply"
		fail=$((fail + 1))
		continue
	fi
	if ! diff -r "$work/$pair/etc/pam.d" "$here/$pair-migrated/root/etc/pam.d" >/dev/null; then
		echo "FAIL $pair: the patched tree differs from $pair-migrated"
		diff -r "$work/$pair/etc/pam.d" "$here/$pair-migrated/root/etc/pam.d" | sed 's/^/    /'
		fail=$((fail + 1))
	fi
	if [ -n "$("$audit" --root "$work/$pair" --migrate 2>/dev/null)" ]; then
		echo "FAIL $pair: a second --migrate still has changes"
		fail=$((fail + 1))
	fi
done

# The edge cases: everything but the continuation line is rewritten,
# the symlink stays a symlink, and the rewritten lines are the only change.
cp -a "$here/migrate-edges/root" "$work/edges"
"$audit" --root "$work/edges" --migrate 2>/dev/null | patch -s -d "$work/edges" -p1 || {
	echo "FAIL edges: the diff does not apply"; fail=$((fail + 1)); }
[ -L "$work/edges/etc/pam.d/linked" ] || { echo "FAIL edges: the symlink was replaced"; fail=$((fail + 1)); }
left=$(grep -rl 'pam_elogind.so\|pam_systemd.so' "$work/edges/etc" "$work/edges/usr" |
	grep -v '/continued$' | grep -v '/bracket$')
[ -z "$left" ] || { echo "FAIL edges: still names the old module: $left"; fail=$((fail + 1)); }
# bracket keeps "was pam_systemd.so" in its comment, on purpose.
grep -q 'pam_slinit.so class=greeter # was pam_systemd.so' "$work/edges/etc/pam.d/bracket" || {
	echo "FAIL edges: the bracketed line was not rewritten as expected"; fail=$((fail + 1)); }
grep -q '^        pam_elogind.so$' "$work/edges/etc/pam.d/continued" || {
	echo "FAIL edges: the continuation line was touched"; fail=$((fail + 1)); }

[ "$fail" -eq 0 ] || exit 1
echo "ok: --migrate applies with patch and is idempotent"
