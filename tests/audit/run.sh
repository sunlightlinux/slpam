#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Runs slpam-audit over each tree under tests/audit/<case>/root and
# compares what it prints on stdout and how it exits with <case>/expected and
# <case>/rc. <case>/args holds the extra arguments, if any.
#
# The trees are written by hand-readable fixtures: look at one to see
# what a finding is about. Usage: run.sh path/to/slpam-audit

audit=${1:?usage: run.sh path/to/slpam-audit}
here=$(cd "$(dirname "$0")" && pwd)
fail=0
n=0

# Some findings are about a file's mode, and Git keeps none but the
# executable bit: a tree checked out under umask 002 has every fixture
# writable by its group, and each user record is then reported for that
# instead of for what the case is about.
chmod -R go-w "$here"/*/root

for dir in "$here"/*/; do
	name=$(basename "$dir")
	[ -d "$dir/root" ] || [ -f "$dir/rc" ] || continue
	n=$((n + 1))
	args=$(cat "$dir/args")
	want_rc=$(cat "$dir/rc")
	# $args unquoted on purpose: it is a list of words.
	# shellcheck disable=SC2086
	got=$("$audit" --root "$dir/root" $args 2>/dev/null)
	got_rc=$?
	if [ "$got" != "$(cat "$dir/expected")" ] || [ "$got_rc" != "$want_rc" ]; then
		echo "FAIL $name (exit $got_rc, want $want_rc)"
		printf '%s\n' "$got" | diff -u "$dir/expected" - | sed 's/^/    /'
		fail=$((fail + 1))
	fi
done

if [ "$fail" -ne 0 ]; then
	echo "$fail of $n audit cases failed"
	exit 1
fi
echo "ok: $n audit cases"
