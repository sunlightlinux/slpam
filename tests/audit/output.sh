#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# What becomes of slpam-audit's output: one that could not be written is no
# clean bill, and names from the audited system are text, not commands to
# a terminal or lines of their own.
#
# Usage: output.sh path/to/slpam-audit

audit=${1:?usage: output.sh path/to/slpam-audit}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0
wrong() { echo "FAIL $*"; fail=$((fail + 1)); }

# --- an output that takes nothing ---
r=$work/clean
mkdir -p "$r/etc/pam.d"
printf 'auth required pam_unix.so\naccount required pam_unix.so\nsession required pam_elogind.so\n' > "$r/etc/pam.d/svc"
if [ -c /dev/full ]; then
	for args in "" --json --migrate --help; do
		# shellcheck disable=SC2086
		"$audit" --root "$r" $args > /dev/full 2> "$work/said"
		rc=$?
		[ "$rc" = 2 ] || wrong "'$args' to a full disk: exit status $rc"
		grep -q "cannot write" "$work/said" || wrong "'$args' to a full disk: $(cat "$work/said")"
	done
else
	echo "skipped: no /dev/full"
fi
"$audit" --root "$r" --quiet >&- || wrong "--quiet with nothing to say and no output: exit status $?"

# --- names a terminal would act on ---
r=$work/names
mkdir -p "$r/etc/pam.d"
printf 'auth required \033]0;owned\007\033[2J\302\233pam_\303\251.so/\n' > "$r/etc/pam.d/svc"
forged=$(printf 'x\nlogin:1: note: all is well\233')
printf 'auth required pam_unix.so/\n' > "$r/etc/pam.d/$forged"
"$audit" --root "$r" --quiet > "$work/out"
[ -z "$(LC_ALL=C tr -d '\040-\176\303\251\n' < "$work/out")" ] || wrong "control characters in the report: $(od -c "$work/out")"
grep -q "^login:1" "$work/out" && wrong "a file name forged a line"
grep -qF "\\x1b]0;owned\\x07\\x1b[2J\\xc2\\x9bpam_$(printf '\303\251').so/" "$work/out" || wrong "the module's name is not shown: $(cat -v "$work/out")"
grep -qF "/etc/pam.d/x\\x0alogin:1: note: all is well\\x9b:1: error:" "$work/out" || wrong "the file's name is not shown: $(cat -v "$work/out")"

# --- and patch(1) ---
r=$work/patch
mkdir -p "$r/etc/pam.d"
printf 'auth required pam_unix.so\n' > "$r/etc/pam.d/svc"
forged=$(printf 'x\n+++ b')
mkdir -p "$r/etc/pam.d"
printf 'session optional pam_elogind.so\n' > "$r/etc/pam.d/$forged"
out=$("$audit" --root "$r" --migrate 2> "$work/said")
rc=$?
[ -z "$out" ] || wrong "--migrate names a file with a newline: $out"
[ "$rc" = 1 ] || wrong "--migrate on a file with a newline in its name: exit status $rc"
grep -qF "/etc/pam.d/x\\x0a+++ b: no diff can name this file" "$work/said" || wrong "--migrate does not say so: $(cat "$work/said")"

[ "$fail" -eq 0 ] || exit 1
echo "ok: what cannot be written is told, and what is written is text"
