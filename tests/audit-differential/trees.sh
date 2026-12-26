#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# What run.sh's stacks leave out: where libpam looks. Each case is a whole
# system, small enough to chroot to: a libpam, its modules and the pam.d
# directories. stackapp logs in there, through a libpam that finds its
# files itself, and slpam-audit --root reads the same tree, that libpam
# included.
#
#   trees.sh BASE MODDIR STACKAPP SLPAM-AUDIT
#
# BASE is a root with the libraries stackapp needs and, in MODDIR, the
# modules. run.sh makes one and runs this in a container, as root.
#
# A case ends in one of
#
#   check in|out|any [SERVICE]    libpam says so (any: it depends on the build), and slpam-audit
#                                 reports an error for the service exactly when it is "out"
#   warns TEXT [SERVICE]          libpam refuses; slpam-audit warns of it with TEXT, and has no error
#   strict TEXT [SERVICE]         libpam lets the login in; slpam-audit has an error, with TEXT
#
# The last two are the differences slpam-audit(8) documents.

set -u
base=$1 M=$2 stackapp=$3 audit=$4
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$stackapp" "$base/stackapp"
n=0 fail=0

SESSION='session optional pam_slinit.so
session required pam_permit.so'
LOGIN='auth required pam_permit.so
account required pam_permit.so'

# A system where pam_slinit.so is installed and "other" refuses.
fresh() {
	name=$1 c=$work/$1
	cp -al "$base" "$c"
	mkdir -p "$c/etc/pam.d" "$c/usr/lib/pam.d"
	cp "$c$M/pam_permit.so" "$c$M/pam_slinit.so"
	w /etc/pam.d/other 'auth required pam_deny.so
account required pam_deny.so
session required pam_deny.so'
}
w() {
	mkdir -p "$(dirname "$c$1")"
	rm -f "$c$1"
	printf '%s\n' "$2" > "$c$1"
}
gone() { rm -rf "${c:?}$1"; }

look() {
	n=$((n + 1))
	says=$(echo "$1 -" | chroot "$c" /stackapp 2>/dev/null | cut -d' ' -f2)
	found=$("$audit" --root "$c" --quiet 2>/dev/null)
	errors=$(printf '%s\n' "$found" | grep ": error: .*[[ ]$1[],]")
}
differs() {
	echo "FAIL $name: libpam says '$says', $1"
	printf '%s\n' "$found" | sed 's/^/    /'
	fail=$((fail + 1))
}
check() {
	look "${2:-svc}"
	[ "$1" = any ] || [ "$1" = "$says" ] || differs "the case expects '$1'"
	case $says in
	in) [ -z "$errors" ] || differs "slpam-audit has an error" ;;
	out) [ -n "$errors" ] || differs "slpam-audit has none" ;;
	*) differs "which is no answer" ;;
	esac
	rm -rf "$c"
}
warns() {
	look "${2:-svc}"
	[ "$says" = out ] || differs "the case expects 'out'"
	[ -z "$errors" ] || differs "slpam-audit has an error"
	printf '%s\n' "$found" | grep -q "warning: .*$1" || differs "slpam-audit does not warn: $1"
	rm -rf "$c"
}
strict() {
	look "${2:-svc}"
	[ "$says" = in ] || differs "the case expects 'in'"
	printf '%s\n' "$errors" | grep -q "$1" || differs "slpam-audit has no error: $1"
	rm -rf "$c"
}

fresh baseline; w /etc/pam.d/svc "$LOGIN
$SESSION"; check in

# --- @include, which only Debian's libpam knows ---
fresh at-include; w /etc/pam.d/svc "@include common
account required pam_permit.so
$SESSION"; w /etc/pam.d/common "auth required pam_permit.so"; check any
# --- modules that are there and cannot be used ---
usable() { fresh "$1"; w /etc/pam.d/svc "$LOGIN
session required $2
$SESSION"; }
usable module-empty pam_bad.so; : > "$c$M/pam_bad.so"; check out
usable module-directory pam_bad.so; mkdir "$c$M/pam_bad.so"; check out
usable module-text pam_bad.so; echo '/* GNU ld script */' > "$c$M/pam_bad.so"; check out
usable module-dangling pam_bad.so; ln -s /nonexistent "$c$M/pam_bad.so"; check out
usable module-linked-to-empty pam_bad.so; ln -s pam_bad.so.1 "$c$M/pam_bad.so"; : > "$c$M/pam_bad.so.1"; check out
usable module-other-class pam_bad.so
(printf '\177ELF\001\001\001'; tail -c +8 "$c$M/pam_permit.so") > "$c$M/pam_bad.so"; check out
fresh module-where-libpam-does-not-look; gone "$M/pam_slinit.so"; w /etc/pam.d/svc "$LOGIN
session required pam_slinit.so
session required pam_permit.so"; mkdir -p "$c/usr/lib/elsewhere/security" "$c/usr/lib64/security"
cp "$c$M/pam_permit.so" "$c/usr/lib/elsewhere/security/pam_slinit.so"
[ -L "$c/usr/lib64" ] || cp "$c$M/pam_permit.so" "$c/usr/lib64/security/pam_slinit.so"
check out
# Debian's second directory, and Void's first.
usable module-in-usr-lib-security pam_second.so; mkdir -p "$c/usr/lib/security"
cp "$c$M/pam_permit.so" "$c/usr/lib/security/pam_second.so"; check any
usable module-empty-then-good pam_second.so; mkdir -p "$c/usr/lib/security"
cp "$c$M/pam_permit.so" "$c/usr/lib/security/pam_second.so"
[ "$M" = /usr/lib/security ] || : > "$c$M/pam_second.so"; check any
usable module-by-isa "/usr/lib/\$ISA/pam_permit.so"; check any
usable module-by-relative-isa "\$ISA/pam_permit.so"; check any
usable module-without-session pam_nologin.so; check out
usable module-optional-without-session pam_nologin.so; sed -i 's/required pam_nologin/optional pam_nologin/' \
	"$c/etc/pam.d/svc"; check in
usable module-session-in-its-library pam_front.so; check in
fresh module-without-setcred; w /etc/pam.d/svc "auth required pam_onlyauth.so
account required pam_permit.so
$SESSION"; check out
fresh module-without-setcred-optional; w /etc/pam.d/svc "auth optional pam_onlyauth.so
$LOGIN
$SESSION"; check any

# --- success on pam_deny.so ---
fresh lands-on-deny; cp "$c$M/pam_permit.so" "$c$M/pam_good.so"
w /etc/pam.d/svc "auth [success=1 default=ignore] pam_good.so
auth [success=1 default=ignore] pam_good.so
auth requisite pam_deny.so
auth required pam_permit.so
account required pam_permit.so
$SESSION"; warns 'gets to this pam_deny.so'
fresh jumps-over-deny-to-the-end; w /etc/pam.d/svc "auth [success=1 default=ignore] pam_permit.so
auth requisite pam_deny.so
account required pam_permit.so
$SESSION"; check out
fresh jumps-over-deny; w /etc/pam.d/svc "auth [success=1 default=ignore] pam_permit.so
auth requisite pam_deny.so
auth required pam_permit.so
account required pam_permit.so
$SESSION"; check in

# --- a line that costs the whole file ---
for bad in pam_unix.so/ / security/ '?.so'; do
	fresh "password-names-no-module-${bad//\//-}"; w /etc/pam.d/svc "$LOGIN
$SESSION
password required $bad"; check out
done
fresh dos-line-ends; w /etc/pam.d/sshd "$(printf '%s\n' "$LOGIN
session required pam_slinit.so
session required pam_permit.so" | sed 's/$/\r/')"; check out sshd
fresh password-substack-names-no-file; w /etc/pam.d/svc "$LOGIN
$SESSION
password substack /"; check out
fresh password-of-an-include; w /etc/pam.d/svc "$LOGIN
$SESSION
password include sys"; w /etc/pam.d/sys "password required /"; check in
fresh other-names-no-module; w /etc/pam.d/svc "$LOGIN
$SESSION"; w /etc/pam.d/other "password required security/
auth required pam_deny.so"; look other
if [ "$says" != out ] || [ -z "$errors" ]; then differs "slpam-audit has no error for 'other'"; fi; rm -rf "$c"

# --- where the files are ---
fresh include-in-usr-share; w /etc/pam.d/svc "auth include sys
account required pam_permit.so
$SESSION"; w /usr/share/pam.d/sys "auth required pam_permit.so"; check out
fresh include-in-usr-lib; w /etc/pam.d/svc "auth include sys
account required pam_permit.so
$SESSION"; w /usr/lib/pam.d/sys "auth required pam_permit.so"; check in
fresh etc-before-usr-lib; w /usr/lib/pam.d/svc "auth required pam_nothere.so"; w /etc/pam.d/svc "$LOGIN
$SESSION"; check in
fresh dangling-link-in-etc; w /usr/lib/pam.d/svc "$LOGIN
$SESSION"; ln -s /nonexistent "$c/etc/pam.d/svc"; check in
# --- includes in includes ---
nested() {
	fresh "$1-$2-deep"; w /etc/pam.d/svc "auth $1 n1
account required pam_permit.so
$SESSION"
	for i in $(seq 1 $(($2 - 1))); do w "/etc/pam.d/n$i" "auth $1 n$((i + 1))"; done
	w "/etc/pam.d/n$2" "auth required pam_permit.so"
}
nested include 18; check in
nested include 60; check in
nested substack 15; check in
nested substack 16; check out
fresh include-itself; w /etc/pam.d/svc "auth include svc
$LOGIN
$SESSION"; check out
fresh loop-after-sufficient; w /etc/pam.d/svc "auth sufficient pam_permit.so
auth include svc
account required pam_permit.so
$SESSION"; strict 'a loop'
fresh truncated-after-sufficient; w /etc/pam.d/svc "$LOGIN
session sufficient pam_permit.so
session include trunc
session optional pam_slinit.so"; w /etc/pam.d/trunc "session required pam_permit.so \\"
truncate -s -1 "$c/etc/pam.d/trunc"; strict 'stops reading the file'

# --- modules with nothing to say ---
fresh only-pam_warn; gone "$M/pam_slinit.so"; w /etc/pam.d/svc "$LOGIN
session optional pam_warn.so
-session optional pam_slinit.so"; check out

if [ "$fail" -ne 0 ]; then
	echo "$fail trees read differently"
	exit 1
fi
echo "ok: $n systems judged alike by libpam and slpam-audit, or as slpam-audit(8) says"
