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
#   nobody [SERVICE]              libpam refuses, or the program is killed; slpam-audit has an error
#   warns TEXT [SERVICE]          libpam refuses; slpam-audit warns of it with TEXT, and has no error
#   strict TEXT [SERVICE]         libpam lets the login in; slpam-audit has an error, with TEXT
#   loops in|out [SERVICE]        an include loop. A libpam that sets it no limit says so when the
#                                 program runs out of open files first, and crashes when it runs out of
#                                 stack; slpam-audit has an error for the loop. One that does says so
#                                 however little stack there is, and it is as for `check`
#
# Which of the two this libpam is, is asked of it first (`limited`), and so
# is what the cases that depend on it expect.
#
# libpam runs with limits set here, not with those of the machine or the
# container, since a loop is where they decide what it does.
#
# `warns` and `strict` are the differences slpam-audit(8) documents.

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

# $1 the service, $2 open files, $3 KiB of stack. The answer in $says, how stackapp ended in $ended.
login() {
	says=$(ulimit -S -c 0 -n "$2" -s "$3" && echo "$1 -" | chroot "$c" /stackapp 2>/dev/null)
	ended=$?
	says=$(echo "$says" | cut -d' ' -f2)
}
look() {
	n=$((n + 1))
	login "$1" 1024 8192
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
nobody() {
	look "${2:-svc}"
	[ "$says" != in ] || differs "the case expects a refusal or a crash"
	[ -n "$errors" ] || differs "slpam-audit has no error"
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

loops() {
	if [ "$limited" = yes ]; then
		login "${2:-svc}" 1024 256
		[ "$ended $says" = "0 $1" ] || differs "and with little stack ends with $ended"
		check "$@"
		return
	fi
	look "${2:-svc}"
	[ "$1" = "$says" ] || differs "the case expects '$1'"
	printf '%s\n' "$errors" | grep -q 'an include loop' || differs "slpam-audit has no error for the loop"
	login "${2:-svc}" 1024 256
	[ "$ended" = 139 ] || differs "and with little stack ends with $ended, not with a crash"
	rm -rf "$c"
}

fresh baseline; w /etc/pam.d/svc "$LOGIN
$SESSION"; check in

# Whether libpam sets includes a limit: with little stack a loop is the end of one that does not.
fresh probe; w /etc/pam.d/svc "auth include svc"
login svc 1024 256
case $ended in
0) limited=yes ;;
139) limited=no ;;
*) echo "FAIL an include loop with little stack ends with $ended"; exit 1 ;;
esac
rm -rf "$c"

# --- a login service is one whatever its file says ---
fresh typo-in-pam_slinit; w /etc/pam.d/sshd "$LOGIN
session required pam_slnit.so
session required pam_permit.so"; check out sshd
fresh typo-in-an-unknown-service; w /etc/pam.d/svc "$LOGIN
session required pam_slnit.so
session required pam_permit.so"; check out
fresh typo-in-a-type; w /etc/pam.d/sshd "auth required pam_nothere.so
account required pam_permit.so
session required pam_permit.so
sesion optional pam_slinit.so"; check out sshd
fresh no-pam_slinit-line; w /etc/pam.d/sshd "auth required pam_nothere.so
account required pam_permit.so
session required pam_permit.so"; check out sshd
fresh typo-in-an-auth-module; w /etc/pam.d/login "auth required pam_unlx.so
account required pam_permit.so
session required pam_permit.so"; check out login
fresh through-system-login; w /etc/pam.d/kiosk "auth include system-login
account include system-login
session required pam_permit.so"; w /etc/pam.d/system-login "auth required pam_unlx.so
$LOGIN
$SESSION"; check out kiosk
fresh no-login-service; w /etc/pam.d/svc "auth required pam_nothere.so
account required pam_permit.so
session required pam_permit.so"; warns 'pam_nothere.so is not installed: libpam refuses every login'
fresh not-a-method; w /etc/pam.d/login-smartcard-fallback "auth required pam_unlx.so
account required pam_permit.so
$SESSION"; w /etc/pam.d/login "$LOGIN
$SESSION"; check out login-smartcard-fallback
fresh the-only-method; w /etc/pam.d/gdm-smartcard "auth required pam_nothere.so
account required pam_permit.so
$SESSION"; check out gdm-smartcard
fresh one-more-method; w /etc/pam.d/gdm-smartcard "auth required pam_nothere.so
account required pam_permit.so
$SESSION"; w /etc/pam.d/gdm-password "$LOGIN
$SESSION"; warns 'pam_nothere.so is not installed: libpam refuses every login' gdm-smartcard

# --- fragments ---
fresh fragment-pam_slinit-missing; gone "$M/pam_slinit.so"; w /etc/pam.d/svc "$LOGIN
session optional pam_permit.so
session include frag"; w /etc/pam.d/frag "-session optional pam_slinit.so"
look frag; [ -z "$errors" ] || differs "slpam-audit judges the fragment by itself"; check in
fresh fragment-jumped-into; w /etc/pam.d/svc "$LOGIN
session [success=1 default=ignore] pam_permit.so
session include frag
session required pam_permit.so"; w /etc/pam.d/frag "session [default=1] pam_nothere.so
session optional pam_slinit.so"
look frag; [ -z "$errors" ] || differs "slpam-audit judges the fragment by itself"; check in
fresh fragment-broken; w /etc/pam.d/svc "$LOGIN
session include frag"; w /etc/pam.d/frag "session required pam_nothere.so
$SESSION"; check out
fresh service-that-is-included; w /etc/pam.d/svc "$LOGIN
$SESSION
session required pam_nothere.so"; w /etc/pam.d/svc2 "auth include svc
account include svc
session required pam_permit.so"; check out
fresh login-that-is-included; w /etc/pam.d/su "auth required pam_nothere.so
session required pam_permit.so"; w /etc/pam.d/svc "auth sufficient pam_permit.so
auth include su
account required pam_permit.so
$SESSION"; check out su

# --- @include, which only Debian's libpam knows ---
fresh at-include; w /etc/pam.d/svc "@include common
account required pam_permit.so
$SESSION"; w /etc/pam.d/common "auth required pam_permit.so"; check any
fresh at-include-first-of-sshd; w /etc/pam.d/sshd "@include common
session required pam_permit.so"; w /etc/pam.d/common "$LOGIN"; check any sshd

# --- a type a service has no lines of ---
fresh no-session-line-other-denies; w /etc/pam.d/login "auth include system-login
account include system-login"; w /etc/pam.d/system-login "$LOGIN
$SESSION"; check out login
fresh no-session-line-no-other; w /etc/pam.d/login "$LOGIN"; gone /etc/pam.d/other; check out login
fresh no-session-line-other-permits; w /etc/pam.d/login "$LOGIN"; w /etc/pam.d/other "$SESSION"; check in login
fresh session-include-empty; w /etc/pam.d/login "$LOGIN
session include empty"; w /etc/pam.d/empty "# nothing"; gone /etc/pam.d/other; check out login
fresh no-auth-line; w /etc/pam.d/svc "account required pam_permit.so
$SESSION"; gone /etc/pam.d/other; warns 'no auth line'
fresh no-auth-line-login; w /etc/pam.d/login "account required pam_permit.so
$SESSION"; check out login
fresh no-account-line-login; w /etc/pam.d/login "auth required pam_permit.so
$SESSION"; check out login

# --- a service whose file is a link to nothing ---
fresh login-dangling; w /etc/pam.d/svc "$LOGIN
$SESSION"; ln -s /etc/authselect/login "$c/etc/pam.d/login"; check out login
fresh login-dangling-and-no-other; gone /etc/pam.d/other; w /etc/pam.d/svc "$LOGIN
$SESSION"; ln -s nowhere "$c/etc/pam.d/login"; check out login
fresh login-links-to-itself; ln -s login "$c/etc/pam.d/login"; check out login
fresh login-dangling-and-other-permits; w /etc/pam.d/other "$LOGIN
$SESSION"; ln -s nowhere "$c/etc/pam.d/login"; check in login
fresh every-file-dangling; gone /etc/pam.d/other
for s in login sshd su sudo other; do ln -s nowhere "$c/etc/pam.d/$s"; done; check out login
fresh dangling-and-no-login; ln -s nowhere "$c/etc/pam.d/svc"; warns 'a link that leads nowhere'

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
(printf '\177ELF\001\001\001'; tail -c +8 "$c$M/pam_permit.so") > "$c$M/pam_bad.so"
# musl does not look at the class, and loads this one, which no compiler makes.
login svc 1024 8192
if [ "$says" = in ]; then strict 'pam_bad.so is'; else check out; fi
# What a full disk or an interrupted copy leaves. libpam refuses, or the program is killed: nobody logs in.
damaged() {
	usable "$1" pam_bad.so
	cp "$c$M/pam_permit.so" "$c$M/pam_bad.so"
	size=$(stat -c %s "$c$M/pam_bad.so")
}
damaged module-cut-in-half; truncate -s $((size / 2)) "$c$M/pam_bad.so"; nobody
damaged module-cut-at-a-page; truncate -s 4096 "$c$M/pam_bad.so"; nobody
damaged module-half-zeroes; truncate -s 4096 "$c$M/pam_bad.so"; truncate -s "$size" "$c$M/pam_bad.so"; nobody
damaged module-header-only; truncate -s 64 "$c$M/pam_bad.so"; nobody
damaged module-header-and-zeroes; truncate -s 64 "$c$M/pam_bad.so"; truncate -s "$size" "$c$M/pam_bad.so"; nobody
damaged module-large-and-zeroes; truncate -s 0 "$c$M/pam_bad.so"; truncate -s 65M "$c$M/pam_bad.so"; nobody
# Without its section headers it loads all the same; and so does a large one.
damaged module-without-its-end; truncate -s "$(od -An -t u8 -j 40 -N 8 "$c$M/pam_bad.so" | tr -d ' ')" "$c$M/pam_bad.so"
check in
damaged module-large; truncate -s 65M "$c$M/pam_bad.so"; check in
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
usable module-session-in-its-librarys-library pam_fronts.so; check in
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
fresh masked-by-dev-null; w /usr/lib/pam.d/svc "$LOGIN
$SESSION"; mkdir -p "$c/dev"; mknod "$c/dev/null" c 1 3 2>/dev/null; ln -s /dev/null "$c/etc/pam.d/svc"
if [ -c "$c/dev/null" ]; then warns 'reads nothing here'; else echo "skipped $name: no mknod"; rm -rf "$c"; fi
fresh masked-by-a-directory; w /usr/lib/pam.d/svc "$LOGIN
$SESSION"; mkdir "$c/etc/pam.d/svc"; warns 'reads nothing here'
fresh login-masked; w /usr/lib/pam.d/login "$LOGIN
$SESSION"; mkdir "$c/etc/pam.d/login"; check out login
fresh dangling-link-in-etc; w /usr/lib/pam.d/svc "$LOGIN
$SESSION"; ln -s /nonexistent "$c/etc/pam.d/svc"; check in
fresh upper-case; w /etc/pam.d/Svc "$LOGIN
$SESSION"; warns 'in lower case' Svc
fresh upper-case-beside; w /etc/pam.d/SVC "auth required pam_nothere.so
$SESSION"; w /etc/pam.d/svc "$LOGIN
$SESSION"; look SVC
if [ "$says" != in ] || [ -n "$errors" ]; then differs "slpam-audit judges the file no one opens"; fi; rm -rf "$c"

# --- includes in includes ---
nested() {
	fresh "${1#@}-$2-deep"; w /etc/pam.d/svc "${3-auth }$1 n1
account required pam_permit.so
$SESSION"
	for i in $(seq 1 $(($2 - 1))); do w "/etc/pam.d/n$i" "${3-auth }$1 n$((i + 1))"; done
	w "/etc/pam.d/n$2" "auth required pam_permit.so"
}
nested include 15; check in
if [ "$limited" = yes ]; then
	nested include 16; check out
	nested include 60; check out
	nested include 120; check out
else
	nested include 16; check in
	nested include 60; check in
	nested include 120; strict 'not checked further'
fi
nested @include 15 ''; check any
nested @include 16 ''; check any
nested substack 15; check in
nested substack 16; check out
fresh include-itself; w /etc/pam.d/svc "auth include svc
$LOGIN
$SESSION"; loops out
fresh loop-of-two; w /etc/pam.d/svc "$LOGIN
$SESSION
session include n1"; w /etc/pam.d/n1 "session include n2"; w /etc/pam.d/n2 "session include n1"; loops out
fresh loop-on-password; w /etc/pam.d/svc "$LOGIN
$SESSION
password include svc"; loops in
fresh loop-in-other; w /etc/pam.d/svc "$LOGIN
$SESSION"; w /etc/pam.d/other "auth include other"; look other
printf '%s\n' "$errors" | grep -q 'an include loop\|nest deeper' || differs "slpam-audit has no error for the loop"
login svc 1024 256
if [ "$limited" = yes ]; then want="0 in"; else want="139 "; fi
[ "$ended $says" = "$want" ] || differs "and svc with little stack ends with $ended, not as '$want'"; rm -rf "$c"
fresh loop-with-a-substack; w /etc/pam.d/svc "auth sufficient pam_permit.so
auth substack svc
account required pam_permit.so
$SESSION"; check in
fresh loop-after-sufficient; w /etc/pam.d/svc "auth sufficient pam_permit.so
auth include svc
account required pam_permit.so
$SESSION"; loops in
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
echo "ok: this libpam limits how deep includes nest: $limited"
echo "ok: $n systems judged alike by libpam and slpam-audit, or as slpam-audit(8) says"
