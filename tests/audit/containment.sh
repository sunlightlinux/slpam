#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# What slpam-audit touches with --root: nothing outside it, and nothing in
# it that is not a file to read. A link leads to a file under the root, or
# nowhere; without openat2(), which sees to that, there is no audit; and a
# FIFO where a file belongs is not opened, which a writer waiting at it
# would notice.
#
# Usage: containment.sh path/to/slpam-audit

audit=${1:?usage: containment.sh path/to/slpam-audit}
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
writers=
# shellcheck disable=SC2317,SC2329  # by the trap
cleanup() {
	for p in $writers; do kill "$p" 2>/dev/null; done
	rm -rf "$work"
}
trap cleanup EXIT
fail=0
wrong() { echo "FAIL $*"; fail=$((fail + 1)); }

# --- sshd's Include, through a link that is absolute on the target ---
r=$work/include
mkdir -p "$r/etc/pam.d" "$r/etc/ssh/$(basename "$work").d" "$work/outside"
printf 'auth required pam_permit.so\naccount required pam_permit.so\nsession required pam_permit.so\n' > "$r/etc/pam.d/svc"
printf 'UsePAM yes\nInclude /etc/ssh/conf.d/*.conf\n' > "$r/etc/ssh/sshd_config"
ln -s "/etc/ssh/$(basename "$work").d" "$r/etc/ssh/conf.d"
echo 'AcceptEnv XDG_*' > "$r/etc/ssh/$(basename "$work").d/a.conf"
"$audit" --root "$r" --quiet | grep -q "conf.d/a.conf:1: error: AcceptEnv" ||
	wrong "Include through an absolute link: the file under the root is not checked"
# The same name on this machine is not what is included.
rm "$r/etc/ssh/conf.d" "$r/etc/ssh/$(basename "$work").d/a.conf"
echo 'AcceptEnv XDG_*' > "$work/outside/b.conf"
ln -s "$work/outside" "$r/etc/ssh/conf.d"
out=$("$audit" --root "$r" --quiet) || wrong "Include through a link to outside: $out"
[ -z "$out" ] || wrong "Include through a link to outside: $out"

# --- no openat2() ---
"${CC:-cc}" "$here/no_openat2.c" -o "$work/no_openat2" || exit 1
r=$work/link
mkdir -p "$r/etc/pam.d"
echo 'auth outside-control outside-module/' > "$work/secret"
ln -s "$work/secret" "$r/etc/pam.d/login"
echo 'auth required pam_permit.so' > "$r/etc/pam.d/svc"
out=$("$work/no_openat2" "$audit" --root "$r" 2>&1)
rc=$?
if [ "$rc" = 100 ]; then
	echo "skipped: no seccomp here: $out"
else
	[ "$rc" = 2 ] || wrong "without openat2 the exit status is $rc"
	case $out in *outside-*) wrong "without openat2 the report has words from outside the root: $out" ;; esac
	case $out in *openat2*) ;; *) wrong "without openat2 the message is: $out" ;; esac
fi

# --- a FIFO where a file belongs ---
r=$work/fifo
mkdir -p "$r/etc/pam.d" "$r/etc/ssh" "$r/etc/userdb" "$r/usr/lib/security"
echo 'auth required pam_fifo.so' > "$r/etc/pam.d/svc"
echo '{"userName":"u"}' > "$r/etc/userdb/u.user"
for f in etc/pam.d/login etc/ssh/sshd_config etc/passwd etc/hostname etc/machine-id etc/userdb/v.user \
	usr/lib/libpam.so.0 usr/lib/security/pam_fifo.so; do
	mkfifo "$r/$f"
	(exec 3> "$r/$f"; : > "$work/released-$(basename "$f")") &
	writers="$writers $!"
done
sleep 1
timeout 20 "$audit" --root "$r" >/dev/null 2>&1
[ $? != 124 ] || wrong "a FIFO holds the audit"
sleep 1
for f in "$work"/released-*; do
	[ ! -e "$f" ] || wrong "a FIFO was opened: ${f##*/released-}"
done

[ "$fail" -eq 0 ] || exit 1
echo "ok: --root keeps to files under the root"
