#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# slpam-audit against libpam itself. For every tree from cases.sh, libpam
# (through tests/e2e/pamapp, with pam_setcred then pam_open_session) and
# slpam-audit read the same /etc/pam.d. ~/.pam_environment sets XDG_SEAT,
# so whether libpam read user_readenv=1 shows in the PAM environment. The
# audit must report an error exactly when libpam did.
#
# Run as root in a throwaway container — it writes /root/.pam_environment:
#
#   docker run --rm -v "$PWD:/src:ro" ubuntu:24.04 sh -c '... ; \
#       cp -a /src /w && cd /w && make && tests/audit-differential/run.sh'
#
# What it shows is specific to the libpam it runs against (Ubuntu's has
# Debian's @include patch; the audit follows that patch).

set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
[ "$(id -u)" = 0 ] || { echo "run.sh writes /root/.pam_environment: run it as root, in a container" >&2; exit 2; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cc -O1 "$root/tests/e2e/pamapp.c" -o "$work/pamapp" -lpam || exit 2
printf 'XDG_SEAT DEFAULT=evil\n' > /root/.pam_environment
bash "$here/cases.sh" "$work/cases" >/dev/null

fail=0 n=0
for c in "$work"/cases/*; do
	name=$(basename "$c")
	n=$((n + 1))
	"$work/pamapp" root "$c/etc/pam.d" "$work/report" --setcred 1 >/dev/null 2>&1
	if grep -q '^env XDG_SEAT=evil' "$work/report"; then libpam=reads; else libpam=clean; fi
	if "$root/tools/slpam-audit" --root "$c" --quiet 2>/dev/null | grep -q 'error: pam_env.so user_readenv=1'; then
		audit=reads
	else
		audit=clean
	fi
	if [ "$libpam" != "$audit" ]; then
		echo "FAIL $name: libpam $libpam, slpam-audit $audit"
		fail=$((fail + 1))
	fi
done
# sshd_config, against sshd itself where it is installed: `sshd -T` prints
# the configuration sshd would use. The audit must call a file unsafe
# exactly when that lets a client or ~/.ssh/environment set one of the
# XDG_* variables pam_slinit.so reads.
sshd_n=0
if [ -x /usr/sbin/sshd ]; then
	mkdir -p /run/sshd
	[ -e /etc/ssh/ssh_host_ed25519_key ] || ssh-keygen -A >/dev/null
	while IFS= read -r -d '' layout; do
		sshd_n=$((sshd_n + 1))
		c="$work/sshd$sshd_n"
		mkdir -p "$c/etc/pam.d" "$c/etc/ssh"
		printf 'session optional pam_slinit.so\n' > "$c/etc/pam.d/sshd"
		printf '%b' "$layout" > "$c/etc/ssh/sshd_config"
		effective=$(/usr/sbin/sshd -T -f "$c/etc/ssh/sshd_config" 2>/dev/null) || {
			echo "FAIL sshd layout $sshd_n: sshd refuses it"; fail=$((fail + 1)); continue; }
		sshd=$(printf '%s\n' "$effective" | python3 -c '
import fnmatch, sys
guarded = ["XDG_SESSION_CLASS", "XDG_SESSION_TYPE", "XDG_SESSION_DESKTOP", "XDG_SEAT",
           "XDG_VTNR", "XDG_AREA", "XDG_SESSION_INHIBIT", "XDG_SESSION_INHIBIT_WHY"]
unsafe = False
for line in sys.stdin:
    key, _, value = line.strip().partition(" ")
    if key == "acceptenv":
        unsafe |= any(fnmatch.fnmatchcase(g, value) for g in guarded)
    elif key == "permituserenvironment" and value != "no":
        unsafe |= value == "yes" or any(fnmatch.fnmatchcase(g, p) for g in guarded
                                        for p in value.split(","))
print("unsafe" if unsafe else "safe")')
		if "$root/tools/slpam-audit" --root "$c" --quiet 2>/dev/null | grep -q 'sshd_config.*error'; then
			audit=unsafe
		else
			audit=safe
		fi
		if [ "$sshd" != "$audit" ]; then
			echo "FAIL sshd layout $sshd_n ($(printf '%b' "$layout" | tr '\n' '|')): sshd $sshd, slpam-audit $audit"
			fail=$((fail + 1))
		fi
	done < <(printf '%s\0' \
		'AcceptEnv LANG LC_*\n' \
		'AcceptEnv XDG_*\n' \
		'AcceptEnv LANG XDG_SEAT\n' \
		'AcceptEnv = XDG_VTNR\n' \
		'AcceptEnv=XDG_AREA\n' \
		'acceptenv "XDG_SESSION_CLASS"\n' \
		'AcceptEnv *\n' \
		'AcceptEnv XDG_?EAT\n' \
		'AcceptEnv XDG_RUNTIME_DIR\n' \
		'PermitUserEnvironment yes\n' \
		'PermitUserEnvironment = yes\n' \
		'PermitUserEnvironment=yes\n' \
		'PermitUserEnvironment no\n' \
		'PermitUserEnvironment LANG,TZ\n' \
		'PermitUserEnvironment LANG,XDG_*\n' \
		'# AcceptEnv XDG_*\nAcceptEnv LANG\n' \
		'AcceptEnv LANG # XDG_SEAT\n' \
		'AcceptEnv\tXDG_SEAT\n')
fi

if [ "$fail" -ne 0 ]; then
	echo "$fail layouts read differently"
	exit 1
fi
echo "ok: $n pam.d layouts read alike by libpam and slpam-audit"
[ "$sshd_n" -gt 0 ] && echo "ok: $sshd_n sshd_config layouts read alike by sshd and slpam-audit"
exit 0
