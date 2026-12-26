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
# Whether a login goes through at all: libpam's pam_setcred and
# pam_open_session on one side, an error from the audit on the other. Each
# line of fails.txt is a layout; only pam_permit.so is installed.
fails_n=0
while IFS='|' read -r name stack; do
	fails_n=$((fails_n + 1))
	c="$work/fails/$name"
	mkdir -p "$c/etc/pam.d" "$c/usr/lib/security"
	: > "$c/usr/lib/security/pam_permit.so"
	printf 'auth required pam_permit.so\n%b\n' "$stack" > "$c/etc/pam.d/svc"
	"$work/pamapp" root "$c/etc/pam.d" "$work/report" --setcred 1 >/dev/null 2>&1
	if grep -q '^setcred 0$' "$work/report" && grep -q '^open 0$' "$work/report"; then
		libpam=in
	else
		libpam=fails
	fi
	if "$root/tools/slpam-audit" --root "$c" --quiet 2>/dev/null | grep -q ': error: '; then
		audit=fails
	else
		audit=in
	fi
	if [ "$libpam" != "$audit" ]; then
		echo "FAIL $name: libpam $libpam, slpam-audit $audit"
		fail=$((fail + 1))
	fi
done < "$here/fails.txt"

# sshd_config, against sshd itself where it is installed: `sshd -T` prints
# the configuration sshd would use, and sshd_effective.py says whether
# that lets a client or ~/.ssh/environment set one of the XDG_* variables
# pam_slinit.so reads. The audit must call the file unsafe exactly then.
# Layouts are the directories under sshd/: conf is the sshd_config, inc/
# what it includes (also put in /etc/ssh/inc, where `sshd -T -f` resolves
# a relative Include), copt the -C test spec for a Match block. A layout
# sshd refuses to start with is skipped: there is nothing to compare.
sshd_n=0 sshd_skipped=0
if [ -x /usr/sbin/sshd ]; then
	mkdir -p /run/sshd
	[ -e /etc/ssh/ssh_host_ed25519_key ] || ssh-keygen -A >/dev/null
	for layout in "$here"/sshd/*/; do
		name=$(basename "$layout")
		c="$work/sshd/$name"
		mkdir -p "$c/etc/pam.d" "$c/etc/ssh"
		printf 'session optional pam_slinit.so\n' > "$c/etc/pam.d/sshd"
		cp "$layout/conf" "$c/etc/ssh/sshd_config"
		rm -rf /etc/ssh/inc
		if [ -d "$layout/inc" ]; then
			mkdir -p /etc/ssh/inc "$c/etc/ssh/inc"
			cp -a "$layout/inc/." /etc/ssh/inc/
			cp -a "$layout/inc/." "$c/etc/ssh/inc/"
		fi
		copt=
		[ -f "$layout/copt" ] && copt="-C $(cat "$layout/copt")"
		# shellcheck disable=SC2086
		if ! effective=$(cd / && /usr/sbin/sshd -T $copt -f "$c/etc/ssh/sshd_config" 2>/dev/null); then
			sshd_skipped=$((sshd_skipped + 1))
			continue
		fi
		sshd_n=$((sshd_n + 1))
		sshd=$(printf '%s\n' "$effective" | python3 "$here/sshd_effective.py")
		sshd=${sshd%%:*}
		# A warning, not an unsafe file: whether sshd would use PAM at all.
		if printf '%s\n' "$effective" | grep -qx 'usepam yes'; then pam=yes; else pam=no; fi
		if "$root/tools/slpam-audit" --root "$c" --quiet 2>/dev/null | grep -q 'warning: UsePAM'; then
			warned=no
		else
			warned=yes
		fi
		if [ "$pam" != "$warned" ]; then
			echo "FAIL sshd layout $name: sshd usepam $pam, slpam-audit says $warned"
			fail=$((fail + 1))
		fi
		if "$root/tools/slpam-audit" --root "$c" --quiet 2>/dev/null | grep -q '/etc/ssh/.*: error:'; then
			audit=unsafe
		else
			audit=safe
		fi
		if [ "$sshd" != "$audit" ]; then
			echo "FAIL sshd layout $name: sshd $sshd, slpam-audit $audit"
			fail=$((fail + 1))
		fi
	done
	rm -rf /etc/ssh/inc
fi

if [ "$fail" -ne 0 ]; then
	echo "$fail layouts read differently"
	exit 1
fi
echo "ok: $n pam.d layouts read alike by libpam and slpam-audit"
echo "ok: $fails_n stacks fail a login for libpam exactly when slpam-audit reports an error"
[ "$sshd_n" -gt 0 ] && echo "ok: $sshd_n sshd_config layouts read alike by sshd and slpam-audit ($sshd_skipped that sshd refuses, skipped)"
exit 0
