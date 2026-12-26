#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# slpam-audit against libpam itself. For every tree from cases.sh, libpam
# (through tests/e2e/pamapp, with pam_setcred then pam_open_session) and
# slpam-audit read the same /etc/pam.d. ~/.pam_environment sets XDG_SEAT,
# so whether libpam read user_readenv=1 shows in the PAM environment. The
# audit must report an error exactly when libpam did.
#
# Then what whole stacks do to a login: fails.txt, migrate.txt, and random
# ones from stacks.py.
#
# Run as root in a throwaway container — it writes /root/.pam_environment:
#
#   docker run --rm -v "$PWD:/src:ro" ubuntu:24.04 sh -c '... ; \
#       cp -a /src /w && cd /w && make && tests/audit-differential/run.sh'
#
# LIBPAM=/opt/pam runs the stacks (not the rest) against the libpam and
# modules installed there, such as an unpatched Linux-PAM 1.5.3 built with
# --prefix=/opt/pam --libdir=/opt/pam/lib: Debian's differs from what Void
# and Sunlight ship in what a jump does to pam_setcred(). STACKS and SEED
# set how many random stacks there are and which.
#
# What it shows is specific to the libpam it runs against (Ubuntu's has
# Debian's @include patch; the audit follows that patch).

set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
[ "$(id -u)" = 0 ] || { echo "run.sh writes /root/.pam_environment: run it as root, in a container" >&2; exit 2; }
[ -x "$root/tools/slpam-audit" ] || { echo "run.sh: build tools/slpam-audit first" >&2; exit 2; }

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
# Whether a login goes through at all: libpam's answer to stackapp.c on one
# side, an error from the audit on the other. Each line of fails.txt is a
# layout in which only pam_permit.so and pam_deny.so are installed; the
# stacks it leaves out are `required pam_permit.so`. The pam_slinit.so
# MODDIR is the directory of libpam's own modules. The pam_slinit.so
# line, optional, missing and first, makes the service one whose logins the
# audit answers for, and changes nothing for libpam.
if [ -n "${LIBPAM:-}" ]; then
	moddir=$LIBPAM/lib/security debian=
	cc -O1 "$here/stackapp.c" -o "$work/stackapp" -L"$LIBPAM/lib" -Wl,-rpath,"$LIBPAM/lib" -lpam || exit 2
else
	debian=$([ -e /etc/debian_version ] && echo debian)
	moddir=$(dirname "$(find /usr/lib /usr/lib64 -name pam_permit.so 2>/dev/null | head -1)")
	cc -O1 "$here/stackapp.c" -o "$work/stackapp" -lpam || exit 2
fi
# $1 the tree, $2 its stack, with \n between lines.
tree() {
	mkdir -p "$1/etc/pam.d" "$1/usr/lib/security" "$1$moddir"
	for dir in /usr/lib/security "$moddir"; do
		: > "$1$dir/pam_permit.so"
		: > "$1$dir/pam_deny.so"
	done
	[ -z "$debian" ] || : > "$1/etc/debian_version"
	{
		printf -- '-session optional pam_slinit.so\n'
		case $2 in auth*) ;; *) echo 'auth required pam_permit.so' ;; esac
		printf '%b\n' "$2"
		case $2 in account*) ;; *) echo 'account required pam_permit.so' ;; esac
		case $2 in *session*) ;; *) echo 'session required pam_permit.so' ;; esac
	} > "$1/etc/pam.d/svc"
	echo 'session requisite pam_nothere.so' > "$1/etc/pam.d/inner-die"
	printf 'session sufficient pam_permit.so\nsession required pam_nothere.so\n' > "$1/etc/pam.d/inner-done"
	echo 'auth required pam_permit.so' > "$1/etc/pam.d/inner-permit"
	echo 'auth required pam_nothere.so' > "$1/etc/pam.d/inner-missing"
	: > "$1/etc/pam.d/inner-empty"
}
# Whether libpam lets a login through the tree's svc.
libpam_says() { echo "svc -" | "$work/stackapp" "$1/etc/pam.d" 2>/dev/null | cut -d' ' -f2; }

fails_n=0
while IFS='|' read -r name stack; do
	# Only Debian's libpam knows @include.
	case $debian$stack in debian*) ;; *@include*) continue ;; esac
	fails_n=$((fails_n + 1))
	c="$work/fails/$name"
	tree "$c" "${stack//MODDIR/$moddir}"
	libpam=$(libpam_says "$c")
	if "$root/tools/slpam-audit" --root "$c" --quiet 2>/dev/null | grep -q ': error: .*[[ ]svc[],]'; then
		audit=out
	else
		audit=in
	fi
	if [ "$libpam" != "$audit" ]; then
		echo "FAIL $name: libpam lets a login $libpam, slpam-audit says $audit"
		fail=$((fail + 1))
	fi
done < "$here/fails.txt"

# --migrate where pam_slinit.so is not installed: a diff exactly when
# libpam lets a login through the file as the diff leaves it.
migrate_n=0
while IFS='|' read -r name stack; do
	migrate_n=$((migrate_n + 1))
	c="$work/migrate/$name"
	tree "$c" "$stack"
	: > "$c/usr/lib/security/pam_elogind.so"
	cp -a "$c" "$c.after"
	sed -i 's/pam_elogind/pam_slinit/' "$c.after/etc/pam.d/svc"
	libpam=$(libpam_says "$c.after")
	if [ -n "$("$root/tools/slpam-audit" --root "$c" --migrate 2>/dev/null)" ]; then audit=in; else audit=out; fi
	if [ "$libpam" != "$audit" ]; then
		echo "FAIL --migrate $name: libpam lets a login $libpam after it, slpam-audit says $audit"
		fail=$((fail + 1))
	fi
done < "$here/migrate.txt"

# And random stacks, where the audit's reasons are checked too.
cc -O1 -shared -fPIC "$here/pam_answers.c" -o "$moddir/pam_answers.so" || exit 2
# shellcheck disable=SC2086
python3 "$here/stacks.py" "$work/stacks" "$root/tools/slpam-audit" "$work/stackapp" "${STACKS:-300}" \
	"${SEED:-1}" $debian || fail=$((fail + 1))
rm -f "$moddir/pam_answers.so"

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
echo "ok: $migrate_n changes by --migrate refused exactly when libpam would let nobody in after them"
[ "$sshd_n" -gt 0 ] && echo "ok: $sshd_n sshd_config layouts read alike by sshd and slpam-audit ($sshd_skipped that sshd refuses, skipped)"
exit 0
