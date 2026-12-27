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
# ones from stacks.py. Last, whole systems: trees.sh.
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
# Every tree the audit reads has the libpam under test in it, since what
# that makes of a file is the question: Ubuntu's knows Debian's @include,
# and Linux-PAM 1.6 reads lines, jumps and nested includes in another way
# than 1.5.3. What a case expects of that is asked of the libpam, never
# taken from the name of a distribution: run it on several.

set -u
# What libpam does with an include loop depends on these: the same ones everywhere.
ulimit -S -c 0 -n 1024 -s 8192 || exit 2
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
[ "$(id -u)" = 0 ] || { echo "run.sh writes /root/.pam_environment: run it as root, in a container" >&2; exit 2; }
[ -x "$root/tools/slpam-audit" ] || { echo "run.sh: build tools/slpam-audit first" >&2; exit 2; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cc -O1 "$root/tests/e2e/pamapp.c" -o "$work/pamapp" -lpam || exit 2
if [ -n "${LIBPAM:-}" ]; then
	cc -O1 "$here/stackapp.c" -o "$work/stackapp" -L"$LIBPAM/lib" -Wl,-rpath,"$LIBPAM/lib" -lpam || exit 2
else
	cc -O1 "$here/stackapp.c" -o "$work/stackapp" -lpam || exit 2
fi
# The libpam a program loads, and the directory of its modules.
libpam_of() { ldd "$1" | sed -n 's/.*libpam\.so\.0 => \([^ ]*\).*/\1/p'; }
modules_of() { strings "$1" 2>/dev/null | sed -n 's|^\(/.*/security\)/$|\1|p' | head -1; }
# The links of a merged /usr that this system has, in the root $1.
lib_links() {
	mkdir -p "$1/usr/lib"
	for l in /lib /lib64 /usr/lib64; do
		if [ -L $l ] && [ ! -e "$1$l" ]; then
			mkdir -p "$1$(dirname "$(readlink -f $l)")"
			ln -s "$(readlink $l)" "$1$l"
		fi
	done
}
# with_libpam TREE LIBPAM MODULE...: those, where that libpam looks for them.
with_libpam() {
	lib_links "$1"
	mkdir -p "$1$(modules_of "$2")"
	cp -L "$2" "$1/usr/lib/libpam.so.0"
	for m in "${@:3}"; do cp "$(modules_of "$2")/pam_$m.so" "$1$(modules_of "$2")/"; done
}
printf 'XDG_SEAT DEFAULT=evil\n' > /root/.pam_environment
bash "$here/cases.sh" "$work/cases" >/dev/null
lib=$(libpam_of "$work/pamapp")
[ -d "$(modules_of "$lib")" ] || { echo "run.sh: $lib does not say where its modules are" >&2; exit 2; }

fail=0 n=0
for c in "$work"/cases/*; do
	name=$(basename "$c")
	n=$((n + 1))
	with_libpam "$c" "$lib" env permit
	cp "$(modules_of "$lib")/pam_permit.so" "$c$(modules_of "$lib")/pam_slinit.so"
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
lib=$(libpam_of "$work/stackapp")
moddir=$(modules_of "$lib")
# $1 the tree, $2 its stack, with \n between lines.
tree() {
	mkdir -p "$1/etc/pam.d"
	with_libpam "$1" "$lib" permit deny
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
	cp "$moddir/pam_permit.so" "$c$moddir/pam_elogind.so"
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
python3 "$here/stacks.py" "$work/stacks" "$root/tools/slpam-audit" "$work/stackapp" "$lib" "$moddir" \
	"${STACKS:-300}" "${SEED:-1}" || fail=$((fail + 1))
rm -f "$moddir/pam_answers.so"

# And whole systems, for where libpam looks for files and modules, and
# which of them it can use. VOID=DIR, a root with Void's libpam and
# libraries, takes those instead of the ones here.
base=$work/base
if [ -n "${VOID:-}" ]; then
	basemod=/usr/lib/security
	mkdir -p "$base/usr"
	cp -a "$VOID/usr/lib" "$base/usr/"
	ln -s usr/lib "$base/lib"
	ln -s usr/lib "$base/lib64"
	ln -s lib "$base/usr/lib64"
	cc -O1 "$here/stackapp.c" -o "$work/stackapp-tree" -lpam || exit 2
else
	basemod=$moddir
	lib_links "$base"
	mkdir -p "$base$basemod"
	for m in permit deny warn nologin; do
		# A libpam built for this test may have been given fewer; they are the same modules.
		[ -e "$moddir/pam_$m.so" ] && from=$moddir || from=$(dirname "$(find /usr/lib -name pam_permit.so | head -1)")
		cp "$from/pam_$m.so" "$base$basemod/"
	done
	{
		ldd "$work/stackapp"
		ldd "$base$basemod"/*.so
	} | grep -o '/[^ ]*' | sed 's/:$//' | grep -v "^$work" | sort -u | while read -r lib; do
		mkdir -p "$base$(readlink -f "$(dirname "$lib")")"
		cp -L "$lib" "$base$lib"
	done
	cp "$work/stackapp" "$work/stackapp-tree"
	# stackapp finds its libpam under /opt, where the audit does not look: there is to be one, and that one.
	if [ -n "${LIBPAM:-}" ]; then
		find "$base" -name libpam.so.0 ! -path "$base$LIBPAM/*" -exec rm {} +
		mkdir -p "$base/usr/lib"
		cp -L "$LIBPAM/lib/libpam.so.0" "$base/usr/lib/"
	fi
fi
mkdir -p "$base/etc"
echo 'root:x:0:0:root:/root:/bin/sh' > "$base/etc/passwd"
# One module that has pam_sm_authenticate() only, one whose session
# functions are in a library it needs, and one where they are in a library
# that one needs.
echo 'int pam_sm_authenticate(void) { return 0; }' > "$work/onlyauth.c"
echo 'int pam_sm_open_session(void) { return 0; }' > "$work/back.c"
echo 'extern int pam_sm_open_session(void); int (*front)(void) = pam_sm_open_session;' > "$work/front.c"
cc -shared -fPIC "$work/onlyauth.c" -o "$base$basemod/pam_onlyauth.so" &&
	cc -shared -fPIC -Wl,-soname,libback.so.1 "$work/back.c" -o "$base/usr/lib/libback.so.1" &&
	cc -shared -fPIC "$work/front.c" "$base/usr/lib/libback.so.1" -o "$base$basemod/pam_front.so" &&
	cc -shared -fPIC -Wl,-soname,libmiddle.so.1 "$work/front.c" "$base/usr/lib/libback.so.1" \
		-o "$base/usr/lib/libmiddle.so.1" &&
	echo 'extern int (*front)(void); int (**fronts)(void) = &front;' > "$work/fronts.c" &&
	cc -shared -fPIC "$work/fronts.c" "$base/usr/lib/libmiddle.so.1" -o "$base$basemod/pam_fronts.so" || exit 2
"$here/trees.sh" "$base" "$basemod" "$work/stackapp-tree" "$root/tools/slpam-audit" || fail=$((fail + 1))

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
	# One built without PAM says no to every UsePAM.
	if (cd / && /usr/sbin/sshd -T -f /dev/null -o UsePAM=yes 2>/dev/null) | grep -qix 'usepam yes'; then
		knows_pam=yes
	else
		knows_pam=no
		echo "skipped whether sshd uses PAM: this one is built without"
	fi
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
		if printf '%s\n' "$effective" | grep -qix 'usepam yes'; then pam=yes; else pam=no; fi
		if "$root/tools/slpam-audit" --root "$c" --quiet 2>/dev/null | grep -q 'warning: UsePAM'; then
			warned=no
		else
			warned=yes
		fi
		if [ $knows_pam = yes ] && [ "$pam" != "$warned" ]; then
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
