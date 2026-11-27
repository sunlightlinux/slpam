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
if [ "$fail" -ne 0 ]; then
	echo "$fail of $n layouts read differently"
	exit 1
fi
echo "ok: $n layouts read alike by libpam and slpam-audit"
