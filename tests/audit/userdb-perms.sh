#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# A user record others may write: pam_slinit.so does not use it, and
# slpam-audit says so. Git keeps no such mode, so the tree is copied and
# the mode set here. Usage: userdb-perms.sh path/to/slpam-audit

audit=${1:?usage: userdb-perms.sh path/to/slpam-audit}
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cp -a "$here/userdb-records/root" "$work/root"
chmod 0666 "$work/root/etc/userdb/alice.user"
out=$("$audit" --root "$work/root" 2>&1)
case $out in
*"/etc/userdb/alice.user:0: error: user record: writable by others;"*)
	echo "ok: a record others may write is reported" ;;
*)
	echo "FAIL: a world-writable record was not reported:"
	printf '%s\n' "$out" | sed 's/^/    /'
	exit 1 ;;
esac
