#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# While files are renamed anywhere on the machine, the kernel may refuse to
# resolve a ".." under --root (openat2(2), EAGAIN). The audit must not
# report the file as missing for it. Usage: renames.sh path/to/slpam-audit

audit=${1:?usage: renames.sh path/to/slpam-audit}
command -v python3 >/dev/null 2>&1 || { echo "skip: no python3"; exit 0; }
here=$(dirname "$0")
work=$(mktemp -d) || exit 2
python3 -c '
import os, sys
os.chdir(sys.argv[1])
open("a", "w").close()
while True:
    os.rename("a", "b")
    os.rename("b", "a")' "$work" &
renamer=$!
trap 'kill "$renamer"; wait "$renamer" 2>/dev/null; rm -rf "$work"' EXIT
while [ ! -e "$work/a" ] && [ ! -e "$work/b" ]; do kill -0 "$renamer" || exit 2; done

wrong=0 n=0
while [ "$n" -lt 200 ]; do
	"$audit" --root "$here/root-symlinks/root" 2>&1 | grep -q 'does not exist' && wrong=$((wrong + 1))
	n=$((n + 1))
done
if [ "$wrong" != 0 ]; then
	echo "FAIL: a file that is there was reported missing in $wrong of $n audits during renames"
	exit 1
fi
echo "ok: --root while files are renamed"
