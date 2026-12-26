#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# While files are renamed anywhere on the machine, the kernel may refuse to
# resolve a ".." under --root (openat2(2), EAGAIN). The audit must report
# what it reports on a quiet machine. And where the kernel never answers
# anything else, it must not report at all, but exit 2.
# Usage: renames.sh path/to/slpam-audit

audit=${1:?usage: renames.sh path/to/slpam-audit}
command -v python3 >/dev/null 2>&1 || { echo "skip: no python3"; exit 0; }
tree=$(dirname "$0")/root-symlinks/root
work=$(mktemp -d) || exit 2
trap 'rm -rf "$work"' EXIT
"$audit" --root "$tree" > "$work/quiet" 2>&1

# For a minute at most, should nothing stop it.
python3 -c '
import os, sys, time
os.chdir(sys.argv[1])
open("a", "w").close()
end = time.monotonic() + 60
while time.monotonic() < end:
    os.rename("a", "b")
    os.rename("b", "a")' "$work" &
renamer=$!
trap 'kill "$renamer" 2>/dev/null; wait "$renamer" 2>/dev/null; rm -rf "$work"' EXIT
while [ ! -e "$work/a" ] && [ ! -e "$work/b" ]; do kill -0 "$renamer" || exit 2; done

wrong=0 n=0
while [ "$n" -lt 200 ]; do
	"$audit" --root "$tree" > "$work/busy" 2>&1
	cmp -s "$work/quiet" "$work/busy" || { wrong=$((wrong + 1)); cp "$work/busy" "$work/wrong"; }
	n=$((n + 1))
done
if [ "$wrong" != 0 ]; then
	echo "FAIL: $wrong of $n reports changed during renames"
	diff "$work/quiet" "$work/wrong" | sed 's/^/    /'
	exit 1
fi

# A seccomp filter that answers EAGAIN to openat2 (437 everywhere), and lets
# the rest through. Exit status 77: this kernel or container takes no filter.
python3 -c '
import ctypes, errno, os, struct, sys
code = b"".join(struct.pack("=HBBI", *i) for i in (
    (0x20, 0, 0, 0), (0x15, 0, 1, 437), (0x06, 0, 0, 0x00050000 | errno.EAGAIN), (0x06, 0, 0, 0x7fff0000)))
text = ctypes.create_string_buffer(code)
prog = ctypes.create_string_buffer(struct.pack("@HP", 4, ctypes.addressof(text)))
libc = ctypes.CDLL(None)
if libc.prctl(38, 1, 0, 0, 0) or libc.prctl(22, 2, ctypes.byref(prog), 0, 0):
    sys.exit(77)
os.execv(sys.argv[1], sys.argv[1:])' "$audit" --root "$tree" > "$work/out" 2> "$work/err"
rc=$?
if [ "$rc" = 77 ]; then
	echo "skip: no seccomp filter for the kernel that never answers"
elif [ "$rc" != 2 ] || [ -s "$work/out" ] || ! grep -q 'while files are being renamed' "$work/err"; then
	echo "FAIL: exit $rc, want 2 and no report, where openat2 only says EAGAIN"
	sed 's/^/    /' "$work/out" "$work/err"
	exit 1
fi
echo "ok: --root while files are renamed"
