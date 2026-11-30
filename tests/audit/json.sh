#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# slpam-audit --json on every fixture: it must parse as JSON, carry the
# counts the text summary gives, and exit as the text run exits. Then a
# user record whose file name is not UTF-8 (made on a copy; git keeps no
# such name everywhere): still valid JSON, the byte as U+FFFD.
# Usage: json.sh path/to/slpam-audit

audit=${1:?usage: json.sh path/to/slpam-audit}
here=$(cd "$(dirname "$0")" && pwd)
command -v python3 >/dev/null 2>&1 || { echo "skip: no python3"; exit 0; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0
n=0

for dir in "$here"/*/; do
	[ -d "$dir/root" ] || continue
	name=$(basename "$dir")
	args=$(cat "$dir/args")
	case " $args " in *" --migrate "*) continue ;; esac
	n=$((n + 1))
	# shellcheck disable=SC2086
	"$audit" --root "$dir/root" $args >"$work/text" 2>/dev/null
	text_rc=$?
	# shellcheck disable=SC2086
	"$audit" --root "$dir/root" $args --json >"$work/json" 2>/dev/null
	json_rc=$?
	# Exit 2, nothing to audit: no report either way, only the status to compare.
	if [ "$json_rc" = 2 ] && [ "$text_rc" = 2 ]; then
		continue
	fi
	if [ "$text_rc" != "$json_rc" ] ||
		! python3 - "$work/json" "$work/text" <<'PY'
import json, re, sys
d = json.load(open(sys.argv[1]))
text = open(sys.argv[2], errors="replace").read()
m = re.search(r"(\d+) errors?, (\d+) warnings?, (\d+) notes?", text)
if m and [d["errors"], d["warnings"], d["notes"]] != [int(x) for x in m.groups()]:
    sys.exit("counts differ: %r vs %r" % ([d["errors"], d["warnings"], d["notes"]], m.groups()))
for f in d["findings"]:
    assert set(f) == {"file", "line", "level", "message", "services"}, f
    assert f["level"] in ("error", "warning", "note") and isinstance(f["services"], list)
PY
	then
		echo "FAIL $name (exit $json_rc, text $text_rc)"
		fail=$((fail + 1))
	fi
done

cp -a "$here/userdb-records/root" "$work/root"
cp "$work/root/etc/userdb/alice.user" "$work/root/etc/userdb/$(printf 'x\377y').user"
"$audit" --root "$work/root" --json >"$work/json" 2>/dev/null
if ! python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
assert any("�" in f["file"] for f in d["findings"]), d
' "$work/json"; then
	echo "FAIL a file name that is not UTF-8 does not come out as valid JSON"
	fail=$((fail + 1))
fi

[ "$fail" -eq 0 ] || exit 1
echo "ok: --json on $n fixtures and a file name that is not UTF-8"
