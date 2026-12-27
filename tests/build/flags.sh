#!/bin/sh
# What the Makefile does with the flags a caller passes. Each case builds
# into a directory of its own with CPPFLAGS or LDFLAGS set, and reads the
# compile lines make ran or the object that came out. `make test-build`
# runs it; CC and MAKE are read from the environment.
set -u
cd "$(dirname "$0")/../.." || exit 1
MAKE=${MAKE:-make}
CC=${CC:-cc}
# Only what a case sets itself: not what the outer make or the shell had.
unset MAKEFLAGS MFLAGS MAKEOVERRIDES MAKELEVEL CFLAGS CPPFLAGS LDFLAGS LDLIBS

tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
failed=0

fail() {
	echo "FAIL: $*" >&2
	failed=1
}

# build NAME=VALUE...: all three outputs, under $tmp.
build() {
	"$MAKE" -B CC="$CC" MODULE="$tmp/pam_slinit.so" AUDIT="$tmp/slpam-audit" \
		LIB="$tmp/libslinit-login.so.0" "$@" all >"$tmp/log" 2>&1
}

# A _FORTIFY_SOURCE level in CPPFLAGS is the caller's choice, and the
# default CFLAGS must not set another after it.
fortify() {
	how=$1
	if ! { [ "$how" = argument ] && build CPPFLAGS=-D_FORTIFY_SOURCE=3; } &&
		! { [ "$how" = environment ] && (export CPPFLAGS=-D_FORTIFY_SOURCE=3; build); }; then
		cat "$tmp/log" >&2
		fail "CPPFLAGS in the $how: the build failed"
		return
	fi
	if grep -q 'FORTIFY_SOURCE.*redefined' "$tmp/log"; then
		grep -m1 'FORTIFY_SOURCE.*redefined' "$tmp/log" >&2
		fail "CPPFLAGS in the $how: _FORTIFY_SOURCE is defined twice"
	fi
	if grep -q -- '-D_FORTIFY_SOURCE=2' "$tmp/log"; then
		fail "CPPFLAGS=-D_FORTIFY_SOURCE=3 in the $how: the Makefile still passes level 2"
	fi
}
fortify argument
fortify environment

# Without one, all three are built with level 2.
if ! build; then
	cat "$tmp/log" >&2
	fail "the default build failed"
elif [ "$(grep -c -- '-D_FORTIFY_SOURCE=2' "$tmp/log")" != 3 ]; then
	fail "the default build does not pass _FORTIFY_SOURCE=2 on its three compile lines"
fi

# Position independence is slpam-audit's hardening, and an LDFLAGS may not
# take it away; `make check` is what says so.
if ! build LDFLAGS=-no-pie; then
	cat "$tmp/log" >&2
	fail "LDFLAGS=-no-pie: the build failed"
elif ! "$MAKE" CC="$CC" MODULE="$tmp/pam_slinit.so" AUDIT="$tmp/slpam-audit" \
	LDFLAGS=-no-pie check >"$tmp/log" 2>&1; then
	grep -v '^ ' "$tmp/log" >&2
	fail "LDFLAGS=-no-pie: make check"
fi

# CFLAGS and LDFLAGS from the environment, and a make run by make, as the
# end-to-end tests run one: the inner one must be given what the caller
# set, not that with the outer one's own flags added.
nested() {
	"$MAKE" --no-print-directory CC="$CC" \
		--eval "nested: ; \$(MAKE) -B MODULE=$tmp/pam_slinit.so USERDB_ROOT=/nowhere $tmp/pam_slinit.so" \
		nested >"$tmp/log" 2>&1
}
if ! (export LDFLAGS=-Wl,-O1; nested); then
	grep -v '^ ' "$tmp/log" >&2
	fail "LDFLAGS in the environment: a make run by make failed"
fi
if ! (export CFLAGS='-O1 -Werror'; nested); then
	grep -v '^ ' "$tmp/log" >&2
	fail "CFLAGS in the environment: a make run by make failed"
fi

[ "$failed" = 0 ] && echo "flags: all cases pass"
exit "$failed"
