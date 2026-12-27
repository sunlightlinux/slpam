#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Which libpam slpam-audit goes by, since that says where modules are, and
# what it says when there is none to go by. The libpams here are the
# stand-in modules' headers with the one string that counts after them.
#
# Usage: libpam.sh path/to/slpam-audit

audit=${1:?usage: libpam.sh path/to/slpam-audit}
here=$(cd "$(dirname "$0")" && pwd)
standin=$here/missing-module/root/usr/lib/security/pam_permit.so
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0

# A system whose login needs pam_unix.so and pam_slinit.so, neither installed yet.
fresh() {
	name=$1 r=$work/$(echo "$1" | tr ' ' -)
	mkdir -p "$r/etc/pam.d" "$r/usr/bin"
	printf '%s required pam_unix.so\n' auth account session > "$r/etc/pam.d/login"
}
# object MACHINE FILE: a shared object for x86_64, aarch64 or loongarch64.
object() {
	case $1 in x86_64) m='\076\000' ;; aarch64) m='\267\000' ;; loongarch64) m='\002\001' ;; esac
	mkdir -p "$(dirname "$2")"
	# shellcheck disable=SC2059
	{ head -c 18 "$standin"; printf "$m"; tail -c +21 "$standin"; } > "$2"
}
# libpam MACHINE DIR: one in DIR that looks in DIR/security.
libpam() {
	object "$1" "$r$2/libpam.so.0"
	printf '\000%s/security/\000' "$2" >> "$r$2/libpam.so.0"
	mkdir -p "$r$2/security"
}
# expect STATUS [TEXT]: the exit status, and what is said, or that nothing is.
expect() {
	out=$("$audit" --root "$r" --quiet)
	rc=$?
	if [ "$rc" != "$1" ] || case $out in *"${2-}"*) [ -z "${2-}" ] && [ -n "$out" ] ;; *) true ;; esac; then
		echo "FAIL $name: exit status $rc, want $1${2:+ and '$2'}"
		printf '%s\n' "$out" | sed 's/^/    /'
		fail=$((fail + 1))
	fi
}

fresh "a machine the audit has no name for"
libpam loongarch64 /usr/lib/loongarch64-linux-gnu
expect 1 "pam_unix.so is not installed"
object loongarch64 "$r/usr/lib/loongarch64-linux-gnu/security/pam_unix.so"
expect 0

fresh "arm64 with an amd64 libpam beside its own"
libpam x86_64 /usr/lib64
libpam aarch64 /usr/lib
object aarch64 "$r/usr/bin/login"
object aarch64 "$r/usr/lib/security/pam_unix.so"
expect 0
object x86_64 "$r/usr/lib/security/pam_unix.so"
expect 1 "another kind of machine"

fresh "the same two and no program"
libpam x86_64 /usr/lib/x86_64-linux-gnu
libpam aarch64 /usr/lib/aarch64-linux-gnu
object aarch64 "$r/usr/lib/aarch64-linux-gnu/security/pam_unix.so"
expect 0
"$audit" --root "$r" | grep -q "note: of the libpams here" ||
	{ echo "FAIL $name: the choice is not said"; fail=$((fail + 1)); }

# Void has the dynamic linker in /usr/lib, named like Debian's directories.
fresh "a dynamic linker in the directory of libraries"
libpam x86_64 /usr/lib
object x86_64 "$r/usr/lib/security/pam_unix.so"
object x86_64 "$r/usr/lib/ld-linux-x86-64.so.2"
expect 0
ln -s ld-linux-x86-64.so.2 "$r/usr/lib/ld-linux-x86-64.so.1"
name="and a link to it"
expect 0

fresh "a libpam for no program here"
libpam x86_64 /usr/lib
object x86_64 "$r/usr/lib/security/pam_unix.so"
object aarch64 "$r/usr/bin/login"
expect 0 "warning: this libpam is for another kind"

fresh "the libpam for the programs cut short and another in order"
libpam x86_64 /usr/lib64
truncate -s 200 "$r/usr/lib64/libpam.so.0"
libpam aarch64 /usr/lib
object aarch64 "$r/usr/lib/security/pam_unix.so"
object x86_64 "$r/usr/bin/login"
expect 1 "/usr/lib64/libpam.so.0:0: error: libpam is cut short"
object aarch64 "$r/usr/bin/login"
expect 0 "/usr/lib64/libpam.so.0:0: warning: libpam is cut short"

fresh "a second libpam where Debian looks last"
libpam x86_64 /usr/lib
libpam x86_64 /usr/lib/x86_64-linux-gnu
object x86_64 "$r/usr/bin/login"
object x86_64 "$r/usr/lib/x86_64-linux-gnu/security/pam_unix.so"
expect 0

# Everything there but a libpam to go by.
broken() {
	fresh "$1"
	libpam x86_64 /usr/lib
	object x86_64 "$r/usr/bin/login"
	object x86_64 "$r/usr/lib/security/pam_unix.so"
	rm "$r/usr/lib/libpam.so.0"
}
broken "libpam cut short"
head -c 200 "$standin" > "$r/usr/lib/libpam.so.0"
expect 1 "/usr/lib/libpam.so.0:0: error: libpam is cut short"
broken "libpam empty"
: > "$r/usr/lib/libpam.so.0"
expect 1 "error: libpam is not a shared object"
broken "libpam a link to nothing"
ln -s libpam.so.0.85.1 "$r/usr/lib/libpam.so.0"
expect 1 "error: libpam is a link that leads nowhere"
broken "libpam a directory"
mkdir "$r/usr/lib/libpam.so.0"
expect 1 "error: libpam is not a regular file"
broken "libpam without its strings"
cp "$standin" "$r/usr/lib/libpam.so.0"
expect 0 "warning: this libpam does not say where"
broken "no libpam"
expect 0 "/etc/pam.d:0: warning: no libpam.so.0 was found"
rm -r "$r/usr/lib/security"
name="no libpam and no modules"
expect 0 "modules were not checked"

fresh "a copy of /etc"
expect 0
"$audit" --root "$r" | grep -q "note: no libpam.so.0 was found under the root: modules were not checked" ||
	{ echo "FAIL $name: it is not said that modules were not checked"; fail=$((fail + 1)); }

# What Linux-PAM changed in 1.6, told by what is in the library.
#
# file NAME LINES: a system whose login has these auth lines, \n between them.
file() {
	fresh "$1"
	libpam x86_64 /usr/lib
	mv "$r/usr/lib/libpam.so.0" "$r/libpam"
	object x86_64 "$r/usr/bin/login"
	for m in unix slinit deny; do object x86_64 "$r/usr/lib/security/pam_$m.so"; done
	{ printf '%b\n' "$2"; printf '%s required pam_unix.so\n' account session; } > "$r/etc/pam.d/login"
	case=$name
}
# reads KIND STATUS [TEXT]: with the strings of a libpam from before 1.6, or since, or with neither.
reads() {
	name="$case, $1"
	{
		cat "$r/libpam"
		case $1 in
		before) printf '%s\000' getline __fgets_chk 'maximum level of substacks reached' \
			'expecting jump number' ;;
		since) printf '%s\000' __getdelim 'maximum level of inclusions reached' \
			'expecting jump number' 'expecting smaller jump number' ;;
		esac
	} > "$r/usr/lib/libpam.so.0"
	shift
	expect "$@"
}
file "includes 16 deep" 'auth include n1'
i=1
while [ $i -le 15 ]; do echo "auth include n$((i + 1))" > "$r/etc/pam.d/n$i"; i=$((i + 1)); done
echo 'auth required pam_unix.so' > "$r/etc/pam.d/n16"
reads before 0
reads since 1 "n15:1: error: includes nest deeper than 15"
reads neither 1 "n15:1: error: includes nest deeper than 15"
rm "$r/etc/pam.d/n16"
echo 'auth required pam_unix.so' > "$r/etc/pam.d/n15"
case="includes 15 deep"
for kind in before since neither; do reads $kind 0; done
file "a loop past a sufficient line" 'auth sufficient pam_unix.so\nauth include login'
reads before 1 "login:2: error: an include loop: libpam follows it"
reads since 0 "login:2: warning: includes nest deeper than 15"
reads neither 1 "login:2: error: an include loop: Linux-PAM before 1.6"
file "a jump of 2147483648 lines and more" 'auth [default=4294967295] pam_unix.so'
reads before 0
reads since 1 "login:1: error: libpam cannot read the control 'default=4294967295'"
reads neither 1 "login:1: error: libpam cannot read the control 'default=4294967295'"
file "a jump of 4294967297 lines" 'auth [default=4294967297] pam_unix.so\nauth required pam_unix.so'
reads before 1 "login:1: error: libpam refuses every login"
reads since 1 "login:1: error: libpam cannot read the control"
file "a comment in a continuation" 'auth required pam_unix.so \\\n# not installed\nauth required pam_no.so'
reads before 0
reads since 1 "login:3: error: pam_no.so is not installed"
reads neither 1 "login:3: error: pam_no.so is not installed"
file "a blank line in a continuation" 'auth \\\n\nrequired pam_unix.so'
reads before 0
reads since 1 "login:1: error: no control and no module"
reads neither 1 "login:1: error: no control and no module"
file "a line of 1050 bytes" "auth required pam_unix.so $(printf '%1020s' '')auth"
reads before 1 "login:1: warning: a line longer than 1023 bytes: libpam reads what follows as"
reads since 0
reads neither 1 "login:1: warning: a line longer than 1023 bytes: Linux-PAM before 1.6, if"
file "a line that ends the buffer" "auth required pam_unix.so$(printf '%997s' '')\\\nx\nauth required pam_unix.so"
reads before 1 "login:1: error: a line here runs past a 1024-byte buffer: libpam stops"
reads since 0
reads neither 1 "login:1: error: a line here runs past a 1024-byte buffer: Linux-PAM before 1.6, if"
file "a jump of 2147483647 lines" 'auth [success=ok default=2147483647] pam_unix.so'
for kind in before since neither; do reads $kind 0; done

[ "$fail" -eq 0 ] || exit 1
echo "ok: the libpam to go by, and none"
