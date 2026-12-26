#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# libslinit-login against libelogind, on the same records: a fixture tree
# is mounted over /run/systemd in a private user and mount namespace, and
# tests/lib/differential asks both libraries every question about it.
# Any line that differs is a difference a program would see.
#
#   tests/lib/differential.sh /path/to/libelogind.so.0
#
# The fixture is written to look like slinit-logind's records and then
# to go wrong in the ways a parser can: quoting, empty and missing
# fields, duplicates, CRLF, lists that do not line up, files that are not
# records. Needs unprivileged user namespaces.

set -eu

elogind=${1:?usage: differential.sh LIBELOGIND}
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../.." && pwd)
ours=$top/lib/libslinit-login.so.0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cc -O1 -Wall -Wextra -include stdbool.h -o "$tmp/differential" "$here/differential.c" -ldl
fx=$tmp/fx
mkdir -p "$fx/sessions" "$fx/users" "$fx/seats" "$fx/machines"

cat > "$fx/sessions/c1" <<'EOF'
# This is private data. Do not parse.
UID=1000
USER=alice
ACTIVE=1
STATE=active
REMOTE=0
SEAT=seat0
TTY=tty2
VTNR=2
SERVICE=sddm
TYPE=wayland
CLASS=user
DESKTOP=KDE
LEADER=1234
REALTIME=1700000000
MONOTONIC=0
EOF
printf 'UID=1001\r\nACTIVE=yes\r\nSTATE=online\r\nREMOTE=true\r\nREMOTE_HOST="host with space"\r\nREMOTE_USER='"'"'bob $x'"'"'\r\nTYPE=tty\r\nCLASS=greeter\r\n' > "$fx/sessions/c2"
cat > "$fx/sessions/c3" <<'EOF'
UID=
ACTIVE=
STATE=
REMOTE=
SEAT=
VTNR=abc
TYPE=   x11
CLASS=user
DISPLAY=:0
DESKTOP="GNOME"
SERVICE=a\
b
EOF
cat > "$fx/sessions/c4" <<'EOF'
UID=4294967295
ACTIVE=2
REMOTE=maybe
VTNR=99999999999
TTY="unterminated
EOF
printf 'UID=1002\nACTIVE=1\nSTATE=closing\nTYPE=unspecified\n' > "$fx/sessions/c5"
: > "$fx/sessions/c6"
# Numbers, each in a form one parser takes and another refuses.
n=20
for v in 010 0 00 +1 -1 ' 1' 0x10 0b11 0o17 08 1.0 4294967296 18446744073709551616 '1 2'; do
        printf 'UID="%s"\nVTNR="%s"\n' "$v" "$v" > "$fx/sessions/c$n"
        n=$((n + 1))
done
# Blanks are a value, nothing at all is none.
printf 'UID=1000\nACTIVE="  "\nSTATE=" "\nSEAT="\t"\nTTY=""\nTYPE="" ""\nCLASS=""x\nSERVICE=\\\n\n' > "$fx/sessions/c40"
# Quotes, escapes and blanks where they change what is read.
cat > "$fx/sessions/c41" <<'EOF'
SEAT="a" b
TTY=a"b"
TYPE="a"'b'"c"  
CLASS=a\ \ 
SERVICE='a\b' "c\d\"e" 
DISPLAY="a" # b
REMOTE_USER=a'b
REMOTE_HOST=a #b
STATE=a \
 b  
DESKTOP="" x ""
EOF
printf 'SEAT=a\\\r\nTTY="a\\\r\n"\nTYPE=a\\\nCLASS=x\nSERVICE=a  \\' > "$fx/sessions/c42"
# Not UTF-8, or with a NUL in it: refused, but not for what is no assignment.
n=50
for v in '\303\251' '\377' '\303' '\200' '\300\257' '\340\200\257' '\355\240\200' '\357\277\277' \
         '\357\267\220' '\360\237\220\247' '\364\220\200\200' '\370\210\200\200\200' 'a\0b'; do
        printf "ACTIVE=1\nUSER=$v\nUID=1000\n" > "$fx/sessions/c$n"
        n=$((n + 1))
done
printf 'US\351R=x\nACTIVE=1\n' > "$fx/sessions/c70"
printf '# \377\n\377\nACTIVE=1\n' > "$fx/sessions/c71"
printf '# \0\nACTIVE=1\n' > "$fx/sessions/c72"
printf 'ACTIVE="\001\177"\n' > "$fx/sessions/c73"
echo 'UID=7' > "$fx/sessions/.#c7tmp"
echo 'UID=8' > "$fx/sessions/c8~"
echo 'UID=9' > "$fx/sessions/c9.bak"
mkdir "$fx/sessions/c10"

cat > "$fx/users/1000" <<'EOF'
NAME=alice
STATE=active
STOPPING=no
RUNTIME=/run/user/1000
DISPLAY=c1
SESSIONS=c1 c5 c1
ACTIVE_SESSIONS=c1
ONLINE_SESSIONS=c1 c5
SEATS=seat0
ACTIVE_SEATS=seat0
ONLINE_SEATS=seat0 seat0
EOF
printf 'NAME=bob\nSTATE=online\nSESSIONS=c2\nACTIVE_SESSIONS=\nDISPLAY=\n' > "$fx/users/1001"
printf 'STATE=\nSESSIONS="c3   c4"\n' > "$fx/users/1002"
echo 'STATE=lingering' > "$fx/users/0"
printf 'STATE=active\nSESSIONS="  "\nSEATS="\t\n"\nDISPLAY=" "\n' > "$fx/users/1003"
echo 'STATE=active' > "$fx/users/010"
echo 'x' > "$fx/users/notauid"
echo 'x' > "$fx/users/4294967295"

cat > "$fx/seats/seat0" <<'EOF'
IS_SEAT0=1
CAN_MULTI_SESSION=1
CAN_TTY=1
CAN_GRAPHICAL=1
ACTIVE=c1
ACTIVE_UID=1000
SESSIONS=c1 c2 c5
UIDS=1000 1001 1000
EOF
printf 'CAN_TTY=no\nCAN_GRAPHICAL=\nSESSIONS=c3 c4\nUIDS=1002\n' > "$fx/seats/seat1"
printf 'CAN_TTY=on\nCAN_GRAPHICAL=x\nACTIVE=c3\nSESSIONS=\nUIDS=abc\n' > "$fx/seats/seat2"
printf 'ACTIVE_UID=1000\n' > "$fx/seats/seat3"
: > "$fx/seats/seat4"
printf 'ACTIVE=\nACTIVE_UID=\nSESSIONS="  "\nUIDS="  "\n' > "$fx/seats/seat5"
printf 'ACTIVE=c1\nACTIVE_UID=01000\nSESSIONS=c1\nUIDS=01000\n' > "$fx/seats/seat6"

printf 'CLASS=vm\nNETIF=2 3 4\n' > "$fx/machines/vm1"
printf 'CLASS=container\nNETIF=1 x\n' > "$fx/machines/ct1"
printf 'NAME=noclass\n' > "$fx/machines/nc"
printf 'CLASS=vm\nNETIF="0x10 07 +2"\n' > "$fx/machines/if1"
printf 'CLASS=\nNETIF=\n' > "$fx/machines/if5"
printf 'CLASS=vm\nNETIF=2147483648\n' > "$fx/machines/if2"
printf 'CLASS=vm\nNETIF=-1\n' > "$fx/machines/if3"
printf 'CLASS=vm\nNETIF=0\n' > "$fx/machines/if4"
echo 'x' > "$fx/machines/unit:vm1.scope"
echo 'x' > "$fx/machines/-dash"
echo 'x' > "$fx/machines/bad..name"

# Records this library answers differently on purpose, because slinit-logind
# does not write them (docs/LIBSLINIT-LOGIN.md), and every line in which it
# does.
ex=$tmp/ex
mkdir -p "$ex/sessions" "$ex/users" "$ex/seats" "$ex/machines"
printf 'UID=1000\nUID=1002\nACTIVE=0\nACTIVE=1\nSTATE=closing\n' > "$ex/sessions/twice"
printf 'UID=1000\nACTIVE=0\nTYPE=x\001\nCLASS=\033user\n' > "$ex/sessions/control"
printf '%s\n' UID=1000 ACTIVE=1 'DESKTOP="a\\x41"' > "$ex/sessions/escape1"
printf '%s\n' UID=1000 ACTIVE=1 'DESKTOP="a\\q"' > "$ex/sessions/escape2"
printf 'ACTIVE=c1\nACTIVE=c2\nACTIVE_UID=0\nSESSIONS=c1 c2\n' > "$ex/seats/s"
cat > "$tmp/exceptions" <<'EOF'
< sd_session_get_desktop(escape1) = 0 "aA"
> sd_session_get_desktop(escape1) = 0 "a\x41"
< sd_session_get_desktop(escape2) = -22
> sd_session_get_desktop(escape2) = 0 "a\q"
< sd_session_get_type(control) = 0 "x?"
< sd_session_get_class(control) = 0 "?user"
> sd_session_get_type(control) = -74
> sd_session_get_class(control) = -74
< sd_session_is_active(twice) = 1
> sd_session_is_active(twice) = -74
< sd_session_get_uid(twice) = 0 1002
> sd_session_get_uid(twice) = -74
< sd_seat_get_active(s) = 0 c2 0
< sd_seat_get_active(s, session only) = 0
< sd_seat_get_sessions(s) = 2 n=2 [c1 c2] uids
> sd_seat_get_active(s) = -74
> sd_seat_get_active(s, session only) = -74
> sd_seat_get_sessions(s) = -117 n=0
EOF

run() {
        unshare -rm sh -c 'mount --bind "$1" /run/systemd && exec "$2" "$3"' sh "${2:-$fx}" "$tmp/differential" "$1"
}

# The journal writer and sd-daemon: what reaches syslog and NOTIFY_SOCKET.
runj() {
        mkdir -p "$tmp/j"
        unshare -rm "$tmp/differential" -j "$tmp/j" "$1"
}

status=0
for mode in run runj; do
        # libelogind says on stderr which records are not UTF-8.
        $mode "$elogind" > "$tmp/elogind.$mode" 2> "$tmp/stderr" || {
                cat "$tmp/stderr" >&2
                exit 1
        }
        $mode "$ours" > "$tmp/ours.$mode"
        lines=$(wc -l < "$tmp/elogind.$mode")
        if diff -u "$tmp/elogind.$mode" "$tmp/ours.$mode"; then
                echo "differential ($mode): $lines lines, all the same as libelogind's"
        else
                echo "differential ($mode): differs from libelogind (above: - libelogind, + ours)" >&2
                status=1
        fi
done
run "$elogind" "$ex" | tr '\001\033' '??' | sort > "$tmp/elogind.ex"
run "$ours" "$ex" | tr '\001\033' '??' | sort > "$tmp/ours.ex"
diff "$tmp/elogind.ex" "$tmp/ours.ex" | grep '^[<>]' | sort > "$tmp/found"
sort "$tmp/exceptions" > "$tmp/expected"
if diff -u "$tmp/expected" "$tmp/found"; then
        echo "differential (exceptions): differs from libelogind in the $(wc -l < "$tmp/expected") lines it should"
else
        echo "differential (exceptions): not the differences expected (above: - expected, + found)" >&2
        status=1
fi
exit $status
