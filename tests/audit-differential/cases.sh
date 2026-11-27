#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# Builds the case trees for run.sh under $1 (which must not exist yet).
# Each svc stack ends with pam_slinit.so; the question for every case is
# whether libpam reads `pam_env.so user_readenv=1` ahead of it, and
# whether slpam-audit says so. Most of these are layouts slpam-audit once
# got wrong.
set -e
mkdir "$1"
cd "$1"
TAIL='-session optional pam_slinit.so
session required pam_permit.so'
mk(){ mkdir -p "$1/etc/pam.d"; printf '%s\n' "$2" > "$1/etc/pam.d/svc"; }
mk 00-baseline "session required pam_env.so user_readenv=1
$TAIL"
mk 01-hash-after-backslash "session optional pam_permit.so \\ # see below
session required pam_env.so user_readenv=1
$TAIL"
mk 02-blank-in-continuation "session required pam_env.so \\

    user_readenv=1
$TAIL"
mk 03-comment-in-continuation "session required pam_env.so \\
# enable per-user env
    user_readenv=1
$TAIL"
mk 04-bracket-glued-arg "session required pam_env.so [x]user_readenv=1
$TAIL"
mk 05-bracket-glued-control "session [default=ok]pam_env.so user_readenv=1
$TAIL"
mk 06-bracket-type "[session] required pam_env.so user_readenv=1
$TAIL"
mk 07-bracket-module "session required [pam_env.so] user_readenv=1
$TAIL"
mk 08-bracket-include "session [include] envstack
$TAIL"
mk 09-atinclude-upper "@INCLUDE envstack
$TAIL"
mk 10-dash-atinclude "-@include envstack
$TAIL"
mk 11-bracket-atinclude "[@include] envstack
$TAIL"
mk 12-dup-arg "session required pam_env.so user_readenv=0 user_readenv=1
$TAIL"
pad=$(python3 -c "
head='session optional pam_permit.so'
s=head+' '*(1023-len(head))
print(s+'session required pam_env.so user_readenv=1')")
mk 13-long-line "$pad
$TAIL"
mk 14-glued-include "session include[envstack]
$TAIL"
for c in 08-bracket-include 09-atinclude-upper 10-dash-atinclude 11-bracket-atinclude 14-glued-include; do
        printf 'session required pam_env.so user_readenv=1\n' > $c/etc/pam.d/envstack
done
mkdir -p 15-other-fallback/etc/pam.d
printf 'auth required pam_permit.so\n' > 15-other-fallback/etc/pam.d/svc
printf "session required pam_env.so user_readenv=1\n$TAIL\n" > 15-other-fallback/etc/pam.d/other
mkdir -p 16-other-auth-combo/etc/pam.d
printf 'auth required pam_env.so user_readenv=1\n' > 16-other-auth-combo/etc/pam.d/svc
printf "auth required pam_permit.so\n$TAIL\n" > 16-other-auth-combo/etc/pam.d/other
mkdir -p 17-nul/etc/pam.d
printf 'session required pam_env.so \\\0junk\n  user_readenv=1\n%s\n' "$TAIL" > 17-nul/etc/pam.d/svc
mk 18-cr "session required pam_env.so user_readenv=1"$'\r'"
$TAIL"
mk 19-backslash-tab "session required pam_env.so \\"$'\t'"
  user_readenv=1
$TAIL"
mk 20-formfeed-sep "session"$'\f'"required pam_env.so user_readenv=1
$TAIL"
