#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Reads `sshd -T` output on stdin and says whether it lets a client
(AcceptEnv) or ~/.ssh/environment (PermitUserEnvironment) set one of the
XDG_* variables pam_slinit.so reads: "unsafe:<names>" or "safe".

Patterns are matched as sshd matches them (match.c: only '*' and '?',
and for PermitUserEnvironment a comma list with '!' negation and entries
of at most 1022 characters), not with fnmatch, which knows brackets and
backslashes sshd does not.
"""

import sys

GUARDED = ["XDG_SESSION_CLASS", "XDG_SESSION_TYPE", "XDG_SESSION_DESKTOP", "XDG_SEAT",
           "XDG_VTNR", "XDG_AREA", "XDG_SESSION_INHIBIT", "XDG_SESSION_INHIBIT_WHY"]


def match_pattern(s, p):
    if not p:
        return not s
    if p[0] == "*":
        while p and p[0] == "*":
            p = p[1:]
        if not p:
            return True
        return any(match_pattern(s[i:], p) for i in range(len(s) + 1))
    if not s:
        return False
    if p[0] != "?" and p[0] != s[0]:
        return False
    return match_pattern(s[1:], p[1:])


def match_pattern_list(s, patterns):
    positive = False
    for sub in patterns.split(","):
        negated = sub.startswith("!")
        if negated:
            sub = sub[1:]
        if len(sub) >= 1023:
            return 0
        if match_pattern(s, sub):
            if negated:
                return -1
            positive = True
    return 1 if positive else 0


hits = set()
for line in sys.stdin.buffer.read().decode("latin1").splitlines():
    key, _, value = line.partition(" ")
    key = key.lower()  # OpenSSH 10 prints them as sshd_config(5) spells them
    if key == "acceptenv":
        hits |= {g for g in GUARDED if match_pattern(g, value)}
    elif key == "permituserenvironment" and value != "no":
        hits |= set(GUARDED) if value == "yes" else \
            {g for g in GUARDED if match_pattern_list(g, value) == 1}
print("unsafe:" + ",".join(sorted(hits)) if hits else "safe")
