# Per-user settings with systemd user records

`pam_slinit.so` reads the same JSON user records `pam_systemd` reads,
and applies the same fields at login. On Sunlight there is no userdbd
and no homed: a record is a file you write. This page is the practical
side; `man pam_slinit`, "USER RECORDS", is the reference, and
[DESIGN.md](DESIGN.md) says where the module differs from `pam_systemd`
and why.

## Where the file goes

`/etc/userdb/<user>.user`, one file per user: a regular file of at most
1 MiB, owned by root and writable by nobody else:

```sh
install -d -m 0755 /etc/userdb
install -m 0644 /dev/stdin /etc/userdb/alice.user <<'EOF'
{
        "userName": "alice",
        "uid": 1000,
        "umask": 23,
        "environment": [ "EDITOR=vi" ],
        "emailAddress": "alice@example.org",
        "timeZone": "Europe/Bucharest",
        "preferredLanguage": "ro_RO.UTF-8",
        "additionalLanguages": [ "en_US.UTF-8" ],
        "niceLevel": 5,
        "resourceLimits": {
                "RLIMIT_NOFILE": { "cur": 4096, "max": 8192 },
                "RLIMIT_CORE": { "cur": 0, "max": null }
        }
}
EOF
```

The module also looks in `/run/userdb`, `/run/host/userdb`,
`/usr/local/lib/userdb` and `/usr/lib/userdb`, in that order; the first
file found for the user is the one used, so a package can ship a record
in `/usr/lib/userdb` and the administrator override it in `/etc/userdb`.

`userName` must be the user's name. `uid` is optional; if it is given and
is not the uid in `/etc/passwd`, the record is not used, unless this
machine's `binding` or a matching `perMachine` section says otherwise. If it
is not a uid at all (`"1000"` is a string), or only such a section or
`binding` gives another uid, only what the record restricts is applied:
see [below](#when-the-uid-cannot-be-checked).

An account that `/etc/passwd` has under two names can have one record: list
the other name in `aliases`, give the `uid`, and link the file
(`ln -s alice.user /etc/userdb/al.user`). With a `realm`, `name@realm` is
the user too, for `userName` and for the aliases. slinit-logind knows a
record only by `userName`: for the other names it does not read
`stopDelayUSec` and `killProcesses`.

## What it sets, at each login

| Field | Effect |
|---|---|
| `umask` | The login's umask: a string is octal, `"027"`; a number is JSON's decimal, `23` for the same. |
| `environment` | `NAME=value` strings, exported into the session. |
| `emailAddress` | `EMAIL`. |
| `timeZone` | `TZ=:<zone>`, if `/usr/share/zoneinfo/<zone>` is installed. |
| `preferredLanguage`, `additionalLanguages` | `LANG`, and `LANGUAGE` when there are more, if the first is an installed locale. A name has letters, digits and `_.-@` only, fewer than 128. |
| `niceLevel` | The nice level, -20 to 19. |
| `resourceLimits` | `RLIMIT_*` limits, each `{"cur": n, "max": n}`, `null` for infinity. |
| `capabilityBoundingSet`, `capabilityAmbientSet` | An array of capability names (one name alone may be a string), in place of the module's `default-capability-*` arguments. An empty array is no capability at all. |
| `disposition` | `regular`, `system`, `intrinsic`, ...: with the uid, decides the session class picked (`user-light` for a system user's text session, and so on). |
| `defaultArea` | The area to log into when the login names none (`~/Areas/<area>`). |

They apply also when the session could not be registered and the login goes
on without one (`optional`).

`login`, `sshd` and the display managers keep what the module sets for the
shell they start; slpam's integration suite checks it through `login -f`
and `ssh`.

Fields slpam does not read are ignored, so a record written for systemd
works unchanged. Two more are the login daemon's, as in systemd:
slinit-logind (4.11.0 and later) reads `stopDelayUSec`, how long the user's
service manager outlives their last session, and `killProcesses`, whether
what a session leaves running is stopped at its end, from the same file.
The per-user slice limits systemd-logind takes from a record (`memoryMax`
and the like) are not applied by either.

## One machine differently

A `perMachine` array holds sections that apply only where they match:

```json
"perMachine": [
        { "matchHostname": "build-box", "niceLevel": 10 },
        { "matchMachineId": "0123456789abcdef0123456789abcdef", "timeZone": "UTC" }
]
```

`matchHostname` and `matchMachineId` (a string or an array), and
`matchNotHostname` and `matchNotMachineId`: a section applies when any
of its conditions holds, and its fields replace the top level's. A machine
ID is written as in `/etc/machine-id` or as a UUID, with dashes. A field
set to `null` there clears it. A section's `uid` is the one that is
compared with `/etc/passwd` where the section applies, and the `uid`
systemd-homed notes for this machine under `binding` goes over both.
slpam reads `emailAddress` and `disposition` from the top level only: in a
section they are ignored, without a warning.

`status`, like `binding`, has an object for each machine under its
machine ID. This machine's `defaultArea` there goes over the others, and
its `aliases` count too. Nothing else is read from either.

## When the uid cannot be checked

The `uid` is what ties a record to the account, and a record that cannot be
tied to it grants nothing. What it takes away stays taken away, or a typo in
`uid` would give the user back every capability. So a record has only its
restrictions applied, and one warning is logged, when

- the `uid` is not a uid: a string, a negative number, a fraction, 65535 or
  one past 32 bits. That is the `uid` in effect on this machine: the top
  level's, or the one a matching section or this machine's `binding` puts
  over it;
- a matching section or this machine's `binding` gives another uid than
  `/etc/passwd`, and the top level gives none, the right one or one that is
  not a uid.

A readable `uid` at the top level that is another account's, and that nothing
said of this machine corrects, is a record of another account: a former owner
of the name, say. It is not used at all, as in earlier releases. A record that has the
user only as an alias, or as `name@realm`, is not used without the right uid
either.

| Field | In such a record |
|---|---|
| `capabilityBoundingSet` | Taken from the module's `default-capability-bounding-set=`, if any: what neither has not is gone. |
| `capabilityAmbientSet` | Raises nothing. Takes from the module's `default-capability-ambient-set=`, or without one from what is ambient already (`pam_cap`): what it does not name is lowered. |
| `umask` | Its bits are added to the umask in force. |
| `resourceLimits` | Each value applies where it is below the one in force. |
| `niceLevel` | Applies above 0 (a lower priority). |
| `environment`, `emailAddress`, `timeZone`, `preferredLanguage`, `additionalLanguages` | Not applied: nothing is exported. |
| `defaultArea` | Not applied: it names a home and a runtime directory. |
| `disposition` | Not applied: a class is neither more nor less than another. The uid in `/etc/passwd` decides it. |

## Check it before anyone logs in

```sh
slpam-audit
```

reports a record the module would not use (an error: not root's,
writable by others, not JSON, another user's, a uid that is not passwd's),
one it would take only the restrictions from (an error too), each field it
would leave out (a warning), and a time zone that is not installed. On an installer's target, `slpam-audit --root
/mnt` reads that system's `/etc/machine-id` and hostname for the
`perMachine` sections.

## See what was applied

Add `debug` to the module's line in `/etc/pam.d` and log in once:

```
user record /etc/userdb/alice.user applies
umask 0027 from the user record
EDITOR=vi from the user record
EMAIL=alice@example.org from the user record
TZ=:Europe/Bucharest from the user record
```

A record or a field that cannot be used is logged at `warning` without
`debug`; the login goes on without it. [TROUBLESHOOTING.md](TROUBLESHOOTING.md)
lists the messages.
