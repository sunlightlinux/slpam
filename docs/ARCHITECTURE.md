# How pam_slinit.so is put together

One shared object, two exported functions, and a handful of source files
each of which owns one concern. This page is the map; the reasons behind
the larger decisions (C, libdbus-1, the session lifetime) are in
[DESIGN.md](DESIGN.md).

## The files

| File | Owns | Depends on |
|---|---|---|
| `src/pam_slinit.c` | The two entry points and the *order* of a login: what is done, in what sequence, and what is undone when a step fails. Nothing else. | everything below |
| `src/options.c` | The module's arguments, parsed into `struct slpam_options`. | libc, `caps.c` |
| `src/caps.c` | Capabilities: names and numbers, parsing `default-capability-*-set=`, and applying the bounding and ambient sets with `prctl` (no libcap). | libc only |
| `src/resources.c` | Session resource limits: parsing the `systemd.*` values another module left, by systemd's rules, into `CreateSession` properties. | libc only |
| `src/context.c` | What a session is registered as: the rules `pam_systemd` applies to PAM items before `CreateSession` (cron, ssh, X displays in `PAM_TTY`, defaults for type and class). | libc only |
| `src/login1.c` | The D-Bus client: the bus connection, `CreateSession[WithPIDFD]`, `ReleaseSession`, `Inhibit`. | libdbus-1, PAM (for logging), `unixsock.c` |
| `src/varlink.c` | The Varlink client of `io.systemd.Login`, tried before D-Bus: the socket (non-blocking connect, write and reply deadlines, bounded reply), `CreateSession` with its class retry, `ReleaseSession`, and which outcomes mean "use D-Bus". | libc, PAM (for logging), `varlinkmsg.c`, `unixsock.c` |
| `src/varlinkmsg.c` | The `io.systemd.Login` messages: the two calls, built and escaped, and their replies, read with `json.c` and checked field by field. | libc, `json.c` |
| `src/display.c` | Which VT an X display is on, asked of the X server's socket. | libc, `unixsock.c` |
| `src/unixsock.c` | The unix sockets the module makes itself, on which the kernel is asked to refuse file descriptors. | libc only |
| `src/environment.c` | What the module exports about where the user lives: `HOME`, `XDG_AREA`, `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`, shell credentials. | PAM |
| `src/area.c` | Areas: resolving `~/Areas/<name>` and making `<runtime>/Areas/<name>` safely in a directory the user owns. | libc only |
| `src/marker.c` | The terminal side of the OSC 3008 session markers. | PAM |
| `src/osc.c` | The OSC 3008 sequences, as strings. | libc only |
| `src/pamutil.c` | Reading items and variables, exporting variables, keeping data in the handle. | PAM, libdbus-1 (UTF-8 check) |
| `src/json.c` | A strict JSON reader for systemd's JSON user records (`/etc/userdb`); its header says what it refuses and why. | libc only |
| `src/userrecord.c` | systemd's JSON user records: the fields `pam_systemd` reads, validated field by field, with `perMachine` sections (pure, `slpam_user_record_parse`), and finding and checking the drop-in file (`slpam_user_record_load`). Applying a record is `pam_slinit.c`'s. | libc only |

Beside the module, `tools/slpam-audit.c` is a separate program that
checks `/etc/pam.d` and `sshd_config` for what would make the module
unsafe. It links `options.c` and `caps.c`, so that an argument it reports
as ignored is exactly one the module ignores; it links nothing that talks
to PAM or the bus. How it reads `/etc/pam.d` is `tools/pamconf.c`, three
functions ported from Linux-PAM 1.5.3 and 1.7.4, whose libpam read lines
differently, under Linux-PAM's licence (see
`NOTICE`), because every imitation of that parser was wrong somewhere a
differential test could find. `sshd_config` is read by
`tools/sshconf.c`, four functions ported from OpenSSH 9.6p1 for the same
reason. `tests/audit-differential` checks both against the real readers.
What libpam then makes of a stack, the actions, jumps and substacks, is
`tools/pamstack.c`: handlers in, a verdict out, written from libpam's
behaviour and compared with it by the same tests. `tools/pammod.c` looks
into shared objects without loading them: which functions a module has,
and, from the strings of `libpam.so.0`, where that build looks for modules
and `pam.d` files, whether it is Debian's, and which of the changes of
Linux-PAM 1.6 it has. The files are the audited
system's, so the parser trusts no offset in them and is fuzzed.
`tools/migrate.c` is `--migrate`: the one change a pam.d line needs to
move from `pam_elogind.so` or `pam_systemd.so` to `pam_slinit.so`, kept
pure so it can be tested and fuzzed without a tree.

The library, `libslinit-login.so.0`, is separate from the module too: it
answers the sd-login, sd-daemon and sd-journal writer calls of programs
built against libelogind. `lib/login.c` answers sd-login from
slinit-logind's records, `lib/daemon.c` the sd-daemon protocols slinit
speaks (`NOTIFY_SOCKET`, `LISTEN_FDS`, `WATCHDOG_USEC`), `lib/journal.c`
the journal writer through syslog(3), `lib/util.c` what they share, and
`lib/libslinit-login.sym` the exported symbols and their versions.
[LIBSLINIT-LOGIN.md](LIBSLINIT-LOGIN.md) says what it answers and where
it differs from libelogind.

## The line between them

**Pure where it can be.** `options.c`, `context.c`, `resources.c`,
`osc.c`, `area.c`, `json.c` and `varlinkmsg.c` take no PAM handle and open no bus, nor
do `caps.c`'s parsing and `userrecord.c`'s. That is deliberate: they hold the
rules most easily got subtly wrong, and `make test` exercises them
directly, under ASan and UBSan too, without a PAM stack or a daemon. A
rule that needs testing goes into one of these files, or a new one like
them, rather than into a function that also talks to PAM.

**Effects at the edge.** Everything that touches the PAM handle, the bus,
the terminal or another process is in `login1.c`, `varlink.c`,
`environment.c`, `marker.c`, `display.c` and `pamutil.c`, and `make e2e`
covers it through a real PAM application and a mock
`org.freedesktop.login1`, which also serves `io.systemd.Login` on a
Varlink socket when a test asks it to.

**One place decides the order.** `pam_sm_open_session` reads top to
bottom as the login happens: parse arguments, describe the session,
register it, take the inhibitor lock, export the environment, write the
terminal marker. When a step fails after the session exists, the cleanup
at its `out:` label undoes all of it, and that cleanup lives next to the
sequence it undoes rather than scattered across helpers. A failure
anywhere goes through `out:`, because that is also where the user record
and the capability sets are applied to a login that may go on without a
session.

**Logging belongs to the code that knows why.** `login1.c` logs the
daemon's own error message, because only it has it; the caller decides
what the failure means for the login. The pure files log nothing: they
return a code, or call a warning callback (`slpam_options_warn_fn`).

## What crosses `pam_sm_open_session` → `pam_sm_close_session`

Only what is stored in the PAM handle with `pam_set_data`, under names
that start `slinit.` so that a stack loading both this module and
`pam_systemd` during a migration does not mix them up:

| Name | Holds | Cleaned up by |
|---|---|---|
| `slinit.session-id` | The id of a session *this handle created* (never an existing one) | `release_created()`, at close or on a failed open |
| `slinit.session-varlink` | Set when that session was created over Varlink, so it is released over Varlink | `release_created()`, with the id |
| `slinit.inhibit-fd` | The inhibitor lock | Replacing the entry closes it |
| `slinit.applied` | Which line of the stack applied the user record's umask and resource limits first (its `argv`, compared and never read), so that a second line can only tighten them and a second open applies them in full | At close |
| `slinit.nice` | Set when the user record's nice level was applied, which must not happen twice | Nothing to clean up |
| `slinit.osc-context-fd` | An `O_PATH` fd of the terminal the start marker went to | `slpam_marker_close()`, or PAM at `pam_end` |
| `slinit.osc-context-id` | The 128-bit id that marker carried | `slpam_marker_close()`, or PAM at `pam_end` |
| `slinit.session-fd` | An old logind's session FIFO (elogind, logind before v258), kept because closing it ends the session | `close_session_fifo()`, after the release at close or on a failed open; never at `pam_end` |

PAM closes an fd at `pam_end` only without `PAM_DATA_SILENT`, which
`login` and `su` pass in the child about to exec the shell: what is not
memory is left to the parent and to close-on-exec
(`slpam_cleanup_close()`).

Nothing is kept in a static variable: the module may serve several
handles in one process (a display manager does), and is linked `-z
nodelete`, so a static would outlive every one of them.

## Adding something

- A new argument: a field in `struct slpam_options`, a line in
  `options.c`, a unit test in `tests/test_context.c`, a line in
  `man/pam_slinit.8` and in `docs/DESIGN.md` (its list of options).
- A new rule about what a session is: `context.c`, with a table case.
- A new D-Bus call: `login1.c`, and the mock in `tests/e2e/mock_login1.py`
  so that `make e2e` can see it.
- A new Varlink call: its message in `varlinkmsg.c` with a case in
  `tests/test_varlink.c`, the call in `varlink.c`, and the mock's Varlink
  side in `tests/e2e/mock_login1.py`.
- A new step in the login: a function in the file whose concern it is, a
  call in `pam_sm_open_session` at the point in the sequence where it
  belongs, and, if it leaves anything behind, its undoing in the `out:`
  cleanup.

`make check` must still say the object exports exactly two symbols and
needs exactly libc, libdbus-1 and libpam.
