# Changes

## Unreleased

### Documentation

- **README and TODO cite the logins of 2026-12-27.** They named only a
  demo VM's sessions of November 2026. With 1.17.2, by hand: ssh, a
  console login and SDDM's greeter on that VM, and a user's login at
  SDDM's greeter on a laptop. TODO lists what was not tried on an
  installed system.

## 1.17.2 — 2026-12-27

A patch release for Void and Sunlight: `slpam-audit` warned about a
libpam that is not there, on a system in order. The module and the
library do not change.

### Fixed

- `slpam-audit` no longer warns "libpam cannot be read: a program that
  gets this one does not start" about
  `/usr/lib/ld-linux-x86-64.so.2/libpam.so.0` on a system that is in
  order. It took every name with `-linux-` in a directory of libraries
  for one of Debian's per-machine directories, and Void and Sunlight
  keep the dynamic linker there under such a name. Only directories, and
  links that lead to one, are taken now. (In 1.17.0 and 1.17.1, on every
  Void or Sunlight system; found on the first machine updated.)

## 1.17.1 — 2026-12-27

A patch release for those who build the package: one test of 1.17.0
failed where the build runs in a user namespace. Nothing installed
changes.

### Fixed

- `make test` passes in a user namespace that maps the build user alone,
  as a package build does. The case of an area directory that cannot be
  handed to another user expected `EPERM`; the kernel answers `EINVAL`
  there, for a uid with no mapping. The module refused in both; only the
  test was wrong. (Found building the 1.17.0 package.)

## 1.17.0 — 2026-12-27

A minor release that makes the module, the library and `slpam-audit`
stricter about what they trust. A login whose session cannot be used, or
whose memory or descriptors ran out, no longer leaves that session at the
login daemon; a user record whose uid cannot be checked only restricts;
the kernel refusing one capability does not keep the others from being
lowered. `libslinit-login` sends `sd_notify()` over `AF_VSOCK`, reads
login records as libelogind does, and a record no login daemon wrote can
no longer read as "active" to polkit. `slpam-audit` judges a stack as the
system's own libpam walks it, and holds against a hostile `--root` tree.

What an upgrade changes in the module: a login from `127.0.0.1` or
`::1` is registered as remote. A session opened through the PAM service
`systemd-user` is of class `manager` or `manager-early`, with no
terminal. The Varlink socket is used only when root, or the module's own
user, listens on it; otherwise the module warns and uses D-Bus, so a
socket bind-mounted into a user namespace is no longer used. Every D-Bus
connection now begins with a probe that waits for the bus to answer,
within the same ten seconds as the handshake. On Linux 6.16 and later the
kernel refuses file descriptors sent to the sockets the module makes
itself. A D-Bus `CreateSession` reply with a session id that is not one
fails the login, as do `self` and `auto` over either transport. A login
refused because another session holds its VT now succeeds with no session
over Varlink too. With `optional`, a login whose user the module cannot
find now has the line's capability sets. A login over D-Bus needs one
more free file descriptor than before with a daemon that has no
`CreateSessionWithPIDFD`; without it, the login fails.

Where the kernel refuses a process one capability of a set, the rest of the
set is now applied; the first refusal used to end it. Of a line's
`default-capability-ambient-set=`, all the process is permitted is now
ambient, and without `CAP_SETPCAP` now inheritable too, where none was; what
it is not permitted is no longer made inheritable, as it was with
`CAP_SETPCAP`. What a bounding set leaves out now goes from the inheritable
and ambient sets without `CAP_SETPCAP` too. A login program that runs as
root with every capability is not affected.

A stack with two `pam_slinit.so` lines can end stricter than before, also
one that worked: a user record's umask bits and limits hold at the second
line too, over what a module between the two loosened. With umask 077 in
the record and `pam_umask` setting 022 between the lines, the login had
022 and now has 077; a limit that `pam_limits` raised there, hard limit
included, is cut back to the record's. To loosen them, change the record,
or set them after the last `pam_slinit.so` line.

For user records: one whose uid in effect on this machine cannot be read,
or is another account's only by a `perMachine` section or `binding`, now
applies only what it restricts; before, it applied in full. A uid that
only such a section or binding corrects now makes the record apply, where
it was not used. A record also applies under its aliases and
`name@realm`, and takes this machine's `status`, when the uid matches. A
umask written as a string, one capability name without brackets and a
`matchMachineId` written as a UUID now take effect. A language after the
first that is not a locale's name is no longer exported. An `area=` that
is not a valid name no longer masks the record's `defaultArea`.
`class=none` no longer asks the X server for its VT.

`slpam-audit` can exit 1, or 2, on a configuration it passed before: it
judges include loops, controls, jumps and unusable modules as libpam
does, strictly in the services people log in through (`man slpam-audit`
lists them); a configuration file it cannot read is an error; with
`--strict`, so is every new warning, one for a system with no
`libpam.so.0` to go by among them. It counts fewer services, since a file
that is only a part of others is no longer judged by itself. `--root`
exits 2 on a kernel older than 5.6. `--migrate` prints no diff, and exits
1, when `pam_slinit.so` is not installed and a changed session stack would
refuse every login.

In `libslinit-login`, `sd_peer_get_*()` answer `-ESRCH` for a peer that
is gone (Linux 6.5 and later). A login record with a NUL, bytes that are
not UTF-8, a field set twice or a control character outside quotes is
refused, `UID=010` is an error, and an empty field is unset.
`sd_listen_fds()` answers 0 when `LISTEN_PIDFDID` names another process.
`sd_notify_barrier()` returns 0 without a manager. There are 103 symbols,
four of them new.

For packagers: `CPPFLAGS` and `LDFLAGS` now reach all three outputs, and
`make check` also checks `slpam-audit`.

### Added

- **The `systemd-user` service is a manager, not a login**, as in
  `pam_systemd`: type `unspecified`, no terminal, and class `manager`, or
  `manager-early` for root and another intrinsic, system or dynamic user,
  unless a class was asked for. It came out as `background` or
  `background-light`, or kept a terminal that was set. A daemon that does
  not know the two classes (elogind 252) gets `background` after refusing
  them.
- **User records apply under the account's other names**: each of
  `aliases`, and `userName` or an alias followed by `@` and the `realm`.
  The record must then have a uid, the user's. This machine's
  `status.aliases` and `status.defaultArea` count too. slinit-logind still
  matches `userName` alone for `stopDelayUSec` and `killProcesses`.
- A user record's `umask` may be a string of octal digits (`"027"`), as
  systemd reads it. It was left out, and the login kept the umask the
  stack had set.
- A user record may write one capability name without brackets
  (`"capabilityBoundingSet": "CAP_NET_RAW"`), read as a set of one. This
  is the module's own, stricter, reading: systemd leaves such a field out,
  and so did the module, which left the user every capability.
- `libslinit-login`: `sd_pid_notify_barrier()`,
  `sd_pid_notifyf_with_fds()` and `sd_pidfd_get_inode_id()`, sd-daemon
  calls newer than libelogind 252, each in the symbol node systemd gives
  it.
- `libslinit-login`: `sd_notify()` and its relatives send to an `AF_VSOCK`
  `NOTIFY_SOCKET` (`vsock:CID:PORT`, `vsock-stream:`, `vsock-dgram:`,
  `vsock-seqpacket:`), by which a virtual machine tells its host that it
  is up. A host that has not read it and closed within 10 seconds, or the
  timeout of `sd_notify_barrier()` if shorter, is `-ETIMEDOUT`, though it
  may still get the message; systemd waits without a limit. Descriptors are not sent over it.
- `libslinit-login`: `sd_journal_stream_fd_with_namespace()`, `-ENOSYS`
  like `sd_journal_stream_fd()`, so that a program linked against systemd
  256 or newer loads. The library has 103 symbols.
- `make soak LOGIND=...` runs thousands of logins against a real
  slinit-logind, over Varlink and D-Bus, closed, killed, refused and with
  the daemon restarted under them, and fails if anything of them is left:
  descriptors, memory, PAM data, records, bus objects, inhibitors or
  cgroups. Not part of any other target (docs/TESTING.md).
- `make test-build` checks what the Makefile does with a caller's
  `CPPFLAGS`, `CFLAGS` and `LDFLAGS`. CI runs it.
- `make bench` measures what `pam_open_session()` and
  `pam_close_session()` cost on each path through the module, against a
  stand-in login daemon. It is not a test.
- `make e2e-san` and `make e2e-valgrind` run the end-to-end cases with the
  login process under ASan and UBSan, or under valgrind, and fail a case on
  any invalid access, leak, undefined behaviour (the first) or descriptor
  left open (the second) found while it ran. CI runs `e2e-san` and
  `e2e-faults`, not `e2e-valgrind`.
- `make e2e-faults` fails each allocation, socket, libdbus and libpam call
  of the module's in turn, and checks that no login crashes, leaves a file
  descriptor open or, when it fails, a session registered.

### Changed

- **A login from `127.0.0.1` or `::1` is a remote one.** That is where a
  login through an ssh tunnel, a jump service or a TCP proxy on the
  machine comes from, and it was registered with `Remote=false`. Only
  `localhost`, a name below it, and either with `.localdomain` after it
  are local, as in `pam_systemd` and `pam_elogind`, so `localhost6` is
  remote now and `box.localhost` is not.
- **`slpam-audit` judges a stack as libpam walks it**, with its controls,
  jumps, includes and substacks, in the `auth`, `account` and `session`
  stacks. It took libpam to skip a `-` line whose module is not installed,
  and passed misspelt types, controls and includes: trees where every
  login failed exited 0. It is an error when a stack refuses a login in
  which every installed module succeeds and would not with its broken
  lines in order, when no answer of the modules lets anyone through
  (unless `pam_deny.so` is there to say so), for a line libpam drops the
  whole file over, and for a line with a DOS line end. It is a warning
  when only some ways through a stack fail. A refusal over a missing or
  unusable module, or over where the controls lead, is an error only in
  the services people log in or change user through, `other` among them;
  elsewhere, and in the `auth` stack of a fingerprint or smartcard service
  beside its password one, it is a warning. A type a login service has no
  line of is judged by `other`. A file that others include and that lacks
  one of the three types is judged in their stacks only. `man
  slpam-audit`, "What refuses a login", has the whole rule.
- **`slpam-audit` looks for modules where the system's libpam looks**: it
  reads from `libpam.so.0` under the root which directories those are,
  what `$ISA` stands for and whether `@include` is known. A module that is
  there but cannot be loaded (empty, a directory, no shared object, cut
  short or zeroed by a full disk, for another machine) or has no function
  for the line's type counts as one that is not installed. Of several
  libpams it takes that of the installed programs' kind of machine, and it
  knows every `*-linux-*` library directory. Without a libpam to go by it
  says so, and one that is damaged or a link to nothing is an error.
- **`slpam-audit` tells from the system's libpam whether it has what
  Linux-PAM 1.6 changed**, and judges a service both ways where it
  cannot. Since 1.6 lines are read whole, where they were split at 1023
  bytes; a blank line or a comment ends a continuation, where it was
  skipped; a jump past 2147483647 is a control libpam cannot read, where
  it wrapped to another number or to `ok`; and includes nest 15 deep, and
  the one that goes deeper fails, in a loop or not. Before, they had no
  limit: they may nest 100 deep for the audit, not 16, and an include loop
  is an error wherever it is, on `password` lines too, since depending on
  the limits the login program runs with, libpam fails that include or
  crashes.
- `slpam-audit --root` needs `openat2()` and exits 2 without it, on a
  kernel before 5.6 or in a sandbox that refuses the call. It followed
  absolute links under the root to the running system's files there.
- `slpam-audit` warns when the `sshd` service loads `pam_slinit.so` and
  `sshd_config` does not say `UsePAM yes`, about a file with an upper-case
  name, which libpam never opens as a service, about a directory or a
  link to `/dev/null` in front of a package's file, and about a service
  whose file is a link to nothing, where `login` and the like are judged
  by `other`.
- `slpam-audit` leaves out what a package manager or `patch` left in
  `pam.d` (`.new-*`, `.rpmnew`, `.dpkg-dist`, `.pacnew`, `.orig`, `.bak`
  and the like), unless a service includes it.
- `class=none` no longer asks the X server which VT it is on: no session
  is registered, and a server that did not answer held the login for two
  seconds.
- An `XDG_VTNR` that is not a decimal number is still ignored, and now
  logged.
- A login registered over D-Bus with an inhibitor takes the lock on the
  same connection instead of opening a second one, and a line with
  `default-capability-bounding-set=` reads `cap_last_cap` less often.
- The tests fail for about 170 more ways of weakening a check in the
  module: who owns a file or a socket, how long a call may take, which
  refusals end a login, what a login leaves behind. Each was a change to
  the code that no test noticed. The module itself is not changed by this.

### Fixed

- **A second `pam_slinit.so` line could give back what a module between the
  two had taken.** When the first line opened no session (`su` or `sudo`
  inside one, a refused registration), the second applied the user record's
  umask and limits again, over what `pam_umask` or `pam_limits` had
  restricted. The record's umask and limits now apply in full once for each
  time the session is opened; a later line, with arguments or without,
  applies them only where they are stricter than what is in force. That
  includes what a module between the two loosened: when the first line
  opened the session, the second left the umask and limits alone before,
  and now holds them to the record's. The nice level is added once for a
  handle. A retry after a failed open is also held to the stricter values
  when the line has no arguments or the application set `PAM_SERVICE`
  again, which the module cannot tell from a later line.
- When the terminal could not be opened again for the session-end marker,
  the descriptor kept for it stayed open until `pam_end()`.
- With no session opened by the first of two lines, each wrote a
  session-start marker to the terminal and only one was ended.
- `slpam-audit --root` followed links in the directory part of an sshd
  `Include` on the running system, and so missed files the audited one
  reads. It also opened a device or a FIFO that stood in place of a file
  before looking at what it was.
- `slpam-audit` could be kept busy for minutes, or made to take gigabytes,
  by a small tree: includes that fan out in `sshd_config`, a module that
  names one library a thousand times, a file with a large hole. The whole
  run is bounded now, and one that would take too long exits 2, as does
  one that runs out of memory: that could exit 0. A module whose function
  is in a library of a library it needs is no longer said to lack it.
- `slpam-audit` exited 0 when its output could not be written, to a full
  disk for one; it exits 2. Control characters in the names of files and
  modules went to the terminal as they were, and a file name with a
  newline could pass for a finding; they are escaped.
- A login into an area that failed in a session which already existed
  (elogind) kept `HOME` in the area and `XDG_AREA`.
- A VT that another session holds failed the login over Varlink, where
  D-Bus lets it go on with no session. Both do now.
- **A wedged dbus-daemon with one free place in its listen queue held a
  login for ever**: the module's probe took the place, and libdbus's
  `connect()` waited behind it. The probe now waits for the bus to answer,
  and the ten seconds cover it and the handshake together.
- A `CreateSession` reply over D-Bus with an empty or malformed session id
  was taken, and an empty one was later released as `""`, which elogind
  reads as the caller's own session. It fails the login now, as over
  Varlink. A session whose reply cannot be used is released, on either
  transport, where its id can be sent back; over D-Bus too when the
  daemon's Varlink socket does not take the release.
- **One capability the kernel refused kept the rest of the set from being
  applied.** A process that lacks a capability of its line's or record's
  ambient set, or has `SECBIT_NO_CAP_AMBIENT_RAISE`, kept ambient
  capabilities the set does not name and did not get others it does; one
  without `CAP_SETPCAP` kept what `default-capability-bounding-set=` leaves
  out inheritable and ambient. Now the others are raised and the rest is
  lowered, and the refusal is logged as before. A login that starts as root
  with every capability is not affected.
- A login that ran out of memory while it read the `CreateSession` reply
  over Varlink failed and left the session registered until its process
  ended. The reply is read once more.
- A session made over Varlink stayed registered, until the login process
  ended, when there was no memory for the `ReleaseSession` call. It is
  released over D-Bus then, at logout too.
- A login process that was stopped or did not get to run until the 25
  seconds were over, and whose wait a signal then ended, did not look at the
  Varlink reply that had arrived meanwhile: the login failed and left its
  session registered until the process ended, and a logout failed for a
  release that was done. It looks once more, without waiting.
- A login over D-Bus by a process with no file descriptor left for the one
  in the `CreateSession` reply failed and left its session registered until
  the process ended. It fails before the session is made. With a daemon
  that has no `CreateSessionWithPIDFD` it takes one free descriptor more
  than it did: under an `RLIMIT_NOFILE` that left just enough, such a login
  now fails.
- `ReleaseSession` over D-Bus is tried a second time when memory runs out
  before it is sent, and so is the connection to the bus: a logout that
  could not make it left the session registered until the process ended.
- `area=` with a name that cannot be a directory's was logged as ignored
  but still turned off the record's `defaultArea`.
- A user record's `matchMachineId` and `matchNotMachineId` written as a
  UUID never matched, so a section to leave a machine out applied on it.
- A record's languages other than the first went into `LANGUAGE`
  unchecked; a name now has letters, digits and `_.-@` only.
- `slpam-audit --migrate` printed a diff to `pam_slinit.so` on a system
  without the module. It prints none, and exits 1, when a changed session
  stack would refuse every login.
- **`slpam-audit` skipped an `sshd_config` or an included file it could not
  read** and exited 0. An unreadable configuration file or directory,
  `pam.d` files included, is an error.
- `slpam-audit --root` could report a file as missing when anything on the
  machine was renamed meanwhile. It asks the kernel again, and exits 2 if
  the path is still not resolved.
- `libslinit-login`: for an exited process not yet reaped, whose cgroup
  had been removed, the session came out as `c1 (deleted)`.
- `sd_notify_barrier()` returns 0, not `-ENOENT`, without `NOTIFY_SOCKET`,
  and unsets the variable when asked also if it cannot make its pipe.
- `sd_pid_notify_with_fds()` with descriptors, for another pid the caller
  may not name, failed with `-EPERM` and sent nothing; it now sends them as
  the caller's own.
- A notification larger than the socket's send buffer is sent, not refused
  with `EMSGSIZE`, and a `NOTIFY_SOCKET` that is too long gets libelogind's
  errors.
- `sd_listen_fds()` checks `LISTEN_PIDFDID`, and unsets it with the other
  `LISTEN_*` variables.
- `libslinit-login`: a stray quote in a field of a login record
  (`REMOTE_USER=a'b`) no longer hides the fields after it, and an empty
  field is unset, as in libelogind: `sd_seat_get_active()` for a seat with
  an empty `ACTIVE=` is `-ENODATA`, not the session `""`.
- `libslinit-login`: numbers are read as libelogind reads them. `UID=010`
  is an error, not user 10; `WATCHDOG_USEC=0x10` is 16, not an error.
- `libslinit-login`: `sd_pid_notify()` for another process, from a uid not
  mapped in its user namespace, sends the message without the credentials
  instead of failing.
- `libslinit-login`: `sd_is_socket*()` answer a negative type with
  `-EINVAL`, and a bad descriptor with `-EBADF` whatever else is wrong.
- `CPPFLAGS` reaches the module, the library and `slpam-audit`, and
  `LDFLAGS` the last two as well. A `-D_FORTIFY_SOURCE` set there was
  dropped.
- A `_FORTIFY_SOURCE` level set in `CPPFLAGS` is the one built with. The
  default `CFLAGS` set level 2 after it, with a warning for each file, and
  the build stopped under `-Werror`.
- `LDFLAGS=-no-pie` built a `slpam-audit` that is not position
  independent. `make check` now checks `slpam-audit` too (PIE, RELRO,
  `BIND_NOW`).
- With `LDFLAGS`, `CFLAGS` or `LDLIBS` set in the environment, a `make`
  run by `make` was given the outer one's own flags on top of the
  caller's: `LDFLAGS=... make e2e` did not link, and a `CFLAGS` with
  `-Werror` did not compile.
- `make install` installs the pkg-config file 0644, whatever the umask is.
- `make test-audit` failed as root with BusyBox's `setpriv`, which cannot
  change the user; those cases are skipped there.

### Security

- **A user record whose uid cannot be checked only restricts.** The uid in
  effect on this machine counts: the one in this machine's `binding`, else
  in a matching `perMachine` section, else at the top level. Only the top
  level was read, and a uid that could not be read was left out, so the
  record applied to whatever uid the user has. A record whose uid in effect
  cannot be read, or that only a section or binding gives another uid, now
  applies in its restricting part only: the bounding set, umask bits, lower
  limits and a positive nice level. Its `capabilityAmbientSet` raises
  nothing, and an ambient capability it does not name is lowered. The
  environment, languages, time zone, default area and disposition are not
  applied. A warning says so, and `slpam-audit` reports an error. A
  top-level uid that is another account's, with nothing for this machine
  correcting it, still drops the record.
- **A user the module could not find had every capability.** With
  `optional`, such a login goes on; the line's capability sets are applied
  first now, as for a session that fails.
- **The Varlink socket is used only when root, or the module's own user,
  listens on it.** Whatever answered there decided the session id, the
  seat, the VT and the uid behind `XDG_RUNTIME_DIR`.
- The sockets the module makes itself (Varlink, the X server, the bus
  probe) tell the kernel to refuse file descriptors (Linux 6.16 and later).
  None were kept before either.
- **`libslinit-login`: `sd_peer_get_*()` could answer for a pid that had
  been reused**, as another session or user. The peer is now held by a
  pidfd (Linux 6.5 and later), and one that is gone is `-ESRCH`.
- **`libslinit-login`: a login record no login daemon wrote is refused.**
  One with a NUL in it is `-EBADMSG` and one that is not UTF-8 `-EINVAL`,
  as in libelogind, and one with any field set twice or a control character
  outside quotes is `-EBADMSG`. Before, the last `ACTIVE=` or `UID=` won.
  These files tell polkit who is active, and polkit takes some errors for
  "active", so about such a record, or one larger than 256 KiB,
  `sd_session_is_active()` and `sd_uid_is_on_seat()` say no,
  `sd_session_is_remote()` yes and `sd_uid_get_state()` `offline`; every
  other call fails.
- `libslinit-login`: `sd_uid_is_on_seat()` is 0 for a seat whose uid list
  has a backslash in it. One before a line break in quotes made the word
  after it a uid of its own, which it is not to libelogind.
- **`libslinit-login`: the owner of a process outside the caller's cgroup
  namespace is no longer read from a file outside
  `/run/systemd/sessions`.** A cgroup or seat name with `..` in it is
  refused.

## 1.16.0 — 2026-12-18

A minor release, about logins that go wrong. One whose session cannot be
registered keeps the limits its PAM line and user record set; one that was
waiting when the login daemon died is made again to the daemon that
replaces it; and a second `pam_slinit.so` line's capability sets apply.
`slpam-audit` reports two arguments that do nothing.

What an upgrade changes: with the login daemon or the bus down, a login
that `optional` lets through, root's among them, now has the line's
`default-capability-bounding-set=` and no longer every capability. A
second `pam_slinit.so` line with capability sets now takes those
capabilities away. A login whose daemon dies before reading its call can
wait up to eight seconds for the next one, where it failed at once.
`slpam-audit` can warn about a stack it passed before.

Tested at the cut: `make check`, `make test`, `make test-san`,
`make test-audit`, `make fuzz-gcc`, `make check-lib`, `make test-lib` and
`make e2e` (the mock daemon; the cases that need a real daemon skip). The
cases against a running slinit-logind and elogind passed in CI on the
commit before the cut. No login on an installed system was made for this
release.

### Added

- `slpam-audit` warns about an `area=` the module ignores (a path, `..`)
  and an `inhibit=` with a word the login daemon refuses, after which no
  login through the line ever holds the lock.
- `make fuzz-gcc` fuzzes the parsers without clang, with the same inputs
  for the same `FUZZ_SEED`.

### Changed

- **A login whose session fails keeps its limits.** When the module
  returned an error (slinit-logind or the bus down, a refused session, an
  area's runtime directory that could not be made), it had not yet applied
  `default-capability-bounding-set=`, `default-capability-ambient-set=` or
  the user record. With `optional`, the usual control, that login goes on:
  a user could start with capabilities, limits and a umask the
  administrator had taken away. With an area, the user could bring it about
  themselves, with a file named `Areas` in their runtime directory. The
  settings are now applied on that path too, and a login without a session
  gets what one with a session gets.
  Compatibility: the module still returns `PAM_SESSION_ERR`, and what that
  means is unchanged: `optional` lets the login go on, `required` refuses
  it in `login`, `su` and `sshd`, and `sudo` runs its command either way. What
  changes is a login with the daemon down, root's over ssh among them,
  which had every capability and now has the line's bounding set. Keep
  `default-capability-bounding-set=` off a line whose logins are to repair
  a machine with more than it allows.
- The user record's nice level is applied once for a PAM handle. Two
  `pam_slinit.so` lines in a stack added it twice when no session was
  registered (`sudo` inside a session, a refused registration).

### Fixed

- At `pam_end` with `PAM_DATA_SILENT`, which `login` and `su` pass in the
  child that becomes the shell, the module no longer closes the fds it
  keeps in the handle; they are close-on-exec, and the parent drops them.
  In an application that closes unknown fds before that call, the stored
  number could have been another file's. No program is known to do that;
  `pam_systemd` took the same precaution.
- **A login daemon that died took the logins in its queue with it.** When
  it was killed or crashed before it read a login's Varlink call, the login
  failed as if the call might have been acted on. The kernel tells the two
  apart: a connection closed with the call unread answers `ECONNRESET`.
  That call cannot have created a session, so the module makes it again, to
  the daemon that replaces the dead one, over Varlink or D-Bus; it waits for
  that one up to eight seconds. A call the daemon held for about 20 seconds
  before it died is not repeated: less than five of the 25 seconds a login
  has are left, and the login fails, with a message that says so. Only a
  login whose call was lost this way waits. One that comes when no daemon
  is there still fails at once, and so does one whose call was read and not
  answered, as when the daemon is told to stop and takes the call on its
  way out. At logout a lost call goes to D-Bus once; if nobody is there the
  session ends with its leader.
- A second `pam_slinit.so` line in a stack, or in a file the stack
  includes, was passed over whole once the first had opened the session, its
  `default-capability-bounding-set=` with the rest: the session kept the
  capabilities that line takes away. Its capability sets now apply, as they
  did when no session was opened and as `pam_systemd` applies them. The
  rest of the line still does nothing: the session is the first line's.
- `area=` with nothing after it, which turns off a user record's
  `defaultArea`, was logged at every login as an invalid file name, and an
  empty `inhibit=` asked the daemon for a lock on nothing, which it refuses.

## 1.15.0 — 2026-12-05

A minor release, for one change a session can see: `XDG_VTNR` is removed
when the daemon gives the session no VT, as `XDG_SEAT` already was. The
rest corrects documents: which slinit-logind release serves what 1.14.0
described (4.11.0, not 4.10.0), and the manuals, `slpam-audit --help`
and the guides where they disagreed with the code.

What an upgrade changes: a session the daemon registers without a seat
and a VT no longer carries the `XDG_VTNR` its display manager asked
for. Nothing else in the module, the library or `slpam-audit`'s checks
behaves differently.

Tested at the cut: `make check`, `make test`, `make test-san`,
`make test-audit` and `make e2e` (the mock daemon; the cases that need
root or a real daemon skip). No login against a running slinit-logind
or elogind was repeated for this release.

### Fixed

- **1.14.0 named the wrong slinit-logind release.** Its notes, README,
  DESIGN, TROUBLESHOOTING, TESTING, USER-RECORDS and LIBSLINIT-LOGIN
  said the daemon side (the `io.systemd.Login` Varlink socket, the
  records' `REALTIME=` in microseconds, `stopDelayUSec` and
  `killProcesses` from user records) came with "the slinit-logind
  release after 4.9.0". slinit 4.10.0, cut the same night from another
  branch, has none of it; slinit 4.11.0, cut the same morning, has it
  all. The documents say so now; the 1.14.0 entry
  below is left as it was cut. The module itself is unaffected: against
  4.10.0 it registers over D-Bus, as against 4.9.0.
- **`XDG_VTNR` outlived a session with no VT.** A display manager's
  `XDG_SEAT` and `XDG_VTNR` are passed to the daemon as its request;
  when the daemon gave the session no seat and no VT, `XDG_SEAT` was
  removed but `XDG_VTNR` stayed, a session on a VT with no seat. It is
  removed too now (pam_systemd keeps both; slpam already removed
  `XDG_SEAT`).

### Documentation

- `man slpam-audit` lists the one-letter options (`-r`, `-s`, `-q`,
  `-j`, `-m`, `-h`), the `root` key of `--json`, and every case that
  exits 2; `slpam-audit --help` prints the same. `man pam_slinit` gives
  what closing a session returns.
- MIGRATING's example diff for Void's `system-login` kept the leading
  `-` of the line only in the text; the diff dropped it. It now shows
  what `slpam-audit --migrate` prints.
- TESTING says what each make target and each CI job runs.
- DESIGN and `man pam_slinit` said every session variable without a
  value is removed. Only `XDG_SESSION_DESKTOP`, `XDG_SEAT` and
  `XDG_AREA` are; `XDG_VTNR`, `XDG_RUNTIME_DIR` and
  `DBUS_SESSION_BUS_ADDRESS` are only ever set, so a value an earlier
  module left stays. DESIGN also gives root's background session class
  (`background-light`) and every Varlink connect error's fallback.
- USER-RECORDS and `man pam_slinit`: a `perMachine` section does not
  override `emailAddress`, `uid` or `disposition`.

## 1.14.0 — 2026-12-01

A minor release. Sessions are registered over systemd's Varlink
interface `io.systemd.Login` first, as `pam_systemd` registers them, and
over D-Bus when the daemon does not serve it: against a slinit-logind
that does (the release after 4.9.0), a login needs no dbus-daemon, and
one that is stopped or wedged no longer holds it up. systemd's JSON user
records in `/etc/userdb` are applied at login (umask, environment,
language, time zone, nice level, limits, capabilities), the session
class is picked as `pam_systemd` picks it, `libslinit-login` gains the
19 sd-login calls newer than libelogind 252, and `slpam-audit` checks
the records and prints `--json`.

What an upgrade changes: root's `XDG_SESSION_CLASS` is `user-early`, a
system user's text session and a login into an area are `user-light`
(no user service manager for those); on elogind 252 such a login logs a
warning and is registered as `user`; `XDG_SESSION_EXTRA_DEVICE_ACCESS`
is sent to the daemon; and a record in `/etc/userdb` for a user, root
included, now changes that user's logins. With slinit-logind 4.9.0 and
before, `libslinit-login`'s `sd_session_get_start_time` reads the
records' seconds as microseconds; use the slinit-logind release after
4.9.0 with it.

Tested against slinit-logind 4.9.0 (D-Bus), slinit-logind's branch
`dev/logind-20261201` at `8299f8e0` (Varlink), elogind 252 (Alpine 3.22)
and, for the daemon's side, systemd 262's own `pam_systemd.so`; `login`
and `sshd` logins in a container, with the dbus-daemon stopped too.

### Fixed

- **`slpam-audit` called systemd's `<uid>.user` link an error** ("a
  record for another user", exit 1): `/etc/userdb/1000.user ->
  alice.user` is how systemd looks records up by uid, and the module
  reads records by name only. It is a note now. (The userdb check is
  itself unreleased; found by a review of what this release changes.)

- **`slpam-audit --migrate` could print a broken line** for a session
  line whose module token was itself bracketed (`[x\]y/pam_systemd.so`):
  libpam reads such a token shifted, and the rewrite took the module's
  name from the wrong bytes. It now checks the name stands in the line
  where it read it, and leaves any other line for the administrator.
  Found by the fuzzer; libpam would load no such module, so no real
  stack has one.

### Added

- **Sessions are registered over Varlink first**, as `pam_systemd`
  registers them: `io.systemd.Login.CreateSession` on
  `/run/systemd/io.systemd.Login` (compiled in, `VARLINK_LOGIN_ADDRESS`),
  then D-Bus when there is no socket, nothing listening, a full queue, or
  no such method or interface, and always D-Bus when there are resource
  limits to send, which the Varlink interface cannot carry. A login no
  longer goes through dbus-daemon when the daemon has the socket, and
  `XDG_SESSION_EXTRA_DEVICE_ACCESS` is now sent (`ExtraDeviceAccess`),
  not only exported. The leader is named by pid, pidfd inode and boot id;
  `AlreadySessionMember` is success with no session, as `SessionBusy`;
  a class the daemon does not know is retried as its fallback, and a
  device-access list it refuses is dropped and the call retried, with a
  warning (`pam_systemd` fails the login there). Once the
  call has gone out, a failure (no answer within 25 seconds, a closed
  connection, a reply that is not JSON, over 64 KiB or without `Id`,
  `RuntimePath` and `UID`) fails the login rather than trying D-Bus,
  which could register a second session. A session created over Varlink
  is released over Varlink at close, over D-Bus if the socket has gone.
  slinit-logind 4.9.0 and before have no socket, and nothing changes
  for them. `docs/DESIGN.md`, "Varlink first, then D-Bus", has every
  rule; `make e2e` has a mock Varlink daemon and 20 cases.
- **`slpam-audit --json`** prints the report as one JSON object (the
  counts and a `findings` array of file, line, level, message and
  services), for an installer or a CI job; same exit status, and valid
  JSON even for a file name that is not UTF-8.
- **`slpam-audit` checks the user records** in `/etc/userdb` and the
  directories after it: an error for each record the module would not
  use (owner, mode, broken JSON, another user's, a uid passwd does not
  give, a `secret` section), a warning for each field it would leave out
  and for a time zone that is not installed, a note for a shadowed
  record and one for a user not in passwd.
- **systemd's JSON user records.** The module reads the user's record
  from `/etc/userdb/<user>.user` (then `/run/userdb`, `/run/host/userdb`,
  `/usr/local/lib/userdb`, `/usr/lib/userdb`) or from PAM data another
  module left under `systemd-user-record-<user>`, and applies what
  `pam_systemd` applies from it: the umask, the record's environment,
  `EMAIL`, `TZ`, `LANG` and `LANGUAGE` (installed zones and locales
  only), the nice level, the resource limits, the capability sets, the
  disposition (for the session class) and the default area, with the
  `perMachine` sections that match this machine. The file must be root's
  and writable by nobody else; a record that cannot be used is logged and
  the login goes on without it. The JSON is read by a strict reader of
  its own (`src/json.c`: RFC 8259, no duplicate keys, no `\u0000`, 1 MiB
  and 64 levels at most), fuzzed with the record rules.

- **`libslinit-login`: the sd-login calls newer than libelogind 252**
  that programs built against a newer sd-login prefer when the library
  has them (polkit, mutter, NetworkManager): `sd_pidfd_get_{session,
  owner_uid,unit,user_unit,slice,user_slice,machine_name,cgroup}`,
  `sd_{pid,pidfd,peer}_get_{unit,user_unit}_cgroup`,
  `sd_session_get_{leader,start_time,username,extra_device_access}` and
  `sd_uid_get_login_time`, 19 in all, each in the symbol node systemd
  gives it (`LIBSYSTEMD_253`, `254`, `260`, `263`). They answer as
  systemd's sd-login does, from the same records: a `sd_pidfd_*` call
  reads the pidfd's pid, answers for it, and gives the answer only if
  the pidfd still refers to that process, so a pid reused in between is
  `-ESRCH`, not someone else's session; slinit runs no units, so the
  unit cgroups are `-ENODATA`. On the host's systemd 262 records, the
  answers they share with its libsystemd are the same. Found on the way,
  for slinit-logind: it writes a session's `REALTIME=` in seconds where
  systemd writes microseconds, no `REALTIME=` in a user's record, and
  `LEADER=0` for an unknown leader (docs/LIBSLINIT-LOGIN.md).

### Changed

- **`slpam-audit` reports `AcceptEnv` or `PermitUserEnvironment`
  reaching `XDG_SESSION_EXTRA_DEVICE_ACCESS`**, which the module now
  reads and sends: an ssh client could otherwise name the udev
  `xaccess-` device groups its session asks for.
- **The session class is picked as `pam_systemd` picks it** when none
  was asked for: `user-early` for root, `user-light` for a system user's
  session that is not graphical and for a regular user's in an area,
  `background-light` for their background sessions. The classes came out
  `user` and `background` for everyone, so slinit-logind (since 4.8.0
  it starts each user's service manager, as systemd does) had to guess
  them again for itself, and `XDG_SESSION_CLASS` said something else.
  A class given by `class=` or `XDG_SESSION_CLASS`, and the ones cron and
  ssh set, stay as they are. A daemon that does not know these classes
  (elogind 252, as on a half-migrated system) refuses them; the module
  then registers the session as `user` or `background`, with a warning,
  as it did with `user-incomplete` already. **What an upgrade changes:**
  root's `XDG_SESSION_CLASS` is now `user-early`; a login into an area
  (`XDG_AREA`, `area=`, a record's `defaultArea`) is `user-light`, for
  which slinit-logind starts no user service manager, as systemd starts
  none; and on elogind every root or system-user login logs the warning
  above and makes one more `CreateSession` call.
- **`slpam-audit`'s `pam_env.so user_readenv=1` finding names
  `XDG_SESSION_EXTRA_DEVICE_ACCESS`** too, which the module now reads.

## 1.13.0 — 2026-11-30

A minor release, not a patch: `slpam-audit --migrate`, which prints the
move from `pam_elogind.so` to `pam_slinit.so` as a diff to apply with
`patch`; `XDG_SESSION_INCOMPLETE`; `debug` lines that say where each
`XDG_*` value came from; and an audit of the `class=` and `type=` the
daemon would refuse. Two defects a review proved are fixed: a login
waited for ever once a wedged dbus-daemon's listen queue was full, and
control characters in a session's strings reached the daemon, where
slinit-logind up to 4.8.0 wrote them unquoted into the records polkit
reads. Nothing a 1.12 configuration relies on changes, except that a
desktop with a quote or a backslash is now left out rather than sent.
Tested against slinit-logind 4.8.0 and elogind 252 (Alpine 3.22), with
which an incomplete session is registered as `user`. Session limits are
applied, and `CreateSession`'s arguments checked as systemd-logind checks
them, from the slinit-logind release after 4.8.0.

### Fixed

- **A login waited for ever once a wedged dbus-daemon's listen queue was
  full.** The ten-second bound covered the bus handshake, not libdbus's
  blocking `connect()` before it, which waits as long as the queue
  stays full; a stopped dbus-daemon fills it with the logins that time
  out. The module now connects without blocking first and fails the
  call at once when the kernel says the queue is full. Found by review;
  reproduced with a socket that never accepts (before: still waiting
  after 15 s; after: at once, and a bus that accepts and never answers
  is still bounded at ten seconds).
- **Control characters in a session's strings are no longer sent.** A
  newline, tab or DEL in the type, class, desktop, seat, tty, display,
  remote user or host, or the inhibit strings is logged and left out,
  as invalid UTF-8 already was. slinit-logind up to 4.8.0 wrote these
  strings unquoted into `/run/systemd/sessions/<id>`, where a newline
  became a line of its own: a desktop of `x\nUID=0\nACTIVE=1` made the
  session root's and active to sd-login, polkit included. The stack has
  to let the user set the variable (DESIGN.md, "The environment is
  input"); slinit-logind is fixed too.
- **The message a user gets for an area that cannot be used no longer
  says why.** It said "is not owned by the user" for a directory and "is
  not accessible" for anything else, after root had opened the path
  through the user's own symlinks: one bit a login on whether a path the
  user cannot read exists as a directory. `pam_systemd` sends the same
  two messages. The log keeps the reason.
- **`sd_notify_barrier()`** waited for ever when the timeout was just
  over `INT_MAX` milliseconds (the rounding overflowed `poll`'s `int`),
  and restarted the full timeout after a signal; it now waits for what
  is left of it.

### Added

- **A desktop with a quote or a backslash in it is left out**, with a
  warning, rather than sent: systemd-logind, and slinit-logind after
  4.8.0, refuse the whole session for it, and the desktop only describes
  the session.
- **`debug` says where each `XDG_*` value came from** (the PAM
  environment, the process's, or a module argument), as `pam_systemd`
  does since v263-rc1: the first question when a session comes out a greeter
  or on the wrong seat.
- **`slpam-audit` reports a `class=` or `type=` the daemon would
  refuse**: outside systemd's tables, which systemd-logind refuses in
  `CreateSession`, as slinit-logind does after 4.8.0. An error on a
  `required` or `requisite` line, where every login through it would
  fail; a warning otherwise. A `desktop=` with a quote, a backslash or a
  control character is a warning: the module leaves it out.
- **`slpam-audit --migrate`** prints, as a unified diff for `patch -p1`,
  the change that moves every session stack from `pam_elogind.so` or
  `pam_systemd.so` to `pam_slinit.so`, so a migration no longer means
  finding and editing each file by hand. Only the module's name changes;
  a file reached through a symlink is changed where the link points (patch
  refuses links); a `-session` line whose module is not installed is left
  alone; a line whose module is on a continuation line is named on
  standard error and left to the administrator, with exit status 1. It
  writes nothing. On Void's own `/etc/pam.d` the patched tree is
  identical to the hand-migrated fixture.
- **`XDG_SESSION_INCOMPLETE`**, as `pam_systemd` reads it since v258: a
  display manager that has not finished setting a session up gets one of
  class `user-incomplete`, which its owner upgrades to `user` with
  `Session.SetClass`. Only `user` can be incomplete; for any other class,
  and for a value that is not a yes or no, the module logs a warning and
  goes on as before. A daemon that does not know the class (elogind 252,
  systemd-logind before v256) refuses it; the module then registers the
  session, and exports its class, as `user`, with a warning, rather than
  fail the login.

## 1.12.0 — 2026-11-29

A minor release, not a patch: a new library, `libslinit-login`, which
answers the sd-login calls programs make through libelogind from
slinit-logind's records. Nothing the module or `slpam-audit` does
changes. On a Sunlight VM, polkitd ran on the library in place of
libelogind and took the same 56 decisions, and the library gave the same
answers as libelogind about every live session and process. Against
slinit-logind, 4.4.1 or later is recommended: earlier versions write
their records in place, and an `sd_login_monitor` (the library's or
libelogind's) is not told when a session begins.

### Added

- **`libslinit-login`, a replacement for `libelogind.so.0`.** The 80
  sd-login, sd-daemon and journal-writer calls libelogind 252 exports,
  with the same symbol versions, answered from slinit-logind's records
  under `/run/systemd` and the process's cgroup. A program already linked
  against libelogind runs on it unchanged through a `libelogind.so.0`
  link (`make install-elogind-compat`). It gives the same answers as
  libelogind, error codes and oddities included, as checked answer by
  answer against Void's libelogind 252.39 (`tests/lib/differential.sh`);
  it reads `NOTIFY_SOCKET` and the other variables with `secure_getenv`
  and does not overrun what it is given. Not included: sd-bus and
  sd-event (docs/LIBSLINIT-LOGIN.md).

## 1.11.0 — 2026-11-28

A minor release, not a patch: new module arguments, session resource
limits and a new program, `slpam-audit`. Nothing a 1.10 configuration
relies on changes, except that a number with a leading zero is now
refused (see *Changed*). Against slinit-logind, 4.0.6 or later is
recommended: earlier versions leave an empty cgroup behind at every
logout through the module.

### Fixed

- **A wedged dbus-daemon held every login for ever.** libdbus waits
  without a timeout for a bus that accepted the connection and never
  completes authentication; with dbus-daemon stopped, a login through the
  module was still blocked after ten minutes, `optional` or not. The
  handshake is now bounded to ten seconds.
- **Sessions ended as soon as they opened when elogind owned
  `org.freedesktop.login1`.** The module closed the session fd at once;
  a logind before systemd v258 (elogind included) hands out a FIFO and
  ends the session when it closes. A FIFO is now kept until logout, as
  `pam_systemd` does again since 49f7149947. A placeholder (slinit-logind
  3.16 and later) is closed as before.
- **A second `pam_open_session()` on one handle** registered a second
  session and lost the first, which was then never released. It now
  returns the session that is open.
- **`PAM_SILENT`** is honoured for the one message the module sends (an
  area that cannot be used).
- **A FIFO among the shell credentials** held the login at `open()`.
  Credentials are opened non-blocking and read only if regular files.
- **`DBUS_SESSION_BUS_ADDRESS`** is escaped as a D-Bus address value; an
  area name with `;`, `,` or `=` could add an address to it.
- **A failed login left an area's `HOME` and `XDG_AREA` behind**, and a
  second `close_session` wrote the terminal's session-end marker twice.
- **An old logind's FIFO outlived the logout** for a session the daemon
  reported as already existing.

### Fixed in slpam-audit (new in this release, fixed before it)

- It misread pam.d in ways that hid `user_readenv=1`: comments,
  continuations, long lines, brackets, `@include` spellings, the order
  of arguments, the `other` fallback, `Include` in another case. It now
  reads files with code ported from libpam 1.5.3 (`tools/pamconf.c`,
  under Linux-PAM's licence, see `NOTICE`), and a CI job checks it
  against libpam itself.
- `--root` resolved absolute symlinks on the running system, not in the
  target; it now uses `openat2(RESOLVE_IN_ROOT)`.
- It misread sshd_config in 26 ways a differential test against `sshd -T`
  found (quotes, comments, `\r`, NUL, patterns, first-value rule). It now
  reads it with code ported from OpenSSH 9.6p1 (`tools/sshconf.c`, ISC
  and BSD-2-Clause, see `NOTICE`), and the CI job checks 70 layouts
  against sshd itself.

### Added

- `default-capability-bounding-set=` and `default-capability-ambient-set=`,
  as in `pam_systemd`, without libcap. No default ambient set: see
  README.md for why.
- Session resource limits from `pam_set_data()` (`systemd.memory_max`,
  `systemd.tasks_max`, `systemd.cpu_weight`, `systemd.io_weight`,
  `systemd.runtime_max_sec`) are sent as `CreateSession` properties,
  parsed by systemd's rules. slinit-logind does not enforce them yet. A
  daemon that refuses them (elogind refuses any) gets the session without
  them and a warning in the log.
- `slpam-audit`: checks `/etc/pam.d` and `sshd_config` for what makes the
  module unsafe or ineffective — `pam_env.so user_readenv=1` ahead of it,
  `AcceptEnv`/`PermitUserEnvironment` reaching `XDG_*`, a second session
  module, arguments the module ignores — following includes the way
  Linux-PAM does, `--root` for an installer's target. Installed to
  `$(BINDIR)`.
- Manual pages: `pam_slinit(8)` and `slpam-audit(8)`, installed by
  `make install`.

### Changed

- A number with a leading zero (`010`, `0x10`) is refused, with a warning,
  as a capability number, task count or weight. systemd reads it in
  another base; refusing beats disagreeing silently.
- Warnings about arguments read "unknown option: X, ignoring" and
  "cannot parse: X, ignoring".
- The default `CFLAGS` add `-fstack-protector-strong`,
  `-fstack-clash-protection` and `-D_FORTIFY_SOURCE=2`; a packager's
  `CFLAGS` still replace them.

### Documentation

- `docs/MIGRATING.md` (from `pam_elogind.so`, and back),
  `docs/TROUBLESHOOTING.md` (every log message), `docs/ARCHITECTURE.md`
  (the source files, after the split by concern), `examples/pam.d/`.

### Tests

- The module against slinit-logind itself and against elogind 252, in
  privileged containers, and logins through `login(1)` and `sshd`
  (`make integration`); CI runs all three.
- `make fuzz` (libFuzzer over every parser, with invariants), `make
  test-audit` (26 configuration trees, among them Void's and
  Ubuntu's stock `/etc/pam.d` and `sshd_config`, and Void's display-manager
  stacks).
