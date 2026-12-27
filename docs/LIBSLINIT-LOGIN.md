# libslinit-login

**sd-login, sd-daemon and the sd-journal writer for programs built
against libelogind, answered from slinit-logind's records.** It is the
way off `libelogind.so.0`, the last piece of elogind on a Sunlight system
once `pam_slinit.so` registers the sessions and slinit-logind owns
`org.freedesktop.login1`.

polkit, accountsservice, udisks2, gdm, mutter, kwin, NetworkManager,
pulseaudio and others link libelogind for the sd-login calls: which
session a process is in, whether that session is active, who sits at a
seat. Those calls never needed elogind's daemon. They read the records a
logind writes under `/run/systemd` and the process's cgroup, and
slinit-logind writes the same records in the same layout. This library
reads them too, without being elogind.

## What it provides

The 80 calls libelogind 252 exports for sd-login, sd-daemon and writing
to the journal, with the same names, signatures and symbol versions
(`sd_pid_get_session@LIBSYSTEMD_209`, ...). A binary linked against
libelogind finds each one here unchanged (`lib/libslinit-login.sym`;
`make check-lib` checks the built library against it).

And 19 sd-login, 3 sd-daemon and 1 sd-journal call systemd added after 252, which a
program built against a newer one prefers when the library has them: the
`sd_pidfd_*` calls, which a reused pid cannot fool, a session's leader,
user name and start time, and the unit cgroups. Each is in the node
systemd gives it (`sd_pidfd_get_session@LIBSYSTEMD_253`,
`sd_session_get_leader@LIBSYSTEMD_254`,
`sd_journal_stream_fd_with_namespace@LIBSYSTEMD_256`,
`sd_session_get_extra_device_access@LIBSYSTEMD_260`,
`sd_pid_get_unit_cgroup@LIBSYSTEMD_263`); 103 symbols in all.

| Family | Calls |
|---|---|
| processes | `sd_pid_get_{session,owner_uid,unit,user_unit,slice,user_slice,machine_name,cgroup}`, and `sd_peer_get_*` for the process at the other end of a socket |
| processes, newer | `sd_pidfd_get_*`, the same questions for the process a pidfd refers to; `sd_{pid,pidfd,peer}_get_{unit,user_unit}_cgroup` |
| users | `sd_uid_get_{state,display,sessions,seats}`, `sd_uid_is_on_seat`; newer: `sd_uid_get_login_time` |
| sessions | `sd_session_is_{active,remote}`, `sd_session_get_{state,uid,seat,service,type,class,desktop,display,remote_user,remote_host,tty,vt}`; newer: `sd_session_get_{username,start_time,leader,extra_device_access}` |
| seats | `sd_seat_get_{active,sessions}`, `sd_seat_can_{multi_session,tty,graphical}` |
| listings | `sd_get_{sessions,seats,uids,machine_names}`, `sd_machine_get_{class,ifindices}` |
| change notification | `sd_login_monitor_*` |
| sd-daemon | `sd_notify*`, `sd_pid_notify*`, `sd_notify_barrier`, `sd_listen_fds*`, `sd_is_*`, `sd_booted`, `sd_watchdog_enabled`; newer: `sd_pid_notify_barrier`, `sd_pid_notifyf_with_fds`, `sd_pidfd_get_inode_id` |
| journal writer | `sd_journal_{print,printv,send,sendv,perror}` and their `_with_location` forms, `sd_journal_stream_fd`; newer: `sd_journal_stream_fd_with_namespace` |

**Not here:** sd-bus, sd-event, sd-device, sd-hwdb, sd-id128, reading
the journal, and the rest of what is newer than libelogind 252
(sd-json, sd-varlink, ...). Of the 44 Void packages that linked libelogind in November 2026, 28
used only what is here; 16 also use sd-bus (sway, swayidle,
xdg-desktop-portal-wlr, libei, libseat, gamemode, fprintd and others),
and one of those, libratbag, sd-event. Those are to be rebuilt against
basu, or libseat against seatd, rather than given a copy of systemd's
bus library here.

## Build and install

```sh
make lib          # lib/libslinit-login.so.0
make check-lib    # its exports, soname and libraries
make test-lib     # the unit tests, plain and under ASan and UBSan
sudo make install # also installs the library, its headers and pkg-config file
```

| Installed | Path (`PREFIX=/usr`) |
|---|---|
| `libslinit-login.so.0`, `libslinit-login.so` | `$(LIBDIR)` (`$(PREFIX)/lib`) |
| `systemd/sd-login.h`, `sd-daemon.h`, `sd-journal.h` | `$(INCLUDEDIR)/slinit-login` |
| `libslinit-login.pc` | `$(LIBDIR)/pkgconfig` |

The headers go under `slinit-login/` so that they do not collide with
elogind's or systemd's; `pkg-config --cflags libslinit-login` points a
build at them.

`make install-elogind-compat` adds `libelogind.so.0` as a link to this
library, which is what lets the programs already built against
libelogind use it. It is not part of `install`: the link replaces a file
the libelogind package owns, so it belongs to the package that replaces
libelogind, not to every install of slpam.

The library needs libc and nothing else.

## Compatible with libelogind, oddities included

Every answer is libelogind 252's, error codes included, so that swapping
the library changes nothing a program can see. `tests/lib/differential.sh`
asks both libraries the same questions on the same records and compares
every answer; it is how the following were found, and they are kept on
purpose. Where the two are meant to differ on a record, it checks that
they do, in the lines it lists and no other:

- **A process's session is the first component of its cgroup path,
  whatever that is.** slinit-logind puts a session's processes in
  `/sys/fs/cgroup/<id>`, so for them this is the session id. A process
  in `/system/sshd` is in session `system`, which has no record, so the
  session calls that follow answer `-ENXIO`. The path is taken relative
  to PID 1's cgroup (less a trailing `/elogind`), and a leading `_` is
  dropped.
- **No units:** `sd_pid_get_unit`, `sd_pid_get_user_unit` and
  `sd_pid_get_machine_name` answer `-ESRCH` for any process. The "slice"
  of a process is its whole cgroup path, and its owner is the `UID=` of
  the session record that path names.
- **The `sd_peer_*` calls do not turn "not in a session" into
  `-ENODATA`** as the `sd_pid_*` calls do; they answer `-ENXIO`.
- **`sd_booted()` is always 0.** libelogind never reports systemd, and a
  program that believed it (gnome-session) would wait for a user manager
  slinit does not run.
- **The journal writer writes to syslog**, facility `LOG_DAEMON`, not to
  journald. On Sunlight slinit serves `/dev/log`, so these messages reach
  the journal. Only `MESSAGE=` and `PRIORITY=` of a structured entry
  count; a message with a location is prefixed `file:line:func:`, each as
  the caller passed it (`CODE_FILE=x.c` from the header's macros) or
  `n/a`. `sd_journal_stream_fd()` answers `-ENOSYS`.
- **`sd_is_mq()` answers `-ENOSYS`.**
- **A number may be written in more ways than a uid.** `VTNR=`,
  `WATCHDOG_USEC`, `LISTEN_FDS`, `LISTEN_PID` and the rest are read as
  libelogind's and systemd's `safe_atou64` reads them: leading space,
  `0x`, `0o`, `0b`, a leading-zero octal; `-ERANGE` for a negative one or
  one too large. A uid is decimal digits with no leading zero: `UID=010`
  is `-EINVAL`, not user 10.
- **The pointer for the answer is required:** `sd_pid_get_session(pid,
  NULL)` is `-EINVAL`, as in libelogind 252 (newer systemd accepts NULL),
  and so is `sd_seat_get_active(seat, NULL, NULL)`, with neither pointer.
  The calls newer than 252 accept NULL, as systemd's do.

## The calls newer than libelogind 252

libelogind 252 has none of these, so there is no libelogind answer to
keep; each answers as systemd's sd-login does (v263), from the same
records, error codes included. On the host's own systemd 262 records
(ten sessions, five uids, a dead and a foreign descriptor), the 60
answers they share with its libsystemd were the same.

- **`sd_pidfd_get_*`** read the pid from the pidfd's
  `/proc/self/fdinfo/<fd>` (`Pid:`), answer the `sd_pid_*` question for
  it, then read the pid again and give the answer only if the pidfd
  still refers to that process: one that died and whose pid was reused
  in between is `-ESRCH`, not someone else's session. As systemd:
  `-EBADF` for a negative or closed descriptor, `-ENOTTY` for one that is
  not a pidfd, `-ESRCH` once the process is reaped, `-EREMOTE` when it is
  in a pid namespace this one cannot see, `-ENOSYS` without `/proc`.
  The answers are the `sd_pid_*` ones, so `sd_pidfd_get_unit` is
  `-ESRCH`, as `sd_pid_get_unit` is here. systemd asks the kernel
  (`PIDFD_GET_INFO`, 6.13) first and reads fdinfo only without it; the
  one answer that differs is a process in another pid namespace, which
  the ioctl reports as `-ESRCH`.
- **`sd_*_get_unit_cgroup`, `sd_*_get_user_unit_cgroup`** answer
  `-ENODATA`, systemd's answer for a process in no unit: slinit runs no
  systemd units. The process's cgroup is read first, so one that does
  not exist is `-ESRCH`. This is not `sd_pid_get_unit`'s libelogind
  `-ESRCH`, which would tell a caller the process is gone.
- **`sd_session_get_username`** is `USER=` (`-ENODATA` if unset),
  **`sd_session_get_leader`** `LEADER=` (`-ENODATA` if unset, `-ERANGE`
  for `0`), **`sd_session_get_start_time`** `REALTIME=` (`-EIO` if
  unset), all `-ENXIO` without the record.
- **`sd_session_get_extra_device_access`** is `EXTRA_DEVICE_ACCESS=`,
  split on whitespace, and the number of ids: 0 and no list when the
  record does not set it, as systemd answers for its own records that
  do not.
- **`sd_uid_get_login_time`** is the user record's `REALTIME=`, for a
  user `active` or `online`; `-ENXIO` without a record or in another
  state, `-EIO` when `STATE=` or `REALTIME=` is unset.
- **`sd_pid_notify_barrier`** and **`sd_pid_notifyf_with_fds`** are
  `sd_notify_barrier` for a pid and `sd_pid_notify_with_fds` with a
  format. **`sd_pidfd_get_inode_id`** is the pidfd's inode on pidfs,
  which names the process until the next boot: `-EOPNOTSUPP` on a kernel
  without pidfs (before 6.9) and on a 32-bit system, `-EBADF` for a
  descriptor that is not a pidfd.
- **`sd_journal_stream_fd_with_namespace`** answers `-ENOSYS` for every
  namespace and for NULL, as `sd_journal_stream_fd()` does here: a
  program that links it loads, and finds no stream to log to.

## Where it differs from libelogind

On purpose, and invisible to a program that uses the calls as documented:

- **`NOTIFY_SOCKET`, `LISTEN_*` and `WATCHDOG_*` are read with
  `secure_getenv`.** The library is linked into setuid programs
  (polkit's agent helper); in one, an environment variable the invoking
  user set is ignored.
- **No path can be redirected at run time.** The test build reads its
  files under a fixture root; in the shipped library that root is a
  compile-time empty string.
- **`NOTIFY_SOCKET` may be an `AF_VSOCK` address**, as in systemd since
  253 and sd_notify(3): `vsock:CID:PORT`, by which a virtual machine
  tells its host that it is up. The CID is a number, `hypervisor`,
  `local` or `host`, and is required. The message goes as a datagram, or
  where there are none (QEMU) over a connection of packets or a stream;
  `vsock-dgram:`, `vsock-seqpacket:` and `vsock-stream:` insist on one.
  It is sent from a port below 1024 when the caller may bind one. Only
  the text travels: descriptors and another process's pid are dropped, and
  the call still answers 1, as systemd's does. On a connection the call
  returns once the host has read the message and closed. Connecting,
  sending and that wait take no longer than 10 seconds together, or than
  the timeout given to `sd_notify_barrier()` if that is less; then the
  answer is `-ETIMEDOUT`, where systemd waits on. It does not mean that
  the message was not delivered: a host that is slow to read or to close
  may still get it, so a caller that sends it again should allow for
  that. A host that sends something back is `-EPROTO`. An address of no
  kind known is `-EINVAL`, libelogind's error, where systemd now says
  `-EPROTO`.
- **`LISTEN_PIDFDID` is checked**, and unset with the other `LISTEN_*`
  variables, as in systemd since 259. slinit sets it next to
  `LISTEN_PID` where the kernel has pidfs (Linux 6.9). When it names
  another process than the caller, the descriptors are not the caller's
  and `sd_listen_fds()` answers 0, even if the pid matches; one that is
  not a number is `-EINVAL`.
- **The `sd_peer_*` calls do not answer for a reused pid.** A socket
  keeps its peer's pid after the peer has exited, and libelogind 252
  answers for whatever process has that pid now. Here the peer is also
  held by a pidfd (`SO_PEERPIDFD`, Linux 6.5), as in systemd since 258,
  and a peer that has been reaped is `-ESRCH`. On an older kernel the
  answer is libelogind's.
- **A record no logind wrote is refused, whole.** One that sets any field
  twice is `-EBADMSG`, where libelogind takes the last: a value that ran
  into the next line looks like this, and the field may be `UID=` or
  `ACTIVE=`. So is one with a control character outside quotes in any
  value, which slinit-logind and systemd always quote. As in libelogind, a
  record with a NUL in it is `-EBADMSG` and one with an assignment that is
  not UTF-8 is `-EINVAL`. Every call about a refused record answers the
  error, whichever field it reads, except these, whose error a program may
  take for a yes: `sd_session_is_active()` and `sd_uid_is_on_seat()` are
  0, `sd_session_is_remote()` is 1 and `sd_uid_get_state()` is `offline`.
  The next section says why.
- **A seat's list of uids with a backslash in it has nobody in it.**
  libelogind drops the backslash and keeps what follows, a blank too, in
  `UIDS=` and `ACTIVE_UID=`, so that `\1000` is 1000, and fails for one at
  the end; here
  `sd_uid_is_on_seat()` is 0 for all of them, the answer that allows
  less, and `sd_seat_get_sessions()` fails. In a session's own `UID=`, a
  vertical tab or form feed before the number is `-EINVAL`, where
  libelogind skips it. No logind writes any of these.
- **A name stays in its directory.** The kernel shows a process outside
  the caller's cgroup namespace at a path like `/../c1`; libelogind
  follows it out of `/run/systemd/sessions` to find the process's owner,
  and here it has none (`-ENODATA`). A `SEAT=` that is not a file name is
  `-EINVAL` for the calls about the caller's own seat.
- **`sd_session_get_desktop()` gives `DESKTOP=` as it is.** elogind
  writes it with C escapes, inside the record's own quoting, and
  libelogind undoes them; systemd no longer does either, and slinit-logind
  writes none. Nothing on Sunlight tells the two apart: slinit-logind
  refuses a desktop name with a backslash in it.
- **Records and entries are read by length, and bounded.** libelogind
  reads a structured journal entry past its `iov_len`, and writes past
  the end of its array when a seat lists more uids than sessions; here
  the first is read as given and the second answers `-EUCLEAN`, as does
  a seat that lists sessions and no uids, for which libelogind answers a
  count of uids and no array. A record
  larger than 256 KiB is refused (`-EFBIG`).

## What a program makes of an error

The rule for a record that libelogind would answer from and this library
refuses: the answer is the one that leads the programs that ask to allow
less. Mostly that is the error, but not always. Read in the sources of
December 2026:

| Program | What it does | Refused record | No record |
|---|---|---|---|
| polkitd, on a seat | `sd_session_get_seat() == 0` | error: not on a seat, `allow_any` | `-ENXIO`: the same |
| polkitd, active | state of the session's user is `active`; if `sd_session_get_uid()` or `sd_uid_get_state()` fails, `sd_session_is_active()` as a boolean, so that an error is "active" | session: 0, not active; user: `offline`, not active, and the session's `ACTIVE=` is not asked | session: `-ENXIO`, active but not on a seat; user: `offline` |
| polkitd, a session's user | `sd_session_get_uid() < 0` is an error | error: refused | the same |
| udisks2 | `sd_uid_is_on_seat() > 0`, else the action for another seat's device | 0 | 0 |
| NetworkManager | `sd_uid_get_sessions() > 0` | error: no session | 0 |
| dbus-daemon, `at_console` | `sd_uid_get_seats() > 0` | error: not at the console | 0 |
| gdm, remote | an error of `sd_session_is_remote()` is "not remote" | 1, and `sd_session_get_uid()`, asked before, already failed | `-ENXIO`: that failed too |
| gdm, `sd_seat_can_graphical()` | below 0 starts no display | error | `-ENXIO` |
| gdm, `sd_seat_can_tty("seat0")` | as a boolean, so that an error is "has VTs" | error: it uses VTs; nothing is allowed by it | the same |
| mutter | `sd_session_is_active() < 0`: it asks logind for its session instead | 0: it takes the session `XDG_SESSION_ID` names, and logind decides about the devices | `-ENXIO` |
| accountsservice | an error is a session it does not count | error | `-ENXIO` |
| pulseaudio | an error of `sd_uid_get_sessions()` leaves the list it had | error | 0, no session |

sddm and kwin ask logind over D-Bus, and upower asks polkit; none of them
calls sd-login for this.

"No record" is libelogind's answer in each case. Each call reads the
record again. A logind renames a new record over the old one, so a reader
finds one or the other, never none in between; but a session that ends
between two calls of polkitd has a seat for the first and is `-ENXIO`,
"active", for the second, here as with libelogind.

`tests/lib/polkit.h` makes polkitd's calls in polkitd's order over a table
of sound, refused and missing records. `test_lib.c` checks each decision,
and `differential.sh` that none allows more than with libelogind.

## A finding for slinit-logind

`sd_login_monitor` wakes when a record is renamed into place or removed
(`IN_MOVED_TO | IN_DELETE`), here as in libelogind and systemd: a logind
writes each record beside the old one and renames it over. slinit-logind
4.4.0 writes `/run/systemd/{sessions,users,seats}` in place
(`os.WriteFile`), which produces neither event. From the code, then, a
monitor learns of a session when it ends but not when it starts or
becomes active; polkit, accountsservice, mutter and pulseaudio watch
these. That is read from the code and shown by the unit tests here (a
write in place does not wake a monitor, a rename does), not yet
observed with a consumer on a running system. The fix belongs in
slinit-logind: write, then rename. **Fixed in slinit-logind 4.4.1**
(slinit `70eb58f0`), which writes each record beside the old one and
renames it over.

A second one, fixed after 4.8.0: slinit-logind wrote a session's strings
into these records unquoted, so a value with a newline in it (a desktop
name taken from `XDG_SESSION_DESKTOP`, say) added lines of its own, and
the parser here, like libelogind's, kept the last `UID=` or `ACTIVE=`
it read (it now refuses the record). slinit-logind now quotes them as systemd does, and
`tests/lib/test_lib.c` checks that a quoted value with newlines in it
reads back whole and assigns nothing else.

A third, for the newer calls, found from the code (slinit-logind 4.9.0
and 4.10.0, `writeCompatSessionFile` and `rewriteCompatAggregates`), and
fixed in slinit 4.11.0 (`e4454f1b`):

- a session's `REALTIME=` is written in **seconds** (`Unix()`), where
  systemd writes microseconds, so `sd_session_get_start_time` answers a
  time in January 1970. It should be `UnixMicro()`.
- a user's record has **no `REALTIME=`**, so `sd_uid_get_login_time`
  answers `-EIO` for every user logged in. systemd writes the time the
  user's first session began.
- `LEADER=0` is written for a session whose leader is not known, which
  `sd_session_get_leader` answers `-ERANGE`; systemd leaves `LEADER=`
  out then, which is `-ENODATA`.

The library reads what systemd's would and does not guess the unit; the
fixes belong in slinit-logind. `EXTRA_DEVICE_ACCESS=` is not written
either, which is right while slinit-logind grants no extra devices.

## Tests

| Command | What it shows |
|---|---|
| `make test-lib` | Every call against a fixture `/run/systemd` and `/proc`, real sockets for notify, a captured syslog, a real child process for the pidfd calls (alive, killed between the answer and the check, reaped); plain and under ASan and UBSan (`tests/lib/test_lib.c`). The vsock notifications need the kernel's loopback (module `vsock_loopback`) and a container that allows `AF_VSOCK`: Docker's default seccomp profile does not, and the program says that it skipped them |
| `make check-lib` | The library exports exactly the symbols and versions of `lib/libslinit-login.sym`, nothing else, has its soname, and needs only libc |
| `tests/lib/differential.sh LIBELOGIND` | The libelogind 252 calls only (libelogind has none of the newer ones to compare): the same questions to libelogind and to this library on a fixture tree mounted over `/run/systemd`, then the journal and sd-daemon calls by what reaches `/dev/log` and `NOTIFY_SOCKET`; every line compared, then the records on which the two differ on purpose. Needs unprivileged user namespaces |
| `tests/lib/differential -p LIB` | Every `sd_pid_*` question about every process in `/proc`, for comparing two libraries on a live system |

CI runs the first two with gcc, clang and on musl, and the comparison
against Void's libelogind 252.39, pinned by checksum. Not shown by any of
them: a real consumer (polkit, gdm) running on this library on a
Sunlight machine.
