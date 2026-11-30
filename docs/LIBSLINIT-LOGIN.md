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

| Family | Calls |
|---|---|
| processes | `sd_pid_get_{session,owner_uid,unit,user_unit,slice,user_slice,machine_name,cgroup}`, and `sd_peer_get_*` for the process at the other end of a socket |
| users | `sd_uid_get_{state,display,sessions,seats}`, `sd_uid_is_on_seat` |
| sessions | `sd_session_is_{active,remote}`, `sd_session_get_{state,uid,seat,service,type,class,desktop,display,remote_user,remote_host,tty,vt}` |
| seats | `sd_seat_get_{active,sessions}`, `sd_seat_can_{multi_session,tty,graphical}` |
| listings | `sd_get_{sessions,seats,uids,machine_names}`, `sd_machine_get_{class,ifindices}` |
| change notification | `sd_login_monitor_*` |
| sd-daemon | `sd_notify*`, `sd_pid_notify*`, `sd_notify_barrier`, `sd_listen_fds*`, `sd_is_*`, `sd_booted`, `sd_watchdog_enabled` |
| journal writer | `sd_journal_{print,printv,send,sendv,perror}` and their `_with_location` forms, `sd_journal_stream_fd` |

**Not here:** sd-bus, sd-event, sd-device, sd-hwdb, sd-id128, reading
the journal, the `sd_pidfd_*` calls, and anything newer than libelogind
252. Of the 44 Void packages that linked libelogind in November 2026, 28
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
purpose:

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
- **The pointer for the answer is required:** `sd_pid_get_session(pid,
  NULL)` is `-EINVAL`, as in libelogind 252 (newer systemd accepts NULL).

## Where it differs from libelogind

On purpose, and invisible to a program that uses the calls as documented:

- **`NOTIFY_SOCKET`, `LISTEN_*` and `WATCHDOG_*` are read with
  `secure_getenv`.** The library is linked into setuid programs
  (polkit's agent helper); in one, an environment variable the invoking
  user set is ignored.
- **No path can be redirected at run time.** The test build reads its
  files under a fixture root; in the shipped library that root is a
  compile-time empty string.
- **Records and entries are read by length, and bounded.** libelogind
  reads a structured journal entry past its `iov_len`, and writes past
  the end of its array when a seat lists more uids than sessions; here
  the first is read as given and the second answers `-EUCLEAN`. A record
  larger than 256 KiB is refused (`-EFBIG`).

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
the parser here, like libelogind's, keeps the last `UID=` or `ACTIVE=`
it reads. slinit-logind now quotes them as systemd does, and
`tests/lib/test_lib.c` checks that a quoted value with newlines in it
reads back whole and assigns nothing else.

## Tests

| Command | What it shows |
|---|---|
| `make test-lib` | Every call against a fixture `/run/systemd` and `/proc`, real sockets for notify, a captured syslog; plain and under ASan and UBSan (`tests/lib/test_lib.c`) |
| `make check-lib` | The library exports exactly the symbols and versions of `lib/libslinit-login.sym`, nothing else, has its soname, and needs only libc |
| `tests/lib/differential.sh LIBELOGIND` | The same questions to libelogind and to this library on a fixture tree mounted over `/run/systemd`, then the journal and sd-daemon calls by what reaches `/dev/log` and `NOTIFY_SOCKET`; every line compared. Needs unprivileged user namespaces |
| `tests/lib/differential -p LIB` | Every `sd_pid_*` question about every process in `/proc`, for comparing two libraries on a live system |

CI runs the first two with gcc, clang and on musl, and the comparison
against Void's libelogind 252.39, pinned by checksum. Not shown by any of
them: a real consumer (polkit, gdm) running on this library on a
Sunlight machine.
