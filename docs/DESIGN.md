# Why pam_slinit.so is built the way it is

The decisions behind the module, the evidence for each, and its
behaviour stated against `pam_systemd` and `pam_elogind`. `man
pam_slinit` is the reference for administrators (every argument,
variable and return value); [ARCHITECTURE.md](ARCHITECTURE.md) is the
map of the source. This page is the reasoning, and a change that
reverses one of these decisions needs to engage with the evidence here
rather than restate the preference.

Through 1.11.0 this text was the body of `README.md`; links into that file
at a tag still find it there.

## Why this repository exists

`slinit-logind` already owns `org.freedesktop.login1` — sessions, seats,
users, inhibitors and sleep. What is missing is the *login hook*: the
thing that calls `CreateSession` when a user logs in. Today that is
`pam_elogind.so`, which ships in the **elogind package**, and
`gnome-shell`, `xfce4` and `kde-plasma` depend on that package. So the
elogind *daemon* is already switched off while the *package* stays
mandatory.

**Shipping this module does not by itself remove elogind.** The
dependency has to change distro-side in `slpkgs` as well. Two pieces of
work, not one. (On Sunlight both are done: since 2026-11-29, on slpkgs'
`next`, the desktop metapackages depend on `slpam` instead.)

## Decisions, and the evidence behind them

### C, not Go

Every other Sunlight component is Go. This one is not, and the reason is
not taste.

A PAM module is a shared object `dlopen`ed into `login`, `sshd`, `gdm`
and `su`. Building it with Go's `-buildmode=c-shared` would put the Go
runtime — and its scheduler threads and garbage collector — inside every
process that authenticates anybody. Those processes fork.

slinit already measured this in `lib/slinit-mlock`, where the same
question came up for an `LD_PRELOAD`: the Go shared object was **1.9 MB
against 17 kB** for the C one, and preloading it took a trivial process
from 2.8 MB and one thread to **78 MB and two**. A PAM module is loaded
far more often than a preload, into processes that are far more
sensitive.

### libdbus-1, not sd-bus

elogind's module uses `sd-bus`, which comes from libsystemd or
libelogind. Linking against either would reintroduce exactly what this
module exists to remove.

`libdbus-1` is already present at runtime on a Sunlight system, because
`dbus-daemon` links it — so `pam_slinit.so` adds no new runtime
dependency.

Verified against the installed rootfs rather than assumed. The built
module's direct `NEEDED` entries are exactly three — `libdbus-1.so.3`,
`libpam.so.0`, `libc.so.6` — and in the Sunlight rootfs
`libdbus-1.so.3` itself needs only `libc.so.6`. `libsystemd` is not in
that rootfs at all.

On a systemd distribution the same object does load `libsystemd`
transitively, because `libdbus-1` is built with systemd support there.
That is a property of the host's dbus, not of this module, and it is
worth knowing before someone reads an `ldd` on a development machine and
concludes the opposite.

### `CreateSessionWithPIDFD`, falling back to `CreateSession`

The module names the session leader by a pidfd, so a pid recycled between
the module reading it and slinit-logind acting on it cannot make another
process the leader. slinit-logind has the call from 3.16; against an
older one the call fails with `UnknownMethod` and the module retries with
`CreateSession` and the pid, as `pam_systemd` does against an older
logind. Both carry systemd's signatures exactly.

## The session lifetime contract

A session ends when its leader process exits, which slinit-logind watches
through a pidfd, or when `pam_sm_close_session` calls `ReleaseSession`.
That is systemd's contract since v258.

The file descriptor `CreateSession` returns is not part of it. Before v258
it was a FIFO whose closing ended the session; systemd now returns a
placeholder (an eventfd), and so does slinit-logind from 3.16 (earlier
versions returned a FIFO they never watched). The module closes a
placeholder at once, but keeps a FIFO — above stdio, close-on-exec — until
`pam_sm_close_session`, and closes it after `ReleaseSession`: a logind
older than v258, elogind included, ends the session the moment its FIFO
closes, and a module that answers to whatever owns `org.freedesktop.login1`
must not end every session on a system where that is still elogind.
`pam_systemd` went back to keeping it for the same reason (49f7149947,
logind not yet restarted after an upgrade).

`ReleaseSession` still matters: it ends the session when the login does,
not when the leader exits, which differs for a display manager's worker
or a session that left a process behind. The module releases only a
session it created; for an `existing` one it does nothing at close, since
that session belongs to whoever created it.

## What the module sends

The rules `pam_systemd` applies before `CreateSession`, so a session
looks the same to slinit-logind whichever module registered it
(`src/context.c`, tested by `make test`):

- type, class, desktop, seat and VT come from `XDG_SESSION_TYPE`,
  `XDG_SESSION_CLASS`, `XDG_SESSION_DESKTOP`, `XDG_SEAT` and `XDG_VTNR` in
  the PAM environment, then the process environment, then the module's
  `type=`, `class=` and `desktop=` arguments;
- a tty containing `:` is an X display; `cron` and `ssh` are not ttys;
  a `/dev/` prefix is dropped;
- the PAM service `systemd-user`, through which a user's service manager
  is started, is not a login: type `unspecified`, no tty, and class
  `manager` unless one was asked for, or `manager-early` for root and
  another intrinsic, system or dynamic user (systemd 4cb4e6cf6d). As
  `background`, what it was before, the manager's own session would ask
  the daemon for a service manager. A daemon without these classes gets
  `background`;
- the session is remote when `PAM_RHOST` names a host other than
  `localhost`, a name below it or either with `.localdomain`. The addresses
  `127.0.0.1` and `::1` count as remote: a login through an ssh tunnel or a
  proxy on this machine comes from there, wherever its user sits;
- type defaults to `x11`, `tty` or `unspecified`; class to `background`
  for `unspecified`, else `user`, and then, when no class was asked for,
  as `pam_systemd` picks it from what the user is (systemd's disposition,
  from the uid: 0 and 65534 intrinsic, up to 999 system, 60578-60705 and
  61184-65519 dynamic): for root, `user-early`; for another intrinsic,
  system or dynamic user, `user-light` unless the session is graphical
  (`x11`, `wayland`, `mir`); for any of them, root included,
  `background-light` for `background`; for a regular user logging into
  an area, `user-light` or `background-light`. A light class gets no
  user service manager from slinit-logind (since 4.8.0 it starts one, as
  systemd starts `user@UID.service`), and an early one may log in before
  the system is up. cron and ssh set their class themselves, so it
  stays. A daemon
  that does not know these classes (elogind 252, systemd-logind before
  v256) refuses them; the module then registers the session as `user`
  or `background`, with a warning, as it did before it picked them;
- for a tty, seat and VT number are left to slinit-logind, which derives
  them from a virtual-console tty as systemd-logind does;
- for an X display with no `XDG_VTNR`, the module asks the X server: it
  connects to the display's socket, takes the peer's pid and reads that
  process's controlling tty. A VT there puts the session on `seat0`. A
  display manager that sets `XDG_SEAT` and `XDG_VTNR` skips this; `xdm`
  and its kind set neither and would otherwise get a session with no seat.
  The peer must be root or the user being logged in, because any user can
  bind the abstract socket name of a display nobody is serving; and the
  connect gives up after two seconds, so a server that has stopped
  accepting does not hold the login. With class `none` it is not asked.

It then exports `XDG_SESSION_ID`, `XDG_SESSION_TYPE`, `XDG_SESSION_CLASS`,
`XDG_SESSION_DESKTOP`, `XDG_SEAT`, `XDG_VTNR`, and, when the session
belongs to the user being logged in and its runtime directory exists and
is theirs, `XDG_RUNTIME_DIR` — plus `DBUS_SESSION_BUS_ADDRESS` if a user
bus is listening at `$XDG_RUNTIME_DIR/bus`. `XDG_SESSION_DESKTOP`,
`XDG_SEAT` and `XDG_VTNR` with no value, and `XDG_AREA` when there is no
area, are removed rather than left as an earlier module set them (a
display manager's `XDG_VTNR` is a request; a session the daemon gave no
VT is not on one). `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS` are
only ever set: when the session has no runtime directory of this user's,
or no user bus, a value already in the PAM environment stays (an area
login with no runtime directory is the exception: its `XDG_RUNTIME_DIR`
is removed).

A `SessionBusy` answer is success with no session variables exported:
there is nothing to open. systemd-logind sends it for a caller already in
a session, `su` and `sudo` above all. slinit-logind sends it from the
version that refuses nested sessions, for the same case and for a VT on
`seat0` that a non-greeter session already holds; a login on such a VT
therefore goes through with no session, and none of what "active on the
console" grants. Earlier slinit-logind versions open a nested session
instead.

If the login fails after the session was created, the module releases the
session, drops the inhibitor lock and removes `XDG_SESSION_ID`,
`XDG_SEAT`, `XDG_VTNR`, `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS`
from the PAM environment before returning the error: nothing is left
naming a session that no longer exists. Type, class and desktop stay,
since they describe what was asked for and a display manager sets them
before the module runs.

A login that fails, at registration or later, still gets the capability
sets of the module's arguments and what the user record says (below).
With `optional` on the line it goes on, and what the administrator took
away must not depend on slinit-logind being there, nor on the user, who
owns the directory an area's runtime directory is made in. `pam_systemd`
skips them when it fails; it does not fail, though, when there is no
logind at all. Root is no exception: an ssh login to repair a machine whose
slinit-logind is down has the bounding set of `sshd`'s line. The nice level
adds up, so it is applied once for a handle (`slinit.nice`). The umask and
the resource limits of the user record are applied in full once for each
open (`slinit.applied`): a second line of the module must not undo what
`pam_umask` or `pam_limits` restricted between the two, and an application
that opens the session again, after a close or a failed open, runs those
again, so the record applies after them again. The module tells the two
apart by the `argv` array libpam passes: one for each line, and the same
one each time while libpam keeps the parsed stack. The line that applied
the record and runs again is a new open. Any other line, with no close
between, applies only what is stricter than the settings in force: it is a
later line, or the first one again in a stack that was parsed anew because
the application set `PAM_SERVICE` after a failed open, and the module
cannot tell. Lines without arguments all get `NULL` and are not told apart
either. So a second line never loosens what came between, but it does
tighten to the record what `pam_umask` or `pam_limits` loosened after the
first. (Should the new parse happen to put a later line's `argv` where the
first one's was, the record applies in full there.)

Class `none`, from `class=none` or `XDG_SESSION_CLASS=none`, registers
nothing and succeeds.

`XDG_SESSION_INCOMPLETE=yes` turns a session of class `user` into
`user-incomplete`, as `pam_systemd` does since v258: a display manager
says so for a session it has not finished setting up (a password change,
a first-login wizard), and the session's owner upgrades it with
`Session.SetClass("user")` once it is. slinit-logind accepts that call
only from `user-incomplete`, and only from the owner. Asked for any other
class, the flag is logged and ignored, as `pam_systemd` ignores it. A
daemon that does not know the class (elogind 252, which a half-migrated
system still runs, and systemd-logind before v256) answers `Invalid
session class user-incomplete`; the module registers the session as
`user` instead, with a warning, as it would have been before the flag was
read. `pam_systemd` needs no such retry: it ships with its logind.

## What else it does, as `pam_systemd` does

Checked against systemd v262 (`src/login/pam_systemd.c`). All of it also
happens when there was no session to register (class `none`,
`SessionBusy`). When registering one fails, only the user record and the
capabilities are applied.

- **`HOME`** is set from the user's passwd entry.
- **Inhibitor lock.** `inhibit=shutdown:sleep` (or `XDG_SESSION_INHIBIT`),
  with `inhibit-why=` (or `XDG_SESSION_INHIBIT_WHY`), takes a block-mode
  lock through `Inhibit` and holds it until the session closes. Failing
  to get it is logged and the login goes on.
- **Areas.** `area=work` (or `XDG_AREA`) logs the user into
  `~/Areas/work`: `HOME` points there, `XDG_AREA` is set, and
  `XDG_RUNTIME_DIR` becomes `<runtime>/Areas/work`, created if missing
  (if it cannot be, the login fails). The area must be a directory the
  user owns; if not, they are told and get their ordinary home.
  `src/area.c`: the runtime directory belongs to the user, so each level
  is opened without following symlinks and a new directory is renamed
  into place only once its ownership is right.
- **Session markers.** For a `tty` session with a terminal on stdout and
  `TERM` not `dumb`, the OSC 3008 `start` sequence is written at open and
  its `end` at close (`src/osc.c`).
- **User records.** systemd's JSON user record for the user, from
  `/etc/userdb/<user>.user` (then `/run/userdb`, `/run/host/userdb`,
  `/usr/local/lib/userdb`, `/usr/lib/userdb`, first found), or from PAM
  data another module left under `systemd-user-record-<user>`. From it,
  as `pam_systemd`'s `apply_user_record_settings()`: the umask, the
  record's `environment`, `EMAIL` from `emailAddress`, `TZ=:<zone>` from
  `timeZone` (an installed zone only), `LANG` and `LANGUAGE` from
  `preferredLanguage` and `additionalLanguages` (an installed locale
  only), the nice level, the resource limits (as close as the process may
  set them), and `capabilityBoundingSet` and `capabilityAmbientSet` over
  the module's arguments; the record is also that of its `aliases`, and
  of `name@realm`, when it gives the uid; `disposition` decides the class
  with the uid,
  and `defaultArea` is the area when the login names none. `perMachine`
  sections that match this machine's id or hostname override the top
  level, field by field, and a field given as `null` clears it, as in
  systemd. `src/userrecord.c`, with `src/json.c`, a JSON reader that refuses
  what RFC 8259 does not allow, duplicate keys and `\u0000` included.
- **Shell credentials.** `shell.prompt.prefix`, `shell.prompt.suffix` and
  `shell.welcome` from `$CREDENTIALS_DIRECTORY`, if the service has one,
  become `SHELL_PROMPT_PREFIX`, `SHELL_PROMPT_SUFFIX` and `SHELL_WELCOME`.
- **`XDG_SESSION_EXTRA_DEVICE_ACCESS`** is carried into the session.
- **Resource limits.** A module earlier in the stack can give the session
  limits with `pam_set_data()` under `systemd.memory_max`,
  `systemd.tasks_max`, `systemd.cpu_weight`, `systemd.io_weight` and
  `systemd.runtime_max_sec`, as for `pam_systemd`. They go to
  `CreateSession` as `MemoryMax` (or `MemoryMaxScale` for a percentage),
  `TasksMax`, `CPUWeight`, `IOWeight` and `RuntimeMaxUSec`, parsed by the
  rules systemd uses (`src/resources.c`): `1.5G`, `50%`, `1h 30min`,
  `idle`. A value that does not parse is logged and left out; the login
  goes on. See below for what slinit-logind does with them.
- **Capabilities.** `default-capability-bounding-set=` and
  `default-capability-ambient-set=` take a comma-separated list of
  capabilities (`CAP_WAKE_ALARM,CAP_BLOCK_SUSPEND`, any case, or numbers);
  a leading `~` removes the listed ones from the full set instead. The
  bounding set limits what anything in the session can ever gain, setuid
  programs included; the ambient set is raised in the login process and
  added to its inheritable set. Applied after the environment, as
  `pam_systemd` applies them; a failure is logged and the login goes on.
  A capability the kernel will not raise, or not drop from the bounding set,
  does not keep the others from being raised or lowered, and what the
  bounding set leaves out goes from the inheritable and ambient sets anyway.
  `src/caps.c`, with no libcap.

Options: `debug` (also `debug=yes|no`), `class=`, `type=`, `desktop=`,
`area=`, `inhibit=`, `inhibit-why=`, `default-capability-bounding-set=`,
`default-capability-ambient-set=`.

## The environment is input, so guard it

`XDG_SESSION_CLASS`, `XDG_SESSION_TYPE`, `XDG_SEAT`, `XDG_VTNR`,
`XDG_AREA` and `XDG_SESSION_INHIBIT` are read from the PAM environment
and then from the process's own, exactly as `pam_systemd` reads them.
That is what lets a display manager describe its session, and it is safe
only while the user being logged in cannot set them:

- `XDG_SESSION_CLASS=greeter` is allowed to share a VT that another
  session holds, which slinit-logind otherwise refuses;
- `XDG_SEAT` and `XDG_VTNR` say which console the session is on, and
  being active on a console is what polkit's `allow_active` rules reward;
- `XDG_SESSION_INHIBIT=shutdown` blocks the machine from powering off for
  as long as the session lasts.

So, in the stack that loads this module:

- no `pam_env.so user_readenv=1`, and nothing else that copies
  user-controlled files into the PAM environment, before `pam_slinit.so`;
- `sshd_config` must not `AcceptEnv XDG_*`, nor `PermitUserEnvironment`;
- a service that calls PAM with these already in its own environment
  passes them on: that is the feature, so it must be the service's
  intent.

The module cannot tell a display manager's variable from a user's, so
this has to be checked in `/etc/pam.d` and `sshd_config` wherever it is
wired in. `slpam-audit` does that: it follows each service's stack
through its includes, and reports `pam_env.so user_readenv=1` ahead of
the module, `AcceptEnv` or `PermitUserEnvironment` that reach `XDG_*`,
a second session module in the same stack, and arguments the module
would ignore, as `FILE:LINE: LEVEL: MESSAGE`. On a system not migrated
yet it checks the stacks that load `pam_elogind.so`, as they would be.
`--root /mnt` audits an installer's target; `man slpam-audit` has the
rest.

## Varlink first, then D-Bus

`pam_systemd` registers a session through `io.systemd.Login`, the
Varlink interface systemd-logind serves on
`/run/systemd/io.systemd.Login`, and uses D-Bus only when it cannot
connect there. This module does the same (`src/varlink.c`, with the
messages built and read in `src/varlinkmsg.c`), for two reasons. A
login over Varlink does not go through dbus-daemon, and a wedged or full
dbus-daemon has held logins twice (the authentication timeout and the
listen-queue probe below are what is left of those). And Varlink is the
only interface that takes `XDG_SESSION_EXTRA_DEVICE_ACCESS` as a list:
over D-Bus it is exported and not sent.

The wire format is Varlink's: one JSON object, then a NUL byte, each way,
one call per connection. `CreateSession` carries `UID`, `PID` (an object:
`pid`, and when the kernel has pidfs, `pidfdId`, the inode number of a
pidfd for this process, and `bootId`, the boot it belongs to, as systemd
names a process that cannot be recycled), and `Service`, `Type`,
`Class`, `Desktop`, `Seat`, `VTNr`, `TTY`, `Display`, `Remote`,
`RemoteUser`, `RemoteHost` and `ExtraDeviceAccess`, as `pam_systemd`
sends them: strings only when non-empty, `VTNr` only when non-zero, the
device-access ids (`XDG_SESSION_EXTRA_DEVICE_ACCESS` split at `:`, as
given: an id names the devices udev tagged `xaccess-<id>`, not a path)
only when there is one, and type and class as the interface's enums,
with `_` for `-` (`user_early`). Every string is escaped, though every
one has already passed the UTF-8 and control-character check. The reply
must carry `Id` (letters and digits, as systemd's session ids), an
absolute `RuntimePath` and a `UID`; `Seat` and `VTNr` may be there. Its
UID decides `XDG_RUNTIME_DIR` as the D-Bus reply's does. There is no
session fd: the session ends with its leader, this process, or with
`ReleaseSession`.

When Varlink is used, and what each answer means:

- **Only without resource limits.** `io.systemd.Login` has no
  properties, so a session with `systemd.*` limits goes over D-Bus, as
  `pam_systemd`'s `can_use_varlink()` decides. Its extra devices are then
  exported and not sent.
- **No socket, nothing listening, not a socket** (`ENOENT`,
  `ECONNREFUSED`, `ENOTSOCK`, `ENOTDIR`): D-Bus, with a line only under
  `debug`. That is slinit-logind 4.10.0 and before, and elogind. Any
  other error from the connect is D-Bus too, with a warning.
- **A full listen queue** (`EAGAIN` from a connect that does not block):
  D-Bus, with a warning. Nothing was sent, so nothing can have been
  created, and the D-Bus path has bounds of its own.
- **The request not written whole** within `SLPAM_CONNECT_TIMEOUT_MS`
  (ten seconds), or the write failing: D-Bus. A Varlink server acts on a
  message only once it has its NUL.
- **The connection reset before a reply** (`ECONNRESET`, or `EPIPE` while
  writing): the call again, with a warning. A unix socket answers that when
  the other end closed it, or its listening socket, with something left
  unread; one call goes out on a connection, so what was left ends with the
  call's NUL. A login daemon that is killed or crashes with a login in its
  queue leaves it so. One that is told to stop (SIGTERM) and still takes
  the call, then exits without answering, gives an end of file instead:
  that is under "anything else" below, and the login fails.

  The process that had the socket had the bus name too, so D-Bus has nobody
  to ask either until the next daemon is up (slinit-logind has no
  activation file, and may need three seconds to its bus name). The module
  waits for it for at most `SLPAM_RESTART_TIMEOUT_MS` (eight seconds), and
  tries the Varlink socket every 50 ms. Each second, at a moment that
  differs from one login to the next, it also looks at who owns
  `org.freedesktop.login1`, for a daemon without that socket, with one last
  look just before it gives up, and closes the connection again:
  dbus-daemon takes 256 connections of root's, the new daemon needs one
  before it opens its socket, and the logins waiting for it must not have
  them all. A look takes a second at most, so a bus
  that hangs does not make the wait longer. An owner with another pid than
  the process that was listening (`SO_PEERCRED`) is the next daemon. The
  same pid may be a daemon on its way out, and a call sent to it would be
  lost, this time with no way to know whether it was read; it counts after
  three seconds. A process that leaves the call unread twice is refusing
  connections (slinit-logind at its limit), and D-Bus is used at once.

  The first repeated call that may have been read ends all this, whatever
  its answer. All of it is within the 25 seconds the first call had, and a
  call is not repeated with less than five of them left
  (`SLPAM_REPEAT_MIN_MS`): the daemon could register a session after the
  module gave up on it. Logout does not wait: the session ends with its
  leader anyway, so a release that was not read goes to D-Bus, once. A
  login that finds no socket, or nobody listening, has lost no call and
  does not wait either.
- **`org.varlink.service.MethodNotFound` or `InterfaceNotFound`**: D-Bus.
  The daemon has a Varlink socket and no `io.systemd.Login` on it.
- **`io.systemd.Login.AlreadySessionMember` and
  `VirtualTerminalAlreadyTaken`** (another session holds the VT): success
  with no session, as `SessionBusy` over D-Bus, which is the daemon's one
  answer there for both. `pam_systemd` fails the login on the second over
  Varlink and lets it through over D-Bus.
- **`org.varlink.service.InvalidParameter` for `Class`**, with a class
  that has a fallback (`slpam_class_fallback()`): the call again, as that
  class, as over D-Bus.
- **`org.varlink.service.InvalidParameter` for `ExtraDeviceAccess`**: the
  call again without the list, with a warning. `pam_systemd` fails the
  login here. The variable may come from a lax stack or a display
  manager's guess, and the access it asks for is an extra on top of the
  session; losing the session over it costs the user more than the
  devices are worth, as the module already judges for resource limits
  over D-Bus. The ids are not checked here: the daemon decides what an
  id may be (slinit-logind: letters, digits, `-`, `_`, `.`, at most 64).
- **Anything else after the whole request went out** — any other error,
  no answer within `SLPAM_CALL_TIMEOUT_MS` (25 seconds), the connection
  closed without an answer, a reply that is not JSON, larger than 64 KiB
  or without what it must carry: the login fails, logged, as a D-Bus call
  that times out fails it. The daemon may have created the session, and
  trying D-Bus could create a second one for the same login. When the
  reply names the session and only the rest of it (or the form of the id)
  is wrong, that session is released by that id, as at close: over
  Varlink, and over D-Bus when the daemon has no `ReleaseSession` there or
  never read the call. One whose id is not valid in a D-Bus reply is
  released over D-Bus, unless it existed before. The log says when the
  release failed. An empty id, `self` and `auto` are never sent: a logind
  reads them as the caller's session or its user's, not as the one just
  made.

How the session was created is kept in the handle
(`slinit.session-varlink`). At close a session created over Varlink is
released over Varlink, by its leader, as `pam_systemd` releases it, and
over D-Bus when the Varlink service cannot be reached or does not have
the method; one created over D-Bus is released over D-Bus. The inhibitor
lock is D-Bus only, as it is for `pam_systemd`.

A Varlink release the daemon refuses is not retried over D-Bus, as
`pam_systemd` does not retry it. slinit-logind honours it only from
inside the session, so an application that calls `pam_close_session`
from a process outside the session it opened (none of login, su, sshd,
cron or the display managers do) gets `PAM_SESSION_ERR` at close where
1.13.0, releasing over D-Bus as root, did not; the session then ends
with its leader.

## What the module does not trust

- **The bus address.** The system bus address is compiled in
  (`SYSTEM_BUS_ADDRESS`, by default what `dbus-1.pc` says) and
  `DBUS_SYSTEM_BUS_ADDRESS` is never read. libdbus would read it, and an
  address can be `unixexec:path=...`, a program to run. libdbus ignores
  the variable in a setuid process, but tells one by comparing the real,
  effective and saved ids, so a setuid program that has made all three
  root and still has its caller's environment when it opens the session
  would run the caller's program as root. Override `SYSTEM_BUS_ADDRESS`
  only to point a test build at a private bus.
- **The Varlink address.** `/run/systemd/io.systemd.Login` is compiled in
  too (`VARLINK_LOGIN_ADDRESS`) and read from nowhere at run time. Only
  root can create a socket under `/run/systemd`, and the module checks
  that it did: before it sends anything it asks the kernel who listens
  there (`SO_PEERCRED`), and unless that is root (or the module's own
  user, as in a test build) it says so and uses D-Bus. `pam_systemd` does
  not check. In a user namespace a daemon outside it shows as uid 65534,
  so a socket bind-mounted from the host is not used. A test build points it
  at a mock, and must: the default on a machine running systemd is that
  machine's own logind.
- **A Varlink daemon that stops answering.** The connect does not block,
  the request has ten seconds to go out, the reply 25 seconds to arrive
  whole, and a reply is at most 64 KiB; the socket is close-on-exec and
  closed on every path, and a peer that hangs up while the request is
  written cannot kill the login process with `SIGPIPE`
  (`MSG_NOSIGNAL`). The reply is read with the module's own strict JSON
  reader, which refuses a duplicate key.
- **File descriptors nobody asked for.** Any process at the other end of
  a unix socket can attach descriptors to what it sends. None is ever
  expected on the sockets the module makes itself: the connection to
  `io.systemd.Login`, whose two replies carry none, the one to an X
  server, and the probe of the system bus. All three come from
  `slpam_unix_socket()` (`src/unixsock.c`), which turns `SO_PASSRIGHTS`
  off before the connect: from Linux 6.16 the kernel refuses such a
  message and its sender gets `EPERM`, as with systemd's own sockets since
  b683d93d60. A login daemon that attached one to its reply would see that
  reply refused, and the login would fail if it sent no other;
  neither slinit-logind nor systemd-logind attaches any. On an older
  kernel nothing changes and nothing is logged: the sockets are read with
  `recv()`, which has no room for descriptors, so the kernel closes them.
  The D-Bus connection is libdbus's, and must accept them: the reply to
  `CreateSession` there carries the session fd. libdbus closes the
  connection when it has no room for one, and the new session's id is lost
  with it. So a spare descriptor is held while the call waits, and given up
  when there is something to read; without one the call is not made. In a
  program with threads another can still take it in that instant, and the
  session then lasts as long as the process.
- **Strings that are not UTF-8.** D-Bus strings must be UTF-8, and libdbus
  answers one that is not by calling `abort()` in the process that loaded
  the module. A remote host name, an X display or an `XDG_*` value that
  is not valid UTF-8 is logged and left out; `remote` stays set for a
  host name that could not be sent.
- **A bus that stops answering.** libdbus waits without any timeout for
  a bus that accepted the connection and never completes authentication;
  every login would hang on a wedged dbus-daemon, the root console
  included. The module drives the handshake itself and gives up after
  ten seconds (`SLPAM_CONNECT_TIMEOUT_MS`); each call after that is
  bounded by its own timeout. The `connect()` before it is libdbus's own
  and blocking: once a wedged dbus-daemon's listen queue is full, it
  waits for ever. So the module first connects without blocking to the
  same socket and, if the kernel says the queue is full (`EAGAIN`),
  fails the call at once. A connection keeps its place in the queue until
  it is accepted, closed or not, so a probe that got in may have taken the
  last place, and libdbus's connect would wait for ever behind it. The
  probe therefore also asks the bus which authentication mechanisms it
  has (`AUTH`, which any server answers before authentication) and waits
  for the answer, within the same ten seconds: a bus that answers has
  accepted the probe and is running. libdbus cannot take over that socket,
  so the probe is closed and libdbus connects again. What still blocks is
  a bus that stops between the two with its queue filled by others.
- **Control characters.** A newline, tab or DEL in any string the
  module sends (type, class, desktop, seat, tty, display, the remote user
  and host, the inhibit strings) is logged and left out, as invalid
  UTF-8 is. None belongs in a session's description, and a daemon that
  writes the strings into an env-file record unquoted, as slinit-logind
  did up to 4.8.0, reads a newline as the start of a line of its own:
  a desktop of `x\nUID=0\nACTIVE=1` forged the record polkit reads.
  `pam_systemd` sends them and leaves it to systemd-logind, which
  refuses an unsafe desktop and quotes the rest.
- **A desktop the daemon would refuse.** systemd-logind, and
  slinit-logind after 4.8.0, refuse the whole session for a desktop with
  a quote or a backslash in it. The desktop only describes the session,
  so the module leaves it out with a warning instead; `pam_systemd` sends
  it and the login fails. Type and class are sent as given: they decide
  what the session is, and `slpam-audit` reports a bad one on the
  module's line.
- **`$XDG_RUNTIME_DIR/bus`.** `DBUS_SESSION_BUS_ADDRESS` is exported only
  when that name is itself a socket, not a symlink to something.

## Where it still differs from `pam_systemd`

- **A failed marker.** `pam_systemd` fails the login when it cannot write
  the OSC `start` sequence. This module logs it and carries on: a marker
  for the terminal's benefit is not worth a refused login.

- **No login daemon.** `pam_systemd` returns success without a session
  when `/run/systemd/seats` is not there, that is, when logind is not
  running. This module returns `PAM_SESSION_ERR`: a stack that can do
  without a session says so, with `-session optional`, and one that
  cannot must not be told there is one.
- **How long a call may take.** `pam_systemd` waits up to two minutes for
  `CreateSession`; this module 25 seconds for each call
  (`SLPAM_CALL_TIMEOUT_MS`), D-Bus's own default.
- **PAM data.** What the module keeps between open and close is under
  `slinit.` names, not `systemd.session-fd` and the like, which are
  `pam_systemd`'s own. It reads the `systemd.` limits and
  `systemd-user-record-<user>`, which are meant for it, but does not leave
  a record it loaded under that name for later modules, as `pam_systemd`
  does: Sunlight has none that reads it.
- **Release.** `pam_systemd` no longer reads `existing` and releases
  whatever `XDG_SESSION_ID` names. This module releases only a session it
  created: slinit-logind lets root release any session, and matches an
  existing one by leader pid.
- **Varlink, where it goes wrong.** Both modules register over
  `io.systemd.Login` first (see "Varlink first, then D-Bus"). They differ
  in what happens when that does not work: `pam_systemd` falls back to
  D-Bus only when it cannot connect, and fails the login on any error
  the daemon answers; this module also takes D-Bus when the daemon
  answers `MethodNotFound` or `InterfaceNotFound` (a socket without
  `io.systemd.Login` on it) or when the request could not be written
  whole, waits for the next daemon when this one died without reading the
  request, and retries a class the daemon refuses as the class it falls
  back to, as it does over D-Bus. Release follows the same rule:
  `pam_systemd` releases over Varlink whenever it can connect; this
  module releases over Varlink only a session it created over Varlink,
  and over D-Bus if the Varlink service has gone since. The leader is
  named as systemd names it (pid, pidfd inode, boot id), with the pidfd
  inode taken only on pidfs, as systemd takes it; `pam_systemd` also
  passes fds over the connection, which `io.systemd.Login` does not use
  for `CreateSession` and this module does not.
- **An empty `inhibit=`** asks for no lock. `pam_systemd` sends it to
  `Inhibit`, which refuses it, and logs that.
- **No default ambient set.** `pam_systemd` gives a regular user on a
  seat `CAP_WAKE_ALARM` when `default-capability-ambient-set=` is not
  given. An ambient capability survives the switch from root to the user
  only where the service manager keeps capabilities across it (systemd's
  `user@.service`); `login`, `sshd` and a display manager's worker do not,
  and Sunlight has no `user@.service`. The default would do nothing there
  except replace what `pam_cap` put in the inheritable set, so there is
  none. For the same reason an ambient set given here is *added* to the
  inheritable set rather than replacing it.
- **Numbers with a leading zero.** systemd reads a capability number or
  a task count, CPU or IO weight with `strtoul` base 0, so `010` is 8 and
  `0x10` is 16. Here both are refused with a warning: an administrator
  reading `tasks_max=010` sees ten, and refusing is better than
  disagreeing with either of them silently.
- **User records.** Only the drop-in files and PAM data: Sunlight has no
  userdbd and no NSS module for userdb, so there is no other source, and
  a user without a record is the passwd entry alone, as in `pam_systemd`.
  The file must be root's and writable by nobody else; `pam_systemd`
  trusts userdb to have checked. A record that cannot be used (broken
  JSON, another user's, another uid than the passwd entry's, a `secret`
  section, a file others may write) is logged and the login goes on
  without it, where `pam_systemd` fails the login; a
  field that cannot be used is left out, as `pam_systemd`'s permissive
  loading leaves it. An empty `capabilityBoundingSet` or
  `capabilityAmbientSet` array is an empty set; systemd reads it as a set
  not given, and the module's argument, if any, decides.
  One capability name as a string, `"CAP_NET_RAW"`, is a set of one; systemd
  wants an array, leaves the field out, and the user keeps every capability. A
  `umask` may be up to 07777, as a number or an octal string, where systemd
  leaves out one above 0777: the kernel ignores the higher bits, and the
  others still restrict.
  A record whose uid cannot be checked (it is not a uid, or only a
  `perMachine` section or `binding` gives another) can only restrict, where
  `pam_systemd` fails the login or, with a permissive load, falls back to an
  earlier uid. Dropping it would hand the user every capability it takes
  away, over a typo; applying it would grant things to an account it may
  not be about. Its bounding set, limits, positive nice level and umask are
  combined with what is in force, the stricter of each, by the same code
  that a second line of the module goes through (`apply_record_limits()`);
  the rest, the disposition included, is dropped
  (`slpam_user_record_keep_restrictions()` lists what stays).
  [USER-RECORDS.md](USER-RECORDS.md) has each field. A readable top-level
  uid that is another's still drops the record whole, as it did in 1.14 to
  1.16: it says that it is about another account, and somebody else's
  limits on this one would be as wrong as somebody else's rights. The home
  directory is still the passwd entry's, not the record's
  `homeDirectory`, and the JSON reader refuses a leading byte-order mark.
- **Resource limits hold only on a recent daemon.** The properties go out
  exactly as `pam_systemd` sends them. slinit-logind after 4.8.0 writes
  them to the session's cgroup (`memory.max`, `pids.max`, `cpu.weight`, or
  `cpu.idle` for `idle`, `io.weight` and `io.bfq.weight`), each on its
  own as systemd does, logging one the kernel will not take, and ends the
  session when
  `RuntimeMaxUSec` has passed; 4.8.0 and earlier accept the array and do
  nothing with it. The module cannot tell which it is talking to.
- **A daemon that refuses the limits still opens the session.** When
  `CreateSession` with properties fails for a reason a retry could
  change, the module retries once without them and logs a warning;
  `pam_systemd` fails the login. elogind refuses every properties array,
  slinit-logind refuses a property it does not know or a value out of
  systemd's range, and a login is worth more than its limits.

Against `pam_elogind` there is one more: `PAM_TTY=cron` and `PAM_TTY=ssh`
set the class only when none was given, as `pam_systemd` does, where
`pam_elogind` overwrites it.

