# Testing pam_slinit.so and slpam-audit

What each suite runs, against what, and what none of them can show.
The commands are in [README.md](../README.md#testing).

## Unit tests

`make test` (`tests/test_context.c`) exercises the files that take no
PAM handle and open no bus — `context.c`, `options.c`, `caps.c`,
`resources.c`, `osc.c`, `area.c` — directly: the session-description
table, argument parsing, capability names, resource-limit spellings,
the OSC 3008 sequences and the area directories. `tests/test_json.c`
does the same for `json.c`, with a case for every refusal its header
lists. `tests/test_varlink.c` checks `varlinkmsg.c`: the
`io.systemd.Login` calls byte for byte (escaping, enum spellings, what is
left out), and a reply case for every rule the header gives. `make
test-san` runs all three under ASan and UBSan.

`make test-audit` (`tests/audit/run.sh`) runs `slpam-audit` over the
fixture trees in `tests/audit/` and compares its output and exit code
with what each case expects; [tests/audit/README.md](../tests/audit/README.md)
describes the layout. `tests/audit-differential/run.sh` checks how
`slpam-audit` reads `/etc/pam.d` against libpam itself and how it reads
`sshd_config` against `sshd -T` (as root, in a container).

`make fuzz` runs libFuzzer over the parsers (`tests/fuzz/`) for
`FUZZ_SECONDS` (60 by default); it needs clang.

## End to end, against a mock daemon

`make e2e` (`tests/e2e/run.py`) loads the module into a PAM application
with a PAM configuration directory of its own, and has it talk over a
private bus to `tests/e2e/mock_login1.py`, which answers as
slinit-logind would and records what it was asked. Nothing runs as root,
and neither `/etc/pam.d` nor the machine's own bus is touched. It covers
the calls and their fallbacks, what is exported and when, the inhibitor
lock, areas, the terminal markers on a pty, the shell credentials, a
login that fails half-way, everything under "What the module does not
trust" in [DESIGN.md](DESIGN.md#what-the-module-does-not-trust), and
300 logins in one process with a flat heap. The mock also serves
`io.systemd.Login` on a Varlink socket when a case asks for it
(`login(varlink=MODE)`), and the `Varlink` cases cover registration and
release over it, every rule for falling back to D-Bus, and the replies
that must fail a login instead: none in time, a closed connection, not
JSON, too large, a bad session id.

The module it tests is built for the run, with the private bus's address
and the Varlink socket's path compiled in, since neither is read from the
environment. The socket path must be: by default it is the machine's own
systemd-logind's, where a test login would register a real session.

## End to end, against the real daemons

With `SLPAM_E2E_LOGIND` naming a slinit-logind binary, or
`SLPAM_E2E_ELOGIND` naming elogind's, and as root with a writable
cgroup2 tree (a privileged container: the daemons write to `/run` and
the cgroup hierarchy), the same cases run the module against the real
daemon on the private bus: a console login on seat0, the session alive
while the login is open, release at logout while the leader still
lives, a session ending with its leader, SessionBusy for a login from
inside a session, the properties array, an inhibitor, a greeter and a
remote login. CI runs them against slinit-logind built from a pinned
release (`SLINIT_TAG` in `.github/workflows/tests.yml`) and against
the elogind package of Alpine 3.22.

With `SLPAM_E2E_LIMITS=1` and a slinit-logind newer than 4.8.0, three more
cases run. Two check that the limits hold: `memory.max`, `pids.max`,
`cpu.idle` and `io.weight` in the session's cgroup while the login is
open, and a session ending once `systemd.runtime_max_sec` has passed.
The third checks that libslinit-login reads back, through
`tests/lib/differential.c`, a desktop the daemon had to quote and the
remote host and user it writes. Inside a
container the namespace's root cgroup is not the real root, and the
kernel will not enable `memory` or `io` there while processes live in it,
so move them to a child first:

```sh
mkdir /sys/fs/cgroup/init
for p in $(cat /sys/fs/cgroup/cgroup.procs); do
        echo $p > /sys/fs/cgroup/init/cgroup.procs 2>/dev/null
done
```

Without that, `memory.max` and `io.weight` cannot be written there:
slinit-logind logs them, keeps the other limits, and the limit case
fails on `memory.max`.

elogind is there because it is what a half-migrated system still runs,
and because it differs where it matters: it returns a session FIFO and
ends the session when that is closed, and it refuses any non-empty
properties array (EBUSY). Against it the module keeps the FIFO, and
registers a session whose limits were refused without them, with a
warning.

## Logins through login(1) and sshd

`make integration LOGIND=/path/to/slinit-logind`
(`tests/integration/`) goes one step further, in a throwaway privileged
container: the module installed in the system's module directory and
named in `/etc/pam.d/login` and `/etc/pam.d/sshd`, a system bus at its
usual address, slinit-logind on it, and then `login -f` on a pty and
`ssh` to a local `sshd`. It checks the session variables in the login
shell, that the shell runs in the session's cgroup, the OSC markers on
the terminal, the daemon's record of an ssh session (service, remote
host, not remote from 127.0.0.1), that both sessions end with the
logout, and that slpam-audit calls those stacks clean.


Against a slinit-logind that serves `io.systemd.Login` (4.11.0 and later), a
login through `login -f` and one through sshd each get a session with the
dbus-daemon stopped (SIGSTOP): the module registered them over Varlink.

A user record in `/etc/userdb` for the test user is applied as it must
be on a real login: the shells that `login -f` and an ssh connection
start see its `EMAIL`, its `environment`, `LANG` and its umask.
## libslinit-login

`make test-lib` runs every call of the library against a fixture
`/run/systemd` and `/proc` written under a temporary root (the test build
reads its paths there), real sockets for `sd_notify`, a captured
syslog for the journal calls and a real child process for the
`sd_pidfd_*` calls (alive, killed between the answer and the check that
the pidfd still refers to it, reaped), then the same under ASan and UBSan.
`make check-lib` checks the built library's exports against
`lib/libslinit-login.sym`, its soname, and that it needs only libc.

`tests/lib/differential.sh /path/to/libelogind.so.0` is the one that
matters for a drop-in: it mounts a fixture tree over `/run/systemd` in a
private namespace and asks libelogind and this library the same
questions, then compares the journal and sd-daemon calls by what reaches
`/dev/log` and `NOTIFY_SOCKET`. Every line must match. It asks only the
calls libelogind 252 has; the newer ones (`sd_pidfd_*` and the rest) have
no libelogind answer to compare with. `tests/lib/differential -p`
does the same for every process in `/proc`, for a live system.
[docs/LIBSLINIT-LOGIN.md](LIBSLINIT-LOGIN.md) has what it found.

`tests/integration/pam-elogind.sh LOGIND` does the other half of a
half-migrated system: elogind 252's own `pam_elogind.so` (Alpine's)
against slinit-logind, through a console, a greeter, the user on the
greeter's VT, ssh, an X display and an incomplete session; each must get
a session. It removes the package's D-Bus activation file first and
checks that slinit-logind, not an activated elogind, owns
`org.freedesktop.login1`: without that, every login passed whatever the
daemon under test did.

## What none of it shows

A display manager itself, a console login on a real VT, and the X
display path against a server that is in fact on a VT: those take
Sunlight on hardware or a VM. What a display manager asks of
slinit-logind is covered against the real daemon
(`test_a_display_manager_hands_its_vt_to_the_user`): a greeter holding
seat0's VT, the user's session opening on that VT beside it, a second
non-greeter session there refused with `SessionBusy`, and a greeter
allowed back. The display manager's own PAM stacks and its VT switching
are not.

## In CI

`.github/workflows/tests.yml` runs all of the above on every push and
pull request, with gcc and clang, the two static analysers (clang's
`scan-build` and `gcc -fanalyzer`), the manual pages through mandoc,
the build as a packager does it, the fuzzer, the real-daemon cases,
libslinit-login's tests and its comparison with Void's libelogind 252.39,
and again on musl (Alpine 3.22).
