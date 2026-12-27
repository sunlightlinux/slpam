# Testing pam_slinit.so and slpam-audit

What each suite runs, against what, and what none of them can show.
The commands are in [README.md](../README.md#testing).

## Unit tests

`make test` builds and runs four programs. `tests/test_context.c`
exercises the files that take no PAM handle and open no bus — `context.c`,
`options.c`, `caps.c`, `resources.c`, `osc.c`, `area.c`, `userrecord.c`
and `tools/migrate.c` — directly: the session-description table,
argument parsing, capability names, resource-limit spellings, the OSC
3008 sequences, the area directories, the session types, classes and
desktops the daemon accepts, the older class a daemon without systemd
v256's gets, user records (fields, `perMachine`, what is refused, and the
files they are read from, under a temporary directory), the socket path
read out of the bus address, and the line rewrite behind
`slpam-audit --migrate`. `tests/test_json.c` does the same for
`json.c`, with a case for every refusal its header lists.
`tests/test_varlink.c` checks `varlinkmsg.c`: the `io.systemd.Login`
calls byte for byte (escaping, enum spellings, what is left out), and a
reply case for every rule the header gives.
`tests/test_unixsock.c` sends file descriptors to a socket from
`unixsock.c`, and to `varlink.c` on a daemon's replies, on the running
kernel. That the kernel refuses them needs Linux 6.16; on an older one
the program says that part is skipped, and checks that the descriptors
are closed when the reply is read. It also puts `varlink.c` in front of
daemons that misbehave (silent, hung up, another user's, one that takes no
call) and checks what is made of each, and the wait, on a clock of its own
that skips ahead when nothing comes. The cases about another user's daemon
need root. To run it on another machine's kernel,
build it static and copy it there (it needs only a directory to write in,
`TMPDIR` or `/tmp`):

```sh
make -B TEST_UNIXSOCK_LDFLAGS=-static tests/test_unixsock
```

`make test-audit` runs eleven scripts against `tools/slpam-audit`:
`tests/audit/run.sh` runs it over the fixture trees in `tests/audit/` and
compares its output and exit code with what each case expects;
`migrate-apply.sh` applies `--migrate`'s diff with patch(1) and checks
the result and that a second run finds nothing; `userdb-perms.sh` makes a
user record writable by others, which git cannot store, and expects it
reported; `unreadable.sh` takes the read permission from a PAM file, an
`sshd_config`, an included file and its directory; `renames.sh` audits a
tree while files are renamed, and on a kernel that never resolves a path;
`containment.sh` has links that lead out of `--root`, no `openat2()`, and
FIFOs in place of files; `libpam.sh` has systems with several libpams, a
damaged one and none; `output.sh` writes the report where it cannot go,
and has names with control characters; `bounds.py` has small trees that ask for much time
or memory, and holds the audit to a few seconds; `migrate-no-module.sh` runs `--migrate` on a system
without `pam_slinit.so`; `json.sh` runs `--json` on every fixture and checks it against
the text run. [tests/audit/README.md](../tests/audit/README.md)
describes the layout.

`make test-san` runs the four unit programs and the eleven `slpam-audit`
scripts again, built with ASan and UBSan.

`tests/audit-differential/run.sh` checks how `slpam-audit` reads
`/etc/pam.d` against libpam itself (through `tests/e2e/pamapp.c`, whether
libpam really reads `~/.pam_environment`) and how it reads `sshd_config`
against `sshd -T`. It needs a built `tools/slpam-audit`, the libpam
headers and root, since it writes `/root/.pam_environment`: run it in a
throwaway container. The `sshd_config` half runs only where
`/usr/sbin/sshd` is installed, and skips a layout sshd refuses to start
with.

It also asks libpam what whole stacks do to a login, and compares that with
what the audit says of their missing modules and unusable lines: the
layouts in `fails.txt`, the ones in `migrate.txt` as `--migrate` leaves
them, and random ones (`stacks.py`; `STACKS` of them, 300 by default, from
`SEED`). `stackapp.c` makes the four calls of a login, and `pam_answers.c`
is a module that returns what the test tells it to. `LIBPAM=/opt/pam` runs
these against another libpam, installed there: Debian's, which Ubuntu has,
is patched where it matters to `pam_setcred()`, and Void's and Sunlight's
is not. Every tree has the libpam under test in it, which the audit then
goes by, and what a case expects of a libpam from before Linux-PAM 1.6 or
since is asked of that libpam. It passes with Ubuntu 24.04's and Void's,
both 1.5.3, Ubuntu 26.04's 1.7.0 and Alpine 3.22's 1.7.1.

`trees.sh`, which `run.sh` calls, is for where libpam looks. Each case is a
whole system to chroot to, with a libpam, its modules and its `pam.d`
directories: what `other` does for a type a service leaves out, files in
the vendor directory or masked, modules that cannot be loaded or lack the
function, `@include`, names with a typo. `slpam-audit --root` reads the
same tree, and must report an error exactly when libpam lets nobody in; the
cases that differ on purpose say so, and are in slpam-audit(8). `VOID=DIR`
takes libpam, its modules and the C library from a copy of Void's
`/usr/lib` in `DIR/usr/lib`.

`make fuzz` runs libFuzzer (`tests/fuzz/fuzz_parsers.c`) over every
parser that takes a string from outside — module arguments, capability
lists, resource limits, the session description, OSC escaping, pam.d
lines and stacks, shared objects, `sshd_config` words, the `--migrate` rewrite, JSON, user records
and Varlink replies — under ASan and UBSan, for `FUZZ_SECONDS` (60 by
default), starting from `tests/fuzz/seeds`; it needs clang. `make
fuzz-gcc` runs the same checks with gcc alone: `FUZZ_RUNS` inputs
(300000 by default), changed at random from the seeds and from the words
the parsers look for, always the same ones for a given `FUZZ_SEED`
(`tests/fuzz/standalone.c`). It has no coverage to steer by, so it finds
less than `make fuzz` in the same time.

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
JSON, too large, a bad session id. A daemon that dies with a login in
its queue is a mock that exits and another that starts
(`login(varlink="dies", then=(SECONDS, MODE))`).

The module it tests is built for the run, with the private bus's address
and the Varlink socket's path compiled in, since neither is read from the
environment. The socket path must be: by default it is the machine's own
systemd-logind's, where a test login would register a real session.

### With the memory of the login process watched

`make test-san` never sees the session path: it takes PAM and a daemon.
Two targets run every case above again, against the mock, and fail one
also on what was found in the login process while it ran:

- `make e2e-san` builds the module, `pamapp` and `setdata.so` with ASan
  and UBSan: invalid reads and writes, a stack variable used after its
  function returned, undefined behaviour, and leaks when the process
  exits. It needs gcc: the module is linked with `-z defs`, and clang
  leaves the runtime of a shared object to the executable.
- `make e2e-valgrind` builds them as `make e2e` does and runs `pamapp`
  under valgrind's memcheck: uninitialised values too, inside libpam and
  libdbus as well, and file descriptors still open when the process exits.

There is no suppressions file: with Ubuntu 24.04's libpam and libdbus
nothing of theirs is reported. If one is ever needed, an entry names a
frame of theirs, never one of the module's. A login that ends with `_exit()` (`--leave`, and what `pamapp`
forks) has no leak check under ASan. The 300 logins in one process run, but
the size of the heap is not compared, since `mallinfo2()` does not see the
one these tools keep; a leak in any of them is in the report. valgrind
answers for `RLIMIT_NOFILE` itself, so two cases about it are skipped there.
`MemoryCheck` is the control: faults made by `setdata.so`, one of each
kind, that must be found.

Most of a run is waiting for deadlines, so the first costs little more than
`make e2e`: 205 seconds against 187 in one container on a busy machine with
six cores, and 474 under valgrind.

### With each call failing in turn

`make e2e-faults` builds a copy of the module in which `tests/e2e/faults.c`
stands between it and the calls that fail for want of memory or of a file
descriptor: allocations, sockets, `open()`, libdbus's messages,
`pam_set_data()` and `pam_putenv()`. On eleven ways through the module, a
user record included, it fails the first such call the module makes, then in
another login the second, and so on to the last; then the same with every
call after it failing too. That is some 2400 logins under ASan and UBSan,
five minutes on a machine busy with other work. None may crash, be reported
by the sanitizers or leave a descriptor open. With one call failing, no
session may be left at the mock daemon either, whether the login failed or
was closed, and whatever the close returned. It is not part of `make e2e`, whose `FailedCalls` cases have the places where that
went wrong once. A reply that never arrives is not covered: the module
cannot release a session whose id it was not told, and that one ends with
the login process.

## The Makefile's flags

`make test-build` (`tests/build/flags.sh`) builds the three outputs as a
packager might: a `_FORTIFY_SOURCE` level in `CPPFLAGS`, on make's command
line and in the environment, which must be the only one passed;
`LDFLAGS=-no-pie`, after which `make check` must still find `slpam-audit`
position independent; and `LDFLAGS` or `CFLAGS` from the environment to a
`make` that runs `make`, as the end-to-end tests do.

## What a login costs

`make bench` (`tests/bench/run.py`) is not a test and no other target
runs it. It logs in 500 times for each path through the module (Varlink,
D-Bus, `class=none`, with a user record, with `debug`, on a terminal,
with an inhibitor), each login a process of its own, and prints the
minimum, p50, p95, p99 and maximum wall time of `pam_open_session()` and
of `pam_close_session()`, and the p50 of the login process's CPU time. The
dbus-daemon is a real one; `tests/bench/responder.c` answers for the login
daemon with constants, since the Python mock takes longer than the module
does. So the numbers are the module's own share, libpam's audit message
included: what slinit-logind needs to make a session comes on top.

All paths run three times in turn, and the p50 of each run is printed: a
difference smaller than the spread of those says nothing. To compare two
versions, name another checkout, whose module is then measured in turn
with this one:

```sh
BENCH_AGAINST=/path/to/other/slpam BENCH_ONLY=dbus make bench
```

`BENCH_N` and `BENCH_RUNS` change the 500 and the 3. Run it in a
container: the `debug` paths write to `/dev/log`.

## End to end, against the real daemons

With `SLPAM_E2E_LOGIND` naming a slinit-logind binary, or
`SLPAM_E2E_ELOGIND` naming elogind's, and as root with a writable
cgroup2 tree (a privileged container: the daemons write to `/run` and
the cgroup hierarchy), the same cases run the module against the real
daemon on the private bus: a console login on seat0, the session alive
while the login is open, release at logout while the leader still
lives, a session ending with its leader, SessionBusy for a login from
inside a session, the properties array, an inhibitor, a greeter and a
remote login; and, with a slinit-logind that has the Varlink socket, a
login in its queue while it is killed and started again, then 300, more
than dbus-daemon has connections for. CI runs them against slinit-logind
built from a pinned release (`SLINIT_TAG` in
`.github/workflows/tests.yml`) and against the elogind package of Alpine
3.22.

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

## Thousands of logins

`make soak LOGIND=/path/to/slinit-logind` (`tests/soak/run.py`) looks for
what a short test cannot see: what each login leaves a little of. It is part
of no other target, CI does not run it, and it says so and does nothing
without a daemon, or without root and a writable cgroup2 tree. Processes that
live on (`tests/soak/worker.c`) log in again and again through libpam and the
module, over Varlink and over D-Bus: one at a time, 8 and 32 at once, on one
PAM handle, a process for each login, processes killed or gone without a
close, sessions closed out of order, logins the daemon refuses, a VT that is
taken, a user record, resource limits, an inhibitor, an area, 100 users in
turn, the calls of libslinit-login beside the logins, and slinit-logind
killed and stopped while logins go on.

After each mix it waits for everything to end, and fails unless it has: no
session or user in `ListSessions` and `ListUsers`, over D-Bus and Varlink, no
object of one on the bus, no inhibitor, no record under `/run/systemd` and
`/run/slinit-logind`, no session cgroup; the same descriptors as before in
slinit-logind and dbus-daemon, the same match rules and connections; and in
the processes that logged in, the same descriptors, no PAM data of the
module's after a close (`tests/soak/probe.c`), no more variables, and a heap
that has not grown in the second half of the mix. It prints these numbers in
a line for each mix. The bounds, and the measurements they come from, are at
the top of `run.py`. Two things are left on purpose and not counted:
`/run/user/UID`, which slinit-logind keeps mounted for each user until the
machine stops, and a user's record for `UserStopDelaySec` (set to a second
here). Temporary files that a killed slinit-logind leaves are printed, and
are no failure.

It runs `SOAK_LOGINS` logins in each mix, 100 by default, which takes a
minute or two and shows a leak of 32 bytes a login in the mixes of one
process. `SOAK_LOGINS=3000` is for a change to how the module talks to the
daemon or keeps what it is given; `SOAK_ONLY=inhibit` runs the mixes with that
in their names. In a container:

```sh
docker run --rm --privileged --cgroupns=private -v "$PWD:/src:ro" \
        -v /path/to/slinit-logind:/usr/local/bin/slinit-logind:ro IMAGE sh -c '
        mkdir /sys/fs/cgroup/init
        for p in $(cat /sys/fs/cgroup/cgroup.procs); do
                echo $p > /sys/fs/cgroup/init/cgroup.procs 2>/dev/null
        done
        cp -a /src /w && cd /w && make soak LOGIND=/usr/local/bin/slinit-logind'
```

where `IMAGE` has what `make e2e` needs.

## Logins through login(1) and sshd

`make integration LOGIND=/path/to/slinit-logind`
(`tests/integration/`) goes one step further, in a throwaway privileged
container: the module installed in the system's module directory and
named in `/etc/pam.d/login` and `/etc/pam.d/sshd`, a system bus at its
usual address, slinit-logind on it, and then `login -f` on a pty and
`ssh` to a local `sshd`. It checks the session variables in the login
shell, that the shell runs in the session's cgroup, the OSC markers on
the terminal, the daemon's record of an ssh session (service, remote
host, remote also from 127.0.0.1), that both sessions end with the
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
`/dev/log` and `NOTIFY_SOCKET`. Every line must match, but for a few
records no logind writes, which this library refuses: those it asks about
apart, and expects just the differences the refusal makes. Last, both
libraries lead polkitd's sequence of calls (`tests/lib/polkit.h`) through
a table of sound, refused and missing records; here it must never come to
allow more than with libelogind. `test_lib.c` checks the same table for
the decision itself. The differential asks only the
calls libelogind 252 has; the newer ones (`sd_pidfd_*` and the rest) have
no libelogind answer to compare with. It needs unprivileged user
namespaces; where AppArmor refuses them (Ubuntu runners), run it in a
privileged container, as CI does. `tests/lib/differential -p`
does the same for every process in `/proc`, for a live system.
[docs/LIBSLINIT-LOGIN.md](LIBSLINIT-LOGIN.md) has what it found.

`tests/integration/pam-elogind.sh LOGIND` does the other half of a
half-migrated system: elogind 252's own `pam_elogind.so` (Alpine's)
against slinit-logind, through a console, a greeter, the user on the
greeter's VT, ssh, an X display and an incomplete session; each must get
a session. It runs in a throwaway privileged Alpine 3.22 container, which
packages elogind 252. It removes the package's D-Bus activation file first and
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

`.github/workflows/tests.yml` runs on every pull request and every push
to `main` (and by hand, `workflow_dispatch`). Its jobs:

| Job | Runs |
|---|---|
| `build` (gcc, clang) | the build with `-Werror`, `make check`, `test`, `test-audit`, `test-san`, `check-lib`, `test-lib`, `test-build`, then the build and `install` the way a packager passes `CFLAGS` and `LDFLAGS` |
| `static-analysis` | clang's `scan-build --status-bugs`, `gcc -fanalyzer -Werror`, `make lint-man` |
| `e2e` | `make e2e` as the runner's user, then as root (the capability cases); `make e2e-san` and `make e2e-faults` as root |
| `real-daemon` | the e2e cases against slinit-logind built from `SLINIT_TAG`, with `SLPAM_E2E_LIMITS=1`; `tests/integration/container.sh`; `tests/integration/pam-elogind.sh` |
| `elogind` | the e2e cases against Alpine 3.22's elogind |
| `libelogind-differential` | `tests/lib/differential.sh` against Void's libelogind 252.39, pinned by checksum |
| `audit-differential` (ubuntu:24.04, ubuntu:26.04) | `tests/audit-differential/run.sh` against Linux-PAM 1.5.3 and 1.7.0, sshd included |
| `fuzz` | `make fuzz FUZZ_SECONDS=120` |
| `musl` | on Alpine 3.22: the `-Werror` build, `check`, `test`, `test-audit`, `check-lib`, the library's unit tests without sanitizers, `e2e` (minus the heap check, which needs glibc's `mallinfo2`) |
| `triage` | only when a job above failed: calls `.github/workflows/ci-triage.yml`, which writes a short reading of the failed jobs' logs into the run's summary; advice, not a gate |

`tests/lib/differential -p` is not run: it needs a live system. Nor is
`make fuzz-gcc`: the `fuzz` job has clang. Nor is `make e2e-valgrind`:
run it for a change in the module (CONTRIBUTING.md).

Every job there runs on Ubuntu or Alpine. The [`Jenkinsfile`](../Jenkinsfile)
at the root runs the gcc leg of `build` on a Sunlight build machine,
against the distribution's own PAM, libdbus and C library, on every
branch and pull request: the `-Werror` build, `check`, `test`,
`test-audit`, `test-san`, `check-lib` and `test-lib` (not `test-build`
or the packager step). A failed run, and
the first good one after it, is posted to ntfy. clang, the static
analysers and the end-to-end jobs stay in `tests.yml`.

`.github/workflows/tarball-verify.yml` runs on a pushed `v*` tag (or by
hand): it builds and tests the archive GitHub generates for the tag, the
one the xbps template fetches, rather than the git checkout: the build,
`make check`, `make test` and `make e2e`.
