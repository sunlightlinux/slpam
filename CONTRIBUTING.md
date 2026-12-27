# Contributing to slpam

Thank you for your interest in `pam_slinit.so`, the PAM module that
opens and closes [slinit-logind](https://github.com/sunlightlinux/slinit)
sessions.

Read `docs/DESIGN.md` for the decisions already settled — C rather than
Go, `libdbus-1` rather than `sd-bus` — and `TODO.md` for what remains and
in what order. Both record the evidence, so a change that reverses one of
them needs to engage with that evidence rather than restate the
preference.

## Before you start: this one can lock you out

A PAM module is `dlopen`ed into `login`, `sshd`, `gdm` and `su`. A bug
here does not produce a failing test, it produces a machine nobody can
log into — possibly a remote one where SSH was the only way in.

So:

1. **Develop against a local VM with console access.** Not a remote
   host, not your workstation's live PAM stack.
2. **Keep the module `optional`** (`-session optional pam_slinit.so`)
   until your change is proven. An error from an `optional` session
   module lets the stack continue; under `required` the same error
   refuses the login.
3. **Open a second session before editing `/etc/pam.d/`** on anything
   you care about.

## Building

```sh
make          # builds src/pam_slinit.so, tools/slpam-audit, lib/libslinit-login.so.0
make check    # asserts what the built object is: symbols, link flags, libraries
make test     # the rules that need neither PAM nor a bus
make e2e      # the module in a PAM application, against a mock slinit-logind
```

Needs `libpam` and `libdbus-1` headers — `pam-devel` and `dbus-devel` on
Sunlight and Void. `make e2e` also needs `dbus-daemon` and python3 with
`dbus` and `gi`.

Depending on what the change touches, run as well:

| Change in | Also run |
|---|---|
| `src/` (the module), `tests/e2e/` | `make e2e-san` (gcc), and `make e2e-valgrind` where valgrind is installed: the same cases, for memory errors, leaks and descriptors left open |
| what `src/` does when a call fails, or with a session it cannot use | `make e2e-faults` (gcc): each allocation and libdbus call failing in turn |
| `tools/` (`slpam-audit`) | `make test-audit`, and `tests/audit-differential/run.sh` (as root, in a container) for how it reads pam.d or `sshd_config` |
| `lib/`, `include/` (libslinit-login) | `make check-lib test-lib`, and `tests/lib/differential.sh` against a libelogind |
| a parser | `make test-san`, and `make fuzz` (clang) or `make fuzz-gcc` (gcc alone) |
| `man/` | `make lint-man` (mandoc) |
| the flags in the `Makefile` | `make test-build`: the outputs with a caller's `CPPFLAGS` and `LDFLAGS` |

[docs/TESTING.md](docs/TESTING.md) says what each one covers.

`make check` is not decoration. `-fvisibility=hidden` with `PAM_EXTERN`,
which carries no visibility of its own, produces an object that links
and loads and exports nothing at all: `dlopen` succeeds and PAM then
finds no entry point, with no complaint at build time. If you add an
entry point, add it to `src/pam_slinit.sym` and to the check.

## Submitting Changes

1. Fork the repository
2. Create a branch (`git checkout -b pam/open-session`)
3. Make the change
4. `make && make check && make test && make e2e` must pass; CI runs
   them too, with a second compiler, two static analysers and musl
5. Say in the PR **how you tested it** — which PAM service, on what, and
   whether the machine stayed reachable
6. Push and open a Pull Request

## Conventions

- **C, and conservative C.** This code runs inside other people's
  privileged processes. No global state that survives a fork, no
  unbounded waits, no allocation that is not freed on every path.
- **A PAM failure must degrade, not block.** If `slinit-logind` is slow
  or absent, the module returns and lets the stack decide. An entry
  point that can hang is a lockout waiting to happen.
- **Two exported symbols.** Everything else stays `static` or hidden.
- **Never return `PAM_SUCCESS` for work that did not happen.** Success
  from an `open_session` that created no session is a lie the stack
  cannot detect; the user logs in and the failure appears later as a
  desktop with no seat.
- **Match `pam_systemd`'s observable behaviour** unless there is a reason
  not to, and write the reason down in `docs/DESIGN.md`, "Where it still
  differs from `pam_systemd`". systemd v262's `src/login/pam_systemd.c`
  is the reference, with elogind's `src/login/pam_elogind.c` for what a
  migrating system does today.

## Reporting Issues

Use the issue tracker for bugs and requests — **except** anything that
could let a session be created that should not have been, or that locks
a machine out. Those go to `SECURITY.md`.
