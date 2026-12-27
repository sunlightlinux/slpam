# slpam — remaining work, in order

The build, the exported symbol set and the design decisions in
`docs/DESIGN.md` are settled, and the session logic is written. What follows
is what remains, in order.

## 1–4. Done

`pam_sm_open_session` calls `CreateSessionWithPIDFD` (falling back to
`CreateSession`), exports the `XDG_*` variables and remembers the session
it created; `pam_sm_close_session` releases it. The FIFO question is
closed: since systemd v258 a session ends with its leader's pidfd, and
slinit-logind 3.16 does the same and returns a placeholder fd, which the
module closes. docs/DESIGN.md records the contract.

Since done on Sunlight: console and ssh logins go through pam-base's
`system-login`, and a demo VM ran SDDM, GDM and LightDM sessions (see the
README's Status). On 2026-12-27, with 1.17.2, a user logged in at SDDM's
greeter on a laptop, and ssh, a console login and SDDM's greeter were
tried on the VM, all by hand (README, Status). What remains is a test
suite that covers a display manager and a console login on a real VT
(section 8).

## 5. The rest of elogind parity

Done, against `pam_elogind.c` and then systemd v262's `pam_systemd.c`:
seat and VT from an X display, `SessionBusy`, class `none`,
`DBUS_SESSION_BUS_ADDRESS`, `XDG_RUNTIME_DIR` keyed on the session's
owner, `HOME`, `inhibit=`, areas, the OSC session markers, shell
credentials, `debug=`. docs/DESIGN.md lists what still differs and why.

`pam_slinit.8` is written (`man/`, installed by `make install`). `MemoryMax`
and the other limits are now sent as
`pam_systemd` sends them; slinit-logind applies them to the session's
cgroup (`/sys/fs/cgroup/<id>`) from 4.9.0. CI builds a released
slinit-logind and runs the limit cases (`SLPAM_E2E_LIMITS=1`; section 7).
Still to do: a login on a real system with a limit set.

`make e2e` covers the calls themselves, through a PAM application and a
mock `org.freedesktop.login1`; docs/TESTING.md says what is in it.
The real slinit-logind is covered too (`RealDaemon`, in a privileged
container, against a pinned release), and so are logins through login(1)
and sshd (`make integration`), and so is the VT hand-off a display
manager asks of slinit-logind (greeter, then the user's session on the
same VT; docs/TESTING.md). Still not covered anywhere: a display manager
itself (its stacks, its VT switch), a console login on a real VT, and the
X display path against a server that is in fact on a VT.

The module is in pam-base 0.4's `system-login`. `slpam-audit` on a demo
VM (November 2026) found no error or warning; what it noted there was
`sddm-greeter` still naming `pam_elogind.so`, and pam-base's
`pam_dumb_runtime_dir.so` line after the module, which undoes an area's
runtime directory where that module is installed. Both were slpkgs work
and both are done in the packages on slpkgs' `next` branch:
[pam-base 0.4_5](https://github.com/sunlightlinux/slpkgs/blob/21a8fc38ba87061cb9328e69643749ba6e5f66a6/srcpkgs/pam-base/files/system-login) drops the
`pam_dumb_runtime_dir.so` line and [sddm 0.21.0_3](https://github.com/sunlightlinux/slpkgs/blob/21a8fc38ba87061cb9328e69643749ba6e5f66a6/srcpkgs/sddm/template) names `pam_slinit.so`
in `sddm-greeter`. Since 2026-11-29, on slpkgs' `next`, the gdm,
lightdm and xdm stacks name it too.

On 2026-12-27 `slpam-audit` 1.17.2 found no error, warning or note on
that VM and on a laptop. 1.17.0 and 1.17.1 warned there about a libpam
under the dynamic linker's name (fixed in 1.17.2), which the suites had
not shown; `tests/audit/libpam.sh` has the case now. Seen on the laptop and fixed
in slpkgs: a session started by SDDM had no desktop, because SDDM sets
`XDG_SESSION_DESKTOP` only in a build against systemd;
[sddm 0.21.0_7](https://github.com/sunlightlinux/slpkgs/blob/next-2026-12-27-981482536d50/srcpkgs/sddm/patches/xdg-session-desktop.patch)
sets it.

Not tried on an installed system: the D-Bus path with the Varlink socket
taken away, a logout and a second login through a display manager,
suspend and the screen lock under a session the module opened, GDM and
LightDM with 1.17.x.

## 6. Distro side — a separate piece of work

Done on slpkgs' `next` since 2026-11-29: the desktop
metapackages (`gnome-shell`, `xfce4`, `kde-plasma`) depend on `slpam`
instead of the elogind package, and `/etc/pam.d/*` references
`pam_slinit.so` (`system-login`, `sddm-greeter`, gdm, lightdm, xdm).
Shipping the module alone would not have removed elogind; both halves
had to change.

Plan both halves or elogind stays installed regardless of how good the
module is. The plan is in sldocs:
[plans/slpam-dropping-the-elogind-package.md](https://github.com/sunlightlinux/sldocs/blob/e87265b7c88cda95b234eb1d42c7e9faa19f2916/plans/slpam-dropping-the-elogind-package.md).

## 7. After the 2026-11-30 work (1.13.0)

- **Releases.** slpam 1.13.0 and slinit 4.9.0, which carries the
  limits and CreateSession checks, are cut (2026-11-30).
- **CI pin.** Done: CI builds a pinned slinit-logind release
  (`SLINIT_TAG` in `.github/workflows/tests.yml`, now v4.24.2) and runs the
  limit cases (`SLPAM_E2E_LIMITS=1`).
- **`pam_systemd_loadkey`** (a key from the kernel keyring as
  `PAM_AUTHTOK`, for unlocking a keyring at autologin) is not ported:
  it reads what systemd-cryptsetup leaves in root's keyring, and nothing
  on Sunlight puts it there (dracut's crypt module without systemd does
  not). Port it with whatever starts to.
- **A connect() that blocks after the probe.** The probe, which waits
  for the bus to answer it, narrows the window to a bus that stops just
  then; it does not close it: libdbus cannot take over a
  socket the module connected. Closing it means connecting without
  libdbus (`dbus_connection_open` has no fd variant).

## 8. After 1.14.0 (2026-12-01)

- **Release.** slpam 1.14.0 is cut, and slinit 4.11.0 (2026-12-01)
  serves `io.systemd.Login`, the daemon side of its Varlink
  registration. CI's pinned slinit-logind is newer, so the Varlink cases
  run there too.

- **Per-user limits from user records.** systemd-logind puts a record's
  `memoryMax`, `tasksMax`, `cpuWeight` and `ioWeight` on the user's
  slice. slinit-logind's sessions are not under the user's slice (the
  flat `c<N>` layout, for libelogind's parser), so neither the module
  nor the daemon applies them. elogind made its session cgroup prefix
  configurable in October 2026 (`session_cgroup_prefix`, elogind
  4192ee496); nesting slinit-logind's sessions under
  `user.slice/user-<uid>.slice` would allow it once every client reads
  sessions through libslinit-login or a prefix-aware libelogind. A
  layout decision, not taken.
- **A user record's `homeDirectory`** is not used: the home is still the
  passwd entry's (areas included), where pam_systemd takes the record's.
  Deliberately: with systemd, nss-systemd hands `login` and `sshd` the
  record's home too, so their `chdir` and pam_systemd's `HOME` agree.
  Sunlight has no nss-systemd; `login` and `sshd` change into passwd's
  `pw_dir`, and a `HOME` from the record would point elsewhere. Revisit
  only together with an NSS module for the records.
- **The display manager itself** (its stacks, its VT switch) is still not
  run by any test; the daemon's half of the hand-off is. By hand it was
  run on 2026-12-27 (README, Status).

## Testing notes

- `make check` asserts the module exports exactly two symbols. It exists
  because `-fvisibility=hidden` plus `PAM_EXTERN` — which carries no
  visibility of its own — produces an object that `dlopen` loads happily
  and that PAM then cannot call. That failure is silent at build time.
- A `dlopen` + `dlsym` probe is the cheapest real check that the module
  is loadable; `ldd` alone does not prove the entry points resolve.
- Read `ldd` output on a development machine with suspicion: on a
  systemd host `libdbus-1` drags in `libsystemd`, which says nothing
  about the target.
