# slpam — remaining work, in order

The build, the exported symbol set and the design decisions in
`README.md` are settled, and the session logic is written. What follows
is what remains, in order.

## 1–4. Done

`pam_sm_open_session` calls `CreateSessionWithPIDFD` (falling back to
`CreateSession`), exports the `XDG_*` variables and remembers the session
it created; `pam_sm_close_session` releases it. The FIFO question is
closed: since systemd v258 a session ends with its leader's pidfd, and
slinit-logind 3.16 does the same and returns a placeholder fd, which the
module closes. README.md records the contract.

Still to do for these steps: run them on a real login (console, sshd, a
display manager) on Sunlight, not only through a test PAM service.

## 5. The rest of elogind parity

Done, against `pam_elogind.c` and then systemd v262's `pam_systemd.c`:
seat and VT from an X display, `SessionBusy`, class `none`,
`DBUS_SESSION_BUS_ADDRESS`, `XDG_RUNTIME_DIR` keyed on the session's
owner, `HOME`, `inhibit=`, areas, the OSC session markers, shell
credentials, `debug=`. README.md lists what still differs and why.

`pam_slinit.8` is written (`man/`, installed by `make install`). `MemoryMax` and the other limits are now sent as
`pam_systemd` sends them; they take effect once slinit-logind applies
the properties array to the session's cgroup (`/sys/fs/cgroup/<id>`),
which it does not yet.

`make e2e` covers the calls themselves, through a PAM application and a
mock `org.freedesktop.login1`; README.md, "Testing", says what is in it.
The real slinit-logind is covered too (`RealDaemon`, in a privileged
container, against a pinned release), and so are logins through login(1)
and sshd (`make integration`). Still not covered anywhere: a display
manager, a console login on a real VT, and the X display path against a
server that is in fact on a VT.

The module is in pam-base 0.4's `system-login`. `slpam-audit` on
sl-demo1 (November 2026) found no error or warning; what is left there is
`sddm-greeter` still naming `pam_elogind.so`, and pam-base's
`pam_dumb_runtime_dir.so` line after the module, which undoes an area's
runtime directory where that module is installed (slpkgs work, both).

## 6. Distro side — a separate piece of work

Shipping this module does not remove elogind. `gnome-shell` and `xfce4`
depend on the elogind *package*, so the dependency has to change in
`slpkgs` as well, and `/etc/pam.d/*` has to reference `pam_slinit.so`.

Plan both halves or elogind stays installed regardless of how good the
module is.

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
