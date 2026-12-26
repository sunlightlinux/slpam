# slpam-audit fixtures

Each directory is one case: `root/` is the system to audit (`--root`),
`args` the extra arguments, `expected` what must be printed on stdout and
`rc` the exit status. `run.sh` runs them all.

Where the configuration comes from:

- `void-*`, `display-managers`: Void's own `/etc/pam.d` and `sshd_config`,
  taken from the `ghcr.io/void-linux/void-glibc` image with pam, shadow,
  openssh, elogind, util-linux, sudo, gdm, lightdm and sddm installed
  (November 2026). `*-migrated` differ only in `pam_elogind.so` replaced
  by `pam_slinit.so`.
- `ubuntu-*`: Ubuntu 24.04's, from `ubuntu:24.04` with login,
  openssh-server and libpam-systemd installed, and the list of modules
  that put in `/usr/lib/x86_64-linux-gnu/security` as stand-ins.
- `migrate-void` runs `--migrate` on `void-unmigrated` (its root is a
  link to that tree); `migrate-edges` has what the rewrite must get right:
  a bracketed control, a full module path, a comment naming the other
  module, two hunks in one file, a file reached through a symlink, no
  final newline, and a continuation it must leave alone.
- `migrate-apply.sh` applies `--migrate`'s diff with patch(1): Void's tree
  must become `void-migrated`, a second run must find nothing, and the
  edge cases must come out as intended.
- `userdb-records`: systemd user records the module would refuse (another
  user's, a uid that is not passwd's, broken JSON), one with fields it
  would leave out, one shadowed, one for a user not in passwd;
  `userdb-perms.sh` makes one of them writable by others, which git
  cannot store.
- `unreadable.sh`: a PAM file, `sshd_config`, an included file and its
  directory that the audit may not read; also not something git can store.
- `output.sh`: an output that cannot be written, and names that a terminal
  or patch(1) would take for something else.
- `libpam.sh`: which libpam the audit goes by, and what it says without one.
- `migrate-no-module.sh`: `--migrate` where `pam_slinit.so` is not
  installed.
- `json.sh` runs `--json` on every fixture above: valid JSON, the text
  run's counts and exit status, and a file name that is not UTF-8.
- `bounds.py`: small trees that ask for much: files with holes, includes
  that fan out, thousands of names. `-v` prints what each takes.
- `containment.sh`: what `--root` leaves alone: files outside it, a FIFO
  inside it, and everything where there is no `openat2()`.
- `renames.sh`: `--root` on a link while files are being renamed, when
  `openat2(2)` fails with `EAGAIN`.
- `bad-session-args`: a `class=`, `type=` and `desktop=` the daemon
  refuses, on a `required` line and an `optional` one, and an `area=` and
  an `inhibit=` that do nothing (empty ones ask for nothing, and are fine).
- `optional-methods`: pam-base's files as Sunlight ships them, and GDM's
  services for a password, a fingerprint and a smartcard (in the shape of
  its `pam-arch` files), with neither pam_fprintd.so nor pam_pkcs11.so
  installed: a healthy system.
- `stack-outcomes`: missing modules where what comes of them depends on the
  rest of the stack. `../audit-differential/` asks libpam about these and
  many more.
- `login-services`: which refused logins are an error: services that are
  known by their name with a typo, DOS line ends or a type left out; a
  second way to log in, with and without a first; a fragment, and one
  included by a path; a file that is a link to nothing.
- `where-libpam-looks`: a system whose `/etc/os-release` is not Debian's:
  `@include`, `/usr/share/pam.d`, a file with an upper-case name, one
  behind a directory, a module that cannot be loaded.
- `leftovers`: what package managers leave in `pam.d`, each of them broken,
  and one that a service does include.
- Everything else is written for the one thing it checks; the case's name
  says what.

`*.so` files that are an ELF header, two program headers and a dynamic
section of three entries (224 bytes, no symbols) stand in for installed
modules: slpam-audit skips a `-session` line whose module is missing, only
knows what is missing when a module directory exists, and takes what libpam
could not load for missing. `pam_truncated.so` is empty for that reason. `.gitignore` has an exception for them.
