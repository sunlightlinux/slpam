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
  that put in `/usr/lib/x86_64-linux-gnu/security` as empty stand-ins.
- Everything else is written for the one thing it checks; the case's name
  says what.

Empty `*.so` files stand in for installed modules: slpam-audit skips a
`-session` line whose module is missing, and only knows what is missing
when a module directory exists. `.gitignore` has an exception for them.
