# Example stacks

- `system-login` — Void's stock shared login stack, with `pam_elogind.so`
  replaced by `pam_slinit.so` and nothing else changed. `slpam-audit`
  reports one note on it: `pam_dumb_runtime_dir.so`, after
  `pam_slinit.so`, sets `XDG_RUNTIME_DIR` to `/run/user/<uid>`
  unconditionally, which undoes an area login's runtime directory.
  slinit-logind creates `/run/user/<uid>` itself, so that line can go
  (or move above `pam_slinit.so`). Sunlight's pam-base 0.4_5 ships this
  stack with that line gone. It is `tests/audit/void-migrated`.
- `greeter` — a display manager's greeter stack.

These are examples to compare against, not files to copy over a system's
own: a distribution's `/etc/pam.d` carries other modules for its own
reasons. `docs/MIGRATING.md` walks through the change.
