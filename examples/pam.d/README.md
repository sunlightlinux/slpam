# Example stacks

- `system-login` — Void's stock shared login stack, with `pam_elogind.so`
  replaced by `pam_slinit.so` and nothing else changed. `slpam-audit`
  reports one note on it (`pam_dumb_runtime_dir.so` also manages
  `XDG_RUNTIME_DIR`); it is `tests/audit/void-migrated`.
- `greeter` — a display manager's greeter stack.

These are examples to compare against, not files to copy over a system's
own: a distribution's `/etc/pam.d` carries other modules for its own
reasons. `docs/MIGRATING.md` walks through the change.
