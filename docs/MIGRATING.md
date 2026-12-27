# Moving a system from pam_elogind.so to pam_slinit.so

For a Sunlight (or Void-derived) system whose sessions are registered by
`pam_elogind.so` today. The module takes the same arguments and reads the
same variables, so on most systems the change is one word on one line.
What makes it more than that is checking the stack around it first, and
knowing how to go back.

## Before you start

- **slinit-logind must own `org.freedesktop.login1`.** Over D-Bus the
  module talks to whatever answers on that name (over Varlink, to whatever
  listens on `/run/systemd/io.systemd.Login`); if elogind is still running, sessions go
  to elogind. Check:

  ```sh
  dbus-send --system --print-reply --dest=org.freedesktop.DBus \
      /org/freedesktop/DBus org.freedesktop.DBus.GetConnectionUnixProcessID \
      string:org.freedesktop.login1
  # then: cat /proc/<that pid>/comm   →  slinit-logind
  ```

- **slinit-logind 3.16 or later** for `CreateSessionWithPIDFD` and the
  session ending with its leader. Older versions work (the module falls
  back to `CreateSession`), but end a session only through
  `ReleaseSession`.

- **Keep a root shell open** on another console while you change
  `/etc/pam.d`. A mistake in a PAM file is a mistake in the only way in.

## 1. Audit

```sh
slpam-audit
```

On a stock Void stack it prints one note — the line that registers
sessions today — and the summary, nothing else:

```
/etc/pam.d/system-login:18: note: pam_elogind.so registers this service's sessions; pam_slinit.so replaces it [login, sshd, system-local-login, system-login, system-remote-login]
```

Anything at `warning` or `error` is something that would make the module
unsafe once it is in place — most often `pam_env.so user_readenv=1`, or
`AcceptEnv XDG_*` in `sshd_config`. Fix those first; `man slpam-audit`
says why each one matters.

## 2. Change the line

`slpam-audit --migrate` prints the whole change as a diff, every file that
names `pam_elogind.so` or `pam_systemd.so` in a session stack included,
and writes nothing itself:

```sh
slpam-audit --migrate                          # read it
slpam-audit --migrate | patch -d / -p1 --dry-run
slpam-audit --migrate | patch -d / -p1
```

It changes the module's name and nothing else, and names on standard
error any line it leaves to you (one whose module is on a continuation
line). The rest of this section is what that diff does, and what to do
by hand where `patch` is not wanted.

In `/etc/pam.d/system-login` (Void's name for the shared login stack;
Debian-style systems call it `common-session`). Void's line begins with
`-`, which keeps libpam from logging when the module is not installed (the
line's control still applies: `optional` goes on, `required` fails);
in the diff that `-` follows the diff's own `-` or `+`:

```diff
--session   optional   pam_elogind.so
+-session   optional   pam_slinit.so
```

On Void the same file runs `pam_dumb_runtime_dir.so` right after; it
sets `XDG_RUNTIME_DIR=/run/user/<uid>` whatever was there.
slinit-logind creates that directory itself, so the line is redundant,
and it undoes the runtime directory of an area login (`area=`): drop it,
or move it above `pam_slinit.so`. Sunlight's [pam-base 0.4_5](https://github.com/sunlightlinux/slpkgs/blob/21a8fc38ba87061cb9328e69643749ba6e5f66a6/srcpkgs/pam-base/files/system-login) already
names `pam_slinit.so` here and has dropped that line.

Keep the leading `-` if the line had one, keep `optional`, and keep any
arguments: `class=`, `type=`, `desktop=`, `debug` mean the same here.

On Debian and Ubuntu the line is in `common-session`, and `runuser-l`
names `pam_systemd.so` on its own; `slpam-audit` lists every such line
with the services that reach it.

Then look for other files that name `pam_elogind.so` directly. On Void,
the display managers' greeter stacks do — `gdm-launch-environment` (twice),
`lightdm`, `lightdm-greeter`, `sddm-greeter` — while their login stacks
(`gdm-password`, `sddm`) include `system-local-login` or `system-login`
and follow the change there (on Sunlight, [sddm 0.21.0_3](https://github.com/sunlightlinux/slpkgs/blob/21a8fc38ba87061cb9328e69643749ba6e5f66a6/srcpkgs/sddm/template)'s
`sddm-greeter` already names `pam_slinit.so`):

```sh
grep -rl pam_elogind /etc/pam.d
```

`gdm-launch-environment` names the module twice, upstream; change both,
or drop the second. With both changed, `slpam-audit` warns that the
module appears a second time in one stack: harmless, and the one warning to
expect. The second finds the session open and applies only its
`default-capability-*` sets, if it has any, and a user record's umask and
limits where they are stricter than what is then in force.

`examples/pam.d/` in this repository has a migrated `system-login` and a
greeter stack to compare against.

## 3. Check

```sh
slpam-audit                  # no note about pam_elogind.so any more
```

Log in on another console (or `ssh localhost`) and, in that session:

```sh
echo $XDG_SESSION_ID $XDG_SEAT $XDG_VTNR $XDG_RUNTIME_DIR
dbus-send --system --print-reply --dest=org.freedesktop.login1 \
    /org/freedesktop/login1 org.freedesktop.login1.Manager.ListSessions
```

`XDG_SESSION_ID` set, and that id in the list, means the session was
registered (`loginctl list-sessions` shows the same, where it is
installed). If not, see [TROUBLESHOOTING.md](TROUBLESHOOTING.md): add
`debug` to the line and read the log.

## Going back

Change the word back. Nothing else on the system depends on which module
registered a session: both call the same `org.freedesktop.login1` methods
with the same arguments.

## What is different afterwards

Nothing a user should notice. The differences an administrator may are
listed in [DESIGN.md](DESIGN.md#where-it-still-differs-from-pam_systemd)
under "Where it still differs from `pam_systemd`";
the ones worth knowing in advance:

- `PAM_TTY=cron` and `PAM_TTY=ssh` set the session class only when none
  was given, as `pam_systemd` does (`pam_elogind` overwrites it).
- A session the daemon reports as already existing is never released by
  this module at logout; it belongs to whoever created it.
- Strings that are not valid UTF-8 (a remote host name from reverse DNS,
  say) are logged and left out instead of ending the login process.

## The package side

Replacing the PAM line does not remove elogind: on Void, `gnome-shell`,
`xfce4` and `kde-plasma` depend on the elogind *package*. That dependency
is changed in `slpkgs`, separately; until it is, elogind stays installed
whether or not anything uses it. On Sunlight it has been changed on
slpkgs' `next` since 2026-11-29.
