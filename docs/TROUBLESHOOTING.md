# When a login does not get a session

Everything the module has to say goes to syslog through `pam_syslog`,
tagged with the PAM service (`login`, `sshd`, `gdm-password`, …). Add
`debug` to the module's line to see every call and its answer:

```
session  optional  pam_slinit.so  debug
```

then log in once and read the log (`/var/log/messages`, `/var/log/auth.log`
or `logread`, depending on the syslog daemon).

## First checks

1. `slpam-audit` — is the module in the stack the service actually uses,
   and is anything ahead of it misconfigured?
2. Is slinit-logind running and on the system bus? `MIGRATING.md`,
   "Before you start", shows how to see who owns `org.freedesktop.login1`.
3. With `debug`: is there a `CreateSession uid=…` line at all? If not, the
   module did not run — the service does not reach that line of
   `/etc/pam.d`.

## What each message means

Most errors make `pam_open_session` fail (the table says where one does
not). With `optional` on the module's line
the login goes on without a session; with `required` it is refused.

| Message | Level | Means | Do |
|---|---|---|---|
| `cannot connect to the system bus: …` | err | No dbus-daemon at the address the module was built with. | Start dbus; check `pkg-config --variable=system_bus_default_address dbus-1` matches where it listens. |
| `the system bus did not complete authentication within 10000 ms` | err | dbus-daemon accepted the connection and then answered nothing: stopped, wedged, or starved. The login goes on (with `optional`) after ten seconds instead of hanging. | Look at dbus-daemon: `cat /proc/$(pidof dbus-daemon)/status`, its log. |
| `the system bus closed the connection before authenticating it` | err | dbus refused the connection during authentication. | The dbus log says why. |
| `cannot register on the system bus: …` | err | dbus refused the connection (policy, or too many connections). | The dbus log says which. |
| `CreateSession failed: …` | err | slinit-logind refused, or nobody owns `org.freedesktop.login1`. The daemon's own reason follows the colon. | `org.freedesktop.DBus.Error.ServiceUnknown`: start slinit-logind. `AccessDenied`: the caller is not root. `InvalidArgs` with `Invalid session type`, `Invalid session class`, `Invalid desktop string` or `VT number out of range`, or `NoSuchSeat`: an `XDG_*` variable or a module argument carries a value slinit-logind (after 4.8.0) refuses, as systemd-logind does; `debug` says which variable it came from and where it was set. |
| `not creating a session: …` | notice | `SessionBusy`: the caller already sits in a session (`su`, `sudo`), or the VT is taken by another session. The login goes on, unregistered. | Nothing, for `su`/`sudo`. On a console: who holds that VT? List the sessions (below). |
| `cannot parse the CreateSession reply: …` | err | The daemon answered with a different signature. | slinit-logind and the module disagree on the interface: report it. |
| `CreateSession with resource limits failed (…), registering the session without them` | warning | The daemon refused the session's `systemd.*` limits — elogind refuses all of them. The session is opened without. | Remove the limits, or run slinit-logind. |
| `cannot keep the session FIFO, an old logind will end the session now: …` | warning | An old logind (elogind) handed out a session FIFO and it could not be duplicated: that logind ends the session as soon as the module lets go. | Out of file descriptors, in practice. |
| `cannot keep the session FIFO: …` | err | The FIFO could not be stored in the handle; the login fails and the session is released. | Out of memory, in practice. |
| `out of memory building CreateSession` / `… reading the CreateSession reply` / `… registering on the system bus` | err | What it says; the login fails, and a session that was created is released. | — |
| `ReleaseSession … failed: …` | err | Logout could not release the session; it ends when its leader exits instead. | Usually slinit-logind restarted during the session. |
| `no user name` / `no such user: …` | err | PAM has no user, or the password database has no such user. | The application's or NSS's problem, not the module's. |
| `cannot set …: …` | err | libpam refused an environment variable. | Out of memory, in practice. |
| `not setting XDG_RUNTIME_DIR: … is not a directory owned by uid …` | warning | The runtime directory slinit-logind named is missing or someone else's. The session is registered; the variable is not exported. | Is `/run/user` a tmpfs slinit-logind can write? |
| `session … is already open on this handle, not opening another` | warning | The application called `pam_open_session` twice. | An application bug; the first session stays open and is released at close. |
| `cannot acquire inhibit lock for '…': …` | warning | `inhibit=` was asked for and the daemon said no. The login goes on. | The daemon's reason follows; often a `what` it does not know. |
| `cannot keep the inhibit lock` / `cannot parse the Inhibit reply: …` | warning | The lock was granted but could not be held. | Report it. |
| `the system bus is not accepting connections (its listen queue is full); not waiting for it` | err | dbus-daemon has stopped accepting connections and its queue is full. The login goes on (with `optional`) at once instead of hanging. | As for the authentication timeout above: look at dbus-daemon. |
| `the login daemon does not know class … (…), registering the session as class …` | warning | The module picked one of the classes systemd v256 added (`user-early` for root, `user-light` or `background-light` for a system user, `user-incomplete`), and the daemon (elogind 252, an older systemd-logind) has none of them. The session is opened as `user` or `background`. | Nothing; slinit-logind knows the classes. |
| `the session desktop has a quote or a backslash in it, ignoring it` | warning | `XDG_SESSION_DESKTOP` or `desktop=` has a character systemd-logind and slinit-logind refuse; the session is registered without a desktop. | Fix whoever sets it; `debug` says where it came from. |
| `… has a control character in it, ignoring it` | warning | A PAM item or `XDG_*` value has a newline, tab or DEL; it is left out, as is invalid UTF-8. | Whoever sets the variable; `debug` says where it came from. |
| `… is not valid UTF-8, ignoring it` | warning | A PAM item or `XDG_*` value cannot go into a D-Bus message; it is left out. | Usually a remote host name from reverse DNS. |
| `user record … cannot be used (…), logging in without it` | warning | The user's record in `/etc/userdb` (or the PAM data) is not JSON, is another user's, carries a `secret` section, or the file is not root's alone. The login goes on without it. | Fix the file: `slpam-audit` names it; the reason follows. |
| `user record …: <field>: …, left out` | warning | One field of the record has a wrong type or value; the rest of the record applies. | Fix the field; systemd's JSON user-record documentation has the types. |
| `user record … gives uid …, the user is …: not used` | warning | The record's `uid` is not the passwd entry's. | Make them agree, or drop `uid` from the record. |
| `area '…' is not a valid file name, ignoring` | warning | `area=` or `XDG_AREA` has a `/`, is `.`/`..`, or is too long. | Fix the name. |
| `area '…' under … is not owned by the user / not accessible (…), using the home directory` | warning | `~/Areas/<area>` is missing or not the user's. The user is told only that the area cannot be used (unless `PAM_SILENT`); the reason is in this line, not theirs. | Create it, owned by the user. |
| `cannot create …/Areas/…: …` | err | The area's runtime directory could not be made safely. The login fails. | Something in `$XDG_RUNTIME_DIR/Areas` is not a plain directory the user owns. |
| `cannot set the ambient capabilities, ignoring: …` / `… bounding …` | err | The kernel refused (the process is not root, or lacks `CAP_SETPCAP`). The login goes on. | Expected when the service does not run as root. |
| `cannot parse systemd.…, ignoring: …` | warning | A resource limit another module left does not parse; it is not sent. | Fix the module that sets it; `man pam_slinit`, "RESOURCE LIMITS", has the spellings. |
| `cannot write the session-start sequence: …` | warning | The terminal refused the OSC 3008 marker. The login goes on. | Nothing. |
| `unknown option: …, ignoring` / `cannot parse: …, ignoring` / `unknown capability: …, ignoring` | warning | An argument on the module's line is not one it knows. | `slpam-audit` lists them all; `man pam_slinit` has the real ones. |

## Listing sessions

`loginctl` comes with elogind and may not be installed. The daemon
answers without it:

```sh
dbus-send --system --print-reply --dest=org.freedesktop.login1 \
    /org/freedesktop/login1 org.freedesktop.login1.Manager.ListSessions
```

## With `debug`

Besides what the table lists, `debug` adds lines at `LOG_DEBUG` for each
step that happened: the session class being `none`, each resource-limit
property sent, the inhibitor lock taken, the capability sets applied,
the area chosen, a credential ignored, and what happened to the
terminal's session-end marker. The main ones tell the story of one login
in order:

```
XDG_SESSION_TYPE='wayland' from the PAM environment
XDG_SEAT='seat0' from the process environment
XDG_SESSION_CLASS unset, 'user' from the module's arguments
CreateSession uid=1000 service=login type=tty class=user desktop= seat= vtnr=0 tty=tty2 …
session c3 path=/org/freedesktop/login1/session/c3 runtime=/run/user/1000 seat=seat0 vtnr=2 existing=no
released session c3
```

The first lines say where each `XDG_*` value came from: the PAM
environment (a display manager, or another module, put it there), the
process's own environment (the service was started with it), or the
module's arguments in `/etc/pam.d`. A session that came out a `greeter`
or on the wrong seat is answered there: a variable the module did not
expect to find usually came from the PAM environment, and
`slpam-audit` says which module in the stack can put it there.

`existing=yes` means the daemon handed back a session somebody else
created; the module will not release it at logout. `seat=` empty means
slinit-logind did not place the session on a seat: for a console login,
check that `PAM_TTY` is a virtual console (`tty1`…`tty63`).
