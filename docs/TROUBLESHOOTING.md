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
the login goes on without a session; with `required` it is refused,
except by `sudo`, which does not stop for a session that failed to open.

| Message | Level | Means | Do |
|---|---|---|---|
| `cannot connect to the system bus: …` | err | No dbus-daemon at the address the module was built with. | Start dbus; check `pkg-config --variable=system_bus_default_address dbus-1` matches where it listens. |
| `the system bus did not complete authentication within 10000 ms` | err | dbus-daemon accepted the connection and then answered nothing: stopped, wedged, or starved. The login goes on (with `optional`) after ten seconds instead of hanging. | Look at dbus-daemon: `cat /proc/$(pidof dbus-daemon)/status`, its log. |
| `the system bus closed the connection before authenticating it` | err | dbus refused the connection during authentication. | The dbus log says why. |
| `cannot register on the system bus: …` | err | dbus refused the connection (policy, or too many connections). | The dbus log says which. |
| `CreateSession failed: …` | err | slinit-logind refused, or nobody owns `org.freedesktop.login1`. The daemon's own reason follows the colon. | `org.freedesktop.DBus.Error.ServiceUnknown`: start slinit-logind. `AccessDenied`: the caller is not root. `InvalidArgs` with `Invalid session type`, `Invalid session class`, `Invalid desktop string` or `VT number out of range`, or `NoSuchSeat`: an `XDG_*` variable or a module argument carries a value slinit-logind (after 4.8.0) refuses, as systemd-logind does; `debug` says which variable it came from and where it was set. |
| `no Varlink login service at … (…), using D-Bus` | debug | There is no `io.systemd.Login` socket (slinit-logind 4.10.0 and before, elogind). The session is registered over D-Bus. | Nothing. |
| `the Varlink service at … answered org.varlink.service.MethodNotFound, using D-Bus` | debug | Something serves the socket without `io.systemd.Login`. D-Bus is used. | Nothing, unless the daemon should have it. |
| `the login daemon's Varlink socket … is not accepting connections (its listen queue is full), using D-Bus` | warning | The daemon has stopped accepting on its Varlink socket. Nothing was sent, so the session is registered over D-Bus instead. | Look at the login daemon: it is probably wedged. |
| `cannot connect to …, using D-Bus: …` / `cannot make a Varlink socket, using D-Bus: …` / `the Varlink address … is too long, using D-Bus` | warning | The Varlink socket could not be reached for another reason (`EACCES`, out of fds). D-Bus is used. | The reason follows; the last one is a build with a `VARLINK_LOGIN_ADDRESS` over 107 bytes. |
| `… is served by uid N, not by root, using D-Bus` | warning | Somebody other than root listens on the Varlink socket. Nothing was sent to them; D-Bus is used. | Find out who (`ss -xlp`) and why `/run/systemd` let them. In a container, uid 65534 is a daemon outside its user namespace. |
| `the login daemon did not take … over Varlink within 10000 ms, using D-Bus` / `cannot send … over Varlink, using D-Bus: …` | warning | The request could not be written whole, so the daemon cannot have acted on it. D-Bus is used. | Look at the login daemon. |
| `the login daemon closed the Varlink connection without reading …` | warning | The daemon was killed or crashed while the login waited in its queue, or refuses connections. It cannot have acted on the call. A login waits up to eight seconds for the next daemon and registers there; a logout tries D-Bus. | Nothing, if the login went through; the daemon's log says why it ended. |
| `CreateSession failed: no login daemon took the call again within … ms` | err | After the message above: no daemon was there to take it, on Varlink or on D-Bus. The login fails as with no daemon. | Start slinit-logind; its log says what held it up. |
| `CreateSession failed: the login daemon went away only after … ms, too late to wait long enough for another one` | err | After the same message: the daemon held the call unread for more than twelve of the 25 seconds a login waits for an answer, then died. What was left was not enough to wait the full eight seconds for the next daemon; from 20 seconds on the call is not made again at all. A daemon may well be running by now. | Log in again. The daemon was stuck before it died; its log may say on what. |
| `out of memory for the … reply, using D-Bus` | warning | What it says; nothing was sent over Varlink. | — |
| `the login daemon did not answer … over Varlink within 25000 ms` | err | The request went out and nothing came back. The login fails (with `optional`, goes on without a session) rather than trying D-Bus: the daemon may have created the session. | The daemon is wedged; restart it. |
| `the login daemon closed the Varlink connection without answering …` | err | The daemon hung up after taking the call: it crashed, or was told to stop and left without a reply. It may have created the session, so nothing is tried again: the login fails. | The daemon's log. |
| `cannot read the … reply: …` / `the … reply is larger than 65536 bytes` | err | The Varlink reply is not JSON, is too large, or lacks a valid `Id`, an absolute `RuntimePath` or a `UID`; the reason follows. The login fails. | The daemon and the module disagree on `io.systemd.Login`: report it. |
| `CreateSession failed: io.systemd.… / org.varlink.service.…` | err | The daemon refused the session over Varlink; with `org.varlink.service.InvalidParameter`, `parameter` names the field (`Type`, `Seat`, `VTNr`, …). D-Bus is not tried. | As for `CreateSession failed` over D-Bus: `debug` says where the value came from. |
| `the login daemon refused the extra device access list (…), registering the session without it` | warning | An id in `XDG_SESSION_EXTRA_DEVICE_ACCESS` is not one the daemon takes (slinit-logind: letters, digits, `-`, `_`, `.`; a `/dev` path is not an id). The session is opened without the extra access. | Fix whoever sets the variable: ids name udev `xaccess-<id>` tags. |
| `ReleaseSession … failed: io.systemd.Login.NoSuchSession` | err | Logout released over Varlink a session the daemon no longer has: it ended already. | Nothing. |
| `not creating a session: …` | notice | `SessionBusy` (D-Bus) or `io.systemd.Login.AlreadySessionMember` (Varlink): the caller already sits in a session (`su`, `sudo`). `SessionBusy` or `io.systemd.Login.VirtualTerminalAlreadyTaken`: the VT is taken by another session. The login goes on, unregistered. | Nothing, for `su`/`sudo`. On a console: who holds that VT? List the sessions (below). |
| `cannot read the CreateSession reply: the session id is not valid` | err | The daemon answered with a session id that is empty, `self` or `auto`, longer than 64 characters or not letters and digits only. The login fails. | The daemon is at fault: report it. |
| `the login cannot use session '…', releasing it` / `…, not releasing it` | err | After the message above, or another about a `CreateSession` reply that cannot be read: the session it names was made. It is released by that id, unless the id is empty, `self` or `auto` (another session, to a logind), over 255 bytes, or the session existed before; then it ends with its leader, this login process. What is not printable is written `\xNN`. | As above. |
| `session '…' was not released, it may last until this process ends` | err | The login failed after its session was made, and the release failed too; the message before this one says why. A logind ends the session when its leader, this login process, ends. | As that message says. |
| `cannot parse the CreateSession reply: …` | err | The daemon answered with a different signature. | slinit-logind and the module disagree on the interface: report it. |
| `CreateSession failed, nothing was sent: …` | err | The call never left this process: there was no memory, the bus was gone, or, `no file descriptor for the reply`, the process is at its `RLIMIT_NOFILE` and could not have received the session's descriptor. No session was made; the login fails. | For the last: the limit of the login program, or what it leaves open. |
| `CreateSession with resource limits failed (…), registering the session without them` | warning | The daemon refused the session's `systemd.*` limits — elogind refuses all of them. The session is opened without. | Remove the limits, or run slinit-logind. |
| `cannot keep the session FIFO, an old logind will end the session now: …` | warning | An old logind (elogind) handed out a session FIFO and it could not be duplicated: that logind ends the session as soon as the module lets go. | Out of file descriptors, in practice. |
| `cannot keep the session FIFO: …` | err | The FIFO could not be stored in the handle; the login fails and the session is released. | Out of memory, in practice. |
| `out of memory building CreateSession` / `… reading the CreateSession reply` / `… registering on the system bus` | err | What it says; the login fails, and a session that was created is released. | — |
| `ReleaseSession … failed: …` | err | Logout could not release the session; it ends when its leader exits instead. | Usually slinit-logind restarted during the session. |
| `no user name` / `no such user: …` | err | PAM has no user, or the password database has no such user. | The application's or NSS's problem, not the module's. |
| `cannot set …: …` | err | libpam refused an environment variable. | Out of memory, in practice. |
| `not setting XDG_RUNTIME_DIR: … is not a directory owned by uid …` | warning | The runtime directory slinit-logind named is missing or someone else's. The session is registered; the variable is not exported. | Is `/run/user` a tmpfs slinit-logind can write? |
| `session … is already open on this handle, not opening another` | warning | The module is in the stack twice, or the application called `pam_open_session` twice. | The first session stays open and is released at close. Of a second line only the capability sets apply, and the user record's umask and limits where they are stricter than what is in force; `slpam-audit` reports it. |
| `cannot acquire inhibit lock for '…': …` | warning | `inhibit=` was asked for and the daemon said no. The login goes on. | The daemon's reason follows; often a `what` it does not know. |
| `cannot keep the inhibit lock` / `cannot parse the Inhibit reply: …` | warning | The lock was granted but could not be held. | Report it. |
| `the system bus is not accepting connections (its listen queue is full); not waiting for it` | err | dbus-daemon has stopped accepting connections and its queue is full. The login goes on (with `optional`) at once instead of hanging. | As for the authentication timeout above: look at dbus-daemon. |
| `the login daemon does not know class … (…), registering the session as class …` | warning | The module picked one of the classes systemd v256 added (`user-early` for root, `user-light` or `background-light` for a system user, `user-incomplete`, `manager` or `manager-early` for the service `systemd-user`), and the daemon (elogind 252, an older systemd-logind) has none of them. The session is opened as `user` or `background`. | Nothing; slinit-logind knows the classes. |
| `the session desktop has a quote or a backslash in it, ignoring it` | warning | `XDG_SESSION_DESKTOP` or `desktop=` has a character systemd-logind and slinit-logind refuse; the session is registered without a desktop. | Fix whoever sets it; `debug` says where it came from. |
| `XDG_VTNR is not a VT number, ignoring it` | warning | The caller set `XDG_VTNR` to something other than a decimal number. The session is registered as if it were not set. | Fix whoever sets it; `debug` shows the value and where it came from. |
| `… has a control character in it, ignoring it` | warning | A PAM item or `XDG_*` value has a newline, tab or DEL; it is left out, as is invalid UTF-8. | Whoever sets the variable; `debug` says where it came from. |
| `… is not valid UTF-8, ignoring it` | warning | A PAM item or `XDG_*` value cannot go into a D-Bus message; it is left out. | Usually a remote host name from reverse DNS. |
| `user record … cannot be used (…), logging in without it` | warning | The user's record in `/etc/userdb` (or the PAM data) is not JSON, is another user's, carries a `secret` section, or the file is not root's alone. The login goes on without it. | Fix the file: `slpam-audit` names it; the reason follows. |
| `user record …: <field>: …, left out` | warning | One field of the record has a wrong type or value; the rest of the record applies. | Fix the field; systemd's JSON user-record documentation has the types. |
| `user record … gives uid …, the user is …: not used` | warning | The record's `uid` is not the passwd entry's. | Make them agree, or drop `uid` from the record. |
| `user record …: its uid is not a uid: only what it restricts is applied` / `user record … gives uid … on this machine, the user is …: only what it restricts is applied` | warning | The `uid` in effect here is a string or out of range, or a matching `perMachine` section or this machine's `binding` gives another than the passwd entry's. The record's bounding set, umask, limits and positive nice level still restrict the login; its environment, languages, ambient capabilities, area and the rest are not applied. | Write the `uid` as a number, the passwd entry's; `slpam-audit` names the file. [USER-RECORDS.md](USER-RECORDS.md) lists the fields. |
| `area '…' is not a valid file name, ignoring` | warning | `XDG_AREA` has a `/`, is `.`/`..`, or is too long. The login has no area. | Fix the name. |
| `not a valid area name: area=…, ignoring` | warning | The same of the module's `area=`. The login goes as if the argument were not there: into the user record's `defaultArea`, if it has one, or home. | Fix the name; `slpam-audit` reports it. |
| `area '…' under … is not owned by the user / not accessible (…), using the home directory` | warning | `~/Areas/<area>` is missing or not the user's. The user is told only that the area cannot be used (unless `PAM_SILENT`); the reason is in this line, not theirs. | Create it, owned by the user. |
| `cannot create …/Areas/…: …` | err | The area's runtime directory could not be made safely. The login fails. | Something in `$XDG_RUNTIME_DIR/Areas` is not a plain directory the user owns. |
| `cannot set the ambient capabilities, ignoring: …` / `… bounding …` | err | The kernel refused at least one capability (the process is not root, lacks it or `CAP_SETPCAP`, or has `SECBIT_NO_CAP_AMBIENT_RAISE`). The rest is applied: the others are raised, and what the set leaves out is lowered. Only the bounding set itself stays as it was without `CAP_SETPCAP`. The login goes on. | Expected when the service does not run as root. |
| `cannot set the nice level to …, ignoring: …` | warning | The user record asks for a nice level the kernel refused (a negative one without `CAP_SYS_NICE`). The login goes on at the inherited level. | Check `niceLevel` in the user record ([USER-RECORDS.md](USER-RECORDS.md)). |
| `cannot set RLIMIT_…, ignoring: …` | err | The user record asks for a resource limit the kernel refused (a hard limit above the current one, without `CAP_SYS_RESOURCE`). The login goes on with the inherited limit. | Check the limit in the user record, or raise the hard limit earlier in the stack. |
| `XDG_SESSION_INCOMPLETE=… is not yes or no, taking no` | warning | A caller set the variable to something other than a boolean. The session is registered as complete. | Fix whatever sets the variable (usually a display manager's PAM configuration). |
| `a session of class … cannot be incomplete, XDG_SESSION_INCOMPLETE ignored` | warning | Only `user` sessions can be marked incomplete; for other classes the variable is ignored, as `pam_systemd` does. | Nothing, unless the class itself is wrong. |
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
session c3 path=/org/freedesktop/login1/session/c3 runtime=/run/user/1000 seat=seat0 vtnr=2 existing=no via=dbus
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
