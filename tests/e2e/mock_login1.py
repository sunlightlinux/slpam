#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A stand-in for slinit-logind, for the end-to-end tests.

Owns org.freedesktop.login1 on a private bus and answers the three calls
pam_slinit.so makes, recording each as a line of JSON. It checks nothing
and holds no state: what it is for is letting a test say "the daemon
answered this" and then look at what the module did about it.

    mock_login1.py BUS_ADDRESS LOG RUNTIME_DIR MODE [VARLINK_SOCKET VARLINK_MODE]

MODE is how CreateSession answers:
    ok          a new session, c7
    seat        the same, on seat0 and VT 3
    old         CreateSessionWithPIDFD is an unknown method; CreateSession works
    noprops     as ok, but any non-empty properties array is refused with
                EBUSY, as elogind refuses it
    fifoexisting  as fifo, for a session that already existed
    fifo        as ok, but the session fd is a FIFO, as from a logind before
                v258 (elogind), which ends the session when it is closed
    busy        org.freedesktop.login1.SessionBusy
    denied      org.freedesktop.DBus.Error.AccessDenied
    oldnoprops  as noprops, and CreateSessionWithPIDFD is an unknown method
    error       the error MOCK_ERROR, with the message MOCK_MESSAGE
    otheruid    a session that belongs to another user
    noruntime   a runtime directory that does not exist
    badid       as ok, but the session id is MOCK_ID
    badidexisting  as badid, for a session that already existed
    norelease   as ok, but ReleaseSession is refused
    silent      never answers CreateSession
    signalled   as ok, but sends the caller a signal first, and the reply later
    othersignature  makes a session, and answers without the session fd
    nomem       as ok, but ReleaseSession answers that memory ran out
    nomemgone   the same, with the session released

With VARLINK_SOCKET, it also serves io.systemd.Login there, as
systemd-logind does on /run/systemd/io.systemd.Login, recording each call
as "varlink.<Method>". VARLINK_MODE is how CreateSession answers:
    ok          a new session, c9 (not c7, so a test can tell the paths apart)
    busy        io.systemd.Login.AlreadySessionMember
    vttaken     io.systemd.Login.VirtualTerminalAlreadyTaken
    oldclasses  org.varlink.service.InvalidParameter "Class" for the
                classes systemd v256 added
    nomethod    org.varlink.service.MethodNotFound, to both calls
    norelease   as ok, but ReleaseSession is MethodNotFound
    denied      org.varlink.service.PermissionDenied
    silent      reads the call and never answers
    eof         reads the call and closes the connection
    unread      closes the connection with the call still unread in it
    dies        exits, its bus name with it, with the connection still in
                the queue; run.py starts the next one
    stops       the same, but keeps the bus name for half a second after
                it stopped listening, as a daemon on its way out does
    dieslate    exits after 21 of the 25 seconds the module waits
    notroot     as ok, but the socket is one the user nobody listens on
    closes      stops listening, with the connection still in the queue,
                and goes on on D-Bus
    unreadrelease  as ok, but closes on ReleaseSession as unread does
    drip        as ok, a byte at a time
    trickle     one byte of whitespace every half second, for ever
    fds         as ok, with three file descriptors attached to the reply, and
                without them when the kernel refuses to send those (EPERM,
                Linux 6.16 with SO_PASSRIGHTS off at the module's end)
    garbage     answers with something that is not JSON
    huge        answers with 100 KiB and no end
    queuefull   accepts nothing, its listen queue full
    badid       as ok, but the session id is MOCK_ID, by default c-9, not one
    badruntime  as ok, but the runtime path is not absolute
    badruntimenorelease  as badruntime and norelease
    strictdevices  as ok, but an ExtraDeviceAccess entry that is not an id
                (letters, digits, '-', '_', '.', at most 64) is
                InvalidParameter, as slinit-logind refuses it
"""

import json
import os
import re
import select
import socket
import sys
import threading
import time

import dbus
import dbus.bus
import dbus.lowlevel
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib

ADDRESS, LOG, RUNTIME, MODE = sys.argv[1:5]
RUNTIME = os.environ.get("MOCK_RUNTIME", RUNTIME)
VARLINK, VLMODE = (sys.argv[5], sys.argv[6]) if len(sys.argv) > 6 else ("", "")
IFACE = "org.freedesktop.login1.Manager"

log = open(LOG, "a", buffering=1)
log_lock = threading.Lock()


def record(call, **fields):
    with log_lock:
        log.write(json.dumps(dict(call=call, **fields)) + "\n")


def session(sign, session_id):
    """A session made (+) or released (-), for run.py's Login.left."""
    with log_lock, open(log.name + ".sessions", "a") as f:
        f.write("%s%s\n" % (sign, json.dumps(session_id)))


def properties(props):
    """The (sv) array as {name: [signature, value]}."""
    sig = {dbus.UInt64: "t", dbus.UInt32: "u", dbus.Int64: "x", dbus.Int32: "i"}
    return {str(name): [sig.get(type(value), type(value).__name__), int(value)]
            for name, value in props}


def placeholder_fd():
    """What slinit-logind 3.16 and systemd v258 return: an eventfd."""
    fd = os.eventfd(0, os.EFD_CLOEXEC)
    try:
        return dbus.types.UnixFd(fd)
    finally:
        os.close(fd)


def session_fifo():
    """What a logind before v258 returns: one end of a FIFO it watches.

    systemd hands out the write end and reads the other; here it is the
    other way round, so the test can see whether the module still holds
    its end: while it does, writes succeed. The module only asks whether
    the fd is a FIFO, so the direction does not matter to it.
    """
    r, w = os.pipe()
    FIFOS.append(w)
    try:
        return dbus.types.UnixFd(r)
    finally:
        os.close(r)


FIFOS = []


def pid_of(pidfd):
    fd = pidfd.take()
    try:
        with open("/proc/self/fdinfo/%d" % fd) as f:
            for line in f:
                if line.startswith("Pid:"):
                    return int(line.split()[1])
    finally:
        os.close(fd)
    return -1


def fifo_open():
    """Whether the module still holds the session FIFO it was given, or None."""
    if not FIFOS:
        return None
    try:
        os.write(FIFOS[-1], b"x")
        return True
    except BrokenPipeError:
        return False


class Error(dbus.DBusException):
    def __init__(self, name, message):
        super().__init__(message)
        self._dbus_error_name = name


class Manager(dbus.service.Object):
    def reply(self, uid, tty):
        on_seat = MODE == "seat" and tty.startswith("tty")
        made = os.environ.get("MOCK_ID", "") if MODE.startswith("badid") else "c7"
        if MODE not in ("fifoexisting", "badidexisting"):
            session("+", made)
        return (made, dbus.ObjectPath("/org/freedesktop/login1/session/c7"),
                "/nonexistent/slpam" if MODE == "noruntime" else RUNTIME,
                session_fifo() if MODE in ("fifo", "fifoexisting") else placeholder_fd(),
                dbus.UInt32(uid + 1 if MODE == "otheruid" else uid),
                "seat0" if on_seat else "", dbus.UInt32(3 if on_seat else 0),
                MODE in ("fifoexisting", "badidexisting"))

    def refuse(self, props=(), cls=""):
        # elogind 252 and systemd-logind before v256 know these classes only.
        if MODE in ("oldclasses", "noincomplete") and cls not in ("", "user", "greeter", "lock-screen",
                                                                "background"):
            raise Error("org.freedesktop.DBus.Error.InvalidArgs", "Invalid session class %s" % cls)
        if MODE in ("noprops", "oldnoprops") and cls == "user-incomplete":
            raise Error("org.freedesktop.DBus.Error.InvalidArgs", "Invalid session class %s" % cls)
        if MODE in ("noprops", "oldnoprops") and len(props) > 0:
            raise Error("System.Error.EBUSY", "Resource busy")
        if MODE == "error":
            raise Error(os.environ["MOCK_ERROR"], os.environ.get("MOCK_MESSAGE", "no"))
        if MODE == "silent":
            time.sleep(60)
        if MODE == "busy":
            raise Error("org.freedesktop.login1.SessionBusy", "Already running in a session")
        if MODE == "denied":
            raise Error("org.freedesktop.DBus.Error.AccessDenied", "no")

    @dbus.service.method(IFACE, in_signature="uhsssssussbssta(sv)", sender_keyword="sender",
                         out_signature="sosusub" if MODE == "othersignature" else "soshusub")
    def CreateSessionWithPIDFD(self, uid, pidfd, service, typ, cls, desktop, seat, vtnr, tty,
                               display, remote, ruser, rhost, flags, props, sender=None):
        if MODE == "signalled":
            signal = dbus.lowlevel.SignalMessage("/org/freedesktop/login1", IFACE, "UserNew")
            signal.set_destination(sender)
            self.connection.send_message(signal)
            self.connection.flush()
            time.sleep(0.5)
        record("CreateSessionWithPIDFD", uid=int(uid), leader=pid_of(pidfd), service=str(service),
               type=str(typ), **{"class": str(cls)}, desktop=str(desktop), seat=str(seat),
               vtnr=int(vtnr), tty=str(tty), display=str(display), remote=bool(remote),
               ruser=str(ruser), rhost=str(rhost), flags=int(flags),
               properties=properties(props))
        if MODE in ("old", "oldnoprops"):
            raise Error("org.freedesktop.DBus.Error.UnknownMethod", "no such method")
        self.refuse(props, str(cls))
        reply = self.reply(int(uid), str(tty))
        return reply[:3] + reply[4:] if MODE == "othersignature" else reply

    @dbus.service.method(IFACE, in_signature="uusssssussbssa(sv)", out_signature="soshusub")
    def CreateSession(self, uid, pid, service, typ, cls, desktop, seat, vtnr, tty, display,
                      remote, ruser, rhost, props):
        record("CreateSession", uid=int(uid), leader=int(pid), type=str(typ), tty=str(tty),
               properties=properties(props), **{"class": str(cls)})
        self.refuse(props, str(cls))
        return self.reply(int(uid), str(tty))

    @dbus.service.method(IFACE, in_signature="s", out_signature="")
    def ReleaseSession(self, session_id):
        record("ReleaseSession", id=str(session_id), fifo_open=fifo_open())
        if MODE == "norelease":
            raise Error("org.freedesktop.DBus.Error.AccessDenied", "no")
        if MODE != "nomem":
            session("-", str(session_id))
        if MODE in ("nomem", "nomemgone"):
            raise Error("org.freedesktop.DBus.Error.NoMemory", "Cannot allocate memory")

    @dbus.service.method(IFACE, in_signature="ssss", out_signature="h")
    def Inhibit(self, what, who, why, mode):
        record("Inhibit", what=str(what), who=str(who), why=str(why), mode=str(mode))
        return placeholder_fd()


# io.systemd.Login over Varlink: one JSON object, then a NUL, each way.

V256_CLASSES = ("user_early", "user_light", "user_early_light", "user_incomplete", "background_light")
HELD = []      # connections left open on purpose (silent), until the mock ends


def boot_id():
    with open("/proc/sys/kernel/random/boot_id") as f:
        return f.read().strip().replace("-", "")


def leader(pid):
    """What the call's PID object says, checked as logind would check it."""
    out = {"leader": pid.get("pid")}
    if "pidfdId" in pid:
        try:
            fd = os.pidfd_open(pid["pid"])
            try:
                out["pidfd_ok"] = os.fstat(fd).st_ino == pid["pidfdId"]
            finally:
                os.close(fd)
        except OSError:
            out["pidfd_ok"] = False
        out["boot_ok"] = pid.get("bootId") == boot_id()
    return out


def vl_send(conn, obj):
    conn.sendall(json.dumps(obj).encode() + b"\0")


def vl_create(conn, p):
    record("varlink.CreateSession", parameters=p, **leader(p.get("PID", {})))
    if VLMODE == "busy":
        return vl_send(conn, {"error": "io.systemd.Login.AlreadySessionMember"})
    if VLMODE == "vttaken":
        return vl_send(conn, {"error": "io.systemd.Login.VirtualTerminalAlreadyTaken"})
    if VLMODE == "nomethod":
        return vl_send(conn, {"error": "org.varlink.service.MethodNotFound",
                              "parameters": {"method": "io.systemd.Login.CreateSession"}})
    if VLMODE == "denied":
        return vl_send(conn, {"error": "org.varlink.service.PermissionDenied"})
    if VLMODE == "oldclasses" and p.get("Class") in V256_CLASSES:
        return vl_send(conn, {"error": "org.varlink.service.InvalidParameter",
                              "parameters": {"parameter": "Class"}})
    if VLMODE == "strictdevices" and any(not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", d)
                                         for d in p.get("ExtraDeviceAccess", [])):
        return vl_send(conn, {"error": "org.varlink.service.InvalidParameter",
                              "parameters": {"parameter": "ExtraDeviceAccess"}})
    if VLMODE == "silent":
        HELD.append(conn)
        return
    if VLMODE == "trickle":
        try:
            while True:
                conn.sendall(b" ")
                time.sleep(0.5)
        except OSError:
            return
    if VLMODE == "eof":
        return
    if VLMODE == "garbage":
        return conn.sendall(b"this is not JSON\0")
    if VLMODE == "huge":
        try:
            conn.sendall(b"{" + b" " * (100 * 1024))
        except OSError:
            pass
        return
    on_seat = p.get("TTY", "").startswith("tty")
    reply = {"Id": os.environ.get("MOCK_ID", "c-9") if VLMODE == "badid" else "c9",
             "RuntimePath": "run" if VLMODE.startswith("badruntime") else RUNTIME, "UID": p["UID"],
             "Class": p.get("Class"), "Type": p.get("Type")}
    if on_seat:
        reply.update(Seat="seat0", VTNr=3)
    session("+", reply["Id"])
    if VLMODE == "drip":
        for b in json.dumps({"parameters": reply}).encode() + b"\0":
            conn.sendall(bytes([b]))
            time.sleep(0.001)
        return
    if VLMODE == "fds":
        try:
            socket.send_fds(conn, [json.dumps({"parameters": reply}).encode() + b"\0"], [0, 1, 2])
            return
        except PermissionError:
            pass
    vl_send(conn, {"parameters": reply})


def vl_release(conn, p):
    record("varlink.ReleaseSession", id=p.get("Id"))
    if VLMODE in ("nomethod", "norelease", "badruntimenorelease"):
        return vl_send(conn, {"error": "org.varlink.service.MethodNotFound",
                              "parameters": {"method": "io.systemd.Login.ReleaseSession"}})
    session("-", p.get("Id"))
    vl_send(conn, {})


def vl_unread(conn, method=b""):
    """Whether the call is method's; waits for all of it and leaves it unread."""
    while True:
        data = conn.recv(65536, socket.MSG_PEEK)
        if not data or b"\0" in data:
            return method in data
        time.sleep(0.01)


def vl_serve(conn):
    if VLMODE == "unread" or (VLMODE == "unreadrelease" and vl_unread(conn, b".ReleaseSession")):
        vl_unread(conn)
        conn.close()
        return
    data = b""
    while b"\0" not in data:
        chunk = conn.recv(65536)
        if not chunk:
            conn.close()
            return
        data += chunk
    msg = json.loads(data.split(b"\0", 1)[0])
    handler = {"io.systemd.Login.CreateSession": vl_create,
               "io.systemd.Login.ReleaseSession": vl_release}.get(msg.get("method"))
    if handler is None:
        vl_send(conn, {"error": "org.varlink.service.MethodNotFound"})
    else:
        handler(conn, msg.get("parameters", {}))
    if conn not in HELD:
        conn.close()


def vl_listen():
    if os.path.lexists(VARLINK):
        os.unlink(VARLINK)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(VARLINK)
    if VLMODE == "queuefull":
        # Nobody accepts, and the queue is full: what a wedged daemon looks like.
        server.listen(0)
        for _ in range(8):
            c = socket.socket(socket.AF_UNIX)
            c.setblocking(False)
            try:
                c.connect(VARLINK)
            except BlockingIOError:
                c.close()
                break
            HELD.append(c)
        HELD.append(server)
        return
    if VLMODE == "notroot":
        # SO_PEERCRED names whoever called listen().
        os.seteuid(65534)
    server.listen(16)
    if VLMODE == "notroot":
        os.seteuid(0)
    if VLMODE in ("dies", "dieslate", "stops", "closes"):
        def leave():
            select.select([server], [], [])
            if VLMODE == "dieslate":
                time.sleep(21)
            if VLMODE in ("stops", "closes"):
                server.close()
                os.unlink(VARLINK)
                if VLMODE == "closes":
                    return
                time.sleep(0.5)
            # Killed: the socket's file stays behind and refuses connections.
            os._exit(0)

        threading.Thread(target=leave, daemon=True).start()
        return

    def loop():
        while True:
            conn, _ = server.accept()
            threading.Thread(target=vl_serve, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()


CLOCK = os.environ.get("MOCK_CLOCK")
# The time.monotonic() to come up at: what python needs to start is not in it.
time.sleep(max(0, float(os.environ.get("MOCK_AT", 0)) - time.monotonic()))

if VARLINK and VLMODE:
    vl_listen()

dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.bus.BusConnection(ADDRESS)
if CLOCK:
    # The login's clock is one that waits for this daemon (getpw_shim.c).
    while bus.name_has_owner("org.freedesktop.login1"):
        time.sleep(0.005)
    open(CLOCK + ".gone", "w").close()
    while not os.path.exists(CLOCK + ".now"):
        time.sleep(0.005)
name = dbus.service.BusName("org.freedesktop.login1", bus)
manager = Manager(bus, "/org/freedesktop/login1")
print("ready", flush=True)
if CLOCK:
    open(CLOCK + ".up", "w").close()
GLib.MainLoop().run()
