#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A stand-in for slinit-logind, for the end-to-end tests.

Owns org.freedesktop.login1 on a private bus and answers the three calls
pam_slinit.so makes, recording each as a line of JSON. It checks nothing
and holds no state: what it is for is letting a test say "the daemon
answered this" and then look at what the module did about it.

    mock_login1.py BUS_ADDRESS LOG RUNTIME_DIR MODE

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
    otheruid    a session that belongs to another user
    noruntime   a runtime directory that does not exist
"""

import json
import os
import sys

import dbus
import dbus.bus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib

ADDRESS, LOG, RUNTIME, MODE = sys.argv[1:5]
IFACE = "org.freedesktop.login1.Manager"

log = open(LOG, "a", buffering=1)


def record(call, **fields):
    log.write(json.dumps(dict(call=call, **fields)) + "\n")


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
        return ("c7", dbus.ObjectPath("/org/freedesktop/login1/session/c7"),
                "/nonexistent/slpam" if MODE == "noruntime" else RUNTIME,
                session_fifo() if MODE in ("fifo", "fifoexisting") else placeholder_fd(),
                dbus.UInt32(uid + 1 if MODE == "otheruid" else uid),
                "seat0" if on_seat else "", dbus.UInt32(3 if on_seat else 0),
                MODE == "fifoexisting")

    def refuse(self, props=(), cls=""):
        # elogind 252 and systemd-logind before v256 know these classes only.
        if MODE in ("oldclasses", "noincomplete") and cls not in ("", "user", "greeter", "lock-screen",
                                                                "background"):
            raise Error("org.freedesktop.DBus.Error.InvalidArgs", "Invalid session class %s" % cls)
        if MODE == "noprops" and cls == "user-incomplete":
            raise Error("org.freedesktop.DBus.Error.InvalidArgs", "Invalid session class %s" % cls)
        if MODE == "noprops" and len(props) > 0:
            raise Error("System.Error.EBUSY", "Resource busy")
        if MODE == "busy":
            raise Error("org.freedesktop.login1.SessionBusy", "Already running in a session")
        if MODE == "denied":
            raise Error("org.freedesktop.DBus.Error.AccessDenied", "no")

    @dbus.service.method(IFACE, in_signature="uhsssssussbssta(sv)", out_signature="soshusub")
    def CreateSessionWithPIDFD(self, uid, pidfd, service, typ, cls, desktop, seat, vtnr, tty,
                               display, remote, ruser, rhost, flags, props):
        record("CreateSessionWithPIDFD", uid=int(uid), leader=pid_of(pidfd), service=str(service),
               type=str(typ), **{"class": str(cls)}, desktop=str(desktop), seat=str(seat),
               vtnr=int(vtnr), tty=str(tty), display=str(display), remote=bool(remote),
               ruser=str(ruser), rhost=str(rhost), flags=int(flags),
               properties=properties(props))
        if MODE == "old":
            raise Error("org.freedesktop.DBus.Error.UnknownMethod", "no such method")
        self.refuse(props, str(cls))
        return self.reply(int(uid), str(tty))

    @dbus.service.method(IFACE, in_signature="uusssssussbssa(sv)", out_signature="soshusub")
    def CreateSession(self, uid, pid, service, typ, cls, desktop, seat, vtnr, tty, display,
                      remote, ruser, rhost, props):
        record("CreateSession", uid=int(uid), leader=int(pid), type=str(typ), tty=str(tty),
               properties=properties(props))
        self.refuse(props)
        return self.reply(int(uid), str(tty))

    @dbus.service.method(IFACE, in_signature="s", out_signature="")
    def ReleaseSession(self, session_id):
        record("ReleaseSession", id=str(session_id), fifo_open=fifo_open())

    @dbus.service.method(IFACE, in_signature="ssss", out_signature="h")
    def Inhibit(self, what, who, why, mode):
        record("Inhibit", what=str(what), who=str(who), why=str(why), mode=str(mode))
        return placeholder_fd()


dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.bus.BusConnection(ADDRESS)
name = dbus.service.BusName("org.freedesktop.login1", bus)
manager = Manager(bus, "/org/freedesktop/login1")
print("ready", flush=True)
GLib.MainLoop().run()
