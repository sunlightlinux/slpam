#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""End-to-end tests for pam_slinit.so.

`make test` covers the rules that need neither PAM nor a bus. These cover
the rest: the module loaded by libpam into a real process, talking D-Bus to
something that answers as slinit-logind would.

What runs here:
  - a private dbus-daemon, on an abstract socket nobody else knows;
  - tests/e2e/mock_login1.py owning org.freedesktop.login1 on it;
  - tests/e2e/pamapp, a PAM application, with a PAM configuration
    directory of its own, so /etc/pam.d is never read or written.

Nothing needs root and nothing touches the machine's own bus or logind.

The module is built specially for this run. Its bus address is compiled
in and never read from the environment (README.md, "What the module does
not trust"), so the copy under test is one built with the private bus's
address. It is otherwise the same code, compiled with the same flags.

With SLPAM_E2E_CHECK=asan (`make e2e-san`) or valgrind (`make
e2e-valgrind`) the same cases run with the memory of the login process
watched, and one also fails on what was found while it ran (Memory, below).

What this cannot show: that the real slinit-logind answers as the mock
does, and that a real login works. Those need a machine; see TODO.md.
"""

import fcntl
import json
import os
import platform
import pty
import re
import resource
import select
import signal
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
BUILD = os.path.join(HERE, "_build")
USERDB = os.path.join(BUILD, "userdb-root")
USER = __import__("pwd").getpwuid(os.getuid()).pw_name

PAM_SUCCESS = 0
OSC = re.compile(rb"\x1b\]3008;(start|end)=([0-9a-f]{32})([^\x1b]*)\x1b\\")


def run(*cmd, **kw):
    return subprocess.run(cmd, check=True, **kw)


class Memory:
    """What watches the memory of every pamapp the tests start: nothing,
    AddressSanitizer and UBSan built into it and the modules it loads, or
    valgrind around it. What they find goes to stderr, which is a file for
    such a run (UBSan beside ASan ignores log_path), and Case.tearDown
    fails the test that left something there."""

    KIND = os.environ.get("SLPAM_E2E_CHECK", "")
    CFLAGS = []
    PRELOAD = []
    log = None

    if KIND == "asan":
        # UBSan goes on after a finding, so that the login still ends as the
        # test expects and only the report fails it.
        CFLAGS = ["-O1", "-g", "-Wall", "-Wextra", "-fno-omit-frame-pointer", "-fsanitize=address,undefined"]
    elif KIND not in ("", "valgrind"):
        raise SystemExit("SLPAM_E2E_CHECK=%s: asan or valgrind" % KIND)

    @classmethod
    def start(cls):
        if not cls.KIND:
            return
        cls.log = open(os.path.join(BUILD, "memory.log"), "w+b", buffering=0)
        # Appended to by every process, and emptied between tests.
        fcntl.fcntl(cls.log, fcntl.F_SETFL, os.O_APPEND)
        if cls.KIND == "asan":
            # The runtime has to come before anything else that is preloaded
            # (getpw_shim.so), or it refuses to start.
            out = run("ldd", os.path.join(BUILD, "pamapp"), stdout=subprocess.PIPE, text=True).stdout
            cls.PRELOAD = [line.split()[2] for line in out.splitlines() if "libasan" in line]
            if not cls.PRELOAD:
                raise RuntimeError("pamapp is not linked with libasan: build with gcc")

    @classmethod
    def stop(cls):
        if cls.log is not None:
            cls.log.close()

    @classmethod
    def stderr(cls, otherwise):
        return cls.log if cls.KIND else otherwise

    @classmethod
    def command(cls):
        """The start of every command line that runs pamapp."""
        pamapp = [os.path.join(BUILD, "pamapp")]
        if cls.KIND != "valgrind":
            return pamapp
        return ["valgrind", "--quiet", "--num-callers=30", "--leak-check=full",
                "--show-leak-kinds=definite,indirect,possible", "--errors-for-leak-kinds=definite,possible",
                "--track-fds=yes", "--track-origins=yes"] + pamapp

    @classmethod
    def environ(cls):
        if cls.KIND != "asan":
            return {}
        # The slow unwinder: libdbus and libpam have no frame pointers, and
        # a leak's stack goes through them. abort() is libdbus refusing an
        # argument.
        return {"ASAN_OPTIONS": "detect_leaks=1:fast_unwind_on_malloc=0:strict_string_checks=1"
                                ":detect_stack_use_after_return=1:handle_abort=1",
                "UBSAN_OPTIONS": "print_stacktrace=1"}

    @classmethod
    def take_reports(cls):
        """What was found since the last call."""
        if cls.log is None:
            return ""
        cls.log.seek(0)
        found = cls.log.read().decode("utf-8", "replace")
        cls.log.truncate(0)
        return found


def build_module(module, address, varlink, *variables):
    # -B: the address is baked in, and a module left from an earlier
    # run was built for a bus that no longer exists.
    # The user records the module reads are under USERDB (USERDB_ROOT),
    # not the machine's /etc/userdb.
    run(os.environ.get("MAKE", "make"), "-B", "-s", "-C", ROOT, "MODULE=" + module,
        "SYSTEM_BUS_ADDRESS=" + address, "USERDB_ROOT=" + USERDB,
        "VARLINK_LOGIN_ADDRESS=" + varlink,
        *(["CFLAGS=" + " ".join(Memory.CFLAGS)] if Memory.CFLAGS else []), *variables, module)


def build_faulty(module, address, varlink):
    """The module with faults.c between it and the calls that can fail."""
    faults = os.path.join(BUILD, "faults.o")
    dbus = run("pkg-config", "--cflags", "dbus-1", stdout=subprocess.PIPE, text=True).stdout.split()
    run(os.environ.get("CC", "cc"), "-fPIC", *(Memory.CFLAGS or ["-O1", "-g", "-Wall", "-Wextra"]), *dbus,
        "-c", os.path.join(HERE, "faults.c"), "-o", faults)
    symbols = run("nm", "--defined-only", faults, stdout=subprocess.PIPE, text=True).stdout
    names = re.findall(r" T __wrap_(\w+)$", symbols, re.M)
    build_module(module, address, varlink, "LDFLAGS=" + ",".join(["-Wl"] + ["--wrap=" + n for n in names]),
                 "LDLIBS=" + faults)


BUS_CONFIG = """<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>%s</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
  <limit name="max_incomplete_connections">64</limit>
  <limit name="max_completed_connections">2048</limit>
  <limit name="max_connections_per_user">256</limit>
</busconfig>
"""


# valgrind answers getrlimit() and setrlimit() for this one itself, with one
# number for both limits, and never asks the kernel.
real_nofile = unittest.skipIf(Memory.KIND == "valgrind", "RLIMIT_NOFILE is valgrind's own under valgrind")


class Bus:
    """The private bus, and the build of the module that talks to it."""

    def __init__(self):
        # Abstract, so there is no path to outgrow sun_path or to leave
        # behind; unique, so two runs on one machine do not meet.
        self.address = "unix:abstract=slpam-e2e-%d-%s" % (os.getpid(), os.urandom(4).hex())
        os.makedirs(BUILD, exist_ok=True)
        self.module = os.path.join(BUILD, "pam_slinit.so")
        # io.systemd.Login's socket, which the mock serves when a test asks
        # for Varlink and leaves absent otherwise. Compiled in too, and it
        # must be: the default is the machine's own systemd-logind, which a
        # test build must never register a session with. Under /tmp, short,
        # for sun_path.
        self.varlink_dir = tempfile.mkdtemp(prefix="slpam-vl", dir="/tmp")
        self.varlink = os.path.join(self.varlink_dir, "io.systemd.Login")
        build_module(self.module, self.address, self.varlink)
        self.faulty = os.path.join(BUILD, "pam_slinit_faults.so")
        build_faulty(self.faulty, self.address, self.varlink)
        cc = os.environ.get("CC", "cc")
        flags = Memory.CFLAGS or ["-O1", "-g", "-Wall", "-Wextra"]
        run(cc, *flags, os.path.join(HERE, "pamapp.c"), "-o", os.path.join(BUILD, "pamapp"), "-lpam")
        # nodelete, as the module: a leak found at exit is named by the
        # function that made it only while the object is still mapped.
        run(cc, "-shared", "-fPIC", *flags, "-Wl,-z,nodelete", os.path.join(HERE, "setdata.c"),
            "-o", os.path.join(BUILD, "setdata.so"))
        run(cc, "-shared", "-fPIC", "-O1", "-Wall", "-Wextra", os.path.join(HERE, "getpw_shim.c"),
            "-o", os.path.join(BUILD, "getpw_shim.so"), "-ldl")
        Memory.start()
        # A session bus in what it allows, and a system bus in how many
        # connections it takes: the limits are dbus-daemon's defaults for
        # one, and root's logins and the login daemon share the 256.
        config = os.path.join(self.varlink_dir, "bus.conf")
        with open(config, "w") as f:
            f.write(BUS_CONFIG % self.address)
        self.daemon = subprocess.Popen(
            ["dbus-daemon", "--config-file=" + config, "--nofork", "--print-address"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if not self.daemon.stdout.readline():
            raise RuntimeError("dbus-daemon did not start")

    def stop(self):
        Memory.stop()
        shutil.rmtree(self.varlink_dir, ignore_errors=True)
        self.daemon.terminate()
        self.daemon.wait()
        self.daemon.stdout.close()


BUS = None


def setUpModule():
    global BUS
    BUS = Bus()


def tearDownModule():
    BUS.stop()


class Login:
    """What one run of pamapp produced."""

    def __init__(self, status, report, calls, terminal, seconds):
        self.status = status          # the process's exit status; negative is a signal
        self.calls = calls            # what the daemon was asked, in order
        self.terminal = terminal      # bytes the terminal received, if there was one
        self.seconds = seconds
        self.opened = self.closed = None
        self.env, self.conv, self.fds, self.heap, self.caps = {}, [], None, {}, {}
        self.umask = self.nice = self.endchild = None
        self.log = ""                 # what the module logged, with capture_log
        self.connects = []            # the sockets it connected to, with capture_log
        self.opens = []               # the files it opened with open(), likewise
        self.timeouts = []            # (method, milliseconds) of its D-Bus calls, likewise
        self.sigpipe = []             # after the open, then after the close
        self.left = []                # sessions the mock made and nobody released
        self.faults = []              # the calls that failed, with fault_at
        self.rlimits = {}
        for line in report.splitlines():
            word, _, rest = line.partition(" ")
            if word == "open":
                self.opened = int(rest)
            elif word == "close":
                self.closed = int(rest)
            elif word == "env":
                key, _, value = rest.partition("=")
                self.env[key] = value
            elif word == "cap":
                key, _, value = rest.partition(":")
                self.caps[key] = int(value.strip(), 16)
            elif word == "sigpipe":
                self.sigpipe.append(rest)
            elif word == "endchild":
                self.endchild = int(rest)
            elif word == "umask":
                self.umask = int(rest, 8)
            elif word == "nice":
                self.nice = int(rest)
            elif word == "rlimit":
                name, cur, maximum = rest.split()
                self.rlimits[name] = (int(cur), int(maximum))
            elif word == "conv":
                self.conv.append(rest)
            elif word == "fds":
                self.fds = [int(n) for n in rest.split()]
            elif word == "passed-on":
                self.passed_on = int(rest)
            elif word == "heap":
                cycle, used = rest.split()
                self.heap[int(cycle)] = int(used)

    def called(self, name):
        return [c for c in self.calls if c["call"] == name]


# The class the module picks for a console login by whoever runs the
# tests: pam_systemd's choice, user-early for root, user for a regular
# user (tests/test_context.c has the rest of the rules). CI runs the suite
# as root.
CONSOLE_CLASS = "user-early" if os.getuid() == 0 else "user"


class Case(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="slpam-e2e-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.runtime = os.path.join(self.dir, "run")
        self.home = os.path.join(self.dir, "home")
        os.makedirs(self.runtime)
        os.makedirs(self.home)
        os.makedirs(os.path.join(self.dir, "pam.d"))

    def tearDown(self):
        found = Memory.take_reports()
        if found:
            self.fail("found while this test ran:\n" + found)

    def login(self, mode="ok", options="", tty="tty3", pamenv=(), environ=None, args=(),
              fake_home=False, on_pty=False, data=(), stop_bus=False, repeat=1, varlink=None,
              ignore_sigpipe=False, then=None, stale_varlink=False, capture_log=False, second=None, between=(), mock_env=(),
              service="svc", user=USER, own_clock=None, fault_at=None, fault_call=None, fault_on=False):
        # fault_at: which of the module's calls fails (faults.c); fault_call:
        # of the calls of that name; fault_on: and every one after it.
        module = BUS.module if fault_at is None else BUS.faulty
        with open(os.path.join(self.dir, "pam.d", service), "w") as f:
            if data:
                # What a module earlier in the stack leaves for this one.
                f.write("session required %s %s\n" % (os.path.join(BUILD, "setdata.so"), " ".join(data)))
            for _ in range(repeat):
                f.write("session required %s %s\n" % (module, options))
            if between:
                f.write("session required %s %s\n" % (os.path.join(BUILD, "setdata.so"), " ".join(between)))
            if second is not None:
                # The module on another line, with arguments of its own.
                f.write("session required %s %s\n" % (BUS.module, second))
        log = os.path.join(self.dir, "calls")
        report = os.path.join(self.dir, "report")
        sessions = log + ".sessions"
        faults = os.path.join(self.dir, "faults")
        for path in (log, report, sessions, faults):
            open(path, "w").close()

        # mode "real": slinit-logind itself is on the bus (RealDaemon), no mock.
        # varlink: how the mock answers over io.systemd.Login; None, no socket.
        if os.path.lexists(BUS.varlink):
            os.unlink(BUS.varlink)
        # mode "none": no daemon at all.
        # then: (seconds, varlink mode), the daemon that starts that long
        # after the first one has left (varlink="dies" or "stops").
        mock = restarter = None
        mocks = []

        # own_clock: the daemon of `then` starts that many seconds after the
        # module began to wait for one, by a clock of the login's own that
        # stands still while it does (getpw_shim.c).
        clock = os.path.join(self.dir, "clock")
        for suffix in (".gone", ".now", ".up"):
            if os.path.exists(clock + suffix):
                os.unlink(clock + suffix)

        def start_mock(vlmode, at=0, **more):
            p = subprocess.Popen(
                [sys.executable, os.path.join(HERE, "mock_login1.py"), BUS.address, log, self.runtime,
                 mode] + ([BUS.varlink, vlmode] if vlmode else []), stdout=subprocess.PIPE,
                env=dict(os.environ, MOCK_AT=str(at), **dict(mock_env, **more)))
            mocks.append(p)
            self.addCleanup(p.stdout.close)
            self.addCleanup(p.wait)
            self.addCleanup(p.terminate)
            return p

        def restart():
            mock.wait()
            if own_clock is None:
                start_mock(then[1], time.monotonic() + then[0])
            else:
                start_mock(then[1], MOCK_CLOCK=clock)

        if stale_varlink:
            with socket.socket(socket.AF_UNIX) as s:
                s.bind(BUS.varlink)
                s.listen(1)
        if mode not in ("real", "none"):
            mock = start_mock(varlink)
            self.assertEqual(mock.stdout.readline().strip(), b"ready", "the mock daemon did not start")
            if then is not None:
                restarter = threading.Thread(target=restart)
                restarter.start()

        # A clean environment: the module reads XDG_* from the process's
        # own, and whoever runs the tests is usually inside a session.
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "TERM": "xterm", **Memory.environ()}
        if fake_home:
            env["FAKE_HOME"] = self.home
        syslog = os.path.join(self.dir, "syslog")
        open(syslog, "w").close()
        sockets = os.path.join(self.dir, "sockets")
        open(sockets, "w").close()
        opens = os.path.join(self.dir, "opens")
        open(opens, "w").close()
        timeouts = os.path.join(self.dir, "timeouts")
        open(timeouts, "w").close()
        if capture_log:
            env["SLPAM_SYSLOG"] = syslog
            env["SLPAM_SOCKETS"] = sockets
            env["SLPAM_OPENS"] = opens
            env["SLPAM_CALLS"] = timeouts
        if own_clock is not None:
            env.update(SLPAM_CLOCK=clock, SLPAM_CLOCK_STOP=str(round(own_clock * 1000)))
        if fake_home or capture_log or own_clock is not None:
            env["LD_PRELOAD"] = ":".join(Memory.PRELOAD + [os.path.join(BUILD, "getpw_shim.so")])
        if fault_at is not None:
            env.update(FAULT_AT=str(fault_at), FAULT_LOG=faults)
            if fault_call is not None:
                env["FAULT_CALL"] = fault_call
            if fault_on:
                env["FAULT_ON"] = "1"
        env.update(environ or {})

        cmd = Memory.command() + [user, os.path.join(self.dir, "pam.d"), report]
        if tty is not None:
            cmd += ["--tty", tty]
        for kv in pamenv:
            cmd += ["--env", kv]
        cmd += ["--service", service] + list(args)

        terminal = b""
        if stop_bus:
            # A wedged dbus-daemon: it keeps its socket, so connections are
            # accepted, and answers nothing.
            os.kill(BUS.daemon.pid, signal.SIGSTOP)
            self.addCleanup(os.kill, BUS.daemon.pid, signal.SIGCONT)
        started = time.monotonic()
        if on_pty:
            master, slave = pty.openpty()
            proc = subprocess.Popen(cmd, env=env, stdin=slave, stdout=slave,
                                    stderr=Memory.stderr(subprocess.DEVNULL))
            os.close(slave)
            proc.wait(timeout=120)
            while select.select([master], [], [], 0.2)[0]:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                terminal += chunk
            os.close(master)
        else:
            # stderr is libdbus's, when it is about to abort: worth seeing.
            proc = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=Memory.stderr(subprocess.PIPE), timeout=120, restore_signals=not ignore_sigpipe)
            if proc.returncode != 0 and proc.stderr is not None:
                sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        seconds = time.monotonic() - started
        if stop_bus:
            os.kill(BUS.daemon.pid, signal.SIGCONT)

        if restarter is not None:
            if mock.poll() is None:
                mock.terminate()
            restarter.join()
        for p in mocks:
            p.terminate()
            p.wait()
            p.stdout.close()
        with open(log) as f:
            calls = [json.loads(line) for line in f]
        with open(report, "rb") as f:
            text = f.read().decode("utf-8", "surrogateescape")
        login = Login(proc.returncode, text, calls, terminal, seconds)
        with open(syslog, errors="surrogateescape") as f:
            login.log = f.read()
        with open(sockets, errors="surrogateescape") as f:
            login.connects = [line.split(" ", 1)[1] for line in f.read().splitlines()]
        with open(opens, errors="surrogateescape") as f:
            login.opens = f.read().splitlines()
        with open(timeouts) as f:
            login.timeouts = [(name, int(ms)) for name, ms in map(str.split, f)]
        with open(faults) as f:
            login.faults = f.read().split()
        with open(sessions) as f:
            for line in f.read().splitlines():
                name = json.loads(line[1:])
                if line[0] == "+":
                    login.left.append(name)
                elif name in login.left:
                    login.left.remove(name)
        return login

    def released(self, r):
        """The daemon has no session left of a login, whether it failed or was closed."""
        if r.opened != PAM_SUCCESS:
            self.assertEqual(r.left, [], "a failed login left its session registered\n" + r.log)
            self.assertNotIn("XDG_SESSION_ID", r.env)
        else:
            self.assertEqual(r.left, [], "a session was closed and is still registered\n" + r.log)

    def bad_ids(self, release, **how):
        """Logins whose daemon names the session with each of BAD_IDS."""
        for bad, released in BAD_IDS:
            with self.subTest(bad):
                r = self.login(mock_env={"MOCK_ID": bad}, capture_log=True, **how)
                self.assertEqual(r.status, 0)
                self.assertNotEqual(r.opened, PAM_SUCCESS)
                self.assertNotIn("XDG_SESSION_ID", r.env)
                self.assertEqual([c["id"] for c in r.calls if "ReleaseSession" in c["call"]],
                                 [bad] if released else [])
                self.assertEqual(len(r.called(release)), int(released))
                # What the daemon said, on one line of the log and no longer than a line.
                self.assertIn("'%s" % bad.replace("\n", "\\x0a")[:60], r.log)
                self.assertNotIn("c7\nx", r.log)
                self.assertNotIn("c" * 200, r.log)
                self.assertEqual(len(set(r.fds)), 1, "fds leaked: %s" % r.fds)


BAD_IDS = (("../c7", True), ("c7 x", True), ("c7=1", True), ("c7\nx", True), ("c" * 65, True),
           ("c" * 300, False), ("", False), ("self", False), ("auto", False))


@unittest.skipUnless(Memory.KIND, "make e2e-san and make e2e-valgrind only")
class MemoryCheck(Case):
    """The controls for those two: a run that finds nothing says something
    only if it would have found these, made by setdata.so."""

    FINDS = {"asan": {"freed": "heap-use-after-free", "leak": "detected memory leaks",
                      "undefined": "signed integer overflow"},
             "valgrind": {"freed": "Invalid read", "leak": "definitely lost", "fd": "file descriptor"}}

    def test_each_kind_of_fault_is_found(self):
        for kind, text in self.FINDS[Memory.KIND].items():
            with self.subTest(kind):
                self.login(data=["flaw=" + kind])
                found = Memory.take_reports()
                self.assertIn(text, found)
                self.assertIn("setdata", found)


class Registration(Case):
    def test_console_login(self):
        r = self.login(mode="seat")
        self.assertEqual((r.status, r.opened, r.closed), (0, PAM_SUCCESS, PAM_SUCCESS))
        create, = r.called("CreateSessionWithPIDFD")
        self.assertEqual((create["uid"], create["type"], create["class"], create["tty"]),
                         (os.getuid(), "tty", CONSOLE_CLASS, "tty3"))
        self.assertEqual(create["flags"], 0)
        self.assertFalse(create["remote"])
        self.assertEqual(r.called("CreateSession"), [], "the pid fallback was used for no reason")
        self.assertEqual(r.env["XDG_SESSION_ID"], "c7")
        self.assertEqual((r.env["XDG_SEAT"], r.env["XDG_VTNR"]), ("seat0", "3"))
        self.assertEqual((r.env["XDG_SESSION_TYPE"], r.env["XDG_SESSION_CLASS"]), ("tty", CONSOLE_CLASS))
        self.assertEqual(r.env["XDG_RUNTIME_DIR"], self.runtime)
        self.assertEqual([c["id"] for c in r.called("ReleaseSession")], ["c7"])

    def test_no_seat_from_the_daemon_leaves_no_seat_or_vt(self):
        # A display manager's XDG_SEAT and XDG_VTNR are its request; a
        # daemon that gives no seat and no VT gets neither back. XDG_VTNR
        # used to stay, a session on a VT with no seat.
        r = self.login(mode="ok", tty="tty3", pamenv=["XDG_SEAT=seat0", "XDG_VTNR=9"])
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertNotIn("XDG_SEAT", r.env)
        self.assertNotIn("XDG_VTNR", r.env)

    def test_a_vt_number_that_is_not_one_is_logged(self):
        for value, logged in (("tty3", True), ("-1", True), ("4294967296", True), ("3\nx", True),
                              ("0", False), ("", False), ("3", False)):
            r = self.login(pamenv=["XDG_SEAT=seat0", "XDG_VTNR=" + value], capture_log=True)
            self.assertEqual(r.opened, PAM_SUCCESS)
            create, = r.called("CreateSessionWithPIDFD")
            self.assertEqual(create["vtnr"], 3 if value == "3" else 0)
            self.assertEqual("XDG_VTNR is not a VT number" in r.log, logged, (value, r.log))

    def test_a_second_open_on_one_handle_registers_nothing_more(self):
        # Otherwise the first session's id is overwritten, and it is never
        # released.
        r = self.login(args=["--opens", "2"])
        self.assertEqual((r.status, r.opened, r.closed), (0, PAM_SUCCESS, PAM_SUCCESS))
        self.assertEqual(len(r.called("CreateSessionWithPIDFD")), 1)
        self.assertEqual([c["id"] for c in r.called("ReleaseSession")], ["c7"])

    def test_the_leader_is_named_by_a_pidfd_of_the_login_process(self):
        # The pid the daemon reads off the pidfd must be the process that
        # opened the session, and the report file is that process's own.
        r = self.login()
        leader = r.called("CreateSessionWithPIDFD")[0]["leader"]
        self.assertGreater(leader, 1)
        self.assertNotEqual(leader, os.getpid())

    def test_a_kernel_without_pidfds_names_it_by_pid(self):
        r = self.login(capture_log=True, environ={"SLPAM_NO_PIDFD": "1"})
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        self.assertEqual([c["call"] for c in r.calls], ["CreateSession", "ReleaseSession"])

    def test_nothing_the_module_keeps_reaches_the_users_programs(self):
        # The session's FIFO and the lock: a shell that had either would
        # keep the session, or the machine awake, after the logout.
        r = self.login(mode="fifo", options="inhibit=sleep")
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(r.fds[1], r.fds[0] + 2)
        self.assertEqual(r.passed_on, 0)

    def test_falls_back_to_create_session_on_an_older_daemon(self):
        r = self.login(mode="old")
        self.assertEqual((r.status, r.opened), (0, PAM_SUCCESS))
        self.assertEqual([c["call"] for c in r.calls],
                         ["CreateSessionWithPIDFD", "CreateSession", "ReleaseSession"])
        self.assertEqual(r.env["XDG_SESSION_ID"], "c7")

    def test_session_busy_is_success_with_nothing_opened(self):
        r = self.login(mode="busy")
        self.assertEqual((r.status, r.opened, r.closed), (0, PAM_SUCCESS, PAM_SUCCESS))
        self.assertNotIn("XDG_SESSION_ID", r.env)
        self.assertNotIn("XDG_RUNTIME_DIR", r.env)
        self.assertEqual(r.called("ReleaseSession"), [], "released a session it never opened")

    def test_a_refusal_from_the_daemon_fails_the_login(self):
        # The control for every test above: if this one passes too, the
        # harness has stopped being able to tell a login that worked from
        # one that did not.
        r = self.login(mode="denied")
        self.assertEqual(r.status, 0)
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertNotIn("XDG_SESSION_ID", r.env)
        # Asked once: the call without a pidfd is for a daemon that has no other.
        self.assertEqual([c["call"] for c in r.calls], ["CreateSessionWithPIDFD"])

    def test_a_refusal_is_not_forgotten_over_a_device_list(self):
        # One from the process's environment is put into PAM's, after.
        r = self.login(mode="denied", environ={"XDG_SESSION_EXTRA_DEVICE_ACCESS": "video"})
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertNotIn("XDG_SESSION_EXTRA_DEVICE_ACCESS", r.env)
        self.assertEqual(self.login(environ={"XDG_SESSION_EXTRA_DEVICE_ACCESS": "video"})
                         .env["XDG_SESSION_EXTRA_DEVICE_ACCESS"], "video")

    def test_every_call_to_the_bus_has_an_end(self):
        # What libdbus waits by is what the module gives it, and -1 is its
        # own 25 seconds, INT_MAX for ever.
        r = self.login(options="inhibit=sleep", capture_log=True)
        self.assertEqual([(name, ms) for name, ms in r.timeouts if name != "Hello"],
                         [("CreateSessionWithPIDFD", 25000), ("Inhibit", 25000), ("ReleaseSession", 25000)])
        hello = [ms for name, ms in r.timeouts if name == "Hello"]
        self.assertEqual(len(hello), 2)
        for ms in hello:
            self.assertTrue(0 < ms <= 10000, hello)

    def test_class_none_registers_nothing(self):
        r = self.login(options="class=none")
        self.assertEqual((r.status, r.opened, r.closed), (0, PAM_SUCCESS, PAM_SUCCESS))
        self.assertEqual(r.calls, [])
        self.assertNotIn("XDG_SESSION_ID", r.env)

    def test_the_pam_environment_wins_over_the_module_arguments(self):
        r = self.login(options="class=user type=tty desktop=none",
                       pamenv=["XDG_SESSION_CLASS=greeter", "XDG_SESSION_TYPE=wayland",
                               "XDG_SESSION_DESKTOP=gnome"])
        create, = r.called("CreateSessionWithPIDFD")
        self.assertEqual((create["class"], create["type"], create["desktop"]),
                         ("greeter", "wayland", "gnome"))

    def test_an_incomplete_session_is_user_incomplete(self):
        r = self.login(pamenv=["XDG_SESSION_CLASS=user", "XDG_SESSION_INCOMPLETE=yes"])
        create, = r.called("CreateSessionWithPIDFD")
        self.assertEqual(create["class"], "user-incomplete")
        self.assertEqual(r.env["XDG_SESSION_CLASS"], "user-incomplete")

    def test_only_a_user_session_can_be_incomplete(self):
        r = self.login(pamenv=["XDG_SESSION_INCOMPLETE=1", "XDG_SESSION_CLASS=greeter"])
        create, = r.called("CreateSessionWithPIDFD")
        self.assertEqual(create["class"], "greeter")

    def test_a_daemon_without_user_incomplete_gets_user(self):
        # elogind 252 refuses the class; the session is opened as user,
        # and exported as user, as before XDG_SESSION_INCOMPLETE was read.
        r = self.login(mode="noincomplete", pamenv=["XDG_SESSION_CLASS=user", "XDG_SESSION_INCOMPLETE=yes"])
        self.assertEqual(r.opened, PAM_SUCCESS)
        classes = [c["class"] for c in r.called("CreateSessionWithPIDFD")]
        self.assertEqual(classes, ["user-incomplete", "user"])
        self.assertEqual(r.env["XDG_SESSION_CLASS"], "user")
        self.assertIn("XDG_SESSION_ID", r.env)

    def test_a_daemon_without_the_light_classes_gets_the_older_one(self):
        # elogind 252 knows user and background, not user-light,
        # background-light or user-early: the session is opened as the
        # class each falls back to.
        rec = os.path.join(USERDB, "etc", "userdb")
        os.makedirs(rec, exist_ok=True)
        path = os.path.join(rec, USER + ".user")
        self.addCleanup(lambda: os.path.exists(path) and os.unlink(path))
        with open(path, "w") as f:
            json.dump({"userName": USER, "disposition": "system"}, f)
        r = self.login(mode="oldclasses", tty="tty3")
        self.assertEqual(r.opened, PAM_SUCCESS)
        classes = [c["class"] for c in r.called("CreateSessionWithPIDFD")]
        first = "user-early" if os.getuid() == 0 else "user-light"
        self.assertEqual(classes, [first, "user"])
        self.assertEqual(r.env["XDG_SESSION_CLASS"], "user")
        # A background session of a system user: background-light, then background.
        r = self.login(mode="oldclasses", tty=None)
        classes = [c["class"] for c in r.called("CreateSessionWithPIDFD")]
        self.assertEqual(classes, ["background-light", "background"])

    def test_the_stack_of_a_service_manager_is_a_manager_session(self):
        # As "background" the session of a user's service manager would ask
        # the daemon to start that user's service manager.
        want = "manager-early" if os.getuid() == 0 else "manager"
        r = self.login(service="systemd-user", tty=None)
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        create, = r.called("CreateSessionWithPIDFD")
        self.assertEqual((create["service"], create["type"], create["class"], create["tty"]),
                         ("systemd-user", "unspecified", want, ""))
        self.assertEqual(r.env["XDG_SESSION_CLASS"], want)
        r = self.login(service="systemd-user", tty=None, varlink="ok")
        self.assertEqual(r.called("varlink.CreateSession")[0]["parameters"]["Class"], want.replace("-", "_"))
        # elogind has no such class: background, as before.
        r = self.login(service="systemd-user", tty=None, mode="oldclasses")
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertEqual([c["class"] for c in r.called("CreateSessionWithPIDFD")], [want, "background"])

    def test_the_class_retry_keeps_the_limits(self):
        # The class refusal is not the limits': both retries, in that
        # order, and the limits go only when the daemon refuses them.
        r = self.login(mode="noprops", pamenv=["XDG_SESSION_CLASS=user", "XDG_SESSION_INCOMPLETE=yes"],
                       data=["systemd.tasks_max=50"])
        self.assertEqual(r.opened, PAM_SUCCESS)
        calls = [(c["class"], len(c["properties"])) for c in r.called("CreateSessionWithPIDFD")]
        self.assertEqual(calls, [("user-incomplete", 1), ("user", 1), ("user", 0)])

    def test_a_daemon_that_lacks_everything_newer_still_gets_the_session(self):
        # No pidfd, no user-incomplete, no limits: each costs a call, and
        # the last one is the plainest there is.
        r = self.login(mode="oldnoprops", pamenv=["XDG_SESSION_CLASS=user", "XDG_SESSION_INCOMPLETE=yes"],
                       data=["systemd.tasks_max=50"])
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertEqual([(c["call"], c.get("class"), len(c.get("properties", ()))) for c in r.calls],
                         [("CreateSessionWithPIDFD", "user-incomplete", 1), ("CreateSession", "user-incomplete", 1),
                          ("CreateSession", "user", 1), ("CreateSession", "user", 0), ("ReleaseSession", None, 0)])

    def test_the_class_is_given_up_for_its_own_refusal_only(self):
        # An error that is not about the class, or not one a daemon refuses
        # an argument with, leaves the class and fails the login.
        invalid = "org.freedesktop.DBus.Error.InvalidArgs"
        for error, message in ((invalid, "Invalid seat"),
                               ("org.freedesktop.DBus.Error.AccessDenied", "Not for user-incomplete")):
            r = self.login(mode="error", mock_env={"MOCK_ERROR": error, "MOCK_MESSAGE": message},
                           pamenv=["XDG_SESSION_CLASS=user", "XDG_SESSION_INCOMPLETE=yes"])
            self.assertNotEqual(r.opened, PAM_SUCCESS)
            self.assertEqual([c["class"] for c in r.calls], ["user-incomplete"], message)

    def test_an_unreadable_incomplete_flag_is_no(self):
        r = self.login(pamenv=["XDG_SESSION_CLASS=user", "XDG_SESSION_INCOMPLETE=maybe"])
        create, = r.called("CreateSessionWithPIDFD")
        self.assertEqual(create["class"], "user")

    def test_ssh_is_remote_and_has_no_tty(self):
        r = self.login(tty="ssh", args=["--rhost", "10.0.0.5", "--ruser", "ana"])
        create, = r.called("CreateSessionWithPIDFD")
        self.assertEqual((create["type"], create["tty"], create["rhost"], create["ruser"]),
                         ("tty", "", "10.0.0.5", "ana"))
        self.assertTrue(create["remote"])

    def test_a_release_that_is_refused_is_said_so_and_leaves_nothing(self):
        # The lock goes all the same, and a second close has nothing to do.
        r = self.login(mode="norelease", options="inhibit=sleep")
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertNotEqual(r.closed, PAM_SUCCESS)
        self.assertEqual(len(r.called("ReleaseSession")), 1)
        self.assertEqual(r.fds[2], r.fds[0])

    def test_no_file_descriptor_is_left_open(self):
        r = self.login(options="inhibit=sleep")
        before, opened, closed = r.fds
        self.assertEqual(opened, before + 1, "only the inhibitor lock should stay open during the session")
        self.assertEqual(closed, before)

    def test_a_session_id_that_is_not_one_fails_the_login(self):
        # The session was made, and nobody else knows of it, so it is
        # released by the id it came with, unless that is empty, self or
        # auto, which a logind reads as the caller's session or its user's,
        # or is too long to send back.
        self.bad_ids("ReleaseSession", mode="badid")

    def test_an_existing_session_with_a_bad_id_is_not_released(self):
        r = self.login(mode="badidexisting", mock_env={"MOCK_ID": "c-7"}, capture_log=True)
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(r.called("ReleaseSession"), [])
        self.assertIn("c-7", r.log)

    def test_an_old_logind_keeps_its_session_fifo_until_logout(self):
        # A logind before v258 (elogind) ends the session when the FIFO it
        # handed out is closed: the module holds it for the session, and
        # closes it after ReleaseSession, not before.
        r = self.login(mode="fifo")
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        before, opened, closed = r.fds
        self.assertEqual(opened, before + 1, "the session FIFO was not kept")
        self.assertEqual(closed, before, "the session FIFO outlived the logout")
        release, = r.called("ReleaseSession")
        self.assertTrue(release["fifo_open"], "the FIFO was closed before the release")

    def test_an_existing_sessions_fifo_is_closed_at_logout_too(self):
        # Nothing to release (not this handle's session), but the FIFO the
        # old logind handed this handle is still this handle's to close.
        r = self.login(mode="fifoexisting")
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        self.assertEqual(r.called("ReleaseSession"), [])
        before, opened, closed = r.fds
        self.assertEqual((opened, closed), (before + 1, before))

    def test_a_second_close_does_not_close_the_fifo_again(self):
        # Two lines of the module, and a module between them that opens
        # enough files for one to get the number the FIFO had.
        r = self.login(mode="fifo", between=["onclose=/dev/null"] * 16, second="")
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        before, opened, closed = r.fds
        self.assertEqual((opened, closed), (before + 1, before + 16), "somebody else's file was closed")

    def test_a_second_open_does_not_lose_the_first_fifo(self):
        r = self.login(mode="fifoexisting", args=["--opens", "2"])
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        before, opened, closed = r.fds
        self.assertEqual((opened, closed), (before + 1, before))

    def test_a_placeholder_fd_is_not_kept(self):
        r = self.login()
        before, opened, closed = r.fds
        self.assertEqual((opened, closed), (before, before))

    def test_sigpipe_is_left_as_it_was(self):
        # An ignored signal survives exec, so a SIGPIPE ignored in here
        # would be ignored by every program of the session. libdbus has a
        # switch that does just that, off only where MSG_NOSIGNAL exists.
        r = self.login(options="inhibit=sleep")
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        self.assertEqual(r.sigpipe, ["default", "default"])
        # And an application that ignores it still does.
        old = signal.getsignal(signal.SIGPIPE)
        self.addCleanup(signal.signal, signal.SIGPIPE, old)
        signal.signal(signal.SIGPIPE, signal.SIG_IGN)
        r = self.login(ignore_sigpipe=True)
        self.assertEqual(r.sigpipe, ["ignored", "ignored"])

    def test_the_process_that_becomes_the_shell_keeps_its_fds(self):
        # It ends the handle with PAM_DATA_SILENT: in-memory state goes,
        # the rest belongs to the process that stays. pamapp's child has
        # closed the module's fds by then and reused their numbers.
        r = self.login(options="inhibit=sleep", args=["--endchild", "1"])
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        self.assertEqual(r.endchild, 0, "pam_end(PAM_DATA_SILENT) closed fds that were not the module's")
        r = self.login(on_pty=True, args=["--endchild", "1"])
        self.assertEqual(r.endchild, 0, "the terminal's fd was closed twice")

    def test_three_hundred_logins_do_not_grow_the_heap(self):
        # -z nodelete is what this guards. Without it every pam_end()
        # unloaded libdbus and orphaned its process-wide state: about
        # 4.8 kB a login. malloc's per-thread cache is off: mallinfo2()
        # counts what was freed into it as in use, and how full it is after
        # 100 logins depends on how the bus's messages happened to arrive.
        r = self.login(args=["--cycles", "300"], environ={"GLIBC_TUNABLES": "glibc.malloc.tcache_count=0"})
        self.assertEqual(r.status, 0)
        if Memory.KIND:
            # The logins ran, and what they leaked is in the report.
            self.skipTest("mallinfo2 does not see the heap of %s" % Memory.KIND)
        if not r.heap:
            self.skipTest("no mallinfo2 on this libc")
        self.assertEqual(sorted(r.heap), [0, 100, 200, 300])
        # The least a login can leave is malloc's smallest chunk, 32 bytes.
        self.assertLess(r.heap[300] - r.heap[100], 200 * 32,
                        "heap grew from %d to %d bytes over 200 logins" % (r.heap[100], r.heap[300]))


class RuntimeDirectory(Case):
    def test_not_exported_for_another_users_session(self):
        r = self.login(mode="otheruid")
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(r.env["XDG_SESSION_ID"], "c7")
        self.assertNotIn("XDG_RUNTIME_DIR", r.env)

    def test_not_exported_when_it_is_not_there(self):
        r = self.login(mode="noruntime")
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertNotIn("XDG_RUNTIME_DIR", r.env)

    def test_only_a_directory_of_the_users_is_exported(self):
        # What the daemon names is looked at before root's word is put on
        # it: an absolute path, not a link, a directory, the user's own.
        link, plain = os.path.join(self.dir, "link"), os.path.join(self.dir, "file")
        os.symlink(self.runtime, link)
        open(plain, "w").close()
        paths = [os.path.relpath(self.runtime), link, plain]
        if os.geteuid() == 0:
            other = os.path.join(self.dir, "other")
            os.mkdir(other)
            os.chown(other, 65534, 65534)
            paths.append(other)
        for path in paths:
            r = self.login(mock_env={"MOCK_RUNTIME": path})
            self.assertEqual((r.opened, r.env["XDG_SESSION_ID"]), (PAM_SUCCESS, "c7"), path)
            self.assertNotIn("XDG_RUNTIME_DIR", r.env, path)
        self.assertEqual(self.login().env["XDG_RUNTIME_DIR"], self.runtime)

    def test_a_link_to_the_bus_socket_is_not_the_socket(self):
        # Nor any other file.
        s = socket.socket(socket.AF_UNIX)
        self.addCleanup(s.close)
        real = os.path.join(tempfile.mkdtemp(prefix="slpam-s", dir="/tmp"), "bus")
        self.addCleanup(shutil.rmtree, os.path.dirname(real))
        s.bind(real)
        bus = os.path.join(self.runtime, "bus")
        os.symlink(real, bus)
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", self.login().env)
        os.unlink(bus)
        open(bus, "w").close()
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", self.login().env)

    def test_user_bus_address_only_for_a_real_socket(self):
        r = self.login()
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", r.env)

        # A symlink the user planted: root must not report what it points at.
        os.symlink("/etc/passwd", os.path.join(self.runtime, "bus"))
        r = self.login()
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", r.env)
        os.unlink(os.path.join(self.runtime, "bus"))

        s = socket.socket(socket.AF_UNIX)
        here = os.getcwd()
        os.chdir(self.runtime)   # the path may be longer than sun_path
        try:
            s.bind("bus")
        finally:
            os.chdir(here)
        self.addCleanup(s.close)
        r = self.login()
        self.assertEqual(r.env["DBUS_SESSION_BUS_ADDRESS"], "unix:path=%s/bus" % self.runtime)


class UserRecord(Case):
    """systemd user records: /etc/userdb/<user>.user, under USERDB."""

    def record(self, fields, mode=0o644, name=None):
        d = os.path.join(USERDB, "etc", "userdb")
        os.makedirs(d, exist_ok=True)
        path = os.path.join(d, (name or USER) + ".user")
        if not os.path.exists(path):
            self.addCleanup(os.unlink, path)
        with open(path, "w") as f:
            json.dump(dict({"userName": USER}, **fields), f)
        os.chmod(path, mode)
        return path

    def test_no_record_changes_nothing(self):
        base = self.login()
        self.assertNotIn("EMAIL", base.env)
        self.assertIsNotNone(base.umask, "pamapp reported no umask")

    @real_nofile
    def test_the_record_is_applied(self):
        base = self.login()
        nofile = base.rlimits["NOFILE"]
        want = (min(256, nofile[1]), min(512, nofile[1]))
        self.record({"uid": os.getuid(), "umask": 0o027, "niceLevel": 3,
                     "environment": ["EDITOR=vi", "PAGER=less -R"], "emailAddress": "a@example.org",
                     "preferredLanguage": "C.UTF-8", "additionalLanguages": ["C"],
                     "resourceLimits": {"RLIMIT_NOFILE": {"cur": want[0], "max": want[1]}}})
        r = self.login()
        self.assertEqual((r.status, r.opened, r.closed), (0, PAM_SUCCESS, PAM_SUCCESS))
        self.assertEqual((r.env.get("EDITOR"), r.env.get("PAGER"), r.env.get("EMAIL")),
                         ("vi", "less -R", "a@example.org"))
        self.assertEqual((r.env.get("LANG"), r.env.get("LANGUAGE")), ("C.UTF-8", "C.UTF-8:C"))
        self.assertEqual(r.umask, 0o027)
        self.assertEqual(r.nice, base.nice + 3)
        self.assertEqual(r.rlimits["NOFILE"], want)
        # The session itself is registered as before.
        self.assertEqual(r.env["XDG_SESSION_ID"], "c7")

    def test_the_record_applies_to_a_login_without_a_session(self):
        # With `optional` such a login goes on: its umask, limits and
        # environment must not depend on the login daemon being there.
        base = self.login(mode="denied")
        self.record({"umask": 0o027, "niceLevel": 3, "environment": ["PROJECT=blue"],
                     "resourceLimits": {"RLIMIT_CORE": {"cur": 0, "max": 0}}})
        r = self.login(mode="denied")
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertEqual((r.umask, r.nice, r.rlimits["CORE"]), (0o027, base.nice + 3, (0, 0)))
        self.assertEqual(r.env.get("PROJECT"), "blue")
        self.assertNotIn("XDG_SESSION_ID", r.env)
        # The nice level adds up, and two lines of the module do not.
        for mode in ("denied", "busy", "ok"):
            r = self.login(mode=mode, repeat=2)
            self.assertEqual(r.nice, base.nice + 3, "two lines, with the daemon's answer %s" % mode)

    def test_a_second_line_gives_nothing_back(self):
        # pam_umask and pam_limits between two lines of the module: the
        # second must not apply the record's umask and limits over them.
        hard = self.login().rlimits["NOFILE"][1]
        self.record({"umask": 0o022, "resourceLimits": {"RLIMIT_NOFILE": {"cur": 200, "max": hard}}})
        between = ["umask=077", "nofile=100"]
        self.assertEqual(self.login(between=between).umask, 0o077)
        r = self.login(between=between, second="")
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertEqual((r.umask, r.rlimits["NOFILE"]), (0o077, (100, hard)))

    def test_a_second_line_gives_nothing_back_without_a_session(self):
        # The same when the first line opened none (su and sudo from inside
        # a session, or a daemon that refused) and the second tries again.
        hard = self.login().rlimits["NOFILE"][1]
        self.record({"umask": 0o022, "resourceLimits": {"RLIMIT_NOFILE": {"cur": 200, "max": hard}}})
        for mode in ("busy", "denied"):
            r = self.login(mode=mode, between=["umask=077", "nofile=100"], second="")
            self.assertEqual(len(r.called("CreateSessionWithPIDFD")), 2)
            self.assertEqual((r.umask, r.rlimits["NOFILE"]), (0o077, (100, hard)),
                             "the second line, with the daemon's answer %s" % mode)

    def test_a_second_line_with_the_same_arguments_is_not_a_new_open(self):
        # Told apart from the first line running again by what libpam
        # passes, not by what the arguments say.
        hard = self.login().rlimits["NOFILE"][1]
        self.record({"umask": 0o022, "resourceLimits": {"RLIMIT_NOFILE": {"cur": 200, "max": hard}}})
        for mode in ("ok", "busy", "denied"):
            r = self.login(mode=mode, options="debug", between=["umask=077", "nofile=100"], second="debug")
            self.assertEqual((r.umask, r.rlimits["NOFILE"]), (0o077, (100, hard)),
                             "the second line, with the daemon's answer %s" % mode)

    def again(self, mode, options, args, stack, record, fail=False):
        """The umask, soft NOFILE and nice steps of a login opened twice.

        stack is what pam_umask and pam_limits, ahead of the module, set at
        each open; record is the user record's. fail: a module after this
        one fails the open, with the session there.
        """
        if not hasattr(self, "base"):
            self.base = self.login()  # before there is a record
        hard = self.base.rlimits["NOFILE"][1]
        self.record({"umask": record[0], "niceLevel": 3,
                     "resourceLimits": {"RLIMIT_NOFILE": {"cur": record[1], "max": hard}}})
        r = self.login(mode=mode, options=options, args=args,
                       data=["umask=%03o" % stack[0], "nofile=%d" % stack[1]],
                       between=["fail"] if fail else ())
        return r, (r.umask, r.rlimits["NOFILE"][0], r.nice - self.base.nice)

    def test_the_record_applies_again_after_a_close(self):
        for options in ("", "debug"):
            for stack, record in (((0o022, 500), (0o077, 100)), ((0o077, 100), (0o022, 200))):
                r, got = self.again("ok", options, ["--reopen", "1"], stack, record)
                self.assertEqual((r.opened, len(r.called("CreateSessionWithPIDFD"))), (PAM_SUCCESS, 2))
                self.assertEqual(got, record + (3,), "the second open, options %r" % options)

    def test_the_record_applies_again_after_a_failed_open(self):
        for mode, fail, creates in (("denied", False, 2), ("ok", True, 1)):
            for options in ("", "debug"):
                r, got = self.again(mode, options, ["--retry", "1"], (0o022, 500), (0o077, 100), fail)
                self.assertNotEqual(r.opened, PAM_SUCCESS)
                self.assertEqual(len(r.called("CreateSessionWithPIDFD")), creates)
                self.assertEqual(got, (0o077, 100, 3), "the second open, mode %s options %r" % (mode, options))
            # A record that allows more than the stack: a line with
            # arguments is known to run again and applies it in full. One
            # without could be a second such line, and only takes away.
            r, got = self.again(mode, "debug", ["--retry", "1"], (0o077, 100), (0o022, 200), fail)
            self.assertEqual(got, (0o022, 200, 3))
            r, got = self.again(mode, "", ["--retry", "1"], (0o077, 100), (0o022, 200), fail)
            self.assertEqual(got, (0o077, 100, 3))

    def test_the_record_applies_again_when_the_stack_was_read_again(self):
        # Setting PAM_SERVICE has libpam parse the stack anew, and the one
        # line looks like a later one: never looser than the record then.
        for mode, fail, creates in (("denied", False, 2), ("ok", True, 1)):
            for options in ("", "debug"):
                what = "mode %s options %r" % (mode, options)
                r, got = self.again(mode, options, ["--retry", "1", "--reparse", "1"],
                                    (0o022, 500), (0o077, 100), fail)
                self.assertEqual(len(r.called("CreateSessionWithPIDFD")), creates)
                self.assertEqual(got, (0o077, 100, 3), what)

    def test_a_record_that_only_the_second_line_finds(self):
        # PAM data left between the two lines, with pam_umask and pam_limits
        # after it. With the session open the second line is known not to be
        # the first, though no line applied the record: it only tightens,
        # and leaves the nice level. A login without a session applies it.
        base = self.login()
        hard = base.rlimits["NOFILE"][1]
        for mode, stack, record, want in (
                ("ok", (0o077, 100), (0o022, 200), (0o077, 100, 0)),
                ("ok", (0o022, 200), (0o077, 100), (0o077, 100, 0)),
                ("denied", (0o077, 100), (0o022, 200), (0o022, 200, 3))):
            fields = {"userName": USER, "umask": record[0], "niceLevel": 3,
                      "resourceLimits": {"RLIMIT_NOFILE": {"cur": record[1], "max": hard}}}
            data = "systemd-user-record-%s=%s" % (USER, json.dumps(fields, separators=(",", ":")))
            for options in ("", "debug"):
                r = self.login(mode=mode, options=options, second=options,
                               between=[data, "umask=%03o" % stack[0], "nofile=%d" % stack[1]])
                what = "mode %s, options %r, record %r" % (mode, options, record)
                self.assertEqual(r.umask, want[0], what)
                self.assertEqual(r.rlimits["NOFILE"][0], want[1], what)
                self.assertEqual(r.nice - base.nice, want[2], what)

    def test_a_second_line_tightens_to_the_record(self):
        # What a module between the two lines loosened, with arguments on
        # the lines or without.
        hard = self.login().rlimits["NOFILE"][1]
        self.record({"umask": 0o077, "resourceLimits": {"RLIMIT_NOFILE": {"cur": 100, "max": hard}}})
        for options in ("", "debug"):
            r = self.login(options=options, between=["umask=022", "nofile=200"], second=options)
            self.assertEqual((r.umask, r.rlimits["NOFILE"]), (0o077, (100, hard)), "options %r" % options)

    def test_the_record_decides_the_second_lines_capabilities_too(self):
        if os.geteuid() != 0:
            self.skipTest("changing capability sets needs root")
        have = [b for b in range(64) if self.login().caps["CapBnd"] >> b & 1]
        self.record({"capabilityBoundingSet": [str(b) for b in have[1:]]})
        r = self.login(second="default-capability-bounding-set=~%d" % have[1])
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(r.caps["CapBnd"], sum(1 << b for b in have[1:]))

    def test_a_limit_the_login_may_not_raise_is_set_as_near_as_it_may(self):
        # Above the hard limit without CAP_SYS_RESOURCE: refused by the
        # kernel, and the limit in force, which can be larger than the
        # record's soft one, must not stay for it.
        base = self.login()
        soft, hard = base.rlimits["NOFILE"]
        if base.caps["CapEff"] >> 24 & 1:
            self.skipTest("this login may raise any limit")
        for cur, high, want in ((300, hard + 1, (300, hard)), (300, None, (300, hard)),
                                (hard + 1, hard + 2, (hard, hard)), (None, None, (hard, hard))):
            self.record({"resourceLimits": {"RLIMIT_NOFILE": {"cur": cur, "max": high}}})
            r = self.login(capture_log=True)
            self.assertEqual(r.rlimits["NOFILE"], want, (cur, high))
            self.assertNotIn("cannot set", r.log)

    def test_a_record_that_only_restricts_asks_for_no_higher_limit(self):
        # With CAP_SYS_RESOURCE, as root's login has it, the kernel would
        # give what is asked for: so what is asked for is looked at.
        soft, hard = self.login().rlimits["NOFILE"]
        asked = os.path.join(self.dir, "limits")
        self.record({"uid": "0", "resourceLimits": {"RLIMIT_NOFILE": {"cur": None, "max": None}}})
        r = self.login(capture_log=True, environ={"SLPAM_LIMITS": asked})
        self.assertEqual(r.rlimits["NOFILE"], (soft, hard))
        with open(asked) as f:
            self.assertEqual(f.read().split("\n"), ["%d %d %d" % (resource.RLIMIT_NOFILE, soft, hard), ""])

    def test_a_language_that_is_not_installed(self):
        if platform.libc_ver()[0] != "glibc":
            self.skipTest("musl takes any name for a locale it has")
        self.record({"preferredLanguage": "xx_XX.UTF-8", "additionalLanguages": ["C"]})
        r = self.login()
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertNotIn("LANG", r.env)
        self.assertNotIn("LANGUAGE", r.env)

    def test_a_time_zone_that_is_installed(self):
        if not os.path.exists("/usr/share/zoneinfo/UTC"):
            self.skipTest("no /usr/share/zoneinfo/UTC here")
        self.record({"timeZone": "UTC"})
        self.assertEqual(self.login().env.get("TZ"), ":UTC")
        self.record({"timeZone": "Nowhere/Atlantis"})
        self.assertNotIn("TZ", self.login().env)

    def test_a_record_with_another_uid_is_not_used(self):
        self.record({"uid": os.getuid() + 1, "emailAddress": "a@example.org"})
        r = self.login()
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertNotIn("EMAIL", r.env)

    def test_the_uid_of_a_matching_section_counts(self):
        # A section that matches every host but one nobody has.
        here = {"matchNotHostname": "no-such-host.invalid"}
        self.record({"uid": os.getuid() + 1, "emailAddress": "a@example.org",
                     "perMachine": [dict(here, uid=os.getuid())]})
        self.assertEqual(self.login().env.get("EMAIL"), "a@example.org")
        self.record({"emailAddress": "a@example.org", "perMachine": [dict(here, uid=os.getuid() + 1)]})
        self.assertNotIn("EMAIL", self.login().env)

    # Ways to a uid that cannot be checked, or is another's here only.
    ANYWHERE = {"matchNotHostname": "no-such-host.invalid"}
    UNVERIFIED = {
        "top level": {"uid": str(os.getuid())},
        "section": {"uid": os.getuid(), "perMachine": [dict(ANYWHERE, uid=-1)]},
        "section, another uid": {"uid": os.getuid(), "perMachine": [dict(ANYWHERE, uid=os.getuid() + 1)]},
        "binding": {"binding": {"0123456789abcdef0123456789abcdef": {"uid": "x"}}},
        "binding, another uid": {"binding": {"0123456789abcdef0123456789abcdef": {"uid": os.getuid() + 1}}},
    }

    def machine_id(self):
        os.makedirs(os.path.join(USERDB, "etc"), exist_ok=True)
        path = os.path.join(USERDB, "etc", "machine-id")
        with open(path, "w") as f:
            f.write("0123456789abcdef0123456789abcdef\n")
        self.addCleanup(os.unlink, path)

    def test_a_record_whose_uid_cannot_be_checked_still_restricts(self):
        self.machine_id()
        self.addCleanup(os.umask, os.umask(0o022))
        base = self.login()
        for name, uid in self.UNVERIFIED.items():
            with self.subTest(name):
                self.record(dict(uid, capabilityBoundingSet=[], umask=0o077, niceLevel=3,
                                 resourceLimits={"RLIMIT_CORE": {"cur": 0, "max": 0}}))
                r = self.login(capture_log=True)
                self.assertEqual(r.opened, PAM_SUCCESS)
                if os.geteuid() == 0:
                    self.assertEqual(r.caps["CapBnd"], 0)
                self.assertEqual((r.umask, r.nice, r.rlimits["CORE"]), (0o077, base.nice + 3, (0, 0)))
                self.assertEqual(r.log.count("only what it restricts is applied"), 1, r.log)
        # And without a session.
        self.assertEqual(self.login(mode="denied").umask, 0o077)

    @real_nofile
    def test_a_record_whose_uid_cannot_be_checked_grants_nothing(self):
        self.machine_id()
        self.addCleanup(os.umask, os.umask(0o022))
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        self.addCleanup(resource.setrlimit, resource.RLIMIT_NOFILE, (soft, hard))
        resource.setrlimit(resource.RLIMIT_NOFILE, (200, hard))
        os.makedirs(os.path.join(self.home, "Areas", "work"), exist_ok=True)
        base = self.login(fake_home=True)
        create, = base.called("CreateSessionWithPIDFD")
        self.assertEqual(base.rlimits["NOFILE"], (200, hard))
        for name, uid in self.UNVERIFIED.items():
            with self.subTest(name):
                self.record(dict(uid, umask=0o005, niceLevel=-3, environment=["EDITOR=vi"],
                                 emailAddress="a@example.org", timeZone="UTC", preferredLanguage="C.UTF-8",
                                 additionalLanguages=["C"], defaultArea="work", disposition="regular",
                                 capabilityAmbientSet=["CAP_CHOWN"],
                                 resourceLimits={"RLIMIT_NOFILE": {"cur": 300, "max": hard}}))
                r = self.login(fake_home=True)
                self.assertEqual(r.opened, PAM_SUCCESS)
                self.assertEqual(r.env, base.env)
                self.assertEqual((r.umask, r.nice, r.rlimits), (0o027, base.nice, base.rlimits))
                self.assertEqual(r.caps, base.caps)
                self.assertEqual(r.called("CreateSessionWithPIDFD")[0]["class"], create["class"])

    def test_a_record_that_only_restricts_leaves_the_lines_sets(self):
        # The line's own sets are what the login has without the record: the
        # record takes from them and puts nothing back.
        if os.geteuid() != 0:
            self.skipTest("changing capability sets needs root")
        have = [b for b in range(64) if self.login().caps["CapBnd"] >> b & 1]
        a, b, c = have[:3]
        line = "default-capability-bounding-set=%d,%d default-capability-ambient-set=%d,%d" % (a, b, a, b)
        self.assertEqual(self.login(options=line).caps["CapAmb"], 1 << a | 1 << b)
        self.record({"uid": "0", "capabilityBoundingSet": [str(b), str(c)]})
        r = self.login(options=line)
        self.assertEqual((r.caps["CapBnd"], r.caps["CapAmb"]), (1 << b, 1 << b))
        self.record({"uid": "0", "capabilityAmbientSet": [str(a), str(c)]})
        r = self.login(options=line)
        self.assertEqual((r.caps["CapBnd"], r.caps["CapAmb"]), (1 << a | 1 << b, 1 << a))

    def test_a_record_that_only_restricts_and_what_is_ambient_already(self):
        # pam_cap, ahead of the module, made `had` ambient. The login ends
        # with no ambient capability it has not without the record, and
        # with none the record does not name.
        if os.geteuid() != 0:
            self.skipTest("changing capability sets needs root")
        had, line, other = [b for b in range(64) if self.login().caps["CapBnd"] >> b & 1][:3]
        stack = ["ambient=%d" % had]
        lines = {given: "default-capability-ambient-set=%s" % ",".join(map(str, given)) if given else ""
                 for given in ((), (line,), (had, line))}
        alone = {given: self.login(options=options, data=stack) for given, options in lines.items()}
        for given, options in lines.items():
            without = alone[given]
            self.assertEqual(without.caps["CapAmb"], sum(1 << b for b in given or (had,)))
            for named in ((), (other,), (line,), (had,), (had, line, other)):
                self.record({"uid": "0", "capabilityAmbientSet": [str(b) for b in named]})
                r = self.login(options=options, data=stack)
                what = "the line gives %r, the record names %r" % (given, named)
                self.assertEqual(r.opened, PAM_SUCCESS, what)
                self.assertEqual(r.caps["CapAmb"], without.caps["CapAmb"] & sum(1 << b for b in named), what)
                self.assertEqual(r.caps["CapInh"] & ~without.caps["CapInh"], 0, what)
            # A record that restricts something else leaves it as it is.
            self.record({"uid": "0", "umask": 0o077})
            self.assertEqual(self.login(options=options, data=stack).caps["CapAmb"], without.caps["CapAmb"])

    def test_what_a_record_takes_does_not_wait_for_a_raise(self):
        # The kernel refuses a caller some raises: of a capability it is
        # not permitted, or every one (SECBIT_NO_CAP_AMBIENT_RAISE). The
        # others of the set are raised and the rest lowered all the same,
        # in a login that fails too. without: ambient with no record.
        if os.geteuid() != 0:
            self.skipTest("changing capability sets needs root")
        chown, fowner, kill, setpcap, net_raw = 0, 3, 5, 8, 13
        base = self.login().caps["CapBnd"]
        if not all(base >> b & 1 for b in (chown, fowner, kill, setpcap, net_raw)):
            self.skipTest("the bounding set is reduced already")
        ambient, bounding = "default-capability-ambient-set=", "default-capability-bounding-set="
        refused = ["ambient=%d" % net_raw, "unpermit=%d" % chown, "unpermit=%d" % setpcap]
        both = ["ambient=%d" % chown, "ambient=%d" % kill]
        rows = (
            (both + ["securebits=64"], "", {"capabilityAmbientSet": [chown]}, {chown, kill}, {chown}),
            (both + ["securebits=64"], ambient + "0,3", {"capabilityAmbientSet": [fowner]}, {chown}, set()),
            (refused, ambient + "0,5", {"capabilityAmbientSet": [chown]}, {kill}, set()),
            (["ambient=%d" % kill, "unpermit=%d" % fowner], ambient + "3", {"capabilityAmbientSet": [fowner]},
             set(), set()),
            (["unpermit=%d" % chown], ambient + "0,5", {"capabilityAmbientSet": [kill]}, {kill}, {kill}),
            (refused, ambient + "0,5", {"capabilityAmbientSet": [kill]}, {kill}, {kill}),
            # The bounding set cannot be dropped without CAP_SETPCAP. What
            # a set does not name leaves the inheritable and ambient ones.
            (both + ["unpermit=%d" % setpcap], "", {"capabilityBoundingSet": [kill]}, {chown, kill}, {kill}),
            (both + ["unpermit=%d" % setpcap], bounding + "5", {"capabilityBoundingSet": [chown]}, {kill}, set()),
        )

        def mask(caps):
            return sum(1 << b for b in caps)

        modes = ("ok", "denied")
        alone = [[self.login(mode=m, options=line, data=stack) for m in modes] for stack, line, *_ in rows]
        for (stack, line, sets, without, want), logins in zip(rows, alone):
            self.record(dict({"uid": "0"}, **{k: [str(b) for b in v] for k, v in sets.items()}))
            for mode, no_record in zip(modes, logins):
                with self.subTest(mode=mode, stack=stack, line=line, record=sets):
                    r = self.login(mode=mode, options=line, data=stack)
                    self.assertEqual(r.opened == PAM_SUCCESS, mode == "ok")
                    self.assertEqual("%#x" % r.caps["CapAmb"], "%#x" % mask(want), "with the record")
                    self.assertEqual("%#x" % no_record.caps["CapAmb"], "%#x" % mask(without), "without it")
                    self.assertEqual(r.caps["CapInh"] & ~no_record.caps["CapInh"], 0)

    def test_an_empty_ambient_set_in_a_record_that_applies(self):
        # None given, as in pam_systemd: it stands for the line's set, and
        # what is ambient already stays.
        if os.geteuid() != 0:
            self.skipTest("changing capability sets needs root")
        had, line = [b for b in range(64) if self.login().caps["CapBnd"] >> b & 1][:2]
        self.record({"uid": os.getuid(), "capabilityAmbientSet": []})
        for options in ("", "default-capability-ambient-set=%d" % line):
            r = self.login(options=options, data=["ambient=%d" % had])
            self.assertEqual(r.opened, PAM_SUCCESS)
            self.assertEqual(r.caps["CapAmb"], 1 << had, "options %r" % options)

    def test_what_homed_notes_of_this_machine(self):
        # "binding" and "status" have a member for each machine, by its id.
        here, other = "0123456789abcdef0123456789abcdef", "f" * 32
        uid = os.getuid()
        os.makedirs(os.path.join(USERDB, "etc"), exist_ok=True)
        path = os.path.join(USERDB, "etc", "machine-id")
        with open(path, "w") as f:
            f.write(here + "\n")
        self.addCleanup(os.unlink, path)
        alias = {"userName": "somebody", "status": {here: {"aliases": [USER]}}}
        for fields, used in (({"binding": {here: {"uid": uid}}}, True),
                             ({"binding": {here: {"uid": uid + 1}}}, False),
                             ({"binding": {other: {"uid": uid + 1}}}, True),
                             (dict(alias, binding={here: {"uid": uid}}), True),
                             (dict(alias, binding={here: {"uid": uid + 1}}), False),
                             (dict(alias, binding={other: {"uid": uid}}), False),
                             (alias, False)):
            self.record(dict(fields, emailAddress="a@example.org"))
            r = self.login()
            self.assertEqual(r.opened, PAM_SUCCESS)
            self.assertEqual("EMAIL" in r.env, used, fields)

    def test_a_record_that_has_the_user_as_an_alias(self):
        fields = {"userName": "somebody", "aliases": [USER], "emailAddress": "a@example.org"}
        self.record(dict(fields, uid=os.getuid()))
        self.assertEqual(self.login().env.get("EMAIL"), "a@example.org")
        # Another account's, or one that does not say whose.
        for uid in ({"uid": os.getuid() + 1}, {}):
            self.record(dict(fields, **uid))
            r = self.login()
            self.assertEqual(r.opened, PAM_SUCCESS)
            self.assertNotIn("EMAIL", r.env)

    def test_a_record_others_may_write_is_not_used(self):
        self.record({"emailAddress": "a@example.org"}, mode=0o666)
        r = self.login()
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertNotIn("EMAIL", r.env)

    def test_a_broken_record_does_not_stop_the_login(self):
        d = os.path.join(USERDB, "etc", "userdb")
        os.makedirs(d, exist_ok=True)
        path = os.path.join(d, USER + ".user")
        with open(path, "w") as f:
            f.write('{"userName": "%s", "emailAddress": "a@example.org",}' % USER)
        self.addCleanup(os.unlink, path)
        r = self.login()
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        self.assertNotIn("EMAIL", r.env)

    def test_the_disposition_picks_the_class(self):
        # A regular uid the record calls a system user: a console session
        # of a system user is user-light, as pam_systemd picks it.
        self.record({"disposition": "system"})
        create, = self.login(tty="tty3").called("CreateSessionWithPIDFD")
        self.assertEqual(create["class"], "user-early" if os.getuid() == 0 else "user-light")

    def test_an_area_that_cannot_be_one_does_not_pick_the_class(self):
        # A regular user's console login is of class user, and user-light
        # into an area.
        self.record({"disposition": "regular"})
        for area, want in (("work", "user-light"), ("../work", "user")):
            r = self.login(pamenv=["XDG_AREA=" + area], fake_home=True)
            self.assertEqual(r.called("CreateSessionWithPIDFD")[0]["class"], want, area)

    def test_the_default_area(self):
        os.makedirs(os.path.join(self.home, "Areas", "work"), exist_ok=True)
        self.record({"defaultArea": "work"})
        r = self.login(fake_home=True)
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertEqual((r.env.get("XDG_AREA"), r.env.get("HOME")),
                         ("work", os.path.join(self.home, "Areas", "work")))
        # An area the login names wins over the record's.
        os.makedirs(os.path.join(self.home, "Areas", "play"), exist_ok=True)
        r = self.login(options="area=play", fake_home=True)
        self.assertEqual(r.env.get("XDG_AREA"), "play")
        # One that cannot be an area is ignored, not taken for "no area";
        # that is what an empty one says, and what a bad XDG_AREA comes to.
        r = self.login(options="area=../play", fake_home=True, capture_log=True)
        self.assertEqual(r.env.get("XDG_AREA"), "work")
        self.assertIn("not a valid area name: area=../play, ignoring", r.log)
        self.assertNotIn("XDG_AREA", self.login(options="area=", fake_home=True).env)
        self.assertNotIn("XDG_AREA", self.login(pamenv=["XDG_AREA=../play"], fake_home=True).env)

    def test_a_drop_in_further_down_is_found(self):
        d = os.path.join(USERDB, "usr", "lib", "userdb")
        os.makedirs(d, exist_ok=True)
        path = os.path.join(d, USER + ".user")
        with open(path, "w") as f:
            json.dump({"userName": USER, "emailAddress": "lib@example.org"}, f)
        self.addCleanup(os.unlink, path)
        self.assertEqual(self.login().env.get("EMAIL"), "lib@example.org")
        # /etc/userdb comes first.
        self.record({"emailAddress": "etc@example.org"})
        self.assertEqual(self.login().env.get("EMAIL"), "etc@example.org")


class Limits(Case):
    def test_none_given_sends_no_properties(self):
        r = self.login()
        self.assertEqual(r.called("CreateSessionWithPIDFD")[0]["properties"], {})

    def test_systemd_data_becomes_properties(self):
        r = self.login(data=["systemd.memory_max=200M", "systemd.tasks_max=50",
                             "systemd.cpu_weight=idle", "systemd.io_weight=340",
                             "systemd.runtime_max_sec=1h"])
        self.assertEqual((r.status, r.opened), (0, PAM_SUCCESS))
        props = r.called("CreateSessionWithPIDFD")[0]["properties"]
        self.assertEqual(props, {"MemoryMax": ["t", 200 << 20], "TasksMax": ["t", 50],
                                 "CPUWeight": ["t", 0], "IOWeight": ["t", 340],
                                 "RuntimeMaxUSec": ["t", 3600 * 10**6]})

    def test_a_percentage_is_a_scale(self):
        r = self.login(data=["systemd.memory_max=50%"])
        props = r.called("CreateSessionWithPIDFD")[0]["properties"]
        self.assertEqual(props, {"MemoryMaxScale": ["u", 2147483648]})

    def test_the_older_call_carries_them_too(self):
        r = self.login(mode="old", data=["systemd.tasks_max=7"])
        self.assertEqual(r.called("CreateSession")[0]["properties"], {"TasksMax": ["t", 7]})

    def test_a_daemon_that_refuses_them_still_gets_the_session(self):
        # elogind answers any properties with EBUSY.
        r = self.login(mode="noprops", data=["systemd.tasks_max=50"])
        self.assertEqual((r.status, r.opened, r.closed), (0, PAM_SUCCESS, PAM_SUCCESS))
        calls = r.called("CreateSessionWithPIDFD")
        self.assertEqual([c["properties"] for c in calls], [{"TasksMax": ["t", 50]}, {}])
        self.assertEqual(r.env["XDG_SESSION_ID"], "c7")

    def test_a_final_refusal_is_not_retried_without_them(self):
        r = self.login(mode="denied", data=["systemd.tasks_max=50"])
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(len(r.called("CreateSessionWithPIDFD")), 1)

    def test_which_refusals_are_final(self):
        # After no answer the daemon may have made the session: a second
        # call could make another.
        bus = "org.freedesktop.DBus.Error."
        for error in ("org.freedesktop.login1.SessionBusy", bus + "AccessDenied", bus + "NoReply", bus + "Timeout",
                      bus + "Disconnected", bus + "ServiceUnknown", bus + "NameHasNoOwner", bus + "NoMemory"):
            r = self.login(mode="error", mock_env={"MOCK_ERROR": error}, data=["systemd.tasks_max=50"])
            self.assertEqual(len(r.calls), 1, error)
            self.assertEqual(r.opened == PAM_SUCCESS, error.endswith("SessionBusy"), error)
        # Any other may be about the limits, and is not asked a third time,
        # nor a second when none were sent.
        r = self.login(mode="error", mock_env={"MOCK_ERROR": bus + "Failed"})
        self.assertEqual(len(r.calls), 1)
        r = self.login(mode="error", mock_env={"MOCK_ERROR": bus + "Failed"}, data=["systemd.tasks_max=50"])
        self.assertEqual([len(c["properties"]) for c in r.calls], [1, 0])
        self.assertNotEqual(r.opened, PAM_SUCCESS)

    def test_a_value_that_cannot_be_parsed_is_left_out_not_fatal(self):
        r = self.login(data=["systemd.memory_max=lots", "systemd.tasks_max=-1",
                             "systemd.io_weight=0", "systemd.cpu_weight=20"])
        self.assertEqual((r.status, r.opened), (0, PAM_SUCCESS))
        props = r.called("CreateSessionWithPIDFD")[0]["properties"]
        self.assertEqual(props, {"CPUWeight": ["t", 20]})


class Inhibit(Case):
    def test_lock_taken_with_the_service_as_holder(self):
        r = self.login(options="inhibit=shutdown:sleep inhibit-why=backup")
        call, = r.called("Inhibit")
        self.assertEqual(call, dict(call="Inhibit", what="shutdown:sleep", who="svc", why="backup",
                                    mode="block"))

    def test_from_the_environment_with_the_default_reason(self):
        r = self.login(pamenv=["XDG_SESSION_INHIBIT=sleep"])
        call, = r.called("Inhibit")
        self.assertEqual((call["what"], call["why"]), ("sleep", "Active PAM session"))

    def test_the_lock_is_taken_on_the_sessions_bus_connection(self):
        # A connection to the bus is two of the module's: the probe, and
        # libdbus's (login1.c, bus_accepting). One for the open, one for
        # the close, with a lock or without.
        bus = "@" + BUS.address.split("=", 1)[1]
        for options in ("", "inhibit=sleep"):
            r = self.login(options=options, capture_log=True)
            self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
            self.assertEqual(len(r.called("Inhibit")), 1 if options else 0)
            self.assertEqual(r.connects.count(bus), 4, (options, r.connects))
        # With no session registered (su inside one) the lock is taken still,
        # and there is nothing to close.
        r = self.login(mode="busy", options="inhibit=sleep", capture_log=True)
        self.assertEqual((len(r.called("Inhibit")), r.connects.count(bus)), (1, 2), r.connects)
        self.assertEqual(r.fds[0], r.fds[2])
        # Over Varlink there is none to share: the lock's own.
        r = self.login(options="inhibit=sleep", varlink="ok", capture_log=True)
        self.assertEqual(len(r.called("Inhibit")), 1)
        self.assertEqual((r.connects.count(BUS.varlink), r.connects.count(bus)), (2, 2), r.connects)

    def test_no_lock_for_a_login_that_was_refused(self):
        r = self.login(mode="denied", options="inhibit=sleep")
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(r.called("Inhibit"), [])
        self.assertEqual(len(set(r.fds)), 1)

    def test_no_lock_unless_asked(self):
        self.assertEqual(self.login().called("Inhibit"), [])


class Areas(Case):
    def test_login_into_an_area(self):
        os.makedirs(os.path.join(self.home, "Areas", "work"))
        r = self.login(options="area=work", fake_home=True)
        self.assertEqual((r.status, r.opened, r.closed), (0, PAM_SUCCESS, PAM_SUCCESS))
        self.assertEqual(r.env["XDG_AREA"], "work")
        self.assertEqual(r.env["HOME"], os.path.realpath(os.path.join(self.home, "Areas", "work")))
        area_runtime = os.path.join(self.runtime, "Areas", "work")
        self.assertEqual(r.env["XDG_RUNTIME_DIR"], area_runtime)
        st = os.stat(area_runtime)
        self.assertEqual((st.st_mode & 0o7777, st.st_uid), (0o755, os.getuid()))
        self.assertEqual([n for n in os.listdir(self.runtime) if n.startswith(".#")], [])

    def test_the_bus_address_of_an_area_is_escaped(self):
        # An area name may hold ';' and ','; unescaped, they would end the
        # path and start another address in DBUS_SESSION_BUS_ADDRESS.
        area = "a;b,c=d"
        os.makedirs(os.path.join(self.home, "Areas", area))
        area_runtime = os.path.join(self.runtime, "Areas", area)
        os.makedirs(area_runtime)
        s = socket.socket(socket.AF_UNIX)
        here = os.getcwd()
        os.chdir(area_runtime)
        try:
            s.bind("bus")
        finally:
            os.chdir(here)
        try:
            r = self.login(options="area=" + area, fake_home=True)
        finally:
            s.close()
        self.assertEqual(r.env["XDG_AREA"], area)
        address = r.env["DBUS_SESSION_BUS_ADDRESS"]
        self.assertNotIn(";", address)
        self.assertNotIn(",", address)
        self.assertTrue(address.endswith("/Areas/a%3bb%2cc%3dd/bus"), address)

    def test_a_missing_area_falls_back_to_the_home_directory(self):
        r = self.login(options="area=work", fake_home=True)
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertNotIn("XDG_AREA", r.env)
        self.assertEqual(r.env["HOME"], self.home)
        self.assertEqual(r.env["XDG_RUNTIME_DIR"], self.runtime)
        self.assertTrue(any("work" in line for line in r.conv), "the user was not told")

    def test_the_user_is_not_told_why_an_area_cannot_be_used(self):
        # A missing area and one that is somebody else's directory (here a
        # file, as good as) read the same to the user: the reason is in
        # the log. Root opens the path through the user's own symlinks, so
        # a reason would say whether a path they cannot read exists.
        missing = self.login(options="area=work", fake_home=True).conv
        os.makedirs(os.path.join(self.home, "Areas"), exist_ok=True)
        with open(os.path.join(self.home, "Areas", "work"), "w"):
            pass
        other = self.login(options="area=work", fake_home=True).conv
        self.assertEqual(missing, other)
        self.assertEqual(len(missing), 1)

    def test_pam_silent_keeps_the_fallback_quiet(self):
        r = self.login(options="area=work", fake_home=True, args=["--flags", "0x8000"])
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertNotIn("XDG_AREA", r.env)
        self.assertEqual(r.conv, [], "a message went out under PAM_SILENT")

    def test_an_area_without_a_runtime_directory_has_none(self):
        # One set earlier in the stack is the user's main one, and would
        # have the area's programs meet those of the main session there.
        os.makedirs(os.path.join(self.home, "Areas", "work"))
        for area, want in (("work", None), ("", "/run/user/main")):
            r = self.login(mode="noruntime", options="area=" + area, pamenv=["XDG_RUNTIME_DIR=/run/user/main"],
                           fake_home=True)
            self.assertEqual((r.opened, r.env.get("XDG_AREA")), (PAM_SUCCESS, area or None))
            self.assertEqual(r.env.get("XDG_RUNTIME_DIR"), want)

    def test_an_area_name_that_is_a_path_is_ignored(self):
        r = self.login(pamenv=["XDG_AREA=../../etc"], fake_home=True)
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(r.env["HOME"], self.home)
        self.assertFalse(os.path.exists(os.path.join(self.runtime, "Areas")))

    def test_an_area_name_that_is_a_path_to_a_directory_is_ignored(self):
        os.makedirs(os.path.join(self.home, "Areas"))
        os.makedirs(os.path.join(self.home, "elsewhere"))
        r = self.login(pamenv=["XDG_AREA=../elsewhere"], fake_home=True, capture_log=True)
        self.assertEqual((r.opened, r.env["HOME"]), (PAM_SUCCESS, self.home))
        self.assertIn("is not a valid file name", r.log)
        self.assertFalse(os.path.exists(os.path.join(self.runtime, "Areas")))

    def test_a_login_that_fails_after_the_session_exists_leaves_nothing(self):
        os.makedirs(os.path.join(self.home, "Areas", "work"))
        # The runtime directory is the user's: they plant a symlink where
        # the module is about to create a directory.
        os.symlink("/nonexistent", os.path.join(self.runtime, "Areas"))
        r = self.login(mode="seat", options="area=work inhibit=sleep", fake_home=True)
        self.assertEqual(r.status, 0)
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertEqual([c["call"] for c in r.calls],
                         ["CreateSessionWithPIDFD", "Inhibit", "ReleaseSession"])
        for name in ("XDG_SESSION_ID", "XDG_SEAT", "XDG_VTNR", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
            self.assertNotIn(name, r.env)
        before, opened, _ = r.fds
        self.assertEqual(opened, before, "the inhibitor lock outlived the failed login")
        self.assertFalse(os.path.exists("/nonexistent"))
        # Nor an area home from a session that no longer exists.
        self.assertNotIn("XDG_AREA", r.env)
        self.assertEqual(r.env.get("HOME"), self.home)


    def test_a_login_that_fails_in_a_joined_session_leaves_no_area(self):
        # An old logind (elogind) answers with the session the caller is
        # in. It is not this login's to release, and its variables stay;
        # the area is this login's, and goes with it.
        os.makedirs(os.path.join(self.home, "Areas", "work"))
        os.symlink("/nonexistent", os.path.join(self.runtime, "Areas"))
        r = self.login(mode="fifoexisting", options="area=work", fake_home=True)
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(r.called("ReleaseSession"), [])
        self.assertEqual(r.env.get("XDG_SESSION_ID"), "c7")
        self.assertEqual(len(set(r.fds)), 1, "the session's FIFO outlived the failed login")
        self.assertNotIn("XDG_AREA", r.env)
        self.assertEqual(r.env.get("HOME"), self.home)


class NotTrusted(Case):
    """README.md, "What the module does not trust"."""

    BAD = b"evil\xffhost"

    def test_a_remote_host_that_is_not_utf8(self):
        r = self.login(tty="ssh", args=["--rhost", self.BAD])
        self.assertEqual(r.status, 0, "the process was ended by signal %d" % -r.status)
        self.assertEqual(r.opened, PAM_SUCCESS)
        create, = r.called("CreateSessionWithPIDFD")
        self.assertEqual(create["rhost"], "")
        self.assertTrue(create["remote"], "a login from elsewhere was registered as local")

    def test_session_variables_that_are_not_utf8(self):
        r = self.login(pamenv=[b"XDG_SESSION_DESKTOP=K\xc0DE", b"XDG_SESSION_TYPE=\xff",
                               b"XDG_SESSION_CLASS=\xfe", b"XDG_SEAT=seat\xff"])
        self.assertEqual(r.status, 0, "the process was ended by signal %d" % -r.status)
        create, = r.called("CreateSessionWithPIDFD")
        # Each value left out is as if none had been given.
        plain, = self.login().called("CreateSessionWithPIDFD")
        self.assertEqual((create["type"], create["class"], create["desktop"], create["seat"]),
                         ("tty", plain["class"], "", ""))

    def test_session_strings_with_a_control_character(self):
        # A newline in a session string could add lines to a daemon's
        # env-file record of the session; none is sent.
        r = self.login(tty="ssh", pamenv=["XDG_SESSION_DESKTOP=x\nUID=0\nACTIVE=1", "XDG_SESSION_TYPE=x11\n",
                                          "XDG_SESSION_CLASS=greeter\tx", "XDG_SEAT=seat0\x7f"],
                       args=["--rhost", "host\nREMOTE=0", "--ruser", "a\rb"])
        self.assertEqual(r.status, 0, "the process was ended by signal %d" % -r.status)
        self.assertEqual(r.opened, PAM_SUCCESS)
        create, = r.called("CreateSessionWithPIDFD")
        self.assertEqual((create["type"], create["class"], create["desktop"], create["seat"],
                          create["rhost"], create["ruser"]), ("tty", "user", "", "", "", ""))
        self.assertTrue(create["remote"], "a login from elsewhere was registered as local")

    def test_a_desktop_the_daemon_would_refuse_is_left_out(self):
        # systemd-logind refuses the session for it; the desktop only
        # describes the session, so it goes and the session stays.
        r = self.login(pamenv=["XDG_SESSION_DESKTOP=KDE\"x", "XDG_SESSION_TYPE=wayland"])
        self.assertEqual(r.opened, PAM_SUCCESS)
        create, = r.called("CreateSessionWithPIDFD")
        self.assertEqual((create["desktop"], create["type"]), ("", "wayland"))
        r = self.login(pamenv=["XDG_SESSION_DESKTOP=KDE:GNOME"])
        create, = r.called("CreateSessionWithPIDFD")
        self.assertEqual(create["desktop"], "KDE:GNOME")

    def test_a_service_name_that_is_not_text(self):
        for service in ("s\nvc", "s\udcffvc"):     # \xff
            r = self.login(service=service)
            self.assertEqual((r.status, r.opened), (0, PAM_SUCCESS))
            self.assertEqual(r.called("CreateSessionWithPIDFD")[0]["service"], "")

    def test_a_tty_and_a_display_that_are_not_utf8(self):
        r = self.login(tty=b"tty\xff", args=["--display", b":\xff", "--ruser", b"\xff"])
        self.assertEqual(r.status, 0, "the process was ended by signal %d" % -r.status)
        create, = r.called("CreateSessionWithPIDFD")
        self.assertEqual((create["tty"], create["display"], create["ruser"]), ("", "", ""))

    def test_inhibit_strings_that_are_not_utf8(self):
        r = self.login(pamenv=["XDG_SESSION_INHIBIT=sleep", b"XDG_SESSION_INHIBIT_WHY=\xff"])
        self.assertEqual(r.status, 0, "the process was ended by signal %d" % -r.status)
        self.assertEqual(r.called("Inhibit")[0]["why"], "Active PAM session")

        # Empty asks for no lock, as an empty area= asks for no area.
        self.assertEqual(self.login(options="inhibit=").called("Inhibit"), [])

        r = self.login(pamenv=[b"XDG_SESSION_INHIBIT=\xff"])
        self.assertEqual(r.status, 0, "the process was ended by signal %d" % -r.status)
        self.assertEqual(r.called("Inhibit"), [])

    def test_a_bus_address_in_the_environment_is_not_used(self):
        proof = os.path.join(self.dir, "proof")
        touch = shutil.which("touch")
        r = self.login(environ={"DBUS_SYSTEM_BUS_ADDRESS": "unixexec:path=%s,argv1=%s" % (touch, proof)})
        self.assertFalse(os.path.exists(proof), "a program named in the environment was run")
        # And the login went to the bus the module was built for.
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(len(r.called("CreateSessionWithPIDFD")), 1)

    def test_a_wedged_bus_does_not_hold_the_login_for_ever(self):
        # libdbus waits without a timeout for a bus that accepted the
        # connection and never authenticates it: every login on the
        # machine would hang. The module gives up after ten seconds.
        r = self.login(stop_bus=True)
        self.assertEqual(r.status, 0, "the login process did not survive")
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertLess(r.seconds, 20, "the login waited %.1f s on a bus that never answered" % r.seconds)
        self.assertGreater(r.seconds, 9, "gave up before the deadline")
        self.assertEqual(len(set(r.fds)), 1, "fds leaked: %s" % r.fds)

    def login_on_a_bus_nobody_accepts_on(self, free):
        """A login whose bus is a socket nobody accepts on, with room for
        `free` more connections in its listen queue."""
        d = tempfile.mkdtemp(prefix="slpam-q", dir="/tmp")  # short: sun_path, and libdbus's 99 bytes
        self.addCleanup(shutil.rmtree, d)
        sock = os.path.join(d, "bus")
        listener = socket.socket(socket.AF_UNIX)
        self.addCleanup(listener.close)
        listener.bind(sock)
        listener.listen(0)
        queued = []
        while True:
            c = socket.socket(socket.AF_UNIX)
            self.addCleanup(c.close)
            c.setblocking(False)
            try:
                c.connect(sock)
            except BlockingIOError:
                break
            queued.append(c)
        self.assertTrue(queued, "could not fill the listen queue")
        # Linux refuses a connection when there are more than the backlog
        # in the queue, so each one more in the backlog is one more place.
        listener.listen(free)
        return self.login_on(sock, "on a bus with %d free places in its queue" % free)

    def login_on(self, sock, what, environ=None):
        """A login, which must fail, with the module built for a bus at `sock`."""
        module = os.path.join(BUILD, "pam_slinit_otherbus.so")
        build_module(module, "unix:path=" + sock, BUS.varlink)
        pamd = os.path.join(self.dir, "pam.d-queue")
        os.makedirs(pamd, exist_ok=True)
        with open(os.path.join(pamd, "svc"), "w") as f:
            f.write("session required %s\n" % module)
        report = os.path.join(self.dir, "report-queue")
        started = time.monotonic()
        try:
            proc = subprocess.run(Memory.command() + [USER, pamd, report, "--tty", "tty3"],
                                  env=dict(os.environ, **dict(Memory.environ(), **(environ or {}))),
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=Memory.stderr(subprocess.DEVNULL), timeout=30)
        except subprocess.TimeoutExpired:
            self.fail("the login still waited after 30 s " + what)
        with open(report) as f:
            r = Login(proc.returncode, f.read(), [], b"", time.monotonic() - started)
        self.assertEqual(r.status, 0)
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        return r

    def login_on_a_bus_that(self, does, environ=None):
        """A login whose bus is does(listener), which runs in a thread."""
        d = tempfile.mkdtemp(prefix="slpam-h", dir="/tmp")
        self.addCleanup(shutil.rmtree, d)
        sock = os.path.join(d, "bus")
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(sock)
        listener.listen(4)
        self.addCleanup(listener.close)
        threading.Thread(target=does, args=(listener,), daemon=True).start()
        r = self.login_on(sock, "on a bus that %s" % does.__name__.replace("_", " "), environ)
        self.assertEqual(len(set(r.fds)), 1, "fds leaked: %s" % r.fds)
        return r

    def test_a_bus_that_hangs_up_ends_neither_the_login_nor_its_process(self):
        # At the probe, whose first write then finds a broken pipe, or
        # while the probe waits for the answer; and at libdbus's
        # connection.
        def hangs_up(listener):
            for _ in range(2):
                listener.accept()[0].close()

        def hangs_up_later(listener):
            for _ in range(2):
                c = listener.accept()[0]
                c.recv(64)
                time.sleep(0.3)
                c.close()

        shim = ":".join(Memory.PRELOAD + [os.path.join(BUILD, "getpw_shim.so")])
        for does, environ in ((hangs_up, {"LD_PRELOAD": shim, "SLPAM_CONNECT_PAUSE": "300"}),
                              (hangs_up_later, {})):
            r = self.login_on_a_bus_that(does, environ)
            self.assertLess(r.seconds, 5, "%.1f s on a connection that was closed" % r.seconds)

    def test_a_bus_that_stops_half_way_has_ten_seconds_in_all(self):
        # From the probe to Hello. The wedged bus of the test above does not
        # get past the probe.
        held = []

        def probe(listener, after):
            c = listener.accept()[0]
            c.recv(64)
            time.sleep(after)
            c.sendall(b"REJECTED EXTERNAL\r\n")
            held.append(c)
            held.append(listener.accept()[0])
            return held[-1]

        def does_not_authenticate(listener):
            probe(listener, 4)

        def does_not_answer_hello(listener):
            c = probe(listener, 0)
            said = b""
            for word, answer in ((b"AUTH ", b"OK " + b"0" * 32), (b"NEGOTIATE_UNIX_FD", b"AGREE_UNIX_FD"),
                                 (b"BEGIN", b"")):
                while word not in said:
                    said += c.recv(512)
                if answer:
                    c.sendall(answer + b"\r\n")

        for does in (does_not_authenticate, does_not_answer_hello):
            r = self.login_on_a_bus_that(does)
            self.assertGreater(r.seconds, 9, does.__name__)
            self.assertLess(r.seconds, 13, does.__name__)
        for c in held:
            c.close()

    def test_a_bus_whose_queue_is_full_does_not_hold_the_login(self):
        # The ten seconds above bound the handshake, not libdbus's connect(),
        # which blocks for as long as the bus's listen queue stays full: a
        # dbus-daemon that stopped accepting fills it with the logins that
        # give up. The module must fail the login at once (a probe connect()
        # that does not block), not wait for ever.
        r = self.login_on_a_bus_nobody_accepts_on(free=0)
        self.assertLess(r.seconds, 5, "the login waited %.1f s on a bus with a full queue" % r.seconds)

    def test_the_last_places_in_the_queue_of_a_wedged_bus(self):
        # A connection that was closed keeps its place until it is
        # accepted. With one place left the probe takes it, and libdbus's
        # connect(), which has no bound, would wait for the next.
        for free in (1, 2, 3):
            with self.subTest(free=free):
                r = self.login_on_a_bus_nobody_accepts_on(free)
                self.assertGreater(r.seconds, 9, "gave up before the deadline")
                self.assertLess(r.seconds, 15)

    def test_an_x_server_that_does_not_answer_holds_the_login_two_seconds(self):
        display = 7391
        name = "\0/tmp/.X11-unix/X%d" % display
        listener = socket.socket(socket.AF_UNIX)
        try:
            listener.bind(name)
        except OSError:
            self.skipTest("display :%d is taken" % display)
        self.addCleanup(listener.close)
        listener.listen(0)
        waiting = []
        for _ in range(2):   # fill the backlog, so the next connect has to wait
            s = socket.socket(socket.AF_UNIX)
            s.setblocking(False)
            try:
                s.connect(name)
            except OSError:
                pass
            waiting.append(s)
            self.addCleanup(s.close)

        r = self.login(tty=":%d" % display)
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertGreater(r.seconds, 1.5, "the connect did not wait at all: the test set nothing up")
        self.assertLess(r.seconds, 10, "the login waited %.1f s for an X server" % r.seconds)
        create, = r.called("CreateSessionWithPIDFD")
        self.assertEqual((create["type"], create["display"], create["vtnr"], create["seat"]),
                         ("x11", ":%d" % display, 0, ""))

    def test_a_login_of_class_none_asks_no_x_server(self):
        # The VT would be the session's, and there is none: nothing to
        # wait two seconds for when the server does not answer.
        for options, asked in (("class=none", False), ("", True)):
            r = self.login(options=options, tty=":7393", capture_log=True)
            self.assertEqual(r.opened, PAM_SUCCESS)
            self.assertEqual("@/tmp/.X11-unix/X7393" in r.connects, asked, (options, r.connects))

    def test_no_x_server_is_asked_about_another_seat(self):
        # A VT is seat0's, and the answer would move the session there.
        r = self.login(tty=":7393", pamenv=["XDG_SEAT=seat1"], capture_log=True)
        self.assertEqual(r.called("CreateSessionWithPIDFD")[0]["seat"], "seat1")
        self.assertNotIn("@/tmp/.X11-unix/X7393", r.connects)

    def test_an_x_peer_with_no_vt_gives_no_seat(self):
        # The peer is this very process: the right uid, and a controlling
        # tty, if it has one, that is not a virtual console the tests own.
        display = 7392
        listener = socket.socket(socket.AF_UNIX)
        try:
            listener.bind("\0/tmp/.X11-unix/X%d" % display)
        except OSError:
            self.skipTest("display :%d is taken" % display)
        self.addCleanup(listener.close)
        listener.listen(4)
        with open("/proc/self/stat") as f:
            tty_nr = int(f.read().rsplit(")", 1)[1].split()[4])
        if (tty_nr >> 8) & 0xfff == 4 and 1 <= (tty_nr & 0xff) <= 63:
            self.skipTest("the tests are running on a virtual console")
        r = self.login(tty=":%d" % display)
        create, = r.called("CreateSessionWithPIDFD")
        self.assertEqual((create["vtnr"], create["seat"]), (0, ""))


class Terminal(Case):
    def test_session_markers_on_a_tty(self):
        r = self.login(on_pty=True)
        self.assertEqual((r.status, r.opened, r.closed), (0, PAM_SUCCESS, PAM_SUCCESS))
        marks = OSC.findall(r.terminal)
        self.assertEqual([m[0] for m in marks], [b"start", b"end"], r.terminal)
        self.assertEqual(marks[0][1], marks[1][1], "the end names a different context than the start")
        fields = dict(f.split(b"=", 1) for f in marks[0][2].split(b";") if b"=" in f)
        self.assertEqual(fields[b"sessionid"], b"c7")
        self.assertEqual(fields[b"targetuser"], USER.encode())
        self.assertEqual(fields[b"type"], b"session")
        self.assertEqual(fields[b"comm"], b"pamapp")

    def test_one_end_marker_however_often_close_runs(self):
        # The module named twice in a stack (slpam-audit warns about it)
        # runs close twice: the terminal gets one start and one end.
        r = self.login(on_pty=True, repeat=2)
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        self.assertEqual([m[0] for m in OSC.findall(r.terminal)], [b"start", b"end"])

    def test_one_start_marker_when_no_session_was_opened(self):
        # su from inside a session, with the module twice in the stack: a
        # second start would have no end, and the terminal would take the
        # rest of the caller's session for a part of that one.
        for mode, options in (("busy", ""), ("ok", "class=none")):
            r = self.login(mode=mode, options=options, on_pty=True, repeat=2)
            self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
            marks = OSC.findall(r.terminal)
            self.assertEqual([m[0] for m in marks], [b"start", b"end"], r.terminal)
            self.assertEqual(marks[0][1], marks[1][1])

    def test_no_markers_for_a_dumb_terminal(self):
        r = self.login(on_pty=True, environ={"TERM": "dumb"})
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(OSC.findall(r.terminal), [])

    def test_no_markers_for_a_session_that_is_not_a_tty(self):
        r = self.login(on_pty=True, pamenv=["XDG_SESSION_TYPE=wayland"])
        self.assertEqual(OSC.findall(r.terminal), [])

    def test_nothing_written_when_stdout_is_not_a_terminal(self):
        # sshd's case. The login must simply work.
        r = self.login()
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))


CAP_NAMES = {0: "CAP_CHOWN", 5: "CAP_KILL", 6: "CAP_SETGID", 7: "CAP_SETUID",
             10: "CAP_NET_BIND_SERVICE", 13: "CAP_NET_RAW", 16: "CAP_SYS_MODULE",
             18: "CAP_SYS_CHROOT", 21: "CAP_SYS_ADMIN", 27: "CAP_MKNOD",
             29: "CAP_AUDIT_WRITE", 35: "CAP_WAKE_ALARM", 36: "CAP_BLOCK_SUSPEND"}


class Capabilities(Case):
    def bounded(self, need):
        """Capabilities the login starts with in its bounding set, by bit.

        Taken from a login with no options rather than assumed: a container
        runtime hands out a much smaller set than a machine boots with.
        """
        if os.geteuid() != 0:
            self.skipTest("changing capability sets needs root")
        bnd = self.login().caps["CapBnd"]
        have = [b for b in sorted(CAP_NAMES) if bnd >> b & 1]
        if len(have) < need:
            self.skipTest("fewer than %d known capabilities to work with" % need)
        return bnd, have

    def test_none_given_changes_nothing(self):
        before = self.login().caps
        self.assertTrue(before, "pamapp reported no capability sets")
        r = self.login(options="debug")
        self.assertEqual(r.caps, before)

    def test_bounding_and_ambient_as_root(self):
        bnd, have = self.bounded(2)
        drop, keep = have[0], have[1]
        r = self.login(options="default-capability-bounding-set=~%s "
                               "default-capability-ambient-set=%s,%s"
                               % (CAP_NAMES[drop], CAP_NAMES[keep], CAP_NAMES[drop]))
        self.assertEqual((r.status, r.opened, r.closed), (0, PAM_SUCCESS, PAM_SUCCESS))
        self.assertEqual(r.caps["CapBnd"], bnd & ~(1 << drop))
        # Ambient is limited to the bounding set, and needs inheritable.
        self.assertEqual(r.caps["CapAmb"], 1 << keep)
        self.assertTrue(r.caps["CapInh"] >> keep & 1)
        self.assertFalse(r.caps["CapInh"] >> drop & 1)
        # The process's own sets are left alone.
        self.assertTrue(r.caps["CapEff"] >> drop & 1)

    def test_no_ambient_capability_the_line_takes_from_the_bounding_set(self):
        # Not even for the moment until the bounding set is applied, which
        # can fail.
        bnd, have = self.bounded(2)
        r = self.login(options="debug default-capability-bounding-set=~%d default-capability-ambient-set=%d,%d"
                               % (have[0], have[0], have[1]), capture_log=True)
        self.assertIn("ambient capabilities set to %#x\n" % (1 << have[1]), r.log)

    def test_the_last_capability_is_read_as_often_as_it_is_used(self):
        # To read a "~" list, to see that the set takes something away, and
        # to drop it. Not at close, which applies nothing. Counted over a
        # login without a set: libcap-ng, below libpam, may read it too.
        bnd, have = self.bounded(1)
        reads = []
        for options in ("", "default-capability-bounding-set=~" + CAP_NAMES[have[0]]):
            r = self.login(options=options, capture_log=True)
            self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
            self.assertIn(os.path.join(USERDB, "etc", "userdb", USER + ".user"), r.opens, "open() was not seen")
            reads.append(r.opens.count("/proc/sys/kernel/cap_last_cap"))
        self.assertEqual(r.caps["CapBnd"], bnd & ~(1 << have[0]))
        self.assertEqual(reads[1] - reads[0], 3)

    def test_a_bounding_set_given_as_a_list_keeps_only_that(self):
        bnd, have = self.bounded(2)
        r = self.login(options="default-capability-bounding-set=%s,%d"
                               % (CAP_NAMES[have[0]], have[1]))
        self.assertEqual(r.caps["CapBnd"], (1 << have[0]) | (1 << have[1]))

    def test_the_bounding_set_holds_without_a_session(self):
        # With `optional`, the usual control, a login whose registration
        # fails goes on. It must not go on with more than the line allows.
        bnd, have = self.bounded(1)
        limited = bnd & ~(1 << have[0])
        option = "default-capability-bounding-set=~%s" % CAP_NAMES[have[0]]
        r = self.login(mode="denied", options=option)
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(r.caps["CapBnd"], limited, "a refused session lifted the bounding set")
        # Nor may the user lift it: the runtime directory is theirs, and
        # an area's directory cannot be made through what they planted.
        os.makedirs(os.path.join(self.home, "Areas", "work"))
        os.symlink("/nonexistent", os.path.join(self.runtime, "Areas"))
        r = self.login(options=option + " area=work", fake_home=True)
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(r.caps["CapBnd"], limited, "the user lifted the bounding set")

    def test_a_second_line_takes_its_capabilities_away_too(self):
        # A service's own line after the shared one. The first opened the
        # session, and the second must not be a line that does nothing.
        bnd, have = self.bounded(1)
        option = "default-capability-bounding-set=~%s" % CAP_NAMES[have[0]]
        for mode in ("busy", "ok"):
            r = self.login(mode=mode, second=option)
            self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
            self.assertLessEqual(len(r.called("ReleaseSession")), 1)
            self.assertEqual(r.caps["CapBnd"], bnd & ~(1 << have[0]),
                             "the second line was ignored, with the daemon's answer %s" % mode)

    def test_a_second_line_that_finds_no_user_leaves_the_session_open(self):
        # The session and its lock are there: an error now would fail the
        # login with both of them held.
        bnd, have = self.bounded(1)
        r = self.login(second="default-capability-bounding-set=~%s" % CAP_NAMES[have[0]],
                       fake_home=True, environ={"GETPW_TIMES": "1"})
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        self.assertEqual(r.caps["CapBnd"], bnd & ~(1 << have[0]))
        self.assertEqual([c["id"] for c in r.called("ReleaseSession")], ["c7"])
        # With no session open it is still an unknown user.
        r = self.login(fake_home=True, environ={"GETPW_TIMES": "0"})
        self.assertNotEqual(r.opened, PAM_SUCCESS)

    def test_the_bounding_set_holds_when_the_user_is_not_found(self):
        # The application found the user, the module's own lookup did not:
        # a directory server that went away between the two. With
        # `optional` the login goes on.
        bnd, have = self.bounded(1)
        r = self.login(options="default-capability-bounding-set=~%s" % CAP_NAMES[have[0]],
                       fake_home=True, environ={"GETPW_TIMES": "0"})
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(r.calls, [])
        self.assertEqual(r.caps["CapBnd"], bnd & ~(1 << have[0]), "a failed lookup lifted the bounding set")

    def test_the_bounding_set_holds_without_a_user_name(self):
        bnd, have = self.bounded(1)
        r = self.login(options="default-capability-bounding-set=~%s" % CAP_NAMES[have[0]], user="")
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(r.calls, [])
        self.assertEqual(r.caps["CapBnd"], bnd & ~(1 << have[0]), "a login of nobody lifted the bounding set")

    def test_a_failure_does_not_fail_the_login(self):
        # Without root the kernel refuses both; the login goes on.
        if os.geteuid() == 0:
            self.skipTest("as root the kernel does not refuse")
        r = self.login(options="default-capability-bounding-set=~CAP_SYS_MODULE "
                               "default-capability-ambient-set=CAP_WAKE_ALARM")
        self.assertEqual((r.status, r.opened, r.closed), (0, PAM_SUCCESS, PAM_SUCCESS))
        self.assertEqual(r.caps["CapAmb"], 0)


LOGIND = os.environ.get("SLPAM_E2E_LOGIND")
ELOGIND = os.environ.get("SLPAM_E2E_ELOGIND")


def real_daemon_missing(binary, variable):
    """Why the real-daemon cases cannot run here, or None."""
    if not binary:
        return "%s does not name the daemon's binary" % variable
    if os.geteuid() != 0:
        return "a login daemon needs root"
    if not os.access("/sys/fs/cgroup/cgroup.procs", os.W_OK):
        return "no writable cgroup2 hierarchy (run in a privileged container)"
    return None


class RealDaemon:
    """The module against a real login daemon, not the mock.

    What the mock cannot show: that the daemon accepts what the module
    sends (signatures, the pidfd, the properties array), that the answers
    the module acts on are the ones the daemon gives, and that a session
    lives and ends when it should. A login daemon changes /run and the
    cgroup tree it runs in, so this is for a throwaway privileged
    container:

        SLPAM_E2E_LOGIND=/path/to/slinit-logind make e2e
        SLPAM_E2E_ELOGIND=/usr/libexec/elogind/elogind make e2e

    Two daemons, because they differ where it matters: slinit-logind
    returns a placeholder fd and watches the leader's pidfd; elogind, like
    every logind before systemd v258, returns a FIFO and ends the session
    when it is closed. A mixin rather than a TestCase, so that unittest
    collects only the per-daemon classes below.
    """

    COMMAND = None  # set by each daemon's class
    NEW_CLASSES = True  # knows systemd v256's classes (user-early, user-light, ...)

    @classmethod
    def setUpClass(cls):
        name = os.path.basename(cls.COMMAND[0])
        cls.log = tempfile.NamedTemporaryFile(prefix=name + "-", suffix=".log", delete=False)
        cls.start_daemon()
        cls.connect_daemon()

    @classmethod
    def start_daemon(cls):
        env = dict(os.environ, DBUS_SYSTEM_BUS_ADDRESS=BUS.address)
        cls.daemon = subprocess.Popen(cls.COMMAND, env=env, stdout=cls.log, stderr=subprocess.STDOUT)

    @classmethod
    def connect_daemon(cls):
        import dbus
        import dbus.bus

        name = os.path.basename(cls.COMMAND[0])
        bus = dbus.bus.BusConnection(BUS.address)
        for _ in range(200):
            if bus.name_has_owner("org.freedesktop.login1"):
                break
            if cls.daemon.poll() is not None:
                raise RuntimeError("%s exited: see %s" % (name, cls.log.name))
            time.sleep(0.05)
        else:
            raise RuntimeError("%s did not take org.freedesktop.login1" % name)
        cls.dbus = dbus
        cls.manager = dbus.Interface(bus.get_object("org.freedesktop.login1", "/org/freedesktop/login1"),
                                     "org.freedesktop.login1.Manager")

    @classmethod
    def tearDownClass(cls):
        cls.daemon.terminate()
        cls.daemon.wait()
        cls.log.close()

    def sessions(self):
        return {str(s[0]) for s in self.manager.ListSessions()}

    def wait_gone(self, session, seconds=5):
        deadline = time.monotonic() + seconds
        while session in self.sessions():
            if time.monotonic() > deadline:
                return False
            time.sleep(0.05)
        return True

    def test_console_login_and_logout(self):
        before = self.sessions()
        r = self.login(mode="real", tty="tty3")
        self.assertEqual((r.status, r.opened, r.closed), (0, PAM_SUCCESS, PAM_SUCCESS))
        sid = r.env["XDG_SESSION_ID"]
        self.assertNotIn(sid, before)
        self.assertEqual((r.env["XDG_SEAT"], r.env["XDG_VTNR"]), ("seat0", "3"))
        # elogind 252 knows no user-early: the module falls back to user.
        want = CONSOLE_CLASS if self.NEW_CLASSES else "user"
        self.assertEqual((r.env["XDG_SESSION_TYPE"], r.env["XDG_SESSION_CLASS"]), ("tty", want))
        self.assertEqual(r.env["XDG_RUNTIME_DIR"], "/run/user/%d" % os.getuid())
        self.assertTrue(self.wait_gone(sid))

    def test_the_session_lives_while_the_login_is_open(self):
        # What closing an old logind's FIFO at once broke: the session
        # ended as soon as it was opened.
        with open(os.path.join(self.dir, "pam.d", "svc"), "w") as f:
            f.write("session required %s\n" % BUS.module)
        report = os.path.join(self.dir, "report")
        open(report, "w").close()

        def text():
            with open(report) as f:
                return f.read()

        proc = subprocess.Popen(Memory.command() + [USER, os.path.join(self.dir, "pam.d"),
                                 report, "--tty", "tty5", "--pause", "1"],
                                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=Memory.stderr(None),
                                env=dict(Memory.environ(), PATH=os.environ.get("PATH", "/usr/bin:/bin")))
        try:
            deadline = time.monotonic() + 30
            while "paused" not in text():
                self.assertLess(time.monotonic(), deadline, "pamapp never opened its session")
                time.sleep(0.05)
            sid = Login(0, text(), [], b"", 0).env["XDG_SESSION_ID"]
            time.sleep(0.5)
            self.assertIn(sid, self.sessions(), "the session ended while the login was open")
        finally:
            proc.communicate(b"\n", timeout=30)
        self.assertTrue(self.wait_gone(sid))

    def test_logout_releases_the_session_before_its_leader_exits(self):
        # The session must end at close_session, not merely when the
        # process goes: a display manager's worker outlives the login.
        with open(os.path.join(self.dir, "pam.d", "svc"), "w") as f:
            f.write("session required %s\n" % BUS.module)
        report = os.path.join(self.dir, "report")
        open(report, "w").close()

        def text():
            with open(report) as f:
                return f.read()

        proc = subprocess.Popen(Memory.command() + [USER, os.path.join(self.dir, "pam.d"),
                                 report, "--tty", "tty4", "--linger", "1"],
                                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=Memory.stderr(None),
                                env=dict(Memory.environ(), PATH=os.environ.get("PATH", "/usr/bin:/bin")))
        try:
            deadline = time.monotonic() + 30
            while "lingering" not in text():
                self.assertLess(time.monotonic(), deadline, "pamapp never closed its session")
                time.sleep(0.05)
            r = Login(0, text(), [], b"", 0)
            self.assertEqual(r.closed, PAM_SUCCESS)
            self.assertIsNone(proc.poll(), "the leader exited too early for the check to mean anything")
            self.assertTrue(self.wait_gone(r.env["XDG_SESSION_ID"], seconds=2),
                            "the session outlived close_session while its leader lived")
        finally:
            proc.communicate(b"\n", timeout=30)

    def test_a_session_ends_with_its_leader(self):
        # No close_session at all: the leader exits, and slinit-logind
        # (watching the pidfd the module named it by) ends the session.
        r = self.login(mode="real", args=["--leave", "1"])
        self.assertEqual((r.status, r.opened), (0, PAM_SUCCESS))
        self.assertIsNone(r.closed)
        self.assertTrue(self.wait_gone(r.env["XDG_SESSION_ID"]),
                        "a session whose leader exited is still listed")

    def test_a_login_from_inside_a_session_opens_nothing(self):
        # su inside a login: the daemon answers SessionBusy, the module
        # succeeds with no session of its own, and the outer one is intact.
        nested = os.path.join(self.dir, "nested")
        r = self.login(mode="real", args=["--child", nested])
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        with open(nested) as f:
            inner = Login(0, f.read(), [], b"", 0)
        self.assertEqual(inner.opened, PAM_SUCCESS)
        self.assertNotIn("XDG_SESSION_ID", inner.env, "a nested login got a session of its own")
        self.assertEqual(inner.closed, PAM_SUCCESS)
        self.assertTrue(self.wait_gone(r.env["XDG_SESSION_ID"]))

    def test_the_daemon_takes_the_properties_array(self):
        r = self.login(mode="real", data=["systemd.memory_max=200M", "systemd.tasks_max=50",
                                          "systemd.memory_max=50%"])
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        self.assertIn("XDG_SESSION_ID", r.env)

    def test_an_inhibitor_is_held_for_the_session(self):
        r = self.login(mode="real", options="inhibit=sleep inhibit-why=e2e")
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        # Gone after the logout: the lock was the module's fd.
        deadline = time.monotonic() + 5
        while True:
            held = [i for i in self.manager.ListInhibitors() if str(i[2]) == "e2e"]
            if not held or time.monotonic() > deadline:
                break
            time.sleep(0.05)
        self.assertEqual(held, [], "the inhibitor outlived the session and its process")

    def test_an_incomplete_session_opens_whatever_the_daemon_knows(self):
        # user-incomplete on a daemon that knows it; user on one that does
        # not (elogind 252 refuses the class): a session either way.
        r = self.login(mode="real", tty="tty9", pamenv=["XDG_SESSION_CLASS=user", "XDG_SESSION_INCOMPLETE=yes"])
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        self.assertIn("XDG_SESSION_ID", r.env)
        self.assertIn(r.env["XDG_SESSION_CLASS"], ("user-incomplete", "user"))

    def test_a_greeter_and_a_remote_login(self):
        r = self.login(mode="real", tty="ssh", args=["--rhost", "198.51.100.7"])
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertNotIn("XDG_SEAT", r.env)
        g = self.login(mode="real", options="class=greeter", tty="tty1")
        self.assertEqual(g.opened, PAM_SUCCESS)
        self.assertEqual(g.env["XDG_SESSION_CLASS"], "greeter")


@unittest.skipIf(real_daemon_missing(LOGIND, "SLPAM_E2E_LOGIND"),
                 real_daemon_missing(LOGIND, "SLPAM_E2E_LOGIND") or "")
class SlinitLogind(RealDaemon, Case):
    COMMAND = [LOGIND, "--debug"]

    # pam_slinit releases the session from inside it, so the daemon has to
    # remove the scope once the leader has left. slinit-logind before
    # v4.0.6 rmdir'd it at once, got EBUSY and left one empty
    # /sys/fs/cgroup/c<N> per logout.
    def test_the_session_cgroup_is_removed_after_logout(self):
        r = self.login(mode="real", tty="tty6")
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        scope = "/sys/fs/cgroup/" + r.env["XDG_SESSION_ID"]
        deadline = time.monotonic() + 5
        while os.path.exists(scope) and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertFalse(os.path.exists(scope), "%s outlived the session" % scope)

    VARLINK = "/run/systemd/io.systemd.Login"

    def killed_with_a_queue(self, logins, gap):
        """`logins` logins at once, all of them in the daemon's queue when
        it is killed, and the next daemon started `gap` seconds later. It
        is stopped (SIGSTOP) while they queue, so that it cannot have read
        a call. Returns the logins, each with its own `seconds` and when it
        was over (`ended`), how long after the kill the last one was over,
        and how often the daemon had to be started: one that exits is
        started again, as its service manager would."""
        if not os.path.exists(self.VARLINK):
            self.skipTest("this slinit-logind has no Varlink socket")
        if os.path.lexists(BUS.varlink):
            os.unlink(BUS.varlink)
        os.symlink(self.VARLINK, BUS.varlink)
        with open(os.path.join(self.dir, "pam.d", "svc"), "w") as f:
            f.write("session required %s\n" % BUS.module)

        def sockets():
            # Under the socket's path: the one that listens, the connections
            # nobody accepted yet, and those the daemon accepted and holds.
            with open("/proc/net/unix") as f:
                return sum(line.split()[-1] == self.VARLINK for line in f)

        reports = [os.path.join(self.dir, "report-%d" % n) for n in range(logins)]
        for report in reports:
            open(report + ".log", "w").close()
        os.kill(self.daemon.pid, signal.SIGSTOP)
        # Each thread of the daemon runs on until it is told: on a busy
        # machine for long enough to read dozens of calls, which are then
        # lost with it, and those logins fail, as they must.
        os.waitid(os.P_PID, self.daemon.pid, os.WSTOPPED | os.WEXITED | os.WNOWAIT)
        # Stopped, it accepts and closes nothing: what is added is the queue.
        before = sockets()
        late = False
        procs, begun = [], []
        try:
            for report in reports:
                begun.append(time.monotonic())
                procs.append(subprocess.Popen(
                    Memory.command() + [USER, os.path.join(self.dir, "pam.d"),
                     report, "--tty", "ssh", "--rhost", "198.51.100.7"],
                    env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                         "LD_PRELOAD": ":".join(Memory.PRELOAD + [os.path.join(BUILD, "getpw_shim.so")]),
                         "SLPAM_SYSLOG": report + ".log", **Memory.environ()},
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=Memory.stderr(subprocess.DEVNULL)))
            # The first login gives up on its call after 25 seconds, so the
            # kill has to come before that.
            deadline = time.monotonic() + 20
            while sockets() - before < logins and not late:
                late = time.monotonic() > deadline
                time.sleep(0.01)
            if late:
                # Still on their way, or did one end without ever queueing?
                ended = [p for p in procs if p.poll() is not None]
                for p in procs:
                    p.kill()
                    p.wait()
        finally:
            self.daemon.kill()
            self.daemon.wait()
            killed = time.monotonic()
            time.sleep(gap)
            # setUpClass started the one before; tearDownClass ends this one.
            self.start_daemon()
        if late:
            self.connect_daemon()
            if logins > 1 and not ended:
                self.skipTest("this machine cannot start %d logins in 20 s" % logins)
            self.fail("the logins never reached the queue")
        starts = 1
        ended = [None] * logins
        while None in ended:
            for n, p in enumerate(procs):
                if ended[n] is None and p.poll() is not None:
                    ended[n] = time.monotonic()
            if self.daemon.poll() is not None:
                starts += 1
                self.start_daemon()
            time.sleep(0.02)
        seconds = time.monotonic() - killed
        self.connect_daemon()
        results = []
        for p, report, start, end in zip(procs, reports, begun, ended):
            with open(report) as f:
                results.append(Login(p.returncode, f.read(), [], b"", end - start))
            results[-1].ended = end
            with open(report + ".log", errors="surrogateescape") as f:
                results[-1].log = f.read()
        return results, seconds, starts

    def test_a_login_in_the_queue_when_the_daemon_is_killed(self):
        # At once, a little later, and as late as slinit-logind may be.
        for gap in (0, 0.3, 3):
            with self.subTest(gap=gap):
                (r,), _, _ = self.killed_with_a_queue(1, gap)
                self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
                self.assertIn("XDG_SESSION_ID", r.env)
                self.assertTrue(self.wait_gone(r.env["XDG_SESSION_ID"]))

    def test_more_logins_in_the_queue_than_the_bus_has_connections(self):
        # dbus-daemon takes 256 connections of root's. Were each login to
        # keep one while it waits, the daemon they wait for would get none,
        # and it needs one before it opens its Varlink socket.
        for gap in (0.3, 2.5):
            with self.subTest(gap=gap):
                logins, _, starts = self.killed_with_a_queue(300, gap)
                opened = [r for r in logins if r.opened == PAM_SUCCESS and "XDG_SESSION_ID" in r.env]
                # One failure is not what this is about: on a busy enough
                # machine the daemon needs more than the 25 seconds that
                # each login gives it to register them all, and the module
                # is right to give up then. That is so only if the login did
                # wait them all (its text says 25000 ms whatever it waited;
                # the clock here runs from before it was started), and if
                # the daemon was still at work: logins it answered were
                # ending until shortly before. One that has long answered
                # the others, and not this one, has lost its call. Those
                # registered must still be more than 256.
                slow = [r for r in logins if r not in opened and "did not answer CreateSession" in r.log]
                self.assertEqual([r.log for r in logins if r not in opened and r not in slow], [])
                self.assertEqual(starts, 1, "the daemon had to be started again")
                self.assertGreater(len(opened), 256, "%d logins got no answer in time" % len(slow))
                self.assertEqual(["%.1f" % r.seconds for r in slow if r.seconds < 25], [],
                                 "logins gave up before their 25 seconds were over")
                if slow:
                    idle = min(r.ended for r in slow) - max(r.ended for r in opened)
                    self.assertLess(idle, 5, "%d calls were never answered: the last login that was "
                                             "ended %.1f s before the first gave up" % (len(slow), idle))
                self.assertEqual(len({r.env["XDG_SESSION_ID"] for r in opened}), len(opened))

    def paused_login(self, data, tty, options="", pamenv=(), name="held", args=()):
        """A login held open (pamapp --pause) with `data` left for the
        module by setdata.so: (process, Login). Send a newline to the
        process's stdin to end it. `name` keeps two held logins apart."""
        pamd = os.path.join(self.dir, "pam.d-" + name)
        os.makedirs(pamd, exist_ok=True)
        with open(os.path.join(pamd, "svc"), "w") as f:
            if data:
                f.write("session required %s %s\n" % (os.path.join(BUILD, "setdata.so"), " ".join(data)))
            f.write("session required %s %s\n" % (BUS.module, options))
        report = os.path.join(self.dir, "report-" + name)
        open(report, "w").close()

        def text():
            with open(report) as f:
                return f.read()

        cmd = Memory.command() + [USER, pamd, report, "--tty", tty, "--pause", "1"]
        for kv in pamenv:
            cmd += ["--env", kv]
        cmd += list(args)
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=Memory.stderr(None),
                                env=dict(Memory.environ(), PATH=os.environ.get("PATH", "/usr/bin:/bin")))
        self.addCleanup(proc.wait, 30)
        self.addCleanup(self.resume, proc)
        deadline = time.monotonic() + 30
        while "paused" not in text():
            self.assertLess(time.monotonic(), deadline, "pamapp never opened its session")
            self.assertIsNone(proc.poll(), "pamapp exited before its session was open")
            time.sleep(0.05)
        return proc, Login(0, text(), [], b"", 0)

    # slinit-logind after 4.8.0 quotes the strings it writes into
    # /run/systemd/sessions/<id>, as systemd does, and writes the remote
    # host and user; libslinit-login must read them back as they were.
    @unittest.skipUnless(os.environ.get("SLPAM_E2E_LIMITS") == "1",
                         "SLPAM_E2E_LIMITS=1 with a slinit-logind newer than 4.8.0")
    def test_libslinit_login_reads_back_what_the_daemon_wrote(self):
        lib = os.path.join(ROOT, "lib", "libslinit-login.so.0")
        if not os.path.exists(lib):
            self.skipTest("lib/libslinit-login.so.0 is not built")
        tool = os.path.join(BUILD, "differential")
        # As tests/lib/differential.sh builds it.
        subprocess.run([os.environ.get("CC", "cc"), "-O1", "-include", "stdbool.h", "-o", tool,
                        os.path.join(ROOT, "tests", "lib", "differential.c"), "-ldl"], check=True)
        proc, held = self.paused_login([], "ssh", name="quoted",
                                       pamenv=["XDG_SESSION_DESKTOP=KDE Plasma $HOME:*"],
                                       args=["--rhost", "host.example", "--ruser", "ana"])
        sid = held.env["XDG_SESSION_ID"]
        try:
            with open("/run/systemd/sessions/" + sid) as f:
                record = f.read()
            # Quoted, with $ escaped, as env_file_fputs_assignment() writes
            # it. (A quote in a desktop is refused outright, as by systemd.)
            self.assertIn('DESKTOP="KDE Plasma \\$HOME:*"\n', record)
            out = subprocess.run([tool, lib], capture_output=True, text=True, check=True).stdout
            q = sid
            self.assertIn('sd_session_get_desktop(%s) = 0 "KDE Plasma $HOME:*"' % q, out)
            self.assertIn('sd_session_get_remote_host(%s) = 0 "host.example"' % q, out)
            self.assertIn('sd_session_get_remote_user(%s) = 0 "ana"' % q, out)
            self.assertIn("sd_session_is_remote(%s) = 1" % q, out)
        finally:
            self.resume(proc)

    def test_a_display_manager_hands_its_vt_to_the_user(self):
        # What a display manager does on seat0: its greeter holds the VT,
        # and the user's session opens on the same VT while the greeter
        # is still there. A second non-greeter session on that VT is
        # refused (SessionBusy: the module goes on without a session);
        # a greeter may come back beside the user's session.
        greeter, g = self.paused_login([], "tty1", options="class=greeter", name="greeter")
        self.assertEqual((g.env["XDG_SESSION_CLASS"], g.env["XDG_SEAT"], g.env["XDG_VTNR"]),
                         ("greeter", "seat0", "1"))
        # A display manager names the class of the session it opens.
        user, u = self.paused_login([], "tty1", name="user", pamenv=["XDG_SESSION_CLASS=user"])
        self.assertIn("XDG_SESSION_ID", u.env, "the user's session was refused the greeter's VT")
        self.assertNotEqual(u.env["XDG_SESSION_ID"], g.env["XDG_SESSION_ID"])
        self.assertEqual((u.env["XDG_SESSION_CLASS"], u.env["XDG_VTNR"]), ("user", "1"))

        second = self.login(mode="real", tty="tty1")
        self.assertEqual(second.opened, PAM_SUCCESS)
        self.assertNotIn("XDG_SESSION_ID", second.env, "a second user session took an occupied VT")

        again = self.login(mode="real", tty="tty1", options="class=greeter")
        self.assertEqual(again.opened, PAM_SUCCESS)
        self.assertIn("XDG_SESSION_ID", again.env, "a greeter was refused beside the user's session")

        for proc in (user, greeter):
            self.resume(proc)
        for env in (u.env, g.env):
            self.assertTrue(self.wait_gone(env["XDG_SESSION_ID"]))

    @staticmethod
    def resume(proc):
        # The session's end may have killed it already.
        if proc.stdin.closed:
            return
        try:
            proc.stdin.write(b"\n")
            proc.stdin.flush()
        except BrokenPipeError:
            pass
        try:
            proc.stdin.close()
        except BrokenPipeError:
            pass

    # slinit-logind after 4.8.0 writes the limits to the session's cgroup;
    # the release CI pins does not, so these run only when asked. In a
    # container the namespace's root cgroup is an ordinary one, where the
    # kernel will not enable memory or io while processes live in it: move
    # them to a child first (docs/TESTING.md), as systemd does in one.
    @unittest.skipUnless(os.environ.get("SLPAM_E2E_LIMITS") == "1",
                         "SLPAM_E2E_LIMITS=1 with a slinit-logind newer than 4.8.0")
    def test_the_limits_are_in_the_session_cgroup(self):
        proc, held = self.paused_login(["systemd.memory_max=200M", "systemd.tasks_max=50",
                                        "systemd.io_weight=300", "systemd.cpu_weight=idle"], "tty7")
        sid = held.env["XDG_SESSION_ID"]
        scope = "/sys/fs/cgroup/" + sid

        def read(name):
            with open(os.path.join(scope, name)) as f:
                return f.read().strip()

        try:
            self.assertEqual(read("memory.max"), str(200 << 20))
            self.assertEqual(read("pids.max"), "50")
            self.assertEqual(read("cpu.idle"), "1")
            # io.weight needs a block device with the io controller; a
            # container may have none. memory.max above shows the move out
            # of the root cgroup worked.
            if os.path.exists(os.path.join(scope, "io.weight")):
                self.assertEqual(read("io.weight").splitlines()[0], "default 300")
        finally:
            self.resume(proc)

    @unittest.skipUnless(os.environ.get("SLPAM_E2E_LIMITS") == "1",
                         "SLPAM_E2E_LIMITS=1 with a slinit-logind newer than 4.8.0")
    def test_a_session_ends_when_its_run_time_is_up(self):
        proc, held = self.paused_login(["systemd.runtime_max_sec=1"], "tty8")
        sid = held.env["XDG_SESSION_ID"]
        try:
            self.assertTrue(self.wait_gone(sid, seconds=10),
                            "the session outlived its RuntimeMaxUSec")
        finally:
            self.resume(proc)


@unittest.skipIf(real_daemon_missing(ELOGIND, "SLPAM_E2E_ELOGIND"),
                 real_daemon_missing(ELOGIND, "SLPAM_E2E_ELOGIND") or "")
class Elogind(RealDaemon, Case):
    COMMAND = [ELOGIND]
    NEW_CLASSES = False


class Varlink(Case):
    """io.systemd.Login over Varlink first, as pam_systemd registers a
    session, and D-Bus when there is no Varlink service or it cannot carry
    what the session needs. The mock's Varlink sessions are c9 and its
    D-Bus ones c7, so each test can tell which path a login took."""

    def test_registers_over_varlink(self):
        r = self.login(varlink="ok")
        self.assertEqual((r.status, r.opened, r.closed), (0, PAM_SUCCESS, PAM_SUCCESS))
        create, = r.called("varlink.CreateSession")
        p = create["parameters"]
        self.assertEqual((p["UID"], p["Type"], p["Class"], p["TTY"], p["Service"], p["Remote"]),
                         (os.getuid(), "tty", CONSOLE_CLASS.replace("-", "_"), "tty3", "svc", False))
        self.assertNotIn("ExtraDeviceAccess", p)
        self.assertNotIn("Desktop", p, "an empty string was sent")
        self.assertEqual(r.called("CreateSessionWithPIDFD"), [], "D-Bus was used as well")
        self.assertEqual(r.env["XDG_SESSION_ID"], "c9")
        self.assertEqual((r.env["XDG_SEAT"], r.env["XDG_VTNR"]), ("seat0", "3"))
        self.assertEqual(r.env["XDG_RUNTIME_DIR"], self.runtime)
        self.assertEqual(r.env["XDG_SESSION_CLASS"], CONSOLE_CLASS)

    def test_the_leader_is_named_by_pid_pidfd_id_and_boot(self):
        r = self.login(varlink="ok")
        create, = r.called("varlink.CreateSession")
        self.assertGreater(create["leader"], 1)
        self.assertNotEqual(create["leader"], os.getpid())
        if "pidfd_ok" not in create:
            self.skipTest("no pidfs on this kernel: the pid alone is sent")
        self.assertTrue(create["pidfd_ok"], "pidfdId is not the inode of a pidfd for the leader")
        self.assertTrue(create["boot_ok"], "bootId is not this boot's")

    def test_released_over_varlink_at_close(self):
        r = self.login(varlink="ok")
        self.assertEqual([c["id"] for c in r.called("varlink.ReleaseSession")], ["c9"])
        self.assertEqual(r.called("ReleaseSession"), [], "released over D-Bus too")

    def test_release_falls_back_to_dbus_when_varlink_has_no_such_method(self):
        r = self.login(varlink="norelease")
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        self.assertEqual([c["id"] for c in r.called("varlink.ReleaseSession")], ["c9"])
        self.assertEqual([c["id"] for c in r.called("ReleaseSession")], ["c9"])

    @unittest.skipUnless(os.getuid() == 0, "the mock listens as another user")
    def test_a_socket_another_user_listens_on_is_not_used(self):
        # What answers there would name the session and the VT of the login.
        r = self.login(varlink="notroot", capture_log=True)
        self.assertEqual(r.called("varlink.CreateSession"), [], "the login was described to another user")
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        self.assertEqual(r.env["XDG_SESSION_ID"], "c7")
        self.assertEqual(len(r.called("ReleaseSession")), 1)
        self.assertIn("is served by uid 65534, not by root, using D-Bus", r.log)
        self.assertEqual(len(set(r.fds)), 1, "fds leaked: %s" % r.fds)

    def test_no_socket_is_dbus(self):
        # The control: released slinit-logind (4.10.0 and before) has no socket.
        r = self.login()
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(r.called("varlink.CreateSession"), [])
        self.assertEqual(len(r.called("CreateSessionWithPIDFD")), 1)
        self.assertEqual(r.env["XDG_SESSION_ID"], "c7")
        self.assertEqual([c["id"] for c in r.called("ReleaseSession")], ["c7"])

    def test_no_such_method_is_dbus(self):
        r = self.login(varlink="nomethod")
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(len(r.called("varlink.CreateSession")), 1)
        self.assertEqual(r.env["XDG_SESSION_ID"], "c7")
        # Created over D-Bus, released over D-Bus only.
        self.assertEqual(r.called("varlink.ReleaseSession"), [])
        self.assertEqual([c["id"] for c in r.called("ReleaseSession")], ["c7"])

    def test_resource_limits_go_over_dbus(self):
        # io.systemd.Login has no properties; pam_systemd uses D-Bus then too.
        r = self.login(varlink="ok", data=["systemd.tasks_max=50"])
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(r.called("varlink.CreateSession"), [])
        create, = r.called("CreateSessionWithPIDFD")
        self.assertEqual(create["properties"], {"TasksMax": ["t", 50]})
        self.assertEqual(r.env["XDG_SESSION_ID"], "c7")

    def test_already_in_a_session_is_success_with_nothing_opened(self):
        r = self.login(varlink="busy")
        self.assertEqual((r.status, r.opened, r.closed), (0, PAM_SUCCESS, PAM_SUCCESS))
        self.assertNotIn("XDG_SESSION_ID", r.env)
        self.assertNotIn("XDG_RUNTIME_DIR", r.env)
        self.assertEqual(r.called("CreateSessionWithPIDFD"), [], "asked D-Bus after Varlink said no")
        self.assertEqual(r.called("varlink.ReleaseSession") + r.called("ReleaseSession"), [])

    def test_a_vt_another_session_holds_is_success_with_nothing_opened(self):
        # Over D-Bus the daemon has one answer for this and for a caller in
        # a session (SessionBusy), over Varlink two. The login must not
        # depend on which way it was asked.
        r = self.login(varlink="vttaken", capture_log=True)
        self.assertEqual((r.status, r.opened, r.closed), (0, PAM_SUCCESS, PAM_SUCCESS))
        self.assertNotIn("XDG_SESSION_ID", r.env)
        self.assertNotIn("XDG_RUNTIME_DIR", r.env)
        self.assertIn("not creating a session: io.systemd.Login.VirtualTerminalAlreadyTaken", r.log)
        self.assertEqual([c["call"] for c in r.calls], ["varlink.CreateSession"])

    def test_a_refusal_fails_the_login_without_trying_dbus(self):
        r = self.login(varlink="denied")
        self.assertEqual(r.status, 0)
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertNotIn("XDG_SESSION_ID", r.env)
        self.assertEqual(r.called("CreateSessionWithPIDFD"), [])

    def test_a_class_the_daemon_does_not_know_falls_back(self):
        r = self.login(varlink="oldclasses", pamenv=["XDG_SESSION_CLASS=user", "XDG_SESSION_INCOMPLETE=yes"])
        self.assertEqual(r.opened, PAM_SUCCESS)
        classes = [c["parameters"]["Class"] for c in r.called("varlink.CreateSession")]
        self.assertEqual(classes, ["user_incomplete", "user"])
        self.assertEqual(r.env["XDG_SESSION_CLASS"], "user")
        self.assertEqual(r.env["XDG_SESSION_ID"], "c9")
        self.assertEqual(r.called("CreateSessionWithPIDFD"), [])

    def test_extra_device_access_is_sent(self):
        # udev xaccess ids, split at ':' as pam_systemd splits them, sent as given.
        r = self.login(varlink="strictdevices", pamenv=["XDG_SESSION_EXTRA_DEVICE_ACCESS=render::webcam"])
        self.assertEqual(r.opened, PAM_SUCCESS)
        create, = r.called("varlink.CreateSession")
        self.assertEqual(create["parameters"]["ExtraDeviceAccess"], ["render", "webcam"])
        self.assertEqual(r.env["XDG_SESSION_EXTRA_DEVICE_ACCESS"], "render::webcam")

    def test_a_device_list_that_is_not_text_is_not_sent(self):
        for value in (b"vid\neo", b"vid\xffeo"):
            r = self.login(varlink="ok", pamenv=[b"XDG_SESSION_EXTRA_DEVICE_ACCESS=" + value])
            self.assertEqual((r.status, r.opened), (0, PAM_SUCCESS))
            self.assertNotIn("ExtraDeviceAccess", r.called("varlink.CreateSession")[0]["parameters"])

    def test_a_refused_device_list_does_not_cost_the_session(self):
        # pam_systemd fails the login here; the list is an extra, and may
        # come from a lax stack: the session is registered without it.
        r = self.login(varlink="strictdevices", pamenv=["XDG_SESSION_EXTRA_DEVICE_ACCESS=render:/dev/video0"])
        self.assertEqual(r.opened, PAM_SUCCESS)
        calls = r.called("varlink.CreateSession")
        self.assertEqual([c["parameters"].get("ExtraDeviceAccess") for c in calls],
                         [["render", "/dev/video0"], None])
        self.assertEqual(r.env["XDG_SESSION_ID"], "c9")
        self.assertEqual(r.env["XDG_SESSION_EXTRA_DEVICE_ACCESS"], "render:/dev/video0")
        self.assertEqual(r.called("CreateSessionWithPIDFD"), [])

    def test_strings_are_escaped(self):
        r = self.login(varlink="ok", tty=None, args=["--rhost", "a\"b\\c"])
        create, = r.called("varlink.CreateSession")
        self.assertEqual(create["parameters"]["RemoteHost"], "a\"b\\c")
        self.assertTrue(create["parameters"]["Remote"])

    def test_a_daemon_that_never_answers_holds_the_login_25_seconds_at_most(self):
        # After the call has gone out the daemon may have created the
        # session: no retry over D-Bus, which could make a second one.
        r = self.login(varlink="silent")
        self.assertEqual(r.status, 0)
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(r.called("CreateSessionWithPIDFD"), [])
        self.assertGreater(r.seconds, 24, "gave up before the deadline")
        self.assertLess(r.seconds, 35, "the login waited %.1f s on a daemon that never answered" % r.seconds)

    def test_a_connection_closed_without_an_answer_fails_the_login(self):
        r = self.login(varlink="eof")
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(r.called("CreateSessionWithPIDFD"), [])

    def test_a_call_the_daemon_never_read_is_dbus(self):
        # A login daemon that is killed while a login waits in its
        # queue: the kernel says the call went unread (ECONNRESET), so it
        # cannot have created a session, and D-Bus cannot create a second.
        # This one stays, as slinit-logind does when it is at its limit of
        # connections: D-Bus at once, not after a wait for its successor.
        r = self.login(varlink="unread", capture_log=True)
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        self.assertEqual(r.called("varlink.CreateSession"), [])
        self.assertEqual(len(r.called("CreateSessionWithPIDFD")), 1)
        # The second time it does this it has not gone, and is not tried again.
        self.assertEqual(r.connects.count(BUS.varlink), 2)
        self.assertEqual(r.env["XDG_SESSION_ID"], "c7")
        self.assertLess(r.seconds, 5)

    def test_a_login_in_the_queue_of_a_daemon_that_restarts_gets_its_session(self):
        # The process that had the socket has the bus name too, so there is
        # nobody on D-Bus either until the next one is up. "stops" keeps
        # the name a little longer than the socket: a call to it is lost.
        for mode in ("dies", "stops"):
            for delay in (0, 1):
                with self.subTest(mode, delay=delay):
                    r = self.login(varlink=mode, then=(delay, "ok"))
                    self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
                    creates = [c["call"] for c in r.calls if "CreateSession" in c["call"]]
                    self.assertEqual(creates, ["varlink.CreateSession"], "not registered exactly once")
                    self.assertEqual(r.env["XDG_SESSION_ID"], "c9")
                    self.assertEqual([c["id"] for c in r.called("varlink.ReleaseSession")], ["c9"])
                    self.assertEqual(len(set(r.fds)), 1, "fds leaked: %s" % r.fds)

    def test_the_daemon_that_comes_back_may_have_no_varlink(self):
        for mode in ("dies", "stops"):
            with self.subTest(mode):
                r = self.login(varlink=mode, then=(0, None), capture_log=True)
                self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
                # A look at the bus is a second at most, whatever is asked.
                asked = [ms for name, ms in r.timeouts if name == "GetConnectionUnixProcessID"]
                self.assertTrue(asked)
                for ms in asked:
                    self.assertTrue(0 < ms <= 1000, asked)
                self.assertEqual([c["call"] for c in r.calls], ["CreateSessionWithPIDFD", "ReleaseSession"])
                self.assertLess(r.seconds, 7, "waited for a Varlink socket with the daemon there")
                self.assertEqual(len(set(r.fds)), 1, "fds leaked: %s" % r.fds)

    def test_a_daemon_that_comes_back_at_the_last_moment_is_found(self):
        # Without Varlink only a look at the bus finds it, and the looks
        # are a second apart, at a moment each process has for itself. The
        # last one is 150 to 300 ms before the end of the eight seconds.
        # Eight logins: one in three has a look so late by chance.
        for _ in range(8):
            r = self.login(varlink="dies", then=(0, None), own_clock=7.65)
            self.assertEqual(r.opened, PAM_SUCCESS, "gave up with a daemon on the bus")
            self.assertEqual(r.env["XDG_SESSION_ID"], "c7")

    def test_a_call_the_next_daemon_read_is_not_made_a_third_time(self):
        r = self.login(varlink="dies", then=(0, "eof"))
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertEqual([c["call"] for c in r.calls], ["varlink.CreateSession"])

    def test_a_call_lost_late_is_not_made_again(self):
        # Four of the first call's 25 seconds are left. A daemon that took
        # longer than that would register a session the module no longer
        # waits for, and nobody would release it.
        r = self.login(varlink="dieslate", then=(0, "ok"), capture_log=True)
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(r.calls, [])
        self.assertLess(r.seconds, 24)
        self.assertIn("too late to wait long enough for another one", r.log)
        self.assertNotIn("no login daemon took the call again", r.log)

    def test_a_daemon_that_only_closes_its_socket_is_asked_over_dbus(self):
        # The bus name's owner is the process that left the call unread,
        # which a daemon on its way out is too, for a moment.
        r = self.login(varlink="closes")
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        self.assertEqual(r.env["XDG_SESSION_ID"], "c7")
        self.assertGreater(r.seconds, 2)
        self.assertLess(r.seconds, 7)

    def test_a_daemon_that_does_not_come_back_holds_the_login_eight_seconds(self):
        # Nor does a bus that hangs meanwhile make it longer.
        for stop_bus in (False, True):
            with self.subTest(stop_bus=stop_bus):
                r = self.login(varlink="dies", stop_bus=stop_bus)
                self.assertEqual(r.status, 0)
                self.assertNotEqual(r.opened, PAM_SUCCESS)
                self.assertGreater(r.seconds, 7)
                self.assertLess(r.seconds, 9.5)
        # The next login finds a socket nobody listens on, or none, and
        # waits for nothing.
        for left in (True, False):
            with self.subTest("stale socket" if left else "no socket"):
                r = self.login(mode="none", stale_varlink=left)
                self.assertNotEqual(r.opened, PAM_SUCCESS)
                self.assertLess(r.seconds, 4, "a login waited for a daemon that is not there")

    def test_a_release_the_daemon_never_read_is_dbus(self):
        r = self.login(varlink="unreadrelease")
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        self.assertEqual([c["id"] for c in r.called("ReleaseSession")], ["c9"])

    def test_a_reply_in_pieces_is_one_reply(self):
        r = self.login(varlink="drip")
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        self.assertEqual(r.env["XDG_SESSION_ID"], "c9")

    def test_a_daemon_that_never_finishes_its_answer_is_held_to_the_deadline(self):
        # A byte now and then must not start the 25 seconds again.
        r = self.login(varlink="trickle")
        self.assertEqual(r.status, 0)
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(r.called("CreateSessionWithPIDFD"), [])
        self.assertGreater(r.seconds, 24, "gave up before the deadline")
        self.assertLess(r.seconds, 35, "each byte bought the daemon more time: %.1f s" % r.seconds)

    def test_a_reply_that_is_not_json_fails_the_login(self):
        r = self.login(varlink="garbage")
        self.assertEqual(r.status, 0)
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(r.called("CreateSessionWithPIDFD"), [])

    def test_a_reply_too_large_fails_the_login(self):
        r = self.login(varlink="huge")
        self.assertEqual(r.status, 0)
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertLess(r.seconds, 10)

    def test_a_session_id_that_is_not_one_fails_the_login(self):
        self.bad_ids("varlink.ReleaseSession", varlink="badid")

    def test_a_session_whose_reply_cannot_be_used_is_released(self):
        r = self.login(varlink="badruntime")
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertEqual([c["id"] for c in r.called("varlink.ReleaseSession")], ["c9"])

    def test_a_session_whose_reply_cannot_be_used_is_released_over_dbus_too(self):
        # As at logout: a daemon with no ReleaseSession on its socket.
        r = self.login(varlink="badruntimenorelease", capture_log=True)
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertEqual([c["id"] for c in r.called("ReleaseSession")], ["c9"])
        self.assertNotIn("not released", r.log)
        self.assertEqual(len(set(r.fds)), 1, "fds leaked: %s" % r.fds)

    def test_a_session_that_cannot_be_released_is_logged(self):
        r = self.login(mode="norelease", varlink="badruntimenorelease", capture_log=True)
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertIn("session 'c9' was not released", r.log)

    def test_a_full_listen_queue_is_dbus_at_once(self):
        # Nothing was sent, so nothing can have been created: D-Bus is safe.
        r = self.login(varlink="queuefull")
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(r.env["XDG_SESSION_ID"], "c7")
        self.assertLess(r.seconds, 10)

    def test_no_file_descriptor_is_left_open(self):
        for mode in ("ok", "busy", "nomethod", "garbage", "eof", "huge", "unread", "fds"):
            r = self.login(varlink=mode)
            before, opened, closed = r.fds
            self.assertEqual((opened, closed), (before, before), "fds leaked with %s" % mode)

    def test_descriptors_on_the_reply_do_not_fail_the_login(self):
        r = self.login(varlink="fds", capture_log=True)
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        self.assertEqual(r.env["XDG_SESSION_ID"], "c9")
        self.assertNotIn("pam_slinit", r.log)

    def test_the_modules_own_sockets_refuse_descriptors(self):
        # Every socket the module makes itself, in one login: the X
        # server's, io.systemd.Login's (which has no such method here, so
        # that the login goes on to D-Bus) and the bus probe's. What is
        # checked is that SO_PASSRIGHTS is turned off before connect(),
        # whether or not this kernel has it: tests/test_unixsock.c shows
        # what it does on one that has.
        display = 7393
        listener = socket.socket(socket.AF_UNIX)
        try:
            listener.bind("\0/tmp/.X11-unix/X%d" % display)
        except OSError:
            self.skipTest("display :%d is taken" % display)
        self.addCleanup(listener.close)
        listener.listen(4)
        sockets = os.path.join(self.dir, "sockets")
        r = self.login(tty=":%d" % display, varlink="nomethod", capture_log=True,
                       environ={"SLPAM_SOCKETS": sockets})
        self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
        self.assertEqual(r.env["XDG_SESSION_ID"], "c7")
        self.assertNotIn("pam_slinit", r.log)
        with open(sockets) as f:
            seen = [line.split() for line in f]
        bus = "@" + BUS.address.split("=", 1)[1]
        for path in ("@/tmp/.X11-unix/X%d" % display, BUS.varlink):
            how = [h for h, p in seen if p == path]
            self.assertTrue(how, "no connection to %s was seen: %s" % (path, seen))
            self.assertEqual(set(how), {"refuses"}, path)
        # The probe, then libdbus's own socket, which the session fd comes over.
        self.assertEqual([h for h, p in seen if p == bus][:2], ["refuses", "accepts"], seen)


class Credentials(Case):
    def test_shell_credentials_become_variables(self):
        creds = os.path.join(self.dir, "creds")
        os.makedirs(creds)
        with open(os.path.join(creds, "shell.prompt.prefix"), "w") as f:
            f.write("[box] ")
        with open(os.path.join(creds, "shell.welcome"), "wb") as f:
            f.write(b"hello\0there")      # cannot be a variable: left out
        os.symlink("/etc/passwd", os.path.join(creds, "shell.prompt.suffix"))
        r = self.login(environ={"CREDENTIALS_DIRECTORY": creds})
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(r.env["SHELL_PROMPT_PREFIX"], "[box] ")
        self.assertNotIn("SHELL_WELCOME", r.env)
        self.assertNotIn("SHELL_PROMPT_SUFFIX", r.env, "a symlink in the credentials directory was followed")

    def test_what_is_not_a_credential(self):
        # An empty one, and a directory by the name of one.
        creds = os.path.join(self.dir, "creds")
        os.makedirs(os.path.join(creds, "shell.welcome"))
        open(os.path.join(creds, "shell.prompt.prefix"), "w").close()
        with open(os.path.join(creds, "shell.prompt.suffix"), "w") as f:
            f.write("$ ")
        r = self.login(environ={"CREDENTIALS_DIRECTORY": creds}, options="debug", capture_log=True)
        self.assertEqual(r.env["SHELL_PROMPT_SUFFIX"], "$ ")
        self.assertNotIn("SHELL_PROMPT_PREFIX", r.env)
        self.assertNotIn("SHELL_WELCOME", r.env)
        self.assertIn("ignoring credential shell.prompt.prefix", r.log)
        self.assertIn("ignoring credential shell.welcome: not a file", r.log)
        # Nor is a directory that is not named from the root.
        r = self.login(environ={"CREDENTIALS_DIRECTORY": os.path.relpath(creds)})
        self.assertNotIn("SHELL_PROMPT_SUFFIX", r.env)

    def test_a_set_user_id_program_does_not_take_the_users_word(self):
        # su and sudo: whoever runs one chose its environment.
        creds = os.path.join(self.dir, "creds")
        os.makedirs(creds)
        with open(os.path.join(creds, "shell.welcome"), "w") as f:
            f.write("hello")
        environ = {"CREDENTIALS_DIRECTORY": creds, "XDG_SESSION_DESKTOP": "planted"}
        for secure in ({}, {"SLPAM_SECURE": "1"}):
            r = self.login(environ=dict(environ, **secure), capture_log=True)
            self.assertEqual(r.opened, PAM_SUCCESS)
            create, = r.called("CreateSessionWithPIDFD")
            self.assertEqual((r.env.get("SHELL_WELCOME"), create["desktop"]),
                             (None, "") if secure else ("hello", "planted"))

    def test_a_credential_is_64_kib_at_most(self):
        creds = os.path.join(self.dir, "creds")
        os.makedirs(creds)
        with open(os.path.join(creds, "shell.welcome"), "w") as f:
            f.write("x" * 70000)
        r = self.login(environ={"CREDENTIALS_DIRECTORY": creds})
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertEqual(len(r.env["SHELL_WELCOME"]), 65536)

    def test_a_fifo_among_the_credentials_does_not_hold_the_login(self):
        creds = os.path.join(self.dir, "creds")
        os.makedirs(creds)
        os.mkfifo(os.path.join(creds, "shell.welcome"))
        with open(os.path.join(creds, "shell.prompt.prefix"), "w") as f:
            f.write("[box] ")
        r = self.login(environ={"CREDENTIALS_DIRECTORY": creds})
        self.assertEqual(r.opened, PAM_SUCCESS)
        self.assertLess(r.seconds, 10, "the login waited on a FIFO")
        self.assertNotIn("SHELL_WELCOME", r.env)
        self.assertEqual(r.env["SHELL_PROMPT_PREFIX"], "[box] ")

    def test_no_credentials_directory(self):
        r = self.login()
        self.assertNotIn("SHELL_PROMPT_PREFIX", r.env)


class FailedCalls(Case):
    """A call of the module's that fails for want of memory or of a file
    descriptor (faults.c), where that once left a session behind. All of
    them on every path: Faults, below."""

    def each(self, call, check, **how):
        """A login for every call of that name with that one failing, and check() on it."""
        for n in range(1, 1000):
            r = self.login(fault_at=n, fault_call=call, capture_log=True, **how)
            if not r.faults:
                self.assertGreater(n, 1, "the module never calls %s" % call)
                return
            with self.subTest(call=call, n=n, **how):
                check(r)

    def test_memory_runs_out_while_a_varlink_reply_is_read(self):
        # The reply is read again: it is all there is to know the session by.
        for varlink in ("ok", "badruntime"):
            for call in ("malloc", "realloc", "strdup"):
                self.each(call, self.released, varlink=varlink)


    def test_a_session_varlink_cannot_release_is_released_over_dbus(self):
        # The first socket is CreateSession's, the second ReleaseSession's.
        r = self.login(varlink="badruntime", fault_at=2, fault_call="socket")
        self.assertEqual(r.faults, ["socket"])
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertEqual([c["id"] for c in r.called("ReleaseSession")], ["c9"])


    def test_a_dbus_reply_whose_fd_cannot_be_taken(self):
        # dbus_message_get_args() duplicates the fd, and fails when the
        # process has no more to give.
        self.each("dbus_message_get_args", self.released)
        # A session that existed before is not this login's to end.
        self.each("dbus_message_get_args", lambda r: self.assertEqual(r.called("ReleaseSession"), []),
                  mode="fifoexisting")


    def test_memory_runs_out_for_the_release_itself(self):
        for call in ("dbus_message_append_args", "dbus_connection_send_with_reply"):
            self.each(call, self.released, mode="badid", mock_env={"MOCK_ID": "c-7"})


class MarkerFaults(Case):
    each = FailedCalls.each

    def test_a_terminal_that_cannot_be_opened_again_is_let_go(self):
        def check(r):
            self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
            self.assertEqual(r.fds[2], r.fds[0], "fds before, open and closed: %s" % r.fds)

        self.each("open", check, on_pty=True)


class RefusedCapabilities(Case):
    """An ambient set some of which the kernel refuses: what is logged, and what comes of the rest."""

    def test_the_first_refusal_is_logged(self):
        if os.geteuid() != 0:
            self.skipTest("changing capability sets needs root")
        chown, kill, setpcap = 0, 5, 8
        base = self.login().caps
        if not all(base["CapBnd"] >> b & 1 for b in (chown, kill, setpcap)):
            self.skipTest("the bounding set is reduced already")
        self.assertEqual(base["CapInh"], 0)
        refused = "cannot set the ambient capabilities, ignoring: Operation not permitted"
        # What the process is like, the line's set, the sets that come of it, and whether it is logged.
        for data, line, inh, amb, logged in (
                (["unpermit=0"], "0,5", 1 << kill, 1 << kill, True),
                (["unpermit=0", "unpermit=8"], "0,5", 1 << kill, 1 << kill, True),
                (["securebits=64"], "5", 1 << kill, 0, True),
                # Ambient already: there is nothing to raise, and so to refuse.
                (["ambient=5", "securebits=64"], "5", 1 << kill, 1 << kill, False),
                ([], "0,5", 1 << chown | 1 << kill, 1 << chown | 1 << kill, False)):
            with self.subTest(data=data, line=line):
                r = self.login(options="default-capability-ambient-set=" + line, data=data, capture_log=True)
                self.assertEqual((r.opened, r.closed), (PAM_SUCCESS, PAM_SUCCESS))
                self.assertEqual("%#x %#x" % (r.caps["CapInh"], r.caps["CapAmb"]), "%#x %#x" % (inh, amb))
                self.assertEqual(refused in r.log, logged, r.log)


class UnreadableReply(Case):
    """A CreateSession reply over D-Bus that dbus_message_get_args() does not take apart."""

    each = FailedCalls.each

    def test_a_reply_of_another_signature_is_left_alone(self):
        # It does not say whether the session was there before.
        r = self.login(mode="othersignature", capture_log=True)
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertIn("cannot parse the CreateSession reply", r.log)
        self.assertEqual(r.called("ReleaseSession"), [])

    def test_an_id_that_means_another_session_is_never_sent(self):
        for bad in ("self", "auto", ""):
            released = []
            self.each("dbus_message_get_args", lambda r: released.extend(r.called("ReleaseSession")),
                      mode="badid", mock_env={"MOCK_ID": bad})
            self.assertEqual(released, [], "session id %r" % bad)


class RefusedRelease(Case):
    """ReleaseSession answered with an error: it was sent, and is not sent again."""

    def test_a_release_the_daemon_refuses_is_not_repeated(self):
        for mode, left in (("norelease", ["c7"]), ("nomem", ["c7"]), ("nomemgone", [])):
            with self.subTest(mode=mode, at="logout"):
                r = self.login(mode=mode, capture_log=True)
                self.assertEqual(r.opened, PAM_SUCCESS)
                self.assertNotEqual(r.closed, PAM_SUCCESS)
                self.assertEqual(len(r.called("ReleaseSession")), 1)
                self.assertEqual(r.left, left)
                self.assertIn("ReleaseSession c7 failed: ", r.log)
            with self.subTest(mode=mode, at="a failed login"):
                r = self.login(mode=mode, varlink="badruntimenorelease")
                self.assertNotEqual(r.opened, PAM_SUCCESS)
                self.assertEqual(len(r.called("ReleaseSession")), 1)


class Stopped(Case):
    """A login process that did not run while the reply came, until the time to wait was over."""

    def stopped(self, method):
        for at in ("polled", "sent"):
            with self.subTest(at=at):
                r = self.login(capture_log=True, environ={"SLPAM_STOPPED": "%s:%s" % (at, method)})
                self.assertEqual((r.status, r.opened, r.closed), (0, PAM_SUCCESS, PAM_SUCCESS), r.log)
                self.assertEqual([c["call"] for c in r.calls], ["CreateSessionWithPIDFD", "ReleaseSession"])
                self.assertEqual(r.left, [])
                self.assertEqual(len(set(r.fds)), 1, "fds leaked: %s" % r.fds)

    def test_a_session_made_meanwhile_is_the_logins(self):
        self.stopped("CreateSessionWithPIDFD")

    def test_a_session_released_meanwhile_is_released(self):
        self.stopped("ReleaseSession")

    def test_the_same_over_varlink(self):
        # poll() is ended by a signal the process handles: the kernel does
        # not start it again by itself then. unsent: before the call is out,
        # when giving up is no loss but the wrong thing to say of the daemon.
        for at in ("interrupted", "unsent"):
            for method in ("CreateSession", "ReleaseSession"):
                with self.subTest(at=at, method=method):
                    r = self.login(varlink="ok", capture_log=True,
                                   environ={"SLPAM_STOPPED": "%s:io.systemd.Login.%s" % (at, method)})
                    self.assertEqual((r.status, r.opened, r.closed, r.left), (0, PAM_SUCCESS, PAM_SUCCESS, []),
                                     r.log)
                    self.assertEqual([c["call"] for c in r.calls],
                                     ["varlink.CreateSession", "varlink.ReleaseSession"])
                    self.assertEqual(len(set(r.fds)), 1, "fds leaked: %s" % r.fds)


class Descriptors(Case):
    """Logins of a process with hardly a file descriptor left to have."""

    @real_nofile
    def test_a_login_short_of_descriptors_leaves_no_session(self):
        # libdbus drops the connection when it has no room for the fd in a
        # CreateSession reply, and the id of the session goes with it.
        how = {"dbus": {}, "no pidfd call": dict(mode="old"), "a FIFO": dict(mode="fifo"),
               "limits": dict(data=["systemd.tasks_max=5"]), "varlink": dict(varlink="ok")}
        for path, args in how.items():
            opened = []
            # The leak check at the end of the process opens a file itself.
            for n in range(4 if Memory.KIND else 3, 25):
                with self.subTest(path=path, nofile=n):
                    r = self.login(capture_log=True, **dict(args, data=["nofile=%d" % n] + args.get("data", [])))
                    self.assertEqual(r.status, 0)
                    self.assertEqual(r.left, [], "opened %s, closed %s\n%s" % (r.opened, r.closed, r.log))
                    self.assertEqual("XDG_SESSION_ID" in r.env, r.opened == PAM_SUCCESS)
                    if r.opened == PAM_SUCCESS:
                        self.assertEqual(r.closed, PAM_SUCCESS, r.log)
                    opened.append(r.opened == PAM_SUCCESS)
            # Both kinds were seen, and one more descriptor never hurts.
            self.assertEqual(opened, sorted(opened), path)
            self.assertEqual((opened[0], opened[-1]), (False, True), path)

    @real_nofile
    def test_the_descriptor_for_the_reply_is_held_after_another_message_too(self):
        # A thread that takes what there is: getpw_shim.c. The spare is given
        # up for each message, and the first is a signal.
        for mode in ("ok", "signalled"):
            with self.subTest(mode=mode):
                r = self.login(mode=mode, data=["nofile=20"], capture_log=True,
                               environ={"SLPAM_THIEF": "CreateSessionWithPIDFD"})
                self.assertEqual((r.status, r.opened, r.closed, r.left), (0, PAM_SUCCESS, PAM_SUCCESS, []), r.log)

    def test_a_daemon_that_never_answers_on_dbus_holds_the_login_25_seconds(self):
        r = self.login(mode="silent", capture_log=True)
        self.assertEqual(r.status, 0)
        self.assertNotEqual(r.opened, PAM_SUCCESS)
        self.assertIn("CreateSession failed: no reply within 25000 ms", r.log)
        self.assertEqual(len(r.called("CreateSessionWithPIDFD")), 1)
        self.assertGreater(r.seconds, 24, "gave up before the deadline")
        self.assertLess(r.seconds, 45)
        self.assertEqual(len(set(r.fds)), 1, "fds leaked: %s" % r.fds)


class LogoutFaults(Case):
    """The connection a logout releases its session over."""

    each = FailedCalls.each

    def test_memory_runs_out_for_the_connection(self):
        for call in ("dbus_connection_open_private", "dbus_connection_send_with_reply_and_block",
                     "dbus_message_new_method_call", "dbus_message_get_args", "dbus_bus_set_unique_name"):
            self.each(call, self.released)


@unittest.skipUnless(os.environ.get("SLPAM_E2E_FAULTS") == "1", "make e2e-faults only")
class Faults(Case):
    """Every call of the module's that faults.c can fail, failed in turn, on
    each path below. The login may fail for it; what must not happen is a
    crash, a report of the sanitizers', a file descriptor left open, or a
    session the daemon goes on holding for a login that failed."""

    PATHS = {
        "varlink": dict(varlink="ok", options="inhibit=sleep"),
        "varlink, unusable reply": dict(varlink="badruntime"),
        "varlink, older classes": dict(varlink="oldclasses", pamenv=["XDG_SESSION_CLASS=user",
                                                                     "XDG_SESSION_INCOMPLETE=yes"]),
        "dbus": dict(mode="seat", options="inhibit=sleep debug",
                     data=["systemd.tasks_max=5", "systemd.memory_max=1G"]),
        "dbus, bad id": dict(mode="badid", mock_env={"MOCK_ID": "c-7"}),
        "dbus, no pidfd call": dict(mode="old", data=["systemd.tasks_max=5"]),
        "dbus, no limits": dict(mode="noprops", data=["systemd.tasks_max=5"]),
        "dbus, older classes": dict(mode="noincomplete", pamenv=["XDG_SESSION_CLASS=user",
                                                                 "XDG_SESSION_INCOMPLETE=yes"]),
        "session FIFO": dict(mode="fifo"),
        "area": dict(options="area=work", fake_home=True,
                     pamenv=["XDG_SESSION_EXTRA_DEVICE_ACCESS=a:b"]),
        "terminal": dict(on_pty=True),
    }

    def setUp(self):
        super().setUp()
        d = os.path.join(USERDB, "etc", "userdb")
        os.makedirs(d, exist_ok=True)
        path = os.path.join(d, USER + ".user")
        self.addCleanup(os.unlink, path)
        with open(path, "w") as f:
            json.dump({"userName": USER, "uid": os.getuid(), "umask": 0o027, "niceLevel": 1,
                       "environment": ["EDITOR=vi", "PAGER=less"], "emailAddress": "a@example.org",
                       "timeZone": "UTC", "preferredLanguage": "C.UTF-8", "additionalLanguages": ["C"],
                       "perMachine": [{"matchHostname": "elsewhere", "umask": 7}]}, f)
        os.makedirs(os.path.join(self.home, "Areas", "work"))

    def sweep(self, fault_on, check):
        total = 0
        for path, how in self.PATHS.items():
            for n in range(1, 1000):
                shutil.rmtree(os.path.join(self.runtime, "Areas"), ignore_errors=True)
                r = self.login(fault_at=n, fault_on=fault_on, capture_log=True, **how)
                found = Memory.take_reports()
                if not r.faults:
                    break
                total += 1
                with self.subTest(path=path, n=n, failed=r.faults[0]):
                    self.assertEqual(found, "")
                    self.assertEqual(r.status, 0, "the login process did not survive")
                    before, opened, closed = r.fds
                    self.assertEqual(closed, before, "a file descriptor was left open")
                    if r.opened != PAM_SUCCESS:
                        self.assertEqual(opened, before, "a failed login left a file descriptor open")
                    check(r)
            self.assertGreater(n, 20, "%s: hardly a call failed, so this tests nothing" % path)
        print("%d faults" % total, end=" ", flush=True)

    def test_one_call_fails(self):
        self.sweep(False, self.released)

    def test_every_call_fails_from_one_on(self):
        # Without memory a session cannot be released either: it ends with
        # the login process.
        self.sweep(True, lambda r: None)


if __name__ == "__main__":
    # A user record others may write is refused, and umask 002 would write
    # the tests' own that way.
    os.umask(0o022)
    unittest.main(verbosity=2)
