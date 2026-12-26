#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""How long pam_slinit.so holds a login: `make bench`.

Logs in BENCH_N times (500) for each path through the module and prints
what pam_open_session() and pam_close_session() took, in microseconds of
wall time and of the login process's own CPU time. Every login is a process
of its own (tests/e2e/pamapp.c --bench), so the first use of libdbus is in
the numbers, as it is in a real login; loading the module is not, that is
pam_start()'s. A real dbus-daemon carries the D-Bus paths, and
tests/bench/responder.c answers for the login daemon with constants: what a
real one needs to make a session comes on top.

All paths are run BENCH_RUNS times (3), in turn, so that a machine that is
busy for a while is seen as a spread between the runs and not as a slower
path. The p50 of each run is printed; a difference between two paths, or
two versions, that is not larger than the spread of these says nothing.

    BENCH_N, BENCH_RUNS   as above
    BENCH_ONLY            only the paths whose names contain this
    BENCH_AGAINST         another checkout of slpam: its module is measured
                          too, in turn with this one, as "base"

Run it where nothing else logs in: "debug" writes to /dev/log. In a
container without one it is made for the run; "debug" is left out if it
cannot be. Not a test: it fails only when a login does.
"""

import importlib.util
import json
import os
import pty
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("e2e", os.path.join(os.path.dirname(HERE), "e2e", "run.py"))
e2e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e2e)

N = int(os.environ.get("BENCH_N", 500))
RUNS = int(os.environ.get("BENCH_RUNS", 3))
ONLY = os.environ.get("BENCH_ONLY", "")
AGAINST = os.environ.get("BENCH_AGAINST", "")
WARM = 20       # logins at the start of each run that are not counted

# What an administrator might write: every kind of field the module applies.
RECORD = {"userName": e2e.USER, "uid": os.getuid(), "disposition": "regular", "umask": 0o27,
          "environment": ["EDITOR=vi", "PAGER=less"], "emailAddress": "user@example.com",
          "timeZone": "UTC", "preferredLanguage": "C.UTF-8",
          "resourceLimits": {"RLIMIT_CORE": {"cur": 0, "max": 0}}}

# name: (Varlink socket, module arguments, user record, stdout a terminal)
PATHS = {
    "varlink": (True, "", False, False),
    "varlink record": (True, "", True, False),
    "varlink terminal": (True, "", False, True),
    "varlink debug": (True, "debug", False, False),
    "varlink caps": (True, "default-capability-bounding-set=~CAP_SYS_BOOT", False, False),
    "dbus": (False, "", False, False),
    "dbus record": (False, "", True, False),
    "dbus debug": (False, "debug", False, False),
    "dbus inhibit": (False, "inhibit=sleep", False, False),
    "none": (True, "class=none", False, False),
    "none record": (True, "class=none", True, False),
}


def dev_log():
    """Something behind /dev/log that takes the messages, or None if it cannot be had."""
    if os.path.lexists("/dev/log"):
        return True
    sink = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        sink.bind("/dev/log")
    except OSError:
        sink.close()
        return None

    def drain():
        while sink.recv(65536) != b"stop":
            pass

    threading.Thread(target=drain, daemon=True).start()
    return sink


def percentile(values, p):
    return sorted(values)[min(len(values) - 1, int(len(values) * p / 100))]


class Bench:
    def __init__(self, bus, directory):
        self.bus, self.dir = bus, directory
        self.modules = {"": bus.module}
        if AGAINST:
            self.modules["base"] = os.path.join(e2e.BUILD, "pam_slinit_base.so")
            e2e.run(os.environ.get("MAKE", "make"), "-B", "-s", "-C", AGAINST,
                    "MODULE=" + self.modules["base"], "SYSTEM_BUS_ADDRESS=" + bus.address,
                    "USERDB_ROOT=" + e2e.USERDB, "VARLINK_LOGIN_ADDRESS=" + bus.varlink,
                    self.modules["base"])
        self.responder = os.path.join(e2e.BUILD, "responder")
        flags = subprocess.run([os.environ.get("PKGCONF", "pkg-config"), "--cflags", "--libs", "dbus-1"],
                               check=True, capture_output=True, text=True).stdout.split()
        e2e.run(os.environ.get("CC", "cc"), "-O2", "-Wall", "-Wextra", os.path.join(HERE, "responder.c"),
                "-o", self.responder, *flags)
        self.runtime = os.path.join(directory, "run")
        os.makedirs(self.runtime)
        os.makedirs(os.path.join(directory, "pam.d"))
        self.record = os.path.join(e2e.USERDB, "etc", "userdb", e2e.USER + ".user")
        os.makedirs(os.path.dirname(self.record), exist_ok=True)

    def logins(self, path, module):
        varlink, options, record, terminal = PATHS[path]
        with open(os.path.join(self.dir, "pam.d", "svc"), "w") as f:
            f.write("session required %s %s\n" % (module, options))
        if os.path.exists(self.record):
            os.unlink(self.record)
        if record:
            with open(self.record, "w") as f:
                json.dump(RECORD, f)
        if os.path.lexists(self.bus.varlink):
            os.unlink(self.bus.varlink)
        daemon = subprocess.Popen([self.responder, self.bus.address, str(os.getuid()), self.runtime] +
                                  ([self.bus.varlink] if varlink else []), stdout=subprocess.PIPE)
        report = os.path.join(self.dir, "report")
        try:
            if daemon.stdout.readline() != b"ready\n":
                sys.exit("the responder did not start")
            cmd = [os.path.join(e2e.BUILD, "pamapp"), e2e.USER, os.path.join(self.dir, "pam.d"), report,
                   "--tty", "tty3", "--bench", str(WARM + N)]
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "TERM": "xterm"}
            if terminal:
                master, slave = pty.openpty()
                p = subprocess.Popen(cmd, env=env, stdin=slave, stdout=slave)
                os.close(slave)
                try:
                    while os.read(master, 65536):
                        pass
                except OSError:
                    pass        # EIO: the last login is gone
                os.close(master)
                p.wait()
            else:
                p = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        finally:
            daemon.terminate()
            daemon.wait()
            daemon.stdout.close()
        with open(report) as f:
            lines = f.read().splitlines()
        times = [[int(n) / 1000 for n in line.split()[1:]] for line in lines if line.startswith("time ")]
        if p.returncode != 0 or len(times) != WARM + N:
            sys.exit("%s: %s" % (path, lines[-1] if lines else "nothing reported"))
        return times[WARM:]


def main():
    log = dev_log()
    paths = [p for p in PATHS if ONLY in p and (log is not None or "debug" not in p)]
    if log is None:
        print("no /dev/log and none can be made: the debug paths are left out")
    results = {}
    bus = e2e.Bus()
    directory = tempfile.mkdtemp(prefix="slpam-bench-")
    try:
        bench = Bench(bus, directory)
        for _ in range(RUNS):
            for path in paths:
                for version, module in bench.modules.items():
                    results.setdefault((path, version), []).append(bench.logins(path, module))
    finally:
        shutil.rmtree(directory, ignore_errors=True)
        shutil.rmtree(e2e.USERDB, ignore_errors=True)
        bus.stop()
        if isinstance(log, socket.socket):
            os.unlink("/dev/log")
    print("%d logins, %d runs; microseconds; load average now %.1f" % (N, RUNS, os.getloadavg()[0]))
    print("%-22s %-5s %8s %8s %8s %8s %8s   %-20s %8s" %
          ("path", "", "min", "p50", "p95", "p99", "max", "p50 of each run", "CPU p50"))
    for (path, version), runs in results.items():
        for column, phase in ((2, "open"), (4, "close")):
            wall = [t[column] for r in runs for t in r]
            print("%-22s %-5s %8.0f %8.0f %8.0f %8.0f %8.0f   %-20s %8.0f" % (
                (path + (" (%s)" % version if version else ""), phase, min(wall)) +
                tuple(percentile(wall, p) for p in (50, 95, 99)) + (max(wall),) +
                (" ".join("%.0f" % percentile([t[column] for t in r], 50) for r in runs),
                 percentile([t[column + 1] for r in runs for t in r], 50))))


if __name__ == "__main__":
    main()
