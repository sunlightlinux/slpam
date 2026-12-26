#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Thousands of logins against a real slinit-logind, and what they leave:
`make soak LOGIND=/path/to/slinit-logind`.

The module is loaded by libpam into processes that log in again and again
(tests/soak/worker.c), over Varlink and over D-Bus, one after the other and
many at once, closed, killed, refused and with the daemon restarted under
them. After each mix everything has ended, and everything a login made must
be gone: this looks at the long-lived processes that logged in, at
slinit-logind and at dbus-daemon, and prints a line for each mix.

    SLPAM_E2E_LOGIND   the slinit-logind binary (what LOGIND= sets); without
                       one, or without root and a writable cgroup2 tree,
                       nothing is run and that is said
    SOAK_LOGINS        logins in each mix (100)
    SOAK_ONLY          only the mixes whose names contain this
    SOAK_USERS         users in the mix of many users (100)
    SOAK_RESTARTS      ten times this many restarts in each mix that has them (1)
    SOAK_LOG           keep slinit-logind's output in this file

Run it in a throwaway privileged container (docs/TESTING.md). It makes a
mount namespace of its own, with an empty /run and an /etc/passwd with the
users it needs, but the cgroup tree is the one it finds.

What has to go, and what does not: slinit-logind keeps a user's record for
UserStopDelaySec after the last logout (ten seconds; one here), and leaves
/run/user/UID mounted until the machine stops, one for each user however
often they log in (makeRuntimeDir in its session.go says why).
"""

import collections
import importlib.util
import json
import os
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("e2e", os.path.join(os.path.dirname(HERE), "e2e", "run.py"))
e2e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e2e)

LOGINS = int(os.environ.get("SOAK_LOGINS", 100))
ONLY = os.environ.get("SOAK_ONLY", "")
USERS = int(os.environ.get("SOAK_USERS", 100))
RESTARTS = int(os.environ.get("SOAK_RESTARTS", 1))
CHUNKS = 10             # parts a mix is run in, with a sample after each
SETTLE = 20             # seconds everything has to be gone in
VARLINK = "/run/systemd/io.systemd.Login"
CGROUPS = "/sys/fs/cgroup"
UID0 = 20000            # of the first of the users made here
NAMES = ["soak%d" % i for i in range(max(USERS, 1))]


def listing(path, skip=()):
    try:
        return [n for n in os.listdir(path) if n not in skip]
    except FileNotFoundError:
        return []


def status(pid, field):
    with open("/proc/%d/status" % pid) as f:
        return int(re.search(r"^%s:\s+(\d+)" % field, f.read(), re.M).group(1))


def fds(pid):
    """What a process has open, by kind."""
    kinds = collections.Counter()
    for n in listing("/proc/%d/fd" % pid):
        try:
            to = os.readlink("/proc/%d/fd/%s" % (pid, n))
        except OSError:
            continue
        kinds[re.sub(r":?\[.*", "", to).replace("anon_inode:", "")
              if to.startswith(("socket", "pipe", "anon_inode")) else re.sub(r"\d+", "N", to)] += 1
    return kinds


def varlink_list(method, field):
    """How many entries a List call of io.systemd.Login has."""
    n, data = 0, b""
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(30)
        s.connect(VARLINK)
        s.sendall(json.dumps({"method": "io.systemd.Login." + method, "more": True}).encode() + b"\0")
        while True:
            while b"\0" not in data:
                more = s.recv(65536)
                if not more:
                    raise RuntimeError("%s: closed" % method)
                data += more
            one, _, data = data.partition(b"\0")
            reply = json.loads(one)
            if "error" in reply:
                if reply["error"].startswith("io.systemd.Login.NoSuch"):
                    return n
                raise RuntimeError("%s: %s" % (method, reply["error"]))
            n += field in reply.get("parameters", {})
            if not reply.get("continues"):
                return n


class Worker:
    def __init__(self, soak):
        self.p = subprocess.Popen([soak.worker, soak.pamd], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  text=True, env={"PATH": "/usr/bin:/bin", "TERM": "dumb",
                                                  # Chunks in the per-thread cache count as in use, and it
                                                  # fills up over hundreds of logins.
                                                  "GLIBC_TUNABLES": "glibc.malloc.tcache_count=0"})

    def send(self, *words):
        self.p.stdin.write(" ".join(str(w) for w in words) + "\n")
        self.p.stdin.flush()

    def answer(self):
        line = self.p.stdout.readline()
        if not line:
            raise RuntimeError("a worker exited with %s" % self.p.wait())
        return line.split()[1:]

    def ask(self, *words):
        self.send(*words)
        return self.answer()

    def stat(self):
        return dict(zip(("fds", "heap", "rss", "env", "left", "pamenv", "handle"), map(int, self.ask("stat"))))

    def end(self):
        self.p.stdin.close()
        self.p.stdout.close()
        self.p.wait()


class Mix:
    """name; how a login is made (worker.c); how many processes log in at
    once; over Varlink or D-Bus; the module's arguments; and the rest."""

    def __init__(self, name, how="here", procs=1, varlink=True, options="", data="", tty=None, users=1,
                 env=(), want="session", record=None, special=None):
        self.name, self.how, self.procs, self.varlink = name, how, procs, varlink
        self.options, self.data, self.users, self.env = options, data, users, list(env)
        self.want, self.record, self.special = want, record, special
        self.tty = tty or ("tty3" if procs == 1 else "pts/%d")


RECORD = {"umask": 0o27, "environment": ["EDITOR=vi", "PAGER=less"], "emailAddress": "user@example.com",
          "timeZone": "UTC", "preferredLanguage": "C.UTF-8",
          "resourceLimits": {"RLIMIT_NOFILE": {"cur": 256, "max": 512}, "RLIMIT_CORE": {"cur": 0, "max": 0}}}

MIXES = [
    Mix("one process, varlink"),
    Mix("one process, dbus", varlink=False),
    Mix("one handle, varlink", how="reopen"),
    Mix("one handle, dbus", how="reopen", varlink=False),
    Mix("a login inside, varlink", how="nested"),
    Mix("a login inside, dbus", how="nested", varlink=False),
    Mix("a process each, varlink", how="child"),
    Mix("a process each, dbus", how="child", varlink=False),
    Mix("8 at once, varlink", procs=8),
    Mix("8 at once, dbus", procs=8, varlink=False),
    Mix("32 at once, varlink", procs=32),
    Mix("32 at once, dbus", procs=32, varlink=False),
    Mix("killed, varlink", how="kill", procs=8),
    Mix("killed, dbus", how="kill", procs=8, varlink=False),
    Mix("never closed, varlink", how="leave", procs=8),
    Mix("closed out of order", procs=16, special="shuffled"),
    Mix("bad class, varlink", options="class=bogus", want="refused"),
    Mix("bad class, dbus", options="class=bogus", varlink=False, want="refused"),
    Mix("vt taken, varlink", special="vt", want="none"),
    Mix("vt taken, dbus", special="vt", varlink=False, want="none"),
    Mix("user record", record=RECORD),
    Mix("limits, dbus", data="systemd.memory_max=200M systemd.tasks_max=50 systemd.runtime_max_sec=1h"),
    Mix("inhibit, varlink", options="inhibit=sleep:shutdown"),
    Mix("inhibit, dbus", options="inhibit=sleep:shutdown", varlink=False),
    Mix("inhibit, killed", options="inhibit=sleep:shutdown", how="kill", procs=8),
    Mix("area", options="area=work"),
    Mix("many users, varlink", procs=8, users=len(NAMES)),
    Mix("many users, dbus", procs=8, users=len(NAMES), varlink=False),
    Mix("library beside logins", procs=8, special="library"),
    # Last: each of these ends with another daemon than it began with. A
    # login whose logout finds no daemon keeps its session until its process
    # exits (DESIGN.md: a logout does not wait), so the first of them, whose
    # processes live on, has few sessions and many logins with none.
    Mix("daemon restarted, one process", procs=8, special="restart", want="any"),
    Mix("daemon restarted, varlink", how="child", procs=8, special="restart", want="any"),
    Mix("daemon restarted, dbus", how="child", procs=8, special="restart", varlink=False, want="any"),
]

# What may differ from one sample to the next with nothing leaking, from runs
# of 1000 and 3000 logins a mix: the login process's heap stood still to
# within 100 bytes in the second half of every mix. Its resident size did to
# within 100 kB, and to 220 where one handle had held 350 kB until its
# pam_end(). slinit-logind's resident size went up and down by 6 MB with its
# garbage collector, its live heap by 1 MB.
HEAP_BYTES = 512
HEAP_BYTES_RESTART = 4096       # libdbus keeps some messages, and more kinds of them go out: 704 seen
WORKER_KB = 1024
DAEMON_KB = 12 * 1024
LIVE_MB = 3
GOROUTINES = 32         # besides one for each CPU: 25 in all, on six CPUs


class Soak:
    def __init__(self, directory):
        self.dir = directory
        self.pamd = os.path.join(directory, "pam.d")
        self.worker = os.path.join(e2e.BUILD, "soak-worker")
        self.log = open(os.environ.get("SOAK_LOG") or os.path.join(directory, "logind.log"), "ab")
        os.makedirs(self.pamd)
        os.makedirs(os.path.join(directory, "home", "Areas", "work"))
        for d in ("home", "home/Areas", "home/Areas/work"):
            os.chown(os.path.join(directory, d), UID0, UID0)
        self.own_root()
        self.bus = e2e.Bus()
        cc = os.environ.get("CC", "cc")
        root = e2e.ROOT
        e2e.run(os.environ.get("MAKE", "make"), "-s", "-C", root, "lib")
        self.libdir = tempfile.mkdtemp(dir=directory)
        shutil.copy(os.path.join(root, "lib", "libslinit-login.so.0"), self.libdir)
        e2e.run(cc, "-O1", "-g", "-Wall", "-Wextra", "-I" + os.path.join(root, "include"),
                os.path.join(HERE, "worker.c"), "-o", self.worker, "-L" + self.libdir,
                "-l:libslinit-login.so.0", "-Wl,-rpath," + self.libdir, "-lpam")
        self.probe = os.path.join(e2e.BUILD, "soak-probe.so")
        e2e.run(cc, "-shared", "-fPIC", "-O1", "-Wall", "-Wextra", "-I" + os.path.join(root, "src"),
                os.path.join(HERE, "probe.c"), "-o", self.probe)
        self.record = os.path.join(e2e.USERDB, "etc", "userdb", NAMES[0] + ".user")
        self.start()

    def own_root(self):
        """An empty /run, and an /etc/passwd with the users, both in this mount namespace alone."""
        e2e.run("mount", "-t", "tmpfs", "-o", "mode=755", "tmpfs", "/run")
        os.makedirs("/run/slinit/logind.conf.d")
        with open("/run/slinit/logind.conf.d/soak.conf", "w") as f:
            f.write("[Login]\nUserStopDelaySec=1\n")
        passwd = os.path.join(self.dir, "passwd")
        shutil.copy("/etc/passwd", passwd)
        with open(passwd, "a") as f:
            for i, name in enumerate(NAMES):
                f.write("%s:x:%d:%d::%s:/bin/sh\n" % (name, UID0 + i, UID0 + i, os.path.join(self.dir, "home")))
        os.chmod(passwd, 0o644)
        os.chmod(self.dir, 0o755)
        e2e.run("mount", "--bind", passwd, "/etc/passwd")

    # --- slinit-logind ---

    def start(self):
        import dbus
        import dbus.bus

        self.daemon = subprocess.Popen([e2e.LOGIND], stdout=self.log, stderr=subprocess.STDOUT,
                                       env=dict(os.environ, DBUS_SYSTEM_BUS_ADDRESS=self.bus.address,
                                                GODEBUG="gctrace=1", GOTRACEBACK="all"))
        if not hasattr(self, "conn"):
            self.conn = dbus.bus.BusConnection(self.bus.address)
            self.dbus = dbus
        deadline = time.monotonic() + 30
        while not (self.conn.name_has_owner("org.freedesktop.login1") and os.path.exists(VARLINK)):
            if self.daemon.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("slinit-logind did not start: see SOAK_LOG")
            time.sleep(0.05)

    def call(self, path, interface, method, *args, name="org.freedesktop.login1"):
        obj = self.conn.get_object(name, path, introspect=False)
        return getattr(self.dbus.Interface(obj, interface), method)(*args)

    def manager(self, method):
        return len(self.call("/org/freedesktop/login1", "org.freedesktop.login1.Manager", method))

    def objects(self, kind):
        xml = self.call("/org/freedesktop/login1/" + kind, "org.freedesktop.DBus.Introspectable", "Introspect")
        return len([n for n in re.findall(r'<node name="([^"/]+)"', str(xml)) if n not in ("self", "auto")])

    def left(self):
        """What logins made and what has to be gone, by name: a number, or the
        names of files; all 0 or empty when it is gone."""
        runs = "/run/slinit-logind/"
        return {
            "ListSessions": self.manager("ListSessions"),
            "ListUsers": self.manager("ListUsers"),
            "ListInhibitors": self.manager("ListInhibitors"),
            "varlink ListSessions": varlink_list("ListSessions", "Id"),
            "varlink ListUsers": varlink_list("ListUsers", "UID"),
            "session objects": self.objects("session"),
            "user objects": self.objects("user"),
            "/run/systemd/sessions": listing("/run/systemd/sessions"),
            "/run/systemd/users": listing("/run/systemd/users"),
            "/run/systemd/seats": listing("/run/systemd/seats", ("seat0",)),
            "/run/systemd/inhibit": listing("/run/systemd/inhibit"),
            "session records": listing(runs + "sessions"),
            "user records": listing(runs + "users"),
            "seat records": listing(runs + "seats", ("seat0.json",)),
            "inhibitor files": listing(runs + "inhibitors"),
            "session cgroups": [n for n in listing(CGROUPS) if re.fullmatch(r"c\d+", n)],
            "user slices": [n for n in listing(CGROUPS + "/user.slice") if n.startswith("user-")],
        }

    def temporary(self):
        """Files a daemon killed while it wrote a record leaves under their
        temporary names, and the next one (4.24.2) does not look for. No
        reader takes them for records. Removed here, and told, not failed for."""
        found = []
        for d in ("/run/systemd/sessions", "/run/systemd/users", "/run/systemd/seats",
                  "/run/slinit-logind/sessions", "/run/slinit-logind/users", "/run/slinit-logind/seats"):
            for n in listing(d):
                if n.startswith(".#") or n.endswith(".tmp"):
                    # One the daemon is writing now is gone in a moment.
                    time.sleep(1)
                    if os.path.exists(os.path.join(d, n)):
                        os.unlink(os.path.join(d, n))
                        found.append(os.path.join(d, n))
        return found

    def settle(self):
        deadline = time.monotonic() + SETTLE
        while True:
            left = self.left()
            if not any(left.values()) or time.monotonic() > deadline:
                return {k: v for k, v in left.items() if v}
            time.sleep(0.2)

    def snapshot(self):
        """What is there whether or not anybody is logged in."""
        stats = "org.freedesktop.DBus.Debug.Stats"
        owner = self.conn.get_name_owner("org.freedesktop.login1")
        try:
            of = self.call("/org/freedesktop/DBus", stats, "GetConnectionStats", owner,
                           name="org.freedesktop.DBus")
            whole = self.call("/org/freedesktop/DBus", stats, "GetStats", name="org.freedesktop.DBus")
            matches, connections = int(of["MatchRules"]), int(whole["ActiveConnections"])
        except (self.dbus.DBusException, KeyError):
            matches = connections = -1      # a dbus-daemon built without them
        return {"fds": fds(self.daemon.pid), "bus fds": fds(self.bus.daemon.pid),
                "matches": matches, "connections": connections}

    def rss(self):
        return status(self.daemon.pid, "VmRSS")

    def logged(self):
        self.log.flush()
        with open(self.log.name, errors="replace") as f:
            return f.read()

    def live(self):
        """MB in use after the daemon's last garbage collection (gctrace: before->during->after)."""
        found = re.findall(r"^gc \d+ @.* \d+->\d+->(\d+) MB", self.logged(), re.M)
        return int(found[-1]) if found else 0

    def goroutines(self):
        """How many the daemon has, which it says when it is ended by SIGQUIT; another is started."""
        before = len(self.logged())
        self.daemon.send_signal(signal.SIGQUIT)
        self.daemon.wait()
        n = len(re.findall(r"^goroutine \d+ ", self.logged()[before:], re.M))
        self.start()
        self.warm()
        return n

    def warm(self):
        """What the daemon makes on first use and keeps is made now."""
        for name in ("32 at once, varlink", "killed, dbus", "inhibit, killed"):
            self.run(next(m for m in MIXES if m.name == name), 64)

    # --- the mixes ---

    def configure(self, mix, varlink=True):
        with open(os.path.join(self.pamd, "svc"), "w") as f:
            if mix.data:
                f.write("session required %s %s\n" % (os.path.join(e2e.BUILD, "setdata.so"), mix.data))
            f.write("session required %s %s\n" % (self.bus.module, mix.options))
            f.write("session required %s\n" % self.probe)
        with open(os.path.join(self.pamd, "holder"), "w") as f:
            f.write("session required %s\n" % self.bus.module)
        if os.path.lexists(self.bus.varlink):
            os.unlink(self.bus.varlink)
        if mix.varlink and varlink:
            os.symlink(VARLINK, self.bus.varlink)
        if os.path.exists(self.record):
            os.unlink(self.record)
        if mix.record:
            os.makedirs(os.path.dirname(self.record), exist_ok=True)
            with open(self.record, "w") as f:
                json.dump(dict(mix.record, userName=NAMES[0], uid=UID0), f)

    def logins(self, mix, workers, n, kill=None):
        """n logins among the workers; how many gave a session, gave none,
        were refused. kill: the signal the daemon gets while they go on."""
        each = [n // len(workers) + (i < n % len(workers)) for i in range(len(workers))]
        total = [0, 0, 0]
        for i, (w, k) in enumerate(zip(workers, each)):
            tty = mix.tty % i if "%" in mix.tty else mix.tty
            first = i * len(NAMES) // len(workers)
            users = NAMES[:mix.users]
            w.send("run", k, mix.how, "svc", tty, ",".join(users[first:] + users[:first])
                   if mix.users > 1 else NAMES[0], *mix.env)
        if kill is not None:
            time.sleep(random.uniform(0, 0.05))
            self.daemon.send_signal(kill)
            self.daemon.wait()
            self.start()
        for w in workers:
            for i, k in enumerate(w.answer()):
                total[i] += int(k)
        return total

    def shuffled(self, workers, n):
        total = [0, 0, 0]
        for _ in range(max(1, n // len(workers))):
            for i, w in enumerate(workers):
                w.send("open", "svc", "pts/%d" % i, NAMES[0])
            for w in workers:
                total[int(w.answer()[0])] += 1
            for w in random.sample(workers, len(workers)):
                if w.ask("close") != ["0"]:
                    raise RuntimeError("a close failed")
        return total

    def run(self, mix, n):
        self.configure(mix)
        before, rss, live = self.snapshot(), [self.rss()], [self.live()]
        workers = [Worker(self) for _ in range(mix.procs)]
        extra = []
        if mix.special == "restart" and mix.varlink:
            # libdbus keeps a few kB from its first use on, which would
            # otherwise be whenever a process first finds no Varlink socket.
            self.configure(mix, varlink=False)
            self.logins(mix, workers, mix.procs)
            self.configure(mix)
        if mix.special == "vt":
            extra.append(Worker(self))
            if extra[0].ask("open", "holder", mix.tty, NAMES[0])[0] != "0":
                raise RuntimeError("the holder of the VT got no session")
        if mix.special == "library":
            extra.append(Worker(self))
        total, stats, threads = [0, 0, 0], [], 0
        started = time.monotonic()
        for i in range(CHUNKS):
            k = n * (i + 1) // CHUNKS - n * i // CHUNKS
            if mix.special == "library":
                extra[0].send("library", k)
            if mix.special == "restart":
                # Killed and told to stop in turn. Half the logins come after
                # it: those that find no daemon fail at once.
                for j in range(RESTARTS):
                    part = k // 2 // RESTARTS
                    kill = signal.SIGTERM if (i + j) % 2 else signal.SIGKILL
                    total = [a + b for a, b in zip(total, self.logins(mix, workers, part, kill))]
                    k -= part
            got = self.shuffled(workers, k) if mix.special == "shuffled" else self.logins(mix, workers, k)
            if mix.special == "library":
                extra[0].answer()
            total = [a + b for a, b in zip(total, got)]
            stats.append([w.stat() for w in (extra if mix.special == "library" else workers)])
            rss.append(self.rss())
            threads = max(threads, status(self.daemon.pid, "Threads"))
        seconds = time.monotonic() - started
        for w in extra:
            if mix.special == "vt" and w.ask("close") != ["0"]:
                raise RuntimeError("the holder of the VT could not close")
        for w in workers + extra:
            w.end()
        temporary = self.temporary() if mix.special == "restart" else []
        left = self.settle()
        if mix.special == "restart":
            self.warm()
        after = self.snapshot()
        return Result(mix, total, stats, rss, live + [self.live()], threads, left, before, after, seconds, temporary)


class Result:
    def __init__(self, mix, total, stats, rss, live, threads, left, before, after, seconds, temporary):
        self.mix, self.total, self.rss, self.threads, self.left = mix, total, rss, threads, left
        self.before, self.after, self.seconds = before, after, seconds
        self.temporary = temporary
        self.live, half = live, CHUNKS // 2 - 1
        self.fds = max(s["fds"] for s in stats[-1]), max(s["fds"] for s in stats[0])
        self.heap = max(b["heap"] - a["heap"] for a, b in zip(stats[half], stats[-1]))
        self.worker_rss = max(b["rss"] - a["rss"] for a, b in zip(stats[half], stats[-1]))
        self.env = max(b["env"] - a["env"] for a, b in zip(stats[0], stats[-1]))
        self.handle = max(s["handle"] for part in stats for s in part)
        self.pamenv = max(s["pamenv"] for part in stats for s in part)
        self.data = sum(s["left"] for s in stats[-1])

    def problems(self):
        p = ["left, %s: %s" % (k, "%d, %s" % (len(v), " ".join(sorted(v)[:8])) if isinstance(v, list) else v)
             for k, v in self.left.items()]
        session, none, refused = self.total
        want = {"session": none + refused, "none": session + refused, "refused": session + none, "any": 0}
        if want[self.mix.want]:
            p.append("logins that ended otherwise: %s" % self.total)
        if self.fds[0] != self.fds[1]:
            p.append("descriptors of the login process: %d -> %d" % (self.fds[1], self.fds[0]))
        if self.data or self.env or self.pamenv:
            p.append("PAM data %d, environment %+d, PAM environment %+d" % (self.data, self.env, self.pamenv))
        if self.heap > (HEAP_BYTES_RESTART if self.mix.special == "restart" else HEAP_BYTES):
            p.append("the login process's heap grew by %d bytes in the second half" % self.heap)
        if self.worker_rss > WORKER_KB:
            p.append("the login process grew by %d kB in the second half" % self.worker_rss)
        if self.mix.special != "restart":
            if self.rss[-1] - self.rss[CHUNKS // 2] > DAEMON_KB:
                p.append("slinit-logind grew by %d kB in the second half" % (self.rss[-1] - self.rss[CHUNKS // 2]))
            if self.live[1] - self.live[0] > LIVE_MB:
                p.append("slinit-logind's live heap: %d -> %d MB" % tuple(self.live))
        for what in ("fds", "bus fds"):
            if self.after[what] != self.before[what]:
                p.append("%s: %s" % (what, ", ".join(
                    "%s %d -> %d" % (k, self.before[what][k], self.after[what][k])
                    for k in sorted(self.before[what] | self.after[what])
                    if self.before[what][k] != self.after[what][k])))
        for what in ("matches", "connections"):
            if self.after[what] != self.before[what]:
                p.append("%s: %d -> %d" % (what, self.before[what], self.after[what]))
        return p

    HEAD = ("mix", "session/none/refused", "s", "fds", "heap B", "rss kB", "B/open on a handle", "logind fds", "threads",
            "rss MB start/half/end", "live MB", "bus conns", "matches")

    def row(self):
        return (self.mix.name, "%d/%d/%d" % tuple(self.total), "%.0f" % self.seconds, "%d -> %d" % self.fds[::-1],
                "%+d" % self.heap, "%+d" % self.worker_rss, self.handle,
                "%d -> %d" % (sum(self.before["fds"].values()), sum(self.after["fds"].values())),
                self.threads, "%.1f/%.1f/%.1f" % tuple(self.rss[i] / 1024 for i in (0, CHUNKS // 2, -1)),
                "%d -> %d" % tuple(self.live), "%d -> %d" % (self.before["connections"], self.after["connections"]),
                "%d -> %d" % (self.before["matches"], self.after["matches"]))


def goroutines(soak):
    n, most = soak.goroutines(), GOROUTINES + (os.cpu_count() or 1)
    print("goroutines in slinit-logind: %d" % n)
    if n > most:
        print("    NOT STEADY: more than %d goroutines" % most)
    return n > most


def main():
    why = e2e.real_daemon_missing(e2e.LOGIND, "SLPAM_E2E_LOGIND")
    if why:
        print("soak: skipped: " + why)
        return 0
    if "SOAK_NAMESPACE" not in os.environ:
        if any(os.path.exists(p) for p in (VARLINK, "/run/slinit-logind/next-session-id")):
            print("soak: skipped: a login daemon runs on this machine, and its session cgroups are not for a test")
            return 0
        os.environ["SOAK_NAMESPACE"] = "1"
        os.execvp("unshare", ["unshare", "--mount", "--propagation", "private", sys.executable] + sys.argv)
    directory = tempfile.mkdtemp(prefix="slpam-soak-", dir="/tmp")
    failed = made = 0
    soak = Soak(directory)
    try:
        soak.warm()
        same = True         # the daemon that has been there since the first mix
        started = time.monotonic()
        print(" | ".join(Result.HEAD), flush=True)
        for mix in MIXES:
            if ONLY not in mix.name:
                continue
            if mix.special == "restart" and same:
                same = False
                failed += goroutines(soak)
            r = soak.run(mix, LOGINS)
            made += sum(r.total)
            print(" | ".join(str(c) for c in r.row()), flush=True)
            if r.temporary:
                print("    left by a killed slinit-logind: " + " ".join(r.temporary))
            for p in r.problems():
                failed += 1
                print("    NOT STEADY: " + p, flush=True)
        if same:
            failed += goroutines(soak)
        print("%d logins in %.0f s; %d directories in /run/user, for %d users" % (
            made, time.monotonic() - started, len(listing("/run/user")), len(NAMES)))
    finally:
        soak.daemon.terminate()
        soak.daemon.wait()
        soak.bus.stop()
        shutil.rmtree(directory, ignore_errors=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
