#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Logins through real programs: login(1) and sshd, against slinit-logind.

make e2e drives the module through tests/e2e/pamapp, a PAM application
written for the tests. This drives it through the programs it is for, on
a system set up the way Sunlight's is: the module installed in the
system's module directory, named in /etc/pam.d/login and /etc/pam.d/sshd,
a system bus at its usual address, and slinit-logind owning
org.freedesktop.login1 on it.

That means it rewrites /etc/pam.d, starts daemons and adds a user. It
refuses to run anywhere but a throwaway privileged container:

    SLPAM_INTEGRATION=container SLPAM_E2E_LOGIND=/path/to/slinit-logind \\
        python3 tests/integration/run.py

with login, sshd and ssh installed and the module already built (make).
tests/integration/container.sh does all of it in Docker.
"""

import os
import pty
import re
import select
import shutil
import signal
import subprocess
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
LOGIND = os.environ.get("SLPAM_E2E_LOGIND")
BUS = "unix:path=/run/dbus/system_bus_socket"
USER = "slpamtest"
SSHD_PORT = 2222

LOGIN_STACK = """\
#%PAM-1.0
# Written by tests/integration/run.py: login -f skips auth.
auth      required  pam_permit.so
account   required  pam_permit.so
session   required  pam_unix.so
session   required  pam_slinit.so debug
"""

SSHD_STACK = """\
#%PAM-1.0
# Written by tests/integration/run.py: publickey only.
auth      required  pam_deny.so
account   required  pam_permit.so
session   required  pam_unix.so
session   required  pam_slinit.so debug
"""


def sh(*cmd, **kw):
    return subprocess.run(cmd, check=True, **kw)


def module_dir():
    for d in ("/usr/lib/x86_64-linux-gnu/security", "/usr/lib/aarch64-linux-gnu/security",
              "/usr/lib/security", "/lib/security"):
        if os.path.exists(os.path.join(d, "pam_unix.so")):
            return d
    raise RuntimeError("cannot find the system's PAM module directory")


class System:
    """The container, set up as a Sunlight system would be."""

    def __init__(self):
        import dbus
        import dbus.bus

        shutil.copy(os.path.join(ROOT, "src", "pam_slinit.so"),
                    os.path.join(module_dir(), "pam_slinit.so"))
        for name, stack in (("login", LOGIN_STACK), ("sshd", SSHD_STACK)):
            with open("/etc/pam.d/" + name, "w") as f:
                f.write(stack)
        os.makedirs("/run/dbus", exist_ok=True)
        if os.path.exists("/run/dbus/system_bus_socket"):
            os.unlink("/run/dbus/system_bus_socket")
        # A session-type configuration at the system bus's address: it lets
        # slinit-logind own login1 without installing a policy file.
        self.bus_daemon = subprocess.Popen(["dbus-daemon", "--session", "--nofork", "--address=" + BUS],
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            if os.path.exists("/run/dbus/system_bus_socket"):
                break
            time.sleep(0.05)
        self.log = open("/tmp/slinit-logind.log", "w")
        self.logind = subprocess.Popen([LOGIND, "--debug"], stdout=self.log, stderr=subprocess.STDOUT,
                                       env=dict(os.environ, DBUS_SYSTEM_BUS_ADDRESS=BUS))
        bus = dbus.bus.BusConnection(BUS)
        for _ in range(200):
            if bus.name_has_owner("org.freedesktop.login1"):
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("slinit-logind did not take org.freedesktop.login1")
        self.bus = bus
        self.manager = dbus.Interface(bus.get_object("org.freedesktop.login1", "/org/freedesktop/login1"),
                                      "org.freedesktop.login1.Manager")

        subprocess.run(["userdel", "-r", USER], stderr=subprocess.DEVNULL)
        sh("useradd", "-m", "-s", "/bin/sh", USER)
        self.uid = int(subprocess.check_output(["id", "-u", USER]))
        home = os.path.expanduser("~" + USER)
        sh("su", USER, "-c", "mkdir -p ~/.ssh && ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/id_ed25519 && "
           "cp ~/.ssh/id_ed25519.pub ~/.ssh/authorized_keys")
        assert os.path.exists(os.path.join(home, ".ssh", "authorized_keys"))

        sh("ssh-keygen", "-A", stdout=subprocess.DEVNULL)
        os.makedirs("/run/sshd", exist_ok=True)
        with open("/tmp/sshd_config", "w") as f:
            f.write("Port %d\nListenAddress 127.0.0.1\nUsePAM yes\nPermitRootLogin no\n"
                    "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"
                    "PubkeyAuthentication yes\n" % SSHD_PORT)
        self.sshd = subprocess.Popen(["/usr/sbin/sshd", "-D", "-f", "/tmp/sshd_config", "-E", "/tmp/sshd.log"])
        time.sleep(0.5)

    def sessions(self):
        """{id: (uid, user, seat)} as the daemon lists them."""
        return {str(s[0]): (int(s[1]), str(s[2]), str(s[3])) for s in self.manager.ListSessions()}

    def session_properties(self, sid):
        """The org.freedesktop.login1.Session properties of session sid."""
        import dbus

        path = self.manager.GetSession(sid)
        props = dbus.Interface(self.bus.get_object("org.freedesktop.login1", path),
                               "org.freedesktop.DBus.Properties")
        return props.GetAll("org.freedesktop.login1.Session")

    def stop(self):
        for p in (self.sshd, self.logind, self.bus_daemon):
            p.terminate()
            p.wait()
        self.log.close()


SYSTEM = None


def setUpModule():
    global SYSTEM
    if os.environ.get("SLPAM_INTEGRATION") != "container":
        raise unittest.SkipTest("rewrites /etc/pam.d: set SLPAM_INTEGRATION=container, in a container")
    if not LOGIND or os.geteuid() != 0:
        raise unittest.SkipTest("needs root and SLPAM_E2E_LOGIND")
    SYSTEM = System()


def tearDownModule():
    if SYSTEM is not None:
        SYSTEM.stop()


class Case(unittest.TestCase):
    def wait_gone(self, sid, seconds=5):
        deadline = time.monotonic() + seconds
        while sid in SYSTEM.sessions():
            if time.monotonic() > deadline:
                return False
            time.sleep(0.05)
        return True


class Login(Case):
    def run_login(self, commands):
        """login -f on a fresh pty; what the terminal received."""
        pid, fd = pty.fork()
        if pid == 0:
            os.execv("/bin/login", ["login", "-f", USER])
        out = b""
        sent = False
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            ready, _, _ = select.select([fd], [], [], 0.2)
            if not ready:
                if not sent and b"$ " in out:
                    os.write(fd, commands)
                    sent = True
                continue
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
        os.close(fd)
        os.waitpid(pid, 0)
        return out

    def test_a_console_style_login(self):
        out = self.run_login(b"echo SID=$XDG_SESSION_ID RT=$XDG_RUNTIME_DIR CLASS=$XDG_SESSION_CLASS; "
                             b"cat /proc/self/cgroup; exit\n")
        m = re.search(rb"SID=(c\d+) RT=(\S*) CLASS=(\S*)", out)
        self.assertIsNotNone(m, "no session variables in the login shell:\n%r" % out[-600:])
        sid = m.group(1).decode()
        self.assertEqual(m.group(2).decode(), "/run/user/%d" % SYSTEM.uid)
        self.assertEqual(m.group(3), b"user")
        # The shell runs in the session's cgroup, so the daemon can find it.
        self.assertIn(b"0::/" + sid.encode(), out)
        # The terminal was told where the session starts and ends.
        start = re.search(rb"\x1b\]3008;start=([0-9a-f]{32});[^\x1b]*targetuser=" + USER.encode(), out)
        self.assertIsNotNone(start, "no OSC 3008 start marker")
        self.assertIn(b"\x1b]3008;end=" + start.group(1) + b"\x1b\\", out)
        self.assertTrue(self.wait_gone(sid), "the session outlived logout")


class Sshd(Case):
    def ssh(self, command):
        return subprocess.run(
            ["su", USER, "-c", "ssh -p %d -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
             "-o BatchMode=yes -o LogLevel=ERROR 127.0.0.1 '%s'" % (SSHD_PORT, command)],
            capture_output=True, timeout=60)

    def test_an_ssh_login(self):
        r = self.ssh("echo SID=$XDG_SESSION_ID TYPE=$XDG_SESSION_TYPE CLASS=$XDG_SESSION_CLASS "
                     "SEAT=$XDG_SEAT; cat /proc/self/cgroup")
        self.assertEqual(r.returncode, 0, r.stderr.decode(errors="replace"))
        m = re.search(rb"SID=(c\d+) TYPE=(\S*) CLASS=(\S*) SEAT=(\S*)", r.stdout)
        self.assertIsNotNone(m, r.stdout)
        sid = m.group(1).decode()
        # PAM_TTY is "ssh": a tty session with no tty and no seat.
        self.assertEqual((m.group(2), m.group(3), m.group(4)), (b"tty", b"user", b""))
        self.assertIn(b"0::/" + sid.encode(), r.stdout)
        self.assertTrue(self.wait_gone(sid), "the ssh session outlived the connection")

    def test_the_remote_host_is_recorded(self):
        # While the connection is open the daemon has the session, with the
        # host it came from. From 127.0.0.1 it is "remote" too: it may be
        # the end of a tunnel, and pam_systemd takes only names for local.
        proc = subprocess.Popen(
            ["su", USER, "-c", "ssh -p %d -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
             "-o BatchMode=yes -o LogLevel=ERROR 127.0.0.1 'echo SID=$XDG_SESSION_ID; sleep 3'" % SSHD_PORT],
            stdout=subprocess.PIPE)
        line = proc.stdout.readline()
        sid = re.search(rb"SID=(c\d+)", line).group(1).decode()
        self.assertIn(sid, SYSTEM.sessions())
        self.assertEqual(SYSTEM.sessions()[sid][0], SYSTEM.uid)
        p = SYSTEM.session_properties(sid)
        self.assertEqual((bool(p["Remote"]), str(p["RemoteHost"]), str(p["Service"])),
                         (True, "127.0.0.1", "sshd"))
        proc.wait(timeout=30)
        proc.stdout.close()
        self.assertTrue(self.wait_gone(sid))


class UserRecord(Case):
    """A systemd user record in /etc/userdb, seen by the shell of a real login."""

    def setUp(self):
        os.makedirs("/etc/userdb", exist_ok=True)
        self.path = "/etc/userdb/%s.user" % USER
        with open(self.path, "w") as f:
            f.write('{"userName": "%s", "uid": %d, "umask": 23, "emailAddress": "t@example.org", '
                    '"environment": ["SLPAM_FROM_RECORD=yes"], "preferredLanguage": "C.UTF-8"}'
                    % (USER, SYSTEM.uid))
        os.chmod(self.path, 0o644)
        self.addCleanup(os.unlink, self.path)

    PRINT = b"echo EMAIL=$EMAIL VAR=$SLPAM_FROM_RECORD LANG=$LANG UMASK=$(umask); exit\n"

    def test_a_console_login_gets_the_record(self):
        out = Login.run_login(self, self.PRINT)
        # The terminal echoes the command first; the shell's answer is the last match.
        found = re.findall(rb"EMAIL=(\S*) VAR=(\S*) LANG=(\S*) UMASK=(\S*)", out)
        self.assertTrue(found, "no output from the login shell:\n%r" % out[-600:])
        # umask 23 is 027: set in the login process, kept by login(1) for the shell.
        self.assertEqual(found[-1], (b"t@example.org", b"yes", b"C.UTF-8", b"0027"))

    def test_an_ssh_login_gets_the_record(self):
        r = Sshd.ssh(self, "echo EMAIL=$EMAIL VAR=$SLPAM_FROM_RECORD LANG=$LANG UMASK=$(umask)")
        self.assertEqual(r.returncode, 0, r.stderr.decode(errors="replace"))
        m = re.search(rb"EMAIL=(\S*) VAR=(\S*) LANG=(\S*) UMASK=(\S*)", r.stdout)
        self.assertIsNotNone(m, r.stdout)
        self.assertEqual(m.groups(), (b"t@example.org", b"yes", b"C.UTF-8", b"0027"))


class Varlink(Case):
    """Registration over io.systemd.Login, which needs no dbus-daemon."""

    def setUp(self):
        if not os.path.exists("/run/systemd/io.systemd.Login"):
            self.skipTest("this slinit-logind serves no Varlink (4.10.0 and before)")
        # dbus-daemon stopped: a login that needed it would wait for the
        # module's bus deadline and register nothing.
        os.kill(SYSTEM.bus_daemon.pid, signal.SIGSTOP)
        self.addCleanup(os.kill, SYSTEM.bus_daemon.pid, signal.SIGCONT)

    def test_a_console_login_registers_with_dbus_stopped(self):
        started = time.monotonic()
        out = Login.run_login(self, b"echo SID=$XDG_SESSION_ID; exit\n")
        found = re.findall(rb"SID=(c\d+)", out)
        self.assertTrue(found, "no session while dbus-daemon was stopped:\n%r" % out[-600:])
        self.assertLess(time.monotonic() - started, 8, "the login waited on the stopped bus")

    def test_an_ssh_login_registers_with_dbus_stopped(self):
        # ssh as the user without su: su's own stack, Ubuntu's
        # common-session, runs pam_systemd.so, which on Ubuntu 24.04's
        # systemd 255 reaches logind over D-Bus only (Varlink came in v256)
        # and so waits on the stopped bus. Not the stack under test.
        home = os.path.expanduser("~" + USER)
        r = subprocess.run(
            ["setpriv", "--reuid=" + USER, "--regid=" + USER, "--init-groups", "env", "HOME=" + home,
             "ssh", "-p", str(SSHD_PORT), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
             "-o", "BatchMode=yes", "-o", "LogLevel=ERROR", "127.0.0.1", "echo SID=$XDG_SESSION_ID"],
            capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr.decode(errors="replace"))
        self.assertRegex(r.stdout, rb"SID=c\d+")


class Audit(Case):
    def test_the_audit_is_clean_on_this_system(self):
        # What the stacks above do is what slpam-audit must call safe.
        r = subprocess.run([os.path.join(ROOT, "tools", "slpam-audit"), "--quiet"],
                           capture_output=True)
        self.assertEqual(r.returncode, 0, r.stdout.decode() + r.stderr.decode())


if __name__ == "__main__":
    unittest.main(verbosity=2)
