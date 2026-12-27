#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""What a small, hostile tree can make slpam-audit do: finish, in little
memory, with a report that is whole or with exit status 2 and no report.

    bounds.py path/to/slpam-audit

Each tree is a few megabytes on disk at most. Where the audit is to give up
it is over its own count of the work, which is the same on every machine, and
where it is not, that count is what must not grow: a library read again for
each of its names would go past it. Processor time is no measure here; its
limit is for an audit that never ends. The memory allowed is several times
what the slowest case takes.
"""

import os
import resource
import shutil
import struct
import subprocess
import sys
import tempfile

AUDIT = os.path.abspath(sys.argv[1])
SECONDS = 600
MEGABYTES = 700
HOLE = 60 << 20
WORK = tempfile.mkdtemp()
# A sanitized program takes terabytes of addresses before it starts.
SANITIZED = subprocess.run(
    [AUDIT, "--help"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_AS, (HOLE, HOLE))).returncode != 0
failed = 0


def module(needs=(), symbols=True):
    """A 64-bit shared object with DT_NEEDED entries and an empty symbol table, or none: what it
    defines cannot be told then."""
    names = b"\0"
    offsets = {}
    for name in needs:
        if name not in offsets:
            offsets[name] = len(names)
            names += name.encode() + b"\0"
    dynamic = b"".join(struct.pack("<qQ", 1, offsets[n]) for n in needs)
    dynamic += struct.pack("<qQqQqQ", 5, 0, 6, 0, 0, 0)
    sections = [(0, 0, 0, 0)]
    body = 64 + 2 * 56
    at_names, at_dynamic = body, body + len(names)
    sections.append((3, 0, at_names, len(names)))
    sections.append((6, 1, at_dynamic, len(dynamic)))
    if symbols:
        sections.append((11, 1, at_dynamic, 0))
    table = at_dynamic + len(dynamic)
    out = b"\x7fELF\x02\x01\x01" + bytes(9)
    out += struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, table, 0, 64, 56, 2, 64, len(sections), 0)
    out += struct.pack("<IIQQQQQQ", 1, 4, 0, 0, 0, table, table, 4096)
    out += struct.pack("<IIQQQQQQ", 2, 4, at_dynamic, at_dynamic, at_dynamic, len(dynamic), len(dynamic), 8)
    out += names + dynamic
    for kind, link, offset, length in sections:
        out += struct.pack("<IIQQQQIIQQ", 0, kind, 0, 0, offset, length, link, 0, 1, 0)
    return out


class Tree:
    def __init__(self, name):
        self.root = os.path.join(WORK, name)
        self.name = name
        self.write("etc/pam.d/login", "auth required pam_ok.so\naccount required pam_ok.so\n"
                   "session required pam_ok.so\n")
        self.write("usr/lib/security/pam_ok.so", module(symbols=False))

    def path(self, rel):
        return os.path.join(self.root, rel)

    def write(self, rel, data, size=None):
        os.makedirs(os.path.dirname(self.path(rel)), exist_ok=True)
        with open(self.path(rel), "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())
            if size is not None:
                f.truncate(size)

    def run(self, want, text=None, args=(), address_space=None, writes=None):
        """want: the exit statuses that will do; text: what the output must have; writes: how many
        write() calls it may take."""
        global failed

        def limits():
            resource.setrlimit(resource.RLIMIT_CPU, (SECONDS, SECONDS + 1))
            if address_space is not None:
                resource.setrlimit(resource.RLIMIT_AS, (address_space, address_space))

        with open(os.path.join(WORK, "out"), "w+b") as out:
            p = subprocess.Popen([AUDIT, "--root", self.root, *args], stdout=out, stderr=out, preexec_fn=limits)
            # A process that ended has its counts until it is waited for.
            os.waitid(os.P_PID, p.pid, os.WEXITED | os.WNOWAIT)
            try:
                with open(f"/proc/{p.pid}/io") as f:
                    written = int(dict(line.split(": ") for line in f)["syscw"])
            except OSError:     # a kernel that does not count, or does not tell
                written = 0
            _, status, usage = os.wait4(p.pid, 0)
            p.returncode = os.waitstatus_to_exitcode(status)
            out.seek(0)
            said = out.read().decode(errors="replace")
        used = usage.ru_utime + usage.ru_stime
        problem = None
        if p.returncode not in want:
            problem = f"exit status {p.returncode}, not {' or '.join(map(str, want))}"
        elif usage.ru_maxrss / 1024 > MEGABYTES:
            problem = "too much memory"
        elif writes is not None and written > writes:
            problem = f"{written} calls of write(), more than {writes}"
        elif text is not None and text not in said:
            problem = f"the output does not have '{text}'"
        if problem:
            failed += 1
            print(f"FAIL {self.name}: {problem} ({used:.1f} s, {usage.ru_maxrss // 1024} MB)")
            print("    " + said[:300].replace("\n", "\n    "))
        elif "-v" in sys.argv:
            print(f"{self.name}: {p.returncode}, {used:.1f} s, {usage.ru_maxrss // 1024} MB, {written} writes")
        shutil.rmtree(self.root)


def cases():
    t = Tree("one library needed 1000 times")
    t.write("usr/lib/libbig.so", module(), HOLE)
    t.write("usr/lib/security/pam_x.so", module(["libbig.so"] * 1000))
    t.write("etc/pam.d/svc", "auth optional pam_x.so\n")
    t.run([0])

    t = Tree("100000 needs")
    t.write("usr/lib/security/pam_x.so", module(["libc.so.6"] * 100000))
    t.write("etc/pam.d/svc", "auth optional pam_x.so\n")
    t.run([0])

    t = Tree("500 names of a large module")
    t.write("usr/lib/security/pam_big.so", module(), HOLE)
    for i in range(500):
        os.symlink("pam_big.so", t.path(f"usr/lib/security/pam_b{i}.so"))
    t.write("etc/pam.d/svc", "".join(f"auth optional pam_b{i}.so\n" for i in range(500)))
    t.run([0])

    t = Tree("40000 missing modules")
    t.write("etc/pam.d/svc", "".join(f"auth required pam_m{i}.so\n" for i in range(40000)))
    t.run([0], "40001 warnings")

    t = Tree("40000 missing includes")
    t.write("etc/pam.d/svc", "".join(f"auth include i{i}\n" for i in range(40000)))
    t.run([1])

    t = Tree("3000 services with 300 bad lines")
    t.write("etc/pam.d/shared", "".join(f"auth required pam_m{i}.so\n" for i in range(300)))
    for i in range(3000):
        t.write(f"etc/pam.d/svc{i}", "auth include shared\n")
    t.run([0, 2])

    t = Tree("a comment of 14 MB included 1000 times")
    t.write("etc/pam.d/c", ("#" * 70 + "\n") * 200000)
    t.write("etc/pam.d/svc", "auth include c\n" * 1000)
    t.run([2], "too long")

    t = Tree("includes that fan out")
    for i in range(20):
        t.write(f"etc/pam.d/f{i}", f"auth include f{i + 1}\n" * 4)
    t.write("etc/pam.d/svc", "auth include f0\n")
    t.run([1], "100000 lines")

    t = Tree("100000 lines that migrate")
    t.write("etc/pam.d/svc", "session optional pam_elogind.so\n" * 99000)
    t.run([1], args=["--migrate"], writes=20000)

    t = Tree("sshd includes that fan out")
    t.write("etc/ssh/sshd_config", "Include /etc/ssh/l0\n")
    for i in range(12):
        t.write(f"etc/ssh/l{i}", f"Include /etc/ssh/l{i + 1}\n" * 4)
    t.write("etc/ssh/l12", "#\n")
    t.run([2], "too long")

    t = Tree("an Include pattern that fans out")
    for i in range(30):
        os.makedirs(t.path(f"etc/ssh/d/{i}"))
    t.write("etc/ssh/sshd_config", "Include " + "/etc/ssh/d/*/../" + "*/../" * 12 + "*\n")
    t.run([2], "too long")

    for name in ("etc/ssh/sshd_config", "etc/pam.d/login", "etc/passwd"):
        t = Tree("a hole of 3 GB in " + name)
        t.write("etc/userdb/u.user", '{"userName":"u"}')
        t.write(name, "", 3 << 30)
        t.run([1], "File too large")

    t = Tree("a hole of 3 GB in a module")
    t.write("usr/lib/security/pam_big.so", module(), 3 << 30)
    t.write("etc/pam.d/svc", "auth optional pam_big.so\n")
    t.run([0], "pam_big.so is larger than 64 MiB")

    t = Tree("no memory for a module")
    t.write("usr/lib/security/pam_big.so", module(), HOLE)
    t.write("etc/pam.d/svc", "auth optional pam_big.so\n")
    if not SANITIZED:
        t.run([2], "memory", address_space=HOLE)


try:
    cases()
finally:
    shutil.rmtree(WORK)
if failed:
    sys.exit(1)
print("ok: small trees that ask for much are bounded")
