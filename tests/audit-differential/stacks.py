#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Random stacks with broken lines: slpam-audit's verdicts against libpam's.

  stacks.py WORK AUDIT STACKAPP LIBPAM MODULES COUNT SEED

A stack is a few lines with random controls, some in an include or a
substack; some of its modules are not installed, and some lines are ones
libpam cannot use. Nothing here says what should come of one: libpam is
asked, through stackapp, with pam_answers.so returning what a query says.

  usual   the stack as it is, every installed module succeeding
  any     as it is, the installed modules returning anything
  mended  the broken lines replaced by modules that return anything, the
          installed ones succeeding
  open    as mended, with everything, pam_deny.so's lines too, succeeding,
          failing or not knowing the user
  reach   the broken lines replaced by modules that return what a broken
          line does, to see which of them are called when the installed
          ones return anything
  denied  as `open`, with every line returning what it does as things
          stand, to see whether pam_deny.so's is called

The audit must report an error exactly when `usual` is refused and `mended`
is not, or not even `open` lets a login in; say "every login" when `any` is refused too, and, when
`usual` lets the login in, warn about exactly the lines that `reach` calls
and whose control fails the stack. A stack that is refused for another
reason it must not pass over, unless it is always refused and `denied`
calls pam_deny.so: that is what such a line is for. It is an error only
when nothing gets through it.
"""
import json
import os
import random
import shutil
import subprocess
import sys

ANY = "0,7,25,10"
# A control, and whether it fails the stack over a missing module; None
# where that depends on the lines after it.
CONTROLS = [
    ("required", True), ("requisite", True), ("optional", False), ("sufficient", False), ("sufficient", False),
    ("[success=ok default=bad]", True), ("[success=done default=die]", True),
    ("[success=done default=ignore]", False), ("[default=ignore default=bad]", False),
    ("[default=bad default=ignore]", True), ("[default=ok]", True), ("[default=done]", True),
    ("[default=reset]", False), ("[success=reset default=ignore]", False),
    ("[success=ok user_unknown=ignore default=die]", True), ("[success=ok user_unknown=reset default=bad]", True),
    ("[success=1 default=ignore]", False), ("[success=2 default=ignore]", False),
    ("[success=2 default=bad]", True), ("[success=ok default=1]", None), ("[default=1]", None),
    ("[success=ok default=2]", None), ("[success=ignore default=1]", None),
]
# Before Linux-PAM 1.6 these wrap, to a jump, "ok" and what is no action; since, libpam cannot read them.
WRAPPED = [
    ("[default=4294967297]", None), ("[default=4294967295]", True),
    ("[success=ok default=4294967293]", True), ("[default=2147483648]", True),
]
UNREADABLE = ["[success=okay default=ignore]", "[default=4294967296]", "[]", "[success=ok default]", "optionl"]


class Case:
    def __init__(self, rng, name):
        self.name = name
        self.kind = rng.choice(("auth", "account", "session", "session"))
        self.files = {}             # name: [(line as it is, line mended, line with nothing denied)]
        self.modules = []           # by number: "installed", "missing" or "broken"
        self.denies = False
        self.broken = {}            # (file, line number): (module number, fails the stack)
        main = []
        if self.kind == "session":
            # What makes this one of the logins the audit is about; optional, missing and first,
            # it changes nothing for the lines after it.
            main.append(("-session optional pam_slinit.so", "session optional pam_answers.so 0",
                         "session optional pam_answers.so 0"))
            self.modules.append("missing")
            self.broken[(name, 1)] = (0, False)
        self.fill(rng, name, main, rng.randint(1, 4), 0)
        if all(" include " in line[0] for lines in self.files.values() for line in lines):
            # Nothing at all: libpam refuses that, but a service need not define what its program
            # does not call, and the audit says nothing.
            main.append((f"{self.kind} required pam_permit.so",) * 3)
        for kind in ("auth", "account", "session"):
            if kind != self.kind:
                main.append((f"{kind} required pam_permit.so",) * 3)
        if self.kind != "session":
            main.append(("-session optional pam_slinit.so",) * 3)
        self.files[name] = main

    def fill(self, rng, name, lines, count, depth):
        self.files[name] = lines
        for _ in range(count):
            roll = rng.random()
            control, fails = rng.choice(CONTROLS)
            full = len(self.modules) >= (4 if self.kind == "session" else 3)
            if roll < 0.2 and depth < 2:
                inner = f"sub/{self.name}-{len(self.files)}"
                how = rng.choice(("include", "substack"))
                lines.append((f"{self.kind} {how} {inner}",) * 3)
                self.fill(rng, inner, [], rng.randint(0, 3), depth + 1)
            elif roll < 0.3 or full:
                if self.denies or rng.random() < 0.5:
                    lines.append((f"{self.kind} {control} pam_permit.so",) * 3)
                else:
                    self.denies = True
                    lines.append((f"{self.kind} {control} pam_deny.so",) * 2
                                 + (f"{self.kind} {control} pam_answers.so 9",))
            elif roll < 0.7:
                lines.append((f"{self.kind} {control} pam_answers.so {len(self.modules)}",) * 3)
                self.modules.append("installed")
            else:
                n = len(self.modules)
                mended = f"{self.kind} {control} pam_answers.so {n}"
                if roll < 0.92:
                    line = f"{rng.choice(('', '-'))}{self.kind} {control} pam_nothere.so"
                    state = "missing"
                else:
                    state = "broken"
                    what = rng.choice(("type", "control", "file", "module"))
                    # At the top a type libpam does not know is taken for auth.
                    if what == "type" and (depth > 0 or self.kind == "auth"):
                        line = f"sesion {control} pam_permit.so"
                    elif what == "module":
                        line = f"{self.kind} {control}"
                    else:
                        line = (f"{self.kind} include sub/nothere" if what == "file" else
                                f"{self.kind} {rng.choice(UNREADABLE)} pam_permit.so")
                        mended, fails = f"{self.kind} required pam_answers.so {n}", True
                lines.append((line, mended, mended))
                self.modules.append(state)
                self.broken[(name, len(lines))] = (n, fails)

    def query(self, installed, missing, broken, denied=None):
        what = {"installed": installed, "missing": missing, "broken": broken}
        return " ".join([self.name, "auth" if self.kind == "auth" else "-"] + [what[m] for m in self.modules]
                        + (["0"] * (9 - len(self.modules)) + [denied] if self.denies and denied else []))


def ask(stackapp, confdir, queries):
    out = subprocess.run([stackapp, confdir], input="\n".join(queries) + "\n", text=True,
                         stdout=subprocess.PIPE, check=True).stdout.splitlines()
    replies = {}
    for line in out:
        name, verdict, *called = line.split()
        replies[name] = (verdict == "in", {int(c) for c in called if c != "-"})
    assert len(replies) == len(queries), f"{len(replies)} replies to {len(queries)} queries"
    return replies


def main():
    work, audit, stackapp, libpam, modules, count, seed = sys.argv[1:8]
    os.makedirs(f"{work}/probe")
    with open(f"{work}/probe/svc", "w", encoding="ascii") as f:
        f.write("auth [default=4294967295] pam_permit.so\n")
        f.write("account required pam_permit.so\nsession required pam_permit.so\n")
    if ask(stackapp, f"{work}/probe", ["svc -"])["svc"][0]:
        CONTROLS.extend(WRAPPED)
    else:
        UNREADABLE.extend(control for control, _ in WRAPPED)
    rng = random.Random(int(seed))
    cases = [Case(rng, f"svc{i}") for i in range(int(count))]
    for which, tree in enumerate(("real", "mended", "open")):
        conf = f"{work}/{tree}/etc/pam.d"
        os.makedirs(f"{conf}/sub")
        for c in cases:
            for name, lines in c.files.items():
                with open(f"{conf}/{name}", "w", encoding="ascii") as f:
                    f.write("".join(line[which] + "\n" for line in lines))
    os.makedirs(f"{work}/real{modules}")
    os.makedirs(f"{work}/real/usr/lib", exist_ok=True)
    shutil.copy(libpam, f"{work}/real/usr/lib/libpam.so.0")
    for module in ("permit", "deny", "answers"):
        # What the audit wants of a module it does not load: that libpam could.
        shutil.copy(f"{modules}/pam_{module}.so", f"{work}/real{modules}/")

    real, mended, opened = (f"{work}/{tree}/etc/pam.d" for tree in ("real", "mended", "open"))
    usual = ask(stackapp, real, [c.query("0", "0", "0") for c in cases])
    anything = ask(stackapp, real, [c.query(ANY, "0", "0") for c in cases])
    fixed = ask(stackapp, mended, [c.query("0", ANY, ANY) for c in cases])
    some = ask(stackapp, opened, [c.query(*["0,7,10"] * 4) for c in cases])
    denied = ask(stackapp, opened, [c.query("0", "28", "6", "14" if c.kind == "session" else "7")
                                    for c in cases])
    reach = ask(stackapp, mended, [c.query(ANY, "28", "6") for c in cases])

    run = subprocess.run([audit, "--root", f"{work}/real", "--json", "--quiet"], stdout=subprocess.PIPE,
                         check=False)
    assert run.returncode in (0, 1), f"slpam-audit exited {run.returncode}"
    found = {c.name: [] for c in cases}
    for f in json.loads(run.stdout)["findings"]:
        for service in f["services"]:
            if service in found:
                found[service].append(f)

    wrong = 0
    tally = {"error": 0, "every login": 0, "hopeless": 0, "refused otherwise": 0,
             "closed": 0, "warned": 0, "clean": 0}
    for c in cases:
        findings = found[c.name]
        errors = [f for f in findings if f["level"] == "error"]
        problems = []
        due = not usual[c.name][0] and fixed[c.name][0]
        hopeless = not some[c.name][0]
        otherwise = not usual[c.name][0] and not due and not hopeless
        always = not anything[c.name][0]
        if otherwise:
            said = [f for f in findings if "counts as a success for it" in f["message"]
                    or "gets to this pam_deny.so" in f["message"]]
            tally["refused otherwise" if said else "closed"] += 1
            if not said and not (always and 9 in denied[c.name][1]):
                problems.append("libpam refuses it, nothing said")
            if errors and not always:
                problems.append("an error, and libpam lets some logins in")
        elif bool(errors) != (due or hopeless):
            problems.append(f"error {bool(errors)}, libpam says {due or hopeless}")
        elif hopeless:
            tally["hopeless"] += 1
        elif due:
            tally["error"] += 1
            tally["every login"] += always
            for f in errors:
                said = "every login" in f["message"]
                # The audit takes pam_authenticate() and pam_setcred() one at a time, and may miss
                # that no set of answers gets through both. It must not say so when one does.
                if said != always and (said or c.kind != "auth"):
                    problems.append(f"'every login' said {said}, libpam says {always}")
        elif usual[c.name][0]:
            warned = {(f["file"].removeprefix("/etc/pam.d/"), f["line"]) for f in findings
                      if "gets to this line" in f["message"]}
            for line, (n, fails) in c.broken.items():
                called = fails and n in reach[c.name][1]
                # For the same reason it may warn, in an auth stack, about a line that only
                # pam_setcred() could get to, with answers it cannot get.
                if fails is not None and (line in warned) != called and (called or c.kind != "auth"):
                    problems.append(f"{line} warned about {line in warned}, called {n in reach[c.name][1]}")
            tally["warned" if warned else "clean"] += 1
        if problems:
            wrong += 1
            if wrong <= 5:
                print(f"FAIL {c.name}: " + "; ".join(problems))
                for name, lines in c.files.items():
                    print("".join(f"    {name}: {line[0]}\n" for line in lines), end="")
                for f in findings:
                    print(f"    audit: {f['file']}:{f['line']}: {f['level']}: {f['message']}")
    if wrong:
        print(f"{wrong} of {len(cases)} random stacks (seed {seed}) judged differently by libpam and slpam-audit")
        return 1
    print(f"ok: {len(cases)} random stacks (seed {seed}) judged alike by libpam and slpam-audit: "
          + ", ".join(f"{v} {k}" for k, v in tally.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
