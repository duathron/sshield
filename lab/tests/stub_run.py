"""Entry point for test_run.py: `run.py` with `run_group` (and for some modes the lab) replaced.

The mode comes from SHIELD_STUB. run.py starts its workers with the path of the script it was started from, so
the workers run through this file too and see the same replacement.
"""

import getpass
import os
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import cases  # noqa: E402
import run  # noqa: E402
import server  # noqa: E402
from term import Terminal  # noqa: E402

MODE = os.environ["SHIELD_STUB"]


@contextmanager
def fake_lab(kind, force_command=None, sshd_options=()):
    with tempfile.TemporaryDirectory(prefix="shl-stub-") as d:
        p = Path(d)
        yield server.Lab(p, p / "config", p / "config_locked", "s3cretw0rd", "lab")


def all_ok(group, target, lab, on_result=None):
    return [cases.Result(name, True, "", 0.01) for name in cases.CASES[group]]


def missing_one(group, target, lab, on_result=None):
    return all_ok(group, target, lab)[:-1] if group == "login" else all_ok(group, target, lab)


def duplicate(group, target, lab, on_result=None):
    res = all_ok(group, target, lab)
    return [*res, res[0]] if group == "disconnect" else res


def one_red(group, target, lab, on_result=None):
    res = all_ok(group, target, lab)
    if group == "background":
        res[0] = cases.Result(res[0].case, False, "it went wrong", 0.01)
    return res


def leak(group, target, lab, on_result=None):
    user, home = getpass.getuser(), str(Path.home())
    if group == "disconnect":
        raise RuntimeError(f"cannot read {home}/x for {user} with s3cretw0rd")
    res = all_ok(group, target, lab)
    if group == "session":
        res[0] = cases.Result(res[0].case, False, f"{user} {home}/a s3cretw0rd", 0.01)
    return res


def hold(group, target, lab, on_result=None):
    """Real lab, real login in a real terminal, then hang. The test ends the run from outside."""
    if group != "session":
        return []
    t = Terminal(lab.dir)
    t.send(target.command(lab.config) + "\r")
    if not t.expect(target.prompt, 20):
        raise RuntimeError("stub: no login")
    marker = Path(os.environ["SHIELD_STUB_MARKER"])
    marker.write_text("\n".join([str(lab.dir), str(t.pid), *map(str, t.children())]))
    time.sleep(600)
    return []


def slowclean(group, target, lab, on_result=None):
    """Hang; when the worker is ended, take SHIELD_STUB_CLEAN seconds to clean up and only then leave the marker."""
    base = os.environ["SHIELD_STUB_MARKER"]
    try:
        Path(f"{base}.{group}.up").write_text("up")
        time.sleep(600)
    finally:
        time.sleep(float(os.environ["SHIELD_STUB_CLEAN"]))
        Path(f"{base}.{group}").write_text("cleaned")
    return []


def log(line):
    """Append one line to the file named by SHIELD_STUB_LOG (used by the matrix tests)."""
    path = os.environ.get("SHIELD_STUB_LOG")
    if path:
        with open(path, "a") as f:
            f.write(line + "\n")


def faults(group, target, lab, on_result=None):
    """A matrix run against a pretend wrapper: the cases of the fault's table row are red, nothing else.

    SHIELD_STUB_ARG = "<variant>:<fault>" bends the row of one fault: weak (nothing red), needs (red only through
    the "not run: needs" rule), extra (one more case red), error (the worker raises), sleep (hangs, logs its pids).
    """
    variant, _, bent = os.environ.get("SHIELD_STUB_ARG", "").partition(":")
    name = target.name.removeprefix("fault:")
    required = cases.FAULTS.get(name, ())
    hit = bent == name
    if hit and variant == "error":
        raise RuntimeError("stub: driver error")
    if hit and variant == "sleep":
        log(f"W {os.getpid()} {os.getppid()}")
        time.sleep(600)
    time.sleep(float(os.environ.get("SHIELD_STUB_DELAY", "0")))
    out = []
    for case in cases.CASES[group]:
        red = case in required and not (hit and variant == "weak")
        detail = "forced red"
        if red and hit and variant == "needs":
            detail = "not run: needs 'x', which is not ok"
        if not red and hit and variant == "extra" and case == cases.CASES[group][-1] and case not in required:
            red, detail = True, "extra red"
        out.append(cases.Result(case, not red, detail if red else "", 0.01))
    return out


MODES = {
    "green": all_ok,
    "missing": missing_one,
    "duplicate": duplicate,
    "red": one_red,
    "leak": leak,
    "hold": hold,
    "faults": faults,
    "slowclean": slowclean,
}
run.run_group = MODES[MODE]
if MODE != "hold":
    run.lab = fake_lab
parent = MODE == "faults" and "--worker" not in sys.argv  # workers start through this file too
if parent:
    log(f"S {os.getpid()} {time.monotonic():.3f} {' '.join(sys.argv[1:])}")
code = run.main(sys.argv[1:])
if parent:
    log(f"E {os.getpid()} {time.monotonic():.3f}")
sys.exit(code)
