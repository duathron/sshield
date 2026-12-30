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
def fake_lab(kind):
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


MODES = {"green": all_ok, "missing": missing_one, "duplicate": duplicate, "red": one_red, "leak": leak, "hold": hold}
run.run_group = MODES[MODE]
if MODE != "hold":
    run.lab = fake_lab
sys.exit(run.main(sys.argv[1:]))
