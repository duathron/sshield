"""`run.py --repeat N`, J2: Ctrl-Z at the passphrase prompt, `fg`, passphrase, many times.

The null control is `--target early-stop`, a stand-in that stops itself before its `ssh` has stopped. The same slow
`ssh` under `shld` is green: what is red is the wrapper, not the `ssh`.
"""

from __future__ import annotations

import shlex
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import cases
import pytest
from real_lab import KIND
from server import lab as server_lab
from term import LOCAL_PROMPT

LAB = Path(__file__).resolve().parent.parent


def run(*args: str) -> subprocess.CompletedProcess[str]:
    argv = [sys.executable, str(LAB / "run.py"), "--server", KIND, *args]
    return subprocess.run(argv, capture_output=True, text=True, timeout=100, check=False)


def test_repeat_is_green_with_ssh_and_with_shld():
    for target in ("ssh", "shld"):
        done = run("--target", target, "--repeat", "2")
        assert done.returncode == 0, done.stdout + done.stderr
        assert "2 of 2 ok, exit 0" in done.stdout, done.stdout


@pytest.mark.timeout(120)
def test_null_control_a_stop_before_ssh_has_stopped_is_red():
    done = run("--target", "early-stop", "--repeat", "2")
    assert done.returncode == 1, done.stdout + done.stderr
    assert "0 of 2 ok, exit 1" in done.stdout, done.stdout
    assert "no passphrase prompt again after fg" in done.stdout, done.stdout


def test_shld_waits_for_a_slow_ssh(tmp_path):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "ssh").symlink_to(LAB / "slow_ssh.py")
    shld = cases.lookup_target("shld")
    slow = cases.Target(
        "shld-slow",
        lambda config: f"PATH={shlex.quote(str(tmp_path / 'bin'))}:$PATH {shld.command(config)}",
        cases.PROMPT,
        shld.sigterm_status,
    )
    lab = SimpleNamespace(dir=tmp_path, passphrase="typed-" + tmp_path.name, config_locked=tmp_path / "config")
    lab.config_locked.write_text("")
    assert cases._ctrl_z_fg_login(slow, lab) == (True, "")


def test_repeat_takes_no_group():
    done = run("--target", "ssh", "--repeat", "2", "--group", "login")
    assert done.returncode == 2, done.stdout + done.stderr


def background_start(target: cases.Target, lab) -> tuple[str, bool]:
    """`&` with a passphrase, then exactly one `fg`: (what did not go well, empty if all did; the passphrase showed)."""
    t = cases._local(lab)
    try:

        def shows() -> bool:
            return lab.passphrase in t.text() or lab.passphrase in t.seen()

        t.send(target.command(lab.config_locked) + " &\r")
        if not t.expect(r"suspended \(tty (input|output)\)", 10):
            return "not stopped in the background: " + t.tail(400), shows()
        t.send("fg\r")
        if not t.expect("passphrase", 10):
            return "no passphrase prompt after fg: " + t.tail(400), shows()
        cases._settle(t)
        t.send(lab.passphrase + "\r")
        remote = t.expect(target.prompt, 20)
        shown = shows()
        if not remote:
            return "no remote prompt after one fg: " + t.tail(400), shown
        t.send("exit\r")
        if not t.expect(LOCAL_PROMPT, 10):
            return "no local prompt after exit: " + t.tail(400), shown
        t.send('echo "jobs=($(jobs))"\r')
        return ("" if t.expect(r"jobs=\(\)", 5) else "a job is left: " + t.tail(400)), shown
    finally:
        t.close()


@pytest.mark.timeout(400)
def test_a_background_start_with_a_passphrase_needs_one_fg_and_shows_no_more_than_ssh():
    """What the terminal shows here is up to `ssh` and the shell: on macOS plain `ssh` echoes the passphrase after a
    background start. So the measure for it is plain `ssh` in the same lab, not "never"."""
    shown = {}
    for name in ("ssh", "shld"):
        target = cases.lookup_target(name)
        with server_lab(KIND, force_command=target.force_command) as lb:
            runs = [background_start(target, lb) for _ in range(20)]
        assert not [why for why, _ in runs if why], (name, runs)
        shown[name] = sum(seen for _, seen in runs)
    print(f"passphrase shown in 20 background starts: {shown}")
    assert shown["shld"] <= shown["ssh"], shown
