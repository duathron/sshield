"""The measuring program lab/logincost.py (the cost of the record at the login): that it times the login to the prompt,
alternates the builds, reads the excess from the medians and sees a brake. The real measurement (median of 20, two
builds) is `python3 lab/logincost.py --base ...` and needs a quiet machine; here the runs are short, the client is a
stand-in that plays the tool (a prompt, then `exit`), except in the last tests, which run the whole script against the
lab `sshd` with `--trial`.

Each test has a null control: a change of the program or of the stand-in that the same assertion must see.
"""

from __future__ import annotations

import functools
import subprocess
import sys
import time
from pathlib import Path

import logincost
import pytest
import throughput
from logincost import brake, excess_ms, login, order, paired
from real_lab import KIND

pytestmark = pytest.mark.timeout(90)

# A stand-in for the tool: waits `{delay}` seconds, shows the prompt of the tool (the arrow), and ends at `exit`.
STAND_IN = """
import sys, time
time.sleep({delay})
sys.stdout.write("prompt \\u276f "); sys.stdout.flush()
sys.stdin.readline()
"""
SILENT = "import sys, time\ntime.sleep(60)\n"


def stand_in(delay: float, script: str = STAND_IN) -> tuple[list[str], dict[str, str]]:
    return [sys.executable, "-c", script.format(delay=delay)], {"PATH": "/usr/bin:/bin", "TERM": "xterm"}


@functools.cache
def start_cost() -> float:
    """What the start of a stand-in takes on this machine now (the best of three, measured once): the wait of the tests
    is a multiple of it, so that a machine under load does not turn a test red for a reason that is not the program."""
    return min(login(*stand_in(0.0)) for _ in range(3))


def wait_of_tests() -> float:
    """One second, more on a busy machine, at most 6 s."""
    return min(6.0, max(1.0, 3 * start_cost()))


def test_the_login_is_timed_to_the_prompt_and_is_never_shorter_than_the_start_of_the_client_takes():
    """A time is never below the wait of the client (always true), and the best logins of a client without a wait are
    below the wait (the wait grows with the cost of a start, so a busy machine does not break it)."""
    wait = wait_of_tests()
    assert login(*stand_in(wait)) >= wait
    assert min(login(*stand_in(0.0)) for _ in range(3)) < wait  # null control: the bound is not a fixed floor


def test_a_client_that_never_shows_the_prompt_is_an_error_not_a_time(monkeypatch):
    monkeypatch.setattr(logincost, "LOGIN_SECONDS", wait_of_tests())
    with pytest.raises(RuntimeError, match="no prompt within"):
        login(*stand_in(0, SILENT))
    # null control: a client that does show it is not an error (with the time limit of a run, not the short one)
    monkeypatch.setattr(logincost, "LOGIN_SECONDS", 30.0)
    assert login(*stand_in(0.0)) > 0


def test_a_client_that_ends_before_the_prompt_is_an_error(monkeypatch):
    argv, env = [sys.executable, "-c", "pass"], {"PATH": "/usr/bin:/bin"}
    with pytest.raises(RuntimeError, match="ended before the prompt"):
        login(argv, env)


def test_the_excess_is_the_difference_of_the_medians_in_milliseconds_and_one_slow_run_does_not_move_it():
    assert excess_ms({"base": [1.0, 1.0, 1.0], "head": [1.3, 1.3, 1.3]}) == pytest.approx(300)
    assert excess_ms({"base": [1.0, 1.0, 9.0], "head": [1.3, 1.3, 1.3]}) == pytest.approx(300)
    assert excess_ms({"base": [1.3] * 3, "head": [1.0] * 3}) == pytest.approx(-300)
    # null control: the mean would have moved
    assert excess_ms({"base": [1.0, 1.0, 9.0], "head": [1.3, 1.3, 1.3]}) != pytest.approx(1000 * (1.3 - 11 / 3))


def test_the_order_alternates_and_each_build_goes_first_as_often_as_the_other():
    firsts = [order(i)[0] for i in range(8)]
    assert firsts == ["base", "base", "head", "head", "base", "base", "head", "head"]
    assert all(set(order(i)) == {"base", "head"} for i in range(8))
    assert firsts.count("base") == firsts.count("head")


def test_paired_gives_each_build_the_number_of_runs_asked_for_after_one_that_is_not_counted(monkeypatch):
    calls: list[str] = []

    def fake(argv, env, ready=None):
        calls.append(argv[0])
        return 0.1

    monkeypatch.setattr(logincost, "login", fake)
    out = paired({"base": (["a"], {}), "head": (["b"], {})}, 3)
    assert {k: len(v) for k, v in out.items()} == {"base": 3, "head": 3}
    assert calls[:2] == ["a", "b"] and len(calls) == 8
    # null control: the order of the counted runs is the alternating one
    assert calls[2:] == ["a", "b", "a", "b", "b", "a"]


def test_paired_logins_of_a_build_that_waits_are_all_longer_than_its_wait():
    wait = wait_of_tests()
    times = paired({"base": stand_in(0.0), "head": stand_in(wait)}, 3)
    assert min(times["head"]) >= wait
    same = paired({"base": stand_in(0.0), "head": stand_in(0.0)}, 3)
    assert min(same["head"]) < wait  # null control: a build without a wait has a run below that bound


def test_the_brake_waits_and_then_runs_the_build_with_its_arguments(tmp_path: Path):
    echo = Path("/bin/echo")
    braked = brake(tmp_path, echo, 2.0)
    start = time.monotonic()
    out = subprocess.run([str(braked), "-n", "a b", "c"], capture_output=True, text=True, check=True).stdout
    assert out == "a b c"
    assert time.monotonic() - start >= 2.0
    # null control: without the brake the same call is quicker than its wait (`echo` alone is, also on a busy machine)
    start = time.monotonic()
    subprocess.run([str(echo), "-n", "a"], capture_output=True, check=True)
    assert time.monotonic() - start < 2.0


def test_a_machine_that_stays_busy_gives_no_run(monkeypatch, capsys):
    monkeypatch.setattr(throughput, "cpu_wait", lambda trial: (97, False))
    me = Path(sys.executable)
    assert logincost.main(["--base", str(me), "--head", str(me), "--runs", "1"]) == 1
    assert "not a measurement" in capsys.readouterr().err


def test_a_missing_build_is_refused_before_anything_starts(tmp_path: Path, capsys):
    me = Path(sys.executable)
    assert logincost.main(["--base", str(tmp_path / "none"), "--head", str(me)]) == 2
    assert "--base" in capsys.readouterr().err
    assert logincost.main(["--base", str(me), "--head", str(tmp_path / "none")]) == 2
    assert "--head" in capsys.readouterr().err


def test_the_whole_script_against_the_lab_sshd_with_a_trial(capsys):
    from cases import shld_binary

    binary = str(shld_binary())
    code = logincost.main(["--server", KIND, "--base", binary, "--head", binary, "--runs", "2", "--trial"])
    out = capsys.readouterr().out
    assert code == 0, out
    assert "TRIAL head against base: base median" in out and "excess" in out
    assert "a stand-in that adds 800 ms is red: ok" in out
    assert "the same build against itself stays within the limit: ok" in out
    assert "FAIL" not in out and "trial, criterion not judged" in out


def test_null_control_a_brake_that_does_not_brake_fails_the_script(monkeypatch, capsys):
    from cases import shld_binary

    monkeypatch.setattr(logincost, "brake", lambda directory, binary, seconds=0: binary)
    binary = str(shld_binary())
    code = logincost.main(["--server", KIND, "--base", binary, "--head", binary, "--runs", "2", "--trial"])
    out = capsys.readouterr().out
    assert code == 1, out
    assert "FAIL (it passed)" in out


def test_the_criterion_is_in_the_exit_code_when_it_is_no_trial(monkeypatch, capsys, tmp_path: Path):
    """A head that starts 800 ms late is over the limit: exit 1 and RED. The same build as base and head is not."""
    from cases import shld_binary

    monkeypatch.setattr(throughput, "cpu_wait", lambda trial: (None, True))
    binary = shld_binary()
    slow = brake(tmp_path, binary, 0.8)
    code = logincost.main(["--server", KIND, "--base", str(binary), "--head", str(slow), "--runs", "2", "--no-null"])
    out = capsys.readouterr().out
    assert code == 1, out
    assert "criterion: excess +" in out and "RED" in out
    code = logincost.main(["--server", KIND, "--base", str(binary), "--head", str(binary), "--runs", "2", "--no-null"])
    out = capsys.readouterr().out
    assert code == 0, out
    assert "criterion: excess" in out and "RED" not in out
