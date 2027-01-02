"""L2, the measuring program lab/throughput.py: that it counts, times, brakes and reads memory as it says. The real
measurement (200 MB, median of 5) is `python3 lab/throughput.py` and needs a quiet machine; here the runs are short and
the client is a stand-in that plays the shell of the host, except in the last tests, which run the whole script against
the lab `sshd` with a few megabytes and `--trial`.

Each test has a null control: a change of the program or of the stand-in that the same assertion must see.
"""

from __future__ import annotations

import time

import pytest
import throughput
from real_lab import KIND
from throughput import STAND_IN, drive, order, ratio_of, stand_in

MB = throughput.MB
pytestmark = pytest.mark.timeout(90)


def run(nbytes: int, cap: float = 0.0, short: int = 0, extra: str = "") -> throughput.Run:
    argv, env = stand_in(STAND_IN.format(short=short, extra=extra))
    return drive(argv, env, throughput.READY["ssh"], nbytes, cap)


def test_the_driver_counts_every_byte_and_stops_at_the_mark_that_the_shell_computed():
    r = run(2 * MB)
    assert r.received >= 2 * MB
    assert r.seconds > 0


def test_the_typed_line_does_not_hold_the_end_mark_that_the_shell_computes():
    """The terminal echoes the typed line, which holds `DONE-$((6*7))`, not the mark: the driver cannot stop at the
    echo. (A test that ran a driver with a shorter mark against a stand-in raced with how the echo was cut into
    reads.)"""
    line = throughput.command_line(1000)
    assert throughput.END_MARK not in line
    assert not throughput.ends_with_mark(line[-throughput.TAIL :])
    # null control: a mark that the typed line does hold would stop the driver at the echo
    assert throughput.ends_with_mark(line[-throughput.TAIL :].replace(b"$((6*7))", b"42")) is True
    assert b"DONE-" in line


def test_the_count_sees_a_client_that_sends_ten_bytes_less_than_asked_for():
    whole = run(100_000)
    short = run(100_000, short=10)
    assert whole.received >= 100_000
    assert short.received < whole.received


def test_the_brake_lets_at_most_the_speed_it_is_set_to_through(monkeypatch):
    """A fixed speed, not one taken from a run just made: a stalled machine must not make the brake stricter. The speed
    counts from the start of the run, so a sleep that runs long (a busy machine) is made up for."""
    slept: list[float] = []
    real = time.sleep
    monkeypatch.setattr(throughput.time, "sleep", lambda seconds: (slept.append(seconds), real(seconds))[1])
    cap = MB // 4  # bytes per second: far below what a stand-in delivers, also on a busy machine
    slow = run(MB // 4, cap=cap)
    assert slow.received >= MB // 4  # slowed, not cut
    assert slow.seconds >= 0.8 * slow.received / cap  # the last block is not waited for
    assert slept
    # null control: without a brake the reader does not wait at all
    slept.clear()
    assert run(MB // 4).received >= MB // 4
    assert slept == []


def test_the_memory_meter_reads_what_the_client_holds_and_a_plain_one_reads_less():
    held = run(1000, extra="hold = bytearray(b'y' * (120 * 1024 * 1024))")
    plain = run(1000)
    assert held.peak_kb >= 120 * 1024
    assert plain.peak_kb < 100 * 1024
    assert plain.peak_kb > 0


def test_the_controls_of_the_script_hold_for_their_stand_ins():
    ok, text = throughput.control_meter()
    assert ok, text
    ok, text = throughput.control_bytes(50_000)
    assert ok, text


def test_null_control_the_meter_control_is_red_for_a_stand_in_that_holds_too_little():
    ok, text = throughput.control_meter(held_mb=250)
    assert ok, text
    ok, _text = throughput.control_meter(held_mb=250, really_held_mb=50)
    assert not ok


def test_the_order_alternates_and_each_client_goes_first_as_often_as_the_other():
    firsts = [order(i)[0] for i in range(10)]
    assert firsts == ["ssh", "ssh", "shld", "shld", "ssh", "ssh", "shld", "shld", "ssh", "ssh"]
    assert all(set(order(i)) == {"ssh", "shld"} for i in range(10))
    assert firsts.count("ssh") == 6 and firsts.count("shld") == 4  # 10 pairs: the turn is every second pair


def test_the_ratio_is_the_ratio_of_the_medians_and_one_slow_run_does_not_move_it():
    times = {"ssh": [1.0, 1.1, 1.0, 1.2, 1.0], "shld": [1.2, 1.2, 9.0, 1.3, 1.2]}
    assert ratio_of(times) == pytest.approx(1.2 / 1.0)
    assert throughput.LIMIT == 1.4
    assert ratio_of({"ssh": [1.0] * 5, "shld": [1.41] * 5}) > throughput.LIMIT
    assert ratio_of({"ssh": [1.0] * 5, "shld": [1.4] * 5}) <= throughput.LIMIT


def test_a_machine_that_stays_busy_gives_no_run(monkeypatch, capsys):
    monkeypatch.setattr(throughput, "cpu_wait", lambda trial: (97, False))
    assert throughput.main(["--mb", "1", "--runs", "1"]) == 1
    assert "not a measurement" in capsys.readouterr().err


def test_null_control_the_same_machine_is_no_reason_to_refuse_a_trial(monkeypatch):
    seen = []
    monkeypatch.setattr(throughput, "cpu_wait", lambda trial: seen.append(trial) or (None, True))
    monkeypatch.setattr(throughput, "lab", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("stop here")))
    with pytest.raises(RuntimeError, match="stop here"):
        throughput.main(["--mb", "1", "--runs", "1", "--trial"])
    assert seen == [True]


def test_the_whole_script_against_the_lab_sshd_with_a_few_megabytes(capsys):
    code = throughput.main(["--server", KIND, "--mb", "3", "--runs", "2", "--trial"])
    out = capsys.readouterr().out
    assert code == 0, out
    assert "TRIAL ssh: median" in out and "TRIAL shld: median" in out
    assert "received at the least" in out and "TRIAL memory: peak" in out
    assert "ok, red as it must be" in out
    assert "control meter" in out and "control bytes" in out and "FAIL" not in out
    assert "trial, criteria not judged" in out


def test_null_control_a_brake_that_does_not_brake_fails_the_script(monkeypatch, capsys):
    """The script must report FAIL when the brake does not slow `shld` down: the brake is taken away here."""
    real = throughput.drive

    def no_brake(argv, env, ready, nbytes, cap=0.0):
        return real(argv, env, ready, nbytes, 0.0)

    monkeypatch.setattr(throughput, "drive", no_brake)
    # a limit of 1.6, not the 1.4 of the real check (it must stay above it): two runs of 3 MB differ by more than
    # 25 % by themselves, and the brake that is taken away must not look like a brake because of that (the real
    # brake gives 4 times and more against the unbraked run)
    code = throughput.main(["--server", KIND, "--mb", "3", "--runs", "2", "--trial", "--limit", "1.6"])
    out = capsys.readouterr().out
    assert code == 1, out
    assert "FAIL (it passed)" in out
