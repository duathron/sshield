"""L2, the measuring program lab/throughput.py: that it counts, times, brakes and reads memory as it says. The real
measurement (200 MB, median of 5) is `python3 lab/throughput.py` and needs a quiet machine; here the runs are short and
the client is a stand-in that plays the shell of the host, except in the last tests, which run the whole script against
the lab `sshd` with a few megabytes and `--trial`.

Each test has a null control: a change of the program or of the stand-in that the same assertion must see.
"""

from __future__ import annotations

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


def test_null_control_a_driver_that_looks_for_the_typed_line_stops_too_early(monkeypatch):
    """The terminal echoes the typed line, which holds `DONE-$((6*7))`. A mark that the echo also contains ends the run
    before the bytes came; the mark of the program does not."""
    monkeypatch.setattr(throughput, "END_MARK", b"DONE-")
    r = run(2 * MB)
    assert r.received < 2 * MB


def test_the_count_sees_a_client_that_sends_ten_bytes_less_than_asked_for():
    whole = run(100_000)
    short = run(100_000, short=10)
    assert whole.received >= 100_000
    assert short.received < whole.received


def test_the_brake_makes_the_same_client_slower_by_the_factor_it_is_set_to():
    fast = run(4 * MB)
    cap = 4 * MB / fast.seconds / 4  # a quarter of the speed that was just measured
    slow = run(4 * MB, cap=cap)
    assert slow.seconds >= 2 * fast.seconds, (fast.seconds, slow.seconds)
    assert slow.received >= 4 * MB  # slowed, not cut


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
    assert ratio_of({"ssh": [1.0] * 5, "shld": [1.26] * 5}) > throughput.LIMIT
    assert ratio_of({"ssh": [1.0] * 5, "shld": [1.25] * 5}) <= throughput.LIMIT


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
    code = throughput.main(["--server", KIND, "--mb", "3", "--runs", "2", "--trial"])
    out = capsys.readouterr().out
    assert code == 1, out
    assert "FAIL (it passed)" in out
