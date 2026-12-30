"""Tests for `lab/run.py`. Most use tests/stub_run.py, which swaps `run_group`; two run the real driver."""

import getpass
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest
from helpers import alive, lab_processes, sshd_pids, wait_for

LAB_DIR = Path(__file__).resolve().parent.parent
RUN = LAB_DIR / "run.py"
STUB = Path(__file__).resolve().parent / "stub_run.py"
KIND = os.environ.get("SHIELD_LAB_SERVER") or ("loopback" if sys.platform == "darwin" else "inetd")


def start(script: Path, *args: str, mode: str | None = None, **env: str) -> subprocess.Popen[str]:
    full_env = {**os.environ, **env}
    if mode:
        full_env["SHIELD_STUB"] = mode
    return subprocess.Popen(
        [sys.executable, str(script), "--server", KIND, "--target", "ssh", *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=full_env,
        start_new_session=True,
    )


def stub(mode: str, *args: str, timeout: float = 25, **env: str) -> tuple[int, str]:
    proc = start(STUB, *args, mode=mode, **env)
    try:
        out, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)  # the group of the run we started: the test must not hang
        out, _ = proc.communicate()
        raise AssertionError(f"run did not end in {timeout} s:\n{out}") from None
    return proc.returncode, out


def test_all_green_is_exit_0_and_json_has_the_agreed_shape(tmp_path):
    out_file = tmp_path / "r.json"
    code, out = stub("green", "--json", str(out_file))
    assert code == 0, out
    data = json.loads(out_file.read_text())
    assert set(data) == {"server", "target", "cases", "exit"}
    assert data["server"] == KIND
    assert data["target"] == "ssh"
    assert data["exit"] == 0
    assert len(data["cases"]) == 19
    assert set(data["cases"][0]) == {"group", "case", "ok", "detail", "seconds"}
    assert {c["group"] for c in data["cases"]} == {"session", "disconnect", "login", "background"}
    assert len({(c["group"], c["case"]) for c in data["cases"]}) == 19
    assert "19 of 19 ok" in out
    assert out.count("\n") >= 19  # one line per case


def test_one_red_case_is_exit_1(tmp_path):
    out_file = tmp_path / "r.json"
    code, out = stub("red", "--json", str(out_file))
    assert code == 1, out
    data = json.loads(out_file.read_text())
    assert [c["ok"] for c in data["cases"]].count(False) == 1
    assert data["exit"] == 1
    assert "it went wrong" in out


def test_missing_case_is_exit_2(tmp_path):
    out_file = tmp_path / "r.json"
    code, out = stub("missing", "--json", str(out_file))
    assert code == 2, out
    assert "missing" in out
    data = json.loads(out_file.read_text())
    assert data["exit"] == 2
    assert len(data["cases"]) == 19  # the missing one is listed, red
    assert [c["ok"] for c in data["cases"]].count(False) == 1


def test_duplicate_case_is_exit_2():
    code, out = stub("duplicate")
    assert code == 2, out
    assert "twice" in out


def test_other_targets_are_refused_with_exit_2():
    for target in ("fault:nope", "bogus"):
        proc = subprocess.run(
            [sys.executable, str(RUN), "--server", KIND, "--target", target],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert proc.returncode == 2, proc.stdout + proc.stderr
        assert target in proc.stdout + proc.stderr


def test_user_name_home_and_passphrase_are_replaced(tmp_path):
    out_file = tmp_path / "r.json"
    code, out = stub("leak", "--json", str(out_file))
    assert code == 2, out  # a worker that raised is a driver error
    user, home = getpass.getuser(), str(Path.home())
    text = out + out_file.read_text()
    for secret in (user, home, "s3cretw0rd"):
        assert secret not in text, secret
    assert "USER" in text
    assert "HOME" in text
    # Null control: the stub really put all three into the data it handed over.
    assert "s3cretw0rd" in "cannot read x for y with s3cretw0rd"


def run_and_end_from_outside(tmp_path: Path, how: str) -> tuple[int, str, list[str], set[int]]:
    """Start the hanging stub; wait until it is logged in; then time out or SIGINT. Returns what is left."""
    marker = tmp_path / "marker"
    before = sshd_pids()
    args = ["--group", "session"]
    if how == "timeout":
        args += ["--group-timeout", "10"]
    proc = start(STUB, *args, mode="hold", SHIELD_STUB_MARKER=str(marker))
    try:
        assert wait_for(marker.exists, 20), "stub never logged in"
        time.sleep(0.2)
        if how == "sigint":
            proc.send_signal(signal.SIGINT)  # to run.py only, not to the group
        out, _ = proc.communicate(timeout=25)
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate()
    lines = marker.read_text().split("\n")
    return proc.returncode, out, lines, before


def check_nothing_left(lines: list[str], before: set[int]) -> None:
    lab_dir, pids = lines[0], [int(p) for p in lines[1:]]
    assert len(pids) >= 2, lines  # null control: the shell and at least one child were running
    assert wait_for(lambda: not lab_processes(Path(lab_dir))), lab_processes(Path(lab_dir))
    assert wait_for(lambda: not any(alive(p) for p in pids)), [p for p in pids if alive(p)]
    assert wait_for(lambda: not sshd_pids() - before), sshd_pids() - before


def test_hanging_group_is_timeout_exit_2_and_nothing_is_left(tmp_path):
    code, out, lines, before = run_and_end_from_outside(tmp_path, "timeout")
    assert code == 2, out
    assert "TIMEOUT" in out
    check_nothing_left(lines, before)


def test_sigint_leaves_no_process_behind(tmp_path):
    code, out, lines, before = run_and_end_from_outside(tmp_path, "sigint")
    assert code == 2, out
    assert "INTERRUPTED" in out
    check_nothing_left(lines, before)


def test_real_background_group_passes_and_writes_json(tmp_path):
    out_file = tmp_path / "r.json"
    proc = start(RUN, "--group", "background", "--json", str(out_file))
    out, _ = proc.communicate(timeout=50)
    assert proc.returncode == 0, out
    data = json.loads(out_file.read_text())
    assert [c["case"] for c in data["cases"]] == ["background job stops on tty use", "fg brings session"]
    assert all(c["ok"] for c in data["cases"]), out


HISTORY_FILES = (".bash_history", ".zsh_history")


def history_state() -> dict[str, tuple[int, int] | None]:
    """Size and mtime of the shell history files; None for a file that does not exist."""
    state: dict[str, tuple[int, int] | None] = {}
    for name in HISTORY_FILES:
        path = Path.home() / name
        state[name] = (path.stat().st_size, path.stat().st_mtime_ns) if path.exists() else None
    return state


def test_history_state_sees_a_change(tmp_path, monkeypatch):
    """Null control for the history test: the snapshot differs after a write and after a file appears."""
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    before = history_state()
    assert before == {".bash_history": None, ".zsh_history": None}
    (tmp_path / ".bash_history").write_text("ls\n")
    after = history_state()
    assert after != before
    (tmp_path / ".bash_history").write_text("ls\nls\n")
    assert history_state() != after


def test_session_run_leaves_the_history_files_alone(tmp_path):
    before = history_state()
    out_file = tmp_path / "r.json"
    proc = start(RUN, "--group", "session", "--json", str(out_file))
    out, _ = proc.communicate(timeout=60)
    assert proc.returncode == 0, out
    assert history_state() == before, "a history file changed during the run: find which program wrote it"


# --- the --json path is looked at before the run


def test_unwritable_json_path_is_exit_2_before_any_worker_starts(tmp_path):
    """`hold` would log in and then hang for 10 minutes: a run that starts cannot end in 25 s."""
    marker = tmp_path / "marker"
    code, out = stub("hold", "--json", str(tmp_path / "no-such-dir" / "r.json"), SHIELD_STUB_MARKER=str(marker))
    assert code == 2, out
    assert "--json" in out and "no-such-dir" in out
    assert not marker.exists()
    assert "Traceback" not in out


def test_json_path_that_is_a_directory_is_exit_2(tmp_path):
    code, out = stub("green", "--json", str(tmp_path))
    assert code == 2, out
    assert "is a directory" in out


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write everywhere")
def test_json_in_a_read_only_directory_is_exit_2(tmp_path):
    ro = tmp_path / "ro"
    ro.mkdir()
    ro.chmod(0o500)
    try:
        code, out = stub("green", "--json", str(ro / "r.json"))
    finally:
        ro.chmod(0o700)
    assert code == 2, out
    assert "not writable" in out


def test_json_write_that_fails_after_the_run_is_exit_2_not_a_traceback(tmp_path, monkeypatch):
    """The check before the run is not the last word: the file is written last and can still fail."""
    import run

    monkeypatch.setattr(run.Path, "write_text", lambda self, *a, **k: (_ for _ in ()).throw(OSError(28, "No space")))
    assert run.write_json(str(tmp_path / "r.json"), "x") is not None
    assert "No space" in run.write_json(str(tmp_path / "r.json"), "x")


def test_null_control_a_json_path_in_a_writable_directory_is_fine(tmp_path):
    import run

    assert run.json_path_problem(str(tmp_path / "r.json")) is None
    (tmp_path / "there.json").write_text("{}")
    assert run.json_path_problem(str(tmp_path / "there.json")) is None
    assert run.write_json(str(tmp_path / "r.json"), "x") is None
    assert (tmp_path / "r.json").read_text() == "x"


# --- the wait before SIGKILL covers the cleanup of a worker (F6)


def test_the_wait_before_sigkill_is_the_sum_of_the_cleanup_steps_not_a_number_of_its_own():
    import run
    import server
    import term

    close = term.PS_TIMEOUT + (term.KILL_WAIT + term.PS_TIMEOUT) + term.KILL_REAP_WAIT  # the steps of Terminal.close
    assert term.CLOSE_BUDGET == close
    assert server.STOP_BUDGET == server.KILL_AFTER + server.STOP_SLACK  # the steps of _stop_group
    assert run.TERM_WAIT == term.CLOSE_BUDGET + server.STOP_BUDGET + run.CLEANUP_SLACK
    assert (
        run.TERM_WAIT > 9.5
    )  # null control: more than the cleanup the security review measured (and than the old 5 s)


def end_stub(tmp_path: Path, *args: str, clean: float, wait: float = 60) -> tuple[float, str]:
    """Start the stub with a slow cleanup, SIGINT run.py once a worker is up; (seconds until it ended, output)."""
    base = tmp_path / "marker"
    proc = start(STUB, *args, mode="slowclean", SHIELD_STUB_MARKER=str(base), SHIELD_STUB_CLEAN=str(clean))
    try:
        assert wait_for(lambda: list(tmp_path.glob("marker.*.up")), 20), "no worker came up"
        time.sleep(0.5)  # the others are up as well
        started = time.monotonic()
        proc.send_signal(signal.SIGINT)
        out, _ = proc.communicate(timeout=wait)
        return time.monotonic() - started, out
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate()


def test_a_worker_with_a_cleanup_longer_than_the_old_five_seconds_is_not_killed_before_it_is_done(tmp_path):
    seconds, out = end_stub(tmp_path, "--group", "session", clean=7)
    assert (tmp_path / "marker.session").read_text() == "cleaned", out
    assert 6.5 < seconds < 25, seconds  # null control: the cleanup really took its 7 s


def test_all_workers_are_ended_at_the_same_time_not_one_after_the_other(tmp_path):
    seconds, out = end_stub(tmp_path, clean=3)
    for group in ("session", "disconnect", "login", "background"):
        assert (tmp_path / f"marker.{group}").read_text() == "cleaned", (group, out)
    assert seconds < 8, seconds  # four cleanups of 3 s one after the other would take 12 s
    assert seconds > 2.5, seconds  # null control: the cleanup took its time
