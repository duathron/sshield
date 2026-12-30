"""Tests for the fault table, `lab/fault.py` and `lab/matrix.py`.

Most matrix tests run the matrix against tests/stub_run.py (a pretend run.py whose cases are red exactly where the
table says). A few run the real wrapper through the real lab.
"""

import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

import cases
import matrix
import pytest
from helpers import alive, lab_processes, wait_for
from server import lab
from term import Terminal

LAB_DIR = Path(__file__).resolve().parent.parent
MATRIX = LAB_DIR / "matrix.py"
FAULT = LAB_DIR / "fault.py"
RUN = LAB_DIR / "run.py"
STUB = Path(__file__).resolve().parent / "stub_run.py"
KIND = os.environ.get("SHIELD_LAB_SERVER") or ("loopback" if sys.platform == "darwin" else "inetd")
ALL_CASES = {c for group in cases.CASES.values() for c in group}


def start_matrix(*args: str, mode: str = "faults", arg: str = "", log: Path | None = None, delay: float = 0.0):
    env = {**os.environ, "SHIELD_STUB": mode, "SHIELD_STUB_ARG": arg, "SHIELD_STUB_DELAY": str(delay)}
    if log:
        env["SHIELD_STUB_LOG"] = str(log)
    return subprocess.Popen(
        [sys.executable, str(MATRIX), "--server", KIND, "--run-script", str(STUB), *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=env,
        start_new_session=True,
    )


def run_matrix(*args: str, timeout: float = 60, **kw) -> tuple[int, str]:
    proc = start_matrix(*args, **kw)
    try:
        out, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)  # the group of the matrix we started
        out, _ = proc.communicate()
        raise AssertionError(f"matrix did not end in {timeout} s:\n{out}") from None
    return proc.returncode, out


def block(out: str, fault: str) -> str:
    """The lines of one fault in the matrix output: its header and the three detail lines."""
    lines = out.splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.split()[:1] == [fault])
    return "\n".join(lines[start : start + 4])


# --- the table


def test_table_covers_all_cases_and_names_only_real_ones():
    assert len(ALL_CASES) == sum(len(g) for g in cases.CASES.values())  # no name twice
    assert matrix.table_problems(cases.FAULTS) == []
    assert {c for row in cases.FAULTS.values() for c in row} == ALL_CASES


def test_table_problems_see_a_missing_case_an_unknown_case_and_an_empty_row():
    """Null controls for the table check: each damage to the real table is named."""
    short = {k: v for k, v in cases.FAULTS.items() if k != "dead"}
    problems = matrix.table_problems(short)
    assert any("login prompt" in p for p in problems), problems
    assert any("passphrase prompt" in p for p in problems), problems
    bogus = {**cases.FAULTS, "dead": ("no such case",)}
    assert any("no such case" in p for p in matrix.table_problems(bogus))
    empty = {**cases.FAULTS, "extra-fault": ()}
    assert any("extra-fault" in p for p in matrix.table_problems(empty))


def test_every_fault_of_the_briefs_is_in_the_table():
    expected = {
        "dead": {"login prompt", "passphrase prompt"},
        "drop-1a": {"remote ctrl-z", "tilde ctrl-z suspends"},
        "drop-03": {"remote fg ctrl-c", "remote ctrl-c aborts loop"},
        "drop-amp": {"remote background"},
        "drop-tilde": {"tilde dot disconnects", "tilde ctrl-z suspends"},
        "no-winsize": {"resize"},
        "lossy": {"flood complete"},
        "no-resume": {"fg after tilde ctrl-z", "fg passphrase login"},
        "exit-0": {"exit status 7", "sigterm status"},
        "raw-left": {"terminal modes restored"},
        "login-detached": {"ctrl-z at passphrase", "ctrl-c at passphrase leaves loop"},
        "ignore-tty-stop": {"background job stops on tty use", "fg brings session"},
        "raw-until-fg": {"normal mode while stopped"},
        "swallow-after-fg": {"first key after fg"},
        "resave-after-bg": {"modes after bg and fg"},
        "status-7": {"normal end status 0"},
        "echo-left": {"echo and icanon after exit"},
        "icanon-left": {"echo and icanon after exit"},
        "selfstop-bg": {"background stop is for terminal access"},
        "tilde-anywhere": {"tilde mid-line is no escape"},
        "ctrlc3-quits": {"third ctrl-c arrives"},
        "eat-help": {"tilde hash and help"},
        "eat-command": {"tilde command and background"},
        "leave-master": {"tilde dot leaves no ssh"},
    }
    assert set(cases.FAULTS) == set(expected)
    for name, brief in expected.items():
        assert brief <= set(cases.FAULTS[name]), name


def test_groups_for_is_exactly_the_groups_of_the_row():
    assert matrix.groups_for("none") == list(cases.CASES)
    assert matrix.groups_for("ignore-tty-stop") == ["background"]
    assert matrix.groups_for("dead") == ["session", "login"]
    for name, row in cases.FAULTS.items():
        wanted = {g for g, names in cases.CASES.items() if set(names) & set(row)}
        assert set(matrix.groups_for(name)) == wanted, name


def test_lookup_target_knows_the_faults_and_lists_them_for_a_wrong_name():
    target = cases.lookup_target("fault:dead")
    assert target.sigterm_status == 143
    assert target.prompt == cases.lookup_target("ssh").prompt
    assert "fault.py" in target.command(Path("/x/config")) and " dead " in target.command(Path("/x/config"))
    assert cases.lookup_target("fault:none").name == "fault:none"
    with pytest.raises(ValueError) as exc:
        cases.lookup_target("fault:nope")
    for name in ("none", *cases.FAULTS):
        assert name in str(exc.value)
    assert "fault:nope" in str(exc.value)


# --- the matrix against the stub


def test_matrix_is_green_when_every_fault_turns_its_row_red(tmp_path):
    out_file = tmp_path / "m.json"
    code, out = run_matrix("--json", str(out_file))
    assert code == 0, out
    data = json.loads(out_file.read_text())
    assert set(data) == {"server", "faults", "exit"}
    assert data["server"] == KIND and data["exit"] == 0
    by_name = {f["name"]: f for f in data["faults"]}
    assert set(by_name) == {"none", *cases.FAULTS}
    for entry in data["faults"]:
        assert set(entry) == {"name", "required", "red", "exit", "details"}
    assert by_name["none"]["red"] == [] and by_name["none"]["exit"] == 0
    for name, row in cases.FAULTS.items():
        assert sorted(by_name[name]["required"]) == sorted(row)
        assert set(by_name[name]["red"]) == set(row)
        assert by_name[name]["exit"] == 1
    assert "required and red" in block(out, "dead")


def test_a_fault_that_turns_nothing_red_is_exit_1_and_named():
    code, out = run_matrix(arg="weak:drop-amp")
    assert code == 1, out
    assert re.search(r"required but NOT red:\s+remote background", block(out, "drop-amp")), out


def test_a_required_case_that_is_red_only_by_the_needs_rule_does_not_count():
    code, out = run_matrix(arg="needs:no-winsize")
    assert code == 1, out
    assert re.search(r"required but NOT red:\s+resize", block(out, "no-winsize")), out


def test_additional_red_cases_are_shown_but_are_not_an_error():
    code, out = run_matrix(arg="extra:drop-amp")
    assert code == 0, out
    assert re.search(r"additionally red:\s+\S", block(out, "drop-amp")), out
    assert "additionally red:      -" in block(out, "dead")


def test_a_driver_error_of_a_run_is_exit_2_not_exit_1():
    code, out = run_matrix(arg="error:lossy")
    assert code == 2, out
    assert "lossy" in out


def test_runs_are_at_most_four_at_once_and_each_fault_gets_only_its_groups(tmp_path):
    log = tmp_path / "log"
    code, out = run_matrix(log=log, delay=0.5)
    assert code == 0, out
    starts, ends, groups = {}, {}, {}
    for line in log.read_text().splitlines():
        kind, pid, stamp, *rest = line.split()
        if kind == "S":
            starts[pid] = float(stamp)
            target = rest[rest.index("--target") + 1].removeprefix("fault:")
            groups[target] = [rest[i + 1] for i, a in enumerate(rest) if a == "--group"]
        else:
            ends[pid] = float(stamp)
    assert len(starts) == len(cases.FAULTS) + 1 and set(starts) == set(ends)
    peak = max(sum(1 for q in starts if starts[q] <= t < ends[q]) for t in starts.values())
    assert 2 <= peak <= 4, peak  # at least 2: null control, the runs really overlap
    assert groups["none"] == []  # no --group: every group
    for name in cases.FAULTS:
        assert groups[name] == matrix.groups_for(name), name


def test_run_py_takes_more_than_one_group(tmp_path):
    out_file = tmp_path / "r.json"
    env = {**os.environ, "SHIELD_STUB": "green"}
    proc = subprocess.run(
        [sys.executable, str(STUB), "--server", KIND, "--target", "ssh", "--group", "login", "--group", "disconnect"]
        + ["--json", str(out_file)],
        capture_output=True,
        text=True,
        timeout=25,
        env=env,
        stdin=subprocess.DEVNULL,
    )
    assert proc.returncode == 0, proc.stdout
    got = {c["group"] for c in json.loads(out_file.read_text())["cases"]}
    assert got == {"login", "disconnect"}


def pids_from(log: Path) -> list[int]:
    found = []
    for line in log.read_text().splitlines():
        if line.startswith("W "):
            found += [int(p) for p in line.split()[1:]]
    return found


def end_from_outside(tmp_path: Path, how: str) -> tuple[int, str]:
    log = tmp_path / "log"
    args = ["--run-timeout", "4"] if how == "timeout" else []
    proc = start_matrix(*args, arg="sleep:dead", log=log)
    try:
        assert wait_for(lambda: log.exists() and "W " in log.read_text(), 20), "the stub run never started"
        time.sleep(0.5)  # both workers of `dead` (session, login) have logged by now
        pids = sorted(set(pids_from(log)))
        assert len(pids) == 3, pids  # null control: two workers and their run.py were alive
        assert all(alive(p) for p in pids)
        time.sleep(0.2)
        if how == "sigint":
            proc.send_signal(signal.SIGINT)  # to the matrix only, not to its group
        out, _ = proc.communicate(timeout=40)
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate()
    assert wait_for(lambda: not any(alive(p) for p in pids), 10), [p for p in pids if alive(p)]
    return proc.returncode, out


def test_sigint_ends_every_run_and_leaves_nothing(tmp_path):
    code, out = end_from_outside(tmp_path, "sigint")
    assert code == 2, out
    assert "INTERRUPTED" in out


def test_a_run_over_its_time_limit_is_exit_2_and_is_ended(tmp_path):
    code, out = end_from_outside(tmp_path, "timeout")
    assert code == 2, out
    assert "TIMEOUT" in out and "dead" in out


# --- the real wrapper


def test_fault_py_refuses_an_unknown_name_with_exit_2_and_the_list():
    proc = subprocess.run(
        [sys.executable, str(FAULT), "nope", "/x/config", "lab"],
        capture_output=True,
        text=True,
        timeout=20,
        stdin=subprocess.DEVNULL,
    )
    assert proc.returncode == 2, proc.stdout + proc.stderr
    for name in ("none", *cases.FAULTS):
        assert name in proc.stdout + proc.stderr


def test_dead_ends_at_once_with_1():
    proc = subprocess.run(
        [sys.executable, str(FAULT), "dead", "/x/config", "lab"],
        capture_output=True,
        text=True,
        timeout=20,
        stdin=subprocess.DEVNULL,
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr


def test_none_logs_in_and_leaves_no_socket_and_no_master_behind():
    with lab(KIND) as lb:
        t = Terminal(lb.dir)
        try:
            t.send(cases.lookup_target("fault:none").command(lb.config) + "\r")
            assert t.expect(cases.lookup_target("ssh").prompt, 20), t.text()
            seen = [p.name for p in lb.dir.iterdir() if p.name.startswith("fault-")]
            assert seen, "null control: the wrapper made its control socket directory in the lab"
            assert any("-S" in ln for ln in lab_processes(lb.dir)), "null control: the master is running"
            t.send("exit 3\r")
            assert t.expect(r"ZP\$ $", 10)
            assert wait_for(lambda: not [p for p in lb.dir.iterdir() if p.name.startswith("fault-")]), list(
                lb.dir.iterdir()
            )
            assert wait_for(lambda: not [ln for ln in lab_processes(lb.dir) if " -M " in ln or "-S" in ln]), (
                lab_processes(lb.dir)
            )
        finally:
            t.close()


def run_real(fault: str, group: str, timeout: float, tmp: Path) -> tuple[int, dict]:
    out_file = tmp / f"{fault}.json"
    proc = subprocess.Popen(
        [sys.executable, str(RUN), "--server", KIND, "--target", f"fault:{fault}", "--group", group]
        + ["--json", str(out_file)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=True,
    )
    try:
        out, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        out, _ = proc.communicate()
        raise AssertionError(f"run did not end in {timeout} s:\n{out}") from None
    try:
        data = json.loads(out_file.read_text())
    finally:
        out_file.unlink(missing_ok=True)
    return proc.returncode, {c["case"]: c for c in data["cases"]}


@pytest.mark.timeout(60)
def test_ignore_tty_stop_turns_both_background_cases_red_for_a_real_reason(tmp_path):
    code, rows = run_real("ignore-tty-stop", "background", 55, tmp_path)
    assert code == 1
    for name in ("background job stops on tty use", "fg brings session"):
        assert not rows[name]["ok"], rows[name]
        assert not rows[name]["detail"].startswith("not run"), rows[name]


@pytest.mark.timeout(90)
def test_ctrl_c_at_passphrase_is_red_when_the_target_dies_at_once(tmp_path):
    """The case used to be green here: the text in which `run2` would show was dropped by `send()`."""
    code, rows = run_real("dead", "login", 80, tmp_path)
    assert code == 1
    row = rows["ctrl-c at passphrase leaves loop"]
    assert not row["ok"], row
    assert "passphrase" in row["detail"], row


# --- the --json path is looked at before the runs


def test_unwritable_json_path_is_exit_2_before_any_run_starts(tmp_path):
    log = tmp_path / "log"
    code, out = run_matrix("--json", str(tmp_path / "no-such-dir" / "m.json"), log=log, timeout=20)
    assert code == 2, out
    assert "--json" in out and "no-such-dir" in out
    assert not log.exists(), "a stub run was started"
    assert "Traceback" not in out


def test_json_path_that_is_a_directory_is_exit_2_for_the_matrix(tmp_path):
    code, out = run_matrix("--json", str(tmp_path), timeout=20)
    assert code == 2, out
    assert "is a directory" in out


# --- an unexpected result says why


def detail_lines(out: str) -> list[str]:
    return [ln.strip() for ln in out.splitlines() if ln.strip().startswith("detail ")]


def test_a_required_case_that_is_not_red_prints_its_own_detail_and_the_json_has_it(tmp_path):
    out_file = tmp_path / "m.json"
    code, out = run_matrix("--json", str(out_file), arg="needs:no-winsize")
    assert code == 1, out
    shown = detail_lines(block(out, "no-winsize") + "\n" + out)
    assert any(ln.startswith("detail resize:") and "not run: needs 'x', which is not ok" in ln for ln in shown), out
    entry = {f["name"]: f for f in json.loads(out_file.read_text())["faults"]}["no-winsize"]
    assert {"case": "resize", "ok": False, "detail": "not run: needs 'x', which is not ok"} in entry["details"]


def test_a_required_case_that_stayed_green_is_named_as_green_with_its_empty_detail(tmp_path):
    out_file = tmp_path / "m.json"
    code, out = run_matrix("--json", str(out_file), arg="weak:drop-amp")
    assert code == 1, out
    assert any(ln.startswith("detail remote background:") and "green" in ln for ln in detail_lines(out)), out
    entry = {f["name"]: f for f in json.loads(out_file.read_text())["faults"]}["drop-amp"]
    assert [d["case"] for d in entry["details"]] == ["remote background"]
    assert entry["details"][0]["ok"] is True


def test_none_that_is_not_all_ok_prints_the_detail_of_every_red_case(tmp_path):
    out_file = tmp_path / "m.json"
    code, out = run_matrix("--json", str(out_file), arg="extra:none")
    assert code == 1, out
    shown = detail_lines(out)
    assert len(shown) == len(cases.CASES) and all(ln.endswith("extra red") for ln in shown), shown
    entry = {f["name"]: f for f in json.loads(out_file.read_text())["faults"]}["none"]
    assert len(entry["details"]) == len(cases.CASES) and all(
        d["detail"] == "extra red" and not d["ok"] for d in entry["details"]
    )


def test_null_control_a_matrix_that_is_as_expected_prints_no_detail_lines_and_has_empty_details(tmp_path):
    out_file = tmp_path / "m.json"
    code, out = run_matrix("--json", str(out_file))
    assert code == 0, out
    assert detail_lines(out) == []
    assert all(f["details"] == [] for f in json.loads(out_file.read_text())["faults"])


# --- the matrix waits longer than run.py for the same reason (F6)


def test_the_matrix_waits_for_run_py_longer_than_run_py_waits_for_its_workers():
    import run

    assert matrix.RUN_END_WAIT == run.TERM_WAIT + matrix.RUN_SLACK
    assert matrix.RUN_END_WAIT > run.TERM_WAIT


def test_sigint_to_the_matrix_lets_every_worker_finish_a_slow_cleanup(tmp_path, monkeypatch):
    base = tmp_path / "marker"
    monkeypatch.setenv("SHIELD_STUB_MARKER", str(base))
    monkeypatch.setenv("SHIELD_STUB_CLEAN", "7")
    proc = start_matrix(mode="slowclean")
    try:
        assert wait_for(lambda: list(tmp_path.glob("marker.*.up")), 30), "no worker came up"
        time.sleep(1.0)
        up = {p.name.removesuffix(".up") for p in tmp_path.glob("marker.*.up")}
        proc.send_signal(signal.SIGINT)
        out, _ = proc.communicate(timeout=90)
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate()
    assert proc.returncode == 2 and "INTERRUPTED" in out, out
    assert up, "null control: workers were up when the matrix was interrupted"
    for name in up:
        assert (tmp_path / name).read_text() == "cleaned", (name, out)


def test_the_tail_of_a_run_is_scrubbed_before_it_is_cut(tmp_path):
    home = str(Path.home())
    for pad in [p for p in (3, 7, 11) if p < len(home) - 1] or [
        1
    ]:  # the window of the last 400 characters starts `pad` characters inside the home path
        out = tmp_path / f"out{pad}"
        out.write_text("A" * 5 + home + "B" * (400 - (len(home) - pad)))
        job = matrix.Job(
            "none", (), [], proc=type("P", (), {"returncode": 2})(), out_path=out, json_path=tmp_path / "j"
        )
        matrix._finish(job, 1.0)
        assert home[pad:] not in job.problem, job.problem
        assert home[-6:] not in job.problem, job.problem
