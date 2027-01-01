"""Rows for scripts/parallel.sh: commands side by side, red when any one is red.

Every row that expects red has a null control: a copy of the script with the check removed, which the same row must
show as green (so the row is red for the right reason). Nothing here starts a lab, ssh or docker.
"""

import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = (ROOT / "scripts" / "parallel.sh").read_text(encoding="utf-8")


def run(tmp_path: Path, *cmds: str, script: str = SCRIPT) -> subprocess.CompletedProcess[str]:
    path = tmp_path / "parallel.sh"
    path.write_text(script, encoding="utf-8")
    env = {"PATH": os.environ["PATH"], "TMPDIR": str(tmp_path)}
    return subprocess.run(["sh", str(path), *cmds], capture_output=True, text=True, timeout=30, check=False, env=env)


def test_all_green_is_green_and_prints_every_log_in_order(tmp_path: Path) -> None:
    p = run(tmp_path, "echo first", "echo second")
    assert p.returncode == 0, p.stderr
    assert p.stdout.index("first") < p.stdout.index("second")
    assert "2 commands, 0 red" in p.stdout


@pytest.mark.parametrize("position", [0, 1, 2])
def test_one_red_command_makes_it_red_wherever_it_stands(tmp_path: Path, position: int) -> None:
    cmds = ["echo ok-a", "echo ok-b", "echo ok-c"]
    cmds[position] = "echo bad-output; exit 3"
    p = run(tmp_path, *cmds)
    assert p.returncode == 1
    assert "(exit 3)" in p.stdout
    assert "1 red" in p.stdout
    assert "bad-output" in p.stdout
    shown = [line for line in p.stdout.splitlines() if line.startswith("ok-")]
    assert len(shown) == 2  # the green ones were not stopped and are shown


def test_a_red_command_that_ends_first_is_not_overwritten_by_a_green_one_that_ends_last(tmp_path: Path) -> None:
    p = run(tmp_path, "exit 1", "sleep 1; exit 0")
    assert p.returncode == 1


def test_a_command_killed_by_a_signal_is_red(tmp_path: Path) -> None:
    p = run(tmp_path, "kill -KILL $$", "true")
    assert p.returncode == 1
    assert "1 red" in p.stdout


def test_the_commands_run_side_by_side(tmp_path: Path) -> None:
    """Each waits for the file of the other: green only if both run at the same time (at most 10 s of waiting)."""
    a, b = tmp_path / "a", tmp_path / "b"

    def peer(mine: Path, other: Path) -> str:
        return f"touch {mine}; i=0; while [ ! -f {other} ]; do i=$((i+1)); [ $i -le 200 ] || exit 9; sleep 0.05; done"

    p = run(tmp_path, peer(a, b), peer(b, a))
    assert p.returncode == 0, p.stdout


def test_no_command_is_an_error(tmp_path: Path) -> None:
    assert run(tmp_path).returncode == 2


@pytest.mark.parametrize("position", [0, 1])
def test_an_empty_command_string_is_an_error_and_starts_nothing(tmp_path: Path, position: int) -> None:
    marker = tmp_path / "started"
    cmds = [f"touch {marker}", f"touch {marker}"]
    cmds[position] = ""
    p = run(tmp_path, *cmds)
    assert p.returncode == 2
    assert not marker.exists()


def test_null_control_a_script_without_the_empty_check_runs_an_empty_command_as_green(tmp_path: Path) -> None:
    old = '    if [ -z "$cmd" ]; then\n'
    assert SCRIPT.count(old) == 1
    weak = SCRIPT.replace(old, '    if [ "$cmd" = "never" ]; then\n')
    assert run(tmp_path, "", script=weak).returncode == 0


DASH = shutil.which("dash")


def interrupt(tmp_path: Path, script: str) -> tuple[int, list[int]]:
    """Start two workers under dash, send TERM to the script, give the exit code and the workers still alive."""
    path = tmp_path / "parallel.sh"
    path.write_text(script, encoding="utf-8")
    work = tmp_path / "w"
    work.mkdir()
    env = {"PATH": os.environ["PATH"], "TMPDIR": str(tmp_path)}
    cmds = [f"echo $$ >{work}/pid-{n}.tmp; mv {work}/pid-{n}.tmp {work}/pid-{n}; exec sleep 60" for n in (1, 2)]
    proc = subprocess.Popen(
        [DASH, str(path), *cmds], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    pids: list[int] = []
    try:
        for _ in range(200):
            pids = [int(f.read_text()) for f in sorted(work.glob("pid-[12]"))]
            if len(pids) == 2:
                break
            time.sleep(0.05)
        assert len(pids) == 2, "the workers did not start"
        proc.send_signal(signal.SIGTERM)
        code = proc.wait(timeout=20)
        for _ in range(100):
            alive = [p for p in pids if alive_pid(p)]
            if not alive:
                break
            time.sleep(0.05)
        return code, alive
    finally:
        for p in pids:  # only what this test started
            if alive_pid(p):
                os.kill(p, signal.SIGKILL)
        proc.communicate()


def alive_pid(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


@pytest.mark.skipif(DASH is None, reason="needs dash (the sh of Debian and Ubuntu), where `kill -- -PID` fails")
def test_an_interrupt_ends_the_workers_under_dash(tmp_path: Path) -> None:
    code, alive = interrupt(tmp_path, SCRIPT)
    assert code == 130
    assert alive == []


@pytest.mark.skipif(DASH is None, reason="needs dash (the sh of Debian and Ubuntu), where `kill -- -PID` fails")
def test_null_control_the_form_with_double_dash_leaves_the_workers_alive_under_dash(tmp_path: Path) -> None:
    assert SCRIPT.count('kill -TERM "-$p"') == 1
    assert SCRIPT.count('kill -KILL "-$p"') == 1
    weak = SCRIPT.replace('kill -TERM "-$p"', 'kill -TERM -- "-$p"').replace('kill -KILL "-$p"', 'kill -KILL -- "-$p"')
    code, alive = interrupt(tmp_path, weak)
    assert code == 130
    assert len(alive) == 2


@pytest.mark.parametrize(
    ("what", "old", "new"),
    [
        ("exit code taken from nothing", '    wait "$p" || code=$?\n', '    wait "$p"\n'),
        ("final check removed", '[ "$bad" -eq 0 ] || exit 1\n', ""),
        ("count of red ones not raised", '    [ "$code" -eq 0 ] || bad=$((bad + 1))\n', ""),
    ],
)
def test_null_control_a_script_without_the_check_does_not_catch_a_red_command(
    tmp_path: Path, what: str, old: str, new: str
) -> None:
    assert SCRIPT.count(old) == 1, what
    weak = SCRIPT.replace(old, new)
    assert run(tmp_path, "echo ok", "exit 3", script=weak).returncode == 0, what
    assert run(tmp_path, "echo ok", "exit 3").returncode == 1, what
