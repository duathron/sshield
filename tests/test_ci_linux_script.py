"""Rows for scripts/ci-linux.sh: a step that fails ends the command with an exit code that is not 0.

A stand-in `docker` in PATH counts its calls and fails on the first. `runs` makes five calls one after the other: only
`set -e` stops it after the first (null control: the same script without `set -e` makes all five and exits 0).
"""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = (ROOT / "scripts" / "ci-linux.sh").read_text(encoding="utf-8")


def run(tmp_path: Path, mode: str, script: str = SCRIPT) -> tuple[int, int]:
    """Run the script with the stand-in docker; give the exit code and the number of docker calls."""
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "ci-linux.sh").write_text(script, encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    calls = tmp_path / "calls"
    docker = bin_dir / "docker"
    docker.write_text('#!/bin/sh\necho call >>"$CALLS"\nn=$(wc -l <"$CALLS")\n[ "$n" -gt 1 ]\n', encoding="utf-8")
    docker.chmod(0o755)
    env = {"PATH": f"{bin_dir}:{os.path.dirname(shutil.which('sh') or '/bin/sh')}:/usr/bin:/bin", "CALLS": str(calls)}
    p = subprocess.run(
        ["sh", str(tmp_path / "scripts" / "ci-linux.sh"), mode], env=env, capture_output=True, text=True, timeout=30
    )
    return p.returncode, len(calls.read_text().splitlines()) if calls.exists() else 0


@pytest.mark.parametrize("mode", ["runs", "matrix"])
def test_a_failing_docker_call_ends_the_command_red(tmp_path: Path, mode: str) -> None:
    code, calls = run(tmp_path, mode)
    assert code != 0
    assert calls == 1  # the steps after the red one did not run


def test_null_control_a_script_without_set_e_goes_on_after_the_red_step_and_ends_green(tmp_path: Path) -> None:
    assert SCRIPT.count("\nset -eu\n") == 1
    code, calls = run(tmp_path, "runs", SCRIPT.replace("\nset -eu\n", "\nset -u\n"))
    assert calls == 5
    assert code == 0
