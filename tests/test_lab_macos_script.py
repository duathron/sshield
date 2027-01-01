"""Rows for scripts/lab-macos.sh that run the shipped script in a scratch tree with hollow test files.

The tools are stand-ins (`uv`, `cargo`, `uname`, `mktemp` into the scratch folder), the test files are small files that
leave a mark, so that every row can say which file ran how often. Each row that expects red or a certain split has a
null control: a changed copy of the script that the same row must show as wrong.
"""

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = (ROOT / "scripts" / "lab-macos.sh").read_text(encoding="utf-8")
REAL_MKTEMP = shutil.which("mktemp") or "/usr/bin/mktemp"

# A hollow test file: it leaves one mark per run, in the folder that the environment names.
MARKING = (
    "import os\nfrom pathlib import Path\n\n\ndef test_it():\n"
    '    Path(os.environ["HOLLOW_MARKS"], f"{Path(__file__).name}.{os.getpid()}").touch()\n'
)


def shim(path: Path, body: str) -> None:
    path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    path.chmod(0o755)


def scratch(tmp_path: Path, names: list[str], script: str, failing_date: bool = False) -> Path:
    """A tree with the script, lab/shard.py, junit_count.py and one marking test file per name."""
    (tmp_path / "lab" / "tests").mkdir(parents=True)
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "lab-macos.sh").write_text(script, encoding="utf-8")
    shutil.copy(ROOT / "scripts" / "junit_count.py", tmp_path / "scripts" / "junit_count.py")
    shutil.copy(ROOT / "lab" / "shard.py", tmp_path / "lab" / "shard.py")
    for name in names:
        (tmp_path / "lab" / "tests" / name).write_text(MARKING, encoding="utf-8")
    (tmp_path / ".venv" / "bin").mkdir(parents=True)
    shim(tmp_path / ".venv" / "bin" / "python", f'exec {shlex.quote(sys.executable)} "$@"')
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    shim(bin_dir / "python3", f'exec {shlex.quote(sys.executable)} "$@"')
    shim(bin_dir / "uv", "exit 0")
    shim(bin_dir / "cargo", "echo built")
    shim(bin_dir / "uname", "echo Darwin")  # the script refuses other systems; the rows run on Linux too
    shim(bin_dir / "mktemp", f'exec {shlex.quote(REAL_MKTEMP)} -d "{tmp_path}/work/shl-lab.XXXXXX"')
    (tmp_path / "work").mkdir()
    if failing_date:  # the first call fails without output, the later ones work: `begin=$(date +%s)` is red
        shim(
            bin_dir / "date",
            f'n=$(cat "{tmp_path}/date-count" 2>/dev/null || echo 0)\necho $((n + 1)) >"{tmp_path}/date-count"\n'
            '[ "$n" -ge 1 ] || exit 1\necho 100',
        )
    return tmp_path


def run(
    tmp_path: Path, args: tuple[str, ...] = (), env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    marks = tmp_path / "marks"
    marks.mkdir(exist_ok=True)
    full = {
        "PATH": f"{tmp_path / 'bin'}:/usr/bin:/bin",
        "HOLLOW_MARKS": str(marks),
        "PYTHONDONTWRITEBYTECODE": "1",
        "SHARDS": "1",
        **(env or {}),
    }
    return subprocess.run(
        ["sh", str(tmp_path / "scripts" / "lab-macos.sh"), *args],
        cwd=tmp_path,
        env=full,
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )


# --- set -e: a command outside `step` that fails ends the script red


def test_a_failing_command_outside_a_step_ends_the_script_red(tmp_path: Path) -> None:
    scratch(tmp_path, ["test_server.py", "test_a.py"], SCRIPT, failing_date=True)
    p = run(tmp_path)
    assert p.returncode != 0, p.stdout + p.stderr
    assert "lab-macos.sh: OK" not in p.stdout


def test_null_control_a_healthy_run_of_the_same_tree_is_green(tmp_path: Path) -> None:
    scratch(tmp_path, ["test_server.py", "test_a.py"], SCRIPT)
    p = run(tmp_path)
    assert p.returncode == 0, p.stdout + p.stderr


def test_null_control_a_script_without_set_e_goes_on_after_the_failing_command_and_ends_green(tmp_path: Path) -> None:
    assert SCRIPT.count("\nset -eu\n") == 1
    scratch(tmp_path, ["test_server.py", "test_a.py"], SCRIPT.replace("\nset -eu\n", "\nset -u\n"), failing_date=True)
    p = run(tmp_path)
    assert p.returncode == 0, p.stdout + p.stderr
    assert os.path.exists(tmp_path / "date-count")


# --- ONLY=shared and ONLY=exclusive: the two legs of the macOS test job run every file exactly once between them


def ran(tmp_path: Path, only: str, script: str) -> list[str]:
    """Run one leg of a fresh tree; give the names of the test files that ran (one entry per run of a file)."""
    tree = tmp_path / only
    tree.mkdir()
    scratch(tree, ["test_a.py", "test_b.py", "test_server.py"], script)
    p = run(tree, env={"ONLY": only, "SHARDS": "2"})
    assert p.returncode == 0, p.stdout + p.stderr
    return sorted(m.name.rsplit(".", 1)[0] for m in (tree / "marks").iterdir())


def test_the_two_legs_run_each_file_once_and_share_no_file(tmp_path: Path) -> None:
    shared = ran(tmp_path, "shared", SCRIPT)
    exclusive = ran(tmp_path, "exclusive", SCRIPT)
    assert shared == ["test_a.py", "test_b.py"]
    assert exclusive == ["test_server.py"]
    assert not set(shared) & set(exclusive)


def test_null_control_a_leg_that_empties_the_wrong_file_list_runs_a_file_twice_and_misses_one(tmp_path: Path) -> None:
    old = 'shared) : >"$work/files-$last" ;;'
    assert SCRIPT.count(old) == 1
    weak = SCRIPT.replace(old, 'shared) : >"$work/files-1" ;;')
    shared = ran(tmp_path, "shared", weak)
    exclusive = ran(tmp_path, "exclusive", weak)
    assert sorted(shared + exclusive) != ["test_a.py", "test_b.py", "test_server.py"]
    assert set(shared) & set(exclusive)


# --- files given as arguments: a shard that was skipped (no file left after the exclusive one moved) keeps the numbers

NAMED = ("lab/tests/test_a.py", "lab/tests/test_b.py", "lab/tests/test_server.py", "lab/tests/test_c.py")


def named_run(tmp_path: Path, script: str) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    scratch(tmp_path, ["test_a.py", "test_b.py", "test_server.py", "test_c.py"], script)
    p = run(tmp_path, NAMED, env={"SHARDS": "3"})
    return p, sorted(m.name.rsplit(".", 1)[0] for m in (tmp_path / "marks").iterdir())


def test_a_skipped_shard_does_not_hide_the_result_of_a_shard_that_ran(tmp_path: Path) -> None:
    """Four files dealt to three shards: the third file is the exclusive one, so shard 3 is empty and skipped while
    shards 1 and 2 run."""
    p, ran_files = named_run(tmp_path, SCRIPT)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "RED" not in p.stdout
    assert ran_files == ["test_a.py", "test_b.py", "test_c.py", "test_server.py"]


def test_null_control_the_counter_of_the_old_launch_loop_gives_a_false_red(tmp_path: Path) -> None:
    """The old code counted a skipped shard in a running number that named the result files of the launched ones."""
    skip = ': >"$work/junit-$k.skip"; fi'
    who = '        n=$(cat "$work/who-$p")\n'
    settle = "settle() {\n"
    assert (SCRIPT.count(skip), SCRIPT.count(who), SCRIPT.count(settle)) == (1, 1, 1)
    old = (
        SCRIPT.replace(skip, ': >"$work/junit-$k.skip"; done=$((done + 1)); fi')
        .replace(who, "        n=$done; done=$((done + 1))\n")
        .replace(settle, "done=1\nsettle() {\n")
    )
    p, _ = named_run(tmp_path, old)
    assert p.returncode != 0
    assert "shard 1: RED (no result)" in p.stdout
