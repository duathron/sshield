"""Tests for lab/shard.py: the shards cover every test file that pytest collects, each exactly once.

Nothing here starts a lab, ssh or docker. The one subprocess that collects tests only collects.
"""

import subprocess
import sys
from pathlib import Path

import pytest
import shard

LAB_DIR = Path(__file__).resolve().parent.parent
REPO = LAB_DIR.parent
TESTS = LAB_DIR / "tests"
SHARD_PY = LAB_DIR / "shard.py"
COUNTS = [1, 2, 3, 4, 5, 6, 7]


def run_shard(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-I", str(SHARD_PY), *args], capture_output=True, text=True, timeout=30)


def collected_files(directory: str = "lab/tests", cwd: Path = REPO) -> set[str]:
    """The test files that pytest itself collects from `directory` (not a glob of ours)."""
    p = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", directory],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=25,
    )
    assert p.returncode == 0, p.stdout + p.stderr
    return {Path(line.partition("::")[0]).name for line in p.stdout.splitlines() if "::" in line}


def test_the_files_of_the_shards_are_the_files_pytest_collects() -> None:
    """The anchor of the rest: our list of files is the list of pytest, so a file cannot be left out by a glob."""
    assert set(shard.test_files(TESTS)) == collected_files()


@pytest.mark.parametrize("count", COUNTS)
def test_every_collected_file_is_in_exactly_one_shard(count: int) -> None:
    names = shard.test_files(TESTS)
    shards = shard.split(names, count)
    assert len(shards) == count
    assert shard.coverage_problems(shards, names) == []
    assert sorted(n for s in shards for n in s) == sorted(collected_files())


@pytest.mark.parametrize("count", [2, 3, 4])
def test_the_command_line_gives_the_same_files_as_the_function(count: int) -> None:
    """Through the entry point: the shards 1/N to N/N together are the files, each once, as repo-relative paths."""
    got: list[str] = []
    for k in range(1, count + 1):
        p = run_shard(f"{k}/{count}", "--dir", str(TESTS))
        assert p.returncode == 0, p.stderr
        got += [Path(line).name for line in p.stdout.splitlines()]
    assert sorted(got) == shard.test_files(TESTS)


def test_a_new_file_is_covered_without_an_edit(tmp_path: Path) -> None:
    for name in ("test_a.py", "test_b.py", "test_brand_new.py", "helper.py"):
        (tmp_path / name).write_text("")
    names = shard.test_files(tmp_path)
    assert names == ["test_a.py", "test_b.py", "test_brand_new.py"]
    assert "test_brand_new.py" not in shard.WEIGHTS
    shards = shard.split(names, 2)
    assert shard.coverage_problems(shards, names) == []
    assert "test_brand_new.py" in [n for s in shards for n in s]


def test_null_control_a_file_left_out_is_caught() -> None:
    names = shard.test_files(TESTS)
    shards = shard.split(names, 3)
    shards[0] = shards[0][1:]
    problems = shard.coverage_problems(shards, names)
    assert len(problems) == 1
    assert problems[0].startswith("missing: ")


def test_null_control_a_file_in_two_shards_is_caught() -> None:
    names = shard.test_files(TESTS)
    shards = shard.split(names, 3)
    shards[1].append(shards[0][0])
    assert shard.coverage_problems(shards, names) == [f"twice: {shards[0][0]}"]


def test_null_control_a_file_that_does_not_exist_is_caught() -> None:
    names = shard.test_files(TESTS)
    shards = shard.split(names, 2)
    shards[0].append("test_ghost.py")
    assert shard.coverage_problems(shards, names) == ["unknown: test_ghost.py"]


def test_null_control_a_glob_that_misses_a_collected_file_is_caught(tmp_path: Path) -> None:
    """The anchor test compares sets: here pytest collects a file that the glob `test_*.py` does not match."""
    (tmp_path / "test_one.py").write_text("def test_one():\n    pass\n")
    (tmp_path / "two_test.py").write_text("def test_two():\n    pass\n")  # pytest default python_files matches it
    assert collected_files(".", tmp_path) == {"test_one.py", "two_test.py"}
    narrow = {p.name for p in tmp_path.glob("test_*.py")}
    assert narrow != collected_files(".", tmp_path)
    assert set(shard.test_files(tmp_path)) == collected_files(".", tmp_path)


def test_the_split_is_the_same_every_time_and_balanced() -> None:
    names = shard.test_files(TESTS)
    for count in (2, 3, 4):
        first = shard.split(names, count)
        assert first == shard.split(list(reversed(names)), count)
        load = [sum(shard.WEIGHTS.get(n, shard.DEFAULT_WEIGHT) for n in s) for s in first]
        heaviest = max(shard.WEIGHTS.get(n, shard.DEFAULT_WEIGHT) for n in names)
        total = sum(load)
        # The bound of the greedy rule: the heaviest shard is at most the average plus the heaviest single file.
        assert max(load) <= total / count + heaviest, (count, load)


def test_null_control_the_balance_bound_can_fail() -> None:
    """A split that puts everything in one shard breaks the bound the test above states."""
    names = shard.test_files(TESTS)
    total = sum(shard.WEIGHTS.get(n, shard.DEFAULT_WEIGHT) for n in names)
    heaviest = max(shard.WEIGHTS.get(n, shard.DEFAULT_WEIGHT) for n in names)
    assert not total <= total / 3 + heaviest


@pytest.mark.parametrize("spec", ["0/3", "4/3", "1/0", "x", "1", "1/", "/3", "-1/3", "1/3/3", "01/3", " 1/3"])
def test_a_bad_shard_is_refused(spec: str) -> None:
    p = run_shard(spec)
    assert p.returncode == 2, spec
    assert p.stdout == ""


def test_a_shard_without_a_file_is_an_error_and_prints_nothing(tmp_path: Path) -> None:
    """pytest without file arguments would run another test directory: an empty shard must stop the step instead."""
    (tmp_path / "test_only.py").write_text("")
    ok = run_shard("1/1", "--dir", str(tmp_path))
    assert (ok.returncode, ok.stdout.strip()) == (0, str(tmp_path / "test_only.py"))
    empty = run_shard("2/2", "--dir", str(tmp_path))
    assert empty.returncode == 1
    assert empty.stdout == ""


def test_a_directory_without_test_files_is_an_error(tmp_path: Path) -> None:
    p = run_shard("1/2", "--dir", str(tmp_path))
    assert p.returncode == 1
    assert p.stdout == ""


def test_the_exclusive_files_exist() -> None:
    """A renamed or removed file would leave a stale name in the list, and the macOS runs would not notice."""
    assert set(shard.EXCLUSIVE) <= set(shard.test_files(TESTS))


def dealt(count: int, only: str) -> list[str]:
    got: list[str] = []
    for k in range(1, count + 1):
        p = run_shard(f"{k}/{count}", "--dir", str(TESTS), "--only", only)
        assert p.returncode == 0, p.stderr
        got += [Path(line).name for line in p.stdout.splitlines()]
    return got


@pytest.mark.parametrize("count", [1, 2, 3, 4, 5])
def test_shared_shards_and_the_exclusive_files_cover_every_file_once(count: int) -> None:
    """How the macOS jobs of CI and scripts/lab-macos.sh deal: N shared shards plus the one group of exclusive files."""
    got = dealt(count, "shared") + dealt(1, "exclusive")
    assert sorted(got) == shard.test_files(TESTS)
    assert sorted(dealt(1, "exclusive")) == sorted(shard.EXCLUSIVE)


def test_null_control_the_shared_shards_alone_miss_the_exclusive_files() -> None:
    """Without the exclusive group the coverage check above must fail: it names every exclusive file as missing."""
    names = shard.test_files(TESTS)
    problems = shard.coverage_problems([dealt(3, "shared")], names)
    assert sorted(problems) == sorted(f"missing: {n}" for n in shard.EXCLUSIVE)


def test_null_control_shared_and_all_files_together_deal_the_exclusive_files_twice() -> None:
    names = shard.test_files(TESTS)
    problems = shard.coverage_problems([shard.select(names, None), dealt(2, "shared")], names)
    assert problems and all(p.startswith("twice: ") for p in problems)


@pytest.mark.parametrize("system", sorted(shard.SYSTEMS))
@pytest.mark.parametrize("count", [3, 4, 5, 6])
def test_every_system_deals_every_file_once_and_balanced(system: str, count: int) -> None:
    """The weights of each system cover the split rule: no file twice or missing, the heaviest shard at most the average
    plus the heaviest file (the bound of the greedy rule), with the files that run next to each other (shared)."""
    weights = shard.SYSTEMS[system]
    names = shard.select(shard.test_files(TESTS), "shared")
    shards = shard.split(names, count, weights)
    assert shard.coverage_problems(shards, names) == []
    load = [sum(weights.get(n, shard.DEFAULT_WEIGHT) for n in s) for s in shards]
    assert max(load) <= sum(load) / count + max(weights.get(n, shard.DEFAULT_WEIGHT) for n in names), load


def test_the_system_changes_the_deal_and_the_default_is_linux() -> None:
    """The command line takes the weights of the system asked for: macOS deals differently from Linux (the files of
    `shsu` weigh little there), and without the option it is Linux."""
    deals = {
        system: [
            run_shard("1/4", "--dir", str(TESTS), "--only", "shared", *opt).stdout for opt in ([], ["--system", system])
        ]
        for system in ("linux", "macos")
    }
    assert deals["linux"][0] == deals["linux"][1]
    assert deals["macos"][1] != deals["linux"][1]
    assert deals["macos"][1] != deals["macos"][0]  # the default is not macOS


def test_an_unknown_system_is_refused() -> None:
    p = run_shard("1/2", "--system", "beos")
    assert p.returncode == 2
    assert p.stdout == ""
