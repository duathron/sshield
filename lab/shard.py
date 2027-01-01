"""Split the lab tests into shards that run in parallel jobs.

    python3 -I lab/shard.py K/N [--dir lab/tests] [--only shared|exclusive]
                                                     print the test files of shard K of N, one per line

The split is by test file: every test file of the directory (`test_*.py`, `*_test.py`) goes into exactly one shard.
The files are dealt out by weight, heaviest first, each to the shard with the least weight so far (ties: the lowest
number). `WEIGHTS` holds a rough measured duration in seconds per file; a file that is not in it (a new file) counts as
`DEFAULT_WEIGHT`, so a new test file is covered without an edit. The result depends only on the file names and on
`WEIGHTS`.
Python 3.12+, standard library only.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

# Seconds per file, measured in a CI run of the Linux job (six containers at once, two jobs at a time; the sum of the
# pytest durations of the tests of the file, `--durations=0`). Rough on purpose: only the balance matters. Measure again
# with `PYTEST_ARGS=--durations=0` when a file changes a lot.
WEIGHTS: dict[str, int] = {
    "test_shsu_attack.py": 126,  # real sudo: the waits of the real bash for its start file (6 s) are in it
    "test_matrix.py": 90,
    "test_shsu.py": 78,
    "test_screens.py": 69,
    "test_d2.py": 68,
    "test_session_ignored.py": 67,
    "test_shsu_modes.py": 58,
    "test_repeat.py": 54,
    "test_handshake.py": 49,
    "test_modes.py": 43,
    "test_run.py": 39,
    "test_cases.py": 33,
    "test_server.py": 31,
    "test_login.py": 30,
    "test_handshake_lab.py": 30,
    "test_session_killed.py": 29,
    "test_shsu_typeahead.py": 29,
    "test_term.py": 22,
    "test_session_core.py": 20,
    "test_session.py": 18,
    "test_rc.py": 17,
    "test_shard.py": 11,
    "test_session_termgone.py": 11,
    "test_passthrough.py": 7,
    "test_session_stty.py": 6,
    "test_d1_tools.py": 3,
    "test_session_hardkill.py": 3,
    "test_result.py": 3,
    "test_bootstrap_command.py": 3,
    "test_rc_host.py": 2,
    "test_session_fixes.py": 1,
    "test_ssh_options.py": 1,
    "test_source_rules.py": 1,
    "test_helpers.py": 1,
}
DEFAULT_WEIGHT = 30
# Files that look at the process table of the whole machine (the `sshd` of every lab before and after; the attacker of
# test_shsu_attack reads the identifier from any `sudo` on the machine). On a Mac they cannot run next to other test
# files, so `--only exclusive` gives them and `--only shared` the rest; the macOS runs (scripts/lab-macos.sh, the macOS
# jobs of CI) take both lists from here. In a container every run has its own process table, so the Linux runs deal
# all files without `--only`. This is the one list.
EXCLUSIVE = ("test_run.py", "test_server.py", "test_session_killed.py", "test_shsu_attack.py")
SPEC = re.compile(r"^([1-9][0-9]*)/([1-9][0-9]*)$")


def test_files(directory: Path) -> list[str]:
    """The names of the test files of `directory`, sorted: what pytest collects by default."""
    return sorted({p.name for pattern in ("test_*.py", "*_test.py") for p in directory.glob(pattern) if p.is_file()})


def select(names: list[str], only: str | None) -> list[str]:
    """`names` without filter, or only the exclusive files, or only the others."""
    if only is None:
        return names
    return [n for n in names if (n in EXCLUSIVE) == (only == "exclusive")]


def split(names: list[str], count: int, weights: dict[str, int] | None = None) -> list[list[str]]:
    """`count` lists of file names; each name is in exactly one list."""
    known = WEIGHTS if weights is None else weights
    shards: list[list[str]] = [[] for _ in range(count)]
    load = [0] * count
    for name in sorted(names, key=lambda n: (-known.get(n, DEFAULT_WEIGHT), n)):
        at = load.index(min(load))
        shards[at].append(name)
        load[at] += known.get(name, DEFAULT_WEIGHT)
    return [sorted(s) for s in shards]


def coverage_problems(shards: list[list[str]], names: list[str]) -> list[str]:
    """What is wrong with `shards` as a split of `names`: a name missing from all shards, or in more than one."""
    seen = [n for s in shards for n in s]
    bad = [f"missing: {n}" for n in sorted(set(names) - set(seen))]
    bad += [f"twice: {n}" for n in sorted({n for n in seen if seen.count(n) > 1})]
    bad += [f"unknown: {n}" for n in sorted(set(seen) - set(names))]
    return bad


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="shard.py")
    ap.add_argument("spec", help="K/N: shard K of N (K from 1)")
    ap.add_argument("--dir", default=str(Path(__file__).resolve().parent / "tests"))
    ap.add_argument(
        "--only",
        choices=("shared", "exclusive"),
        help="deal only the files that may run next to others (shared) or only those that need the machine alone",
    )
    args = ap.parse_args(argv)
    m = SPEC.match(args.spec)
    if not m or int(m.group(1)) > int(m.group(2)):
        print(f"shard.py: bad shard {args.spec!r}, want K/N with 1 <= K <= N", file=sys.stderr)
        return 2
    k, n = int(m.group(1)), int(m.group(2))
    directory = Path(args.dir)
    names = select(test_files(directory), args.only)
    if not names:
        print(f"shard.py: no test files in {directory}", file=sys.stderr)
        return 1
    mine = split(names, n)[k - 1]
    if not mine:  # pytest without file arguments would run something else
        print(f"shard.py: shard {args.spec} has no file ({len(names)} files)", file=sys.stderr)
        return 1
    for name in mine:
        print(directory / name)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
