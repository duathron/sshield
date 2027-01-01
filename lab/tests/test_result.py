"""Tests for lab/result.py (tree hash, result file, check) and the refusals of lab/full.sh.

Every test works in a throw-away git repository under tmp_path; nothing here starts a lab, ssh or docker.
"""

import getpass
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest
import result

LAB_DIR = Path(__file__).resolve().parent.parent
RESULT_PY = LAB_DIR / "result.py"
FULL_SH = LAB_DIR / "full.sh"
BUILD_LINUX_SH = LAB_DIR / "build-linux.sh"

GIT_ENV = {
    "PATH": os.environ["PATH"],
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.invalid",
}


def git(repo: Path, *args: str) -> str:
    p = subprocess.run(["git", "-C", str(repo), *args], env=GIT_ENV, capture_output=True, text=True, timeout=30)
    assert p.returncode == 0, p.stderr
    return p.stdout


def commit_all(repo: Path, msg: str = "c") -> None:
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", msg)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    (r / "lab").mkdir(parents=True)
    git(r, "init", "-q", "-b", "main")
    (r / "a.txt").write_text("a\n")
    (r / "lab" / "b.txt").write_text("b\n")
    shutil.copy(RESULT_PY, r / "lab" / "result.py")
    shutil.copy(FULL_SH, r / "lab" / "full.sh")
    shutil.copy(BUILD_LINUX_SH, r / "lab" / "build-linux.sh")
    (r / ".gitignore").write_text("target/\n")  # as in the real repository: a build leaves nothing to commit
    commit_all(r)
    return r


def run_result(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", str(repo / "lab" / "result.py"), *args],
        cwd=repo,
        env=GIT_ENV,
        capture_output=True,
        text=True,
        timeout=30,
    )


def write_result(
    repo: Path, part: str, tree: str, exit_code: int = 0, steps: list[str] | None = None, digest: str = "0" * 64
) -> Path:
    d = repo / "lab" / "results"
    d.mkdir(exist_ok=True)
    names = result.STEPS if steps is None else steps
    data = {
        "part": part,
        "tree": tree,
        "rows": [{"step": n, "exit": exit_code, "log_sha256": digest} for n in names],
    }
    f = d / f"{part}.json"
    f.write_text(json.dumps(data))
    return f


# --- tree_hash


def test_tree_hash_is_a_sha256(repo: Path) -> None:
    assert len(result.tree_hash(repo)) == 64
    assert result.tree_hash(repo) == result.tree_hash(repo)


def test_changed_file_changes_the_hash(repo: Path) -> None:
    before = result.tree_hash(repo)
    (repo / "a.txt").write_text("changed\n")
    git(repo, "add", "a.txt")
    assert result.tree_hash(repo) != before


def test_added_file_changes_the_hash(repo: Path) -> None:
    before = result.tree_hash(repo)
    (repo / "new.txt").write_text("x\n")
    git(repo, "add", "new.txt")
    assert result.tree_hash(repo) != before


def test_change_in_results_does_not_change_the_hash(repo: Path) -> None:
    before = result.tree_hash(repo)
    write_result(repo, "T0", "x")
    git(repo, "add", "lab/results/T0.json")
    assert result.tree_hash(repo) == before


def test_null_control_a_sibling_directory_of_results_counts(repo: Path) -> None:
    """Only the exact prefix `lab/results/` is left out, so `lab/results2/` must change the hash."""
    before = result.tree_hash(repo)
    (repo / "lab" / "results2").mkdir()
    (repo / "lab" / "results2" / "x.json").write_text("{}")
    git(repo, "add", "lab/results2/x.json")
    assert result.tree_hash(repo) != before


# --- check


def test_check_ok(repo: Path) -> None:
    write_result(repo, "T0", result.tree_hash(repo))
    assert run_result(repo, "check", "T0").returncode == 0


def test_check_wrong_hash_exits_1(repo: Path) -> None:
    write_result(repo, "T0", "0" * 64)
    p = run_result(repo, "check", "T0")
    assert p.returncode == 1
    assert "tree" in p.stderr


def test_check_after_a_change_exits_1(repo: Path) -> None:
    write_result(repo, "T0", result.tree_hash(repo))
    (repo / "a.txt").write_text("later change\n")
    git(repo, "add", "a.txt")
    assert run_result(repo, "check", "T0").returncode == 1


@pytest.mark.parametrize("content", ["", "not json", "[]", '{"part": "T0"}'])
def test_check_unreadable_result_exits_1(repo: Path, content: str) -> None:
    (repo / "lab" / "results").mkdir()
    (repo / "lab" / "results" / "T0.json").write_text(content)
    assert run_result(repo, "check", "T0").returncode == 1


def test_check_missing_result_exits_1(repo: Path) -> None:
    assert run_result(repo, "check", "T0").returncode == 1


def test_check_red_row_exits_1(repo: Path) -> None:
    write_result(repo, "T0", result.tree_hash(repo), exit_code=1)
    assert run_result(repo, "check", "T0").returncode == 1


def test_check_no_rows_exits_1(repo: Path) -> None:
    write_result(repo, "T0", result.tree_hash(repo), steps=[])
    assert run_result(repo, "check", "T0").returncode == 1


def test_the_step_names_are_the_steps_of_full_sh_in_order() -> None:
    """One definition (result.STEPS); full.sh must run exactly these, each once, in this order."""
    ran = re.findall(r"^(?:run_step|start_step) (\S+) ", FULL_SH.read_text(), re.MULTILINE)
    assert ran == list(result.STEPS)
    assert len(result.STEPS) == 21
    assert len(set(result.STEPS)) == 21


def test_the_run_against_ssh_forced_is_a_step_of_both_systems() -> None:
    for system in ("mac", "linux"):
        assert f"{system}-forced" in result.STEPS
        assert result.STEPS.index(f"{system}-run") < result.STEPS.index(f"{system}-forced")
    ran = re.findall(r"^run_step (\S+) .*--target ssh-forced$", FULL_SH.read_text(), re.MULTILINE)
    assert ran == ["mac-forced", "linux-forced"]


def test_the_steps_of_the_shld_target_are_there_for_both_systems() -> None:
    for system in ("mac", "linux"):
        for part in ("shld-run", "shld-repeat", "screens"):
            assert f"{system}-{part}" in result.STEPS
    assert "mac-build" in result.STEPS
    assert "linux-shld-build" in result.STEPS
    assert result.STEPS.index("mac-build") < result.STEPS.index("mac-shld-run")
    assert result.STEPS.index("linux-shld-build") < result.STEPS.index("linux-shld-run")


def test_the_steps_of_the_host_lab_come_after_the_rest_and_the_two_that_measure_time_are_last() -> None:
    steps = list(result.STEPS)
    assert steps[-6:] == ["hosts-build", "hosts", "residue", "latency", "network", "throughput"]
    assert steps[-7] == "linux-screens"


def test_the_host_steps_run_beside_each_other_and_the_login_time_runs_alone() -> None:
    """L1 measures time: it starts only after the two steps beside each other have ended."""
    text = FULL_SH.read_text()
    assert text.index("start_step hosts ") < text.index("start_step residue ") < text.index("await_steps hosts residue")
    assert text.index("await_steps hosts residue") < text.index("run_step latency ")
    assert text.index("run_step latency ") < text.index("run_step network ") < text.index("run_step throughput ")
    assert "start_step latency" not in text
    assert "start_step throughput" not in text
    assert len(re.findall(r"^start_step ", text, re.MULTILINE)) == 2
    assert len(re.findall(r"^await_steps ", text, re.MULTILINE)) == 1


def test_check_accepts_the_full_list(repo: Path) -> None:
    """Null control for the rows below: the same helper with the full list is accepted."""
    write_result(repo, "T0", result.tree_hash(repo))
    assert run_result(repo, "check", "T0").returncode == 0


@pytest.mark.parametrize(
    "steps",
    [
        ["anything"],
        list(result.STEPS[:-1]),
        list(result.STEPS[1:]),
        [*result.STEPS, "extra"],
        [*result.STEPS, result.STEPS[0]],
        [result.STEPS[1], result.STEPS[0], *result.STEPS[2:]],
        [result.STEPS[0]] * len(result.STEPS),
        [s.upper() for s in result.STEPS],
    ],
    ids=["one-made-up", "last-missing", "first-missing", "extra", "doubled", "swapped", "one-five-times", "case"],
)
def test_check_rejects_anything_but_the_full_list_of_steps(repo: Path, steps: list[str]) -> None:
    write_result(repo, "T0", result.tree_hash(repo), steps=steps)
    p = run_result(repo, "check", "T0")
    assert p.returncode == 1, p.stdout
    assert "steps" in p.stderr


LEGACY = ["mac-run", "mac-matrix", "linux-build", "linux-run", "linux-matrix"]
T1_STEPS = [
    "mac-build",
    "mac-run",
    "mac-forced",
    "mac-matrix",
    "mac-shld-run",
    "mac-shld-repeat",
    "mac-screens",
    "linux-build",
    "linux-shld-build",
    "linux-run",
    "linux-forced",
    "linux-matrix",
    "linux-shld-run",
    "linux-shld-repeat",
    "linux-screens",
]
T2_STEPS = [*T1_STEPS, "hosts-build", "hosts", "residue", "latency"]  # the nineteen steps of the part before T3


def test_a_result_of_the_earlier_five_steps_stays_valid_for_check(repo: Path) -> None:
    """Old result files (lab/results/T0.json) have the five steps of the first version of full.sh."""
    write_result(repo, "T0", result.tree_hash(repo), steps=LEGACY)
    assert run_result(repo, "check", "T0").returncode == 0
    assert [list(old) for old in result.LEGACY_STEPS] == [LEGACY, T1_STEPS, T2_STEPS]


def test_a_result_of_the_fifteen_steps_of_the_part_before_stays_valid_for_check_but_not_for_a_new_one(
    repo: Path,
) -> None:
    """lab/results/T1.json has the fifteen steps of the lab without the host lab: `check` takes it, a result that a
    change adds or edits must have the current list."""
    write_result(repo, "T1", result.tree_hash(repo), steps=T1_STEPS)
    assert run_result(repo, "check", "T1").returncode == 0
    set_origin_main(repo)
    write_result(repo, "T9", result.tree_hash(repo), steps=T1_STEPS)
    commit_all(repo)
    p = run_result(repo, "check-changed", "origin/main")
    assert p.returncode == 1
    assert "steps" in p.stderr


def test_a_result_of_the_nineteen_steps_of_the_part_before_stays_valid_for_check_but_not_for_a_new_one(
    repo: Path,
) -> None:
    """lab/results/T2.json has the nineteen steps of the lab before the steps `network` and `throughput`: `check`
    takes it, a result that a change adds or edits must have the current list."""
    write_result(repo, "T2", result.tree_hash(repo), steps=T2_STEPS)
    assert run_result(repo, "check", "T2").returncode == 0
    set_origin_main(repo)
    write_result(repo, "T9", result.tree_hash(repo), steps=T2_STEPS)
    commit_all(repo)
    p = run_result(repo, "check-changed", "origin/main")
    assert p.returncode == 1
    assert "steps" in p.stderr


def test_null_control_the_current_list_is_not_the_list_of_the_part_before() -> None:
    """The row above is only worth something if the two lists differ in exactly the new steps, at the end."""
    assert list(result.STEPS[:19]) == T2_STEPS
    assert list(result.STEPS[19:]) == ["network", "throughput"]


def test_the_shipped_result_file_of_the_part_before_has_the_fifteen_steps() -> None:
    data = json.loads((LAB_DIR / "results" / "T1.json").read_text())
    assert [r["step"] for r in data["rows"]] == T1_STEPS


def test_the_shipped_result_file_has_a_step_list_that_check_accepts() -> None:
    """The real lab/results/T0.json: its steps are the earlier list, which `check` still accepts."""
    data = json.loads((LAB_DIR / "results" / "T0.json").read_text())
    assert [r["step"] for r in data["rows"]] == LEGACY


def test_null_control_a_changed_earlier_list_is_not_valid(repo: Path) -> None:
    write_result(repo, "T0", result.tree_hash(repo), steps=[*LEGACY[:-1], "linux-other"])
    assert run_result(repo, "check", "T0").returncode == 1
    write_result(repo, "T0", result.tree_hash(repo), steps=LEGACY[::-1])
    assert run_result(repo, "check", "T0").returncode == 1


def test_a_result_that_a_change_adds_must_have_the_current_steps(repo: Path) -> None:
    """check-changed (scripts/check.sh) takes only the current list: a new result of the old five steps is red."""
    set_origin_main(repo)
    write_result(repo, "T9", result.tree_hash(repo), steps=LEGACY)
    commit_all(repo)
    p = run_result(repo, "check-changed", "origin/main")
    assert p.returncode == 1
    assert "steps" in p.stderr


@pytest.mark.parametrize("digest", ["", "0" * 63, "0" * 65, "g" * 64, "A" * 64, " " + "0" * 63, "0" * 63 + "\n"])
def test_check_rejects_a_log_digest_that_is_not_64_lowercase_hex(repo: Path, digest: str) -> None:
    write_result(repo, "T0", result.tree_hash(repo), digest=digest)
    p = run_result(repo, "check", "T0")
    assert p.returncode == 1, p.stdout
    assert "digest" in p.stderr


def test_check_rejects_a_digest_that_is_not_a_string(repo: Path) -> None:
    f = write_result(repo, "T0", result.tree_hash(repo))
    data = json.loads(f.read_text())
    data["rows"][0]["log_sha256"] = 0
    f.write_text(json.dumps(data))
    assert run_result(repo, "check", "T0").returncode == 1


def test_check_rejects_a_row_without_a_step_name(repo: Path) -> None:
    f = write_result(repo, "T0", result.tree_hash(repo))
    data = json.loads(f.read_text())
    del data["rows"][0]["step"]
    f.write_text(json.dumps(data))
    assert run_result(repo, "check", "T0").returncode == 1


def test_check_part_name_must_match(repo: Path) -> None:
    write_result(repo, "T0", result.tree_hash(repo))
    (repo / "lab" / "results" / "T1.json").write_text((repo / "lab" / "results" / "T0.json").read_text())
    assert run_result(repo, "check", "T1").returncode == 1


@pytest.mark.parametrize("part", ["../T0", "a/b", "", ".", "T 0"])
def test_check_bad_part_name_exits_2(repo: Path, part: str) -> None:
    assert run_result(repo, "check", part).returncode == 2


# --- write: no user, host or path in the file


def test_write_holds_hashes_only(repo: Path, tmp_path: Path) -> None:
    secret = f"{getpass.getuser()} {socket.gethostname()} {Path.home()} {tmp_path}"
    log = tmp_path / "logs" / "one.log"
    log.parent.mkdir()
    log.write_text(secret + "\n")
    out = tmp_path / "out"
    p = run_result(
        repo,
        "write",
        "T0",
        "--out",
        str(out),
        "--tree",
        result.tree_hash(repo),
        "--step",
        f"one:0:{log}",
        "--step",
        f"two:0:{log}",
    )
    assert p.returncode == 0, p.stderr
    text = (out / "T0.json").read_text()
    for word in (getpass.getuser(), socket.gethostname(), str(Path.home()), str(tmp_path), "logs"):
        assert word not in text
    data = json.loads(text)
    assert data["part"] == "T0"
    assert data["tree"] == result.tree_hash(repo)
    assert [r["step"] for r in data["rows"]] == ["one", "two"]
    assert data["rows"][0]["log_sha256"] == hashlib.sha256(log.read_bytes()).hexdigest()
    assert set(data) == {"part", "tree", "rows"}


def test_null_control_the_privacy_test_can_fail(tmp_path: Path) -> None:
    """The word list above must catch a path if one were written."""
    text = json.dumps({"log": str(tmp_path / "logs" / "one.log")})
    assert str(tmp_path) in text


def test_write_then_check_roundtrip(repo: Path, tmp_path: Path) -> None:
    log = tmp_path / "x.log"
    log.write_text("hello")
    out = repo / "lab" / "results"
    steps = [x for name in result.STEPS for x in ("--step", f"{name}:0:{log}")]
    tree = result.tree_hash(repo)
    assert run_result(repo, "write", "T0", "--out", str(out), "--tree", tree, *steps).returncode == 0
    assert run_result(repo, "check", "T0").returncode == 0


def test_write_refuses_a_missing_log(repo: Path, tmp_path: Path) -> None:
    p = run_result(
        repo, "write", "T0", "--out", str(tmp_path / "o"), "--tree", "0" * 64, "--step", f"a:0:{tmp_path / 'absent'}"
    )
    assert p.returncode == 2
    assert not (tmp_path / "o" / "T0.json").exists()


# --- check-changed (what check.sh calls)


def set_origin_main(repo: Path) -> None:
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")


def test_check_changed_without_origin_main_says_so_and_goes_on(repo: Path) -> None:
    p = run_result(repo, "check-changed", "origin/main")
    assert p.returncode == 0
    assert "no origin/main" in p.stdout


def test_check_changed_checks_a_changed_result(repo: Path) -> None:
    set_origin_main(repo)
    write_result(repo, "T0", "0" * 64)
    commit_all(repo)
    assert run_result(repo, "check-changed", "origin/main").returncode == 1


def test_check_changed_accepts_a_good_result(repo: Path) -> None:
    set_origin_main(repo)
    f = write_result(repo, "T0", "0" * 64)
    f.write_text(json.dumps(json.loads(f.read_text()) | {"tree": result.tree_hash(repo)}))
    commit_all(repo)
    assert run_result(repo, "check-changed", "origin/main").returncode == 0


def test_check_changed_ignores_an_old_result(repo: Path) -> None:
    """A stale result that is already on main must not block a later PR."""
    write_result(repo, "T0", "0" * 64)
    commit_all(repo)
    set_origin_main(repo)
    (repo / "a.txt").write_text("later\n")
    commit_all(repo)
    p = run_result(repo, "check-changed", "origin/main")
    assert p.returncode == 0


def test_check_changed_uses_the_merge_base(repo: Path) -> None:
    """origin/main moved on after the branch point; the result file added on main is not the branch's change."""
    git(repo, "checkout", "-q", "-b", "feature")
    git(repo, "checkout", "-q", "main")
    write_result(repo, "T0", "0" * 64)
    commit_all(repo)
    set_origin_main(repo)
    git(repo, "checkout", "-q", "feature")
    assert run_result(repo, "check-changed", "origin/main").returncode == 0


def test_check_changed_sees_an_uncommitted_new_result(repo: Path) -> None:
    set_origin_main(repo)
    write_result(repo, "T0", "0" * 64)
    assert run_result(repo, "check-changed", "origin/main").returncode == 1


# --- full.sh refusals (preflight only: nothing is run)


TOOLS = ("tmux", "vim", "less")


def make_tools(base: Path, names: tuple[str, ...] = TOOLS, folder: str = "tools") -> Path:
    """A directory with stand-ins for the screen tools: full.sh only asks whether they exist."""
    d = base / folder
    d.mkdir(exist_ok=True)
    for name in names:
        f = d / name
        f.write_text("#!/bin/sh\nexit 0\n")
        f.chmod(0o755)
    return d


def slim_path(base: Path, tools: tuple[str, ...]) -> str:
    """A PATH with what the preflight needs and nothing else, plus the stand-ins `tools`: no real tmux, vim or less."""
    d = base / "slim"
    d.mkdir(exist_ok=True)
    for name in ("git", "mkdir", "df", "awk", "dirname"):
        found = shutil.which(name)
        assert found, name
        if not (d / name).exists():
            (d / name).symlink_to(found)
    return f"{make_tools(base, tools, 'slimtools')}:{d}"


def full(repo: Path, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    e = {
        **GIT_ENV,
        "PATH": f"{make_tools(repo.parent)}:{os.environ['PATH']}",
        "SHIELD_FREE_GIB": "999",
        "SHIELD_WAIT_CPU": str(repo / "absent-wait.sh"),
        "SHIELD_LOG_DIR": str(repo.parent / "logs"),
    }
    e.update(env or {})
    return subprocess.run(
        ["/bin/sh", str(repo / "lab" / "full.sh"), *args], cwd=repo, env=e, capture_output=True, text=True, timeout=60
    )


@pytest.mark.parametrize("missing", TOOLS)
def test_full_refuses_a_machine_without_a_screen_tool_and_names_it(repo: Path, tmp_path: Path, missing: str) -> None:
    have = tuple(t for t in TOOLS if t != missing)
    p = full(repo, "--preflight", "T0", env={"PATH": slim_path(tmp_path, have)})
    assert p.returncode == 1, p.stdout
    assert f"{missing} is not installed" in p.stderr
    assert all(f"{t} is not installed" not in p.stderr for t in have)


def test_full_null_control_with_all_three_screen_tools_the_slim_path_is_enough(repo: Path, tmp_path: Path) -> None:
    p = full(repo, "--preflight", "T0", env={"PATH": slim_path(tmp_path, TOOLS)})
    assert p.returncode == 0, p.stderr
    assert "preflight ok" in p.stdout


def test_full_preflight_ok_on_a_clean_tree(repo: Path) -> None:
    p = full(repo, "--preflight", "T0")
    assert p.returncode == 0, p.stderr
    assert "preflight ok" in p.stdout


def test_full_without_part_exits_2(repo: Path) -> None:
    assert full(repo, "--preflight").returncode == 2


@pytest.mark.parametrize("part", ["../x", "a b", "a/b"])
def test_full_bad_part_exits_2(repo: Path, part: str) -> None:
    assert full(repo, "--preflight", part).returncode == 2


def test_full_refuses_low_free_space(repo: Path) -> None:
    p = full(repo, "--preflight", "T0", env={"SHIELD_FREE_GIB": "49"})
    assert p.returncode == 1
    assert "free space" in p.stderr


def test_full_accepts_exactly_the_limit(repo: Path) -> None:
    assert full(repo, "--preflight", "T0", env={"SHIELD_FREE_GIB": "50"}).returncode == 0


def test_full_refuses_a_modified_file(repo: Path) -> None:
    (repo / "a.txt").write_text("changed\n")
    p = full(repo, "--preflight", "T0")
    assert p.returncode == 1
    assert "uncommitted" in p.stderr


def test_full_refuses_a_staged_file(repo: Path) -> None:
    (repo / "new.txt").write_text("x\n")
    git(repo, "add", "new.txt")
    assert full(repo, "--preflight", "T0").returncode == 1


def test_full_refuses_an_untracked_file(repo: Path) -> None:
    (repo / "stray.bak").write_text("x\n")
    p = full(repo, "--preflight", "T0")
    assert p.returncode == 1
    assert "uncommitted" in p.stderr


def test_full_null_control_an_ignored_file_is_fine(repo: Path) -> None:
    (repo / ".gitignore").write_text("*.bak\n")
    commit_all(repo)
    (repo / "stray.bak").write_text("x\n")
    assert full(repo, "--preflight", "T0").returncode == 0


def test_full_runs_the_wait_script_when_it_exists(repo: Path, tmp_path: Path) -> None:
    marker = tmp_path / "waited"
    wait = tmp_path / "wait.sh"
    wait.write_text(f"touch {marker}\n")
    p = full(repo, "--preflight", "T0", env={"SHIELD_WAIT_CPU": str(wait)})
    assert p.returncode == 0, p.stderr
    assert marker.exists()


def test_full_goes_on_without_a_wait_script(repo: Path) -> None:
    p = full(repo, "--preflight", "T0")
    assert p.returncode == 0
    assert "no wait script" in p.stdout


def test_full_script_names_no_person_or_home_path() -> None:
    text = FULL_SH.read_text() + RESULT_PY.read_text()
    assert getpass.getuser() not in text
    assert "/Users/" not in text
    assert "/home/" not in text


# --- full.sh takes the hash before the first step and refuses a tree that changed during the run

PY_SHIM = """#!/bin/sh
# Pretend python for the lab steps: run.py, matrix.py and screens.py do nothing (or change the tree); result.py is the
# real one. Every call is logged with the SHLD_BIN it sees.
case "$1" in
lab/run.py | lab/matrix.py | lab/screens.py | lab/hosts.py | lab/residue.py | lab/latency.py | lab/throughput.py)
    echo "py $* SHLD_BIN=${SHLD_BIN:-unset}" >>"$SHIELD_TEST_LOG"
    if [ "${SHIELD_TEST_ACTION:-}" = fail-hosts ] && [ "$1" = lab/hosts.py ] && [ "$2" = --parallel ]; then
        exit 1
    fi
    if [ "$1" = lab/matrix.py ]; then
        case "${SHIELD_TEST_ACTION:-}" in
        edit) echo changed >>a.txt ;;
        stage) echo changed >>a.txt && git add a.txt ;;
        untracked) echo x >stray.txt ;;
        commit) echo changed >>a.txt && git add a.txt && git commit -q -m during-the-run ;;
        esac
    fi
    exit 0
    ;;
esac
exec "$REAL_PYTHON" "$@"
"""

LOGGING_SHIM = '#!/bin/sh\necho "%s $*" >>"$SHIELD_TEST_LOG"\nexit 0\n'


def run_full_whole(repo: Path, tmp_path: Path, action: str) -> tuple[subprocess.CompletedProcess[str], Path]:
    """Run the whole of full.sh with shims for docker, cargo and for run.py/matrix.py/screens.py; `action` changes the
    tree mid-run. The calls of the shims are in tmp_path / "calls.log"."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    for name in ("docker", "cargo"):
        shim_bin = bin_dir / name
        shim_bin.write_text(LOGGING_SHIM % name)
        shim_bin.chmod(0o755)
    shim = tmp_path / "py.sh"
    shim.write_text(PY_SHIM)
    shim.chmod(0o755)
    resdir = tmp_path / "res"
    env = {
        **GIT_ENV,
        "PATH": f"{bin_dir}:{make_tools(tmp_path)}:{os.environ['PATH']}",
        "REAL_PYTHON": sys.executable,
        "SHIELD_PYTHON": str(shim),
        "SHIELD_TEST_ACTION": action,
        "SHIELD_TEST_LOG": str(tmp_path / "calls.log"),
        "SHLD_BIN": "/not/the/binary",  # full.sh must not hand this to the steps of the Mac
        "SHIELD_FREE_GIB": "999",
        "SHIELD_WAIT_CPU": str(tmp_path / "absent-wait.sh"),
        "SHIELD_LOG_DIR": str(tmp_path / "logs"),
        "SHIELD_RESULT_DIR": str(resdir),
    }
    p = subprocess.run(
        ["sh", str(repo / "lab" / "full.sh"), "T0"], cwd=repo, env=env, capture_output=True, text=True, timeout=120
    )
    return p, resdir


def test_full_runs_the_steps_for_the_shld_target_in_this_order(repo: Path, tmp_path: Path) -> None:
    """The commands behind the steps, as the shims saw them (the names of the steps are pinned above)."""
    p, _ = run_full_whole(repo, tmp_path, "")
    assert p.returncode == 0, p.stdout + p.stderr
    calls = (tmp_path / "calls.log").read_text().splitlines()
    container = (
        f"docker run --rm --network none -v {repo}:/work:ro -w /work -e PYTHONDONTWRITEBYTECODE=1"
        " -e SHLD_BIN=/work/target/linux/shld sshield-lab python3"
    )
    build_linux = calls[8]  # lab/build-linux.sh: the one step that has the network, so no `--network none`
    assert build_linux.startswith("docker run --rm -v ") and "rust:" in build_linux
    assert "--network" not in build_linux
    beside = calls[-5:-3]  # hosts and residue run beside each other: their lines come in either order
    assert sorted(beside) == [
        "py lab/hosts.py --parallel 3 SHLD_BIN=unset",
        "py lab/residue.py --parallel 2 SHLD_BIN=unset",
    ]
    assert calls[-3] == "py lab/latency.py SHLD_BIN=unset"  # alone, after both
    # N1 in the container, then L2 alone on this machine: the two last, and the one that measures time is the very last
    assert calls[-2] == f"{container} -m pytest -p no:cacheprovider --timeout=120 lab/tests/test_network.py"
    assert calls[-1] == "py lab/throughput.py SHLD_BIN=unset"
    assert calls[:8] + calls[9:-5] == [
        "cargo build --locked",
        "py lab/run.py --server loopback --target ssh SHLD_BIN=unset",
        "py lab/run.py --server loopback --target ssh-forced SHLD_BIN=unset",
        "py lab/matrix.py --server loopback SHLD_BIN=unset",
        "py lab/run.py --server loopback --target shld SHLD_BIN=unset",
        "py lab/run.py --server loopback --target shld --repeat 50 SHLD_BIN=unset",
        "py lab/screens.py --server loopback --target shld SHLD_BIN=unset",
        "docker build -t sshield-lab -f lab/Dockerfile lab",
        f"{container} lab/run.py --server inetd --target ssh",
        f"{container} lab/run.py --server inetd --target ssh-forced",
        f"{container} lab/matrix.py --server inetd",
        f"{container} lab/run.py --server inetd --target shld",
        f"{container} lab/run.py --server inetd --target shld --repeat 50",
        f"{container} lab/screens.py --server inetd --target shld",
        "py lab/hosts.py --build-only SHLD_BIN=unset",
    ]


def test_full_whole_run_writes_a_result_for_the_tree_it_tested(repo: Path, tmp_path: Path) -> None:
    """Null control for the rows below: no change during the run gives a result that matches the tree."""
    before = result.tree_hash(repo)
    p, resdir = run_full_whole(repo, tmp_path, "")
    assert p.returncode == 0, p.stdout + p.stderr
    data = json.loads((resdir / "T0.json").read_text())
    assert data["tree"] == before
    assert [r["step"] for r in data["rows"]] == list(result.STEPS)


def test_a_step_beside_another_that_fails_makes_the_run_red_and_writes_no_result(repo: Path, tmp_path: Path) -> None:
    p, resdir = run_full_whole(repo, tmp_path, "fail-hosts")
    assert p.returncode == 1, p.stdout + p.stderr
    assert "step hosts exit 1" in p.stdout
    assert "step residue exit 0" in p.stdout  # the other one ran to its end, and is recorded
    assert "step latency exit 0" in p.stdout
    assert "a step failed" in p.stderr
    assert not (resdir / "T0.json").exists()


@pytest.mark.parametrize("action", ["edit", "stage", "untracked", "commit"])
def test_full_refuses_a_tree_that_changed_during_the_run(repo: Path, tmp_path: Path, action: str) -> None:
    p, resdir = run_full_whole(repo, tmp_path, action)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "changed during the run" in p.stderr
    assert not (resdir / "T0.json").exists()


def test_full_without_the_variable_does_not_look_in_the_home_directory(repo: Path, tmp_path: Path) -> None:
    """No default path: a script in the home directory is not run, and full.sh says that it goes on."""
    home = tmp_path / "home"
    (home / ".claude" / "bin").mkdir(parents=True)
    marker = tmp_path / "waited"
    (home / ".claude" / "bin" / "wait-cpu.sh").write_text(f"touch {marker}\n")
    env = {
        **GIT_ENV,
        "HOME": str(home),
        "PATH": f"{make_tools(tmp_path)}:{os.environ['PATH']}",
        "SHIELD_FREE_GIB": "999",
        "SHIELD_LOG_DIR": str(tmp_path / "logs"),
    }
    p = subprocess.run(
        ["sh", str(repo / "lab" / "full.sh"), "--preflight", "T0"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert p.returncode == 0, p.stderr
    assert "no wait script" in p.stdout
    assert not marker.exists()
