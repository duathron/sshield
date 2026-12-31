"""Rows for scripts/check.sh and for the junit count (scripts/junit_count.py, the part that makes a zero-test run red).

The count rows run the shipped script file, as check.sh and both lab jobs of the CI workflow do.
"""

import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = (ROOT / "scripts" / "check.sh").read_text(encoding="utf-8")
JUNIT_COUNT = ROOT / "scripts" / "junit_count.py"


def run_count(tmp_path: Path, xml: str) -> subprocess.CompletedProcess[str]:
    junit = tmp_path / "junit.xml"
    junit.write_text(xml, encoding="utf-8")
    return subprocess.run(
        [sys.executable, "-I", str(JUNIT_COUNT), str(junit)], capture_output=True, text=True, timeout=30, check=False
    )


def suite(tests: int, skipped: int = 0, failures: int = 0, errors: int = 0) -> str:
    return (
        f'<?xml version="1.0"?><testsuites><testsuite name="pytest" errors="{errors}" failures="{failures}" '
        f'skipped="{skipped}" tests="{tests}"></testsuite></testsuites>'
    )


def test_ok(tmp_path: Path) -> None:
    p = run_count(tmp_path, suite(5, skipped=1))
    assert p.returncode == 0
    assert "tests=5 skipped=1 failures+errors=0" in p.stdout


@pytest.mark.parametrize(
    "xml",
    [
        suite(0),
        suite(3, skipped=3),
        suite(3, failures=1),
        suite(3, errors=1),
        "",
        "not xml",
        "<testsuites></testsuites>",
    ],
)
def test_red(tmp_path: Path, xml: str) -> None:
    assert run_count(tmp_path, xml).returncode != 0


def test_missing_file_is_red(tmp_path: Path) -> None:
    p = subprocess.run(
        [sys.executable, "-I", str(JUNIT_COUNT), str(tmp_path / "absent.xml")],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert p.returncode != 0


def test_wrong_argument_count_is_usage_error() -> None:
    p = subprocess.run(
        [sys.executable, "-I", str(JUNIT_COUNT)], capture_output=True, text=True, timeout=30, check=False
    )
    assert p.returncode == 2


def test_bare_testsuite_root_is_read(tmp_path: Path) -> None:
    xml = '<testsuite name="pytest" errors="0" failures="0" skipped="0" tests="2"></testsuite>'
    assert run_count(tmp_path, xml).returncode == 0


def test_check_script_runs_the_count_step_after_pytest() -> None:
    assert SCRIPT.index('step pytest uv run pytest --junitxml="$junit"') < SCRIPT.index(
        'step count python3 -I scripts/junit_count.py "$junit"'
    )
    assert "COUNT_PY" not in SCRIPT  # one copy of the count: the script file


def test_check_script_step_order() -> None:
    steps = re.findall(r"^\s*step (\S+) ", SCRIPT, re.MULTILINE)
    assert steps == [
        "fmt",
        "clippy",
        "clippy-linux",
        "cargo-test",
        "deny",
        "sync",
        "format",
        "lint",
        "pytest",
        "count",
        "results",
    ]


def test_check_script_lints_the_linux_target_on_macos_and_the_toolchain_lists_it() -> None:
    assert (
        'if [ "$(uname -s)" = Darwin ]; then\n    step clippy-linux cargo clippy --all-targets --locked'
        " --target aarch64-unknown-linux-gnu -- -D warnings\nfi"
    ) in SCRIPT
    assert SCRIPT.index("step clippy ") < SCRIPT.index("step clippy-linux ") < SCRIPT.index("step cargo-test ")
    toolchain = (ROOT / "rust-toolchain.toml").read_text(encoding="utf-8")
    assert 'targets = ["aarch64-unknown-linux-gnu"]' in toolchain


def test_check_script_checks_changed_result_files_against_origin_main() -> None:
    assert "step results python3 -I lab/result.py check-changed origin/main" in SCRIPT


def test_missing_cargo_deny_is_an_error_with_install_hint() -> None:
    assert "command -v cargo-deny" in SCRIPT
    assert "cargo install cargo-deny" in SCRIPT


def run_check_in_scratch_crate(tmp_path: Path, main_rs: str) -> subprocess.CompletedProcess[str]:
    """Run the shipped check.sh inside a tiny crate copy; only the first step matters for these rows."""
    (tmp_path / "scripts").mkdir()
    (tmp_path / "src").mkdir()
    (tmp_path / "scripts" / "check.sh").write_text(SCRIPT, encoding="utf-8")
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "scratch"\nversion = "0.0.0"\nedition = "2024"\n', encoding="utf-8"
    )
    (tmp_path / "rust-toolchain.toml").write_text((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))
    (tmp_path / "src" / "main.rs").write_text(main_rs, encoding="utf-8")
    return subprocess.run(
        ["sh", str(tmp_path / "scripts" / "check.sh")], capture_output=True, text=True, timeout=25, check=False
    )


def test_badly_formatted_rust_fails_at_fmt(tmp_path: Path) -> None:
    p = run_check_in_scratch_crate(tmp_path, "fn   main( ) {   }\n")
    assert p.returncode == 1
    assert "check.sh: FAILED at fmt" in p.stderr
    assert "check.sh: OK" not in p.stdout


def test_null_control_well_formatted_rust_passes_fmt(tmp_path: Path) -> None:
    """Same scratch crate, formatted source: the fmt step must be green, so the red above is due to the format."""
    p = run_check_in_scratch_crate(tmp_path, "fn main() {}\n")
    assert "check.sh: step fmt" in p.stdout
    assert "FAILED at fmt" not in p.stderr


@pytest.mark.parametrize("xml", ["", "not xml"])
def test_unreadable_junit_says_so(tmp_path: Path, xml: str) -> None:
    p = run_count(tmp_path, xml)
    assert p.returncode != 0
    assert "junit unreadable" in p.stderr


# --- the lab test jobs run the same count: a lab/tests module that ends the process must make the step red


def shipped_lab_step(job: str) -> str:
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    runs = [s["run"] for s in wf["jobs"][job]["steps"] if "pytest" in s.get("run", "")]
    assert len(runs) == 1, runs
    return runs[0]


def run_lab_step(job: str, tmp_path: Path, test_module: str) -> subprocess.CompletedProcess[str]:
    """Run the command of the shipped step in a scratch tree; only the tool paths are swapped for local ones."""
    (tmp_path / "lab" / "tests").mkdir(parents=True)
    (tmp_path / "lab" / "tests" / "test_probe.py").write_text(test_module, encoding="utf-8")
    (tmp_path / "scripts").mkdir()
    shutil.copy(JUNIT_COUNT, tmp_path / "scripts" / "junit_count.py")
    shutil.copy(ROOT / "lab" / "shard.py", tmp_path / "lab" / "shard.py")  # the step asks it for the files of its shard
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    shim = bin_dir / "python3"  # a script, not a symlink: a venv python must keep its own path to find its packages
    shim.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} "$@"\n', encoding="utf-8")
    shim.chmod(0o755)
    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "RUNNER_TEMP": str(tmp_path),
        "PYTHONDONTWRITEBYTECODE": "1",
        "SHARD": "1/1",  # the shard of the real step comes from the matrix; here the one shard holds the probe
    }
    step = shipped_lab_step(job)
    if job == "macos-tests":
        script = step.replace("uv run pytest", "python3 -m pytest")
    else:
        tokens = shlex.split(step.replace("\\\n", " "))  # docker run ... sshield-lab sh -c '<script>'
        inner = tokens[tokens.index("sshield-lab") + 3]
        script = inner.replace("/tmp/junit.xml", str(tmp_path / "junit.xml"))  # noqa: S108  # the container path
    return subprocess.run(
        ["sh", "-e", "-c", script], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60, check=False
    )


HOLLOW = "import os\n\nos._exit(0)\n"
HEALTHY = "def test_one():\n    assert True\n"


@pytest.mark.parametrize("job", ["linux-tests", "macos-tests"])
def test_a_lab_test_module_that_ends_the_process_makes_the_step_red(job: str, tmp_path: Path) -> None:
    p = run_lab_step(job, tmp_path, HOLLOW)
    assert p.returncode != 0, p.stdout + p.stderr
    assert "junit unreadable" in p.stderr, p.stdout + p.stderr


@pytest.mark.parametrize("job", ["linux-tests", "macos-tests"])
def test_null_control_a_healthy_lab_test_module_makes_the_step_green(job: str, tmp_path: Path) -> None:
    p = run_lab_step(job, tmp_path, HEALTHY)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "junit: tests=1 skipped=0 failures+errors=0" in p.stdout
