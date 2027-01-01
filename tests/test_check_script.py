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


def shipped_linux_command() -> str:
    """The command that runs inside the container for a shard: the quoted script of `shard)` in scripts/ci-linux.sh."""
    text = (ROOT / "scripts" / "ci-linux.sh").read_text(encoding="utf-8")
    body = text.split("\nshard)\n", 1)[1].split(";;", 1)[0]
    tokens = shlex.split(body.replace("\\\n", " "))  # docker run ... sshield-lab sh -c '<script>'
    return tokens[tokens.index("sshield-lab") + 3]


def shim(path: Path, body: str) -> None:
    path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")  # a script, not a symlink: a venv python needs its path
    path.chmod(0o755)


def run_lab_step(job: str, tmp_path: Path, test_module: str) -> subprocess.CompletedProcess[str]:
    """Run the shipped command of the job in a scratch tree; only the tools are swapped for local ones. The macOS job
    runs the whole of scripts/lab-macos.sh (with shims for `uv`, `cargo` and `uname`, and with the probe as the one
    shared file and a trivial exclusive file), the Linux job the script of its container."""
    (tmp_path / "lab" / "tests").mkdir(parents=True)
    (tmp_path / "lab" / "tests" / "test_probe.py").write_text(test_module, encoding="utf-8")
    (tmp_path / "scripts").mkdir()
    shutil.copy(JUNIT_COUNT, tmp_path / "scripts" / "junit_count.py")
    shutil.copy(ROOT / "lab" / "shard.py", tmp_path / "lab" / "shard.py")  # the step asks it for the files of its shard
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    shim(bin_dir / "python3", f'exec {shlex.quote(sys.executable)} "$@"')
    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "RUNNER_TEMP": str(tmp_path),
        "PYTHONDONTWRITEBYTECODE": "1",
        "SHARD": "1/1",  # the shard of the real step comes from the matrix; here the one shard holds the probe
        "PYTEST_ARGS": "",
    }
    if job == "macos-tests":
        # The one exclusive file the real list names, so that both groups of the script have a file.
        (tmp_path / "lab" / "tests" / "test_server.py").write_text(HEALTHY, encoding="utf-8")
        shutil.copy(ROOT / "scripts" / "lab-macos.sh", tmp_path / "scripts" / "lab-macos.sh")
        (tmp_path / ".venv" / "bin").mkdir(parents=True)
        shim(tmp_path / ".venv" / "bin" / "python", f'exec {shlex.quote(sys.executable)} "$@"')
        shim(bin_dir / "uv", "exit 0")
        shim(bin_dir / "cargo", "echo built")
        shim(bin_dir / "uname", "echo Darwin")  # the script refuses other systems; this row runs on Linux too
        env["SHARDS"] = "1"
        argv = ["sh", str(tmp_path / "scripts" / "lab-macos.sh")]
    else:
        argv = ["sh", "-e", "-c", shipped_linux_command().replace("/tmp/junit.xml", str(tmp_path / "junit.xml"))]  # noqa: S108
    return subprocess.run(argv, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=90, check=False)


HOLLOW = "import os\n\nos._exit(0)\n"
HEALTHY = "def test_one():\n    assert True\n"


@pytest.mark.parametrize("job", ["linux-tests", "macos-tests"])
def test_a_lab_test_module_that_ends_the_process_makes_the_step_red(job: str, tmp_path: Path) -> None:
    p = run_lab_step(job, tmp_path, HOLLOW)
    assert p.returncode != 0, p.stdout + p.stderr
    assert "junit unreadable" in p.stdout + p.stderr, p.stdout + p.stderr


@pytest.mark.parametrize("job", ["linux-tests", "macos-tests"])
def test_null_control_a_healthy_lab_test_module_makes_the_step_green(job: str, tmp_path: Path) -> None:
    p = run_lab_step(job, tmp_path, HEALTHY)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "junit: tests=1 skipped=0 failures+errors=0" in p.stdout


FAILING = "def test_one():\n    assert False\n"


@pytest.mark.parametrize("job", ["linux-tests", "macos-tests"])
def test_a_failing_lab_test_makes_the_step_red_also_when_the_other_group_is_green(job: str, tmp_path: Path) -> None:
    """On macOS the probe is the shared worker and the trivial exclusive file runs after it: its green result must not
    hide the red worker. (The healthy row above is the null control: the same tree with a passing probe is green.)"""
    p = run_lab_step(job, tmp_path, FAILING)
    assert p.returncode != 0, p.stdout + p.stderr
    assert "assert False" in p.stdout + p.stderr
