"""Rows for the junit count step of scripts/check.sh (the part that makes a zero-test run red).

The Python snippet is taken out of check.sh itself, so these rows test the shipped code.
A whole-script run with a planted `os._exit(0)` test module is in the kit's proof (it needs a nested copy of the repo).
"""

import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = (ROOT / "scripts" / "check.sh").read_text(encoding="utf-8")
MATCH = re.search(r"COUNT_PY='\n(.*?)\n'\n", SCRIPT, re.DOTALL)
assert MATCH, "COUNT_PY block not found in scripts/check.sh"
COUNT_PY = MATCH.group(1)


def run_count(tmp_path: Path, xml: str) -> subprocess.CompletedProcess[str]:
    junit = tmp_path / "junit.xml"
    junit.write_text(xml, encoding="utf-8")
    return subprocess.run(
        [sys.executable, "-I", "-c", COUNT_PY, str(junit)], capture_output=True, text=True, timeout=30, check=False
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
        [sys.executable, "-I", "-c", COUNT_PY, str(tmp_path / "absent.xml")],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert p.returncode != 0


def test_bare_testsuite_root_is_read(tmp_path: Path) -> None:
    xml = '<testsuite name="pytest" errors="0" failures="0" skipped="0" tests="2"></testsuite>'
    assert run_count(tmp_path, xml).returncode == 0


def test_check_script_runs_the_count_step_after_pytest() -> None:
    assert SCRIPT.index('step pytest uv run pytest --junitxml="$junit"') < SCRIPT.index(
        'step count python3 -I -c "$COUNT_PY" "$junit"'
    )


def test_check_script_step_order() -> None:
    steps = re.findall(r"^step (\S+) ", SCRIPT, re.MULTILINE)
    assert steps == ["fmt", "clippy", "cargo-test", "deny", "sync", "format", "lint", "pytest", "count", "results"]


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
