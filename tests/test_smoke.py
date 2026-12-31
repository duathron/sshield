"""Smoke test through the real entry point (the built binary `target/debug/shld`), as a subprocess.

Rules (copy them to every new smoke test):
- Go through the real entry point, not through an imported function.
- Pin returncode, stdout AND stderr together, so a wrong-reason pass is unlikely.
- Pair every witness with a null control: the same call that must FAIL (here: no arguments).
  A witness without a failing twin can be green for the wrong reason.
- Every subprocess has a timeout.
- A missing binary is a failure with a clear message, never a skip. scripts/check.sh runs cargo first.
"""

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BINARY = ROOT / "target" / "debug" / "shld"


def run(*args: str) -> subprocess.CompletedProcess[bytes]:
    assert BINARY.is_file(), f"{BINARY} is missing: run `cargo build --locked` (scripts/check.sh builds it first)"
    return subprocess.run([str(BINARY), *args], capture_output=True, timeout=30, check=False)


def test_version_through_entry_point() -> None:
    p = run("--version")
    assert (p.returncode, p.stdout, p.stderr) == (0, b"shld 0.0.0\n", b"")


def test_null_control_no_arguments_fails() -> None:
    p = run()
    assert (p.returncode, p.stdout, p.stderr) == (2, b"", b"usage: shld [options] [user@]host [command]\n")
