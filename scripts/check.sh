#!/bin/sh
# The check list. CI and humans run only this script.
# Order: Rust (fmt, clippy, test, deny), then Python (format, lint, pytest, count), then changed lab results.
# Pytest runs under a per-test timeout (pyproject.toml: timeout = 30). Never raise it to 0.
# After pytest the junit file must show tests that really ran: a test module that ends the
# process with exit code 0 (os._exit(0)) makes pytest return 0 with zero tests, and writes no junit.
set -eu

step() {
    name=$1
    shift
    echo "check.sh: step $name"
    "$@" || {
        echo "check.sh: FAILED at $name" >&2
        exit 1
    }
}

junit=$(mktemp "${TMPDIR:-/tmp}/check-junit.XXXXXX")
trap 'rm -f "$junit"' EXIT

COUNT_PY='
import sys
import xml.etree.ElementTree as ET

try:
    root = ET.parse(sys.argv[1]).getroot()
except (ET.ParseError, OSError) as exc:
    sys.exit(f"junit unreadable (pytest did not finish?): {exc}")
suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
total, skipped, bad = (sum(int(s.get(k, 0)) for s in suites) for k in ("tests", "skipped", "failures"))
bad += sum(int(s.get("errors", 0)) for s in suites)
print(f"junit: tests={total} skipped={skipped} failures+errors={bad}")
if total - skipped <= 0 or bad > 0:
    sys.exit("no test ran, or a test failed")
'

cd "$(dirname "$0")/.."

# Python tooling covers scripts/, tests/ and lab/ (lab/ may not exist yet).
pydirs="scripts tests"
[ -d lab ] && pydirs="$pydirs lab"

if ! command -v cargo-deny >/dev/null 2>&1; then
    echo "check.sh: cargo-deny is not installed (install: cargo install cargo-deny --locked)" >&2
    echo "check.sh: FAILED at deny-installed" >&2
    exit 1
fi

# Rust first: tests/test_smoke.py runs the binary that `cargo test` builds into target/debug/.
step fmt cargo fmt --check
step clippy cargo clippy --all-targets --locked -- -D warnings
step cargo-test cargo test --locked
step deny cargo deny check
# shellcheck disable=SC2086  # $pydirs is a fixed, space-separated list of directory names
step sync uv sync --locked
# shellcheck disable=SC2086
step format uv run ruff format --check $pydirs
# shellcheck disable=SC2086
step lint uv run ruff check $pydirs
step pytest uv run pytest --junitxml="$junit"
step count python3 -I -c "$COUNT_PY" "$junit"
# A result file in lab/results/ that this change adds or edits (against the merge base with origin/main) must match
# the tree. Results already on main never block. Without origin/main it says so and goes on.
step results python3 -I lab/result.py check-changed origin/main

echo "check.sh: OK"
