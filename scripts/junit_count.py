"""Read a pytest junit file and fail unless tests really ran (dev tool, stdlib only).

Usage: python3 -I scripts/junit_count.py JUNIT_XML

A test module that ends the process with exit code 0 (`os._exit(0)`) makes pytest return 0 with zero tests and writes
no junit file at all; so a missing or unreadable file is red, as are zero executed tests and any failure or error.
Used by scripts/check.sh and by both lab jobs of the CI workflow.
"""

import sys
import xml.etree.ElementTree as ET


def count(path: str) -> tuple[int, int, int]:
    """(tests, skipped, failures plus errors) of the junit file; raises ValueError if it cannot be read."""
    try:
        root = ET.parse(path).getroot()  # noqa: S314  # pytest wrote the file a moment ago, on this machine
    except (ET.ParseError, OSError) as exc:
        raise ValueError(f"junit unreadable (pytest did not finish?): {exc}") from exc
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    total, skipped, failures = (sum(int(s.get(k, 0)) for s in suites) for k in ("tests", "skipped", "failures"))
    return total, skipped, failures + sum(int(s.get("errors", 0)) for s in suites)


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: junit_count.py JUNIT_XML", file=sys.stderr)
        return 2
    try:
        total, skipped, bad = count(argv[0])
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"junit: tests={total} skipped={skipped} failures+errors={bad}")
    if total - skipped <= 0 or bad > 0:
        print("no test ran, or a test failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
