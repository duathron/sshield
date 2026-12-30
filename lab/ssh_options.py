"""Which single-letter options of the installed `ssh` take a value. Python 3.12+, standard library only.

The probe starts `ssh -F /dev/null -<letter>` with no host and no other argument, so it never connects and never reads a
configuration: `ssh` refuses the command line and says why, and the message tells the three cases apart ("requires an
argument", an unknown option, or only the missing host). The result is compared with the table of `src/args.rs`
(`lab/tests/test_ssh_options.py`); run it by hand on a system to see its table:

    python3 lab/ssh_options.py
"""

from __future__ import annotations

import re
import string
import subprocess
import sys

LETTERS = string.ascii_letters + string.digits + "?"


def probe(letter: str, ssh: str = "ssh") -> str:
    """`value`, `flag` or `unknown` for one option letter."""
    run = subprocess.run(
        [ssh, "-F", "/dev/null", f"-{letter}"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10
    )
    text = run.stderr
    if re.search(r"requires an argument", text):
        return "value"
    if re.search(r"(unknown|illegal) option", text):
        return "unknown"
    return "flag"


def table(ssh: str = "ssh") -> dict[str, str]:
    """The letters that `ssh` knows, each as `value` or `flag`."""
    found = {}
    for letter in LETTERS:
        kind = probe(letter, ssh)
        if kind != "unknown":
            found[letter] = kind
    return found


def main() -> int:
    found = table()
    with_value = "".join(sorted((k for k, v in found.items() if v == "value"), key=lambda c: (c.islower(), c)))
    without = "".join(sorted((k for k, v in found.items() if v == "flag"), key=lambda c: (c.islower(), c)))
    print("with value:   ", with_value)
    print("without value:", without)
    return 0


if __name__ == "__main__":
    sys.exit(main())
