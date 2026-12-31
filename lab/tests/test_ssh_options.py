"""The table of options in `src/args.rs` against the `ssh` that is installed (macOS and the container differ).

A letter that takes a value in one OpenSSH version and not in the table would make `shld` take the next word as host.
So the letters with a value must be the same, exactly. A letter that this `ssh` knows as a flag and the table does not
know is harmless (an unknown option passes through, `ssh` judges it) but must be listed here on purpose, so that a new
one shows up in a run.
"""

from __future__ import annotations

import re
from pathlib import Path

import ssh_options

ARGS_RS = Path(__file__).resolve().parent.parent.parent / "src" / "args.rs"

# Flags that an installed `ssh` has and the spec table does not: `-1` and `-2` (protocol versions, still read by
# OpenSSH 10), `-Z` (the macOS build). They pass through as unknown options.
KNOWN_EXTRA_FLAGS = {"1", "2", "Z"}


def table_from_source(text: str = "") -> tuple[set[str], set[str]]:
    text = text or ARGS_RS.read_text()
    found = {}
    for name in ("WITH_VALUE", "WITHOUT_VALUE"):
        match = re.search(rf'pub const {name}: &str = "([^"]*)";', text)
        assert match, f"{name} is missing in src/args.rs"
        found[name] = set(match.group(1))
    return found["WITH_VALUE"], found["WITHOUT_VALUE"]


def problems(table: tuple[set[str], set[str]], installed: dict[str, str]) -> list[str]:
    with_value, without_value = table
    found = []
    for letter, kind in sorted(installed.items()):
        if kind == "value" and letter not in with_value:
            found.append(f"-{letter} takes a value in the installed ssh, not in the table")
        if kind == "flag" and letter in with_value:
            found.append(f"-{letter} is a flag in the installed ssh, the table says it takes a value")
        if kind == "flag" and letter not in without_value | with_value and letter not in KNOWN_EXTRA_FLAGS:
            found.append(f"-{letter} is a flag of the installed ssh that is not listed anywhere")
    for letter in sorted(with_value | without_value):
        if letter not in installed:
            found.append(f"-{letter} is in the table, the installed ssh does not know it")
    return found


def test_the_table_is_what_the_installed_ssh_reads():
    installed = ssh_options.table()
    assert len(installed) > 40, installed  # the probe saw the options at all
    assert problems(table_from_source(), installed) == []


def test_null_control_a_wrong_table_is_reported():
    installed = ssh_options.table()
    with_value, without_value = table_from_source()
    # `-p` moved to the flags: the next word would be taken for the host.
    wrong = (with_value - {"p"}, without_value | {"p"})
    assert problems(wrong, installed)
    # `-N` taken for an option with a value.
    assert problems((with_value | {"N"}, without_value - {"N"}), installed)
    # A letter that ssh does not know.
    assert problems((with_value, without_value | {"h"}), installed)
    # A new flag in a newer ssh that nobody has looked at.
    assert problems(table_from_source(), {**installed, "@": "flag"})
    assert problems(table_from_source(), {**installed, "@": "value"})


def test_the_probe_tells_a_value_a_flag_and_an_unknown_letter_apart():
    assert ssh_options.probe("p") == "value"
    assert ssh_options.probe("v") == "flag"
    assert ssh_options.probe("h") == "unknown"
