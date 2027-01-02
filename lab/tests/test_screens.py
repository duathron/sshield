"""The screen comparison must be able to fail: each fault of the stand-in turns its scenario red. Plain `ssh` stays
green, and so does the stand-in where its fault does not apply, so the red comes from the fault and not from the
relay."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
import screens

SCRIPT = Path(screens.__file__)
SERVER = os.environ.get("SHIELD_LAB_SERVER") or ("loopback" if sys.platform == "darwin" else "inetd")

# The CI runner of macOS has no tmux. The lab image has all tools, so there a missing one fails the test.
pytestmark = pytest.mark.skipif(
    sys.platform == "darwin" and bool(screens.missing_tools()),
    reason=f"missing: {', '.join(screens.missing_tools())}",
)


def run(target: str, *only: str) -> subprocess.CompletedProcess[str]:
    words = [sys.executable, str(SCRIPT), "--server", SERVER, "--target", target, "--only", *only]
    return subprocess.run(words, capture_output=True, text=True, timeout=100)


@pytest.mark.timeout(110)
@pytest.mark.parametrize("target", ["ssh", "ssh-forced"])
def test_plain_ssh_is_equal(target: str) -> None:
    done = run(target, "top", "paste", "kitty")
    assert done.returncode == 0, done.stdout + done.stderr


@pytest.mark.timeout(110)
@pytest.mark.parametrize(
    ("fault", "scenario", "shown"),
    [
        ("swap", "top", "target    |Tasks: 41 total, lapha"),
        ("drop-paste", "paste", "target    |length 102399 sha256"),
        ("eat-query", "kitty", "step query: state not reached"),
    ],
)
def test_fault_is_red(fault: str, scenario: str, shown: str) -> None:
    done = run(f"fault:{fault}", scenario)
    assert done.returncode == 1, done.stdout + done.stderr
    assert shown in done.stdout


@pytest.mark.timeout(110)
def test_the_stand_in_itself_is_equal() -> None:
    done = run("fault:drop-paste", "vim", "less", "kitty")
    assert done.returncode == 0, done.stdout + done.stderr


def test_missing_tool_is_named_before_anything_starts(tmp_path: Path) -> None:
    words = [sys.executable, str(SCRIPT), "--server", SERVER, "--target", "ssh"]
    done = subprocess.run(words, capture_output=True, text=True, timeout=20, env={"PATH": str(tmp_path)})
    assert done.returncode == 2
    assert "missing tool: " in done.stderr and "tmux" in done.stderr
    assert not done.stdout


def screen(line: str, cursor: str = "0 0 1 0") -> screens.Screen:
    return screens.Screen(screens.parse_cells([line], 10), cursor)


@pytest.mark.parametrize(
    "other",
    [screen("\x1b[31mab\x1b[39m"), screen("\x1b[1mab\x1b[0m"), screen("ab\x1b[7m \x1b[0m"), screen("ab", "1 0 1 0")],
    ids=["colour", "bold", "reverse space", "cursor"],
)
def test_a_difference_without_other_text_is_seen(other: screens.Screen) -> None:
    assert screens.differences("s", screen("ab"), other)


def test_unused_cells_and_plain_spaces_are_the_same() -> None:
    assert not screens.differences("s", screen("ab"), screen("ab   "))


def test_attributes_carry_over_to_the_next_line() -> None:
    first, second = screens.parse_cells(["\x1b[38;5;3ma", "b\x1b[39m"], 1)
    assert first[0][1] == second[0][1] == ("fg=38;5;3",)


CLOSED = "Connection to 127.0.0.1 closed."


def exit_screen(line: str, cursor: str = "0 1 1 0", below: str = "$") -> screens.Screen:
    return screens.Screen(screens.parse_cells([line, below], 80), cursor)


def test_the_shared_connection_line_is_accepted_for_shld_at_exit() -> None:
    assert not screens.differences(
        "exit", exit_screen(CLOSED), exit_screen("Shared connection to 127.0.0.1 closed."), "shld"
    )


@pytest.mark.parametrize(
    ("step", "target", "got"),
    [
        ("exit", "shld", exit_screen("Shared connection to 127.0.0.2 closed.")),
        ("exit", "shld", exit_screen("Shared connection to 127.0.0.1 closed. x")),
        ("exit", "shld", exit_screen("Connection to 127.0.0.1 was closed.")),
        ("exit", "shld", exit_screen("\x1b[1mShared connection to 127.0.0.1 closed.\x1b[0m")),
        ("exit", "shld", exit_screen("Shared connection to 127.0.0.1 closed.", cursor="0 2 1 0")),
        ("exit", "shld", exit_screen("Shared connection to 127.0.0.1 closed.", below="%")),
        ("login", "shld", exit_screen("Shared connection to 127.0.0.1 closed.")),
        ("exit", "ssh", exit_screen("Shared connection to 127.0.0.1 closed.")),
    ],
    ids=["other host", "more text", "other text", "attribute", "cursor", "other row", "other step", "other target"],
)
def test_anything_but_the_accepted_line_is_a_difference(step: str, target: str, got: screens.Screen) -> None:
    assert screens.differences(step, exit_screen(CLOSED), got, target)


LINE = "shld  host  case default  recording"


def login_screen(*lines: str, cursor: str = "13 0 1 0") -> screens.Screen:
    return screens.Screen(screens.parse_cells([*lines, ""], 80), cursor)


def test_the_line_before_the_session_is_accepted_for_shld_at_login() -> None:
    ref = login_screen("remote-bash#", "")
    got = login_screen(LINE, "remote-bash#", cursor="13 1 1 0")
    assert not screens.differences("login", ref, got, "shld")
    assert not screens.differences(
        "login",
        ref,
        login_screen(LINE.replace("recording", "not recorded (--no-record)"), "remote-bash#", cursor="13 1 1 0"),
        "shld",
    )


@pytest.mark.parametrize(
    ("step", "target", "got"),
    [
        ("login", "shld", login_screen("shld  host  case default  recording x", "remote-bash#", cursor="13 1 1 0")),
        ("login", "shld", login_screen("shld  host  case default  watching", "remote-bash#", cursor="13 1 1 0")),
        ("login", "shld", login_screen(LINE, "remote-bash#", cursor="13 0 1 0")),
        ("login", "shld", login_screen(LINE, "remote-bash$", cursor="13 1 1 0")),
        ("login", "shld", login_screen(LINE, "other line", "remote-bash#", cursor="13 2 1 0")),
        ("exit", "shld", login_screen(LINE, "remote-bash#", cursor="13 1 1 0")),
        ("login", "ssh", login_screen(LINE, "remote-bash#", cursor="13 1 1 0")),
    ],
    ids=["more text", "other text", "cursor", "other prompt", "a second line", "other step", "other target"],
)
def test_anything_but_the_accepted_first_line_is_a_difference_at_login(
    step: str, target: str, got: screens.Screen
) -> None:
    assert screens.differences(step, login_screen("remote-bash#", ""), got, target)


RECEIPT = [
    "shld     lab  00:00:09  no commands counted",
    "host     sshield files: none",
    "seal     abc   keep it",
    "ove later",
]


def end_screen(*lines: str, cursor: str) -> screens.Screen:
    return screens.Screen(screens.parse_cells([*lines, *[""] * (14 - len(lines))], 80), cursor)


def test_the_receipt_is_accepted_for_shld_at_exit() -> None:
    ref = end_screen("Connection to h closed.", "client status 0", cursor="0 2 1 0")
    got = end_screen("Connection to h closed.", *RECEIPT, "client status 0", cursor="0 6 1 0")
    assert not screens.differences("exit", ref, got, "shld")


@pytest.mark.parametrize(
    ("step", "target", "got"),
    [
        ("exit", "shld", end_screen("Connection to h closed.", *RECEIPT, "client status 0", cursor="0 5 1 0")),
        ("exit", "shld", end_screen("Connection to h closed.", *RECEIPT, "client status 1", cursor="0 6 1 0")),
        ("exit", "shld", end_screen("Connection to h closed.", "x", *RECEIPT, "client status 0", cursor="0 7 1 0")),
        ("exit", "shld", end_screen("Connection to h closed.", *RECEIPT[1:], "client status 0", cursor="0 5 1 0")),
        (
            "exit",
            "shld",
            end_screen("Connection to h closed.", *RECEIPT, *RECEIPT, "client status 0", cursor="0 10 1 0"),
        ),
        ("login", "shld", end_screen("Connection to h closed.", *RECEIPT, "client status 0", cursor="0 6 1 0")),
        ("exit", "ssh", end_screen("Connection to h closed.", *RECEIPT, "client status 0", cursor="0 6 1 0")),
    ],
    ids=["cursor", "status", "a row before", "no first line", "two receipts", "other step", "other target"],
)
def test_anything_but_the_receipt_is_a_difference_at_exit(step: str, target: str, got: screens.Screen) -> None:
    ref = end_screen("Connection to h closed.", "client status 0", cursor="0 2 1 0")
    assert screens.differences(step, ref, got, target)
