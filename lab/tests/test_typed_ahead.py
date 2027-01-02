"""Lines that are typed before their prompt (a paste, or a fast hand): the record must show every command or say that it
may not. Through the real binary, against the lab `sshd` and the real `bash` that the tool starts (bash 3.2 on macOS:
no `C` mark, the start of a command is the Enter; bash 5.2 in the container: `C` marks; CentOS 7 has its own check in
`lab/hosts.py`).

`timeline: full` must mean that the number of commands in the record is the number that ran. The number that ran is
known here: it is the number of lines that the test typed.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from real_lab import argv_for
from test_handshake_lab import WAIT_REAL, expect_prompt, real_run
from test_record import read_events, the_session
from test_session import Session


def cmds(events: list[dict]) -> list[dict]:
    return [e for e in events if e["type"] == "cmd"]


def brief(found: list[dict]) -> list[tuple]:
    return [(e["text"], e["off"], e["len"], e["start_source"], e["status"]) for e in found]


def shell_has_c(found: list[dict]) -> bool:
    """Bash 4.4 or later announces each command with a `C` mark (`start_source: mark`); older ones do not."""
    return any(e["start_source"] == "mark" for e in found)


def assert_full_with_c_else_a_gap(events: list[dict], truth: int, *, floor: int) -> None:
    """With `C` marks every command is in the record and `full` is right. Without them nothing at the end says whether a
    line that waited in the input ran, so the record has a gap with its cause and not more than `truth` commands (at
    least `floor`): never `full` with a wrong number."""
    found, end = cmds(events), end_of(events)["timeline"]
    if shell_has_c(found):
        assert end["state"] == "full" and len(found) == truth, (brief(found), end)
    else:
        assert end["state"] == "gap" and end.get("cause"), (brief(found), end)
        assert floor <= len(found) < truth, (brief(found), end)


def end_of(events: list[dict]) -> dict:
    (found,) = (e for e in events if e["type"] == "end")
    return found


def session_with(
    tmp_path: Path, pastes: list[bytes], status: int, waits: list[bytes | None]
) -> tuple[list[dict], bytes]:
    """Type each paste in ONE write (its lines reach the shell together), wait for the mark in `waits` after it, end
    with `status`. The events of the record, and the raw stream."""
    with real_run(tmp_path, None) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        for paste, wait in zip(pastes, waits, strict=True):
            s.type(paste)
            if wait:
                assert s.expect(wait, 20), s.received
                # The prompt after it: a line typed while a command that was itself typed ahead runs looks like one at
                # a clean prompt (a residual named in README.md).
                assert expect_prompt(s, WAIT_REAL), s.received
        assert s.end(20) == ("exited", status), s.received
    directory = the_session(tmp_path)
    return read_events(directory), (directory / "stream.raw").read_bytes()


def test_the_last_command_typed_before_its_prompt_is_in_the_record_or_the_timeline_says_that_it_may_not_be(
    tmp_path: Path,
):
    """Two lines in one write, the second ends the session (the way F1 of the gate was found)."""
    events, _ = session_with(tmp_path, [b"sleep 1; echo one-$((6*7))\rexit 3\r"], 3, [None])
    end = end_of(events)
    assert end["commands"] == len(cmds(events))
    assert end["timeline"]["state"] != "full" or len(cmds(events)) == 2, (brief(cmds(events)), end["timeline"])
    # Where `full` is expected: the shell announces the second line by its `C` (bash 4.4 or later). Before that nothing
    # says at the end whether the line that waited ran: a gap with its cause.
    assert_full_with_c_else_a_gap(events, 2, floor=1)


def test_a_command_in_the_middle_typed_before_its_prompt_has_its_text_and_a_range_with_its_output(tmp_path: Path):
    events, raw = session_with(
        tmp_path,
        [b"sleep 1; echo A-$((6*7))\rsleep 1; echo B-$((6*8))\r", b"exit 2\r"],
        2,
        [b"B-48", None],
    )
    found = cmds(events)
    end = end_of(events)
    assert end["timeline"]["state"] != "full" or len(found) == 3, (brief(found), end["timeline"])
    second = next(e for e in found if e["text"] and "B-$((6*8))" in e["text"])
    assert b"B-48" in raw[second["off"] : second["off"] + second["len"]], second
    assert second["start_source"] in ("mark", "ahead"), second
    assert len(found) == 3, found
    assert end["timeline"]["state"] == "full", end["timeline"]


def run_steps(tmp_path: Path, steps: list[tuple[bytes, bytes | None]], status: int) -> tuple[list[dict], dict]:
    """Each step types its bytes in one write and then waits for a text (None: for the next prompt, empty: for nothing).
    The last step is the one that ends the shell."""
    with real_run(tmp_path, None) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        for data, wait in steps:
            s.type(data)
            if wait == b"":
                continue
            ok = expect_prompt(s, WAIT_REAL) if wait is None else s.expect(wait, 20)
            assert ok, s.received
        assert s.end(20) == ("exited", status), s.received
    events = read_events(the_session(tmp_path))
    return events, end_of(events)


def test_exit_typed_while_a_line_typed_ahead_runs_is_the_third_command_with_c_and_a_gap_without(tmp_path: Path):
    """Truth: 3 commands. `A` and `B` in one write, `exit 4` typed while `B` runs (bash 3.2 and 4.2 said `full`, 2).
    Now: `full` with 3 where `C` marks exist; else a gap, and never `full` with a wrong number.
    The test waits for the first output of `B` before it types: a key that comes between the prompt and the line feed of
    the line taken from the input is the residual that README.md names."""
    steps = [
        (b"sleep 1; echo A-$((6*7))\recho B0-$((6*7)); sleep 2; echo B-$((6*8))\r", b"B0-42"),
        (b"exit 4\r", b""),
    ]
    events, end = run_steps(tmp_path, steps, 4)
    assert end["timeline"]["state"] != "full" or len(cmds(events)) == 3, (brief(cmds(events)), end["timeline"])
    assert_full_with_c_else_a_gap(events, 3, floor=2)


# The prompt of `read` is built from two parts, so that the echo of the command line does not hold it.
@pytest.mark.parametrize(
    ("first", "wait"),
    [(b"read -p 'go'\">\" x\r", b"go>"), (b"read -s -p 'pw'\">\" x\r", b"pw>")],
    ids=["read", "read-silent"],
)
def test_an_answer_to_a_program_and_then_ctrl_d_is_full(tmp_path: Path, first: bytes, wait: bytes):
    events, end = run_steps(tmp_path, [(first, wait), (b"abc\r", None), (b"\x04", b"")], 0)
    assert len(cmds(events)) == 1 and end["timeline"]["state"] == "full", (brief(cmds(events)), end["timeline"])


def test_cat_with_three_lines_and_ctrl_d_and_then_ctrl_d_is_full(tmp_path: Path):
    steps = [
        (b"echo ready-$((6*7)); cat\r", b"ready-42"),
        (b"a\rb\rc\r", b"a\r\nb\r\nc\r\na\r\nb\r\nc\r\n"),
        (b"\x04", None),
        (b"\x04", b""),
    ]
    events, end = run_steps(tmp_path, steps, 0)
    assert len(cmds(events)) == 1 and end["timeline"]["state"] == "full", (brief(cmds(events)), end["timeline"])


def test_a_completion_list_at_a_prompt_after_a_line_typed_ahead_never_makes_a_wrong_full(tmp_path: Path):
    """`ec` and Tab Tab are typed while `B` runs: the list is written at the prompt with line feeds, and no line is
    waiting in the input. The timeline may say gap; `full` must have the three commands that ran."""
    steps = [
        (b"sleep 1; echo A-$((6*7))\recho B0-$((6*7)); sleep 2; echo B-$((6*8))\r", b"B0-42"),
        (b"ec\t\t", b"B-48"),
        (b"\x15exit 3\r", b""),
    ]
    events, end = run_steps(tmp_path, steps, 3)
    assert end["timeline"]["state"] != "full" or len(cmds(events)) == 3, (brief(cmds(events)), end["timeline"])
