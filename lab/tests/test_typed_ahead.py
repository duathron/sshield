"""Lines that are typed before their prompt (a paste, or a fast hand): the record must show every command or say that it
may not. Through the real binary, against the lab `sshd` and the real `bash` that the tool starts (bash 3.2 on macOS:
no `C` mark, the start of a command is the Enter; bash 5.2 in the container: `C` marks; CentOS 7 has its own check in
`lab/hosts.py`).

`timeline: full` must mean that the number of commands in the record is the number that ran. The number that ran is
known here: it is the number of lines that the test typed.
"""

from __future__ import annotations

from pathlib import Path

from real_lab import argv_for
from test_handshake_lab import WAIT_REAL, expect_prompt, real_run
from test_record import read_events, the_session
from test_session import Session


def cmds(events: list[dict]) -> list[dict]:
    return [e for e in events if e["type"] == "cmd"]


def brief(found: list[dict]) -> list[tuple]:
    return [(e["text"], e["off"], e["len"], e["start_source"], e["status"]) for e in found]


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
