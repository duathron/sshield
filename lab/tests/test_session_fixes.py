"""Second round of tests of the PTY layer (see test_session.py for the harness): what happens to bytes typed before a
stop, to terminal settings changed while stopped, to signals that were ignored at the start, and to the processes when
the tool dies hard."""

from __future__ import annotations

from helpers import wait_for
from test_session import Session, session_up


def typed(directory) -> list[str]:
    path = directory / "typed.hex"
    return path.read_text().split() if path.exists() else []


LS = ["6c", "73", "0d"]


def test_bytes_typed_before_tilde_ctrl_z_reach_ssh_before_the_stop(tmp_path):
    with Session(tmp_path, "echo") as s:
        session_up(s)
        s.type(b"ls\r~\x1a")  # one write: the input line, then the escape and Ctrl-Z
        assert s.status() == ("stopped", 0)
        assert wait_for(lambda: typed(tmp_path) == LS, 5), (
            "ssh must read the line while the tool is stopped",
            typed(tmp_path),
        )
        s.fg()
        s.type(b"q")
        assert s.end() == ("exited", 0)


def test_null_control_the_check_for_typed_bytes_is_empty_before_anything_is_typed_and_sees_a_line_without_a_stop(
    tmp_path,
):
    with Session(tmp_path, "echo") as s:
        session_up(s)
        assert typed(tmp_path) == []
        s.type(b"ls\r")
        assert wait_for(lambda: typed(tmp_path) == LS, 5), typed(tmp_path)
        s.type(b"q")
        assert s.end() == ("exited", 0)


def test_a_full_pty_does_not_hold_up_the_stop(tmp_path):
    with Session(tmp_path, "deaf", 20) as s:
        session_up(s)
        s.type(b"a" * 100_000 + b"\r~\x1a")  # ssh reads nothing: the PTY is full long before the end
        assert s.status() == ("stopped", 0), "the stop must not wait for ssh to read"
