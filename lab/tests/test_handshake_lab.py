"""The handshake against the lab `sshd` (loopback on macOS, `inetd` in the container): a real bash that the tool starts,
a host that never answers, a host whose command ends with 1. The stand-in cases are in test_handshake.py."""

from __future__ import annotations

import time
from pathlib import Path

from helpers import wait_for
from real_lab import KIND, argv_for
from server import lab
from test_session import Session

WAIT_REAL = 30
READY = 'case "$SSH_ORIGINAL_COMMAND" in true) exit 0;; esac;'  # the lab asks `ssh host true` to see that sshd is up


def real_run(tmp_path: Path, force: str | None, **kw):
    options = () if force else ("SetEnv HISTFILE=/dev/null",)
    return lab(KIND, force_command=force, sshd_options=options)


def runs(path: Path) -> int:
    return len(path.read_text().split()) if path.exists() else 0


def test_the_real_host_gets_the_bash_of_the_tool_with_its_prompt_and_exits_with_the_status(tmp_path):
    with real_run(tmp_path, None) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert s.expect(b"P> ", WAIT_REAL), s.received
        assert b"\x01" not in s.received and b"7711" not in s.received and b"SHD:" not in s.received, s.received
        s.type(b"echo $((6*7))\r")
        assert s.expect(b"42", 10), s.received
        s.type(b"exit 7\r")
        assert s.end(10) == ("exited", 7)


def test_a_host_that_never_answers_runs_its_command_once_and_the_session_is_that_channel(tmp_path):
    counter = tmp_path / "runs"
    force = f"{READY} echo x >> {counter}; echo UP; exec sleep 300"
    with real_run(tmp_path, force) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert s.expect(b"UP", WAIT_REAL), s.received
        time.sleep(7)  # past the 5 s of the hold and the 10 s are not needed: no typing, no line
        assert runs(counter) == 1
        assert b"shld: " not in s.received, s.received
        s.type(b"~.")  # ssh is not at the start of a line: needs Enter first
        s.type(b"\r~.")
        assert s.end(10) is not None
    assert runs(counter) == 1


def test_a_host_command_that_ends_with_1_runs_once_and_the_tool_ends_with_1(tmp_path):
    counter = tmp_path / "runs"
    force = f"{READY} echo x >> {counter}; exit 1"
    with real_run(tmp_path, force) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert s.end(WAIT_REAL) == ("exited", 1), s.received
    assert wait_for(lambda: runs(counter) == 1, 3), runs(counter)
