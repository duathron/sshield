"""Every session is recorded: the files, the lock, the descriptors, `--case`, `--no-record`, a failed login, signals
and the hostile host. Through the real binary, against the lab `sshd` (loopback on macOS, `inetd` in the container) and
the real `bash` that the tool starts. The format of the files themselves is tested in `src/record/tests.rs`; here the
chain is checked a second time by code of its own, so that a fault of the writer and of its checker cannot hide each
other.

Tests that need the marks of the shell (the commands of the timeline) are in `test_record_marks.py`.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest
from real_lab import argv_for
from test_handshake_lab import WAIT_REAL, expect_prompt, real_run
from test_session import Session, shld

LOGIN_FAILED = "login failed"


def store(home: Path) -> Path:
    return home / ".local" / "share" / "sshield"


def session_dirs(home: Path, case: str = "default") -> list[Path]:
    base = store(home) / "cases" / case
    return sorted(p for p in base.iterdir() if p.is_dir()) if base.is_dir() else []


def the_session(home: Path, case: str = "default") -> Path:
    found = session_dirs(home, case)
    assert len(found) == 1, found
    return found[0]


def read_events(directory: Path) -> list[dict]:
    """The lines of `events.jsonl`; the chain is checked while reading (`prev` = SHA-256 of the line before)."""
    data = (directory / "events.jsonl").read_bytes()
    lines = data.split(b"\n")
    assert lines.pop() == b"", "the last line has no line end"
    events, prev = [], "0" * 64
    for n, line in enumerate(lines):
        event = json.loads(line)
        assert (event["v"], event["n"], event["prev"]) == (1, n, prev), (n, event)
        prev = hashlib.sha256(line).hexdigest()
        events.append(event)
    return events


def seal_of(directory: Path) -> str:
    """The seal (the hash of the last line), after the whole record was checked against its seal line."""
    events = read_events(directory)
    last = events[-1]
    assert last["type"] == "seal", last
    raw = (directory / "stream.raw").read_bytes()
    idx = (directory / "stream.idx").read_bytes()
    assert last["stream_sha256"] == hashlib.sha256(raw).hexdigest()
    assert last["stream_bytes"] == len(raw)
    assert last["idx_sha256"] == hashlib.sha256(idx).hexdigest()
    assert last["idx_bytes"] == len(idx)
    assert events[-2]["type"] == "end"
    return hashlib.sha256((directory / "events.jsonl").read_bytes().split(b"\n")[-2]).hexdigest()


def kinds(events: list[dict]) -> list[str]:
    return [e["type"] for e in events]


def modes_of(directory: Path) -> dict[str, int]:
    found = {".": directory.stat().st_mode & 0o777}
    found.update({p.name: p.stat().st_mode & 0o777 for p in directory.iterdir()})
    return found


def run_tool(home: Path, args: list[str], env: dict[str, str] | None = None, **kw) -> subprocess.CompletedProcess:
    """`shld` without a terminal: a session is never made (it becomes `ssh`); for what is decided before that."""
    full = {"PATH": os.environ["PATH"], "HOME": str(home), **(env or {})}
    return subprocess.run(  # noqa: S603
        [shld(), *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=full,
        timeout=30,
        check=False,
        **kw,
    )


# --- the smallest path: a session, two commands, exit


def test_a_session_is_recorded_and_sealed_and_its_files_are_private(tmp_path):
    with real_run(tmp_path, None) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        s.type(b"echo $((6*7))\r")
        assert s.expect(b"42", 10), s.received
        s.type(b"echo $((7*9))\r")
        assert s.expect(b"63", 10), s.received
        s.type(b"exit 3\r")
        assert s.end(10) == ("exited", 3)
        shown = s.received
    directory = the_session(tmp_path)
    events = read_events(directory)
    assert kinds(events)[0] == "start" and kinds(events)[-2:] == ["end", "seal"], kinds(events)
    start, end = events[0], events[-2]
    assert (start["kind"], start["case"], start["host"]) == ("session", "default", "lab")
    assert end["status"] == 3 and end["reason"] is None, end
    seal_of(directory)
    raw = (directory / "stream.raw").read_bytes()
    assert b"42" in raw and b"63" in raw
    # the line before the session is on the terminal, and not in the record
    assert b"shld  lab  case default  recording" in shown
    assert b"case default  recording" not in raw
    assert not (directory / "reserve").exists(), "the seal takes the placeholder file away"
    modes = modes_of(directory)
    assert modes["."] == 0o700 and {v for k, v in modes.items() if k != "."} == {0o600}, modes
    assert (store(tmp_path) / "cases" / "default").stat().st_mode & 0o777 == 0o700


def test_null_control_the_chain_check_sees_a_changed_byte(tmp_path):
    with real_run(tmp_path, None) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        s.type(b"exit\r")
        assert s.end(10) == ("exited", 0)
    directory = the_session(tmp_path)
    seal_of(directory)
    data = bytearray((directory / "stream.raw").read_bytes())
    data[0] ^= 1
    (directory / "stream.raw").write_bytes(bytes(data))
    with pytest.raises(AssertionError):
        seal_of(directory)
