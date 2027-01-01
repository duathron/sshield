"""Every session is recorded: the files, the lock, the descriptors, `--case`, `--no-record`, a failed login, signals
and the hostile host. Through the real binary, against the lab `sshd` (loopback on macOS, `inetd` in the container) and
the real `bash` that the tool starts. The format of the files themselves is tested in `src/record/tests.rs`; here the
chain is checked a second time by code of its own, so that a fault of the writer and of its checker cannot hide each
other.

Tests that need the marks of the shell (the commands of the timeline) are in `test_record_marks.py`.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest
from helpers import alive, below, process_table, wait_for
from real_lab import argv_for
from test_handshake_lab import WAIT_REAL, expect_prompt, real_run
from test_session import Session, shld

LOGIN_FAILED = "login failed"
TAP = Path(__file__).resolve().parent / "tap_ssh.py"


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


# --- --case, --no-record, the line before the session


def short_session(tmp_path: Path, lb, *options: str) -> tuple[str, Path | None]:
    """A session with the own options given, ended at once: the terminal's text and the directory of the record."""
    argv = [shld(), *options, "-F", str(lb.config), lb.host]
    with Session(tmp_path, "", argv=argv) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        s.type(b"exit\r")
        assert s.end(10) == ("exited", 0)
        shown = s.received.decode(errors="replace")
    found = sorted(store(tmp_path).glob("cases/*/*")) if store(tmp_path).exists() else []
    return shown, (found[0] if found else None)


def test_case_names_the_folder_and_the_line_says_recording(tmp_path):
    with real_run(tmp_path, None) as lb:
        shown, directory = short_session(tmp_path, lb, "--case", "acme-0142")
    assert directory is not None and directory.parent.name == "acme-0142", directory
    assert "shld  lab  case acme-0142  recording" in shown, shown
    assert read_events(directory)[0]["case"] == "acme-0142"
    seal_of(directory)
    assert not (store(tmp_path) / "cases" / "default").exists(), "null control: the default case was not made"


def test_no_record_makes_no_file_and_the_line_says_so(tmp_path):
    with real_run(tmp_path, None) as lb:
        shown, directory = short_session(tmp_path, lb, "--no-record")
    assert directory is None
    assert not (tmp_path / ".local").exists(), "not even the folder of the store is made"
    assert "shld  lab  case default  not recorded (--no-record)" in shown, shown
    assert "recording" not in shown.replace("not recorded", "")


def test_a_record_that_cannot_be_made_ends_with_2_before_the_login_and_names_the_way_out(tmp_path):
    blocker = tmp_path / "in-the-way"
    blocker.write_text("a file, not a folder")
    with real_run(tmp_path, None) as lb:
        before = accepted(lb)
        argv = [shld(), "-F", str(lb.config), lb.host]
        with Session(tmp_path, "", argv=argv, env_extra={"XDG_DATA_HOME": str(blocker)}) as s:
            assert s.end(10) == ("exited", 2), s.received
            shown = s.received.decode(errors="replace")
        assert "shld: cannot create the record: " in shown and "--no-record" in shown, shown
        assert accepted(lb) == before, "the login was not made"
        # null control: the same command line with a folder that works logs in
        shown, directory = short_session(tmp_path, lb)
        assert directory is not None and accepted(lb) > before


def accepted(lb) -> int:
    """How many logins the lab `sshd` has accepted (its log says so at level VERBOSE)."""
    log = lb.dir / "sshd.log"
    return log.read_text(errors="replace").count("Accepted ") if log.exists() else 0


def test_a_failed_login_is_sealed_as_login_failed_with_no_bytes(tmp_path):
    options = ["-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no", "-o", "BatchMode=yes"]
    with real_run(tmp_path, None) as lb:
        argv = [shld(), "-F", str(lb.config), *options, lb.host]
        with Session(tmp_path, "", argv=argv) as s:
            assert s.end(20) == ("exited", 255), s.received
    directory = the_session(tmp_path)
    events = read_events(directory)
    assert kinds(events) == ["start", "end", "seal"], kinds(events)
    assert events[1]["reason"] == LOGIN_FAILED and events[1]["status"] == 255, events[1]
    assert events[1]["timeline"]["state"] == "none"
    assert events[2]["stream_bytes"] == 0
    seal_of(directory)
    assert not (directory / "reserve").exists()


# --- signals: sealed before the tool ends; kill -9: unsealed at once, the monitor still alive


def lock_held(directory: Path) -> bool:
    """Whether some process holds the lock on `events.jsonl` (what `ls` will ask): a shared lock is refused then."""
    fd = os.open(directory / "events.jsonl", os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    finally:
        os.close(fd)
    return False


def holders(path: Path) -> set[int]:
    """The pids of the processes that have `path` open."""
    target = path.resolve()
    if Path("/proc/self/fd").exists():
        found = set()
        for proc in Path("/proc").iterdir():
            if not proc.name.isdigit():
                continue
            with contextlib.suppress(OSError):
                if any(Path(os.readlink(fd)) == target for fd in (proc / "fd").iterdir()):
                    found.add(int(proc.name))
        return found
    out = subprocess.run(  # noqa: S603
        ["lsof", "-t", "--", str(target)],  # noqa: S607
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    return {int(word) for word in out.stdout.split()}


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGHUP])
def test_a_signal_seals_the_record_before_the_tool_ends_by_it(tmp_path, sig):
    with real_run(tmp_path, None) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        s.type(b"echo before-the-signal\r")
        assert s.expect(b"before-the-signal", 10), s.received
        directory = the_session(tmp_path)
        assert lock_held(directory), "null control: while the tool runs the record is held"
        s.send(sig)
        assert s.end(15) == ("signaled", int(sig)), s.received
    events = read_events(directory)
    assert kinds(events)[-2:] == ["end", "seal"], kinds(events)
    seal_of(directory)
    assert b"before-the-signal" in (directory / "stream.raw").read_bytes()
    assert not lock_held(directory)


def test_only_the_tool_holds_the_record_and_no_child_of_it_does(tmp_path):
    with real_run(tmp_path, None) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        directory = the_session(tmp_path)
        family = below(s.pid)
        assert len(family) >= 2, "null control: the monitor and ssh exist"
        for name in ("events.jsonl", "stream.raw", "stream.idx"):
            assert holders(directory / name) == {s.pid}, (name, holders(directory / name), s.pid, family)
        s.type(b"exit\r")
        assert s.end(10) == ("exited", 0)


def test_a_killed_tool_shows_as_not_running_within_a_second_while_the_monitor_still_lives(tmp_path):
    with real_run(tmp_path, None) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        directory = the_session(tmp_path)
        assert lock_held(directory), "null control: the lock is held while the tool runs"
        monitor = next(p for p, (parent, _stat, _cmd) in process_table().items() if parent == s.pid)
        s.send(signal.SIGKILL)
        began = time.monotonic()
        assert wait_for(lambda: not lock_held(directory), 1.0), "still held one second after the kill"
        took = time.monotonic() - began
        assert alive(monitor), f"the check is empty: the monitor was already gone after {took:.2f} s"
    events = read_events(directory)
    assert kinds(events)[-1] != "seal", "a killed tool cannot seal"


def test_the_line_about_a_session_that_runs_plain_ssh_is_said_once_and_only_to_a_terminal(tmp_path):
    missing = str(tmp_path / "no-such-config")
    for options, wanted in [
        (["--plain"], b"shld: not recorded (--plain)"),
        ([], b"shld: not recorded (ssh could not read its configuration)"),
    ]:
        argv = [shld(), *options, "-F", missing, "lab"]
        with Session(tmp_path, "", argv=argv) as s:
            assert s.end(20) is not None
            assert s.received.count(wanted) == 1, (wanted, s.received)
    # the same command line without a terminal says nothing of the kind (ssh only complains about the file)
    silent = run_tool(tmp_path, ["--plain", "-F", missing, "lab"])
    assert b"not recorded" not in silent.stderr + silent.stdout, silent
    assert b"no-such-config" in silent.stderr, "null control: the run reached ssh"
    # a command given: this was never going to be a session
    with Session(tmp_path, "", argv=[shld(), "-F", missing, "lab", "true"]) as s:
        assert s.end(20) is not None
        assert b"not recorded" not in s.received, s.received


# --- the stream, two sessions, job control


def tapped(tmp_path: Path) -> dict[str, str]:
    """The environment that puts `tap_ssh.py` in front of the real `ssh`: what `ssh` delivers is copied to `tap.bin`."""
    real = shutil.which("ssh")
    assert real, "no ssh here"
    bin_dir = tmp_path / "tap-bin"
    bin_dir.mkdir(exist_ok=True)
    script = bin_dir / "ssh"
    script.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(str(TAP))} "$@"\n')
    script.chmod(0o755)
    return {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "TAP_REAL_SSH": real,
        "TAP_LOG": str(tmp_path / "tap.bin"),
    }


def test_stream_raw_is_byte_equal_to_what_a_tap_between_ssh_and_the_tool_sees(tmp_path):
    env = tapped(tmp_path)
    with real_run(tmp_path, None) as lb, Session(tmp_path, "", argv=argv_for("shld", lb), env_extra=env) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        # bytes that look like marks, and bytes that are not text
        s.type(b"printf '\\033]133;A;not-the-identifier;;1;1\\007\\033[31mred\\033[0m\\000\\377\\n'\r")
        assert s.expect(b"red", 10), s.received
        s.type(b"echo $((6*7))\r")
        assert s.expect(b"42", 10), s.received
        s.type(b"exit\r")
        assert s.end(10) == ("exited", 0)
    directory = the_session(tmp_path)
    tap = (tmp_path / "tap.bin").read_bytes()
    raw = (directory / "stream.raw").read_bytes()
    assert b"\x00\xff" in tap, "null control: the tap saw the odd bytes"
    assert raw == tap, (len(raw), len(tap))
    seal_of(directory)


def test_two_sessions_to_the_same_host_make_two_records_that_do_not_mix(tmp_path):
    with real_run(tmp_path, None) as lb:
        argv = argv_for("shld", lb)
        with Session(tmp_path, "", argv=argv) as a, Session(tmp_path, "", argv=argv) as b:
            for s in (a, b):
                assert expect_prompt(s, WAIT_REAL), s.received
            a.type(b"echo only-in-$((1+1))-a\r")
            b.type(b"echo only-in-$((1+2))-b\r")
            assert a.expect(b"only-in-2-a", 10) and b.expect(b"only-in-3-b", 10)
            assert len(session_dirs(tmp_path)) == 2, "one record for each session while both run"
            for s in (a, b):
                s.type(b"exit\r")
                assert s.end(10) == ("exited", 0)
    first, second = session_dirs(tmp_path)
    assert first != second
    raws = {d: (d / "stream.raw").read_bytes() for d in (first, second)}
    assert sum(b"only-in-2-a" in r for r in raws.values()) == 1
    assert sum(b"only-in-3-b" in r for r in raws.values()) == 1
    for directory, raw in raws.items():
        assert (b"only-in-2-a" in raw) != (b"only-in-3-b" in raw), directory
        seal_of(directory)


def test_the_record_goes_on_after_ctrl_z_and_fg_and_the_time_of_the_stop_is_not_in_it(tmp_path):
    with real_run(tmp_path, None) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        s.type(b"echo before-the-stop\r")
        assert s.expect(b"before-the-stop", 10), s.received
        s.type(b"\r~\x1a")  # the escape of ssh that stops the session
        assert s.status(10) == ("stopped", 0)
        directory = the_session(tmp_path)
        assert lock_held(directory), "stopped is not ended: the record is still held"
        s.fg()
        s.type(b"echo after-the-stop-$((6*7))\r")
        assert s.expect(b"after-the-stop-42", 10), s.received
        s.type(b"exit\r")
        assert s.end(10) == ("exited", 0)
    raw = (directory / "stream.raw").read_bytes()
    assert b"before-the-stop" in raw and b"after-the-stop-42" in raw
    seal_of(directory)
