"""The login on the user's terminal and the shared connection: what is left behind, and how the tool ends.

With the lab `sshd` and the real `ssh` where the behaviour of `ssh` matters, with the stand-in (stub_ssh.py) where a
failure has to be made at a chosen point. Every check for "nothing left" first shows that it sees the thing while it is
there.
"""

from __future__ import annotations

import fcntl
import json
import os
import secrets
import signal
import time
from pathlib import Path

import pytest
from helpers import discard_runtime_dirs, process_table, wait_for
from real_lab import KIND, SLEEP, argv_for
from server import lab
from test_session import Session, session_up

TERMINATE = [signal.SIGTERM, signal.SIGHUP]


def mentioning(directory: Path) -> list[str]:
    """The processes that name this runtime directory: the `ssh` of the login, of the session, and the one that stays
    in the background, which renames itself."""
    return [command for _p, stat, command in process_table().values() if str(directory) in command and "Z" not in stat]


def noted(s: Session) -> set[Path]:
    """The runtime directory of a tool that is running. It is there: the check for its removal can fail."""
    assert wait_for(lambda: (s.note_runtime_dirs(), s.made)[1]), "no runtime directory seen"
    made = set(s.made)
    assert all(d.is_dir() for d in made), made
    return made


def assert_gone(made: set[Path]) -> None:
    assert not [d for d in made if d.exists()], made
    for directory in made:
        assert wait_for(lambda d=directory: not mentioning(d)), mentioning(directory)


# --- with the real ssh


@pytest.mark.parametrize("ending", ["exit", "tilde-dot", "sigterm", "sighup"])
def test_nothing_is_left_after_a_session(tmp_path, ending):
    command = SLEEP.replace("exec sleep 300", "read line; exit 0")
    with lab(KIND, force_command=command) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert s.expect(b"UP"), s.received
        made = noted(s)
        # the background `ssh` (on Linux it renames itself to `... [mux]`, on macOS it keeps its command line)
        assert any("ControlMaster=no" not in c for d in made for c in mentioning(d)), "no background ssh seen"
        if ending == "exit":
            s.type(b"\r")
            assert s.end() == ("exited", 0)
        elif ending == "tilde-dot":
            s.type(b"\r~.")
            assert s.end() == ("exited", 255)
        else:
            sig = signal.SIGTERM if ending == "sigterm" else signal.SIGHUP
            s.send(sig)
            assert s.end() == ("signaled", sig)
        assert_gone(made)


def end_by_key(s: Session, key: bytes, pause: float = 3, tries: int = 4):
    """Type `key` at the prompt, and again after a pause while the process has not ended. A key that comes after `ssh`
    has shown the prompt but before it waits in `read` sets the flag of its handler, and `read` goes on blocking: `ssh`
    (plain, and as the login of the tool) then waits for the next key. Measured under load: only that second key."""
    for _ in range(tries):
        s.type(key)
        got = s.end(pause)
        if got is not None:
            return got
    return None


@pytest.mark.parametrize("how", ["ctrl-c", "ctrl-backslash", "sigterm", "sighup"])
def test_nothing_is_left_when_the_login_is_ended_at_the_prompt(tmp_path, how):
    with lab(KIND) as lb:
        argv = argv_for("shld", lb)
        argv[2] = str(lb.config_locked)
        with Session(tmp_path, "", argv=argv) as s:
            assert s.expect(b"passphrase"), s.received
            made = noted(s)
            if how.startswith("ctrl"):
                sig = signal.SIGINT if how == "ctrl-c" else signal.SIGQUIT
                ended = end_by_key(s, b"\x03" if how == "ctrl-c" else b"\x1c")
            else:
                sig = signal.SIGTERM if how == "sigterm" else signal.SIGHUP
                s.send(sig)
                ended = s.end()
            assert ended is not None
            assert b"shld:" not in s.received
            assert_gone(made)
            plain = tmp_path / "plain"
            plain.mkdir()
            reference = ["ssh", "-F", str(lb.config_locked), lb.host]
            with Session(plain, "", argv=reference) as r:
                assert r.expect(b"passphrase"), r.received
                if how.startswith("ctrl"):
                    again = end_by_key(r, b"\x03" if how == "ctrl-c" else b"\x1c")
                else:
                    r.send(sig)
                    again = r.end()
                assert ended == again


def test_a_failed_login_ends_as_ssh_does_and_leaves_nothing(tmp_path):
    with lab(KIND) as lb:
        argv = argv_for("shld", lb)
        argv[2] = str(lb.config_locked)
        with Session(tmp_path, "", argv=argv) as s:
            made: set[Path] = set()
            for _ in range(3):
                assert s.expect(b"passphrase"), s.received
                made |= noted(s)
                s.type(b"wrong\r")
            assert s.end() == ("exited", 255)
            assert b"shld:" not in s.received
            assert_gone(made)


@pytest.mark.timeout(100)
def test_after_sigkill_the_lock_is_free_and_the_background_ssh_is_ended_by_the_monitor(tmp_path):
    with lab(KIND, force_command=SLEEP) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert s.expect(b"UP"), s.received
        [directory] = noted(s)
        with (directory / "lock").open() as lock:
            with pytest.raises(BlockingIOError):  # null control: held while the tool runs
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            s.send(signal.SIGKILL)
            start = time.monotonic()
            assert s.end() == ("signaled", signal.SIGKILL)

            def free() -> bool:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return False
                return True

            # The monitor holds it for a moment more: it ends the shared connection first. Nothing else does.
            assert wait_for(free, 5), "a child of the tool holds the lock"
        session = lambda: [c for c in mentioning(directory) if "ControlMaster=no" in c]  # noqa: E731
        assert wait_for(lambda: not session(), 5), session()
        session_after = time.monotonic() - start
        while mentioning(directory) and time.monotonic() - start < 80:
            s.pump(0.2)
        master_after = time.monotonic() - start
        assert not mentioning(directory), mentioning(directory)
        print(f"after SIGKILL: session ssh gone in {session_after:.1f} s, background ssh in {master_after:.1f} s")
        assert master_after < 5  # the monitor ends it; it used to stay for the 60 s of ControlPersist


# --- with the stand-in: a failure at a chosen point


@pytest.mark.parametrize(
    "login,ended",
    [("exit:255", ("exited", 255)), ("exit:7", ("exited", 7)), (f"die:{int(signal.SIGUSR1)}", None)],
)
def test_a_login_that_fails_ends_the_tool_the_same_way_without_a_message(tmp_path, login, ended):
    with Session(tmp_path, "report", env_extra={"STUB_LOGIN": login}) as s:
        assert s.end() == (ended or ("signaled", signal.SIGUSR1))
        assert b"shld:" not in s.received
        assert not (tmp_path / "report.json").exists(), "a session was started"
        assert_gone(s.made | noted_from_calls(tmp_path))


def noted_from_calls(directory: Path) -> set[Path]:
    made = set()
    for line in (directory / "login-calls").read_text().splitlines():
        words = json.loads(line)
        made.add(Path(words[words.index("-S") + 1]).parent)
    assert made
    return made


def test_a_connection_that_is_gone_is_reported_and_there_is_no_second_login(tmp_path):
    with Session(tmp_path, "report", env_extra={"STUB_CHECK": "255"}) as s:
        assert s.expect(b"shld: the connection closed before the session started"), s.received
        assert s.end() == ("exited", 255)
        assert not (tmp_path / "report.json").exists(), "a session was started"
        assert len((tmp_path / "login-calls").read_text().splitlines()) == 1
        assert_gone(noted_from_calls(tmp_path))


@pytest.mark.parametrize("sig", TERMINATE)
def test_a_signal_to_the_tool_alone_during_the_login_goes_on_to_ssh(tmp_path, sig):
    with Session(tmp_path, "report", env_extra={"STUB_LOGIN": "wait"}) as s:
        assert s.expect(b"PROMPT"), s.received
        made = noted(s)
        s.send(sig)
        assert s.end() == ("signaled", sig)
        assert b"\x01" not in s.received, "the wake-up byte of the signal handler went to the terminal"
        assert (tmp_path / f"login-got-{sig.name[3:]}").exists()
        assert not (tmp_path / "report.json").exists(), "a session was started"
        assert_gone(made)


@pytest.mark.parametrize(
    "users,session",
    [
        ("xterm", "xterm-256color"),
        ("xterm-kitty", "xterm-256color"),
        ("screen-256color", "screen-256color"),
        ("tmux-256color", "tmux-256color"),
    ],
)
def test_term_is_changed_for_the_session_only(tmp_path, users, session):
    with Session(tmp_path, "report", env_extra={"TERM": users}) as s:
        session_up(s)
        assert json.loads((tmp_path / "report.json").read_text())["term"] == session
        assert (tmp_path / "login-term").read_text() == users
        s.type(b"q")
        assert s.end() == ("exited", 0)


# --- a second instance while leftovers are being removed


def own_leftover() -> Path:
    """What a killed tool leaves behind: old, with a free lock."""
    directory = Path(f"/tmp/sshield-{os.geteuid()}-{secrets.token_hex(4)}")  # noqa: S108
    directory.mkdir(mode=0o700)
    (directory / "lock").touch()
    old = time.time() - 3600
    os.utime(directory, (old, old))
    return directory


@pytest.mark.timeout(240)
def test_two_instances_that_start_during_the_removal_of_leftovers_both_work(tmp_path):
    for run in range(50):
        left = {own_leftover() for _ in range(4)}
        places = [tmp_path / f"{run}-{n}" for n in range(2)]
        for place in places:
            place.mkdir()
        try:
            with Session(places[0], "report") as a, Session(places[1], "report") as b:
                for s in (a, b):
                    session_up(s)
                    s.type(b"q")
                    assert s.end() == ("exited", 0), (run, s.received)
            assert not [d for d in left if d.exists()], f"run {run}: leftovers stay"
            assert_gone(noted_from_calls(places[0]) | noted_from_calls(places[1]))
        finally:
            discard_runtime_dirs(left)


@pytest.mark.skipif(os.geteuid() != 0, reason="giving a directory to another user needs root (the container)")
def test_a_leftover_of_another_user_stays(tmp_path):
    ours, theirs = own_leftover(), own_leftover()
    try:
        os.chown(theirs, 65534, 65534)
        with Session(tmp_path, "report") as s:
            session_up(s)
            s.type(b"q")
            assert s.end() == ("exited", 0)
        assert not ours.exists(), "the removal of leftovers did not run"  # null control
        assert theirs.is_dir() and (theirs / "lock").exists()
    finally:
        if theirs.exists():
            os.chown(theirs, 0, 0)
        discard_runtime_dirs({ours, theirs})


# --- the waits for `ssh -O check` and `ssh -O exit`


def mtime_of(path: Path) -> float:
    return path.stat().st_mtime


@pytest.mark.parametrize("sig", TERMINATE)
def test_a_signal_cuts_the_wait_for_check_short_but_not_the_wait_for_exit(tmp_path, sig):
    env = {"STUB_SOCKET": "1", "STUB_CHECK_HANG": "30", "STUB_EXIT_HANG": "0.8"}
    with Session(tmp_path, "report", env_extra=env) as s:
        assert wait_for(lambda: (tmp_path / "check-called").exists(), 10), "the check was not asked for"
        made = noted(s)
        sent = time.time()
        s.send(sig)
        assert s.end(8) == ("signaled", sig), "the wait for the check must not hold the end up for 10 s"
        assert time.time() - sent < 5
        assert (tmp_path / "exit-done").exists(), "the clean-up after a signal needs the call `-O exit` to its end"
        assert not (tmp_path / "report.json").exists(), "a session was started"
        assert_gone(made)


def test_a_hanging_exit_is_given_up_after_two_seconds(tmp_path):
    with Session(tmp_path, "exit", 0, env_extra={"STUB_SOCKET": "1", "STUB_EXIT_HANG": "40"}) as s:
        # the terminal is read while waiting (the tool sets it after its line is written: a reader is needed on macOS)
        assert wait_for(lambda: (s.pump(0.02), (tmp_path / "exit-called").exists())[1], 15), (
            "the connection was not ended"
        )
        called = mtime_of(tmp_path / "exit-called")
        assert s.end(15) == ("exited", 0)
        waited = time.time() - called
        assert 1.5 < waited < 6, waited
        assert not (tmp_path / "exit-done").exists()
