"""Signals that were ignored when the tool started (`nohup`, `trap '' SIG`) stay ignored, for the tool and for `ssh`
inside: plain `ssh` is the reference (measured with the real `ssh` against the lab sshd)."""

from __future__ import annotations

import json
import signal
import subprocess
import sys
import time

import pytest
from cases import REMOTE_COMMAND
from real_lab import SLEEP, alive_pids, below, kill_living, real_session
from test_session import STUB_SHELL, Session, session_up

SIGNALS = [signal.SIGHUP, signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGTSTP]


def ignored_by_ssh(tmp_path, *ignored: signal.Signals) -> list[int]:
    with Session(tmp_path, "report", ignore=ignored) as s:
        session_up(s)
        return json.loads((tmp_path / "report.json").read_text())["ignored"]


@pytest.mark.parametrize("sig", SIGNALS)
def test_a_signal_that_was_ignored_at_the_start_is_ignored_by_ssh_inside(tmp_path, sig):
    assert ignored_by_ssh(tmp_path, sig) == [int(sig)]


def sh_keeps_an_ignored_sigchld() -> bool:
    """The stand-in for `ssh` starts through `STUB_SHELL` (bash where there is one, which keeps an ignored SIGCHLD); a
    shell that resets it (dash) would make a test that looks at the stand-in prove nothing (the record test in
    test_record.py and the unit tests do)."""
    code = "import signal,sys; sys.exit(signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN)"
    done = subprocess.run(  # noqa: S603
        [STUB_SHELL, "-c", f'exec "$0" -c "{code}"', sys.executable],
        preexec_fn=lambda: signal.signal(signal.SIGCHLD, signal.SIG_IGN),  # noqa: PLW1509
        check=False,
    )
    return done.returncode == 1


@pytest.mark.skipif(
    not sh_keeps_an_ignored_sigchld(), reason="the shell of the stand-in resets an ignored SIGCHLD (dash)"
)
def test_sigchld_that_was_ignored_at_the_start_is_ignored_by_ssh_inside(tmp_path):
    # The tool takes the default for itself (the kernel would reap `ssh -G` and the monitor), and `ssh` gets the
    # disposition of the caller back, as with plain `ssh`.
    assert ignored_by_ssh(tmp_path, signal.SIGCHLD) == [int(signal.SIGCHLD)]


def test_null_control_ssh_sees_no_ignored_signal_when_none_was_ignored(tmp_path):
    assert ignored_by_ssh(tmp_path) == []


def test_all_ignored_signals_reach_ssh_as_they_were(tmp_path):
    assert ignored_by_ssh(tmp_path, *SIGNALS) == sorted(int(s) for s in SIGNALS)


@pytest.mark.parametrize("client", ["ssh", "shld"])
@pytest.mark.parametrize("sig", SIGNALS)
def test_the_signal_does_nothing_when_it_was_ignored_at_the_start_as_with_plain_ssh(tmp_path, client, sig):
    with real_session(tmp_path, client, SLEEP, ignore=(sig,)) as s:
        assert s.expect(b"UP"), s.received
        s.send(sig)
        assert s.status(2.5) is None, "the session must go on: neither ended nor stopped"


@pytest.mark.parametrize("client", ["ssh", "shld"])
def test_null_control_the_same_signals_end_or_stop_the_session_when_they_were_not_ignored(tmp_path, client):
    for sig, expected in [(signal.SIGTERM, "ended"), (signal.SIGTSTP, "stopped")]:
        # A home of its own for each lab host: `shld` remembers the key of a host in the case of its home, and the next
        # lab host has another key under the same name.
        home = tmp_path / sig.name
        home.mkdir()
        with real_session(home, client, SLEEP) as s:
            assert s.expect(b"UP"), s.received
            s.send(sig)
            got = s.status()
            assert got is not None
            assert (got[0] == "stopped") == (expected == "stopped"), got


@pytest.mark.parametrize("client", ["ssh", "shld"])
def test_tilde_ctrl_z_does_not_stop_when_sigtstp_was_ignored_at_the_start(tmp_path, client):
    with real_session(tmp_path, client, REMOTE_COMMAND, ignore=(signal.SIGTSTP,)) as s:
        assert s.expect(b"remote-bash"), s.received
        s.type(b"\r")
        assert s.expect(b"remote-bash")
        s.type(b"~\x1a")
        assert s.status(2.5) is None
        s.type(b"exit\r")
        assert s.end() == ("exited", 0)


@pytest.mark.parametrize("client", ["ssh", "shld"])
def test_a_hangup_does_nothing_when_sighup_was_ignored_at_the_start(tmp_path, client):
    with real_session(tmp_path, client, SLEEP, ignore=(signal.SIGHUP,)) as s:
        assert s.expect(b"UP"), s.received
        family = [s.pid, *below(s.pid)]
        s.hangup()
        time.sleep(2)
        try:
            assert alive_pids(family) == family, "ignored at the start: the session outlives the closed terminal"
        finally:
            kill_living(family)  # processes below the one this test started
