"""Settings changed while the tool is stopped."""

from __future__ import annotations

import termios

import pytest
from cases import REMOTE_COMMAND
from real_lab import real_session
from test_session import same_mode


@pytest.mark.parametrize("client", ["ssh", "shld"])
def test_terminal_settings_changed_while_stopped_are_what_the_terminal_has_at_the_end(tmp_path, client):
    with real_session(tmp_path, client, REMOTE_COMMAND) as s:
        assert s.expect(b"remote-bash"), s.received
        s.type(b"\r")
        assert s.expect(b"remote-bash")
        s.type(b"~\x1a")  # at the start of a line: both `ssh` and `shld` stop here
        assert s.status() == ("stopped", 0), s.received
        before = s.mode()
        assert same_mode(before, s.saved), "null control: stopped, the terminal is as it was at the start"
        changed = termios.tcgetattr(s.slave)
        changed[0] &= ~termios.IXON  # what `stty -ixon` does, in a way the shell keeps
        changed[3] &= ~termios.ECHOCTL
        termios.tcsetattr(s.slave, termios.TCSANOW, changed)
        assert not same_mode(s.mode(), before), "null control: the change is there to be seen"
        s.fg()
        s.type(b"\r")
        assert s.expect(b"remote-bash"), s.received
        s.type(b"exit\r")
        assert s.end() == ("exited", 0)
        assert same_mode(s.mode(), changed), "the terminal must keep what was changed while the tool was stopped"
