"""Nothing of the session may survive a hard kill of the tool: no monitor, no `ssh`."""

from __future__ import annotations

import os
import signal

import pytest
from helpers import wait_for
from real_lab import SLEEP, alive_pids, below, process_table, process_table_of, real_session
from test_session import Session, session_up


@pytest.mark.parametrize("client", ["shld"])
@pytest.mark.parametrize("stopped", [False, True])
def test_nothing_survives_a_hard_kill_of_the_tool_with_the_real_ssh(tmp_path, client, stopped):
    with real_session(tmp_path, client, SLEEP) as s:
        assert s.expect(b"UP"), s.received
        family = below(s.pid)
        assert len(family) >= 2, family  # the monitor and ssh
        if stopped:
            ssh = [p for p in family if "ssh" in process_table()[p][2].split()[0].rsplit("/", 1)[-1]]
            assert ssh, family
            os.kill(ssh[0], signal.SIGSTOP)  # a process this test found below its own tool
            assert s.status() == ("stopped", 0)
        s.send(signal.SIGKILL)
        assert s.status() == ("signaled", signal.SIGKILL)
        assert wait_for(lambda: not alive_pids(family), 5), process_table_of(alive_pids(family))


@pytest.mark.parametrize("mode", ["report", "stop"])
def test_nothing_survives_a_hard_kill_of_the_tool_with_the_stand_in(tmp_path, mode):
    with Session(tmp_path, mode) as s:
        session_up(s)
        family = below(s.pid)
        assert len(family) == 2, family
        if mode == "stop":
            s.type(b"s")
            assert s.status() == ("stopped", 0)
        s.send(signal.SIGKILL)
        assert s.status() == ("signaled", signal.SIGKILL)
        assert wait_for(lambda: not alive_pids(family), 5), process_table_of(alive_pids(family))


def test_null_control_the_family_check_sees_live_processes_while_the_tool_runs(tmp_path):
    with Session(tmp_path, "report") as s:
        session_up(s)
        family = below(s.pid)
        assert len(alive_pids(family)) == 2
        assert alive_pids([]) == []
