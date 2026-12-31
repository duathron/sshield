"""The terminal goes away while the tool ignores SIGHUP (`nohup`) and the host keeps sending: the tool must not spin.

Plain `ssh` stops reading when it cannot write any more, so the host is held up and `ssh` uses no CPU. The tool did read
on and threw the output away: about 58 % of a CPU for as long as the flood lasted.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from helpers import alive, below, wait_for
from real_lab import SLEEP, alive_pids, real_session
from test_session import Session, session_up

FLOOD = SLEEP.replace("exec sleep 300", "exec yes")
BUSY = [sys.executable, "-c", "while True: pass"]


def cpu_seconds(pid: int) -> float:
    """The CPU time (user and system) that the process has used so far."""
    stat = Path(f"/proc/{pid}/stat")
    if stat.exists():
        fields = stat.read_text().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
    text = subprocess.run(
        ["ps", "-o", "cputime=", "-p", str(pid)], capture_output=True, text=True, timeout=10, check=True
    ).stdout.strip()
    seconds = 0.0
    for part in text.split(":"):
        seconds = seconds * 60 + float(part)
    return seconds


def share_of_a_cpu(pid: int, seconds: float) -> float:
    before = cpu_seconds(pid)
    start = time.monotonic()
    time.sleep(seconds)
    return (cpu_seconds(pid) - before) / (time.monotonic() - start)


def test_null_control_the_measurement_sees_a_process_that_spins():
    spinner = subprocess.Popen(BUSY)  # noqa: S603
    try:
        time.sleep(0.5)
        assert share_of_a_cpu(spinner.pid, 1.5) > 0.4
    finally:
        spinner.kill()
        spinner.wait()


def test_a_closed_terminal_with_sighup_ignored_and_a_flooding_host_does_not_use_the_cpu(tmp_path):
    with Session(tmp_path, "flood", ignore=(signal.SIGHUP,)) as s:
        session_up(s)
        family = [s.pid, *below(s.pid)]
        try:
            s.hangup()
            time.sleep(1.5)  # the flood fills what can be held; then nothing is read any more
            share = share_of_a_cpu(s.pid, 3)
            assert alive_pids([s.pid]) == [s.pid], "ignored at the start: the tool outlives the closed terminal"
            assert share < 0.15, f"the tool used {share:.0%} of a CPU with nobody to read the output"
        finally:
            for pid in alive_pids(family):
                os.kill(pid, signal.SIGKILL)  # processes below the one this test started


def test_without_nohup_a_closed_terminal_ends_the_tool_by_sighup_also_in_a_flood(tmp_path):
    # With the real `ssh`, which ends in an orderly way on SIGHUP: on macOS it cannot finish exiting while output for
    # its terminal sits unread, so the tool must read (and drop) the output again once it is ending.
    with real_session(tmp_path, "shld", FLOOD) as s:
        assert s.expect(b"UP"), s.received
        time.sleep(0.5)
        family = [s.pid, *below(s.pid)]
        try:
            s.hangup()
            assert wait_for(lambda: not alive(s.pid), 8), "the closed terminal did not end the tool"
            assert wait_for(lambda: not [d for d in s.made if d.exists()], 5), s.made
        finally:
            for pid in alive_pids(family):
                os.kill(pid, signal.SIGKILL)


def test_the_end_of_ssh_is_still_noticed_after_the_terminal_went_away(tmp_path):
    # `ssh` writes a line after the terminal went away, so that the write fails; it then ends with nothing unread.
    with Session(tmp_path, "late", 2, ignore=(signal.SIGHUP,)) as s:
        session_up(s)
        family = [s.pid, *below(s.pid)]
        try:
            s.hangup()
            assert wait_for(lambda: not alive(s.pid), 15), "ssh ended, but the tool did not end"
            assert wait_for(lambda: not [d for d in s.made if d.exists()], 5), s.made
        finally:
            for pid in alive_pids(family):
                os.kill(pid, signal.SIGKILL)
