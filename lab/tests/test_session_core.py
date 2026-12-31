"""The tool ends by the signal that ended `ssh`, or that was sent to it, also by SIGQUIT, whose default action writes a
core file. Its memory holds text of the session, so no core file of the tool may appear (plain `ssh` writes none either:
it ends by its status).

Linux only: macOS writes cores to `/cores`, and only for the user who allows it. The test also needs a system that
writes the core file into the working directory of the process; where it does not (a pipe in `core_pattern`, or an
absolute path), the null control cannot see a core file and the test is skipped, with that reason.
"""

from __future__ import annotations

import contextlib
import resource
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest
from test_session import Session, session_up

PATTERN = Path("/proc/sys/kernel/core_pattern")


@contextlib.contextmanager
def unlimited_core():
    """This process, and so what it starts, may write core files of any size; put back at the end."""
    before = resource.getrlimit(resource.RLIMIT_CORE)
    resource.setrlimit(resource.RLIMIT_CORE, (before[1], before[1]))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_CORE, before)


def core_files(directory: Path) -> list[str]:
    return sorted(p.name for p in directory.iterdir() if p.name.startswith("core"))


def dumps_core_here(directory: Path) -> bool:
    """Null control: a process that ends itself by SIGQUIT under the same limit leaves a core file here."""
    probe = directory / "probe"
    probe.mkdir()
    subprocess.run(  # noqa: S603
        [sys.executable, "-c", "import os, signal; os.kill(os.getpid(), signal.SIGQUIT)"],
        cwd=probe,
        check=False,
        timeout=20,
    )
    time.sleep(0.5)
    return bool(core_files(probe))


@pytest.mark.skipif(sys.platform != "linux", reason="macOS writes core files to /cores, and not by default")
def test_no_core_file_when_the_tool_ends_by_sigquit(tmp_path):
    pattern = PATTERN.read_text().strip()
    with unlimited_core():
        if not dumps_core_here(tmp_path):
            pytest.skip(f"this system writes core files elsewhere (core_pattern {pattern!r}): nothing to look for")
        with Session(tmp_path, "signals") as s:
            session_up(s)
            s.send(signal.SIGQUIT)
            assert s.end() == ("signaled", signal.SIGQUIT), "the tool still ends by the signal"
            time.sleep(0.5)
            assert core_files(tmp_path) == [], "a core file holds text of the session"


@pytest.mark.skipif(sys.platform != "linux", reason="macOS writes core files to /cores, and not by default")
def test_sigquit_does_not_make_the_ssh_of_the_session_write_a_core_file(tmp_path):
    """The stand-in keeps the default action of SIGQUIT, as `ssh` does over a shared connection: it would dump core."""
    with unlimited_core():
        if not dumps_core_here(tmp_path):
            pytest.skip("this system writes core files elsewhere: nothing to look for")
        with Session(tmp_path, "quit-default") as s:
            session_up(s)
            s.send(signal.SIGQUIT)
            assert s.end() == ("signaled", signal.SIGQUIT), "the tool still ends by the signal"
            time.sleep(0.5)
            assert not (tmp_path / "got-QUIT").exists()
            assert core_files(tmp_path) == [], "the ssh of the session got SIGQUIT and wrote a core file"


@pytest.mark.skipif(sys.platform != "linux", reason="macOS writes core files to /cores, and not by default")
def test_sigquit_with_the_real_ssh_leaves_no_core_file(tmp_path):
    from real_lab import SLEEP, real_session

    with unlimited_core():
        if not dumps_core_here(tmp_path):
            pytest.skip("this system writes core files elsewhere: nothing to look for")
        with real_session(tmp_path, "shld", SLEEP) as s:
            assert s.expect(b"UP"), s.received
            s.send(signal.SIGQUIT)
            assert s.end() == ("signaled", signal.SIGQUIT)
            time.sleep(0.5)
            assert core_files(tmp_path) == [], "a core file holds text of the session"
