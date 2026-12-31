"""The tool ends by the signal that ended `ssh`, or that was sent to it, also by SIGQUIT, whose default action writes a
core file. Its memory holds text of the session, so no core file may appear: not of the tool, and not of any `ssh` it
starts for the session (plain `ssh` writes none either: it ends by its status). The tool sets the soft core limit to 0
when the session starts, and what it starts inherits that; pass-through to plain `ssh` keeps the limit of the caller.

Linux only: macOS writes cores to `/cores`, and only for the user who allows it. The test also needs a system that
writes the core file into the working directory of the process; where it does not (a pipe in `core_pattern`, or an
absolute path), the null control cannot see a core file and the test is skipped, with that reason.
"""

from __future__ import annotations

import contextlib
import json
import os
import resource
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest
from helpers import below, process_table, wait_for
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


def real_processes(made: set[Path]) -> dict[str, int]:
    """The `ssh` of the session and the background `ssh` of this tool, by their command lines."""
    found = {}
    for pid, (_ppid, stat, command) in process_table().items():
        if "Z" in stat or not any(str(d) in command for d in made):
            continue
        found["background" if " -M " in command else "session"] = pid  # the background `ssh` is the master (-M)
    return found


@pytest.mark.skipif(sys.platform != "linux", reason="macOS writes core files to /cores, and not by default")
@pytest.mark.parametrize("sig", [signal.SIGQUIT, signal.SIGABRT])
@pytest.mark.parametrize("target", ["tool", "session", "background"])
def test_no_ssh_and_no_tool_writes_a_core_file_when_a_signal_asks_for_one(tmp_path, target, sig):
    from real_lab import SLEEP, real_session

    with unlimited_core():
        if not dumps_core_here(tmp_path):
            pytest.skip("this system writes core files elsewhere: nothing to look for")
        roots = [tmp_path, Path("/")]
        before = [core_files(d) for d in roots]
        with real_session(tmp_path, "shld", SLEEP) as s:
            assert s.expect(b"UP"), s.received
            s.note_runtime_dirs()
            if target == "tool":
                s.send(sig)
                assert s.end() == ("signaled", sig)
            else:
                found = real_processes(s.made)
                assert target in found, (found, [c for _p, _s, c in process_table().values() if "ssh" in c])
                pid = found[target]  # the null control: it is there, and it is not the tool
                assert pid != s.pid
                os.kill(pid, sig)
                if s.end(3) is None:  # the session may go on without the process that was hit
                    s.send(signal.SIGTERM)
                    s.end()
            time.sleep(0.5)
        assert [core_files(d) for d in roots] == before, "a core file holds text of the session"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX only")
def test_pass_through_keeps_the_core_limit_of_the_caller(tmp_path):
    """No session, no PTY: `shld` becomes plain `ssh`, which gets the limit that the caller had."""
    from test_session import shld

    program = tmp_path / "bin"
    program.mkdir()
    out = tmp_path / "limit"
    stand_in = program / "ssh"
    stand_in.write_text(f"#!/bin/sh\nulimit -S -c > {out}\n")
    stand_in.chmod(0o755)
    env = {"PATH": f"{program}:/usr/bin:/bin", "HOME": str(tmp_path)}
    with unlimited_core():
        subprocess.run([shld(), "host", "true"], env=env, stdin=subprocess.DEVNULL, check=False, timeout=20)  # noqa: S603
    assert out.read_text().strip() == "unlimited"


def soft_core_limit(pid: int) -> str:
    for line in Path(f"/proc/{pid}/limits").read_text().splitlines():
        if line.startswith("Max core file size"):
            return line.split()[4]
    raise AssertionError(f"no core limit line for {pid}")


@pytest.mark.skipif(sys.platform != "linux", reason="needs /proc")
def test_the_tool_and_everything_it_starts_for_the_session_have_core_limit_0(tmp_path):
    """Works on every Linux, also where `core_pattern` is a pipe and no file could show a core: the limit itself."""
    from real_lab import SLEEP, real_session

    with unlimited_core():
        assert soft_core_limit(os.getpid()) == "unlimited", "null control: the caller has no limit"
        with real_session(tmp_path, "shld", SLEEP) as s:
            assert s.expect(b"UP"), s.received
            s.note_runtime_dirs()
            found = real_processes(s.made)
            assert set(found) == {"session", "background"}, found
            family = {s.pid, *below(s.pid), *found.values()}
            assert len(family) >= 4, family  # the tool, its monitor, the session ssh and the background ssh
            assert {pid: soft_core_limit(pid) for pid in family} == dict.fromkeys(family, "0")
            s.send(signal.SIGTERM)
            s.end()


@pytest.mark.parametrize("sig", [signal.SIGHUP, signal.SIGINT, signal.SIGQUIT, signal.SIGTERM])
def test_a_signal_to_the_tool_during_a_session_ends_it_by_exactly_that_signal(tmp_path, sig):
    from real_lab import SLEEP, real_session

    with real_session(tmp_path, "shld", SLEEP) as s:
        assert s.expect(b"UP"), s.received
        s.send(sig)
        assert s.end() == ("signaled", sig)


def alive(pids) -> set[int]:
    table = process_table()
    return {p for p in pids if p in table and "Z" not in table[p][1]}


@pytest.mark.parametrize("blocked", [(), (signal.SIGHUP,)], ids=["nothing-blocked", "hup-blocked"])
def test_nothing_stays_logged_in_after_sigkill_also_when_the_caller_blocked_sighup(tmp_path, blocked):
    """The hang-up that comes when the PTY master closes must reach the monitor and the session `ssh`: it was blocked
    with the mask of the caller, and both stayed."""
    from real_lab import SLEEP, real_session

    with real_session(tmp_path, "shld", SLEEP, block=blocked) as s:
        assert s.expect(b"UP"), s.received
        s.note_runtime_dirs()
        family = set(below(s.pid))
        assert len(family) >= 2, family  # null control: the monitor and the session ssh are there
        s.send(signal.SIGKILL)
        assert s.end() == ("signaled", signal.SIGKILL)
        assert wait_for(lambda: not alive(family), 10), alive(family)


@pytest.mark.parametrize(
    "blocked",
    [(), (signal.SIGHUP,), (signal.SIGTERM,), (signal.SIGHUP, signal.SIGTERM)],
    ids=["none", "hup", "term", "hup-term"],
)
def test_the_logins_ssh_gets_the_mask_of_the_caller_and_the_sessions_ssh_gets_it_without_sighup(tmp_path, blocked):
    with Session(tmp_path, "report", block=blocked) as s:
        session_up(s)
    login = json.loads((tmp_path / "login-blocked").read_text())
    session = json.loads((tmp_path / "report.json").read_text())["blocked"]
    assert login == sorted(int(sig) for sig in blocked), "the login ssh: exactly the mask of the caller"
    assert session == sorted(int(sig) for sig in blocked if sig != signal.SIGHUP), "the session ssh: without SIGHUP"
