"""Smoke test of a session through the real entry point (the built binary `target/debug/shld`), as a subprocess.

The binary runs on a pseudo terminal (a session needs one) with a stand-in `ssh` first in PATH: no connection is made
and nothing of the user's ssh setup is read. The stand-in records every call and answers like the real one for the
calls that `shld` makes: the configuration (`-G`), the login (`-M`), the check and the end of the shared connection
(`-O check`, `-O exit`) and the session over the shared connection (`-t`). That a session behaves like plain `ssh`
against a real sshd is measured by the lab (lab/run.py, lab/screens.py), not here.

Same rules as tests/test_smoke.py: real entry point, returncode and output pinned together, a null control for the
witness, a timeout on everything, a missing binary is a failure.
"""

import os
import pty
import select
import signal
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BINARY = ROOT / "target" / "debug" / "shld"
SESSION_STATUS = 7  # what the stand-in ends the session with: shld ends with the status of ssh

STAND_IN_SSH = """#!/bin/sh
echo "$*" >>"$STAND_IN_LOG"
mode=session
sock=
while [ $# -gt 0 ]; do
    case "$1" in
    -S) sock=$2; shift ;;
    -G) mode=config ;;
    -M) mode=master ;;
    -O) mode=ctl_$2; shift ;;
    esac
    shift
done
case $mode in
config) exit 0 ;;
master) : >"$sock"; exit 0 ;;
ctl_check) test -e "$sock"; exit $? ;;
ctl_exit) rm -f "$sock"; exit 0 ;;
session) echo STAND-IN-SESSION; exit 7 ;;
esac
"""


def install_stand_in(tmp_path: Path) -> tuple[Path, Path]:
    """The directory with the stand-in `ssh`, and the file that records its calls."""
    d = tmp_path / "bin"
    d.mkdir()
    (d / "ssh").write_text(STAND_IN_SSH)
    (d / "ssh").chmod(0o755)
    log = tmp_path / "calls.log"
    log.write_text("")
    return d, log


def run_on_terminal(args: list[str], env: dict[str, str]) -> tuple[int, bytes]:
    """Run `shld args` on a pseudo terminal. Returns the exit status and everything it wrote."""
    assert BINARY.is_file(), f"{BINARY} is missing: run `cargo build --locked` (scripts/check.sh builds it first)"
    pid, master = pty.fork()
    if pid == 0:  # the child becomes shld
        os.execve(str(BINARY), [str(BINARY), *args], env)  # noqa: S606  # the binary under test, fixed path
    out = b""
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if not select.select([master], [], [], 0.2)[0]:
            continue
        try:
            chunk = os.read(master, 4096)
        except OSError:  # EIO: the other side of the terminal is closed
            break
        if not chunk:
            break
        out += chunk
    else:
        os.kill(pid, signal.SIGKILL)  # the child that this test started, by its pid
    _, status = os.waitpid(pid, 0)
    os.close(master)
    return os.waitstatus_to_exitcode(status), out


def kind(call: str) -> str:
    words = f" {call} "
    for flag, name in ((" -G ", "config"), (" -V ", "version"), (" -M ", "master"), (" -O ", "control")):
        if flag in words:
            return name
    return "session"


def test_session_through_entry_point(tmp_path: Path) -> None:
    stand_in, log = install_stand_in(tmp_path)
    env = {"PATH": f"{stand_in}:/usr/bin:/bin", "TERM": "xterm", "STAND_IN_LOG": str(log), "HOME": str(tmp_path)}
    code, out = run_on_terminal(["web01"], env)
    calls = log.read_text().splitlines()
    assert (code, b"STAND-IN-SESSION" in out) == (SESSION_STATUS, True), (code, out, calls)
    # `-V` is the record asking for the version of `ssh`, once, before the login
    assert [kind(c) for c in calls] == ["config", "version", "master", "control", "session", "control"], calls
    assert calls[0] == "-G -- web01" and calls[1] == "-V"
    assert " -O check -- shld" in calls[3] and " -O exit -- shld" in calls[5]
    assert calls[4].startswith("-S ") and " -t -- web01 exec sh -c '" in calls[4] and "-o ControlMaster=no" in calls[4]
    socket = Path(calls[2].split(" -S ")[1].split()[0])
    assert not socket.exists() and not socket.parent.exists(), "the shared connection and its directory are gone"


def test_null_control_without_a_terminal_ssh_is_run_as_it_is(tmp_path: Path) -> None:
    """The same stand-in and arguments, but no terminal: no shared connection, one call with the user's arguments."""
    stand_in, log = install_stand_in(tmp_path)
    env = {"PATH": f"{stand_in}:/usr/bin:/bin", "TERM": "xterm", "STAND_IN_LOG": str(log)}
    assert BINARY.is_file(), f"{BINARY} is missing: run `cargo build --locked` (scripts/check.sh builds it first)"
    p = subprocess.run([str(BINARY), "web01"], capture_output=True, timeout=30, check=False, env=env)
    assert (p.returncode, p.stdout, p.stderr) == (SESSION_STATUS, b"STAND-IN-SESSION\n", b"")
    assert log.read_text().splitlines() == ["web01"]


def test_null_control_without_ssh_in_path_fails_with_255(tmp_path: Path) -> None:
    env = {"PATH": str(tmp_path / "empty"), "TERM": "xterm", "HOME": str(tmp_path)}
    code, out = run_on_terminal(["web01"], env)
    assert code == 255
    assert b"shld: cannot find ssh in PATH" in out
