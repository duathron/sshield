"""Helpers shared by the lab tests: process lookups that do not depend on one platform's `ps`."""

import fcntl
import re
import subprocess
import time
from collections.abc import Callable
from pathlib import Path


def lab_processes(directory: Path) -> list[str]:
    """Command lines of all processes that mention the lab directory."""
    out = subprocess.run(
        ["ps", "-axo", "command"], capture_output=True, text=True, errors="replace", timeout=10, check=True
    ).stdout
    return [ln for ln in out.splitlines() if str(directory) in ln]


def sshd_pids() -> set[int]:
    """Pids of live sshd processes (zombies do not count: in the container pid 1 does not reap).

    Children rewrite their title, so the lab directory is not always visible; the name is.
    """
    out = subprocess.run(
        ["ps", "-axo", "pid=,stat=,command="], capture_output=True, text=True, errors="replace", timeout=10, check=True
    )
    found = set()
    for ln in out.stdout.splitlines():
        parts = ln.split(None, 2)
        if len(parts) == 3 and parts[0].isdigit() and not parts[1].startswith("Z") and "sshd" in parts[2].split(" ")[0]:
            found.add(int(parts[0]))
    return found


def alive(pid: int) -> bool:
    """True while the process exists and is not a zombie."""
    out = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True, timeout=10).stdout
    stat = out.strip()
    return bool(stat) and not stat.startswith("Z")


def wait_for(predicate: Callable[[], object], seconds: float = 5.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.05)
    return bool(predicate())


def session_words(argv: list[str]) -> list[str]:
    """What follows the tool's own options in the call of `ssh` for a session over the shared connection."""
    assert argv[0] == "-S" and argv[1].startswith("/tmp/sshield-") and argv[1].endswith("/s"), argv  # noqa: S108
    own = ["ControlMaster=no", "ProxyCommand=false", "ClearAllForwardings=yes", "PermitLocalCommand=no"]
    assert argv[2:10] == [word for option in own for word in ("-o", option)], argv
    words = argv[10:]
    # The start command of the tool comes last, after the host.
    return words[:-1] if words and words[-1].startswith("exec sh -c '") else words


_SOCKET = re.compile(r"(/tmp/sshield-[0-9]+-[0-9a-f]{8})/s")


def runtime_dirs_in(text: str) -> set[Path]:
    """The runtime directories that a command line, or a record of one, names."""
    return {Path(found) for found in _SOCKET.findall(text)}


def discard_runtime_dirs(made: set[Path]) -> None:
    """Remove what a tool that a test killed left behind. `made` holds only directories seen in the calls of that
    test's own tool. One whose lock is held is in use and stays."""
    for directory in made:
        try:
            with (directory / "lock").open() as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                socket = directory / "s"
                if socket.is_socket():  # ends a real background `ssh`
                    command = ["ssh", "-F", "/dev/null", "-S", str(socket), "-O", "exit", "--", "shld"]
                    subprocess.run(command, capture_output=True, timeout=10, check=False)
                socket.unlink(missing_ok=True)
                (directory / "lock").unlink()
                directory.rmdir()
        except OSError:
            continue


_PS_LINE = re.compile(r"\s*([0-9]+)\s+([0-9]+)\s+(\S+)\s+(.*)")


def parse_process_table(out: str) -> dict[int, tuple[int, str, str]]:
    """The lines of `ps -axo pid=,ppid=,stat=,command=`. A command that holds a line break (another program of the
    machine, a shell started with a script as its argument) makes more lines than processes: a line that does not
    start with two numbers and a state belongs to the one before it, and is left out."""
    table = {}
    for line in out.splitlines():
        found = _PS_LINE.fullmatch(line)
        if found:
            table[int(found.group(1))] = (int(found.group(2)), found.group(3), found.group(4))
    return table


def process_table() -> dict[int, tuple[int, str, str]]:
    out = subprocess.run(
        ["ps", "-axo", "pid=,ppid=,stat=,command="],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=10,
        check=True,
    ).stdout
    return parse_process_table(out)


def below(pid: int) -> list[int]:
    """All live descendants of `pid` (zombies do not count)."""
    table = process_table()
    found, todo = [], [pid]
    while todo:
        parent = todo.pop()
        for child, (ppid, stat, _) in table.items():
            if ppid == parent and child not in found:
                todo.append(child)
                if not stat.startswith("Z"):
                    found.append(child)
    return found
