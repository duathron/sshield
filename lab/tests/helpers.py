"""Helpers shared by the lab tests: process lookups that do not depend on one platform's `ps`."""

import subprocess
import time
from collections.abc import Callable
from pathlib import Path


def lab_processes(directory: Path) -> list[str]:
    """Command lines of all processes that mention the lab directory."""
    out = subprocess.run(["ps", "-axo", "command"], capture_output=True, text=True, timeout=10, check=True).stdout
    return [ln for ln in out.splitlines() if str(directory) in ln]


def sshd_pids() -> set[int]:
    """Pids of live sshd processes (zombies do not count: in the container pid 1 does not reap).

    Children rewrite their title, so the lab directory is not always visible; the name is.
    """
    out = subprocess.run(["ps", "-axo", "pid=,stat=,command="], capture_output=True, text=True, timeout=10, check=True)
    found = set()
    for ln in out.stdout.splitlines():
        parts = ln.split(None, 2)
        if len(parts) == 3 and not parts[1].startswith("Z") and "sshd" in parts[2].split(" ")[0]:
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
