"""The lab sshd with the real `ssh` for the tests of the PTY layer: plain `ssh` is the reference, `shld` must do what
it does. Helpers only; the tests are in the files that use them."""

from __future__ import annotations

import contextlib
import os
import subprocess
import sys

from server import lab
from test_session import Session, shld

KIND = os.environ.get("SHIELD_LAB_SERVER") or ("loopback" if sys.platform == "darwin" else "inetd")
# The lab checks that it is ready with `ssh host true`: a command that was asked for runs as it is.
SLEEP = 'if [ -n "$SSH_ORIGINAL_COMMAND" ]; then exec sh -c "$SSH_ORIGINAL_COMMAND"; fi; echo UP; exec sleep 300'


def argv_for(client: str, lb) -> list[str]:
    if client == "ssh":
        return ["ssh", "-F", str(lb.config), "-t", lb.host]
    return [shld(), "-F", str(lb.config), lb.host]


def process_table() -> dict[int, tuple[int, str, str]]:
    out = subprocess.run(
        ["ps", "-axo", "pid=,ppid=,stat=,command="], capture_output=True, text=True, timeout=10, check=True
    ).stdout
    table = {}
    for line in out.splitlines():
        parts = line.split(None, 3)
        if len(parts) == 4:
            table[int(parts[0])] = (int(parts[1]), parts[2], parts[3])
    return table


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


def alive_pids(pids: list[int]) -> list[int]:
    table = process_table()
    return [p for p in pids if p in table and not table[p][1].startswith("Z")]


def process_table_of(pids: list[int]) -> list[str]:
    table = process_table()
    return [f"{p}: {table[p][2][:100]}" for p in pids if p in table]


@contextlib.contextmanager
def real_session(tmp_path, client: str, force_command: str, **kw):
    with lab(KIND, force_command=force_command) as lb, Session(tmp_path, "", argv=argv_for(client, lb), **kw) as s:
        yield s
