"""The lab sshd with the real `ssh` for the tests of the PTY layer: plain `ssh` is the reference, `shld` must do what
it does. Helpers only; the tests are in the files that use them."""

from __future__ import annotations

import contextlib
import os
import signal
import sys

from helpers import below, process_table  # noqa: F401  (`below` is used by the tests, through this module)
from server import lab
from test_session import Session, shld

KIND = os.environ.get("SHIELD_LAB_SERVER") or ("loopback" if sys.platform == "darwin" else "inetd")
# The lab checks that it is ready with `ssh host true`: a command that was asked for runs as it is. The start command
# of the
# tool (`exec sh -c '...'`) is not run: nobody answers it, and the session is this program, as it is with plain `ssh`
# (the tool lets the keyboard go after 5 s). Tests that need the bash that the tool starts do not use it.
SLEEP = (
    'case "$SSH_ORIGINAL_COMMAND" in "" | "exec sh -c "*) echo UP; exec sleep 300;; esac; '
    'exec sh -c "$SSH_ORIGINAL_COMMAND"'
)


def argv_for(client: str, lb) -> list[str]:
    if client == "ssh":
        return ["ssh", "-F", str(lb.config), "-t", lb.host]
    return [shld(), "-F", str(lb.config), lb.host]


def alive_pids(pids: list[int]) -> list[int]:
    table = process_table()
    return [p for p in pids if p in table and not table[p][1].startswith("Z")]


def kill_living(pids: list[int]) -> None:
    """SIGKILL for the processes of the list that are still there. Killing one can end another (its child that
    followed it), so a process that is gone when its turn comes is no error."""
    for pid in alive_pids(pids):
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGKILL)


def process_table_of(pids: list[int]) -> list[str]:
    table = process_table()
    return [f"{p}: {table[p][2][:100]}" for p in pids if p in table]


@contextlib.contextmanager
def real_session(tmp_path, client: str, force_command: str, **kw):
    with lab(KIND, force_command=force_command) as lb, Session(tmp_path, "", argv=argv_for(client, lb), **kw) as s:
        yield s
