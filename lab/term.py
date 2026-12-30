"""Terminal driver for the lab: an interactive zsh in a PTY. Python 3.12+, standard library only.

`Terminal` types into the zsh and reads what comes back, with control sequences removed. Text is cleaned and
searched incrementally: a read costs work in proportion to the bytes read, never a rescan from the start.
"""

from __future__ import annotations

import codecs
import fcntl
import os
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import time
from pathlib import Path

LOCAL_PROMPT = r"ZP\$ $"
SCAN_WINDOW = 4096  # chars before the old end of the text that a new read may still complete a match in
TAIL_KEEP = 65536  # chars of cleaned output kept for `seen()`
KILL_WAIT = 1.5  # seconds between SIGHUP and SIGKILL in close()
KILL_REAP_WAIT = KILL_WAIT * 4  # seconds after the SIGKILL for the shell to be reaped
PS_TIMEOUT = 10  # seconds one `ps` may take
# The longest `Terminal.close()` takes: the process table, the wait for the tree to end (one `ps` per pass, and the
# last one may start just before the wait is over), the wait for the reap. The wait before a worker is killed
# (run.py) is built from this.
CLOSE_BUDGET = PS_TIMEOUT + (KILL_WAIT + PS_TIMEOUT) + KILL_REAP_WAIT

_ESC = re.compile(rb"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[=>]")
_RESET_SIGNALS = ("SIGINT", "SIGQUIT", "SIGTERM", "SIGHUP", "SIGTSTP", "SIGTTIN", "SIGTTOU", "SIGPIPE", "SIGCHLD")


def signal_group(pgid: int, sig: int) -> None:
    """Signal a process group that code of ours created. Refuses group ids of 1 or lower and our own group."""
    if pgid <= 1 or pgid == os.getpgrp():
        raise ValueError(f"refusing to signal process group {pgid}")
    try:
        os.killpg(pgid, sig)
    except (ProcessLookupError, PermissionError):
        pass  # gone already, or (macOS) only a zombie is left


def signal_pid(pid: int, sig: int) -> None:
    """Signal one process that code of ours created. Refuses pids of 1 or lower and our own pid."""
    if pid <= 1 or pid == os.getpid():
        raise ValueError(f"refusing to signal pid {pid}")
    try:
        os.kill(pid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def _process_table() -> dict[int, tuple[int, int, str]]:
    """pid -> (ppid, pgid, stat) of every process, from `ps` (same options on macOS and Linux)."""
    out = subprocess.run(
        ["ps", "-axo", "pid=,ppid=,pgid=,stat="], capture_output=True, text=True, timeout=PS_TIMEOUT, check=True
    ).stdout
    table = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 4:
            table[int(parts[0])] = (int(parts[1]), int(parts[2]), parts[3])
    return table


def _any_running(pids: list[int]) -> bool:
    """True if one of the pids is a live process. One process table for all of them. If `ps` fails or runs into its
    time limit, nothing is proven gone, so the answer is True and the caller goes on waiting, up to its own deadline."""
    if not pids:
        return False
    try:
        table = _process_table()
    except (subprocess.SubprocessError, OSError):
        return True
    return any(pid in table and "Z" not in table[pid][2] for pid in pids)


def _descendants(table: dict[int, tuple[int, int, str]], root: int) -> list[int]:
    found: list[int] = []
    todo = [root]
    while todo:
        parent = todo.pop()
        for pid, (ppid, _pgid, _stat) in table.items():
            if ppid == parent and pid not in found:
                found.append(pid)
                todo.append(pid)
    return found


def _split_incomplete(data: bytes) -> tuple[bytes, bytes]:
    """Split off a control sequence that the end of `data` cuts in half, so the next read can finish it."""
    i = data.rfind(b"\x1b")
    if i == -1 or len(data) - i > 256:
        return data, b""
    if _ESC.match(data, i):
        return data, b""
    return data[:i], data[i:]


class Terminal:
    """`zsh -f -i` in a PTY, HOME = the lab directory, prompt `ZP$ `."""

    def __init__(self, home: Path, rows: int = 24, cols: int = 200) -> None:
        self._text = ""
        self._seen = ""
        self._carry = b""
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._eof = False
        self._closed = False
        env = {
            "HOME": str(home),
            "TERM": "xterm-256color",
            "LANG": "en_US.UTF-8" if sys.platform == "darwin" else "C.UTF-8",
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        }
        self.pid, self.fd = pty.fork()
        if self.pid == 0:  # child: undo what Python changed, then become zsh
            try:
                for name in _RESET_SIGNALS:
                    signal.signal(getattr(signal, name), signal.SIG_DFL)
                signal.pthread_sigmask(signal.SIG_SETMASK, set())
                os.execve("/bin/zsh" if os.path.exists("/bin/zsh") else "/usr/bin/zsh", ["zsh", "-f", "-i"], env)  # noqa: S606
            finally:
                os._exit(127)
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        try:
            self.send('PROMPT="ZP\\$ "; unsetopt prompt_sp\r')
            if not self.expect(LOCAL_PROMPT, 15):
                raise RuntimeError("local zsh did not start")
        except BaseException:
            self.close()
            raise

    # reading

    def _feed(self, data: bytes) -> None:
        """Take raw bytes from the PTY: remove control sequences, decode, append to the text."""
        data, self._carry = _split_incomplete(self._carry + data)
        clean = self._decoder.decode(_ESC.sub(b"", data))
        self._text += clean
        self._seen = (self._seen + clean)[-TAIL_KEEP:]

    def pump(self, timeout: float) -> bool:
        """Read what is available, waiting at most `timeout` seconds. True if bytes came."""
        if self._eof:
            time.sleep(min(timeout, 0.02))
            return False
        if not select.select([self.fd], [], [], max(timeout, 0))[0]:
            return False
        try:
            data = os.read(self.fd, 65536)
        except OSError:  # EIO: the shell is gone
            data = b""
        if not data:
            self._eof = True
            return False
        self._feed(data)
        return True

    def text(self) -> str:
        """Output since the last `send`, without control sequences."""
        return self._text

    def seen(self) -> str:
        """The last 64 KiB of cleaned output over all sends (to check that a secret never showed up)."""
        return self._seen

    def take_lines(self) -> list[str]:
        """Remove and return the complete lines of `text()`; the unfinished last line stays."""
        head, sep, tail = self._text.rpartition("\n")
        if not sep:
            return []
        self._text = tail
        return [ln.rstrip("\r").rpartition("\r")[2] for ln in head.split("\n")]  # as a screen shows it

    def expect(self, pattern: str, timeout: float = 12) -> bool:
        """Wait until `pattern` (a regex) is in `text()`. After a read only the new part is searched.

        The first check looks at the whole text; later checks start SCAN_WINDOW chars before the old end, so a
        match that a new read completes is found and the work stays proportional to the bytes read. The patterns
        must not rely on `^` or on matches longer than the window.
        """
        rx = re.compile(pattern)
        if rx.search(self._text):
            return True
        end = time.monotonic() + timeout
        while True:
            remaining = end - time.monotonic()
            if remaining <= 0:
                return False
            before = len(self._text)
            if self.pump(min(remaining, 0.05)) and rx.search(self._text, max(0, before - SCAN_WINDOW)):
                return True

    # writing

    def send(self, text: str, wait: float = 0.0) -> None:
        """Type `text`; the text of earlier output is dropped first. Keep reading for `wait` seconds."""
        while self.pump(0):  # what is already there belongs to before this send
            pass
        self._text = ""
        data = text.encode()
        while data:
            data = data[os.write(self.fd, data) :]
        end = time.monotonic() + wait
        while (left := end - time.monotonic()) > 0:
            self.pump(left)

    def resize(self, rows: int, cols: int) -> None:
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    # processes

    def children(self) -> list[int]:
        """Direct children of the zsh (no zombies)."""
        return sorted(pid for pid, (ppid, _g, stat) in _process_table().items() if ppid == self.pid and "Z" not in stat)

    def close(self) -> None:
        """End the zsh and everything below it, stopped jobs included. Safe to call twice."""
        if self._closed:
            return
        self._closed = True
        try:
            self._end_tree()
        finally:
            try:
                os.close(self.fd)
            except OSError:
                pass

    def _end_tree(self) -> None:
        try:
            table = _process_table()
        except (subprocess.SubprocessError, OSError):
            table = {}
        below = _descendants(table, self.pid)
        groups = sorted({table[p][1] for p in below if table[p][1] > 1 and table[p][1] != os.getpgrp()})
        for sig in (signal.SIGHUP, signal.SIGCONT):  # HUP first; a stopped job gets it when it continues
            for g in groups:
                signal_group(g, sig)
            for p in below:
                signal_pid(p, sig)
            signal_pid(self.pid, sig)
        end = time.monotonic() + KILL_WAIT
        while time.monotonic() < end:
            if self._reaped() and not _any_running(below):
                return
            self.pump(0.02)  # read what the shell still writes: a PTY nobody reads can keep it from exiting
        for g in groups:
            signal_group(g, signal.SIGKILL)
        for p in below:
            signal_pid(p, signal.SIGKILL)
        signal_pid(self.pid, signal.SIGKILL)
        end = time.monotonic() + KILL_REAP_WAIT
        while not self._reaped() and time.monotonic() < end:
            self.pump(0.02)

    def _reaped(self) -> bool:
        try:
            done, _status = os.waitpid(self.pid, os.WNOHANG)
        except ChildProcessError:
            return True
        return done == self.pid
