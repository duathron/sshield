"""A stand-in for `ssh` that sits between the real `ssh` and the tool and writes down every byte that `ssh` delivers.

It is found as `ssh` in PATH (the tool takes the first `ssh` that is not itself). The real `ssh` is `TAP_REAL_SSH`, the
copy of its output goes to `TAP_LOG`. A call without `-t` (the login, `-G`, `-O`) is the real `ssh`, run as it is.
The session (`-t`) runs under a PTY of its own, so that `ssh` sees a terminal. Standard library only.
"""

from __future__ import annotations

import fcntl
import os
import pty
import select
import signal
import struct
import sys
import termios
import tty


def copy_size(source: int, target: int) -> None:
    try:
        size = fcntl.ioctl(source, termios.TIOCGWINSZ, struct.pack("HHHH", 0, 0, 0, 0))
        fcntl.ioctl(target, termios.TIOCSWINSZ, size)
    except OSError:
        pass


def main() -> int:
    real = os.environ["TAP_REAL_SSH"]
    args = sys.argv[1:]
    if "-t" not in args:
        os.execv(real, [real, *args])  # noqa: S606
    tty.setraw(0)  # like `ssh`: the terminal it is given (the PTY of the tool) neither echoes nor waits for a line
    pid, master = pty.fork()
    if pid == 0:
        os.execv(real, [real, *args])  # noqa: S606
    copy_size(0, master)
    signal.signal(signal.SIGWINCH, lambda *_: copy_size(0, master))
    log = os.open(os.environ["TAP_LOG"], os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    stdin_open = True
    while True:
        wanted = [master] + ([0] if stdin_open else [])
        try:
            ready = select.select(wanted, [], [], 1.0)[0]
        except InterruptedError:
            continue
        if 0 in ready:
            data = os.read(0, 4096)
            if data:
                os.write(master, data)
            else:
                stdin_open = False
        if master in ready:
            try:
                data = os.read(master, 65536)
            except OSError:
                break
            if not data:
                break
            os.write(log, data)
            while data:
                data = data[os.write(1, data) :]
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status) % 256


if __name__ == "__main__":
    sys.exit(main())
