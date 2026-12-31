#!/usr/bin/env python3
"""A `ProxyCommand` that delays: a link with a given round trip time. Python 3.12+, standard library only.

    python3 lab/delay_proxy.py RTT_SECONDS -- COMMAND [ARGS...]

It starts COMMAND (the way to the host, for example `docker exec -i NAME sshd -i`) and passes the bytes in both
directions, each chunk RTT/2 later than it came. Order is kept and the bandwidth is not limited: this is the delay of a
line, as `tc netem delay` makes it. The end of the input and the end of COMMAND are passed on after the same delay; the
exit status is the one of COMMAND. SIGTERM and SIGHUP end COMMAND.
"""

from __future__ import annotations

import os
import queue
import signal
import subprocess
import sys
import threading
import time


def pump(read_fd: int, write_fd: int, half: float, done: threading.Event | None = None) -> None:
    """Read from `read_fd` and write to `write_fd` `half` seconds after each read; at the end close `write_fd`."""
    chunks: queue.Queue[tuple[float, bytes | None]] = queue.Queue()

    def reader() -> None:
        while True:
            try:
                data = os.read(read_fd, 65536)
            except OSError:
                data = b""
            chunks.put((time.monotonic() + half, data or None))
            if not data:
                return

    threading.Thread(target=reader, daemon=True).start()
    while True:
        due, data = chunks.get()
        wait = due - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        if data is None:
            break
        try:
            while data:
                data = data[os.write(write_fd, data) :]
        except OSError:
            break
    if done is not None:
        done.set()
    try:
        os.close(write_fd)
    except OSError:
        pass


def main(argv: list[str]) -> int:
    if len(argv) < 3 or argv[1] != "--":
        print("usage: delay_proxy.py RTT_SECONDS -- COMMAND [ARGS...]", file=sys.stderr)
        return 2
    half = float(argv[0]) / 2
    child = subprocess.Popen(argv[2:], stdin=subprocess.PIPE, stdout=subprocess.PIPE)  # noqa: S603
    assert child.stdin is not None
    assert child.stdout is not None

    def stop(_signum: int, _frame: object) -> None:
        child.terminate()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGHUP, stop)
    out_done = threading.Event()
    threading.Thread(target=pump, args=(0, child.stdin.fileno(), half), daemon=True).start()
    out = threading.Thread(target=pump, args=(child.stdout.fileno(), 1, half, out_done), daemon=True)
    out.start()
    code = child.wait()
    out_done.wait(timeout=5 + half)
    return code if code >= 0 else 128 - code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
