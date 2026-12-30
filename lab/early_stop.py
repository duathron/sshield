"""The null control of J2 (`run.py --repeat N`): a stand-in that stops itself before `ssh` is reported as stopped.

    python3 lab/early_stop.py SSH_CONFIG HOST

It is `fault.py` with one other login, and with `slow_ssh.py` as its `ssh`. Ctrl-Z stops the stand-in in the
signal handler, at once, and not only after `ssh` is reported as stopped. The report for `ssh` then comes after `fg`
and stops the job a second time, or the shell takes the terminal back while `ssh` still works on it. It is not one of
the twelve faults of `matrix.py`.
"""

from __future__ import annotations

import os
import signal
import sys
from pathlib import Path

from fault import Wrapper, _noop


class EarlyStop(Wrapper):
    def __init__(self, config: str, host: str) -> None:
        super().__init__("none", config, host)
        self.ssh = str(Path(__file__).with_name("slow_ssh.py"))

    def stop_at_once(self, _signum: int, _frame: object) -> None:
        self.on_tstp = self.stop_at_once
        self.stop_self()

    def login(self) -> int:
        signal.signal(signal.SIGINT, _noop)
        signal.signal(signal.SIGTSTP, self.stop_at_once)
        pid = os.fork()
        if pid == 0:
            try:
                for sig in (signal.SIGINT, signal.SIGTSTP, signal.SIGTERM, signal.SIGHUP):
                    signal.signal(sig, signal.SIG_DFL)
                os.execv(self.ssh, [self.ssh, *self.master_args()])  # noqa: S606
            finally:
                os._exit(127)
        self.child = pid
        while True:
            _, status = os.waitpid(pid, os.WUNTRACED)
            if not os.WIFSTOPPED(status):
                return status
            self.stop_self()
            os.kill(pid, signal.SIGCONT)  # our own child, not yet waited for


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("usage: early_stop.py SSH_CONFIG HOST", file=sys.stderr)
        sys.exit(2)
    EarlyStop(sys.argv[1], sys.argv[2]).run()
