#!/usr/bin/env python3
"""A stand-in for `ssh` for the null control of J2: an `ssh` that is slow to stop. Python 3.12+, standard library only.

At its passphrase prompt it does what `ssh` does on Ctrl-Z: it puts the terminal back and then stops itself. Between
the two it waits SLOW seconds, so that a wrapper which stops before `ssh` has stopped is found out in every run and not
only now and then: `fg` arrives before the stop, and `ssh` stops after it. When it goes on it asks again. The login
(`-fN`) is that prompt; the session is a prompt line `remote-bash# ` that ends on any line. `-G` and `-O` succeed.
"""

from __future__ import annotations

import os
import signal
import sys
import termios
import time

SLOW = 1.0


def ask() -> None:
    saved = termios.tcgetattr(0)
    quiet = termios.tcgetattr(0)
    quiet[3] &= ~termios.ECHO

    def prompt() -> None:
        termios.tcsetattr(0, termios.TCSAFLUSH, quiet)
        os.write(1, b"Enter passphrase: ")

    def stop(_signum: int, _frame: object) -> None:
        termios.tcsetattr(0, termios.TCSADRAIN, saved)
        time.sleep(SLOW)
        signal.signal(signal.SIGTSTP, signal.SIG_DFL)
        os.kill(os.getpid(), signal.SIGTSTP)  # returns when we are continued
        signal.signal(signal.SIGTSTP, stop)
        prompt()

    signal.signal(signal.SIGTSTP, stop)
    prompt()
    try:
        os.read(0, 4096)
    finally:
        termios.tcsetattr(0, termios.TCSADRAIN, saved)
        os.write(1, b"\n")


def main(argv: list[str]) -> int:
    if "-G" in argv or "-O" in argv:
        return 0
    if "-M" in argv or "-fN" in argv:  # the login of `shld`, or of `fault.py`
        ask()
        return 0
    os.write(1, b"remote-bash# ")
    os.read(0, 4096)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
