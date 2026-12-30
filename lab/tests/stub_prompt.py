"""Stand-in for ssh at a passphrase prompt, for the tests of the login cases. Not a test itself.

Like ssh it prints the prompt before it reads, and a key that comes in the first PAUSE seconds after the prompt is
lost. Unlike the real thing the pause is a fixed time that is measured from the arrival of the key, so a test that
sends too early fails every time, not now and then. After the pause: Ctrl-Z stops this process, Ctrl-C ends it by
SIGINT (the shell leaves its loop then), and a line is taken as the passphrase, after which a remote prompt shows
and `exit` ends the program.
"""

import os
import signal
import sys
import termios
import time

PAUSE = 0.3  # seconds after the prompt in which a key is lost; the same value as the settle the cases wait


def _mode(fd: int, *, echo: bool, canonical: bool, signals: bool) -> None:
    attrs = termios.tcgetattr(fd)
    lflag = attrs[3] & ~(termios.ECHO | termios.ICANON | termios.ISIG)
    lflag |= (termios.ECHO if echo else 0) | (termios.ICANON if canonical else 0) | (termios.ISIG if signals else 0)
    attrs[3] = lflag
    attrs[6][termios.VMIN] = 1
    attrs[6][termios.VTIME] = 0
    termios.tcsetattr(fd, termios.TCSANOW, attrs)


def main() -> int:
    fd = 0
    _mode(fd, echo=False, canonical=False, signals=False)  # keys arrive as bytes, none acts as a signal
    shown = time.monotonic()
    os.write(1, b"Enter passphrase for key: ")
    while True:
        key = os.read(fd, 1)
        if time.monotonic() - shown < PAUSE:
            continue  # lost, as in ssh before it reads
        if key == b"\x1a":
            _mode(fd, echo=False, canonical=True, signals=True)
            os.kill(os.getpid(), signal.SIGTSTP)
            break
        if key == b"\x03":
            _mode(fd, echo=True, canonical=True, signals=True)
            os.write(1, b"\r\n")
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            os.kill(os.getpid(), signal.SIGINT)
            return 130
        # any other key is part of the answer: only Ctrl-Z and Ctrl-C are what the cases send
    _mode(fd, echo=False, canonical=True, signals=True)
    sys.stdin.readline()
    os.write(1, b"\r\n")
    _mode(fd, echo=True, canonical=True, signals=True)
    while True:
        os.write(1, b"remote-bash# ")
        if sys.stdin.readline().strip() == "exit":
            return 0


if __name__ == "__main__":
    sys.exit(main())
