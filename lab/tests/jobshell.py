"""A stand-in for a shell with job control, for test_session.py. Python 3.12+, standard library only.

    jobshell.py REPORT_FD COMMAND_FD [--bg] [--keep FD]... [--ignore SIG]... [--block SIG]... -- PROGRAM [ARG...]

It is the leader of a session whose controlling terminal is its standard input, and it stays alive until the test closes
COMMAND_FD, so the terminal is still there when the job has ended (a terminal is hung up when its session leader ends).
It starts PROGRAM in a process group of its own: the foreground group of the terminal, or with `--bg` NOT the
foreground group (a job that was started with `&`). `--keep FD` passes a descriptor of the test on to the job.
`--ignore SIG` starts it with that signal ignored, `--block SIG` with that signal blocked in its mask (what the
caller leaves for a program that it starts between SIG_BLOCK and SIG_UNBLOCK).

It tells the test over REPORT_FD (one line each): `PID n` (of the job), `STOPPED`, `FG` (after the command below),
`EXIT n` or `SIGNALED n`. The test tells it over COMMAND_FD (one line each): `fg` (give the job the terminal and
continue it), `term` or `kill` (end the job by SIGTERM or SIGKILL).
"""

from __future__ import annotations

import fcntl
import os
import select
import signal
import subprocess
import sys
import termios


def say(fd: int, text: str) -> None:
    os.write(fd, (text + "\n").encode())


def main() -> int:
    report, commands = int(sys.argv[1]), int(sys.argv[2])
    rest = sys.argv[3:]
    separator = rest.index("--")
    options, program = rest[:separator], rest[separator + 1 :]
    background = "--bg" in options
    keep = tuple(int(options[i + 1]) for i, word in enumerate(options) if word == "--keep")
    ignore = tuple(int(options[i + 1]) for i, word in enumerate(options) if word == "--ignore")
    block = {int(options[i + 1]) for i, word in enumerate(options) if word == "--block"}
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    signal.signal(signal.SIGTTOU, signal.SIG_IGN)  # a shell may hand the terminal to a group; the job may not

    def in_the_child() -> None:
        # What a shell does before it runs a job: the group has been made (process_group=0); a foreground job gets the
        # terminal now, before it runs anything. The job must stop for the terminal like any job, so the SIG_IGN that
        # this shell needs for tcsetpgrp is taken back.
        if not background:
            os.tcsetpgrp(0, os.getpid())
        signal.signal(signal.SIGTTOU, signal.SIG_DFL)
        for number in ignore:  # what `nohup` or a shell with `trap '' SIG` leaves for the job
            signal.signal(number, signal.SIG_IGN)
        signal.pthread_sigmask(signal.SIG_SETMASK, block)

    job = subprocess.Popen(program, process_group=0, pass_fds=keep, preexec_fn=in_the_child)  # noqa: S603
    say(report, f"PID {job.pid}")
    pending = b""
    running = True
    while True:
        if running:
            done, status = os.waitpid(job.pid, os.WNOHANG | os.WUNTRACED)
            if done:
                if os.WIFSTOPPED(status):
                    say(report, "STOPPED")
                else:
                    running = False
                    say(
                        report,
                        f"SIGNALED {os.WTERMSIG(status)}"
                        if os.WIFSIGNALED(status)
                        else f"EXIT {os.WEXITSTATUS(status)}",
                    )
        if select.select([commands], [], [], 0.05)[0]:
            data = os.read(commands, 64)
            if not data:  # the test is done with us
                if running:
                    os.kill(job.pid, signal.SIGKILL)
                    os.waitpid(job.pid, 0)
                return 0
            pending += data
        while b"\n" in pending:
            line, _, pending = pending.partition(b"\n")
            if line == b"fg" and running:
                os.tcsetpgrp(0, job.pid)
                os.kill(job.pid, signal.SIGCONT)
                say(report, "FG")
            elif line == b"term" and running:
                os.kill(job.pid, signal.SIGCONT)
                os.kill(job.pid, signal.SIGTERM)
            elif line == b"kill" and running:
                os.kill(job.pid, signal.SIGCONT)
                os.kill(job.pid, signal.SIGKILL)


if __name__ == "__main__":
    sys.exit(main())
