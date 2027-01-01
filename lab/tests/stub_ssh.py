"""A stand-in for `ssh` for the tests of the PTY layer (test_session.py). Python 3.12+, standard library only.

`shld` finds it as `ssh` in PATH. What it does comes from the environment: STUB_MODE, STUB_ARG, STUB_DIR (a directory
of the test, for the files it writes). STUB_IGNORE is a comma-separated list of signal numbers that it ignores from the
start. Like ssh with a terminal it puts its standard input in raw mode first.

Modes:
  report     write who it is (pids, groups, session, open descriptors, arguments) to report.json, print UP, wait for `q`
  exit       end with the status STUB_ARG
  die        end by the signal STUB_ARG
  signals    catch SIGTERM, SIGHUP, SIGQUIT, write `got-TERM` / `got-HUP` / `got-QUIT`, end with status 0 (a clean end)
  quit-default  as `signals`, but SIGQUIT keeps its default action (a core file, if the limit allows one)
  stop       print UP, stop itself (SIGSTOP) when it reads `s`, print `CONT rows cols` when it is continued, end on `q`
  echo       print UP, write every byte it reads as hex to typed.hex, end on `q`, end by SIGUSR1 on `k`
  flood      print UP, write lines without end, write `got-ctrl-c` and end when it reads 0x03
  late       print UP, print a line after 1 s, end with status 0 after STUB_ARG more seconds (never reads its input)
  deaf       print UP, never read the input, end after STUB_ARG seconds (default 30)
  burst      write STUB_ARG bytes (see `burst_data`), end at once

The session call carries the start command of the tool (`exec sh -c '...'`), and the stand-in plays the host that runs
it
before the mode starts: STUB_HOST says how. `play` (default): `RDY`, reads the payload, `ACK`, the `UP` mark of the
rc; the
command is written to `session-command` and the payload to `session-payload` in STUB_DIR. `silent`: says nothing about
it
(a host that never answers). `no:REASON`: says `NO:REASON`. `noack`: `RDY`, reads the payload, no `ACK`. `late:SECONDS`:
waits, then plays. `exit255`: ends with 255 before `RDY`, as a host that refuses the command does. `exec` or
`exec:USER`: the host is real: the command runs in `sh -c`, as USER if there is one (the lab container, which is
root), on the terminal of the stand-in; the tests of `shsu` talk to a real bash and a real `sudo` this way. The
environment of the host comes from STUB_HOST_ENV (`NAME=value`, separated by a line break); `HOME`, `USER`, `LOGNAME`
and `SHELL` are of USER.

A call with `-G` (the tool asks for the configuration before it opens a session) is answered first, in every mode: the
call is appended to `g-calls` in STUB_DIR, STUB_G_STDERR goes to stderr, the text of the file STUB_G_OUTPUT to stdout,
and the status is STUB_G_STATUS (default 0). STUB_G_HANG (seconds) first starts a child that sleeps so long and
waits for it (the pids are written to `g-pids`); STUB_G_TTY first reads a line from /dev/tty (`g-asking` says that
it waits, the line goes to `g-tty-line`).

The other calls around a session are answered too, in every mode: the login (`-fN`) is appended to `login-calls` and
does what STUB_LOGIN says (see `login`; by default it ends with status 0), `-O check` ends with STUB_CHECK (default 0),
`-O exit` with status 0 (`-O check` ends with STUB_CHECK_AFTER_SESSION instead, once a session call was made, if that
is set). Both write `check-called` / `exit-called` first; STUB_CHECK_HANG and STUB_EXIT_HANG (seconds)
hold the answer back, and `exit-done` is written only when `-O exit` was allowed to finish. The modes are what the
session call does. With STUB_SOCKET the login leaves a socket at the control path: the tool has a connection to end.
"""

from __future__ import annotations

import base64
import contextlib
import fcntl
import json
import os
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import time
import tty
from pathlib import Path


def burst_data(n: int) -> bytes:
    """The bytes of the mode `burst`: a pattern that shows a lost, doubled or moved byte."""
    return bytes(((i * 7) + (i // 251)) % 256 for i in range(n))


def write_all(fd: int, data: bytes) -> None:
    while data:
        data = data[os.write(fd, data) :]


def size() -> tuple[int, int]:
    rows, cols, _, _ = struct.unpack("HHHH", fcntl.ioctl(0, termios.TIOCGWINSZ, b"\0" * 8))
    return rows, cols


def open_fds() -> list[int]:
    found = []
    for fd in range(3, 256):
        try:
            fcntl.fcntl(fd, fcntl.F_GETFD)
        except OSError:
            continue
        found.append(fd)
    return found


def report(directory: Path) -> None:
    info = {
        "pid": os.getpid(),
        "ppid": os.getppid(),
        "pgid": os.getpgrp(),
        "sid": os.getsid(0),
        "tcpgrp": os.tcgetpgrp(0),
        "fds": open_fds(),
        "argv": sys.argv[1:],
        "term": os.environ.get("TERM"),
        "env_marker": os.environ.get("SHLD_TEST_MARKER"),
        "is_tty": [os.isatty(fd) for fd in (0, 1, 2)],
        "blocked": sorted(
            int(sig)
            for sig in signal.pthread_sigmask(signal.SIG_BLOCK, [])
            if sig in (signal.SIGHUP, signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGTSTP, signal.SIGWINCH)
        ),
        "ignored": sorted(
            int(sig)
            for sig in (
                signal.SIGHUP,
                signal.SIGINT,
                signal.SIGQUIT,
                signal.SIGTERM,
                signal.SIGTSTP,
                signal.SIGWINCH,
                signal.SIGCHLD,
            )
            if signal.getsignal(sig) == signal.SIG_IGN
        ),
    }
    (directory / "report.json").write_text(json.dumps(info))


def read_byte() -> bytes:
    return os.read(0, 1)


def answer_g(directory: Path) -> int:
    with (directory / "g-calls").open("a") as calls:
        calls.write(json.dumps(sys.argv[1:]) + "\n")
    sys.stderr.write(os.environ.get("STUB_G_STDERR", ""))
    if hang := os.environ.get("STUB_G_HANG"):
        # Like a `Match exec` command of the configuration: a child that lives as long as this call does.
        child = subprocess.Popen(["sleep", hang])  # noqa: S603, S607
        (directory / "g-pids").write_text(f"{os.getpid()} {child.pid}\n")
        child.wait()
    if os.environ.get("STUB_G_TTY"):
        # Like a `Match exec` command that asks the user: it reads a line from the terminal itself, not from stdin.
        (directory / "g-asking").write_text("1")
        with Path("/dev/tty").open() as tty_in:
            (directory / "g-tty-line").write_text(tty_in.readline())
    given = os.environ.get("STUB_G_OUTPUT")
    if given:
        sys.stdout.write(Path(given).read_text())
    sys.stdout.flush()
    return int(os.environ.get("STUB_G_STATUS", "0"))


def login(directory: Path) -> int:
    """STUB_LOGIN: empty (success), `exit:N`, `die:SIG`, or `wait` (as at a prompt, until SIGTERM or SIGHUP)."""
    (directory / "login-term").write_text(os.environ.get("TERM", ""))
    blocked = signal.pthread_sigmask(signal.SIG_BLOCK, [])
    (directory / "login-blocked").write_text(
        json.dumps(sorted(int(sig) for sig in blocked if int(sig) in (1, 2, 3, 15, 20, 28)))
    )
    if os.environ.get("STUB_SOCKET"):  # a shared connection that the tool must end with `-O exit`
        import socket

        socket.socket(socket.AF_UNIX).bind(sys.argv[sys.argv.index("-S") + 1])
    what, _, number = os.environ.get("STUB_LOGIN", "").partition(":")
    if what == "exit":
        return int(number)
    if what == "die":
        signal.signal(int(number), signal.SIG_DFL)
        os.kill(os.getpid(), int(number))
        time.sleep(5)
        return 99
    if what == "wait":
        got: list[int] = []
        signal.signal(signal.SIGTERM, lambda signum, _frame: got.append(signum))
        signal.signal(signal.SIGHUP, lambda signum, _frame: got.append(signum))
        write_all(1, b"PROMPT")
        end = time.monotonic() + 20
        while not got and time.monotonic() < end:
            time.sleep(0.02)
        for signum in got[:1]:
            (directory / f"login-got-{signal.Signals(signum).name[3:]}").write_text("1")
        return 1
    return 0


def control(directory: Path, request: str) -> int:
    """`-O check` and `-O exit`: `<request>-called` is written first. STUB_CHECK_HANG / STUB_EXIT_HANG (seconds)
    hold the answer back. `exit-done` is written only when the call was not cut short."""
    (directory / f"{request}-called").write_text("1")
    with (directory / "control-calls").open("a") as calls:  # every call, in order: a second `-O exit` shows
        calls.write(request + "\n")
    time.sleep(float(os.environ.get(f"STUB_{request.upper()}_HANG", "0")))
    if request == "exit":
        (directory / "exit-done").write_text("1")
        return 0
    if (directory / "session-calls").exists() and "STUB_CHECK_AFTER_SESSION" in os.environ:
        return int(os.environ["STUB_CHECK_AFTER_SESSION"])  # the connection is gone once the session was started
    return int(os.environ.get("STUB_CHECK", "0"))


def start_command() -> str | None:
    """The start command of the tool, if this is the session call (`-t -- host exec sh -c '...'`)."""
    last = sys.argv[-1] if len(sys.argv) > 1 else ""
    return last if last.startswith("exec sh -c '") and "-t" in sys.argv[1:] else None


def raw() -> None:
    """Raw mode, without throwing away what is already typed: `tty.setraw` would (TCSAFLUSH), and the keys that the
    tool held back come right behind the answer to the handshake."""
    tty.setraw(0, termios.TCSANOW)


def read_exactly(n: int) -> bytes:
    data = b""
    while len(data) < n:
        got = os.read(0, n - len(data))
        if not got:
            break
        data += got
    return data


def exec_host(command: str, user: str) -> None:
    """The host is real: `sh -c <command>` in place of this process, as `user` if there is one."""
    import pwd

    entry = pwd.getpwnam(user) if user else pwd.getpwuid(os.getuid())
    env = {
        "HOME": entry.pw_dir,
        "USER": entry.pw_name,
        "LOGNAME": entry.pw_name,
        "SHELL": "/bin/sh",
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "TERM": os.environ.get("TERM", "xterm"),
        "LANG": "C.UTF-8",
        "SSH_CONNECTION": "192.0.2.1 50000 192.0.2.2 22",
    }
    for line in os.environ.get("STUB_HOST_ENV", "").split("\n"):
        name, found, value = line.partition("=")
        if found:
            env[name] = value
    for name in [n for n, v in env.items() if v == "\0unset"]:
        del env[name]
    if user and os.geteuid() == 0:
        os.initgroups(entry.pw_name, entry.pw_gid)
        os.setgid(entry.pw_gid)
        os.setuid(entry.pw_uid)
    os.chdir(entry.pw_dir)
    os.execve("/bin/sh", ["sh", "-c", command], env)  # noqa: S606


def play_host(directory: Path, command: str) -> int | None:
    """What the host does with the start command. An exit status, if the host ends the call."""
    how, _, arg = os.environ.get("STUB_HOST", "play").partition(":")
    (directory / "session-command").write_text(command)
    if how == "exec":
        exec_host(command, arg)
    if how == "silent":
        return None
    if how == "exit255":
        return 255
    found = re.search(r"SHD:([0-9a-f]{32}):", command)
    length = re.search(r"head -c ([0-9]+)", command)
    if not found or not length:
        return None
    ready = found.group(1)
    raw()
    if how == "no":
        write_all(1, f"\x01SHD:{ready}:NO:{arg}\x01".encode())
        return None
    if how == "late":
        time.sleep(float(arg))
    write_all(1, f"\x01SHD:{ready}:RDY\x01".encode())
    payload = read_exactly(int(length.group(1)))
    (directory / "session-payload").write_bytes(payload)
    if how == "noack":
        return None
    text = base64.b64decode(payload).decode("ascii").rstrip("\n")
    write_all(1, f"\x01SHD:{ready}:ACK:{len(text)}\x01".encode())
    mark = re.search(r"^__shld_m=([0-9a-f]{32})$", text, re.MULTILINE)
    if mark:
        write_all(1, f"\x1b]7711;{mark.group(1)};UP\x07".encode())
    return None


def main() -> int:
    mode = os.environ.get("STUB_MODE", "exit")
    arg = os.environ.get("STUB_ARG", "")
    directory = Path(os.environ.get("STUB_DIR", "."))
    if "-G" in sys.argv[1:]:
        return answer_g(directory)
    if sys.argv[1:] == ["-V"] and not os.isatty(1):  # asked for by the record (no terminal); `shld -V` has one
        sys.stderr.write("OpenSSH_stub, for tests\n")
        return 0
    if sys.argv[1:4] == ["-F", "/dev/null", "-S"]:  # the tool's own `-O check` and `-O exit`
        return control(directory, "check" if "check" in sys.argv else "exit")
    if sys.argv[1:3] == ["-M", "-S"]:
        with (directory / "login-calls").open("a") as calls:
            calls.write(json.dumps(sys.argv[1:]) + "\n")
        return login(directory)
    for number in filter(None, os.environ.get("STUB_IGNORE", "").split(",")):
        signal.signal(int(number), signal.SIG_IGN)  # what `nohup` or a shell would have left
    with contextlib.suppress(OSError), (directory / "session-calls").open("a") as calls:  # every session call
        calls.write(json.dumps(sys.argv[1:]) + "\n")
    command = start_command()
    if command is not None and (ended := play_host(directory, command)) is not None:
        return ended
    if mode == "exit":
        return int(arg)
    if mode == "die":
        if int(arg) not in (signal.SIGKILL, signal.SIGSTOP):  # these two cannot be set at all
            signal.signal(int(arg), signal.SIG_DFL)
        os.kill(os.getpid(), int(arg))
        time.sleep(5)
        return 99
    if mode == "burst":
        raw()
        write_all(1, burst_data(int(arg)))
        return 0

    raw()
    if mode in ("signals", "quit-default"):
        done = False

        def on_signal(signum: int, _frame: object) -> None:
            nonlocal done
            (directory / f"got-{signal.Signals(signum).name[3:]}").write_text("1")
            done = True

        signal.signal(signal.SIGTERM, on_signal)
        signal.signal(signal.SIGHUP, on_signal)
        if mode == "signals":  # `quit-default` leaves SIGQUIT alone: like `ssh` over a shared connection, it dumps core
            signal.signal(signal.SIGQUIT, on_signal)
        write_all(1, b"UP")
        while not done:
            time.sleep(0.05)
        return 0
    if mode == "stop":

        def on_cont(_signum: int, _frame: object) -> None:
            rows, cols = size()
            write_all(1, f"CONT {rows} {cols}\n".encode())

        signal.signal(signal.SIGCONT, on_cont)
    if mode == "report":
        report(directory)
    if mode == "flood":
        return flood(directory)
    if mode == "late":
        write_all(1, b"UP")
        time.sleep(1)
        write_all(1, b"late output\n")
        time.sleep(float(arg or 2))
        return 0
    if mode == "deaf":  # never reads its input: the PTY fills up
        write_all(1, b"UP")
        time.sleep(float(arg or 30))
        return 0
    write_all(1, b"UP")
    typed = (directory / "typed.hex").open("a") if mode == "echo" else None
    while True:
        b = read_byte()
        if not b or b == b"q":
            return 0
        if typed:
            typed.write(b.hex() + "\n")
            typed.flush()
        if mode == "stop" and b == b"s":
            os.kill(os.getpid(), signal.SIGSTOP)
        if mode == "echo" and b == b"k":
            os.kill(os.getpid(), signal.SIGUSR1)


def flood(directory: Path) -> int:
    line = (b"x" * 78) + b"\n"
    write_all(1, b"UP")
    os.set_blocking(1, False)  # the terminal may be full: a write must never hold up the reading of the keyboard
    while True:
        want_write = [1]
        readable, writable, _ = select.select([0], want_write, [], 5)
        if readable and read_byte() == b"\x03":
            (directory / "got-ctrl-c").write_text("1")
            return 0
        if writable:
            try:
                os.write(1, line * 64)
            except BlockingIOError:
                pass


if __name__ == "__main__":
    sys.exit(main())
