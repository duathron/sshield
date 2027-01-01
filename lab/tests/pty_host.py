"""A program in a PTY, and the start command and payload of the product run by a real shell in it. The stand-in for
`ssh` (stub_ssh.py) plays the host for the product once and writes down what it was given; after that the tests play
the host themselves: they run the command with a shell of their choice (`<shell> -c <command>`, as `sshd` starts it).

`SHLD_RC_IMAGE` names a Docker image with another bash (`bash:4.2`, `bash:5.1`): a `Host` with `image=IMAGE` then runs
its program in a container of that image, without a network, and the files that the test names are shared with it.
"""

from __future__ import annotations

import base64
import fcntl
import os
import pty
import re
import select
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import termios
import time
from dataclasses import dataclass
from pathlib import Path

import cases
import pytest

HERE = Path(__file__).resolve().parent
STUB = HERE / "stub_ssh.py"
IN_CONTAINER = Path("/.dockerenv").exists()
IMAGE = os.environ.get("SHLD_RC_IMAGE") or None
CLEAN_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
# The end of the prompt of the tool: the arrow (UTF-8) or `>`, the reset of the colour if there is one, a space.
PROMPT = rb"(?:\xe2\x9d\xaf|>)(?:\x1b\[0m)? "
_CSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]|\x1b\](?:133|7711);[^\x07]*\x07")  # control sequences, marks and messages
_counter = [0]


@dataclass
class Case:
    command: str
    payload: bytes
    part: str
    ready: str
    mark: str
    decoded_len: int

    @property
    def session(self) -> str:
        found = re.search(r"SSHIELD_SESSION=([0-9a-f]{32});", self.command)
        assert found, self.command
        return found.group(1)

    @property
    def rdy(self) -> bytes:
        return f"\x01SHD:{self.ready}:RDY\x01".encode()

    @property
    def up(self) -> bytes:
        return f"\x1b]7711;{self.mark};UP\x07".encode()

    @property
    def text(self) -> str:
        """What the host decodes: the head of assignments and the rc."""
        return base64.b64decode(self.payload).decode("ascii")


def container_argv(
    argv: list[str], env: dict[str, str], cwd: Path, image: str, share: list[Path], unprivileged: bool = False
) -> list[str]:
    """`argv` in a container of `image`: no network, the files of `share` at the same path, the environment given."""
    _counter[0] += 1
    # `--init`: the shell is not process 1 (which ignores a signal that it does not handle itself, such as the SIGHUP
    # that bash sends itself after it has saved its history)
    name = f"{os.environ.get('SHLD_RC_NAME', 't2-rc')}-{os.getpid()}-{_counter[0]}"
    out = ["docker", "run", "--rm", "-it", "--init", "--network", "none", "--name", name]
    if unprivileged:
        out += ["--user", "1000:1000"]
    for path in share:
        out += ["-v", f"{path}:{path}"]
    out += ["-w", str(cwd)]
    for name, value in env.items():
        out += ["-e", f"{name}={value}"]
    return [*out, image, *argv]


class Host:
    """A program in a PTY of its own, read by the test. `close` ends it by its pid."""

    def __init__(
        self,
        argv: list[str],
        env: dict[str, str],
        cwd: Path,
        *,
        image: str | None = None,
        share: list[Path] | None = None,
        rows: int | None = None,
        cols: int | None = None,
        unprivileged: bool = False,
    ):
        """`unprivileged`: the program does not run as root (in a container of `image`: as user 1000; in the lab
        container, which is root: through `setpriv`; on a Mac the test already runs as a normal user)."""
        if image:
            argv = container_argv(argv, env, cwd, image, share or [cwd], unprivileged)
            env = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], "TERM": "xterm"}
        elif unprivileged and os.geteuid() == 0:
            argv = ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", *argv]
        self.container = argv[argv.index("--name") + 1] if image else None
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            try:
                if rows and cols:
                    fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
                os.chdir(cwd)
                os.execvpe(argv[0], argv, env)  # noqa: S606
            finally:
                os._exit(127)
        self.buf = b""
        self.pos = 0
        self.eof = False
        self.status: int | None = None

    def __enter__(self) -> Host:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _fill(self, timeout: float) -> None:
        if select.select([self.fd], [], [], timeout)[0]:
            try:
                data = os.read(self.fd, 65536)
            except OSError:
                data = b""
            if data:
                self.buf += data
            else:
                self.eof = True

    def expect(self, needle: bytes, timeout: float = 10.0) -> bytes:
        """The output from the last match up to the end of `needle`."""
        end = time.monotonic() + timeout
        while True:
            at = self.buf.find(needle, self.pos)
            if at >= 0:
                got = self.buf[self.pos : at + len(needle)]
                self.pos = at + len(needle)
                return got
            if self.eof or time.monotonic() > end:
                raise AssertionError(f"{needle!r} not seen (eof={self.eof}); the output was {self.buf[self.pos :]!r}")
            self._fill(0.1)

    def expect_re(self, pattern: bytes, timeout: float = 10.0) -> re.Match[bytes]:
        end = time.monotonic() + timeout
        while True:
            found = re.compile(pattern).search(self.buf, self.pos)
            if found:
                self.pos = found.end()
                return found
            if self.eof or time.monotonic() > end:
                raise AssertionError(f"{pattern!r} not seen (eof={self.eof}); the output was {self.buf[self.pos :]!r}")
            self._fill(0.1)

    def settle(self, quiet: float = 0.4, limit: float = 5.0) -> None:
        """Read until nothing came for `quiet` seconds."""
        end = time.monotonic() + limit
        last = time.monotonic()
        while time.monotonic() < end and time.monotonic() - last < quiet:
            before = len(self.buf)
            self._fill(0.05)
            if len(self.buf) != before:
                last = time.monotonic()

    def send(self, data: bytes) -> None:
        while data:
            data = data[os.write(self.fd, data) :]

    def finish(self, timeout: float = 10.0) -> int:
        """Read to the end of the output and return the exit status (`-n` for the signal `n`)."""
        end = time.monotonic() + timeout
        while not self.eof and time.monotonic() < end:
            self._fill(0.1)
        assert self.eof, f"the program did not end; the output was {self.buf[self.pos :]!r}"
        _, raw = os.waitpid(self.pid, 0)
        self.status = os.waitstatus_to_exitcode(raw)
        return self.status

    def output(self) -> bytes:
        return self.buf

    def close(self) -> None:
        if self.status is None:
            try:
                os.kill(self.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            # The terminal goes first: on macOS a killed session leader can stay in the kernel while its terminal is
            # still open and unread (measured: the wait below ran into the 30 s limit of the test, and its message hid
            # the failure that led here).
            self._close_fd()
            try:
                os.waitpid(self.pid, 0)
            except ChildProcessError:
                pass
            self.status = -9
        if self.container:  # killing the client of `docker run` does not stop the container
            subprocess.run(  # noqa: S603
                ["docker", "stop", "-t", "1", self.container],  # noqa: S607
                capture_output=True,
                timeout=60,
                check=False,
            )
        self._close_fd()

    def _close_fd(self) -> None:
        """Once only: a second close could end a descriptor that another file got in the meantime."""
        if self.fd >= 0:
            fd, self.fd = self.fd, -1
            try:
                os.close(fd)
            except OSError:
                pass


def read_capture(directory: Path) -> Case:
    command = (directory / "session-command").read_text()
    payload = (directory / "session-payload").read_bytes()
    text = base64.b64decode(payload).decode("ascii")
    ready = re.search(r"SHD:([0-9a-f]{32}):RDY", command)
    mark = re.search(r"^__shld_m=([0-9a-f]{32})$", text, re.MULTILINE)
    quoted = re.search(r'bash --norc -c "(.*)"; fi; fi; fi;', command)
    assert ready and mark and quoted, command
    return Case(
        command=command,
        payload=payload,
        # What `sh` makes of the double quotes: the part as bash gets it.
        part=re.sub(r'\\([\\"$`])', r"\1", quoted.group(1)),
        ready=ready.group(1),
        mark=mark.group(1),
        decoded_len=len(text.rstrip("\n")),
    )


def capture(directory: Path, options: list[str], extra_env: dict[str, str] | None = None) -> Case:
    """Run the product with the stand-in for `ssh` in `directory` (new, empty); the command and the payload are what
    the stand-in saw. `extra_env` changes the environment of the tool (`COLORTERM`, `NO_COLOR`)."""
    directory.mkdir()
    bin_dir = directory / "bin"
    bin_dir.mkdir()
    ssh = bin_dir / "ssh"
    ssh.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(str(STUB))} "$@"\n')
    ssh.chmod(0o755)
    env = {
        "PATH": f"{bin_dir}{os.pathsep}/usr/bin:/bin",
        "STUB_MODE": "exit",
        "STUB_ARG": "0",
        "STUB_DIR": str(directory),
        "HOME": str(directory),
        "TMPDIR": str(directory),
        "TERM": "xterm",
        "COLORTERM": "truecolor",
    }
    env.update(extra_env or {})
    env = {name: value for name, value in env.items() if value is not None}
    argv = [str(cases.shld_binary()), "-F", str(directory / "config"), *options, "lab"]
    with Host(argv, env, directory) as host:
        host.finish(timeout=30)
        assert host.status == 0, host.output()
    return read_capture(directory)


def host_env(tmp: Path, shell: str, path: str | None = None, **extra: str) -> dict[str, str]:
    for name in ("home", "tmp"):
        (tmp / name).mkdir(exist_ok=True)
    env = {
        "HOME": str(tmp / "home"),
        "PATH": path if path is not None else os.environ["PATH"],
        "TERM": "xterm",
        "SHELL": shell,
        "USER": "lab",
        "LOGNAME": "lab",
        "LANG": "C",
        "SSH_CONNECTION": "192.0.2.1 50000 192.0.2.2 22",
        "TMPDIR": str(tmp / "tmp"),
    }
    env.update(extra)
    return env


def needs_login_shell(name: str) -> str:
    if IMAGE:  # the shell is the one of the image: `sh` is found by name there
        return name
    found = shutil.which(name)
    if found is None:
        assert not IN_CONTAINER, f"{name} is not installed in the lab container (lab/Dockerfile)"
        pytest.skip(f"{name} is not installed here")
    return found


def answer(host: Host, case: Case, payload: bytes | None = None, timeout: float = 10.0) -> re.Match[bytes]:
    """Answer `RDY` with the payload and read `ACK`; returns the match, group 1 is the length."""
    data = case.payload if payload is None else payload
    host.expect(case.rdy, timeout)
    for i in range(0, len(data), 1024):
        host.send(data[i : i + 1024])
    return host.expect_re(rb"\x01SHD:" + case.ready.encode() + rb":ACK:([0-9]+)\x01", timeout)


def start(host: Host, case: Case, payload: bytes | None = None, timeout: float = 10.0, prompt: bytes = PROMPT) -> int:
    """Answer `RDY` with the payload; return the length from `ACK`. Ends at the first prompt of the shell (`prompt`,
    a pattern: the prompt of the tool unless the test gives the shell another one)."""
    ack = answer(host, case, payload, timeout)
    host.expect(case.up, timeout)
    host.expect_re(prompt, timeout)
    return int(ack.group(1))


def clean(data: bytes) -> str:
    return _CSI.sub(b"", data).decode(errors="replace")


def ask_raw(host: Host, line: str, timeout: float = 10.0, prompt: bytes = PROMPT) -> bytes:
    """Type a line into the session; the bytes up to and including the next prompt."""
    host.send(line.encode() + b"\r")
    begin = host.pos
    host.expect_re(prompt, timeout)
    return host.buf[begin : host.pos]


def ask(host: Host, line: str, timeout: float = 10.0, prompt: bytes = PROMPT) -> str:
    """The same, without control sequences."""
    return clean(ask_raw(host, line, timeout, prompt))


def value(host: Host, expression: str, prompt: bytes = PROMPT) -> str:
    """What the shell makes of `expression` (the typed echo has a `$` in it, the answer has not)."""
    found = re.findall(r"<<([^$<>]*)>>", ask(host, f'echo "<<{expression}>>"', prompt=prompt))
    assert found, expression
    return found[-1]


def leave(host: Host) -> None:
    host.send(b"exit 0\r")
    assert host.finish() == 0
