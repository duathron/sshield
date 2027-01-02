"""Tests of the PTY layer through the real binary, with a stand-in for `ssh` (stub_ssh.py) and a terminal of our own.

No sshd and no network: `shld` finds the stand-in as `ssh` in PATH. The terminal is a PTY pair that the test holds; the
test is also the "shell" that waits for the tool and sees it stop. Every case that checks a rule has a null control: a
check that is shown to be able to fail, or the same run without the cause.

The binary is `SHLD_BIN` (default `target/debug/shld`); a missing binary is a failure, not a skip.
"""

from __future__ import annotations

import fcntl
import json
import os
import pty
import select
import shlex
import signal
import struct
import subprocess
import sys
import termios
import time
from pathlib import Path

import cases
import pytest
from helpers import (
    below,
    discard_runtime_dirs,
    lab_processes,
    process_table,
    runtime_dirs_in,
    session_words,
    wait_for,
)
from stub_ssh import burst_data

HERE = Path(__file__).resolve().parent
STUB = HERE / "stub_ssh.py"
# The stand-in for `ssh` starts through a shell. Bash keeps a signal that was ignored at its start (dash, the `/bin/sh`
# of Debian, resets an ignored SIGCHLD), so the test of it runs on Linux too.
STUB_SHELL = "/bin/bash" if Path("/bin/bash").exists() else "/bin/sh"
JOBSHELL = HERE / "jobshell.py"
PENDIN = getattr(termios, "PENDIN", 0)
WAIT = 10.0


def shld() -> str:
    binary = cases.shld_binary()
    assert binary.is_file(), f"{binary} is missing: build it (cargo build, or lab/build-linux.sh) or set SHLD_BIN"
    return str(binary)


def _take_terminal() -> None:
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)  # after setsid: our own PTY is the controlling terminal of the tool


def _path_with_stub(directory: Path) -> str:
    bin_dir = directory / "bin"
    bin_dir.mkdir(exist_ok=True)
    ssh = bin_dir / "ssh"
    ssh.write_text(f'#!{STUB_SHELL}\nexec {shlex.quote(sys.executable)} {shlex.quote(str(STUB))} "$@"\n')
    ssh.chmod(0o755)
    return f"{bin_dir}{os.pathsep}/usr/bin:/bin"


def is_raw(attrs: list) -> bool:
    return attrs[3] & (termios.ICANON | termios.ECHO | termios.ISIG) == 0


def same_mode(a: list, b: list) -> bool:
    """The settings that matter, without speed and without the PENDIN bit that the system sets after a change."""
    return a[0] == b[0] and a[1] == b[1] and a[2] == b[2] and a[3] & ~PENDIN == b[3] & ~PENDIN and a[6] == b[6]


class Lines:
    """The lines the job shell reports, in order; `expect` takes the first line that starts with a prefix."""

    def __init__(self, fd: int) -> None:
        self.fd = fd
        self.pending: list[str] = []
        self.text = ""

    def poll(self, timeout: float) -> None:
        if select.select([self.fd], [], [], timeout)[0]:
            self.text += os.read(self.fd, 4096).decode()
            *whole, self.text = self.text.split("\n")
            self.pending += whole

    def take(self, prefixes: tuple[str, ...]) -> str | None:
        for i, line in enumerate(self.pending):
            if line.startswith(prefixes):
                del self.pending[: i + 1]
                return line
        return None


class Session:
    """`shld` in a terminal of our own, started by a stand-in for a shell (jobshell.py) as a foreground job, or, with
    `background`, as a job that was started with `&`. The stand-in for `ssh` is found in PATH."""

    def __init__(
        self,
        directory: Path,
        mode: str,
        arg: object = "",
        *,
        rows=24,
        cols=80,
        pass_fds=(),
        background=False,
        argv: list[str] | None = None,
        env_extra: dict[str, str] | None = None,
        ignore: tuple[int, ...] = (),
        block: tuple[int, ...] = (),
    ):
        """`argv` replaces the command (`shld` or plain `ssh` against the lab sshd, with the real `ssh` found in PATH);
        by default it is `shld` with the stand-in for `ssh`."""
        self.dir = directory
        self.made: set[Path] = set()
        self.master, self.slave = pty.openpty()
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        self.saved = termios.tcgetattr(self.slave)
        env = {
            "PATH": _path_with_stub(directory),
            "STUB_MODE": mode,
            "STUB_ARG": str(arg),
            "STUB_DIR": str(directory),
            "HOME": str(directory),
            "TMPDIR": str(directory),
            "TERM": "xterm",
            "SHLD_TEST_MARKER": "marker-é-1",
        }
        if argv is not None:
            env["PATH"] = os.environ["PATH"]
        env.update(env_extra or {})
        reports_r, reports_w = os.pipe()
        commands_r, self.commands = os.pipe()
        keep = [f for fd in pass_fds for f in ("--keep", str(fd))]
        command = [sys.executable, str(JOBSHELL), str(reports_w), str(commands_r), *(["--bg"] if background else [])]
        command += [
            *(f for sig in ignore for f in ("--ignore", str(int(sig)))),
            *(f for sig in block for f in ("--block", str(int(sig)))),
            *keep,
            "--",
            *(argv or [shld(), "-F", str(directory / "config"), "lab"]),
        ]
        self.shell = subprocess.Popen(  # noqa: S603
            command,
            stdin=self.slave,
            stdout=self.slave,
            stderr=self.slave,
            env=env,
            cwd=directory,
            start_new_session=True,
            pass_fds=(reports_w, commands_r, *pass_fds),
        )
        os.close(reports_w)
        os.close(commands_r)
        self.reports = Lines(reports_r)
        self.received = b""
        self.mark = 0
        self.result: tuple[str, int] | None = None
        line = self.wait_report(("PID",))
        assert line, "the stand-in for the shell did not start the tool"
        self.pid = int(line.split()[1])

    # --- the terminal

    def pump(self, timeout: float = 0.05, size: int = 1 << 16) -> bytes:
        if not select.select([self.master], [], [], timeout)[0]:
            return b""
        try:
            data = os.read(self.master, size)
        except OSError:
            return b""
        self.received += data
        return data

    def expect(self, needle: bytes, timeout: float = WAIT) -> bool:
        """Wait until `needle` appears in what has not been looked at yet; the text up to it is then used up."""
        end = time.monotonic() + timeout
        while True:
            at = self.received.find(needle, self.mark)
            if at >= 0:
                self.mark = at + len(needle)
                return True
            if time.monotonic() >= end:
                return False
            self.pump(min(0.05, max(end - time.monotonic(), 0)))

    def type(self, data: bytes) -> None:
        while data:
            data = data[os.write(self.master, data) :]

    def mode(self) -> list:
        return termios.tcgetattr(self.slave)

    def hangup(self) -> None:
        """The terminal goes away, as when its window is closed: the master side is closed. The stand-in for the shell
        is hung up too (it leads the session), so nothing more is reported."""
        self.note_runtime_dirs()  # while the tool is still there to be looked at
        spare = os.open(os.devnull, os.O_RDONLY)
        os.dup2(spare, self.master)  # closes the master, and keeps the number for `close`
        os.close(spare)
        self.result = ("hung up", 0)

    def resize(self, rows: int, cols: int) -> None:
        fcntl.ioctl(self.master, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    # --- the process

    def wait_report(self, prefixes: tuple[str, ...], timeout: float = WAIT, read_terminal: bool = True) -> str | None:
        end = time.monotonic() + timeout
        while True:
            self.reports.poll(0)
            line = self.reports.take(prefixes)
            if line or time.monotonic() >= end:
                return line
            # One wait for both: a terminal that has something to read is read at once. (Before, the terminal was read
            # once per 20 ms, and the tool writes a blocked flood in pieces of 1 KB: the 256 KB that wait at its limit
            # took 6.8 s to read on a Mac, 260 reads of 26 ms, with the old and the new build alike. That time was the
            # pace of this loop, and any slower timer made it longer.)
            wanted = [self.reports.fd, self.master] if read_terminal else [self.reports.fd]
            ready = select.select(wanted, [], [], 0.02)[0]
            if self.reports.fd in ready:
                self.reports.poll(0)
            if self.master in ready and not self.pump(0):
                time.sleep(0.005)  # the terminal is at its end (the tool is gone): no spinning until the report comes

    def status(self, timeout: float = WAIT, read_terminal: bool = True) -> tuple[str, int] | None:
        """The next change of the tool as the shell sees it: ("stopped", 0), ("exited", code) or ("signaled", sig).
        `read_terminal=False` leaves the terminal unread, for the tests of a terminal that is slow."""
        if self.result:
            return self.result
        line = self.wait_report(("STOPPED", "EXIT", "SIGNALED"), timeout, read_terminal)
        if line is None:
            return None
        word, _, number = line.partition(" ")
        if word == "STOPPED":
            return "stopped", 0
        self.result = ("exited" if word == "EXIT" else "signaled", int(number))
        return self.result

    def end(self, timeout: float = WAIT) -> tuple[str, int] | None:
        return self.status(timeout)

    def fg(self) -> None:
        """What the shell does for `fg`: the terminal to the job, then SIGCONT."""
        os.write(self.commands, b"fg\n")
        assert self.wait_report(("FG",)), "the shell did not bring the job to the foreground"

    def note_runtime_dirs(self) -> None:
        """Which runtime directories the tool of this session uses: read from the calls of its own `ssh`."""
        calls = self.dir / "login-calls"
        if calls.exists():
            self.made |= runtime_dirs_in(calls.read_text())
        family = below(self.pid)
        for pid, (_ppid, _stat, command) in process_table().items():
            if pid in family:
                self.made |= runtime_dirs_in(command)

    def send(self, sig: int) -> None:
        assert self.pid > 1
        self.note_runtime_dirs()
        os.kill(self.pid, sig)  # the process the shell stand-in started for this test

    def close(self) -> None:
        if self.result is None:
            self.note_runtime_dirs()
            os.write(self.commands, b"term\n")  # the way a user ends it; SIGKILL below only if that did not work
            if self.wait_report(("EXIT", "SIGNALED"), 5) is None:
                os.write(self.commands, b"kill\n")
        os.close(self.commands)  # the shell stand-in ends the job if it is still there, then ends
        # Keep reading the terminal while they go: on macOS a process cannot finish exiting while output for its
        # terminal sits unread.
        end = time.monotonic() + WAIT
        while self.shell.poll() is None and time.monotonic() < end:
            self.pump(0.02)
            self.reports.poll(0)
        assert self.shell.poll() is not None, "the shell stand-in did not end"
        os.close(self.master)
        os.close(self.slave)
        os.close(self.reports.fd)
        self.note_runtime_dirs()
        discard_runtime_dirs(self.made)
        assert wait_for(lambda: not lab_processes(self.dir), 8), f"left behind: {lab_processes(self.dir)}"

    def __enter__(self) -> Session:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def session_up(s: Session) -> None:
    assert s.expect(b"UP"), s.received


# --- rule 1: three processes, in three groups; rule 7: no descriptor leaks into ssh


def layout_problems(info: dict) -> list[str]:
    """What is wrong with the process layout: main in the user's group, the monitor leader of the session of the PTY,
    ssh in a group of its own that is the foreground group of the PTY."""
    problems = []
    if info["mon_pid"] != info["ssh_ppid"]:
        problems.append("ssh is not a child of the monitor")
    if info["mon_ppid"] != info["main_pid"]:
        problems.append("the monitor is not a child of the main process")
    if info["main_pgid"] != info["main_pid"]:
        problems.append("the main process left its own process group")
    if info["mon_pgid"] == info["main_pgid"]:
        problems.append("the monitor is in the group of the main process")
    if info["mon_sid"] != info["mon_pid"]:
        problems.append("the monitor is not a session leader")
    if info["mon_sid"] == info["main_sid"]:
        problems.append("the monitor is in the session of the main process")
    if info["ssh_pgid"] != info["ssh_pid"]:
        problems.append("ssh is not the leader of a group of its own")
    if info["ssh_pgid"] in (info["mon_pgid"], info["main_pgid"]):
        problems.append("ssh shares a group with the monitor or the main process")
    if info["ssh_sid"] != info["mon_pid"]:
        problems.append("ssh is not in the session of the monitor")
    if info["ssh_tcpgrp"] != info["ssh_pgid"]:
        problems.append("the group of ssh is not the foreground group of its terminal")
    return problems


def _layout(s: Session) -> dict:
    report = json.loads((s.dir / "report.json").read_text())
    mon = report["ppid"]
    ps = subprocess.run(
        ["ps", "-o", "ppid=,pgid=", "-p", str(mon)], capture_output=True, text=True, timeout=10, check=True
    ).stdout.split()
    return {
        "main_pid": s.pid,
        "main_pgid": os.getpgid(s.pid),
        "main_sid": os.getsid(s.pid),
        "mon_pid": mon,
        "mon_ppid": int(ps[0]),
        "mon_pgid": int(ps[1]),
        "mon_sid": os.getsid(mon),
        "ssh_pid": report["pid"],
        "ssh_ppid": report["ppid"],
        "ssh_pgid": report["pgid"],
        "ssh_sid": report["sid"],
        "ssh_tcpgrp": report["tcpgrp"],
    }


def test_three_processes_in_three_groups(tmp_path):
    with Session(tmp_path, "report") as s:
        session_up(s)
        info = _layout(s)
        assert layout_problems(info) == [], info
        s.type(b"q")
        assert s.end() == ("exited", 0)


@pytest.mark.parametrize(
    "field,wrong",
    [
        ("mon_ppid", 1),
        ("main_pgid", 1),
        ("mon_pgid", "main_pgid"),
        ("mon_sid", 1),
        ("ssh_pgid", "mon_pgid"),
        ("ssh_sid", 1),
        ("ssh_tcpgrp", 1),
        ("ssh_ppid", 1),
    ],
)
def test_null_control_each_wrong_layout_is_named(field, wrong):
    good = {
        "main_pid": 100,
        "main_pgid": 100,
        "main_sid": 50,
        "mon_pid": 101,
        "mon_ppid": 100,
        "mon_pgid": 101,
        "mon_sid": 101,
        "ssh_pid": 102,
        "ssh_ppid": 101,
        "ssh_pgid": 102,
        "ssh_sid": 101,
        "ssh_tcpgrp": 102,
    }
    assert layout_problems(good) == []
    bad = {**good, field: good[wrong] if isinstance(wrong, str) else wrong}
    assert layout_problems(bad), field


def test_ssh_gets_the_arguments_and_the_environment_unchanged(tmp_path):
    with Session(tmp_path, "report") as s:
        session_up(s)
        report = json.loads((tmp_path / "report.json").read_text())
        assert session_words(report["argv"]) == ["-F", str(tmp_path / "config"), "-t", "--", "lab"]
        assert report["env_marker"] == "marker-é-1"
        assert report["is_tty"] == [True, True, True]
        s.type(b"q")
        assert s.end() == ("exited", 0)


def test_no_descriptor_of_the_tool_reaches_ssh_and_the_check_sees_one_that_does(tmp_path):
    with Session(tmp_path, "report") as s:
        session_up(s)
        assert json.loads((tmp_path / "report.json").read_text())["fds"] == []
        s.type(b"q")
        assert s.end() == ("exited", 0)
    # null control: a descriptor that the user's shell passed on is not ours, and the stand-in lists it
    other = tmp_path / "other"
    other.mkdir()
    r, w = os.pipe()
    try:
        with Session(other, "report", pass_fds=(w,)) as s:
            session_up(s)
            assert json.loads((other / "report.json").read_text())["fds"] == [w]
            s.type(b"q")
            assert s.end() == ("exited", 0)
    finally:
        os.close(r)
        os.close(w)


# --- rule 4: exit status and signals


@pytest.mark.parametrize("code", [0, 1, 7, 130, 255])
def test_the_exit_status_of_ssh_is_the_exit_status_of_the_tool(tmp_path, code):
    with Session(tmp_path, "exit", code) as s:
        assert s.end() == ("exited", code)


@pytest.mark.parametrize("sig", [signal.SIGUSR1, signal.SIGKILL, signal.SIGTERM, signal.SIGHUP])
def test_ssh_ended_by_a_signal_ends_the_tool_by_the_same_signal(tmp_path, sig):
    with Session(tmp_path, "die", int(sig)) as s:
        assert s.end() == ("signaled", int(sig))


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGHUP])
def test_sigterm_and_sighup_go_on_to_ssh_and_end_the_tool_by_the_same_signal(tmp_path, sig):
    name = sig.name[3:]
    with Session(tmp_path, "signals") as s:
        session_up(s)
        assert not (tmp_path / f"got-{name}").exists()
        s.send(sig)
        # ssh ended with status 0 after the signal: the tool still ends by the signal (143 in the shell for SIGTERM)
        assert s.end() == ("signaled", int(sig))
        assert (tmp_path / f"got-{name}").exists(), "the signal did not reach ssh"


def test_null_control_without_a_signal_the_tool_goes_on(tmp_path):
    with Session(tmp_path, "signals") as s:
        session_up(s)
        assert s.status(0.5) is None
        assert not list(tmp_path.glob("got-*"))


# --- the terminal: restored on every way out (rule 5), and the stop (rule 3)


@pytest.mark.parametrize("way", ["exit", "ssh-killed", "sigterm", "sighup", "sigint"])
def test_the_terminal_is_back_as_before_on_every_way_out(tmp_path, way):
    mode = "signals" if way in ("sigterm", "sighup") else "echo"
    with Session(tmp_path, mode) as s:
        session_up(s)
        assert is_raw(s.mode()), "null control: while the session runs the terminal is raw"
        assert not same_mode(s.mode(), s.saved)
        if way == "exit":
            s.type(b"q")
        elif way == "ssh-killed":
            s.type(b"k")  # the stand-in ends itself by a signal
        else:
            s.send({"sigterm": signal.SIGTERM, "sighup": signal.SIGHUP, "sigint": signal.SIGINT}[way])
        assert s.end() is not None
        assert same_mode(s.mode(), s.saved), s.mode()


def test_stop_of_ssh_hands_the_terminal_back_then_after_fg_raw_mode_and_size_come_before_sigcont(tmp_path):
    with Session(tmp_path, "stop") as s:
        session_up(s)
        assert is_raw(s.mode())
        s.type(b"s")  # the stand-in stops itself, as `ssh` does when someone sends it SIGTSTP
        assert s.status() == ("stopped", 0)
        assert same_mode(s.mode(), s.saved), "the terminal must be as before while the tool is stopped"
        s.resize(41, 101)
        s.fg()
        assert s.expect(b"CONT 41 101"), s.received  # the size reached ssh before the SIGCONT did
        assert is_raw(s.mode()), "raw mode must be on before ssh is continued"
        s.type(b"q")
        assert s.end() == ("exited", 0)
        assert same_mode(s.mode(), s.saved)


def test_tilde_ctrl_z_at_the_start_of_a_line_stops_the_tool_and_ssh_never_sees_it(tmp_path):
    with Session(tmp_path, "echo") as s:
        session_up(s)
        s.type(b"x\r")
        s.type(b"~")
        s.type(b"\x1a")
        assert s.status() == ("stopped", 0)
        assert same_mode(s.mode(), s.saved)
        s.resize(30, 90)
        s.fg()
        assert wait_for(lambda: is_raw(s.mode())), "raw mode after fg"
        s.type(b"y")
        s.type(b"q")
        assert s.end() == ("exited", 0)
        typed = (tmp_path / "typed.hex").read_text().split()
        assert typed == ["78", "0d", "79"], typed


def test_tilde_ctrl_z_in_the_middle_of_a_line_goes_on_to_ssh(tmp_path):
    with Session(tmp_path, "echo") as s:
        session_up(s)
        s.type(b"a~\x1a")
        s.type(b"q")
        assert s.end() == ("exited", 0)
        assert (tmp_path / "typed.hex").read_text().split() == ["61", "7e", "1a"]


# --- rule 6 and rule 5 (a signal that interrupts tcsetattr): started in the background


def test_started_in_the_background_it_stops_at_the_terminal_and_fg_brings_the_session(tmp_path):
    with Session(tmp_path, "echo", background=True) as s:
        assert s.status() == ("stopped", 0), "the tool did not stop on its first use of the terminal"
        assert same_mode(s.mode(), s.saved), "stopped before it touched the terminal"
        assert not (tmp_path / "typed.hex").exists() and not s.pump(0.3), "ssh must not have started yet"
        # A signal with a handler arrives while it is stopped: the call that stopped it comes back with EINTR.
        s.send(signal.SIGWINCH)
        s.fg()
        assert s.expect(b"UP"), s.received
        assert is_raw(s.mode())
        s.type(b"q")
        assert s.end() == ("exited", 0), "the session did not end after fg"
        assert same_mode(s.mode(), s.saved)


# --- rules 8 and 10: all output, a slow terminal, and Ctrl-C during a flood


STATUS_LINE = b"shld  lab  case default  recording\r\n"
# The receipt comes on the terminal after the output of the session: a bold label (the terminal is a terminal).
RECEIPT_START = b"\x1b[1mshld     \x1b[0m"


def _identical(got: bytes, expected: bytes) -> bool:
    return got == expected


def test_null_control_the_comparison_sees_a_lost_a_doubled_and_a_moved_byte():
    data = burst_data(5000)
    assert _identical(data, data)
    assert not _identical(data[:-1], data)
    assert not _identical(data[:100] + data[99:], data)
    assert not _identical(data[:100] + data[101:], data)
    assert not _identical(data[:10] + data[11:12] + data[10:11] + data[12:], data)


@pytest.mark.parametrize("size", [1, 4095, 4096, 65537, 3_000_000])
def test_all_output_arrives_also_what_ssh_wrote_just_before_it_ended_and_a_terminal_that_reads_late(tmp_path, size):
    with Session(tmp_path, "burst", size) as s:
        # ssh has ended long before the terminal reads anything; a slow reader then takes it in small pieces
        time.sleep(1.0)
        end = time.monotonic() + 25
        while time.monotonic() < end:
            got = s.pump(0.05, 3000)
            if got and size > 100_000:
                time.sleep(0.0003)
            if not got and s.status(0, read_terminal=False) and not s.pump(0.3):
                break
        assert s.result == ("exited", 0), s.result
        # the line before the session is the tool's own, then what ssh wrote byte for byte, then the receipt
        expected = burst_data(size)
        body = s.received.removeprefix(STATUS_LINE)
        assert _identical(body[: len(expected)], expected), (len(s.received), size)
        assert body[len(expected) :].startswith(RECEIPT_START), body[len(expected) :][:80]


def test_ctrl_c_gets_through_while_a_flood_cannot_be_written_to_the_terminal(tmp_path):
    with Session(tmp_path, "flood") as s:
        session_up(s)
        time.sleep(2.0)  # the terminal reads nothing meanwhile: its buffers are full, the flood waits in the tool
        s.type(b"\x03")
        assert wait_for(lambda: (tmp_path / "got-ctrl-c").exists(), 5), "Ctrl-C did not reach ssh during the flood"
        # now the terminal reads again: the rest of the flood is there, in order, and the tool ends with ssh
        assert s.end(20) == ("exited", 0)
        assert same_mode(s.mode(), s.saved)


def test_null_control_without_ctrl_c_the_flood_goes_on(tmp_path):
    with Session(tmp_path, "flood") as s:
        session_up(s)
        time.sleep(2.0)
        assert not (tmp_path / "got-ctrl-c").exists()
        assert s.status(0.5, read_terminal=False) is None


# --- rule 9: keyboard input is not stored, messages


def _files_containing(directory: Path, needle: bytes) -> list[Path]:
    return [p for p in directory.rglob("*") if p.is_file() and needle in p.read_bytes()]


def test_keyboard_input_is_neither_stored_nor_logged(tmp_path):
    secret = b"hunter2-correct-horse"
    with Session(tmp_path, "report") as s:
        session_up(s)
        s.type(secret + b"\r")
        time.sleep(0.5)
        # The only files of the tool itself are in its runtime directory under /tmp: look there while it is running.
        s.note_runtime_dirs()
        assert s.made, "null control: the runtime directory of the running tool was found"
        for directory in s.made:
            assert (directory / "lock").is_file(), "null control: there is a file in it that the scan reads"
            assert _files_containing(directory, secret) == []
        s.type(b"q")
        assert s.end() == ("exited", 0)
        assert secret not in s.received, "the terminal showed the typed text although nothing echoed it"
        assert _files_containing(tmp_path, secret) == []
    assert not _files_containing(tmp_path, secret)


def test_null_control_the_scan_finds_a_file_that_does_hold_the_text(tmp_path):
    (tmp_path / "log.txt").write_bytes(b"x hunter2-correct-horse y")
    assert _files_containing(tmp_path, b"hunter2-correct-horse") == [tmp_path / "log.txt"]


def test_messages_are_english_start_with_shld_and_go_to_stderr(tmp_path):
    env = {"PATH": _path_with_stub(tmp_path), "STUB_DIR": str(tmp_path)}  # the stand-in writes its calls there
    refused = subprocess.run(  # noqa: S603
        [shld(), "--facts", "lab"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=env,
        timeout=20,
        check=False,
    )
    assert (refused.returncode, refused.stdout, refused.stderr) == (2, b"", b"shld: --facts is not available yet\n")
    # without a terminal the tool becomes ssh: the status is that of ssh and the tool adds no message of its own
    silent = subprocess.run(  # noqa: S603
        [shld(), "-F", str(tmp_path / "config"), "lab"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env={**env, "STUB_MODE": "exit", "STUB_ARG": "7"},
        timeout=20,
        check=False,
    )
    assert (silent.returncode, silent.stdout, silent.stderr) == (7, b"", b"")
    no_ssh = subprocess.run(  # noqa: S603
        [shld(), "-F", str(tmp_path / "config"), "lab"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env={"PATH": str(tmp_path / "nothing-here")},
        timeout=20,
        check=False,
    )
    assert (no_ssh.returncode, no_ssh.stdout, no_ssh.stderr) == (255, b"", b"shld: cannot find ssh in PATH\n")
    # null control: a call that works prints no message
    ok = subprocess.run([shld(), "--version"], capture_output=True, env=env, timeout=20, check=False)  # noqa: S603
    assert (ok.returncode, ok.stderr) == (0, b"")
