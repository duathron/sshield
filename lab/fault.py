"""A dummy wrapper around `ssh` with one deliberate fault. Python 3.12+, standard library only.

    python3 lab/fault.py NAME SSH_CONFIG HOST

It is the proof that the terminal cases can fail: `matrix.py` runs every case against every fault. `none` has no
fault; the names of the others are the keys of `cases.FAULTS`, where the cases each fault must turn red are listed.

Process layout (the layout that kept Ctrl-Z, Ctrl-C and `&` working in the measurements):
1. `ssh -M -fN` logs in directly in the caller's terminal and process group, so the passphrase prompt and job
   control work as with plain `ssh`. Our wrapper only waits and passes a stop on.
2. The shell session is a second, multiplexed `ssh -t` in a PTY of our own. A monitor process (session leader of
   that PTY) keeps the `ssh` group from being orphaned, so `ssh` can be stopped. We copy bytes between the caller's
   terminal and the PTY, handle `~^Z` ourselves, and end with the status of `ssh`.

The control socket lives in a directory made inside the lab directory (the directory of SSH_CONFIG). The wrapper
removes that directory and ends the master it started; nothing else.
"""

from __future__ import annotations

import fcntl
import os
import pty
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import termios
import time
import tty
from pathlib import Path
from typing import NoReturn

from cases import FAULT_NAMES, REMOTE_COMMAND
from term import signal_pid

SOCKET_WAIT = 2.0  # seconds for the master to remove its socket after `-O exit`
ZLE_WAIT = 0.5  # `resave-after-bg`
LOSSY_EVERY = 1 << 20  # `lossy`: after each MiB of output ...
LOSSY_DROP = 10  # ... leave out this many bytes
DROPPED_BYTE = {"drop-1a": b"\x1a", "drop-03": b"\x03", "drop-amp": b"&", "drop-tilde": b"~"}
EATEN = {"eat-help": b"?#", "eat-command": b"C&"}  # escapes that reach neither side
_RESET = (
    signal.SIGINT,
    signal.SIGQUIT,
    signal.SIGTERM,
    signal.SIGHUP,
    signal.SIGTSTP,
    signal.SIGTTIN,
    signal.SIGTTOU,
    signal.SIGPIPE,
    signal.SIGCHLD,
    signal.SIGCONT,
)


def _noop(_signum: int, _frame: object) -> None:
    """A handler instead of SIG_IGN: `exec` puts a handler back to the default, SIG_IGN would be inherited."""


class Wrapper:
    def __init__(self, name: str, config: str, host: str) -> None:
        self.name = name
        self.config = config
        self.host = host
        self.ssh = shutil.which("ssh") or "/usr/bin/ssh"
        self.sockdir = ""
        self.sock = ""
        self.child = 0  # the process that SIGTERM and SIGHUP are passed on to
        self.killed = 0  # the signal that asked us to end
        self.frozen = False  # `no-resume`: the ssh we must not continue
        self.on_tstp = _noop  # what SIGTSTP does to us between stops: nothing while we wait for the login
        self.saved: list = []
        self.master_fd = -1
        self.sent = 0  # `lossy`: bytes of output passed on
        self.skip = 0  # `lossy`: bytes still to leave out
        self.mark = LOSSY_EVERY
        self.swallow = False  # `swallow-after-fg`: the next byte typed is lost

    # --- the end

    def die(self, status: int) -> NoReturn:
        """End the way `ssh` ended: with its exit status, or by the signal that ended it."""
        if self.name == "exit-0":
            os._exit(0)
        if self.name == "status-7" and status == 0:
            os._exit(7)
        if os.WIFSIGNALED(status):
            sig = os.WTERMSIG(status)
            signal.signal(sig, signal.SIG_DFL)
            os.kill(os.getpid(), sig)  # our own pid: signal_pid refuses it on purpose
            os._exit(128 + sig)
        os._exit(os.WEXITSTATUS(status))

    def cleanup(self) -> None:
        """End the master we started and remove the directory we made. Nothing else."""
        if self.name == "leave-master":
            return  # the master stays until ControlPersist ends it
        if self.sock and os.path.exists(self.sock):
            subprocess.run(
                [self.ssh, "-F", self.config, "-S", self.sock, "-O", "exit", self.host],
                capture_output=True,
                stdin=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
            end = time.monotonic() + SOCKET_WAIT
            while os.path.exists(self.sock) and time.monotonic() < end:
                time.sleep(0.02)
        for remove, path in ((os.unlink, self.sock), (os.rmdir, self.sockdir)):
            try:
                if path:
                    remove(path)
            except OSError:
                pass

    # --- signals

    def forward(self, sig: int, _frame: object) -> None:
        self.killed = sig
        if self.child:
            signal_pid(self.child, sig)
            signal_pid(self.child, signal.SIGCONT)  # a stopped child gets the signal only when it continues

    def freeze(self) -> None:
        """`no-resume`: stop `ssh` again right after the shell has continued us, and never continue it."""
        self.frozen = True
        if self.child:
            signal_pid(self.child, signal.SIGSTOP)

    def stop_self(self) -> None:
        """Stop ourselves, so the shell sees the whole job stopped. Returns when the shell continues us."""
        signal.signal(signal.SIGTSTP, signal.SIG_DFL)
        os.kill(os.getpid(), signal.SIGTSTP)  # our own pid: signal_pid refuses it on purpose
        signal.signal(signal.SIGTSTP, self.on_tstp)

    def suspend(self) -> None:
        """In the session: hand the terminal back, stop, and take the terminal again after `fg`."""
        if self.name != "raw-until-fg":
            self.cook()
        self.stop_self()
        if self.name == "resave-after-bg" and os.tcgetpgrp(0) != os.getpgrp():
            time.sleep(ZLE_WAIT)  # until the shell is at its prompt again, with the modes of its line editor
            self.saved = termios.tcgetattr(0)  # continued by `bg`: these are the shell's modes, not those to restore
        self.swallow = self.name == "swallow-after-fg"
        self.raw()
        self.winch()

    # --- the terminal

    def raw(self) -> None:
        while True:
            try:
                tty.setraw(0, termios.TCSADRAIN)  # stops here with SIGTTOU when started in the background
                return
            except termios.error as exc:
                if exc.args[0] != 4:
                    raise

    def cook(self) -> None:
        if self.saved:
            termios.tcsetattr(0, termios.TCSADRAIN, self.saved)

    def leave_off(self) -> None:
        """`echo-left`, `icanon-left`: one flag stays off at the end."""
        flag = {"echo-left": termios.ECHO, "icanon-left": termios.ICANON}.get(self.name)
        if flag:
            modes = termios.tcgetattr(0)
            modes[3] &= ~flag
            termios.tcsetattr(0, termios.TCSADRAIN, modes)

    def winch(self, *_: object) -> None:
        if self.name != "no-winsize" and self.master_fd >= 0:
            fcntl.ioctl(self.master_fd, termios.TIOCSWINSZ, fcntl.ioctl(0, termios.TIOCGWINSZ, b"\0" * 8))

    # --- phase 1: the login, directly in the caller's terminal

    def master_args(self) -> list[str]:
        # ControlPersist puts the master in the background after the login; the process we wait for then ends with 0.
        return ["-F", self.config, "-M", "-S", self.sock, "-o", "ControlPersist=20", "-N", "--", self.host]

    def login(self) -> int:
        """Run the master (`ssh -M -N`) and wait for it. Returns its wait status."""
        if self.name == "login-detached":
            # Own session with a PTY of our own: the prompt shows, but our terminal's Ctrl-Z and Ctrl-C reach ssh
            # only as bytes through the PTY. A stop of ssh is not passed on (we do not stop), and a Ctrl-C that
            # kills ssh becomes a plain exit status 130, so the shell's loop goes on.
            status = self.in_pty(self.master_args(), pass_stops=False)
            return (128 + os.WTERMSIG(status)) << 8 if os.WIFSIGNALED(status) else status
        signal.signal(signal.SIGINT, _noop)  # `ssh` gets the Ctrl-C too; we end with its status
        signal.signal(signal.SIGTSTP, _noop)  # `ssh` stops; we notice and stop with it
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
            if self.name == "no-resume":
                self.freeze()
                while not self.killed:  # a stopped ssh never ends; wait for the signal that ends us
                    time.sleep(0.1)
                signal_pid(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
                return self.killed
            signal_pid(pid, signal.SIGCONT)

    # --- phase 2: the session in a PTY of our own

    def start_monitor(self, master: int, slave: int, reader: int, writer: int, command: list[str]) -> int:
        """Fork the monitor, which starts `ssh` as the leader of the PTY's foreground group."""
        mon = os.fork()
        if mon != 0:
            return mon
        try:
            os.close(master)
            os.close(reader)
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
            for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGTSTP, signal.SIGWINCH):
                signal.signal(sig, signal.SIG_DFL)
            signal.signal(signal.SIGTTOU, signal.SIG_IGN)
            signal.signal(signal.SIGHUP, signal.SIG_IGN)
            kid = os.fork()
            if kid == 0:
                try:
                    os.setpgid(0, 0)
                    os.tcsetpgrp(slave, os.getpid())
                    for sig in (signal.SIGTTIN, signal.SIGTTOU, signal.SIGHUP):
                        signal.signal(sig, signal.SIG_DFL)
                    for fd in (0, 1, 2):
                        os.dup2(slave, fd)
                    os.closerange(3, 256)
                    os.execv(self.ssh, [self.ssh, *command])  # noqa: S606
                finally:
                    os._exit(127)
            os.write(writer, b"P%d\n" % kid)
            while True:
                _, status = os.waitpid(kid, os.WUNTRACED)
                if os.WIFSTOPPED(status):
                    os.write(writer, b"S\n")
                else:
                    os.write(writer, b"E%d\n" % status)
                    os._exit(0)
        finally:
            os._exit(1)

    def lose(self, data: bytes) -> bytes:
        """`lossy`: leave out LOSSY_DROP bytes at each LOSSY_EVERY mark of the output."""
        out = b""
        while data:
            if self.skip:
                n = min(self.skip, len(data))
                data, self.skip = data[n:], self.skip - n
                continue
            room = self.mark - self.sent
            if room > len(data):
                out, self.sent, data = out + data, self.sent + len(data), b""
                break
            out, data = out + data[:room], data[room:]
            self.sent, self.mark, self.skip = self.sent + room, self.mark + LOSSY_EVERY, LOSSY_DROP
        return out

    def filter_input(self, data: bytes, state: dict[str, int]) -> bytes:
        """Bytes typed by the user -> bytes for the remote side. Handles `~^Z`; applies the `drop-*` faults."""
        drop = DROPPED_BYTE.get(self.name)
        out = b""
        for i in range(len(data)):
            b = data[i : i + 1]
            if b == drop:
                continue
            state["ctrlc"] = state["ctrlc"] + 1 if b == b"\x03" else 0
            if self.name == "ctrlc3-quits" and state["ctrlc"] == 3:
                self.forward(signal.SIGTERM, None)
                continue
            if state["held"]:
                state["held"] = False
                if b == b"\x1a":
                    if out:
                        os.write(self.master_fd, out)
                        out = b""
                    self.suspend()
                    if self.name == "no-resume":
                        self.freeze()
                    state["bol"] = True
                    continue
                if b in EATEN.get(self.name, b""):
                    state["bol"] = False
                    continue
                out += b"~" + b
            elif (state["bol"] or self.name == "tilde-anywhere") and b == b"~":
                state["held"] = True
                continue
            else:
                out += b
            state["bol"] = b in b"\r\n"
        return out

    def session(self) -> int:
        """Run the shell session over the master. Returns the wait status of `ssh`."""
        if self.name == "selfstop-bg" and os.tcgetpgrp(0) != os.getpgrp():
            self.stop_self()  # in the background: stops before it touches the terminal
        args = ["-F", self.config, "-S", self.sock, "-o", "ControlMaster=no", "-o", "ProxyCommand=false"]
        args += ["-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no", "-t", "--", self.host]
        return self.in_pty([*args, REMOTE_COMMAND])

    def in_pty(self, command: list[str], pass_stops: bool = True) -> int:
        """Run `ssh COMMAND...` in a PTY of our own and copy bytes between it and the terminal."""
        self.saved = termios.tcgetattr(0)
        master, slave = pty.openpty()
        self.master_fd = master
        termios.tcsetattr(slave, termios.TCSANOW, self.saved)
        if self.name != "no-winsize":
            fcntl.ioctl(slave, termios.TIOCSWINSZ, fcntl.ioctl(0, termios.TIOCGWINSZ, b"\0" * 8))
        reader, writer = os.pipe()
        self.child = 0
        self.start_monitor(master, slave, reader, writer, command)
        os.close(writer)
        os.close(slave)
        self.raw()
        try:
            return self.copy(master, reader, pass_stops)
        finally:
            if self.name != "raw-left":
                self.cook()
            self.leave_off()
            os.close(master)
            os.close(reader)
            self.master_fd = -1

    def copy(self, master: int, reader: int, pass_stops: bool) -> int:
        self.winch()
        signal.signal(signal.SIGWINCH, self.winch)
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        signal.signal(signal.SIGTSTP, signal.SIG_DFL)
        self.on_tstp = signal.SIG_DFL
        end: int | None = None
        fds = [master, reader, 0]
        state = {"held": False, "bol": True, "ctrlc": 0}
        while True:
            # `no-resume`: after the first stop we neither read the session nor pass the user's input on
            watch = [f for f in fds if not (self.frozen and f in (master, 0))]
            ready = select.select(watch, [], [], 0.3 if end is not None else None)[0]
            if end is not None and not ready:
                break
            if master in ready:
                try:
                    data = os.read(master, 65536)
                except OSError:
                    data = b""
                if not data:
                    fds.remove(master)
                    if end is not None:
                        break
                else:
                    if self.name == "lossy":
                        data = self.lose(data)
                    while data:
                        data = data[os.write(1, data) :]
            if 0 in ready:
                try:
                    data = os.read(0, 4096)
                except OSError:  # in the background, with SIGTTIN ignored, a read fails
                    data = b""
                if data and self.swallow:
                    data, self.swallow = data[1:], False
                    if not data:
                        continue
                if data:
                    out = self.filter_input(data, state)
                    if out:
                        os.write(master, out)
                else:
                    fds.remove(0)
            if reader in ready:
                for line in os.read(reader, 4096).split(b"\n"):
                    if line[:1] == b"P":
                        self.child = int(line[1:])
                        if self.killed:
                            signal_pid(self.child, self.killed)
                    elif line[:1] == b"S":
                        if pass_stops and not self.frozen:
                            self.suspend()
                            if self.name == "no-resume":
                                self.freeze()
                            else:
                                signal_pid(self.child, signal.SIGCONT)
                    elif line[:1] == b"E":
                        end = int(line[1:])
                        fds.remove(reader)
                        if master not in fds:
                            break
        return end if end is not None else 0

    def run(self) -> NoReturn:
        for sig in _RESET:
            signal.signal(sig, signal.SIG_DFL)
        if self.name == "ignore-tty-stop":
            signal.signal(signal.SIGTTIN, signal.SIG_IGN)
            signal.signal(signal.SIGTTOU, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, self.forward)
        signal.signal(signal.SIGHUP, self.forward)
        self.sockdir = tempfile.mkdtemp(prefix="fault-", dir=str(Path(self.config).resolve().parent))
        self.sock = f"{self.sockdir}/s"
        status = 1
        try:
            status = self.login()
            if status == 0:
                status = self.session()
        finally:
            self.cleanup()
        self.die(self.killed or status)


def main(argv: list[str]) -> int:
    if len(argv) != 3 or argv[0] not in FAULT_NAMES:
        print(f"usage: fault.py NAME SSH_CONFIG HOST; NAME is one of: {', '.join(FAULT_NAMES)}", file=sys.stderr)
        return 2
    name, config, host = argv
    if name == "dead":
        return 1  # ends at once
    Wrapper(name, config, host).run()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
