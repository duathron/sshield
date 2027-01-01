"""`shsu`: a shell as root (or as another user) through `sudo`, with the prompt, the colours and the modes of the
session.

The real tool (`shld`) runs against a host that is real too: the start command runs in `sh -c` on a terminal of its own
(`STUB_HOST=exec`, lab/tests/stub_ssh.py), as the user `labuser` in the lab container, with the real `sudo` there; each
test writes its own sudoers file. On a machine without that container (macOS) a stand-in for `sudo` (fake_sudo.sh) is
found in `PATH`: it asks for a password and gives no right. The real `sudo` of the machine is never called: with
`--ir` the `PATH` is the clean one, so every test that needs `--ir` runs in the container only.

What the host can do to the user while he types his password into `sudo` is in the attack tests (S2): a program of the
same user that reads the identifier from `ps` and writes a fake `RDY` to the terminal (attack_rdy.py).
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
from helpers import below, process_table
from pty_host import clean
from test_handshake_lab import PROMPT, WAIT_REAL
from test_rc import open_up
from test_session import Session, _path_with_stub, shld

HERE = Path(__file__).resolve().parent
LAB = sys.platform.startswith("linux") and os.geteuid() == 0 and Path("/usr/bin/sudo").exists()
lab_only = pytest.mark.skipif(not LAB, reason="needs the real sudo and the users of the lab container")
USER = "labuser"
OTHER = "labother"
PASSWORD = "lab-password-1"  # noqa: S105  (a user of the lab container, see lab/Dockerfile)
SUDOERS = Path("/etc/sudoers.d/shsu-test")
FAIL_LINE = "shld: unexpected ready signal, nothing was sent to it: press Ctrl-C and start shsu again"
WORD = re.compile(rb"[0-9a-f]{32}")
CSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]")
# What the host itself wrote or the shell reported, and no word of the tool: marks, and the line about a finished job
# (its command line holds the identifiers that the test gave the attacker).
HOST_TEXT = re.compile(rb"\x01SHD:[^\x01]*\x01|\x1b\][^\x07]*\x07|\[[0-9]+\][+-]? +Done[^\r\n]*")


def words_in(data: bytes) -> list[bytes]:
    """The runs of 32 hex digits that the terminal shows outside of marks: a word of the tool at a prompt."""
    return WORD.findall(HOST_TEXT.sub(b"", CSI.sub(b"", data)))


def write_sudoers(sudo: str, pwfeedback: bool, log: Path, extra: tuple[str, ...]) -> None:
    lines = [
        "Defaults !lecture",
        "Defaults timestamp_timeout=0",
        f"Defaults {'' if pwfeedback else '!'}pwfeedback",
        f"Defaults logfile={log}",
        *extra,
    ]
    if sudo == "password":
        lines.append(f"{USER} ALL=(ALL) ALL")
    elif sudo == "nopasswd":
        lines.append(f"{USER} ALL=(ALL) NOPASSWD: ALL")
    SUDOERS.write_text("\n".join(lines) + "\n")
    SUDOERS.chmod(0o440)


def reset_sudoers() -> None:
    """No right for anybody (the file is overwritten, not removed)."""
    if SUDOERS.exists():
        SUDOERS.write_text("# no rights\n")


@pytest.fixture(scope="module", autouse=True)
def _host_name() -> None:
    """`sudo` looks up the name of the machine; without a network that costs a warning on each call."""
    if LAB:
        name = Path("/etc/hostname").read_text().strip()
        hosts = Path("/etc/hosts").read_text()
        if name not in hosts:
            Path("/etc/hosts").write_text(hosts + f"127.0.0.1 {name}\n")


@dataclass
class Run:
    s: Session
    dir: Path
    log: Path
    user: str
    home: Path

    # --- the terminal

    def seen(self) -> bytes:
        return self.s.received

    def wait(self, needle: bytes, timeout: float = 15) -> bool:
        return self.s.expect(needle, timeout)

    def prompt(self, timeout: float = 15) -> bool:
        end = time.monotonic() + timeout
        while True:
            found = PROMPT.search(self.s.received, self.s.mark)
            if found:
                self.s.mark = found.end()
                return True
            if time.monotonic() >= end:
                return False
            self.s.pump(0.05)

    def type(self, text: str | bytes) -> None:
        self.s.type(text.encode() if isinstance(text, str) else text)

    def say(self, line: str, timeout: float = 15) -> str:
        """Type a line, return what the terminal showed up to the next prompt (without control sequences)."""
        begin = self.s.mark
        self.type(line + "\r")
        assert self.prompt(timeout), f"no prompt after {line!r}; the terminal showed {self.s.received[begin:]!r}"
        return clean(self.s.received[begin : self.s.mark])

    def value(self, expression: str) -> str:
        found = re.findall(r"<<([^$<>]*)>>", self.say(f'echo "<<{expression}>>"'))
        assert found, expression
        return found[-1]

    def idle(self, seconds: float) -> None:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            self.s.pump(0.05)

    # --- shsu

    def password(self, text: str = PASSWORD) -> None:
        assert self.wait(b"password for", 15), self.s.received[self.s.mark :]
        self.type(text + "\r")

    def interrupt_sudo(self, timeout: float = 10.0) -> None:
        """Ctrl-C for the `sudo` that has asked for the password. `sudo` writes its prompt as soon as it runs, and the
        shell gives it the terminal a moment later: a Ctrl-C in between goes to the shell and is lost (seen in the lab
        container under load, 3 of 35 runs: `sudo` was the foreground job 15 s later, and a second Ctrl-C ended it, so
        the tool was not at fault). A user cannot be that quick; the test waits until `sudo` has the terminal."""
        end = time.monotonic() + timeout
        while not self._sudo_is_foreground():
            assert time.monotonic() < end, f"sudo did not get the terminal within {timeout:g} s"
            time.sleep(0.02)
        self.type(b"\x03")

    def _sudo_is_foreground(self) -> bool:
        table = process_table()
        for pid in below(self.s.pid):
            _ppid, stat, command = table.get(pid, (0, "", ""))
            if "+" in stat and any(os.path.basename(word) == "sudo" for word in command.split()[:2]):
                return True
        return False

    def into(self, line: str = "shsu", password: str | None = PASSWORD) -> None:
        """Start the shell and arrive at its prompt (`password=None`: none is asked for)."""
        self.type(line + "\r")
        if password is not None:
            self.password(password)
        assert self.prompt(30), self.s.received[self.s.mark :]

    def out_of(self) -> None:
        """`exit` in the second shell: the old prompt."""
        self.type("exit\r")
        assert self.prompt(15), self.s.received[self.s.mark :]

    def sudo_log(self) -> str:
        return self.log.read_text(errors="replace") if self.log.exists() else ""

    def history_of_user(self) -> Path:
        return self.dir / "user-history"

    def leave(self) -> None:
        """End the session as a user does: Ctrl-C, then `exit` until the tool is gone. Without it the end of the test
        sends SIGTERM and waits 5 s for a stand-in host that does not answer it: about 5 s for every test."""
        self.type(b"\x03")
        for _ in range(3):
            self.type(b"exit\r")
            ended = self.s.status(2)
            if ended is not None and ended[0] != "stopped":
                return


@contextlib.contextmanager
def session(
    tmp_path: Path,
    *options: str,
    sudo: str = "password",
    pwfeedback: bool = False,
    host_env: dict[str, str] | None = None,
    tool_env: dict[str, str | None] | None = None,
    sudoers: tuple[str, ...] = (),
    cols: int = 120,
) -> Iterator[Run]:
    """The tool against the host, at its first prompt. `sudo`: `password`, `nopasswd` or `none` (the user may not)."""
    run = tmp_path / "run"
    run.mkdir(parents=True)
    (run / "bin").mkdir()
    run.chmod(0o777)
    open_up(run)
    log = run / "sudo.log"
    env = {"HISTFILE": str(run / "user-history"), **(host_env or {})}
    if LAB:
        write_sudoers(sudo, pwfeedback, log, sudoers)
        user, home, path, how = USER, Path("/home") / USER, "/usr/local/bin:/usr/bin:/bin", f"exec:{USER}"
    else:
        assert not pwfeedback, "pwfeedback needs the real sudo"
        fake = run / "bin" / "sudo"
        shutil.copy(HERE / "fake_sudo.sh", fake)
        fake.chmod(0o755)
        mode = {"password": f"password:{PASSWORD}", "nopasswd": "nopasswd", "none": "deny"}[sudo]
        home = run / "home"
        home.mkdir()
        # `/etc/profile` of a Mac runs `path_helper`, which puts the system directories before the ones we gave: the
        # profile of the user puts the stand-in first again.
        (home / ".bash_profile").write_text(f'PATH="{run / "bin"}:$PATH"\n')
        user, path, how = os.environ.get("USER", "me"), f"{run / 'bin'}:/usr/bin:/bin", "exec"
        env.update({"FAKE_SUDO_MODE": mode, "FAKE_SUDO_LOG": str(log), "HOME": str(home)})
    env.setdefault("PATH", path)
    env_lines = "\n".join(f"{k}={v}" for k, v in env.items())
    tool = {"PATH": _path_with_stub(run), "STUB_HOST": how, "STUB_HOST_ENV": env_lines}
    for name, value in (tool_env or {}).items():
        tool[name] = value if value is not None else ""
    argv = [shld(), "-F", str(run / "config"), *options, "lab"]
    try:
        with Session(run, "exit", 0, argv=argv, env_extra=tool, rows=40, cols=cols) as s:
            r = Run(s, run, log, user, home)
            assert r.prompt(WAIT_REAL), s.received
            if not LAB:
                # Never the real `sudo` of the machine.
                assert r.say("type -P sudo").count(str(run / "bin" / "sudo")) >= 1, s.received
            yield r
            # What the user typed as a password is nowhere: not on the terminal, not in a file of the run.
            assert PASSWORD.encode() not in s.received
            for path_ in run.rglob("*"):
                if path_.is_file() and path_.name != "attack.py" and path_.stat().st_size < 10_000_000:
                    assert PASSWORD.encode() not in path_.read_bytes(), path_
            r.leave()
    finally:
        if LAB:
            reset_sudoers()


# --- the normal run -----------------------------------------------------------------------------------------------


def test_the_password_right_at_the_first_time_gives_a_shell_with_the_same_prompt_and_exit_leads_back(tmp_path: Path):
    with session(tmp_path) as r:
        first = r.value("$USER")
        r.into()
        if LAB:
            assert r.value("$USER:$EUID:$HOME") == "root:0:/root"
        assert b"Sorry" not in r.seen()
        r.out_of()
        assert r.value("$USER") == first
        # The call that `sudo` got: `-H`, the bash with its part, and the session of the tool as its first word.
        called = r.sudo_log() if LAB else r.log.read_text()
        assert "COMMAND=/usr/bin/bash --norc -c" in called if LAB else called.startswith("|-H|bash|--norc|-c|")
        assert " -u " not in called and "|-u|" not in called


def test_shsu_returns_the_status_of_the_shell_and_ctrl_d_gives_that_of_the_last_command(tmp_path: Path):
    with session(tmp_path, sudo="nopasswd") as r:
        r.type("shsu; echo st=$?\r")
        assert r.prompt(30)
        r.type("exit 7\r")
        assert r.wait(b"st=7", 15)
        assert r.prompt(15)
        r.type("shsu; echo st=$?\r")
        assert r.prompt(30)
        r.type("false\r")
        assert r.prompt(15)
        r.type(b"\x04")
        assert r.wait(b"st=1", 15)
        assert r.prompt(15)
        # Null control: the same without a failed command gives 0.
        r.type("shsu; echo st=$?\r")
        assert r.prompt(30)
        r.type(b"\x04")
        assert r.wait(b"st=0", 15)


def test_an_ifs_of_digits_changes_neither_the_identifier_nor_the_status_of_shsu(tmp_path: Path):
    with session(tmp_path, sudo="nopasswd") as r:
        r.say("IFS=0123456789")
        r.type('set -x; shsu; echo "st=$?"\r')
        assert r.prompt(30)
        r.type("exit 7\r")
        assert r.wait(b"st=7", 15), clean(r.seen()[-400:])
        assert r.prompt(15)
        found = re.search(r"REQ;%s\\a' [0-9a-f]{32} ([0-9a-f]{32})", clean(r.seen()))
        assert found, clean(r.seen())[-600:]
        # With split words `printf` got no number: the identifier was the same string of zeros each time.
        assert len(set(found.group(1))) > 4, found.group(1)
        # Null control: the same without the IFS gives the same answers.
        r.say("set +x; unset IFS")
        r.type('shsu; echo "st=$?"\r')
        assert r.prompt(30)
        r.type("exit 5\r")
        assert r.wait(b"st=5", 15)


def test_a_wrong_password_once_then_the_right_one(tmp_path: Path):
    with session(tmp_path) as r:
        r.type("shsu\r")
        r.password("not-the-password")
        assert r.wait(b"Sorry, try again", 15)
        r.password()
        assert r.prompt(30)
        assert r.value("$SHLVL") != ""
        r.out_of()


def test_three_wrong_passwords_end_shsu_with_status_1_and_the_session_goes_on(tmp_path: Path):
    with session(tmp_path) as r:
        r.type("shsu\r")
        for _ in range(3):
            r.password("wrong")
        assert r.prompt(30)
        assert "st=1" in r.say("echo st=$?")
        assert b"incorrect password attempts" in r.seen()
        assert r.say("echo alive").count("alive") >= 1


def test_without_a_password_when_sudo_asks_for_none(tmp_path: Path):
    with session(tmp_path, sudo="nopasswd") as r:
        r.into(password=None)
        assert b"password for" not in r.seen()
        r.out_of()


def test_the_user_may_not_and_sudo_says_so_and_the_session_goes_on(tmp_path: Path):
    with session(tmp_path, sudo="none") as r:
        r.type("shsu\r")
        if LAB:
            r.password()
        assert r.prompt(30)
        assert "st=1" in r.say("echo st=$?")
        assert b"sudoers" in r.seen()


def test_ctrl_c_at_the_password_prompt_ends_shsu_and_the_session_goes_on(tmp_path: Path):
    with session(tmp_path) as r:
        r.type("shsu\r")
        assert r.wait(b"password for", 15)
        r.interrupt_sudo()
        assert r.prompt(15), clean(r.s.received[r.s.mark :])
        assert r.say("echo alive").count("alive") >= 1
        # Null control: the next `shsu` works as before.
        r.into()
        r.out_of()


def test_null_control_interrupt_sudo_does_not_send_the_key_while_no_sudo_has_the_terminal(tmp_path: Path):
    with session(tmp_path) as r:
        before = len(r.seen())
        with pytest.raises(AssertionError, match="did not get the terminal"):
            r.interrupt_sudo(timeout=0.5)
        r.idle(0.3)
        assert b"^C" not in r.seen()[before:]
        assert r.say("echo alive").count("alive") >= 1


def test_sudo_missing_gives_a_message_and_status_127_without_ending_anything(tmp_path: Path):
    with session(tmp_path) as r:
        out = r.say("PATH=/nonexistent shsu; echo st=$?")
        assert "st=127" in out
        assert "sudo" in out
        assert r.say("echo alive").count("alive") >= 1


# --- the arguments ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "args",
    ["x", "-x", "-u", "-u ''", "-u -x", "-u a b", "-- -u a", "-H", "a b c", "-u root extra"],
)
def test_other_arguments_give_a_short_help_on_stderr_status_2_and_no_call_of_sudo(tmp_path: Path, args: str):
    with session(tmp_path) as r:
        out = r.say(f"shsu {args} 2>&1 >/dev/null; echo st=$?")
        assert "usage: shsu [-u NAME]" in out
        assert "st=2" in out
        assert not r.sudo_log() or LAB is False
        if not LAB:
            assert not r.log.exists() or r.log.read_text() == ""
        # The help is on stderr only.
        assert "usage" not in r.say(f"shsu {args} 2>/dev/null")


@pytest.mark.parametrize("name", ["a.b", "x$y", "a b", "a;b", "#1000x", "a'b"])
def test_a_name_goes_to_sudo_as_one_word_and_is_not_read_by_a_shell_on_the_way(tmp_path: Path, name: str):
    quoted = name.replace("'", "'\\''")
    with session(tmp_path, sudo="nopasswd") as r:
        out = r.say(f"shsu -u '{quoted}'")
        if LAB:
            # `sudo` names the user it could not find: the whole word, as typed.
            assert f"unknown user {name}" in out or f"unknown user: {name}" in out, out
        else:
            assert f"|-u|{name}|bash|--norc|-c|" in r.log.read_text().replace("\n", "")
        assert "st=2" not in r.say("echo st=$?")


@lab_only
def test_with_u_the_shell_is_the_one_of_that_user(tmp_path: Path):
    with session(tmp_path) as r:
        r.into(f"shsu -u {OTHER}")
        assert r.value("$USER:$EUID:$HOME") == f"{OTHER}:1501:/home/{OTHER}"
        r.out_of()


@lab_only
def test_shsu_inside_a_shsu_shell_works_root_to_another_user_and_back(tmp_path: Path):
    with session(tmp_path) as r:
        r.into()
        assert r.value("$USER") == "root"
        r.into(f"shsu -u {OTHER}", password=None)
        assert r.value("$USER") == OTHER
        r.out_of()
        assert r.value("$USER") == "root"
        r.out_of()
        assert r.value("$USER") == USER
        assert "st=0" in r.say("echo st=$?")


@lab_only
def test_ctrl_z_in_the_root_shell_does_what_it_does_under_sudo_i(tmp_path: Path):
    def exercise(r: Run, start: str) -> str:
        r.type(start + "\r")
        r.password()
        if start != "shsu":
            # The login shell of `sudo -i` has the prompt of root: ours, for the pattern that finds it.
            r.idle(2)
            r.type('PS1=">"" "\r')
        assert r.prompt(30)
        r.type("sleep 32\r")
        r.idle(0.6)
        r.type(b"\x1a")
        assert r.prompt(15)
        jobs = r.say("jobs")
        r.say("kill -9 %1")
        r.say("jobs")
        r.type("exit\r")
        assert r.prompt(15)
        return jobs

    with session(tmp_path) as r:
        mine = exercise(r, "shsu")
        theirs = exercise(r, "sudo -i")
        for jobs in (mine, theirs):
            assert re.search(r"\[1\]\+? +Stopped +sleep 32", jobs), jobs
        # Null control: the first shell is not stopped by what happened below it.
        assert r.say("echo alive").count("alive") >= 1


@pytest.mark.parametrize("word", ["local", "return"])
def test_a_function_of_the_host_with_the_name_of_a_builtin_that_shsu_uses_does_not_change_it(tmp_path: Path, word: str):
    """`shsu` is a function read before the start files; the builtins in it are called as `builtin`, so that a function
    of the host with their name does not get into the way (the word `builtin` itself is the accepted limit)."""
    with session(tmp_path, sudo="nopasswd") as r:
        r.say(f"{word}() {{ echo HOSTRAN-$((1+1)); }}")
        assert "HOSTRAN-2" not in r.say("shsu x 2>&1; echo st=$?"), "usage line and status 2"
        r.type('shsu; echo "st=$?"\r')
        assert r.prompt(30)
        r.type("exit 7\r")
        assert r.wait(b"st=7", 15), clean(r.seen()[-400:])
        assert r.prompt(15)
        assert b"HOSTRAN-2" not in r.seen()
        # Null control: the same function, called by hand, does print.
        assert "HOSTRAN-2" in r.say(word)
