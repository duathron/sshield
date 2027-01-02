"""The handshake against the lab `sshd` (loopback on macOS, `inetd` in the container): a real bash that the tool starts,
a host that never answers, a host whose command ends with 1, and slow, locked and odd hosts. The stand-in cases are in
test_handshake.py.

The tests that change the host (the login shell of the account, the execute bit of `bash` or `base64`) run only in the
container, as root, and give everything back in `finally`. The runs that wait are started at the same time inside one
test module (a module fixture), so that the whole file stays below 90 s.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import pwd
import re
import shutil
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import cases
import pytest
from helpers import process_table, runtime_dirs_in, wait_for
from real_lab import KIND, argv_for
from server import lab
from test_session import Session, is_raw, shld

WAIT_REAL = 30
READY = 'case "$SSH_ORIGINAL_COMMAND" in true) exit 0;; esac;'  # the lab asks `ssh host true` to see that sshd is up
# The prompt of the bash of the tool, from the lab; on the raw stream the colour is switched off before the space.
PROMPT = re.compile((cases.SHLD_PROMPT.removesuffix(" $") + r"(?:\x1b\[0m)? ").encode())
PAYLOAD_HEAD = "X19zaGxkX209"  # Base64 of `__shld_m=`, with which every payload begins
IN_CONTAINER = sys.platform.startswith("linux") and os.geteuid() == 0
container_only = pytest.mark.skipif(not IN_CONTAINER, reason="changes the account or the files of the host: container")


READY_SESSIONS: dict[Path, int] = {}  # per lab: the sessions that the lab itself opened to see that it is ready


def started(lb) -> int:
    log = lb.dir / "sshd.log"
    return log.read_text(errors="replace").count("Starting session:") if log.exists() else 0


@contextlib.contextmanager
def real_run(tmp_path: Path, force: str | None, *options: str, host_env: dict[str, str] | None = None):
    """The lab `sshd` with the variables of `host_env` in every session. `sshd` takes only the FIRST `SetEnv` line,
    so all the variables go on one line (the lab's own `ZDOTDIR` is one of them, because ours comes first)."""
    env = {"ZDOTDIR": "{dir}", **({} if force else {"HISTFILE": "/dev/null"}), **(host_env or {})}
    line = "SetEnv " + " ".join(f"{k}={v}" for k, v in env.items())
    with lab(KIND, force_command=force, sshd_options=(line, "LogLevel VERBOSE", *options)) as lb:
        READY_SESSIONS[lb.dir] = started(lb)
        yield lb


def runs(path: Path) -> int:
    return len(path.read_text().split()) if path.exists() else 0


def sessions(lb) -> int:
    """How many sessions `sshd` started for the tool (its log at VERBOSE says so for each one)."""
    return started(lb) - READY_SESSIONS.get(lb.dir, 0)


def tool_lines(text: str | bytes) -> list[str]:
    """The lines of the tool in a screen, except the one about another login shell (the macOS host has zsh)."""
    if isinstance(text, bytes):
        text = text.decode(errors="replace")
    lines = [line for line in text.splitlines() if "shld: " in line]
    return [line for line in lines if not line.strip().startswith("shld: using bash instead of ")]


def screen(s: Session, upto: int | None = None) -> str:
    return s.received[:upto].decode(errors="replace").replace("\r\n", "\n")


def expect_prompt(s: Session, timeout: float = WAIT_REAL) -> bool:
    """The prompt of the bash of the tool, as `cases.SHLD_PROMPT` says."""
    end = time.monotonic() + timeout
    while True:
        found = PROMPT.search(s.received, s.mark)
        if found:
            s.mark = found.end()
            return True
        if time.monotonic() >= end:
            return False
        s.pump(0.05)


def pump_until(s: Session, moment: float) -> None:
    while time.monotonic() < moment:
        s.pump(min(0.05, max(moment - time.monotonic(), 0)))


def type_pumping(s: Session, data: bytes) -> None:
    """Type as a terminal window does that pastes: the screen is read while the keys go in (a tool that writes to a
    screen nobody reads stops reading the keys, with plain `ssh` too)."""
    flags = fcntl.fcntl(s.master, fcntl.F_GETFL)
    fcntl.fcntl(s.master, fcntl.F_SETFL, flags | os.O_NONBLOCK)
    try:
        while data:
            s.pump(0.01)
            with contextlib.suppress(BlockingIOError):
                data = data[os.write(s.master, data[:4096]) :]
    finally:
        fcntl.fcntl(s.master, fcntl.F_SETFL, flags)


def parallel(*jobs):
    """The results of the jobs, which run at the same time; the first error is raised."""
    with ThreadPoolExecutor(len(jobs)) as pool:
        futures = [pool.submit(job) for job in jobs]
        return [f.result() for f in futures]


def test_the_real_host_gets_the_bash_of_the_tool_with_its_prompt_and_exits_with_the_status(tmp_path):
    with real_run(tmp_path, None) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        assert b"\x01" not in s.received and b"7711" not in s.received and b"SHD:" not in s.received, s.received
        s.type(b"echo $((6*7))\r")
        assert s.expect(b"42", 10), s.received
        s.type(b"exit 7\r")
        assert s.end(10) == ("exited", 7)


def test_a_host_that_never_answers_runs_its_command_once_and_the_session_is_that_channel(tmp_path):
    counter = tmp_path / "runs"
    force = f"{READY} echo x >> {counter}; echo UP; exec sleep 300"
    with real_run(tmp_path, force) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert s.expect(b"UP", WAIT_REAL), s.received
        time.sleep(7)  # past the 5 s of the hold and the 10 s are not needed: no typing, no line
        assert runs(counter) == 1
        assert not tool_lines(s.received), s.received
        s.type(b"~.")  # ssh is not at the start of a line: needs Enter first
        s.type(b"\r~.")
        assert s.end(10) is not None
    assert runs(counter) == 1


def test_a_host_command_that_ends_with_1_runs_once_and_the_tool_ends_with_1(tmp_path):
    counter = tmp_path / "runs"
    force = f"{READY} echo x >> {counter}; exit 1"
    with real_run(tmp_path, force) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert s.end(WAIT_REAL) == ("exited", 1), s.received
    assert wait_for(lambda: runs(counter) == 1, 3), runs(counter)


# --- 1. a host that is slow before it runs the start command (like a `~/.bashrc` that sleeps 7 s)

DELAY = 7


@dataclass
class Slow:
    screen_at_plain: str  # what the terminal showed when the plain session was there, before the test typed anything
    screen: str
    result: tuple[str, int] | None
    prompt: bool
    plain: bool  # the plain session of the second channel came
    no_answer_at: float | None  # seconds after the start of the tool: the line "no answer from the host yet"
    command_runs: int
    plain_runs: int
    sessions: int
    history: str


def pump_expect(s: Session, needle: bytes, t0: float, timeout: float) -> float | None:
    """Seconds after `t0` at which `needle` came, or None."""
    return time.monotonic() - t0 if s.expect(needle, timeout) else None


def slow_host(base: Path, type_at: float | None) -> Slow:
    """A `ForceCommand` that sleeps DELAY s before it runs the start command, and gives a plain bash to a session
    without command. `type_at`: seconds after the delay began at which the user types one key (None: nothing)."""
    base.mkdir()
    command_runs, plain_runs, history = base / "command", base / "plain", base / "history"
    force = (
        f'{READY} if [ -n "$SSH_ORIGINAL_COMMAND" ]; then echo x >> {command_runs}; sleep {DELAY}; '
        f'exec sh -c "$SSH_ORIGINAL_COMMAND"; '
        f"else echo x >> {plain_runs}; BASH_SILENCE_DEPRECATION_WARNING=1 PS1='PLAIN> ' HISTFILE={history} "
        "exec bash --noprofile --norc -i; fi"
    )
    with real_run(base, force) as lb, Session(base, "", argv=argv_for("shld", lb)) as s:
        began = time.monotonic()  # the tool started a moment before this: its hold of 5 s runs from its start
        # the terminal is read while waiting (the tool sets it after its line is written: a reader is needed on macOS)
        assert wait_for(lambda: (s.pump(0.02), runs(command_runs) == 1)[1], 20), "the host did not begin its delay"
        t0 = time.monotonic()
        no_answer = None
        screen_at_plain, plain = "", False
        if type_at is None:
            # The host sleeps 7 s; the rest is the time of a slow machine (three of these hosts run at the same time).
            prompt = expect_prompt(s, 45)
            if prompt:
                s.type(b"echo $((6*7))\rexit 3\r")
        else:
            prompt = False
            pump_until(s, t0 + type_at)
            s.type(b"a")
            no_answer = pump_expect(s, b"shld: no answer from the host yet", began, 12)
            assert s.expect(b"shld: the host answered after you typed, opening a plain session", 15), s.received
            plain = s.expect(b"PLAIN> ", 15)
            screen_at_plain = screen(s)
            if plain:
                # the control: what the screen and the history hold when the payload does come to a plain bash
                s.type(f"echo CANARY\r{PAYLOAD_HEAD}\rexit 0\r".encode())
        result = s.end(30)
        wait_for(history.exists, 3)
        return Slow(
            screen_at_plain,
            screen(s),
            result,
            prompt,
            plain,
            no_answer,
            runs(command_runs),
            runs(plain_runs),
            sessions(lb),
            history.read_text() if history.exists() else "",
        )


@pytest.fixture(scope="module")
def slow(tmp_path_factory) -> dict[str, Slow]:
    base = tmp_path_factory.mktemp("slow")
    kinds = {"nothing": None, "typed at 6 s": 6.0, "typed at 2 s": 2.0}
    jobs = [lambda k=k, t=t: slow_host(base / k.replace(" ", "-"), t) for k, t in kinds.items()]
    return dict(zip(kinds, parallel(*jobs), strict=True))


@pytest.mark.timeout(90)
def test_a_host_that_sleeps_7_s_gets_its_prompt_and_not_one_line_of_the_tool_when_nothing_is_typed(slow):
    got = slow["nothing"]
    assert got.prompt and got.result == ("exited", 3), got.screen
    assert not tool_lines(got.screen), got.screen
    assert (got.command_runs, got.plain_runs, got.sessions) == (1, 0, 1)


@pytest.mark.timeout(90)
def test_a_key_typed_after_the_release_gets_the_line_and_a_plain_session_and_the_payload_never_shows(slow):
    got = slow["typed at 6 s"]
    assert got.no_answer_at is not None and got.no_answer_at >= 5.5, got.no_answer_at
    assert got.plain and got.result == ("exited", 0), got.screen
    assert "shld: the host answered after you typed, opening a plain session without prompt and colours" in got.screen
    assert (got.command_runs, got.plain_runs, got.sessions) == (1, 1, 2)
    assert not got.prompt
    assert_payload_nowhere(got)


@pytest.mark.timeout(90)
def test_a_key_typed_at_2_s_is_held_until_5_s_and_then_it_is_the_same_as_typed_at_6_s(slow):
    got = slow["typed at 2 s"]
    # The hold is 5 s from the start of the tool, and the clock here starts at the start of the tool too (`began`). The
    # reading can only be late, by what the machine adds before the line reaches the screen: measured 5.0 to 5.3 s at
    # normal speed and up to 10 s under `taskpolicy -b` (20 runs), so the test has no upper bound that holds on a slow
    # machine and is still narrow. A hold of 3 s or of 4 s (or a release at the key) is red. The upper side (5 s, not
    # 7 s) is pinned by the Rust test `after_5_s_without_an_answer_the_keyboard_is_free_and_the_channel_stays`
    # (4999 ms: held, 5 s: released).
    assert got.no_answer_at is not None and got.no_answer_at >= 4.5, f"released at {got.no_answer_at}"
    assert got.plain and got.result == ("exited", 0), got.screen
    assert (got.command_runs, got.plain_runs, got.sessions) == (1, 1, 2)
    assert_payload_nowhere(got)


def assert_payload_nowhere(got: Slow) -> None:
    """Not on the screen, not run as a command, not in the history. The control: the same words that the test typed
    itself afterwards are on the screen and in the history, so this check can see them."""
    before = got.screen_at_plain
    assert PAYLOAD_HEAD[:10] not in before and "not found" not in before, before
    assert "CANARY" not in before
    assert got.screen.count(PAYLOAD_HEAD) >= 1, "control: what the test typed is seen on the screen"
    assert "not found" in got.screen, "control: a payload that reaches a plain bash is run as a command"
    assert got.history.splitlines().count(PAYLOAD_HEAD) == 1 and "echo CANARY" in got.history, got.history
    assert "__shld" not in got.history and "base64" not in got.history


def test_null_control_the_check_of_the_payload_sees_it_on_the_screen_and_in_the_history():
    seen = Slow(
        f"PLAIN> {PAYLOAD_HEAD}\nbash: {PAYLOAD_HEAD}: command not found\n", "", None, False, True, 5.0, 1, 1, 2, ""
    )
    with pytest.raises(AssertionError):
        assert_payload_nowhere(seen)
    clean = Slow(
        "PLAIN> ", f"{PAYLOAD_HEAD}\nnot found", None, False, True, 5.0, 1, 1, 2, f"echo CANARY\n{PAYLOAD_HEAD}\n"
    )
    assert_payload_nowhere(clean)
    with pytest.raises(AssertionError):  # the same, plus a payload line in the history: seen
        assert_payload_nowhere(
            Slow("PLAIN> ", clean.screen, None, False, True, 5.0, 1, 1, 2, f"{clean.history}{PAYLOAD_HEAD}\n")
        )


# --- helpers for the odd hosts: one run of the tool against a lab, driven the same way each time


@dataclass
class Run:
    screen: str
    result: tuple[str, int] | None
    prompt: bool  # the prompt of the bash of the tool came
    typed_arrived: bool  # `echo $((6*7))` gave 42
    sessions: int


def run_shld(
    base: Path,
    *args: str,
    host_env: dict[str, str] | None = None,
    env_extra: dict[str, str] | None = None,
    force: str | None = None,
    drive: bool = True,
    line: bytes | None = None,
    status: int = 7,
) -> Run:
    """`shld [args] lab` against the real `sshd`. With `drive` the run types a calculation and `exit <status>` once the
    session is there (the prompt, or `line` when the tool says why it is a plain session)."""
    base.mkdir(parents=True, exist_ok=True)
    with real_run(base, force, host_env=host_env) as lb:
        argv = [shld(), "-F", str(lb.config), *args, lb.host]
        with Session(base, "", argv=argv, env_extra=env_extra) as s:
            prompt = typed = False
            if drive:
                if line is not None:
                    assert s.expect(line, WAIT_REAL), s.received
                else:
                    prompt = expect_prompt(s)
                s.type(b"echo $((6*7))\r")
                typed = s.expect(b"42", 10)
                if prompt:
                    # the next prompt first: a line typed before its prompt is a gap in a shell before bash 4.4
                    expect_prompt(s)
                s.type(f"exit {status}\r".encode())
            result = s.end(WAIT_REAL if not drive else 15)
            return Run(screen(s), result, prompt, typed, sessions(lb))


def line_of(text: str) -> bytes:
    return f"shld: {text} on this host: plain session without prompt and colours\r\n".encode()


@contextlib.contextmanager
def login_shell(name: str):
    """The login shell of the account that the lab logs in as (root), changed for the body and given back."""
    path = shutil.which(name)
    assert path, f"{name} is not in the container"
    old = pwd.getpwuid(os.geteuid()).pw_shell
    subprocess.run(["chsh", "-s", path, pwd.getpwuid(os.geteuid()).pw_name], check=True, timeout=10)
    try:
        yield path
    finally:
        subprocess.run(["chsh", "-s", old, pwd.getpwuid(os.geteuid()).pw_name], check=True, timeout=10)


@contextlib.contextmanager
def without_execute(name: str):
    """No execute permission on a program of the host (a copy of the mode is kept; the file is the real one behind
    links), given back in `finally`."""
    real = os.path.realpath(shutil.which(name) or "")
    assert real.startswith("/usr/"), real
    mode = os.stat(real).st_mode & 0o7777
    os.chmod(real, mode & ~0o111)
    try:
        yield real
    finally:
        os.chmod(real, mode)


def fake_bash(base: Path, status: int) -> tuple[dict[str, str], Path]:
    """A `bash` at the front of the `PATH` of the sessions that counts its calls and ends with `status`."""
    folder = base / "fake"
    folder.mkdir(parents=True)
    counter = base / "fake-calls"
    script = folder / "bash"
    script.write_text(f"#!/bin/sh\necho x >> {counter}\nexit {status}\n")
    script.chmod(0o755)
    return {"PATH": f"{folder}:/usr/bin:/bin:/usr/sbin:/sbin"}, counter


# --- 2. login shells of the host that are not sh


@container_only
@pytest.mark.parametrize("name", ["zsh", "csh", "fish"])
def test_the_bash_of_the_tool_starts_from_a_login_shell_that_is_zsh_csh_or_fish(tmp_path, name):
    with login_shell(name) as path, real_run(tmp_path, None) as lb:
        # the control: this host really has that login shell (a command given to plain ssh sees it as $SHELL)
        said = subprocess.run(
            ["ssh", "-F", str(lb.config), "-o", "BatchMode=yes", lb.host, "echo $SHELL"],
            capture_output=True,
            text=True,
            timeout=20,
            stdin=subprocess.DEVNULL,
            check=False,
        )
        assert said.stdout.strip() == path, (said.stdout, said.stderr)
        before = sessions(lb)
        with Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
            assert expect_prompt(s), s.received
            s.type(b"echo $((6*7))\r")
            assert s.expect(b"42", 10), s.received
            s.type(b"exit 7\r")
            assert s.end(10) == ("exited", 7)
            said_by_tool = [line for line in screen(s).splitlines() if "shld: " in line]
            assert [line.strip() for line in said_by_tool] == [f"shld: using bash instead of {name}"], screen(s)
            assert sessions(lb) - before == 1


# --- 3. bash that cannot be started, 4. no base64


def fallback_and_refusal(base: Path, reason: str, host_env=None) -> tuple[Run, Run]:
    """The two ways, at the same time, on separate labs: a plain session with the line, and `--no-history` without
    any session."""
    plain, refused = parallel(
        lambda: run_shld(base / "plain", host_env=host_env, line=line_of(reason)),
        lambda: run_shld(base / "nohist", "--no-history", host_env=host_env, drive=False),
    )
    assert plain.result == ("exited", 7) and plain.typed_arrived and not plain.prompt, plain.screen
    assert plain.screen.count("shld: ") == 1 and plain.sessions == 1, plain.screen
    assert refused.result == ("exited", 2), refused.screen
    assert f"shld: --no-history cannot be kept on this host: {reason}; no session was opened" in refused.screen
    assert refused.sessions == 1 and not PROMPT.search(refused.screen.encode()), "the one session was the start command"
    return plain, refused


def normal_pair(base: Path) -> None:
    """The null control: the same two runs, with the host in order, are the normal way."""
    plain, kept = parallel(lambda: run_shld(base / "plain"), lambda: run_shld(base / "nohist", "--no-history"))
    nh_line = "shld: shell history is NOT written on this host (--no-history); logins and audit logs still are"
    for got, count in ((plain, 0), (kept, 1)):
        assert got.prompt and got.result == ("exited", 7), got.screen
        # (a macOS terminal may put a control sequence in front of the line)
        assert [line for line in tool_lines(got.screen) if nh_line not in line] == [], got.screen
        assert got.screen.count(nh_line) == count, got.screen
        assert got.sessions == 1


@container_only
def test_a_bash_without_execute_permission_gives_a_plain_session_with_the_line_or_exit_2(tmp_path):
    with login_shell("sh"):
        with without_execute("bash"):
            fallback_and_refusal(tmp_path / "a", "bash cannot be started")
        normal_pair(tmp_path / "b")


@pytest.mark.parametrize("status", [126, 127])
def test_a_bash_that_ends_with_126_gives_a_plain_session_with_the_line_or_exit_2(tmp_path, status):
    env, counter = fake_bash(tmp_path, status)
    fallback_and_refusal(tmp_path / "a", "bash cannot be started", env)
    assert runs(counter) == 2, "the trial start of bash ran once in each of the two runs"
    normal_pair(tmp_path / "b")  # without the fake the same two runs are the normal way


@container_only
def test_without_base64_the_host_gives_a_plain_session_with_the_line_or_exit_2(tmp_path):
    with login_shell("sh"):
        with without_execute("base64"):
            fallback_and_refusal(tmp_path / "a", "base64 is missing")
        normal_pair(tmp_path / "b")


# --- 5. the payload on the real way while the user types a lot

LINES = 600
PAD = 100


def typed_lines(count: int) -> bytes:
    """Lines that each append their number to the file `$T` of the host (the path is short in the line)."""
    out = b""
    for i in range(count):
        text = f"echo {i:04d} >>$T #"
        out += (text + "x" * (PAD - 1 - len(text))).encode() + b"\r"
    return out


def in_order(text: str, count: int) -> bool:
    return text.split() == [f"{i:04d}" for i in range(count)]


def test_the_checker_of_the_order_sees_a_missing_a_doubled_and_a_swapped_line():
    whole = "".join(f"{i:04d}\n" for i in range(LINES))
    assert in_order(whole, LINES)
    assert not in_order(whole.replace("0100\n", ""), LINES)
    assert not in_order(whole.replace("0100\n", "0100\n0100\n"), LINES)
    assert not in_order(whole.replace("0100\n0101\n", "0101\n0100\n"), LINES)


def typed_ahead(tmp_path: Path, count: int, *, client: str = "shld", force: str | None = None, wait: float = 8):
    """`count` lines typed as soon as the tool has the terminal, each appends its number to the file `$T` of the
    host; then a last line. Returns what the host got (the text of the file) and the screen."""
    target = tmp_path / "arrived"
    with (
        real_run(tmp_path, force, host_env={"T": str(target)}) as lb,
        Session(tmp_path, "", argv=argv_for(client, lb)) as s,
    ):
        # Keys typed before the tool has taken the terminal (cooked, 1 KB) are lost to any program: wait for it.
        assert wait_for(lambda: (s.pump(0.02), is_raw(s.mode()))[1], 10), "the terminal was not taken"
        type_pumping(s, typed_lines(count) + b"echo DONE-$((6*7))\r")
        s.expect(b"DONE-42", wait)
        time.sleep(0.3)
        text = screen(s)
        s.type(b"exit 7\r")
        s.end(2)  # a host that lost keys may not read this one either; Session.close ends the rest
    return (target.read_text() if target.exists() else ""), text


def test_keys_typed_while_the_host_answers_arrive_in_order_after_the_prompt(tmp_path):
    got, text = typed_ahead(tmp_path, 9)  # 900 bytes: less than the buffer of a terminal that has no reader yet
    assert in_order(got, 9), got
    assert PROMPT.search(text.encode()) and "DONE-42" in text and not tool_lines(text), text


def test_null_control_what_is_typed_ahead_of_a_host_without_reader_is_kept_by_its_terminal_only_up_to_a_limit(tmp_path):
    # A host that is slow before its bash (cooked terminal, no reader yet), plain `ssh`: a macOS host keeps about 1 KB
    # of typed-ahead keys and loses the rest, a Linux host keeps all that this test types. This is the host, not the
    # tool: the next test is for the tool.
    force = f'{READY} sleep 2; BASH_SILENCE_DEPRECATION_WARNING=1 PS1="C> " exec bash --noprofile --norc -i'
    got, _ = typed_ahead(tmp_path, 100, client="ssh", force=force, wait=4)
    arrived = len(got.split())
    if sys.platform == "darwin":
        assert 0 < arrived < 100, f"{arrived} of 100 lines arrived"
    else:
        assert arrived == 100, f"{arrived} of 100 lines arrived"


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="a macOS host keeps only about 1 KB of typed-ahead keys, plain ssh too (control above)",
)
def test_60_kb_typed_while_the_host_answers_arrive_in_order_after_the_prompt(tmp_path):
    data = typed_lines(LINES)
    assert 59_000 < len(data) <= 61_000
    got, text = typed_ahead(tmp_path, LINES, wait=15)
    assert in_order(got, LINES), f"{len(got.split())} of {LINES} lines arrived"
    assert "DONE-42" in text and not tool_lines(text)


# --- 6. a host that refuses every session


def recording_ssh(base: Path) -> tuple[dict[str, str], Path]:
    """A `ssh` at the front of the `PATH` that writes its arguments to a file and runs the real one."""
    folder = base / "rec"
    folder.mkdir(parents=True)
    record = base / "ssh-calls"
    real = shutil.which("ssh")
    script = folder / "ssh"
    script.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> {record}\nexec {real} "$@"\n')
    script.chmod(0o755)
    return {"PATH": f"{folder}{os.pathsep}{os.environ['PATH']}"}, record


def session_calls_of(record: Path) -> list[str]:
    """The calls of `ssh` that open a session over the shared connection (the tool gives it `ControlMaster=no`)."""
    text = record.read_text() if record.exists() else ""
    return [ln for ln in text.splitlines() if "ControlMaster=no" in ln and " -O " not in ln]


def refuse_sessions(lb) -> None:
    """`MaxSessions 0` from now on: the lab becomes ready only with sessions, so it is set after that. In the
    container every connection reads the file; the daemon of the loopback lab is told to read it again."""
    config = lb.dir / "sshd_config"
    config.write_text("MaxSessions 0\n" + config.read_text())  # `sshd` keeps the first value of a keyword
    if KIND == "loopback":
        for pid, (_ppid, _stat, command) in process_table().items():
            if f"-f {config}" in command and " -D " in command:
                os.kill(pid, signal.SIGHUP)
    refused = ["ssh", "-F", str(lb.config), "-o", "BatchMode=yes", "-o", "ControlPath=none", lb.host, "true"]

    def now_refused() -> bool:
        return (
            subprocess.run(refused, capture_output=True, timeout=10, stdin=subprocess.DEVNULL, check=False).returncode
            != 0
        )

    assert wait_for(now_refused, 10), "the lab still opens sessions"


def traces(record: Path) -> tuple[set[Path], list[Path], list[int]]:
    """The socket directories that the calls of `ssh` named, those that are still there, and the live processes that
    have one of them in their command line."""
    made = runtime_dirs_in(record.read_text()) if record.exists() else set()
    living = [
        p
        for p, (_pp, stat, cmd) in process_table().items()
        if any(str(d) in cmd for d in made) and not stat.startswith("Z")
    ]
    return made, [d for d in made if d.exists()], living


def test_a_host_that_refuses_every_session_gets_at_most_one_second_try_and_nothing_is_left(tmp_path):
    env, record = recording_ssh(tmp_path)
    with real_run(tmp_path, None) as lb:
        refuse_sessions(lb)
        with Session(tmp_path, "", argv=[shld(), "-F", str(lb.config), lb.host], env_extra=env) as s:
            began = time.monotonic()
            result = s.end(WAIT_REAL)
            took = time.monotonic() - began
            seen = screen(s)
            calls = session_calls_of(record)
            made, left, tool_left = traces(record)
        assert result == ("exited", 255), (result, seen)
        assert 1 <= len(calls) <= 2 and "exec sh -c " in calls[0], calls
        assert all("exec sh -c " not in call for call in calls[1:]), "the second try has no command"
        assert took < 5, took
        assert sessions(lb) == 0, "the host started no session"
        assert made, record.read_text()
        assert not left, f"socket directory left: {left}"
        assert not tool_left, f"process left: {tool_left}"


def test_null_control_a_host_that_accepts_sessions_is_counted_as_one_session_call(tmp_path):
    env, record = recording_ssh(tmp_path)
    with (
        real_run(tmp_path, None) as lb,
        Session(tmp_path, "", argv=[shld(), "-F", str(lb.config), lb.host], env_extra=env) as s,
    ):
        assert expect_prompt(s), s.received
        made, left, living = traces(record)
        assert made and left and living, "the checks of the test above see a directory and a process while they exist"
        assert len(session_calls_of(record)) == 1, record.read_text()
        s.type(b"exit 0\r")
        assert s.end(10) == ("exited", 0)


# --- 7. --ir where bash is 3.2 (macOS) and where it is not (container)


def clean_path_bash_major() -> int:
    """The version of the `bash` that `--ir` finds: it looks on its own clean `PATH`."""
    done = subprocess.run(
        ["env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "bash", "-c", "echo ${BASH_VERSINFO[0]}"],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    return int(done.stdout.strip())


def test_ir_is_refused_with_its_reason_where_bash_is_3_and_reaches_its_prompt_where_it_is_not(tmp_path):
    major = clean_path_bash_major()
    assert major == 3 if sys.platform == "darwin" else major >= 4
    ir, plain = parallel(
        lambda: run_shld(tmp_path / "ir", "--ir", drive=major >= 4),
        lambda: run_shld(tmp_path / "plain"),
    )
    assert plain.prompt and plain.result == ("exited", 7), plain.screen  # the control: no --ir, bash 3 starts too
    if major < 4:
        assert ir.result == ("exited", 2), ir.screen
        assert "shld: --ir cannot be kept on this host: bash 3 is too old; no session was opened" in ir.screen
        assert not ir.prompt and ir.sessions == 1
    else:
        assert ir.prompt and ir.result == ("exited", 7), ir.screen
        assert not tool_lines(ir.screen)


@container_only
def test_ir_gives_a_clean_environment_and_the_plain_start_gives_the_host_environment(tmp_path):
    def mark(base: Path, *args: str) -> str:
        base.mkdir()
        with real_run(base, None, host_env={"MARK_FROM_HOST": "yes"}) as lb:
            with Session(base, "", argv=[shld(), "-F", str(lb.config), *args, lb.host]) as s:
                assert expect_prompt(s), s.received
                s.type(b'echo "[${MARK_FROM_HOST-unset}]"\r')
                assert s.expect(b"]\r\n", 10), s.received  # the answer, not the typed line (that ends in `}]"`)
                text = screen(s)
                s.type(b"exit 0\r")
                assert s.end(10) == ("exited", 0)
                return text

    ir, plain = mark(tmp_path / "ir", "--ir"), mark(tmp_path / "plain")
    assert "[unset]" in ir and "[yes]" not in ir
    assert "[yes]" in plain
