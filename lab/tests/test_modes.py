"""What `--ir`, `--no-history` and `--tmux` promise, measured on the host: the history file, the start files, `tmux`.
The shell is the bash that the tool starts, in a PTY, as in test_rc.py (pty_host.py); the real tool against the lab
`sshd` is used where the way the session ends matters (the container).

Which bash: the one of the system (3.2 on a Mac, which `--ir` refuses; 5.2 in the lab container), or with
`SHLD_RC_IMAGE=t2-modes-bash:4.2` (`:5.1`) a container of that image, without a network (`bash` is linked into
`/usr/bin` there, so that the clean `PATH` of `--ir` finds it).

Null controls: each test that says something stays untouched has a run that is the same but for one thing, and shows
that the file does change.
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
import test_rc as rc
from helpers import process_table, wait_for
from pty_host import IMAGE, IN_CONTAINER, Case, Host, answer, ask, leave
from test_rc import case_for
from test_rc import session as session_
from test_session import Session, shld

IR_POSSIBLE = sys.platform != "darwin" or bool(IMAGE)
needs_ir = pytest.mark.skipif(
    not IR_POSSIBLE, reason="--ir needs bash 4 in the clean path of the host: not the bash 3.2 of macOS"
)
NO_HISTFILE: dict[str, str | None] = {"HISTFILE": None}


@pytest.fixture(scope="module", autouse=True)
def _work(tmp_path_factory: pytest.TempPathFactory) -> None:
    rc.STATE["work"] = tmp_path_factory.mktemp("modes")
    rc.STATE["cases"] = {}


def hang_up(host: Host) -> None:
    """The channel is gone: the master of the PTY is closed, as `sshd` does it when `ssh` ends (`~.`, the tool killed
    with SIGKILL). Waits until the shell has ended by itself; never kills it."""
    os.close(host.fd)
    host.fd = -1
    end = time.monotonic() + 20
    if (
        host.container
    ):  # the client of `docker run` does not pass the hang-up on: send what the terminal would have sent
        for command in (["kill", "--signal=HUP", host.container], ["wait", host.container]):
            subprocess.run(["docker", *command], capture_output=True, timeout=30, check=False)  # noqa: S603, S607
    while time.monotonic() < end:
        done, raw = os.waitpid(host.pid, os.WNOHANG)
        if done:
            host.status = os.waitstatus_to_exitcode(raw)
            return
        time.sleep(0.05)
    raise AssertionError("the shell did not end after the hang-up")


def finish_by(host: Host, ending: str, typed: list[str]) -> None:
    """End the session as `ending` says; `exit` is a line of the history, a hang-up is not."""
    if ending == "exit":
        typed.append("exit 0")
        leave(host)
    else:
        hang_up(host)


def session(*args, **kwargs):  # noqa: ANN002, ANN003, ANN201
    """The session of test_rc.py as the account that owns the home directory (the files that the test writes are its
    own, so that a shell that is not root may write the history too)."""
    return session_(*args, unprivileged=False, **kwargs)


def type_lines(host: Host, lines: list[str]) -> None:
    for line in lines:
        ask(host, line)


# --- --ir: the history of the host stays whole --------------------------------------------------------------


def old_history(kind: str) -> str:
    """3000 commands; `timestamps`: each with the line `#<seconds>` before it, as `HISTTIMEFORMAT` makes them."""
    if kind == "plain":
        return "".join(f"old command {i}\n" for i in range(3000))
    return "".join(f"#{1700000000 + i}\nold command {i}\n" for i in range(3000))


@needs_ir
@pytest.mark.parametrize("ending", ["exit", "hangup"])
@pytest.mark.parametrize("kind", ["plain", "timestamps"])
def test_with_ir_the_history_of_the_host_is_kept_whole_and_the_new_lines_are_appended(kind: str, ending: str):
    old = old_history(kind)
    typed = ["echo new-1", "echo new-2"]
    with session(case_for("--ir"), files={".bash_history": old}, env=NO_HISTFILE) as s:
        type_lines(s.host, typed)
        finish_by(s.host, ending, typed)
    new = (s.home / ".bash_history").read_text()
    assert new.startswith(old), f"the old history is not a prefix: {len(new.splitlines())} lines"
    assert new[len(old) :] == "".join(f"{line}\n" for line in typed)


@pytest.mark.parametrize("ending", ["exit", "hangup"])
@pytest.mark.parametrize("kind", ["plain", "timestamps"])
def test_null_control_without_ir_the_same_history_is_cut_to_500_lines(kind: str, ending: str):
    old = old_history(kind)
    typed = ["echo new-1", "echo new-2"]
    with session(case_for(), files={".bash_history": old}, env=NO_HISTFILE) as s:
        type_lines(s.host, typed)
        finish_by(s.host, ending, typed)
    new = (s.home / ".bash_history").read_text()
    assert not new.startswith(old)
    commands = [line for line in new.splitlines() if not line.startswith("#")]
    assert len(commands) <= 500, len(commands)


def two_sessions(options: tuple[str, ...]) -> str:
    """Two logins of the same account at once, each types a line, a ends first; the history file afterwards."""
    with session(case_for(*options), files={".bash_history": old_history("plain")}, env=NO_HISTFILE) as a:
        with session(case_for(*options), env={"HISTFILE": None, "HOME": str(a.home)}, share=(a.home,)) as b:
            ask(a.host, "echo from-a")
            ask(b.host, "echo from-b")
            leave(a.host)
            leave(b.host)
    return (a.home / ".bash_history").read_text()


@needs_ir
def test_with_ir_two_sessions_at_once_both_append_their_lines_and_neither_overwrites_the_other():
    assert two_sessions(("--ir",)) == old_history("plain") + "echo from-a\nexit 0\necho from-b\nexit 0\n"


def test_null_control_without_ir_the_two_sessions_lose_lines():
    assert two_sessions(()) != old_history("plain") + "echo from-a\nexit 0\necho from-b\nexit 0\n"


def history_settings(*options: str) -> tuple[str, str, str]:
    with session(case_for(*options), env=NO_HISTFILE) as s:
        found = (
            rc.value(s.host, "$HISTSIZE"),
            rc.value(s.host, "$HISTFILESIZE"),
            rc.value(s.host, "$(shopt -q histappend && echo on || echo off)"),
        )
        leave(s.host)
    return found


@needs_ir
def test_with_ir_the_history_has_room_for_2_000_000_000_lines_and_is_appended_not_rewritten():
    assert history_settings("--ir") == ("2000000000", "2000000000", "on")


def test_null_control_without_ir_the_history_is_the_default_of_bash():
    size, file_size, append = history_settings()
    assert (size, append) == ("500", "off")
    assert file_size in ("500", "")


# --- --no-history: the history file of the host is not touched ------------------------------------------------

OLD_TIME = 1_600_000_000_000_000_000  # the files of the host are this old (nanoseconds since 1970)
LINE = "shld: shell history is NOT written on this host (--no-history); logins and audit logs still are"
HISTORY = old_history("plain")


def snapshot(path: Path) -> tuple[bytes, int]:
    """What the file holds and when it was changed."""
    return path.read_bytes(), path.stat().st_mtime_ns


def names(home: Path) -> list[str]:
    return sorted(p.name for p in home.iterdir())


# The hosts of the test line: what the home directory holds, and which file is the history of the host.
NH_HOSTS: dict[str, tuple[dict[str, str], str]] = {
    "plain": ({".bash_history": HISTORY}, ".bash_history"),
    "prompt command": (
        {".bash_history": HISTORY, ".bash_profile": "PROMPT_COMMAND='history -a'\n"},
        ".bash_history",
    ),
    "HISTFILE from the profile": ({".myhist": HISTORY, ".profile": "HISTFILE=~/.myhist\n"}, ".myhist"),
}


@pytest.mark.parametrize("ending", ["exit", "hangup"])
@pytest.mark.parametrize("host", list(NH_HOSTS))
def test_with_no_history_the_history_file_of_the_host_keeps_its_bytes_and_its_time_from_login_to_the_end(
    host: str, ending: str
):
    files, watched = NH_HOSTS[host]
    typed = ["echo new-1", "echo new-2"]
    with session(case_for("--no-history"), files=files, env=NO_HISTFILE, aged=OLD_TIME) as s:
        before, listing = snapshot(s.home / watched), names(s.home)
        type_lines(s.host, typed)
        finish_by(s.host, ending, typed)
    assert snapshot(s.home / watched) == before
    assert names(s.home) == listing, "no file of the history appeared"


@pytest.mark.parametrize("ending", ["exit", "hangup"])
@pytest.mark.parametrize("host", list(NH_HOSTS))
def test_null_control_without_no_history_the_same_hosts_get_the_new_lines_and_a_new_time(host: str, ending: str):
    files, watched = NH_HOSTS[host]
    typed = ["echo new-1", "echo new-2"]
    with session(case_for(), files=files, env=NO_HISTFILE, aged=OLD_TIME) as s:
        before, _ = snapshot(s.home / watched)
        type_lines(s.host, typed)
        finish_by(s.host, ending, typed)
    after, mtime = snapshot(s.home / watched)
    assert after != before and mtime != OLD_TIME
    assert b"echo new-1\n" in after


SELF_WRITING = {
    # The host writes by itself, to a file of its own: named as a limit, the tool does not stop it.
    "HISTFILE=~/h; history -a": ("PROMPT_COMMAND='HISTFILE=~/h; history -a'\n", "h"),
    "history -a ~/own": ("PROMPT_COMMAND='history -a ~/own'\n", "own"),
}


@pytest.mark.parametrize("host", list(SELF_WRITING))
def test_a_host_that_writes_its_history_by_itself_is_not_stopped_but_its_own_history_file_stays_untouched(host: str):
    profile, written = SELF_WRITING[host]
    files = {".bash_history": HISTORY, ".bash_profile": profile}
    with session(case_for("--no-history"), files=files, env=NO_HISTFILE, aged=OLD_TIME) as s:
        before, listing = snapshot(s.home / ".bash_history"), names(s.home)
        type_lines(s.host, ["echo new-1"])
        leave(s.host)
    assert snapshot(s.home / ".bash_history") == before
    assert names(s.home) == sorted({*listing, written}), "the host made its file, and nothing else appeared"
    assert b"echo new-1" in (s.home / written).read_bytes(), "the limit: the host writes what it was told to write"


def test_with_no_history_the_history_file_of_the_environment_is_kept_too():
    with session(
        case_for("--no-history"),
        files={".bash_history": HISTORY},
        env={"HISTFILE": "{home}/.bash_history"},
        aged=OLD_TIME,
    ) as s:
        before = snapshot(s.home / ".bash_history")
        assert rc.value(s.host, "${HISTFILE-unset}") == "unset"
        assert "old command 2999" in ask(s.host, "history | tail -n 3")
        type_lines(s.host, ["echo new-1"])
        leave(s.host)
    assert snapshot(s.home / ".bash_history") == before


def test_a_start_file_that_sets_the_size_of_the_history_file_does_not_cut_it_with_no_history():
    files = {".bash_history": HISTORY, ".bash_profile": "HISTSIZE=5\nHISTFILESIZE=5\n"}
    with session(case_for("--no-history"), files=files, env=NO_HISTFILE, aged=OLD_TIME) as s:
        before = snapshot(s.home / ".bash_history")
        leave(s.host)
    assert snapshot(s.home / ".bash_history") == before
    # Null control: without the option bash cuts the file at once (while the start file is read).
    with session(case_for(), files=files, env=NO_HISTFILE, aged=OLD_TIME) as s:
        leave(s.host)
    assert len((s.home / ".bash_history").read_text().splitlines()) < 100


def test_with_no_history_arrow_up_finds_the_lines_of_the_host_and_the_new_ones_and_histfile_is_gone():
    with session(case_for("--no-history"), files={".bash_history": HISTORY}, env=NO_HISTFILE) as s:
        assert rc.value(s.host, "${HISTFILE-unset}") == "unset"
        assert "old command 2999" in ask(s.host, "history | tail -n 3")
        ask(s.host, "echo new-1")
        assert "echo new-1" in ask(s.host, "history | tail -n 3")
        leave(s.host)
    # Null control: the shell without the option has the same lines in memory, and HISTFILE is set.
    with session(case_for(), files={".bash_history": HISTORY}, env=NO_HISTFILE) as s:
        assert rc.value(s.host, "${HISTFILE-unset}") == f"{s.home}/.bash_history"
        assert "old command 2999" in ask(s.host, "history | tail -n 3")
        leave(s.host)


def test_with_no_history_one_line_says_so_before_the_first_prompt_and_without_the_option_there_is_none():
    with session(case_for("--no-history"), env=NO_HISTFILE) as s:
        up = s.host.buf.find(s.case.up)
        assert rc.clean_text(s.host.buf[:up]).count(LINE) == 1
        assert rc.clean_text(s.host.buf).count("NOT written") == 1
        leave(s.host)
    with session(case_for(), env=NO_HISTFILE) as s:
        assert "NOT written" not in rc.clean_text(s.host.buf)
        leave(s.host)


# The text that a host puts in PROMPT_COMMAND, each ending in another way; every one of them sets HISTFILE.
PC_ENDINGS = {
    "no ending": "PROMPT_COMMAND='HISTFILE=~/zz'",
    "semicolon": "PROMPT_COMMAND='HISTFILE=~/zz;'",
    "comment": "PROMPT_COMMAND='HISTFILE=~/zz # a comment'",
    "backslash": "PROMPT_COMMAND='HISTFILE=~/zz \\'",
    "backslash after a command": "PROMPT_COMMAND='HISTFILE=~/zz; true \\'",
    "empty text first": "PROMPT_COMMAND=''",
    "array": "PROMPT_COMMAND=('HISTFILE=~/zz' 'true')",
    "array, the second entry": "PROMPT_COMMAND=('true' 'HISTFILE=~/zz')",
}


@pytest.mark.parametrize("form", list(PC_ENDINGS))
def test_with_no_history_a_prompt_command_of_the_host_cannot_bring_histfile_back_and_the_status_stays_right(form: str):
    files = {".bash_history": HISTORY, ".bash_profile": PC_ENDINGS[form] + "\n"}
    with session(case_for("--no-history"), files=files, env=NO_HISTFILE, aged=OLD_TIME) as s:
        before = snapshot(s.home / ".bash_history")
        for command, status in (("(exit 3)", "3"), ("true", None)):
            line2 = "".join(text for text, _ in rc.prompt_of(rc.ask_raw(s.host, command))[1])
            assert line2 == (f"╰─{status} ❯ " if status else "╰─❯ "), line2
        assert rc.value(s.host, "${HISTFILE-unset}") == "unset"
        leave(s.host)
    assert snapshot(s.home / ".bash_history") == before


@pytest.mark.parametrize("name", ["alias", "function"])
@pytest.mark.parametrize("form", ["no ending", "array"])
def test_with_no_history_an_alias_or_a_function_unset_of_the_host_does_not_break_the_promise(name: str, form: str):
    own = {"alias": "alias unset=true\n", "function": "unset() { return 0; }\n"}[name]
    files = {".bash_history": HISTORY, ".bash_profile": own + PC_ENDINGS[form] + "\n"}
    with session(case_for("--no-history"), files=files, env=NO_HISTFILE, aged=OLD_TIME) as s:
        before = snapshot(s.home / ".bash_history")
        ask(s.host, "true")
        assert rc.value(s.host, "${HISTFILE-unset}") == "unset"
        type_lines(s.host, ["echo new-1"])
        leave(s.host)
    assert snapshot(s.home / ".bash_history") == before


# A text that ends in a backslash does not even run by itself in bash (it waits for a next line that is not there).
@pytest.mark.parametrize("form", ["no ending", "semicolon", "comment"])
def test_null_control_without_the_option_the_same_prompt_commands_do_set_histfile(form: str):
    files = {".bash_history": HISTORY, ".bash_profile": PC_ENDINGS[form] + "\n"}
    with session(case_for(), files=files, env=NO_HISTFILE) as s:
        ask(s.host, "true")
        assert rc.value(s.host, "${HISTFILE-unset}") == f"{s.home}/zz"
        leave(s.host)


READ_ONLY = {
    "HISTFILE": ("HISTFILE=~/.bash_history\nreadonly HISTFILE\n", "histfile"),
    "PROMPT_COMMAND": ("PROMPT_COMMAND='true'\nreadonly PROMPT_COMMAND\n", "promptcmd"),
    "PROMPT_COMMAND not set": ("readonly PROMPT_COMMAND\n", "promptcmd"),
}


@pytest.mark.parametrize("which", list(READ_ONLY))
def test_a_read_only_histfile_or_prompt_command_makes_the_rc_say_no_instead_of_up_and_end_without_touching_the_file(
    which: str,
):
    profile, code = READ_ONLY[which]
    files = {".bash_history": HISTORY, ".bash_profile": profile}
    with session(case_for("--no-history"), files=files, env=NO_HISTFILE, aged=OLD_TIME, ready=False) as s:
        before = snapshot(s.home / ".bash_history")
        answer(s.host, s.case)
        s.host.expect(f"\x1b]7711;{s.case.mark};NO:{code}\x07".encode())
        assert s.host.finish() == 1
        assert s.case.up not in s.host.buf
        assert "NOT written" not in rc.clean_text(s.host.buf), "the line is for a promise that holds"
    assert snapshot(s.home / ".bash_history") == before


@pytest.mark.parametrize(
    "profile",
    [
        "readonly HISTFILE\n",  # read-only and not set: nothing can write the history file with it
        "HISTFILE=~/.bash_history\nPROMPT_COMMAND='true'\n",  # null control: set, not read-only
    ],
)
def test_the_promise_holds_when_histfile_is_read_only_but_not_set_and_the_shell_comes_up(profile: str):
    files = {".bash_history": HISTORY, ".bash_profile": profile}
    with session(case_for("--no-history"), files=files, env=NO_HISTFILE, aged=OLD_TIME) as s:
        before = snapshot(s.home / ".bash_history")
        assert rc.value(s.host, "${HISTFILE-unset}") == "unset"
        type_lines(s.host, ["echo new-1"])
        leave(s.host)
    assert snapshot(s.home / ".bash_history") == before


# --- --tmux: a session on the host that outlives the connection ---------------------------------------------

TMUX = shutil.which("tmux")
needs_tmux = pytest.mark.skipif(not TMUX or bool(IMAGE), reason="needs tmux on the host side: not the bash images")
INNER = b"INNER# "  # the prompt of the shell inside tmux (the profile of the test host sets it)
WORK_DIRS: list[Path] = []


def short_dir() -> Path:
    """A directory with a short path for the socket of tmux (the limit is about 100 characters)."""
    base = Path(tempfile.gettempdir() if sys.platform != "darwin" else "/tmp")  # noqa: S108
    directory = Path(tempfile.mkdtemp(prefix="t2m", dir=base))
    WORK_DIRS.append(directory)
    return directory


def tmux_cmd(socket_dir: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """`tmux` of the tests against the private server of this test."""
    env = {"TMUX_TMPDIR": str(socket_dir), "PATH": os.environ["PATH"], "TERM": "xterm"}
    return subprocess.run([str(TMUX), *args], capture_output=True, text=True, env=env, timeout=20, check=False)  # noqa: S603


@pytest.fixture
def socket_dir() -> Iterator[Path]:
    """The directory of the private `tmux` server of one test; the server is killed at the end (only this one)."""
    directory = short_dir()
    try:
        yield directory
    finally:
        tmux_cmd(directory, "kill-server")
        shutil.rmtree(directory, ignore_errors=True)  # made by this fixture, with the socket of its own server in it


@contextlib.contextmanager
def tmux_session(
    case: Case,
    socket_dir: Path,
    files: dict[str, str] | None = None,
    env: dict[str, str | None] | None = None,
    wait_up: bool = True,
):
    """A login with the bash of the tool, in which the test plays the host: it answers `RDY`, and the rest is for the
    test to read. The private `tmux` server belongs to the fixture."""
    path = f"/usr/bin:/bin:{Path(str(TMUX)).parent}"
    wanted = {"TMUX_TMPDIR": str(socket_dir), "PATH": path, "HISTFILE": None, **(env or {})}
    files = {".bash_profile": "PS1='INNER# '\n", **(files or {})}
    with session(case, files=files, env=wanted, shell="bash", ready=False) as s:  # noqa: S604
        answer(s.host, s.case)
        if wait_up:
            s.host.expect(s.case.up)
        yield s


def tmux_line(name: str, kind: str) -> bytes:
    return f"shld: tmux session {name} ({kind}): keeps running on this host until you end it\r\n".encode()


@needs_tmux
def test_tmux_new_session_runs_as_the_first_command_and_detaching_brings_the_prompt_of_the_tool(socket_dir: Path):
    with tmux_session(case_for("--tmux", "w1"), socket_dir) as s:
        s.host.expect(tmux_line("w1", "new"))
        s.host.expect(INNER)
        s.host.send(b'echo "IN-${TMUX:+yes}"\r')
        s.host.expect(b"IN-yes")
        s.host.expect(INNER)
        detach(socket_dir, "w1")
        s.host.expect(b"[detached (from session w1)]")
        s.host.expect_re(rc.PROMPT)
        assert rc.value(s.host, "${TMUX-unset}") == "unset", "the shell of the tool is not in tmux"
        assert tmux_cmd(socket_dir, "has-session", "-t", "=w1").returncode == 0, "the session keeps running"
        leave(s.host)
        # the receipt names tmux, and says that what runs inside it is not checked (and does not, without `--tmux`)
        shown = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", s.host.output().decode(errors="replace")).replace("\r\n", "\n")
        assert re.search(r"^ {9}programs shld started on the host: .*head, tmux \(--tmux\)", shown, re.M), shown
        assert "tmux session w1: not checked\n" in shown, shown


def detach(socket_dir: Path, name: str) -> None:
    """What `C-b d` does: the client of the session goes (typing the keys is the same, but the terminal of the test
    does not answer the questions that a newer tmux asks, and then it does not read them reliably)."""
    assert tmux_cmd(socket_dir, "detach-client", "-s", name).returncode == 0


def inside_tmux_make_a_mark(s) -> None:
    """In the session: a second window, and a session option, so that a change of either would show."""
    s.host.send(b"tmux new-window -d; tmux set-option status-left MARK-1; echo ok-$((6*7))\r")
    s.host.expect(b"ok-42")


def what_tmux_holds(socket_dir: Path, name: str) -> tuple[str, str]:
    windows = tmux_cmd(
        socket_dir, "list-windows", "-t", f"={name}", "-F", "#{window_id} #{window_name} #{window_layout}"
    )
    options = tmux_cmd(socket_dir, "show-options", "-t", name)
    assert windows.returncode == 0 and options.returncode == 0, (windows.stderr, options.stderr)
    return windows.stdout, options.stdout


@needs_tmux
def test_tmux_existing_session_is_attached_unchanged_after_detach_and_after_the_connection_was_lost(socket_dir: Path):
    case = case_for("--tmux", "w2")
    with tmux_session(case, socket_dir) as s:
        s.host.expect(tmux_line("w2", "new"))
        s.host.expect(INNER)
        inside_tmux_make_a_mark(s)
        held = what_tmux_holds(socket_dir, "w2")
        assert held[0].count("\n") == 2 and "MARK-1" in held[1]
        detach(socket_dir, "w2")
        s.host.expect_re(rc.PROMPT)
        leave(s.host)
        # opened again after a detach: the same session, nothing changed
        with tmux_session(case, socket_dir) as t:
            t.host.expect(tmux_line("w2", "existing"))
            t.host.expect(INNER)
            assert what_tmux_holds(socket_dir, "w2") == held
            hang_up(t.host)  # the connection is lost while attached (ssh killed, network gone)
        assert what_tmux_holds(socket_dir, "w2") == held
        # Null control: the comparison does see a change of the session.
        assert tmux_cmd(socket_dir, "new-window", "-d", "-t", "=w2").returncode == 0
        assert what_tmux_holds(socket_dir, "w2") != held


@needs_tmux
def test_tmux_when_the_last_shell_ends_the_session_ends_and_the_prompt_of_the_tool_comes(socket_dir: Path):
    with tmux_session(case_for("--tmux", "w3"), socket_dir) as s:
        s.host.expect(tmux_line("w3", "new"))
        s.host.expect(INNER)
        s.host.send(b"exit\r")
        s.host.expect(b"[exited]")
        s.host.expect_re(rc.PROMPT)
        assert rc.value(s.host, "$(tmux has-session -t =w3 2>/dev/null && echo alive || echo gone)") == "gone"
        leave(s.host)


def fake_tmux(directory: Path, sessions: tuple[str, ...] = (), new_status: int = 0) -> tuple[Path, Path]:
    """A `tmux` that writes down its calls: (the directory for `PATH`, the file of the calls). It has the sessions
    `sessions`; like the real one it lists them by `list-sessions` only, and fails when there is none. An old tmux (1.8)
    knows no `has-session -t =NAME`, so the stand-in does not answer it either."""
    listing = "".join(f"{name}\\n" for name in sessions)
    bin_dir = directory / "fakebin"
    bin_dir.mkdir()
    log = directory / "calls"
    script = bin_dir / "tmux"
    listed = "exit 0" if sessions else "echo no server running >&2; exit 1"
    script.write_text(
        f'#!/bin/sh\necho "$*" >> {log}\ncase "$1" in list-sessions) printf "{listing}"; {listed};; '
        f"has-session) exit 9;; new-session) exit {new_status};; esac\nexit 0\n"
    )
    script.chmod(0o755)
    return bin_dir, log


LISTING = "list-sessions -F #{session_name}"


def calls_of(log: Path) -> list[str]:
    return log.read_text().splitlines() if log.exists() else []


def with_path(case: Case, path: str, env: dict[str, str | None] | None = None, share: tuple[Path, ...] = ()):
    """The `PATH` of the host is set by its profile, after `/etc/profile` (on a Mac that file rebuilds it). `share`: the
    folders of the test that a host in a container sees too."""
    files = {".bash_profile": f"PATH={path}\n"}
    return session(case, files=files, env={"HISTFILE": None, **(env or {})}, shell="bash", share=share)  # noqa: S604


def with_fake(case: Case, directory: Path, bin_dir: Path, env: dict[str, str | None] | None = None):
    return with_path(case, f"{bin_dir}:/usr/bin:/bin", env, share=(directory,))


@pytest.mark.parametrize("options", [(), ("--no-history",)])
def test_without_tmux_the_option_nothing_starts_tmux_and_with_it_the_two_calls_are_made_in_order(
    options: tuple[str, ...], tmp_path: Path
):
    bin_dir, log = fake_tmux(tmp_path)
    with with_fake(case_for(*options), tmp_path, bin_dir) as s:
        type_lines(s.host, ["true"])
        leave(s.host)
    assert calls_of(log) == [], "tmux was not started without --tmux"
    if not options:  # null control: with the option the same host does call it
        with with_fake(case_for("--tmux", "w4"), tmp_path, bin_dir) as s:
            assert (
                rc.clean_text(s.host.buf).count(
                    "shld: tmux session w4 (new): keeps running on this host until you end it"
                )
                == 1
            )
            leave(s.host)
        assert calls_of(log) == [LISTING, "new-session -A -s w4"]


def test_tmux_says_existing_when_the_session_is_there_and_names_a_status_when_tmux_fails(tmp_path: Path):
    bin_dir, log = fake_tmux(tmp_path, sessions=("w0", "w5", "w9"), new_status=3)
    with with_fake(case_for("--tmux", "w5"), tmp_path, bin_dir) as s:
        text = rc.clean_text(s.host.buf)
        assert "shld: tmux session w5 (existing): keeps running on this host until you end it" in text
        assert "shld: tmux ended with status 3" in text
        assert "(new)" not in text
        leave(s.host)
    assert calls_of(log) == [LISTING, "new-session -A -s w5"]


@pytest.mark.parametrize(
    ("sessions", "kind"),
    [
        (("w8",), "existing"),
        (("a", "w8", "b"), "existing"),  # in the middle of the list
        (("w8x",), "new"),  # a session whose name only begins with the name
        (("xw8",), "new"),  # ... or only ends with it
        (("w", "w88", "8"), "new"),
        ((), "new"),  # no server: the list fails
    ],
)
def test_tmux_compares_the_name_with_whole_lines_of_the_list_without_a_second_program(
    sessions: tuple[str, ...], kind: str, tmp_path: Path
):
    """An old tmux knows no `has-session -t =NAME`; so the name is compared with `list-sessions -F` (centos7: 1.8)."""
    bin_dir, log = fake_tmux(tmp_path, sessions=sessions)
    with with_fake(case_for("--tmux", "w8"), tmp_path, bin_dir) as s:
        text = rc.clean_text(s.host.buf)
        assert f"shld: tmux session w8 ({kind}): keeps running on this host until you end it" in text
        assert "no server running" not in text, "the error of the listing is not for the user"
        leave(s.host)
    assert calls_of(log) == [LISTING, "new-session -A -s w8"]


def test_tmux_inside_tmux_says_so_and_does_not_call_it(tmp_path: Path):
    bin_dir, log = fake_tmux(tmp_path)
    inside = {"TMUX": "/tmp/x,1,0"}  # noqa: S108
    with with_fake(case_for("--tmux", "w6"), tmp_path, bin_dir, env=inside) as s:
        text = rc.clean_text(s.host.buf)
        assert text.count("shld: already inside tmux: w6 is not started") == 1
        assert "keeps running" not in text
        leave(s.host)
    assert calls_of(log) == []
    # Null control: the same host outside of tmux starts it.
    with with_fake(case_for("--tmux", "w6"), tmp_path, bin_dir) as s:
        leave(s.host)
    assert calls_of(log) == [LISTING, "new-session -A -s w6"]


def test_tmux_missing_on_the_host_says_so_and_the_session_goes_on_without_it(tmp_path: Path):
    bin_dir = tmp_path / "nobin"
    bin_dir.mkdir()
    for name in ("bash", "sh", "stty", "head", "base64", "id", "dirname", "cat", "ls", "uname"):
        found = shutil.which(name, path="/usr/bin:/bin")
        if found:
            (bin_dir / name).symlink_to(found)
    with with_path(case_for("--tmux", "w7"), str(bin_dir)) as s:
        text = rc.clean_text(s.host.buf)
        assert text.count("shld: tmux is missing on this host: session without it") == 1
        assert "keeps running" not in text
        assert rc.value(s.host, "$((6*7))") == "42"
        leave(s.host)
    # Null control: with a `tmux` in the `PATH` there is no such line.
    fake_dir = tmp_path / "with"
    fake_dir.mkdir()
    bin2, _ = fake_tmux(fake_dir)
    with with_fake(case_for("--tmux", "w7"), fake_dir, bin2) as s:
        assert "tmux is missing" not in rc.clean_text(s.host.buf)
        leave(s.host)


@needs_tmux
def test_a_host_that_starts_tmux_itself_in_its_profile_does_not_get_in_the_way(socket_dir: Path):
    profile = "PS1='INNER# '\n[ -z \"$TMUX\" ] && tmux new-session -A -s hostmain\n"
    with tmux_session(case_for("--tmux", "ours"), socket_dir, files={".bash_profile": profile}, wait_up=False) as s:
        s.host.expect(INNER)  # the tmux of the host: the profile started it before the rc was done
        detach(socket_dir, "hostmain")
        s.host.expect(b"[detached (from session hostmain)]")
        s.host.expect(s.case.up)
        s.host.expect(tmux_line("ours", "new"))
        s.host.expect(INNER)
        detach(socket_dir, "ours")
        s.host.expect(b"[detached (from session ours)]")
        s.host.expect_re(rc.PROMPT)
        assert rc.value(s.host, "$(tmux list-sessions -F '#{session_name}' | sort | tr '\\n' ' ')") == "hostmain ours "
        leave(s.host)


def run_tool(*words: str) -> tuple[int, str]:
    """The tool on a terminal with these words; it refuses before it asks `ssh` for anything."""
    import cases

    with Host(
        [str(cases.shld_binary()), *words],
        {"PATH": os.environ["PATH"], "TERM": "xterm", "HOME": str(Path.home())},
        Path.cwd(),
    ) as host:
        status = host.finish(timeout=20)
        return status, rc.clean_text(host.output()).strip()


@pytest.mark.parametrize(
    ("words", "message"),
    [
        (["--tmux", "a;b", "web01"], "shld: --tmux needs a session name of letters, digits, - and _"),
        (["--tmux", "$(id)", "web01"], "shld: --tmux needs a session name of letters, digits, - and _"),
        (
            ["--ir", "--tmux", "a", "web01"],
            "shld: --tmux cannot be combined with --ir: the session would stay on the host",
        ),
        (
            ["--no-history", "--tmux", "a", "web01"],
            "shld: --tmux cannot be combined with --no-history: shells inside tmux write their history",
        ),
    ],
)
def test_tmux_with_a_bad_name_or_with_ir_or_no_history_is_refused_with_status_2_before_any_connection(
    words: list[str], message: str
):
    assert run_tool(*words) == (2, message)


# --- two findings of the review of the rc ----------------------------------------------------------------------


EXPORTED = "if printenv PS1 >/dev/null; then echo CH-exported; else echo CH-not-exported; fi"


def test_a_host_that_exports_ps1_does_not_hand_the_prompt_of_the_tool_to_the_shells_below():
    profile = {".bash_profile": "export PS1='host> '\n"}
    with session(case_for(), files=profile, env=NO_HISTFILE) as s:
        assert "CH-not-exported" in ask(s.host, EXPORTED)
        assert rc.value(s.host, "$(bash --norc -i </dev/null 2>&1 | grep -c '╭─')") == "0"
        leave(s.host)
    # Null control: once PS1 is exported again, the shell below gets the text of the tool.
    with session(case_for(), env=NO_HISTFILE) as s:
        ask(s.host, "export PS1")
        assert "CH-exported" in ask(s.host, EXPORTED)
        assert int(rc.value(s.host, "$(bash --norc -i </dev/null 2>&1 | grep -c '╭─')")) >= 1
        leave(s.host)


BROKEN = re.compile(r"Bad substitution|Syntax error")


def test_dash_as_a_shell_below_does_not_stop_with_bad_substitution():
    profile = {".bash_profile": "export PS1='host> '\n"}
    command = "echo 'echo CHILD-OK' | dash -i 2>&1"
    with session(case_for(), files=profile, env=NO_HISTFILE) as s:
        if rc.value(s.host, "$(command -v dash)") == "":
            pytest.skip("needs dash as the `sh` that reads PS1 from the environment")
        out = ask(s.host, command)
        assert "CHILD-OK" in out and not BROKEN.search(out), out
        leave(s.host)
    with session(case_for(), env=NO_HISTFILE) as s:  # null control: exported again
        ask(s.host, "export PS1")
        assert BROKEN.search(ask(s.host, command))
        leave(s.host)


def test_blanks_before_set_in_the_inputrc_of_the_user_are_read_as_readline_reads_them():
    rcfile = "  set show-all-if-ambiguous off\n\tset mark-symlinked-directories off\nset  completion-ignore-case on\n"
    with session(case_for(), files={".inputrc": rcfile}, env={**NO_HISTFILE, "INPUTRC": "{home}/.inputrc"}) as s:
        for name in ("show-all-if-ambiguous", "mark-symlinked-directories"):
            assert rc.bound(s, name).endswith("off"), (name, rc.bound(s, name))
        leave(s.host)
    # Null control: the same names without those lines in the file get the setting of the tool.
    with session(
        case_for(),
        files={".inputrc": "set completion-ignore-case on\n"},
        env={**NO_HISTFILE, "INPUTRC": "{home}/.inputrc"},
    ) as s:
        for name in ("show-all-if-ambiguous", "mark-symlinked-directories"):
            assert rc.bound(s, name).endswith("on"), (name, rc.bound(s, name))
        leave(s.host)


# --- the real tool against the lab `sshd`: how the session ends, and the start files (the container) -----------

container_only = pytest.mark.skipif(
    not IN_CONTAINER, reason="changes files of the host (/etc) and its login shell: container"
)


def host_shells_gone() -> bool:
    """No shell of the tool is left on the host: the history is written (or not) once they are all gone."""
    return not [1 for _, (_, _, command) in process_table().items() if command.startswith("bash --posix")]


def real_history(
    base: Path, options: tuple[str, ...], how: str, files: dict[str, str] | None = None
) -> tuple[Path, list[str]]:
    """The real tool with `options` against the lab host, whose home is `base/home`; the session types two lines and
    ends as `how` says (`exit`, the `~.` of ssh, SIGKILL of the tool). Returns the home and the typed lines."""
    from test_handshake_lab import WAIT_REAL, expect_prompt, real_run

    home = base / "home"
    home.mkdir()
    for name, text in (files or {}).items():
        (home / name).write_text(text)
        os.utime(home / name, ns=(OLD_TIME, OLD_TIME))
    env = {"HOME": str(home), "HISTFILE": str(home / ".bash_history")}
    typed = ["echo $((6*7))", "echo $((7*7))"]
    with real_run(base, None, host_env=env) as lb:
        argv = [shld(), *options, "-F", str(lb.config), lb.host]
        with Session(base, "", argv=argv) as s:
            assert expect_prompt(s, WAIT_REAL), s.received
            for line, answer_ in zip(typed, ("42", "49"), strict=True):
                s.type(line.encode() + b"\r")
                assert s.expect(answer_.encode(), 10), s.received
            if how == "exit":
                s.type(b"exit 0\r")
                typed.append("exit 0")
                assert s.end(15) == ("exited", 0)
            elif how == "tilde-dot":
                s.type(b"\r~.")
                assert s.end(15) is not None
            else:
                s.send(signal.SIGKILL)
                assert s.status() == ("signaled", signal.SIGKILL)
        assert wait_for(host_shells_gone, 15), "the shell of the host did not end"
    return home, typed


@container_only
@pytest.mark.parametrize("how", ["exit", "tilde-dot", "kill"])
def test_the_real_tool_with_ir_keeps_the_history_of_the_host_whole_however_the_session_ends(tmp_path: Path, how: str):
    old = old_history("timestamps")
    home, typed = real_history(tmp_path, ("--ir",), how, {".bash_history": old})
    new = (home / ".bash_history").read_text()
    assert new.startswith(old)
    assert new[len(old) :] == "".join(f"{line}\n" for line in typed)


@container_only
@pytest.mark.parametrize("how", ["exit", "tilde-dot", "kill"])
def test_the_real_tool_with_no_history_leaves_the_history_file_of_the_host_as_it_was_however_the_session_ends(
    tmp_path: Path, how: str
):
    old = old_history("plain")
    home, _ = real_history(tmp_path, ("--no-history",), how, {".bash_history": old})
    # `real_history` waited until the shell of the host was gone; the next test is the same run, which changes the file.
    assert snapshot(home / ".bash_history") == (old.encode(), OLD_TIME)


@container_only
def test_null_control_the_real_tool_without_no_history_writes_the_lines_of_the_session(tmp_path: Path):
    old = old_history("plain")
    home, typed = real_history(tmp_path, (), "tilde-dot", {".bash_history": old})
    assert (home / ".bash_history").read_text().endswith("".join(f"{line}\n" for line in typed))


MARKS = ("etc-profile", "etc-bashrc", "bash-profile", "bashrc", "bash-env", "env")


@contextlib.contextmanager
def marked_etc(marks: Path):
    """`/etc/profile` and `/etc/bash.bashrc` of the container each write their name into `marks`; the files are given
    back as they were in `finally` (their text is written back; nothing is removed)."""
    names = {"/etc/profile": "etc-profile", "/etc/bash.bashrc": "etc-bashrc"}
    old = {path: Path(path).read_text() for path in names}
    try:
        for path, name in names.items():
            Path(path).write_text(old[path] + f"\necho {name} >> {marks}\n")
        yield
    finally:
        for path, text in old.items():
            Path(path).write_text(text)


def run_with_marks(base: Path, options: tuple[str, ...], shell: str = "sh") -> list[str]:
    """One session of the real tool on a host in which every start file writes its mark; the marks that were written."""
    from test_handshake_lab import WAIT_REAL, expect_prompt, login_shell, real_run

    base.mkdir()
    marks = base / "marks"
    home = base / "home"
    home.mkdir()
    for name, text in {
        ".bash_profile": f"echo bash-profile >> {marks}\n. ~/.bashrc\n",
        ".bashrc": f"echo bashrc >> {marks}\n",
        ".profile": f"echo profile >> {marks}\n",
        "bash_env": f"echo bash-env >> {marks}\n",
        "env": f"echo env >> {marks}\n",
    }.items():
        (home / name).write_text(text)
    env = {"HOME": str(home), "HISTFILE": "/dev/null", "BASH_ENV": str(home / "bash_env"), "ENV": str(home / "env")}
    with login_shell(shell), marked_etc(marks), real_run(base, None, host_env=env) as lb:
        with Session(base, "", argv=[shld(), *options, "-F", str(lb.config), lb.host]) as s:
            assert expect_prompt(s, WAIT_REAL), s.received
            s.type(b"exit 0\r")
            assert s.end(15) == ("exited", 0)
    return marks.read_text().split() if marks.exists() else []


@container_only
def test_with_ir_no_start_file_runs_through_the_start_command_and_without_it_they_do(tmp_path: Path):
    assert run_with_marks(tmp_path / "ir", ("--ir",)) == []
    # Null control: the same host, the same files, without `--ir`: the start files of a login shell run.
    plain = run_with_marks(tmp_path / "plain", ())
    assert {"etc-profile", "etc-bashrc", "bash-profile", "bashrc"} <= set(plain), plain
    # (`bashrc` comes first and twice here: Debian bash reads `~/.bashrc` itself when `sshd` runs it, and so does the
    # trial start of the tool. With `--ir` the clean environment has no `SSH_CLIENT`, so it does not.)
    assert "env" not in plain, (
        "ENV is the start of the tool itself in a shell that reads it (and ours is not the host's)"
    )


@container_only
def test_the_known_limit_a_login_shell_that_is_bash_reads_its_bashrc_before_the_start_command_of_the_tool(
    tmp_path: Path,
):
    marks = run_with_marks(tmp_path / "ir-bash", ("--ir",), shell="bash")  # noqa: S604
    # sshd starts the login shell of the account with the start command; a bash there reads what Debian built it to read
    # before the tool can do anything. This is the host, not the tool: it is the same without the tool (README).
    assert "bashrc" in marks or "bash-env" in marks, marks
    assert "bash-profile" not in marks and "etc-profile" not in marks, marks


def refused_run(base: Path, profile: str, timeout: float = 20) -> tuple[tuple[str, int] | None, str, tuple[bytes, int]]:
    """`--no-history` with this profile on the lab host: how the tool ended, what it showed, and the history file."""
    from test_handshake_lab import expect_prompt, real_run, screen

    home = base / "home"
    home.mkdir(parents=True)
    (home / ".bash_profile").write_text(profile)
    (home / ".bash_history").write_text(HISTORY)
    os.utime(home / ".bash_history", ns=(OLD_TIME, OLD_TIME))
    env = {"HOME": str(home), "HISTFILE": str(home / ".bash_history")}
    with real_run(base, None, host_env=env) as lb:
        with Session(base, "", argv=[shld(), "--no-history", "-F", str(lb.config), lb.host]) as s:
            if profile == "true\n":  # the host that is in order: the session comes up, and we end it
                assert expect_prompt(s, 20), s.received
                s.type(b"exit 0\r")
            ended = s.end(timeout)
            shown = screen(s)
    return ended, shown, snapshot(home / ".bash_history")


@container_only
@pytest.mark.parametrize(
    ("profile", "reason"),
    [
        ("HISTFILE=~/.bash_history\nreadonly HISTFILE\n", "HISTFILE is read-only"),
        ("PROMPT_COMMAND=true\nreadonly PROMPT_COMMAND\n", "PROMPT_COMMAND is read-only"),
        ("readonly PROMPT_COMMAND\n", "PROMPT_COMMAND is read-only"),
        ("exit 0\n", "the channel closed before the start was complete"),
    ],
)
def test_the_real_tool_refuses_no_history_with_exit_2_when_the_shell_cannot_keep_it_and_the_file_stays(
    tmp_path: Path, profile: str, reason: str
):
    ended, shown, history = refused_run(tmp_path / "bad", profile)
    assert ended == ("exited", 2), shown
    assert f"shld: --no-history cannot be kept on this host: {reason}; no session was opened" in shown
    assert "NOT written" not in shown
    assert history == (HISTORY.encode(), OLD_TIME)
    # Null control: a host that is in order gets its session and the line about the promise.
    ended, shown, history = refused_run(tmp_path / "good", "true\n")
    assert ended == ("exited", 0) and LINE in shown.replace("\r", ""), shown
    assert history == (HISTORY.encode(), OLD_TIME)


@container_only
@pytest.mark.timeout(80)
def test_the_real_tool_refuses_no_history_after_30_s_when_a_start_file_runs_another_program_with_exec(tmp_path: Path):
    ended, shown, history = refused_run(tmp_path / "exec", "exec sleep 300\n", timeout=50)
    assert ended == ("exited", 2), shown
    assert (
        "shld: --no-history cannot be kept on this host: the host did not answer within 30 s; no session was opened"
        in shown
    )
    assert history == (HISTORY.encode(), OLD_TIME)
    assert wait_for(lambda: not [1 for _, (_, _, command) in process_table().items() if command == "sleep 300"], 10), (
        "the program of the start file ends with the channel"
    )


@container_only
@needs_tmux
def test_the_real_tool_with_tmux_opens_the_session_first_and_detaching_gives_the_prompt_of_the_tool(
    tmp_path: Path, socket_dir: Path
):
    from test_handshake_lab import expect_prompt, real_run, screen

    home = tmp_path / "home"
    home.mkdir()
    (home / ".bash_profile").write_text("PS1='INNER# '\n")
    env = {"HOME": str(home), "TMUX_TMPDIR": str(socket_dir), "HISTFILE": "/dev/null"}
    with real_run(tmp_path, None, host_env=env) as lb:
        with Session(tmp_path, "", argv=[shld(), "--tmux", "real1", "-F", str(lb.config), lb.host]) as s:
            assert s.expect(tmux_line("real1", "new"), 20), s.received
            assert s.expect(INNER, 20), s.received
            s.type(b"echo $((6*7))\r")
            assert s.expect(b"42", 10), s.received
            detach(socket_dir, "real1")
            assert expect_prompt(s, 20), s.received  # the prompt of the tool
            s.type(b"exit 0\r")
            assert s.end(15) == ("exited", 0)
            assert screen(s).count("shld: ") == 1, "only the line about the session"
        assert tmux_cmd(socket_dir, "has-session", "-t", "=real1").returncode == 0, (
            "the session outlives the connection"
        )


@container_only
def test_a_host_without_a_usable_bash_gives_a_plain_session_that_says_tmux_was_not_started(tmp_path: Path):
    from test_handshake_lab import run_shld

    folder = tmp_path / "fakes"
    folder.mkdir()
    calls = tmp_path / "calls"
    (folder / "bash").write_text("#!/bin/sh\nexit 127\n")
    (folder / "tmux").write_text(f'#!/bin/sh\necho "$*" >> {calls}\nexit 0\n')
    for script in folder.iterdir():
        script.chmod(0o755)
    env = {"PATH": f"{folder}:/usr/bin:/bin:/usr/sbin:/sbin"}
    line = (
        b"shld: bash cannot be started on this host: plain session without prompt and colours; tmux was not started\r\n"
    )
    got = run_shld(tmp_path / "a", "--tmux", "w8", host_env=env, line=line)
    assert got.result == ("exited", 7) and got.typed_arrived and got.screen.count("shld: ") == 1, got.screen
    assert calls_of(calls) == [], "tmux was not started"
    # Null control: without `--tmux` the line has no such ending.
    plain = run_shld(tmp_path / "b", host_env=env, line=line.replace(b"; tmux was not started", b""))
    assert plain.result == ("exited", 7) and "tmux" not in plain.screen


def test_with_no_history_arrow_up_finds_the_lines_of_the_file_that_a_start_file_named():
    files = {".myhist": HISTORY, ".profile": "HISTFILE=~/.myhist\n"}
    with session(case_for("--no-history"), files=files, env=NO_HISTFILE, aged=OLD_TIME) as s:
        assert rc.value(s.host, "${HISTFILE-unset}") == "unset"
        assert "old command 2999" in ask(s.host, "history | tail -n 3")
        leave(s.host)
    # Null control: without the option HISTFILE is the file of the start file, and the lines are there too.
    with session(case_for(), files=files, env=NO_HISTFILE) as s:
        assert rc.value(s.host, "${HISTFILE-unset}") == f"{s.home}/.myhist"
        leave(s.host)


@needs_ir
def test_with_ir_and_no_history_together_the_file_stays_untouched_and_the_lines_are_in_memory():
    with session(
        case_for("--ir", "--no-history"), files={".bash_history": HISTORY}, env=NO_HISTFILE, aged=OLD_TIME
    ) as s:
        before, listing = snapshot(s.home / ".bash_history"), names(s.home)
        assert rc.value(s.host, "${HISTFILE-unset}") == "unset"
        assert rc.value(s.host, "$HISTSIZE") == "2000000000"
        assert rc.value(s.host, "$(history | grep -c 'old command 29[9]9')") == "1"
        type_lines(s.host, ["echo new-1"])
        leave(s.host)
    assert snapshot(s.home / ".bash_history") == before
    assert names(s.home) == listing


def test_with_no_history_no_variable_of_the_start_file_of_the_tool_is_left_when_the_session_is_up():
    with session(case_for("--no-history"), files={".bash_history": HISTORY}, env=NO_HISTFILE) as s:
        # `part` and `ph` stay: the function `shsu` builds the part of the second shell from them. `nr` is the number of
        # the last prompt, for the mark of the start of a command.
        kept = "__shld_(u|h|sp|bad|m|ir|nh|nr|tmux|part|ph)"
        assert rc.value(s.host, f"$(compgen -v __shld | grep -v -x -E '{kept}' | head -n 1)") == ""
        leave(s.host)


# --- --no-history: a file that is read in the middle of the session ------------------------------------------

LATE = {".late": "HISTFILE=~/.bash_history\n"}
# What the host has for PROMPT_COMMAND at the start: nothing, nothing again, an empty text, a text.
LATE_HOSTS = {
    "no start file": "",
    "unset": "unset PROMPT_COMMAND\n",
    "empty": "PROMPT_COMMAND=''\n",
    "a text": "PROMPT_COMMAND='true'\n",
    "an array": "PROMPT_COMMAND=(true 'echo second >/dev/null')\n",
    "an empty array": "PROMPT_COMMAND=()\n",
}


@pytest.mark.parametrize("host", list(LATE_HOSTS))
def test_with_no_history_a_file_that_sets_histfile_in_the_middle_of_the_session_does_not_bring_the_history_back(
    host: str,
):
    files = {".bash_history": HISTORY, ".bash_profile": LATE_HOSTS[host], **LATE}
    with session(case_for("--no-history"), files=files, env=NO_HISTFILE, aged=OLD_TIME) as s:
        before, listing = snapshot(s.home / ".bash_history"), names(s.home)
        type_lines(s.host, [". ~/.late", "echo new-1", "echo new-2"])
        assert rc.value(s.host, "${HISTFILE-unset}") == "unset"
        # the entry of the tool does not change the status that the prompt shows
        line2 = "".join(text for text, _ in rc.prompt_of(rc.ask_raw(s.host, "(exit 3)"))[1])
        assert line2 == "╰─3 ❯ ", line2
        leave(s.host)
    assert snapshot(s.home / ".bash_history") == before
    assert names(s.home) == listing


@pytest.mark.parametrize("host", list(LATE_HOSTS))
def test_null_control_without_an_entry_in_the_prompt_command_the_same_file_brings_the_history_back(host: str):
    files = {".bash_history": HISTORY, ".bash_profile": LATE_HOSTS[host], **LATE}
    with session(case_for("--no-history"), files=files, env=NO_HISTFILE, aged=OLD_TIME) as s:
        before, _ = snapshot(s.home / ".bash_history")
        ask(s.host, "unset PROMPT_COMMAND")  # what a host without an entry of ours has
        type_lines(s.host, [". ~/.late", "echo new-1"])
        leave(s.host)
    after, mtime = snapshot(s.home / ".bash_history")
    assert after != before and mtime != OLD_TIME
    assert b"echo new-1\n" in after


# The prompt command of the host that counts its own runs: the entry of the tool comes after it and does not replace it.
COUNTING = {
    "a text": "PROMPT_COMMAND='__h1=$((${__h1-0}+1))'\n",
    "an array": "PROMPT_COMMAND=('__h1=$((${__h1-0}+1))' '__h2=$((${__h2-0}+1))')\n",
}


@pytest.mark.parametrize("host", list(COUNTING))
def test_with_no_history_the_prompt_command_of_the_host_still_runs_before_the_entry_of_the_tool(host: str):
    files = {".bash_history": HISTORY, ".bash_profile": COUNTING[host], **LATE}
    with session(case_for("--no-history"), files=files, env=NO_HISTFILE, aged=OLD_TIME) as s:
        type_lines(s.host, ["echo one", "echo two"])
        assert int(rc.value(s.host, "${__h1-0}")) >= 2
        if host == "an array":
            # An array runs entry by entry from bash 5.1 on; before that only the first entry runs.
            version = int(rc.value(s.host, "${BASH_VERSINFO[0]}${BASH_VERSINFO[1]}"))
            assert (int(rc.value(s.host, "${__h2-0}")) >= 2) == (version >= 51)
        assert rc.value(s.host, "${HISTFILE-unset}") == "unset"
        leave(s.host)
