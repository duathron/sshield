"""`shsu` and the modes: what the second shell keeps of `--ir`, `--no-history` and the other options (R4 in `shsu`),
what it does not do (`--tmux`, the motd), and that its prompt is the one of the first shell. The real `sudo` of the lab
container and root's own files (`/root/.bash_history`, `/root/.profile`, `/etc/profile`, `/etc/motd`), which each test
gives back as they were: container only. The start is in test_shsu.py.
"""

from __future__ import annotations

import contextlib
import os
import re
from collections.abc import Iterator
from pathlib import Path

import pytest
from pty_host import clean
from test_shsu import OTHER, USER, lab_only, session

pytestmark = lab_only
ROOT_HISTORY = Path("/root/.bash_history")
OLD_TIME = 1_500_000_000_000_000_000  # ns since 1970
OLD = "".join(f"old command {i}\n" for i in range(3000))


@contextlib.contextmanager
def given_back(path: Path, text: str | None = None, append: str = "") -> Iterator[None]:
    """`path` has this text (or gets `append`) for the test and its old bytes after it; a file that was not there ends
    as an empty one (nothing is removed)."""
    old = path.read_bytes() if path.exists() else None
    try:
        if text is not None:
            path.write_text(text)
            os.utime(path, ns=(OLD_TIME, OLD_TIME))
        elif append:
            path.write_bytes((old or b"") + append.encode())
        yield
    finally:
        path.write_bytes(old or b"")


def root_session(tmp_path: Path, *options: str) -> None:
    """Two commands in a root shell, then out of it."""
    with session(tmp_path, *options) as r:
        r.into()
        r.say("echo r4-one")
        r.say("echo r4-two")
        r.out_of()


def lines(path: Path) -> list[str]:
    return path.read_text().splitlines()


# --- R4 in the second shell ---------------------------------------------------------------------------------------


def test_with_ir_the_history_of_root_is_kept_whole_and_the_new_lines_are_appended(tmp_path: Path):
    with given_back(ROOT_HISTORY, OLD):
        root_session(tmp_path, "--ir")
        new = lines(ROOT_HISTORY)
        assert new[:3000] == OLD.splitlines()
        assert new[3000:] == ["echo r4-one", "echo r4-two", "exit"]


def test_null_control_without_ir_the_history_of_root_is_cut_to_500_lines(tmp_path: Path):
    with given_back(ROOT_HISTORY, OLD):
        root_session(tmp_path)
        new = lines(ROOT_HISTORY)
        assert len(new) == 500
        assert new[-3:] == ["echo r4-one", "echo r4-two", "exit"]


@pytest.mark.parametrize("options", [("--no-history",), ("--ir", "--no-history")])
def test_with_no_history_the_history_file_of_root_keeps_its_bytes_and_its_time(
    tmp_path: Path, options: tuple[str, ...]
):
    with given_back(ROOT_HISTORY, OLD):
        before = ROOT_HISTORY.read_bytes()
        root_session(tmp_path, *options)
        after = ROOT_HISTORY.stat()
        assert ROOT_HISTORY.read_bytes() == before
        assert after.st_mtime_ns == OLD_TIME


def test_null_control_the_first_user_gets_no_line_of_the_commands_that_root_ran(tmp_path: Path):
    with session(tmp_path) as r:
        r.say("echo first-user-line")
        r.into()
        r.say("echo canary-from-root")
        r.out_of()
        r.type("exit\r")
        assert r.s.end(15) is not None
        mine = r.history_of_user().read_text()
        assert "echo first-user-line" in mine
        assert "canary-from-root" not in mine


def test_the_history_of_the_first_user_is_not_written_by_root_even_in_the_homes_of_both(tmp_path: Path):
    """`sudo -H` gives root its own `HOME`: without it root would write into the history of the user."""
    with session(tmp_path) as r:
        r.into()
        assert r.value("$HOME") == "/root"
        assert r.value("${HISTFILE-unset}") == "/root/.bash_history"
        r.out_of()


# --- the environment and the start files ------------------------------------------------------------------------


def names_of_environment(r) -> list[str]:
    names = r.value("$(env | cut -d= -f1 | sort | tr '\\n' ' ')").split()
    return [n for n in names if n not in {"PWD", "OLDPWD", "SHLVL", "_", "LINES", "COLUMNS"}]


def test_with_ir_the_second_shell_has_the_clean_environment_of_the_first_and_no_variable_of_the_tool(tmp_path: Path):
    with session(tmp_path, "--ir") as r:
        first = names_of_environment(r)
        r.into()
        second = names_of_environment(r)
        assert second == first, (first, second)
        assert sorted(second) == sorted(
            ["HOME", "LANG", "LOGNAME", "PATH", "SHELL", "SSHIELD_SESSION", "SSH_CONNECTION", "TERM", "USER"]
        )
        assert r.value("$USER:$LOGNAME:$HOME") == "root:root:/root"
        assert r.value("$SHELL") == "/bin/bash"
        assert (
            r.value("$SSHIELD_SESSION") == (r.s.dir / "session-command").read_text().split("SSHIELD_SESSION=")[1][:32]
        )
        r.out_of()


def test_null_control_without_ir_the_second_shell_has_the_environment_that_sudo_gives(tmp_path: Path):
    with session(tmp_path) as r:
        r.into()
        names = names_of_environment(r)
        assert "SUDO_USER" in names and "MAIL" in names
        assert "SSHIELD_SESSION" in names and "SSH_CONNECTION" in names
        r.out_of()


@pytest.mark.parametrize("options", [(), ("--ir",), ("--no-history",)])
def test_the_mark_of_a_second_shell_and_the_variables_of_the_start_do_not_stay(
    tmp_path: Path, options: tuple[str, ...]
):
    with session(tmp_path, *options) as r:
        r.into()
        assert r.value("${__shld_sub-unset}") == "unset"
        assert r.value("${__shld_2-unset}") == "unset"
        shown = r.say("env | grep -n __shld_sub; echo end-of-list")
        assert "end-of-list" in shown and not re.search(r"^\d+:", shown, re.M), shown
        assert r.value("${__shld_part:+kept}") == "kept"
        r.out_of()


def test_start_files_run_in_the_second_shell_as_with_sudo_i_and_not_with_ir(tmp_path: Path):
    mark = "SHSU_START_FILE=ran\nexport SHSU_START_FILE\n"
    for options, expected in [((), "ran"), (("--ir",), "unset")]:
        with given_back(Path("/etc/profile"), append=mark), given_back(Path("/root/.profile"), append=mark):
            with session(tmp_path / f"{len(options)}", *options) as r:
                r.into()
                assert r.value("${SHSU_START_FILE-unset}") == expected
                r.out_of()


def test_no_motd_in_the_second_shell_and_the_first_one_has_it(tmp_path: Path):
    with given_back(Path("/etc/motd"), text="SHSU-MOTD-LINE\n"):
        with session(tmp_path) as r:
            assert b"SHSU-MOTD-LINE" in r.seen()
            before = len(r.seen())
            r.into()
            assert b"SHSU-MOTD-LINE" not in r.seen()[before:]
            r.out_of()


def test_the_line_about_another_login_shell_is_said_once_not_in_the_second_shell(tmp_path: Path):
    with session(tmp_path) as r:
        assert r.seen().count(b"shld: using bash instead of sh") == 1
        r.into()
        assert r.seen().count(b"shld: using bash instead of") == 1
        r.out_of()


# --- tmux ---------------------------------------------------------------------------------------------------------


def test_tmux_does_nothing_in_the_second_shell_no_call_and_no_line(tmp_path: Path):
    """The stand-in `tmux` is in `/usr/local/bin`, where the profile of the host and `sudo` both look first."""
    log = tmp_path / "tmux.log"
    log.write_text("")
    log.chmod(0o666)
    tool = Path("/usr/local/bin/tmux")
    # The stand-in is gone after the test, also when it fails: a file that was there is given back with its mode, a file
    # that was not there is removed (this test made it).
    old = (tool.read_bytes(), tool.stat().st_mode & 0o7777) if tool.exists() else None
    try:
        tool.write_text(f'#!/bin/sh\necho "$*" >> {log}\ncase "$1" in list-sessions) exit 1;; esac\nexit 0\n')
        tool.chmod(0o755)
        with session(tmp_path / "s", "--tmux", "wk") as r:
            first_calls = lines(log)
            assert first_calls and any(c.endswith("new-session -A -s wk") for c in first_calls), first_calls
            assert b"shld: tmux session wk" in r.seen()
            before = len(r.seen())
            r.into()
            r.out_of()
            r.into()
            assert b"tmux" not in r.seen()[before:].replace(b"command -v tmux", b"")
            assert lines(log) == first_calls
            r.out_of()
    finally:
        if old is None:
            tool.unlink(missing_ok=True)
        else:
            tool.write_bytes(old[0])
            tool.chmod(old[1])


# --- a promise that the second shell cannot keep ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("what", "line"),
    [
        ("readonly HISTFILE=/root/.bash_history", "HISTFILE is read-only"),
        ("readonly PROMPT_COMMAND=true", "PROMPT_COMMAND is read-only"),
    ],
)
def test_a_promise_that_the_second_shell_cannot_keep_is_said_in_one_line_and_the_first_shell_goes_on(
    tmp_path: Path, what: str, line: str
):
    with given_back(Path("/root/.profile"), append=what + "\n"):
        with session(tmp_path / "a", "--no-history") as r:
            r.type("shsu; echo st=$?\r")
            r.password()
            assert r.wait(b"st=1", 30)
            assert r.prompt(15)
            assert f"shld: --no-history cannot be kept in this shell: {line}".encode() in r.seen()
            # The first shell is the same session: it was not ended, and its own mark is not NO.
            assert r.say("echo alive").count("alive") >= 1
        # Null control: without the option the same file gives a root shell.
        with session(tmp_path / "b") as r:
            r.into()
            assert r.value("$USER") == "root"
            r.out_of()


# --- the prompt ---------------------------------------------------------------------------------------------------


def last_prompt(r, since: int) -> bytes:
    """The two lines of the last prompt, as the terminal got them (with the colours)."""
    raw = r.seen()[since : r.s.mark]
    return b"\n".join(raw.split(b"\n")[-2:])


def plain(prompt: bytes) -> str:
    return clean(prompt).replace("\r", "")


@pytest.mark.parametrize(
    ("lang", "tool_env"),
    [
        ("C.UTF-8", {"COLORTERM": "truecolor"}),
        ("C", {"COLORTERM": "truecolor"}),
        ("C.UTF-8", {"NO_COLOR": "1"}),
        ("C", {"NO_COLOR": "1"}),
    ],
)
def test_the_root_prompt_shows_the_same_signs_as_the_first_one_and_the_alarm_colour_for_the_name(
    tmp_path: Path, lang: str, tool_env: dict[str, str | None]
):
    with session(tmp_path, host_env={"LANG": lang}, tool_env=tool_env) as r:
        first = last_prompt(r, 0)
        mark = len(r.seen())
        r.into()
        second = last_prompt(r, mark)
        # `sudo` keeps the directory: the path is the same, the name differs.
        one = plain(first).replace(USER, "NAME")
        two = plain(second).replace("root@", "NAME@").replace(USER, "NAME").replace("/home/NAME", "~")
        host = r.value("${HOSTNAME%%.*}")
        assert one.replace(host, "HOST").split() == two.replace(host, "HOST").split()
        ascii_only = lang == "C"
        assert all(ord(c) < 128 for c in one) == ascii_only
        if "NO_COLOR" in tool_env:
            assert b"\x1b[38" not in first and b"\x1b[38" not in second
        else:
            # Mauve for the user, red (the alarm colour) for root: 24 bit as in src/theme.rs.
            assert b"38;2;203;166;247m" + USER.encode() in first
            assert b"38;2;243;139;168m" + b"root" in second
            assert b"38;2;243;139;168m" not in first
        r.out_of()


def test_with_u_the_name_of_the_other_user_has_the_colour_of_a_user_not_the_alarm(tmp_path: Path):
    with session(tmp_path, tool_env={"COLORTERM": "truecolor"}) as r:
        mark = len(r.seen())
        r.into(f"shsu -u {OTHER}")
        prompt = last_prompt(r, mark)
        assert b"38;2;203;166;247m" + OTHER.encode() in prompt
        assert b"38;2;243;139;168m" + OTHER.encode() not in prompt
        r.out_of()
