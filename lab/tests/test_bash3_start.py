"""bash 3 reads its start file only as far as the pipe is filled: the start must not depend on how fast a writer is.

Bash 3.2 asks `fstat` for the size of a start file and reads that many bytes. For a pipe that is what is in it at that
moment (on Linux always 0). The last shell on bash 3 is started with a start file of one short line, which reads the
payload from a second pipe to its end (`bash3_setup` in src/bootstrap/mod.rs). These tests make the writers late on
purpose: a `printf` function that the test puts into `BASH_ENV` (a non-interactive `bash -c` reads it; the product
is not touched) sleeps before it writes to the two pipes. It is a function, so it beats the builtin of the same
name. The function writes a mark for each delay it made: a test that sees no mark did not test a late writer.

Null controls: the same host without the flag starts in the same way and shows no mark; the limit test without the flag
gets a prompt.
"""

from __future__ import annotations

import re
import subprocess
import time
from pathlib import Path

import pytest
import test_rc as rc
from pty_host import IMAGE, Host, host_env, leave, start
from test_rc import case_for
from test_rc import session as session_
from test_shsu import session as shsu_session


@pytest.fixture(scope="module", autouse=True)
def _work(tmp_path_factory: pytest.TempPathFactory) -> None:
    rc.STATE["work"] = tmp_path_factory.mktemp("bash3")
    rc.STATE["cases"] = {}


DELAY = 0.8  # seconds; more than the few milliseconds that a fast writer needs, less than the limit of the wait


def bash_major() -> int:
    if IMAGE:
        return 3 if IMAGE.startswith("bash:3") else 0
    out = subprocess.run(
        ["env", "-i", "PATH=/usr/bin:/bin", "bash", "-c", "echo ${BASH_VERSINFO[0]}"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    return int(out.stdout.strip() or 0)


needs_bash3 = pytest.mark.skipif(bash_major() != 3, reason="the way for bash 3 runs only on a host with bash 3")

# `printf` of the late writers. The flag file holds the mode: `start` (each writer waits, then writes), `middle` (the
# text writer writes half, waits, writes the rest), `never` (the line writer comes after the limit of the wait), `stuck`
# (the writer of the trial with two bytes does not come). The two writers are the only calls with the formats `%s\n`
# (the line of the start file) and `%s` (the payload).
LATE = r"""
printf() {
    local m=
    if [ -f @FLAG@ ]; then
        read -r m < @FLAG@
        case "$m:$1" in
            start:'%s\n' | middle:'%s\n') builtin printf 3 >> @LOG@; sleep @DELAY@ ;;
            never:'%s\n') builtin printf 3 >> @LOG@; sleep 8 ;;
            stuck:xy) builtin printf 5 >> @LOG@; sleep 8 ;;
            start:%s) builtin printf 4 >> @LOG@; sleep @DELAY@ ;;
            middle:%s)
                builtin printf 4 >> @LOG@
                builtin printf %s "${2:0:${#2}/2}"
                sleep @DELAY@
                builtin printf %s "${2:${#2}/2}"
                return
                ;;
        esac
    fi
    builtin printf "$@"
}
"""

# A pipe that reports no size, as on Linux: `-s` on the descriptor of the trial is false.
NO_SIZE = r"""
[() {
    case "$*" in
        "-s /dev/fd/5 ]") return 1 ;;
    esac
    builtin [ "$@"
}
"""


class Late:
    def __init__(self, directory: Path, mode: str | None, extra: str = ""):
        self.flag = directory / "flag"
        self.log = directory / "marks"
        self.script = directory / "late.sh"
        text = LATE.replace("@FLAG@", str(self.flag)).replace("@LOG@", str(self.log)).replace("@DELAY@", str(DELAY))
        self.script.write_text(text + extra)
        if mode:
            self.set(mode)

    def set(self, mode: str) -> None:
        self.flag.write_text(mode + "\n")

    @property
    def env(self) -> dict[str, str | None]:
        return {"BASH_ENV": str(self.script)}

    def marks(self) -> str:
        return self.log.read_text() if self.log.exists() else ""


def gone(host: Host, *names: str) -> None:
    for name in names:
        assert rc.value(host, f"${{{name}-gone}}") == "gone", name


@needs_bash3
@pytest.mark.parametrize("mode", ["start", "middle"])
@pytest.mark.parametrize("options", [(), ("--no-history",)])
def test_a_late_writer_gives_the_whole_start_in_the_first_shell(mode: str, options: tuple[str, ...], tmp_path: Path):
    late = Late(tmp_path, mode)
    with session_(case_for(*options), env=late.env, share=(tmp_path,)) as s:
        # The rc ran to its end: the prompt of the tool is there (the session waited for it), the functions are gone and
        # the helper variables of the start are not in the shell.
        assert rc.value(s.host, "$((6*7))") == "42"
        gone(s.host, "__shld_e", "__shld_l", "__shld_n", "__shld_c")
        assert rc.value(s.host, "$(type -t __shld_main)x") == "x"
        leave(s.host)
    # Null control: both writers were late (a mark for each), so the test did see a late writer.
    assert set(late.marks()) == {"3", "4"}, late.marks()


@needs_bash3
def test_a_host_with_a_large_seconds_in_its_environment_still_waits_for_a_late_line(tmp_path: Path):
    # The limit counts from the value of `SECONDS` at the start of the wait, not from 0: bash takes the initial value
    # from the environment, and with 9999 a wait that counts from 0 would refuse at the first look, before the late
    # writer (0.8 s) has written its line.
    late = Late(tmp_path, "start")
    with session_(case_for(), env={**late.env, "SECONDS": "9999"}, share=(tmp_path,)) as s:
        assert rc.value(s.host, "$((6*7))") == "42"
        leave(s.host)
    assert set(late.marks()) == {"3", "4"}, late.marks()


@needs_bash3
def test_null_control_without_the_flag_no_writer_is_late_and_the_start_is_the_same(tmp_path: Path):
    late = Late(tmp_path, None)
    with session_(case_for(), env=late.env, share=(tmp_path,)) as s:
        assert rc.value(s.host, "$((6*7))") == "42"
        leave(s.host)
    assert late.marks() == ""


@needs_bash3
def test_the_text_runs_as_a_start_file_would_exit_status_aliases_history_and_the_histfile_of_a_host_file(
    tmp_path: Path,
):
    late = Late(tmp_path, "start")
    history = tmp_path / "history"
    history.write_text("one-old-line\n")
    files = {
        ".bash_profile": f"alias ll='echo aliased'\nfalse\nHISTFILE={history}\nnot_a_command_of_the_host\n",
    }
    with session_(case_for("--no-history"), files=files, env={**late.env, "HISTFILE": None}, share=(tmp_path,)) as s:
        # The error of the file of the host did not stop the start, and `$?` in the prompt is the one after it.
        assert "not_a_command_of_the_host" in rc.clean_text(s.host.buf)
        assert rc.value(s.host, "${#PS1}") != "0"
        assert rc.value(s.host, "$(alias ll)") == "alias ll='echo aliased'"
        # --no-history: the history file that the host file named is read (arrow up finds it), HISTFILE is gone.
        assert rc.value(s.host, "${HISTFILE-none}") == "none"
        assert "one-old-line" in rc.clean_text(bytes(rc.ask_raw(s.host, "history")))
        leave(s.host)
    assert history.read_text() == "one-old-line\n"
    assert set(late.marks()) == {"3", "4"}


@needs_bash3
def test_a_pipe_that_is_not_filled_in_time_gives_the_plain_session_with_the_reason(tmp_path: Path):
    late = Late(tmp_path, "never")
    case = case_for()
    with session_(case, env=late.env, ready=False, share=(tmp_path,)) as s:
        begin = time.monotonic()
        s.host.expect(f"\x01SHD:{case.ready}:NO:pipe\x01".encode(), 15)
        # The limit is by the clock (`SECONDS`, limit 5: 4 to 5 s), not by a count of looks that a slow machine
        # stretches to 8 s and more: the late writer of this mode comes after 8 s, so a NO before 7.5 s is the limit.
        assert 3 < time.monotonic() - begin < 7.5
        # No payload was asked for, and the login shell follows: the session is a plain one.
        assert case.rdy not in s.host.buf
        # No wait for a prompt: its look is the login shell's own (`$ `, `%`, a long host name), and a line typed before
        # it is read stays in the terminal. The end mark is the answer, which the typed line does not contain; the line
        # is sent again until it comes, for a shell that throws away what was typed before its first prompt.
        for attempt in range(8):
            s.host.send(b"echo alive-$((6*7))\r")
            try:
                s.host.expect(b"alive-42", 3)
                break
            except AssertionError:
                assert attempt < 7, s.host.buf
        s.host.send(b"exit 0\r")
        assert s.host.finish() == 0
    assert "3" in late.marks()


@needs_bash3
def test_null_control_the_same_host_without_the_flag_asks_for_the_payload(tmp_path: Path):
    late = Late(tmp_path, None)
    case = case_for()
    with session_(case, env=late.env, ready=False, share=(tmp_path,)) as s:
        start(s.host, case, timeout=15)
        assert b"NO:pipe" not in s.host.buf
        leave(s.host)


@needs_bash3
@pytest.mark.parametrize("options", [("--no-history",)])
def test_with_a_promise_a_pipe_that_is_not_filled_in_time_ends_with_status_1_and_the_reason(
    options: tuple[str, ...], tmp_path: Path
):
    late = Late(tmp_path, "never")
    case = case_for(*options)
    with session_(case, env=late.env, ready=False, share=(tmp_path,)) as s:
        s.host.expect(f"\x01SHD:{case.ready}:NO:pipe\x01".encode(), 15)
        assert s.host.finish(10) == 1


@needs_bash3
def test_a_pipe_with_no_size_is_refused_at_once_not_after_the_wait(tmp_path: Path):
    late = Late(tmp_path, None, NO_SIZE)
    case = case_for()
    with session_(case, env=late.env, ready=False, share=(tmp_path,)) as s:
        # The trial with two bytes finds it: the answer comes in far less time than the wait of a few seconds.
        begin = time.monotonic()
        s.host.expect(f"\x01SHD:{case.ready}:NO:pipe\x01".encode(), 15)
        assert time.monotonic() - begin < 1.5
        assert case.rdy not in s.host.buf
    assert late.marks() == ""


@needs_bash3
def test_a_trial_writer_that_does_not_come_is_given_up_after_two_seconds_and_says_no(tmp_path: Path):
    late = Late(tmp_path, "stuck")
    case = case_for()
    with session_(case, env=late.env, ready=False, share=(tmp_path,)) as s:
        begin = time.monotonic()
        s.host.expect(f"\x01SHD:{case.ready}:NO:pipe\x01".encode(), 6)
        assert 1.5 < time.monotonic() - begin < 5
        assert case.rdy not in s.host.buf
    assert late.marks() == "5"


@needs_bash3
@pytest.mark.parametrize("mode", ["start", "middle"])
def test_a_late_writer_gives_the_whole_start_in_a_second_shell(mode: str, tmp_path: Path):
    late = Late(tmp_path, None)
    with shsu_session(tmp_path, host_env=late.env) as r:
        late.set(mode)
        r.into()
        assert r.value("$((6*7))") == "42"
        assert r.value("${__shld_e-gone}${__shld_l-gone}${__shld_n-gone}") == "gonegonegone"
        r.out_of()
    assert set(late.marks()) == {"3", "4"}, late.marks()


@needs_bash3
def test_a_second_shell_whose_pipe_is_not_filled_in_time_says_so_gives_status_1_and_no_shell(tmp_path: Path):
    late = Late(tmp_path, None)
    with shsu_session(tmp_path, host_env=late.env) as r:
        first = r.value("$BASHPID")
        late.set("never")
        r.type("shsu\r")
        r.password()
        assert r.prompt(30)
        assert "st=1" in r.say("echo st=$?")
        assert b"cannot read its start from a pipe" in r.seen()
        # No second shell: the prompt is the one of the first shell.
        assert r.value("$BASHPID") == first
        late.set("off")


def end_to_end(base: Path, *options: str, no_size: bool):
    """The real tool against the real `sshd` of the lab; with `no_size` the host answers `-s` of the trial
    with false."""
    from test_handshake_lab import line_of, run_shld

    base.mkdir(parents=True, exist_ok=True)
    late = Late(base, None, NO_SIZE if no_size else "")
    return line_of, run_shld(
        base / "run",
        *options,
        host_env={"BASH_ENV": str(late.script)},
        line=line_of("bash 3 cannot read its start from a pipe") if no_size and not options else None,
        drive=not options,
    )


@needs_bash3
def test_the_real_tool_gives_a_plain_session_with_the_reason_on_a_pipe_with_no_size(tmp_path: Path):
    line_of, run = end_to_end(tmp_path, no_size=True)
    assert run.result == ("exited", 7), run.screen
    assert line_of("bash 3 cannot read its start from a pipe").decode().strip() in run.screen
    # Null control: the same host with a pipe that has a size gets the prompt of the tool and no such line.
    _, good = end_to_end(tmp_path / "good", no_size=False)
    assert good.prompt and good.result == ("exited", 7), good.screen
    assert "cannot read its start from a pipe" not in good.screen


@needs_bash3
def test_the_real_tool_ends_no_history_with_status_2_and_the_reason_on_a_pipe_with_no_size(tmp_path: Path):
    _, run = end_to_end(tmp_path, "--no-history", no_size=True)
    assert run.result == ("exited", 2), run.screen
    msg = "shld: --no-history cannot be kept on this host: bash 3 cannot read its start from a pipe"
    msg += "; no session was opened"
    assert msg in run.screen


# The descriptors that a shell has open, by looking at each number: no program is started, so none is in the list that
# is not the shell's. The list ends with `FD<end>`, which the typed line does not contain.
FDS = 'i=0; while [ $i -le 70 ]; do [ -e /dev/fd/$i ] && printf "FD<%s>" $i; i=$((i+1)); done; printf "FD<%s>\\n" end'
PLAIN_PROMPT = rb"(?:P> |[$%] )"
# The process substitutions of bash 3.2 leave their own descriptors 63 and 62 (ends of pipes that were read to their
# end) in the shell that `exec` makes: the start of 189acd0 had them too (measured: {0, 1, 2, 62, 63} in the second
# shell). They are the only ones that are allowed.
BASH_OWN = {62, 63}


def fds_of(answer: str) -> set[int]:
    return {int(n) for n in re.findall(r"FD<([0-9]+)>", answer)}


def fds_seen(host: Host) -> set[int]:
    """Type the line and read up to the end of the list. Not up to a prompt: zsh breaks the typed line at the right edge
    with a blank, and a `$` there looks like a prompt (`$ `), so the list was empty for some lengths of the prompt."""
    host.send(FDS.encode() + b"\r")
    return fds_of(host.expect(b"FD<end>").decode(errors="replace"))


def fds_of_plain(tmp: Path, argv: list[str], prompt: bytes) -> set[int]:
    """The same list for a shell that the tool has not touched: the reference of the tests below."""
    with Host(argv, host_env(tmp, argv[0], PS1="P> "), tmp) as host:
        host.expect_re(prompt, 10)
        found = fds_seen(host)
        host.send(b"exit\r")
        host.finish()
    return found


def plain_bash_fds(tmp: Path) -> set[int]:
    (tmp / "ref").mkdir(exist_ok=True)
    return fds_of_plain(tmp / "ref", ["/bin/bash", "--norc", "--noprofile", "-i"], PLAIN_PROMPT)


@needs_bash3
def test_null_control_the_list_of_descriptors_shows_one_that_a_host_left_open(tmp_path: Path):
    (tmp_path / "ref").mkdir()
    opened = fds_of_plain(
        tmp_path / "ref",
        ["/bin/bash", "--norc", "--noprofile", "-i", "-c", "exec 9</dev/null; exec bash --norc --noprofile -i"],
        PLAIN_PROMPT,
    )
    assert 9 in opened
    assert 9 not in plain_bash_fds(tmp_path)


@needs_bash3
@pytest.mark.parametrize("options", [(), ("--no-history",)])
@pytest.mark.parametrize("mode", [None, "start"])
def test_the_first_shell_has_no_descriptor_open_that_a_plain_bash_has_not(
    mode: str | None, options: tuple[str, ...], tmp_path: Path
):
    late = Late(tmp_path, mode)
    with session_(case_for(*options), env=late.env, share=(tmp_path,)) as s:
        found = fds_seen(s.host)
        leave(s.host)
    assert found - BASH_OWN == plain_bash_fds(tmp_path), found


@needs_bash3
def test_the_second_shell_has_no_descriptor_open_that_a_plain_bash_has_not(tmp_path: Path):
    late = Late(tmp_path, None)
    with shsu_session(tmp_path, host_env=late.env) as r:
        first = fds_of(r.say(FDS))
        r.into()
        second = fds_of(r.say(FDS))
        r.out_of()
    reference = plain_bash_fds(tmp_path)
    assert first - BASH_OWN == reference, first
    assert second - BASH_OWN == reference, second


@needs_bash3
@pytest.mark.parametrize("how", ["no_size", "never"])
def test_the_plain_session_after_a_refusal_has_only_the_descriptors_that_sshd_gave_it(how: str, tmp_path: Path):
    late = Late(tmp_path, "never" if how == "never" else None, NO_SIZE if how == "no_size" else "")
    case = case_for()
    # The login shell is zsh: an interactive `sh -l` (bash on macOS) did not show the descriptor in a trial, so it would
    # hide a leak.
    # The prompt has a fixed length, one of those where a `$` of the typed line is at the right edge (see `fds_seen`).
    files = {".zshrc": "PS1='" + "x" * 45 + "%# '\n"}
    with session_(case, files=files, env=late.env, ready=False, share=(tmp_path,), shell="zsh") as s:  # noqa: S604
        s.host.expect(f"\x01SHD:{case.ready}:NO:pipe\x01".encode(), 15)
        s.host.expect_re(PLAIN_PROMPT, 10)
        found = fds_seen(s.host)
        s.host.send(b"exit 0\r")
        assert s.host.finish() == 0
    (tmp_path / "ref").mkdir()
    assert found == fds_of_plain(tmp_path / "ref", ["/bin/zsh", "-l"], PLAIN_PROMPT), found


@needs_bash3
def test_a_host_that_sets_ifs_to_digits_does_not_make_the_start_refuse(tmp_path: Path):
    late = Late(tmp_path, None, "IFS=0123456789\n")
    with session_(case_for(), env=late.env, share=(tmp_path,)) as s:
        assert rc.value(s.host, "$((6*7))") == "42"
        leave(s.host)
    # Null control: the same host with IFS of digits and the plain `--no-history` start does not refuse either.
    with session_(case_for("--no-history"), env=late.env, share=(tmp_path,)) as s:
        assert rc.value(s.host, "$((6*7))") == "42"
        leave(s.host)
