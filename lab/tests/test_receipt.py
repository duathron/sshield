"""The receipt at the end of a session, against a real `sshd` (and, for `shsu`, the lab host of test_shsu).

What the receipt says is a promise to the user about what the tool did on the host and what the record holds. These
tests run the real tool and read what a terminal shows after the session, and compare it with the record on disk: the
seal of the receipt is the one of the record, the path is the folder that holds it. Each claim has a null control: the
same run without the thing that is claimed (a session that failed to log in has no receipt; a session with no `shsu`
does not name `sudo`).
"""

from __future__ import annotations

import re
from pathlib import Path

from test_handshake_lab import READY, container_only, fake_bash, line_of, run_shld
from test_record import kinds, read_events, seal_of, the_session
from test_session import Session, shld
from test_shsu import PASSWORD
from test_shsu import session as shsu_session

CSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
FIRST = re.compile(r"^shld     lab  (\d\d):(\d\d):(\d\d)  (\d+) commands? \(host report\)$", re.M)
SEAL = re.compile(r"^seal     ([0-9a-f]{64})   keep it separately to prove later changes$", re.M)


STARTED = "programs shld started on the host: sh, bash, base64, stty, head"
ASKED = "shld asked the host to start: sh, bash, base64, stty, head; whether they ran is not known"


def plain(screen: str | bytes) -> str:
    """What a terminal shows, without the colours and with plain line ends."""
    text = screen.decode(errors="replace") if isinstance(screen, bytes) else screen
    return CSI.sub("", text).replace("\r\n", "\n")


def receipt_of(screen: str) -> str:
    """The receipt: from its first line to the end of what the terminal showed."""
    text = plain(screen)
    found = FIRST.search(text)
    assert found, f"no receipt in: {text!r}"
    return text[found.start() :]


def test_a_session_ends_with_a_receipt_and_the_seal_and_the_folder_in_it_are_those_of_the_record(tmp_path: Path):
    run = run_shld(tmp_path)
    assert run.result == ("exited", 7) and run.typed_arrived, run.screen
    receipt = receipt_of(run.screen)
    counted = FIRST.search(receipt)
    assert counted and 1 <= int(counted.group(4)) <= 3, receipt
    directory = the_session(tmp_path)
    assert f"\nrecord   {directory}   may contain secrets shown on screen\n" in receipt, receipt
    seal = SEAL.search(receipt)
    assert seal and seal.group(1) == seal_of(directory), (receipt, seal_of(directory))
    for line in (
        "host     sshield files: none written by design\n",
        "         sshield processes: not checked\n",
        "visible  to the system owner: login records, shell history (kept as the host keeps it)\n",
        "programs shld started on the host: sh, bash, base64, stty, head",
    ):
        assert line in receipt, (line, receipt)
    # what did not happen is not there
    assert "sudo" not in receipt and "tmux" not in receipt and "none found" not in receipt, receipt
    assert "timeline:" not in receipt, receipt
    # the receipt is after the last word of the host: nothing but the receipt follows the exit of the shell
    assert plain(run.screen).rindex("exit") < plain(run.screen).index("shld     lab")
    # the commands that the receipt counts are the ones of the record
    end = read_events(directory)[-2]
    assert end["commands"] == int(counted.group(4)), (end, receipt)


def test_a_session_with_no_record_has_a_receipt_that_says_so_and_has_no_seal(tmp_path: Path):
    run = run_shld(tmp_path, "--no-record")
    receipt = receipt_of(run.screen)
    assert receipt.endswith("record   not recorded (--no-record)\n"), receipt
    assert SEAL.search(receipt) is None
    assert not (tmp_path / ".local").exists()


def test_a_failed_login_has_no_receipt_and_its_record_is_sealed_all_the_same(tmp_path: Path):
    from test_handshake_lab import real_run

    options = ["-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no", "-o", "BatchMode=yes"]
    with real_run(tmp_path, None) as lb:
        with Session(tmp_path, "", argv=[shld(), "-F", str(lb.config), *options, lb.host]) as s:
            assert s.end(20) == ("exited", 255), s.received
            shown = plain(s.received)
    assert "shld     " not in shown and "seal     " not in shown and "sshield files" not in shown, shown
    directory = the_session(tmp_path)
    assert kinds(read_events(directory))[-2:] == ["end", "seal"]
    seal_of(directory)
    # null control: a session on the same kind of lab that logs in has the receipt
    assert FIRST.search(plain(run_shld(tmp_path / "ok").screen))


def test_a_host_that_gives_a_plain_session_has_a_receipt_with_no_count_and_the_reason(tmp_path: Path):
    env, _counter = fake_bash(tmp_path / "fake", 126)
    run = run_shld(tmp_path / "plain", host_env=env, line=line_of("bash cannot be started"))
    assert run.result == ("exited", 7), run.screen
    screen = plain(run.screen)
    found = re.search(r"^shld     lab  \d\d:\d\d:\d\d  no commands counted$", screen, re.M)
    assert found, screen
    receipt = screen[found.start() :]
    assert re.search(r"^ {9}timeline: none \(.+\)$", receipt, re.M), receipt
    assert SEAL.search(receipt), receipt
    # the shell of the tool never came up: the programs were asked for, and nothing says that they ran
    assert ASKED in receipt and "started on the host" not in receipt, receipt
    # null control: the same run on a host in order counts commands and has no timeline line
    good = receipt_of(run_shld(tmp_path / "good").screen)
    assert "no commands counted" not in good and "timeline:" not in good, good
    assert STARTED in good and "asked the host" not in good, good


def test_shsu_adds_sudo_to_the_programs_and_a_session_without_it_does_not(tmp_path: Path):
    with shsu_session(tmp_path / "with") as r:
        r.into()
        r.out_of()
        r.leave()
        assert r.s.expect(b"seal     ", 15), r.s.received[-600:]
        with_shsu = plain(r.s.received)
    assert PASSWORD not in with_shsu, "the password is nowhere on the terminal"
    receipt = receipt_of_any(with_shsu)
    # what the tool knows is not said of `sudo`; what the host reported is named as its report
    assert re.search(r"programs shld started on the host: sh, bash, base64, stty, head$", receipt, re.M), receipt
    assert "sudo (shsu)" in receipt and "the host reported" in receipt, receipt
    with shsu_session(tmp_path / "without") as r:
        r.say("echo nothing")
        r.leave()
        assert r.s.expect(b"seal     ", 15), r.s.received[-600:]
        without = plain(r.s.received)
    programs = re.search(r"programs shld started on the host: (.*)", receipt_of_any(without))
    assert programs and programs.group(1).endswith("stty, head") and "sudo" not in programs.group(1), without
    assert "the host reported" not in receipt_of_any(without), without


def receipt_of_any(screen: str) -> str:
    """The receipt of a run whose host is called `lab` and whose first line may not have a count of its own kind."""
    found = re.search(r"^shld     lab  ", screen, re.M)
    assert found, screen
    return screen[found.start() :]


@container_only
def test_ir_names_env_and_not_the_bash_3_wait_and_a_session_without_ir_names_neither_env_nor_less(tmp_path: Path):
    run = run_shld(tmp_path / "ir", "--ir")
    assert run.prompt and run.result == ("exited", 7), run.screen
    receipt = receipt_of(run.screen)
    programs = re.search(r"programs shld started on the host: (.*)", receipt)
    assert programs and programs.group(1) == "sh, bash, base64, stty, head, env (--ir)", receipt
    assert "may also have been started" not in receipt, receipt
    # null control: without `--ir` there is no `env`, and the host with bash 3 (or not) is named
    normal = receipt_of(run_shld(tmp_path / "normal").screen)
    assert "env" not in re.search(r"programs shld started on the host: (.*)", normal).group(1), normal


@container_only
def test_tmux_is_named_with_its_session_and_that_it_is_not_checked_and_only_with_the_option(tmp_path: Path):
    from test_handshake_lab import expect_prompt, real_run

    with real_run(tmp_path, None) as lb:
        argv = [shld(), "-F", str(lb.config), "--tmux", "w1", lb.host]
        with Session(tmp_path, "", argv=argv) as s:
            assert s.expect(b"tmux session w1 (new): keeps running on this host", 30), s.received
            s.type(b"echo in-$((6*7))\r")
            assert s.expect(b"in-42", 15), s.received[-300:]
            s.type(b"exit\r")  # the shell in tmux ends, and with it the tmux session: the shell of the tool goes on
            assert s.expect(b"[exited]", 15), s.received[-300:]
            assert expect_prompt(s, 30), s.received[-300:]
            s.type(b"echo back-$((6*7))\r")
            assert s.expect(b"back-42", 15), s.received[-300:]
            s.type(b"exit\r")
            assert s.end(20) == ("exited", 0), s.received[-300:]
            shown = plain(s.received)
    receipt = receipt_of_any(shown)
    assert re.search(r"^ {9}programs shld started on the host: sh, bash, base64, stty, head$", receipt, re.M), receipt
    assert "tmux (--tmux)" not in receipt, receipt
    assert "\n         tmux session w1: asked for (--tmux), whether it started is not known\n" in receipt, receipt
    # null control: the same kind of session without the option names no tmux
    control = receipt_of(run_shld(tmp_path / "plain").screen)
    named = [line for line in control.splitlines() if "(--tmux)" in line or line.strip().startswith("tmux session")]
    if named:
        raise AssertionError(repr(control))


def test_tmux_asked_for_where_it_is_not_started_is_not_said_to_have_started(tmp_path: Path):
    """The host is already inside tmux (`TMUX` is set): the shell of the tool says that `tmux` is not started. The
    receipt says that it was asked for and that it is not known whether it started, and it never says that it did."""
    from test_handshake_lab import expect_prompt, real_run

    with real_run(tmp_path, None, host_env={"TMUX": "/tmp/x,1,0"}) as lb:  # noqa: S108
        argv = [shld(), "-F", str(lb.config), "--tmux", "w1", lb.host]
        with Session(tmp_path, "", argv=argv) as s:
            assert s.expect(b"shld: already inside tmux: w1 is not started", 20), s.received
            assert expect_prompt(s, 30), s.received[-300:]
            s.type(b"exit 4\r")
            assert s.end(20) == ("exited", 4), s.received[-300:]
            shown = plain(s.received)
    receipt = receipt_of_any(shown)
    assert "tmux (--tmux)" not in receipt and "keeps running on this host" not in receipt, receipt
    assert "\n         tmux session w1: asked for (--tmux), whether it started is not known\n" in receipt, receipt
    # null control: the same run without the option says nothing about tmux
    (tmp_path / "plain").mkdir()
    with real_run(tmp_path / "plain", None, host_env={"TMUX": "/tmp/x,1,0"}) as lb:  # noqa: S108
        with Session(tmp_path / "plain", "", argv=[shld(), "-F", str(lb.config), lb.host]) as s:
            assert expect_prompt(s, 30), s.received[-300:]
            s.type(b"exit 4\r")
            assert s.end(20) == ("exited", 4), s.received[-300:]
            control = plain(s.received)
    named = [line for line in receipt_of_any(control).splitlines() if "(--tmux)" in line or "tmux session" in line]
    if named:
        raise AssertionError(repr(control))


def test_a_forced_command_that_gives_its_own_shell_is_not_said_to_have_run_our_programs(tmp_path: Path):
    """A `ForceCommand` that ignores the start command of the tool: the host gives a shell of its own. The receipt
    says what the tool asked for, not that it ran."""
    force = f"{READY} BASH_SILENCE_DEPRECATION_WARNING=1 PS1='FORCED> ' exec bash --noprofile --norc -i"
    run = run_shld(tmp_path / "forced", force=force, line=b"FORCED> ")
    assert run.result == ("exited", 7), run.screen
    receipt = receipt_of_any(plain(run.screen))
    assert ASKED in receipt and "started on the host" not in receipt, receipt
    assert SEAL.search(receipt), receipt
    # null control: the host without a forced command runs them, and the receipt says so
    good = receipt_of(run_shld(tmp_path / "good").screen)
    assert STARTED in good and "asked the host" not in good, good
