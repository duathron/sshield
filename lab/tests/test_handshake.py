"""The handshake with the host, through the real binary: the stand-in for `ssh` (stub_ssh.py) plays hosts that answer,
that do not, and that answer late or wrongly, in a terminal of our own. The same cases run against the lab `sshd` in
test_handshake_lab.py. Every case that checks a fallback has a null control that shows the normal way.

The time limits of the tool are 5 s (keyboard, `ACK`) and 10 s (the line about a slow host): the cases that wait for
them run once each.
"""

from __future__ import annotations

import base64
import json
import re
import time
from pathlib import Path

import pytest
from helpers import wait_for
from test_session import Session, _path_with_stub, shld

CONFIG_NAME = "config"


def run(tmp_path: Path, host: str, *options: str, mode: str = "echo", arg: object = "", env: dict | None = None):
    """`shld [options] lab` against the stand-in; `host` is STUB_HOST (what the stand-in does with the start
    command)."""
    extra = {"PATH": _path_with_stub(tmp_path), "STUB_HOST": host, **(env or {})}
    return Session(
        tmp_path, mode, arg, argv=[shld(), "-F", str(tmp_path / CONFIG_NAME), *options, "lab"], env_extra=extra
    )


def session_calls(tmp_path: Path) -> list[list[str]]:
    path = tmp_path / "session-calls"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def with_command(call: list[str]) -> bool:
    return call[-1].startswith("exec sh -c '")


def typed(tmp_path: Path) -> list[str]:
    path = tmp_path / "typed.hex"
    return path.read_text().split() if path.exists() else []


def started(s: Session, tmp_path: Path) -> None:
    """The tool has run the login and started the session: from here on the keyboard is read by the tool."""
    # The terminal is read meanwhile: the tool writes a line first and then sets the terminal "after the output is
    # written", which on macOS waits for a reader.
    assert wait_for(lambda: (s.pump(0.02), (tmp_path / "session-command").exists())[1], 10), s.received


def hexed(data: bytes) -> list[str]:
    return [f"{b:02x}" for b in data]


# --- the normal way


def test_the_start_command_goes_to_ssh_the_payload_is_read_and_the_marks_never_show(tmp_path):
    with run(tmp_path, "play") as s:
        assert s.expect(b"UP"), s.received
        assert b"\x01" not in s.received and b"7711" not in s.received and b"SHD" not in s.received, s.received
        s.type(b"q")
        assert s.end() == ("exited", 0)
    calls = session_calls(tmp_path)
    assert len(calls) == 1 and with_command(calls[0]), calls
    payload = (tmp_path / "session-payload").read_bytes()
    assert base64.b64decode(payload).startswith(b"__shld_m="), "the payload is what the product built"
    # the command is the last word, after the host
    assert calls[0][-3:-1] == ["--", "lab"]


def test_keys_typed_while_the_host_starts_arrive_after_the_payload_in_order(tmp_path):
    with run(tmp_path, "late:1.5") as s:
        started(s, tmp_path)
        s.type(b"abc")
        time.sleep(0.4)
        s.type(b"def")
        assert s.expect(b"UP", 15), s.received
        assert wait_for(lambda: typed(tmp_path) == hexed(b"abcdef"), 5), typed(tmp_path)
        # the payload was read whole: the keys did not get into it
        assert base64.b64decode((tmp_path / "session-payload").read_bytes()).startswith(b"__shld_m=")
        s.type(b"q")
        assert s.end() == ("exited", 0)
    assert len(session_calls(tmp_path)) == 1


def test_null_control_without_the_hold_the_keys_would_be_in_the_payload(tmp_path):
    # `silent`: nothing answers, the keys come out after 5 s; here the stand-in reads a payload that is no payload.
    with run(tmp_path, "silent") as s:
        started(s, tmp_path)
        s.type(b"abc")
        assert s.expect(b"UP"), s.received
        time.sleep(1)
        assert typed(tmp_path) == [], "held: nothing reaches the host before the time is up"
        s.type(b"q")
        assert s.end(15) == ("exited", 0)


# --- the fallbacks


def test_no_gives_one_line_and_the_login_shell_gets_the_keys_at_once(tmp_path):
    with run(tmp_path, "no:bash") as s:
        started(s, tmp_path)
        s.type(b"hi")
        assert s.expect(b"shld: bash cannot be started on this host: plain session without prompt and colours\r\n"), (
            s.received
        )
        assert wait_for(lambda: typed(tmp_path) == hexed(b"hi"), 5), typed(tmp_path)
        s.type(b"q")
        assert s.end() == ("exited", 0)
    assert s.received.count(b"shld: ") == 1
    assert len(session_calls(tmp_path)) == 1


def test_a_host_that_says_nothing_keeps_the_channel_and_frees_the_keyboard_after_5_s(tmp_path):
    with run(tmp_path, "silent") as s:
        assert s.expect(b"UP"), s.received
        s.type(b"x")
        began = time.monotonic()
        assert wait_for(lambda: typed(tmp_path) == ["78"], 8), typed(tmp_path)
        took = time.monotonic() - began
        assert 3.5 < took < 7, f"the keys came out after {took:.1f} s"
        want = (
            b"shld: no answer from the host yet: what you typed went to the host as it is, so if the host answers now"
        )
        assert s.expect(want, 3), s.received
        s.type(b"q")
        assert s.end() == ("exited", 0)
    calls = session_calls(tmp_path)
    assert len(calls) == 1, "the channel stays the session: a ForceCommand runs once"


# Two runs of a host that sleeps 7 s before it answers: about 16 s of the test are those sleeps (plus the 5 s hold of
# the second run), so the limit of 30 s of the others leaves too little for a slow machine.
@pytest.mark.timeout(90)
def test_a_slow_host_that_answers_late_without_typing_gets_no_line_at_all(tmp_path):
    with run(tmp_path, "late:7") as s:
        assert s.expect(b"UP", 20), s.received
        assert b"shld: " not in s.received, s.received
        s.type(b"q")
        assert s.end() == ("exited", 0)
    assert len(session_calls(tmp_path)) == 1
    # null control: with typing before the host answers, the line is there
    other = tmp_path / "typing"
    other.mkdir()
    with run(other, "late:7") as s:
        started(s, other)
        s.type(b"a")  # held, and sent at 5 s: from then on the host cannot be asked for the payload
        assert s.expect(b"shld: no answer from the host yet", 9), s.received
        assert s.expect(b"UP", 20), s.received


def test_rdy_after_the_user_typed_closes_the_channel_and_opens_a_plain_session(tmp_path):
    with run(tmp_path, "late:7") as s:
        started(s, tmp_path)
        s.type(b"a")  # held; at 5 s it goes to the host
        assert s.expect(b"shld: no answer from the host yet", 9), s.received
        assert s.expect(b"shld: the host answered after you typed, opening a plain session", 12), s.received
        assert s.expect(b"UP", 12), s.received  # the second session of the stand-in
        s.type(b"q")
        assert s.end() == ("exited", 0)
    calls = session_calls(tmp_path)
    assert len(calls) == 2 and with_command(calls[0]) and not with_command(calls[1]), calls
    assert not (tmp_path / "session-payload").exists(), "the payload went nowhere"


def test_rdy_without_ack_in_5_s_closes_the_channel_and_opens_a_plain_session(tmp_path):
    with run(tmp_path, "noack") as s:
        started(s, tmp_path)
        s.type(b"abc")  # held and thrown away
        assert s.expect(b"shld: the host did not confirm the start in time, opening a plain session", 12), s.received
        assert s.expect(b"UP", 12), s.received
        time.sleep(0.5)
        assert typed(tmp_path) == [], "what was held is not sent to anyone"
        s.type(b"q")
        assert s.end() == ("exited", 0)
    calls = session_calls(tmp_path)
    assert len(calls) == 2 and with_command(calls[0]) and not with_command(calls[1]), calls


def test_ctrl_c_before_rdy_goes_through_at_once_and_frees_the_keyboard(tmp_path):
    with run(tmp_path, "silent") as s:
        started(s, tmp_path)
        s.type(b"secret")
        time.sleep(0.3)
        s.type(b"\x03")
        assert wait_for(lambda: typed(tmp_path) == ["03"], 2), typed(tmp_path)  # long before the 5 s
        s.type(b"z")
        assert wait_for(lambda: typed(tmp_path) == ["03", "7a"], 2), typed(tmp_path)
        s.type(b"q")
        assert s.end(10) == ("exited", 0)
    assert len(session_calls(tmp_path)) == 1
    assert b"shld: " not in s.received, "the host is only slow: no line"


def test_a_late_rdy_after_ctrl_c_is_case_d(tmp_path):
    with run(tmp_path, "late:3") as s:
        started(s, tmp_path)
        s.type(b"secret")
        time.sleep(0.3)
        s.type(b"\x03")
        assert s.expect(b"shld: the host answered after Ctrl-C, opening a plain session", 12), s.received
        assert s.expect(b"UP", 12), s.received
        s.type(b"q")
        assert s.end() == ("exited", 0)
    calls = session_calls(tmp_path)
    assert len(calls) == 2 and with_command(calls[0]) and not with_command(calls[1]), calls
    assert not (tmp_path / "session-payload").exists(), "no payload went to a host that read a Ctrl-C"


@pytest.mark.parametrize(
    ("status", "check", "runs"),
    [(255, 0, 2), (255, 1, 1), (1, 0, 1), (0, 0, 1), (254, 0, 1)],
    ids=["255-connected", "255-connection-gone", "1", "0", "254"],
)
def test_ssh_that_ends_before_rdy_gets_a_second_session_only_with_255_and_a_connection(tmp_path, status, check, runs):
    env = {"STUB_CHECK_AFTER_SESSION": str(check)}
    with run(tmp_path, "exit255" if status == 255 else "silent", mode="exit", arg=status, env=env) as s:
        assert s.end(15) == ("exited", status)
    assert len(session_calls(tmp_path)) == runs, session_calls(tmp_path)
    if runs == 2:
        calls = session_calls(tmp_path)
        assert with_command(calls[0]) and not with_command(calls[1])
        assert b"shld: the host did not accept the start command, opening a plain session" in s.received


# --- --ir and --no-history


@pytest.mark.parametrize("option", ["--ir", "--no-history"])
def test_a_promise_that_the_host_cannot_keep_ends_with_exit_2_and_no_session(tmp_path, option):
    with run(tmp_path, "no:bash", option) as s:
        assert s.end(10) == ("exited", 2), s.received
        assert (
            f"shld: {option} cannot be kept on this host: bash cannot be started; no session was opened".encode()
            in (s.received.replace(b"\r\n", b"\n"))
        )
    assert len(session_calls(tmp_path)) == 1
    # null control: without the option the same host gets a plain session
    other = tmp_path / "plain"
    other.mkdir()
    with run(other, "no:bash") as s:
        assert s.expect(b"plain session without prompt and colours"), s.received
        s.type(b"q")
        assert s.end() == ("exited", 0)


@pytest.mark.parametrize("option", ["--ir", "--no-history"])
def test_with_a_promise_the_keys_wait_for_up_and_arrive_in_order(tmp_path, option):
    with run(tmp_path, "late:1", option) as s:
        started(s, tmp_path)
        s.type(b"abc")
        assert s.expect(b"UP", 15), s.received
        assert wait_for(lambda: typed(tmp_path) == hexed(b"abc"), 5), typed(tmp_path)
        s.type(b"q")
        assert s.end() == ("exited", 0)


def test_with_a_promise_ctrl_c_still_works_and_ends_the_start(tmp_path):
    with run(tmp_path, "silent", "--ir") as s:
        started(s, tmp_path)
        s.type(b"abc\x03")
        assert s.end(10) == ("exited", 2), s.received
        assert b"--ir cannot be kept on this host: the start was interrupted with Ctrl-C" in s.received.replace(
            b"\r\n", b"\n"
        )


def test_the_modes_do_not_change_the_command_line_of_ssh(tmp_path):
    with run(tmp_path, "play", "--tmux", "w1", "-p", "22") as s:
        assert s.expect(b"UP"), s.received
        s.type(b"q")
        assert s.end() == ("exited", 0)
    command = session_calls(tmp_path)[0]
    assert "-p" in command and "22" in command
    assert not any("tmux" in word or "no-history" in word for word in command[:-1])
    text = base64.b64decode((tmp_path / "session-payload").read_bytes()).decode()
    assert "__shld_nh=0\n__shld_tmux=w1\n" in text.replace("__shld_ir=0\n", "")


def test_the_payload_is_ascii_without_a_line_break_and_the_command_names_it(tmp_path):
    with run(tmp_path, "play") as s:
        assert s.expect(b"UP"), s.received
        s.type(b"q")
        assert s.end() == ("exited", 0)
    payload = (tmp_path / "session-payload").read_bytes()
    command = session_calls(tmp_path)[0][-1]
    assert b"\n" not in payload and payload.isascii()
    assert int(re.search(r"head -c ([0-9]+)", command).group(1)) == len(payload)


# --- the ends while the keyboard is held (Session.close checks that nothing of ours is left)


@pytest.mark.parametrize("how", ["hangup", "term", "kill"])
def test_the_tool_ends_while_it_holds_the_keyboard_and_nothing_is_left(tmp_path, how):
    with run(tmp_path, "silent") as s:
        started(s, tmp_path)
        s.type(b"held")
        time.sleep(0.3)
        if how == "hangup":
            s.hangup()
        else:
            s.send(15 if how == "term" else 9)
            result = s.end(10)
            assert result in (("signaled", 15), ("signaled", 9), ("exited", 143)), result
    assert typed(tmp_path) == [], "what was held did not go anywhere"
