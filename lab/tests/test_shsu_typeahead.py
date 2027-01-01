"""`shsu` and the keys that the user types ahead: after `shsu` and before the prompt of the new shell. The tool sends
the word of a request followed by a `%`; the bash part of the new shell reads up to the `%` and answers with the last 32
characters of what it read. What was typed before is read with the word and dropped, as `sudo` drops it when it asks
for a password. The first group runs the bash part itself; the second runs the tool against the host of test_shsu.py.
"""

from __future__ import annotations

import contextlib
import re
import time
from pathlib import Path

import pytest
from pty_host import Host, capture, clean, host_env, needs_login_shell
from test_shsu import FAIL_LINE, LAB, session

WORD = "0123456789abcdef0123456789abcdef"
SECOND = re.compile(r"^__shld_part='(.*)'$", re.MULTILINE)
PLACEHOLDER = re.compile(r"^__shld_ph=(B{32})$", re.MULTILINE)
CASES: dict[str, tuple[str, str]] = {}


def second_part(tmp_path: Path) -> tuple[str, str]:
    """The bash part of a second shell as the rc keeps it, with an identifier of readiness in it, and the identifier."""
    if not CASES:
        case = capture(tmp_path / "case", [])
        found, place = SECOND.search(case.text), PLACEHOLDER.search(case.text)
        assert found and place, case.text[:300]
        ident = "b" * 32
        CASES["part"] = (found.group(1).replace(place.group(1), ident), ident)
    return CASES["part"]


def answers(tmp_path: Path, steps: list[tuple[bytes, float]], wait: float = 1.0) -> list[bytes]:
    """Start the part as `sudo -H bash --norc -c` does, send each of `steps` after `RDY` (the bytes, then a pause), and
    return every `OK` word that the part sent back. (Keys typed before `RDY` are not tested here: the new terminal is in
    line mode until `stty raw`, and a switch flushes them; in the session of the tool the terminal is not.)"""
    part, ident = second_part(tmp_path)
    bash = needs_login_shell("bash")
    with Host([bash, "--norc", "-c", part, "shsu", "x" * 32, ""], host_env(tmp_path, bash), tmp_path) as host:
        host.expect(f"\x01SHD:{ident}:RDY\x01".encode(), 10)
        for data, pause in steps:
            host.send(data)
            time.sleep(pause)
        host.settle(wait, wait + 2)
        return re.findall(rb"\x01SHD:%s:OK:([^\x01]*)\x01" % ident.encode(), host.output())


def test_the_word_with_a_percent_sign_is_answered_with_the_word(tmp_path: Path):
    assert answers(tmp_path, [(f"{WORD}%".encode(), 0)]) == [WORD.encode()]


def test_null_control_the_word_without_the_percent_sign_is_not_answered(tmp_path: Path):
    # What the tool sent before: the part waits for the end of the word and gives up when it does not come.
    assert answers(tmp_path, [(WORD.encode(), 0)], wait=2.0) == []


@pytest.mark.parametrize("typed", [b"ls /\r", b"x", b"echo typed ahead and more than 32 characters long \x01\x7f\r\r"])
def test_keys_typed_before_the_word_are_dropped_and_the_word_is_answered(tmp_path: Path, typed: bytes):
    assert answers(tmp_path, [(typed, 0.2), (f"{WORD}%".encode(), 0)]) == [WORD.encode()]


def test_a_word_that_comes_in_two_pieces_is_the_word_once_the_percent_sign_is_there(tmp_path: Path):
    pieces = [(WORD[:10].encode(), 0.4), (WORD[10:].encode(), 0.4), (b"%", 0)]
    assert answers(tmp_path, pieces) == [WORD.encode()]


def test_a_percent_sign_in_what_was_typed_ends_the_read_early_and_the_answer_is_not_the_word(tmp_path: Path):
    # What was read is `50`, shorter than 32 characters: bash gives no answer for that (`${w: -32}` is empty), and the
    # tool takes `OK:` for a wrong word (handshake.rs): the request fails and nothing is sent.
    got = answers(tmp_path, [(b"50%\r", 0.2), (f"{WORD}%".encode(), 0)])
    assert got == [b""], got
    assert answers(tmp_path, [(f"{WORD[:20]}%".encode(), 0)]) == [b""]
    # A `%` after 32 or more characters is no harm to the word that came first: the last 32 of those are the answer.
    assert answers(tmp_path, [(f"{WORD}%".encode(), 0)]) == [WORD.encode()]


def test_only_the_last_32_characters_are_the_answer(tmp_path: Path):
    junk = "j" * 40
    assert answers(tmp_path, [(f"{junk}{WORD}%".encode(), 0)]) == [WORD.encode()]
    assert answers(tmp_path, [(f"{WORD}{junk}%".encode(), 0)]) == [(WORD + junk)[-32:].encode()]


def _cut_short(tmp_path: Path, word_after: float | None):
    """Run the part with `x%` and a newline typed ahead (after `RDY`, so the terminal is raw and the newline stays one):
    the `%` ends the word read early and the newline ends the payload read, so the start is cut short. The word of the
    tool is sent only after `word_after` seconds (never when `None`). Returns (status, output, the output at the moment
    before the word was sent)."""
    part, ident = second_part(tmp_path)
    bash = needs_login_shell("bash")
    with Host([bash, "--norc", "-c", part, "shsu", "x" * 32, ""], host_env(tmp_path, bash), tmp_path) as host:
        host.expect(f"\x01SHD:{ident}:RDY\x01".encode(), 10)
        host.send(b"x%\n")
        host.expect(f"\x01SHD:{ident}:OK:\x01".encode(), 10)  # the answer is empty: the word was not read
        if word_after is None:
            return host.finish(15), host.output(), b""
        host.settle(word_after, word_after + 2)
        before = host.output()
        with contextlib.suppress(OSError):  # the part is gone already (the fault): the test says so with `before`
            host.send(f"{WORD}%".encode())
        return host.finish(10), host.output(), before


def test_a_start_that_is_cut_short_waits_for_the_word_of_the_tool_before_it_ends(tmp_path: Path):
    """The word is the tool's answer to `RDY`: it reaches the terminal at any time until the part has read it. A part
    that ends before that leaves a word on its way to `sudo`, which relays the terminal, and `sudo` 1.9.16 (`use_pty`)
    can be left waiting for input for ever when the word comes in the instant that it sees its command end: the first
    shell shows no prompt, and Ctrl-C does not end it (in the lab container about 1 start in 20 with the word sent at
    once, at 0.3 to 0.7 CPU). The fault is in the timing, so the word is held back on purpose: the part must still be
    there, and must end at once (status 1, the message) when the word has come."""
    status, output, before = _cut_short(tmp_path, 1.0)
    assert b"keys typed ahead cut the start short" not in before, before  # it left before the word came: the fault
    assert status == 1, output
    assert b"keys typed ahead cut the start short" in output, output


def test_a_start_that_is_cut_short_and_gets_no_word_still_ends_with_its_message(tmp_path: Path):
    # The read for the word is bounded like every read of the part: a tool that does not answer does not keep it.
    status, output, _ = _cut_short(tmp_path, None)
    assert status == 1, output
    assert b"keys typed ahead cut the start short" in output, output


# --- the tool against the host --------------------------------------------------------------------------------------


def test_keys_typed_right_after_shsu_are_dropped_and_the_new_shell_comes_up_without_a_notice(tmp_path: Path):
    with session(tmp_path, sudo="nopasswd") as r:
        begin = len(r.seen())
        r.type("shsu\recho typed-$((6*7))\r")
        assert r.prompt(30), r.seen()[begin:]
        shown = clean(r.seen()[begin:])
        assert FAIL_LINE not in shown, shown
        assert "typed-42" not in shown, shown  # not run (the terminal still echoes what was typed)
        # In the new shell: a second shell (its `exit` leads back), and what is typed now runs.
        assert "typed-later" in r.say("echo typed-lat''er")
        r.out_of()


def test_a_percent_sign_among_the_keys_fails_closed_and_the_next_shsu_works(tmp_path: Path):
    with session(tmp_path, sudo="nopasswd") as r:
        begin = len(r.seen())
        r.type("shsu\rab%cd")
        assert r.wait(b"unexpected ready signal", 20), clean(r.seen()[begin:])
        assert r.prompt(30), clean(r.seen()[begin:])
        shown = clean(r.seen()[begin:])
        assert "X19zaGxk" not in shown and "__shld_part" not in shown and "command not found" not in shown
        r.into("shsu", password=None)  # and nothing is left over: it works
        r.out_of()


def _histories(r) -> dict[str, bytes | None]:  # noqa: ANN001
    """The history files that a root shell of the run could write: the one the host names, and /root's in the lab."""
    files = [r.history_of_user()] + ([Path("/root/.bash_history")] if LAB else [])
    return {str(p): p.read_bytes() if p.exists() else None for p in files}


@pytest.mark.parametrize("options", [(), ("--no-history",)], ids=["plain", "no-history"])
def test_a_percent_sign_and_an_enter_typed_ahead_start_no_shell_and_the_history_stays(tmp_path: Path, options):
    """The Enter makes the payload read of the new shell end at once (the terminal turns it into a newline): what it
    read is short, so that shell must not start. Without the length check it came up as a bare root bash."""
    with session(tmp_path, *options, sudo="nopasswd") as r:
        who = r.value("$EUID:$USER")
        before = _histories(r)
        begin = len(r.seen())
        r.type("shsu\rx%\r")
        # The two waits together are shorter than the limit of a test (30 s): when one of them fails, its own message
        # shows what the terminal had, and the test is not cut before that.
        if LAB:  # macOS drops typed-ahead keys when the terminal goes raw: there the read simply times out
            assert r.wait(b"keys typed ahead cut the start short", 8), clean(r.seen()[begin:])
        else:
            assert r.wait(b"unexpected ready signal", 8), clean(r.seen()[begin:])
        assert r.prompt(12), f"no prompt: {clean(r.seen()[begin:])!r} raw {r.seen()[begin:][-600:]!r}"
        assert r.value("$?") == "1"  # the status of `shsu`
        assert r.value("$EUID:$USER") == who, "no new shell: still the first one"
        shown = clean(r.seen()[begin:])
        assert "X19zaGxk" not in shown and "__shld_part" not in shown and "command not found" not in shown
        assert _histories(r) == before, "no shell of root came up and went: no history was written"
        r.into("shsu", password=None)  # nothing is left over: the next one works
        assert r.value("$EUID") == ("0" if LAB else who.split(":")[0])
        r.out_of()
