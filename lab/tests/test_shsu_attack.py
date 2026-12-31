"""`shsu` under attack (S2): a program of the same user reads the identifier from `ps` and writes a fake `RDY` to the
terminal while the user types the password into `sudo` (attack_rdy.py), with and without `pwfeedback`. Set-up and
helpers are in test_shsu.py; the file is separate so that the lab shards run it next to the others.
"""

from __future__ import annotations

import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import pytest
from pty_host import clean
from test_shsu import FAIL_LINE, HERE, LAB, PASSWORD, Run, lab_only, session, words_in

# --- the attack (S2): a fake `RDY` while the user types the password ---------------------------------------------

# How long the attacker may take to see the identifier in `ps` once the prompt for the password is there. It polls
# every 30 ms, so the limit only has to cover a `ps` that is slow on a loaded runner. A test that does not see it in
# time fails with a message of its own and does not fire.
SEEN_LIMIT = 10.0


@dataclass
class Attack:
    trigger: Path
    log: Path

    def fire(self) -> None:
        self.trigger.write_text("go")

    def identifier(self) -> str:
        return self.log.read_text() if self.log.exists() else ""

    def wait_for_identifier(self, limit: float = SEEN_LIMIT) -> str:
        """Wait until the attacker has read the identifier from `ps` (it writes it to the log at once); fire only then.
        The modes that attack with the seen identifier do nothing without it."""
        end = time.monotonic() + limit
        while not (seen := self.identifier()) and time.monotonic() < end:
            time.sleep(0.05)
        assert seen, f"the attacker did not see the identifier of the request in `ps` within {limit:g} s"
        return seen


def start_attack(r: Run, mode: str, name: str = "a", given: str = "") -> Attack:
    """The attacker as a background program of the first shell (it never needs more than the rights of the user)."""
    attack = Attack(r.dir / f"trigger-{name}", r.dir / f"identifier-{name}")
    script = HERE / "attack_rdy.py"
    r.say(f"{sys.executable} {script} {attack.trigger} {attack.log} {mode} {given} &")
    return attack


def nothing_of_the_payload_is_seen(r: Run, since: int = 0) -> None:
    """The payload is not on the terminal, not in the history, and nothing was run from it. `since`: from this byte of
    the terminal on, no word of the tool is on it either."""
    shown = clean(r.seen())
    assert "X19zaGxk" not in shown and "__shld_part" not in shown
    assert "command not found" not in shown
    history = r.say("history")
    assert "X19zaGxk" not in history and "__shld" not in history
    assert not words_in(r.seen()[since:]), "a word of the tool is on the terminal"


PWF = [False, pytest.param(True, marks=lab_only)]


@pytest.mark.parametrize("pwfeedback", PWF)
@pytest.mark.parametrize("when", ["before the user types", "in the middle of the password", "with an Enter before ACK"])
def test_a_fake_rdy_at_the_password_prompt_costs_nothing_and_the_first_right_password_works(
    tmp_path: Path, pwfeedback: bool, when: str
):
    with session(tmp_path, pwfeedback=pwfeedback) as r:
        attack = start_attack(r, "rdy")
        r.type("shsu\r")
        assert r.wait(b"password for", 15)
        if when == "in the middle of the password":
            r.type(PASSWORD[:6])
            r.idle(0.3)
        attack.wait_for_identifier()
        attack.fire()
        r.idle(0.5)
        if when == "with an Enter before ACK":
            r.type("\r")
        assert r.wait(FAIL_LINE.encode(), 15), clean(r.s.received[r.s.mark :])
        # The line is cleared: the password typed now is the first one that `sudo` sees.
        r.type(PASSWORD + "\r")
        assert r.prompt(40)
        shown = r.seen()
        assert b"Sorry, try again" not in shown
        # The shell below was never told that the request is on: it gave up (status 1), the session goes on.
        assert "st=1" in r.say("echo st=$?")
        nothing_of_the_payload_is_seen(r)
        if LAB:
            log = r.sudo_log()
            assert "incorrect password attempt" not in log, log
            assert "COMMAND=" in log, log


@lab_only
def test_a_fake_rdy_and_a_sudo_that_ends_by_its_time_limit_leave_the_held_password_nowhere(tmp_path: Path):
    """The fake `RDY` holds the keyboard; the user types the password with its Enter; `sudo` gives up (passwd_timeout of
    3 s, before the 5 s of the tool) and `END` comes. What was held must not reach the prompt, the history or the
    terminal: it is dropped, and Ctrl-U clears what of the word stands in the input."""
    with session(tmp_path, sudoers=("Defaults passwd_timeout=0.05",)) as r:
        attack = start_attack(r, "rdy")
        r.type("shsu\r")
        assert r.wait(b"password for", 15)
        attack.wait_for_identifier()
        attack.fire()
        r.idle(0.5)
        r.type(PASSWORD + "\r")
        assert r.prompt(30), clean(r.s.received[r.s.mark :])
        shown = clean(r.seen())
        assert "timed out reading password" in shown or "no password was provided" in shown, shown[-400:]
        assert PASSWORD not in shown and "command not found" not in shown
        assert FAIL_LINE not in shown, "the time limit of sudo came first: the 5 s of the tool were not reached"
        # The prompt is clean and the keyboard is free.
        assert "st=1" in r.say("echo st=$?")
        history = r.say("history")
        assert PASSWORD not in history and "__shld" not in history and "X19zaGxk" not in history
        assert not words_in(r.seen()), "a word of the tool is on the terminal"
        # The held password did not reach `sudo` as a second attempt either.
        assert "incorrect password attempt" not in r.sudo_log()


def test_null_control_without_the_attack_the_word_never_goes_out_and_no_notice_comes(tmp_path: Path):
    with session(tmp_path) as r:
        r.into()
        assert FAIL_LINE.encode() not in r.seen()
        r.out_of()


@pytest.mark.parametrize("mode", ["rdy-twice", "rdy-wrong-id", "req-wrong-mark"])
def test_a_second_rdy_a_wrong_identifier_and_a_request_under_a_wrong_mark_send_nothing(tmp_path: Path, mode: str):
    with session(tmp_path) as r:
        attack = start_attack(r, mode)
        if mode == "rdy-twice":
            r.type("shsu\r")
            assert r.wait(b"password for", 15)
            attack.wait_for_identifier()
            attack.fire()
            assert r.wait(FAIL_LINE.encode(), 15)
            r.type(PASSWORD + "\r")
            assert r.prompt(40)
        else:
            since = len(r.seen())
            attack.fire()
            r.idle(1.0)
            # No request is open: nothing was typed into the prompt, and the keyboard is free at once.
            assert r.say("echo free").count("free") >= 1
            nothing_of_the_payload_is_seen(r, since)


@pytest.mark.parametrize("how", ["sudo missing", "not allowed", "three wrong passwords", "ctrl-c"])
def test_after_the_end_of_sudo_no_request_is_left_and_a_late_rdy_sends_nothing(tmp_path: Path, how: str):
    if how == "not allowed" and not LAB:
        pytest.skip("the stand-in of a Mac cannot tell")
    with session(tmp_path, sudo="none" if how == "not allowed" else "password") as r:
        if how == "sudo missing":
            command = "PATH=/nonexistent shsu"
        else:
            command = "shsu"
        r.type(f"set -x; {command}\r")
        if how == "three wrong passwords":
            for _ in range(3):
                r.password("wrong")
        elif how == "ctrl-c":
            assert r.wait(b"password for", 15)
            r.interrupt_sudo()
        elif how == "not allowed":
            r.password()
        assert r.prompt(30)
        out = clean(r.seen())
        found = re.search(r"REQ;%s\\a' [0-9a-f]{32} ([0-9a-f]{32})", out)
        assert found, out[-600:]
        r.say("set +x")
        attack = start_attack(r, "rdy-given", "late", found.group(1))
        before = len(r.seen())
        attack.fire()
        r.idle(1.0)
        assert r.say("echo free").count("free") >= 1
        assert not words_in(r.seen()[before:])
