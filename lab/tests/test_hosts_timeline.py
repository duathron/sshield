"""H1 and H2 of the host lab, the part that is text work: the comparison of the record of a session with the commands
that were typed (`hosts.timeline_problems`), the start source of a bash version, and where the client of the host lab
puts its record. The checks that start a host are run by `lab/hosts.py`; here every row of the comparison has its null
control: one change of the record that the comparison must name, against the good record that it accepts.
"""

from __future__ import annotations

import copy
import shlex
from pathlib import Path

import hostlab
import hosts
import pytest
from hosts import Want, start_source_of, timeline_problems

HOME = "/home/lab"
TMP = hosts.HOST_TMP
WANTS = [Want("echo tl-one", 0, HOME), Want("cd /tmp", 0, HOME), Want("false", 1, TMP)]


def cmd(n: int, nr: int, text, status, cwd, start_source="mark", level=0, off=0, start="01.000", end="01.100") -> dict:
    return {
        "n": n,
        "t": f"2027-01-01T10:00:{end}Z" if end else f"2027-01-01T10:00:{start}Z",
        "type": "cmd",
        "nr": nr,
        "text": text,
        "text_source": "history" if text is not None else "none",
        "start": f"2027-01-01T10:00:{start}Z",
        "end": f"2027-01-01T10:00:{end}Z" if end else None,
        "start_source": start_source,
        "status": status,
        "cwd": cwd,
        "off": off,
        "len": 10,
        "level": level,
    }


def good(start_source: str = "mark") -> list[dict]:
    """The record of a session with the three commands of `WANTS` and the `exit`."""
    return [
        {"n": 0, "type": "start"},
        {"n": 1, "type": "warn", "text": hosts.ALLOWED_WARNS[0]},
        cmd(2, 1, "echo tl-one", 0, HOME, start_source, off=100, start="01.000", end="01.100"),
        cmd(3, 2, "cd /tmp", 0, HOME, start_source, off=200, start="02.000", end="02.100"),
        cmd(4, 3, "false", 1, TMP, start_source, off=300, start="03.000", end="03.100"),
        cmd(5, 4, "exit 0", None, TMP, start_source, off=400, start="04.000", end=None),
        {"n": 6, "type": "end", "commands": 4, "timeline": {"state": "full"}},
        {"n": 7, "type": "seal"},
    ]


def problems(
    events: list[dict], wants: list[Want] = WANTS, start_source: str = "mark", ahead: tuple[int, ...] = ()
) -> list[str]:
    return timeline_problems(events, wants, start_source, TMP, ahead)


def changed(events: list[dict], index: int, **fields) -> list[dict]:
    out = copy.deepcopy(events)
    out[index].update(fields)
    return out


def test_the_good_record_is_accepted_for_both_start_sources():
    assert problems(good()) == []
    assert problems(good("enter"), start_source="enter") == []


def test_null_control_the_good_record_is_not_accepted_with_the_other_start_source():
    assert problems(good(), start_source="enter")
    assert problems(good("enter"), start_source="mark")


@pytest.mark.parametrize(
    ("what", "events", "word"),
    [
        ("text of a command", changed(good(), 2, text="echo other"), "text"),
        ("text lost", changed(good(), 3, text=None, text_source="none"), "text"),
        ("text with a source that does not fit", changed(good(), 2, text_source="none"), "text_source"),
        ("status", changed(good(), 4, status=0), "status"),
        ("status missing", changed(good(), 2, status=None), "status"),
        ("directory of the `cd`", changed(good(), 3, cwd=TMP), "directory"),
        ("directory of the last one", changed(good(), 4, cwd=HOME), "directory"),
        ("start source", changed(good(), 3, start_source="enter"), "start_source"),
        ("level", changed(good(), 2, level=1), "level"),
        ("the command ends before it starts", changed(good(), 2, end="2027-01-01T10:00:00.500Z"), "before it starts"),
        ("the numbers do not rise", changed(good(), 3, nr=1), "numbers of the commands"),
        ("the places do not rise", changed(good(), 4, off=150), "places in stream.raw"),
        ("a command ends after the next begins", changed(good(), 2, end="2027-01-01T10:00:02.500Z"), "the next starts"),
        ("a command that did not end", changed(good(), 3, end=None), "the next starts"),
        ("the exit that has a status", changed(good(), 5, status=0), "status"),
        ("the exit with another text", changed(good(), 5, text="logout", text_source="history"), "text"),
        ("the timeline is not full", changed(good(), 6, timeline={"state": "none", "reason": "ps1"}), "timeline"),
        ("the count at the end", changed(good(), 6, commands=3), "commands"),
        ("a warning that is not the one of the lab", changed(good(), 1, text="something broke"), "warning"),
    ],
)
def test_each_change_of_the_record_is_named(what, events, word):
    found = problems(events)
    assert found, what
    assert any(word in p for p in found), (what, found)


def test_a_missing_or_an_extra_command_is_one_problem_that_names_the_texts():
    events = good()
    del events[3]
    found = problems(events)
    assert len(found) == 1 and "3 commands in the record, want 4" in found[0]
    extra = good()
    extra.insert(5, cmd(5, 9, "echo more", 0, TMP, off=350, start="03.500", end="03.600"))
    assert "5 commands in the record, want 4" in problems(extra)[0]


def test_the_warning_of_a_mark_with_a_number_that_was_not_expected_is_a_problem_also_for_bash_4_2():
    # It was allowed for the start from the Enter key (bash 4.2, a second login); the fault is fixed, so it is no more.
    old = good("enter")
    old.insert(2, {"n": 2, "type": "warn", "text": "a mark with a number that was not expected was ignored"})
    for i, e in enumerate(old):
        e["n"] = i
    assert any("warning" in p for p in problems(old, start_source="enter"))
    # Null control: the record without the warning is good.
    assert problems(good("enter"), start_source="enter") == []


def test_the_events_must_be_numbered_from_0_and_run_from_start_to_end_and_seal():
    assert any("numbers of the events" in p for p in problems(changed(good(), 3, n=9)))
    without_seal = good()[:-1]
    assert any("start to end and seal" in p for p in problems(without_seal))
    assert any("start to end and seal" in p for p in problems(good()[1:]))


def test_the_record_of_a_session_with_no_warning_is_as_good_as_one_with_the_warning_of_the_lab():
    events = [e for e in good() if e["type"] != "warn"]
    for i, e in enumerate(events):
        e["n"] = i
    assert problems(events) == []


def test_ignoreboth_wants_null_for_the_repeat_and_the_line_with_a_space_and_the_text_of_all_three_without_the_setting():
    wants = [Want("echo rep-one", 0, HOME), Want(None, 0, HOME), Want(None, 0, HOME)]
    events = good()
    events[2] = cmd(2, 1, "echo rep-one", 0, HOME, off=100, start="01.000", end="01.100")
    events[3] = cmd(3, 2, None, 0, HOME, off=200, start="02.000", end="02.100")
    events[4] = cmd(4, 3, None, 0, HOME, off=300, start="03.000", end="03.100")
    events[5] = cmd(5, 4, None, None, HOME, off=400, start="04.000", end=None)  # bash 4.2: no text for the exit
    assert timeline_problems(events, wants, "mark", HOME) == []
    # what the shell without the setting gives is not what the row wants
    without = copy.deepcopy(events)
    without[3] = cmd(3, 2, "echo rep-one", 0, HOME, off=200, start="02.000", end="02.100")
    assert any("text" in p for p in timeline_problems(without, wants, "mark", HOME))
    # and the text of the command before is no answer for the repeat: `null`, not the text of another command
    wrong = changed(events, 3, text="echo rep-one", text_source="history")
    assert timeline_problems(wrong, wants, "mark", HOME)


@pytest.mark.parametrize(
    ("version", "source"),
    [((3, 2), "enter"), ((4, 2), "enter"), ((4, 3), "enter"), ((4, 4), "mark"), ((5, 0), "mark"), ((5, 2), "mark")],
)
def test_the_start_source_is_the_mark_from_bash_4_4_and_the_enter_below(version, source):
    assert start_source_of(*version) == source


def test_the_record_of_the_client_goes_next_to_its_configuration_not_into_the_home_of_the_user(tmp_path: Path):
    config = tmp_path / "shh-x" / "config-shld-lab-1"
    line = hostlab.client_line(config, "shld", "C.UTF-8", (), Path("/bin/shld"))
    assert f"XDG_DATA_HOME={shlex.quote(str(tmp_path / 'shh-x' / 'data'))}" in line
    assert hostlab.store_of(config) == tmp_path / "shh-x" / "data" / "sshield" / "cases" / "default"
    # null control: the line of plain `ssh` carries it too, harmlessly, and the variable is named once
    assert line.count("XDG_DATA_HOME=") == 1
    assert "XDG_DATA_HOME" in hostlab.client_line(config, "ssh", "C.UTF-8")


def test_a_line_typed_before_its_prompt_has_the_start_ahead_on_an_old_bash_and_the_mark_on_a_new_one():
    old = good("enter")
    old[3]["start_source"] = "ahead"
    assert problems(old, start_source="enter", ahead=(1,)) == []
    # Null controls: the same record without the line being named as typed ahead, and a new bash with `ahead`.
    assert any("start_source" in p for p in problems(old, start_source="enter"))
    new = good("mark")
    assert problems(new, start_source="mark", ahead=(1,)) == []
    new[3]["start_source"] = "ahead"
    assert any("start_source" in p for p in problems(new, start_source="mark", ahead=(1,)))


def test_the_times_of_the_events_must_not_go_back():
    assert problems(good()) == []
    # Null control: the `exit` is 20 ms later than the end line that follows it (F4 of the gate).
    late = changed(good(), 5, t="2027-01-01T10:00:04.500Z")
    late[6]["t"] = "2027-01-01T10:00:04.480Z"
    assert any("times of the events" in p for p in problems(late))
