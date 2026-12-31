"""The process table of the lab tests: it must not fail on what other programs of the machine put in `ps`."""

from __future__ import annotations

from helpers import parse_process_table, process_table

SAMPLE = (
    "    1     0 Ss   /sbin/launchd\n"
    "  412     1 S    /bin/zsh -c source snapshot.sh && eval 'echo one\n"
    "-e second line\n"
    "42 is the third line of the same command'\n"
    "  500   412 R+   python3 -m pytest\n"
)


def test_a_command_with_line_breaks_is_one_process_and_its_other_lines_are_left_out():
    table = parse_process_table(SAMPLE)
    assert sorted(table) == [1, 412, 500]
    assert table[412] == (1, "S", "/bin/zsh -c source snapshot.sh && eval 'echo one")
    assert table[500] == (412, "R+", "python3 -m pytest")


def test_null_control_a_plain_table_has_every_line():
    plain = "    1     0 Ss   /sbin/launchd\n  500     1 R+   python3 -m pytest\n"
    assert parse_process_table(plain) == {1: (0, "Ss", "/sbin/launchd"), 500: (1, "R+", "python3 -m pytest")}


def test_the_table_of_this_machine_holds_this_process():
    import os

    assert os.getpid() in process_table()
