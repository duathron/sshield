"""The process table of the lab tests: it must not fail on what other programs of the machine put in `ps`."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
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


def test_a_command_that_is_not_utf8_does_not_break_the_tables_and_a_plain_decode_does():
    """Another program of the machine may start with a byte that is not UTF-8 in its arguments (seen on a Mac: 0xff).
    Null control: `ps` read with the plain decoder of `text=True` fails on the same process."""
    import subprocess

    from helpers import lab_processes, sshd_pids

    child = subprocess.Popen(["sh", "-c", "sleep 30; :", b"mark-\xff-mark"], stdin=subprocess.DEVNULL)  # noqa: S603, S607
    try:
        table = process_table()
        assert child.pid in table and "mark-" in table[child.pid][2]
        assert lab_processes(Path("/no/such/lab/directory")) == []
        assert isinstance(sshd_pids(), set)
        # Null control, from the raw bytes of `ps`: where they hold the 0xff, the plain decoder of `text=True` must fail
        # on them. macOS keeps the byte; the `ps` of Linux (procps) writes `?` in its place, so there the fault cannot
        # happen and the tables work for the plain reason that the text is valid.
        raw = subprocess.run(["ps", "-axo", "command"], capture_output=True, timeout=10, check=True).stdout  # noqa: S603, S607
        if sys.platform == "darwin":
            assert b"mark-\xff-mark" in raw, "the null control needs ps to show the byte on macOS"
        if b"\xff" in raw:
            with pytest.raises(UnicodeDecodeError):
                raw.decode()
    finally:
        child.kill()
        child.wait()
