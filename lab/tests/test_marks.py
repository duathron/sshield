"""The marks that the rc writes for the timeline (`OSC 133`, `OSC 7711;<M>;CONN|NOMARKS`), read here with a parser of
the test that follows the table of the plan (not the reader of the tool): which mark comes when, with which command
number (`\\#`) and history number, and that nothing of it shows on the screen.

Which bash: the one of the system (3.2 on a Mac, 5.2 in the lab container), or `SHLD_RC_IMAGE=bash:4.2|4.4|5.0` for the
host side (see test_rc.py). Bash 4.4 and later run `PS0` and send `C`; earlier ones get `T` in `PS1` instead.

Null controls: a mark with another `M` is no mark for the parser; a command that did not run gives no start and does
not move the number; a host that breaks one of the promises (read-only `PS1`) gives no marks at all.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest
from pty_host import PROMPT, clean, leave, value
from test_rc import (  # noqa: F401  (`_work` is the fixture of that module)
    TRUE,
    _work,
    case_for,
    expected,
    host_name,
    merged,
    real,
    session,
)
from test_rc import prompt_of as screen_of

pytestmark = pytest.mark.timeout(60)

MARK = re.compile(rb"\x1b\](133|7711);([0-9a-f]{32})?;?([A-Z]+)((?:;[^\x07\x1b]*)?)\x07")
NEEDS_BASH_44 = "needs bash 4.4 or later (PS0)"


@dataclass
class Mark:
    kind: str  # `D`, `A`, ... or `CONN`, `NOMARKS`
    fields: list[bytes]
    osc: int = 133
    shell: bytes = b""  # the field after `M` of an `OSC 133` mark: empty in the login shell


def parse(raw: bytes, mark: str) -> list[Mark]:
    """The marks in `raw` that carry `mark` as `M` (133: `133;<kind>;<M>;...`, 7711: `7711;<M>;<kind>;...`)."""
    found: list[Mark] = []
    for m in re.finditer(rb"\x1b\]133;([A-Z]);" + mark.encode() + rb"((?:;[^\x07\x1b]*)?)\x07", raw):
        shell, _, body = m.group(2)[1:].partition(b";")
        kind = m.group(1).decode()
        # The last field of `C`, `T` (text) and `D` (directory) is quoted by `%q` and may hold a semicolon.
        count = {"D": 3, "C": 3, "T": 3}.get(kind, 0)
        fields = body.split(b";", count - 1) if count else body.split(b";")
        found.append(Mark(kind, fields, shell=shell))
    for m in re.finditer(rb"\x1b\]7711;" + mark.encode() + rb";([A-Z]+)((?:;[^\x07\x1b]*)?)\x07", raw):
        found.append(Mark(m.group(1).decode(), m.group(2)[1:].split(b";") if m.group(2) else [], osc=7711))
    return found


def unquote(field: bytes) -> bytes:
    """What bash itself makes of a word that `printf %q` wrote."""
    done = subprocess.run(  # noqa: S603
        ["bash", "-c", 'eval "v=$1"; printf %s "$v"', "_", field],  # noqa: S607
        capture_output=True,
        timeout=20,
        check=True,
    )
    return done.stdout


def version(s, prompt: bytes = PROMPT) -> tuple[int, int]:
    """The version of the bash of the host. Asked once: the question is a command and moves the number."""
    if not hasattr(s, "bash_version"):
        major, minor = value(s.host, "${BASH_VERSINFO[0]}.${BASH_VERSINFO[1]}", prompt=prompt).split(".")
        s.bash_version = (int(major), int(minor))
    return s.bash_version


def begin(s) -> Prompt:
    """The version asked for, then an empty Enter: the prompt that the next command starts from."""
    version(s)
    return prompt_of(cmd(s, b""))


def has_ps0(s, prompt: bytes = PROMPT) -> bool:
    return version(s, prompt) >= (4, 4)


def kinds(marks: list[Mark]) -> str:
    return "".join(m.kind for m in marks if m.osc == 133)


@dataclass
class Prompt:
    seq: int
    hist: int


def prompt_of(marks: list[Mark]) -> Prompt:
    a = [m for m in marks if m.kind == "A"][-1]
    return Prompt(int(a.fields[0]), int(a.fields[1]))


def any_mark(mark: str) -> bytes:
    """The end of a prompt: a `D`, then a `B` (the mark after the arrow)."""
    return rb"(?s)\x1b\]133;D;" + mark.encode() + rb";.*?\x1b\]133;B;" + mark.encode() + rb";;[0-9]+\x07"


def cmd(s, keys: bytes, enter: bool = True) -> list[Mark]:
    """Type `keys` (and Enter), read up to the `B` after the next `D`; the marks of that stretch, without the
    `B` of the prompt before (it may come with it)."""
    s.host.send(keys + (b"\r" if enter else b""))
    begin = s.host.pos
    s.host.expect_re(any_mark(s.case.mark))
    return parse(s.host.buf[begin : s.host.pos], s.case.mark)


def first_marks(s) -> list[Mark]:
    return parse(s.first, s.case.mark)


# --- each command, with the numbers ---------------------------------------------------------------------------

# keys, ran (the line went to the shell and ended), status of `D`, continuation lines, text in the history
ROWS = [
    (b"echo a", True, 0, 0, b"echo a"),
    (b"echo b", True, 0, 0, b"echo b"),
    (b"", False, None, 0, None),
    (b"", False, None, 0, None),
    (b"echo part\x03", False, None, 0, None),
    (b"echo )", False, None, 0, None),
    (b"false", True, 1, 0, b"false"),
    (b"(exit 3)", True, 3, 0, b"(exit 3)"),
    (b"echo l1; echo l2", True, 0, 0, b"echo l1; echo l2"),
    (b"for i in 1 2; do\recho $i\rdone", True, 0, 2, None),
    (b"echo x\\\ry", True, 0, 1, None),
    (b"echo 'a\rb'", True, 0, 1, None),
    (b"history -c", True, 0, 0, None),
    (b"echo after", True, 0, 0, b"echo after"),
]


def check_row(s, prev: Prompt, row, marks: list[Mark], dir_: bytes) -> Prompt:
    keys, ran, status, more, text = row
    new = Prompt(prev.seq + (1 if ran else 0), 0)
    label = f"{keys!r} on bash {version(s)}"
    body = [m for m in marks if m.osc == 133]
    # The login shell names no shell; a fixed or a missing field would move the fields and fail the rows below.
    assert {m.shell for m in body} == {b""}, (label, body)
    while body and body[0].kind == "B":  # the end of the prompt before
        body.pop(0)
    shape = kinds(body)
    later = has_ps0(s)
    start = "C" if later else "T"
    if later:
        assert shape == "PB" * more + ("C" if ran else "") + "DAB", (label, shape)
    else:
        assert shape == "PB" * more + "TDAB", (label, shape)
    by = {m.kind: m for m in body if m.kind in "CTDA"}
    for m in body:
        if m.kind == "P":
            assert int(m.fields[0]) == prev.seq, (label, m)
    d = by["D"]
    assert int(d.fields[0]) == new.seq, (label, d)
    if ran and status is not None:
        assert int(d.fields[1]) == status, (label, d)
    assert unquote(d.fields[2]) == dir_, (label, d)
    a = by["A"]
    assert int(a.fields[0]) == new.seq, (label, a)
    assert body[-1].kind == "B" and int(body[-1].fields[0]) == new.seq, (label, body[-1])
    if ran:
        st = by[start]
        # C: the number of the prompt before; T: the number of the new prompt, as D (it says the command that D ends).
        assert int(st.fields[0]) == (prev.seq if later else new.seq), (label, st)
        if text is not None:
            assert st.fields[1] == str(prev.hist).encode(), (label, st, prev)
            assert unquote(st.fields[2]) == text, (label, st)
    elif later:
        assert "C" not in by, (label, by)
    new.hist = int(a.fields[1])
    return new


def test_every_command_gets_its_marks_and_the_numbers_count_the_lines_that_ran():
    with session(case_for()) as s:
        first = first_marks(s)
        assert [m.kind for m in first if m.osc == 133][-2:] == ["D", "A"], first
        assert prompt_of(first).seq == 1
        prev = begin(s)
        assert prev.seq == 2  # the question for the version was a command
        dir_ = os.fsencode(real(s.run))
        for row in ROWS:
            prev = check_row(s, prev, row, cmd(s, row[0], enter=not row[0].endswith(b"\x03")), dir_)
        leave(s.host)


def test_null_control_a_mark_with_another_m_is_no_mark_and_a_line_that_did_not_run_does_not_count():
    with session(case_for()) as s:
        before = prompt_of(first_marks(s))
        marks = cmd(s, b"")
        # An empty Enter: the same number again, no start.
        assert prompt_of(marks).seq == before.seq
        assert "C" not in kinds(marks)
        other = "f" * 32 if s.case.mark != "f" * 32 else "e" * 32
        assert parse(s.host.buf, other) == []
        assert parse(s.host.buf, s.case.mark) != []
        marks = cmd(s, b"echo a")
        assert prompt_of(marks).seq == before.seq + 1
        leave(s.host)


# --- the text of the command belongs to the prompt only when the history number is the same -----------------------


def history_rows(files: dict[str, str], lines: list[bytes]) -> list[tuple[bool, bytes | None]]:
    with session(case_for(), files=files) as s:
        prev = begin(s)
        out = []
        for line in lines:
            marks = cmd(s, line)
            st = [m for m in marks if m.kind in "CT"][-1]
            belongs = st.fields[1] == str(prev.hist).encode()
            out.append((belongs, unquote(st.fields[2]) if belongs else None))
            prev = prompt_of(marks)
        leave(s.host)
    return out


def test_ignoreboth_duplicate_and_leading_space_give_no_text_of_a_command_that_is_not_in_the_history():
    rows = history_rows(
        {".bash_profile": "HISTCONTROL=ignoreboth\n"}, [b"echo dup", b"echo dup", b" echo sp", b"echo c"]
    )
    assert rows == [(True, b"echo dup"), (False, None), (False, None), (True, b"echo c")], rows
    # Null control: without `ignoreboth` the same lines all belong, the one with a space too.
    rows = history_rows({".bash_profile": "HISTCONTROL=\n"}, [b"echo dup", b"echo dup", b" echo sp"])
    assert rows == [(True, b"echo dup"), (True, b"echo dup"), (True, b" echo sp")], rows


def test_ignoredups_and_erasedups_never_give_the_text_of_the_line_before():
    rows = history_rows({".bash_profile": "HISTCONTROL=ignoredups\n"}, [b"echo q", b"echo q", b"echo r"])
    assert rows == [(True, b"echo q"), (False, None), (True, b"echo r")], rows
    # With `erasedups` the new entry takes the place of the old one and gets a lower number: no text.
    rows = history_rows({".bash_profile": "HISTCONTROL=erasedups\n"}, [b"echo e", b"echo o", b"echo e", b"echo z"])
    assert rows == [(True, b"echo e"), (True, b"echo o"), (False, None), (True, b"echo z")], rows


def test_a_set_histtimeformat_and_a_histignore_pattern_change_nothing_about_the_text():
    rows = history_rows({".bash_profile": "HISTTIMEFORMAT='%F %T '\n"}, [b"echo t1", b"echo t2"])
    assert rows == [(True, b"echo t1"), (True, b"echo t2")], rows
    rows = history_rows({".bash_profile": "HISTIGNORE='echo hi*'\n"}, [b"echo hi there", b"echo ho"])
    assert rows == [(False, None), (True, b"echo ho")], rows


def test_a_history_of_size_zero_has_no_number_and_no_text():
    with session(case_for(), files={".bash_profile": "HISTSIZE=0\n"}) as s:
        marks = cmd(s, b"echo a")
        st = [m for m in marks if m.kind in "CT"][-1]
        assert st.fields[1] == b"" and unquote(st.fields[2]) == b"", st
        leave(s.host)


# --- the directory ---------------------------------------------------------------------------------------------


def test_the_directory_of_d_is_the_real_name_in_printf_q_form_for_a_name_with_command_substitution_newline_escape():
    names = [b"w$(id)", b"w\nx", b"w\x1b[31my", b"w'q\"r", b"w;x\\y"]
    if sys.platform != "darwin":  # a file system of a Mac takes no name that is not UTF-8
        names.append(b"w\xe4\xf6")
    with session(case_for()) as s:
        for i, name in enumerate(names):
            os.mkdir(os.path.join(os.fsencode(s.run), b"d%d" % i + name))
        base = os.fsencode(real(s.run))
        for i, name in enumerate(names):
            marks = cmd(s, b"cd " + b"d%d" % i + b"*")
            d = [m for m in marks if m.kind == "D"][-1]
            assert b"\x1b" not in d.fields[2] and b"\n" not in d.fields[2], d
            assert unquote(d.fields[2]) == base + b"/d%d" % i + name, (name, d)
            marks = cmd(s, b"cd ..")
            assert unquote([m for m in marks if m.kind == "D"][-1].fields[2]) == base
        assert b"uid=" not in s.host.buf  # the `$(id)` of a name was not run
        leave(s.host)


def test_the_status_and_the_directory_of_a_cd_are_the_ones_after_the_command_d_comes_after():
    with session(case_for()) as s:
        os.mkdir(os.path.join(os.fsencode(s.run), b"sub"))
        marks = cmd(s, b"cd sub; false")
        assert kinds(marks).endswith("CDAB") or kinds(marks).endswith("TDAB")
        d = [m for m in marks if m.kind == "D"][-1]
        assert d.fields[1] == b"1" and unquote(d.fields[2]).endswith(b"/sub"), d
        leave(s.host)


# --- the host keeps what is its own -----------------------------------------------------------------------------


def test_the_ps2_and_ps0_of_the_host_stay_and_the_marks_come_around_them():
    files = {".bash_profile": "PS2='cont> '\nPS0='[ps0]'\n"}
    with session(case_for(), files=files) as s:
        marks = cmd(s, b"for i in 1; do\rtrue\rdone")
        raw = s.host.buf
        assert raw.count(b"cont> ") == 2, raw
        assert (b"[ps0]" in raw) == has_ps0(s)
        assert kinds(marks).count("P") == 2
        leave(s.host)


def test_null_control_without_the_ps2_of_the_host_the_default_stays_in_the_middle():
    with session(case_for()) as s:
        cmd(s, b"for i in 1; do\rtrue\rdone")
        assert s.host.buf.count(b"> \x1b]133;B;") >= 2
        leave(s.host)


@pytest.mark.parametrize("what", ["PS1", "PS0", "PS2"])
def test_a_read_only_prompt_variable_gives_no_marks_and_the_reason(what: str):
    shown = rb"\$ " if what == "PS1" else PROMPT
    with session(case_for(), files={".bash_profile": f"{what}='$ '\nreadonly {what}\n"}, prompt=shown) as s:
        older = not has_ps0(s, shown)
        everything = s.host.buf
        nomarks = [m for m in parse(everything, s.case.mark) if m.kind == "NOMARKS"]
        if what == "PS1" or (what == "PS0" and not older):
            assert [m.fields for m in nomarks] == [[what.lower().encode()]], everything
            assert not [m for m in parse(everything, s.case.mark) if m.osc == 133]
            ask = s.host
            ask.send(b"echo zz\r")
            ask.settle()
            assert b"\x1b]133;" not in ask.buf, ask.buf
        else:
            # PS2: the prompt stays marked (only the continuation lines are not); bash before 4.4 has no PS0 at all.
            assert nomarks == [], nomarks
            assert [m for m in parse(everything, s.case.mark) if m.kind == "D"]
        s.host.send(b"exit 0\r")
        s.host.finish()


def test_null_control_a_host_without_read_only_names_gets_marks_and_no_nomarks():
    with session(case_for()) as s:
        assert [m for m in parse(s.host.buf, s.case.mark) if m.kind == "NOMARKS"] == []
        assert [m for m in parse(s.host.buf, s.case.mark) if m.kind == "D"]
        leave(s.host)


# --- CONN ------------------------------------------------------------------------------------------------------------


def test_the_connection_is_said_once_after_up_and_a_value_that_is_not_an_address_is_said_empty():
    with session(case_for()) as s:
        conn = [m for m in parse(s.host.buf, s.case.mark) if m.kind == "CONN"]
        assert len(conn) == 1 and s.host.buf.index(b";CONN;") > s.host.buf.index(s.case.up), conn
        assert conn[0].fields == [value(s.host, "$SSH_CONNECTION").encode()]
        cmd(s, b"echo a")
        assert len([m for m in parse(s.host.buf, s.case.mark) if m.kind == "CONN"]) == 1
        leave(s.host)
    # Null control: with a value that holds a control character nothing of it reaches the terminal.
    evil = "SSH_CONNECTION=$'1.2.3.4 5 6.7.8.9 22\\033]0;x\\007'; export SSH_CONNECTION\n"
    with session(case_for(), files={".bash_profile": evil}) as s:
        conn = [m for m in parse(s.host.buf, s.case.mark) if m.kind == "CONN"]
        assert [m.fields for m in conn] == [[b""]], conn
        assert b"\x1b]0;x" not in s.host.buf
        leave(s.host)


# --- what the host may set ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("setting", ["set -u", "IFS=0123456789", "set -u; IFS=0123456789;"])
def test_set_u_and_an_ifs_of_digits_leave_the_status_in_d_and_in_the_red_number_as_they_were(setting: str):
    with session(case_for(), files={".bash_profile": setting + "\n"}) as s:
        prev = prompt_of(first_marks(s))
        marks = cmd(s, b"(exit 7)")
        d = [m for m in marks if m.kind == "D"][-1]
        assert d.fields[0] == str(prev.seq + 1).encode() and d.fields[1] == b"7", d
        # The red number of the prompt: the last line shows it before the arrow.
        assert "╰─7 ❯ " in clean(s.host.buf[-600:]), clean(s.host.buf[-600:])
        marks = cmd(s, b"true")
        assert [m for m in marks if m.kind == "D"][-1].fields[1] == b"0"
        leave(s.host)


def test_null_control_the_status_of_an_older_command_is_not_the_one_after_a_command_that_ran_in_between():
    # The status in `D` is `$?` read before the directory is asked for: it is 7 though the asking ran a program.
    with session(case_for()) as s:
        cmd(s, b"(exit 7)")
        marks = cmd(s, b"")
        assert [m for m in marks if m.kind == "D"][-1].fields[1] == b"7"
        leave(s.host)


def test_a_redrawn_prompt_does_not_move_the_number_for_the_command_that_comes_after():
    with session(case_for()) as s:
        prev = prompt_of(first_marks(s))
        assert value(s.host, "$__shld_nr") == str(prev.seq)
        # Ctrl-L redraws from the text that readline has; an empty Enter and Ctrl-C ask for PS1 again.
        s.host.send(b"\x0c")
        s.host.settle()
        cmd(s, b"")
        cmd(s, b"x\x03", enter=False)
        assert value(s.host, "$__shld_nr") == str(prev.seq + 1)  # the `value` above ran one line
        marks = cmd(s, b"echo z")
        start = [m for m in marks if m.kind in "CT"][-1]
        d = [m for m in marks if m.kind == "D"][-1]
        assert d.fields[0] == str(prev.seq + 3).encode(), d
        assert start.fields[0] == (str(prev.seq + 2) if has_ps0(s) else str(prev.seq + 3)).encode(), start
        leave(s.host)


def test_c_takes_its_number_from_the_prompt_not_from_ps0():
    # Bash 4.4 counts `\\#` one too high in PS0 (measured); the number of `C` is the one of the prompt before.
    with session(case_for()) as s:
        if not has_ps0(s):
            pytest.skip(NEEDS_BASH_44)
        prev = begin(s)
        marks = cmd(s, b"echo a")
        c = [m for m in marks if m.kind == "C"][-1]
        assert c.fields[0] == str(prev.seq).encode(), c
        # Null control: the `\\#` of a PS0 of our own is one too high in bash 4.4, so the variable is not for show.
        cmd(s, b"PS0='<0:\\#>'")
        prompt = prompt_of(parse(s.host.buf, s.case.mark))
        s.host.send(b"true\r")
        s.host.expect_re(rb"<0:([0-9]+)>")
        said = int(re.findall(rb"<0:([0-9]+)>", s.host.buf)[-1])
        assert said == prompt.seq + (1 if version(s) == (4, 4) else 0), (said, prompt, version(s))
        leave(s.host)


def test_the_number_is_what_the_second_shell_of_shsu_counts_on_its_own():
    # A shell started by hand is a second shell for the timeline only through `shsu`; here its own prompt comes from
    # plain `bash` (no rc): no marks from it, and the command counts once in the first shell.
    with session(case_for()) as s:
        prev = prompt_of(first_marks(s))
        s.host.send(b"bash --norc -i\r")
        s.host.settle()
        s.host.send(b"echo inner\rexit\r")
        s.host.expect_re(any_mark(s.case.mark))
        marks = parse(s.host.buf, s.case.mark)
        assert [m for m in marks if m.kind == "D"][-1].fields[0] == str(prev.seq + 1).encode()
        leave(s.host)


def test_a_prompt_command_of_the_host_that_sets_ps1_takes_the_marks_away_with_its_prompt():
    files = {".bash_profile": "PROMPT_COMMAND='PS1=\"host> \"'\n"}
    with session(case_for(), files=files, prompt=rb"host> ") as s:
        s.host.send(b"echo hi\r")
        s.host.expect_re(rb"hi\r\n.*host> ")
        assert b"\x1b]133;D;" not in s.host.buf
        leave(s.host)


def test_the_prompt_is_the_same_as_before_the_marks_for_a_reader_that_knows_no_osc_133():
    # `prompt_of` of test_rc drops the marks and keeps the rest; the prompt is two lines and the colours of the theme.
    with session(case_for()) as s:
        assert screen_of(s.first) == merged(expected(TRUE, host_name(s), real(s.run)))
        leave(s.host)


# --- the text of the rc that makes the marks ---------------------------------------------------------------------

RC_TEXT = (Path(__file__).resolve().parents[2] / "src" / "bootstrap" / "rc.bash").read_text()
BAD_PAIRS = ('\\"', "\\$", "\\`", "\\\\", "\\'")


def mark_lines(text: str) -> list[str]:
    """The lines of the rc that make or send the marks: `__shld_c`, the `__shld_k…` names, PS0, PS2, CONN."""
    lines = [x for x in text.splitlines() if not x.lstrip().startswith("#")]
    body = []
    inside = False
    for line in lines:
        inside = inside or line.startswith("__shld_c() {")
        if inside or re.search(r"__shld_k[a-z]|PS0=|PS2=|;CONN;|;NOMARKS;", line):
            body.append(line)
        if inside and line == "}":
            inside = False
    return body


def test_the_lines_of_the_marks_have_no_backslash_before_a_quote_a_dollar_sign_a_backtick_or_a_backslash():
    # fish, a login shell of the host, reads these differently; and each builtin is called with `builtin`.
    lines = mark_lines(RC_TEXT)
    assert len(lines) > 15, lines
    for line in lines:
        assert not any(pair in line for pair in BAD_PAIRS), line
    # Null control: the same reading does see such a pair.
    assert any(pair in mark_lines("__shld_kd=a\\$b")[0] for pair in BAD_PAIRS)


def offenders(lines: list[str]) -> list[str]:
    """Lines that call a builtin without `builtin` in front, or start a program of the list."""
    found = []
    for line in lines:
        for word in ("printf", "history", "export", "eval", "local", "declare"):
            for hit in re.finditer(rf"(?<![\w-]){word}(?![\w-])", line):
                if not line[: hit.start()].rstrip().endswith(("builtin", '"builtin"')):
                    found.append(line)
        if re.search(r"\b(date|id|cat|sed|awk|tr|grep|head|cut|tput)\b ", re.sub(r"'[^']*'", "", line)):
            found.append(line)
    return found


def test_the_lines_of_the_marks_call_each_builtin_with_builtin_and_start_no_program():
    assert offenders(mark_lines(RC_TEXT)) == []
    # Null control: a call without `builtin` and a program are found.
    assert offenders(mark_lines("__shld_c() {\n    printf x\n    date +%s\n}")) == [
        "    printf x",
        "    date +%s",
    ]


def test_a_read_only_histtimeformat_gives_no_text_and_no_message_not_a_text_with_a_time_in_front():
    files = {".bash_profile": "HISTTIMEFORMAT='%F '\nreadonly HISTTIMEFORMAT\n"}
    with session(case_for(), files=files) as s:
        marks = cmd(s, b"echo a")
        st = [m for m in marks if m.kind in "CT"][-1]
        assert st.fields[1] == b"" and unquote(st.fields[2]) == b"", st
        assert b"readonly" not in s.host.buf, s.host.buf
        leave(s.host)
