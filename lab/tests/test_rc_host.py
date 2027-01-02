"""The rc against names and commands of the host. A start file of the host may make a name read-only (`readonly x`),
replace a command by an alias or a function (`printf`), or fix the locale (`readonly LC_ALL`). The prompt must stay
whole all the same: the names shown, no error line, the status right, and never an uncleaned character.

Real bash in a PTY, as in test_rc.py (`SHLD_RC_IMAGE=bash:4.2` or `bash:5.1` for the host side in a container).
Null controls: the name check is shown a text with a bare `for x in`; the checks of the rows are shown a prompt that is
wrong in the way they look for.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest
from pty_host import ask_raw, leave, value
from test_modes import fake_tmux, with_fake
from test_rc import STATE, TRUE, UTF8, answer, case_for, expected, host_name, merged, prompt_of, real, session


@pytest.fixture(scope="module", autouse=True)
def _work(tmp_path_factory: pytest.TempPathFactory) -> None:
    STATE["work"] = tmp_path_factory.mktemp("rchost")
    STATE["cases"] = {}


RC = Path(__file__).resolve().parents[2] / "src" / "bootstrap" / "rc.bash"

# The names that bash or the host defines and that the rc assigns on purpose. IFS only for the `read` of the motd,
# before any start file of the host runs; an assignment after them is caught by the rows `readonly-IFS-...` below.
EXCEPTIONS = {
    "PS1",
    "PS0",
    "PS2",
    "PROMPT_COMMAND",
    "HISTFILE",
    "HISTSIZE",
    "HISTFILESIZE",
    "HISTTIMEFORMAT",
    "IFS",
    "LC_ALL",
}

_ASSIGN = re.compile(r"(?<![\w$\-\[{/.~])([A-Za-z_]\w*)\+?=(?![=~])")
_ALIAS = re.compile(r"\balias\s+[\w.-]+=")
_FOR = re.compile(r"\bfor\s+([A-Za-z_]\w*)\s+in\b")
_READ = re.compile(r"\bread\b[^<\n;|&]*?([A-Za-z_]\w*)\s*(?=<|;|$)")
_LOCAL = re.compile(r"\blocal\s+([^\n;|&]*)")
_PRINTF_V = re.compile(r"\bprintf\s+-v\s+([A-Za-z_]\w*)")


def assigned_names(text: str) -> set[str]:
    """Every name that `text` (bash) assigns: an assignment, a `for`, `read` or `local` variable, `printf -v`."""
    names: set[str] = set()
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        names.update(_ASSIGN.findall(_ALIAS.sub("", line)))
        names.update(_FOR.findall(line))
        names.update(_READ.findall(line))
        names.update(_PRINTF_V.findall(line))
        for part in _LOCAL.findall(line):
            names.update(re.findall(r"(?:^|\s)([A-Za-z_]\w*)", part))
    return names


def foreign(text: str) -> list[str]:
    return sorted(n for n in assigned_names(text) if not n.startswith("__shld_") and n not in EXCEPTIONS)


def test_every_name_that_the_rc_assigns_is_its_own_or_one_of_the_names_of_the_host_it_sets_on_purpose():
    assert foreign(RC.read_text()) == []


def test_null_control_the_name_check_finds_a_bare_for_loop_and_the_other_ways_to_assign():
    assert foreign("for x in a b; do :; done") == ["x"]
    assert foreign("s=$?;p=${PWD-}") == ["p", "s"]
    assert foreign("builtin read -r -d '' y < f") == ["y"]
    assert foreign("f() { local __shld_a= z w; }") == ["w", "z"]
    assert foreign("builtin printf -v q '%s' 1") == ["q"]
    assert foreign("__shld_a=1; PS1=2; HISTFILE=3") == []
    assert foreign("# x=1\n") == []


# --- the prompt with a host that has made names read-only ----------------------------------------------------

BAD = "rlo_\u202eevil_\u2060bom_\ufeffend"
# What the prompt must show for BAD, and for an umlaut where the second step is the one for ASCII only.
BAD_SHOWN = "rlo_?evil_?bom_?end"


def profile(text: str) -> dict[str, str]:
    """The files of the host: the start file of the row (after a function that gives the status 130 without `exit`,
    which a row may take away), and an `~/.inputrc`, so that the rc reads one (`read` of it is a command of its own)."""
    return {
        ".bash_profile": "f130() { return 130; }\n" + text.replace("{utf8}", UTF8),
        ".inputrc": "  set show-all-if-ambiguous off\n",
    }


# name of the row -> (start file of the host, does the host keep an umlaut? (no: read-only LC_ALL, ASCII step))
ROWS: dict[str, tuple[str, bool]] = {
    "no-file": ("", True),
    "readonly-x": ("readonly x\n", True),
    "readonly-p": ("readonly p\n", True),
    "readonly-h": ("readonly h\n", True),
    "readonly-s": ("readonly s\n", True),
    "readonly-u": ("readonly u\n", True),
    "readonly-all-five": ("readonly x p h s u\n", True),
    "readonly-all-five-with-values": ("x=1 p=2 h=3 s=4 u=5; readonly x p h s u\n", True),
    "readonly-LC_ALL-utf8": ("export LC_ALL={utf8}; readonly LC_ALL\n", False),
    "readonly-LC_ALL-C": ("export LC_ALL=C; readonly LC_ALL\n", False),
    "readonly-LC_ALL-unset": ("readonly LC_ALL\n", False),
    "readonly-LC_ALL-and-x": ("export LC_ALL={utf8}; readonly LC_ALL x p h s u\n", False),
    "readonly-IFS-unset": ("unset IFS; readonly IFS\n", True),
    "readonly-IFS-set": ("IFS=x; readonly IFS\n", True),
    "IFS-s": ("IFS=s\n", True),
    "IFS-colon": ("IFS=:\n", True),
    "IFS-empty": ("IFS=\n", True),
    "IFS-digits": ("IFS=0123456789\n", True),
    "IFS-unset": ("unset IFS\n", True),
    "IFS-newline-only": ("IFS=$'\\n'\n", True),
    "readonly-HISTFILE-unset": ("unset HISTFILE; readonly HISTFILE\n", True),
    "readonly-HISTFILE-set": ("HISTFILE=/dev/null; readonly HISTFILE\n", True),
    "readonly-HISTSIZE": ("HISTSIZE=7; readonly HISTSIZE\n", True),
    "readonly-HISTFILESIZE": ("HISTFILESIZE=7; readonly HISTFILESIZE\n", True),
    "readonly-PROMPT_COMMAND-unset": ("unset PROMPT_COMMAND; readonly PROMPT_COMMAND\n", True),
    "readonly-PROMPT_COMMAND-set": ("PROMPT_COMMAND=:; readonly PROMPT_COMMAND\n", True),
    "readonly-ENV": ("ENV=/nonexistent; readonly ENV\n", True),
    "readonly-USER-HOSTNAME": ("USER=lab; HOSTNAME=host; readonly USER HOSTNAME\n", True),
    "readonly-HOME": ("readonly HOME\n", True),
    "function-printf": ("printf() { echo HOSTPRINTF; }\n", True),
    "alias-printf": ("alias printf='echo HOSTPRINTF'\n", True),
    "function-eval": ("eval() { echo HOSTEVAL; }\n", True),
    "alias-eval": ("alias eval='echo HOSTEVAL'\n", True),
    "function-command": ("command() { echo HOSTCOMMAND; }\n", True),
    "function-type": ("type() { echo HOSTTYPE; }\n", True),
    "function-declare": ("declare() { echo HOSTDECLARE; }\n", True),
    "alias-declare": ("alias declare='echo HOSTDECLARE'\n", True),
    "function-unset": ("unset() { echo HOSTUNSET; }\n", True),
    "function-set": ("set() { echo HOSTSET; }\n", True),
    "function-shopt": ("shopt() { echo HOSTSHOPT; }\n", True),
    "function-bind": ("bind() { echo HOSTBIND; }\n", True),
    "function-read": ("read() { echo HOSTREAD; }\n", True),
    "function-export": ("export() { echo HOSTEXPORT; }\n", True),
    "function-alias": ("alias() { echo HOSTALIAS; }\n", True),
    "function-history": ("history() { echo HOSTHISTORY; }\n", True),
    "function-exit": ("exit() { echo HOSTEXIT; return 0; }\n", True),
    "alias-exit": ("alias exit='echo HOSTEXIT'\n", True),
    "function-test": ("test() { return 1; }\n[() { return 1; }\n", True),
}


def unmarked(raw: bytes) -> bytes:
    """`raw` without the marks (OSC 133, OSC 7711): they show nothing, and the mark `D` holds the directory as the
    host wrote it (`printf %q`); what the user sees is the prompt."""
    return re.sub(rb"\x1b\](?:133|7711);[^\x07]*\x07", b"", raw)


def bytewise(name: str) -> str:
    """What a host in the C locale shows for a name: a `?` for each byte that is not ASCII."""
    return "".join(c if c.isascii() else "?" * len(c.encode()) for c in name)


def check_row(s, why: str, umlaut_kept: bool, signs: str = "╭─╰─❯", c_locale: bool = False) -> None:
    raw = s.first
    assert b"readonly" not in raw, (why, raw)
    assert b"HOST" not in raw, (why, raw)
    assert prompt_of(raw) == merged(expected(TRUE, host_name(s), real(s.run), signs=signs)), (why, prompt_of(raw))
    (s.run / "names").mkdir()
    (s.run / "names" / f"bad-{BAD}").mkdir()
    (s.run / "names" / "umlaut-a\u00e4b").mkdir()
    (s.run / "names" / "ctl-a\x1b[31mb\x07c").mkdir()
    s.run.chmod(0o777)
    out = ask_raw(s.host, f"cd {s.run}/names/bad-*")
    everything = out
    assert b"readonly" not in out, (why, out)
    assert b"HOST" not in out, (why, out)
    for raw_bad in (b"\xe2\x80\xae", b"\xe2\x81\xa0", b"\xef\xbb\xbf"):
        assert raw_bad not in unmarked(out), (why, raw_bad, out)
    path = f"{real(s.run)}/names/bad-{bytewise(BAD) if c_locale else BAD_SHOWN}"
    assert prompt_of(out)[0][-1] == (path, TRUE["path"]), (why, prompt_of(out))
    out = ask_raw(s.host, f"cd {s.run}/names/umlaut-*")
    everything += out
    shown = "\u00e4" if umlaut_kept else bytewise("\u00e4") if c_locale else "?"
    assert prompt_of(out)[0][-1] == (f"{real(s.run)}/names/umlaut-a{shown}b", TRUE["path"]), (why, prompt_of(out))
    out = ask_raw(s.host, f"cd {s.run}/names/ctl-*")
    everything += out
    assert prompt_of(out)[0][-1] == (f"{real(s.run)}/names/ctl-a?[31mb?c", TRUE["path"]), (why, prompt_of(out))
    first = prompt_of(s.first)
    for command, status in (("false", "1"), ("f130", "130"), ("true", None)):
        out = ask_raw(s.host, command)
        everything += out
        line2 = prompt_of(out)[1]
        if status is None:
            assert line2 == first[1], (why, line2)
        else:
            want = [
                (signs[2:4], TRUE["frame"]),
                (status, TRUE["alarm"]),
                (" ", None),
                (signs[4:], TRUE["frame"]),
                (" ", None),
            ]
            assert line2 == want, (why, line2)
    assert b"readonly" not in everything, (why, everything)
    assert b"HOST" not in everything, (why, everything)
    # the `~/.inputrc` of the host was read, so that its `off` stays (the setting that the rc puts in is `on`)
    asked = answer(s, "builtin bind -v | grep -F -- show-all-if-ambiguous").strip()
    assert asked.endswith("off"), (why, asked)
    ask_raw(s.host, "unset -f exit")  # a row may have made `exit` a function or an alias: the end of the test needs it
    ask_raw(s.host, "unalias exit 2>/dev/null")


@pytest.mark.parametrize("row", list(ROWS))
def test_a_host_that_takes_a_name_or_a_command_away_still_gets_a_whole_and_clean_prompt(row: str):
    text, umlaut_kept = ROWS[row]
    c_locale = "LC_ALL-C" in row
    signs = "+-+->" if c_locale else "╭─╰─❯"  # a host in the C locale gets the ASCII signs
    with session(case_for(), files=profile(text), cols=400) as s:
        check_row(s, row, umlaut_kept, signs, c_locale)
        leave(s.host)


@pytest.mark.parametrize(
    "row",
    [
        "readonly-all-five",
        "readonly-LC_ALL-utf8",
        "readonly-IFS-set",
        "readonly-IFS-unset",
        "alias-printf",
        "function-eval",
    ],
)
def test_with_no_history_a_host_that_takes_a_name_or_a_command_away_gets_the_same_whole_prompt(row: str):
    text, umlaut_kept = ROWS[row]
    with session(case_for("--no-history"), files=profile(text), cols=400) as s:
        assert b"history is NOT written on this host" in s.host.buf  # the mode held, it was not refused
        check_row(s, row, umlaut_kept)
        leave(s.host)


def test_a_host_that_has_no_user_and_no_host_name_shows_a_question_mark_for_each_and_nothing_else_is_wrong():
    with session(case_for(), files=profile("unset USER LOGNAME HOSTNAME\n"), cols=400) as s:
        top = prompt_of(s.first)[0]
        assert ("?", TRUE["user"]) in top and ("?", TRUE["host"]) in top, top
        assert b"readonly" not in s.first and b"unbound" not in s.first, s.first
        leave(s.host)


# What stays in the shell of the user when the start is over: the prompt reads these (`__shld_bad`, `__shld_u`,
# `__shld_h`, `__shld_sp`), the rest are the values of the payload.
LEFT = "__shld_bad __shld_h __shld_ir __shld_m __shld_nh __shld_nr __shld_part __shld_ph __shld_sp __shld_tmux __shld_u"


def names_left(s) -> str:
    return value(s.host, "$(compgen -v | grep __shld_ | sort | tr '\\n' ' ')").strip()


@pytest.mark.parametrize("options", [(), ("--no-history",)])
def test_no_variable_of_the_rc_is_left_but_the_ones_the_prompt_reads(options: tuple[str, ...]):
    with session(case_for(*options)) as s:
        assert names_left(s) == LEFT
        leave(s.host)


def test_no_variable_of_the_rc_is_left_after_tmux_either(tmp_path: Path):
    bin_dir, _ = fake_tmux(tmp_path)
    with with_fake(case_for("--tmux", "w1"), tmp_path, bin_dir) as s:
        assert names_left(s) == LEFT
        leave(s.host)


CONTROLS = "\x1b[31m\x07\x01\x7f"


@pytest.mark.parametrize("locale_row", ["readonly-LC_ALL-utf8", "no-file"])
def test_the_user_and_the_host_name_are_clean_also_when_lc_all_is_read_only(locale_row: str):
    """Invisible characters and controls in the names of the user and the host: `?` for each (for a read-only
    `LC_ALL` also for an umlaut: the ASCII step). The row without the read-only variable is the null control."""
    text, umlaut_kept = ROWS[locale_row]
    marks = f"a\u202eb\ufeffc{CONTROLS}d\u00e4e"
    env = {"USER": f"u{marks}", "HOSTNAME": f"h{marks}.example.org"}
    want = "a?b?c?[31m???d" + ("\u00e4" if umlaut_kept else "?") + "e"
    with session(case_for(), files=profile(text), env=env, cols=900) as s:
        top = prompt_of(s.first)[0]
        assert (f"u{want}", TRUE["user"]) in top, top
        assert (f"h{want}", TRUE["host"]) in top, top  # and the name of the host ends at the first dot
        leave(s.host)


def test_an_ifs_of_digits_does_not_eat_the_digits_of_the_names_or_of_the_status_in_the_prompt():
    env = {"USER": "user42", "HOSTNAME": "host7.example.org"}
    with session(case_for(), files=profile("IFS=0123456789\n"), env=env, cols=400) as s:
        top = prompt_of(s.first)[0]
        assert ("user42", TRUE["user"]) in top and ("host7", TRUE["host"]) in top, top
        assert prompt_of(ask_raw(s.host, "(exit 42)"))[1][1] == ("42", TRUE["alarm"])
        leave(s.host)


def test_a_file_in_the_directory_named_like_a_listed_character_does_not_turn_the_list_into_a_file_name():
    """`__shld_bad` holds patterns with brackets; where it is expanded without quotes, a file of the directory whose
    name is one of the characters takes the place of the pattern, and the others of its range get through."""
    with session(case_for(), cols=400) as s:
        (s.run / "names").mkdir()
        where = s.run / "names" / f"hold-{BAD}"
        where.mkdir()
        for char in ("\u200b", "\u2060", "\ufeff", "\u202d", "\u00ad"):
            try:
                (where / char).write_text("")
            except OSError:
                assert sys.platform == "darwin", char
        out = ask_raw(s.host, f"cd {s.run}/names/hold-*")
        for raw_bad in (b"\xe2\x80\xae", b"\xe2\x81\xa0", b"\xef\xbb\xbf"):
            assert raw_bad not in unmarked(out), (raw_bad, out)
        assert prompt_of(out)[0][-1] == (f"{real(s.run)}/names/hold-{BAD_SHOWN}", TRUE["path"]), prompt_of(out)
        leave(s.host)


def test_a_home_directory_with_pattern_characters_is_taken_literally_and_an_empty_home_is_no_prefix():
    """`~` only for a real prefix: HOME `h?` is not the prefix of `hZ/sub`, and the tilde goes before a name that has
    the pattern characters in it (`h*`) as it is. An empty HOME is the prefix of nothing."""
    with session(
        case_for(), dirs=("home/h?", "home/h?/sub", "home/hZ", "home/hZ/sub", "home/h*", "home/h*/sub"), cols=400
    ) as s:
        for home, where, shown in (
            ("h?", "hZ/sub", "{home}/hZ/sub"),
            ("h*", "h*/sub", "~/sub"),
            ("h?", "h?/sub", "~/sub"),
        ):
            ask_raw(s.host, f"HOME='{s.run}/home/{home}'")
            out = prompt_of(ask_raw(s.host, f"cd '{s.run}/home/{where}'"))[0][-1]
            assert out == (shown.format(home=real(s.run) + "/home"), TRUE["path"]), (home, where, out)
        ask_raw(s.host, "HOME=")
        out = prompt_of(ask_raw(s.host, f"cd '{s.run}/home/hZ'"))[0][-1]
        assert out == (f"{real(s.run)}/home/hZ", TRUE["path"]), out
        ask_raw(s.host, "unset HOME")
        out = prompt_of(ask_raw(s.host, f"cd '{s.run}/home/hZ/sub'"))[0][-1]
        assert out == (f"{real(s.run)}/home/hZ/sub", TRUE["path"]), out
        leave(s.host)


def test_with_set_u_and_no_pwd_the_first_prompt_has_no_error_and_an_empty_path():
    with session(case_for(), files=profile("set -u\nunset PWD\n"), cols=400) as s:
        assert b"unbound" not in s.first and b"PWD" not in s.first, s.first
        assert prompt_of(s.first)[0][-1][1] == TRUE["path"] or prompt_of(s.first)[0][-1] == ("  ", None)
        leave(s.host)


def test_the_tmux_start_is_not_changed_by_a_function_command_or_type_of_the_host(tmp_path: Path):
    bin_dir, log = fake_tmux(tmp_path, sessions=("w9",))
    functions = "command() { echo HOSTRAN-$((1+1)); }\ntype() { echo HOSTRAN-$((1+1)); return 1; }\n"
    text = f"PATH={bin_dir}:/usr/bin:/bin\n{functions}"
    with session(  # noqa: S604
        case_for("--tmux", "w9"),
        files={".bash_profile": text},
        env={"HISTFILE": None},
        shell="bash",
        share=(tmp_path,),
        unprivileged=False,  # the directory of the stand-in is the test's own (mode 700), as in test_modes.py
    ) as s:
        out = s.host.buf.decode(errors="replace")
        assert "shld: tmux session w9 (existing): keeps running on this host until you end it" in out, out
        assert "HOSTRAN-2" not in out and "tmux is missing" not in out, out
        leave(s.host)
    assert log.read_text().splitlines() == ["list-sessions -F #{session_name}", "new-session -A -s w9"]
