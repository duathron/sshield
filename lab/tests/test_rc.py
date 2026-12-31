"""The rc of the bash that the tool starts: start files, prompt, colours, `ls` and `grep`, readline. The shell is a real
bash in a PTY, started by the start command of the product with its payload (pty_host.py); nothing needs an `sshd`
except the comparison with plain `ssh` (test_rc_lab.py).

Which bash: the one of the system (3.2 on a Mac, 5.2 in the lab container). With `SHLD_RC_IMAGE=bash:4.2` (or
`bash:5.1`) the host side runs in a container of that image, without a network; the tool runs on this machine as always.

Null controls: each test that says something is not there has a run that is the same but for one thing and shows it.
"""

from __future__ import annotations

import contextlib
import os
import re
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
from pty_host import IMAGE, IN_CONTAINER, PROMPT, Case, Host, ask_raw, capture, host_env, leave, start, value

ROOT_POSSIBLE = bool(IMAGE) or (IN_CONTAINER and os.geteuid() == 0)
UTF8 = "en_US.UTF-8" if sys.platform == "darwin" and not IMAGE else "C.UTF-8"
# The colours of src/theme.rs, as the rc writes them after `38;`: 24 bit, or the nearest of the 256.
TRUE = {"user": "2;203;166;247", "host": "2;180;190;254", "path": "2;137;180;250", "frame": "2;108;112;134"}
TRUE["alarm"] = "2;243;139;168"
C256 = {"user": "5;183", "host": "5;147", "path": "5;111", "frame": "5;243", "alarm": "5;211"}
STATE: dict[str, object] = {"work": None, "cases": {}, "runs": 0}


@pytest.fixture(scope="module", autouse=True)
def _work(tmp_path_factory: pytest.TempPathFactory) -> None:
    STATE["work"] = tmp_path_factory.mktemp("rc")
    STATE["cases"] = {}


def case_for(*options: str, **env: str | None) -> Case:
    """The command and the payload of the product for these options and this environment of the tool (`None` removes a
    variable); made once."""
    key = repr((options, sorted(env.items(), key=lambda item: item[0])))
    made = STATE["cases"]
    assert isinstance(made, dict)
    if key not in made:
        STATE["runs"] = int(STATE["runs"]) + 1  # type: ignore[call-overload]
        work = STATE["work"]
        assert isinstance(work, Path)
        made[key] = capture(work / f"case{STATE['runs']}", list(options), env)
    return made[key]


@dataclass
class Session:
    host: Host
    run: Path
    case: Case
    first: bytes  # the first prompt, from the end of the `UP` mark

    @property
    def home(self) -> Path:
        return self.run / "home"


def new_run() -> Path:
    STATE["runs"] = int(STATE["runs"]) + 1  # type: ignore[call-overload]
    work = STATE["work"]
    assert isinstance(work, Path)
    run = work / f"run{STATE['runs']}"
    run.mkdir()
    return run


def open_up(run: Path) -> None:
    """The user of an unprivileged program must be able to reach the directory (the lab container runs as root)."""
    path = run
    while path != path.parent and str(path) != "/tmp":  # noqa: S108
        with contextlib.suppress(PermissionError):
            path.chmod(path.stat().st_mode | 0o755)
        path = path.parent


@contextlib.contextmanager
def session(
    case: Case,
    files: dict[str, str] | None = None,
    env: dict[str, str] | None = None,
    lang: str = UTF8,
    unprivileged: bool = True,
    cols: int = 120,
    prompt: bytes = PROMPT,
    shell: str = "sh",
    dirs: tuple[str, ...] = (),
) -> Iterator[Session]:
    """The host of the test: `sh -c <command>` as `sshd` runs it, in a directory of its own with a home directory of
    its own that holds `files`; ends at the first prompt."""
    run = new_run()
    (run / "home").mkdir()
    for name, text in (files or {}).items():
        (run / "home" / name).write_text(text)
    for name in dirs:
        (run / name).mkdir()
    open_up(run)
    login = shell if IMAGE else (Path("/bin") / shell).as_posix()
    environment = host_env(run, login, LANG=lang, HISTFILE="/dev/null", **(env or {}))
    if not IMAGE:
        environment["PATH"] = "/usr/bin:/bin"
    args = [login, "-c", case.command]
    with Host(args, environment, run, image=IMAGE, share=[run], rows=30, cols=cols, unprivileged=unprivileged) as host:
        start(host, case, prompt=prompt)
        up = host.buf.find(case.up)
        yield Session(host, run, case, host.buf[up + len(case.up) : host.pos])


# --- what the terminal shows ---------------------------------------------------------------------------------------

_TOKEN = re.compile(r"\x1b\[([0-9;?]*)([A-Za-z])|(.)", re.DOTALL)


def lines_of(raw: bytes) -> list[list[tuple[str, str | None]]]:
    """The cells of the text that `raw` writes, line by line: (character, foreground as `2;r;g;b` or `5;n`). Only what
    the prompt uses is understood: colours, carriage return, line feed; other control sequences are dropped."""
    out: list[list[tuple[str, str | None]]] = [[]]
    fg: str | None = None
    for token in _TOKEN.finditer(raw.decode("utf-8", errors="replace")):
        params, final, char = token.groups()
        if char is None:
            if final == "m":
                fg = None if params in ("", "0") else params.removeprefix("38;") if params.startswith("38;") else fg
        elif char == "\n":
            out.append([])
        elif char not in "\r\x01\x02":
            out[-1].append((char, fg))
    return out


def spans(line: list[tuple[str, str | None]]) -> list[tuple[str, str | None]]:
    """The same line as runs of equal colour."""
    runs: list[tuple[str, str | None]] = []
    for char, fg in line:
        if runs and runs[-1][1] == fg:
            runs[-1] = (runs[-1][0] + char, fg)
        else:
            runs.append((char, fg))
    return runs


def prompt_of(raw: bytes) -> list[list[tuple[str, str | None]]]:
    """The last two lines of what was written: the prompt."""
    return [spans(line) for line in lines_of(raw)[-2:]]


def host_name(s: Session) -> str:
    return value(s.host, "${HOSTNAME%%.*}")


def real(path: Path) -> str:
    return os.path.realpath(path)


# --- the prompt -----------------------------------------------------------------------------------------------------


def expected(colours: dict[str, str] | None, host: str, path: str, user: str = "lab", signs: str = "╭─╰─❯") -> list:
    """The two lines of the first prompt as runs of colour, for the user `user`. `colours` None: no colours."""
    top, bottom, arrow = signs[:2], signs[2:4], signs[4:]
    c = colours or {}
    return [
        [
            (top, c.get("frame")),
            (" ", None),
            (user, c.get("user")),
            ("@", c.get("frame")),
            (host, c.get("host")),
            ("  ", None),
            (path, c.get("path")),
        ],
        [(bottom, c.get("frame")), (arrow, c.get("arrow", c.get("frame"))), (" ", None)],
    ]


def merged(lines: list) -> list:
    """Runs of equal colour put together (with no colours at all, a line is one run)."""
    result = []
    for line in lines:
        runs: list = []
        for text, fg in line:
            if runs and runs[-1][1] == fg:
                runs[-1] = (runs[-1][0] + text, fg)
            else:
                runs.append((text, fg))
        result.append(runs)
    return result


def test_the_first_prompt_has_two_lines_with_the_signs_and_the_colours_of_the_theme():
    with session(case_for()) as s:
        prompt = prompt_of(s.first)
        assert prompt == merged(expected(TRUE, host_name(s), real(s.run)))
        leave(s.host)


def test_null_control_the_comparison_of_the_prompt_sees_a_wrong_colour_and_a_wrong_sign():
    with session(case_for()) as s:
        prompt = prompt_of(s.first)
        wrong_colour = merged(expected({**TRUE, "user": TRUE["host"]}, host_name(s), real(s.run)))
        wrong_sign = merged(expected(TRUE, host_name(s), real(s.run), signs="╭─╰─>"))
        assert prompt != wrong_colour
        assert prompt != wrong_sign
        leave(s.host)


@pytest.mark.skipif(not ROOT_POSSIBLE, reason="needs a root shell: the lab container, not a Mac")
def test_as_root_the_user_and_the_arrow_are_red():
    with session(case_for(), unprivileged=False) as s:
        colours = {**TRUE, "user": TRUE["alarm"], "arrow": TRUE["alarm"]}
        assert prompt_of(s.first) == merged(expected(colours, host_name(s), real(s.run)))
        leave(s.host)


def test_after_a_failed_command_the_status_stands_in_red_before_the_arrow_and_goes_after_success():
    with session(case_for()) as s:
        first = prompt_of(s.first)
        for command, status in (("false", "1"), ("(exit 130)", "130"), ("true", None)):
            line2 = prompt_of(ask_raw(s.host, command))[1]
            if status is None:
                assert line2 == first[1]
            else:
                frame, alarm = TRUE["frame"], TRUE["alarm"]
                assert line2 == [("╰─", frame), (status, alarm), (" ", None), ("❯", frame), (" ", None)], line2
        leave(s.host)


def test_the_environment_variable_no_color_gives_a_prompt_without_a_colour_code():
    case = case_for(NO_COLOR="1")
    with session(case) as s:
        host = host_name(s)
        assert b"\x1b[3" not in s.first and b"\x1b[0m" not in s.first, s.first
        assert prompt_of(s.first) == merged(expected(None, host, real(s.run)))
        assert b"\x1b[3" not in ask_raw(s.host, "false")
        leave(s.host)


def test_without_truecolor_the_prompt_uses_the_256_colours():
    case = case_for(COLORTERM=None)
    with session(case) as s:
        assert prompt_of(s.first) == merged(expected(C256, host_name(s), real(s.run)))
        leave(s.host)


def test_a_host_that_does_not_count_utf_8_gets_ascii_signs_and_a_host_that_does_gets_the_utf_8_signs():
    with session(case_for(), lang="C") as s:
        assert value(s.host, "$LANG") == "C"
        assert prompt_of(s.first) == merged(expected(TRUE, host_name(s), real(s.run), signs="+-+->"))
        assert not any(ord(c) > 127 for line in lines_of(s.first) for c, _ in line)
        leave(s.host)
    # Null control: the same host with a UTF-8 locale gets the signs of UTF-8.
    with session(case_for(), lang=UTF8) as s:
        assert "❯" in "".join(c for line in lines_of(s.first) for c, _ in line)
        leave(s.host)


def test_the_locale_that_the_start_files_set_decides_on_the_signs():
    case = case_for()
    with session(case, lang="C", files={".profile": f"LANG={UTF8}; export LANG\n"}) as s:
        assert "❯" in "".join(c for line in lines_of(s.first) for c, _ in line)
        leave(s.host)


# --- PROMPT_COMMAND of the host ------------------------------------------------------------------------------------

PC_TEXT = "PROMPT_COMMAND='echo \"pc:$?\"; (exit 7)'\n"
PC_FORMS = {
    "text": PC_TEXT,
    "array": "PROMPT_COMMAND=('echo \"pc:$?\"' '(exit 7)')\n",  # bash before 5.1 runs only the first entry
    "readonly": PC_TEXT + "readonly PROMPT_COMMAND\n",
}


@pytest.mark.parametrize("form", list(PC_FORMS))
def test_the_prompt_command_of_the_host_runs_once_per_prompt_sees_the_right_status_and_ours_is_right(form: str):
    with session(case_for(), files={".bash_profile": PC_FORMS[form]}) as s:
        assert s.first.count(b"pc:0") == 1, s.first  # before the first prompt: the status is 0
        for command, status in (("(exit 3)", "3"), ("true", None), ("(exit 130)", "130")):
            raw = ask_raw(s.host, command)
            # The entry saw the status of the command; its own last command ended with 7, and ours is not 7.
            assert raw.count(f"pc:{status or '0'}".encode()) == 1, raw
            assert raw.count(b"pc:") == 1, raw
            line2 = "".join(text for text, _ in prompt_of(raw)[1])
            assert line2 == (f"╰─{status} ❯ " if status else "╰─❯ "), (line2, raw)
        assert b"readonly" not in s.host.buf
        leave(s.host)


def test_null_control_a_command_added_to_the_prompt_command_would_read_the_7_of_the_entry():
    # What a design with a `PROMPT_COMMAND` of ours would read: the status after the entry of the host, which is 7.
    # The prompt of the tool does not read it there, so the 3 above does mean something.
    with session(case_for(), files={".bash_profile": PC_TEXT}) as s:
        ask_raw(s.host, "PROMPT_COMMAND=\"$PROMPT_COMMAND\"';echo ours:$?'")
        raw = ask_raw(s.host, "(exit 3)")
        assert b"pc:3" in raw and b"ours:7" in raw, raw
        leave(s.host)


@pytest.mark.parametrize("form", ["prompt command", "read-only"])
def test_a_host_that_sets_ps1_in_its_prompt_command_or_makes_it_read_only_keeps_its_prompt(form: str):
    files = {
        "prompt command": "PROMPT_COMMAND='PS1=\"host> \"'\n",
        "read-only": "PS1='host> '\nreadonly PS1\n",
    }
    with session(case_for(), files={".bash_profile": files[form]}, prompt=rb"host> ") as s:
        raw = ask_raw(s.host, "true", prompt=rb"host> ")
        assert b"\xe2\x95\xb0" not in raw and b"\xe2\x95\xad" not in raw, raw
        assert b"readonly" not in s.host.buf, s.host.buf
        leave(s.host)


def test_null_control_a_host_that_does_not_protect_its_ps1_gets_the_prompt_of_the_tool():
    with session(case_for(), files={".bash_profile": "PS1='host> '\n"}) as s:
        assert b"\xe2\x95\xb0" in s.first
        leave(s.host)


# --- the host cannot run anything or change the terminal through a name --------------------------------------------

NAMES = {
    "subst": "$(touch ran-subst)",
    "tick": "`touch ran-tick`",
    "brace": "${x}",
    "backslash-u": "\\u",
    "esc": "a\x1b[31mred",
    "bel": "b\x07bell",
    "newline": "c\nline",
    "soh": "d\x01e",
}


def clean_name(name: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in name)


def make_names(run: Path) -> None:
    (run / "names").mkdir()
    for key, name in NAMES.items():
        (run / "names" / f"{key}-{name}").mkdir()


@pytest.mark.parametrize("key", list(NAMES))
def test_a_directory_name_runs_nothing_and_no_control_character_of_it_reaches_the_terminal(key: str):
    with session(case_for(), cols=400) as s:
        make_names(s.run)
        raw = ask_raw(s.host, f"cd names/{key}-*")
        name = f"{key}-{clean_name(NAMES[key])}"
        prompt = prompt_of(raw)
        path = real(s.run) + "/names/" + name
        assert prompt[0][-1] == (path, TRUE["path"]), prompt  # the path, cleaned, in one colour: nothing else came
        assert len(prompt) == 2, prompt  # a line break of the name did not make a line
        assert not [c for line in lines_of(raw)[-2:] for c, _ in line if ord(c) < 32 and c != "\n"]
        assert not list(s.run.rglob("ran-*"))
        for _ in range(2):  # and the next prompt
            assert prompt_of(ask_raw(s.host, "true"))[0][-1] == (path, TRUE["path"])
        leave(s.host)


def test_a_path_of_more_than_300_characters_is_shown_whole_in_one_colour():
    with session(case_for(), cols=400) as s:
        deep = s.run / ("d" * 100) / ("e" * 100) / ("f" * 100)
        deep.mkdir(parents=True)
        prompt = prompt_of(ask_raw(s.host, f"cd {deep.relative_to(s.run)}"))
        assert len(real(deep)) > 300
        assert prompt[0][-1] == (real(deep), TRUE["path"])
        leave(s.host)


def test_null_control_the_plain_directory_escape_lets_the_name_through_and_a_command_in_ps1_runs():
    end = rb"END(?!')"  # the typed line has a quote after it
    with session(case_for(), cols=400) as s:
        make_names(s.run)
        ask_raw(s.host, "cd names/esc-*")
        ask_raw(s.host, "PS1='\\wEND'", prompt=end)
        raw = ask_raw(s.host, "true", prompt=end)
        assert b"a\x1b[31mred" in raw, raw  # the escape of the name reaches the terminal as it is
        ask_raw(s.host, "cd ../..", prompt=end)
        ask_raw(s.host, "PS1='$(touch ran-null)END'", prompt=end)
        assert (s.run / "ran-null").exists()
        s.host.send(b"exit 0\r")
        s.host.finish()


def test_the_home_directory_is_written_as_a_tilde_and_only_a_real_prefix_counts():
    with session(case_for(), dirs=("home/sub", "home2")) as s:
        # the directory of the session is `run`, the home directory is `run/home`
        under = prompt_of(ask_raw(s.host, "cd ~/sub"))[0][-1]
        assert under == ("~/sub", TRUE["path"])
        home = prompt_of(ask_raw(s.host, "cd ~"))[0][-1]
        assert home == ("~", TRUE["path"])
        sibling = prompt_of(ask_raw(s.host, "cd ../../run/home2 2>/dev/null || cd ../home2"))[0][-1]
        assert sibling == (real(s.run) + "/home2", TRUE["path"])  # `home2` is not below `home`
        leave(s.host)
