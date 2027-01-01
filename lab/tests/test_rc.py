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
import resource
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
from pty_host import IMAGE, IN_CONTAINER, PROMPT, Case, Host, ask, ask_raw, capture, host_env, leave, start, value
from test_session import Session as Session_

ROOT_POSSIBLE = bool(IMAGE) or (IN_CONTAINER and os.geteuid() == 0)
UTF8 = os.environ.get("SHLD_RC_LANG") or ("en_US.UTF-8" if sys.platform == "darwin" and not IMAGE else "C.UTF-8")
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
    env: dict[str, str | None] | None = None,
    lang: str = UTF8,
    unprivileged: bool = True,
    cols: int = 120,
    prompt: bytes = PROMPT,
    shell: str = "sh",
    dirs: tuple[str, ...] = (),
    wrap: tuple[str, ...] = (),
    share: tuple[Path, ...] = (),
    aged: int | None = None,
    ready: bool = True,
) -> Iterator[Session]:
    """The host of the test: `sh -c <command>` as `sshd` runs it, in a directory of its own with a home directory of
    its own that holds `files`; ends at the first prompt. `aged`: the modification time of the files, in nanoseconds
    since 1970 (so that a change of it shows). `ready=False`: nothing is answered, the test plays the host itself."""
    run = new_run()
    (run / "home").mkdir()
    for name, text in (files or {}).items():
        (run / "home" / name).write_text(text)
        if aged is not None:
            os.utime(run / "home" / name, ns=(aged, aged))
    for name in dirs:
        (run / name).mkdir()
    open_up(run)
    login = shell if IMAGE else (Path("/bin") / shell).as_posix()
    wanted = {"LANG": lang, "HISTFILE": "/dev/null", **(env or {})}
    environment = host_env(run, login, **{k: v.replace("{home}", str(run / "home")) for k, v in wanted.items() if v})
    for name, v in wanted.items():
        if v is None:
            environment.pop(name, None)
    if not IMAGE and "PATH" not in wanted:
        environment["PATH"] = "/usr/bin:/bin"
    args = [*wrap, login, "-c", case.command]
    with Host(
        args, environment, run, image=IMAGE, share=[run, *share], rows=30, cols=cols, unprivileged=unprivileged
    ) as host:
        if not ready:
            yield Session(host, run, case, b"")
            return
        start(host, case, prompt=prompt)
        up = host.buf.find(case.up)
        yield Session(host, run, case, host.buf[up + len(case.up) : host.pos])


# --- what the terminal shows --------------------------------------------------------------------------------

_TOKEN = re.compile(r"\x1b\](?:133|7711);[^\x07]*\x07|\x1b\[([0-9;?]*)([A-Za-z])|(.)", re.DOTALL)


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


# --- the prompt ---------------------------------------------------------------------------------------------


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


# --- PROMPT_COMMAND of the host -----------------------------------------------------------------------------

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


# --- the host cannot run anything or change the terminal through a name -------------------------------------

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
    """The hostile directories. Everyone may write in them, so that a command that ran through a name could leave its
    file also when the shell is not root (without it a refused write would make the test green for the wrong reason)."""
    (run / "names").mkdir()
    run.chmod(0o777)
    (run / "names").chmod(0o777)
    for key, name in NAMES.items():
        (run / "names" / f"{key}-{name}").mkdir()
        (run / "names" / f"{key}-{name}").chmod(0o777)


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
    # The end of the prompt is a bell: the typed line, which the terminal echoes, has `\a` (two characters) there, so
    # the echo cannot be taken for the prompt, not even when it is read in pieces (measured: `END` without the bell
    # matched the first part of the echo, and the next step began before the shell had run the prompt).
    end = rb"END\x07"
    with session(case_for(), cols=400, unprivileged=False) as s:
        make_names(s.run)
        ask_raw(s.host, "cd names/esc-*")
        ask_raw(s.host, "PS1='\\wEND\\a'", prompt=end)
        raw = ask_raw(s.host, "true", prompt=end)
        # `\w` of bash 3.2 and 4.2 lets the escape through; newer bash writes it as `^[` and no longer sends it (here a
        # null control for the cleaning of the name, not a promise of any bash)
        assert b"a\x1b[31mred" in raw or b"a^[[31mred" in raw, raw
        ask_raw(s.host, "cd ../..", prompt=end)
        ask_raw(s.host, "PS1='$(touch ran-null)END\\a'", prompt=end)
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


# --- start files and the other things that a login shell does -----------------------------------------------

needs_ir = pytest.mark.skipif(
    (sys.platform == "darwin") or bool(IMAGE),
    reason="--ir needs bash 4 in the clean path of the host: not the bash 3.2 of macOS, not a bash in /usr/local/bin",
)
container_only = pytest.mark.skipif(
    not IN_CONTAINER, reason="needs the files of a Debian host (motd, strace): container"
)


def mark_files(*names: str) -> dict[str, str]:
    """Start files that each set `WHO` to their own name."""
    return {name: f"WHO={name}; export WHO\n" for name in names}


@pytest.mark.parametrize(
    ("present", "read"),
    [
        ((".bash_profile", ".bash_login", ".profile"), ".bash_profile"),
        ((".bash_login", ".profile"), ".bash_login"),
        ((".profile",), ".profile"),
        ((), ""),
    ],
)
def test_the_first_readable_of_the_three_start_files_is_read_and_only_that_one(present: tuple[str, ...], read: str):
    with session(case_for(), files=mark_files(*present)) as s:
        assert value(s.host, "$WHO") == read
        leave(s.host)


@needs_ir
def test_with_ir_the_start_files_are_not_read_and_without_it_they_are():
    files = {".bash_profile": "WHO=profile\n", ".hushlogin": ""}
    with session(case_for("--ir"), files=files) as s:
        assert value(s.host, "$WHO") == ""  # null control is the line above: the same file without `--ir` is read
        leave(s.host)
    with session(case_for(), files=files) as s:
        assert value(s.host, "$WHO") == "profile"
        leave(s.host)


@container_only
@needs_ir
def test_the_motd_is_shown_once_before_the_first_prompt_and_not_with_a_hushlogin_or_with_ir():
    text = "The programs included with the Debian GNU/Linux system"
    with session(case_for()) as s:
        assert s.host.buf.count(text.encode()) == 1, s.host.buf
        leave(s.host)
    with session(case_for(), files={".hushlogin": ""}) as s:
        assert text.encode() not in s.host.buf
        leave(s.host)
    with session(case_for("--ir")) as s:
        assert text.encode() not in s.host.buf
        leave(s.host)


def test_the_shell_is_back_to_normal_bash_before_the_start_files_and_the_history_file_is_the_usual_one():
    with session(case_for(), files={".bash_profile": "HISTFILE=~/.mine\n"}) as s:
        assert value(s.host, "$HISTFILE") == f"{s.home}/.mine"  # what the start files of the host set is not touched
    with session(case_for(), env={"HISTFILE": None}) as s:
        assert value(s.host, "$HISTFILE") == f"{s.home}/.bash_history"
        assert value(s.host, "${ENV-unset}") == "unset"
        assert value(s.host, "$(shopt -oq posix && echo ON || echo OFF)") == "OFF"
        assert value(s.host, "$([ -e /dev/fd/3 ] && echo OPEN || echo CLOSED)") == "CLOSED"
        leave(s.host)


@pytest.mark.parametrize(
    ("shell", "line"),
    [
        ("/usr/bin/fish", "shld: using bash instead of fish"),
        ("/bin/we ird;name", "shld: using bash instead of another shell"),
        ("/bin/bash", None),
    ],
)
def test_a_login_shell_that_is_another_one_is_said_once_and_a_strange_name_is_not_repeated(
    shell: str, line: str | None
):
    with session(case_for(), env={"SHELL": shell}) as s:
        said = re.findall(r"shld: [^\n]*", clean_text(s.host.buf))
        assert said == ([line] if line else []), said
        leave(s.host)


def clean_text(raw: bytes) -> str:
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07", "", raw.decode("utf-8", errors="replace")).replace(
        "\r", ""
    )


# --- a host that makes it hard ------------------------------------------------------------------------------

HARD_OPTIONS = {
    "set -e": "set -e\n",
    "set -u": "set -u\n",
    "set -eu": "set -eu\n",
    "noclobber": "set -o noclobber\n",
    "IFS": "IFS=x\n",
    "nullglob and failglob": "shopt -s nullglob failglob\n",
    "alias of a builtin": "alias builtin=false printf=false unset=false set=false read=false bind=false alias=false\n",
    "alias of exit and shopt": "alias exit=false shopt=false declare=false type=false return=false local=false\n",
    "all together": "set -eu\nset -o noclobber\nIFS=x\nshopt -s nullglob failglob\nalias builtin=false printf=false\n",
}


FLAGS = {"set -e": "e", "set -u": "u", "set -eu": "eu", "all together": "eu"}


@pytest.mark.parametrize("name", list(HARD_OPTIONS))
def test_a_host_with_odd_options_or_aliases_still_gets_the_prompt_and_its_own_options_back(name: str):
    with session(case_for(), files={".bash_profile": HARD_OPTIONS[name]}) as s:
        flags = value(s.host, "$-")
        for flag in "eu":
            assert (flag in flags) == (flag in FLAGS.get(name, "")), (name, flags)
        s.host.send(b"\\builtin exit 0\r")
        s.host.finish()


def test_functions_of_the_host_with_the_names_of_builtins_do_not_get_into_the_way():
    names = "printf unset shopt read bind alias declare type set local return echo"
    profile = "".join(f"{n}() {{ echo FUNC-{n}; }}\n" for n in names.split())
    with session(case_for(), files={".bash_profile": profile}) as s:
        assert "FUNC-" not in clean_text(s.first)
        assert prompt_of(s.first)[0][0][0].startswith("╭─")
        s.host.send(b"\\builtin exit 0\r")
        s.host.finish()


def test_null_control_the_host_options_are_what_the_test_says():
    with session(case_for(), files={".bash_profile": "set -u\nshopt -s nullglob\n"}) as s:
        assert "u" in value(s.host, "$-")
        assert value(s.host, "$(shopt -q nullglob && echo ON || echo OFF)") == "ON"
        leave(s.host)


# --- names, colours for tools and readline ------------------------------------------------------------------


def test_the_names_of_the_rc_are_not_exported_and_no_helper_is_left_behind():
    with session(case_for()) as s:
        exported = ask(s.host, "compgen -A export")
        assert "__shld_" not in exported and "SSHIELD_SESSION" in exported, exported
        # The one helper that stays is the function that the marks call (and its number for PS0 is the one variable).
        assert value(s.host, "$(compgen -A function | grep __shld_ | tr '\\n' ' ')") == "__shld_c "
        left = ask(s.host, "compgen -v | grep __shld_ | sort | tr '\\n' ' '")
        for name in ("__shld_main", "__shld_c_user", "__shld_s_top", "__shld_t", "__shld_f", "__shld_i"):
            assert name + " " not in left, left
        leave(s.host)


def test_the_rc_has_no_here_document_and_no_here_string():
    text = (Path(__file__).resolve().parents[2] / "src" / "bootstrap" / "rc.bash").read_text()
    code = "\n".join(line.split("#", 1)[0] if line.lstrip().startswith("#") else line for line in text.splitlines())
    assert not re.search(r"<<-?\s*['\"]?[A-Za-z_]", code), "here-document"
    assert "<<<" not in code, "here-string"
    # null control: the check does see one
    assert re.search(r"<<-?\s*['\"]?[A-Za-z_]", "cat <<EOF\nx\nEOF")


def alias_of(s: Session, name: str) -> str:
    return clean_text(ask_raw(s.host, f"alias {name} 2>&1"))


def test_ls_and_grep_get_colour_by_the_system_and_the_host_alias_or_function_wins():
    gnu = sys.platform != "darwin" or bool(IMAGE)
    with session(case_for()) as s:
        ls, grep = alias_of(s, "ls"), alias_of(s, "grep")
        assert (
            ("--color=auto" in ls and "--color=auto" in grep) if gnu else ("ls -G" in ls and "GREP_OPTIONS" not in ls)
        )
        leave(s.host)
    with session(case_for(), files={".bash_profile": "alias ls='ls -l'\ngrep() { :; }\n"}) as s:
        assert "ls -l" in alias_of(s, "ls") and "color" not in alias_of(s, "ls")
        assert "not found" in alias_of(s, "grep")
        leave(s.host)
    with session(case_for(NO_COLOR="1")) as s:
        assert "not found" in alias_of(s, "ls") and "not found" in alias_of(s, "grep")
        leave(s.host)


def answer(s: Session, line: str) -> str:
    """What a command wrote: the typed line and the two lines of the next prompt are taken off."""
    lines = clean_text(ask_raw(s.host, line)).split("\n")
    return "\n".join(lines[1:-2])


def bound(s: Session, variable: str) -> str:
    return answer(s, f"bind -v | grep -F -- '{variable}'").strip()


READLINE = ("colored-stats", "colored-completion-prefix", "show-all-if-ambiguous", "mark-symlinked-directories")


def test_readline_is_set_and_old_bash_says_nothing_about_it():
    with session(case_for()) as s:
        # an old readline does not know the two `colored-` variables (`colored-completion-prefix`: bash 4.4)
        old = value(s.host, "${BASH_VERSINFO[0]}${BASH_VERSINFO[1]}") < "44"
        for name in READLINE:
            if not (old and name.startswith("colored-")):
                assert bound(s, name).endswith("on"), (name, bound(s, name))
        assert "bash:" not in clean_text(s.host.buf), s.host.buf
        up = answer(s, "bind -p | grep -F -e 'history-search-'")
        assert '"\\e[A": history-search-backward' in up and '"\\e[B": history-search-forward' in up, up
        leave(s.host)


def test_inputrc_wins_and_a_key_that_the_host_bound_keeps_its_binding():
    rc = {".inputrc": "set show-all-if-ambiguous off\n"}
    with session(case_for(), files=rc, env={"INPUTRC": "{home}/.inputrc"}) as s:
        assert bound(s, "show-all-if-ambiguous").endswith("off"), bound(s, "show-all-if-ambiguous")
        assert bound(s, "mark-symlinked-directories").endswith("on")
        leave(s.host)
    with session(case_for(), files={".bash_profile": "bind '\"\\e[A\": beginning-of-line'\n"}) as s:
        found = answer(s, "bind -p | grep -F -e '\"\\e[A\"'")
        assert "beginning-of-line" in found and "history-search-backward" not in found, found
        assert "history-search-forward" in answer(s, "bind -p | grep -F -e '\"\\e[B\"'")
        leave(s.host)


def tmux_line_edit(case: Case, work: Path, extra: str = "") -> str:
    """A bash with this rc in a private tmux server (the independent model of the terminal, 40 columns): a line of 60
    characters, 30 steps to the left, `ZZ` typed. Returns the screen with wrapped lines joined."""
    work.mkdir(parents=True)
    (work / "home").mkdir()
    (work / "rc.sh").write_text(case.text + extra)
    sock = f"t2rc-{os.getpid()}-{time.monotonic_ns()}"
    env = f"env -i HOME={work}/home USER=lab LOGNAME=lab TERM=xterm LANG={UTF8} COLORTERM=truecolor PATH=/usr/bin:/bin"
    tmux = ["tmux", "-L", sock, "-f", "/dev/null"]
    try:
        subprocess.run(
            [*tmux, "new-session", "-d", "-x", "40", "-y", "12", f"{env} bash --rcfile {work}/rc.sh -i"],
            check=True,
            timeout=20,
        )
        time.sleep(1.5)
        subprocess.run([*tmux, "send-keys", "-l", "echo " + "x" * 30 + "y" * 30], check=True, timeout=20)
        subprocess.run([*tmux, "send-keys", *(["Left"] * 30)], check=True, timeout=20)
        subprocess.run([*tmux, "send-keys", "-l", "ZZ"], check=True, timeout=20)
        time.sleep(0.8)
        shot = subprocess.run(
            [*tmux, "capture-pane", "-p", "-J"], capture_output=True, text=True, timeout=20, check=True
        )
        return shot.stdout
    finally:
        subprocess.run([*tmux, "kill-server"], capture_output=True, timeout=20, check=False)
        # The socket of the server of this call (`-L` puts it in the socket directory of the user, which stays).
        Path(tempfile.gettempdir(), f"tmux-{os.geteuid()}", sock).unlink(missing_ok=True)


@pytest.mark.skipif(not shutil.which("tmux"), reason="needs tmux")
def test_a_line_longer_than_the_window_can_be_edited_in_the_middle_and_the_screen_stays_right(tmp_path):
    edited = "echo " + "x" * 30 + "ZZ" + "y" * 30
    shown = tmux_line_edit(case_for(), tmp_path / "ok")
    assert shown.count(edited) == 1 and shown.count("╰─❯") == 1 and shown.count("╭─") == 1, shown
    # null control: colour codes that are not in `\\[ \\]` make bash count the width wrong
    wrong = "\nPS1=$'\\e[31m\\e[32m\\e[33m\\e[34m\\e[0m> '\n"
    shown = tmux_line_edit(case_for(), tmp_path / "wrong", extra=wrong)
    assert shown.count(edited) != 1, shown


# --- R2: no program is started once the prompt is there -----------------------------------------------------

BUILTINS = ("cd /", "echo a", "type cd", "export A=1", "pwd", "true", "false", "set +o", "alias", "history")


# Ten lines for the marks: a doubled one, one with a leading space (kept out of the history), an empty one, a syntax
# error.
MARKED = ("HISTCONTROL=ignoreboth", "echo a", "echo a", " echo b", "", "echo )", "cd /", "pwd", "true", "history")


def run_builtins(case: Case, log: Path, ps1: str | None, lines: tuple[str, ...] = BUILTINS) -> list[str]:
    end = rb"END\x07"  # a bell ends the prompt: the echo and `history` show `\a` as two characters
    with session(case, wrap=("strace", "-f", "-e", "trace=execve", "-o", str(log)), unprivileged=False) as s:
        if ps1:
            ask_raw(s.host, f"PS1='{ps1}END\\a'", prompt=end)
        prompt = end if ps1 else PROMPT
        ask_raw(s.host, "/bin/true", prompt=prompt)
        for line in lines:
            ask_raw(s.host, line, prompt=prompt)
        ask_raw(s.host, "/bin/false", prompt=prompt)
        s.host.send(b"builtin exit 0\r")
        s.host.finish()
    lines = [x for x in log.read_text(errors="replace").splitlines() if "execve(" in x]
    first = max(i for i, x in enumerate(lines) if '"/bin/true"' in x)
    last = max(i for i, x in enumerate(lines) if '"/bin/false"' in x)
    return lines[first + 1 : last]


@container_only
def test_r2_ten_builtins_start_no_program_once_the_prompt_is_there(tmp_path):
    assert run_builtins(case_for(), tmp_path / "strace.log", None) == []


@container_only
def test_r2_the_marks_of_ten_lines_with_doubled_and_left_out_ones_start_no_program(tmp_path):
    assert run_builtins(case_for(), tmp_path / "strace-marks.log", None, MARKED) == []


@container_only
def test_null_control_r2_a_command_substitution_in_the_prompt_starts_a_program(tmp_path):
    programs = run_builtins(case_for(), tmp_path / "strace-red.log", "$(/bin/date)")
    assert any("/bin/date" in line for line in programs), programs


# --- the bash of the tool against the bash of plain ssh, on the same account ---------------------------

DUMP = (
    "{ set -o; shopt; declare -x; alias; declare -F; trap; ulimit -a; umask; bind -p; bind -v; "
    "declare -p PROMPT_COMMAND HISTFILE HISTSIZE HISTFILESIZE HISTCONTROL HISTTIMEFORMAT IFS; } > %s 2>&1; "
    "echo DONE-$((6*7))"
)
# What the tool sets on purpose, as parts of the lines of the dump; every other line must be the same.
OWN_VALUES = (
    "declare -x SSHIELD_SESSION=",  # the name of the session
    "alias ls=",
    "alias grep=",
    "login_shell",  # plain ssh: a login shell
    "colored-stats",
    "colored-completion-prefix",
    "show-all-if-ambiguous",
    "mark-symlinked-directories",
    "history-search-",  # up and down search from the start of the line
    "previous-history",
    "next-history",
    "declare -x SHLVL=",
    "declare -x TERM=",  # the tool maps the name of the terminal (src/args.rs)
    "declare -x SSH_TTY=",  # the number of the pseudo terminal of this session
    "declare -x PWD=",
    "declare -x OLDPWD=",
    "declare -x _=",
    "declare -f shsu",  # the one function of the tool that stays: the user types it
    "declare -f __shld_c",  # the text of the last history entry, for the marks
)


def dump_of(tmp_path: Path, client: str, lb, before: str = "") -> list[str]:
    from real_lab import argv_for

    out = tmp_path / f"dump-{client}-{'null' if before else 'plain'}"
    with Session_(tmp_path, "", argv=argv_for(client, lb)) as s:
        time.sleep(3.0)  # the login and the first prompt, whichever it is
        if before:
            s.type(before.encode() + b"\r")
            time.sleep(0.5)
        s.type((DUMP % out).encode() + b"\r")
        assert s.expect(b"DONE-42", 20), s.received
        s.type(b"exit 0\r")
        s.end(10)
    return out.read_text(errors="replace").splitlines()


def differences(plain: list[str], tool: list[str]) -> list[str]:
    def own(line: str) -> bool:
        return any(name in line for name in OWN_VALUES)

    plain = [x.replace("-bash:", "bash:") for x in plain]  # error messages: a login shell has a dash in `$0`
    tool = [x.replace("-bash:", "bash:") for x in tool]
    return [f"- {x}" for x in plain if x not in tool and not own(x)] + [
        f"+ {x}" for x in tool if x not in plain and not own(x)
    ]


@contextlib.contextmanager
def soft_core_limit_zero() -> Iterator[None]:
    """The tool sets the soft core limit to 0 for itself and its children (README). In this lab the host is a child of
    `ssh` (ProxyCommand), so its shell has the limit of the client: 0 for the tool, but the limit of whoever started the
    test for plain `ssh` (0 in one container, `unlimited` on a CI runner). On a real host the limit comes from its own
    `sshd`. So both sides start with the same soft limit, the one the tool sets; the hard limit stays."""
    soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
    resource.setrlimit(resource.RLIMIT_CORE, (0, hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_CORE, (soft, hard))


@container_only
def test_the_bash_of_the_tool_is_the_bash_of_plain_ssh_but_for_the_values_of_the_tool(tmp_path):
    from test_handshake_lab import real_run

    with soft_core_limit_zero(), real_run(tmp_path, None, host_env={"LANG": "C.UTF-8"}) as lb:
        plain = dump_of(tmp_path, "ssh", lb)
        tool = dump_of(tmp_path, "shld", lb)
        red = dump_of(tmp_path, "shld", lb, before="export __shld_one_more=1")
    assert len(plain) > 100 and len(tool) > 100
    assert any("login_shell" in x and "on" in x.split() for x in plain), "control: plain ssh is a login shell"
    assert any("login_shell" in x and "off" in x.split() for x in tool)
    found = differences(plain, tool)
    assert found == [], "\n".join(found)
    # null control: one more variable in the shell of the tool turns the comparison red
    assert differences(plain, red) == ['+ declare -x __shld_one_more="1"']


# --- characters that show nothing or reorder the line: replaced in the directory, the user and the host name ---

# The Unicode format characters that `[:print:]` lets through, the first and the last of each range, and a neighbour
# on each side that has a shape and stays.
INVISIBLE = {
    "soft-hyphen": "\u00ad",
    "arabic-letter-mark": "\u061c",
    "mongolian-vowel-separator": "\u180e",
    "zero-width-space": "\u200b",
    "zero-width-joiner": "\u200d",
    "right-to-left-mark": "\u200f",
    "line-separator": "\u2028",
    "paragraph-separator": "\u2029",
    "left-to-right-embedding": "\u202a",
    "right-to-left-override": "\u202e",
    "word-joiner": "\u2060",
    "invisible-times": "\u2062",
    "left-to-right-isolate": "\u2066",
    "pop-directional-isolate": "\u2069",
    "nominal-digit-shapes": "\u206f",
    "byte-order-mark": "\ufeff",
    "interlinear-annotation-anchor": "\ufff9",
    "interlinear-annotation-terminator": "\ufffb",
    "tag-language": "\U000e0001",
    "tag-a": "\U000e0041",
    "tag-last": "\U000e007f",
}
SHAPED = {
    "umlaut": "\u00e4",
    "cjk": "\u65e5\u672c",
    "emoji": "\U0001f600",
    "registered": "\u00ae",
    "not-sign": "\u00ac",
    "hyphenation-point": "\u2027",
    "superscript-zero": "\u2070",
    "euro": "\u20ac",
}


def make_shaped_names(run: Path, names: dict[str, str]) -> dict[str, str]:
    """A directory `<key>-a<char>b` of `names` for each name that the file system takes; those are returned. (APFS
    refuses some of the characters: the Linux systems of the lab take all of them.)"""
    (run / "names").mkdir()
    made = {}
    for key, char in names.items():
        try:
            (run / "names" / f"{key}-a{char}b").mkdir()
        except OSError as exc:
            assert sys.platform == "darwin", (key, exc)
            continue
        made[key] = char
    assert len(made) > len(names) - 4, f"the file system refused {sorted(set(names) - set(made))}"
    return made


def names_not_as_wanted(s: Session, made: dict[str, str]) -> list[tuple[str, str]]:
    """The names of INVISIBLE and SHAPED that the prompt does not show as wanted: `?` for the first, as they are for the
    second. Each name is a directory of `names`, entered and left."""
    problems = []
    for key, char in made.items():
        shown = "?" if key in INVISIBLE else char
        path = f"{real(s.run)}/names/{key}-a{shown}b"
        got = prompt_of(ask_raw(s.host, f"cd {s.run}/names/{key}-*"))[0][-1]
        if got != (path, TRUE["path"]):
            problems.append((key, got[0]))
        ask_raw(s.host, "cd ..")
    return problems


def test_a_directory_name_shows_no_invisible_character_and_a_name_with_a_shape_stays():
    with session(case_for(), cols=400) as s:
        made = make_shaped_names(s.run, {**INVISIBLE, **SHAPED})
        assert names_not_as_wanted(s, made) == []
        leave(s.host)


def test_null_control_a_prompt_without_the_list_of_invisible_characters_lets_some_of_them_through():
    with session(case_for(), cols=400) as s:
        made = make_shaped_names(s.run, {**INVISIBLE, **SHAPED})
        ask_raw(s.host, "__shld_bad=()")
        # The libc of the system decides which of them `[:print:]` lets through: at least one gets through everywhere
        # (the Debian and CentOS of the lab: all but the line and paragraph separator; the Mac: these two).
        leaked = [key for key, _ in names_not_as_wanted(s, made)]
        assert leaked, "the control shows nothing: the check cannot see a character that gets through"
        assert set(leaked) <= set(INVISIBLE), leaked
        leave(s.host)


def test_the_locale_of_the_user_is_the_one_he_had_after_the_prompt_cleaned_a_name():
    with session(case_for(), cols=400) as s:
        make_shaped_names(s.run, {"umlaut": SHAPED["umlaut"], "rlo": INVISIBLE["right-to-left-override"]})
        ask_raw(s.host, f"cd {s.run}/names/rlo-*")
        for _ in range(2):
            assert value(s.host, "${LC_ALL-unset}:${LANG}") == f"unset:{UTF8}"
        # the next name is still read as UTF-8: an umlaut is one character, so it stays
        ask_raw(s.host, f"cd {s.run}/names/umlaut-*")
        assert prompt_of(ask_raw(s.host, "true"))[0][-1][0].endswith("umlaut-a\u00e4b")
        leave(s.host)


# What `[:print:]` takes out in every locale: the controls (the escape of a colour, a bell, a start of heading, DEL, a
# line break).
CONTROLS = "\x1b[31m\x07\x01\x7f\n"


def test_the_user_and_the_host_name_show_no_invisible_character_and_no_control_character_either():
    marks = "".join(f"x{c}" for c in INVISIBLE.values()) + CONTROLS + "y" + "".join(f"s{c}" for c in SHAPED.values())
    shown = "x?" * len(INVISIBLE) + "?[31m????" + "y" + "".join(f"s{c}" for c in SHAPED.values())
    env = {"USER": f"u{marks}", "HOSTNAME": f"h{marks}"}
    with session(case_for(), cols=900, env=env) as s:
        top = s.first and prompt_of(s.first)[0]
        assert (f"u{shown}", TRUE["user"]) in top, top
        assert (f"h{shown}", TRUE["host"]) in top, top
        leave(s.host)


def test_the_home_directory_is_still_a_tilde_below_a_name_with_an_invisible_character():
    with session(case_for(), dirs=("home/sub",)) as s:
        name = f"d{INVISIBLE['right-to-left-override']}e"
        (s.run / "home" / "sub" / name).mkdir()
        got = prompt_of(ask_raw(s.host, "cd ~/sub/d*"))[0][-1]
        assert got == ("~/sub/d?e", TRUE["path"]), got
        assert prompt_of(ask_raw(s.host, "cd ~"))[0][-1] == ("~", TRUE["path"])
        leave(s.host)


@pytest.mark.parametrize("char", [INVISIBLE["zero-width-space"], INVISIBLE["right-to-left-override"], "\x07"])
def test_a_home_directory_with_an_invisible_or_control_character_in_its_name_is_still_a_tilde(char: str):
    name = f"h{char}x"
    with session(case_for(), env={"HOME": f"{{home}}/{name}"}, dirs=(f"home/{name}",)) as s:
        assert prompt_of(ask_raw(s.host, "cd ~"))[0][-1] == ("~", TRUE["path"])
        (s.run / "home" / name / "sub").mkdir()
        assert prompt_of(ask_raw(s.host, "cd sub"))[0][-1] == ("~/sub", TRUE["path"])
        leave(s.host)
