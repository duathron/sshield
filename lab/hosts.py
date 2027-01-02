"""H1 (and the part of H2 without the login shell): `shld` on eight real Linux systems, and one without bash.
Python 3.12+, standard library only; needs docker, tmux and the images of lab/hostimage (`--build`).

    python3 lab/hosts.py [--build] [--hosts NAME,...] [--users lab,root] [--modes plain,...] [--parallel N]
                         [--no-controls]

Every host is a container without a network (lab/hostlab.py); the client is the macOS build of `shld` and plain `ssh`,
in a pane of a private tmux server (100x30), which is the independent screen model. Per host and per account (the normal
user `lab` and root), at the same time on all hosts:

  prompt     the two lines of the prompt: signs, colours of the theme, user@host, path `~`, root and arrow red for root
  status     after `false`, `(exit 130)` the number in red before the arrow; after `true` it is gone
  history    Up searches the history for the start of the line (`fal` finds `false`, not the last command)
  longline   a line of 130 characters on a window of 100: the screen after typing, after Ctrl-A and `Q`, and its output
  fullscreen `less`: alternate screen, Ctrl-Z back to the prompt, `fg`, `q`, and the prompt is right again
  env        the bash of `shld` against the bash of plain `ssh` on the same account (the comparison of test_rc.py)
  noexec     ten builtins typed at the prompt start no program on the host (`strace -f -e execve` around `sshd`)
  exit7      `exit 7` comes back as the status of the client
  bashrc     a counting `~/.bashrc`: at most one run more than plain `ssh` (the login shell of `sshd`), one with `--ir`
  slowrc     a `~/.bashrc` that takes 2 s and a command typed after 1 s: the prompt comes and the command runs
  timeline   (H1) three commands: the record of the session (`events.jsonl` of this run) has each with its text,
             status, directory, in order, and the start from the mark (bash 4.4 and up) or the Enter (bash 4.2)
  ignoreboth (H2) `HISTCONTROL=ignoreboth`, a command twice and one with a leading space: text `null` for the last two
  ahead      (H3) two lines in one write, the second typed before its prompt: both in the record, the timeline full,
             the second with `start_source` `ahead` on bash before 4.4
  ahead-exit (H4) the same, and `exit 0` typed while the second runs: three commands in the record, the timeline full
             (bash before 4.4: two commands and a gap with its cause)
  paste      (H5) five lines pasted in one go and one typed line: six commands with their own text, full (bash 5.1 and
             later, bracketed paste: no prompt between the pasted lines, so the first four have no status)
  paste-loop (H6) a loop over three lines pasted with a line after it: two commands, then the typed one
  paste-abandoned (H7) two lines pasted, Ctrl-C, one typed line: only that one is a command

The system without bash (Alpine) gets one check, `plain`: the session is the plain one of the login shell, with one
line of the tool, and `exit 7` comes back. Locale: each system gets a locale of its own that has UTF-8; a system that
has none is a failure of its own (`locale`), and the other checks then expect the ASCII signs.

One table at the end. Exit 0 only if every check of every host is right and every null control is red as it must be:
a stand-in for one check (plain `ssh` for the tool in `prompt` and `status`; a variable more in the tool's shell for
`env`; a program among the builtins for `noexec`) must show the failure; the controls run on one system.
The modes of the product are in `hostlab.MODES`; the table has one block per mode.
"""

from __future__ import annotations

import argparse
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import hostlab
import screens
from hostlab import HOSTS, MODE_HOSTS, MODES, Container, Spec

USERS = ("lab", "root")
CONTROL_HOST = "debian13"
DEFAULT_PARALLEL = 5
WORK = hostlab.work_dir()
CHECKS = (
    "locale",
    "prompt",
    "status",
    "history",
    "longline",
    "fullscreen",
    "env",
    "noexec",
    "exit7",
    "shsu",
    "bashrc",
    "slowrc",
    "timeline",
    "ignoreboth",
    "ahead",
    "ahead-exit",
    "paste",
    "paste-loop",
    "paste-abandoned",
    "ir",
    "no-history",
    "tmux",
)
SESSION = ("prompt", "status", "history", "longline", "fullscreen", "exit7")
BUILTINS = ("true", "false", ":", "pwd", "cd /", "cd", "echo x", "type cd", "printf y", "test -d /")
IR_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
OLD_HISTORY = "hostlab-old-1\nhostlab-old-2\nhostlab-old-3\n"

Cell = screens.Cell
BLANK = screens.BLANK


def _theme() -> dict[str, str]:
    colours = hostlab.load_from_test_rc(("TRUE",))["TRUE"]
    assert isinstance(colours, dict)
    return colours


# --- the prompt on the screen model ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class Signs:
    top: str
    bottom: str
    arrow: str


UTF8 = Signs("╭─", "╰─", "❯")
ASCII = Signs("+-", "+-", ">")


def attrs(colour: str | None) -> tuple[str, ...]:
    return () if colour is None else (f"fg=38;{colour}",)


def cells_of(parts: list[tuple[str, str | None]]) -> list[Cell]:
    """The cells of a row written as runs of text and colour (None: no attribute), padded with blanks to the window."""
    row = [(ch, attrs(colour)) for text, colour in parts for ch in text]
    return row + [BLANK] * (screens.COLS - len(row))


def prompt_cells(
    user: str, host: str, path: str, signs: Signs, status: int | None = None
) -> tuple[list[Cell], list[Cell]]:
    """The two rows of the prompt of the tool as the theme of src/theme.rs draws them (colours: test_rc.py)."""
    c = _theme()
    root = user == "root"
    ucol = c["alarm"] if root else c["user"]
    acol = c["alarm"] if root else c["frame"]
    top = [
        (signs.top, c["frame"]),
        (" ", None),
        (user, ucol),
        ("@", c["frame"]),
        (host, c["host"]),
        ("  ", None),
        (path, c["path"]),
    ]
    bottom: list[tuple[str, str | None]] = [(signs.bottom, c["frame"])]
    if status is not None:
        bottom += [(str(status), c["alarm"]), (" ", None)]
    bottom += [(signs.arrow, acol), (" ", None)]
    return cells_of(top), cells_of(bottom)


def cursor(s: screens.Screen) -> tuple[int, int, bool]:
    x, y, _visible, alt = s.cursor.split()
    return int(x), int(y), alt == "1"


def at_prompt(signs: Signs) -> Callable[[screens.Screen], bool]:
    def reached(s: screens.Screen) -> bool:
        _, y, alt = cursor(s)
        row = s.lines[y]
        return not alt and row.startswith(signs.bottom) and row.rstrip().endswith(signs.arrow)

    return reached


def row_text(row: list[Cell]) -> str:
    return "".join(ch for ch, _ in row).rstrip()


def differ(name: str, got: list[Cell], want: list[Cell]) -> str:
    """ "" if the rows are the same cell for cell, else the first difference in words."""
    if got == want:
        return ""
    col = next((i for i, (a, b) in enumerate(zip(got, want, strict=True)) if a != b), 0)
    return f"{name}: column {col}: got {got[col]}, want {want[col]}; text |{row_text(got)}| want |{row_text(want)}|"


def prompt_problems(s: screens.Screen, want: tuple[list[Cell], list[Cell]]) -> list[str]:
    _, y, _ = cursor(s)
    if y < 1:
        return ["the prompt has no top row"]
    return [p for p in (differ("top row", s.cells[y - 1], want[0]), differ("bottom row", s.cells[y], want[1])) if p]


# --- one client in a pane -------------------------------------------------------------------------------------------


class Client:
    """`ssh` or `shld` against one host, in a pane; the screen is the one of tmux."""

    def __init__(
        self,
        c: Container,
        spec: Spec,
        user: str,
        tool: str,
        options: tuple[str, ...] = (),
        binary: Path | None = None,
        **config: object,
    ):
        cfg = c.config(user, name=f"config-{tool}-{user}-{time.monotonic_ns()}", **config)  # type: ignore[arg-type]
        self.pane = screens.Pane(c.dir, hostlab.client_line(cfg, tool, spec.lang, options, binary))

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *_: object) -> None:
        self.pane.close()

    def wait(self, step: str, reached: Callable[[screens.Screen], bool]) -> screens.Screen:
        return self.pane.wait(step, reached)

    def type(self, text: str) -> None:
        self.pane.send(text)

    def line(self, text: str) -> None:
        self.pane.send(text + "\r")

    def key(self, name: str) -> None:
        self.pane.tmux("send-keys", "-t", "s", name)

    def screen(self) -> screens.Screen:
        return self.pane.screen()


def shown(s: screens.Screen, rows: int = 14) -> str:
    lines = [line for line in s.lines if line.strip()]
    return " | ".join(lines[-rows:])


# --- the checks -------------------------------------------------------------------------------------------------------


@dataclass
class Ctx:
    c: Container
    spec: Spec
    user: str
    tool: str
    options: tuple[str, ...]
    signs: Signs

    @property
    def host(self) -> str:
        return self.spec.name

    def prompt(self, path: str = "~", status: int | None = None) -> tuple[list[Cell], list[Cell]]:
        return prompt_cells(self.user, self.host, path, self.signs, status)


def check_prompt(cx: Ctx, cl: Client) -> list[str]:
    s = cl.wait("first prompt", at_prompt(cx.signs))
    return prompt_problems(s, cx.prompt())


def check_status(cx: Ctx, cl: Client) -> list[str]:
    problems: list[str] = []
    for command, status in (("false", 1), ("(exit 130)", 130), ("true", None)):
        cl.line(command)
        want = cx.prompt(status=status)
        cl.wait(command, lambda s, w=want: not prompt_problems(s, w) and at_prompt(cx.signs)(s))
        s = cl.screen()
        problems += [f"after `{command}`: {p}" for p in prompt_problems(s, want)]
    return problems


def check_history(cx: Ctx, cl: Client) -> list[str]:
    problems: list[str] = []
    cl.line("echo hist-marker-77")
    cl.wait("echo", lambda s: "hist-marker-77" in s.text and at_prompt(cx.signs)(s))
    arrow = cx.signs.bottom + cx.signs.arrow + " "
    cleared = re.escape(cx.signs.bottom) + r"(\d+ )?" + re.escape(cx.signs.arrow)
    for typed, want in (("fal", "false"), ("echo hi", "echo hist-marker-77")):
        cl.type(typed)
        cl.key("Up")
        line = f"{arrow}{want}"
        try:
            s = cl.wait(f"Up after {typed!r}", lambda s, w=line: s.lines[cursor(s)[1]] == w)
            problems += [] if s.lines[cursor(s)[1]] == line else [f"line {s.lines[cursor(s)[1]]!r}"]
        except screens.NotReached as exc:
            problems.append(f"Up after {typed!r} does not give {want!r}; screen: {shown(exc.grid) if exc.grid else ''}")
        # Ctrl-C, not Ctrl-U: after a search the position in the history stays (bash 5.3), the next search starts there.
        cl.type("\x03")
        cl.wait("cancelled", lambda s: re.fullmatch(cleared, s.lines[cursor(s)[1]]) is not None)
        cl.line("true")  # the status of the prompt is 0 again
        clean = cx.prompt()
        cl.wait("clean prompt", lambda s, w=clean: not prompt_problems(s, w))
    return problems


def check_longline(cx: Ctx, cl: Client) -> list[str]:
    problems: list[str] = []
    arrow = cx.signs.bottom + cx.signs.arrow + " "
    width = screens.COLS
    cl.type("a" * 130)
    s = cl.wait("typed", lambda s: s.lines[cursor(s)[1]] == "a" * 34 and "a" * 95 in s.lines[cursor(s)[1] - 1])
    y = cursor(s)[1]
    first = arrow + "a" * (width - len(arrow))
    if s.lines[y - 1] != first:
        problems.append(f"typed: first row |{s.lines[y - 1]}|")
    cl.type("\x01Q")
    want_first = arrow + "Q" + "a" * (width - len(arrow) - 1)
    try:
        s = cl.wait("Ctrl-A, Q", lambda s: s.lines[cursor(s)[1]] == want_first)
        _, y, _ = cursor(s)
        if s.lines[y + 1] != "a" * 35 or cursor(s)[0] != len(arrow) + 1:
            problems.append(f"after Ctrl-A and Q: next row |{s.lines[y + 1]}|, cursor {s.cursor}")
    except screens.NotReached as exc:
        problems.append(f"after Ctrl-A and Q: no redraw as wanted; screen: {shown(exc.grid) if exc.grid else ''}")
    cl.type("\x05\x15")
    cl.wait("cleared", lambda s: s.lines[cursor(s)[1]].rstrip() == arrow.rstrip() and not s.lines[cursor(s)[1] + 1])
    cl.line("echo " + "b" * 140)
    try:
        s = cl.wait("long output", lambda s: "b" * 100 in s.lines and "b" * 40 in s.lines and at_prompt(cx.signs)(s))
        rows = s.lines
        at = rows.index("b" * 100)
        if rows[at + 1] != "b" * 40:
            problems.append(f"the output of 140 characters is not 100 and 40 on two rows: |{rows[at + 1]}|")
        problems += prompt_problems(s, cx.prompt())
    except screens.NotReached as exc:
        problems.append(f"output of a line of 140: not as wanted; screen: {shown(exc.grid) if exc.grid else ''}")
    return problems


def check_fullscreen(cx: Ctx, cl: Client) -> list[str]:
    problems: list[str] = []

    def alt(s: screens.Screen) -> bool:
        return cursor(s)[2] and s.lines[0] == "1"

    cl.line("seq 500 | less")
    cl.wait("less", alt)
    cl.type("\x1a")
    s = cl.wait("Ctrl-Z", lambda s: not cursor(s)[2] and "Stopped" in s.text and at_prompt(cx.signs)(s))
    # The status of a stopped job is 128 and more; which number is up to the bash of the host (128 or 148).
    found = re.match(re.escape(cx.signs.bottom) + r"(\d+) ", s.lines[cursor(s)[1]])
    if not found or int(found[1]) < 128:
        problems.append(f"the status of the stopped job is not 128 or more: |{s.lines[cursor(s)[1]]}|")
    else:
        problems += prompt_problems(s, cx.prompt(status=int(found[1])))
    cl.line("fg")
    cl.wait("fg", alt)
    cl.type("q")
    s = cl.wait("q", lambda s: not cursor(s)[2] and at_prompt(cx.signs)(s) and not prompt_problems(s, cx.prompt()))
    return problems + prompt_problems(s, cx.prompt())


def check_exit7(cx: Ctx, cl: Client, typed: int = 7) -> list[str]:
    """`typed` is the number that is typed after `exit`; the client must give back 7 (the control types another)."""
    cl.line(f"exit {typed}")
    try:
        cl.wait("exit 7", lambda s: "client status" in s.text)
    except screens.NotReached as exc:
        return [f"the client did not end; screen: {shown(exc.grid) if exc.grid else ''}"]
    text = cl.screen().text
    return [] if "client status 7" in text else [f"the status of the client is not 7: {shown(cl.screen())}"]


def run_session(cx: Ctx, names: tuple[str, ...]) -> dict[str, list[str]]:
    """The checks of the session in one client, in this order; `exit7` last. A check that needs the prompt is `not run`
    if the prompt did not come. In the mode `tmux` the shell of the session is the one of `tmux`, not ours: the checks
    of the prompt do not apply there (see `check_tmux`)."""
    table: dict[str, Callable[[Ctx, Client], list[str]]] = {
        "prompt": check_prompt,
        "status": check_status,
        "history": check_history,
        "longline": check_longline,
        "fullscreen": check_fullscreen,
        "exit7": check_exit7,
    }
    out: dict[str, list[str]] = {}
    with Client(cx.c, cx.spec, cx.user, cx.tool, cx.options) as cl:
        reached = True
        for name in names:
            if not reached and name != "exit7":
                out[name] = ["not run: the first prompt did not come"]
                continue
            try:
                out[name] = table[name](cx, cl)
            except screens.NotReached as exc:
                out[name] = [f"step {exc.step}: not reached; screen: {shown(exc.grid) if exc.grid else exc}"]
                if name == "prompt":
                    reached = False
    return out


# --- environment: the bash of the tool against the bash of plain ssh ------------------------------------------------


def comparison() -> tuple[str, Callable[[list[str], list[str]], list[str]]]:
    """The text of the dump and the comparison of two dumps, both of lab/tests/test_rc.py (not copied)."""
    parts = hostlab.load_from_test_rc(("DUMP", "OWN_VALUES", "differences"))
    dump, differences = parts["DUMP"], parts["differences"]
    assert isinstance(dump, str)
    assert callable(differences)
    return dump, differences


def dump_of(cx: Ctx, tool: str, before: str = "") -> list[str]:
    """What `DUMP` of test_rc.py writes in the shell of `tool` on this host and account."""
    dump = comparison()[0]
    path = f"/tmp/dump-{tool}-{cx.user}-{'null' if before else 'plain'}"  # noqa: S108  # in the host
    with Client(cx.c, cx.spec, cx.user, tool, cx.options if tool == "shld" else ()) as cl:
        if tool == "shld":
            cl.wait("prompt", at_prompt(cx.signs))
        else:
            cl.wait("login", lambda s: bool(s.text.strip()))
        if before:
            cl.line(before)
            time.sleep(0.5)
        cl.line(dump % path)
        cl.wait("dump", lambda s: "DONE-42" in s.text)
        cl.line("exit 0")
        time.sleep(0.3)
    done = cx.c.exec(["cat", path])
    return done.stdout.decode(errors="replace").splitlines()


def check_env(cx: Ctx) -> list[str]:
    differences = comparison()[1]
    plain = dump_of(cx, "ssh")
    tool = dump_of(cx, "shld")
    problems = []
    if len(plain) < 100 or len(tool) < 100:
        problems.append(f"the dumps are too short ({len(plain)}, {len(tool)} lines)")
    if not any("login_shell" in x and "on" in x.split() for x in plain):
        problems.append("control failed: plain ssh is not a login shell")
    return problems + list(differences(plain, tool))


def trace_lines(c: Container, log: str) -> list[str]:
    """The lines of the trace file; none while the file does not exist yet."""
    return [x for x in c.sh(f"cat {log} 2>/dev/null").splitlines() if "execve" in x]


def exec_calls(cx: Ctx, commands: tuple[str, ...]) -> list[str]:
    """The `execve` calls that `sshd` and everything it starts make while `commands` are typed at the prompt."""
    log = f"/tmp/exec-{cx.user}-{time.monotonic_ns()}.log"  # noqa: S108  # in the host
    with Client(cx.c, cx.spec, cx.user, "shld", cx.options, trace=log) as cl:
        cl.wait("prompt", at_prompt(cx.signs))
        before = len(trace_lines(cx.c, log))
        for command in (*commands, "echo END42"):
            cl.line(command)
        cl.wait("end", lambda s: "END42" in s.lines and at_prompt(cx.signs)(s))
        after = trace_lines(cx.c, log)
        cl.line("exit 0")
        time.sleep(0.3)
    return after[before:]


def check_noexec(cx: Ctx) -> list[str]:
    return [f"a program was started: {line}" for line in exec_calls(cx, BUILTINS)]


# --- the modes: what each one promises ------------------------------------------------------------------------------


def home_of(user: str) -> str:
    return "/root" if user == "root" else f"/home/{user}"


def put(cx: Ctx, path: str, text: str) -> None:
    """A file in the host, written as root and given to the account."""
    done = cx.c.exec(["sh", "-c", f"cat > {path} && chown {cx.user}: {path}"], input=text.encode())
    if done.returncode != 0:
        raise RuntimeError(f"cannot write {path} in the host: {done.stderr.decode(errors='replace').strip()}")


_tags = itertools.count(1)


def said(cl: Client, expression: str) -> str:
    """The value of a shell expression as the session prints it: `echo "<<TAG:EXPR>>"`; the printed line starts with
    `<<`, the typed line does not."""
    tag = f"v{next(_tags)}"
    cl.line(f'echo "<<{tag}:{expression}>>"')
    found = re.compile(rf"<<{tag}:(.*)>>")

    def values(s: screens.Screen) -> list[str]:
        return [m[1] for line in s.lines if line.startswith("<<") and (m := found.fullmatch(line.rstrip()))]

    return values(cl.wait(f"value of {expression}", lambda s: bool(values(s))))[0]


def ended(cl: Client) -> None:
    cl.line("exit 0")
    cl.wait("end of the client", lambda s: "client status" in s.text)


def file_state(cx: Ctx, path: str) -> str:
    """Size, modification time and content hash of a file of the host."""
    return cx.c.sh(f"stat -c '%s %Y' {path} && sha256sum {path}").strip()


def prefix_kept(cx: Ctx, path: str, old: str) -> bool:
    """The file starts with the bytes of `old` (the history of the host is kept whole)."""
    return (
        cx.c.sh(
            f'[ "$(head -c {len(old.encode())} {path})" = "$(cat /tmp/old-history-{cx.user})" ] && echo yes'
        ).strip()
        == "yes"
    )


def check_ir(cx: Ctx) -> list[str]:
    """`--ir`: no start file is read, no message of the day, the clean PATH, the history of the host kept whole."""
    home = home_of(cx.user)
    history = f"{home}/.bash_history"
    put(cx, f"{home}/.bash_profile", "export HOSTLAB_START=read\n")
    put(cx, history, OLD_HISTORY)
    put(cx, f"/tmp/old-history-{cx.user}", OLD_HISTORY)  # noqa: S108  # in the host
    cx.c.exec(["sh", "-c", "echo HOSTLAB-MOTD > /etc/motd"])
    problems: list[str] = []
    with Client(cx.c, cx.spec, cx.user, "shld", cx.options) as cl:
        s = cl.wait("prompt", at_prompt(cx.signs))
        if "HOSTLAB-MOTD" in s.text:
            problems.append("the message of the day was shown")
        for expression, want in (
            ("${HOSTLAB_START-unset}", "unset"),
            ("$PATH", IR_PATH),
            ("$(history | grep -c 'hostlab-ol[d]')", "3"),
        ):
            got = said(cl, expression)
            if got != want:
                problems.append(f"{expression} is {got!r}, want {want!r}")
        ended(cl)
    if not prefix_kept(cx, history, OLD_HISTORY):
        problems.append("the history file of the host does not start with its old bytes")
    if "HOSTLAB_START" not in cx.c.sh(f"cat {history}"):
        problems.append("the new lines are not in the history file")
    return problems


def check_no_history(cx: Ctx) -> list[str]:
    """`--no-history`: the history file keeps its bytes and its time, HISTFILE is gone, the lines of the host are in
    memory, one line says so."""
    history = f"{home_of(cx.user)}/.bash_history"
    put(cx, history, OLD_HISTORY)
    cx.c.exec(["touch", "-d", "2020-01-01 00:00:00", history])
    before = file_state(cx, history)
    banner = "shld: shell history is NOT written on this host (--no-history); logins and audit logs still are"
    problems: list[str] = []
    with Client(cx.c, cx.spec, cx.user, "shld", cx.options) as cl:
        s = cl.wait("prompt", at_prompt(cx.signs))
        if banner not in s.text:
            problems.append("the line that says the history is not written is missing")
        for expression, want in (("${HISTFILE-unset}", "unset"), ("$(history | grep -c 'hostlab-ol[d]')", "3")):
            got = said(cl, expression)
            if got != want:
                problems.append(f"{expression} is {got!r}, want {want!r}")
        cl.line("echo typed-in-the-session")
        ended(cl)
    after = file_state(cx, history)
    if after != before:
        problems.append(f"the history file changed: {before!r} then {after!r}")
    return problems


def check_tmux(cx: Ctx) -> list[str]:
    """`--tmux lab`: the first command is `tmux new-session -A -s lab`; detached, the shell of the tool is back, the
    session is on the host, and the client ends with the status that was typed. A session `labx` (whose name only
    begins with ours) is there first and changes nothing: the line says `new`. The second run says `existing`: an old
    tmux (centos7: 1.8) knows no `has-session -t =lab`, so the name is compared with the list of sessions."""
    problems: list[str] = []
    cx.c.sh("tmux new-session -d -s labx", user=cx.user)
    with Client(cx.c, cx.spec, cx.user, "shld", cx.options) as cl:
        cl.wait("tmux", lambda s: any(re.match(r"\[lab\] 0:", line) for line in s.lines))
        cl.line("echo in-tmux-$((6*7))")
        cl.wait("the shell of tmux", lambda s: "in-tmux-42" in s.lines)
        cl.type("\x02")
        cl.type("d")
        s = cl.wait("detached", lambda s: "[detached" in s.text and at_prompt(cx.signs)(s))
        line = "shld: tmux session lab (new): keeps running on this host until you end it"
        if line not in s.lines:
            problems.append(f"the line before tmux is missing: {shown(s)}")
        cl.line("tmux ls")
        cl.wait("session list", lambda s: any(x.startswith("lab: 1 windows") for x in s.lines))
        problems += check_exit7(cx, cl)
    with Client(cx.c, cx.spec, cx.user, "shld", cx.options) as cl:
        cl.wait("tmux again", lambda s: any(re.match(r"\[lab\] 0:", line) for line in s.lines))
        cl.type("\x02")
        cl.type("d")
        s = cl.wait("detached again", lambda s: "[detached" in s.text and at_prompt(cx.signs)(s))
        line = "shld: tmux session lab (existing): keeps running on this host until you end it"
        if line not in s.lines:
            problems.append(f"the second run does not say existing: {shown(s)}")
    return problems


def check_shsu(cx: Ctx, grant: bool = True) -> list[str]:
    """`shsu` on an account that may run anything without a password: the prompt of root, `exit 3` gives status 3, and
    the prompt of the account is back."""
    if grant:
        cx.c.sh("echo 'lab ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/hostlab && chmod 440 /etc/sudoers.d/hostlab")
    problems: list[str] = []
    with Client(cx.c, cx.spec, cx.user, "shld", cx.options) as cl:
        cl.wait("prompt", at_prompt(cx.signs))
        cl.line('shsu; echo "st=$?"')
        root = prompt_cells("root", cx.host, home_of(cx.user), cx.signs)
        s = cl.wait("prompt of root", lambda s: not prompt_problems(s, root))
        problems += prompt_problems(s, root)
        cl.line("exit 3")
        s = cl.wait("back", lambda s: "st=3" in s.lines and at_prompt(cx.signs)(s))
        problems += [f"after `exit`: {p}" for p in prompt_problems(s, cx.prompt())]
        cl.line("exit 0")
        cl.wait("end", lambda s: "client status" in s.text)
    return problems


# --- the start file of the host: how often `~/.bashrc` runs -----------------------------------------------------------

SLOW_RC_SECONDS = 2


def bashrc_runs(cx: Ctx, tool: str, options: tuple[str, ...] = (), binary: Path | None = None) -> list[str]:
    """The shell options (`$-`) of every run of `~/.bashrc` while `tool` opens a session and `exit` ends it."""
    path = f"/tmp/bashrc-runs-{cx.user}"  # noqa: S108  # in the host
    cx.c.sh(f"rm -f {path}; touch {path}; chmod 666 {path}")
    put(cx, f"{home_of(cx.user)}/.bashrc", f'echo "$-" >> {path}\n')
    with Client(cx.c, cx.spec, cx.user, tool, options, binary) as cl:
        if tool == "shld":
            cl.wait("prompt", at_prompt(cx.signs))
        else:
            cl.wait("login", lambda s: any(x.rstrip().endswith(("$", "#")) for x in s.lines))
        cl.line("exit 0")
        cl.wait("end of the client", lambda s: "client status" in s.text)
    return cx.c.sh(f"cat {path}").split()


def check_bashrc(cx: Ctx, binary: Path | None = None) -> list[str]:
    """The file of the host runs at most once more than with plain `ssh` (the login shell that `sshd` starts, which the
    tool cannot stop), and once with `--ir`."""
    plain = bashrc_runs(cx, "ssh")
    tool = bashrc_runs(cx, "shld", (), binary)
    ir = bashrc_runs(cx, "shld", ("--ir",), binary)
    problems: list[str] = []
    if not plain:
        problems.append("control failed: plain ssh did not run ~/.bashrc")
    if not tool:
        problems.append("control failed: the session of the tool did not run ~/.bashrc")
    if len(tool) > len(plain) + 1:
        problems.append(f"~/.bashrc ran {len(tool)} times {tool} against {len(plain)} {plain} with plain ssh")
    if len(ir) > 1:
        problems.append(f"~/.bashrc ran {len(ir)} times {ir} with --ir")
    return problems


def check_slow_bashrc(cx: Ctx, binary: Path | None = None) -> list[str]:
    """A `~/.bashrc` that takes 2 s and a command typed after 1 s: the prompt comes and the command runs. (The tool
    holds the keys for 5 s while it waits for the host: with the file run more than once the host answers too late, and
    the session is a plain one without the prompt of the tool.)"""
    put(cx, f"{home_of(cx.user)}/.bashrc", f"sleep {SLOW_RC_SECONDS}\n")
    problems: list[str] = []
    with Client(cx.c, cx.spec, cx.user, "shld", (), binary) as cl:
        time.sleep(1.0)
        cl.line("echo typed-$((6*7))")
        try:
            s = cl.wait("the typed command ran", lambda s: "typed-42" in s.lines and at_prompt(cx.signs)(s))
            problems += prompt_problems(s, cx.prompt())
        except screens.NotReached as exc:
            problems.append(
                f"the prompt or the typed command did not come; screen: {shown(exc.grid) if exc.grid else ''}"
            )
            return problems
        ended(cl)
    return problems


# --- the record of the session: the timeline (H1, H2) -----------------------------------------------------------------

HOST_TMP = "/tmp"  # noqa: S108  # in the host: the folder that the session goes to

# The one warning that a session in this lab has: the way in is `docker exec ... sshd -i`, so `SSH_CONNECTION` holds no
# address and the tool says that it ignored the connection mark. Every other warning is a fault of the record.
ALLOWED_WARNS = ("a connection mark with an address or port that does not fit was ignored",)
EXIT_TEXTS = ("exit 0", None)  # the shell is gone before bash 4.2 writes the line of `exit` into its history


@dataclass(frozen=True)
class Want:
    """One command of the timeline as the check expects it: text (None: `null`), status, the directory it began in."""

    text: str | None
    status: int | None
    cwd: str


def start_source_of(major: int, minor: int) -> str:
    """Where the start of a command comes from: the mark of `PS0` from bash 4.4, the first Enter below (bash 4.2)."""
    return "mark" if (major, minor) >= (4, 4) else "enter"


def timeline_problems(
    events: list[dict],
    wants: list[Want],
    start_source: str,
    exit_cwd: str,
    ahead: tuple[int, ...] = (),
    doubt: bool = False,
) -> list[str]:
    """What is wrong with the events of one session against `wants` (the commands that were typed, in order) and the
    `exit` that ends the session. Text, status, directory, order and start source of each command; the end and the
    seal; no warning but the ones of this lab. `ahead`: the commands (counted from 0) that were typed before their
    prompt: on a shell without `C` their start is `ahead`, not the Enter. `doubt`: the `exit` waited in the input of a
    shell without `C` when the session ended: it is not recorded (nothing is guessed at the end), and the timeline says
    `gap` with a cause."""
    problems: list[str] = []
    cmds = [e for e in events if e.get("type") == "cmd"]
    expected = [*wants] if doubt else [*wants, Want("exit 0", None, exit_cwd)]
    if len(cmds) != len(expected):
        return [f"{len(cmds)} commands in the record, want {len(expected)}: {[c.get('text') for c in cmds]}"]
    for i, (got, want) in enumerate(zip(cmds, expected, strict=True)):
        name = f"command {i + 1} ({want.text!r})"
        is_exit = i == len(wants) and not doubt
        if (got["text"] not in EXIT_TEXTS) if is_exit else (got["text"] != want.text):
            problems.append(f"{name}: text {got['text']!r}")
        if got["text_source"] != ("history" if got["text"] is not None else "none"):
            problems.append(f"{name}: text_source {got['text_source']!r} for text {got['text']!r}")
        if got["status"] != want.status:
            problems.append(f"{name}: status {got['status']!r}, want {want.status!r}")
        if got["cwd"] != want.cwd:
            problems.append(f"{name}: directory {got['cwd']!r}, want {want.cwd!r}")
        want_source = "ahead" if i in ahead and start_source == "enter" else start_source
        if got["start_source"] != want_source:
            problems.append(f"{name}: start_source {got['start_source']!r}, want {want_source!r}")
        if got["level"] != 0:
            problems.append(f"{name}: level {got['level']}")
        if got["end"] is not None and got["end"] < got["start"]:
            problems.append(f"{name}: ends at {got['end']} before it starts at {got['start']}")
    for before, after in itertools.pairwise(cmds):
        if not before["nr"] < after["nr"]:
            problems.append(f"the numbers of the commands do not rise: {before['nr']}, {after['nr']}")
        if not before["off"] <= after["off"]:
            problems.append(f"the places in stream.raw do not rise: {before['off']}, {after['off']}")
        if before["end"] is None or before["end"] > after["start"]:
            problems.append(f"command {before['nr']} ends at {before['end']}, the next starts at {after['start']}")
    if [e["n"] for e in events] != list(range(len(events))):
        problems.append(f"the numbers of the events are {[e['n'] for e in events]}")
    times = [e["t"] for e in events if "t" in e]
    if times != sorted(times):
        problems.append(f"the times of the events are not in the order of the lines: {times}")
    types = [e["type"] for e in events]
    if types[:1] != ["start"] or types[-2:] != ["end", "seal"] or types.count("end") != 1:
        problems.append(f"the record does not run from start to end and seal: {types}")
    end = next((e for e in events if e["type"] == "end"), {})
    timeline = end.get("timeline") or {}
    if doubt:
        if timeline.get("state") != "gap" or not timeline.get("cause") or end.get("commands") != len(cmds):
            problems.append(f"end: timeline {timeline!r}, commands {end.get('commands')!r}, want gap with a cause")
    elif end.get("timeline") != {"state": "full"} or end.get("commands") != len(cmds):
        problems.append(
            f"end: timeline {end.get('timeline')!r}, commands {end.get('commands')!r}, want full, {len(cmds)}"
        )
    problems += [f"warning: {e['text']!r}" for e in events if e["type"] == "warn" and e["text"] not in ALLOWED_WARNS]
    return problems


def read_events(directory: Path, wait: float = 20.0) -> list[dict]:
    """The lines of `events.jsonl` of a session, once its last line is the seal (the tool ends a moment after the
    client); whatever is there after `wait` seconds otherwise."""
    end = time.monotonic() + wait
    events: list[dict] = []
    while time.monotonic() < end:
        try:
            events = [json.loads(line) for line in (directory / "events.jsonl").read_text().splitlines() if line]
        except (OSError, ValueError):
            events = []
        if events and events[-1].get("type") == "seal":
            break
        time.sleep(0.1)
    return events


def typed_timeline(
    cx: Ctx,
    rc: str,
    steps: list[tuple[str, Callable[[screens.Screen], bool]]],
    first: Callable[[Client], None] | None = None,
) -> tuple[list[dict], list[str]]:
    """A session of the tool on this host with `rc` as `~/.bashrc`: `first` (a paste) runs at the first prompt, each
    step is a line to type and what to wait for before the next. Then `exit 0`. The events of the record of this
    session and the problems of the drive."""
    put(cx, f"{home_of(cx.user)}/.bashrc", rc)
    store = hostlab.store_of(cx.c.dir / "config")
    known = {p.name for p in store.iterdir()} if store.is_dir() else set()
    with Client(cx.c, cx.spec, cx.user, "shld", cx.options) as cl:
        cl.wait("prompt", at_prompt(cx.signs))
        if first:
            first(cl)
        for line, reached in steps:
            cl.line(line)
            cl.wait(f"after {line!r}", reached)
        ended(cl)
    new = sorted(p.name for p in store.iterdir() if p.name not in known) if store.is_dir() else []
    if len(new) != 1:
        return [], [f"{len(new)} new sessions in the store, want 1: {new}"]
    return read_events(store / new[0]), []


def printed(cx: Ctx, text: str, count: int) -> Callable[[screens.Screen], bool]:
    """The line `text` is on the screen `count` times, and the prompt is back."""
    return lambda s: s.lines.count(text) >= count and at_prompt(cx.signs)(s)


def bash_version(c: Container) -> tuple[int, int]:
    major, minor = (int(x) for x in c.sh("bash -c 'echo ${BASH_VERSINFO[0]} ${BASH_VERSINFO[1]}'").split()[:2])
    return major, minor


def bash_start_source(c: Container) -> str:
    return start_source_of(*bash_version(c))


def check_timeline(cx: Ctx, third: str = "false") -> list[str]:
    """H1: `echo`, `cd` and a command that fails (`third`: the control types another one, which does not fail). The
    record has the three with their text, status (0, 0, 1), directory (the home, the home, `/tmp`) and the start of the
    shell that this system has."""
    home = home_of(cx.user)
    steps = [
        ("echo tl-one", printed(cx, "tl-one", 1)),
        ("cd /tmp", lambda s: not prompt_problems(s, cx.prompt(HOST_TMP))),
        (
            third,
            lambda s: (
                at_prompt(cx.signs)(s) and not prompt_problems(s, cx.prompt(HOST_TMP, 1 if third == "false" else None))
            ),
        ),
    ]
    events, problems = typed_timeline(cx, "HISTCONTROL=\n", steps)
    wants = [Want("echo tl-one", 0, home), Want("cd /tmp", 0, home), Want("false", 1, HOST_TMP)]
    return problems + timeline_problems(events, wants, bash_start_source(cx.c), HOST_TMP)


def check_ignoreboth(cx: Ctx, set_it: bool = True) -> list[str]:
    """H2: with `HISTCONTROL=ignoreboth` the same command twice and one with a leading space are commands that ran, but
    their text is not in the history of the shell: `null`, never the text of the command before (`set_it` False: the
    control, a shell without the setting, gives the text of all three)."""
    home = home_of(cx.user)
    steps = [
        ("echo rep-one", printed(cx, "rep-one", 1)),
        ("echo rep-one", printed(cx, "rep-one", 2)),
        (" echo sp-one", printed(cx, "sp-one", 1)),
    ]
    rc = "HISTCONTROL=ignoreboth\n" if set_it else "HISTCONTROL=\n"
    events, problems = typed_timeline(cx, rc, steps)
    wants = [Want("echo rep-one", 0, home), Want(None, 0, home), Want(None, 0, home)]
    return problems + timeline_problems(events, wants, bash_start_source(cx.c), home)


def check_ahead(cx: Ctx, second: str = "echo ah-two") -> list[str]:
    """H3: two lines in ONE write (a paste), the second typed before its prompt. Both are in the record with their
    text, and the timeline is full. On bash before 4.4 the second starts as `ahead` (its start is not exact).
    `second`: what the control types (another text than the check wants)."""
    home = home_of(cx.user)
    steps = [("echo ah-one; sleep 1\r" + second, printed(cx, "ah-two", 1))]
    events, problems = typed_timeline(cx, "HISTCONTROL=\n", steps)
    wants = [Want("echo ah-one; sleep 1", 0, home), Want("echo ah-two", 0, home)]
    return problems + timeline_problems(events, wants, bash_start_source(cx.c), home, ahead=(1,))


def check_ahead_exit(cx: Ctx, second: str = "echo ah-two; sleep 2") -> list[str]:
    """H4: two lines in ONE write, and `exit 0` typed while the second runs. Three commands ran, and the record has
    three with the timeline full where `C` marks exist (bash 4.4 and later). Before that the `exit` waits in the input
    and nothing at the end says that it ran: two commands and a gap with its cause, never `full` with two (bash 4.2
    once said that). `second`: what the control types (another text than the check wants)."""
    home = home_of(cx.user)
    steps = [("echo ah-one; sleep 1\r" + second, lambda s: "ah-two" in s.lines)]
    events, problems = typed_timeline(cx, "HISTCONTROL=\n", steps)
    wants = [Want("echo ah-one; sleep 1", 0, home), Want("echo ah-two; sleep 2", 0, home)]
    old = bash_version(cx.c) < (4, 4)
    return problems + timeline_problems(events, wants, bash_start_source(cx.c), home, ahead=(1,), doubt=old)


def check_paste(cx: Ctx, fifth: str = "echo pa-5") -> list[str]:
    """H5: five lines pasted in one go and Enter, then one typed line: six commands in the record with their own text,
    and the timeline full. From bash 5.1 (bracketed paste) there is no prompt between the pasted lines: the first four
    have no status (the next line began before the shell said it). `fifth`: what the control pastes."""
    home = home_of(cx.user)
    lines = ["echo pa-1", "echo pa-2", "echo pa-3", "echo pa-4", fifth]

    def first(cl: Client) -> None:
        cl.pane.paste("\n".join(lines).encode())
        cl.type("\r")
        cl.wait("the paste has run", printed(cx, "pa-5", 1))

    events, problems = typed_timeline(cx, "HISTCONTROL=\n", [("echo pa-6", printed(cx, "pa-6", 1))], first)
    pasted = bash_version(cx.c) >= (5, 1)
    wants = [
        Want(t, None if pasted and i < 4 else 0, home) for i, t in enumerate(["echo pa-1", *lines[1:4], "echo pa-5"])
    ]
    wants.append(Want("echo pa-6", 0, home))
    # Before bash 5.1 the pasted lines are typed ahead: the shell reads each when its prompt is there (start `ahead`).
    ahead = () if pasted else (1, 2, 3, 4)
    return problems + timeline_problems(events, wants, bash_start_source(cx.c), home, ahead=ahead)


def check_paste_loop(cx: Ctx, body: str = "echo lp-$i") -> list[str]:
    """H6: a loop over three lines and a line after it, pasted in one go: two commands (the loop is one entry of the
    history), then one typed line. `body`: what the control pastes in the loop."""
    home = home_of(cx.user)

    def first(cl: Client) -> None:
        cl.pane.paste(f"for i in 1 2 3; do\n{body}\ndone\necho lp-after".encode())
        cl.type("\r")
        cl.wait("the paste has run", printed(cx, "lp-after", 1))

    events, problems = typed_timeline(cx, "HISTCONTROL=\n", [("echo lp-typed", printed(cx, "lp-typed", 1))], first)
    pasted = bash_version(cx.c) >= (5, 1)
    wants = [
        Want("for i in 1 2 3; do echo lp-$i; done", None if pasted else 0, home),
        Want("echo lp-after", 0, home),
        Want("echo lp-typed", 0, home),
    ]
    return problems + timeline_problems(events, wants, bash_start_source(cx.c), home)


def check_paste_abandoned(cx: Ctx, typed: str = "echo ab-3") -> list[str]:
    """H7: two lines pasted and no Enter at the end: Ctrl-C throws away what is on the line. From bash 5.1 (bracketed
    paste) that is both lines and the line typed after it is the only command; before, the first line has run already
    (its line feed is an Enter). The timeline is full. `typed`: what the control types."""
    home = home_of(cx.user)

    def first(cl: Client) -> None:
        cl.pane.paste(b"echo ab-1\necho ab-2")
        cl.wait("the paste is on the line", lambda s: "echo ab-2" in s.lines[cursor(s)[1]])
        cl.type("\x03")
        cl.wait("the prompt again", at_prompt(cx.signs))

    events, problems = typed_timeline(cx, "HISTCONTROL=\n", [(typed, printed(cx, "ab-3", 1))], first)
    wants = [Want("echo ab-3", 0, home)]
    if bash_version(cx.c) < (5, 1):
        wants.insert(0, Want("echo ab-1", 0, home))
    return problems + timeline_problems(events, wants, bash_start_source(cx.c), home)


# --- one host --------------------------------------------------------------------------------------------------------


def locale_problem(c: Container, spec: Spec) -> str:
    if not spec.lang:
        return ""
    charmap = c.sh(f"LANG={spec.lang} locale charmap 2>&1").strip()
    return "" if charmap == "UTF-8" else f"LANG={spec.lang} gives the charmap {charmap!r}, not UTF-8"


def check_host(
    spec: Spec, users: tuple[str, ...], mode: str, options: tuple[str, ...]
) -> dict[str, dict[str, list[str]]]:
    """user -> check -> problems, for one system. A failure of the set-up is a problem of every check of the user.
    `plain`: all checks, `shsu` for the account that may use `sudo`. `ir` and `no-history`: the checks of the session
    and `noexec`, and the check of the mode in place of `env` (the bash of the mode is not the bash of plain `ssh`).
    `tmux`: the shell of the session is the one of `tmux`: only the check of the mode."""
    result: dict[str, dict[str, list[str]]] = {}
    with Container(spec, WORK) as c:
        result_locale = locale_problem(c, spec)
        signs = ASCII if result_locale else UTF8
        for user in users:
            cx = Ctx(c, spec, user, "shld", options, signs)
            out: dict[str, list[str]] = {"locale": [result_locale] if result_locale else []}
            try:
                if mode == "tmux":
                    out["tmux"] = check_tmux(cx)
                else:
                    out |= run_session(cx, SESSION)
                    out["noexec"] = check_noexec(cx)
                    if mode == "plain":
                        out["env"] = check_env(cx)
                        if user == "lab":
                            out["shsu"] = check_shsu(cx)
                        out["bashrc"] = check_bashrc(cx)
                        out["slowrc"] = check_slow_bashrc(cx)
                        out["timeline"] = check_timeline(cx)
                        out["ignoreboth"] = check_ignoreboth(cx)
                        out["ahead"] = check_ahead(cx)
                        out["ahead-exit"] = check_ahead_exit(cx)
                        out["paste"] = check_paste(cx)
                        out["paste-loop"] = check_paste_loop(cx)
                        out["paste-abandoned"] = check_paste_abandoned(cx)
                    elif mode == "ir":
                        out["ir"] = check_ir(cx)
                    else:
                        out["no-history"] = check_no_history(cx)
            except Exception as exc:  # noqa: BLE001  a driver error is a red check, not a crash of the other hosts
                out["driver"] = [f"{type(exc).__name__}: {exc}"]
            result[user] = out
    return result


def check_plain_host(
    spec: Spec, users: tuple[str, ...], mode: str, options: tuple[str, ...]
) -> dict[str, dict[str, list[str]]]:
    """The system without bash. `plain` and `tmux`: one line of the tool (with `tmux`: ending in `tmux was not
    started`), a working plain session, `exit 7` comes back. `ir` and `no-history`: no session, one line that says why,
    client status 2."""
    result: dict[str, dict[str, list[str]]] = {}
    with Container(spec, WORK) as c:
        for user in users:
            problems: list[str] = []
            key = "plain"
            try:
                with Client(c, spec, user, "shld", options) as cl:
                    if mode in ("ir", "no-history"):
                        key = "refusal"
                        s = cl.wait("refusal", lambda s: "client status" in s.text)
                        text = "".join(s.lines)
                        want = f"shld: {options[0]} cannot be kept on this host: bash cannot be started"
                        if want not in text:
                            problems.append(f"the refusal is not on the screen: {shown(s)}")
                        if "client status 2" not in text:
                            problems.append(f"the status of the client is not 2: {shown(s)}")
                        result[user] = {key: problems}
                        continue
                    s = cl.wait("session", lambda s: any(line.rstrip().endswith(("$", "#")) for line in s.lines))
                    tool_lines = [line for line in s.lines if line.startswith("shld:")]
                    if len(tool_lines) != 1:
                        problems.append(f"want one line of the tool, got {tool_lines}")
                    if mode == "tmux" and not "".join(s.lines).count("; tmux was not started"):
                        problems.append(f"the line does not say that tmux was not started: {shown(s)}")
                    if "SHD" in s.text or "command not found" in s.text or "not found" in s.text:
                        problems.append(f"the start command is visible on the screen: {shown(s)}")
                    if any(sign in s.text for sign in ("❯", "╭", "╰")):
                        problems.append("a prompt of the tool on a host without bash")
                    cl.line("echo alive-$((6*7))")
                    cl.wait("alive", lambda s: "alive-42" in s.lines)
                    problems += check_exit7(Ctx(c, spec, user, "shld", options, UTF8), cl)
            except screens.NotReached as exc:
                problems.append(f"step {exc.step}: not reached; screen: {shown(exc.grid) if exc.grid else exc}")
            result[user] = {key: problems}
    return result


def check_one(
    spec: Spec, users: tuple[str, ...], mode: str, options: tuple[str, ...]
) -> dict[str, dict[str, list[str]]]:
    return (check_host if spec.bash else check_plain_host)(spec, users, mode, options)


# --- null controls -------------------------------------------------------------------------------------------------


def null_binary_without_norc() -> Path | None:
    """`shld` as it was before `--norc`: the trial start and the main start of bash read `~/.bashrc` on a system that
    builds bash with SSH_SOURCE_BASHRC. A copy of the tree in the work folder, built there; None if that fails."""
    tree = WORK / "null-norc"
    shutil.copytree(hostlab.REPO / "src", tree / "src", dirs_exist_ok=True)
    for name in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml"):
        shutil.copy2(hostlab.REPO / name, tree / name)
    source = tree / "src" / "bootstrap" / "mod.rs"
    text = source.read_text()
    if "bash --norc -c" not in text:
        return None
    source.write_text(text.replace("bash --norc -c", "bash -c"))
    env = {**os.environ, "CARGO_TARGET_DIR": str(tree / "target")}
    built = subprocess.run(["cargo", "build", "--locked"], cwd=tree, env=env, capture_output=True, timeout=900)
    binary = tree / "target" / "debug" / "shld"
    return binary if built.returncode == 0 and binary.exists() else None


def red(check: Callable[..., list[str]], *args: object) -> list[str]:
    """The problems of a check of a control; a state that is not reached is a problem too."""
    try:
        return check(*args)
    except screens.NotReached as exc:
        return [f"step {exc.step}: not reached"]


def controls() -> dict[str, list[str]]:
    """Stand-ins that must turn a check red. name -> problems (empty = the control FAILED to show the fault)."""
    out: dict[str, list[str]] = {}
    spec = HOSTS[CONTROL_HOST]
    with Container(spec, WORK) as c:
        cx = Ctx(c, spec, "lab", "ssh", (), UTF8)
        # plain ssh in place of the tool: its prompt is not ours
        with Client(c, spec, "lab", "ssh") as cl:
            cl.wait("login", lambda s: bool(s.text.strip()))
            s = cl.screen()
            out["prompt: plain ssh in place of the tool"] = prompt_problems(s, cx.prompt())
            cl.line("exit 0")
        shld = shld_cx = Ctx(c, spec, "lab", "shld", (), UTF8)
        # the tool's own shell, with one fault each, in place of the check's expectation
        with Client(c, spec, "lab", "shld") as cl:
            cl.wait("prompt", at_prompt(UTF8))
            out["status: no number where `1` is wanted"] = prompt_problems(cl.screen(), shld_cx.prompt(status=1))
            # Up is bound to the plain previous entry, as in a bash without the search keys
            cl.line("bind '\"\\e[A\": previous-history'; bind '\"\\eOA\": previous-history'")
            cl.wait("bound", lambda s: "previous-history" in s.text and at_prompt(UTF8)(s))
            out["history: Up without the search of the start of the line"] = red(check_history, shld_cx, cl)
            # the colour codes of the prompt are not marked as invisible: readline counts them as characters
            cl.line("PS1=$'\\e[0m\\e[0m\\e[0m\\e[0m\\e[0m\\e[0m\\e[0m\\e[0m\\e[0m\\e[0m\\e[0m\\e[0m\\e[0m\\e[0m╰─❯ '")
            cl.wait("ps1", lambda s: s.lines[cursor(s)[1]].startswith("╰─❯") and not cursor(s)[2])
            out["longline: colour codes counted as characters"] = red(check_longline, shld_cx, cl)
            cl.line("alias less=cat")
            time.sleep(0.5)
            out["fullscreen: a pager that does not take the screen"] = red(check_fullscreen, shld_cx, cl)
        with Client(c, spec, "lab", "shld") as cl:
            cl.wait("prompt", at_prompt(UTF8))
            out["exit7: another number"] = check_exit7(shld_cx, cl, typed=8)
        out["plain: a host with bash taken for one without"] = check_plain_host(spec, ("lab",), "plain", ())["lab"][
            "plain"
        ]
        # a variable more in the shell of the tool
        differences = comparison()[1]
        found = list(differences(dump_of(shld, "ssh"), dump_of(shld, "shld", before="export __shld_one_more=1")))
        expected = ['+ declare -x __shld_one_more="1"']
        out["env: one more variable in the shell of the tool"] = found if found == expected else []
        # a program among the builtins
        calls = exec_calls(shld, (*BUILTINS, "/bin/true"))
        out["noexec: /bin/true among the builtins"] = [f"started: {x}" for x in calls if "/bin/true" in x]
    # the checks of the modes against a session without the option, in a host of their own (they write files into it)
    with Container(spec, WORK) as c:
        bare = Ctx(c, spec, "lab", "shld", (), UTF8)
        out["ir: a session without --ir"] = red(check_ir, bare)
        out["no-history: a session without --no-history"] = red(check_no_history, bare)
        out["tmux: a session without --tmux"] = red(check_tmux, bare)
        out["shsu: sudo that asks for a password"] = red(check_shsu, bare, False)
        out["refusal: a host with bash taken for one that refuses --ir"] = check_plain_host(
            spec, ("lab",), "ir", ("--ir",)
        )["lab"]["refusal"]
        # a tool whose bash reads ~/.bashrc for its own start (no `--norc`)
        old = null_binary_without_norc()
        out["bashrc: a start of bash without --norc"] = red(check_bashrc, bare, old) if old else []
        out["slowrc: a start of bash without --norc"] = red(check_slow_bashrc, bare, old) if old else []
        out["timeline: a third command that does not fail"] = red(check_timeline, bare, "true")
        out["ignoreboth: a shell without the setting"] = red(check_ignoreboth, bare, False)
        out["ahead: another text of the second line"] = red(check_ahead, bare, "echo ah-two; :")
        out["ahead-exit: another text of the second line"] = red(check_ahead_exit, bare, "echo ah-two; sleep 2; :")
        out["paste: another text of the fifth line"] = red(check_paste, bare, "echo pa-5; :")
        out["paste-loop: another body of the loop"] = red(check_paste_loop, bare, "echo lp-$i; :")
        out["paste-abandoned: another typed line"] = red(check_paste_abandoned, bare, "echo ab-3; :")
    return out


# --- the table ------------------------------------------------------------------------------------------------------


def table(mode: str, rows: dict[str, dict[str, dict[str, list[str]]]]) -> tuple[str, int]:
    """The text of the table and the number of red cells."""
    names = [*CHECKS, "plain", "refusal", "driver"]
    shown_names = [n for n in names if any(n in per for users in rows.values() for per in users.values())]
    lines = [f"mode {mode}", "{:<12} {:<5} ".format("host", "user") + " ".join(f"{n:<10}" for n in shown_names)]
    red = 0
    notes: list[str] = []
    for host in sorted(rows):
        for user, per in rows[host].items():
            cells = []
            for n in shown_names:
                if n not in per:
                    cells.append(f"{'-':<10}")
                elif per[n]:
                    red += 1
                    cells.append(f"{'RED':<10}")
                    notes += [f"  {host}/{user}/{n}: {p}" for p in per[n][:4]]
                else:
                    cells.append(f"{'ok':<10}")
            lines.append(f"{host:<12} {user:<5} " + " ".join(cells))
    return "\n".join([*lines, *notes]), red


def build(names: list[str]) -> int:
    code = 0
    WORK.mkdir(parents=True, exist_ok=True)
    for name in names:
        spec = HOSTS[name]
        rc = hostlab.build_image(spec, WORK / f"build-{name}.log")
        print(f"build {name}: {'ok' if rc == 0 else f'exit {rc}'}", flush=True)
        code |= rc
    return code


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="hosts.py")
    ap.add_argument("--build", action="store_true", help="build the missing images first (uses the network)")
    ap.add_argument("--hosts", default=",".join(HOSTS))
    ap.add_argument("--users", default=",".join(USERS))
    ap.add_argument("--modes", default=",".join(MODES), help="the modes of hostlab.MODES to run")
    ap.add_argument("--parallel", type=int, default=DEFAULT_PARALLEL)
    ap.add_argument("--no-controls", action="store_true")
    ap.add_argument("--build-only", action="store_true", help="build the missing images, then stop")
    args = ap.parse_args(argv)
    hostlab.exit_on_signals()
    names = [n for n in args.hosts.split(",") if n]
    unknown = [n for n in names if n not in HOSTS]
    if unknown:
        print(f"hosts.py: unknown host {unknown}; known: {', '.join(HOSTS)}", file=sys.stderr)
        return 2
    users = tuple(u for u in args.users.split(",") if u)
    WORK.mkdir(parents=True, exist_ok=True)
    if args.build or args.build_only:
        missing = [n for n in names if not hostlab.image_exists(HOSTS[n])]
        if build(missing):
            return 1
        if args.build_only:
            print(f"hosts.py: {len(names)} images are there")
            return 0
    missing = [n for n in names if not hostlab.image_exists(HOSTS[n])]
    if missing:
        print(f"hosts.py: no image for {missing}; run with --build", file=sys.stderr)
        return 2
    code = 0
    wanted = [m for m in args.modes.split(",") if m]
    if [m for m in wanted if m not in MODES]:
        print(f"hosts.py: unknown mode in {wanted}; known: {', '.join(MODES)}", file=sys.stderr)
        return 2
    for mode, (options, _expected) in MODES.items():
        if mode not in wanted:
            continue
        # the other modes run on the systems of MODE_HOSTS only, and only where the caller asked for them
        on = [n for n in names if mode == "plain" or n in MODE_HOSTS]
        with ThreadPoolExecutor(max_workers=args.parallel) as pool:
            futures = {n: pool.submit(check_one, HOSTS[n], users, mode, options) for n in on}
            rows = {n: f.result() for n, f in futures.items()}
        text, red = table(mode, rows)
        print(text, flush=True)
        code |= 1 if red else 0
    if not args.no_controls:
        print("null controls (each must be red):")
        for name, problems in controls().items():
            verdict = str(problems[:1]) if problems else "the control did not show the fault"
            print(f"  {'ok ' if problems else 'FAIL'} {name}: {verdict}")
            code |= 0 if problems else 1
    print("hosts.py:", "all right" if code == 0 else "RED")
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
