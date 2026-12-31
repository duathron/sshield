"""H1 (and the part of H2 without the login shell): `shld` on eight real Linux systems, and one without bash.
Python 3.12+, standard library only; needs docker, tmux and the images of lab/hostimage (`--build`).

    python3 lab/hosts.py [--build] [--hosts NAME,...] [--users lab,root] [--parallel N] [--no-controls]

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
import re
import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import hostlab
import screens
from hostlab import HOSTS, MODES, Container, Spec

USERS = ("lab", "root")
CONTROL_HOST = "debian13"
DEFAULT_PARALLEL = 5
WORK = hostlab.work_dir()
CHECKS = ("locale", "prompt", "status", "history", "longline", "fullscreen", "env", "noexec", "exit7")
BUILTINS = ("true", "false", ":", "pwd", "cd /", "cd", "echo x", "type cd", "printf y", "test -d /")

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
    if the prompt did not come."""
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


# --- one host --------------------------------------------------------------------------------------------------------


def locale_problem(c: Container, spec: Spec) -> str:
    if not spec.lang:
        return ""
    charmap = c.sh(f"LANG={spec.lang} locale charmap 2>&1").strip()
    return "" if charmap == "UTF-8" else f"LANG={spec.lang} gives the charmap {charmap!r}, not UTF-8"


def check_host(spec: Spec, users: tuple[str, ...], options: tuple[str, ...]) -> dict[str, dict[str, list[str]]]:
    """user -> check -> problems, for one system. A failure of the set-up is a problem of every check of the user."""
    result: dict[str, dict[str, list[str]]] = {}
    with Container(spec, WORK) as c:
        result_locale = locale_problem(c, spec)
        signs = ASCII if result_locale else UTF8
        for user in users:
            cx = Ctx(c, spec, user, "shld", options, signs)
            out: dict[str, list[str]] = {"locale": [result_locale] if result_locale else []}
            try:
                out |= run_session(cx, ("prompt", "status", "history", "longline", "fullscreen", "exit7"))
                out["env"] = check_env(cx)
                out["noexec"] = check_noexec(cx)
            except Exception as exc:  # noqa: BLE001  a driver error is a red check, not a crash of the other hosts
                out["driver"] = [f"{type(exc).__name__}: {exc}"]
            result[user] = out
    return result


def check_plain_host(spec: Spec, users: tuple[str, ...], options: tuple[str, ...]) -> dict[str, dict[str, list[str]]]:
    """The system without bash: one line of the tool, a working plain session, `exit 7` comes back."""
    result: dict[str, dict[str, list[str]]] = {}
    with Container(spec, WORK) as c:
        for user in users:
            problems: list[str] = []
            try:
                with Client(c, spec, user, "shld", options) as cl:
                    s = cl.wait("session", lambda s: any(line.rstrip().endswith(("$", "#")) for line in s.lines))
                    tool_lines = [line for line in s.lines if line.startswith("shld:")]
                    if len(tool_lines) != 1:
                        problems.append(f"want one line of the tool, got {tool_lines}")
                    if "SHD" in s.text or "command not found" in s.text or "not found" in s.text:
                        problems.append(f"the start command is visible on the screen: {shown(s)}")
                    if any(sign in s.text for sign in ("❯", "╭", "╰")):
                        problems.append("a prompt of the tool on a host without bash")
                    cl.line("echo alive-$((6*7))")
                    cl.wait("alive", lambda s: "alive-42" in s.lines)
                    problems += check_exit7(Ctx(c, spec, user, "shld", options, UTF8), cl)
            except screens.NotReached as exc:
                problems.append(f"step {exc.step}: not reached; screen: {shown(exc.grid) if exc.grid else exc}")
            result[user] = {"plain": problems}
    return result


def check_one(spec: Spec, users: tuple[str, ...], options: tuple[str, ...]) -> dict[str, dict[str, list[str]]]:
    return (check_host if spec.bash else check_plain_host)(spec, users, options)


# --- null controls -------------------------------------------------------------------------------------------------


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
        out["plain: a host with bash taken for one without"] = check_plain_host(spec, ("lab",), ())["lab"]["plain"]
        # a variable more in the shell of the tool
        differences = comparison()[1]
        found = list(differences(dump_of(shld, "ssh"), dump_of(shld, "shld", before="export __shld_one_more=1")))
        expected = ['+ declare -x __shld_one_more="1"']
        out["env: one more variable in the shell of the tool"] = found if found == expected else []
        # a program among the builtins
        calls = exec_calls(shld, (*BUILTINS, "/bin/true"))
        out["noexec: /bin/true among the builtins"] = [f"started: {x}" for x in calls if "/bin/true" in x]
    return out


# --- the table ------------------------------------------------------------------------------------------------------


def table(mode: str, rows: dict[str, dict[str, dict[str, list[str]]]]) -> tuple[str, int]:
    """The text of the table and the number of red cells."""
    names = [*CHECKS, "plain", "driver"]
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
    for mode, (options, _expected) in MODES.items():
        with ThreadPoolExecutor(max_workers=args.parallel) as pool:
            futures = {n: pool.submit(check_one, HOSTS[n], users, options) for n in names}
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
