"""Screen comparison (spec row J3): a session through the target must look like one through plain `ssh`.
Python 3.12+, standard library only.

    python3 lab/screens.py --server inetd|loopback --target ssh|ssh-forced|shld|shld-forced|fault:NAME [--only NAME ...]

Each scenario runs the same steps twice, with `ssh-forced` (the reference) and with the target, each against a lab of
its own with the same remote shell. The client runs in a pane of a private tmux server (100x30), which is the
independent terminal emulator: after every step all cells and the cursor are compared. The scenario `kitty` uses
`term.Terminal` instead and compares the bytes of both directions (tmux may not answer the Kitty query).

A step is done when its state is reached and the screen has not changed for SETTLE seconds. The reference not reaching
it is a driver error; the target not reaching it is a difference. Exit 0: all equal; 1: a difference; 2: driver error
or time limit. Every scenario runs in a process of its own, at most PARALLEL at once.

`fault:NAME` (FAULTS) is the null control: a relay around `ssh` with one deliberate fault, which must turn red.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import os
import pty
import re
import secrets
import select
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import termios
import time
import tty
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from cases import PROMPT, REMOTE_COMMAND, TARGETS, Target, lookup_target
from server import HOST, Lab, lab
from term import Terminal

SCRIPT = Path(__file__).resolve()
REFERENCE = "ssh-forced"
COLS, ROWS = 100, 30
SETTLE = 0.5  # seconds without a change before a screen counts
STEP_SECONDS = 20.0
SCENARIO_SECONDS = 90  # both sides of one scenario
PARALLEL = 3
FAULTS = ("swap", "drop-paste", "eat-query")
PASTE_BYTES = 100 * 1024
PASTE = "".join(f"{i:06d} the quick brown fox jumps over the lazy dog\n" for i in range(3000)).encode()[:PASTE_BYTES]
PASTE_DROP_AT = 5000  # `drop-paste`: this byte of the paste is left out
QUERY = b"\x1b[?u"  # Kitty keyboard protocol: which flags are on?
KEYS = "\x1b[97;5u\x1b[27u\x1b[13;2u\x1b[57399u."  # Ctrl-A, Esc, Shift-Enter, keypad 0 as Kitty sends them
REPLY_OFF, REPLY_ON = "\x1b[?0u", "\x1b[?1u"

# ---------------------------------------------------------------- programs on the lab side

TOP_PY = r"""
import os, sys, termios, tty
def frame(n):
    o = ["\x1b[H"]
    o.append(f"top - 12:00:{n:02d} up 1 day,  load average: 0.{n}0, 0.10, 0.05\x1b[K\r\n")
    o.append(f"Tasks: \x1b[1m{40 + n}\x1b[m total, alpha\x1b[K\r\n\r\n")
    o.append("\x1b[7m  PID USER      %CPU %MEM COMMAND" + " " * 40 + "\x1b[m\r\n")
    for i in range(12):
        hot = "\x1b[1;32m" if i == n % 12 else ""
        o.append(f"{hot}{100 + i:5d} lab      {(i * 7 + n * 3) % 100:5.1f}  0.{i % 10}  worker-{i}\x1b[m\x1b[K\r\n")
    # partial redraws by cursor movement, as `top` does them
    o.append(f"\x1b[2;60Hrefresh {n}\x1b[8;40H\x1b[33m<{'#' * n}>\x1b[m\x1b[12;45Hmoved{n}\x1b[3A\x1b[5Dup\x1b[2B!")
    o.append(f"\x1b[20;1H\x1b[Jend of frame {n}")
    sys.stdout.write("".join(o))
    sys.stdout.flush()
old = termios.tcgetattr(0)
tty.setcbreak(0)
sys.stdout.write("\x1b[?1049h\x1b[?25l\x1b[2J")
n = 1
try:
    frame(n)
    while os.read(0, 1) != b"q":
        n += 1
        frame(n)
finally:
    sys.stdout.write("\x1b[?25h\x1b[?1049l")
    sys.stdout.flush()
    termios.tcsetattr(0, termios.TCSADRAIN, old)
"""

PASTE_PY = r"""
import hashlib, os, sys, termios, tty
old = termios.tcgetattr(0)
tty.setraw(0)
data = b""
try:
    os.write(1, b"\x1b[?2004hpaste ready\r\n")
    while not data.endswith(b"\x1b[201~"):
        data += os.read(0, 65536)
finally:
    os.write(1, b"\x1b[?2004l")
    termios.tcsetattr(0, termios.TCSADRAIN, old)
body = data.removeprefix(b"\x1b[200~").removesuffix(b"\x1b[201~")
print("bracketed", data.startswith(b"\x1b[200~"))
print("length", len(body), "sha256", hashlib.sha256(body).hexdigest())
"""

KITTY_PY = r"""
import os, select, termios, tty
def read_until(end):
    got = b""
    while not got.endswith(end) and select.select([0], [], [], 25)[0]:
        got += os.read(0, 1)
    return got
old = termios.tcgetattr(0)
tty.setraw(0)
got = b""
try:
    os.write(1, b"<<KB>>\x1b[?u")
    got += read_until(b"u")
    os.write(1, b"\x1b[>1u\x1b[?u")
    got += read_until(b"u")
    os.write(1, b"<<KEYS>>")
    got += read_until(b".")
    os.write(1, b"\x1b[<u<<KE>>")
finally:
    termios.tcsetattr(0, termios.TCSADRAIN, old)
    with open("got.bin", "wb") as f:
        f.write(got)
"""

TMUX_CONF = """set -g status-left '[in] '
set -g status-right ''
set -g window-status-format '#I'
set -g window-status-current-format '#I*'
set -g default-shell /bin/sh
set -g default-command "PS1='remote-bash# ' BASH_SILENCE_DEPRECATION_WARNING=1 exec bash --norc --noprofile -i"
set -g default-terminal screen
set -sg escape-time 50
"""


def lab_files(made: Lab) -> None:
    """What the scenarios need on the lab side (the same machine). `env.sh` keeps every program away from the files
    of the real user and ends with a cleared screen, so that the lab path typed before it is gone."""
    d = made.dir
    dirs = {str(Path(p).parent) for p in (shutil.which(t) for t in ("vim", "less", "tmux")) if p}
    path = ":".join([*sorted(dirs), "/usr/bin", "/bin"])
    utf8 = "en_US.UTF-8" if sys.platform == "darwin" else "C.UTF-8"
    env = [
        f"cd {shlex.quote(str(d))}",
        f"export HOME={shlex.quote(str(d))} TMUX_TMPDIR={shlex.quote(str(d))} PATH={shlex.quote(path)}",
        f"export HISTFILE= LESSHISTFILE=- LESSKEY=/dev/null LESSKEYIN=/dev/null LANG={utf8} PS1='remote-bash# '",
        "unset LESS LESSOPEN LESSCLOSE VIMINIT EXINIT TMUX PROMPT_COMMAND LC_ALL LC_CTYPE",
        f'py() {{ {shlex.quote(sys.executable)} "$@"; }}',
        'itmux() { tmux -u -L inner -f tmux.conf "$@"; }',
        "printf '\\033[H\\033[2J\\033[3Jlab ready\\n'",
    ]
    (d / "env.sh").write_text("\n".join(env) + "\n")
    lines = "".join(f"line {i:03d} alpha beta gamma\n" for i in range(1, 301))
    (d / "text.txt").write_text(lines)
    (d / "long.txt").write_text(lines)
    for name, content in (("top.py", TOP_PY), ("paste.py", PASTE_PY), ("kitty.py", KITTY_PY), ("tmux.conf", TMUX_CONF)):
        (d / name).write_text(content)


# ---------------------------------------------------------------- the grid

Cell = tuple[str, tuple[str, ...]]
BLANK: Cell = (" ", ())
_SEQ = re.compile(r"\x1b\[([0-9;:]*)m|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|([\x0e\x0f])|(.)", re.S)
# SGR parameter -> the attribute group it sets or clears
_GROUPS = {1: "b", 2: "d", 3: "i", 4: "u", 5: "bl", 7: "r", 8: "h", 9: "s", 53: "o"}
_CLEAR = {22: ("b", "d"), 23: ("i",), 24: ("u",), 25: ("bl",), 27: ("r",), 28: ("h",), 29: ("s",), 55: ("o",)}
_CLEAR |= {39: ("fg",), 49: ("bg",), 59: ("us",)}


def _sgr(state: dict[str, str], params: str) -> None:
    todo = params.split(";")
    while todo:
        word = todo.pop(0)
        head = int(word.split(":")[0] or 0)
        if head == 0:
            state.clear()
        elif head in (38, 48, 58):
            key = {38: "fg", 48: "bg", 58: "us"}[head]
            if ":" in word:
                state[key] = word
            else:
                n = 2 if todo[0] == "5" else 4
                state[key] = ";".join([word, *todo[:n]])
                del todo[:n]
        elif head in _GROUPS:
            state[_GROUPS[head]] = word
        elif head in _CLEAR:
            for key in _CLEAR[head]:
                state.pop(key, None)
        elif 30 <= head <= 37 or 90 <= head <= 97:
            state["fg"] = word
        elif 40 <= head <= 47 or 100 <= head <= 107:
            state["bg"] = word
        else:
            raise ValueError(f"unknown SGR parameter {word!r}")


def parse_cells(captured: list[str], cols: int) -> list[list[Cell]]:
    """`capture-pane -e` output as cells. The attributes carry over from line to line, as tmux writes them. A cell
    never written and a space without attributes are the same thing on a screen."""
    state: dict[str, str] = {}
    charset = ""
    rows = []
    for line in captured:
        row: list[Cell] = []
        for m in _SEQ.finditer(line):
            if m[1] is not None:
                _sgr(state, m[1])
            elif m[2]:
                charset = "acs" if m[2] == "\x0e" else ""
            elif m[3]:
                attrs = tuple(f"{k}={v}" for k, v in sorted(state.items()))
                row.append((m[3], attrs + ((charset,) if charset else ())))
        rows.append(row + [BLANK] * (cols - len(row)))
    return rows


@dataclass(frozen=True)
class Screen:
    cells: list[list[Cell]]
    cursor: str  # "x y visible alternate"

    @property
    def lines(self) -> list[str]:
        return ["".join(c for c, _ in row).rstrip() for row in self.cells]

    @property
    def text(self) -> str:
        return "\n".join(self.lines)


def accepted_row(step: str, target: str, ref: list[Cell]) -> list[Cell] | None:
    """The one accepted difference (product decision): at the step `exit`, `shld` may say `Shared connection to HOST
    closed.` where plain `ssh` says `Connection to HOST closed.`; this is the row it may then show, else None."""
    line = "".join(char for char, _ in ref).rstrip()
    if step != "exit" or target != "shld" or not re.fullmatch(r"Connection to \S+ closed\.", line):
        return None
    # "Shared c" takes the attributes of the "C" it replaces; every other cell of the reference's row stays.
    return ([(char, ref[0][1]) for char in "Shared c"] + ref[1:])[: len(ref)]


SESSION_LINE = re.compile(r"shld  \S+  case \S+  (recording|not recorded \(--no-record\))")
RECEIPT_START = re.compile(r"shld {5}\S+  \d\d:\d\d:\d\d  .*")
CLIENT_STATUS = re.compile(r"client status \d+")


def without_lines_of_shld(step: str, target: str, got: Screen) -> Screen:
    """The second accepted difference (product decision): `shld` prints its own lines, which plain `ssh` does not. At
    the step `login` it is one line before the session (host, case, whether it is recorded); at the step `exit` it is
    the receipt, from its first line (`shld`, user, duration) up to the line of the client status that the lab prints
    after the client ends. Everything after those lines stands lower by their number. The screen without them, with
    their rows given back at the bottom and the cursor higher by their number, is what the reference is compared with.
    A first row or a receipt that does not look like that stays as it is, and so stays a difference."""
    lines = got.lines
    if target != "shld" or not lines:
        return got
    if step == "login" and SESSION_LINE.fullmatch(lines[0]):
        first, end = 0, 1
    elif step == "exit":
        starts = [n for n, line in enumerate(lines) if RECEIPT_START.fullmatch(line)]
        ends = [n for n, line in enumerate(lines) if CLIENT_STATUS.fullmatch(line)]
        if len(starts) != 1 or len(ends) != 1 or ends[0] <= starts[0]:
            return got
        first, end = starts[0], ends[0]
    else:
        return got
    x, y, *rest = got.cursor.split(" ")
    blank = [(" ", ())] * len(got.cells[0])
    cells = got.cells[:first] + got.cells[end:] + [blank] * (end - first)
    return Screen(cells, " ".join([x, str(int(y) - (end - first)), *rest]))


def differences(step: str, ref: Screen, got: Screen, target: str = "") -> list[str]:
    got = without_lines_of_shld(step, target, got)
    out = []
    if len(ref.cells) != len(got.cells):
        out.append(f"step {step}: {len(ref.cells)} rows in the reference, {len(got.cells)} in the target")
    for n, (a, b) in enumerate(zip(ref.cells, got.cells, strict=False)):
        if a != b and b != accepted_row(step, target, a):
            col = next((i for i, (x, y) in enumerate(zip(a, b, strict=False)) if x != y), min(len(a), len(b)))
            out.append(f"step {step}: row {n}, first at column {col}: {a[col : col + 1]} != {b[col : col + 1]}")
            out.append(f"  reference |{ref.lines[n]}|")
            out.append(f"  target    |{got.lines[n]}|")
    if ref.cursor != got.cursor:
        out.append(f"step {step}: cursor (x y visible alternate) reference {ref.cursor}, target {got.cursor}")
    return out


class NotReached(Exception):
    def __init__(self, step: str, screen: str, grid: Screen | None = None) -> None:
        super().__init__(f"step {step}: state not reached; screen:\n{screen}")
        self.step = step
        self.grid = grid


class Pane:
    """The client in the only pane of a tmux server of our own, ended with `kill-server` on exactly that server."""

    def __init__(self, home: Path, command: str) -> None:
        utf8 = "en_US.UTF-8" if sys.platform == "darwin" else "C.UTF-8"
        self.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), "LANG": utf8}
        self.env |= {"TERM": "xterm-256color", "SHELL": "/bin/sh", "TMUX_TMPDIR": str(home)}
        self.home = home
        self.base = [str(shutil.which("tmux")), "-u", "-L", f"screens-{os.getpid()}-{secrets.token_hex(3)}"]
        self.base += ["-f", "/dev/null"]
        line = f'env TERM=xterm-256color {command}; echo "client status $?"; exec sleep 600'
        self.tmux("new-session", "-d", "-s", "s", "-x", str(COLS), "-y", str(ROWS), line)

    def tmux(self, *args: str) -> str:
        done = subprocess.run(
            [*self.base, *args], env=self.env, capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL
        )
        if done.returncode:
            raise RuntimeError(f"tmux {args[0]} failed: {done.stderr.strip()}")
        return done.stdout

    def screen(self) -> Screen:
        fmt = "#{pane_width} #{cursor_x} #{cursor_y} #{cursor_flag} #{alternate_on}"
        # one call, so that cursor and cells are of the same moment
        out = self.tmux("display-message", "-p", "-t", "s", fmt, ";", "capture-pane", "-p", "-e", "-N", "-t", "s")
        head, *lines = out.removesuffix("\n").split("\n")
        width, cursor = head.split(" ", 1)
        return Screen(parse_cells(lines, int(width)), cursor)

    def send(self, text: str) -> None:
        self.tmux("send-keys", "-t", "s", "-l", "--", text)

    def resize(self, cols: int, rows: int) -> None:
        self.tmux("resize-window", "-t", "s", "-x", str(cols), "-y", str(rows))

    def paste(self, data: bytes) -> None:
        (self.home / "paste.bin").write_bytes(data)
        self.tmux("load-buffer", "-b", "p", str(self.home / "paste.bin"))
        self.tmux("paste-buffer", "-p", "-r", "-d", "-b", "p", "-t", "s")

    def wait(self, step: str, reached: Callable[[Screen], bool]) -> Screen:
        end = time.monotonic() + STEP_SECONDS
        last, since = self.screen(), time.monotonic()
        while True:
            time.sleep(0.05)
            now = self.screen()
            if now != last:
                last, since = now, time.monotonic()
            elif time.monotonic() - since >= SETTLE and reached(now):
                return now
            if time.monotonic() >= end:
                raise NotReached(step, now.text.rstrip(), now)

    def close(self) -> None:
        subprocess.run([*self.base, "kill-server"], env=self.env, capture_output=True, timeout=10)


# ---------------------------------------------------------------- the scenarios


@dataclass(frozen=True)
class Step:
    name: str
    act: Callable[[Pane, Lab], None]
    reached: Callable[[Screen], bool]  # must be false before `act`


def typed(text: str) -> Callable[[Pane, Lab], None]:
    return lambda pane, _lab: pane.send(text)


def has(*texts: str) -> Callable[[Screen], bool]:
    return lambda s: all(t in s.text for t in texts)


def at_prompt(s: Screen) -> bool:
    x, y, *_ = s.cursor.split()
    return s.lines[int(y)] == "remote-bash#" and x == "13"


def cursor_on(x: int, y: int, start: str) -> Callable[[Screen], bool]:
    return lambda s: s.cursor.startswith(f"{x} {y} ") and s.lines[y].startswith(start)


SETUP = Step(
    "setup",
    lambda pane, made: pane.send(f". {shlex.quote(str(made.dir / 'env.sh'))}\r"),
    lambda s: at_prompt(s) and s.text.strip() == "lab ready\nremote-bash#",
)
EXIT = Step("exit", typed("exit\r"), has("client status 0"))

VIM = (
    Step("open", typed("vim -u NONE -N -n -i NONE text.txt\r"), has("line 001 alpha", '"text.txt"')),
    Step("move", typed("10G5l"), cursor_on(5, 9, "line 010")),
    Step("insert", typed("iINSERTED "), has("INSERTED", "-- INSERT --")),
    Step("escape", typed("\x1b"), lambda s: "INSERTED" in s.text and "-- INSERT --" not in s.text),
    Step("search", typed("/line 150\r"), lambda s: any(ln.startswith("line 150") for ln in s.lines)),
    Step("quit", typed(":q!\r"), at_prompt),
)
LESS = (
    Step("open", typed("less long.txt\r"), has("line 001 alpha", "long.txt")),
    Step("page down", typed(" "), lambda s: s.lines[0].startswith("line 030")),
    Step("search", typed("/line 200\r"), lambda s: s.lines[0].startswith("line 200")),
    # wider and taller: only `less` can fill the new rows
    Step("resize", lambda pane, _lab: pane.resize(110, 40), lambda s: len(s.cells) == 40 and "line 238" in s.text),
    Step("quit", typed("q"), lambda s: any(ln == "remote-bash#" for ln in s.lines) and "line 238" not in s.text),
)
TOP = (
    Step("start", typed("py top.py\r"), has("end of frame 1")),
    Step("redraw 2", typed("n"), has("end of frame 2")),
    Step("redraw 3", typed("n"), has("end of frame 3")),
    Step("redraw 4", typed("n"), has("end of frame 4")),
    Step("quit", typed("q"), lambda s: at_prompt(s) and "end of frame" not in s.text),
)
TMUX = (
    Step("start", typed("itmux new-session\r"), has("[in] 0*", "remote-bash#")),
    Step("split", typed("\x02%"), lambda s: "│" in s.text and s.text.count("remote-bash#") == 2),
    Step("right pane", typed("echo right-$((40+2))\r"), has("right-42")),
    Step("switch", typed("\x02o"), lambda s: int(s.cursor.split()[0]) < 50),
    Step("left pane", typed("echo left-$((50+5))\r"), has("left-55")),
    Step("close left", typed("exit\r"), lambda s: "│" not in s.text and "right-42" in s.text),
    Step("close last", typed("exit\r"), lambda s: "[exited]" in s.text and at_prompt(s)),
)
PASTE_STEPS = (
    Step("start", typed("py paste.py\r"), has("paste ready")),
    Step("paste", lambda pane, _lab: pane.paste(PASTE), lambda s: bool(re.search(r"sha256 [0-9a-f]{64}", s.text))),
)
PASTE_EXPECTED = f"length {len(PASTE)} sha256 {hashlib.sha256(PASTE).hexdigest()}"
GRID = {"vim": VIM, "less": LESS, "top": TOP, "tmux": TMUX, "paste": PASTE_STEPS}
SCENARIOS = (*GRID, "kitty")


def run_grid(name: str, target: Target, made: Lab, seen: list[tuple[str, Screen]]) -> None:
    """Run the steps of one scenario; `seen` gets the screen after each."""
    home = Path(tempfile.mkdtemp(prefix="shs-", dir="/tmp"))  # noqa: S108  # short path for the tmux socket
    pane = None
    try:
        pane = Pane(home, target.command(made.config))
        seen.append(("login", pane.wait("login", at_prompt)))
        for step in (SETUP, *GRID[name], EXIT):
            if step.reached(pane.screen()):
                raise RuntimeError(f"step {step.name}: its state holds before the step; the step proves nothing")
            step.act(pane, made)
            seen.append((step.name, pane.wait(step.name, step.reached)))
    finally:
        try:
            if pane is not None:
                pane.close()
        finally:
            inner = made.dir / f"tmux-{os.getuid()}" / "inner"
            if inner.exists():  # the tmux server inside the session is a daemon: end it if a step failed
                subprocess.run(["tmux", "-S", str(inner), "kill-server"], capture_output=True, timeout=10)
            shutil.rmtree(home, ignore_errors=True)


class RawTerminal(Terminal):
    """`Terminal` that also keeps the bytes as they came."""

    def __init__(self, home: Path) -> None:
        self.raw = b""
        super().__init__(home, rows=ROWS, cols=COLS)

    def _feed(self, data: bytes) -> None:
        self.raw += data
        super()._feed(data)

    def wait_raw(self, step: str, pattern: bytes) -> None:
        end = time.monotonic() + STEP_SECONDS
        while not re.search(pattern, self.raw, re.S):
            if time.monotonic() >= end:
                raise NotReached(step, repr(self.raw[-300:]))
            self.pump(0.05)


def run_kitty(target: Target, made: Lab) -> dict[str, bytes]:
    """The bytes the terminal got between the markers, and the bytes the program on the lab side got."""
    t = RawTerminal(made.dir)
    try:
        t.send(target.command(made.config) + "\r")
        if not t.expect(PROMPT, STEP_SECONDS):
            raise NotReached("login", t.tail(300))
        t.send(f". {shlex.quote(str(made.dir / 'env.sh'))}\r")
        if not t.expect(PROMPT, STEP_SECONDS):
            raise NotReached("setup", t.tail(300))
        t.raw = b""
        t.send("py kitty.py\r")
        t.wait_raw("query", rb"<<KB>>\x1b\[\?u")
        t.send(REPLY_OFF)
        t.wait_raw("query after switching on", rb"\x1b\[>1u\x1b\[\?u")
        t.send(REPLY_ON)
        t.wait_raw("keys wanted", rb"<<KEYS>>")
        t.send(KEYS)
        t.wait_raw("switch off", rb"<<KE>>.*" + PROMPT.removesuffix("$").encode())
        out = t.raw[t.raw.index(b"<<KB>>") : t.raw.index(b"<<KE>>")]
        return {"to the terminal": out, "to the program": (made.dir / "got.bin").read_bytes()}
    finally:
        t.close()


# ---------------------------------------------------------------- one scenario, both sides


def target_for(name: str) -> tuple[Target, str | None]:
    """The target and the `ForceCommand` of its lab."""
    if name.startswith("fault:") and name.removeprefix("fault:") in FAULTS:
        fault = name.removeprefix("fault:")

        def command(config: Path) -> str:
            words = [sys.executable, str(SCRIPT), "--standin", fault, str(config), HOST]
            return shlex.join(words)

        return Target(name, command, PROMPT, 255, REMOTE_COMMAND), REMOTE_COMMAND
    if name.startswith("fault:"):
        raise ValueError(f"unknown fault in {name!r}; known: {', '.join(FAULTS)}")
    # The screens are compared with the reference, which has the test shell: `shld` is run against the same shell
    # (`shld-forced`, where nobody answers the start command), not against the bash of the tool.
    target = lookup_target("shld-forced" if name == "shld" else name)
    return target, target.force_command


def compare(name: str, server: str, target_name: str) -> list[str]:
    """The differences of one scenario; an exception is a driver error."""
    reference, (target, force) = TARGETS[REFERENCE], target_for(target_name)
    if name == "kitty":
        with lab(server, reference.force_command) as made:
            lab_files(made)
            ref = run_kitty(reference, made)
        wanted = (REPLY_OFF + REPLY_ON + KEYS).encode()
        if ref["to the program"] != wanted or QUERY not in ref["to the terminal"]:
            raise RuntimeError(f"the reference does not show the expected bytes: {ref}")
        with lab(server, force) as made:
            lab_files(made)
            try:
                got = run_kitty(target, made)
            except NotReached as exc:
                return [str(exc)]
        return [f"bytes {k}:\n  reference {ref[k]!r}\n  target    {got[k]!r}" for k in ref if ref[k] != got[k]]

    ref_seen: list[tuple[str, Screen]] = []
    got_seen: list[tuple[str, Screen]] = []
    with lab(server, reference.force_command) as made:
        lab_files(made)
        run_grid(name, reference, made, ref_seen)
    if name == "paste" and not any(PASTE_EXPECTED in s.text and "bracketed True" in s.text for _, s in ref_seen):
        raise RuntimeError(f"the reference did not get the paste as sent: {ref_seen[-1][1].text.rstrip()}")
    missed: list[str] = []
    with lab(server, force) as made:
        lab_files(made)
        try:
            run_grid(name, target, made, got_seen)
        except NotReached as exc:
            # the rows that differ from the reference at this step say more than the whole screen
            at = dict(ref_seen)[exc.step]
            rows = differences(exc.step, at, exc.grid, target_name) if exc.grid else []
            missed = [f"step {exc.step}: state not reached", *rows] if rows else [str(exc)]
    for (step, ref_screen), (_, got_screen) in zip(ref_seen, got_seen, strict=False):
        if found := differences(step, ref_screen, got_screen, target_name):
            return found + missed  # later steps only repeat what went wrong here
    return missed


def _time_limit(_signum: int, _frame: object) -> None:
    raise TimeoutError(f"time limit of {SCENARIO_SECONDS} s")


def _stop(signum: int, _frame: object) -> None:
    raise SystemExit(2)


def run_scenario(name: str, server: str, target: str) -> int:
    signal.signal(signal.SIGALRM, _time_limit)
    signal.signal(signal.SIGTERM, _stop)
    signal.alarm(SCENARIO_SECONDS)
    started = time.monotonic()
    try:
        found = compare(name, server, target)
    except Exception as exc:  # whatever breaks in the driver is exit 2, never "equal" or "different"
        print(f"ERROR {name}: {type(exc).__name__}: {exc}", flush=True)
        return 2
    finally:
        signal.alarm(0)
    print(f"{'DIFF' if found else 'ok'}    {name} ({time.monotonic() - started:.1f} s)")
    for line in found:
        print(f"  {line}")
    return 1 if found else 0


# ---------------------------------------------------------------- the stand-in with one fault


class Fault:
    """Changes the bytes of one direction; `swap` and `drop-paste` once, `eat-query` every query."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.done = False
        self.held = b""
        self.pasted: int | None = None  # bytes of the paste seen so far

    def output(self, data: bytes) -> bytes:
        if self.name == "swap" and not self.done and b"alpha" in data:
            self.done = True
            return data.replace(b"alpha", b"lapha", 1)
        if self.name == "eat-query":
            data = (self.held + data).replace(QUERY, b"")
            keep = next((n for n in range(len(QUERY) - 1, 0, -1) if data.endswith(QUERY[:n])), 0)
            data, self.held = data[: len(data) - keep], data[len(data) - keep :]
        return data

    def input(self, data: bytes) -> bytes:
        if self.name != "drop-paste" or self.done:
            return data
        start = 0
        if self.pasted is None:
            start = data.find(b"\x1b[200~")
            if start < 0:
                return data
            self.pasted = 0
        at = start + PASTE_DROP_AT - self.pasted
        if at < len(data):
            self.done = True
            return data[:at] + data[at + 1 :]
        self.pasted += len(data) - start
        return data


def standin(name: str, config: str, host: str) -> int:
    fault = Fault(name)
    size = fcntl.ioctl(0, termios.TIOCGWINSZ, bytes(8))
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.execvp("ssh", ["ssh", "-F", config, "-t", host])  # noqa: S606, S607
        finally:
            os._exit(127)

    def winch(_signum: int, _frame: object) -> None:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, fcntl.ioctl(0, termios.TIOCGWINSZ, bytes(8)))

    fcntl.ioctl(fd, termios.TIOCSWINSZ, size)
    signal.signal(signal.SIGWINCH, winch)
    saved = termios.tcgetattr(0)
    tty.setraw(0)
    pending = b""  # input not yet taken by ssh: writing must never block the reading of its output
    os.set_blocking(fd, False)
    try:
        while True:
            reads = [fd] if len(pending) > 65536 else [fd, 0]
            ready, writable, _ = select.select(reads, [fd] if pending else [], [])
            if writable:
                pending = pending[os.write(fd, pending) :]
            if 0 in ready:
                pending += fault.input(os.read(0, 4096))
            if fd in ready:
                try:
                    data = os.read(fd, 65536)
                except OSError:
                    data = b""
                if not data:
                    break
                data = fault.output(data)
                while data:
                    data = data[os.write(1, data) :]
    finally:
        termios.tcsetattr(0, termios.TCSADRAIN, saved)
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])


# ---------------------------------------------------------------- the whole run


def missing_tools() -> list[str]:
    missing = [t for t in ("ssh", "ssh-keygen", "tmux", "vim", "less", "zsh", "bash") if not shutil.which(t)]
    if not (shutil.which("sshd") or os.access("/usr/sbin/sshd", os.X_OK)):
        missing.append("sshd")
    return missing


def main(argv: list[str]) -> int:
    if argv[:1] == ["--standin"]:
        return standin(*argv[1:])
    parser = argparse.ArgumentParser(description="compare the screens of a target with those of plain ssh")
    parser.add_argument("--server", required=True, choices=("inetd", "loopback"))
    parser.add_argument("--target", required=True)
    parser.add_argument("--only", nargs="+", choices=SCENARIOS, default=list(SCENARIOS))
    parser.add_argument("--scenario", choices=SCENARIOS, help=argparse.SUPPRESS)  # the worker process of one scenario
    args = parser.parse_args(argv)
    if missing := missing_tools():
        print(f"screens: missing tool: {', '.join(missing)}", file=sys.stderr)
        return 2
    try:
        target_for(args.target)
    except ValueError as exc:
        print(f"screens: {exc}", file=sys.stderr)
        return 2
    if args.scenario:
        return run_scenario(args.scenario, args.server, args.target)

    running: set[subprocess.Popen[str]] = set()
    stopped = False

    def worker(name: str) -> tuple[int, str]:
        if stopped:
            return 2, f"ERROR {name}: not run\n"
        words = [sys.executable, str(SCRIPT), "--server", args.server, "--target", args.target, "--scenario", name]
        proc = subprocess.Popen(words, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        running.add(proc)
        out, _ = proc.communicate()  # the worker has its own time limit
        running.discard(proc)
        return (proc.returncode if proc.returncode in (0, 1) else 2), out

    def stop(_signum: int, _frame: object) -> None:
        nonlocal stopped
        stopped = True
        for proc in list(running):
            proc.send_signal(signal.SIGTERM)

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    status = 0
    with ThreadPoolExecutor(PARALLEL) as pool:
        for code, out in pool.map(worker, args.only):
            print(out, end="", flush=True)
            status = max(status, code)
    print(f"screens: target {args.target}, server {args.server}: exit {status}")
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
