"""The 19 terminal cases, in four groups. Python 3.12+, standard library only.

Each group runs in its own terminal(s) against one `Target`. A case that needs an earlier case of its group is
red when that case is red, never green by luck. The cases come from the old driver `drive3.py`; see the report
for what changed.
"""

from __future__ import annotations

import os
import re
import shlex
import signal
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from server import HOST, Lab
from term import LOCAL_PROMPT, Terminal, signal_pid

CASES: dict[str, tuple[str, ...]] = {
    "session": (
        "login prompt",
        "remote ctrl-z",
        "remote fg ctrl-c",
        "remote background",
        "remote ctrl-c aborts loop",
        "resize",
        "flood complete",
        "tilde ctrl-z suspends",
        "fg after tilde ctrl-z",
        "exit status 7",
        "terminal modes restored",
    ),
    "disconnect": ("tilde dot disconnects", "sigterm status"),
    "login": ("passphrase prompt", "ctrl-z at passphrase", "fg passphrase login", "ctrl-c at passphrase leaves loop"),
    "background": ("background job stops on tty use", "fg brings session"),
}

# The fault table, the one place for "which fault must turn which cases red". `fault.py` takes its names from it,
# `matrix.py` its rows. A fault may turn more cases red than listed; it must turn at least these red.
FAULTS: dict[str, tuple[str, ...]] = {
    "dead": ("login prompt", "passphrase prompt", "ctrl-c at passphrase leaves loop"),
    "drop-1a": ("remote ctrl-z", "tilde ctrl-z suspends"),
    "drop-03": ("remote fg ctrl-c", "remote ctrl-c aborts loop"),
    "drop-amp": ("remote background",),
    "drop-tilde": ("tilde dot disconnects", "tilde ctrl-z suspends"),
    "no-winsize": ("resize",),
    "lossy": ("flood complete",),
    "no-resume": ("fg after tilde ctrl-z", "fg passphrase login"),
    "exit-0": ("exit status 7", "sigterm status"),
    "raw-left": ("terminal modes restored",),
    "login-detached": ("ctrl-z at passphrase", "ctrl-c at passphrase leaves loop"),
    "ignore-tty-stop": ("background job stops on tty use", "fg brings session"),
}
FAULT_NAMES = ("none", *FAULTS)  # `none` is the wrapper without a fault
FAULT_SCRIPT = Path(__file__).resolve().parent / "fault.py"

TILDE_DOT_STATUS = 255  # exit status of ssh after `~.`; checked on macOS and in the container

# ssh shows the passphrase prompt before it starts to read the answer; a Ctrl-C typed in that gap is lost. Measured
# with plain ssh in the container (prompt_race.py: 4 parallel clients, Ctrl-C after the text "passphrase" was read,
# 300 tries per delay, 2 CPUs): no pause 5 of 300 lost, 0.05 s 0 of 300, 0.3 s 0 of 300. Every case that types a key
# at the prompt waits PROMPT_SETTLE first, through `_settle()`, the one place for it.
PROMPT_SETTLE = 0.3

FLOOD_LINES = 1_000_000
FLOOD_SECONDS = 40.0
DETAIL_CHARS = 300


@dataclass(frozen=True)
class Target:
    name: str
    command: Callable[[Path], str]  # ssh config -> shell line that opens the remote shell
    prompt: str  # regex of the remote prompt
    sigterm_status: int  # status of the local client after SIGTERM: ssh 255, our own wrapper 143
    force_command: str | None = None  # `ForceCommand` of the lab sshd; None: the command line carries the remote shell


@dataclass(frozen=True)
class Result:
    case: str
    ok: bool
    detail: str
    seconds: float


# The remote bash must not write a history file: on the loopback server it runs as the real user.
# The prompt is written as 'remote-bash'\#' ' so that the echo of this command line never looks like the prompt.
REMOTE_COMMAND = "HISTFILE= PS1='remote-bash'\\#' ' exec bash --norc --noprofile -i"


def _plain_ssh(config: Path) -> str:
    return f"ssh -F {shlex.quote(str(config))} -t {HOST} {shlex.quote(REMOTE_COMMAND)}"


PROMPT = r"remote-bash# $"


def _forced_ssh(config: Path) -> str:
    """Plain `ssh -t` without a remote command: the lab sshd runs REMOTE_COMMAND through `ForceCommand`."""
    return f"ssh -F {shlex.quote(str(config))} -t {HOST}"


def shld_binary() -> Path:
    """The binary of the target `shld`: `SHLD_BIN`, or `target/debug/shld` of this repository."""
    given = os.environ.get("SHLD_BIN")
    return Path(given) if given else Path(__file__).resolve().parent.parent / "target" / "debug" / "shld"


def _shld(config: Path) -> str:
    return f"{shlex.quote(str(shld_binary()))} -F {shlex.quote(str(config))} {HOST}"


TARGETS = {
    "ssh": Target("ssh", _plain_ssh, PROMPT, 255),
    # Same sshd and same remote shell as `shld`, only the client is plain ssh: 19 of 19 here proves that ForceCommand
    # changes nothing in what the cases measure.
    "ssh-forced": Target("ssh-forced", _forced_ssh, PROMPT, 255, REMOTE_COMMAND),
    "shld": Target("shld", _shld, PROMPT, 143, REMOTE_COMMAND),  # our wrapper dies of SIGTERM: 128 + 15
}


def _fault_target(fault: str) -> Target:
    def command(config: Path) -> str:
        return (
            f"{shlex.quote(sys.executable)} {shlex.quote(str(FAULT_SCRIPT))} {fault} {shlex.quote(str(config))} {HOST}"
        )

    return Target(f"fault:{fault}", command, TARGETS["ssh"].prompt, 143)  # our wrapper dies of SIGTERM: 128 + 15


def _early_stop(config: Path) -> str:
    script = Path(__file__).with_name("early_stop.py")
    return f"{shlex.quote(sys.executable)} {shlex.quote(str(script))} {shlex.quote(str(config))} {HOST}"


def lookup_target(name: str) -> Target:
    """The one place that turns `--target` into a Target. Raises ValueError for a name we do not know."""
    if name == "shld" and not shld_binary().is_file():
        raise ValueError(f"target 'shld': {shld_binary()} is not a file (build it, or set SHLD_BIN)")
    if name in TARGETS:
        return TARGETS[name]
    if name == "early-stop":  # the null control of `run.py --repeat`
        return Target(name, _early_stop, TARGETS["ssh"].prompt, 143)
    if name.startswith("fault:"):
        fault = name.removeprefix("fault:")
        if fault in FAULT_NAMES:
            return _fault_target(fault)
        raise ValueError(f"target {name!r}: unknown fault {fault!r}; known: {', '.join(FAULT_NAMES)}")
    raise ValueError(f"unknown target {name!r} (known: ssh, ssh-forced, shld, early-stop, fault:<name>)")


Check = Callable[[], tuple[bool, str]]


class _Recorder:
    """Runs the cases of one group, times them and applies the "needs" rule."""

    def __init__(self, group: str, on_result: Callable[[Result], None] | None) -> None:
        self.group = group
        self.results: list[Result] = []
        self._ok: dict[str, bool] = {}
        self._on_result = on_result

    def run(self, name: str, check: Check, needs: tuple[str, ...] = ()) -> None:
        if name not in CASES[self.group]:
            raise KeyError(f"{name!r} is not a case of group {self.group!r}")
        start = time.monotonic()
        blocked = next((n for n in needs if not self._ok.get(n)), None)
        ok, detail = (False, f"not run: needs {blocked!r}, which is not ok") if blocked else check()
        result = Result(name, ok, detail, round(time.monotonic() - start, 2))
        self._ok[name] = ok
        self.results.append(result)
        if self._on_result:
            self._on_result(result)


def _verdict(ok: bool, t: Terminal, why: str) -> tuple[bool, str]:
    """(ok, detail): on red the reason plus the last DETAIL_CHARS characters of the terminal text."""
    if ok:
        return True, ""
    return False, f"{why}; terminal: {t.tail(DETAIL_CHARS)!r}"


def _local(lab: Lab) -> Terminal:
    return Terminal(lab.dir, masks=((lab.passphrase, "PASSPHRASE"), (str(lab.dir), "LAB")))


def _login(target: Target, lab: Lab, config: Path) -> Terminal:
    t = _local(lab)
    t.send(f"stty -a > {lab.dir}/stty.before\r", 0.4)
    t.send(target.command(config) + "\r")
    return t


def _settle(t: Terminal) -> None:
    """Keep reading for PROMPT_SETTLE seconds (the text stays), so that ssh is reading before a key is typed."""
    end = time.monotonic() + PROMPT_SETTLE
    while (left := end - time.monotonic()) > 0:
        t.pump(left)


def _status(t: Terminal) -> int | None:
    """Exit status of the last command, read in the local shell."""
    t.send("echo st=$?\r")
    t.expect(r"st=\d+")
    found = re.findall(r"st=(\d+)", t.text())
    return int(found[-1]) if found else None


def _modes(path: Path) -> str | None:
    try:
        return path.read_text().split(";", 3)[3]  # without speed, rows and columns
    except (OSError, IndexError):
        return None


def _flood(t: Terminal, deadline: float) -> tuple[bool, str]:
    """Read `seq 1000000` line by line and check each number in order. No rescan of what was read."""
    expected = 0  # 0 = still waiting for the first number; the echo of the command line comes before it
    for_done = False
    while time.monotonic() < deadline:
        t.pump(0.05)
        for line in t.take_lines():
            if for_done:
                if line == "DONE":
                    return True, ""
                continue
            if expected == 0:
                if line == "1":
                    expected = 2
                continue
            if line != str(expected):
                return False, f"line after {expected - 1}: expected {expected}, got {line[:40]!r}"
            expected += 1
            if expected > FLOOD_LINES:
                for_done = True
    return False, f"time limit; last number checked {max(expected - 1, 0)}, done marker seen: {for_done}"


def _session(rec: _Recorder, target: Target, lab: Lab) -> None:
    t = _login(target, lab, lab.config)
    prompt = target.prompt
    try:
        rec.run("login prompt", lambda: _verdict(t.expect(prompt, 20), t, "no remote prompt"))
        login = ("login prompt",)

        def ctrl_z() -> tuple[bool, str]:
            t.send("sleep 30\r", 1)
            t.send("\x1a")
            ok = t.expect("Stopped") and t.expect(prompt)
            return _verdict(ok, t, "job not stopped or prompt missing")

        rec.run("remote ctrl-z", ctrl_z, login)

        def fg_ctrl_c() -> tuple[bool, str]:
            t.send("fg\r", 1)
            resumed = "sleep 30" in t.text()  # bash names the job it brings back; "no current job" has a prompt too
            if not resumed or re.search(prompt, t.text()):
                return _verdict(False, t, "fg did not bring back a running sleep")
            t.send("\x03")
            return _verdict(t.expect(prompt, 5), t, "no prompt after ctrl-c")

        rec.run("remote fg ctrl-c", fg_ctrl_c, ("remote ctrl-z",))

        def background() -> tuple[bool, str]:
            t.send("sleep 2 &\r")
            ok = t.expect(r"\[\d\] \d+") and t.expect(prompt, 2)
            return _verdict(ok, t, "no job number or prompt")

        rec.run("remote background", background, login)

        def loop_abort() -> tuple[bool, str]:
            t.send("for i in 1 2 3; do echo STA''RT; sleep 20; echo LO''OP; done\r", 1)
            # Without a running loop there is nothing for ctrl-c to abort, and a prompt that comes later could be
            # one of an earlier command: the loop must have printed its first START before the ctrl-c.
            if "START" not in t.text() or re.search(prompt, t.text()):
                return _verdict(False, t, "the loop did not start: no START, or a prompt, before ctrl-c")
            t.send("\x03", 1)
            ok = "LOOP" not in t.text() and t.expect(prompt)
            return _verdict(ok, t, "loop went on or prompt missing")

        rec.run("remote ctrl-c aborts loop", loop_abort, login)

        def resize() -> tuple[bool, str]:
            t.resize(31, 177)
            t.send("", 0.8)
            t.send("stty size\r")
            ok = t.expect("31 177") and t.expect(prompt)
            return _verdict(ok, t, "remote did not see 31 177")

        rec.run("resize", resize, login)

        def flood() -> tuple[bool, str]:
            t.send("seq -f %.0f 1000000; echo DO''NE\r")
            ok, why = _flood(t, time.monotonic() + FLOOD_SECONDS)
            if ok and not t.expect(prompt, 10):
                ok, why = False, "no prompt after the flood"
            return (True, "") if ok else _verdict(False, t, why)

        rec.run("flood complete", flood, login)

        def tilde_z() -> tuple[bool, str]:
            t.send("\r", 0.3)
            t.send("~", 0.2)
            t.send("\x1a")
            ok = t.expect("uspended", 4) and t.expect(LOCAL_PROMPT, 5)
            if not ok:
                t.send("\x03", 0.5)
            return _verdict(ok, t, "ssh not suspended or no local prompt")

        rec.run("tilde ctrl-z suspends", tilde_z, login)

        def fg_back() -> tuple[bool, str]:
            t.send("fg\r", 1)
            t.send("\recho BA''CK\r")
            ok = t.expect("BACK") and t.expect(prompt)
            return _verdict(ok, t, "session did not come back")

        rec.run("fg after tilde ctrl-z", fg_back, ("tilde ctrl-z suspends",))

        def exit_seven() -> tuple[bool, str]:
            t.expect(prompt)
            t.send("exit 7\r")
            if not t.expect(LOCAL_PROMPT):
                return _verdict(False, t, "no local prompt after exit")
            status = _status(t)
            return _verdict(status == 7, t, f"status {status}, expected 7")

        rec.run("exit status 7", exit_seven, login)

        def modes() -> tuple[bool, str]:
            t.expect(LOCAL_PROMPT)
            t.send(f"stty -a > {lab.dir}/stty.after\r", 0.5)
            before, after = _modes(lab.dir / "stty.before"), _modes(lab.dir / "stty.after")
            ok = before is not None and before == after
            return _verdict(ok, t, "terminal modes differ" if before and after else "stty file missing")

        rec.run("terminal modes restored", modes, ("exit status 7",))
    finally:
        t.close()


def _disconnect(rec: _Recorder, target: Target, lab: Lab) -> None:
    prompt = target.prompt

    def tilde_dot() -> tuple[bool, str]:
        t = _login(target, lab, lab.config)
        try:
            if not t.expect(prompt, 20):
                return _verdict(False, t, "no remote prompt")
            t.send("\r", 0.3)
            t.send("~", 0.2)
            t.send(".")
            if not t.expect(LOCAL_PROMPT, 8):
                return _verdict(False, t, "no local prompt after ~.")
            status = _status(t)  # ssh ends a connection that `~.` closed with 255; a client that just died shows 0/1
            if status != TILDE_DOT_STATUS:
                return _verdict(False, t, f"status {status}, expected {TILDE_DOT_STATUS}")
            return True, f"status {status}"
        finally:
            t.close()

    rec.run("tilde dot disconnects", tilde_dot)

    def sigterm() -> tuple[bool, str]:
        t = _login(target, lab, lab.config)
        try:
            if not t.expect(prompt, 20):
                return _verdict(False, t, "no remote prompt")
            kids = t.children()
            if len(kids) != 1:
                return _verdict(False, t, f"expected one child of the local shell, got {kids}")
            t.send("")
            signal_pid(kids[0], signal.SIGTERM)
            if not t.expect(LOCAL_PROMPT, 6):
                return _verdict(False, t, "no local prompt after SIGTERM")
            status = _status(t)
            ok = status == target.sigterm_status
            return (
                (True, f"status {status}")
                if ok
                else _verdict(False, t, f"status {status}, expected {target.sigterm_status}")
            )
        finally:
            t.close()

    rec.run("sigterm status", sigterm)


def _login_group(rec: _Recorder, target: Target, lab: Lab) -> None:
    t = _login(target, lab, lab.config_locked)
    prompt = target.prompt
    try:
        rec.run("passphrase prompt", lambda: _verdict(t.expect("passphrase", 10), t, "no passphrase prompt"))

        def ctrl_z() -> tuple[bool, str]:
            _settle(t)
            t.send("\x1a")
            ok = t.expect("uspended", 5) and t.expect(LOCAL_PROMPT, 5)
            return _verdict(ok, t, "not suspended at the passphrase prompt")

        rec.run("ctrl-z at passphrase", ctrl_z, ("passphrase prompt",))

        def fg_login() -> tuple[bool, str]:
            t.send("fg\r", 1)
            t.send(lab.passphrase + "\r")
            ok = t.expect(prompt, 20)
            if lab.passphrase in t.text() or lab.passphrase in t.seen():
                return False, "the passphrase showed up in the terminal text"
            t.send("exit\r")
            t.expect(LOCAL_PROMPT)
            return _verdict(ok, t, "no remote prompt after the passphrase")

        rec.run("fg passphrase login", fg_login, ("ctrl-z at passphrase",))
    finally:
        t.close()

    def loop_leave() -> tuple[bool, str]:
        t2 = _local(lab)
        try:
            t2.send(f"for i in 1 2 3; do echo run$i; {target.command(lab.config_locked)}; done; echo after\r")
            if not t2.expect("passphrase", 10):  # the first run must reach the prompt, or ctrl-c has nothing to do
                return _verdict(False, t2, "no passphrase prompt in run1")
            _settle(t2)
            t2.send("\x03", 2)
            # `send` drops the text before it, so a `run2` that came before the ctrl-c is looked for in seen()
            if "run1" not in t2.seen() or "run2" in t2.seen():
                return _verdict(False, t2, "run1 did not come first, or run2 appeared: the loop went on")
            ok = t2.expect(LOCAL_PROMPT, 5)  # not a single look: a slow machine may print the prompt later than 2 s
            return _verdict(ok, t2, "no local prompt after ctrl-c")
        finally:
            t2.close()

    rec.run("ctrl-c at passphrase leaves loop", loop_leave)


def _background(rec: _Recorder, target: Target, lab: Lab) -> None:
    t = _local(lab)
    prompt = target.prompt
    try:

        def stops() -> tuple[bool, str]:
            t.send(target.command(lab.config) + " &\r", 5)
            t.send("jobs\r")
            ok = t.expect("uspended") and t.expect(LOCAL_PROMPT)
            return _verdict(ok, t, "the background job did not stop on tty use")

        rec.run("background job stops on tty use", stops)

        def fg() -> tuple[bool, str]:
            # Own check instead of "needs": a target that never stops the job must make this case red for its own
            # reason (nothing to bring back), not be skipped.
            t.send("jobs\r")
            if not (t.expect("uspended") and t.expect(LOCAL_PROMPT)):
                return _verdict(False, t, "no suspended job to bring back")
            t.send("fg\r")
            ok = t.expect(prompt, 20)
            if not ok:
                t.send("\r")
                ok = t.expect(prompt, 5)
            if ok:
                t.send("exit\r")
                t.expect(LOCAL_PROMPT)
            return _verdict(ok, t, "no remote prompt after fg")

        rec.run("fg brings session", fg)
    finally:
        t.close()


_GROUPS: dict[str, Callable[[_Recorder, Target, Lab], None]] = {
    "session": _session,
    "disconnect": _disconnect,
    "login": _login_group,
    "background": _background,
}


def run_group(group: str, target: Target, lab: Lab, on_result: Callable[[Result], None] | None = None) -> list[Result]:
    """Run one group and return its results in order; `on_result` is called as each one is finished."""
    rec = _Recorder(group, on_result)
    _GROUPS[group](rec, target, lab)
    got = [r.case for r in rec.results]
    if got != list(CASES[group]):
        raise RuntimeError(f"group {group!r} ran {got}, expected {list(CASES[group])}")
    return rec.results


# --- J2: Ctrl-Z at the passphrase prompt, `fg`, passphrase, many times (`run.py --repeat N`)


def _ctrl_z_fg_login(target: Target, lab: Lab) -> tuple[bool, str]:
    """One run in a shell of its own. The passphrase is typed only after the prompt has come back: `ssh` writes it again
    when it goes on after a stop."""
    t = _local(lab)
    try:

        def shows() -> bool:
            return lab.passphrase in t.text() or lab.passphrase in t.seen()

        t.send(target.command(lab.config_locked) + "\r")
        if not t.expect("passphrase", 10):
            return _verdict(False, t, "no passphrase prompt")
        _settle(t)
        t.send("\x1a")
        if not (t.expect("uspended", 5) and t.expect(LOCAL_PROMPT, 5)):
            return _verdict(False, t, "not suspended at the passphrase prompt")
        t.send("fg\r")
        if not t.expect("passphrase", 10):
            return _verdict(False, t, "no passphrase prompt again after fg")
        _settle(t)
        t.send(lab.passphrase + "\r")
        remote = t.expect(target.prompt, 20)
        if shows():
            return False, "the passphrase showed up in the terminal text"
        if not remote:
            return _verdict(False, t, "no remote prompt after the passphrase")
        t.send("exit\r")
        if not t.expect(LOCAL_PROMPT, 10):
            return _verdict(False, t, "no local prompt after exit")
        t.send('echo "st=$? jobs=($(jobs))"\r')
        ok = t.expect(r"st=0 jobs=\(\)", 5)
        if shows():
            return False, "the passphrase showed up in the terminal text"
        return _verdict(ok, t, "not ended with status 0 and no job left")
    finally:
        t.close()


def repeat_cases(runs: int) -> tuple[str, ...]:
    return tuple(f"ctrl-z fg passphrase {n:02d}" for n in range(1, runs + 1))


def run_repeat(runs: int, target: Target, lab: Lab, on_result: Callable[[Result], None] | None = None) -> None:
    for name in repeat_cases(runs):
        start = time.monotonic()
        ok, detail = _ctrl_z_fg_login(target, lab)
        result = Result(name, ok, detail, round(time.monotonic() - start, 2))
        if on_result:
            on_result(result)
