"""Smoke test of the comfort session through the real entry point (the built binary `target/debug/shld`), as a
subprocess.

The binary runs on a pseudo terminal with a stand-in `ssh` first in PATH. The stand-in answers the calls of the
shared connection like tests/test_smoke_session.py, and for the session it does what `sshd` does: it runs the start
command that `shld` gives it with `sh -c`, here on this machine, with a `HOME` of its own (no start file of the user
is read). So the real start command, the real bash start file and the real handshake run; only the network is
missing. That the same holds on real hosts is measured by the host lab (lab/hosts.py).

What it checks: the prompt of the tool (two lines, the arrow of the second one) appears, a typed line runs, and
`exit 7` ends the tool with status 7. Null control: `--plain` hands the same arguments to `ssh` as they are, and the
prompt of the tool is not there.

Same rules as tests/test_smoke.py: real entry point, returncode and output pinned together, a null control for the
witness, a timeout on everything, a missing binary is a failure.
"""

import os
import pty
import re
import select
import signal
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BINARY = ROOT / "target" / "debug" / "shld"

STAND_IN_SSH = """#!/bin/sh
mode=session
sock=
while [ $# -gt 0 ]; do
    case "$1" in
    -S) sock=$2; shift ;;
    -G) mode=config ;;
    -M) mode=master ;;
    -O) mode=ctl_$2; shift ;;
    --) shift; break ;;
    esac
    shift
done
case $mode in
config) exit 0 ;;
master) : >"$sock"; exit 0 ;;
ctl_check) test -e "$sock"; exit $? ;;
ctl_exit) rm -f "$sock"; exit 0 ;;
esac
# `ssh [options] -- HOST WORDS`: sshd runs the words, joined with blanks, with the shell of the account
if [ $# -ge 2 ]; then
    shift
    exec sh -c "$*"
fi
echo PLAIN-SESSION
exit 0
"""

CSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")  # colours and modes of the terminal
ARROWS = (b"\xe2\x9d\xaf", b"> ")  # the arrow of the prompt, in UTF-8 and in ASCII


def run_on_terminal(args: list[str], env: dict[str, str], lines: list[bytes]) -> tuple[int, bytes]:
    """Run `shld args` on a pseudo terminal; type each of `lines` after the prompt of the tool (or, when it does not
    come within 20 s, after the end of the output). Returns the exit status and everything it wrote."""
    assert BINARY.is_file(), f"{BINARY} is missing: run `cargo build --locked` (scripts/check.sh builds it first)"
    pid, master = pty.fork()
    if pid == 0:  # the child becomes shld
        os.execve(str(BINARY), [str(BINARY), *args], env)  # noqa: S606  # the binary under test, fixed path
    out = b""
    typed = 0
    deadline = time.monotonic() + 30
    quiet_since = time.monotonic()
    while time.monotonic() < deadline:
        if select.select([master], [], [], 0.2)[0]:
            try:
                chunk = os.read(master, 4096)
            except OSError:  # EIO: the other side of the terminal is closed
                break
            if not chunk:
                break
            out += chunk
            quiet_since = time.monotonic()
        if typed < len(lines) and any(a in out for a in ARROWS) and time.monotonic() - quiet_since > 0.5:
            os.write(master, lines[typed])
            typed += 1
            quiet_since = time.monotonic()
    else:
        os.kill(pid, signal.SIGKILL)  # the child that this test started, by its pid
    _, status = os.waitpid(pid, 0)
    os.close(master)
    return os.waitstatus_to_exitcode(status), out


def install(tmp_path: Path) -> dict[str, str]:
    d = tmp_path / "bin"
    d.mkdir()
    (d / "ssh").write_text(STAND_IN_SSH)
    (d / "ssh").chmod(0o755)
    home = tmp_path / "home"
    home.mkdir()
    lang = "en_US.UTF-8" if sys.platform == "darwin" else "C.UTF-8"
    return {"PATH": f"{d}:/usr/bin:/bin", "TERM": "xterm", "HOME": str(home), "LANG": lang, "USER": "smoke"}


def test_comfort_session_through_entry_point(tmp_path: Path) -> None:
    env = install(tmp_path)
    code, out = run_on_terminal(["web01"], env, [b"echo smoke-$((6*7))\r", b"exit 7\r"])
    text = CSI.sub("", out.decode(errors="replace"))
    assert code == 7, (code, text)
    assert "smoke-42" in text.replace("echo smoke-$((6*7))", ""), text
    assert "\u2570\u2500\u276f" in text or "+-> " in text, f"no second line of the prompt: {text!r}"
    assert any(a.decode() in text for a in ARROWS), text
    assert "shld: " not in text.replace("shld: using bash", ""), f"a message of the tool where none is wanted: {text!r}"


def test_null_control_with_plain_the_prompt_of_the_tool_is_not_there(tmp_path: Path) -> None:
    env = install(tmp_path)
    code, out = run_on_terminal(["--plain", "web01"], env, [])
    assert code == 0, (code, out)
    assert b"PLAIN-SESSION" in out
    assert "\u2570\u2500" not in CSI.sub("", out.decode(errors="replace")) and b"\xe2\x9d\xaf" not in out, out
