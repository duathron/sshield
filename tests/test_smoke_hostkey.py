"""Smoke test of the host key check and the cases through the real entry point (the built binary `target/debug/shld`),
as a subprocess on a pseudo terminal.

A stand-in `ssh` is first in PATH, as in tests/test_smoke_record.py. It answers `-V` with an OpenSSH version that has
`KnownHostsCommand`, `-G` with a host and a port, and when it makes the shared connection it does what `ssh` does with
the option: it runs the command twice, once for the order of the key types and once with the host and a key. So the real
helper of the tool runs (`shld __hostkey`), and the real check, the real question and the real record; only the network
and the host key itself (the fingerprint comes from the environment) are made up. The session runs the start command on
this machine, as in the other smoke tests.

Same rules as the other smoke tests: real entry point, returncode and output pinned together, a null control for the
claim that the question is asked only for a changed key, a timeout on everything, a missing binary is a failure.
"""

import json
import os
import pty
import re
import select
import signal
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# `SHLD_BIN` as in the lab (`lab/cases.py`): the container runs the Linux binary, not the one of this Mac.
BINARY = Path(os.environ["SHLD_BIN"]) if os.environ.get("SHLD_BIN") else ROOT / "target" / "debug" / "shld"

FIRST = "SHA256:" + "A" * 43
OTHER = "SHA256:" + "B" * 43
QUESTION = b"Continue? [y/N]"

STAND_IN_SSH = """#!/bin/sh
mode=session
sock=
khc=
while [ $# -gt 0 ]; do
    case "$1" in
    -S) sock=$2; shift ;;
    -G) mode=config ;;
    -M) mode=master ;;
    -V) echo "OpenSSH_9.9p1, stand-in for tests" >&2; exit 0 ;;
    -O) mode=ctl_$2; shift ;;
    -o) case "$2" in KnownHostsCommand=*) khc=${2#KnownHostsCommand=} ;; esac; shift ;;
    --) shift; break ;;
    esac
    shift
done
ask() {
    # what `ssh` does: the values of `%I %H %t %f` for the order, then for the key
    eval "$(printf '%s' "$khc" | sed "s/%I/$1/;s/%H/web01/;s/%t/$2/;s/%f/$3/")"
}
case $mode in
config) printf 'hostname web01\\nport 22\\n'; exit 0 ;;
master)
    if [ -n "$khc" ]; then
        ask ORDER NONE NONE
        ask HOSTNAME ssh-ed25519 "$SMOKE_FP"
    fi
    : >"$sock"
    exit 0 ;;
ctl_check) test -e "$sock"; exit $? ;;
ctl_exit) rm -f "$sock"; exit 0 ;;
esac
if [ $# -ge 2 ]; then
    shift
    exec sh -c "$*"
fi
echo PLAIN-SESSION
exit 0
"""

ARROWS = (b"\xe2\x9d\xaf", b"> ")
CSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def install(tmp_path: Path) -> dict[str, str]:
    """The environment for the tool: the stand-in first in PATH and a `HOME` of its own."""
    d = tmp_path / "bin"
    d.mkdir()
    (d / "ssh").write_text(STAND_IN_SSH)
    (d / "ssh").chmod(0o755)
    home = tmp_path / "home"
    home.mkdir()
    return {"PATH": f"{d}:/usr/bin:/bin", "TERM": "xterm", "HOME": str(home), "LANG": "C.UTF-8", "USER": "smoke"}


def run(env: dict[str, str], fingerprint: str, steps: list[tuple[bytes, bytes]]) -> tuple[int, str]:
    """Run `shld web01` on a pseudo terminal. Each step waits until its first part is on the screen, then types its
    second part. Returns the exit status and everything the tool wrote, without colours."""
    assert BINARY.is_file(), f"{BINARY} is missing: run `cargo build --locked` (scripts/check.sh builds it first)"
    pid, master = pty.fork()
    if pid == 0:  # the child becomes shld
        os.execve(str(BINARY), [str(BINARY), "web01"], {**env, "SMOKE_FP": fingerprint})  # noqa: S606  # fixed path
    out = b""
    done = 0
    from_here = 0  # each step looks only at what came after the one before it
    deadline = time.monotonic() + 25  # shorter than the 30 s of a test: a red run shows what was on the screen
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
        if done < len(steps) and time.monotonic() - quiet_since > 0.5:
            waits_for, types = steps[done]
            seen = out[from_here:]
            if (waits_for == b"" and any(a in seen for a in ARROWS)) or (waits_for and waits_for in seen):
                os.write(master, types)
                done += 1
                from_here = len(out)
                quiet_since = time.monotonic()
    else:
        os.kill(pid, signal.SIGKILL)  # the child that this test started, by its pid
    _, status = os.waitpid(pid, 0)
    os.close(master)
    text = out.decode(errors="replace")
    return os.waitstatus_to_exitcode(status), CSI.sub("", text)


def records(env: dict[str, str]) -> list[list[dict]]:
    """The events of every session of the store of this `HOME`, oldest first."""
    cases = Path(env["HOME"]) / ".local" / "share" / "sshield" / "cases"
    found = [
        [json.loads(line) for line in path.read_text().splitlines()]
        for path in (cases.glob("*/*/events.jsonl") if cases.is_dir() else [])
    ]
    return sorted(found, key=lambda events: events[0]["t"])


def of_type(events: list[dict], kind: str) -> list[dict]:
    return [e for e in events if e["type"] == kind]


def test_a_key_is_learned_then_known_and_a_changed_key_is_asked_about_and_refused(tmp_path: Path) -> None:
    env = install(tmp_path)
    # the first visit: the key is new, it is remembered, nothing is asked
    code, text = run(env, FIRST, [(b"", b"exit 0\r")])
    assert code == 0 and QUESTION not in text.encode(), text
    (first,) = records(env)
    (event,) = of_type(first, "hostkey")
    assert (event["state"], event["key_type"], event["fingerprint"]) == ("new", "ssh-ed25519", FIRST), event
    # the second visit: the same key is known, nothing is shown and nothing is asked
    code, text = run(env, FIRST, [(b"", b"exit 0\r")])
    assert code == 0 and QUESTION not in text.encode() and "changed" not in text, text
    assert [of_type(r, "hostkey")[0]["state"] for r in records(env)] == ["new", "known"]
    # the third visit: the host has another key of the same type: the explanation, the question, and a no
    code, text = run(env, OTHER, [(QUESTION, b"n\r")])
    assert code == 255, (code, text)
    assert "the host key of web01 changed" in text and FIRST in text and OTHER in text, text
    assert "Continue? [y/N]" in text, text
    events = records(env)[-1]
    assert of_type(events, "hostkey")[0]["state"] == "changed", events
    end = of_type(events, "end")[0]
    assert end["status"] == 255 and end["reason"] == "host key not confirmed", end
    # null control: the refusal remembered nothing, so the same key asks again
    code, text = run(env, OTHER, [(QUESTION, b"n\r")])
    assert code == 255 and "the host key of web01 changed" in text, (code, text)
    # a yes opens the session and remembers the key, and then it is known
    code, text = run(env, OTHER, [(QUESTION, b"y\r"), (b"", b"exit 0\r")])
    assert code == 0, (code, text)
    code, text = run(env, OTHER, [(b"", b"exit 0\r")])
    assert code == 0 and QUESTION not in text.encode(), text
    assert of_type(records(env)[-1], "hostkey")[0]["state"] == "known"
