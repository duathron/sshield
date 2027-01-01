"""A killed tool leaves no login on the host: SIGKILL of the main process cannot be caught, so the monitor, which
outlives it for a moment, ends the shared connection (`ssh -O exit`) and then ends too.

Every check for "nothing left" is shown to see the thing: the null control is a build of the tool in which nothing is
given to the monitor to run (`None`, the behaviour before), and the same check must find the login on the host, the
shared connection and its processes. In a container without `cargo` the null binary comes from `SHLD_NULL_BIN`
(`sh lab/build-null-linux.sh`).
"""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from helpers import below, process_table, sshd_pids, wait_for
from real_lab import KIND, SLEEP, argv_for, kill_living
from server import lab
from test_login import noted
from test_session import Session, _path_with_stub, is_raw, same_mode, session_up, shld

REPO = Path(__file__).resolve().parents[2]
DELAY_PROXY = REPO / "lab" / "delay_proxy.py"
TCP_CAT = Path(__file__).resolve().parent / "tcp_cat.py"
LIMIT = 3.0  # seconds until the login is gone from the host
LIMIT_HANG = 5.0  # seconds until the tool's own processes are gone while the network hangs


def remote(program: str) -> str:
    """The forced command of the lab sshd: `program` is the session; a command that was asked for runs as it is."""
    return SLEEP.replace("echo UP; exec sleep 300", program)


REMOTES = {
    "plain": SLEEP,
    "full-screen": remote("echo UP; sleep 1; exec vim -u NONE"),
    "ignores-hup": remote("trap '' HUP; echo UP; exec sleep 20"),
}


@pytest.fixture(scope="session")
def null_binary(tmp_path_factory) -> str:
    """The tool as it was: the monitor is given nothing to run when the main process is gone."""
    given = os.environ.get("SHLD_NULL_BIN")
    if given:
        return given
    built = REPO / "target" / "linux-null" / "shld"  # made by `sh lab/build-null-linux.sh`
    if sys.platform.startswith("linux") and not shutil.which("cargo") and built.is_file():
        return str(built)
    cargo = shutil.which("cargo")
    assert cargo, "no cargo here: build the null control with `sh lab/build-null-linux.sh`, set SHLD_NULL_BIN"
    tree = tmp_path_factory.mktemp("null-tree")
    for name in ("Cargo.toml", "Cargo.lock", "build.rs", "rust-toolchain.toml"):
        if (REPO / name).is_file():
            shutil.copy2(REPO / name, tree / name)
    shutil.copytree(REPO / "src", tree / "src")
    main = tree / "src" / "main.rs"
    text = main.read_text()
    assert text.count("Some(&on_death),") == 1
    main.write_text(text.replace("Some(&on_death),", "None,"))
    env = {**os.environ, "CARGO_TARGET_DIR": str(tree / "target")}
    done = subprocess.run(  # noqa: S603
        [cargo, "build", "--locked", "--offline", "-q"],
        cwd=tree,
        env=env,
        capture_output=True,
        timeout=900,
        check=False,
    )
    assert done.returncode == 0, done.stderr.decode(errors="replace")[-800:]
    return str(tree / "target" / "debug" / "shld")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def listening(port: int) -> bool:
    with socket.socket() as s, contextlib.suppress(OSError):
        s.settimeout(1)
        s.connect(("127.0.0.1", port))
        return True
    return False


def proxy_for(lb) -> str:
    """The way to the lab sshd through `delay_proxy.py` (no delay): one process that the test can stop."""
    text = lb.config.read_text()
    port = next((ln.split()[1] for ln in text.splitlines() if ln.strip().startswith("Port ")), None)
    way = (
        f"python3 {TCP_CAT} {port}"
        if port
        else next(ln.split("ProxyCommand ", 1)[1] for ln in text.splitlines() if "ProxyCommand " in ln)
    )
    return f"python3 {DELAY_PROXY} 0 -- {way}"


def proxies() -> list[int]:
    """The proxy processes: they run the script; the command lines that only carry its name as an option are not."""
    return [
        p
        for p, (_pp, st, c) in process_table().items()
        if f"{DELAY_PROXY} 0 --" in c and "ProxyCommand=" not in c and not st.startswith("Z")
    ]


def resume(pids: list[int]) -> None:
    """The network comes back, and the proxy that this test started ends."""
    for pid in pids:
        for sig in (signal.SIGCONT, signal.SIGTERM):
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, sig)


def leftover(made: set[Path], family: set[int], before: set[int]) -> list[str]:
    """What of the tool is still there: its processes (the ones seen below the main process, and every one that names
    its runtime directory: the shared connection renames itself, but keeps the path), and the logins on the lab sshd."""
    found = [
        f"{p}: {c[:90]}"
        for p, (_pp, st, c) in process_table().items()
        if not st.startswith("Z") and (p in family or any(str(d) in c for d in made))
    ]
    return found + [f"login on the host: sshd {p}" for p in sorted(sshd_pids() - before)]


@dataclass
class Outcome:
    left: list[str]  # what the check found after the limit
    terminal: bytes  # what reached the terminal after the kill
    mode: list = field(default_factory=list)
    forward_open: bool = False
    seen_before: list[str] = field(default_factory=list)  # what the check saw while the session ran
    seconds: float = 0.0  # from the kill until the tool's own processes were gone


def kill_main(tmp_path, binary: str, how: str = "plain", remote_kind: str = "plain") -> Outcome:
    forward, hang = how == "forward", how == "hang"
    options = ("DisableForwarding no",) if forward else ()
    with lab(KIND, force_command=REMOTES[remote_kind], sshd_options=options) as lb:
        before = sshd_pids()
        argv = [binary, "-F", str(lb.config)]
        port = free_port()
        if forward:
            argv += ["-L", f"{port}:127.0.0.1:9"]
        if hang:
            argv += ["-o", f"ProxyCommand={proxy_for(lb)}"]
        argv.append(lb.host)
        with Session(tmp_path, "", argv=argv) as s:
            assert s.expect(b"UP"), s.received
            made = noted(s)
            family = set(below(s.pid))
            seen = leftover(made, family, before)
            assert any("login on the host" in x for x in seen), seen  # the check sees the login while it is there
            assert len(family) >= 2, family
            if forward:
                assert listening(port), "the forwarding is not there before the kill"
            if how == "ctrl-z":
                s.type(b"\r~\x1a")
                assert s.status() == ("stopped", 0)
            while s.pump(0.2):
                pass
            stopped = proxies() if hang else []
            assert bool(stopped) == hang, stopped
            try:
                for pid in stopped:
                    os.kill(pid, signal.SIGSTOP)  # a process this test started, found by its script name
                assert wait_for(lambda: all(process_table()[p][1].startswith("T") for p in stopped), 2), stopped
                s.send(signal.SIGKILL)
                assert s.status() == ("signaled", signal.SIGKILL)
                mark = len(s.received)
                killed_at = time.monotonic()
                limit = LIMIT_HANG if hang else LIMIT
                mine = lambda: [x for x in leftover(made, family, before) if not hang or "login on the host" not in x]  # noqa: E731
                wait_for(lambda: not mine(), limit)
                seconds = time.monotonic() - killed_at
                left = mine()
                if hang and not left:  # the network comes back: the host side of the login goes then
                    resume(stopped)
                    stopped = []
                    wait_for(lambda: not leftover(made, family, before), LIMIT)
                    left = leftover(made, family, before)
                elif not hang:
                    left = leftover(made, family, before)
                for _ in range(10):
                    s.pump(0.1)
                return Outcome(left, s.received[mark:], s.mode(), forward and listening(port), seen, seconds)
            finally:
                resume(stopped)
                kill_living([int(x.split(":")[0]) for x in leftover(made, family, before) if x[0].isdigit()])


@pytest.mark.parametrize(
    ("how", "remote_kind"),
    [
        ("plain", "plain"),
        ("plain", "full-screen"),
        ("ctrl-z", "plain"),
        ("plain", "ignores-hup"),
        ("forward", "plain"),
        ("hang", "plain"),
    ],
    ids=["session", "full-screen", "stopped-by-ctrl-z", "remote-ignores-hup", "port-forwarding", "network-hangs"],
)
def test_after_a_kill_of_the_tool_no_login_is_left_on_the_host(tmp_path, how, remote_kind):
    got = kill_main(tmp_path, shld(), how, remote_kind)
    print(f"\nMEASURED gone after {got.seconds:.2f} s ({how}, {remote_kind})")
    assert got.left == []
    assert got.terminal == b"", got.terminal
    assert not got.forward_open


def test_null_control_without_what_to_run_the_same_check_finds_the_login_and_the_connection(tmp_path, null_binary):
    got = kill_main(tmp_path, null_binary)
    assert any("login on the host" in x for x in got.left), got.left
    assert any("sshield-" in x for x in got.left), got.left


def test_null_control_the_forwarding_is_still_open_without_what_to_run(tmp_path, null_binary):
    assert kill_main(tmp_path, null_binary, "forward").forward_open


def test_null_control_the_terminal_check_sees_bytes_that_reach_the_terminal(tmp_path):
    with Session(tmp_path, "report") as s:
        session_up(s)
        while s.pump(0.2):
            pass
        mark = len(s.received)
        os.write(s.slave, b"late")
        assert wait_for(lambda: s.pump(0.1) or s.received[mark:], 2)
        assert s.received[mark:] == b"late"


def test_the_terminal_is_no_worse_than_after_a_kill_of_plain_ssh(tmp_path):
    modes = []
    for client in ("ssh", "shld"):
        directory = tmp_path / client
        directory.mkdir()
        with lab(KIND, force_command=SLEEP) as lb, Session(directory, "", argv=argv_for(client, lb)) as s:
            assert s.expect(b"UP"), s.received
            s.send(signal.SIGKILL)
            assert s.status() == ("signaled", signal.SIGKILL)
            modes.append(s.mode())
    # plain `ssh` leaves the terminal raw; so may the tool, but it must not be in a third state
    assert is_raw(modes[0]) and is_raw(modes[1]) or same_mode(modes[0], modes[1]), modes


# --- with the stand-in for ssh: which calls it gets


def exit_calls(directory: Path) -> list[str]:
    calls = directory / "control-calls"
    return [c for c in calls.read_text().split() if c == "exit"] if calls.exists() else []


def test_a_kill_of_the_tool_makes_one_call_that_ends_the_connection(tmp_path):
    with Session(tmp_path, "report", env_extra={"STUB_SOCKET": "1"}) as s:
        session_up(s)
        s.send(signal.SIGKILL)
        assert s.status() == ("signaled", signal.SIGKILL)
        assert wait_for(lambda: exit_calls(tmp_path), LIMIT), "the monitor made no call"
        assert wait_for(lambda: (tmp_path / "exit-done").exists(), LIMIT)
        assert wait_for(lambda: not below(s.pid), LIMIT)
        assert exit_calls(tmp_path) == ["exit"]


def test_null_control_without_what_to_run_the_stand_in_gets_no_call(tmp_path, null_binary):
    argv = [null_binary, "-F", str(tmp_path / "config"), "lab"]
    with Session(tmp_path, "report", argv=argv, env_extra={"PATH": _path_with_stub(tmp_path), "STUB_SOCKET": "1"}) as s:
        session_up(s)
        s.send(signal.SIGKILL)
        assert s.status() == ("signaled", signal.SIGKILL)
        assert wait_for(lambda: not below(s.pid), LIMIT)
        assert exit_calls(tmp_path) == []


@pytest.mark.parametrize("ending", ["exit", "tilde-dot", "sigterm", "sighup", "sigint"])
def test_every_other_end_makes_the_one_call_of_the_main_process_and_none_of_the_monitor(tmp_path, ending):
    # `~.` makes the real `ssh` end with status 255 (see test_login.py); the stand-in ends that way by itself
    mode, arg = {"exit": ("echo", 0), "tilde-dot": ("exit", 255)}.get(ending, ("signals", 0))
    with Session(tmp_path, mode, arg, env_extra={"STUB_SOCKET": "1"}) as s:
        if ending == "exit":
            session_up(s)
            s.type(b"q")
            assert s.end() == ("exited", 0)
        elif ending == "tilde-dot":
            assert s.end() == ("exited", 255)
        else:
            session_up(s)
            sig = {"sigterm": signal.SIGTERM, "sighup": signal.SIGHUP, "sigint": signal.SIGINT}[ending]
            s.send(sig)
            assert s.end() == ("signaled", sig)
        assert wait_for(lambda: not below(s.pid), LIMIT)
        time.sleep(1)  # a call of the monitor would come right after `ssh` ended: it must not come
        assert exit_calls(tmp_path) == ["exit"]
