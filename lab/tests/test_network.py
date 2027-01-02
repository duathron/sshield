"""N1: the tool needs no network. In a container without any (`--network none`: only `lo`), a session, `shld ls` and
`shld verify last` run under `strace -ff`; the calls that the tool itself makes are sorted out of the trace of all the
processes (`ssh`, `sshd`, the shell below them are not the tool), and not one of them may be a socket of another family
than AF_UNIX: no `socket`, `socketpair`, `connect`, `bind`, `sendto`, `sendmsg` for the internet. `ssh` reaches the
host through a local `ProxyCommand` (the `sshd -i` of the lab), which is what the lab does anyway.

Null control: a stand-in for the tool that makes one internet socket call of its own before it starts the real one. The
same analysis must name it. And a floor under the analysis: the trace must hold the tool itself and the `ssh` below it,
or "nothing found" would be as true of an empty trace.

The parser is pure text work and is tested on every system; the runs need `strace` and a host without a network, so
they run in the container only (lab/full.sh, the step `network`, and the Linux job of CI).
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import sys
import textwrap
from dataclasses import dataclass
from pathlib import Path

import pytest
from test_handshake_lab import WAIT_REAL, expect_prompt, real_run
from test_session import Session, shld

UNIX = ("AF_UNIX", "AF_LOCAL")
# What is traced: every call that can make or use a socket (`network`), and what tells which program a process is.
TRACED = "trace=network,execve,clone,clone3,fork,vfork"
IN_CONTAINER = sys.platform.startswith("linux") and shutil.which("strace") is not None and os.geteuid() == 0
container_only = pytest.mark.skipif(
    not IN_CONTAINER, reason="needs strace, root and a host without a network: container"
)

EXEC = re.compile(r'^execve\("([^"]*)".*\) = 0$')
CHILD = re.compile(r"^(?:clone3?|fork|vfork)\(.*\) = ([0-9]+)$")
CALL = re.compile(r"^([a-z_0-9]+)\(")
FAMILY = re.compile(r"\b(AF_[A-Z0-9_]+)\b")


@dataclass(frozen=True)
class Call:
    pid: int
    image: str  # the program the process runs: the last `execve` of it, or of the process that made it
    line: str


def read_trace(files: dict[int, str]) -> list[Call]:
    """The calls of every process of a trace made with `strace -ff` (`files`: pid -> its text). A process that never
    called `execve` (a fork, a thread) runs the program of the process that made it."""
    own: dict[int, str] = {}
    parent: dict[int, int] = {}
    for pid, text in files.items():
        for line in text.splitlines():
            if found := EXEC.match(line):
                own[pid] = found[1]
            elif found := CHILD.match(line):
                parent[int(found[1])] = pid

    def image(pid: int, seen: frozenset[int] = frozenset()) -> str:
        if pid in own:
            return own[pid]
        if pid in parent and pid not in seen:
            return image(parent[pid], seen | {pid})
        return "?"

    return [Call(pid, image(pid), line) for pid, text in files.items() for line in text.splitlines()]


def is_tool(call: Call) -> bool:
    return Path(call.image).name == "shld"


def foreign_calls(calls: list[Call]) -> list[Call]:
    """The calls of the tool that use a socket of another family than AF_UNIX: the family named in the call (`socket`,
    `socketpair`) or in the address it is given (`connect`, `bind`, `sendto`, `sendmsg`)."""
    out = []
    for call in calls:
        if not is_tool(call) or not (name := CALL.match(call.line)):
            continue
        if name[1] in ("execve", "clone", "clone3", "fork", "vfork"):
            continue
        if any(family not in UNIX for family in FAMILY.findall(call.line)):
            out.append(call)
    return out


def tool_calls(calls: list[Call], family: str = "AF_UNIX") -> list[Call]:
    """The calls of the tool that name `family`: the floor under the analysis."""
    return [c for c in calls if is_tool(c) and re.search(rf"\b{family}\b", c.line)]


# --- the parser, on text -------------------------------------------------------------------------------------------

TRACE = {
    100: 'execve("/work/target/linux/shld", ["shld", "lab"], 0x7ff /* 12 vars */) = 0\n'
    "clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|SIGCHLD) = 101\n"
    "clone(child_stack=NULL, flags=CLONE_VM|CLONE_THREAD) = 102\n"
    "socketpair(AF_UNIX, SOCK_STREAM, 0, [3, 4]) = 0\n",
    101: "socket(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0) = 5\n"
    'connect(5, {sa_family=AF_UNIX, sun_path="/tmp/x/s"}, 110) = 0\n',
    102: 'getsockname(3, {sa_family=AF_UNIX, sun_path=@""}, [128 => 2]) = 0\n',
    103: 'execve("/usr/bin/ssh", ["ssh", "lab"], 0x7ff /* 12 vars */) = 0\n'
    "socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 3\n"
    'connect(3, {sa_family=AF_INET, sin_port=htons(22), sin_addr=inet_addr("10.0.0.1")}, 16) = -1 ENETUNREACH\n',
}


def test_the_parser_sorts_the_calls_of_the_tool_from_those_of_the_programs_below_it():
    calls = read_trace({**TRACE, 100: TRACE[100] + "clone(child_stack=NULL, flags=SIGCHLD) = 103\n"})
    assert {c.image for c in calls if c.pid in (100, 101, 102)} == {"/work/target/linux/shld"}  # fork and thread too
    assert {c.image for c in calls if c.pid == 103} == {"/usr/bin/ssh"}
    assert foreign_calls(calls) == []  # the internet calls are those of `ssh`, not of the tool
    assert len(tool_calls(calls)) == 4  # the floor: the pair, the socket, the address and the name of the tool


@pytest.mark.parametrize(
    "line",
    [
        "socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 3",
        "socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP) = 3",
        "socket(AF_NETLINK, SOCK_RAW|SOCK_CLOEXEC, NETLINK_ROUTE) = 3",
        "socketpair(AF_INET, SOCK_STREAM, 0, [3, 4]) = 0",
        'connect(3, {sa_family=AF_INET, sin_port=htons(22), sin_addr=inet_addr("127.0.0.1")}, 16) = 0',
        'bind(3, {sa_family=AF_INET6, sin6_port=htons(0), sin6_addr=inet_pton(AF_INET6, "::1")}, 28) = 0',
        'sendto(3, "x", 1, 0, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("1.1.1.1")}, 16) = 1',
    ],
)
def test_a_socket_call_of_the_tool_that_is_not_af_unix_is_named(line):
    """Each kind of call, made by a fork of the tool, is named. Null control: the same line in a process of `ssh`
    is not."""
    calls = read_trace({100: TRACE[100], 101: line + "\n"})
    assert [c.line for c in foreign_calls(calls)] == [line]
    ssh = 'execve("/usr/bin/ssh", ["ssh", "lab"], 0x7ff /* 12 vars */) = 0\n'
    assert foreign_calls(read_trace({100: TRACE[100], 103: ssh + line + "\n"})) == []


def test_af_local_is_af_unix_and_a_call_without_an_address_is_not_a_finding():
    calls = read_trace({100: TRACE[100] + 'socket(AF_LOCAL, SOCK_STREAM, 0) = 7\nclose(7) = 0\nread(3, "", 1) = 0\n'})
    assert foreign_calls(calls) == []


def test_a_process_of_an_unknown_program_is_not_the_tool():
    """No `execve` and no parent: the parser does not know what it is, and must not take it for the tool."""
    calls = read_trace({900: "socket(AF_INET, SOCK_STREAM, 0) = 3\n"})
    assert [c.image for c in calls] == ["?"]
    assert foreign_calls(calls) == []
    assert tool_calls(calls, "AF_INET") == []


# --- the runs ------------------------------------------------------------------------------------------------------


def interfaces(proc_net_dev: str) -> list[str]:
    """The names of the network interfaces in the text of /proc/net/dev (two header lines, then `name: counters`)."""
    return [line.split(":")[0].strip() for line in proc_net_dev.splitlines()[2:] if ":" in line]


HEADER = "Inter-|   Receive\n face |bytes\n"


def test_the_interface_list_is_read_and_a_host_with_a_network_is_not_taken_for_one_without():
    assert interfaces(HEADER + "    lo: 0 0 0\n") == ["lo"]
    assert interfaces(HEADER + "    lo: 0 0 0\n  eth0: 5 5 5\n") == ["lo", "eth0"]
    assert interfaces(HEADER) == []


def only_loopback() -> bool:
    """The host has no network but `lo`: the claim of this file is about that."""
    return interfaces(Path("/proc/net/dev").read_text()) == ["lo"]


def strace(into: Path, name: str, *argv: str) -> list[str]:
    """The command line that runs `argv` under strace; one file per process, `into/name.PID`."""
    into.mkdir(exist_ok=True)
    return ["strace", "-ff", "-qq", "-e", TRACED, "-s", "64", "-o", str(into / name), *argv]


def trace_files(into: Path) -> dict[int, str]:
    return {
        int(p.suffix[1:]): p.read_text(errors="replace") for p in sorted(into.glob("*.*")) if p.suffix[1:].isdigit()
    }


def record_home(directory: Path) -> dict[str, str]:
    """The environment for `ls` and `verify`: the same home as the session's (`Session` sets HOME to its folder)."""
    return {"PATH": os.environ["PATH"], "HOME": str(directory), "TERM": "xterm"}


def traced_run(tmp_path: Path, tool: str) -> list[Call]:
    """A session with the program `tool` for the client, then `tool ls` and `tool verify last`, all under strace."""
    into = tmp_path / "trace"
    with real_run(tmp_path, None) as lb:
        argv = strace(into, "session", tool, "-F", str(lb.config), lb.host)
        with Session(tmp_path, "", argv=argv) as s:
            assert expect_prompt(s, WAIT_REAL), s.received
            s.type(b"echo $((6*7))\r")
            assert s.expect(b"42", 10), s.received
            s.type(b"exit 0\r")
            assert s.end(10) == ("exited", 0)
    for name, word in (("ls", "ls"), ("verify", "verify")):
        args = (word,) if word == "ls" else (word, "last")
        done = subprocess.run(
            strace(into, name, tool, *args),
            env=record_home(tmp_path),
            cwd=tmp_path,
            capture_output=True,
            timeout=30,
            check=False,
        )
        assert done.returncode == 0, (name, done.stdout, done.stderr)
    return read_trace(trace_files(into))


@container_only
def test_a_session_ls_and_verify_make_no_socket_call_but_af_unix_in_a_host_without_a_network(tmp_path):
    assert only_loopback(), "this test is about a host without a network: run it with `docker run --network none`"
    calls = traced_run(tmp_path, shld())
    assert foreign_calls(calls) == [], [f"{c.pid} {c.image}: {c.line}" for c in foreign_calls(calls)]
    # the floor: the analysis saw the tool, and saw `ssh` below it make the unix socket of the proxy command
    assert {c.image for c in calls if is_tool(c)} == {shld()}
    assert len([c for c in calls if is_tool(c)]) >= 5, "the trace holds hardly a call of the tool"
    assert any(Path(c.image).name == "ssh" and "AF_UNIX" in c.line for c in calls), {c.image for c in calls}
    assert any("sshd" in Path(c.image).name for c in calls), {c.image for c in calls}


@container_only
def test_null_control_a_tool_with_a_socket_call_of_its_own_is_named(tmp_path):
    """A stand-in for `shld` (a script of the same name) that makes one UDP socket and then runs the real tool."""
    assert only_loopback()
    stand_in = tmp_path / "bin" / "shld"
    stand_in.parent.mkdir()
    stand_in.write_text(
        textwrap.dedent(f"""\
            #!/usr/bin/env python3
            import os, socket, sys
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM).close()
            os.execv({shld()!r}, [{shld()!r}, *sys.argv[1:]])
            """)
    )
    stand_in.chmod(stand_in.stat().st_mode | stat.S_IXUSR)
    calls = traced_run(tmp_path, str(stand_in))
    found = foreign_calls(calls)
    assert found, "the socket call of the stand-in was not found: the analysis is blind"
    assert any("AF_INET" in c.line and c.line.startswith("socket(") for c in found), [c.line for c in found]
    assert all(Path(c.image).name == "shld" for c in found)
