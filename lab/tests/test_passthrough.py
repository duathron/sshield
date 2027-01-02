"""Tests of the argument rules and of pass-through through the real binary.

Pass-through means: `shld` replaces itself by `ssh`. The witness is a stand-in for `ssh` written in C (stub_exec.c) that
reports what it was started with: the arguments byte for byte, the environment, the working directory, the open
descriptors, the signal mask and the ignored signals, its pid and `argv[0]`. Every case runs twice, once as plain `ssh`
(the stand-in started directly) and once through `shld`; the two reports must be the same, and both must be what the
test sent. A check that cannot fail proves nothing, so the null controls feed the same checks with a faulty witness or
with two different starts and expect them to complain.

The cases of a session (a terminal, `ssh -G` asked once) use the Python stand-in of test_session.py.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest
from helpers import alive, process_table, session_words, wait_for
from test_session import HERE, Session, _path_with_stub, session_up, shld

STUB_C = HERE / "stub_exec.c"
TIMEOUT = 20


# --- the witness


def compile_stub(directory: Path) -> Path:
    cc = shutil.which("cc") or shutil.which("gcc")
    assert cc, "no C compiler for the stand-in stub_exec.c (the lab image has gcc; on macOS: the command line tools)"
    binary = directory / "ssh"
    subprocess.run([cc, "-O0", "-o", str(binary), str(STUB_C)], check=True, timeout=60, capture_output=True)  # noqa: S603
    return binary


@pytest.fixture(scope="module")
def stub_dir(tmp_path_factory) -> Path:
    directory = tmp_path_factory.mktemp("stub-bin")
    compile_stub(directory)
    return directory


@dataclass
class Report:
    pid: int
    ppid: int
    argv0: bytes
    args: list[bytes]
    env: list[bytes]
    cwd: bytes
    fds: list[tuple[int, int, int]]
    blocked: list[int]
    ignored: list[int]

    def facts(self) -> dict[str, object]:
        """Everything but the pid, which is the process's own."""
        return {k: v for k, v in self.__dict__.items() if k != "pid"}


def read_report(directory: Path, pid: int) -> Report:
    found: dict[str, list[list[str]]] = {}
    for line in (directory / f"{pid}.report").read_text().splitlines():
        key, *rest = line.split(" ")
        found.setdefault(key, []).append(rest)

    def one(key: str) -> list[str]:
        return found[key][0]

    return Report(
        pid=int(one("pid")[0]),
        ppid=int(one("ppid")[0]),
        argv0=bytes.fromhex(one("argv0")[0]),
        args=[bytes.fromhex(x[0]) if x and x[0] else b"" for x in found.get("arg", [])],
        env=[bytes.fromhex(x[0]) if x and x[0] else b"" for x in found.get("env", [])],
        cwd=bytes.fromhex(one("cwd")[0]),
        fds=[(int(a), int(b), int(c, 8)) for a, b, c in found.get("fd", [])],
        blocked=[int(x) for x in found["blocked"][0] if x],
        ignored=[int(x) for x in found["ignored"][0] if x],
    )


def calls(directory: Path) -> list[str]:
    path = directory / "calls"
    return [line.split()[0] for line in path.read_text().splitlines()] if path.exists() else []


def base_env(stub_dir: Path, directory: Path) -> dict[bytes, bytes]:
    return {
        b"PATH": os.fsencode(f"{stub_dir}:/usr/bin:/bin"),
        b"STUB_DIR": os.fsencode(directory),
        b"HOME": os.fsencode(directory),
    }


def start(
    client: str,
    args: list[bytes],
    stub_dir: Path,
    directory: Path,
    *,
    env_extra: dict[bytes, bytes] | None = None,
    cwd: Path | None = None,
    pass_fds: tuple[int, ...] = (),
    close: tuple[int, ...] = (),
    block: tuple[int, ...] = (),
    ignore: tuple[int, ...] = (),
    restore_signals: bool = True,
) -> tuple[Report, dict[bytes, bytes]]:
    """Run `ssh args` as plain `ssh` (the stand-in itself) or through `shld`, wait, and read what the stand-in saw."""
    env = {**base_env(stub_dir, directory), **(env_extra or {})}

    def child() -> None:
        if block:
            signal.pthread_sigmask(signal.SIG_BLOCK, block)
        for sig in ignore:
            signal.signal(sig, signal.SIG_IGN)
        for fd in close:
            os.close(fd)

    if client == "ssh":
        argv, executable = [b"ssh", *args], str(stub_dir / "ssh")
    else:
        argv, executable = [os.fsencode(shld()), *args], None
    proc = subprocess.Popen(  # noqa: S603
        argv,
        executable=executable,
        env=env,
        cwd=cwd or directory,
        stdin=None if 0 in close else subprocess.DEVNULL,
        stdout=None if 1 in close else subprocess.DEVNULL,
        stderr=None if 2 in close else subprocess.DEVNULL,
        pass_fds=pass_fds,
        preexec_fn=child,  # noqa: PLW1509
        restore_signals=restore_signals,
    )
    assert proc.wait(timeout=TIMEOUT) == 0
    report = read_report(directory, proc.pid)
    report.pid -= proc.pid  # 0 when the stand-in is the process that was started: nothing was forked
    return report, env


def problems(report: Report, args: list[bytes], env: dict[bytes, bytes]) -> list[str]:
    """What differs between what the stand-in saw and what the test sent."""
    found = []
    if report.pid != 0:
        found.append(f"pid: the stand-in is not the process that was started ({report.pid:+d})")
    if report.argv0 != b"ssh":
        found.append(f"argv[0] is {report.argv0!r}")
    if report.args != args:
        found.append(f"arguments {report.args!r} instead of {args!r}")
    wanted_env = [k + b"=" + v for k, v in env.items()]
    if report.env != wanted_env:
        found.append(f"environment differs: {set(report.env) ^ set(wanted_env)!r}")
    return found


def differences(plain: Report, through: Report) -> list[str]:
    a, b = plain.facts(), through.facts()
    return [f"{key}: plain {a[key]!r}, shld {b[key]!r}" for key in a if a[key] != b[key]]


def compare(
    stub_dir: Path, directory: Path, args: list[bytes], expect: list[bytes] | None = None, **kw
) -> tuple[list[str], list[str]]:
    """(what is wrong with plain ssh, what is wrong with shld), one list each; empty lists are the pass."""
    expect = args if expect is None else expect
    plain, env1 = start("ssh", expect, stub_dir, directory, **kw)  # plain ssh gets what shld must hand on
    through, env2 = start("shld", args, stub_dir, directory, **kw)
    mine = problems(plain, expect, env1)
    return mine, problems(through, expect, env2) + differences(plain, through)


def same(stub_dir: Path, directory: Path, args: list[bytes], expect: list[bytes] | None = None, **kw) -> None:
    plain_problems, through_problems = compare(stub_dir, directory, args, expect, **kw)
    assert plain_problems == [], "the witness itself is wrong"
    assert through_problems == []


# --- rule 8: the process, the arguments, the environment


BIG = b"y" * 100_000
ARGUMENTS = {
    "plain-removed": ([b"--plain", b"web01"], [b"web01"]),
    "plain-twice": ([b"--plain", b"--plain", b"-v", b"web01"], [b"-v", b"web01"]),
    "command-with-odd-words": (
        [b"web01", b"ls", b"", b"a b", b"\xff\xfe", b"x\ny", b"\xc3(", b"-n", b"--ir", b"'q'", b'"d"', b"\t"],
        None,
    ),
    "empty-only": ([b""], None),
    "empty-first": ([b"", b"web01"], None),
    "proxy-command-value": ([b"-o", b"ProxyCommand=a b", b"web01", b"id"], None),
    "plain-is-a-value": ([b"-o", b"--plain", b"web01", b"id"], None),
    "plain-after-host": ([b"web01", b"--plain"], None),
    "dash-G": ([b"-G", b"web01"], None),
    "dash-V": ([b"-V"], None),
    "dash-W": ([b"-W", b"h:22", b"web01"], None),
    "dash-O": ([b"-O", b"check", b"web01"], None),
    "no-command-no-terminal": ([b"web01"], None),
    "double-dash": ([b"--", b"web01"], None),
    "unknown-long": ([b"--frobnicate", b"web01"], None),
    "unknown-letter": ([b"-Z", b"web01"], None),
    "no-arguments-after-plain": ([b"--plain"], []),
    "many": ([b"web01", b"echo", *([b"x" * 50] * 500)], None),
    "one-huge": ([b"web01", b"echo", BIG], None),
}


@pytest.mark.parametrize("name", list(ARGUMENTS))
def test_pass_through_keeps_the_process_and_every_argument_byte(tmp_path, stub_dir, name):
    args, expect = ARGUMENTS[name]
    same(stub_dir, tmp_path, args, expect)


ENVIRONMENTS = {
    "empty-value": {b"EMPTY": b""},
    "equals-in-value": {b"A": b"b=c=d"},
    "invalid-utf8": {b"RAW": b"\xff\xfe\x80", b"E\xe9": b"x"},
    "newline": {b"NL": b"a\nb"},
    "many": {f"V{i}".encode(): b"x" * 100 for i in range(300)},
    "lang": {b"LANG": b"C", b"LC_ALL": b"C", b"TERM": b"xterm"},
}


@pytest.mark.parametrize("name", list(ENVIRONMENTS))
def test_pass_through_keeps_the_environment_byte_for_byte_and_in_order(tmp_path, stub_dir, name):
    same(stub_dir, tmp_path, [b"web01", b"ls"], env_extra=ENVIRONMENTS[name])


def test_pass_through_keeps_the_working_directory(tmp_path, stub_dir):
    where = tmp_path / "a dir é" / "in"
    where.mkdir(parents=True)
    same(stub_dir, tmp_path, [b"web01", b"ls"], cwd=where)


def test_pass_through_keeps_the_open_descriptors(tmp_path, stub_dir):
    pipes = [os.pipe() for _ in range(2)]
    try:
        keep = tuple(fd for pair in pipes for fd in pair)
        same(stub_dir, tmp_path, [b"web01", b"ls"], pass_fds=keep)
        report, _ = start("ssh", [b"web01", b"ls"], stub_dir, tmp_path, pass_fds=keep)
        assert {fd for fd, _, _ in report.fds} >= set(keep), "the witness must see the descriptors it was given"
    finally:
        for pair in pipes:
            for fd in pair:
                os.close(fd)


@pytest.mark.parametrize("fd", [0, 1, 2])
def test_pass_through_keeps_a_closed_standard_descriptor_closed(tmp_path, stub_dir, fd):
    plain, _ = start("ssh", [b"web01", b"ls"], stub_dir, tmp_path, close=(fd,))
    through, _ = start("shld", [b"web01", b"ls"], stub_dir, tmp_path, close=(fd,))
    assert differences(plain, through) == []


SIGNAL_SETS = {
    "defaults": dict(),
    "blocked": dict(block=(signal.SIGUSR1, signal.SIGHUP, signal.SIGTERM, signal.SIGUSR2)),
    "ignored": dict(ignore=(signal.SIGINT, signal.SIGQUIT, signal.SIGUSR2, signal.SIGTSTP, signal.SIGALRM)),
    "blocked-and-ignored": dict(block=(signal.SIGUSR1,), ignore=(signal.SIGUSR1, signal.SIGHUP)),
    "inherited-sigpipe-ignored": dict(restore_signals=False),
    "inherited-sigpipe-ignored-and-more": dict(restore_signals=False, ignore=(signal.SIGTERM,), block=(signal.SIGINT,)),
}


@pytest.mark.parametrize("name", list(SIGNAL_SETS))
def test_pass_through_keeps_the_signal_mask_and_the_ignored_signals(tmp_path, stub_dir, name):
    settings = SIGNAL_SETS[name]
    same(stub_dir, tmp_path, [b"web01", b"ls"], **settings)
    seen, _ = start("ssh", [b"web01", b"ls"], stub_dir, tmp_path, **settings)
    assert set(settings.get("block", ())) <= set(seen.blocked), "the witness must see the mask it was given"
    assert set(int(s) for s in settings.get("ignore", ())) <= set(seen.ignored)
    assert (int(signal.SIGPIPE) in seen.ignored) == (settings.get("restore_signals") is False)


# --- null controls: the comparison can fail


def test_null_control_a_witness_that_loses_the_empty_argument_turns_the_comparison_red(tmp_path, stub_dir):
    args = [b"web01", b"echo", b"", b"x"]
    plain_problems, through_problems = compare(stub_dir, tmp_path, args, env_extra={b"STUB_LOSE_EMPTY": b"1"})
    assert plain_problems and "arguments" in plain_problems[0]
    assert through_problems and "arguments" in through_problems[0]


def test_null_control_two_different_starts_are_told_apart(tmp_path, stub_dir):
    (tmp_path / "x").mkdir()
    first, _ = start("ssh", [b"web01", b"ls"], stub_dir, tmp_path)
    for settings, key in (
        (dict(block=(signal.SIGUSR1,)), "blocked"),
        (dict(ignore=(signal.SIGUSR2,)), "ignored"),
        (dict(restore_signals=False), "ignored"),
        (dict(env_extra={b"X": b"1"}), "env"),
        (dict(cwd=tmp_path / "x"), "cwd"),
    ):
        other, _ = start("ssh", [b"web01", b"ls"], stub_dir, tmp_path, **settings)
        assert [d for d in differences(first, other) if d.startswith(key)], settings
    other, _ = start("ssh", [b"web01", b"ls"], stub_dir, tmp_path, close=(0,))
    assert differences(first, other), "a closed stdin must show"
    assert differences(first, first) == []


def test_null_control_a_changed_environment_or_argument_is_reported_against_what_was_sent(tmp_path, stub_dir):
    report, env = start("ssh", [b"web01", b"ls"], stub_dir, tmp_path)
    assert problems(report, [b"web01", b"ls"], env) == []
    assert problems(report, [b"web01", b"lx"], env)
    assert problems(report, [b"web01", b"ls"], {**env, b"EXTRA": b"1"})
    report.pid = 7
    assert problems(report, [b"web01", b"ls"], env)
    report.pid, report.argv0 = 0, b"/usr/bin/ssh"
    assert problems(report, [b"web01", b"ls"], env)


@pytest.mark.parametrize("ignored", [False, True], ids=["default-action", "ignored-at-start"])
def test_a_program_of_a_session_gets_the_size_limit_signal_as_the_tool_was_started_with_it(tmp_path, stub_dir, ignored):
    """Every `ssh` that the tool starts (`-G`, `-V` and the login, as far as the witness gets), seen by a witness
    written in C (a Python witness starts with SIGXFSZ ignored): what the tool did to the signal for itself is not
    handed on."""
    env = {"PATH": f"{stub_dir}:/usr/bin:/bin", "STUB_DIR": str(tmp_path)}
    ignore = (signal.SIGXFSZ,) if ignored else ()
    with Session(tmp_path, "", argv=[shld(), "web01"], env_extra=env, ignore=ignore) as s:
        assert s.end() == ("exited", 0), s.received
    lines = [line.split() for line in (tmp_path / "calls").read_text().splitlines()]
    assert len(lines) >= 3 and lines[0][0] == "G", lines  # at least `-G`, `-V` and the login
    for _, pid in lines:
        seen = read_report(tmp_path, int(pid))
        assert (int(signal.SIGXFSZ) in seen.ignored) == ignored, (pid, seen.ignored)


# --- rule 2: ssh -G runs only for a session, once, with the arguments of the user


def run_tool(tmp_path, args, *, mode="exit", arg=0, env_extra=None):
    """A terminal of our own, `shld args` in it, the Python stand-in for ssh in PATH."""
    env = {"PATH": _path_with_stub(tmp_path), **(env_extra or {})}
    return Session(tmp_path, mode, arg, argv=[shld(), *args], env_extra=env)


def g_calls(directory: Path) -> list[str]:
    path = directory / "g-calls"
    return path.read_text().splitlines() if path.exists() else []


# Every reason of group 1 of the rules, with a terminal and a good TERM, so that the reason is the only one. The
# second item is what ssh must receive when it is not the same as the arguments (`--plain` is taken out).
GROUP_1 = {
    "remote-command": (["web01", "ls"], None),
    "plain": (["--plain", "web01"], ["web01"]),
    "unknown-long": (["--frobnicate", "web01"], None),
    "unknown-letter": (["-Z", "web01"], None),
    "no-host": (["-v"], None),
    "dash-f": (["-f", "web01"], None),
    "dash-M": (["-M", "web01"], None),
    "dash-N": (["-N", "web01"], None),
    "dash-n": (["-n", "web01"], None),
    "dash-O": (["-O", "check", "web01"], None),
    "dash-Q": (["-Q", "cipher"], None),
    "dash-S": (["-S", "sock", "web01"], None),
    "dash-s": (["-s", "web01", "sftp"], None),
    "dash-T": (["-T", "web01"], None),
    "dash-V": (["-V"], None),
    "dash-W": (["-W", "h:22", "web01"], None),
    "bundle": (["-vN", "web01"], None),
    "after-host": (["web01", "-T"], None),
}


@pytest.mark.parametrize("name", list(GROUP_1))
def test_ssh_dash_G_never_runs_when_the_arguments_decide(tmp_path, name):
    args, expect = GROUP_1[name]
    with run_tool(tmp_path, args, mode="report") as s:
        assert s.expect(b"UP"), s.received  # the stand-in is running, with the terminal
        s.type(b"q")
        assert s.end() == ("exited", 0)
    assert g_calls(tmp_path) == []
    assert json.loads((tmp_path / "report.json").read_text())["argv"] == (args if expect is None else expect)


@pytest.mark.parametrize("term", ["dumb", ""])
def test_ssh_dash_G_never_runs_with_a_terminal_that_cannot_do_a_session(tmp_path, term):
    with run_tool(tmp_path, ["web01"], mode="report", env_extra={"TERM": term}) as s:
        assert s.expect(b"UP"), s.received
        s.type(b"q")
        assert s.end() == ("exited", 0)
    assert g_calls(tmp_path) == []


def test_ssh_dash_G_runs_once_with_the_arguments_of_the_user_before_a_session(tmp_path):
    args = ["-p", "22", "-v", "web01", "-A"]  # also an option after the host
    with run_tool(tmp_path, args, mode="report") as s:
        session_up(s)
        s.type(b"q")
        assert s.end() == ("exited", 0)
    assert [json.loads(line) for line in g_calls(tmp_path)] == [["-p", "22", "-v", "-A", "-G", "--", "web01"]]
    words = session_words(json.loads((tmp_path / "report.json").read_text())["argv"])
    assert words == ["-p", "22", "-v", "-A", "-t", "--", "web01"]


# --- rule 2, terminal: `ssh -G` (and the `Match exec` programs of the configuration) behave as they do under a shell


def ask_for_the_configuration(tmp_path, client: str, env: dict[str, str]) -> Session:
    """Plain `ssh -G web01` (the stand-in itself) or `shld web01` (which asks for `-G` first), on a terminal."""
    path = _path_with_stub(tmp_path)
    argv = [str(tmp_path / "bin" / "ssh"), "-G", "web01"] if client == "ssh" else [shld(), "web01"]
    return Session(tmp_path, "exit", 0, argv=argv, env_extra={"PATH": path, **env})


def the_pids_of_the_hanging_call(tmp_path) -> list[int]:
    assert wait_for(lambda: (tmp_path / "g-pids").exists(), 20), "the call of -G did not start"
    assert wait_for(lambda: len((tmp_path / "g-pids").read_text().split()) == 2, 5)
    return [int(word) for word in (tmp_path / "g-pids").read_text().split()]


@pytest.mark.parametrize("client", ["ssh", "shld"])
def test_ctrl_c_during_ssh_dash_G_ends_it_and_the_programs_it_started_as_it_does_for_plain_ssh(tmp_path, client):
    with ask_for_the_configuration(tmp_path, client, {"STUB_G_HANG": "25"}) as s:
        pids = the_pids_of_the_hanging_call(tmp_path)
        assert all(alive(pid) for pid in pids), "null control: both are there before the key"
        s.type(b"\x03")
        assert s.end() is not None, s.received
        assert wait_for(lambda: not any(alive(pid) for pid in pids), 10), [pid for pid in pids if alive(pid)]
        if client == "shld":
            assert s.end() == ("signaled", int(signal.SIGINT))  # the tool ends too, as before the call had a group


@pytest.mark.parametrize("client", ["ssh", "shld"])
def test_ctrl_z_during_ssh_dash_G_stops_it_and_the_programs_it_started_as_it_does_for_plain_ssh(tmp_path, client):
    with ask_for_the_configuration(tmp_path, client, {"STUB_G_HANG": "3"}) as s:
        pids = the_pids_of_the_hanging_call(tmp_path)
        s.type(b"\x1a")
        assert s.status() == ("stopped", 0), s.received

        def states() -> list[str]:
            table = process_table()
            return [table[pid][1][:1] if pid in table else "-" for pid in pids]

        assert wait_for(lambda: states() == ["T", "T"], 10), states()
        s.fg()
        for pid in pids:  # a shell continues the whole group; the stand-in for the shell only the process it started
            os.kill(pid, signal.SIGCONT)
        assert s.end(30) == ("exited", 0), s.received


@pytest.mark.parametrize("client", ["ssh", "shld"])
def test_a_program_of_ssh_dash_G_can_ask_on_the_terminal_as_under_plain_ssh(tmp_path, client):
    with ask_for_the_configuration(tmp_path, client, {"STUB_G_TTY": "1"}) as s:
        assert wait_for(lambda: (tmp_path / "g-asking").exists(), 20), "the call of -G did not start"
        s.type(b"hello\r")
        assert wait_for(lambda: (tmp_path / "g-tty-line").exists(), 20), s.received
        assert (tmp_path / "g-tty-line").read_text() == "hello\n"
        assert s.end(30) == ("exited", 0), s.received


def config_file(tmp_path, text: str) -> dict[str, str]:
    path = tmp_path / "g-output"
    path.write_text(text)
    return {"STUB_G_OUTPUT": str(path)}


@pytest.mark.parametrize(
    "text",
    ["remotecommand ls -l\n", "sessiontype none\n", "sessiontype subsystem\n", "requesttty no\n", "requesttty false\n"],
)
def test_the_configuration_can_still_turn_a_session_into_pass_through(tmp_path, text):
    env = config_file(tmp_path, "host web01\n" + text)
    with run_tool(tmp_path, ["-p", "22", "web01"], mode="report", env_extra=env) as s:
        assert s.expect(b"UP"), s.received
        s.type(b"q")
        assert s.end() == ("exited", 0)
    assert len(g_calls(tmp_path)) == 1
    assert json.loads((tmp_path / "report.json").read_text())["argv"] == ["-p", "22", "web01"]  # as the user typed it


def test_a_failed_ssh_dash_G_passes_through_and_its_message_is_not_shown(tmp_path):
    env = {"STUB_G_STATUS": "255", "STUB_G_STDERR": "G-SECRET-MESSAGE bad configuration option\n"}
    with run_tool(tmp_path, ["web01"], mode="report", env_extra=env) as s:
        assert s.expect(b"UP"), s.received
        s.type(b"q")
        assert s.end() == ("exited", 0)
        assert b"G-SECRET-MESSAGE" not in s.received
    assert len(g_calls(tmp_path)) == 1
    assert json.loads((tmp_path / "report.json").read_text())["argv"] == ["web01"]


@pytest.mark.parametrize("option", [["--ir"], ["--no-history"], ["--tmux", "w1"]])
@pytest.mark.parametrize(
    "env_extra",
    [{"text": "remotecommand ls -l\n"}, {"text": "requesttty no\n"}, {"status": "255"}],
    ids=["remotecommand", "requesttty", "ssh-G-fails"],
)
def test_own_options_that_promise_something_end_with_exit_2_when_only_ssh_dash_G_makes_it_pass_through(
    tmp_path, option, env_extra
):
    env = (
        config_file(tmp_path, "host web01\n" + env_extra["text"])
        if "text" in env_extra
        else {"STUB_G_STATUS": env_extra["status"]}
    )
    with run_tool(tmp_path, [*option, "web01"], mode="report", env_extra=env) as s:
        assert s.end() == ("exited", 2), s.received
        assert b"shld: " + option[0].encode() + b" needs an interactive session on a terminal" in s.received
    assert len(g_calls(tmp_path)) == 1
    assert not (tmp_path / "report.json").exists(), "no ssh was started for the user"
    # null control: the same configuration without the option passes through, and ssh runs
    other = tmp_path / "without"
    other.mkdir()
    env2 = config_file(other, "host web01\n" + env_extra.get("text", "remotecommand ls\n"))
    with run_tool(other, ["web01"], mode="report", env_extra=env2) as s:
        assert s.expect(b"UP"), s.received
        s.type(b"q")
        assert s.end() == ("exited", 0)
    assert (other / "report.json").exists()


def test_the_escape_character_comes_from_ssh_dash_G(tmp_path):
    # Null control first: the default `~` takes `~^Z` and stops the tool.
    with run_tool(tmp_path, ["web01"], mode="echo") as s:
        session_up(s)
        s.type(b"~\x1a")
        assert s.status() == ("stopped", 0)
        s.fg()
        s.type(b"q")
        assert s.end() == ("exited", 0)
    assert (tmp_path / "typed.hex").read_text().split() == [], "ssh must not see `~^Z`"
    # With `escapechar none` in the configuration the same keys go to ssh.
    other = tmp_path / "none"
    other.mkdir()
    env = config_file(other, "escapechar none\n")
    with run_tool(other, ["web01"], mode="echo", env_extra=env) as s:
        session_up(s)
        s.type(b"~\x1a")
        assert wait_for(
            lambda: (other / "typed.hex").exists() and (other / "typed.hex").read_text().split() == ["7e", "1a"], 5
        ), "ssh must see `~^Z`"
        s.type(b"q")
        assert s.end() == ("exited", 0)


# --- rules 4, 6, 7: what the tool says itself


def tool(args, tmp_path, stub_dir, **kw):
    env = {**os.environ, "PATH": f"{stub_dir}:/usr/bin:/bin", "STUB_DIR": str(tmp_path), "TERM": "xterm"}
    return subprocess.run(  # noqa: S603
        [shld(), *args], env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT, **kw
    )


def test_version(tmp_path, stub_dir):
    run = tool(["--version"], tmp_path, stub_dir)
    assert (run.returncode, run.stdout, run.stderr) == (0, b"shld 0.0.0\n", b"")
    assert calls(tmp_path) == []


def test_no_arguments_is_usage_and_exit_2(tmp_path, stub_dir):
    run = tool([], tmp_path, stub_dir)
    assert (run.returncode, run.stdout, run.stderr) == (2, b"", b"usage: shld [options] [user@]host [command]\n")
    assert calls(tmp_path) == []


NOT_YET = ["--facts", "--no-facts", "--no-filter"]
SUBCOMMANDS = ["get", "put", "facts", "diff", "note", "out", "play", "report"]  # `ls` and `verify` are built


@pytest.mark.parametrize("name", NOT_YET + SUBCOMMANDS)
def test_what_is_not_built_yet_ends_with_exit_2_before_anything_is_started(tmp_path, stub_dir, name):
    shapes = [[name], [name, "x"], ["--plain", name, "x", "web01"], ["-p", "22", name, "x", "web01", "ls"]]
    if name in SUBCOMMANDS:
        shapes = [[name], [name, "web01"], [name, "--plain"]]
    for args in shapes:
        run = tool(args, tmp_path, stub_dir)
        assert (run.returncode, run.stdout, run.stderr) == (2, b"", f"shld: {name} is not available yet\n".encode()), (
            args
        )
    assert calls(tmp_path) == []


def test_a_subcommand_name_is_a_host_after_double_dash_or_an_option(tmp_path, stub_dir):
    run = tool(["--", "get", "ls"], tmp_path, stub_dir)  # with a command: runs ssh as it is
    assert run.returncode == 0
    assert calls(tmp_path) == ["N"]
    assert read_report(tmp_path, int((tmp_path / "calls").read_text().split()[1])).args == [b"--", b"get", b"ls"]


@pytest.mark.parametrize("name", ["ls", "verify"])
@pytest.mark.parametrize("before", [["--"], ["-p", "22"], ["-l", "someone"]])
def test_ls_and_verify_are_a_host_when_they_are_not_the_first_word(tmp_path, stub_dir, name, before):
    """Null control for the commands `ls` and `verify`: only as the first word they are commands. Without a terminal a
    host name alone runs `ssh` as it is, with the arguments as given."""
    run = tool([*before, name], tmp_path, stub_dir)
    assert run.returncode == 0, run
    assert calls(tmp_path) == ["N"]
    assert read_report(tmp_path, int((tmp_path / "calls").read_text().split()[1])).args == [
        a.encode() for a in [*before, name]
    ]


def test_a_host_that_a_session_does_not_support_ends_with_exit_2_and_does_not_show_the_name(tmp_path):
    for host in ["a;b", "$(id)", "a\x1b[31mb", "-x", ""]:
        args = ["--", host] if host.startswith("-") else [host]
        with run_tool(tmp_path, args) as s:
            assert s.end() == ("exited", 2), host
            assert b"shld: this host name is not supported in a session, use --plain" in s.received
            assert not host or host.encode() not in s.received
    assert g_calls(tmp_path) == []
    assert not (tmp_path / "typed.hex").exists()


def test_a_host_the_session_does_not_support_goes_through_with_plain(tmp_path, stub_dir):
    run = tool(["--plain", "a;b"], tmp_path, stub_dir)
    assert run.returncode == 0
    assert calls(tmp_path) == ["N"]


# --- rule 9: finding ssh


def stub_copy(where: Path, stub_dir: Path) -> Path:
    where.mkdir(parents=True, exist_ok=True)
    shutil.copy(stub_dir / "ssh", where / "ssh")
    return where


def run_with_path(tmp_path, path: str | None, args=None, binary=None, cwd=None):
    env = {"STUB_DIR": str(tmp_path), "HOME": str(tmp_path)}
    if path is not None:
        env["PATH"] = path
    return subprocess.run(  # noqa: S603
        [str(binary or shld()), *(args or ["web01"])],
        env=env,
        cwd=cwd or tmp_path,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=TIMEOUT,
    )


def test_a_link_called_ssh_that_leads_to_the_tool_is_skipped(tmp_path, stub_dir):
    link = tmp_path / "a"
    link.mkdir()
    (link / "ssh").symlink_to(shld())
    real = stub_copy(tmp_path / "b", stub_dir)
    run = run_with_path(tmp_path, f"{link}:{real}")
    assert (run.returncode, run.stderr) == (0, b"")
    assert calls(tmp_path) == ["N"]  # the stand-in ran once: no endless loop


def test_a_hard_link_called_ssh_is_skipped_by_device_and_inode(tmp_path, stub_dir):
    copy_dir = tmp_path / "copy"
    copy_dir.mkdir()
    copy = copy_dir / "shld"
    shutil.copy(shld(), copy)
    link = tmp_path / "a"
    link.mkdir()
    os.link(copy, link / "ssh")
    real = stub_copy(tmp_path / "b", stub_dir)
    run = run_with_path(tmp_path, f"{link}:{real}", binary=copy)  # started by its own name, found again as `ssh`
    assert (run.returncode, run.stderr) == (0, b"")
    assert calls(tmp_path) == ["N"]
    # Null control: another file with the same content is not the tool itself and is run (it finds the stand-in).
    other = tmp_path / "c"
    other.mkdir()
    shutil.copy(shld(), other / "ssh")
    run = run_with_path(tmp_path, f"{other}:{real}")
    assert (run.returncode, run.stderr) == (0, b"")
    assert calls(tmp_path) == ["N", "N"]


def test_only_the_tool_in_path_is_not_found(tmp_path):
    link = tmp_path / "a"
    link.mkdir()
    (link / "ssh").symlink_to(shld())
    run = run_with_path(tmp_path, str(link))
    assert (run.returncode, run.stdout, run.stderr) == (255, b"", b"shld: cannot find ssh in PATH\n")


def test_relative_path_entries_and_a_missing_path_are_not_searched(tmp_path, stub_dir):
    stub_copy(tmp_path / "rel", stub_dir)
    for path in ["rel", ".", "rel:.:", "", None]:
        run = run_with_path(tmp_path, path)
        assert (run.returncode, run.stdout, run.stderr) == (255, b"", b"shld: cannot find ssh in PATH\n"), path
    assert calls(tmp_path) == []


def test_a_directory_or_a_file_that_cannot_run_is_not_ssh(tmp_path, stub_dir):
    (tmp_path / "d" / "ssh").mkdir(parents=True)
    (tmp_path / "n").mkdir()
    (tmp_path / "n" / "ssh").write_text("x")
    (tmp_path / "n" / "ssh").chmod(0o644)
    real = stub_copy(tmp_path / "b", stub_dir)
    run = run_with_path(tmp_path, f"{tmp_path / 'd'}:{tmp_path / 'n'}:{real}")
    assert (run.returncode, run.stderr) == (0, b"")
    assert calls(tmp_path) == ["N"]


def test_an_ssh_that_cannot_be_started_is_reported_and_ends_with_255(tmp_path):
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "ssh").write_bytes(b"\x00\x01 not a program")
    (bad / "ssh").chmod(stat.S_IRWXU)
    run = run_with_path(tmp_path, str(bad))
    assert run.returncode == 255
    assert run.stdout == b""
    assert run.stderr.startswith(b"shld: cannot run ssh: ")
    assert run.stderr.count(b"\n") == 1


def test_the_session_uses_the_same_search(tmp_path, stub_dir):
    # A terminal and nothing found: the session cannot start, with the same message and status.
    with Session(tmp_path, "exit", 0, argv=[shld(), "web01"], env_extra={"PATH": str(tmp_path / "nothing")}) as s:
        assert s.end() == ("exited", 255)
        assert b"shld: cannot find ssh in PATH" in s.received
