"""Smoke test of the record, the receipt, `shld ls` and `shld verify` through the real entry point (the built binary
`target/debug/shld`), as subprocesses.

A session runs on a pseudo terminal with a stand-in `ssh` first in PATH, as in tests/test_smoke_comfort.py: the stand-in
answers the calls of the shared connection and, for the session, does what `sshd` does: it runs the start command with
`sh -c`, here on this machine, with a `HOME` of its own. So the real start command, the real bash start file, the real
marks and the real record run; only the network is missing. `ls` and `verify` run without a terminal, as in a script.

Same rules as the other smoke tests: real entry point, returncode and output pinned together, a null control for each
witness, a timeout on everything, a missing binary is a failure.
"""

import json
import os
import pty
import re
import select
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# `SHLD_BIN` as in the lab (`lab/cases.py`): the container runs the Linux binary, not the one of this Mac.
BINARY = Path(os.environ["SHLD_BIN"]) if os.environ.get("SHLD_BIN") else ROOT / "target" / "debug" / "shld"

# `-V` prints its line on stderr, like the real one; `SSH_VERSION_EXIT` makes it fail (null control).
STAND_IN_SSH = """#!/bin/sh
[ -n "$SSH_MARK" ] && echo started >>"$SSH_MARK"
mode=session
sock=
while [ $# -gt 0 ]; do
    case "$1" in
    -S) sock=$2; shift ;;
    -G) mode=config ;;
    -M) mode=master ;;
    -V) echo "OpenSSH_stand-in, for tests" >&2; exit "${SSH_VERSION_EXIT:-0}" ;;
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
if [ $# -ge 2 ]; then
    shift
    exec sh -c "$*"
fi
echo PLAIN-SESSION
exit 0
"""

CSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
ARROWS = (b"\xe2\x9d\xaf", b"> ")


def install(tmp_path: Path) -> dict[str, str]:
    """The environment for the tool: the stand-in first in PATH and a `HOME` of its own."""
    d = tmp_path / "bin"
    d.mkdir()
    (d / "ssh").write_text(STAND_IN_SSH)
    (d / "ssh").chmod(0o755)
    home = tmp_path / "home"
    home.mkdir()
    lang = "en_US.UTF-8" if sys.platform == "darwin" else "C.UTF-8"
    return {"PATH": f"{d}:/usr/bin:/bin", "TERM": "xterm", "HOME": str(home), "LANG": lang, "USER": "smoke"}


def run_on_terminal(
    args: list[str], env: dict[str, str], lines: list[bytes], raw: bool = False, stderr_gone: bool = False
) -> tuple[int, str]:
    """Run `shld args` on a pseudo terminal; type each of `lines` after the prompt of the tool (or, when it does not
    come, after the output has been quiet). Returns the exit status and everything it wrote, without colours unless
    `raw`. With `stderr_gone` the standard error is a terminal of its own that is closed after the first line: what the
    tool writes there afterwards, the receipt included, cannot be written."""
    assert BINARY.is_file(), f"{BINARY} is missing: run `cargo build --locked` (scripts/check.sh builds it first)"
    err_master, err_slave = os.openpty() if stderr_gone else (-1, -1)
    pid, master = pty.fork()
    if pid == 0:  # the child becomes shld
        if stderr_gone:
            os.dup2(err_slave, 2)
        os.execve(str(BINARY), [str(BINARY), *args], env)  # noqa: S606  # the binary under test, fixed path
    if stderr_gone:
        os.close(err_slave)
    out = b""
    typed = 0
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
        if typed < len(lines) and any(a in out for a in ARROWS) and time.monotonic() - quiet_since > 0.5:
            os.write(master, lines[typed])
            typed += 1
            quiet_since = time.monotonic()
            if stderr_gone and typed == 1 and err_master >= 0:
                os.close(err_master)
                err_master = -1
    else:
        os.kill(pid, signal.SIGKILL)  # the child that this test started, by its pid
    _, status = os.waitpid(pid, 0)
    os.close(master)
    if err_master >= 0:
        os.close(err_master)
    text = out.decode(errors="replace")
    return os.waitstatus_to_exitcode(status), text if raw else CSI.sub("", text)


def sessions(env: dict[str, str]) -> list[Path]:
    """The session directories of the store of this `HOME`, oldest first."""
    cases = Path(env["HOME"]) / ".local" / "share" / "sshield" / "cases"
    return sorted(cases.glob("*/*")) if cases.is_dir() else []


def start_of(directory: Path) -> dict:
    return json.loads((directory / "events.jsonl").read_text().splitlines()[0])


def test_the_first_line_of_the_record_says_how_the_session_was_started(tmp_path: Path) -> None:
    env = install(tmp_path)
    args = ["--case", "acme-0142", "--no-history", "-p", "2222", "-o", "SetEnv=DB_PASSWORD=hunter2", "web01"]
    code, text = run_on_terminal(args, env, [b"exit 0\r"])
    (directory,) = sessions(env)
    start = start_of(directory)
    assert start["mode"] == "comfort", (start, code, text)
    assert start["ssh_version"] == "OpenSSH_stand-in, for tests", start
    # the whole command line: own options, their values, the user's options and the host; the secret is not there
    assert start["argv"][:6] == ["--case", "acme-0142", "--no-history", "-p", "2222", "-o"], start["argv"]
    assert start["argv"][-1] == "web01" and len(start["argv"]) == len(args), start["argv"]
    assert "hunter2" not in json.dumps(start) and "[redacted:" in start["argv"][6], start["argv"]


def test_null_control_a_plain_command_line_and_an_ssh_that_gives_no_version(tmp_path: Path) -> None:
    env = {**install(tmp_path), "SSH_VERSION_EXIT": "1"}
    run_on_terminal(["web01"], env, [b"exit 0\r"])
    (directory,) = sessions(env)
    start = start_of(directory)
    assert start["argv"] == ["web01"] and start["ssh_version"] is None, start


def test_ir_is_the_mode_of_the_start_line(tmp_path: Path) -> None:
    env = install(tmp_path)
    # On a host with bash 3 (this Mac) `--ir` is refused after the start line was written; the line is what counts here.
    run_on_terminal(["--ir", "web01"], env, [b"exit 0\r"])
    (directory,) = sessions(env)
    assert start_of(directory)["mode"] == "ir"
    assert start_of(directory)["argv"] == ["--ir", "web01"]


def run_plain(args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess:
    """Run `shld args` with no terminal at all (a script, a pipe) and a time limit."""
    assert BINARY.is_file(), f"{BINARY} is missing"
    return subprocess.run(  # noqa: S603  # the binary under test, fixed path
        [str(BINARY), *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )


def test_a_session_ends_with_a_receipt_and_its_record_is_listed_and_verified(tmp_path: Path) -> None:
    env = install(tmp_path)
    code, text = run_on_terminal(
        ["--case", "acme-0142", "web01"], env, [b"echo first\r", b"echo second\r", b"exit 0\r"]
    )
    assert code == 0, text
    receipt = text[text.index("shld     web01") :].replace("\r\n", "\n")
    assert re.match(r"shld     web01  \d\d:\d\d:\d\d  [23] commands \(host report\)\n", receipt), receipt
    for line in (
        "host     sshield files: none written by design",
        "         sshield processes: not checked",
        "visible  to the system owner: login records, shell history (kept as the host keeps it)",
        "programs shld started on the host: sh, bash, base64, stty, head",
    ):
        assert line in receipt, (line, receipt)
    (directory,) = sessions(env)
    assert f"record   {directory}" in receipt and "may contain secrets shown on screen" in receipt, receipt
    seal = re.search(r"^seal     ([0-9a-f]{64})   keep it separately", receipt, re.M)
    assert seal, receipt
    # the record is in the list: the identifier is the first word, with the count and the state
    listed = run_plain(["ls"], env)
    assert listed.returncode == 0 and listed.stderr == "", listed
    (line,) = listed.stdout.splitlines()
    fields = line.split()
    assert fields[0] == directory.name and fields[4] == "acme-0142" and fields[-1] == "sealed", line
    assert fields[5] in {"2", "3"}, line
    assert run_plain(["ls", "--case", "other"], env).stdout == ""
    # verify takes that word, or `last`, or a beginning of it; the seal is the one of the receipt
    for word in (fields[0], "last", fields[0][:12]):
        verdict = run_plain(["verify", word], env)
        want = f"sealed, intact\nsession {directory.name}\nseal {seal.group(1)}\n"
        assert (verdict.returncode, verdict.stdout) == (0, want), (word, verdict)
    # null control: one changed byte of the output is found, with its own exit status and no seal line
    raw = directory / "stream.raw"
    data = bytearray(raw.read_bytes())
    data[len(data) // 2] ^= 0x01
    raw.write_bytes(bytes(data))
    altered = run_plain(["verify", "last"], env)
    assert altered.returncode == 1 and altered.stdout.startswith("altered: "), altered
    assert "seal " not in altered.stdout, altered


def receipt_of(text: str) -> str:
    """The receipt at the end of what the tool wrote: from its first line on, with plain line ends."""
    return text[text.index("shld     web01") :].replace("\r\n", "\n")


def test_a_session_that_is_not_recorded_says_so_in_the_receipt_and_leaves_nothing(tmp_path: Path) -> None:
    env = install(tmp_path)
    code, text = run_on_terminal(["--no-record", "web01"], env, [b"echo a\r", b"exit 0\r"])
    assert code == 0, text
    receipt = receipt_of(text)
    assert re.match(r"shld     web01  \d\d:\d\d:\d\d  2 commands \(host report\)\n", receipt), receipt
    assert receipt.endswith("record   not recorded (--no-record)\n"), receipt
    assert "seal" not in receipt and "/sshield/" not in receipt, receipt
    assert sessions(env) == []
    # null control: the same session with a record has the path and the seal in the same place
    code, text = run_on_terminal(["web01"], env, [b"echo a\r", b"exit 0\r"])
    assert "record   /" in receipt_of(text) and "\nseal     " in receipt_of(text)


def test_the_receipt_names_what_did_not_happen_and_what_did_not_run(tmp_path: Path) -> None:
    env = install(tmp_path)
    _, text = run_on_terminal(["web01"], env, [b"exit 0\r"])
    receipt = receipt_of(text)
    # the programs of `--ir`, `shsu` and `--tmux` are not named when they did not run; nothing says "none found"
    for absent in ("env", "sudo", "tmux", "none found", "clean", "history is NOT", "not covered"):
        assert absent not in receipt.replace("sshield", ""), (absent, receipt)
    assert "timeline:" not in receipt and "incomplete" not in receipt, receipt
    # null control: each of them is named when it did happen
    _, text = run_on_terminal(["--no-history", "web01"], env, [b"exit 0\r"])
    receipt = receipt_of(text)
    assert "history is NOT written" in receipt and "not covered:" in receipt, receipt


def test_a_gap_in_the_marks_is_in_the_receipt_with_the_time_it_began(tmp_path: Path) -> None:
    env = install(tmp_path)
    lines = [b"echo a\r", b"PROMPT_COMMAND=; PS1='$ '\r", b"echo b\r", b"echo c\r", b"exit 0\r"]
    _, text = run_on_terminal(["web01"], env, lines)
    receipt = receipt_of(text)
    assert re.search(
        r"^ {9}timeline: may be incomplete, no marks after "
        r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d\d:\d\d, 3 lines entered since$",
        receipt,
        re.M,
    ), receipt


def test_the_receipt_has_colours_on_a_terminal_and_none_with_no_color_and_the_same_words(tmp_path: Path) -> None:
    env = install(tmp_path)
    _, coloured = run_on_terminal(["web01"], env, [b"exit 0\r"], raw=True)
    _, plain = run_on_terminal(["web01"], {**env, "NO_COLOR": "1"}, [b"exit 0\r"], raw=True)
    # what the tool wrote after the session: everything after the `exit` that the shell echoed
    after = lambda t: t[t.rindex("exit\r\n") + 6 :]  # noqa: E731
    assert "\x1b[" in after(coloured), after(coloured)
    assert "\x1b[" not in after(plain), after(plain)
    words = lambda t: re.sub(r"\d\d:\d\d:\d\d|[0-9a-f]{64}|/\S*sshield\S*", "X", CSI.sub("", after(t)))  # noqa: E731
    assert words(coloured) == words(plain) and "shld     web01" in words(plain), (words(coloured), words(plain))


def test_the_exit_status_of_the_session_is_the_one_of_ssh_when_the_receipt_cannot_be_written(tmp_path: Path) -> None:
    env = install(tmp_path)
    code, text = run_on_terminal(["web01"], env, [b"exit 7\r"], stderr_gone=True)
    assert code == 7, (code, text)
    # null control: the same with a standard error that works gives the same status and a receipt
    code, text = run_on_terminal(["web01"], env, [b"exit 7\r"])
    assert code == 7 and "shld     web01" in text, (code, text)
    # the record was sealed in both
    assert all(run_plain(["verify", d.name], env).returncode == 0 for d in sessions(env))


def test_a_session_that_is_killed_is_unsealed_and_the_list_and_the_check_say_so(tmp_path: Path) -> None:
    env = install(tmp_path)
    pid, master = pty.fork()
    if pid == 0:
        os.execve(str(BINARY), [str(BINARY), "web01"], env)  # noqa: S606  # the binary under test
    out = b""
    deadline = time.monotonic() + 25
    try:
        while time.monotonic() < deadline and not any(a in out for a in ARROWS):
            if select.select([master], [], [], 0.2)[0]:
                out += os.read(master, 4096)
        os.write(master, b"echo still-here\r")
        while time.monotonic() < deadline and b"still-here\r\n" not in out.replace(b"echo still-here", b""):
            if select.select([master], [], [], 0.2)[0]:
                out += os.read(master, 4096)
        (directory,) = sessions(env)
        # while it runs
        assert run_plain(["ls"], env).stdout.split()[-1] == "running"
        running = run_plain(["verify", "last"], env)
        assert (running.returncode, running.stdout, running.stderr) == (2, "", "shld: session is still running\n")
    finally:
        os.kill(pid, signal.SIGKILL)  # the tool that this test started, by its pid
        os.close(master)  # before the wait: a process that ends on a terminal nobody reads can hang on macOS
        os.waitpid(pid, 0)
    listed = run_plain(["ls"], env)
    assert listed.stdout.split()[-1] == "unsealed", listed
    verdict = run_plain(["verify", directory.name], env)
    assert (verdict.returncode, verdict.stdout) == (
        3,
        f"unsealed (ended abruptly), chain intact\nsession {directory.name}\n",
    ), verdict
    assert verdict.stderr == ""


def test_ls_and_verify_only_read_they_start_no_ssh_and_make_no_store(tmp_path: Path) -> None:
    env = install(tmp_path)
    mark = tmp_path / "started"
    env = {**env, "SSH_MARK": str(mark)}
    store = Path(env["HOME"]) / ".local" / "share" / "sshield"
    # no store: nothing listed, nothing made, `verify last` says so
    assert (run_plain(["ls"], env).returncode, run_plain(["ls"], env).stdout) == (0, "")
    refused = run_plain(["verify", "last"], env)
    assert (refused.returncode, refused.stdout, refused.stderr) == (2, "", "shld: there are no sessions\n")
    assert not store.exists() and not mark.exists()
    # null control: a session does start the stand-in, and then there is something to read
    run_on_terminal(["web01"], env, [b"exit 0\r"])
    assert mark.exists()
    mark.unlink()
    before = sorted(str(p) for p in store.rglob("*"))
    for args in (["ls"], ["ls", "--case", "default"], ["verify", "last"], ["verify", "2027"], ["verify", "../x"]):
        run_plain(args, env)
    assert not mark.exists(), "ls or verify started ssh"
    assert sorted(str(p) for p in store.rglob("*")) == before, "ls or verify changed the store"


def test_ls_and_verify_refuse_what_they_do_not_know_with_status_2_and_a_clean_message(tmp_path: Path) -> None:
    env = install(tmp_path)
    run_on_terminal(["web01"], env, [b"exit 0\r"])
    name = sessions(env)[0].name
    for args, message in (
        (["verify"], "usage: shld verify SESSION\n"),
        (["verify", "a", "b"], "usage: shld verify SESSION\n"),
        (["verify", ""], "shld: not the name of a session: \n"),
        (["verify", "../x"], "shld: not the name of a session: ../x\n"),
        (["verify", "a/b"], "shld: not the name of a session: a/b\n"),
        (["verify", "abc"], "shld: a beginning of a session name needs at least 4 characters\n"),
        (["verify", "zzzz"], "shld: no session begins with zzzz\n"),
        (["ls", "--case", "Bad"], None),
        (["ls", "web01"], "usage: shld ls [--case NAME]\n"),
    ):
        result = run_plain(args, env)
        assert result.returncode == 2 and result.stdout == "", (args, result)
        assert message is None or result.stderr == message, (args, result)
    # null control: the right words work
    assert run_plain(["verify", name[:4]], env).returncode == 0
    assert run_plain(["ls", "--case", "default"], env).returncode == 0


def test_the_time_in_the_list_is_the_local_time_with_the_offset(tmp_path: Path) -> None:
    from datetime import datetime
    from zoneinfo import ZoneInfo

    env = install(tmp_path)
    run_on_terminal(["web01"], env, [b"exit 0\r"])
    (directory,) = sessions(env)
    utc = datetime.fromisoformat(start_of(directory)["t"].replace("Z", "+00:00"))
    for zone in ("America/New_York", "Asia/Kolkata", "UTC", "Pacific/Auckland"):
        listed = run_plain(["ls"], {**env, "TZ": zone})
        start = listed.stdout.split()[1]
        expect = utc.astimezone(ZoneInfo(zone)).replace(microsecond=0).isoformat()
        assert start == expect, (zone, start, expect)
    # the zones differ, so the test can see a wrong offset
    assert len({run_plain(["ls"], {**env, "TZ": z}).stdout.split()[1] for z in ("UTC", "Asia/Kolkata")}) == 2


def test_a_thousand_sessions_are_listed_in_under_a_second_and_no_file_is_read_whole(tmp_path: Path) -> None:
    import shutil

    env = install(tmp_path)
    run_on_terminal(["web01"], env, [b"exit 0\r"])
    (directory,) = sessions(env)
    cases = directory.parent
    lines = (directory / "events.jsonl").read_text().splitlines(keepends=True)
    for i in range(1, 1000):
        copy = cases / f"2027{i % 12 + 1:02d}01T{i // 60 % 24:02d}{i % 60:02d}00Z-web{i}-{i:04x}"
        shutil.copytree(directory, copy)
    # one of them has a big file between the start and the end: it must not be read
    big = cases / "20281201T000000Z-big-ffff"
    shutil.copytree(directory, big)
    with open(big / "events.jsonl", "w") as f:
        f.write(lines[0])
        filler = '{"v":1,"type":"note","text":"' + "x" * 1000 + '"}\n'
        f.writelines(filler for _ in range(150_000))
        f.writelines(lines[-2:])
    assert (big / "events.jsonl").stat().st_size > 100_000_000
    start = time.monotonic()
    listed = run_plain(["ls"], env)
    took = time.monotonic() - start
    assert listed.returncode == 0 and len(listed.stdout.splitlines()) == 1001, (listed.returncode, listed.stderr[:300])
    assert took < 1.0, f"{took:.2f} s"
    # the list is ordered by the time in the name
    ids = [line.split()[0] for line in listed.stdout.splitlines()]
    assert ids == sorted(ids) and ids[-1] == big.name
