"""Every session is recorded: the files, the lock, the descriptors, `--case`, `--no-record`, a failed login, signals
and the hostile host. Through the real binary, against the lab `sshd` (loopback on macOS, `inetd` in the container) and
the real `bash` that the tool starts. The format of the files themselves is tested in `src/record/tests.rs`; here the
chain is checked a second time by code of its own, so that a fault of the writer and of its checker cannot hide each
other.

Tests that need the marks of the shell (the commands of the timeline) are in `test_record_marks.py`.
"""

from __future__ import annotations

import base64
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import select
import shlex
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest
from helpers import alive, below, process_table, wait_for
from real_lab import argv_for
from test_handshake import run as stub_run
from test_handshake_lab import IN_CONTAINER, WAIT_REAL, container_only, expect_prompt, real_run
from test_session import Session, shld

LOGIN_FAILED = "login failed"
CSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]")
INCOMPLETE = re.compile(rb"incomplete: (\d+) bytes of output and (\d+) lines or blocks not written")
TAP = Path(__file__).resolve().parent / "tap_ssh.py"


def store(home: Path) -> Path:
    return home / ".local" / "share" / "sshield"


def session_dirs(home: Path, case: str = "default") -> list[Path]:
    base = store(home) / "cases" / case
    return sorted(p for p in base.iterdir() if p.is_dir()) if base.is_dir() else []


def the_session(home: Path, case: str = "default") -> Path:
    found = session_dirs(home, case)
    assert len(found) == 1, found
    return found[0]


def read_events(directory: Path) -> list[dict]:
    """The lines of `events.jsonl`; the chain is checked while reading (`prev` = SHA-256 of the line before)."""
    data = (directory / "events.jsonl").read_bytes()
    lines = data.split(b"\n")
    assert lines.pop() == b"", "the last line has no line end"
    events, prev = [], "0" * 64
    for n, line in enumerate(lines):
        event = json.loads(line)
        assert (event["v"], event["n"], event["prev"]) == (1, n, prev), (n, event)
        prev = hashlib.sha256(line).hexdigest()
        events.append(event)
    return events


def seal_of(directory: Path) -> str:
    """The seal (the hash of the last line), after the whole record was checked against its seal line."""
    events = read_events(directory)
    last = events[-1]
    assert last["type"] == "seal", last
    raw = (directory / "stream.raw").read_bytes()
    idx = (directory / "stream.idx").read_bytes()
    assert last["stream_sha256"] == hashlib.sha256(raw).hexdigest()
    assert last["stream_bytes"] == len(raw)
    assert last["idx_sha256"] == hashlib.sha256(idx).hexdigest()
    assert last["idx_bytes"] == len(idx)
    assert events[-2]["type"] == "end"
    return hashlib.sha256((directory / "events.jsonl").read_bytes().split(b"\n")[-2]).hexdigest()


def kinds(events: list[dict]) -> list[str]:
    return [e["type"] for e in events]


def modes_of(directory: Path) -> dict[str, int]:
    found = {".": directory.stat().st_mode & 0o777}
    found.update({p.name: p.stat().st_mode & 0o777 for p in directory.iterdir()})
    return found


def run_tool(home: Path, args: list[str], env: dict[str, str] | None = None, **kw) -> subprocess.CompletedProcess:
    """`shld` without a terminal: a session is never made (it becomes `ssh`); for what is decided before that."""
    full = {"PATH": os.environ["PATH"], "HOME": str(home), **(env or {})}
    return subprocess.run(  # noqa: S603
        [shld(), *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=full,
        timeout=30,
        check=False,
        **kw,
    )


# --- the smallest path: a session, two commands, exit


def test_a_session_is_recorded_and_sealed_and_its_files_are_private(tmp_path):
    with real_run(tmp_path, None) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        s.type(b"echo $((6*7))\r")
        assert s.expect(b"42", 10), s.received
        s.type(b"echo $((7*9))\r")
        assert s.expect(b"63", 10), s.received
        s.type(b"exit 3\r")
        assert s.end(10) == ("exited", 3)
        shown = s.received
    directory = the_session(tmp_path)
    events = read_events(directory)
    assert kinds(events)[0] == "start" and kinds(events)[-2:] == ["end", "seal"], kinds(events)
    start, end = events[0], events[-2]
    assert (start["kind"], start["case"], start["host"]) == ("session", "default", "lab")
    # how it was started: the mode, the version of the real `ssh`, the whole command line as the user gave it
    assert start["mode"] == "comfort" and str(start["ssh_version"]).startswith("OpenSSH"), start
    assert start["argv"][-2:] == [str(lb.config), "lab"] and start["argv"][0] == "-F", start["argv"]
    assert end["status"] == 3 and end["reason"] is None, end
    seal_of(directory)
    raw = (directory / "stream.raw").read_bytes()
    assert b"42" in raw and b"63" in raw
    # the line before the session is on the terminal, and not in the record
    assert b"shld  lab  case default  recording" in shown
    assert b"case default  recording" not in raw
    assert not (directory / "reserve").exists(), "the seal takes the placeholder file away"
    modes = modes_of(directory)
    assert modes["."] == 0o700 and {v for k, v in modes.items() if k != "."} == {0o600}, modes
    assert (store(tmp_path) / "cases" / "default").stat().st_mode & 0o777 == 0o700


def test_a_caller_that_ignores_sigchld_still_gets_a_record(tmp_path):
    # `trap '' CHLD`: the kernel would reap `ssh -G` before the tool can wait for it: a plain session, no record.
    with (
        real_run(tmp_path, None) as lb,
        Session(tmp_path, "", argv=argv_for("shld", lb), ignore=(signal.SIGCHLD,)) as s,
    ):
        assert expect_prompt(s, WAIT_REAL), s.received
        s.type(b"exit 4\r")
        assert s.end(10) == ("exited", 4)
        assert b"not recorded" not in s.received, s.received
    seal_of(the_session(tmp_path))


def test_null_control_the_chain_check_sees_a_changed_byte(tmp_path):
    with real_run(tmp_path, None) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        s.type(b"exit\r")
        assert s.end(10) == ("exited", 0)
    directory = the_session(tmp_path)
    seal_of(directory)
    data = bytearray((directory / "stream.raw").read_bytes())
    data[0] ^= 1
    (directory / "stream.raw").write_bytes(bytes(data))
    with pytest.raises(AssertionError):
        seal_of(directory)


# --- --case, --no-record, the line before the session


def short_session(tmp_path: Path, lb, *options: str) -> tuple[str, Path | None]:
    """A session with the own options given, ended at once: the terminal's text and the directory of the record."""
    argv = [shld(), *options, "-F", str(lb.config), lb.host]
    with Session(tmp_path, "", argv=argv) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        s.type(b"exit\r")
        assert s.end(10) == ("exited", 0)
        shown = s.received.decode(errors="replace")
    found = sorted(store(tmp_path).glob("cases/*/*")) if store(tmp_path).exists() else []
    return shown, (found[0] if found else None)


def test_case_names_the_folder_and_the_line_says_recording(tmp_path):
    with real_run(tmp_path, None) as lb:
        shown, directory = short_session(tmp_path, lb, "--case", "acme-0142")
    assert directory is not None and directory.parent.name == "acme-0142", directory
    assert "shld  lab  case acme-0142  recording" in shown, shown
    assert read_events(directory)[0]["case"] == "acme-0142"
    seal_of(directory)
    assert not (store(tmp_path) / "cases" / "default").exists(), "null control: the default case was not made"


def test_no_record_makes_no_file_and_the_line_says_so(tmp_path):
    with real_run(tmp_path, None) as lb:
        shown, directory = short_session(tmp_path, lb, "--no-record")
    assert directory is None
    assert not (tmp_path / ".local").exists(), "not even the folder of the store is made"
    assert "shld  lab  case default  not recorded (--no-record)" in shown, shown
    assert "recording" not in shown.replace("not recorded", "")


def test_a_record_that_cannot_be_made_ends_with_2_before_the_login_and_names_the_way_out(tmp_path):
    blocker = tmp_path / "in-the-way"
    blocker.write_text("a file, not a folder")
    with real_run(tmp_path, None) as lb:
        before = accepted(lb)
        argv = [shld(), "-F", str(lb.config), lb.host]
        with Session(tmp_path, "", argv=argv, env_extra={"XDG_DATA_HOME": str(blocker)}) as s:
            assert s.end(10) == ("exited", 2), s.received
            shown = s.received.decode(errors="replace")
        assert "shld: cannot create the record: " in shown and "--no-record" in shown, shown
        assert accepted(lb) == before, "the login was not made"
        # null control: the same command line with a folder that works logs in
        shown, directory = short_session(tmp_path, lb)
        assert directory is not None and accepted(lb) > before


def accepted(lb) -> int:
    """How many logins the lab `sshd` has accepted (its log says so at level VERBOSE)."""
    log = lb.dir / "sshd.log"
    return log.read_text(errors="replace").count("Accepted ") if log.exists() else 0


def test_a_failed_login_is_sealed_as_login_failed_with_no_bytes(tmp_path):
    options = ["-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no", "-o", "BatchMode=yes"]
    with real_run(tmp_path, None) as lb:
        argv = [shld(), "-F", str(lb.config), *options, lb.host]
        with Session(tmp_path, "", argv=argv) as s:
            assert s.end(20) == ("exited", 255), s.received
    directory = the_session(tmp_path)
    events = read_events(directory)
    # the host key was offered before the login failed, so the record has it (state `new`: no case knew it)
    assert kinds(events) == ["start", "hostkey", "end", "seal"], kinds(events)
    assert events[1]["state"] == "new" and events[1]["fingerprint"].startswith("SHA256:"), events[1]
    assert events[2]["reason"] == LOGIN_FAILED and events[2]["status"] == 255, events[2]
    assert events[2]["timeline"]["state"] == "none"
    assert events[3]["stream_bytes"] == 0
    seal_of(directory)
    assert not (directory / "reserve").exists()


# --- signals: sealed before the tool ends; kill -9: unsealed at once, the monitor still alive


def lock_held(directory: Path) -> bool:
    """Whether some process holds the lock on `events.jsonl` (what `ls` will ask): a shared lock is refused then."""
    fd = os.open(directory / "events.jsonl", os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    finally:
        os.close(fd)
    return False


def holders(path: Path) -> set[int]:
    """The pids of the processes that have `path` open."""
    target = path.resolve()
    if Path("/proc/self/fd").exists():
        found = set()
        for proc in Path("/proc").iterdir():
            if not proc.name.isdigit():
                continue
            with contextlib.suppress(OSError):
                if any(Path(os.readlink(fd)) == target for fd in (proc / "fd").iterdir()):
                    found.add(int(proc.name))
        return found
    out = subprocess.run(  # noqa: S603
        ["lsof", "-t", "--", str(target)],  # noqa: S607
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    return {int(word) for word in out.stdout.split()}


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGHUP])
def test_a_signal_seals_the_record_before_the_tool_ends_by_it(tmp_path, sig):
    with real_run(tmp_path, None) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        s.type(b"echo before-the-signal\r")
        assert s.expect(b"before-the-signal", 10), s.received
        directory = the_session(tmp_path)
        assert lock_held(directory), "null control: while the tool runs the record is held"
        s.send(sig)
        assert s.end(15) == ("signaled", int(sig)), s.received
        # no receipt after these two: the record is sealed, and nobody is waiting for a summary (the null control is
        # in test_receipt.py: the same session that ends by `exit` has one)
        assert b"sshield files" not in s.received and b"seal     " not in s.received, s.received[-600:]
    events = read_events(directory)
    assert kinds(events)[-2:] == ["end", "seal"], kinds(events)
    seal_of(directory)
    assert b"before-the-signal" in (directory / "stream.raw").read_bytes()
    assert not lock_held(directory)


def test_only_the_tool_holds_the_record_and_no_child_of_it_does(tmp_path):
    with real_run(tmp_path, None) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        directory = the_session(tmp_path)
        family = below(s.pid)
        assert len(family) >= 2, "null control: the monitor and ssh exist"
        for name in ("events.jsonl", "stream.raw", "stream.idx"):
            assert holders(directory / name) == {s.pid}, (name, holders(directory / name), s.pid, family)
        s.type(b"exit\r")
        assert s.end(10) == ("exited", 0)


def test_a_killed_tool_shows_as_not_running_within_a_second_while_the_monitor_still_lives(tmp_path):
    with real_run(tmp_path, None) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        directory = the_session(tmp_path)
        assert lock_held(directory), "null control: the lock is held while the tool runs"
        monitor = next(p for p, (parent, _stat, _cmd) in process_table().items() if parent == s.pid)
        s.send(signal.SIGKILL)
        began = time.monotonic()
        assert wait_for(lambda: not lock_held(directory), 1.0), "still held one second after the kill"
        took = time.monotonic() - began
        assert alive(monitor), f"the check is empty: the monitor was already gone after {took:.2f} s"
    events = read_events(directory)
    assert kinds(events)[-1] != "seal", "a killed tool cannot seal"


def test_the_line_about_a_session_that_runs_plain_ssh_is_said_once_and_only_to_a_terminal(tmp_path):
    missing = str(tmp_path / "no-such-config")
    for options, wanted in [
        (["--plain"], b"shld: not recorded (--plain)"),
        ([], b"shld: not recorded (ssh could not read its configuration)"),
    ]:
        argv = [shld(), *options, "-F", missing, "lab"]
        with Session(tmp_path, "", argv=argv) as s:
            assert s.end(20) is not None
            assert s.received.count(wanted) == 1, (wanted, s.received)
    # the same command line without a terminal says nothing of the kind (ssh only complains about the file)
    silent = run_tool(tmp_path, ["--plain", "-F", missing, "lab"])
    assert b"not recorded" not in silent.stderr + silent.stdout, silent
    assert b"user config file" in silent.stderr, "null control: the run reached ssh"
    # a command given: this was never going to be a session, with --plain or without
    for options in ([], ["--plain"]):
        with Session(tmp_path, "", argv=[shld(), *options, "-F", missing, "lab", "true"]) as s:
            assert s.end(20) is not None
            assert b"not recorded" not in s.received, s.received
            assert b"user config file" in s.received, "null control: the run reached ssh"


# --- the stream, two sessions, job control


def tapped(tmp_path: Path) -> dict[str, str]:
    """The environment that puts `tap_ssh.py` in front of the real `ssh`: what `ssh` delivers is copied to `tap.bin`."""
    real = shutil.which("ssh")
    assert real, "no ssh here"
    bin_dir = tmp_path / "tap-bin"
    bin_dir.mkdir(exist_ok=True)
    script = bin_dir / "ssh"
    script.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(str(TAP))} "$@"\n')
    script.chmod(0o755)
    return {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "TAP_REAL_SSH": real,
        "TAP_LOG": str(tmp_path / "tap.bin"),
    }


def test_stream_raw_is_byte_equal_to_what_a_tap_between_ssh_and_the_tool_sees(tmp_path):
    env = tapped(tmp_path)
    with real_run(tmp_path, None) as lb, Session(tmp_path, "", argv=argv_for("shld", lb), env_extra=env) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        # bytes that look like marks, and bytes that are not text
        s.type(b"printf '\\033]133;A;not-the-identifier;;1;1\\007\\033[31mred\\033[0m\\000\\377\\n'\r")
        assert s.expect(b"red", 10), s.received
        s.type(b"echo $((6*7))\r")
        assert s.expect(b"42", 10), s.received
        s.type(b"exit\r")
        assert s.end(10) == ("exited", 0)
    directory = the_session(tmp_path)
    tap = (tmp_path / "tap.bin").read_bytes()
    raw = (directory / "stream.raw").read_bytes()
    assert b"\x00\xff" in tap, "null control: the tap saw the odd bytes"
    assert raw == tap, (len(raw), len(tap))
    seal_of(directory)


def test_two_sessions_to_the_same_host_make_two_records_that_do_not_mix(tmp_path):
    with real_run(tmp_path, None) as lb:
        argv = argv_for("shld", lb)
        with Session(tmp_path, "", argv=argv) as a, Session(tmp_path, "", argv=argv) as b:
            for s in (a, b):
                assert expect_prompt(s, WAIT_REAL), s.received
            a.type(b"echo only-in-$((1+1))-a\r")
            b.type(b"echo only-in-$((1+2))-b\r")
            assert a.expect(b"only-in-2-a", 10) and b.expect(b"only-in-3-b", 10)
            assert len(session_dirs(tmp_path)) == 2, "one record for each session while both run"
            for s in (a, b):
                s.type(b"exit\r")
                assert s.end(10) == ("exited", 0)
    first, second = session_dirs(tmp_path)
    assert first != second
    raws = {d: (d / "stream.raw").read_bytes() for d in (first, second)}
    assert sum(b"only-in-2-a" in r for r in raws.values()) == 1
    assert sum(b"only-in-3-b" in r for r in raws.values()) == 1
    for directory, raw in raws.items():
        assert (b"only-in-2-a" in raw) != (b"only-in-3-b" in raw), directory
        seal_of(directory)


STOP_SECONDS = 3.0


def test_the_record_goes_on_after_ctrl_z_and_fg_and_the_time_of_the_stop_stays_in_the_timeline_as_real_time(tmp_path):
    """The stop is real time: the second command starts at least `STOP_SECONDS` after the first one ends (F5 of the
    gate: the name of this test once said the opposite, and the test asserted no time at all)."""
    with real_run(tmp_path, None) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        s.type(b"echo before-the-stop\r")
        assert s.expect(b"before-the-stop", 10), s.received
        assert expect_prompt(s, WAIT_REAL), s.received
        s.type(b"\r~\x1a")  # the escape of ssh that stops the session
        assert s.status(10) == ("stopped", 0)
        directory = the_session(tmp_path)
        assert lock_held(directory), "stopped is not ended: the record is still held"
        time.sleep(STOP_SECONDS)
        s.fg()
        s.type(b"echo after-the-stop-$((6*7))\r")
        assert s.expect(b"after-the-stop-42", 10), s.received
        s.type(b"exit\r")
        assert s.end(10) == ("exited", 0)
    raw = (directory / "stream.raw").read_bytes()
    assert b"before-the-stop" in raw and b"after-the-stop-42" in raw
    seal_of(directory)
    first, second = (e for e in read_events(directory) if e["type"] == "cmd" and "-the-stop" in (e["text"] or ""))

    def seconds(stamp: str) -> float:
        return dt.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=dt.UTC).timestamp()

    assert seconds(second["start"]) - seconds(first["end"]) >= STOP_SECONDS


# --- S1: a typed secret reaches no file of ours


def encodings(secret: bytes) -> dict[str, bytes]:
    """The secret as text, as the JSON string the record would hold, as hex, as Base64 (from each of the three places it
    can start at in a group of three), and as octal escapes."""
    found = {
        "plain": secret,
        "json": json.dumps(secret.decode("latin-1"))[1:-1].encode(),
        "json-ascii": json.dumps(secret.decode("latin-1"), ensure_ascii=False)[1:-1].encode(),
        "hex": secret.hex().encode(),
        "HEX": secret.hex().upper().encode(),
        "octal": b"".join(b"\\%03o" % byte for byte in secret),
        "octal-spaced": b" ".join(b"%03o" % byte for byte in secret),
    }
    for shift, skip in ((0, 0), (1, 2), (2, 3)):
        text = base64.b64encode(b"\x00" * shift + secret)[skip:-3]
        found[f"base64+{shift}"] = text
        found[f"base64url+{shift}"] = text.replace(b"+", b"-").replace(b"/", b"_")
    return found


def find_secret(secret: bytes, roots: list[Path]) -> list[tuple[Path, str]]:
    """Every file below the roots that holds the secret in any of its encodings."""
    hits = []
    wanted = encodings(secret)
    for root in roots:
        files = [root] if root.is_file() else [p for p in root.rglob("*") if p.is_file() and not p.is_symlink()]
        for path in files:
            with contextlib.suppress(OSError):
                data = path.read_bytes()
                hits += [(path, name) for name, text in wanted.items() if text and text in data]
    return hits


def places(tmp_path: Path) -> list[Path]:
    """Where the tool may leave something: its record, `$TMPDIR` (the test's folder holds both and the core files of a
    working directory), and the runtime folders in `/tmp`."""
    return [tmp_path, *sorted(Path("/tmp").glob("sshield-*"))]  # noqa: S108


def test_null_control_the_scan_finds_a_copy_of_the_input_in_every_encoding(tmp_path):
    secret = b'pa"ss\\w\x01\x02rd-7Hq'
    for number, (name, text) in enumerate(encodings(secret).items()):
        folder = tmp_path / f"case-{number}"  # not the name: `hex` and `HEX` are one folder on a Mac
        folder.mkdir()
        (folder / "input.log").write_bytes(b"x" * 7 + text + b"y")
        assert find_secret(secret, [folder]) and name in {n for _p, n in find_secret(secret, [folder])}, name
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "f").write_bytes(b"nothing of it " + secret[:-4])
    assert find_secret(secret, [clean]) == []


SUDO_USER_NAME = "worker"


@pytest.fixture
def sudo_account():
    """The account `worker` and its sudoers file: made by the test, gone at its end, after a failure too. Only in the
    container: anywhere else the fixture refuses to touch the accounts."""
    assert IN_CONTAINER, "this changes the accounts of the machine: container only"
    sudoers = Path("/etc/sudoers.d") / SUDO_USER_NAME

    def remove():
        sudoers.unlink(missing_ok=True)
        subprocess.run(["userdel", "-r", "-f", SUDO_USER_NAME], capture_output=True, timeout=30, check=False)  # noqa: S603, S607

    remove()  # what an earlier run that was killed may have left
    try:
        yield sudoers
    finally:
        remove()


@container_only
def test_a_password_for_sudo_and_a_passphrase_are_in_no_file_of_ours(tmp_path, sudo_account):
    password = b'S3"c\\ret\x01\x02-xyzzy'
    with real_run(tmp_path, None) as lb:
        subprocess.run(["useradd", "-m", "-s", "/bin/bash", SUDO_USER_NAME], check=True, timeout=30)  # noqa: S603, S607
        subprocess.run(["chpasswd"], input=b"worker:" + password + b"\n", check=True, timeout=30)  # noqa: S603, S607
        sudo_account.parent.mkdir(exist_ok=True)
        sudo_account.write_text("worker ALL=(ALL) ALL\n")
        sudo_account.chmod(0o440)
        # the passphrase of the key is typed at the login: the terminal, not the tool
        argv = [shld(), "-F", str(lb.config_locked), lb.host]
        with Session(tmp_path, "", argv=argv) as s:
            assert s.expect(b"passphrase", WAIT_REAL), s.received
            s.type(lb.passphrase.encode() + b"\r")
            assert expect_prompt(s, WAIT_REAL), s.received
            s.type(b"su - worker\r")
            s.type(b"echo started-as-$(id -un)\r")
            assert s.expect(b"started-as-worker", 15), s.received
            s.type(b'sudo -k; sudo -p "P""W:%u: " true && echo sudo-ok-$((6*7))\r')
            assert s.expect(b"PW:worker: ", 15), s.received
            s.type(password + b"\r")
            assert s.expect(b"sudo-ok-42", 15), s.received
            s.type(b"exit\r")
            s.type(b"echo back-as-$(id -un)\r")
            assert s.expect(b"back-as-root", 15), s.received
            s.type(b"exit\r")
            assert s.end(10) == ("exited", 0), s.received
            assert password not in s.received, "the host did not echo it (null control of the terminal)"
        directory = the_session(tmp_path)
        assert (directory / "stream.raw").stat().st_size > 100, "null control: the session was recorded"
        hits = find_secret(password, places(tmp_path))
        assert hits == [], hits
        hits = find_secret(lb.passphrase.encode(), places(tmp_path))
        assert hits == [], hits


# --- S2: a host that sends what it likes


def rss_kb(pid: int) -> int:
    """The resident memory of a process in KiB, 0 when it is gone."""
    status = Path(f"/proc/{pid}/status")
    if status.exists():
        for line in status.read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
        return 0
    out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True, timeout=10, check=False)  # noqa: S603, S607
    return int(out.stdout.strip() or 0)


def drain(s: Session, needle: bytes, pid: int, timeout: float) -> int | None:
    """Read the terminal of the session WITHOUT keeping it, until `needle` comes; the most memory (KiB) that process
    `pid` held meanwhile, or `None` if the needle did not come in time."""
    tail, peak, end, checked = b"", 0, time.monotonic() + timeout, 0.0
    while time.monotonic() < end:
        if select.select([s.master], [], [], 0.05)[0]:
            try:
                data = os.read(s.master, 1 << 20)
            except OSError:
                return None
            tail = (tail + data)[-(len(needle) + len(data)) :]
            if needle in tail:
                return max(peak, rss_kb(pid))
        if time.monotonic() - checked > 0.05:
            peak, checked = max(peak, rss_kb(pid)), time.monotonic()
    return None


def host_mark_word(s: Session) -> str:
    """The identifier the host is given for the marks of the shell: the host knows it, and so does an attacker there."""
    s.type(b'echo "m""-is-[$__shld_m]"\r')
    assert s.expect(b"m-is-[", 10), s.received
    start = s.mark
    assert s.expect(b"]", 10), s.received
    word = s.received[start : s.mark - 1].decode()
    assert len(word) == 32 and all(c in "0123456789abcdef" for c in word), word
    return word


def test_a_host_that_sends_false_marks_and_endless_lines_cannot_grow_the_memory_or_end_the_record(tmp_path):
    megabytes = 48  # more did not fit the 30 s of a test at a quarter of a CPU; the bound is the growth, not the size
    with real_run(tmp_path, None) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        word = host_mark_word(s)
        before = rss_kb(s.pid)
        assert before > 1000, "null control: the measuring reads the memory of the tool"
        base = before
        # 1. marks with the right identifier and wrong everything else; an unknown letter; a sequence that never ends
        s.type(
            f"printf '\\033]133;A;{word};;9999;1\\007\\033]133;B;{word};x;1\\007\\033]133;Z;{word};;1\\007"
            f"\\033]133;\\033\\033]133;D;{word};;1;999;x\\n'; echo false-marks-$((6*7))\r".encode()
        )
        assert s.expect(b"false-marks-42", 20), s.received
        # 2. a mark with the right identifier that is never closed, for 8 MB
        open_mark = f"printf '\\033]133;C;{word};;1;1;'; head -c 8388608 /dev/zero | tr '\\0' b; printf '\\007'"
        s.type(f"{open_mark}; echo open-$((6*7))\r".encode())
        peak = drain(s, b"open-42", s.pid, 120)
        assert peak is not None, "the session did not go on after the open mark"
        assert peak - base < 24 * 1024, f"the memory grew by {(peak - base) // 1024} MiB"
        # 3. 48 MB of one line without a line end
        s.type(f"head -c {megabytes << 20} /dev/zero | tr '\\0' a; echo; echo long-$((6*7))\r".encode())
        peak = drain(s, b"long-42", s.pid, 300)
        assert peak is not None, "the session did not go on after the long line"
        assert peak - base < 24 * 1024, f"the memory grew by {(peak - base) // 1024} MiB"
        s.type(b"exit\r")
        assert s.end(30) == ("exited", 0)
    directory = the_session(tmp_path)
    events = read_events(directory)
    seal = events[-1]
    assert seal["type"] == "seal" and seal["write_errors"] == 0 and seal["dropped_bytes"] == 0, seal
    assert seal["stream_bytes"] > (megabytes + 8) << 20
    seal_of(directory)


# --- S4: the disk is full


LIMIT_CODE = (
    "import os, resource, signal, sys\n"
    "n = int(sys.argv[1])\n"
    "resource.setrlimit(resource.RLIMIT_FSIZE, (n, n))\n"  # a file cannot grow past n bytes: the error is EFBIG
    # Python starts with this signal ignored, and `exec` hands that on: the tool must be started as a user's shell
    # starts it, with the default action (the signal ends a program that writes past the limit).
    "signal.signal(signal.SIGXFSZ, signal.SIG_DFL)\n"
    "os.execv(sys.argv[2], sys.argv[2:])\n"
)


def flood_session(tmp_path: Path, lb, limit: int | None) -> tuple[bytes, bytes, Path]:
    """A session in which the host prints 1 MB; its bytes up to the end of that, all of them after the exit, and the
    record. `limit` is the size that one file may reach (`None`: no limit)."""
    inner = [shld(), "-F", str(lb.config), lb.host]
    argv = inner if limit is None else [sys.executable, "-c", LIMIT_CODE, str(limit), *inner]
    with Session(tmp_path, "", argv=argv) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        s.type(b"head -c 1048576 /dev/zero | tr '\\0' a; echo; echo flood-$((6*7))\r")
        assert s.expect(b"flood-42", 60), s.received[-200:]
        during = s.received
        s.type(b"exit\r")
        assert s.end(20) == ("exited", 0), s.received[-200:]
        return during, s.received, the_session(tmp_path)


def test_a_file_that_cannot_grow_any_more_stops_the_stream_and_not_the_session(tmp_path):
    with real_run(tmp_path, None) as lb:
        during, after, directory = flood_session(tmp_path, lb, 128 * 1024)
    assert during.count(b"a") >= 1 << 20, "the session got every byte of the host"
    assert b"record" not in during.split(b"recording")[-1], "nothing about the record while the session runs"
    events = read_events(directory)
    seal = events[-1]
    assert seal["type"] == "seal" and seal["dropped_bytes"] > 0 and seal["write_errors"] >= 1, seal
    # the receipt says it, with the numbers of the seal, and only after the session
    said = INCOMPLETE.search(CSI.sub(b"", after[len(during) :]))
    assert said, after[-400:]
    assert (int(said.group(1)), int(said.group(2))) == (seal["dropped_bytes"], seal["write_errors"]), (said, seal)
    # said once: the receipt is the one place (no second line of the tool about the same record)
    assert b"the record is incomplete" not in after, after[-400:]
    assert seal["stream_bytes"] <= 128 * 1024
    assert any(e["type"] == "warn" and "stream.raw stopped" in e["text"] for e in events), kinds(events)
    assert events[-2]["type"] == "end" and events[-2]["status"] == 0
    seal_of(directory)


def test_null_control_the_size_limit_ends_a_program_that_was_started_with_the_default_action(tmp_path):
    # The witness of the test above: what starts with `LIMIT_CODE` really is ended by the signal when it does not care.
    command = "head -c 100000 /dev/zero > out 2>/dev/null"
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-c", LIMIT_CODE, "4096", "/bin/sh", "-c", command], cwd=tmp_path, check=False
    )
    assert done.returncode == 128 + int(signal.SIGXFSZ), done.returncode
    assert (tmp_path / "out").stat().st_size == 4096


def test_null_control_the_same_session_without_a_limit_is_whole(tmp_path):
    with real_run(tmp_path, None) as lb:
        during, after, directory = flood_session(tmp_path, lb, None)
    assert INCOMPLETE.search(CSI.sub(b"", after)) is None, after[-400:]
    seal = read_events(directory)[-1]
    assert (seal["dropped_bytes"], seal["write_errors"]) == (0, 0), seal
    assert seal["stream_bytes"] > 1 << 20
    seal_of(directory)


SMALL_DISK = os.environ.get("SHLD_SMALL_DISK")


def small_disk() -> Path:
    if not SMALL_DISK:
        assert not os.environ.get("SHLD_REQUIRE_SMALL_DISK"), "SHLD_REQUIRE_SMALL_DISK is set but no SHLD_SMALL_DISK"
        pytest.skip("needs a small disk of its own: a tmpfs (SHLD_SMALL_DISK=<folder>)")
    return Path(SMALL_DISK)


def fill(folder: Path) -> Path:
    """A file that takes every free byte of the disk that `folder` is on."""
    filler = folder / f"filler-{os.getpid()}"
    with filler.open("wb") as out:
        block = b"\0" * (64 * 1024)
        try:
            while True:
                out.write(block)
                out.flush()
        except OSError:
            pass
    return filler


def test_a_disk_that_fills_up_during_the_login_and_the_session_does_not_end_the_session(tmp_path):
    disk = small_disk()
    store_home = disk / f"xdg-{os.getpid()}-{time.monotonic_ns()}"
    store_home.mkdir(mode=0o700)
    with real_run(tmp_path, None) as lb:
        argv = [shld(), "-F", str(lb.config_locked), lb.host]
        with Session(tmp_path, "", argv=argv, env_extra={"XDG_DATA_HOME": str(store_home)}) as s:
            assert s.expect(b"passphrase", WAIT_REAL), s.received
            directory = next((store_home / "sshield" / "cases" / "default").iterdir())
            filler = fill(disk)  # the login waits for the passphrase: the record exists, the disk is full from now on
            try:
                s.type(lb.passphrase.encode() + b"\r")
                assert expect_prompt(s, WAIT_REAL), s.received
                s.type(b"head -c 2097152 /dev/zero | tr '\\0' a; echo; echo flood-$((6*7))\r")
                assert s.expect(b"flood-42", 60), s.received[-200:]
                during = s.received
                assert b"no space" not in during.lower() and b"record" not in during.split(b"recording")[-1]
                # Many more commands after the disk said no: none of them may use up the room held back for the seal.
                s.type(b"".join(b"echo c%d\r" % n for n in range(300)) + b"echo last-$((6*7))\r")
                assert s.expect(b"last-42", 60), s.received[-200:]
                s.type(b"exit\r")
                assert s.end(20) == ("exited", 0), s.received[-200:]
            finally:
                filler.unlink()
        events = read_events(directory)
        seal = events[-1]
        assert seal["type"] == "seal", kinds(events)
        assert seal["dropped_bytes"] > 0, seal
        assert events[0]["type"] == "start"
        assert events[-2]["type"] == "end", kinds(events)
        assert (directory / "events.jsonl").read_bytes().endswith(b"\n")


# --- a session that falls back to plain ssh goes on in the same record


def test_a_plain_second_session_goes_on_in_the_same_files_with_a_warning(tmp_path):
    with stub_run(tmp_path, "exit255", mode="echo", env={"STUB_CHECK_AFTER_SESSION": "0"}) as s:
        assert s.expect(b"opening a plain session", 15), s.received
        assert s.expect(b"UP", 15), s.received
        s.type(b"q")
        assert s.end(10) == ("exited", 0)
    directory = the_session(tmp_path)
    events = read_events(directory)
    warns = [e["text"] for e in events if e["type"] == "warn"]
    assert len(warns) == 1 and "went on as a plain session" in warns[0], warns
    assert b"UP" in (directory / "stream.raw").read_bytes()
    assert events[-2]["status"] == 0
    seal_of(directory)


def cpu_seconds(pid: int) -> float:
    """CPU time used by a process so far, from `ps` (`[[dd-]hh:]mm:ss[.ss]`)."""
    out = subprocess.run(
        ["ps", "-o", "cputime=", "-p", str(pid)], capture_output=True, text=True, timeout=10, check=False
    )  # noqa: S603, S607
    text = out.stdout.strip()
    days, _, rest = text.rpartition("-")
    seconds = 0.0
    for part in rest.split(":"):
        seconds = seconds * 60 + float(part)
    return seconds + (int(days) * 86400 if days else 0)


def test_an_idle_recorded_session_does_not_spin(tmp_path):
    with real_run(tmp_path, None) as lb, Session(tmp_path, "", argv=argv_for("shld", lb)) as s:
        assert expect_prompt(s, WAIT_REAL), s.received
        s.type(b"echo idle-$((6*7))\r")
        assert s.expect(b"idle-42", 10), s.received
        raw = the_session(tmp_path) / "stream.raw"
        # the record writes what it holds after 250 ms: after that nothing is due for a minute
        assert wait_for(lambda: b"idle-42" in raw.read_bytes(), 10), "the record did not write what it held"
        before, began = cpu_seconds(s.pid), time.monotonic()
        time.sleep(4)
        used = cpu_seconds(s.pid) - before
        assert used < 0.2, f"{used:.2f} s of CPU in {time.monotonic() - began:.1f} s without anything to do"
        s.type(b"exit\r")
        assert s.end(10) == ("exited", 0)


def refused_before_login(tmp_path: Path, env: dict[str, str]) -> bytes:
    """A session whose record cannot be made, against a host name that cannot be reached: a login would end with 255."""
    argv = [shld(), "-F", "/dev/null", "-o", "ConnectTimeout=5", "no-such-host.invalid"]
    with Session(tmp_path, "", argv=argv, env_extra=env) as s:
        assert s.end(20) == ("exited", 2), s.received
        return s.received


def test_a_store_in_a_synced_folder_and_an_unknown_home_end_with_2_and_name_the_ways_out(tmp_path):
    synced = tmp_path / "Library" / "Mobile Documents" / "com~apple~CloudDocs" / "data"
    synced.mkdir(parents=True)
    shown = refused_before_login(tmp_path, {"XDG_DATA_HOME": str(synced)}).decode(errors="replace")
    assert "synced folder" in shown and "XDG_DATA_HOME" in shown and "--no-record" in shown, shown
    assert not (synced / "sshield").exists(), "nothing was made in the synced folder"
    shown = refused_before_login(tmp_path, {"HOME": "relative/home"}).decode(errors="replace")
    assert "home directory is not known" in shown and "--no-record" in shown, shown
    # null control: with a good place the tool gets as far as the login, which fails here (no such host): not 2
    with Session(
        tmp_path,
        "",
        argv=[shld(), "-F", "/dev/null", "-o", "ConnectTimeout=5", "no-such-host.invalid"],
    ) as s:
        assert s.end(30) == ("exited", 255), s.received
