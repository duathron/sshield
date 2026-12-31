"""The start command and the payload of the session, run by real shells in a PTY. The stand-in for the host is only the
login shell (`<shell> -c <command>`, as `sshd` starts it); no `sshd` is needed.

The command and the payload come from the product: `shld` runs against the stand-in for `ssh` (stub_ssh.py), which
writes
down the command it was given and plays the host for the payload (it answers `RDY`, reads what the tool sends, records
it). Nothing is written by `cargo test`, so the tests run where `cargo` is not there (the container, the test jobs of
CI).

Null controls: each negative result has a run that is the same but for the one thing under test and shows the
opposite (a mark that does run, a start that does read a file, a command that does change the terminal).
"""

from __future__ import annotations

import base64
import os
import pty
import re
import select
import shlex
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import cases
import pytest
from stub_ssh import write_all  # noqa: F401  (the stand-in is run as a program; this keeps its path importable)

HERE = Path(__file__).resolve().parent
STUB = HERE / "stub_ssh.py"
IN_CONTAINER = Path("/.dockerenv").exists()
CLEAN_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
LOGIN_SHELLS = ["sh", "dash", "bash", "zsh", "csh", "tcsh", "ksh", "fish"]
PROMPT = b"P> "
TMP = Path("/tmp")  # noqa: S108  the places where a start of bash could leave a file
SHM = Path("/dev/shm")  # noqa: S108


@dataclass
class Case:
    command: str
    payload: bytes
    part: str
    ready: str
    mark: str
    decoded_len: int

    @property
    def session(self) -> str:
        found = re.search(r"SSHIELD_SESSION=([0-9a-f]{32});", self.command)
        assert found, self.command
        return found.group(1)

    @property
    def rdy(self) -> bytes:
        return f"\x01SHD:{self.ready}:RDY\x01".encode()

    @property
    def up(self) -> bytes:
        return f"\x1b]7711;{self.mark};UP\x07".encode()


# What each name of a case asks of the tool.
OPTIONS = {"plain": [], "ir": ["--ir"], "no-history": ["--no-history"], "tmux": ["--tmux", "work-1"]}
CAPTURES: dict[str, Case] = {}
WORK: list[Path] = []


@pytest.fixture(scope="module", autouse=True)
def _capture_directory(tmp_path_factory: pytest.TempPathFactory) -> None:
    WORK[:] = [tmp_path_factory.mktemp("boot")]
    CAPTURES.clear()


def capture(name: str) -> Case:
    """Run the product with the stand-in for `ssh`; the command and the payload are what the stand-in saw."""
    directory = WORK[0] / name
    directory.mkdir()
    bin_dir = directory / "bin"
    bin_dir.mkdir()
    ssh = bin_dir / "ssh"
    ssh.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(str(STUB))} "$@"\n')
    ssh.chmod(0o755)
    env = {
        "PATH": f"{bin_dir}{os.pathsep}/usr/bin:/bin",
        "STUB_MODE": "exit",
        "STUB_ARG": "0",
        "STUB_DIR": str(directory),
        "HOME": str(directory),
        "TMPDIR": str(directory),
        "TERM": "xterm",
        "COLORTERM": "truecolor",
    }
    argv = [str(cases.shld_binary()), "-F", str(directory / "config"), *OPTIONS[name], "lab"]
    with Host(argv[:1] + argv[1:], env, directory) as host:
        host.finish(timeout=30)
        assert host.status == 0, host.output()
    return read_capture(directory)


def read_capture(directory: Path) -> Case:
    command = (directory / "session-command").read_text()
    payload = (directory / "session-payload").read_bytes()
    text = base64.b64decode(payload).decode("ascii")
    ready = re.search(r"SHD:([0-9a-f]{32}):RDY", command)
    mark = re.search(r"^__shld_m=([0-9a-f]{32})$", text, re.MULTILINE)
    quoted = re.search(r'bash -c "(.*)"; fi; fi; fi;', command)
    assert ready and mark and quoted, command
    return Case(
        command=command,
        payload=payload,
        # What `sh` makes of the double quotes: the part as bash gets it.
        part=re.sub(r'\\([\\"$`])', r"\1", quoted.group(1)),
        ready=ready.group(1),
        mark=mark.group(1),
        decoded_len=len(text.rstrip("\n")),
    )


def load(name: str) -> Case:
    if name not in CAPTURES:
        CAPTURES[name] = capture(name)
    return CAPTURES[name]


class Host:
    """A program in a PTY of its own, read by the test. `close` ends it by its pid."""

    def __init__(self, argv: list[str], env: dict[str, str], cwd: Path):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            try:
                os.chdir(cwd)
                os.execve(argv[0], argv, env)  # noqa: S606
            finally:
                os._exit(127)
        self.buf = b""
        self.pos = 0
        self.eof = False
        self.status: int | None = None

    def __enter__(self) -> Host:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _fill(self, timeout: float) -> None:
        if select.select([self.fd], [], [], timeout)[0]:
            try:
                data = os.read(self.fd, 65536)
            except OSError:
                data = b""
            if data:
                self.buf += data
            else:
                self.eof = True

    def expect(self, needle: bytes, timeout: float = 10.0) -> bytes:
        """The output from the last match up to the end of `needle`."""
        end = time.monotonic() + timeout
        while True:
            at = self.buf.find(needle, self.pos)
            if at >= 0:
                got = self.buf[self.pos : at + len(needle)]
                self.pos = at + len(needle)
                return got
            if self.eof or time.monotonic() > end:
                raise AssertionError(f"{needle!r} not seen (eof={self.eof}); the output was {self.buf[self.pos :]!r}")
            self._fill(0.1)

    def expect_re(self, pattern: bytes, timeout: float = 10.0) -> re.Match[bytes]:
        end = time.monotonic() + timeout
        while True:
            found = re.compile(pattern).search(self.buf, self.pos)
            if found:
                self.pos = found.end()
                return found
            if self.eof or time.monotonic() > end:
                raise AssertionError(f"{pattern!r} not seen (eof={self.eof}); the output was {self.buf[self.pos :]!r}")
            self._fill(0.1)

    def send(self, data: bytes) -> None:
        while data:
            data = data[os.write(self.fd, data) :]

    def finish(self, timeout: float = 10.0) -> int:
        """Read to the end of the output and return the exit status (`-n` for the signal `n`)."""
        end = time.monotonic() + timeout
        while not self.eof and time.monotonic() < end:
            self._fill(0.1)
        assert self.eof, f"the program did not end; the output was {self.buf[self.pos :]!r}"
        _, raw = os.waitpid(self.pid, 0)
        self.status = os.waitstatus_to_exitcode(raw)
        return self.status

    def output(self) -> bytes:
        return self.buf

    def close(self) -> None:
        if self.status is None:
            try:
                os.kill(self.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                os.waitpid(self.pid, 0)
            except ChildProcessError:
                pass
            self.status = -9
        try:
            os.close(self.fd)
        except OSError:
            pass


def host_env(tmp: Path, shell: str, path: str | None = None, **extra: str) -> dict[str, str]:
    for name in ("home", "tmp"):
        (tmp / name).mkdir(exist_ok=True)
    env = {
        "HOME": str(tmp / "home"),
        "PATH": path if path is not None else os.environ["PATH"],
        "TERM": "xterm",
        "SHELL": shell,
        "USER": "lab",
        "LOGNAME": "lab",
        "LANG": "C",
        "SSH_CONNECTION": "192.0.2.1 50000 192.0.2.2 22",
        "TMPDIR": str(tmp / "tmp"),
    }
    env.update(extra)
    return env


def start(host: Host, case: Case, payload: bytes | None = None) -> int:
    """Answer `RDY` with the payload; return the length from `ACK`. Ends at the first prompt of the shell."""
    data = case.payload if payload is None else payload
    host.expect(case.rdy)
    for i in range(0, len(data), 1024):
        host.send(data[i : i + 1024])
    ack = host.expect_re(rb"\x01SHD:" + case.ready.encode() + rb":ACK:([0-9]+)\x01")
    host.expect(case.up)
    host.expect(PROMPT)
    return int(ack.group(1))


def ask(host: Host, line: str) -> str:
    """Type a line into the session; the text up to and including the next prompt."""
    host.send(line.encode() + b"\r")
    text = host.expect(PROMPT).decode(errors="replace")
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text)  # readline switches bracketed paste on and off around a line


def value(host: Host, expression: str) -> str:
    """What the shell makes of `expression` (the typed echo has a `$` in it, the answer has not)."""
    found = re.findall(r"<<([^$<>]*)>>", ask(host, f'echo "<<{expression}>>"'))
    assert found, expression
    return found[-1]


def leave(host: Host) -> None:
    host.send(b"exit\r")
    assert host.finish() == 0


def modes_of_a_plain_bash(tmp: Path, before: str = "") -> str:
    """`stty -g` as a plain interactive bash shows it on a PTY that nothing has changed (readline sets a flag of its own
    on some systems, so the reference is a bash and not `stty` alone); with `before`, after that command."""
    bash = needs_login_shell("bash")
    with Host([bash, "--norc", "--noprofile", "-i"], host_env(tmp, bash, PS1=PROMPT.decode()), tmp) as host:
        host.expect(PROMPT)
        lines = ask(host, f"{before}stty -g").replace("\r", "").splitlines()
        host.send(b"exit\r")
        host.finish()
        return lines[-2]


def needs_login_shell(name: str) -> str:
    found = shutil.which(name)
    if found is None:
        assert not IN_CONTAINER, f"{name} is not installed in the lab container (lab/Dockerfile)"
        pytest.skip(f"{name} is not installed here")
    return found


def clean_bash_major() -> int:
    """The major version of the bash that `--ir` finds on its clean `PATH`."""
    out = subprocess.run(
        ["env", "-i", f"PATH={CLEAN_PATH}", "bash", "-c", "echo ${BASH_VERSINFO[0]}"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    return int(out.stdout.strip() or 0)


# --- the start from each login shell -------------------------------------------------------------------------------


@pytest.mark.parametrize("shell", LOGIN_SHELLS)
def test_the_command_and_the_payload_start_bash_from_each_login_shell(shell: str, tmp_path: Path):
    case = load("plain")
    path = needs_login_shell(shell)
    with Host([path, "-c", case.command], host_env(tmp_path, path), tmp_path) as host:
        assert start(host, case) == case.decoded_len
        assert value(host, "${BASH_VERSION%%.*}").isdigit()
        assert value(host, "$SSHIELD_SESSION") == case.session
        # The shell is the bash of the payload, with the rc: `__shld_m` is set and not exported.
        assert value(host, "${#__shld_m}") == "32"
        assert value(host, "${__shld_m:0:4}") == case.mark[:4]
        assert "__shld_m=" not in ask(host, "env")
        assert value(host, "$HISTFILE") == f"{tmp_path / 'home'}/.bash_history"
        assert value(host, "${ENV-unset}") == "unset"
        # The terminal is as it was before the command ran.
        assert modes_of_a_plain_bash(tmp_path) in ask(host, "stty -g")
        leave(host)


def test_null_control_the_comparison_of_the_terminal_modes_sees_a_changed_terminal(tmp_path: Path):
    plain = modes_of_a_plain_bash(tmp_path)
    raw = modes_of_a_plain_bash(tmp_path, before="stty -icanon; ")
    assert plain != raw


def test_null_control_a_posix_start_with_env_leaves_the_history_file_of_posix_mode(tmp_path: Path):
    """Without the rc, bash in POSIX mode writes `~/.sh_history`; the rc puts the name back (the test above)."""
    bash = needs_login_shell("bash")
    env = host_env(tmp_path, bash, ENV="/dev/null", PS1=PROMPT.decode())
    with Host([bash, "--posix", "-i"], env, tmp_path) as host:
        host.expect(PROMPT)
        found = value(host, "$HISTFILE")
        leave(host)
    assert found.endswith("/.sh_history"), found


@pytest.mark.parametrize("name", ["no-history", "tmux"])
def test_the_other_modes_start_too_and_export_the_session_name(name: str, tmp_path: Path):
    case = load(name)
    sh = needs_login_shell("sh")
    with Host([sh, "-c", case.command], host_env(tmp_path, sh), tmp_path) as host:
        assert start(host, case) == case.decoded_len
        assert value(host, "$SSHIELD_SESSION") == case.session
        assert value(host, "${__shld_nh}") == ("1" if name == "no-history" else "0")
        assert value(host, "${__shld_tmux}") == ("work-1" if name == "tmux" else "")
        leave(host)


def test_ack_counts_the_characters_bash_has_after_the_line_breaks_at_the_end_are_taken_off(tmp_path: Path):
    case = load("plain")
    text = base64.b64decode(case.payload).decode("ascii")
    assert text.endswith("\n") and not text.endswith("\n\n")
    sh = needs_login_shell("sh")
    with Host([sh, "-c", case.command], host_env(tmp_path, sh), tmp_path) as host:
        ack = start(host, case)
        # Null control: the plain length of the text is one more, so a count that kept the line break would be red.
        assert len(text) == ack + 1
        assert ack == len(text.rstrip("\n")) == case.decoded_len
        leave(host)


def test_the_payload_is_sent_in_blocks_and_the_head_reads_exactly_its_length(tmp_path: Path):
    """Bytes after the payload are not part of it: they reach the shell that starts last, as typing."""
    case = load("plain")
    sh = needs_login_shell("sh")
    with Host([sh, "-c", case.command], host_env(tmp_path, sh), tmp_path) as host:
        host.expect(case.rdy)
        for i in range(0, len(case.payload), 100):
            host.send(case.payload[i : i + 100])
        host.expect_re(rb":ACK:[0-9]+\x01")
        host.expect(case.up)
        host.expect(PROMPT)
        leave(host)


# --- what the host can see ----------------------------------------------------------------------------------------


def listing(root: Path, deep: bool) -> set[str]:
    if not root.is_dir():
        return set()
    if deep:
        return {str(p) for p in root.rglob("*")}
    names = {p.name for p in root.iterdir()}
    if root == TMP and not IN_CONTAINER:  # on a Mac other programs write to /tmp all the time
        return {n for n in names if n.startswith(("sh-", "bash", "zsh", "sh", "tmp.", "sshield"))}
    return names


def snapshot(tmp: Path) -> dict[str, set[str]]:
    # `.bash_history` is the history of the user, which every interactive bash writes at its end.
    return {
        "home": {p for p in listing(tmp / "home", True) if not p.endswith("/.bash_history")},
        "tmpdir": listing(tmp / "tmp", True),
        "tmp-dir": listing(TMP, False),
        "shm": listing(SHM, False),
    }


def test_null_control_the_snapshot_sees_a_new_file_in_each_place(tmp_path: Path):
    (tmp_path / "home").mkdir()
    (tmp_path / "tmp").mkdir()
    before = snapshot(tmp_path)
    (tmp_path / "home" / "x").write_text("x")
    (tmp_path / "tmp" / "y").write_text("y")
    after = snapshot(tmp_path)
    assert after["home"] - before["home"] and after["tmpdir"] - before["tmpdir"]
    if IN_CONTAINER:
        name = f"shld-control-{os.getpid()}"
        (TMP / name).write_text("z")
        try:
            assert name in listing(TMP, False)
        finally:
            (TMP / name).write_text("")


def test_no_file_is_made_and_ps_shows_neither_the_payload_nor_the_mark(tmp_path: Path):
    case = load("plain")
    sh = needs_login_shell("sh")
    before = snapshot(tmp_path)
    with Host([sh, "-c", case.command], host_env(tmp_path, sh), tmp_path) as host:
        start(host, case)
        processes = ask(host, "ps -ww -eo args")
        leave(host)
    after = snapshot(tmp_path)
    assert {k: after[k] - before[k] for k in before} == {k: set() for k in before}
    # Null control: the listing does show the command line of this very shell (the identifier `B` is gone with the
    # `exec` of the last start), so a payload or a mark on a command line would be found.
    assert re.search(r"\bbash (--posix|--rcfile)\b.* -i", processes), processes
    assert case.mark not in processes
    for at in range(0, len(case.payload) - 24, 24):
        assert case.payload[at : at + 24].decode() not in processes
    text = base64.b64decode(case.payload).decode("ascii")
    assert "UP" in text and "__shld_m=" in text and "__shld_m=" not in processes


# --- a shell that cannot start ------------------------------------------------------------------------------------


def tool_bin(tmp: Path, bash: str | None, base64_tool: bool = True) -> Path:
    """A directory with the tools of the command as links, and with the `bash` that the case asks for: `real`, `missing`
    (none), a script that ends with a status, or a file that cannot be run."""
    d = tmp / "bin"
    d.mkdir()
    names = ["sh", "stty", "head", "env", "cat", "id", "ls", "sleep"] + (["base64"] if base64_tool else [])
    for name in names:
        real = shutil.which(name)
        assert real, name
        (d / name).symlink_to(real)
    if bash == "real":
        found = shutil.which("bash")
        assert found
        (d / "bash").symlink_to(found)
    elif bash in ("exit 127", "exit 126"):
        (d / "bash").write_text(f"#!/bin/sh\n{bash}\n")
        (d / "bash").chmod(0o755)
    elif bash == "not executable":
        (d / "bash").write_text("#!/bin/sh\nexit 0\n")
        (d / "bash").chmod(0o644)
    login = d / "loginshell"
    login.write_text('#!/bin/sh\nprintf "LOGIN:%s:%s\\n" "$SSHIELD_SESSION" "$*"\n')
    login.chmod(0o755)
    return d


def run_to_the_end(case: Case, tmp: Path, path: str, shell_name: str = "sh") -> tuple[bytes, int]:
    env = host_env(tmp, str(Path(path) / "loginshell"), path=path)
    with Host([needs_login_shell(shell_name), "-c", case.command], env, tmp) as host:
        status = host.finish()
        return host.output(), status


def test_null_control_the_directory_of_tools_alone_does_not_stop_the_start(tmp_path: Path):
    case = load("plain")
    d = tool_bin(tmp_path, "real")
    env = host_env(tmp_path, str(d / "loginshell"), path=str(d))
    with Host([needs_login_shell("sh"), "-c", case.command], env, tmp_path) as host:
        assert start(host, case) == case.decoded_len
        leave(host)


@pytest.mark.parametrize(
    ("bash", "base64_tool", "reason"),
    [
        ("missing", True, "bash"),
        ("not executable", True, "bash"),
        ("exit 127", True, "bash"),
        ("exit 126", True, "bash"),
        ("real", False, "base64"),
    ],
)
@pytest.mark.parametrize("mode", ["plain", "no-history"])
def test_a_start_that_fails_gives_its_reason_then_the_login_shell_or_nothing(
    mode: str, bash: str, base64_tool: bool, reason: str, tmp_path: Path
):
    case = load(mode)
    d = tool_bin(tmp_path, None if bash == "missing" else bash, base64_tool)
    output, status = run_to_the_end(case, tmp_path, str(d))
    assert f"\x01SHD:{case.ready}:NO:{reason}\x01".encode() in output, output
    assert case.rdy not in output
    login = f"LOGIN:{case.session}:-l".encode()
    if mode == "plain":
        # The login shell of the user, with `-l`, and the name of the session exported to it.
        assert login in output, output
        assert status == 0
    else:
        # `--no-history` is a promise that the bash of the tool keeps: with another shell there is none.
        assert login not in output, output
        assert b"LOGIN" not in output
        assert status == 1


def test_a_login_shell_that_is_not_sh_gets_the_same_reasons(tmp_path: Path):
    for shell_name in ("zsh", "csh", "fish"):
        needs_login_shell(shell_name)
    case = load("plain")
    for shell_name in ("zsh", "csh", "fish"):
        sub = tmp_path / shell_name
        sub.mkdir()
        d = tool_bin(sub, "exit 127")
        output, status = run_to_the_end(case, sub, str(d), shell_name)
        assert f"\x01SHD:{case.ready}:NO:bash\x01".encode() in output, (shell_name, output)
        assert f"LOGIN:{case.session}:-l".encode() in output
        assert status == 0


# --- --ir ---------------------------------------------------------------------------------------------------------

MARKS = {
    "bashrc": ".bashrc",
    "profile": ".profile",
}


def plant(tmp: Path) -> dict[str, str]:
    """Start files of the host that print a mark when something runs them; returns the variables for the host."""
    home = tmp / "home"
    home.mkdir(exist_ok=True)
    (home / ".bashrc").write_text("echo MARK-bashrc\n")
    (home / ".profile").write_text("echo MARK-profile\n")
    for name in ("BASH_ENV", "ENV"):
        (tmp / name).write_text(f"echo MARK-{name}\n")
    return {"BASH_ENV": str(tmp / "BASH_ENV"), "ENV": str(tmp / "ENV"), "SHD_HOSTILE": "1"}


def test_null_control_every_start_file_of_the_host_runs_in_some_start_of_bash(tmp_path: Path):
    """Each mark is printed by one start that reads that file, so a missing mark in `--ir` means something."""
    bash = needs_login_shell("bash")
    extra = plant(tmp_path)
    env = host_env(tmp_path, bash, **extra)
    found: dict[str, bytes] = {}
    for label, argv in {
        "bashrc": [bash, "-i"],
        "profile": [bash, "-l", "-i"],
        "BASH_ENV": [bash, "-c", ":"],
        "ENV": [bash, "--posix", "-i"],
    }.items():
        with Host(argv, env, tmp_path) as host:
            if label in ("bashrc", "profile", "ENV"):
                host.send(b"exit\r")
            host.finish()
            found[label] = host.output()
    for label, output in found.items():
        if label == "ENV" and clean_bash_major() < 4:
            # Measured: bash 3.2 does not read `ENV` in POSIX mode (it runs `~/.bashrc`), so it starts with `--rcfile`.
            assert b"MARK-ENV" not in output and b"MARK-bashrc" in output, output
            continue
        assert f"MARK-{label}".encode() in output, (label, output)


def test_the_plain_start_runs_the_bash_env_of_the_host_and_ir_does_not(tmp_path: Path):
    extra = plant(tmp_path)
    sh = needs_login_shell("sh")
    plain, ir = load("plain"), load("ir")
    with Host([sh, "-c", plain.command], host_env(tmp_path, sh, **extra), tmp_path) as host:
        start(host, plain)
        leave(host)
        seen_plain = host.output()
    # Null control: the plain start prints the mark of the host's `BASH_ENV`, and `ENV` is ours, not the host's.
    assert b"MARK-BASH_ENV" in seen_plain
    assert b"MARK-ENV" not in seen_plain
    sub = tmp_path / "ir"
    sub.mkdir()
    extra = plant(sub)
    with Host([sh, "-c", ir.command], host_env(sub, sh, **extra), sub) as host:
        if clean_bash_major() >= 4:
            start(host, ir)
            leave(host)
        else:
            assert host.finish() == 1
        seen_ir = host.output()
    for mark in (b"MARK-BASH_ENV", b"MARK-ENV", b"MARK-bashrc", b"MARK-profile"):
        assert mark not in seen_ir, seen_ir


def test_ir_on_a_bash_3_is_refused_before_anything_is_read_and_on_a_newer_bash_it_starts(tmp_path: Path):
    ir = load("ir")
    sh = needs_login_shell("sh")
    with Host([sh, "-c", ir.command], host_env(tmp_path, sh), tmp_path) as host:
        if clean_bash_major() >= 4:
            assert start(host, ir) == ir.decoded_len
            assert value(host, "$SSHIELD_SESSION") == ir.session
            leave(host)
        else:
            assert host.finish() == 1
            assert f"\x01SHD:{ir.ready}:NO:bash3\x01".encode() in host.output()
            assert ir.rdy not in host.output()
            assert b"LOGIN" not in host.output()


def test_ir_builds_the_environment_from_nothing_and_looks_for_bash_on_the_clean_path(tmp_path: Path):
    if clean_bash_major() < 4:
        pytest.skip("the bash on the clean PATH is 3.x here: --ir refuses it (the test above)")
    plain, ir = load("plain"), load("ir")
    sh = needs_login_shell("sh")
    extra = plant(tmp_path)
    allowed = {"HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "SSH_CONNECTION", "SSHIELD_SESSION", "PATH"}
    allowed |= {"PWD", "OLDPWD", "SHLVL", "_"}  # what bash itself sets
    names = {}
    for label, case in (("plain", plain), ("ir", ir)):
        sub = tmp_path / label
        sub.mkdir()
        # A `bash` that fails, first on the host's PATH: the plain start gives it up, `--ir` never sees it.
        fake = sub / "fake"
        fake.mkdir()
        (fake / "bash").write_text("#!/bin/sh\nexit 127\n")
        (fake / "bash").chmod(0o755)
        (fake / "loginshell").write_text("#!/bin/sh\nexit 0\n")
        (fake / "loginshell").chmod(0o755)
        env = host_env(sub, str(fake / "loginshell"), path=f"{fake}:{os.environ['PATH']}", **plant(sub))
        with Host([sh, "-c", case.command], env, sub) as host:
            if label == "plain":
                host.finish()
                names[label] = host.output()
                continue
            assert start(host, case) == case.decoded_len
            env_lines = ask(host, "env").replace("\r", "").splitlines()
            names[label] = {line.split("=", 1)[0] for line in env_lines if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", line)}
            assert f"PATH={CLEAN_PATH}" in env_lines
            assert value(host, "${HISTSIZE-unset}") != ""
            leave(host)
    assert f"\x01SHD:{plain.ready}:NO:bash\x01".encode() in names["plain"]
    assert names["ir"] <= allowed, names["ir"] - allowed
    assert {"HOME", "TERM", "PATH", "SSHIELD_SESSION"} <= names["ir"]
    assert extra["SHD_HOSTILE"] == "1"


def test_ir_does_not_run_the_system_rc_of_bash_but_rcfile_does(tmp_path: Path):
    etc = Path("/etc/bash.bashrc")
    if not (IN_CONTAINER and os.geteuid() == 0 and etc.exists()):
        pytest.skip("needs /etc/bash.bashrc and root: container only")
    if clean_bash_major() < 4:
        pytest.skip("--ir needs bash 4")
    original = etc.read_text()
    ir = load("ir")
    sh = needs_login_shell("sh")
    bash = needs_login_shell("bash")
    try:
        etc.write_text(original + "\necho MARK-etc\n")
        with Host([bash, "--rcfile", "/dev/null", "-i"], host_env(tmp_path, bash), tmp_path) as control:
            control.send(b"exit\r")
            control.finish()
        # Null control: a start with `--rcfile` runs `/etc/bash.bashrc` too.
        assert b"MARK-etc" in control.output(), control.output()
        with Host([sh, "-c", ir.command], host_env(tmp_path, sh), tmp_path) as host:
            start(host, ir)
            leave(host)
        assert b"MARK-etc" not in host.output()
    finally:
        etc.write_text(original)


# --- the same text inside one more level of quoting --------------------------------------------------------------


def test_the_bash_part_works_the_same_inside_bash_c_with_single_quotes(tmp_path: Path):
    """What `shsu` does: `sudo -H bash -c '<part>'`, here without `sudo`: the outer shell takes the quotes off."""
    case = load("plain")
    assert "'" not in case.part
    sh = needs_login_shell("sh")
    bash = needs_login_shell("bash")
    with Host([sh, "-c", f"exec {bash} -c '{case.part}'"], host_env(tmp_path, sh), tmp_path) as host:
        assert start(host, case) == case.decoded_len
        leave(host)
    # And from an interactive shell that has typed it: the text goes through readline and the line editor of bash.
    with Host([bash, "--norc", "--noprofile", "-i"], host_env(tmp_path, bash, PS1="$ "), tmp_path) as host:
        host.expect(b"$ ")
        host.send(f"exec bash -c '{case.part}'\r".encode())
        host.expect(case.rdy)
        host.send(case.payload)
        host.expect(case.up)
        host.expect(PROMPT)
        leave(host)


def test_null_control_a_part_with_the_wrong_length_does_not_get_its_prompt(tmp_path: Path):
    """The length in the part is what `head -c` reads: with a payload that is shorter, the rest is never read."""
    case = load("plain")
    sh = needs_login_shell("sh")
    with Host([sh, "-c", case.command], host_env(tmp_path, sh), tmp_path) as host:
        host.expect(case.rdy)
        host.send(case.payload[:-8])
        with pytest.raises(AssertionError):
            host.expect(case.up, timeout=1.5)


def test_every_login_shell_of_the_list_is_in_the_container():
    for name in LOGIN_SHELLS:
        if IN_CONTAINER:
            assert shutil.which(name), f"{name} is missing in the lab container"
