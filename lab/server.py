"""Private ssh server for the test lab. Python 3.12+, standard library only.

`lab("loopback")`: `sshd -D` on 127.0.0.1 with a free port, as a normal user (macOS and Linux).
`lab("inetd")`: the client starts `sshd -i` through ProxyCommand; needs root, so only in the container.
`sshd -i` as a normal user fails on macOS (`setaudit_addr failed`).

Life cycle: `lab()` owns the directory from the moment `mkdtemp` returns and the `sshd` from the moment it exists. An
exception, or a SIGINT/SIGTERM, at any point of the start ends the daemon and removes the directory. A signal that
arrives while the daemon is being created is held back until it is recorded and delivered right after (main thread
only; signals reach no other thread). A daemon that has already ended is neither signalled nor waited for in vain.
SIGKILL cannot be caught: it leaves the directory and possibly the daemon behind (see CONTRIBUTING.md).

What the daemon allows (the lab runs as the real user in the loopback case): public key only; `AllowUsers` the current
user; `DisableForwarding yes`, `PermitUserRC no`, `PermitUserEnvironment no`; `LoginGraceTime 20`, `MaxAuthTries 2`;
both keys carry `restrict,pty`; root may log in only where the lab runs as root (the container), and only by key;
`Subsystem sftp internal-sftp`.
`SetEnv ZDOTDIR=<lab directory>` makes a zsh login shell look for its start-up files in the lab directory, not in the
home directory of the user. Still read: `/etc/zshenv` (zsh reads it before anything else), and for a bash login shell
its own start-up file (bash started by sshd reads `~/.bashrc`). The lab never starts such a shell for a case: the
remote command is `bash --norc --noprofile`, and `HISTFILE` is emptied.
"""

from __future__ import annotations

import getpass
import os
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

HOST = "lab"
READY_SECONDS = 5.0
PORT_TRIES = 5
KILL_AFTER = 2.0  # seconds between SIGTERM and SIGKILL for the daemon's group
STOP_SLACK = 0.5  # polling steps and the final wait after the SIGKILL
STOP_BUDGET = KILL_AFTER + STOP_SLACK  # the longest `_stop_group` takes; the worker's wait before SIGKILL counts on it


@dataclass(frozen=True)
class Lab:
    dir: Path  # own temp directory, mode 0700
    config: Path  # ssh config, key without passphrase
    config_locked: Path  # same, with the locked key
    passphrase: str
    host: str  # always "lab"


KEYGEN_TIMEOUT = 30  # seconds one ssh-keygen may take


def _sshd_path() -> str:
    for candidate in ("/usr/sbin/sshd", shutil.which("sshd")):
        if candidate and os.access(candidate, os.X_OK):
            return candidate
    raise RuntimeError("sshd not found")


def _keygen(path: Path, passphrase: str = "") -> None:
    """Make a key. The passphrase is on the command line, and a CalledProcessError or TimeoutExpired carries the whole
    command line, so neither leaves from here: the error says only that ssh-keygen failed and how."""
    try:
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", passphrase, "-C", "lab", "-f", str(path)],
            check=True,
            stdin=subprocess.DEVNULL,
            timeout=KEYGEN_TIMEOUT,
        )
    except subprocess.CalledProcessError as exc:
        failure = f"ssh-keygen failed with status {exc.returncode}"
    except subprocess.TimeoutExpired:
        failure = f"ssh-keygen did not finish in {KEYGEN_TIMEOUT} s"
    else:
        return
    raise RuntimeError(failure)  # outside the `except`: no __context__ that holds the original error


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _sshd_config(d: Path, port: int | None, force_command: str | None = None, options: tuple[str, ...] = ()) -> str:
    lines = [
        *(line.replace("{dir}", str(d)) for line in options),  # first: `sshd` keeps the first value of a keyword
        f"HostKey {d}/host",
        f"AuthorizedKeysFile {d}/authorized_keys",
        "StrictModes no",
        "UsePAM no",
        "PubkeyAuthentication yes",
        "PasswordAuthentication no",
        "KbdInteractiveAuthentication no",
        f"PermitRootLogin {'prohibit-password' if os.geteuid() == 0 else 'no'}",
        "PidFile none",
        f"AllowUsers {getpass.getuser()}",
        "DisableForwarding yes",
        "PermitUserRC no",
        "PermitUserEnvironment no",
        "LoginGraceTime 20",
        "MaxAuthTries 2",
        f"SetEnv ZDOTDIR={d}",
        "Subsystem sftp internal-sftp",  # `scp` and `sftp` use it; `internal-sftp` needs no file outside `sshd`
    ]
    if force_command is not None:
        lines.append(f"ForceCommand {force_command}")  # the rest of the line, as it stands
    if port is not None:
        lines += ["ListenAddress 127.0.0.1", f"Port {port}"]
    return "\n".join(lines) + "\n"


def _client_config(d: Path, key: str, port: int | None, sshd: str) -> str:
    lines = [
        f"Host {HOST}",
        f" User {getpass.getuser()}",
        f" IdentityFile {d}/{key}",
        " IdentitiesOnly yes",
        " IdentityAgent none",
        " PreferredAuthentications publickey",
        f" UserKnownHostsFile {d}/known_hosts",
        " GlobalKnownHostsFile /dev/null",
        " StrictHostKeyChecking yes",
        f" HostKeyAlias {HOST}",
        " CheckHostIP no",
    ]
    if port is None:
        lines.append(f" ProxyCommand setsid {sshd} -i -f {d}/sshd_config -E {d}/sshd.log")
    else:
        lines += [" HostName 127.0.0.1", f" Port {port}"]
    return "\n".join(lines) + "\n"


def _make_keys(d: Path, passphrase: str) -> None:
    _keygen(d / "host")
    _keygen(d / "key")
    _keygen(d / "locked", passphrase)
    keys = (d / "key.pub").read_text() + (d / "locked.pub").read_text()
    (d / "authorized_keys").write_text("".join(f"restrict,pty {line}\n" for line in keys.splitlines()))
    (d / "known_hosts").write_text(f"{HOST} {(d / 'host.pub').read_text()}")


def _write_configs(
    d: Path, port: int | None, sshd: str, passphrase: str, force_command: str | None, options: tuple[str, ...]
) -> Lab:
    """The files that carry the port; rewritten on every new try."""
    (d / "sshd_config").write_text(_sshd_config(d, port, force_command, options))
    (d / "config").write_text(_client_config(d, "key", port, sshd))
    (d / "config_locked").write_text(_client_config(d, "locked", port, sshd))
    return Lab(d, d / "config", d / "config_locked", passphrase, HOST)


def _login_works(config: Path) -> bool:
    try:
        res = subprocess.run(
            ["ssh", "-F", str(config), "-o", "BatchMode=yes", "-o", "ConnectTimeout=2", HOST, "true"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=READY_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return False
    return res.returncode == 0


def _wait_ready(config: Path, server: subprocess.Popen[bytes] | None) -> bool:
    """Ready = a test login `true` gives exit 0. No fixed sleep; give up after READY_SECONDS.

    The daemon is looked at without reaping it (`_exited`), so that its owner can still stop it the usual way.
    """
    end = time.monotonic() + READY_SECONDS
    while True:
        if server is not None and _exited(server):
            return False  # sshd ended on its own, e.g. the port was taken
        if _login_works(config):
            return True
        if time.monotonic() >= end:
            return False
        time.sleep(0.05)


def _exited(proc: subprocess.Popen[bytes]) -> bool:
    """True if the process has ended. One that is not yet reaped stays a zombie, so its pid is still ours."""
    if proc.returncode is not None:
        return True
    try:
        return os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    except ChildProcessError:
        return True  # reaped by someone else


def _stop_group(proc: subprocess.Popen[bytes]) -> None:
    """End the whole process group we created: SIGTERM, then SIGKILL after KILL_AFTER seconds.

    A daemon that has already ended is not signalled (its group id may belong to someone else by now) and does not
    raise: it is only reaped.
    """
    if _exited(proc):
        proc.wait()
        return
    pgid = proc.pid  # start_new_session=True made the child its own group leader
    try:
        os.killpg(pgid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        pass  # macOS answers EPERM when only a zombie is left in the group
    end = time.monotonic() + KILL_AFTER
    while time.monotonic() < end:
        # WNOWAIT keeps the zombie, so the group id cannot be reused before the SIGKILL below.
        if os.waitid(os.P_PID, pgid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
            break
        time.sleep(0.02)
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass  # macOS answers EPERM when only a zombie is left in the group
    proc.wait()


@contextmanager
def _signals_deferred() -> Iterator[None]:
    """Hold SIGINT and SIGTERM back while the body runs; deliver them right after, to the handlers that were set.

    For the moment between "a process or directory exists" and "its owner has recorded it". Signals only reach the
    main thread; in any other thread this does nothing. A signal that was set to the default action ends the program
    as `SystemExit(128 + signal)` instead, so that `finally` blocks run.
    """
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    held: list[int] = []
    sigs = (signal.SIGINT, signal.SIGTERM)
    old = {sig: signal.signal(sig, lambda signum, _frame: held.append(signum)) for sig in sigs}
    try:
        yield
    finally:
        for sig, handler in old.items():
            signal.signal(sig, signal.SIG_DFL if handler is None else handler)  # None: set by C code, not by Python
        for signum in held:
            if old[signal.Signals(signum)] in (None, signal.SIG_DFL):
                raise SystemExit(128 + signum)
            signal.raise_signal(signum)


class _Owned:
    """What a lab owns and must give back: its directory and its daemon, recorded the moment they exist."""

    def __init__(self) -> None:
        self.dir: Path | None = None
        self.proc: subprocess.Popen[bytes] | None = None

    def release(self) -> None:
        """Stop the daemon, then remove the directory. The directory goes even if stopping the daemon failed.

        SIGINT and SIGTERM are held back meanwhile (it takes at most STOP_BUDGET) and take effect afterwards. Safe to
        call again: what is already given back is not touched.
        """
        with _signals_deferred():
            try:
                if self.proc is not None:
                    _stop_group(self.proc)
                    self.proc = None
            finally:
                if self.dir is not None:
                    shutil.rmtree(self.dir, ignore_errors=True)
                    self.dir = None


def _start_loopback(
    owned: _Owned, sshd: str, passphrase: str, force_command: str | None, options: tuple[str, ...]
) -> Lab:
    assert owned.dir is not None
    d = owned.dir
    for _ in range(PORT_TRIES):
        made = _write_configs(d, _free_port(), sshd, passphrase, force_command, options)
        with _signals_deferred():
            owned.proc = subprocess.Popen(
                [sshd, "-D", "-f", str(d / "sshd_config"), "-E", str(d / "sshd.log")],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        if _wait_ready(made.config, owned.proc):
            return made
        _stop_group(owned.proc)
        owned.proc = None
    raise RuntimeError(f"sshd did not become ready after {PORT_TRIES} tries")


@contextmanager
def lab(
    kind: Literal["inetd", "loopback"],
    force_command: str | None = None,
    sshd_options: tuple[str, ...] = (),
    prepare: Callable[[Path], None] | None = None,
) -> Iterator[Lab]:
    """`force_command` becomes the `ForceCommand` of the lab `sshd`: every login then runs it, whatever the client asks
    for. The readiness check is the same test login (`true`, exit 0): it needs a working login AND a forced command that
    ends with 0 when it reads nothing, so a forced command that fails to run keeps the lab from becoming ready.

    `sshd_options` are lines of `sshd_config` that win over the defaults above; `{dir}` in them is the lab directory.
    `prepare(dir)` runs once, after the keys are made and before the first `sshd`: it may change the key files."""
    if kind not in ("inetd", "loopback"):
        raise ValueError(f"unknown lab kind: {kind!r}")
    sshd = _sshd_path()
    owned = _Owned()
    try:
        with _signals_deferred():
            owned.dir = Path(tempfile.mkdtemp(prefix=os.environ.get("SHL_LAB_PREFIX", "shl-"), dir="/tmp"))  # noqa: S108  # short path: control sockets have a limit
        owned.dir.chmod(0o700)
        passphrase = secrets.token_hex(8)
        _make_keys(owned.dir, passphrase)
        if prepare:
            prepare(owned.dir)
        if kind == "inetd":
            made = _write_configs(owned.dir, None, sshd, passphrase, force_command, sshd_options)
            if not _wait_ready(made.config, None):
                raise RuntimeError("inetd lab not ready")
        else:
            made = _start_loopback(owned, sshd, passphrase, force_command, sshd_options)
        yield made
    finally:
        try:
            owned.release()
        except BaseException:
            # A signal can still hit in the few bytecodes before the hold in release() starts. Nothing is held then,
            # so the second call does the work (it does nothing if the first one finished), and the signal goes on.
            owned.release()
            raise
