"""Private ssh server for the test lab. Python 3.12+, standard library only.

`lab("loopback")`: `sshd -D` on 127.0.0.1 with a free port, as a normal user (macOS and Linux).
`lab("inetd")`: the client starts `sshd -i` through ProxyCommand; needs root, so only in the container.
`sshd -i` as a normal user fails on macOS (`setaudit_addr failed`).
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
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

HOST = "lab"
READY_SECONDS = 5.0
PORT_TRIES = 5
KILL_AFTER = 2.0


@dataclass(frozen=True)
class Lab:
    dir: Path  # own temp directory, mode 0700
    config: Path  # ssh config, key without passphrase
    config_locked: Path  # same, with the locked key
    passphrase: str
    host: str  # always "lab"


def _sshd_path() -> str:
    for candidate in ("/usr/sbin/sshd", shutil.which("sshd")):
        if candidate and os.access(candidate, os.X_OK):
            return candidate
    raise RuntimeError("sshd not found")


def _keygen(path: Path, passphrase: str = "") -> None:
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", passphrase, "-C", "lab", "-f", str(path)],
        check=True,
        stdin=subprocess.DEVNULL,
        timeout=30,
    )


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _sshd_config(d: Path, port: int | None) -> str:
    lines = [
        f"HostKey {d}/host",
        f"AuthorizedKeysFile {d}/authorized_keys",
        "StrictModes no",
        "UsePAM no",
        "PubkeyAuthentication yes",
        "PasswordAuthentication no",
        "KbdInteractiveAuthentication no",
        "PermitRootLogin yes",
        "PidFile none",
    ]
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
    (d / "authorized_keys").write_text((d / "key.pub").read_text() + (d / "locked.pub").read_text())
    (d / "known_hosts").write_text(f"{HOST} {(d / 'host.pub').read_text()}")


def _write_configs(d: Path, port: int | None, sshd: str, passphrase: str) -> Lab:
    """The files that carry the port; rewritten on every new try."""
    (d / "sshd_config").write_text(_sshd_config(d, port))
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
    """Ready = a test login `true` gives exit 0. No fixed sleep; give up after READY_SECONDS."""
    end = time.monotonic() + READY_SECONDS
    while True:
        if server is not None and server.poll() is not None:
            return False  # sshd ended on its own, e.g. the port was taken
        if _login_works(config):
            return True
        if time.monotonic() >= end:
            return False
        time.sleep(0.05)


def _stop_group(proc: subprocess.Popen[bytes]) -> None:
    """End the whole process group we created: SIGTERM, then SIGKILL after KILL_AFTER seconds."""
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


def _start_loopback(d: Path, sshd: str, passphrase: str) -> tuple[Lab, subprocess.Popen[bytes]]:
    for _ in range(PORT_TRIES):
        made = _write_configs(d, _free_port(), sshd, passphrase)
        proc = subprocess.Popen(
            [sshd, "-D", "-f", str(d / "sshd_config"), "-E", str(d / "sshd.log")],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        if _wait_ready(made.config, proc):
            return made, proc
        _stop_group(proc)
    raise RuntimeError(f"sshd did not become ready after {PORT_TRIES} tries")


@contextmanager
def lab(kind: Literal["inetd", "loopback"]) -> Iterator[Lab]:
    if kind not in ("inetd", "loopback"):
        raise ValueError(f"unknown lab kind: {kind!r}")
    sshd = _sshd_path()
    d = Path(tempfile.mkdtemp(prefix="shl-", dir="/tmp"))  # noqa: S108  # short path: control sockets have a limit
    d.chmod(0o700)
    proc: subprocess.Popen[bytes] | None = None
    try:
        passphrase = secrets.token_hex(8)
        _make_keys(d, passphrase)
        if kind == "inetd":
            made = _write_configs(d, None, sshd, passphrase)
            if not _wait_ready(made.config, None):
                raise RuntimeError("inetd lab not ready")
        else:
            made, proc = _start_loopback(d, sshd, passphrase)
        yield made
    finally:
        if proc is not None:
            _stop_group(proc)
        shutil.rmtree(d, ignore_errors=True)
