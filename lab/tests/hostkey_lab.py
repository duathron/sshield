"""Helpers for the lab tests of the host key and the cases (`test_hostkey.py`, `test_case.py`). Not tests themselves.

The client configuration of the lab is the one of `server.py`; a test changes three lines of it (the file `known_hosts`,
`StrictHostKeyChecking`, `HostKeyAlias`) and keeps the rest. Nothing here reads or writes the real `~/.ssh`: every
client has its own `known_hosts` file in the folder of the test, and `HOME` of the tool is that folder.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from real_lab import KIND
from test_handshake_lab import READY, real_run, sessions
from test_record import read_events, session_dirs, store
from test_session import Session, shld

# Ends at once with a status that plain `ssh` and the tool must both pass on; the lab asks `ssh host true` to see that
# `sshd` is up, so `true` must still work.
QUICK = f"{READY} echo @UP@; exit 3"
# Stays: the tests that answer a question and then look at the session.
STAY = f"{READY} echo @UP@; exec sleep 300"
OLD_TIME = "2026-12-27T10:15:00.000Z"
OLD_TEXT = "2026-12-27 10:15 UTC"
QUESTION = b"Continue? [y/N]"
WAIT = 30

__all__ = [
    "KIND",
    "OLD_TEXT",
    "OLD_TIME",
    "QUESTION",
    "QUICK",
    "STAY",
    "WAIT",
    "Session",
    "case_bytes",
    "case_file",
    "client",
    "config_for",
    "events_of",
    "fingerprint_of",
    "hostkey_events",
    "known_hosts_line",
    "other_fingerprint",
    "read_events",
    "real_run",
    "runtime_dirs_of",
    "screen",
    "seed_case",
    "session_dirs",
    "sessions",
    "shld",
    "store",
    "target_name",
]


def fingerprint_of(pub: Path) -> str:
    """`SHA256:...` of a public key file."""
    out = subprocess.run(["ssh-keygen", "-lf", str(pub)], capture_output=True, text=True, timeout=10, check=True)
    return out.stdout.split()[1]


def other_fingerprint(tmp: Path, name: str = "other") -> tuple[str, str]:
    """A key that the lab host does not have: its fingerprint and its public key line."""
    key = tmp / name
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key)],
        check=True,
        stdin=subprocess.DEVNULL,
        timeout=30,
    )
    return fingerprint_of(Path(f"{key}.pub")), Path(f"{key}.pub").read_text().strip()


def target_name(config: Path, host: str = "lab") -> str:
    """The name that `ssh` gives `KnownHostsCommand` as `%H` and looks up in `known_hosts`, from `ssh -G`."""
    out = subprocess.run(
        ["ssh", "-G", "-F", str(config), host], capture_output=True, text=True, timeout=10, check=True
    ).stdout
    values: dict[str, str] = {}
    for line in out.splitlines():
        key, _, value = line.partition(" ")
        values.setdefault(key, value)
    if "hostkeyalias" in values:
        return values["hostkeyalias"].lower()
    name = values["hostname"].lower()
    return name if values["port"] == "22" else f"[{name}]:{values['port']}"


def known_hosts_line(lb, config: Path, *, key_line: str | None = None) -> str:
    """A `known_hosts` line for the lab host under the name that `ssh` looks up; the key of the lab host by default."""
    key = key_line or (lb.dir / "host.pub").read_text().strip()
    return f"{target_name(config)} {' '.join(key.split()[:2])}\n"


def config_for(
    lb,
    tmp: Path,
    name: str,
    *,
    strict: str = "yes",
    alias: str | None = "lab",
    known: str | None = None,
    extra: tuple[str, ...] = (),
) -> Path:
    """A copy of the lab client configuration. `alias` None takes `HostKeyAlias` out (the form `[host]:port` or the
    name alone). `known`: the text of a `known_hosts` file of its own (default: the lab one, which holds the key).
    `extra` lines are added to the block of the host.
    """
    lines = []
    for line in lb.config.read_text().splitlines():
        if line.startswith(" HostKeyAlias "):
            if alias is not None:
                lines.append(f" HostKeyAlias {alias}")
        elif line.startswith(" StrictHostKeyChecking "):
            lines.append(f" StrictHostKeyChecking {strict}")
        elif line.startswith(" UserKnownHostsFile ") and known is not None:
            path = tmp / f"{name}.known_hosts"
            path.write_text(known)
            lines.append(f" UserKnownHostsFile {path}")
        else:
            lines.append(line)
    lines += [f" {option}" for option in extra]
    path = tmp / f"{name}.config"
    path.write_text("\n".join(lines) + "\n")
    return path


def case_file(home: Path, case: str = "default") -> Path:
    return store(home) / "cases" / case / "case.json"


def case_bytes(home: Path, case: str = "default") -> bytes | None:
    path = case_file(home, case)
    return path.read_bytes() if path.exists() else None


def seed_case(
    home: Path, case: str, host: str, fingerprint: str, key_type: str = "ssh-ed25519", when: str = OLD_TIME
) -> Path:
    """A case that remembers a key, as a session of another day would have left it."""
    folder = store(home) / "cases" / case
    os.makedirs(folder, mode=0o700, exist_ok=True)
    for parent in (store(home), store(home) / "cases", folder):
        parent.chmod(0o700)
    path = folder / "case.json"
    entry = {"fingerprint": fingerprint, "first_seen": when, "last_seen": when}
    path.write_text(json.dumps({"v": 1, "hosts": {host: {key_type: entry}}}, separators=(",", ":")))
    path.chmod(0o600)
    return path


def runtime_dirs_of(fingerprint: str, base: str = "/tmp") -> list[Path]:  # noqa: S108
    """The runtime directories of the tool that hold the key of this lab host in their helper file. Sessions of other
    tests and of other users of the machine run at the same time and have other keys, so only this run is counted."""
    found = []
    for file in Path(base).glob(f"sshield-{os.getuid()}-*/hostkey"):
        try:
            if fingerprint in file.read_text(errors="replace"):
                found.append(file.parent)
        except OSError:
            continue
    return sorted(found)


def client(tmp: Path, lb, config: Path, *options: str, env: dict[str, str] | None = None) -> Session:
    """`shld` with the client configuration and the own options given, in a terminal of the test."""
    argv = [shld(), *options, "-F", str(config), lb.host]
    return Session(tmp, "", argv=argv, env_extra=env)


def events_of(home: Path, case: str = "default", session: int = -1) -> list[dict]:
    """The events of a session of the case (the last by default)."""
    # The names of the folders end in a random part: the order in time is the time of the first event.
    dirs = sorted(session_dirs(home, case), key=lambda d: read_events(d)[0]["t"])
    return read_events(dirs[session])


def hostkey_events(home: Path, case: str = "default", session: int = -1) -> list[dict]:
    return [e for e in events_of(home, case, session) if e["type"] == "hostkey"]


def screen(s: Session) -> str:
    return s.received.decode(errors="replace").replace("\r\n", "\n")
