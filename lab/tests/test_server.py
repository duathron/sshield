"""Tests for the lab ssh server. Kind comes from SHIELD_LAB_SERVER (inetd or loopback)."""

import os
import re
import stat
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from helpers import lab_processes, sshd_pids, wait_for
from server import Lab, lab

KIND = os.environ.get("SHIELD_LAB_SERVER") or ("loopback" if sys.platform == "darwin" else "inetd")
assert KIND in ("inetd", "loopback"), KIND


def ssh(config: Path, *args: str, timeout: float = 15) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["ssh", "-F", str(config), *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def test_login_runs_command():
    with lab(KIND) as lb:
        res = ssh(lb.config, lb.host, "echo", "ok")
        assert res.returncode == 0, res.stderr
        assert res.stdout.strip() == "ok"


def test_lab_dir_is_private_and_removed():
    with lab(KIND) as lb:
        assert lb.dir.is_dir()
        assert stat.S_IMODE(lb.dir.stat().st_mode) == 0o700
        assert lb.host == "lab"
        assert lb.config.parent == lb.dir
    assert not lb.dir.exists()


def test_two_labs_in_parallel():
    def one(_: int) -> tuple[Lab, str]:
        with lab(KIND) as lb:
            res = ssh(lb.config, lb.host, "echo", "ok")
            assert res.returncode == 0, res.stderr
            time.sleep(0.5)  # overlap the two lifetimes
            return lb, res.stdout.strip()

    with ThreadPoolExecutor(2) as pool:
        (a, out_a), (b, out_b) = pool.map(one, range(2))
    assert out_a == out_b == "ok"
    assert a.dir != b.dir


def test_reads_only_the_lab_config():
    with lab(KIND) as lb:
        read = r"Reading configuration data (\S+)"
        res = ssh(lb.config, "-v", "-G", lb.host)
        files = re.findall(read, res.stderr)
        assert files, res.stderr  # null control for the regex: it finds something
        assert files == [str(lb.config)]
        # Null control: without -F ssh reads a file outside the lab.
        plain = subprocess.run(
            ["ssh", "-v", "-G", lb.host], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15
        )
        outside = re.findall(read, plain.stderr)
        assert any(not f.startswith(str(lb.dir)) for f in outside), plain.stderr


def test_wrong_key_is_refused():
    with lab(KIND) as lb:
        foreign = lb.dir / "foreign"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(foreign)], check=True, timeout=15)
        text = lb.config.read_text()
        key_line = next(ln for ln in text.splitlines() if "IdentityFile" in ln)
        bad = lb.dir / "config_foreign"
        bad.write_text(text.replace(key_line, f" IdentityFile {foreign}"))
        res = ssh(bad, lb.host, "echo", "ok")
        assert res.returncode == 255, (res.returncode, res.stderr)
        assert "ok" not in res.stdout
        # Null control: the same call with the right config logs in.
        assert ssh(lb.config, lb.host, "echo", "ok").stdout.strip() == "ok"


def askpass_env(lb: Lab) -> dict[str, str]:
    script = lb.dir / "askpass.sh"
    script.write_text(f"#!/bin/sh\necho '{lb.passphrase}'\n")
    script.chmod(0o700)
    return {**os.environ, "SSH_ASKPASS": str(script), "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": "x"}


def test_locked_key_needs_the_passphrase():
    with lab(KIND) as lb:
        no_pass = ssh(lb.config_locked, "-o", "BatchMode=yes", lb.host, "echo", "ok")
        assert no_pass.returncode == 255, no_pass.stderr  # null control: no passphrase, no login
        res = subprocess.run(
            ["ssh", "-F", str(lb.config_locked), lb.host, "echo", "ok"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
            env=askpass_env(lb),
        )
        assert res.returncode == 0, res.stderr
        assert res.stdout.strip() == "ok"


def test_no_process_left():
    before = sshd_pids()
    with pytest.raises(RuntimeError, match="boom"), lab(KIND) as lb:
        directory = lb.dir
        assert ssh(lb.config, lb.host, "echo", "ok").returncode == 0
        if KIND == "loopback":
            # Null control: the checks see the daemon while the lab lives.
            assert lab_processes(directory)
            assert sshd_pids() - before
        raise RuntimeError("boom")
    assert not directory.exists()
    assert wait_for(lambda: not lab_processes(directory)), lab_processes(directory)
    assert wait_for(lambda: not sshd_pids() - before), sshd_pids() - before


@pytest.mark.skipif(KIND != "inetd", reason="inetd only: sshd lives and dies with the client")
def test_no_sshd_left_after_client_ends():
    before = sshd_pids()
    with lab("inetd") as lb:
        client = subprocess.Popen(
            ["ssh", "-F", str(lb.config), lb.host, "sleep", "60"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            # Null control: while the client lives, the check sees an sshd of this lab.
            assert wait_for(lambda: sshd_pids() - before)
        finally:
            client.terminate()
            client.wait(timeout=10)
        assert wait_for(lambda: not sshd_pids() - before), sshd_pids() - before
        assert not lab_processes(lb.dir)


def _busy_port_then(monkeypatch, busy: int, *, always: bool):
    """Make `_free_port` return the busy port first (or on every try when `always`)."""
    import server

    real = server._free_port
    calls = []

    def fake() -> int:
        calls.append(1)
        return busy if always or len(calls) == 1 else real()

    monkeypatch.setattr(server, "_free_port", fake)
    return calls


def test_busy_port_is_skipped(monkeypatch):
    import socket

    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        port = busy.getsockname()[1]
        calls = _busy_port_then(monkeypatch, port, always=False)
        monkeypatch.setattr("server.READY_SECONDS", 1.5)  # the busy socket never answers: do not wait 5 s
        with lab("loopback") as lb:
            assert len(calls) >= 2, "the busy port was never offered"
            assert f"Port {port}\n" not in (lb.dir / "sshd_config").read_text()
            assert ssh(lb.config, lb.host, "echo", "ok").stdout.strip() == "ok"


def test_busy_port_on_every_try_raises(monkeypatch):
    """Null control for the test above: when every try gets the busy port, `lab()` must give up."""
    import socket

    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        _busy_port_then(monkeypatch, busy.getsockname()[1], always=True)
        monkeypatch.setattr("server.READY_SECONDS", 1.0)
        monkeypatch.setattr("server.PORT_TRIES", 3)
        with pytest.raises(RuntimeError, match="did not become ready"), lab("loopback"):
            pass
