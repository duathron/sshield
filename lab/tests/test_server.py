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


def lab_processes(directory: Path) -> list[str]:
    """Command lines of all processes that mention the lab directory."""
    out = subprocess.run(["ps", "-axo", "command"], capture_output=True, text=True, timeout=10, check=True).stdout
    return [ln for ln in out.splitlines() if str(directory) in ln]


def sshd_pids() -> set[int]:
    """Pids of live sshd processes (zombies do not count: in the container pid 1 does not reap).

    Children rewrite their title, so the lab directory is not always visible; the name is.
    """
    out = subprocess.run(["ps", "-axo", "pid=,stat=,command="], capture_output=True, text=True, timeout=10, check=True)
    found = set()
    for ln in out.stdout.splitlines():
        parts = ln.split(None, 2)
        if len(parts) == 3 and not parts[1].startswith("Z") and "sshd" in parts[2].split(" ")[0]:
            found.add(int(parts[0]))
    return found


def wait_for(predicate, seconds: float = 5.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.05)
    return predicate()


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
