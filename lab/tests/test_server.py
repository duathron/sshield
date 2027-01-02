"""Tests for the lab ssh server. Kind comes from SHIELD_LAB_SERVER (inetd or loopback)."""

import contextlib
import getpass
import glob
import os
import pwd
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import server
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
        # The busy socket never answers: do not wait the whole 5 s for it. Only the first try gets the short limit; the
        # second one starts a real `sshd`, which on a slow machine needs more than 1.5 s to answer.
        import server

        real_limit, real_wait = server.READY_SECONDS, server._wait_ready
        monkeypatch.setattr(server, "READY_SECONDS", real_limit)  # put back at the end of the test
        tries = []

        def wait_ready(config, proc):
            tries.append(1)
            server.READY_SECONDS = 1.5 if len(tries) == 1 else real_limit
            return real_wait(config, proc)

        monkeypatch.setattr(server, "_wait_ready", wait_ready)
        with lab("loopback") as lb:
            assert len(calls) >= 2, "the busy port was never offered"
            assert server.READY_SECONDS == real_limit, "the second try had the limit of the first"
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


# --- life cycle: the lab owns its sshd and its directory from the first moment (F4)


def lab_dirs(prefix: str = "shl-") -> set[str]:
    """Directories of labs in /tmp with this name prefix. A test that looks for its own leaks gives a prefix that only
    its own children use (`SHL_LAB_PREFIX`), so the folders of other test runs at the same time are not seen."""
    return set(glob.glob(f"/tmp/{prefix}*"))  # noqa: S108


@pytest.fixture
def made_dirs(monkeypatch):
    """The directories that `lab()` made, in order."""
    real = tempfile.mkdtemp
    dirs: list[Path] = []

    def record(*args, **kwargs):
        d = real(*args, **kwargs)
        dirs.append(Path(d))
        return d

    monkeypatch.setattr(tempfile, "mkdtemp", record)
    return dirs


def fail_on_call(monkeypatch, name: str, nth: int = 1):
    """Make `server.<name>` raise OSError("injected") on its nth call; every other call goes to the real function."""
    real = getattr(server, name)
    calls = []

    def wrapper(*args, **kwargs):
        calls.append(1)
        if len(calls) == nth:
            raise OSError("injected")
        return real(*args, **kwargs)

    monkeypatch.setattr(server, name, wrapper)
    return calls


def assert_nothing_left(dirs: list[Path], before_sshd: set[int]) -> None:
    assert dirs, "null control: the lab made a directory"
    assert not any(d.exists() for d in dirs), [d for d in dirs if d.exists()]
    for d in dirs:
        assert wait_for(lambda d=d: not lab_processes(d)), lab_processes(d)
    assert wait_for(lambda: not sshd_pids() - before_sshd), sshd_pids() - before_sshd


REAL_LOGIN_WORKS = server._login_works  # the tests below replace the module's name; this one stays the real one


def wait_until_up(config: Path) -> None:
    """Return when the lab sshd answers a login. A daemon that is killed while it still starts would hide a leak."""
    end = time.monotonic() + 10
    while not REAL_LOGIN_WORKS(config):
        assert time.monotonic() < end, "the sshd never came up"
        time.sleep(0.05)


def _boom_with_a_live_sshd(config, proc):
    assert proc is not None and proc.poll() is None  # null control: a live sshd exists at this moment
    wait_until_up(config)
    raise OSError("injected")


def _second_try_fails(monkeypatch):
    """The first sshd really starts but the test login never works; the second try then fails in `_write_configs`."""
    monkeypatch.setattr(server, "READY_SECONDS", 0.5)
    monkeypatch.setattr(server, "_login_works", lambda config: False)
    fail_on_call(monkeypatch, "_write_configs", 2)


# name -> (also for the inetd lab, how to inject)
START_FAILURES = {
    "keygen-host": (True, lambda mp: fail_on_call(mp, "_keygen", 1)),
    "keygen-key": (True, lambda mp: fail_on_call(mp, "_keygen", 2)),
    "keygen-locked": (True, lambda mp: fail_on_call(mp, "_keygen", 3)),
    "write-configs": (True, lambda mp: fail_on_call(mp, "_write_configs", 1)),
    "wait-ready": (True, lambda mp: fail_on_call(mp, "_wait_ready", 1)),
    "login-works": (True, lambda mp: fail_on_call(mp, "_login_works", 1)),
    "free-port": (False, lambda mp: fail_on_call(mp, "_free_port", 1)),
    "wait-ready-with-a-live-sshd": (False, lambda mp: mp.setattr(server, "_wait_ready", _boom_with_a_live_sshd)),
    "second-try": (False, _second_try_fails),
}


@pytest.mark.parametrize("name", list(START_FAILURES))
def test_an_exception_at_any_step_of_the_start_ends_the_sshd_and_removes_the_directory(monkeypatch, made_dirs, name):
    also_inetd, inject = START_FAILURES[name]
    if KIND == "inetd" and not also_inetd:
        pytest.skip("a step of the loopback start")
    before = sshd_pids()
    inject(monkeypatch)
    with pytest.raises(OSError, match="injected"), lab(KIND):
        pytest.fail("the lab must not be ready")
    assert_nothing_left(made_dirs, before)


@pytest.mark.skipif(KIND != "loopback", reason="loopback only: the injected failure comes after the sshd started")
def test_null_control_the_injection_after_the_start_really_has_an_sshd_running(monkeypatch, made_dirs):
    """Without this the rows above could be green because no sshd ever ran."""
    seen = []
    real = server._wait_ready

    def look(config, proc):
        seen.append(proc is not None and proc.poll() is None)
        return real(config, proc)

    monkeypatch.setattr(server, "_wait_ready", look)
    with lab("loopback"):
        pass
    assert seen == [True]


class Hit(BaseException):
    """What a worker's signal handler raises."""


@pytest.mark.skipif(KIND != "loopback", reason="loopback only: the signal arrives while the sshd is being started")
@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT], ids=["sigterm", "sigint"])
@pytest.mark.parametrize("where", ["inside-popen", "in-wait-ready"])
def test_a_signal_during_the_start_ends_the_sshd_and_removes_the_directory(monkeypatch, made_dirs, sig, where):
    def handler(_n, _f):
        raise Hit

    old = signal.signal(sig, handler)
    before = sshd_pids()
    real = subprocess.Popen
    if where == "inside-popen":
        # The signal comes right after the daemon exists, before `Popen(...)` has returned to its caller.
        def popen(args, *a, **k):
            proc = real(args, *a, **k)
            if isinstance(args, list) and "-D" in args:
                wait_until_up(Path(args[args.index("-f") + 1]).with_name("config"))
                os.kill(os.getpid(), sig)
            return proc

        monkeypatch.setattr(subprocess, "Popen", popen)
    else:
        real_wait = server._wait_ready

        def wait_then_signal(config, proc):
            wait_until_up(config)
            os.kill(os.getpid(), sig)
            return real_wait(config, proc)

        monkeypatch.setattr(server, "_wait_ready", wait_then_signal)
    try:
        with pytest.raises(Hit), lab("loopback"):
            pytest.fail("the lab must not be ready")
    finally:
        signal.signal(sig, old)
    assert_nothing_left(made_dirs, before)


def test_a_signal_between_the_directory_and_the_first_step_removes_the_directory(monkeypatch, made_dirs):
    """The window right after `mkdtemp` returned: the directory must be known to the cleanup."""

    def handler(_n, _f):
        raise Hit

    old = signal.signal(signal.SIGTERM, handler)
    real = tempfile.mkdtemp

    def mkdtemp_then_signal(*args, **kwargs):
        d = real(*args, **kwargs)
        made_dirs.append(Path(d))
        os.kill(os.getpid(), signal.SIGTERM)
        return d

    monkeypatch.setattr(tempfile, "mkdtemp", mkdtemp_then_signal)
    try:
        with pytest.raises(Hit), lab(KIND):
            pytest.fail("the lab must not be ready")
    finally:
        signal.signal(signal.SIGTERM, old)
    assert made_dirs
    assert not any(d.exists() for d in made_dirs)


def test_the_lab_directory_has_the_prefix_that_the_environment_gives(monkeypatch, made_dirs):
    """The sweep below finds its own leaks by this prefix: the lab must really use it (and the plain one without it)."""
    monkeypatch.setenv("SHL_LAB_PREFIX", "shl-prefixtest-")
    with lab(KIND):
        pass
    assert made_dirs
    assert all(d.name.startswith("shl-prefixtest-") for d in made_dirs), made_dirs
    monkeypatch.delenv("SHL_LAB_PREFIX")
    made_dirs.clear()
    with lab(KIND):
        pass
    assert made_dirs
    assert all(d.name.startswith("shl-") and not d.name.startswith("shl-prefixtest-") for d in made_dirs), made_dirs


SWEEP_DELAYS = [0.05 + 0.03 * i for i in range(16)]  # 0.05 s to 0.5 s after the start of run.py


@pytest.mark.timeout(180)
def test_sigint_to_run_py_at_many_points_of_the_start_leaves_no_sshd_and_no_directory():
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_run import RUN, start  # the same launcher as the other run.py tests

    prefix = f"shl-sweep{os.getpid()}-"
    # Null control: a directory with this prefix is seen, one of another test run (plain prefix) is not.
    with tempfile.TemporaryDirectory(prefix=prefix, dir="/tmp") as mine:  # noqa: S108
        assert lab_dirs(prefix) == {mine}
    before_dirs, before_sshd = lab_dirs(prefix), sshd_pids()
    codes = []
    for delay in SWEEP_DELAYS:
        proc = start(RUN, "--group", "background", SHL_LAB_PREFIX=prefix)
        try:
            time.sleep(delay)
            proc.send_signal(signal.SIGINT)  # to run.py only, not to its group
            proc.communicate(timeout=30)
            codes.append(proc.returncode)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.communicate()
    assert len(codes) >= 10
    assert wait_for(lambda: not lab_dirs(prefix) - before_dirs, 10), lab_dirs(prefix) - before_dirs
    assert wait_for(lambda: not sshd_pids() - before_sshd, 10), sshd_pids() - before_sshd


@pytest.mark.skipif(KIND != "loopback", reason="loopback only: sshd -D")
def test_an_sshd_that_ended_at_once_is_not_signalled_and_the_next_try_works(monkeypatch):
    """A port that is taken by a socket that does not listen: sshd exits at once and the test login is refused at
    once, so `_wait_ready` sees the end of the daemon and `lab()` must go on to the next port."""
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))  # bound, never listening: connect is refused, sshd cannot bind
        port = taken.getsockname()[1]
        calls = _busy_port_then(monkeypatch, port, always=False)
        signalled = []
        real_killpg = os.killpg
        monkeypatch.setattr(os, "killpg", lambda pgid, sig: (signalled.append((pgid, sig)), real_killpg(pgid, sig))[1])
        started = []
        real_popen = subprocess.Popen

        def popen(args, *a, **k):
            proc = real_popen(args, *a, **k)
            if isinstance(args, list) and "-D" in args:
                started.append(proc)
            return proc

        monkeypatch.setattr(subprocess, "Popen", popen)
        with lab("loopback") as lb:
            assert len(calls) >= 2
            assert ssh(lb.config, lb.host, "echo", "ok").stdout.strip() == "ok"
        first, second = started[0], started[1]
        assert first.returncode is not None  # null control: the first daemon had ended on its own
        assert all(pgid != first.pid for pgid, _ in signalled), signalled  # the ended one was not signalled
        assert any(pgid == second.pid for pgid, _ in signalled), signalled  # null control: the live one was


# --- what the lab sshd allows (F5)


def old_sshd_config(d: Path, port: int | None, force_command: str | None = None, *_: object) -> str:
    """The configuration of the first version of the lab: the null control for the tests of the options below."""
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


def sshd_options(lb: Lab) -> dict[str, list[str]]:
    """`sshd -T` of the lab's own configuration: option name (lower case; the case varies by version) -> values."""
    out = subprocess.run(
        [server._sshd_path(), "-T", "-f", str(lb.dir / "sshd_config")],
        capture_output=True,
        text=True,
        timeout=20,
        check=True,
    ).stdout
    found: dict[str, list[str]] = {}
    for line in out.splitlines():
        name, _, value = line.partition(" ")
        found.setdefault(name.lower(), []).append(value)
    return found


def test_the_sshd_options_are_the_narrow_ones():
    with lab(KIND) as lb:
        opts = sshd_options(lb)
        assert opts["disableforwarding"] == ["yes"]
        assert opts["permituserrc"] == ["no"]
        assert opts["permituserenvironment"] == ["no"]
        assert opts["allowusers"] == [getpass.getuser()]
        assert opts["logingracetime"] == ["20"]
        assert opts["maxauthtries"] == ["2"]
        assert opts["setenv"] == [f"ZDOTDIR={lb.dir}"]
        assert opts["pubkeyauthentication"] == ["yes"]
        assert opts["passwordauthentication"] == ["no"]
        if os.geteuid() == 0:  # the container: by key only (older OpenSSH names it without-password)
            assert opts["permitrootlogin"] in (["prohibit-password"], ["without-password"])
        else:
            assert opts["permitrootlogin"] == ["no"]


def test_null_control_the_old_configuration_reads_differently_through_the_same_check(monkeypatch):
    use_old_config(monkeypatch)
    with lab(KIND) as lb:
        opts = sshd_options(lb)
        assert opts["disableforwarding"] == ["no"]
        assert opts["permituserrc"] == ["yes"]
        assert "allowusers" not in opts
        assert opts["logingracetime"] == ["120"]
        assert "setenv" not in opts


def test_both_keys_are_restricted_to_a_pty():
    with lab(KIND) as lb:
        lines = (lb.dir / "authorized_keys").read_text().splitlines()
        assert len(lines) == 2
        assert all(ln.startswith("restrict,pty ssh-ed25519 ") for ln in lines), lines
        # Null control: the same key lines without the options would not satisfy the check above.
        plain = (lb.dir / "key.pub").read_text().strip()
        assert not plain.startswith("restrict,pty ")
        assert ssh(lb.config, lb.host, "echo", "ok").stdout.strip() == "ok"  # and the lab still logs in


def remote_forward_result(lb: Lab) -> subprocess.CompletedProcess[str]:
    return ssh(lb.config, "-o", "ExitOnForwardFailure=yes", "-R", "0:127.0.0.1:9", lb.host, "true")


def local_forward_result(lb: Lab) -> tuple[subprocess.CompletedProcess[str], bool]:
    """`ssh -W` to a listener of this test: (the ssh result, did the listener get a connection?)."""
    with socket.socket() as target:
        target.bind(("127.0.0.1", 0))
        target.listen()
        target.settimeout(4.0)
        proc = subprocess.Popen(
            ["ssh", "-F", str(lb.config), "-W", f"127.0.0.1:{target.getsockname()[1]}", lb.host],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            try:
                target.accept()[0].close()  # closing at once ends the forwarded channel, so ssh ends too
                reached = True
            except TimeoutError:
                reached = False
            out, err = proc.communicate(timeout=15)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
    return subprocess.CompletedProcess(proc.args, proc.returncode, out, err), reached


def test_a_remote_forward_is_refused():
    with lab(KIND) as lb:
        res = remote_forward_result(lb)
        assert res.returncode == 255, (res.returncode, res.stderr)
        assert "forwarding failed" in res.stderr or "administratively prohibited" in res.stderr, res.stderr


def test_a_local_forward_is_refused():
    with lab(KIND) as lb:
        res, reached = local_forward_result(lb)
        assert res.returncode == 255, (res.returncode, res.stderr)
        assert "administratively prohibited" in res.stderr, res.stderr
        assert not reached


def use_old_config(monkeypatch) -> None:
    monkeypatch.setattr(server, "_sshd_config", old_sshd_config)


def use_plain_keys(monkeypatch) -> None:
    """authorized_keys as in the first version of the lab: the keys without `restrict,pty`."""
    real = server._make_keys

    def make(d: Path, passphrase: str) -> None:
        real(d, passphrase)
        keys = (d / "key.pub").read_text() + (d / "locked.pub").read_text()
        (d / "authorized_keys").write_text(keys)

    monkeypatch.setattr(server, "_make_keys", make)


def test_null_control_with_the_old_configuration_and_plain_keys_both_forwards_work(monkeypatch):
    use_old_config(monkeypatch)
    use_plain_keys(monkeypatch)
    with lab(KIND) as lb:
        assert remote_forward_result(lb).returncode == 0
        res, reached = local_forward_result(lb)
        assert reached, res.stderr


def test_each_layer_alone_refuses_the_forwards(monkeypatch):
    """The new configuration with plain keys, and the old configuration with the restricted keys: both refuse."""
    with monkeypatch.context() as mp:
        use_plain_keys(mp)
        with lab(KIND) as lb:
            assert remote_forward_result(lb).returncode == 255
            assert not local_forward_result(lb)[1]
    with monkeypatch.context() as mp:
        use_old_config(mp)
        with lab(KIND) as lb:
            assert remote_forward_result(lb).returncode == 255
            assert not local_forward_result(lb)[1]


LOGIN_SHELL = Path(pwd.getpwuid(os.getuid()).pw_shell).name


def zshenv_marker(lb: Lab) -> Path:
    """Put a `.zshenv` into the lab directory that leaves a marker, log in once and return the marker's path."""
    marker = lb.dir / "zshenv-ran"
    (lb.dir / ".zshenv").write_text(f"echo ran >{marker}\n")
    assert ssh(lb.config, lb.host, "true").returncode == 0
    return marker


@pytest.mark.skipif(LOGIN_SHELL != "zsh", reason="the login shell of this user is not zsh")
def test_a_zsh_login_shell_reads_the_zshenv_of_the_lab_directory_not_the_users():
    with lab(KIND) as lb:
        assert zshenv_marker(lb).exists()


@pytest.mark.skipif(LOGIN_SHELL != "zsh", reason="the login shell of this user is not zsh")
def test_null_control_without_setenv_the_zshenv_of_the_lab_directory_is_not_read(monkeypatch):
    """Without `SetEnv ZDOTDIR` zsh looks in the home directory instead, so the lab directory's file is ignored."""
    use_old_config(monkeypatch)
    with lab(KIND) as lb:
        assert not zshenv_marker(lb).exists()


# --- a signal during the release (G1)


def _release_points(monkeypatch, armed: list[bool], fire):
    """Make `fire()` run just before: the first look at the daemon, the SIGTERM, the SIGKILL, the removal."""
    real_exited, real_killpg, real_rmtree = server._exited, os.killpg, shutil.rmtree
    kills = []

    def exited(proc):
        if armed and not kills and not getattr(exited, "done", False):
            exited.done = True
            fire()
        return real_exited(proc)

    def killpg(pgid, sig):
        if armed:
            kills.append(sig)
            if len(kills) == RELEASE_POINTS[armed[0]]:
                fire()
        return real_killpg(pgid, sig)

    def rmtree(path, *a, **k):
        if armed and armed[0] == "rmtree":
            fire()
        return real_rmtree(path, *a, **k)

    monkeypatch.setattr(server, "_exited", exited)
    monkeypatch.setattr(os, "killpg", killpg)
    monkeypatch.setattr(shutil, "rmtree", rmtree)


RELEASE_POINTS = {"first-look": 0, "sigterm": 1, "sigkill": 2, "rmtree": 0}


@pytest.mark.skipif(KIND != "loopback", reason="loopback only: there is a daemon to end")
@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT], ids=["sigterm", "sigint"])
@pytest.mark.parametrize("point", ["gap", "first-look", "sigterm", "sigkill", "rmtree"])
def test_a_signal_at_any_step_of_the_release_still_ends_the_daemon_and_removes_the_directory(
    monkeypatch, made_dirs, sig, point
):
    def handler(_n, _f):
        raise Hit

    old = signal.signal(sig, handler)
    before = sshd_pids()
    armed: list = []
    fired = []

    def fire():
        fired.append(1)
        os.kill(os.getpid(), sig)

    if point == "gap":
        # Between the end of the body and the hold of release(): the signal comes as the hold is entered.
        real_deferred = server._signals_deferred
        once = []

        @contextlib.contextmanager
        def deferred():
            if armed and not once:
                once.append(1)
                fire()
            with real_deferred():
                yield

        monkeypatch.setattr(server, "_signals_deferred", deferred)
    else:
        _release_points(monkeypatch, armed, fire)
    try:
        with pytest.raises(Hit), lab("loopback"):
            armed.append(point)
    finally:
        signal.signal(sig, old)
    assert fired, "null control: the signal was sent at this point"
    assert_nothing_left(made_dirs, before)


# --- the passphrase does not leave through an exception (H3)

THROWAWAY = "THROWAWAY-SECRET"
RUN_PY = Path(__file__).resolve().parents[1] / "run.py"


def _fake_keygen(tmp_path: Path, behaviour: str) -> Path:
    """A directory with an `ssh-keygen` that fails (`fail`) or hangs (`hang`) when it is given a passphrase and runs the
    real one otherwise, so that the lab gets as far as the locked key."""
    real = shutil.which("ssh-keygen")
    assert real
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    script = bin_dir / "ssh-keygen"
    action = "exit 3" if behaviour == "fail" else "exec sleep 60"
    script.write_text(
        '#!/bin/sh\nprev=""\nfor a in "$@"; do\n'
        f'  if [ "$prev" = "-N" ] && [ -n "$a" ]; then {action}; fi\n'
        '  prev="$a"\ndone\n'
        f'exec {real} "$@"\n'
    )
    script.chmod(0o755)
    return bin_dir


def _carried(exc: BaseException) -> list[str]:
    """Every text an exception carries: message, args, cmd and the chain."""
    texts = []
    seen = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        texts += [str(exc), repr(exc), *[repr(a) for a in exc.args], repr(getattr(exc, "cmd", ""))]
        exc = exc.__cause__ or exc.__context__
    return texts


@pytest.mark.parametrize("behaviour", ["fail", "hang"])
def test_a_failing_keygen_raises_nothing_that_carries_the_passphrase(tmp_path, monkeypatch, behaviour):
    monkeypatch.setenv("PATH", f"{_fake_keygen(tmp_path, behaviour)}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(server, "KEYGEN_TIMEOUT", 1, raising=False)
    with pytest.raises(Exception) as caught:  # noqa: PT011  # the type is not the point, the content is
        server._keygen(tmp_path / "key", THROWAWAY)
    assert not any(THROWAWAY in text for text in _carried(caught.value)), _carried(caught.value)
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None
    assert "ssh-keygen" in str(caught.value)
    if behaviour == "fail":
        assert "status 3" in str(caught.value)


def test_null_control_keygen_without_passphrase_works(tmp_path):
    server._keygen(tmp_path / "key")
    assert (tmp_path / "key.pub").exists()


def test_the_worker_prints_an_error_line_without_the_passphrase(tmp_path, monkeypatch):
    bin_dir = _fake_keygen(tmp_path, "fail")
    log = tmp_path / "args.log"
    # the fake also logs every passphrase it was given, so that the test knows what must not appear
    script = bin_dir / "ssh-keygen"
    script.write_text(script.read_text().replace("then exit 3;", f'then echo "$a" > {log}; exit 3;'))
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"}
    res = subprocess.run(
        [sys.executable, str(RUN_PY), "--worker", "login", "--server", KIND, "--target", "ssh"],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        stdin=subprocess.DEVNULL,
    )
    passphrase = log.read_text().strip()
    assert len(passphrase) >= 8, "null control: the fake saw the passphrase"
    assert res.stdout.startswith("E "), res.stdout + res.stderr
    assert passphrase not in res.stdout + res.stderr
    assert "ssh-keygen failed" in res.stdout
    assert res.returncode == 2


# --- ForceCommand


def test_sshd_config_carries_the_force_command_as_the_rest_of_the_line(tmp_path):
    text = server._sshd_config(tmp_path, 4000, "A=1 exec bash -i")
    assert "ForceCommand A=1 exec bash -i\n" in text
    assert "ForceCommand" not in server._sshd_config(tmp_path, 4000)  # null control: only when given


def test_force_command_runs_whatever_the_client_asks_for():
    with lab(KIND, force_command="echo FORCED") as lb:
        res = ssh(lb.config, lb.host, "echo", "asked")
        assert (res.returncode, res.stdout) == (0, "FORCED\n"), res.stderr


def test_the_sftp_subsystem_is_configured_and_the_old_configuration_has_none(tmp_path):
    assert "Subsystem sftp internal-sftp\n" in server._sshd_config(tmp_path, 4000)
    assert "Subsystem" not in old_sshd_config(tmp_path, 4000)  # null control


def test_null_control_without_force_command_the_asked_command_runs():
    with lab(KIND) as lb:
        res = ssh(lb.config, lb.host, "echo", "asked")
        assert (res.returncode, res.stdout) == (0, "asked\n"), res.stderr


def test_a_force_command_that_fails_keeps_the_lab_from_becoming_ready(monkeypatch):
    monkeypatch.setattr(server, "READY_SECONDS", 1.0)
    with pytest.raises(RuntimeError), lab(KIND, force_command="exit 3"):
        raise AssertionError("the lab must not become ready")
