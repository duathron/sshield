"""D2: the user's own configuration with the shared connection, and S5, who can use its socket.

The lab `sshd` listens on 127.0.0.1 here, in the container too: a jump host and a `ProxyCommand` do not go together.
Its log says how many logins there were.
"""

from __future__ import annotations

import os
import shlex
import socket
import subprocess
import time
from pathlib import Path

import pytest
from helpers import wait_for
from server import lab
from test_session import Session, shld

# Says UP and ends on a line. The readiness check of the lab asks for `true`, which runs as asked.
REMOTE = 'if [ -n "$SSH_ORIGINAL_COMMAND" ]; then exec sh -c "$SSH_ORIGINAL_COMMAND"; fi; echo UP; read line; exit 0'
FORWARDING = ("DisableForwarding no",)


def allow_forwarding(directory: Path) -> None:
    keys = directory / "authorized_keys"
    keys.write_text(keys.read_text().replace("restrict,pty ", ""))


def logins(lb) -> int:
    return (lb.dir / "sshd.log").read_text(errors="replace").count("Accepted publickey")


def add_to_config(lb, *lines: str) -> None:
    """More lines for `Host lab`, the only block of the file."""
    lb.config.write_text(lb.config.read_text() + "".join(f" {line}\n" for line in lines))


def run_session(tmp_path, argv: list[str], during=lambda _s: None) -> float:
    """One session from the first output to the end. Returns how long the end took."""
    with Session(tmp_path, "", argv=argv) as s:
        assert s.expect(b"UP"), s.received
        during(s)
        start = time.monotonic()
        s.type(b"\r")
        assert s.end() == ("exited", 0), s.received
        return time.monotonic() - start


def one_login(tmp_path, lb, *options: str, during=lambda _s: None) -> float:
    before = logins(lb)
    took = run_session(tmp_path, [shld(), "-F", str(lb.config), *options, lb.host], during)
    assert logins(lb) - before == 1, (lb.dir / "sshd.log").read_text(errors="replace")[-2000:]
    return took


def test_null_control_a_client_without_the_shared_connection_logs_in_twice(tmp_path):
    with lab("loopback", force_command=REMOTE) as lb:
        ssh = f"ssh -F {shlex.quote(str(lb.config))}"
        before = logins(lb)
        run_session(tmp_path, ["sh", "-c", f"{ssh} lab true && exec {ssh} -t lab"])
        assert logins(lb) - before == 2


@pytest.mark.parametrize("how", ["config", "-J", "-o"])
def test_a_jump_host_gives_one_login_on_each_host(tmp_path, how):
    with (
        lab("loopback", sshd_options=FORWARDING, prepare=allow_forwarding) as jump,
        lab("loopback", force_command=REMOTE) as target,
    ):
        # the jump host has its own name, key and known_hosts file
        block = (
            jump.config.read_text()
            .replace("Host lab\n", "Host jump\n")
            .replace("HostKeyAlias lab", "HostKeyAlias jump")
        )
        (jump.dir / "known_hosts").write_text(f"jump {(jump.dir / 'host.pub').read_text()}")
        target.config.write_text(target.config.read_text() + block)
        options = {"config": [], "-J": ["-J", "jump"], "-o": ["-o", "ProxyJump=jump"]}[how]
        if how == "config":
            target.config.write_text(target.config.read_text().replace("Host lab\n", "Host lab\n ProxyJump jump\n"))
        before = logins(jump)
        one_login(tmp_path, target, *options)
        assert logins(jump) - before == 1


def test_an_own_control_master_with_persist_does_not_hold_up_the_end(tmp_path):
    with lab("loopback", force_command=REMOTE) as lb:
        add_to_config(lb, "ControlMaster auto", f"ControlPath {lb.dir}/own-%C", "ControlPersist 60")
        took = one_login(tmp_path, lb)
        assert took < 3, took
        assert not list(lb.dir.glob("own-*")), "a master of the user's own was started"


def test_a_local_forward_works_during_the_session_and_ends_with_it(tmp_path):
    with (
        socket.socket() as server,
        lab("loopback", force_command=REMOTE, sshd_options=FORWARDING, prepare=allow_forwarding) as lb,
    ):
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.settimeout(10)
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            port = free.getsockname()[1]

        def through_the_forward(_s: Session) -> None:
            with socket.create_connection(("127.0.0.1", port), timeout=10) as client:
                peer, _ = server.accept()
                with peer:
                    peer.sendall(b"through")
                    assert client.recv(7) == b"through"

        one_login(
            tmp_path, lb, "-L", f"127.0.0.1:{port}:127.0.0.1:{server.getsockname()[1]}", during=through_the_forward
        )

        def refused() -> bool:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
            except ConnectionRefusedError:
                return True
            return False

        assert wait_for(refused), "the forward is still there after the session"


def test_a_local_command_runs_once(tmp_path):
    ran = tmp_path / "local-command"
    with lab("loopback", force_command=REMOTE) as lb:
        add_to_config(lb, "PermitLocalCommand yes", f"LocalCommand echo ran >> {ran}")
        one_login(tmp_path, lb)
    assert ran.read_text() == "ran\n"


def test_a_match_exec_block_applies(tmp_path):
    ran = tmp_path / "local-command"
    with lab("loopback", force_command=REMOTE) as lb:
        lb.config.write_text(
            lb.config.read_text() + f'Match exec "true"\n PermitLocalCommand yes\n LocalCommand echo ran >> {ran}\n'
        )
        one_login(tmp_path, lb)
    assert ran.read_text() == "ran\n"


def test_the_session_runs_with_max_sessions_1(tmp_path):
    with lab("loopback", force_command=REMOTE, sshd_options=("MaxSessions 1",)) as lb:
        one_login(tmp_path, lb)


def test_a_force_command_runs_once(tmp_path):
    ran = tmp_path / "force-command"
    with lab("loopback", force_command=REMOTE.replace("echo UP", f"echo ran >> {ran}; echo UP")) as lb:
        one_login(tmp_path, lb)
    assert ran.read_text() == "ran\n"


def test_a_host_certificate_is_accepted(tmp_path):
    def certify(directory: Path) -> None:
        ca = directory / "ca"
        quiet = {"check": True, "stdin": subprocess.DEVNULL, "timeout": 30}
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ca)], **quiet)
        subprocess.run(
            ["ssh-keygen", "-q", "-s", str(ca), "-I", "lab", "-h", "-n", "lab", str(directory / "host.pub")], **quiet
        )
        # only the authority: the host key itself is not known
        (directory / "known_hosts").write_text(f"@cert-authority lab {(directory / 'ca.pub').read_text()}")

    options = ("HostCertificate {dir}/host-cert.pub",)
    with lab("loopback", force_command=REMOTE, sshd_options=options, prepare=certify) as lb:
        one_login(tmp_path, lb)


@pytest.mark.skipif(os.geteuid() != 0, reason="needs a second user: the container")
def test_another_user_cannot_use_the_socket(tmp_path):
    with lab("loopback", force_command=REMOTE) as lb:

        def try_as(uid: int, path: str) -> str:
            code = (
                "import socket,sys\n"
                "s = socket.socket(socket.AF_UNIX)\n"
                "try:\n    s.connect(sys.argv[1]); print('connected')\n"
                "except OSError as e:\n    print(type(e).__name__)\n"
            )
            done = subprocess.run(
                ["python3", "-c", code, path],
                user=uid,
                group=uid,
                extra_groups=[],
                capture_output=True,
                text=True,
                timeout=20,
                check=True,
                cwd="/",
            )
            return done.stdout.strip()

        def look(session: Session) -> None:
            assert wait_for(lambda: (session.note_runtime_dirs(), len(session.made) == 1)[1]), session.made
            sock = str(next(iter(session.made)) / "s")
            assert try_as(0, sock) == "connected"  # the null control: the path is right and it listens
            assert try_as(65534, sock) == "PermissionError"

        one_login(tmp_path, lb, during=look)
