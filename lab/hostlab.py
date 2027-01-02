"""The host lab: real Linux systems as hosts, in containers without a network. Python 3.12+, standard library only.

Shared by lab/hosts.py (H1), lab/residue.py (R1) and lab/latency.py (L1).

A host is a container of the image `sshield-host-NAME` (lab/hostimage: the system of the distribution plus `sshd`,
`sudo`, `bash-completion`, `less`, `top`, `strace` and the account `lab`). The client runs on this machine. The way
in is the `ProxyCommand` `docker exec -i CONTAINER /usr/sbin/sshd -i -f CONFIG`: no port is open and the container
has no network. Keys and configuration are made for each run in a directory below /tmp (control sockets need a short
path) and copied into the container; no key is in the repository or in an image. Only building an image uses the
network.

Names: the images are `sshield-host-*`, the containers `t2-host-*`; nothing else is ever stopped. A container is
stopped by its name, `--rm` takes it away then. The client directory is left (rule: delete nothing); it holds only keys
that belong to a container that is gone.

The list of modes of the product that the three scripts run is `MODES` here: one place, one line per mode.
"""

from __future__ import annotations

import ast
import atexit
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
IMAGE_PREFIX = "sshield-host-"
CONTAINER_PREFIX = "t2-host-"
CONF_DIR = "/etc/ssh/lab"
SSHD = "/usr/sbin/sshd"

# --- the modes of the product -----------------------------------------------------------------------------------------
# One entry per mode: name -> (arguments of `shld`, what is expected of it). hosts.py has a check per mode, residue.py
# names the one difference to plain `ssh` that a mode is meant to make (`tmux`: the server stays).
MODES: dict[str, tuple[tuple[str, ...], str]] = {
    "plain": ((), "the checks of H1; R1 the same as plain ssh"),
    "ir": (("--ir",), "no start file of the host is read, no motd, the history is kept whole; R1 as for plain"),
    "no-history": (("--no-history",), "the history file keeps its bytes and its time; R1 as for plain"),
    "tmux": (("--tmux", "lab"), "a tmux session on the host; R1 names the tmux server that stays"),
}
# The modes other than `plain` run on these systems only (and on the one without bash, where `--ir` and `--no-history`
# end with status 2): the time of the steps `hosts` and `residue` (see CONTRIBUTING.md).
MODE_HOSTS = ("debian13", "centos7", "kali", "alpine")


@dataclass(frozen=True)
class Spec:
    name: str
    base: str  # image with the digest of its multi-arch index
    family: str  # apt, dnf, yum, apk: the package manager of lab/hostimage/setup.sh
    lang: str  # a locale of the system that has UTF-8 (the tool then draws the UTF-8 signs); "" for none
    bash: bool = True  # the system has bash

    @property
    def image(self) -> str:
        return IMAGE_PREFIX + self.name


HOSTS: dict[str, Spec] = {
    s.name: s
    for s in (
        Spec(
            "debian12",
            "debian:12@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6",
            "apt",
            "C.UTF-8",
        ),
        Spec(
            "debian13",
            "debian:13@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c",
            "apt",
            "C.UTF-8",
        ),
        Spec(
            "ubuntu2204",
            "ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f",
            "apt",
            "C.UTF-8",
        ),
        Spec(
            "ubuntu2404",
            "ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09",
            "apt",
            "C.UTF-8",
        ),
        Spec(
            "alma8",
            "almalinux:8@sha256:768bedc30fe0a536adb0a65d2eddb7caad364e514fbddd0ae9e026975f590342",
            "dnf",
            "C.UTF-8",
        ),
        Spec(
            "alma9",
            "almalinux:9@sha256:02df05719ef287ebd0df0a1eedb9172a00bd70703aed7b25660e426b8e0d6047",
            "dnf",
            "C.UTF-8",
        ),
        Spec(
            "centos7",
            "centos:7@sha256:be65f488b7764ad3638f236b7b515b3678369a5124c47b8d32916d6487418ea4",
            "yum",
            "en_US.UTF-8",
        ),
        Spec(
            "kali",
            "kalilinux/kali-rolling@sha256:c10654b9e937949a5468a3989d541403dc0f51d2fb83d28dda4ab696f1541908",
            "apt",
            "C.UTF-8",
        ),
        Spec(
            "alpine",
            "alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc",
            "apk",
            "",
            bash=False,
        ),
    )
}


def work_dir() -> Path:
    """The folder of this machine for logs and builds of the host lab: `sshield-hosts` in $TMPDIR, so that the caller
    chooses where the data of a run goes. Never deleted."""
    path = Path(tempfile.gettempdir()) / "sshield-hosts"
    path.mkdir(parents=True, exist_ok=True)
    return path


def docker() -> str:
    found = shutil.which("docker")
    if not found:
        raise RuntimeError("docker is not installed")
    return found


def run(argv: list[str], timeout: float = 60, input: bytes | None = None) -> subprocess.CompletedProcess[bytes]:  # noqa: A002
    return subprocess.run(argv, capture_output=True, timeout=timeout, input=input, check=False)  # noqa: S603


def image_exists(spec: Spec) -> bool:
    return run([docker(), "image", "inspect", spec.image]).returncode == 0


def build_image(spec: Spec, log: Path) -> int:
    """Build the image of `spec`, its output into `log`. The only step of the host lab that uses the network."""
    cmd = [
        docker(),
        "build",
        "-t",
        spec.image,
        "--build-arg",
        f"BASE={spec.base}",
        "--build-arg",
        f"FAMILY={spec.family}",
    ]
    cmd.append(str(HERE / "hostimage"))
    with log.open("wb") as out:
        return subprocess.run(cmd, stdout=out, stderr=subprocess.STDOUT, timeout=1800, check=False).returncode  # noqa: S603


# --- what the comparison with plain ssh is (reused from lab/tests/test_rc.py) ------------------------------------


def load_from_test_rc(names: tuple[str, ...]) -> dict[str, object]:
    """The module-level names `names` of lab/tests/test_rc.py (values and functions), taken from its source: the test
    module needs `pytest`, the host lab does not, and a copy would drift. Only the statements that define these names
    are run (an assignment to a name or to an item of it, a function); one that is missing is an error."""
    tree = ast.parse((HERE / "tests" / "test_rc.py").read_text(encoding="utf-8"))
    picked: list[ast.stmt] = []
    for node in tree.body:
        targets: list[ast.expr] = []
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        if isinstance(node, ast.FunctionDef) and node.name in names:
            picked.append(node)
        for t in targets:
            base = t.value if isinstance(t, ast.Subscript) else t
            if isinstance(base, ast.Name) and base.id in names:
                picked.append(node)
    space: dict[str, object] = {}
    exec(compile(ast.Module(picked, []), "test_rc.py", "exec"), space)  # noqa: S102
    missing = [n for n in names if n not in space]
    if missing:
        raise RuntimeError(f"lab/tests/test_rc.py no longer defines {missing}")
    return {n: space[n] for n in names}


# --- one host -----------------------------------------------------------------------------------------------------

_counter = [0]
LIVE: set[str] = set()  # the containers of this process that run; `stop_all` ends them
_counter_lock = threading.Lock()


def _next() -> int:
    with _counter_lock:
        _counter[0] += 1
        return _counter[0]


def keygen(path: Path) -> None:
    done = run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "lab", "-f", str(path)], timeout=30)
    if done.returncode != 0:
        raise RuntimeError("ssh-keygen failed")


SSHD_CONFIG = """\
HostKey {conf}/host
AuthorizedKeysFile {conf}/authorized_keys
StrictModes no
UsePAM no
PubkeyAuthentication yes
PasswordAuthentication no
PermitRootLogin prohibit-password
PidFile none
AcceptEnv LANG
"""


def stop_all() -> None:
    """Stop the containers that this process started and has not stopped (an error, a signal, the end of the run)."""
    for name in sorted(LIVE):
        run([docker(), "stop", "-t", "1", name], timeout=60)
    LIVE.clear()


atexit.register(stop_all)


def exit_on_signals() -> None:
    """SIGTERM, SIGINT and SIGHUP stop the containers of this process and end it at once: a worker thread that
    waits for a pane cannot be interrupted, and the end of the main thread would wait for it."""

    def stop(signum: int, _frame: object) -> None:
        stop_all()
        os._exit(128 + signum)

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, stop)


class Container:
    """A host: one container of the image of `spec`, no network, with `sshd` ready for `sshd -i`. `keys` is the
    directory of the client keys of this run (one per Container: it holds the host key too)."""

    def __init__(self, spec: Spec, work: Path | None = None, tag: str = "") -> None:
        self.spec = spec
        self.name = f"{CONTAINER_PREFIX}{spec.name}-{os.getpid()}-{_next()}{tag}"
        self.dir = Path(tempfile.mkdtemp(prefix="shh-", dir="/tmp"))  # noqa: S108  # short path: control sockets
        self.dir.chmod(0o700)
        self.work = work or self.dir
        self.started = False

    def __enter__(self) -> Container:
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.stop()

    def start(self) -> None:
        cmd = [
            docker(),
            "run",
            "-d",
            "--rm",
            "--init",
            "--network",
            "none",
            "--name",
            self.name,
            "--hostname",
            self.spec.name,
        ]
        done = run([*cmd, self.spec.image, "sleep", "86400"], timeout=120)
        if done.returncode != 0:
            raise RuntimeError(f"docker run {self.spec.image}: {done.stderr.decode(errors='replace').strip()}")
        self.started = True
        LIVE.add(self.name)
        keygen(self.dir / "key")
        keygen(self.dir / "host")
        self.sh(f"mkdir -p {CONF_DIR}")
        self.put("host", (self.dir / "host").read_bytes(), 0o600)
        self.put("authorized_keys", f"restrict,pty {(self.dir / 'key.pub').read_text()}".encode(), 0o644)
        self.put("sshd_config", SSHD_CONFIG.format(conf=CONF_DIR).encode(), 0o644)
        alias = self.spec.name
        (self.dir / "known_hosts").write_text(f"{alias} {(self.dir / 'host.pub').read_text()}")

    def put(self, name: str, data: bytes, mode: int) -> None:
        done = run(
            [
                docker(),
                "exec",
                "-i",
                self.name,
                "sh",
                "-c",
                f"cat > {CONF_DIR}/{name} && chmod {mode:o} {CONF_DIR}/{name}",
            ],
            input=data,
        )
        if done.returncode != 0:
            raise RuntimeError(f"copy of {name} failed: {done.stderr.decode(errors='replace').strip()}")

    def stop(self) -> None:
        if self.started:
            run([docker(), "stop", "-t", "1", self.name], timeout=60)
            self.started = False
            LIVE.discard(self.name)

    # -- commands in the container (as root, outside the sessions) --
    def exec(
        self, argv: list[str], timeout: float = 60, user: str | None = None, input: bytes | None = None
    ) -> subprocess.CompletedProcess[bytes]:  # noqa: A002
        cmd = [docker(), "exec"]
        if input is not None:
            cmd.append("-i")
        if user:
            cmd += ["-u", user]
        return run([*cmd, self.name, *argv], timeout=timeout, input=input)

    def sh(self, script: str, timeout: float = 60, user: str | None = None) -> str:
        done = self.exec(["sh", "-c", script], timeout, user)
        return done.stdout.decode(errors="replace") + done.stderr.decode(errors="replace")

    def proxy_command(self, trace: str | None = None, delay: float = 0.0) -> str:
        """What `ProxyCommand` runs: `sshd -i` in the container. `trace`: a file in the container that `strace` writes
        the `execve` calls of the whole `sshd` tree to. `delay`: the round trip in seconds that lab/latency.py adds."""
        sshd = f"{shlex.quote(SSHD)} -i -e -f {CONF_DIR}/sshd_config"
        if trace:
            sshd = f"strace -f -qq -ttt -e trace=execve -s 200 -o {shlex.quote(trace)} {sshd}"
        line = f"{shlex.quote(docker())} exec -i {self.name} {sshd}"
        if delay:
            line = f"{shlex.quote(sys.executable)} {shlex.quote(str(HERE / 'delay_proxy.py'))} {delay} -- {line}"
        return f"{line} 2>>{shlex.quote(str(self.work / (self.name + '.sshd.log')))}"

    def config(self, user: str, name: str = "config", trace: str | None = None, delay: float = 0.0) -> Path:
        """An ssh client configuration for the account `user` of this host; the host is called `lab`."""
        path = self.dir / name
        lines = [
            "Host lab",
            f" User {user}",
            f" IdentityFile {self.dir}/key",
            " IdentitiesOnly yes",
            " IdentityAgent none",
            " PreferredAuthentications publickey",
            f" UserKnownHostsFile {self.dir}/known_hosts",
            " GlobalKnownHostsFile /dev/null",
            " StrictHostKeyChecking yes",
            f" HostKeyAlias {self.spec.name}",
            " CheckHostIP no",
            " SendEnv LANG",
            *([" WarnWeakCrypto no"] if _warns_weak_crypto() else []),  # old hosts: no warning on the screen
            f" ProxyCommand {self.proxy_command(trace, delay)}",
        ]
        path.write_text("\n".join(lines) + "\n")
        return path


def _warns_weak_crypto() -> bool:
    """OpenSSH 10.1 and newer print a warning on every login to a host that lacks a post-quantum key exchange (the old
    systems of the lab); the option `WarnWeakCrypto no` is known from the same version on."""
    out = run(["ssh", "-V"]).stderr.decode(errors="replace")
    found = re.search(r"OpenSSH_(\d+)\.(\d+)", out)
    return bool(found) and (int(found[1]), int(found[2])) >= (10, 1)


def shld_binary() -> Path:
    given = os.environ.get("SHLD_BIN")
    return Path(given) if given else REPO / "target" / "debug" / "shld"


def data_dir(config: Path) -> Path:
    """Where the record of the sessions of the client of `config` goes: `data/` in the directory of the host."""
    return config.parent / "data"


def store_of(config: Path) -> Path:
    """The folder with the sessions of the default case: `XDG_DATA_HOME/sshield/cases/default`."""
    return data_dir(config) / "sshield" / "cases" / "default"


def client_line(config: Path, tool: str, lang: str, options: tuple[str, ...] = (), binary: Path | None = None) -> str:
    """The shell line that starts the client: `tool` is `ssh` or `shld`. LANG and COLORTERM are those of a terminal on
    a good day: the host then gets the locale of its system and the tool the 24-bit colours. The record of the tool
    (every session is recorded) goes to `data/` next to the configuration, in the directory of this host, not into the
    home of the user who runs the lab; `data_dir` gives the place."""
    data = shlex.quote(str(data_dir(config)))
    env = f"env TERM=xterm-256color COLORTERM=truecolor LANG={lang or 'C'} XDG_DATA_HOME={data}"
    if tool == "shld":
        return (
            f"{env} {shlex.quote(str(binary or shld_binary()))} -F {shlex.quote(str(config))} {' '.join(options)} lab"
        )
    return f"{env} ssh -F {shlex.quote(str(config))} lab"
