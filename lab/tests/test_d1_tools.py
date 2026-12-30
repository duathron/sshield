"""D1 of the spec: the tools that start `ssh` for you, with `shld` in its place, against the sshd of the lab (no
ForceCommand). Every case runs twice, with plain `ssh` and with `shld`, and the results must be the same: bytes of the
data, exit status and error text. The tools are not started through a terminal, so `shld` becomes `ssh` at once.

The tools: `scp -S` (the old protocol and the sftp one), `rsync -e`, `git` through `GIT_SSH_COMMAND`, and a pipe of
10 MB of random bytes each way. A tool that is not installed is a failure, not a skip: it is in `lab/Dockerfile`.
"""

from __future__ import annotations

import hashlib
import os
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest
from real_lab import KIND
from server import lab
from test_session import shld

TIMEOUT = 25
MB = 1 << 20


@pytest.fixture(scope="module")
def lb():
    with lab(KIND) as lab_:
        yield lab_


def need(tool: str) -> str:
    found = shutil.which(tool)
    assert found, f"{tool} is not installed (the lab image installs it; see lab/Dockerfile)"
    return found


def clean_env(home: Path) -> dict[str, str]:
    """The environment of every tool: nothing of the real user's git or ssh settings."""
    return {
        "PATH": os.environ["PATH"],
        "HOME": str(home),
        "LANG": "C",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
        "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
        "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
    }


def run(argv: list[str], home: Path, *, stdin: bytes | None = None, cwd: Path | None = None, extra=None):
    return subprocess.run(  # noqa: S603
        argv,
        env={**clean_env(home), **(extra or {})},
        cwd=cwd or home,
        input=stdin,
        stdin=None if stdin is not None else subprocess.DEVNULL,
        capture_output=True,
        timeout=TIMEOUT,
    )


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tree(directory: Path) -> dict[str, str]:
    return {str(p.relative_to(directory)): digest(p.read_bytes()) for p in sorted(directory.rglob("*")) if p.is_file()}


def random_bytes(n: int, seed: int) -> bytes:
    return hashlib.shake_256(f"seed {seed}".encode()).digest(n)  # not random for the machine, but fixed and varied


def clients(lb) -> dict[str, list[str]]:
    """The two programs that stand for `ssh`: with the lab configuration."""
    return {"ssh": ["ssh", "-F", str(lb.config)], "shld": [shld(), "-F", str(lb.config)]}


# --- the pipe: 10 MB each way


@pytest.mark.parametrize("client", ["ssh", "shld"])
def test_ten_megabytes_go_each_way_through_a_pipe(lb, tmp_path, client):
    program = clients(lb)[client]
    data = random_bytes(10 * MB, 1)
    target = lb.dir / f"up-{client}"
    up = run([*program, lb.host, f"cat > {target}"], tmp_path, stdin=data)
    assert (up.returncode, up.stdout, up.stderr) == (0, b"", b"")
    assert digest(target.read_bytes()) == digest(data), "what arrived is not what was sent"
    down = run([*program, lb.host, f"cat {target}"], tmp_path)
    assert (down.returncode, down.stderr) == (0, b"")
    assert digest(down.stdout) == digest(data), "what came back is not what was stored"
    both = run([*program, lb.host, "cat"], tmp_path, stdin=data)  # both ways at once
    assert (both.returncode, both.stderr) == (0, b"")
    assert digest(both.stdout) == digest(data)


def test_null_control_the_pipe_check_sees_a_changed_byte(lb, tmp_path):
    data = random_bytes(MB, 2)
    changed = bytes([data[0] ^ 1]) + data[1:]
    assert digest(data) != digest(changed)
    target = lb.dir / "up-null"
    run([*clients(lb)["ssh"], lb.host, f"cat > {target}"], tmp_path, stdin=changed)
    assert digest(target.read_bytes()) != digest(data)


# --- exit status and error text of a remote command


FAILING = {
    "exit 7": "echo out; echo err >&2; exit 7",
    "not found": "no-such-command-for-the-lab",
    "signal": "kill -9 $$",
    "quiet failure": "false",
}


@pytest.mark.parametrize("name", list(FAILING))
def test_a_failing_remote_command_gives_the_same_status_and_streams(lb, tmp_path, name):
    seen = {}
    for client, program in clients(lb).items():
        done = run([*program, lb.host, FAILING[name]], tmp_path)
        seen[client] = (done.returncode, done.stdout, done.stderr)
    assert seen["shld"] == seen["ssh"]
    assert seen["ssh"][0] != 0, "the command was meant to fail"


def test_a_bad_option_gives_the_error_text_of_ssh_and_its_status(lb, tmp_path):
    seen = {}
    for client, program in clients(lb).items():
        for words in (["-o", "NoSuchOption=1", lb.host, "true"], ["--frobnicate", lb.host, "true"], ["-d", lb.host]):
            done = run([*program, *words], tmp_path)
            seen[client, tuple(words)] = (done.returncode, done.stdout, done.stderr)
    for words in {w for _, w in seen}:
        assert seen["shld", words] == seen["ssh", words], words
        assert seen["ssh", words][0] == 255 and seen["ssh", words][2], words  # ssh did complain


# --- scp -S


@pytest.mark.parametrize("legacy", [True, False], ids=["scp -O", "scp sftp"])
def test_scp_through_shld_copies_both_ways_like_scp_through_ssh(lb, tmp_path, legacy):
    need("scp")
    data = random_bytes(MB + 17, 3)
    results = {}
    for client in ("ssh", "shld"):
        work = tmp_path / client
        work.mkdir()
        source = work / "source.bin"
        source.write_bytes(data)
        remote = lb.dir / f"scp-{client}-{int(legacy)}.bin"
        program = ["-S", shld()] if client == "shld" else []
        base = ["scp", "-F", str(lb.config), *(["-O"] if legacy else []), *program]
        up = run([*base, str(source), f"{lb.host}:{remote}"], work)
        back = work / "back.bin"
        down = run([*base, f"{lb.host}:{remote}", str(back)], work)
        missing = run([*base, f"{lb.host}:{lb.dir}/no/such/file", str(work / "x")], work)
        results[client] = (
            (up.returncode, up.stdout, up.stderr),
            (down.returncode, down.stdout, down.stderr),
            (digest(remote.read_bytes()), digest(back.read_bytes())),
            (missing.returncode, missing.stdout, missing.stderr),
        )
    assert results["shld"] == results["ssh"]
    assert results["ssh"][0][0] == 0 and results["ssh"][2] == (digest(data), digest(data))
    assert results["ssh"][3][0] != 0, "a missing file must fail, on both"


# --- rsync -e


def test_rsync_through_shld_copies_like_rsync_through_ssh(lb, tmp_path):
    rsync = need("rsync")
    source = tmp_path / "src"
    (source / "sub").mkdir(parents=True)
    (source / "a.bin").write_bytes(random_bytes(300_000, 4))
    (source / "sub" / "b.txt").write_text("text\n" * 1000)
    (source / "empty").write_bytes(b"")
    results = {}
    for client, program in clients(lb).items():
        remote = lb.dir / f"rsync-{client}"
        remote.mkdir()
        shell = " ".join(shlex.quote(w) for w in program)
        first = run([rsync, "-a", "-e", shell, f"{source}/", f"{lb.host}:{remote}/"], tmp_path)
        second = run([rsync, "-a", "-e", shell, f"{source}/", f"{lb.host}:{remote}/"], tmp_path)  # nothing to do now
        back = tmp_path / f"back-{client}"
        back.mkdir()
        down = run([rsync, "-a", "-e", shell, f"{lb.host}:{remote}/", f"{back}/"], tmp_path)
        results[client] = (
            [(r.returncode, r.stdout, r.stderr) for r in (first, second, down)],
            tree(remote),
            tree(back),
        )
    assert results["shld"] == results["ssh"]
    assert results["ssh"][0][0][0] == 0
    assert results["ssh"][1] == tree(source) == results["ssh"][2]


# --- git through GIT_SSH_COMMAND


def git(args: list[str], home: Path, cwd: Path, extra: dict[str, str] | None = None):
    return run([need("git"), *args], home, cwd=cwd, extra=extra)


def clone_and_push(lb, program: list[str], client: str, home: Path) -> bytes:
    """Push a first commit, clone it, push a second one from the clone. Returns the head that every side has."""
    # The program on the other side reads no git settings of the real user: the lab runs as that user on macOS.
    upload = "env GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git upload-pack"
    receive = "env GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git receive-pack"
    env = {"GIT_SSH_COMMAND": " ".join(shlex.quote(w) for w in program)}
    home.mkdir()
    bare = lb.dir / f"repo-{client}.git"
    assert git(["init", "--bare", "-q", "-b", "main", str(bare)], home, home).returncode == 0
    seed = home / "seed"
    seed.mkdir()
    assert git(["init", "-q", "-b", "main"], home, seed).returncode == 0
    (seed / "big.bin").write_bytes(random_bytes(2 * MB, 5))
    (seed / "note.txt").write_text("first\n")
    assert git(["add", "."], home, seed).returncode == 0
    assert git(["commit", "-q", "-m", "first"], home, seed).returncode == 0
    url = f"{lb.host}:{bare}"
    pushed = git(["push", f"--receive-pack={receive}", url, "main"], home, seed, env)
    assert pushed.returncode == 0, pushed.stderr
    cloned = home / "clone"
    done = git(["clone", "-q", f"--upload-pack={upload}", url, str(cloned)], home, home, env)
    assert done.returncode == 0, done.stderr
    assert (cloned / "big.bin").read_bytes() == (seed / "big.bin").read_bytes()
    (cloned / "note.txt").write_text("second\n")
    assert git(["commit", "-q", "-am", "second"], home, cloned).returncode == 0
    again = git(["push", f"--receive-pack={receive}", "origin", "main"], home, cloned, env)
    assert again.returncode == 0, again.stderr
    head = git(["rev-parse", "HEAD"], home, cloned).stdout
    assert head == git(["rev-parse", "main"], home, bare).stdout and len(head) == 41
    return head


def test_git_clone_and_push_through_shld_like_through_ssh(lb, tmp_path):
    heads = {c: clone_and_push(lb, program, c, tmp_path / c) for c, program in clients(lb).items()}
    # Commits are made from fixed values, so both clients must have produced the very same history.
    assert heads["shld"] == heads["ssh"]


def test_git_fails_the_same_way_for_a_repository_that_is_not_there(lb, tmp_path):
    seen = {}
    for client, program in clients(lb).items():
        env = {"GIT_SSH_COMMAND": " ".join(shlex.quote(w) for w in program)}
        done = git(["ls-remote", f"{lb.host}:{lb.dir}/no-such.git"], tmp_path, tmp_path, env)
        seen[client] = (done.returncode, done.stdout, done.stderr)
    assert seen["shld"] == seen["ssh"]
    assert seen["ssh"][0] != 0
