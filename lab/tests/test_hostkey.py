"""The host key that `ssh` was offered, through the real binary and the real `ssh` against the lab `sshd`: the
helper that `ssh` starts (`KnownHostsCommand`), what the tool reads from it after the login, and that `ssh` decides
as it always did.

The rules of the helper in detail (five values, the file, the limits) are tested in `src/hostkey/tests.rs`; here it is
proven with the real `ssh` that the command line is split the way the tool wants it, that the three forms of the name
match, that the decision of `ssh` and `known_hosts` are not touched, and that a command of the user stays.
Tests of the cases and of the questions are in `test_case.py`.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

import cases
import pytest
from hostkey_lab import (
    KIND,
    QUICK,
    WAIT,
    Session,
    case_file,
    client,
    config_for,
    events_of,
    fingerprint_of,
    hostkey_events,
    known_hosts_line,
    other_fingerprint,
    real_run,
    runtime_dirs_of,
    screen,
    shld,
)
from server import lab

RUNTIME_BASE = "/tmp"  # noqa: S108  # where the tool makes its runtime directory
FP = "SHA256:" + "A" * 43


def stub_ssh(tmp_path: Path) -> tuple[Path, Path]:
    """A directory for `PATH` with an `ssh` that only writes down that it ran."""
    marker = tmp_path / "ssh-ran"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    ssh = bin_dir / "ssh"
    ssh.write_text(f"#!/bin/sh\necho ran >> {marker}\nexit 7\n")
    ssh.chmod(0o755)
    return bin_dir, marker


def call(tmp_path: Path, word: str, values: list[str], *, terminal: bool):
    bin_dir, _ = stub_ssh(tmp_path) if not (tmp_path / "bin").exists() else (tmp_path / "bin", None)
    if terminal:
        with Session(tmp_path, "", argv=[shld(), word, *values], env_extra={"PATH": str(bin_dir)}) as s:
            status = s.end(10)
        return status, s.received
    done = subprocess.run(  # noqa: S603
        [shld(), word, *values],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env={"PATH": str(bin_dir), "HOME": str(tmp_path)},
        timeout=20,
        check=False,
    )
    return ("exited", done.returncode), done.stdout + done.stderr


@pytest.mark.parametrize("terminal", [False, True])
@pytest.mark.parametrize("count", [0, 4, 5, 6])
def test_the_helper_call_comes_before_any_terminal_check_and_any_search_for_ssh(tmp_path, terminal, count):
    values = [str(tmp_path / "hostkey"), "HOSTNAME", "lab", "ssh-ed25519", FP, "extra"][:count]
    marker = tmp_path / "ssh-ran"
    status, output = call(tmp_path, "__hostkey", values, terminal=terminal)
    assert status == ("exited", 0), (status, output)
    assert output == b"", "the helper prints nothing"
    assert not marker.exists(), "no ssh was started"
    assert not (tmp_path / "hostkey").exists(), "nothing was written, and no file was made"
    # null control (without a terminal the tool becomes `ssh`): any other word is a host name, and the stand-in ran
    if not terminal:
        other = tmp_path / "other"
        other.mkdir()
        status, _ = call(other, "__hostkeys", values, terminal=False)
        assert status == ("exited", 7)
        assert (other / "ssh-ran").exists()


def test_the_helper_writes_only_into_the_file_of_a_runtime_directory(tmp_path):
    inside = tmp_path / f"sshield-{os.getuid()}-0badc0de"
    inside.mkdir(mode=0o700)
    outside = tmp_path / "plain"
    outside.mkdir(mode=0o700)
    for folder in (inside, outside):
        (folder / "hostkey").touch(mode=0o600)
    for folder in (outside, inside):  # the null control (`inside`) last: it is the one that writes
        status, output = call(
            tmp_path, "__hostkey", [str(folder / "hostkey"), "HOSTNAME", "lab", "ssh-ed25519", FP], terminal=False
        )
        assert (status, output) == (("exited", 0), b"")
    assert (outside / "hostkey").read_bytes() == b""
    assert (inside / "hostkey").read_text() == f"ssh-ed25519 {FP} lab\n"
    # a link in the place of the file, and a file that others can write to: nothing is written, exit 0
    (inside / "linked").symlink_to(inside / "hostkey")
    (inside / "hostkey").chmod(0o666)
    for name in ("hostkey",):
        call(tmp_path, "__hostkey", [str(inside / name), "HOSTNAME", "lab", "ssh-ed25519", FP], terminal=False)
    assert (inside / "hostkey").read_text() == f"ssh-ed25519 {FP} lab\n", "a file that others can write to is refused"


@pytest.mark.parametrize("limit", [0, 1, 20])
def test_the_helper_ends_with_0_and_says_nothing_when_the_file_size_limit_stops_its_write(tmp_path, limit):
    """`ssh` ends the login when the helper dies: a write past `ulimit -f` must not end it with SIGXFSZ."""
    import resource

    inside = tmp_path / f"sshield-{os.getuid()}-0badc0de"
    inside.mkdir(mode=0o700)
    (inside / "hostkey").touch(mode=0o600)
    bin_dir, _ = stub_ssh(tmp_path)

    def limited():
        resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))

    done = subprocess.run(  # noqa: S603
        [shld(), "__hostkey", str(inside / "hostkey"), "HOSTNAME", "lab", "ssh-ed25519", FP],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env={"PATH": str(bin_dir), "HOME": str(tmp_path)},
        preexec_fn=limited,  # noqa: PLW1509
        timeout=20,
        check=False,
    )
    assert (done.returncode, done.stdout, done.stderr) == (0, b"", b"")
    written = (inside / "hostkey").read_text()
    assert len(written) <= limit and not written.endswith("\n"), "a cut line has no line end, and is never read"
    # null control: the limit that is not reached writes the line
    big = 1 << 28
    done = subprocess.run(  # noqa: S603
        [shld(), "__hostkey", str(inside / "hostkey"), "HOSTNAME", "lab", "ssh-ed25519", FP],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env={"PATH": str(bin_dir), "HOME": str(tmp_path)},
        preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_FSIZE, (big, big)),  # noqa: PLW1509
        timeout=20,
        check=False,
    )
    assert done.returncode == 0
    assert FP in (inside / "hostkey").read_text()


# --- the key that ssh was offered, in the forms of the name and for every answer of ssh


def host_print(lb) -> str:
    return fingerprint_of(lb.dir / "host.pub")


@pytest.mark.parametrize("alias", ["lab", None])
def test_the_key_is_read_under_the_name_that_ssh_uses_and_remembered_under_it(tmp_path, alias):
    with real_run(tmp_path, QUICK) as lb:
        probe = config_for(lb, tmp_path, "probe", alias=alias)
        cfg = config_for(lb, tmp_path, "c", alias=alias, known=known_hosts_line(lb, probe))
        with client(tmp_path, lb, cfg) as s:
            assert s.end(WAIT) == ("exited", 3), screen(s)
        name = "lab" if alias else (f"[127.0.0.1]:{port_of(probe)}" if KIND == "loopback" else "lab")
        event = hostkey_events(tmp_path)
        assert [e["state"] for e in event] == ["new"], events_of(tmp_path)
        assert (event[0]["key_type"], event[0]["fingerprint"]) == ("ssh-ed25519", host_print(lb))
        assert list(case_hosts(tmp_path)) == [name], case_hosts(tmp_path)
        # the second login: the case knows the key
        with client(tmp_path, lb, cfg) as s:
            assert s.end(WAIT) == ("exited", 3)
        assert hostkey_events(tmp_path)[0]["state"] == "known"
        assert "host key not read" not in screen(s)


def test_the_helper_ends_with_0_and_writes_its_line_when_the_descriptors_0_to_2_are_closed(tmp_path):
    inside = tmp_path / f"sshield-{os.getuid()}-0badc0de"
    inside.mkdir(mode=0o700)
    (inside / "hostkey").touch(mode=0o600)

    def closed():
        for fd in (0, 1, 2):
            os.close(fd)

    done = subprocess.run(  # noqa: S603
        [shld(), "__hostkey", str(inside / "hostkey"), "HOSTNAME", "lab", "ssh-ed25519", FP],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env={"HOME": str(tmp_path)},
        preexec_fn=closed,  # noqa: PLW1509
        timeout=20,
        check=False,
    )
    assert done.returncode == 0
    assert (inside / "hostkey").read_text() == f"ssh-ed25519 {FP} lab\n"


@pytest.mark.skipif(KIND != "loopback", reason="the server of the container gets the limit of the client too")
def test_a_file_size_limit_of_0_does_not_end_the_login_through_the_helper(tmp_path):
    """With `ulimit -f 0` the write of the helper fails, and the login goes on as with `ssh`."""
    with real_run(tmp_path, QUICK) as lb:
        cfg = config_for(lb, tmp_path, "c", known=known_hosts_line(lb, lb.config))
        script = 'ulimit -f 0; exec "$0" --no-record -F "$1" "$2"'
        argv = ["sh", "-c", script, shld(), str(cfg), lb.host]
        with Session(tmp_path, "", argv=argv) as s:
            status = s.end(WAIT)
        assert status == ("exited", 3), (status, screen(s))
        assert "Connection closed" not in screen(s) and "failed" not in screen(s).lower(), screen(s)


def port_of(config: Path) -> str:
    out = subprocess.run(
        ["ssh", "-G", "-F", str(config), "lab"], capture_output=True, text=True, timeout=10, check=True
    )
    return next(line.split()[1] for line in out.stdout.splitlines() if line.startswith("port "))


def case_hosts(home: Path, case: str = "default") -> dict:
    return json.loads(case_file(home, case).read_text())["hosts"]


def test_a_binary_path_with_a_blank_a_percent_and_a_quote_is_split_the_way_the_tool_wants_it(tmp_path):
    with real_run(tmp_path, QUICK) as lb:
        cfg = config_for(lb, tmp_path, "c", known=known_hosts_line(lb, lb.config))
        homes = {}
        for label, folder in (("blank-percent", "a b%c"), ("double", "100%% sure"), ("quote", 'say "hi"')):
            home = tmp_path / label
            home.mkdir()
            binary = home / folder / "shld"
            binary.parent.mkdir()
            shutil.copy2(cases.shld_binary(), binary)
            with Session(home, "", argv=[str(binary), "-F", str(cfg), lb.host]) as s:
                assert s.end(WAIT) == ("exited", 3), screen(s)
            homes[label] = (hostkey_events(home), screen(s))
        for label in ("blank-percent", "double"):
            events, _ = homes[label]
            assert [e["state"] for e in events] == ["new"], (label, events)
            assert events[0]["fingerprint"] == host_print(lb)
        # a quote in the path: the helper is left out, the login and the session are as without it, and it is said
        events, shown = homes["quote"]
        assert [(e["state"], e["key_type"], e["fingerprint"]) for e in events] == [("unknown", None, None)]
        assert "host key not read" in shown and "quote" in shown, shown


# --- the decision is the one of ssh, and known_hosts stays as it is

EXPECTED = {
    ("yes", "good"): 3,
    ("yes", "new"): 255,
    ("yes", "changed"): 255,
    ("accept-new", "good"): 3,
    ("accept-new", "new"): 3,
    ("accept-new", "changed"): 255,
    ("no", "good"): 3,
    ("no", "new"): 3,
    ("no", "changed"): 3,
}


@pytest.mark.parametrize(("strict", "known"), sorted(EXPECTED))
def test_the_tool_passes_on_the_decision_of_ssh_and_leaves_known_hosts_as_ssh_leaves_it(tmp_path, strict, known):
    with real_run(tmp_path, QUICK) as lb:
        _fp, wrong = other_fingerprint(tmp_path)
        text = {
            "good": known_hosts_line(lb, lb.config),
            "new": "",
            "changed": known_hosts_line(lb, lb.config, key_line=wrong),
        }[known]
        results = {}
        for kind in ("ssh", "shld"):
            cfg = config_for(lb, tmp_path, kind, strict=strict, known=text)
            argv = ["ssh", "-F", str(cfg), "-t", lb.host] if kind == "ssh" else [shld(), "-F", str(cfg), lb.host]
            with Session(tmp_path, "", argv=argv) as s:
                status = s.end(WAIT)
            results[kind] = (status, (tmp_path / f"{kind}.known_hosts").read_bytes(), screen(s))
        code = EXPECTED[(strict, known)]
        assert results["ssh"][0] == ("exited", code), results["ssh"]
        assert results["shld"][0] == results["ssh"][0], results["shld"]
        assert results["shld"][1] == results["ssh"][1], "known_hosts after the run: the tool added nothing"
        if known == "good":
            assert results["shld"][1] == text.encode()
        # the key is in the record also when ssh stopped at it
        events = hostkey_events(tmp_path)
        assert [(e["state"], e["fingerprint"]) for e in events] == [("new", host_print(lb))], events_of(tmp_path)


def test_a_hashed_known_hosts_gives_the_key_too_and_is_not_touched(tmp_path):
    with real_run(tmp_path, QUICK) as lb:
        plain = tmp_path / "plain.known_hosts"
        plain.write_text(known_hosts_line(lb, lb.config))
        subprocess.run(["ssh-keygen", "-H", "-f", str(plain)], check=True, capture_output=True, timeout=10)
        hashed = plain.read_text()
        assert hashed.startswith("|1|"), hashed
        cfg = config_for(lb, tmp_path, "c", known=hashed)
        with client(tmp_path, lb, cfg) as s:
            assert s.end(WAIT) == ("exited", 3), screen(s)
        assert (tmp_path / "c.known_hosts").read_text() == hashed
        assert [e["fingerprint"] for e in hostkey_events(tmp_path)] == [host_print(lb)]


def test_a_host_certificate_counts_as_its_base_type(tmp_path):
    def sign(directory: Path) -> None:
        ca = directory / "ca"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ca)], check=True, timeout=30)
        subprocess.run(
            ["ssh-keygen", "-q", "-s", str(ca), "-I", "lab", "-h", "-n", "lab", str(directory / "host.pub")],
            check=True,
            timeout=30,
        )

    options = ("HostCertificate {dir}/host-cert.pub",)
    with lab(KIND, force_command=QUICK, sshd_options=options, prepare=sign) as lb:
        ca_pub = (lb.dir / "ca.pub").read_text().split()[:2]
        cfg = config_for(lb, tmp_path, "c", known=f"@cert-authority * {' '.join(ca_pub)}\n")
        with client(tmp_path, lb, cfg) as s:
            assert s.end(WAIT) == ("exited", 3), screen(s)
        events = hostkey_events(tmp_path)
        assert len(events) == 1, events
        assert (events[0]["key_type"], events[0]["state"]) == ("ssh-ed25519", "new"), events
        assert events[0]["fingerprint"] == host_print(lb), events
        # null control: with a certificate that the client does not trust, ssh itself says no
        bad = config_for(lb, tmp_path, "bad", known="")
        with client(tmp_path, lb, bad) as s:
            assert s.end(WAIT) == ("exited", 255)


# --- names that the tool cannot take, a command of the user


# as the configuration of ssh wants them written: in quotes, a quote inside with a backslash
@pytest.mark.parametrize(
    ("alias", "name"),
    [('"my host"', None), ('"my\\"host"', 'my"host'), ("lab", "lab")],
)
def test_an_alias_that_ssh_would_split_gives_no_key_and_never_a_failure(tmp_path, alias, name):
    """A blank in `%H` makes six values of five: the helper stores nothing. A quote is no harm (nothing runs through a
    shell), and the key is kept under that name; the plain alias is the null control."""
    with real_run(tmp_path, QUICK) as lb:
        cfg = config_for(lb, tmp_path, "c", strict="no", alias=alias, known="")
        with client(tmp_path, lb, cfg) as s:
            assert s.end(WAIT) == ("exited", 3), screen(s)
        events = hostkey_events(tmp_path)
        if name is None:
            assert [(e["state"], e["key_type"]) for e in events] == [("unknown", None)]
            assert not case_file(tmp_path).exists()
        else:
            assert [(e["state"], e["fingerprint"]) for e in events] == [("new", host_print(lb))]
            assert list(case_hosts(tmp_path)) == [name]


def test_a_known_hosts_command_of_the_user_stays_and_the_helper_is_left_out(tmp_path):
    with real_run(tmp_path, QUICK) as lb:
        marker = tmp_path / "own-ran"
        script = tmp_path / "own.sh"
        script.write_text(f'#!/bin/sh\necho "$@" >> {marker}\nexit 0\n')
        script.chmod(stat.S_IRWXU)
        cfg = config_for(lb, tmp_path, "c", strict="no", known="")
        with client(tmp_path, lb, cfg, "-o", f"KnownHostsCommand={script} %H") as s:
            assert s.end(WAIT) == ("exited", 3), screen(s)
        assert marker.read_text().split() == ["lab", "lab"], (
            "his command ran (twice, as ssh runs it), with his arguments"
        )
        assert [(e["state"], e["key_type"]) for e in hostkey_events(tmp_path)] == [("unknown", None)]
        assert "KnownHostsCommand of your own" in screen(s)
        # null control: the same run without his command reads the key
        home = tmp_path / "second"
        home.mkdir()
        with Session(home, "", argv=[shld(), "-F", str(cfg), lb.host]) as s:
            assert s.end(WAIT) == ("exited", 3)
        assert hostkey_events(home)[0]["state"] == "new"


def test_a_known_hosts_command_of_none_does_not_switch_the_helper_off(tmp_path):
    with real_run(tmp_path, QUICK) as lb:
        cfg = config_for(lb, tmp_path, "c", strict="no", known="")
        with client(tmp_path, lb, cfg, "-o", "KnownHostsCommand=none") as s:
            assert s.end(WAIT) == ("exited", 3), screen(s)
        events = hostkey_events(tmp_path)
        assert [(e["state"], e["key_type"]) for e in events] == [("new", "ssh-ed25519")], events
        assert "KnownHostsCommand of your own" not in screen(s)


@pytest.mark.skipif(KIND != "loopback", reason="needs a lab that listens on a port: a jump host is a connection to it")
@pytest.mark.parametrize("how", ["config", "-J", "-o"])
def test_behind_a_jump_host_the_key_of_the_target_is_kept_and_never_the_one_of_the_jump_host(tmp_path, how):
    def forwarding(directory: Path) -> None:
        keys = directory / "authorized_keys"
        keys.write_text(keys.read_text().replace("restrict,pty", "restrict,port-forwarding,pty"))

    options = ("DisableForwarding no", "AllowTcpForwarding yes", "PermitOpen any")
    with lab(KIND, force_command=QUICK, sshd_options=options, prepare=forwarding) as lb:
        extra = ("ProxyJump jump",) if how == "config" else ()
        cfg = config_for(lb, tmp_path, "c", strict="no", known="", extra=extra)
        # the jump host is the same `sshd` under another name (and so another name for the helper)
        text = cfg.read_text()
        block = "\n".join(line for line in text.splitlines() if not line.strip().startswith("ProxyJump"))
        jump = block.replace("Host lab", "Host jump").replace("HostKeyAlias lab", "HostKeyAlias jump")
        cfg.write_text(f"{text}\n{jump}\n")
        given = {"config": [], "-J": ["-J", "jump"], "-o": ["-o", "ProxyJump=jump"]}[how]
        with client(tmp_path, lb, cfg, *given) as s:
            assert s.end(WAIT) == ("exited", 3), screen(s)
        assert set(case_hosts(tmp_path)) == {"lab"}, case_hosts(tmp_path)
        assert hostkey_events(tmp_path)[0]["fingerprint"] == host_print(lb)


def test_the_file_of_the_helper_goes_with_the_runtime_directory(tmp_path):
    with real_run(tmp_path, QUICK) as lb:
        cfg = config_for(lb, tmp_path, "c", known=known_hosts_line(lb, lb.config))
        with client(tmp_path, lb, cfg) as s:
            assert s.end(WAIT) == ("exited", 3)
        # only the directory of this run (the key of this lab host is in its file): other sessions come and go
        assert runtime_dirs_of(host_print(lb), RUNTIME_BASE) == [], "a directory of this run is left"
