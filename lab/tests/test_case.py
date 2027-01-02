"""Cases and the changed host key, through the real binary and the real `ssh` against the lab `sshd`: the explanation of
a changed key in every way that `ssh` can end, the question `Continue? [y/N]` and what each answer does, the question
about a key that belongs to another case, and what is (and is not) remembered in `case.json`.

The rules of the file and of the decision in detail are tested in `src/case/tests.rs` and `src/hostcheck/tests.rs`.
Tests of the helper and of the key that `ssh` is offered are in `test_hostkey.py`. The first case of each group is the
null control for the ones after it: the same run where nothing differs asks nothing.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import signal
import subprocess
import time
from pathlib import Path

import pytest
from helpers import wait_for
from hostkey_lab import (
    KIND,
    OLD_TEXT,
    QUESTION,
    QUICK,
    STAY,
    WAIT,
    Session,
    case_bytes,
    case_file,
    client,
    config_for,
    events_of,
    fingerprint_of,
    hostkey_events,
    known_hosts_line,
    other_fingerprint,
    read_events,
    real_run,
    runtime_dirs_of,
    screen,
    seed_case,
    session_dirs,
    sessions,
    shld,
    store,
)
from server import lab

RUNTIME_BASE = "/tmp"  # noqa: S108  # where the tool makes its runtime directory
KEY_DECLINED = "host key not confirmed"
CASE_DECLINED = "case not confirmed"
GONE = "shld: the connection closed before the session started"


def host_print(lb) -> str:
    return fingerprint_of(lb.dir / "host.pub")


def end_of(home: Path, case: str = "default") -> dict:
    return next(e for e in events_of(home, case) if e["type"] == "end")


def good_config(lb, tmp: Path, name: str = "c", **kw) -> Path:
    return config_for(lb, tmp, name, known=known_hosts_line(lb, lb.config), **kw)


# --- a changed key: the explanation in every way that ssh can end


@pytest.mark.parametrize(
    ("strict", "known", "refused"),
    [("yes", "good", False), ("no", "wrong", False), ("yes", "wrong", True), ("accept-new", "wrong", True)],
)
def test_a_changed_key_is_explained_with_its_date_whatever_ssh_did_with_it(tmp_path, strict, known, refused):
    with real_run(tmp_path, STAY) as lb:
        old, wrong = other_fingerprint(tmp_path)
        text = known_hosts_line(lb, lb.config, key_line=wrong if known == "wrong" else None)
        cfg = config_for(lb, tmp_path, "c", strict=strict, known=text)
        seeded = seed_case(tmp_path, "default", "lab", old)
        before = seeded.read_bytes()
        with client(tmp_path, lb, cfg) as s:
            if refused:
                assert s.end(WAIT) == ("exited", 255), screen(s)
            else:
                assert s.expect(QUESTION, WAIT), screen(s)
                s.type(b"n\r")
                assert s.end(WAIT) == ("exited", 255), screen(s)
            shown = screen(s)
        assert "shld  the host key of lab changed" in shown, shown
        assert f"seen until   {OLD_TEXT}  ssh-ed25519 {old}" in shown, shown
        assert "offered now" in shown and host_print(lb) in shown, shown
        assert "SSHield does not touch known_hosts" in shown
        assert ("Continue? [y/N]" in shown) is (not refused), shown
        assert seeded.read_bytes() == before, "the case was not changed"
        assert sessions(lb) == 0, "no session was opened"
        assert [(e["state"], e["fingerprint"]) for e in hostkey_events(tmp_path)] == [("changed", host_print(lb))]
        assert end_of(tmp_path)["reason"] == ("login failed" if refused else KEY_DECLINED)


def test_null_control_a_key_that_did_not_change_is_no_question_and_the_session_opens(tmp_path):
    with real_run(tmp_path, STAY) as lb:
        seed_case(tmp_path, "default", "lab", host_print(lb))
        with client(tmp_path, lb, good_config(lb, tmp_path)) as s:
            assert s.expect(b"@UP@", WAIT), screen(s)
            shown = screen(s)
        assert "Continue?" not in shown and "changed" not in shown, shown
        assert [e["state"] for e in hostkey_events(tmp_path)] == ["known"]


@pytest.mark.parametrize("answer", [b"n\r", b"N\r", b"\r", b"\x04", b"no\r", b"yes please\r", b" \r"])
def test_every_answer_but_a_clear_yes_ends_the_connection_and_remembers_nothing(tmp_path, answer):
    with real_run(tmp_path, STAY) as lb:
        old, _ = other_fingerprint(tmp_path)
        seeded = seed_case(tmp_path, "default", "lab", old)
        before = seeded.read_bytes()
        with client(tmp_path, lb, good_config(lb, tmp_path)) as s:
            assert s.expect(QUESTION, WAIT), screen(s)
            s.type(answer)
            assert s.end(WAIT) == ("exited", 255), screen(s)
            assert "@UP@" not in screen(s)
        assert seeded.read_bytes() == before
        assert sessions(lb) == 0
        assert end_of(tmp_path)["reason"] == KEY_DECLINED and end_of(tmp_path)["status"] == 255


def test_an_answer_that_is_too_long_is_no_and_its_rest_does_not_reach_the_shell(tmp_path):
    with real_run(tmp_path, STAY) as lb:
        old, _ = other_fingerprint(tmp_path)
        seeded = seed_case(tmp_path, "default", "lab", old)
        before = seeded.read_bytes()
        cfg = good_config(lb, tmp_path)
        script = '"$0" -F "$1" "$2"; echo "@RC$?@"; read -r line; echo "@LINE:$line@"'
        argv = ["sh", "-c", script, shld(), str(cfg), lb.host]
        with Session(tmp_path, "", argv=argv) as s:
            assert s.expect(QUESTION, WAIT), screen(s)
            s.type(b"y" * 300 + b"LEAKMARK\r")
            assert s.expect(b"@RC255@", WAIT), screen(s)
            s.type(b"next\r")
            assert s.expect(b"@LINE:next@", WAIT), screen(s)
            assert "@UP@" not in screen(s)
        assert seeded.read_bytes() == before
        assert sessions(lb) == 0
        assert end_of(tmp_path)["reason"] == KEY_DECLINED


@pytest.mark.parametrize("how", ["sigterm", "sighup", "ctrl-c"])
def test_a_signal_during_the_question_is_no_answer_and_the_record_does_not_say_no(tmp_path, how):
    with real_run(tmp_path, STAY) as lb:
        old, _ = other_fingerprint(tmp_path)
        seeded = seed_case(tmp_path, "default", "lab", old)
        before = seeded.read_bytes()
        with client(tmp_path, lb, good_config(lb, tmp_path)) as s:
            assert s.expect(QUESTION, WAIT), screen(s)
            if how == "ctrl-c":
                s.type(b"\x03")
            else:
                s.send(signal.SIGTERM if how == "sigterm" else signal.SIGHUP)
            assert s.end(WAIT) is not None, screen(s)
            assert "@UP@" not in screen(s)
        assert seeded.read_bytes() == before
        assert sessions(lb) == 0
        assert end_of(tmp_path)["reason"] not in (KEY_DECLINED, CASE_DECLINED), end_of(tmp_path)


@pytest.mark.parametrize("answer", [b"y\r", b"Y\r", b"yes\r", b"YES\r", b" y \r"])
def test_a_yes_opens_the_session_and_only_then_remembers_the_new_key(tmp_path, answer):
    with real_run(tmp_path, STAY) as lb:
        old, _ = other_fingerprint(tmp_path)
        seeded = seed_case(tmp_path, "default", "lab", old)
        with client(tmp_path, lb, good_config(lb, tmp_path)) as s:
            assert s.expect(QUESTION, WAIT), screen(s)
            assert json.loads(seeded.read_text())["hosts"]["lab"]["ssh-ed25519"]["fingerprint"] == old
            s.type(answer)
            assert s.expect(b"@UP@", WAIT), screen(s)
        entry = json.loads(seeded.read_text())["hosts"]["lab"]["ssh-ed25519"]
        assert entry["fingerprint"] == host_print(lb)
        assert entry["first_seen"] == "2026-12-27T10:15:00.000Z" or entry["first_seen"] >= "2027", entry
        assert [e["state"] for e in hostkey_events(tmp_path)] == ["changed"]


def test_a_yes_that_comes_after_the_question_waited_longer_than_one_look_is_still_a_yes(tmp_path):
    """The question looks for signals every 100 ms; an answer after a longer pause must still be read. The fixed pause
    is what this tests (the tool has to have passed several looks with nothing to read)."""
    with real_run(tmp_path, STAY) as lb:
        old, _ = other_fingerprint(tmp_path)
        seed_case(tmp_path, "default", "lab", old)
        with client(tmp_path, lb, good_config(lb, tmp_path)) as s:
            assert s.expect(QUESTION, WAIT), screen(s)
            time.sleep(0.5)
            assert "@UP@" not in screen(s)
            s.type(b"y\r")
            assert s.expect(b"@UP@", WAIT), screen(s)
        assert [e["state"] for e in hostkey_events(tmp_path)] == ["changed"]


def test_ctrl_z_at_the_question_stops_the_tool_like_any_program_and_the_answer_goes_on_after_fg(tmp_path):
    with real_run(tmp_path, STAY) as lb:
        old, _ = other_fingerprint(tmp_path)
        seed_case(tmp_path, "default", "lab", old)
        with client(tmp_path, lb, good_config(lb, tmp_path)) as s:
            assert s.expect(QUESTION, WAIT), screen(s)
            s.type(b"\x1a")
            assert s.status(WAIT) == ("stopped", 0), screen(s)
            s.fg()
            s.type(b"y\r")
            assert s.expect(b"@UP@", WAIT), screen(s)


def test_what_was_typed_before_the_question_is_not_the_answer(tmp_path):
    with real_run(tmp_path, STAY) as lb:
        old, _ = other_fingerprint(tmp_path)
        seeded = seed_case(tmp_path, "default", "lab", old)
        before = seeded.read_bytes()
        with client(tmp_path, lb, good_config(lb, tmp_path)) as s:
            s.type(b"y\r")  # in the input of the terminal before the tool asks anything
            assert s.expect(QUESTION, WAIT), screen(s)
            # null control of the wait: a typed yes after the question opens the session at once (test above), so a
            # session that is not there within this time was not answered
            assert not s.expect(b"@UP@", 2), screen(s)
            s.type(b"n\r")
            assert s.end(WAIT) == ("exited", 255)
        assert seeded.read_bytes() == before


def test_an_answer_after_the_shared_connection_is_gone_ends_with_the_message_and_no_session(tmp_path):
    """`ControlPersist=60` ends the shared connection of a question that waits for 70 s; here the master is ended by
    hand, which is the same state, and the wait is not needed."""
    with real_run(tmp_path, STAY) as lb:
        old, _ = other_fingerprint(tmp_path)
        seed_case(tmp_path, "default", "lab", old)
        cfg = good_config(lb, tmp_path)
        with client(tmp_path, lb, cfg) as s:
            assert s.expect(QUESTION, WAIT), screen(s)
            # the directory of this run (other sessions run at the same time, with other keys)
            new = [str(d / "s") for d in runtime_dirs_of(host_print(lb), RUNTIME_BASE)]
            assert len(new) == 1, new
            done = subprocess.run(  # noqa: S603
                ["ssh", "-F", str(cfg), "-S", new[0], "-O", "exit", lb.host],  # noqa: S607
                capture_output=True,
                timeout=20,
                check=False,
            )
            assert done.returncode == 0, done
            assert wait_for(lambda: not Path(new[0]).exists(), 10)
            s.type(b"y\r")
            assert s.end(WAIT) == ("exited", 255), screen(s)
            assert GONE in screen(s)
        assert sessions(lb) == 0


# --- a key that belongs to another case


def test_a_key_of_another_case_asks_and_a_no_opens_no_session_and_remembers_nothing(tmp_path):
    with real_run(tmp_path, STAY) as lb:
        seed_case(tmp_path, "acme-0142", "lab", host_print(lb))
        with client(tmp_path, lb, good_config(lb, tmp_path), "--case", "beta") as s:
            assert s.expect(b"lab belongs to case acme-0142. Continue in case beta? [y/N]", WAIT), screen(s)
            s.type(b"\r")
            assert s.end(WAIT) == ("exited", 255), screen(s)
        assert case_bytes(tmp_path, "beta") is None
        assert sessions(lb) == 0
        assert end_of(tmp_path, "beta")["reason"] == CASE_DECLINED
        # null control: a yes opens the session and the key is then in both cases
        with client(tmp_path, lb, good_config(lb, tmp_path, "d"), "--case", "beta") as s:
            assert s.expect(b"Continue in case beta? [y/N]", WAIT)
            s.type(b"y\r")
            assert s.expect(b"@UP@", WAIT), screen(s)
        assert json.loads(case_file(tmp_path, "beta").read_text())["hosts"]["lab"]["ssh-ed25519"]
        assert case_bytes(tmp_path, "acme-0142") is not None


@pytest.mark.parametrize("second", [b"n\r", b"y\r"])
def test_a_key_that_another_session_stored_while_a_question_was_open_is_asked_about_again(tmp_path, second):
    with real_run(tmp_path, STAY) as lb:
        other, _ = other_fingerprint(tmp_path)
        seed_case(tmp_path, "acme-0142", "lab", host_print(lb))
        with client(tmp_path, lb, good_config(lb, tmp_path), "--case", "beta") as s:
            assert s.expect(b"Continue in case beta? [y/N]", WAIT), screen(s)
            # another session of the case learns another key for the host while the question is open
            seed_case(tmp_path, "beta", "lab", other)
            s.type(b"y\r")
            assert s.expect(b"changed while the question was open", WAIT), screen(s)
            assert s.expect(b"Continue? [y/N]", WAIT), screen(s)
            assert "@UP@" not in screen(s), "no session opens before the second yes"
            s.type(second)
            status = s.end(WAIT) if second == b"n\r" else None
            if second == b"y\r":
                assert s.expect(b"Continue in case beta? [y/N]", WAIT), screen(s)
                s.type(b"y\r")
                assert s.expect(b"@UP@", WAIT), screen(s)
        states = [e["state"] for e in hostkey_events(tmp_path, "beta")]
        assert states == ["new", "changed"], states
        held = json.loads(case_file(tmp_path, "beta").read_text())["hosts"]["lab"]["ssh-ed25519"]["fingerprint"]
        if second == b"n\r":
            assert status == ("exited", 255)
            assert held == other
            assert sessions(lb) == 0
            assert end_of(tmp_path, "beta")["reason"] == KEY_DECLINED
        else:
            assert held == host_print(lb)


def test_the_key_binds_under_whatever_name_the_host_has(tmp_path):
    with real_run(tmp_path, STAY) as lb:
        seed_case(tmp_path, "acme-0142", "10.0.0.5", host_print(lb))
        with client(tmp_path, lb, good_config(lb, tmp_path), "--case", "beta") as s:
            assert s.expect(b"lab has the host key of 10.0.0.5 in case acme-0142. Continue in case beta? [y/N]", WAIT)
            s.type(b"n\r")
            assert s.end(WAIT) == ("exited", 255)


def test_default_an_unknown_key_and_another_key_never_bind(tmp_path):
    with real_run(tmp_path, STAY) as lb:
        other, _ = other_fingerprint(tmp_path)
        seed_case(tmp_path, "default", "lab", host_print(lb))  # `default` holds this very key
        seed_case(tmp_path, "acme-0142", "lab", other)  # another case holds another key under the same name
        with client(tmp_path, lb, good_config(lb, tmp_path), "--case", "beta") as s:
            assert s.expect(b"@UP@", WAIT), screen(s)
            assert "Continue" not in screen(s)
        assert json.loads(case_file(tmp_path, "beta").read_text())["hosts"]["lab"]["ssh-ed25519"]
        # no key was read (a command of his own): nothing binds and nothing is remembered
        home = tmp_path / "unknown"
        home.mkdir()
        seed_case(home, "acme-0142", "lab", host_print(lb))
        script = home / "own.sh"
        script.write_text("#!/bin/sh\nexit 0\n")
        script.chmod(0o755)
        cfg = config_for(lb, home, "c", strict="no", known="")
        with Session(
            home, "", argv=[shld(), "--case", "beta", "-o", f"KnownHostsCommand={script}", "-F", str(cfg), lb.host]
        ) as s:
            assert s.expect(b"@UP@", WAIT), screen(s)
            assert "Continue" not in screen(s)
        assert case_bytes(home, "beta") is None


# --- what is never remembered, and a file that cannot be used


def test_no_record_asks_and_explains_but_keeps_no_event_and_no_entry(tmp_path):
    with real_run(tmp_path, STAY) as lb:
        old, _ = other_fingerprint(tmp_path)
        seeded = seed_case(tmp_path, "default", "lab", old)
        before = seeded.read_bytes()
        with client(tmp_path, lb, good_config(lb, tmp_path), "--no-record") as s:
            assert s.expect(QUESTION, WAIT), screen(s)
            assert "the host key of lab changed" in screen(s)
            s.type(b"y\r")
            assert s.expect(b"@UP@", WAIT), screen(s)
        assert seeded.read_bytes() == before, "the key was not remembered"
        assert session_dirs(tmp_path) == [], "no record was made"


def test_a_case_file_that_cannot_be_used_is_said_and_never_overwritten_and_the_session_opens(tmp_path):
    with real_run(tmp_path, STAY) as lb:
        cfg = good_config(lb, tmp_path)
        folder = store(tmp_path) / "cases" / "default"
        folder.mkdir(parents=True, mode=0o700)
        for parent in (store(tmp_path), store(tmp_path) / "cases", folder):
            parent.chmod(0o700)
        target = tmp_path / "elsewhere.json"
        target.write_text("{}")
        (folder / "case.json").symlink_to(target)
        with client(tmp_path, lb, cfg) as s:
            assert s.expect(b"@UP@", WAIT), screen(s)
            shown = screen(s)
        assert "case.json" in shown and "symbolic link" in shown, shown
        assert (folder / "case.json").is_symlink() and target.read_text() == "{}"
        # a file above the limit is refused without being read; null control: the same folder with a good file learns
        (folder / "case.json").unlink()
        (folder / "case.json").write_bytes(b" " * ((1 << 20) + 1))
        (folder / "case.json").chmod(0o600)
        with client(tmp_path, lb, cfg) as s:
            assert s.expect(b"@UP@", WAIT), screen(s)
            assert "1 MiB" in screen(s), screen(s)
        assert (folder / "case.json").stat().st_size == (1 << 20) + 1
        assert [e["state"] for e in hostkey_events(tmp_path)] == ["unknown"]
        (folder / "case.json").unlink()
        with client(tmp_path, lb, cfg) as s:
            assert s.expect(b"@UP@", WAIT), screen(s)
        assert json.loads((folder / "case.json").read_text())["hosts"]["lab"]


def test_a_broken_file_of_another_case_is_a_note_and_the_session_opens(tmp_path):
    with real_run(tmp_path, STAY) as lb:
        folder = store(tmp_path) / "cases" / "other"
        seed_case(tmp_path, "other", "lab", "SHA256:" + "A" * 43)
        (folder / "case.json").write_text("{not json")
        with client(tmp_path, lb, good_config(lb, tmp_path)) as s:
            assert s.expect(b"@UP@", WAIT), screen(s)
            assert "case.json of case other is skipped" in screen(s), screen(s)
        assert (folder / "case.json").read_text() == "{not json"
        assert json.loads(case_file(tmp_path).read_text())["hosts"]["lab"]


# --- alternating key types and two sessions at once


def test_a_host_that_offers_two_key_types_in_turn_is_asked_about_only_the_first_time_of_each(tmp_path):
    def rsa_key(directory: Path) -> None:
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", str(directory / "host_rsa")],
            check=True,
            timeout=60,
        )

    with lab(KIND, force_command=QUICK, sshd_options=("HostKey {dir}/host_rsa",), prepare=rsa_key) as lb:
        ed = (lb.dir / "host.pub").read_text().strip()
        rsa = (lb.dir / "host_rsa.pub").read_text().strip()
        cfg = config_for(
            lb, tmp_path, "c", known=known_hosts_line(lb, lb.config) + known_hosts_line(lb, lb.config, key_line=rsa)
        )
        assert ed
        types = []
        for algorithm, answer in [
            ("ssh-ed25519", None),
            ("rsa-sha2-512", b"y\r"),
            ("ssh-ed25519", None),
            ("rsa-sha2-512", None),
        ]:
            with client(tmp_path, lb, cfg, "-o", f"HostKeyAlgorithms={algorithm}") as s:
                if answer:
                    assert s.expect(QUESTION, WAIT), screen(s)
                    assert "another type" in screen(s)
                    s.type(answer)
                assert s.end(WAIT) == ("exited", 3), screen(s)
                if not answer:
                    assert "Continue?" not in screen(s), screen(s)
            events = hostkey_events(tmp_path)
            types.append((events[0]["key_type"], events[0]["state"]))
        assert types == [
            ("ssh-ed25519", "new"),
            ("ssh-rsa", "other_type"),
            ("ssh-ed25519", "known"),
            ("ssh-rsa", "known"),
        ]


def test_a_key_of_another_type_asks_and_a_no_ends_the_connection_and_learns_nothing(tmp_path):
    def rsa_key(directory: Path) -> None:
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", str(directory / "host_rsa")],
            check=True,
            timeout=60,
        )

    with lab(KIND, force_command=QUICK, sshd_options=("HostKey {dir}/host_rsa",), prepare=rsa_key) as lb:
        rsa = (lb.dir / "host_rsa.pub").read_text().strip()
        cfg = config_for(
            lb, tmp_path, "c", known=known_hosts_line(lb, lb.config) + known_hosts_line(lb, lb.config, key_line=rsa)
        )
        with client(tmp_path, lb, cfg, "-o", "HostKeyAlgorithms=ssh-ed25519") as s:
            assert s.end(WAIT) == ("exited", 3), screen(s)
        rsa_only = ["-o", "HostKeyAlgorithms=rsa-sha2-512"]
        with client(tmp_path, lb, cfg, *rsa_only) as s:
            assert s.expect(QUESTION, WAIT), screen(s)
            s.type(b"n\r")
            assert s.end(WAIT) == ("exited", 255), screen(s)
        assert end_of(tmp_path)["reason"] == KEY_DECLINED
        # nothing was learned: the same key asks again, and this time a yes lets it in
        with client(tmp_path, lb, cfg, *rsa_only) as s:
            assert s.expect(QUESTION, WAIT), screen(s)
            s.type(b"y\r")
            assert s.end(WAIT) == ("exited", 3), screen(s)
        assert [e["state"] for e in hostkey_events(tmp_path)] == ["other_type"]


def test_a_case_that_another_session_holds_is_not_written_and_the_login_goes_on(tmp_path):
    with real_run(tmp_path, STAY) as lb:
        seeded = seed_case(tmp_path, "default", "another-host", "SHA256:" + "C" * 43)
        before = seeded.read_bytes()
        lock = seeded.parent / "case.lock"
        fd = os.open(lock, os.O_WRONLY | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            with client(tmp_path, lb, good_config(lb, tmp_path)) as s:
                # the wait for the lock is 5 s; then the key is not stored, and the session is opened all the same
                assert s.expect(b"is in use by another session; the key is not stored", WAIT), screen(s)
                assert s.expect(b"@UP@", WAIT), screen(s)
            assert seeded.read_bytes() == before
        finally:
            os.close(fd)
        # null control: with the lock free the same login stores the key
        with client(tmp_path, lb, good_config(lb, tmp_path)) as s:
            assert s.expect(b"@UP@", WAIT), screen(s)
            assert "in use by another session" not in screen(s)
        assert "lab" in json.loads(seeded.read_text())["hosts"]


def test_two_sessions_at_the_same_time_in_one_case_lose_no_entry(tmp_path):
    with real_run(tmp_path, STAY) as lb:
        key = (lb.dir / "host.pub").read_text().strip()
        names = ("first", "second")
        known = "".join(f"{name} {' '.join(key.split()[:2])}\n" for name in names)
        # one store for both (`XDG_DATA_HOME`), one folder each for the terminals and the processes that they hold
        shared = tmp_path / "shared"
        shared.mkdir(mode=0o700)
        env = {"XDG_DATA_HOME": str(shared)}
        folders = [tmp_path / name for name in names]
        for folder in folders:
            folder.mkdir()
        configs = [
            config_for(lb, folder, name, alias=name, known=known) for folder, name in zip(folders, names, strict=True)
        ]
        with (
            client(folders[0], lb, configs[0], env=env) as a,
            client(folders[1], lb, configs[1], env=env) as b,
        ):
            assert a.expect(b"@UP@", WAIT), screen(a)
            assert b.expect(b"@UP@", WAIT), screen(b)
        remembered = json.loads((shared / "sshield" / "cases" / "default" / "case.json").read_text())
        assert sorted(remembered["hosts"]) == ["first", "second"]


# --- the record


def chain(lines: list[dict]) -> bytes:
    out, prev = b"", "0" * 64
    for n, line in enumerate(lines):
        line = {**line, "n": n, "prev": prev}
        raw = json.dumps(line, separators=(",", ":"), ensure_ascii=False).encode()
        prev = hashlib.sha256(raw).hexdigest()
        out += raw + b"\n"
    return out


def verify(home: Path, name: str) -> subprocess.CompletedProcess:
    env = {"PATH": os.environ["PATH"], "HOME": str(home)}
    return subprocess.run([shld(), "verify", name], capture_output=True, env=env, timeout=30, check=False)  # noqa: S603


def test_a_record_without_the_event_and_one_with_an_event_nobody_knows_both_verify_as_intact(tmp_path):
    with real_run(tmp_path, QUICK) as lb:
        cfg = config_for(lb, tmp_path, "c", known="")
        # a login that fails before any key is offered: the record has no hostkey event
        with client(tmp_path, lb, cfg, "-o", "ProxyCommand=false") as s:
            assert s.end(WAIT) == ("exited", 255), screen(s)
        directory = session_dirs(tmp_path)[0]
        kinds = [e["type"] for e in read_events(directory)]
        assert kinds == ["start", "end", "seal"], kinds
        first = verify(tmp_path, directory.name)
        assert first.returncode == 0 and b"intact" in first.stdout, first
        # the same record with a line of a type that this version does not know, chained again
        lines = [json.loads(line) for line in (directory / "events.jsonl").read_bytes().splitlines()]
        lines.insert(1, {"v": 1, "t": lines[0]["t"], "type": "from-the-future", "x": [1, 2]})
        (directory / "events.jsonl").write_bytes(chain(lines))
        second = verify(tmp_path, directory.name)
        assert second.returncode == 0 and b"intact" in second.stdout, second
        # null control: one byte of the record changed is seen
        raw = (directory / "events.jsonl").read_bytes().replace(b"from-the-future", b"from-the-futurf")
        (directory / "events.jsonl").write_bytes(raw)
        assert verify(tmp_path, directory.name).returncode != 0
