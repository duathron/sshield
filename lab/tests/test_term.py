"""Tests for the terminal driver `term.Terminal`. No ssh: a local zsh in a PTY is enough."""

import os
import signal
import subprocess
import time

import pytest
import term as term_module
from helpers import alive, wait_for
from term import Terminal, signal_group, signal_pid


@pytest.fixture
def term(tmp_path):
    t = Terminal(tmp_path)
    try:
        yield t
    finally:
        t.close()


def test_expect_finds_text_across_read_boundaries(term):
    term.send("printf 'AB'; sleep 0.5; printf 'CD\\n'\r")
    assert term.expect("ABCD", 6)
    # Null control: a pattern that never appears does not match, and the call ends at its time limit.
    assert not term.expect("ABXD", 0.3)


def test_expect_finds_text_split_inside_a_chunk_boundary(term):
    term.send("")
    term._feed(b"hel")
    assert not term.expect("hello", 0.1)  # null control: half of it is not enough
    term._feed(b"lo")
    assert term.expect("hello", 1)
    assert term.expect("hel+o$", 1)  # an anchored pattern sees the end of the text, not a stale scan window


def test_resize_arrives_as_stty_size(term):
    term.send("stty size\r")
    assert term.expect("24 200", 5)  # null control: the start size is the old one
    term.resize(31, 177)
    term.send("stty size\r")
    assert term.expect("31 177", 5)
    assert "24 200" not in term.text()


def test_text_removes_csi_and_osc(term):
    term.send("")
    raw = b"\x1b[31mred\x1b[0m\x1b]0;a title\x07 and \x1b]8;;x\x1b\\link\x1b=\x1b>"
    term._feed(raw)
    assert term.text() == "red and link"
    assert len(term.text()) < len(raw.decode())  # null control: the input really carried sequences


def test_text_removes_sequences_split_between_reads(term):
    term.send("")
    for piece in (b"a\x1b", b"[3", b"1mb\x1b]0;ti", b"tle\x07c"):
        term._feed(piece)
    assert term.text() == "abc"


def test_text_from_a_real_shell_has_no_escapes(term):
    term.send("printf '\\033[31mX\\033[0m\\033]0;t\\007Y\\n'\r")
    assert term.expect("XY", 5)
    assert "\x1b" not in term.text()


def test_text_is_since_the_last_send(term):
    term.send("echo first-marker\r")
    assert term.expect("first-marker\r?\n", 5)
    term.send("echo second-marker\r")
    assert term.expect("second-marker\r?\n", 5)
    assert "first-marker" not in term.text()


def test_take_lines_removes_what_it_returns(term):
    term.send("")
    term._feed(b"one\r\ntwo\r\nthr")
    assert term.take_lines() == ["one", "two"]
    assert term.take_lines() == []
    term._feed(b"ee\r\n")
    assert term.take_lines() == ["three"]
    term._feed(b"old\r1\r\n2\r\r\n")  # a carriage return overwrites: the screen shows the last part
    assert term.take_lines() == ["1", "2"]


def test_children_lists_direct_children_only(term):
    term.send("")
    assert term.children() == []  # null control: an idle shell has none
    term.send("sleep 300 &\r", 0.5)
    kids = term.children()
    assert len(kids) == 1
    assert alive(kids[0])


def test_close_ends_a_stopped_job_and_the_shell(term):
    term.send("sleep 301\r", 0.5)
    term.send("\x1a")
    assert term.expect("uspended", 5)
    (job,) = term.children()
    stat = subprocess.run(["ps", "-o", "stat=", "-p", str(job)], capture_output=True, text=True, timeout=10).stdout
    assert stat.strip().startswith("T"), stat  # null control: the job really is stopped
    shell = term.pid
    term.close()
    assert wait_for(lambda: not alive(job)), "stopped job survived close()"
    assert not alive(shell)
    term.close()  # a second close is harmless


def test_close_ends_a_background_group_of_the_shell(tmp_path):
    t = Terminal(tmp_path)
    t.send("sleep 302 &\r", 0.5)
    (job,) = t.children()
    assert alive(job)
    t.close()
    assert wait_for(lambda: not alive(job))


def test_signal_guards_refuse_unsafe_ids():
    # Signal 0 only checks permission and existence: if a guard is missing, nothing is hurt, the test just fails.
    for bad in (1, 0, -1, -5, os.getpgrp()):
        with pytest.raises(ValueError):
            signal_group(bad, 0)
    for bad_pid in (1, 0, -1, os.getpid()):
        with pytest.raises(ValueError):
            signal_pid(bad_pid, 0)
    # Null control: an ordinary child group is accepted.
    child = subprocess.Popen(["sleep", "30"], start_new_session=True)
    try:
        signal_group(child.pid, 0)
        signal_pid(child.pid, 0)
    finally:
        child.kill()
        child.wait()


def test_close_ends_a_stopped_job_that_ignores_sighup(term):
    """Closing the PTY alone hangs up well-behaved jobs; this one needs SIGKILL."""
    term.send("(trap '' HUP; exec sleep 303)\r", 0.5)
    term.send("\x1a")
    assert term.expect("uspended", 5)
    (job,) = term.children()
    assert alive(job)
    term.close()
    assert wait_for(lambda: not alive(job)), "a job that ignores SIGHUP survived close()"


def test_close_ends_a_process_in_a_session_of_its_own(term):
    """Like the sshd of the inetd lab: own session, so neither the PTY nor the job's group reaches it."""
    code = "import os; (os.setsid(), os.execvp('sleep', ['sleep', '304'])) if os.fork() == 0 else os.wait()"
    term.send(f'python3 -c "{code}" &\r', 1.0)
    out = subprocess.run(
        ["ps", "-axo", "pid=,command="], capture_output=True, text=True, errors="replace", timeout=10, check=True
    ).stdout
    (job,) = [int(ln.split()[0]) for ln in out.splitlines() if ln.split(None, 1)[1:] == ["sleep 304"]]
    assert alive(job)
    term.close()
    assert wait_for(lambda: not alive(job)), "a process in its own session survived close()"


class _SlowPs:
    """Stand-in for the `subprocess` module of term.py: the first `ps` works, every later one takes `delay` seconds and
    then runs into its time limit, as a `ps` does on a machine that is stuck."""

    def __init__(self, delay: float) -> None:
        self.delay = delay
        self.calls = 0

    def run(self, *args, **kwargs):
        self.calls += 1
        if self.calls == 1:
            return subprocess.run(*args, **kwargs)
        time.sleep(self.delay)
        raise subprocess.TimeoutExpired(args[0], kwargs.get("timeout"))

    def __getattr__(self, name):
        return getattr(subprocess, name)


def test_close_kills_the_tree_and_keeps_its_limit_when_ps_runs_into_its_time_limit(term, monkeypatch):
    term.send("(trap '' HUP; exec sleep 305) &\r", 1.0)
    (job,) = [p for p in term_module._descendants(term_module._process_table(), term.pid)]
    assert alive(job)
    delay = 0.4
    monkeypatch.setattr(term_module, "PS_TIMEOUT", delay)
    slow = _SlowPs(delay)
    monkeypatch.setattr(term_module, "subprocess", slow)
    start = time.monotonic()
    term.close()
    took = time.monotonic() - start
    monkeypatch.undo()
    assert wait_for(lambda: not alive(job)), "a job that ignores SIGHUP survived close() while ps failed"
    limit = delay + (term_module.KILL_WAIT + delay) + term_module.KILL_REAP_WAIT  # CLOSE_BUDGET with this PS_TIMEOUT
    assert took <= limit, f"close() took {took:.1f} s, its limit is {limit:.1f} s"
    assert slow.calls >= 2, "null control: a failing ps was met"


def test_close_asks_for_one_process_table_per_pass_not_one_ps_per_process(term, monkeypatch):
    term.send("for i in 1 2 3 4 5 6; do (trap '' HUP; exec sleep 306) & done\r", 1.0)
    below = term_module._descendants(term_module._process_table(), term.pid)
    assert len(below) >= 6, below
    slow = _SlowPs(0.2)
    monkeypatch.setattr(term_module, "PS_TIMEOUT", 0.2)
    monkeypatch.setattr(term_module, "subprocess", slow)
    term.close()
    monkeypatch.undo()
    # first table, then at most one per pass of the wait loop (every pass is as long as the failing ps)
    passes = int(term_module.KILL_WAIT / 0.2) + 2
    assert slow.calls <= 1 + passes, slow.calls
    assert wait_for(lambda: not any(alive(p) for p in below))


class _PsFailsFirst:
    """Stand-in for `subprocess` in term.py: the first `fails` calls of `ps` run into their time limit at once."""

    def __init__(self, fails: float) -> None:
        self.fails = fails
        self.calls = 0

    def run(self, *args, **kwargs):
        self.calls += 1
        if self.calls <= self.fails:
            raise subprocess.TimeoutExpired(args[0], kwargs.get("timeout"))
        return subprocess.run(*args, **kwargs)

    def __getattr__(self, name):
        return getattr(subprocess, name)


def test_close_tries_the_process_table_again_and_ends_a_job_that_ignores_sighup(term, monkeypatch):
    term.send("(trap '' HUP; exec sleep 307) &\r", 1.0)
    (job,) = term_module._descendants(term_module._process_table(), term.pid)
    shim = _PsFailsFirst(1)
    monkeypatch.setattr(term_module, "subprocess", shim)
    term.close()
    monkeypatch.undo()
    assert shim.calls >= 2, "null control: the first table failed and was asked for again"
    assert wait_for(lambda: not alive(job)), "a job that ignores SIGHUP survived close() after the first ps failed"


def test_close_without_any_process_table_ends_the_shell_and_the_foreground_job(term, monkeypatch):
    term.send("sh -c \"trap '' HUP; exec sleep 308\"\r", 1.0)
    (job,) = term_module._descendants(term_module._process_table(), term.pid)
    assert alive(job)
    monkeypatch.setattr(term_module, "PS_TIMEOUT", 0.5)
    shim = _PsFailsFirst(10**6)
    monkeypatch.setattr(term_module, "subprocess", shim)
    start = time.monotonic()
    term.close()
    took = time.monotonic() - start
    monkeypatch.undo()
    assert wait_for(lambda: not alive(job)), "the foreground job survived close() without a process table"
    assert not alive(term.pid)
    limit = 0.5 + (term_module.KILL_WAIT + 0.5) + term_module.KILL_REAP_WAIT
    assert took <= limit, f"close() took {took:.1f} s, its limit is {limit:.1f} s"


def _record_signals(monkeypatch):
    calls: list[tuple[str, int, int]] = []
    real_pid, real_group = term_module.signal_pid, term_module.signal_group

    def pid(p, sig):
        calls.append(("pid", p, sig))
        real_pid(p, sig)

    def group(g, sig):
        calls.append(("group", g, sig))
        real_group(g, sig)

    monkeypatch.setattr(term_module, "signal_pid", pid)
    monkeypatch.setattr(term_module, "signal_group", group)
    return calls


def test_close_sends_no_signal_to_the_shell_once_it_is_reaped(term, monkeypatch):
    term.send("(trap '' HUP; exec sleep 309) &\r", 1.0)
    (job,) = term_module._descendants(term_module._process_table(), term.pid)
    calls = _record_signals(monkeypatch)
    term.close()
    monkeypatch.undo()
    assert ("pid", term.pid, signal.SIGHUP) in calls, "null control: the shell got SIGHUP"
    assert ("pid", job, signal.SIGKILL) in calls or ("group", job, signal.SIGKILL) in calls, (
        "null control: SIGKILL stage"
    )
    assert ("pid", term.pid, signal.SIGKILL) not in calls, "SIGKILL went to a shell that was reaped"


def test_close_does_not_kill_a_pid_that_is_no_longer_in_the_recorded_group(term, monkeypatch):
    term.send("(trap '' HUP; exec sleep 310) &\r", 1.0)
    (job,) = term_module._descendants(term_module._process_table(), term.pid)
    group = os.getpgid(job)
    real = os.getpgid
    monkeypatch.setattr(os, "getpgid", lambda p: group + 1 if p == job else real(p))  # a reused pid, as seen from here
    calls = _record_signals(monkeypatch)
    try:
        term.close()
        monkeypatch.undo()
        assert ("pid", term.pid, signal.SIGHUP) in calls, "null control: the signals went out, to the shell"
        for sig in (signal.SIGHUP, signal.SIGCONT, signal.SIGKILL):  # the same check for every signal
            assert ("pid", job, sig) not in calls, sig
            assert ("group", group, sig) not in calls, sig
    finally:
        if alive(job):
            os.kill(job, signal.SIGKILL)
