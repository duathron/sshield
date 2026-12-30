"""Tests for the terminal driver `term.Terminal`. No ssh: a local zsh in a PTY is enough."""

import os
import subprocess

import pytest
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
    out = subprocess.run(["ps", "-axo", "pid=,command="], capture_output=True, text=True, timeout=10, check=True).stdout
    (job,) = [int(ln.split()[0]) for ln in out.splitlines() if ln.split(None, 1)[1:] == ["sleep 304"]]
    assert alive(job)
    term.close()
    assert wait_for(lambda: not alive(job)), "a process in its own session survived close()"
