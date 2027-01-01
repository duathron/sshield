"""The marks of the shells of one session: the login shell names no shell (an empty field), a shell of `shsu` names
the `B2` of its own request, and `shsu` in `shsu` has its own. The real tool against a host, as in test_shsu.py (a
stand-in for `sudo` on a Mac, the real one in the lab container).

Null controls (run by hand, see the report): a rc that writes a fixed value, or none, into the field turns these tests
red.
"""

from __future__ import annotations

import re
import time
from pathlib import Path

import pytest
from test_record import the_session
from test_shsu import _host_name, session  # noqa: F401  (`_host_name` is an autouse fixture of that module)

pytestmark = pytest.mark.timeout(90)

MARK = re.compile(rb"\x1b\]133;([A-Z]);([0-9a-f]{32});([0-9a-f]*);([^\x07\x1b]*)\x07")
B2 = re.compile(r"__shld_sub=([0-9a-f]{32})")


def stream(r) -> bytes:
    """What the host sent, with its marks: the tool takes the valid marks out of what the terminal gets, the record
    (`stream.raw`) holds them. Taken once the record has written what it held (it waits 250 ms for more)."""
    path = the_session(r.dir) / "stream.raw"
    last, end = -1, time.monotonic() + 10
    while time.monotonic() < end:
        size = path.stat().st_size if path.exists() else 0
        if size == last:
            break
        last = size
        time.sleep(0.4)
    return path.read_bytes()


def marks(data: bytes) -> list[tuple[str, bytes, bytes]]:
    """(kind, M, shell) of each mark of the terminal output, in order."""
    return [(m.group(1).decode(), m.group(2), m.group(3)) for m in MARK.finditer(data)]


def requests(r) -> list[str]:
    """The `B2` of each request, in order, as the call to `sudo` had it in its text for the shell."""
    text = r.sudo_log() if r.log.exists() else ""
    return list(dict.fromkeys(B2.findall(text)))


def test_the_login_shell_names_no_shell_and_each_shell_of_shsu_its_own_request(tmp_path: Path):
    with session(tmp_path, sudo="nopasswd") as r:
        r.say("echo login")
        a = len(stream(r))
        r.into(password=None)
        r.say("echo second")
        b = len(stream(r))
        r.into("shsu", password=None)  # `shsu` in `shsu`
        r.say("echo third")
        c = len(stream(r))
        r.out_of()
        r.say("echo back in the second")
        d = len(stream(r))
        r.out_of()
        r.say("echo back in the login shell")
        seen = stream(r)
        ids = requests(r)
        assert len(ids) == 2 and ids[0] != ids[1], ids
        first, second = (i.encode() for i in ids)
        m = marks(seen)
        assert {kind for kind, _, _ in m} >= {"D", "A", "B"}, m
        assert len({mark for _, mark, _ in m}) == 1  # one `M` for all of them
        # The login shell up to its `shsu`; then the shell of the first request; then of the second; then back. The
        # mark `C` of the command that starts or ends a shell (`shsu`, `exit`) still comes from the shell before.
        for lo, hi, want in ((0, a, b""), (a, b, first), (b, c, second), (c, d, first), (d, len(seen), b"")):
            found = marks(seen[lo:hi])
            if found and found[0][0] == "C" and lo:
                found = found[1:]
            shells = {s for _, _, s in found}
            assert shells == {want}, (lo, hi, shells, want)
        # Null control: the three differ from each other (a fixed or a missing value would make them equal).
        assert first != second and first != b"" and second != b""


@pytest.mark.parametrize("value", ["1", "abc", "A" * 32, "0" * 31, "0" * 33, "g" * 32])
def test_a_value_of_the_host_that_is_not_32_hex_digits_does_not_make_a_second_shell(tmp_path: Path, value: str):
    with session(tmp_path, sudo="nopasswd", host_env={"__shld_sub": value}) as r:
        r.say("echo a")
        shells = {s for _, _, s in marks(stream(r))}
        assert shells == {b""}, (value, shells)
        assert marks(stream(r)), "no marks at all"
        # `UP` came: the tool treats the shell as the first one.
        assert r.say("echo ${__shld_sub-gone}").count("gone") >= 1


def test_null_control_a_value_of_32_hex_digits_does_make_a_second_shell_that_names_it(tmp_path: Path):
    word = "0123456789abcdef" * 2
    with session(tmp_path, sudo="nopasswd", host_env={"__shld_sub": word}) as r:
        shells = {s for _, _, s in marks(stream(r))}
        assert shells == {word.encode()}, shells
