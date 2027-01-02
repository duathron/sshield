"""The record with the marks of the real shell: the commands of the timeline, `shsu` and `shsu` in `shsu`, what the
terminal shows, and the secrets on a command line. The real tool, the real `bash` of the host (5.2 in the lab
container, 3.2 on a Mac; `SHLD_RC_IMAGE` is for the tests of `test_marks.py`, which own their host), the real `sudo` in
the container and a stand-in for it on a Mac.
"""

from __future__ import annotations

import os
import re
import shutil
import sys
from pathlib import Path

import pytest
from test_handshake_lab import WAIT_REAL
from test_rc import open_up
from test_record import find_secret, read_events, seal_of, the_session
from test_session import Session, _path_with_stub, shld
from test_shsu import LAB, Run, clean, session

pytestmark = pytest.mark.timeout(90)

HIDDEN = "[hidden: leading space]"
STATUS = re.compile(rb"shld  lab  case default  [^\r]*\r\n")


def cmds(events: list[dict]) -> list[dict]:
    """The commands of the test; the harness checks `type -P sudo` itself on a Mac, which is a command like any."""
    return [e for e in events if e["type"] == "cmd" and e["text"] != "type -P sudo"]


def typed_commands(r) -> None:
    """Commands in the login shell, in `shsu` and in `shsu` in `shsu`; a failing one and one that changes the folder."""
    r.say("echo one")
    r.say("false")
    r.say("cd /usr")
    r.say("pwd")
    r.into("shsu", password=None)
    r.say("echo two")
    r.into("shsu", password=None)
    r.say("echo three")
    r.out_of()
    r.say("echo four")
    r.out_of()
    r.say("echo five")


# What each typed command must come out as: (text, status, level, folder it was started in). The commands that end a
# shell (`exit`) have no status: the shell is gone before it could say. `shsu` ends when its shell does.
EXPECTED = [
    ("echo one", 0, 0, None),
    ("false", 1, 0, None),
    ("cd /usr", 0, 0, None),
    ("pwd", 0, 0, "/usr"),
    ("echo two", 0, 1, "/usr"),
    ("echo three", 0, 2, "/usr"),
    ("exit", None, 2, "/usr"),
    ("shsu", 0, 1, "/usr"),
    ("echo four", 0, 1, "/usr"),
    ("exit", None, 1, "/usr"),
    ("shsu", 0, 0, "/usr"),
    ("echo five", 0, 0, "/usr"),
]


def test_each_typed_command_is_one_cmd_with_its_text_status_folder_and_level(tmp_path: Path):
    with session(tmp_path, sudo="nopasswd") as r:
        typed_commands(r)
    directory = the_session(tmp_path / "run")
    events = read_events(directory)
    found = cmds(events)
    got = [(c["text"], c["status"], c["level"], c["cwd"]) for c in found[: len(EXPECTED)]]
    for (text, status, level, folder), (g_text, g_status, g_level, g_folder) in zip(EXPECTED, got, strict=True):
        # `exit` ends its shell before the history takes the line: bash 3.2 (a Mac) has no text for it
        assert (g_text, g_status, g_level) == (text, status, level) or (
            text == "exit" and (g_text, g_status, g_level) == (None, status, level)
        ), got
        assert folder is None or g_folder == folder, got
    numbers = [c["nr"] for c in cmds(events)]
    assert numbers == sorted(numbers) and len(set(numbers)) == len(numbers)
    assert {c["text_source"] for c in found} <= {"history", "none"}, {c["text_source"] for c in found}
    # the start of a command is the mark `C` (bash 4.4 and up) or, with the mark `T` below that, the time of the Enter
    assert {c["start_source"] for c in found} <= {"mark", "enter"}, [(c["text"], c["start_source"]) for c in found]
    # the record holds only the commands of the session, and the folder of the first ones is the home of the user
    assert found[0]["cwd"] and found[0]["cwd"] == found[1]["cwd"] != "/usr"
    assert not [e["text"] for e in events if e["type"] == "warn"], "a normal session has no warning"
    end = next(e for e in events if e["type"] == "end")
    assert end["timeline"] == {"state": "full"} and end["commands"] >= len(found)
    seal_of(directory)


def test_null_control_a_wrong_expectation_is_seen(tmp_path: Path):
    with session(tmp_path, sudo="nopasswd") as r:
        r.say("echo one")
        r.say("false")
    found = cmds(read_events(the_session(tmp_path / "run")))
    assert [(c["text"], c["status"]) for c in found[:2]] == [("echo one", 0), ("false", 1)]
    assert [(c["text"], c["status"]) for c in found[:2]] != [("echo one", 0), ("false", 0)]


def screen(tmp_path: Path, *options: str) -> str:
    """What the terminal showed for the same commands, without the line of the tool before the session."""
    with session(tmp_path, *options, sudo="nopasswd") as r:
        typed_commands(r)
        seen = r.seen()
    return clean(STATUS.sub(b"", seen, count=1)).replace(str(tmp_path), "TMP")


def test_nothing_of_a_valid_mark_is_on_the_screen_and_the_record_does_not_change_the_screen(tmp_path: Path):
    with_record = screen(tmp_path / "a")
    without = screen(tmp_path / "b", "--no-record")
    at = next((i for i, (a, b) in enumerate(zip(with_record, without, strict=False)) if a != b), None)
    assert with_record == without, (
        at,
        with_record[at - 40 : at + 40] if at else "",
        without[at - 40 : at + 40] if at else "",
    )
    assert "133;" not in with_record and "7711;" not in with_record
    # null control: the marks are in the record (the bytes of the host, unchanged) and the screen text is not empty
    raw = (the_session(tmp_path / "a" / "run") / "stream.raw").read_bytes()
    # `T` instead of `C` below bash 4.4
    assert b"\x1b]133;A;" in raw and (b"\x1b]133;C;" in raw or b"\x1b]133;T;" in raw) and b"\x1b]7711;" in raw
    assert "echo five" in with_record and "five" in with_record


def test_a_secret_on_a_command_line_is_redacted_in_the_text_and_a_hidden_command_has_no_text(tmp_path: Path):
    password, token = "hunter2-Xq9", "tok-3f8A1c"
    with session(tmp_path, sudo="nopasswd") as r:
        r.say(f"mysql -p{password} -e 'select 1'")
        r.say(f" export TOKEN={token}")
        r.say("echo after")
    directory = the_session(tmp_path / "run")
    found = cmds(read_events(directory))
    by_text = {c["text"]: c for c in found}
    mysql = next(c for c in found if c["text"] and c["text"].startswith("mysql"))
    assert password not in mysql["text"] and "[redacted:" in mysql["text"], mysql
    assert mysql["status"] == 127 or mysql["status"] is not None
    assert "echo after" in by_text
    hidden = found[1]
    # no text at all when the history of the host does not keep a line with a leading space, else the fixed words
    assert hidden["text"] in (None, HIDDEN), hidden
    assert token not in str(found)
    events_file = (directory / "events.jsonl").read_bytes()
    assert password.encode() not in events_file and token.encode() not in events_file
    # the stream is what the terminal showed: the typed text is in it (the tool records the output, not the keys)
    raw = (directory / "stream.raw").read_bytes()
    assert password.encode() in raw and token.encode() in raw
    # null control: the scan finds them there
    assert find_secret(password.encode(), [directory / "stream.raw"]) and find_secret(token.encode(), [directory])


# --- the marks of other versions of bash (by hand, on a Mac with docker: `SHLD_RC_IMAGE=bash:4.2 ...`)

IMAGE = os.environ.get("SHLD_RC_IMAGE")
SHIM = """#!{python}
import os, sys
out = [{docker!r}, "run", "--rm", "--init", "--network", "none", "-w", os.getcwd()]
out.append("-it" if os.isatty(0) else "-i")
for path in ("/private/tmp", "/tmp", "/Volumes"):
    if os.path.isdir(path):
        out += ["-v", path + ":" + path]
for name, value in os.environ.items():
    if name != "PATH":  # the path of the Mac is no path in the image
        out += ["-e", name + "=" + value]
os.execv({docker!r}, out + [{image!r}, "bash", *sys.argv[1:]])
"""


@pytest.mark.skipif(not IMAGE or LAB, reason="by hand on a Mac with docker: SHLD_RC_IMAGE=bash:4.2 (or 4.4, 5.0, ...)")
def test_the_marks_of_a_bash_of_an_image_and_the_reader_agree_also_for_a_long_session(tmp_path: Path):
    shim = tmp_path / "shim"
    shim.mkdir()
    (shim / "bash").write_text(SHIM.format(python=sys.executable, image=IMAGE, docker=shutil.which("docker")))
    (shim / "bash").chmod(0o755)
    run = tmp_path / "run"
    run.mkdir()
    open_up(run)
    home = run / "home"
    home.mkdir()
    env = {"HISTFILE": str(run / "history"), "HOME": str(home), "PATH": f"{shim}:/usr/bin:/bin"}
    tool = {
        "PATH": _path_with_stub(run),
        "STUB_HOST": "exec",
        "STUB_HOST_ENV": "\n".join(f"{k}={v}" for k, v in env.items()),
    }
    argv = [shld(), "-F", str(run / "config"), "lab"]
    with Session(run, "exit", 0, argv=argv, env_extra=tool, rows=40, cols=120) as s:
        r = Run(s, run, run / "sudo.log", "me", home)
        assert r.prompt(WAIT_REAL), s.received
        assert r.value("$BASH_VERSION").startswith(IMAGE.split(":")[1]), "the host is not the bash of the image"
        for line in ("echo one", "false", "cd /usr", "pwd", " export TOKEN=hidden", "echo five"):
            r.say(line)
        seen = r.seen()
        r.type(b"exit\r")
        s.status(5)
    events = read_events(the_session(run))
    found = cmds(events)
    assert [(c["text"], c["status"]) for c in found[1:5]] == [("echo one", 0), ("false", 1), ("cd /usr", 0), ("pwd", 0)]
    assert found[4]["cwd"] == "/usr" and found[-1]["text"] in ("exit", None)
    assert not [e["text"] for e in events if e["type"] == "warn"], "a normal session has no warning"
    assert b"133;" not in STATUS.sub(b"", seen) and b"7711;" not in seen
    assert next(e for e in events if e["type"] == "end")["timeline"] == {"state": "full"}


def test_shsu_with_a_password_and_the_shell_ended_by_ctrl_d_is_full_and_the_password_is_no_line(tmp_path: Path):
    """The Enter of the password is typed while `shsu` runs, and the new shell starts with a clean prompt: it must not
    count as a line typed ahead there. Ctrl-D ends the new shell, the next prompt is the old one."""
    with session(tmp_path) as r:
        r.say("echo one")
        r.into("shsu")
        r.say("echo two")
        r.type(b"\x04")
        assert r.prompt(15), r.s.received[r.s.mark :]
        r.say("echo three")
    events = read_events(the_session(tmp_path / "run"))
    found = cmds(events)
    said = [c["text"] for c in found if c["text"] and c["text"].startswith("echo")]
    assert said == ["echo one", "echo two", "echo three"], said
    end = next(e for e in events if e["type"] == "end")
    assert end["timeline"] == {"state": "full"}, (end, [(c["text"], c["level"]) for c in found])


@pytest.mark.skipif(not LAB, reason="needs the bash 5.2 of the lab container: bracketed paste, a real sudo")
def test_lines_pasted_in_one_go_into_shsu_are_a_command_each_of_the_new_shell(tmp_path: Path):
    """Bash 5.1 and later: the lines of a paste run one after the other with no prompt between them. In the shell of
    `shsu` as in the login shell each is a command of its own, with its text; only the last has a status."""
    with session(tmp_path) as r:
        r.into("shsu")
        r.type(b"\x1b[200~echo sp-1\necho sp-2\necho sp-3\x1b[201~\r")
        assert r.prompt(15), r.s.received[r.s.mark :]
        r.say("echo sp-typed")
        r.out_of()
        r.say("echo sp-after")
    events = read_events(the_session(tmp_path / "run"))
    found = [
        (c["text"], c["status"], c["level"]) for c in cmds(events) if c["text"] and c["text"].startswith("echo sp")
    ]
    assert found == [
        ("echo sp-1", None, 1),
        ("echo sp-2", None, 1),
        ("echo sp-3", 0, 1),
        ("echo sp-typed", 0, 1),
        ("echo sp-after", 0, 0),
    ], found
    end = next(e for e in events if e["type"] == "end")
    assert end["timeline"] == {"state": "full"}, (end, [(c["text"], c["level"]) for c in cmds(events)])
    assert not [e["text"] for e in events if e["type"] == "warn"]
