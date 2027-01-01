"""Guards for lab/cases.py that a run against a real ssh cannot give: how a key at the passphrase prompt is typed.

The measurement behind it is in the comment at PROMPT_SETTLE; the proof that it holds under load is the stress run
(8 `run.py --group login` at once in the container, 10 rounds), which is a measurement, not a test.
"""

import inspect
import re
import shlex
import sys
import time
from pathlib import Path

import cases
import pytest
from server import Lab
from term import Terminal

KEY_AT_PROMPT = re.compile(r'^\s*(t2?)\.send\("\\x(?:1a|03)"')


def key_sends_without_settle(source: str) -> list[str]:
    """The lines that type Ctrl-Z or Ctrl-C and are not directly preceded by `_settle(<same terminal>)`."""
    lines = [ln for ln in source.splitlines() if ln.strip()]
    bad = []
    for i, ln in enumerate(lines):
        m = KEY_AT_PROMPT.match(ln)
        if m and (i == 0 or lines[i - 1].strip() != f"_settle({m.group(1)})"):
            bad.append(ln.strip())
    return bad


def test_every_key_typed_at_the_passphrase_prompt_comes_after_a_settle():
    source = inspect.getsource(cases._login_group)
    sends = [ln for ln in source.splitlines() if KEY_AT_PROMPT.match(ln)]
    assert len(sends) == 2, sends  # null control: the pattern finds both keys, so an empty list below means something
    assert key_sends_without_settle(source) == []


def test_null_control_the_guard_sees_a_key_without_a_settle():
    source = inspect.getsource(cases._login_group).replace("_settle(t)\n", "").replace("_settle(t2)\n", "")
    assert len(key_sends_without_settle(source)) == 2


def test_the_prompt_search_after_ctrl_c_is_not_a_single_look():
    source = inspect.getsource(cases._login_group)
    assert "re.search(LOCAL_PROMPT" not in source
    assert "t2.expect(LOCAL_PROMPT" in source


@pytest.mark.parametrize(
    "text",
    [
        "\rZP$ ~& [backgrounded]\r\nexit\r\r\nConnection to 127.0.0.1 closed.\r\r\n",
        "~& [backgrounded]\r\n\rZP$ exit\r\r\nConnection to 127.0.0.1 closed.\r\r\n",
        "~& [backgrounded]\r\nexit\r\r\nConnection to 127.0.0.1 closed.\r\r\n\rZP$ ",
    ],
)
def test_the_local_prompt_after_background_is_found_wherever_the_background_ssh_writes(text: str):
    """The first two are the texts of two red CI runs (macOS): the prompt was there, but not at the end."""
    assert re.search(cases.PROMPT_ANYWHERE, text)
    # Null control: the same text without the prompt.
    assert not re.search(cases.PROMPT_ANYWHERE, text.replace("ZP$ ", ""))
    assert "t.expect(PROMPT_ANYWHERE, 8)" in inspect.getsource(cases._keys)


def test_settle_waits_for_the_pause_and_keeps_the_text(tmp_path):
    t = Terminal(tmp_path)
    try:
        t.send("echo HELLO\r")
        assert t.expect("HELLO", 5)
        start = time.monotonic()
        cases._settle(t)
        assert time.monotonic() - start >= cases.PROMPT_SETTLE
        assert "HELLO" in t.text()
    finally:
        t.close()


# --- the login cases against a prompt that loses early keys (G2)

STUB_PROMPT = Path(__file__).resolve().parent / "stub_prompt.py"


def _stub_target() -> cases.Target:
    def command(_config: Path) -> str:
        return f"{shlex.quote(sys.executable)} {shlex.quote(str(STUB_PROMPT))}"

    return cases.Target("stub-prompt", command, r"remote-bash# $", 255)


def _run_login_group(tmp_path: Path) -> dict[str, tuple[bool, str]]:
    lab = Lab(tmp_path, tmp_path / "config", tmp_path / "config.locked", "s3cretpass", "lab")
    rec = cases._Recorder("login", None)
    cases._login_group(rec, _stub_target(), lab)
    return {r.case: (r.ok, r.detail) for r in rec.results}


def test_the_login_cases_pass_against_a_prompt_that_loses_early_keys(tmp_path):
    results = _run_login_group(tmp_path)
    assert {name: ok for name, (ok, _) in results.items()} == {
        "passphrase prompt": True,
        "ctrl-z at passphrase": True,
        "fg passphrase login": True,
        "ctrl-c at passphrase leaves loop": True,
    }, results


def test_a_key_sent_at_once_after_the_prompt_is_lost_null_control(tmp_path, monkeypatch):
    monkeypatch.setattr(cases, "PROMPT_SETTLE", 0.0)
    results = _run_login_group(tmp_path)
    assert not results["ctrl-z at passphrase"][0], results
    assert not results["ctrl-c at passphrase leaves loop"][0], results


@pytest.mark.parametrize("which", ["t", "t2"])
def test_each_settle_is_needed(tmp_path, monkeypatch, which):
    real = cases._settle
    skipped = []

    def settle(term):
        # `t` is the terminal of the Ctrl-Z case, `t2` the one of the Ctrl-C case: they are told apart by the order
        skipped.append(1)
        if len(skipped) == (1 if which == "t" else 2):
            return
        real(term)

    monkeypatch.setattr(cases, "_settle", settle)
    results = _run_login_group(tmp_path)
    failed = "ctrl-z at passphrase" if which == "t" else "ctrl-c at passphrase leaves loop"
    assert not results[failed][0], results


# --- a secret that sits on the cut of a detail text (H4)

HIDDEN_TEXT = "s3cretpassphrase1234"


def _terminal_with_text(tmp_path: Path, text: str):
    lab = Lab(tmp_path, tmp_path / "config", tmp_path / "config.locked", HIDDEN_TEXT, "lab")
    t = cases._local(lab)
    t._text = text
    return t


@pytest.mark.parametrize("pad", range(1, 20, 6))
def test_a_passphrase_on_the_cut_of_the_detail_leaves_no_part_of_itself(tmp_path, pad):
    # the window of the last DETAIL_CHARS characters starts `pad` characters inside the passphrase
    after = cases.DETAIL_CHARS - (len(HIDDEN_TEXT) - pad)
    t = _terminal_with_text(tmp_path, "A" * 5 + HIDDEN_TEXT + "B" * after)
    try:
        detail = cases._verdict(False, t, "why")[1]
    finally:
        t.close()
    assert HIDDEN_TEXT[pad:] not in detail, detail
    assert HIDDEN_TEXT[-4:] not in detail, detail


def test_null_control_the_passphrase_inside_the_window_is_replaced(tmp_path):
    t = _terminal_with_text(tmp_path, "A" * 5 + HIDDEN_TEXT + "B" * 10)
    try:
        detail = cases._verdict(False, t, "why")[1]
    finally:
        t.close()
    assert HIDDEN_TEXT not in detail
    assert "PASSPHRASE" in detail


# --- the targets `shld` and `ssh-forced`


def test_target_shld_takes_the_binary_from_shld_bin(tmp_path, monkeypatch):
    binary = tmp_path / "shld"
    binary.write_text("")
    monkeypatch.setenv("SHLD_BIN", str(binary))
    target = cases.lookup_target("shld")
    assert target.sigterm_status == 143
    assert target.force_command is None, "the shell is the bash that the tool starts"
    command = target.command(Path("/x/config"))
    assert command == f"{binary} -F /x/config lab"
    assert cases.REMOTE_COMMAND not in command  # the remote shell is not on the command line
    assert target.prompt == cases.SHLD_PROMPT
    assert (
        re.search(target.prompt, "╰─❯ ") and re.search(target.prompt, "+-1 > ") and not re.search(target.prompt, "P> x")
    )
    forced = cases.lookup_target("shld-forced")  # null control: the old target keeps the ForceCommand
    assert forced.force_command == cases.REMOTE_COMMAND and forced.prompt == cases.PROMPT


def test_target_shld_defaults_to_the_debug_build_of_this_repository(monkeypatch):
    monkeypatch.delenv("SHLD_BIN", raising=False)
    assert cases.shld_binary() == Path(cases.__file__).resolve().parent.parent / "target" / "debug" / "shld"


def test_target_shld_without_a_binary_is_a_clear_error_not_a_red_case(tmp_path, monkeypatch):
    monkeypatch.setenv("SHLD_BIN", str(tmp_path / "missing"))
    with pytest.raises(ValueError, match="not a file"):
        cases.lookup_target("shld")


def test_target_ssh_forced_is_plain_ssh_with_the_forced_remote_shell():
    target = cases.lookup_target("ssh-forced")
    assert target.sigterm_status == 255
    assert target.force_command == cases.REMOTE_COMMAND
    assert target.command(Path("/x/config")) == "ssh -F /x/config -t lab"


def test_null_control_the_targets_without_force_command_still_carry_the_remote_shell_on_the_command_line():
    plain = cases.lookup_target("ssh")
    assert plain.force_command is None
    assert shlex.quote(cases.REMOTE_COMMAND) in plain.command(Path("/x/config"))
    assert cases.lookup_target("fault:none").force_command is None
