"""Guards for lab/cases.py that a run against a real ssh cannot give: how a key at the passphrase prompt is typed.

The measurement behind it is in the comment at PROMPT_SETTLE; the proof that it holds under load is the stress run
(8 `run.py --group login` at once in the container, 10 rounds), which is a measurement, not a test.
"""

import inspect
import re
import time

import cases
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
