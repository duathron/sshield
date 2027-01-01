"""Classify a change as LIGHT or HIGH from the files it touches (dev tool, stdlib only).

Usage: python3 -I scripts/tier.py BASE [--declared LEVEL | --declared-from-env NAME]
Prints LIGHT or HIGH on line 1, then one line per HIGH-triggering file with the reason.
Default is HIGH: a change is LIGHT only if every changed file matches LIGHT_RULES.
Exit 0 on success, 2 if git fails or the arguments are wrong, 3 if the change was declared LIGHT but is HIGH.
--declared LIGHT: the author claims LIGHT. --declared-from-env NAME: take the claim from the line
`Tier: LIGHT` (exact) in the text of environment variable NAME (the PR body). No such line = no claim.
CI runs the BASE branch's copy of this file with `python3 -I -`, so a PR cannot change the rules by changing this file.

PROJECT TODO (sshield): adapt the two lists below to your damage paths.
  - HIGH_OVERRIDES: add every path that moves/deletes user data, handles credentials, starts
    subprocesses, uses the network, or deploys/publishes (for example "src/sshield/store.py").
  - LIGHT_RULES: a project adds LIGHT paths by owner decision only, one test row each
    (see PROJECT HOOK below).
"""

import os
import re
import subprocess
import sys
from fnmatch import fnmatchcase

# LIGHT list: (glob, why it is safe). Exactly two entries. Everything else is HIGH, on purpose:
#   - README.md and other markdown are read by agents (prompt injection),
#   - the PR template holds the Tier and threat-model fields,
#   - a test module can end the pytest process with exit code 0 and zero tests (os._exit(0)), so a
#     hollowed test file would keep CI green for every later PR; test_tier.py holds the classifier guards.
# Glob form (see _light_match): the path is split on `/`; each segment is matched with stdlib
# fnmatch.fnmatchcase (so `*` never crosses `/`), and a segment `**` stands for one or more directories.
#
# PROJECT HOOK (sshield): a project adds LIGHT paths by owner decision, one test row each in
# tests/test_tier.py. Typical: a pure-logic src module that only computes and touches no data,
# credentials, subprocess or network (for example "src/sshield/parse.py"), or docs/ if nothing loads it.
LIGHT_RULES: tuple[tuple[str, str], ...] = (
    ("CHANGELOG.md", "changelog"),
    ("LICENSE", "license"),
)
# Checked first, against the lowercased path (fail-safe on case-insensitive file systems):
# these never count as LIGHT even if a LIGHT rule would match. Patterns are lowercase.
HIGH_OVERRIDES: tuple[tuple[str, str], ...] = (
    ("claude.md", "agent instructions"),
    ("agents.md", "agent instructions"),
    ("contributing.md", "process rules"),
    ("security.md", "security policy"),
    ("*/claude.md", "agent instructions"),
    ("*/agents.md", "agent instructions"),
    ("gemini.md", "agent instructions"),
    ("*/gemini.md", "agent instructions"),
    ("*/.claude/*", "steers Claude Code (nested)"),
    (".claude/*", "steers Claude Code (commands, agents, skills, hooks, settings)"),
    ("skills/*", "skills steer agents"),
    ("*/skills/*", "skills steer agents"),
    (".github/*instructions*", "agent instructions (Copilot and similar)"),
    ("conftest.py", "runs code at test time"),
    ("*/conftest.py", "runs code at test time"),
    ("features.json", "status flips only on a passing smoke test"),
)
HIGH_DEFAULT = "not on the LIGHT list"
HIGH_SPECIAL = "symlink or submodule"
SPECIAL_MODES = frozenset({"120000", "160000"})


HIGH_ODD_PATH = "absolute path or '..' segment"


def _segments_match(patterns: list[str], parts: list[str]) -> bool:
    if not patterns:
        return not parts
    head, rest = patterns[0], patterns[1:]
    if head == "**":
        return any(_segments_match(rest, parts[n:]) for n in range(1, len(parts) + 1))
    return bool(parts) and fnmatchcase(parts[0], head) and _segments_match(rest, parts[1:])


def _light_match(pattern: str, path: str) -> bool:
    return _segments_match(pattern.split("/"), path.split("/"))


def high_reason(path: str, special: bool = False) -> str | None:
    """The single decision: why `path` is HIGH, or None if it is LIGHT."""
    if special:
        return HIGH_SPECIAL
    if path.startswith("/") or ".." in path.split("/"):
        return HIGH_ODD_PATH
    lowered = path.lower()
    for pattern, reason in HIGH_OVERRIDES:
        if fnmatchcase(lowered, pattern):
            return reason
    if any(_light_match(pattern, path) for pattern, _ in LIGHT_RULES):
        return None
    return HIGH_DEFAULT


def classify(paths: list[str], special: frozenset[str] = frozenset()) -> tuple[str, list[tuple[str, str]]]:
    """Return ("LIGHT" | "HIGH", [(path, reason), ...]) listing only HIGH-triggering paths.

    `special` holds paths whose mode is a symlink or submodule on either side of the diff.
    """
    high = [(p, why) for p in paths if (why := high_reason(p, p in special)) is not None]
    return ("HIGH" if high else "LIGHT"), high


def _git(*args: str) -> str:
    return subprocess.run(
        ["git", "-c", "core.fsmonitor=false", *args],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="surrogateescape",
        timeout=60,
    ).stdout


def resolve_base(base: str) -> str:
    """Resolve BASE to a commit sha; refuses option-like input."""
    if base.startswith("-"):
        raise ValueError(f"BASE must not start with '-': {base!r}")
    return _git("rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}").strip()


def changed(base: str) -> tuple[list[str], frozenset[str]]:
    """Changed paths (old and new side, no rename detection) and the symlink/submodule ones."""
    sha = resolve_base(base)
    tokens = _git("diff", "--raw", "-z", "--no-renames", f"{sha}...HEAD").split("\0")
    paths: list[str] = []
    special: set[str] = set()
    for meta, path in zip(tokens[0::2], tokens[1::2], strict=False):
        modes = meta.lstrip(":").split(" ")[:2]
        paths.append(path)
        if SPECIAL_MODES.intersection(modes):
            special.add(path)
    return paths, frozenset(special)


def _escape_one(ch: str) -> str:
    code = ord(ch)
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


# Every C0 and C1 control character (and DEL) plus the two Unicode line separators.
_CONTROL = re.compile("[\\x00-\\x1f\\x7f-\\x9f\\u2028\\u2029]")


def _printable(path: str) -> str:
    """Make a path safe to print: no line break or control character (a CI log acts on lines that start
    with `::`), and undecodable bytes (surrogates) are escaped so printing cannot raise."""
    text = path.encode("utf-8", "backslashreplace").decode("utf-8")
    text = _CONTROL.sub(lambda m: _escape_one(m.group()), text)
    # The runner also reads `::command::` at the start of a line (after white space) and `##[command]` anywhere.
    lead = len(text) - len(text.lstrip())
    if text[lead:].startswith("::"):
        text = text[: lead + 1] + _escape_one(":") + text[lead + 2 :]
    return text.replace("##[", "##" + _escape_one("["))


DECLARED_LINE = re.compile(r"^Tier: (LIGHT|HIGH)[ \t\r]*$", re.MULTILINE)


def declared_tier(text: str) -> str | None:
    """The tier an author declared with an exact `Tier: LIGHT|HIGH` line; LIGHT wins if both appear."""
    found = set(DECLARED_LINE.findall(text))
    if "LIGHT" in found:
        return "LIGHT"
    return "HIGH" if found else None


def mismatch(level: str, declared: str | None) -> bool:
    """True when the author declared LIGHT but the paths say HIGH."""
    return declared == "LIGHT" and level == "HIGH"


def main(argv: list[str]) -> int:
    declared: str | None = None
    args = list(argv)
    usage = "usage: tier.py BASE [--declared LIGHT|HIGH | --declared-from-env NAME]"
    if len(args) == 3 and args[1] == "--declared" and args[2] in {"LIGHT", "HIGH"}:
        declared = args[2]
    elif len(args) == 3 and args[1] == "--declared-from-env":
        declared = declared_tier(os.environ.get(args[2], ""))
    elif len(args) != 1:
        print(usage, file=sys.stderr)
        return 2
    try:
        paths, special = changed(args[0])
    except (subprocess.SubprocessError, OSError, ValueError) as exc:
        detail = getattr(exc, "stderr", None) or str(exc)
        print(f"tier.py: git failed: {detail}".rstrip(), file=sys.stderr)
        return 2
    level, high = classify(paths, special)
    print(level)
    for path, reason in high:
        print(f"{_printable(path)}  ({reason})")
    if mismatch(level, declared):
        print("tier.py: declared Tier: LIGHT but the changed files are HIGH", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
