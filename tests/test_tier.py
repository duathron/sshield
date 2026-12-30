"""Tests for scripts/tier.py (pure classify() plus the git path on a tiny temp repo).

When you add LIGHT_RULES / HIGH_OVERRIDES entries in scripts/tier.py, add one test per entry here.
"""

import importlib.util
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("tier", ROOT / "scripts" / "tier.py")
tier = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tier)


@pytest.mark.parametrize(
    "path",
    [
        "CHANGELOG.md",
        "LICENSE",
    ],
)
def test_light_rule(path):
    assert tier.classify([path]) == ("LIGHT", [])


def test_default_light_list_is_exactly_two_names():
    assert [glob for glob, _ in tier.LIGHT_RULES] == ["CHANGELOG.md", "LICENSE"]


def test_unknown_new_file_is_high():
    level, why = tier.classify(["brand_new_thing.txt"])
    assert level == "HIGH"
    assert [p for p, _ in why] == ["brand_new_thing.txt"]


def test_src_module_is_high_by_default():
    assert tier.classify(["src/sshield/core.py"])[0] == "HIGH"


def test_mixed_lists_only_the_high_file():
    level, why = tier.classify(["CHANGELOG.md", "src/sshield/core.py", "LICENSE"])
    assert level == "HIGH"
    assert [p for p, _ in why] == ["src/sshield/core.py"]
    assert all(reason for _, reason in why)


def test_empty_is_light():
    assert tier.classify([]) == ("LIGHT", [])


@pytest.fixture
def _git_env(monkeypatch):
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", "/dev/null")


def git(repo, *args):
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        timeout=30,
    )


def make_repo(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "README.md").write_text("a")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    git(repo, "checkout", "-q", "-b", "side")
    return repo


def test_main_git_path_high(tmp_path, monkeypatch, capsys, _git_env):
    repo = make_repo(tmp_path)
    (repo / "CHANGELOG.md").write_text("b")
    (repo / "x.py").write_text("print(1)")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "change")
    monkeypatch.chdir(repo)
    assert tier.main(["main"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "HIGH"
    assert len(lines) == 2 and lines[1].startswith("x.py  (")


def test_main_git_path_light(tmp_path, monkeypatch, capsys, _git_env):
    repo = make_repo(tmp_path)
    (repo / "CHANGELOG.md").write_text("b")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "change")
    monkeypatch.chdir(repo)
    assert tier.main(["main"]) == 0
    assert capsys.readouterr().out.splitlines() == ["LIGHT"]


def commit_all(repo, msg="change"):
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", msg)


def test_rename_lists_old_high_path(tmp_path, monkeypatch, capsys, _git_env):
    repo = make_repo(tmp_path)
    (repo / "src" / "sshield").mkdir(parents=True)
    (repo / "src" / "sshield" / "core.py").write_text("x = 1\n" * 20)
    git(repo, "checkout", "-q", "main")
    commit_all(repo, "add datafs")
    git(repo, "checkout", "-q", "-b", "ren")
    git(repo, "mv", "src/sshield/core.py", "notes.md")
    commit_all(repo, "rename")
    monkeypatch.chdir(repo)
    assert tier.main(["main"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "HIGH"
    assert any(line.startswith("src/sshield/core.py  (") for line in lines[1:])


def test_delete_only_high_file(tmp_path, monkeypatch, capsys, _git_env):
    repo = make_repo(tmp_path)
    (repo / "x.py").write_text("print(1)")
    git(repo, "checkout", "-q", "main")
    commit_all(repo, "add x")
    git(repo, "checkout", "-q", "-b", "del")
    git(repo, "rm", "-q", "x.py")
    commit_all(repo, "delete")
    monkeypatch.chdir(repo)
    assert tier.main(["main"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "HIGH"
    assert lines[1].startswith("x.py  (")


def test_non_ascii_name_is_not_quoted(tmp_path, monkeypatch, capsys, _git_env):
    repo = make_repo(tmp_path)
    (repo / "tests").mkdir()
    (repo / "tests" / ("test_" + chr(0xE4) + ".py")).write_text("a")
    commit_all(repo)
    monkeypatch.chdir(repo)
    assert tier.main(["main"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "HIGH"
    assert lines[1] == "tests/test_" + chr(0xE4) + ".py  (not on the LIGHT list)"


@pytest.mark.parametrize(
    "path",
    [
        "CLAUDE.md",
        "AGENTS.md",
        "CONTRIBUTING.md",
        "sub/CLAUDE.md",
        "sub/dir/AGENTS.md",
        "tests/conftest.py",
        "features.json",
    ],
)
def test_agent_docs_are_high(path):
    level, why = tier.classify([path])
    assert level == "HIGH"
    assert [p for p, _ in why] == [path]


@pytest.mark.parametrize("path", ["claude.MD", "Tests/conftest.PY", "Features.JSON"])
def test_overrides_ignore_case(path):
    assert tier.classify([path])[0] == "HIGH"


def test_docs_are_high_unless_the_project_adds_them():
    assert tier.classify(["docs/notes.md"])[0] == "HIGH"


def test_option_injection_via_base_is_refused(tmp_path, monkeypatch, capsys, _git_env):
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    assert tier.main(["--output=" + str(tmp_path / "pwn")]) == 2
    cap = capsys.readouterr()
    assert cap.out == ""
    assert cap.err.strip()
    assert list(tmp_path.glob("pwn*")) == []


def test_symlink_change_is_high(tmp_path, monkeypatch, capsys, _git_env):
    repo = make_repo(tmp_path)
    (repo / "notes.md").symlink_to("src/sshield/x.py")
    commit_all(repo)
    monkeypatch.chdir(repo)
    assert tier.main(["main"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "HIGH"
    assert lines[1] == "notes.md  (symlink or submodule)"


def test_non_utf8_name_does_not_raise(tmp_path, monkeypatch, capsys, _git_env):
    repo = make_repo(tmp_path)
    (repo / "blob.txt").write_text("a")
    sha = git(repo, "hash-object", "-w", "blob.txt").stdout.decode().strip()
    name = b"src/\xff.py"
    git(repo, "update-index", "--add", "--cacheinfo", b"100644," + sha.encode() + b"," + name)
    git(repo, "commit", "-q", "-m", "odd")
    monkeypatch.chdir(repo)
    assert tier.main(["main"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0] == "HIGH"
    assert out[1].endswith("  (not on the LIGHT list)")


def _high_lines(tmp_path, monkeypatch, capsys, name: str) -> list[str]:
    repo = make_repo(tmp_path)
    (repo / name).parent.mkdir(parents=True, exist_ok=True)
    (repo / name).write_text("a")
    commit_all(repo)
    monkeypatch.chdir(repo)
    assert tier.main(["main"]) == 0
    return capsys.readouterr().out.split("\n")


def test_newline_in_a_name_cannot_start_a_workflow_command(tmp_path, monkeypatch, capsys, _git_env):
    """The CI step pipes this output to the runner, which acts on lines that start with `::`."""
    lines = _high_lines(tmp_path, monkeypatch, capsys, "x\n::error title=pwned::fake\n::add-mask::main")
    assert lines[0] == "HIGH"
    assert len(lines) == 3 and lines[2] == ""  # HIGH, one line for the file, the end of the last line
    assert lines[1].startswith("x\\x0a::error title=pwned::fake\\x0a::add-mask::main  (")
    assert not [ln for ln in lines if ln.startswith("::")]


@pytest.mark.parametrize(
    "name",
    ["::error::fake", "  ::error::fake", "::add-mask::main", "a/##[add-mask]main", "##[error]x", "x ##[group]y"],
)
def test_a_name_cannot_be_read_as_a_workflow_command_without_a_control_character(
    tmp_path, monkeypatch, capsys, _git_env, name
):
    lines = _high_lines(tmp_path, monkeypatch, capsys, name)
    shown = lines[1]
    assert "(not on the LIGHT list)" in shown
    assert not shown.lstrip().startswith("::"), shown
    assert "##[" not in shown, shown


def test_null_control_names_with_a_single_colon_or_a_bracket_stay_as_they_are():
    for text in ("a:b.py", ":x", "dir/::x", "a#b[1].py", "#[x]"):
        assert tier._printable(text) == text


def test_null_control_a_plain_name_is_printed_as_it_is(tmp_path, monkeypatch, capsys, _git_env):
    """The escape must not touch a normal name, so the rows around it are about control characters only."""
    lines = _high_lines(tmp_path, monkeypatch, capsys, "plain-name.txt")
    assert lines[1] == "plain-name.txt  (not on the LIGHT list)"


CONTROL_CHARS = [*map(chr, range(0x20)), chr(0x7F), *map(chr, range(0x80, 0xA0)), "\u2028", "\u2029"]


@pytest.mark.parametrize("char", CONTROL_CHARS, ids=lambda c: f"U+{ord(c):04X}")
def test_every_control_character_is_escaped(char):
    out = tier._printable(f"a{char}b")
    assert out.startswith("a") and out.endswith("b") and len(out) > 3
    assert char not in out
    assert out.isprintable()


def test_null_control_text_that_must_stay_is_not_escaped():
    for text in ("plain.py", "dir/sub file.py", "t\u00e4st.py", "\u20ac.txt", "a\\b"):
        assert tier._printable(text) == text


def test_main_bad_base_exits_2(tmp_path, monkeypatch, capsys, _git_env):
    repo = make_repo(tmp_path)
    monkeypatch.chdir(repo)
    assert tier.main(["no-such-ref"]) == 2
    cap = capsys.readouterr()
    assert cap.out == ""
    assert cap.err.strip()


@pytest.mark.parametrize(
    "path",
    [
        ".claude/commands/x.md",
        ".claude/agents/a.md",
        ".claude/skills/s/SKILL.md",
        ".claude/settings.json",
        "skills/s/SKILL.md",
        "sub/skills/s/SKILL.md",
        ".github/copilot-instructions.md",
        ".github/instructions/py.instructions.md",
        "GEMINI.md",
        "sub/GEMINI.md",
    ],
)
def test_agent_steering_files_are_high_even_as_markdown(path):
    level, why = tier.classify([path])
    assert level == "HIGH"
    assert [p for p, _ in why] == [path]
    assert why[0][1] != tier.HIGH_DEFAULT  # caught by an override, not by the default


def test_docs_lookalikes_are_high():
    assert tier.classify(["docs/skills-overview.md", "docs/claude-notes.md"])[0] == "HIGH"


MUST_BE_HIGH = [
    "src/sshield/prompt.md",
    "prompts/system.md",
    "commands/x.md",
    "agents/x.md",
    "CLAUDE.local.md",
    "AGENT.md",
    "notes.md",
    "docs/../AGENTS.md",
    "docs/sub/deep.md",
    "docs/prompt.md",
    "docs/SKILL.md",
    "docs/guide.md",
    "docs/agent.md",
    "docs/copilot-instructions.md",
    "tests/fixtures/prompt.md",
    "tests/data/x.txt",
    "tests/conftest.py",
    "tests/helper.py",
    "tests/test_dir/data.py",
    "tests/__init__.py",
    "tests/.claude/commands/x.md",
    "/abs/README.md",
    "tests/test_x.py/evil.md",  # a pattern must consume the whole path
    "tests/test_x.py/y",
    "tests/skills/test_x.py",  # HIGH_OVERRIDES win over LIGHT
    "tests/.claude/test_x.py",
    "tests/test_smoke.py",
    "tests/test_features.py",
    "tests",
    "README.md",  # agents read it
    ".github/PULL_REQUEST_TEMPLATE.md",  # holds the Tier field
    "tests/test_x.py",  # a test module can end pytest with rc 0 and zero tests
    "tests/sub/test_y.py",
    "tests/a/b/test_z.py",
    "tests/test_tier.py",
    "tests/sub/../test_y.py",  # `..` guard: would match tests/**/test_*.py
]


@pytest.mark.parametrize("path", MUST_BE_HIGH)
def test_unlisted_markdown_and_odd_paths_are_high(path):
    level, why = tier.classify([path])
    assert level == "HIGH"
    assert [p for p, _ in why] == [path]


def test_null_control_round4_light_list_turns_rows_red(monkeypatch):
    """With the old README / PR template / test-module LIGHT rules, these rows would be LIGHT."""
    old = (
        ("CHANGELOG.md", "x"),
        ("LICENSE", "x"),
        ("README.md", "old"),
        (".github/PULL_REQUEST_TEMPLATE.md", "old"),
        ("tests/test_*.py", "old"),
        ("tests/**/test_*.py", "old"),
    )
    monkeypatch.setattr(tier, "LIGHT_RULES", old)
    red = {p for p in MUST_BE_HIGH if tier.classify([p])[0] == "LIGHT"}
    assert {
        "README.md",
        ".github/PULL_REQUEST_TEMPLATE.md",
        "tests/test_x.py",
        "tests/sub/test_y.py",
        "tests/a/b/test_z.py",
        "tests/test_smoke.py",
        "tests/test_features.py",
        "tests/test_tier.py",
    } <= red


def test_null_control_old_docs_and_tests_rules_turn_rows_red(monkeypatch):
    """With the oldest `docs/*.md` + `tests/*` LIGHT rules (fnmatch, `*` crosses `/`), these rows would be LIGHT."""
    old = (("docs/*.md", "old"), ("tests/*", "old"))
    monkeypatch.setattr(tier, "LIGHT_RULES", old)
    monkeypatch.setattr(tier, "_light_match", lambda pattern, path: tier.fnmatchcase(path, pattern))
    red = {p for p in MUST_BE_HIGH if tier.classify([p])[0] == "LIGHT"}
    assert {"docs/prompt.md", "docs/SKILL.md", "tests/fixtures/prompt.md", "tests/data/x.txt", "tests/helper.py"} <= red


def test_glob_form_pinned():
    """`*` never crosses `/`; `**` is one or more directories."""
    m = tier._light_match
    assert m("tests/test_*.py", "tests/test_x.py")
    assert not m("tests/test_*.py", "tests/sub/test_y.py")
    assert not m("tests/test_*.py", "tests/test_dir/data.py")
    assert m("tests/**/test_*.py", "tests/sub/test_y.py")
    assert m("tests/**/test_*.py", "tests/a/b/test_z.py")
    assert not m("tests/**/test_*.py", "tests/test_x.py")
    assert not m("tests/**/test_*.py", "tests/sub/data.txt")
    assert not m("tests/test_*.py", "tests/test_x.py/evil.md")  # a pattern must consume the whole path
    assert not m("tests/test_*.py", "tests/test_x.py/y")


def test_project_light_rule_does_not_beat_overrides(monkeypatch):
    monkeypatch.setattr(tier, "LIGHT_RULES", (*tier.LIGHT_RULES, ("docs/**", "project: docs not loaded by anything")))
    assert tier.classify(["docs/x/y.txt"]) == ("LIGHT", [])
    level, why = tier.classify(["docs/x/CLAUDE.md"])
    assert level == "HIGH"
    assert why[0][1] == "agent instructions"


def test_bare_directory_name_is_high_without_exception():
    assert tier.classify(["tests"])[0] == "HIGH"


def test_overrides_beat_a_project_light_rule_for_tests(monkeypatch):
    monkeypatch.setattr(tier, "LIGHT_RULES", (*tier.LIGHT_RULES, ("tests/**", "project rule")))
    assert tier.classify(["tests/a/b.py"]) == ("LIGHT", [])
    for path in ("tests/skills/test_x.py", "tests/.claude/test_x.py", "tests/conftest.py", "tests/sub/conftest.py"):
        assert tier.classify([path])[0] == "HIGH", path


BODY = "intro\r\n\r\nTier: LIGHT\r\n\r\nmore"


@pytest.mark.parametrize(
    ("text", "want"),
    [
        (BODY, "LIGHT"),
        ("Tier: HIGH\n", "HIGH"),
        ("Tier: HIGH\nTier: LIGHT\n", "LIGHT"),
        ("", None),
        ("tier: light", None),
        ("<!-- Tier: LIGHT -->", None),
        ("Tier: LIGHTER", None),
        (" Tier: LIGHT", None),
    ],
)
def test_declared_tier_exact_line(text, want):
    assert tier.declared_tier(text) == want


@pytest.mark.parametrize(
    ("level", "declared", "want"),
    [
        ("HIGH", "LIGHT", True),
        ("HIGH", "HIGH", False),
        ("HIGH", None, False),
        ("LIGHT", "LIGHT", False),
        ("LIGHT", None, False),
    ],
)
def test_mismatch_only_for_declared_light_but_high(level, declared, want):
    assert tier.mismatch(level, declared) is want


def _src_change(tmp_path):
    repo = make_repo(tmp_path)
    (repo / "x.py").write_text("print(1)")
    commit_all(repo)
    return repo


def test_main_declared_light_on_high_change_exits_3(tmp_path, monkeypatch, capsys, _git_env):
    monkeypatch.chdir(_src_change(tmp_path))
    assert tier.main(["main", "--declared", "LIGHT"]) == 3
    cap = capsys.readouterr()
    assert cap.out.splitlines()[0] == "HIGH"
    assert "declared Tier: LIGHT" in cap.err


def test_main_declared_from_env_light_on_high_change_exits_3(tmp_path, monkeypatch, capsys, _git_env):
    monkeypatch.chdir(_src_change(tmp_path))
    monkeypatch.setenv("PR_BODY", BODY)
    assert tier.main(["main", "--declared-from-env", "PR_BODY"]) == 3


def test_null_control_declared_high_or_absent_or_matching_light_exits_0(tmp_path, monkeypatch, capsys, _git_env):
    monkeypatch.chdir(_src_change(tmp_path))
    assert tier.main(["main", "--declared", "HIGH"]) == 0
    monkeypatch.setenv("PR_BODY", "no claim here")
    assert tier.main(["main", "--declared-from-env", "PR_BODY"]) == 0
    monkeypatch.delenv("PR_BODY")
    assert tier.main(["main", "--declared-from-env", "PR_BODY"]) == 0
    capsys.readouterr()
    (tmp_path / "other").mkdir()
    repo = make_repo(tmp_path / "other")
    (repo / "CHANGELOG.md").write_text("x")
    commit_all(repo)
    monkeypatch.chdir(repo)
    assert tier.main(["main", "--declared", "LIGHT"]) == 0


def test_bad_declared_arguments_exit_2(tmp_path, monkeypatch, capsys, _git_env):
    monkeypatch.chdir(make_repo(tmp_path))
    assert tier.main(["main", "--declared", "MEDIUM"]) == 2
    assert tier.main(["main", "--declared"]) == 2
    assert tier.main(["main", "extra"]) == 2
    assert capsys.readouterr().out == ""


def test_git_runs_with_fsmonitor_off_and_a_timeout(monkeypatch):
    seen = []

    def fake_run(argv, **kwargs):
        seen.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(tier.subprocess, "run", fake_run)
    tier._git("status")
    argv, kwargs = seen[0]
    assert argv[:3] == ["git", "-c", "core.fsmonitor=false"]
    assert kwargs["timeout"] == 60
    assert kwargs["check"] is True


def test_odd_paths_stay_high_even_under_a_match_everything_project_rule(monkeypatch):
    monkeypatch.setattr(tier, "LIGHT_RULES", (("**", "project rule that matches any nested path"),))
    assert tier.classify(["src/x.py"]) == ("LIGHT", [])
    for path in ("/abs/x.py", "src/../x.py", "tests/sub/../test_y.py"):
        assert tier.classify([path])[0] == "HIGH", path
