"""Rules for small repository files: .gitignore and the dependency update config."""

import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent


def ignored(path: str, root: Path = ROOT) -> bool:
    """True if git ignores `path` (it need not exist). Looks at the .gitignore of `root` only."""
    p = subprocess.run(
        ["git", "-c", "core.excludesFile=/dev/null", "-C", str(root), "check-ignore", "-q", "--no-index", path],
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert p.returncode in (0, 1), p.stderr
    return p.returncode == 0


@pytest.mark.parametrize("path", ["lab/matrix.py.bak", "x.bak", "sub/dir/y.bak"])
def test_backup_files_are_ignored(path: str) -> None:
    assert ignored(path)


def test_null_control_ignored_sees_a_file_that_is_not_ignored() -> None:
    """If `ignored` said yes to everything, the rows above would prove nothing."""
    assert not ignored("lab/matrix.py")
    assert not ignored("x.bakery")


def test_dependabot_watches_the_lab_image() -> None:
    data = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
    docker = [u for u in data["updates"] if u["package-ecosystem"] == "docker"]
    assert [u["directory"] for u in docker] == ["/lab"]


def test_lab_image_is_pinned_to_an_index_digest() -> None:
    text = (ROOT / "lab" / "Dockerfile").read_text(encoding="utf-8")
    froms = re.findall(r"^FROM (\S+)", text, re.MULTILINE)
    assert len(froms) == 1
    # Tag and digest: the digest pins the image, the tag tells Dependabot what to follow.
    assert re.fullmatch(r"debian:trixie-slim@sha256:[0-9a-f]{64}", froms[0]), froms[0]


def test_contributing_names_the_sigkill_limit_and_how_to_find_leftovers() -> None:
    text = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    assert "Known limit: SIGKILL" in text
    for word in (
        "/tmp/shl-",  # noqa: S108  # the text that CONTRIBUTING.md must hold, not a file we use
        "shl-matrix-",
        "sshd.*shl-",
        "kill PID",
    ):
        assert word in text, word


def crates_of_the_manifest() -> set[str]:
    text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    section = re.search(r"^\[dependencies\]\n(.*?)(?=^\[|\Z)", text, re.S | re.M)
    assert section, "no [dependencies] in Cargo.toml"
    return set(re.findall(r"^([A-Za-z0-9_-]+)\s*=", section.group(1), re.M))


def crates_the_readme_names(readme: str) -> set[str]:
    sentence = re.search(r"`shld` uses [a-z]+ crates\s*\(([^)]*)\)", readme)
    assert sentence, "the README does not say which crates `shld` uses"
    return set(re.findall(r"`([^`]+)`", sentence.group(1)))


def test_the_crates_that_the_readme_names_are_the_ones_of_cargo_toml() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert crates_the_readme_names(readme) == crates_of_the_manifest()


def test_null_control_the_comparison_sees_a_crate_that_is_missing_from_the_readme() -> None:
    old = "`shld` uses four crates\n(`libc`) and no other"
    assert crates_the_readme_names(old) != crates_of_the_manifest()
