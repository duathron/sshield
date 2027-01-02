"""Rules of the PTY layer that only the text of the source can show. Each scan has a null control: a snippet that breaks
the rule, which the same scan must report.

- no `unwrap`, `expect`, `panic!` (and kin) in product code (clippy denies them too; this checks the text);
- `unsafe` only in `src/pty/sys.rs`, each block with a `// SAFETY:` line right before it;
- between `fork` and `exec`, only code that allocates nothing (the text between two marker lines in `src/pty/mod.rs`).
"""

from __future__ import annotations

import re
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent.parent / "src"
FORBIDDEN_IN_PRODUCT = re.compile(
    r"\.unwrap\(|\.expect\(|\bpanic!|\bunreachable!|\btodo!|\bunimplemented!|\.unwrap_unchecked\(|\.expect_err\(|\.unwrap_err\("
)
# What allocates, formats or runs a destructor of something we do not own, in code that runs between fork and exec.
FORBIDDEN_AFTER_FORK = re.compile(
    r"\bVec\b|\bvec!|\bString\b|\bformat!|\bBox\b|\.to_vec\(|\.to_string\(|\.collect\(|\bprintln!|\beprintln!|\bprint!"
    r"|\beprint!|CString::new|\.clone\(|\.push\(|\bRc\b|\bArc\b|HashMap|\.into\(\)|std::env|String::from|\.to_owned\("
)
BEGIN, END = "// async-signal-safe: begin", "// async-signal-safe: end"


def strip_comments(text: str) -> str:
    return "\n".join(re.sub(r"//.*$", "", line) for line in text.splitlines())


def strip_cfg_test(text: str) -> str:
    """Remove every item that is marked `#[cfg(test)]` (a module or a function): from the attribute to the closing
    brace of the item."""
    while (start := text.find("#[cfg(test)]")) >= 0:
        open_at = text.find("{", start)
        semi = text.find(";", start)
        if open_at < 0 or 0 <= semi < open_at:  # `#[cfg(test)] mod name;`: the item ends at the semicolon
            text = text[:start] + text[semi + 1 :] if semi >= 0 else text[:start]
            continue
        depth, i = 0, open_at
        while i < len(text):
            depth += (text[i] == "{") - (text[i] == "}")
            if depth == 0:
                break
            i += 1
        text = text[:start] + text[i + 1 :]
    return text


TEST_MODULE = re.compile(r"#\[cfg\(test\)\]\s*(?:pub(?:\([a-z]+\))?\s+)?mod\s+(\w+)\s*;")


def declared_test_only_files(files: dict[Path, str]) -> set[Path]:
    """The files that a parent declares with `#[cfg(test)] mod name;`: derived from the sources, no list of names."""
    found = set()
    for path, text in files.items():
        home = path.parent if path.name in ("main.rs", "mod.rs", "lib.rs") else path.parent / path.stem
        for name in TEST_MODULE.findall(text):
            found.update(c for c in (home / f"{name}.rs", home / name / "mod.rs") if c in files)
    return found


def product_text(path: Path) -> str:
    return strip_comments(strip_cfg_test(path.read_text()))


def product_files() -> list[Path]:
    files = {p: p.read_text() for p in sorted(SRC.rglob("*.rs"))}
    skipped = declared_test_only_files(files)
    return [p for p in files if p not in skipped]


def rust_files() -> list[Path]:
    files = sorted(SRC.rglob("*.rs"))
    assert len(files) >= 4, files  # main.rs, pty/mod.rs, pty/sys.rs, pty/escape.rs
    return files


def forbidden_calls(text: str) -> list[str]:
    return FORBIDDEN_IN_PRODUCT.findall(text)


def test_no_unwrap_expect_or_panic_in_product_code():
    found = {str(p.relative_to(SRC)): forbidden_calls(product_text(p)) for p in product_files()}
    assert {k: v for k, v in found.items() if v} == {}


def test_a_file_is_test_code_only_when_its_mod_line_says_so(tmp_path):
    """Null control: an `.unwrap()` in a product file, and in a file declared without `cfg(test)`, stays red; one in a
    file declared with it is left out."""
    (tmp_path / "main.rs").write_text("mod a;\n#[cfg(test)]\nmod b;\n#[cfg(test)]\npub(crate) mod c;\n")
    for name in "abcd":
        (tmp_path / f"{name}.rs").write_text("fn f() { x.unwrap(); }")
    files = {p: p.read_text() for p in sorted(tmp_path.glob("*.rs"))}
    assert declared_test_only_files(files) == {tmp_path / "b.rs", tmp_path / "c.rs"}
    flagged = [p.name for p in files if p not in declared_test_only_files(files) and forbidden_calls(files[p])]
    assert flagged == ["a.rs", "d.rs"]


def test_null_control_the_scan_finds_what_it_must_and_leaves_the_rest():
    assert forbidden_calls("let a = x.unwrap();") == [".unwrap("]
    assert forbidden_calls('y.expect("no"); panic!("x"); todo!();') == [".expect(", "panic!", "todo!"]
    assert forbidden_calls("x.unwrap_or(1); x.unwrap_or_else(f); a.unwrap_or_default();") == []
    in_tests = "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn t() { x.unwrap(); panic!(); }\n}\nfn b() { y.expect(1); }"
    assert forbidden_calls(strip_comments(strip_cfg_test(in_tests))) == [".expect("]
    assert forbidden_calls(strip_comments("// x.unwrap()\nlet a = 1;")) == []
    declared = "fn a() {}\n#[cfg(test)]\nmod tests;\n"
    assert strip_cfg_test(declared) == "fn a() {}\n\n"
    assert forbidden_calls(strip_cfg_test("#[cfg(test)]\nmod t;\nfn b() { y.expect(1); }")) == [".expect("]


def unsafe_problems(name: str, text: str) -> list[str]:
    problems = []
    lines = text.splitlines()
    for number, line in enumerate(lines, 1):
        code = re.sub(r"//.*$", "", line)
        if not re.search(r"\bunsafe\b", code):
            continue
        if name != "pty/sys.rs":
            problems.append(f"{name}:{number}: unsafe outside sys.rs")
            continue
        before = [ln.strip() for ln in lines[: number - 1] if ln.strip()]
        if not before or "// SAFETY:" not in "\n".join(before[-3:]):
            problems.append(f"{name}:{number}: unsafe without a SAFETY line before it")
    return problems


def test_unsafe_only_in_sys_rs_and_each_block_says_why():
    problems = []
    for path in rust_files():
        name = str(path.relative_to(SRC))
        problems += unsafe_problems(name, strip_cfg_test(path.read_text()))
    assert problems == []


def test_null_control_the_unsafe_scan_reports_both_kinds_of_fault():
    assert unsafe_problems("main.rs", "fn f() { unsafe { g() } }") == ["main.rs:1: unsafe outside sys.rs"]
    bare = "fn f() {\n    unsafe { g() }\n}"
    assert len(unsafe_problems("pty/sys.rs", bare)) == 1
    said = "fn f() {\n    // SAFETY: because.\n    unsafe { g() }\n}"
    assert unsafe_problems("pty/sys.rs", said) == []
    assert unsafe_problems("pty/mod.rs", "#![allow(unsafe_code)]") == []  # a lint name is not an `unsafe` block


def after_fork_region(text: str) -> str:
    assert text.count(BEGIN) == 1 and text.count(END) == 1, "the marker lines of the fork-to-exec code are missing"
    start, end = text.index(BEGIN), text.index(END)
    assert start < end
    return strip_comments(text[start + len(BEGIN) : end])


def test_code_between_fork_and_exec_allocates_nothing():
    region = after_fork_region((SRC / "pty" / "mod.rs").read_text())
    assert "fn monitor_body" in region and "fn ssh_process" in region and "fn send_event" in region
    assert FORBIDDEN_AFTER_FORK.findall(region) == []


def test_null_control_the_fork_scan_finds_an_allocation_and_the_markers_are_needed():
    bad = f'{BEGIN}\nfn f() {{ let v = vec![1]; let s = format!("x"); v.clone(); }}\n{END}'
    assert FORBIDDEN_AFTER_FORK.findall(after_fork_region(bad)) == ["vec!", "format!", ".clone("]
    for broken in ("fn f() {}", f"{BEGIN}\nfn f() {{}}"):
        try:
            after_fork_region(broken)
        except AssertionError:
            continue
        raise AssertionError("a missing marker must be an error")


# CodeQL reports a message that prints a name with the uid in it (`sshield-<uid>-...`) as "cleartext logging".
NAME_AS_MESSAGE = re.compile(r'"\{file_name\}"')


def test_no_assertion_message_prints_the_runtime_directory_name():
    assert NAME_AS_MESSAGE.findall((SRC / "runtime_dir.rs").read_text()) == []


def test_null_control_the_message_scan_finds_a_name_as_message():
    assert NAME_AS_MESSAGE.findall('assert!(ok, "{file_name}");') == ['"{file_name}"']
