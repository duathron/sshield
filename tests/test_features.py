"""features.json is the machine-readable map: every item starts "failing".

Status flips to "passing" only when the item's smoke test passes on main (see docs/features.md).
This test checks the shape only; it does not decide pass/fail of a feature.
"""

import ast
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FEATURES = json.loads((ROOT / "features.json").read_text(encoding="utf-8"))
KEYS = {"id", "title", "tier", "status", "smoke_test"}
SMOKE_PATH = re.compile(r"tests/(?:[A-Za-z0-9_.-]+/)*test_[A-Za-z0-9_.-]*\.py")


def has_test_function(source: str, name: str) -> bool:
    """True if `source` defines a real `def test_*` called `name` (found by ast, not by regex)."""
    if not name.startswith("test_"):
        return False
    return any(
        isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name == name
        for node in ast.walk(ast.parse(source))
    )


def smoke_path_ok(path: str) -> bool:
    return SMOKE_PATH.fullmatch(path) is not None and ".." not in path.split("/")


def smoke_null_ok(item: dict) -> bool:
    """smoke_test may be null only while the item is failing (no smoke test written yet)."""
    return item["smoke_test"] is not None or item["status"] == "failing"


def test_shape() -> None:
    assert isinstance(FEATURES, list)
    assert FEATURES
    for item in FEATURES:
        assert set(item) == KEYS
        assert item["tier"] in {"LIGHT", "HIGH"}
        assert item["status"] in {"failing", "passing"}
        assert re.fullmatch(r"F\d{3,}", item["id"])
        assert item["smoke_test"] is None or isinstance(item["smoke_test"], str), item["id"]
        assert smoke_null_ok(item), item["id"]


def test_null_smoke_test_only_while_failing() -> None:
    assert smoke_null_ok({"smoke_test": None, "status": "failing"})
    assert not smoke_null_ok({"smoke_test": None, "status": "passing"})
    assert smoke_null_ok({"smoke_test": "tests/test_x.py::test_a", "status": "passing"})


def test_ids_unique() -> None:
    ids = [item["id"] for item in FEATURES]
    assert len(ids) == len(set(ids))


def test_smoke_test_exists() -> None:
    for item in FEATURES:
        if item["smoke_test"] is None:
            continue
        path, sep, name = item["smoke_test"].partition("::")
        assert sep, item["id"]
        assert smoke_path_ok(path), item["id"]
        assert has_test_function((ROOT / path).read_text(encoding="utf-8"), name), item["id"]


def test_null_control_name_only_in_a_docstring_is_not_a_test() -> None:
    fake = '"""\ndef test_a():\n    pass\n"""\n\ndef helper():\n    pass\n'
    assert not has_test_function(fake, "test_a")
    assert has_test_function("def test_a():\n    pass\n", "test_a")
    assert not has_test_function("def helper():\n    pass\n", "helper")


def test_smoke_path_must_be_a_test_module() -> None:
    assert smoke_path_ok("tests/test_smoke.py")
    assert smoke_path_ok("tests/sub/test_x.py")
    for bad in ("scripts/tier.py", "tests/helper.py", "tests/../scripts/test_x.py", "tests/test_x.py.bak", "test_x.py"):
        assert not smoke_path_ok(bad), bad
