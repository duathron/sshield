"""The recorded result of a full local lab run.

    python3 -I lab/result.py write PART --out DIR --tree HASH --step NAME:EXIT:LOGFILE [--step ...]
    python3 -I lab/result.py check PART
    python3 -I lab/result.py check-changed REF
    python3 -I lab/result.py tree
    python3 -I lab/result.py steps

`write` records the tree hash it is given (`full.sh` takes it before the first step) and, per step, the exit code and
the SHA-256 of its log. Nothing else goes into the file: no user name, host name or path. `check` exits 1 unless the
file matches the current tree, holds exactly the steps of `STEPS` once each in order, every log digest is 64 lowercase
hex digits and every step exited 0 (the step list of an earlier run, `LEGACY_STEPS`, stays valid for `check`, not for
`check-changed`). `tree` prints the tree hash, `steps` the step names, one per line.
`check-changed` (used by scripts/check.sh) checks each result file that differs from the merge base with REF;
a result already on the base branch never blocks a later change. Python 3.12+, standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

RESULTS = "lab/results"
# The one place for the step names of `full.sh`: `check` accepts exactly this list, in this order, each once.
STEPS = (
    "mac-build",  # cargo build --locked
    "mac-run",  # run.py --target ssh
    "mac-forced",  # run.py --target ssh-forced
    "mac-matrix",
    "mac-shld-run",  # run.py --target shld
    "mac-shld-repeat",  # J2: run.py --target shld --repeat 50
    "mac-screens",  # screens.py --target shld
    "linux-build",  # the image
    "linux-shld-build",  # the Linux binary of shld (lab/build-linux.sh)
    "linux-run",
    "linux-forced",
    "linux-matrix",
    "linux-shld-run",
    "linux-shld-repeat",
    "linux-screens",
    "hosts-build",  # the images of the host lab (lab/hostimage); uses the network for the packages
    "hosts",  # H1: lab/hosts.py, eight real systems and the one without bash
    "residue",  # R1: lab/residue.py, what a session leaves on the host
    "latency",  # L1: lab/latency.py, runs alone
    "network",  # N1: lab/tests/test_network.py in the container: no socket call of the tool but AF_UNIX
    "throughput",  # L2: lab/throughput.py, 200 MB through a local sshd; measures time, so it is the last and runs alone
)
# Lists of earlier runs. A result file of one of them stays valid for `check PART`; a result file that a change adds or
# edits (`check-changed`) must hold the current list.
LEGACY_STEPS = (
    ("mac-run", "mac-matrix", "linux-build", "linux-run", "linux-matrix"),
    STEPS[:15],  # T1: the lab without the host lab
    STEPS[:19],  # T2: the lab before the steps of the record (N1, L2)
)
PART = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-c", "core.fsmonitor=false", "-C", str(repo), *args], capture_output=True, timeout=60, check=False
    )


def tree_hash(repo: Path) -> str:
    """SHA-256 over `git ls-files -s` without the entries under lab/results/."""
    p = _git(repo, "ls-files", "-s", "-z")
    if p.returncode != 0:
        raise RuntimeError(f"git ls-files failed: {p.stderr.decode(errors='replace').strip()}")
    entries = [e for e in p.stdout.split(b"\0") if e and not e.split(b"\t", 1)[-1].startswith(f"{RESULTS}/".encode())]
    return hashlib.sha256(b"\n".join(entries)).hexdigest()


def _bad(msg: str) -> int:
    print(f"result.py: {msg}", file=sys.stderr)
    return 1


def check(repo: Path, part: str, results_dir: Path | None = None, legacy: bool = True) -> int:
    """0 if the result file of `part` matches the tree and every step is green, else 1. `legacy`: the step list of an
    earlier run is accepted too."""
    f = (results_dir or repo / RESULTS) / f"{part}.json"
    try:
        data = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return _bad(f"{part}: result file unreadable: {exc}")
    if not isinstance(data, dict) or data.get("part") != part:
        return _bad(f"{part}: result file is not a result of this part")
    rows = data.get("rows")
    if not isinstance(rows, list) or not rows:
        return _bad(f"{part}: no rows")
    names = [r.get("step") if isinstance(r, dict) else None for r in rows]
    if names != list(STEPS) and not (legacy and names in [list(old) for old in LEGACY_STEPS]):
        return _bad(f"{part}: steps are {names}, want exactly {list(STEPS)} once each, in this order")
    if any(not isinstance(r.get("log_sha256"), str) or not HEX64.fullmatch(r["log_sha256"]) for r in rows):
        return _bad(f"{part}: a log digest is not 64 lowercase hex digits")
    if any(r.get("exit") != 0 or type(r.get("exit")) is not int for r in rows):
        return _bad(f"{part}: a step did not exit 0")
    want = tree_hash(repo)
    if data.get("tree") != want:
        return _bad(f"{part}: tree does not match (recorded {data.get('tree')}, current {want}); run lab/full.sh again")
    print(f"result.py: {part} ok ({len(rows)} steps, tree {want[:12]})")
    return 0


def check_changed(repo: Path, ref: str) -> int:
    if _git(repo, "rev-parse", "--verify", "-q", ref).returncode != 0:
        print(f"result.py: no {ref} here (fresh clone without remote?), result check skipped")
        return 0
    mb = _git(repo, "merge-base", ref, "HEAD")
    if mb.returncode != 0:
        return _bad(f"no merge base with {ref}")
    base = mb.stdout.decode().strip()
    changed = set(_git(repo, "diff", "--name-only", "-z", base, "--", RESULTS).stdout.split(b"\0"))
    changed |= set(_git(repo, "ls-files", "--others", "--exclude-standard", "-z", "--", RESULTS).stdout.split(b"\0"))
    code = 0
    for raw in sorted(c for c in changed if c):
        path = raw.decode()
        name = Path(path).name
        if path != f"{RESULTS}/{name}" or not name.endswith(".json") or not (repo / path).is_file():
            continue  # a deleted file or something that is not a result file
        part = name.removesuffix(".json")
        if not PART.match(part):
            code = max(code, _bad(f"{path}: not a valid part name"))
            continue
        code = max(code, check(repo, part, legacy=False))
    return code


def write(repo: Path, part: str, out: Path, tree: str, steps: list[str]) -> int:
    if not HEX64.fullmatch(tree):
        print(f"result.py: bad --tree {tree!r}, want 64 lowercase hex digits", file=sys.stderr)
        return 2
    rows = []
    for spec in steps:
        name, sep, rest = spec.partition(":")
        code_s, sep2, log = rest.partition(":")
        if not (sep and sep2 and PART.match(name) and code_s.isdigit() and log):
            print(f"result.py: bad --step {name!r}, want NAME:EXIT:LOGFILE", file=sys.stderr)
            return 2
        try:
            digest = hashlib.sha256(Path(log).read_bytes()).hexdigest()
        except OSError as exc:
            print(f"result.py: log of step {name} unreadable: {exc.strerror}", file=sys.stderr)
            return 2
        rows.append({"step": name, "exit": int(code_s), "log_sha256": digest})
    if not rows:
        print("result.py: no steps", file=sys.stderr)
        return 2
    data = {"part": part, "tree": tree, "rows": rows}
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{part}.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="result.py")
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent), help=argparse.SUPPRESS)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("part")
    c.add_argument("--results-dir", help="test and proof runs only")
    cc = sub.add_parser("check-changed")
    cc.add_argument("ref")
    w = sub.add_parser("write")
    w.add_argument("part")
    w.add_argument("--out", required=True)
    w.add_argument("--tree", required=True)
    w.add_argument("--step", action="append", default=[])
    sub.add_parser("tree")
    sub.add_parser("steps")
    args = ap.parse_args(argv)
    repo = Path(args.repo)
    if args.cmd == "steps":
        print("\n".join(STEPS))
        return 0
    if args.cmd == "tree":
        print(tree_hash(repo))
        return 0
    if args.cmd == "check-changed":
        return check_changed(repo, args.ref)
    if not PART.match(args.part):
        print(f"result.py: bad part name {args.part!r}", file=sys.stderr)
        return 2
    if args.cmd == "check":
        return check(repo, args.part, Path(args.results_dir) if args.results_dir else None)
    return write(repo, args.part, Path(args.out), args.tree, args.step)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
