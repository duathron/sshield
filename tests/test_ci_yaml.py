"""Rules for .github/workflows/ci.yml, tier.yml and the scripts they start. Every rule has a null control: a changed
copy of the text must fail it.

The rules are plain functions from a `Tree` (the texts of the two workflows and the two scripts that run the lab tests)
to a list of problems. The shipped files must give an empty list, and each changed copy must give a problem that names
the rule.
"""

import re
import subprocess
from pathlib import Path
from typing import NamedTuple

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent


class Tree(NamedTuple):
    ci: str  # .github/workflows/ci.yml
    tier: str  # .github/workflows/tier.yml
    linux: str  # scripts/ci-linux.sh: the container runs of the Linux jobs
    mac: str  # scripts/lab-macos.sh: the lab tests of the macOS jobs


def read(*parts: str) -> str:
    return ROOT.joinpath(*parts).read_text(encoding="utf-8")


SHIPPED = Tree(
    ci=read(".github", "workflows", "ci.yml"),
    tier=read(".github", "workflows", "tier.yml"),
    linux=read("scripts", "ci-linux.sh"),
    mac=read("scripts", "lab-macos.sh"),
)
TEXT = SHIPPED.ci

JOBS = ("rust", "linux-tests", "linux-lab", "macos-tests", "macos-lab", "check")
TEST_JOBS = ("linux-tests", "macos-tests")
PUSH_SKIPPED_JOBS = ("linux-tests", "linux-lab", "macos-tests", "macos-lab")  # the jobs that a push to main skips
LINUX_SHARDS = 6
MAC_PARTS = ["shared", "exclusive"]
MAX_MACOS_JOBS = 3  # the plan of the account allows 5 at once, and two pull requests run beside each other
LINUX_BIN = "SHLD_BIN=/work/target/linux/shld"
SHA = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"\b[0-9a-f]{64}\b")
ALLOWED_ACTIONS = ("actions/checkout", "astral-sh/setup-uv")
PR_ONLY = "github.event_name == 'pull_request'"


def load(text: str) -> dict:
    data = yaml.safe_load(text)
    assert isinstance(data, dict)
    return data


def steps(wf: dict, job: str) -> list[dict]:
    return wf["jobs"][job]["steps"]


def run_texts(wf: dict) -> list[tuple[str, str]]:
    return [
        (f"{j}:{s.get('name', i)}", s["run"])
        for j, v in wf["jobs"].items()
        for i, s in enumerate(v["steps"])
        if "run" in s
    ]


def job_runs(wf: dict, job: str) -> list[tuple[str, str]]:
    """(name, run text) of the steps with a `run`, in order."""
    return [(s.get("name", ""), s["run"]) for s in steps(wf, job) if "run" in s]


def on_of(wf: dict) -> dict:
    on = wf.get("on", wf.get(True))  # YAML reads a bare `on` as true
    assert isinstance(on, dict)
    return on


def code(text: str) -> str:
    """The text without its comment lines (a comment may name what a rule looks for)."""
    return "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))


def shard_body(linux: str) -> str:
    """The code of the `shard)` branch of scripts/ci-linux.sh."""
    return code(linux.split("\nshard)\n", 1)[-1].split(";;", 1)[0])


# --- rules


def rule_pinned_actions(t: Tree) -> list[str]:
    bad = []
    for text in (t.ci, t.tier):
        for job, v in load(text)["jobs"].items():
            for s in v["steps"]:
                if "uses" not in s:
                    continue
                name, _, ref = s["uses"].partition("@")
                if name not in ALLOWED_ACTIONS:
                    bad.append(f"pinned-actions: {job} uses {name}, not on the allow list")
                if not SHA.match(ref):
                    bad.append(f"pinned-actions: {job} uses {s['uses']} without a 40-digit sha")
    return bad


def rule_permissions(t: Tree) -> list[str]:
    bad = []
    for text in (t.ci, t.tier):
        wf = load(text)
        if wf.get("permissions") != {"contents": "read"}:
            bad.append("permissions: top level is not contents: read")
        bad += [f"permissions: job {j} sets its own" for j, v in wf["jobs"].items() if "permissions" in v]
    return bad


def rule_check_job(t: Tree) -> list[str]:
    jobs = load(t.ci)["jobs"]
    bad = []
    if list(jobs) != list(JOBS):
        bad.append(f"check-job: jobs are {list(jobs)}")
    chk = jobs.get("check", {})
    if set(chk.get("needs", [])) != set(jobs) - {"check"}:
        bad.append("check-job: needs is not every other job")
    if "always()" not in str(chk.get("if", "")):
        bad.append("check-job: does not run always()")
    if chk.get("name") != "check":
        bad.append("check-job: name is not check")
    return bad


def rule_push_runs_only_rust(t: Tree) -> list[str]:
    """On a push to main only `rust` runs (the pull request has tested this tree: `strict` status checks); the lab jobs
    run for pull requests only, and `rust` is not held back by an `if`."""
    jobs = load(t.ci)["jobs"]
    bad = [
        f"push-runs-only-rust: job {j} has if {jobs[j].get('if')!r}, want {PR_ONLY!r}"
        for j in PUSH_SKIPPED_JOBS
        if jobs[j].get("if") != PR_ONLY
    ]
    if "if" in jobs["rust"]:
        bad.append("push-runs-only-rust: rust has an if, it must run on every event")
    return bad


def rule_timeouts(t: Tree) -> list[str]:
    bad = []
    for text in (t.ci, t.tier):
        for j, v in load(text)["jobs"].items():
            tm = v.get("timeout-minutes")
            if not isinstance(tm, int) or not 1 <= tm <= 15:
                bad.append(f"timeouts: job {j} has timeout-minutes {tm!r}")
    return bad


def rule_runners(t: Tree) -> list[str]:
    wf = load(t.ci)
    want = {
        "rust": "ubuntu-24.04-arm",
        "linux-tests": "ubuntu-24.04-arm",
        "linux-lab": "ubuntu-24.04-arm",
        "macos-tests": "macos-15",
        "macos-lab": "macos-15",
        "check": "ubuntu-24.04-arm",
    }
    bad = [
        f"runners: {j} runs on {wf['jobs'][j].get('runs-on')!r}"
        for j in want
        if wf["jobs"][j].get("runs-on") != want[j]
    ]
    if load(t.tier)["jobs"]["tier"].get("runs-on") != "ubuntu-24.04-arm":
        bad.append("runners: tier does not run on ubuntu-24.04-arm")
    return bad


def rule_macos_jobs(t: Tree) -> list[str]:
    """At most three macOS jobs at once: the legs of the matrix of macos-tests plus the other macOS jobs."""
    n = 0
    for v in load(t.ci)["jobs"].values():
        if str(v.get("runs-on", "")).startswith("macos"):
            n += len(v.get("strategy", {}).get("matrix", {}).get("part", [None]))
    return [] if n <= MAX_MACOS_JOBS else [f"macos-jobs: {n} macOS jobs at once, at most {MAX_MACOS_JOBS}"]


def rule_no_expression_in_run(t: Tree) -> list[str]:
    bad = []
    for text in (t.ci, t.tier):
        bad += [f"no-expression-in-run: {where}" for where, run in run_texts(load(text)) if "${{" in run]
    return bad


def rule_tier_workflow(t: Tree) -> list[str]:
    """The tier check has a workflow of its own: an edit of the text starts it, and it runs nothing of the pull
    request. It reads the text through env, runs the copy of tier.py of the base branch with python3 -I, and has its
    own concurrency group (an edit must not cancel a run of ci.yml)."""
    wf = load(t.tier)
    bad = []
    if wf.get("name") != "tier" or list(wf["jobs"]) != ["tier"] or wf["jobs"]["tier"].get("name") != "tier":
        return ["tier-workflow: not one job named tier in a workflow named tier"]
    want = ["opened", "synchronize", "reopened", "edited"]
    if on_of(wf) != {"pull_request": {"types": want}}:
        bad.append(f"tier-workflow: triggers are not the pull request types {want}")
    if not str(wf.get("concurrency", {}).get("group")).startswith("tier-"):
        bad.append("tier-workflow: concurrency group is not its own")
    st = steps(wf, "tier")
    if len(st) != 2 or not st[0].get("uses", "").startswith("actions/checkout@"):
        return [*bad, "tier-workflow: not checkout then the tier step"]
    if st[0].get("with", {}).get("fetch-depth") != 0 or st[0].get("with", {}).get("persist-credentials") is not False:
        bad.append("tier-workflow: checkout needs fetch-depth 0 and persist-credentials false")
    step = st[1]
    if step.get("name") != "tier" or "if" in step:
        bad.append("tier-workflow: second step is not the tier step without an if")
    run = step.get("run", "")
    if "python3 -I -" not in run or 'show "origin/$BASE_REF:scripts/tier.py"' not in run:
        bad.append("tier-workflow: does not run the base branch copy with python3 -I")
    if "set -o pipefail" not in run:
        bad.append("tier-workflow: no pipefail, a failed tier.py would end green behind the pipe")
    if step.get("env", {}).get("PR_BODY") != "${{ github.event.pull_request.body }}":
        bad.append("tier-workflow: PR body does not come in through env")
    if step.get("env", {}).get("BASE_REF") != "${{ github.base_ref }}":
        bad.append("tier-workflow: base ref does not come in through env")
    if any(w in run for w in ("check.sh", "pytest", "cargo", "uv ", "docker", "sh scripts/", "./")):
        bad.append("tier-workflow: runs something of the pull request")
    return bad


def rule_ci_does_not_read_the_text(t: Tree) -> list[str]:
    """ci.yml does not start on an edit and does not read the text of the pull request (that is tier.yml)."""
    bad = []
    if on_of(load(t.ci)).get("pull_request") != {"types": ["opened", "synchronize", "reopened"]}:
        bad.append("ci-does-not-read-the-text: pull request types are not opened, synchronize, reopened")
    if "pull_request.body" in t.ci or "tier.py" in t.ci:
        bad.append("ci-does-not-read-the-text: ci.yml reads the text of the pull request")
    return bad


def rule_cargo_deny(t: Tree) -> list[str]:
    runs = " ".join(s.get("run", "") + str(s.get("env", "")) for s in steps(load(t.ci), "rust"))
    bad = []
    if "0.22.3" not in runs or "aarch64-unknown-linux-musl" not in runs:
        bad.append("cargo-deny: version or platform not pinned")
    if not HEX64.search(runs) or "sha256sum -c" not in runs:
        bad.append("cargo-deny: archive is not checked against a pinned sha-256")
    if "cargo install" in runs:
        bad.append("cargo-deny: compiled instead of downloaded")
    if "scripts/check.sh" not in runs:
        bad.append("cargo-deny: check.sh missing from rust")
    return bad


def rule_small_disk(t: Tree) -> list[str]:
    """The unit tests of a full disk run in CI and are red, not skipped, when they find no small disk: the `rust` job
    mounts a small tmpfs before check.sh and names it, and the Linux shard containers get one as well."""
    bad = []
    runs = job_runs(load(t.ci), "rust")
    names = [name for name, _ in runs]
    mount = [text for name, text in runs if name == "small disk"]
    if len(mount) != 1 or "mount -t tmpfs" not in mount[0] or "size=3m" not in mount[0]:
        bad.append("small-disk: the rust job has no step that mounts a small tmpfs")
    else:
        for var in ("SHLD_SMALL_DISK=/mnt/small", "SHLD_REQUIRE_SMALL_DISK=1"):
            if f'echo "{var}" >> "$GITHUB_ENV"' not in mount[0]:
                bad.append(f"small-disk: the rust job does not set {var}")
    if "small disk" in names and "check.sh" in names and names.index("small disk") > names.index("check.sh"):
        bad.append("small-disk: the small disk is made after check.sh")
    body = shard_body(t.linux)
    for part in ("--tmpfs /small:size=3m", "-e SHLD_SMALL_DISK=/small", "-e SHLD_REQUIRE_SMALL_DISK=1"):
        if part not in body:
            bad.append(f"small-disk: a shard container lacks {part}")
    return bad


def rule_lab_jobs(t: Tree) -> list[str]:
    """What each lab job runs. The container runs never have the network and mount the source read-only. The Linux lab
    runs are in scripts/ci-linux.sh; the workflow starts them (two containers at once), the macOS ones stay in steps."""
    wf = load(t.ci)
    lin = " ".join(r for _, r in job_runs(wf, "linux-lab")) + t.linux
    mac = " ".join(r for _, r in job_runs(wf, "macos-lab"))
    bad = []
    for need in (
        "docker build",
        "lab/matrix.py --server inetd",
        "--target shld --repeat 10",
        "lab/screens.py --server inetd --target shld",
    ):
        if need not in lin:
            bad.append(f"lab-jobs: linux-lab lacks {need!r}")
    for need in ("cargo build --locked", "lab/matrix.py --server loopback", "--target shld --repeat 10"):
        if need not in mac:
            bad.append(f"lab-jobs: macos-lab lacks {need!r}")
    # `--target ssh` is a prefix of `--target ssh-forced`: each is looked for as a whole word.
    for job, runs, server in (("linux-lab", lin, "inetd"), ("macos-lab", mac, "loopback")):
        for target in ("ssh", "ssh-forced"):
            if not re.search(rf"--server {server} --target {target}(?![\w-])", runs):
                bad.append(f"lab-jobs: {job} lacks a run against {target}")
    # The plain run against shld is a command of its own, apart from the repeat run (whose text contains it).
    lin_lines = code(t.linux).splitlines()
    if not any("lab/run.py --server inetd --target shld" in ln and "--repeat" not in ln for ln in lin_lines):
        bad.append("lab-jobs: linux-lab lacks a run of the cases against shld")
    plain = [r for _, r in job_runs(wf, "macos-lab") if "lab/run.py --server loopback --target shld" in r]
    if not any("--repeat" not in r for r in plain):
        bad.append("lab-jobs: macos-lab lacks a run of the cases against shld")
    for job in ("linux-tests", "linux-lab", "macos-tests", "macos-lab"):
        names = [n for n, _ in job_runs(wf, job)]
        if len(set(names)) != len(names) or "" in names:
            bad.append(f"lab-jobs: {job} steps are not separate and named")
    # Every container run of the script has no network and the source read-only; the workflow runs none itself.
    joined = re.sub(r"\\\n", " ", code(t.linux))
    for ln in joined.splitlines():
        if "docker run" in ln and ("--network none" not in ln or ":/work:ro" not in ln):
            bad.append(f"lab-jobs: a container run of ci-linux.sh has the network or a writable source: {ln.strip()}")
    for job in ("linux-tests", "linux-lab"):
        for name, run in job_runs(wf, job):
            if "docker run" in run:
                bad.append(f"lab-jobs: step {name} of {job} runs a container outside scripts/ci-linux.sh")
    # The two containers of linux-lab run side by side: the matrix and the rest as two commands of one parallel.sh.
    runs = " ".join(r for n, r in job_runs(wf, "linux-lab") if n == "lab runs")
    if not re.search(r'scripts/parallel\.sh "sh scripts/ci-linux\.sh matrix" "sh scripts/ci-linux\.sh runs"$', runs):
        bad.append("lab-jobs: linux-lab does not start matrix and runs as two commands of parallel.sh")
    return bad


def rule_no_install(t: Tree) -> list[str]:
    """Nothing is installed on a runner: no tmux on the macOS runner (the test that needs it skips), no packages."""
    wf = load(t.ci)
    words = ("brew ", "apt-get", "apt install", "pip install", "port install", "cargo install")
    bad = [
        f"no-install: step {name} of {job} installs something"
        for job in wf["jobs"]
        if job != "rust"
        for name, run in job_runs(wf, job)
        if any(w in run for w in words)
    ]
    if any(w in code(t.linux) for w in words):
        bad.append("no-install: ci-linux.sh installs something")
    return bad


def rule_lab_count(t: Tree) -> list[str]:
    """Every pytest process of the lab tests writes a junit file and is followed by a count of it with
    scripts/junit_count.py, with a time limit of 30 s per test. The workflow has no other step that runs pytest."""
    wf = load(t.ci)
    bad = []
    for job in TEST_JOBS:
        if any("pytest" in r for _, r in job_runs(wf, job)):
            bad.append(f"lab-count: {job} runs pytest in a step of the workflow, not in its script")
    # Linux: the command inside the container.
    body = shard_body(t.linux)
    if body.count("pytest") != 1:
        bad.append("lab-count: ci-linux.sh does not run pytest once in the shard command")
    elif "--junitxml" not in body or "scripts/junit_count.py" not in body:
        bad.append("lab-count: ci-linux.sh does not count the junit file of the lab tests")
    elif body.index("--junitxml") > body.index("scripts/junit_count.py"):
        bad.append("lab-count: ci-linux.sh counts before pytest wrote the junit file")
    if "--timeout=30" not in body:
        bad.append("lab-count: ci-linux.sh runs pytest without the timeout of 30 s")
    # macOS: one pytest process per worker (launch), each counted after the wait.
    launch = t.mac.split("launch() {", 1)[-1].split("\n}\n", 1)[0]
    if "--timeout=30" not in launch:
        bad.append("lab-count: lab-macos.sh runs pytest without the timeout of 30 s")
    if '--junitxml="$work/junit-$1.xml"' not in launch:
        bad.append("lab-count: lab-macos.sh does not write a junit file for each worker")
    count = 'python3 -I scripts/junit_count.py "$work/junit-$k.xml"'
    if t.mac.count(count) != 2 or t.mac.find(count) < t.mac.find("\nsettle\n"):
        bad.append("lab-count: lab-macos.sh does not count the junit file of each worker after the workers ended")
    if '[ "$rc" -eq 0 ]' not in t.mac or "state=RED" not in t.mac:
        bad.append("lab-count: lab-macos.sh does not take the exit code of each worker")
    if 'if wait "$p"; then echo 0 >"$work/rc-$n"; else echo $? >"$work/rc-$n"; fi' not in t.mac:
        bad.append("lab-count: lab-macos.sh does not wait for each worker on its own")
    if 'if [ "$bad" -gt 0 ]; then\n    echo "lab-macos.sh: FAILED' not in t.mac:
        bad.append("lab-count: lab-macos.sh does not end red when a worker is red")
    return bad


def rule_shards(t: Tree) -> list[str]:
    """Linux: the shards 1/N to N/N, each once, across the legs of the matrix (each leg several containers at once),
    the file list from lab/shard.py inside the container with a failing list stopping the step (`set -eu`), so pytest
    never runs without files. macOS: the legs `shared` and `exclusive`, dealt by lab/shard.py `--only`, with the check
    that together they are every file exactly once. The list of exclusive files is in lab/shard.py only."""
    wf = load(t.ci)
    bad = []
    lin = wf["jobs"]["linux-tests"]
    legs = lin.get("strategy", {}).get("matrix", {}).get("shards")
    specs = [s for leg in legs or [] for s in str(leg).split()]
    want = [f"{k}/{LINUX_SHARDS}" for k in range(1, LINUX_SHARDS + 1)]
    if sorted(specs) != sorted(want):
        bad.append(f"shards: linux-tests runs the shards {specs!r}, want each of {want!r} once")
    mac = wf["jobs"]["macos-tests"]
    for job, j in (("linux-tests", lin), ("macos-tests", mac)):
        if j.get("strategy", {}).get("fail-fast") is not False:
            bad.append(f"shards: {job} does not set fail-fast: false")
    if mac.get("strategy", {}).get("matrix", {}).get("part") != MAC_PARTS:
        bad.append(f"shards: macos-tests does not run the legs {MAC_PARTS!r}")
    lt = [s for s in steps(wf, "linux-tests") if s.get("name") == "lab tests"]
    if len(lt) != 1:
        bad.append("shards: linux-tests has no single step lab tests")
    else:
        run = lt[0]["run"]
        if lt[0].get("env", {}).get("SHARDS") != "${{ matrix.shards }}":
            bad.append("shards: linux-tests does not take its shards through env SHARDS")
        if 'for s in $SHARDS; do set -- "$@" "sh scripts/ci-linux.sh shard $s"; done' not in run:
            bad.append("shards: linux-tests does not make one command for each shard")
        if not run.strip().endswith('sh scripts/parallel.sh "$@"') or "set -eu" not in run:
            bad.append("shards: linux-tests does not end with parallel.sh for its shards, under set -eu")
        elif run.index("set -eu") > run.index("scripts/parallel.sh"):
            bad.append("shards: linux-tests starts the shards before set -eu")
    ms = [s for s in steps(wf, "macos-tests") if s.get("name") == "lab tests"]
    if len(ms) != 1:
        bad.append("shards: macos-tests has no single step lab tests")
    else:
        if ms[0].get("env", {}).get("ONLY") != "${{ matrix.part }}":
            bad.append("shards: macos-tests does not take its leg through env ONLY")
        if ms[0].get("run") != "sh scripts/lab-macos.sh":
            bad.append("shards: macos-tests does not run scripts/lab-macos.sh alone in its step")
    body = shard_body(t.linux)
    if 'files=$(python3 -I lab/shard.py "$SHARD")' not in body or "set -eu" not in body:
        bad.append("shards: ci-linux.sh does not make its file list with lab/shard.py under set -eu")
    elif body.index("set -eu") > body.index("files=$("):
        bad.append("shards: ci-linux.sh makes the file list before set -eu")
    if "$files" not in body.split("pytest", 1)[-1]:
        bad.append("shards: ci-linux.sh does not hand the file list to pytest")
    if "lab/tests" in body:
        bad.append("shards: ci-linux.sh names lab/tests, which would run all of it in every container")
    if '--only shared --system macos >"$work/files-$k"' not in t.mac or "--only exclusive" not in t.mac:
        bad.append("shards: lab-macos.sh does not deal the shared and the exclusive files from lab/shard.py")
    if 'cmp -s "$work/expected" "$work/dealt"' not in t.mac:
        bad.append("shards: lab-macos.sh does not check that every test file is dealt exactly once")
    if re.search(r"test_\w+\.py", code(t.mac) + code(t.ci)):
        bad.append("shards: a list of test files outside lab/shard.py")
    return bad


def rule_shld_binary(t: Tree) -> list[str]:
    """`shld` is built before the lab steps: cargo build on macOS (in lab-macos.sh for macos-tests), lab/build-linux.sh
    for the container, whose runs then get SHLD_BIN. A container run of the lab on shld without SHLD_BIN would take the
    wrong one."""
    wf = load(t.ci)
    bad = []
    names = [r for _, r in job_runs(wf, "macos-lab")]
    build = [i for i, r in enumerate(names) if "cargo build --locked" in r]
    lab = [i for i, r in enumerate(names) if "lab/" in r]
    if not build or not lab or min(lab) < build[0]:
        bad.append("shld-binary: macos-lab does not run cargo build --locked before its lab steps")
    if "cargo build --locked" not in t.mac or t.mac.find("cargo build --locked") > t.mac.find("-m pytest"):
        bad.append("shld-binary: lab-macos.sh does not run cargo build --locked before pytest")
    for job in ("linux-tests", "linux-lab"):
        runs = job_runs(wf, job)
        idx = [i for i, (_, r) in enumerate(runs) if "sh lab/build-linux.sh" in r and "docker build" in r]
        later = [i for i, (_, r) in enumerate(runs) if "scripts/ci-linux.sh" in r]
        if len(idx) != 1 or not later or min(later) < idx[0]:
            bad.append(f"shld-binary: {job} does not build the image and shld before its container runs")
    if "sh lab/build-null-linux.sh" not in " ".join(r for _, r in job_runs(wf, "linux-tests")):
        bad.append("shld-binary: linux-tests does not build the null control")
    if LINUX_BIN not in t.linux.split("lab() {", 1)[-1].split("\n}\n", 1)[0]:
        bad.append(f"shld-binary: the container runs of ci-linux.sh do not set {LINUX_BIN}")
    if LINUX_BIN not in shard_body(t.linux):
        bad.append(f"shld-binary: the tests of ci-linux.sh do not set {LINUX_BIN}")
    return bad


def rule_no_continue_on_error(t: Tree) -> list[str]:
    """`continue-on-error` makes a red job report `success` to `needs`, so the check job would stay green."""
    bad = []
    for text in (t.ci, t.tier):
        wf = load(text)
        bad += [f"no-continue-on-error: job {j} sets it" for j, v in wf["jobs"].items() if "continue-on-error" in v]
        bad += [
            f"no-continue-on-error: step {s.get('name', i)} of job {j} sets it"
            for j, v in wf["jobs"].items()
            for i, s in enumerate(v["steps"])
            if "continue-on-error" in s
        ]
    return bad


def rule_concurrency(t: Tree) -> list[str]:
    c = load(t.ci).get("concurrency", {})
    ok = "github.ref" in str(c.get("group")) and "pull_request" in str(c.get("cancel-in-progress"))
    return [] if ok else ["concurrency: older run of the same pull request is not cancelled"]


def rule_triggers(t: Tree) -> list[str]:
    on = on_of(load(t.ci))
    ok = set(on) == {"pull_request", "push"} and on["push"] == {"branches": ["main"]}
    return [] if ok else ["triggers: not pull_request plus push to main only"]


def rule_no_retry(t: Tree) -> list[str]:
    """A red test is never run again by the workflow or its scripts, and no time limit is given up."""
    text = code(t.ci + t.linux + t.mac)
    words = ("--reruns", "rerunfailures", "retry", "--lf", "--last-failed", "--timeout=0", "--timeout 0")
    return [f"no-retry: found {w!r}" for w in words if w in text]


RULES = [
    rule_pinned_actions,
    rule_permissions,
    rule_check_job,
    rule_push_runs_only_rust,
    rule_timeouts,
    rule_runners,
    rule_macos_jobs,
    rule_no_expression_in_run,
    rule_tier_workflow,
    rule_ci_does_not_read_the_text,
    rule_cargo_deny,
    rule_small_disk,
    rule_lab_jobs,
    rule_no_install,
    rule_lab_count,
    rule_shards,
    rule_shld_binary,
    rule_no_continue_on_error,
    rule_concurrency,
    rule_triggers,
    rule_no_retry,
]


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.__name__)
def test_shipped_workflow_passes(rule) -> None:
    assert rule(SHIPPED) == []


def once(old: str, new: str, all_: bool = False, text: str = TEXT) -> str:
    assert text.count(old) >= 1, old
    return text.replace(old, new, -1 if all_ else 1)


def ci(old: str, new: str, all_: bool = False) -> Tree:
    return SHIPPED._replace(ci=once(old, new, all_))


def tier(old: str, new: str) -> Tree:
    return SHIPPED._replace(tier=once(old, new, text=SHIPPED.tier))


def linux(old: str, new: str, all_: bool = False) -> Tree:
    return SHIPPED._replace(linux=once(old, new, all_, text=SHIPPED.linux))


def mac(old: str, new: str, all_: bool = False) -> Tree:
    return SHIPPED._replace(mac=once(old, new, all_, text=SHIPPED.mac))


SHA_RE = re.compile(r"(uses: actions/checkout@)[0-9a-f]{40}")
CHECK_NEEDS = "needs: [rust, linux-tests, linux-lab, macos-tests, macos-lab]"
JOB_HEAD = "    timeout-minutes: 15\n"
LINUX_SHARDS_LINE = 'shards: ["1/6 2/6 3/6", "4/6 5/6 6/6"]'
MAC_WAIT = 'if wait "$p"; then echo 0 >"$work/rc-$n"; else echo $? >"$work/rc-$n"; fi'
LINUX_PYTEST = "python3 -m pytest -p no:cacheprovider --timeout=30 --junitxml=/tmp/junit.xml $PYTEST_ARGS $files"
LINUX_COUNT = "python3 -I scripts/junit_count.py /tmp/junit.xml"
LINUX_PAR = '"sh scripts/ci-linux.sh matrix" "sh scripts/ci-linux.sh runs"'
TIER_RUN = 'git -c core.fsmonitor=false show "origin/$BASE_REF:'
CI_ENV = '      UV_PYTHON: "3.14"\n    steps:\n      - uses'

NULL_CONTROLS = [
    (rule_small_disk, "no mount", lambda: ci("sudo mount -t tmpfs -o size=3m,mode=1777 tmpfs /mnt/small", "true")),
    (rule_small_disk, "not required", lambda: ci('echo "SHLD_REQUIRE_SMALL_DISK=1" >> "$GITHUB_ENV"', "true")),
    (rule_small_disk, "not named", lambda: ci('echo "SHLD_SMALL_DISK=/mnt/small" >> "$GITHUB_ENV"', "true")),
    (rule_small_disk, "no step", lambda: ci("- name: small disk", "- name: other disk")),
    (rule_small_disk, "shard without tmpfs", lambda: linux("--tmpfs /small:size=3m ", "")),
    (rule_small_disk, "shard without name", lambda: linux("-e SHLD_SMALL_DISK=/small ", "")),
    (rule_small_disk, "shard without require", lambda: linux("-e SHLD_REQUIRE_SMALL_DISK=1 ", "")),
    (rule_pinned_actions, "tag instead of sha", lambda: SHIPPED._replace(ci=SHA_RE.sub(r"\1v7", TEXT, count=1))),
    (rule_pinned_actions, "short sha", lambda: SHIPPED._replace(ci=SHA_RE.sub(r"\g<1>3d3c42e", TEXT, count=1))),
    (rule_pinned_actions, "other action", lambda: ci("astral-sh/setup-uv@", "someone/else@")),
    (rule_pinned_actions, "tier: tag", lambda: tier("actions/checkout@3d3c42e5", "actions/checkout@v7 #")),
    (rule_permissions, "write", lambda: ci("contents: read", "contents: write")),
    (rule_permissions, "tier: write", lambda: tier("contents: read", "contents: write")),
    (rule_permissions, "job level", lambda: ci(JOB_HEAD, JOB_HEAD + "    permissions: write-all\n")),
    (rule_check_job, "needs missing", lambda: ci(CHECK_NEEDS, "needs: [rust, linux-lab, macos-lab]")),
    (
        rule_check_job,
        "matrix job missing from needs",
        lambda: ci(CHECK_NEEDS, "needs: [rust, linux-lab, macos-tests, macos-lab]"),
    ),
    (rule_check_job, "not always", lambda: ci(CHECK_NEEDS + "\n    if: always()", CHECK_NEEDS + "\n    if: success()")),
    (
        rule_push_runs_only_rust,
        "lab job without the pull request condition",
        lambda: ci("    name: linux-lab\n    if: github.event_name == 'pull_request'\n", "    name: linux-lab\n"),
    ),
    (
        rule_push_runs_only_rust,
        "macos tests job on every event",
        lambda: ci("    name: macos-tests\n    if: github.event_name == 'pull_request'\n", "    name: macos-tests\n"),
    ),
    (
        rule_push_runs_only_rust,
        "rust is skipped on a push",
        lambda: ci("    name: rust\n", "    name: rust\n    if: github.event_name == 'pull_request'\n"),
    ),
    (rule_timeouts, "20 minutes", lambda: ci("timeout-minutes: 15", "timeout-minutes: 20")),
    (rule_timeouts, "none", lambda: ci(JOB_HEAD, "")),
    (rule_timeouts, "tier: none", lambda: tier("    timeout-minutes: 5\n", "")),
    (rule_runners, "macos-latest", lambda: ci("runs-on: macos-15", "runs-on: macos-latest")),
    (rule_runners, "tier elsewhere", lambda: tier("ubuntu-24.04-arm", "ubuntu-latest")),
    (
        rule_macos_jobs,
        "a third leg of the macOS tests",
        lambda: ci("part: [shared, exclusive]", "part: [shared, exclusive, other]"),
    ),
    (rule_no_expression_in_run, "expression in run", lambda: ci("sh scripts/check.sh", "echo ${{ github.head_ref }}")),
    (
        rule_no_expression_in_run,
        "tier: expression in run",
        lambda: tier(TIER_RUN, "echo ${{ github.event.pull_request.body }}; " + TIER_RUN),
    ),
    (rule_tier_workflow, "no -I", lambda: tier("python3 -I -", "python3 -")),
    (rule_tier_workflow, "body inline", lambda: tier("${{ github.event.pull_request.body }}", "x")),
    (rule_tier_workflow, "base inline", lambda: tier("BASE_REF: ${{ github.base_ref }}", "BASE_REF: main")),
    (rule_tier_workflow, "no pipefail", lambda: tier("set -o pipefail", "true")),
    (rule_tier_workflow, "edit does not start it", lambda: tier("reopened, edited]", "reopened]")),
    (rule_tier_workflow, "shares the group of ci", lambda: tier("group: tier-", "group: ci-")),
    (rule_tier_workflow, "shallow checkout", lambda: tier("fetch-depth: 0", "fetch-depth: 1")),
    (
        rule_tier_workflow,
        "runs the tests too",
        lambda: tier("      - name: tier\n", "      - run: sh scripts/check.sh\n      - name: tier\n"),
    ),
    (
        rule_tier_workflow,
        "tier step never runs",
        lambda: tier("      - name: tier\n", "      - name: tier\n        if: false\n"),
    ),
    (
        rule_ci_does_not_read_the_text,
        "edited starts ci.yml",
        lambda: ci("types: [opened, synchronize, reopened]", "types: [opened, synchronize, reopened, edited]"),
    ),
    (
        rule_ci_does_not_read_the_text,
        "ci.yml reads the text",
        lambda: ci(CI_ENV, CI_ENV.replace("    steps", "      X: ${{ github.event.pull_request.body }}\n    steps")),
    ),
    (rule_cargo_deny, "no checksum", lambda: ci("sha256sum -c", "cat")),
    (rule_cargo_deny, "compiled", lambda: ci("sha256sum -c", "cargo install cargo-deny # sha256sum -c")),
    (rule_cargo_deny, "wrong platform", lambda: ci("aarch64-unknown-linux-musl", "x86", all_=True)),
    (rule_cargo_deny, "old version", lambda: ci("0.22.3", "0.22.2", all_=True)),
    (rule_lab_jobs, "linux: network", lambda: linux("--network none", "--network host", all_=True)),
    (rule_lab_jobs, "linux: writable mount", lambda: linux(":ro", ":rw", all_=True)),
    (
        rule_lab_jobs,
        "linux: a container in the workflow",
        lambda: ci('ci-linux.sh runs"', 'ci-linux.sh runs; docker run x"'),
    ),
    (rule_lab_jobs, "no cargo build", lambda: ci("run: cargo build --locked", "run: echo skipped", all_=True)),
    (rule_lab_jobs, "wrong server", lambda: ci("--server loopback --target ssh\n", "--server inetd --target ssh\n")),
    (
        rule_lab_jobs,
        "linux: no ssh-forced",
        lambda: linux("--server inetd --target ssh-forced", "--server inetd --target ssh"),
    ),
    (
        rule_lab_jobs,
        "macos: no ssh-forced",
        lambda: ci("--server loopback --target ssh-forced", "--server loopback --target ssh"),
    ),
    (
        rule_lab_jobs,
        "linux: no plain ssh",
        lambda: linux("--server inetd --target ssh\n", "--server inetd --target ssh-forced\n"),
    ),
    (rule_lab_jobs, "linux: no J2", lambda: linux("--target shld --repeat 10", "--target shld --repeat 1")),
    (rule_lab_jobs, "linux: no screens", lambda: linux("lab/screens.py --server inetd --target shld", "lab/run.py")),
    (
        rule_lab_jobs,
        "linux: no run against shld",
        lambda: linux("    lab python3 lab/run.py --server inetd --target shld\n", "    true\n"),
    ),
    (
        rule_lab_jobs,
        "macos: no run against shld",
        lambda: ci("run: uv run python lab/run.py --server loopback --target shld\n", "run: echo\n"),
    ),
    (
        rule_lab_jobs,
        "unnamed step",
        lambda: ci("      - name: matrix.py\n        run: uv run python", "      - run: uv run python"),
    ),
    (
        rule_lab_jobs,
        "linux-lab runs them one after the other",
        lambda: ci(LINUX_PAR, '"sh scripts/ci-linux.sh matrix; sh scripts/ci-linux.sh runs"'),
    ),
    (rule_no_install, "brew", lambda: ci("run: cargo build --locked", "run: brew install tmux", all_=True)),
    (rule_no_install, "apt-get", lambda: ci('"sh lab/build-linux.sh"', '"apt-get install tmux"', all_=True)),
    (rule_no_install, "apt-get in the script", lambda: linux("matrix)\n", "matrix)\n    apt-get install tmux\n")),
    (rule_lab_count, "linux: no junit count", lambda: linux("\n        " + LINUX_COUNT + "'", "'")),
    (rule_lab_count, "linux: no junit file", lambda: linux("--junitxml=/tmp/junit.xml ", "")),
    (
        rule_lab_count,
        "linux: count before pytest",
        lambda: linux(LINUX_PYTEST + "\n        " + LINUX_COUNT, LINUX_COUNT + "\n        " + LINUX_PYTEST),
    ),
    (rule_lab_count, "linux: no timeout", lambda: linux("--timeout=30 --junitxml=/tmp", "--junitxml=/tmp")),
    (rule_lab_count, "macos: no junit file", lambda: mac('--junitxml="$work/junit-$1.xml" ', "")),
    (
        rule_lab_count,
        "macos: no junit count",
        lambda: mac('python3 -I scripts/junit_count.py "$work/junit-$k.xml"', "echo counted", all_=True),
    ),
    (rule_lab_count, "macos: no timeout", lambda: mac("--timeout=30 -v", "-v")),
    (
        rule_lab_count,
        "macos: exit code of the workers ignored",
        lambda: mac(MAC_WAIT, 'wait "$p" || true; echo 0 >"$work/rc-$n"'),
    ),
    (rule_lab_count, "macos: exit code not read", lambda: mac('[ "$rc" -eq 0 ]', "true")),
    (
        rule_lab_count,
        "macos: red workers do not end red",
        lambda: mac(
            'if [ "$bad" -gt 0 ]; then\n    echo "lab-macos.sh: FAILED',
            'if [ "$bad" -gt 99 ]; then\n    echo "lab-macos.sh: FAILED',
        ),
    ),
    (
        rule_lab_count,
        "pytest in a workflow step",
        lambda: ci("run: sh scripts/lab-macos.sh", "run: uv run pytest lab/tests"),
    ),
    (
        rule_shards,
        "linux: shard 6 missing",
        lambda: ci(LINUX_SHARDS_LINE, 'shards: ["1/6 2/6 3/6", "4/6 5/6"]'),
    ),
    (
        rule_shards,
        "linux: shard twice",
        lambda: ci(LINUX_SHARDS_LINE, 'shards: ["1/6 2/6 3/6", "3/6 5/6 6/6"]'),
    ),
    (
        rule_shards,
        "linux: shards of another count",
        lambda: ci(LINUX_SHARDS_LINE, 'shards: ["1/4 2/4", "3/4 4/4"]'),
    ),
    (rule_shards, "linux: fail-fast on", lambda: ci("      fail-fast: false\n", "      fail-fast: true\n")),
    (rule_shards, "linux: no fail-fast line", lambda: ci("      fail-fast: false\n", "")),
    (rule_shards, "linux: shards not from env", lambda: ci("SHARDS: ${{ matrix.shards }}", 'SHARDS: "1/6"')),
    (
        rule_shards,
        "linux: a failed worker hidden",
        lambda: ci('sh scripts/parallel.sh "$@"', 'sh scripts/parallel.sh "$@" || true'),
    ),
    (rule_shards, "linux: no set -eu", lambda: ci("          set -eu\n          for s in", "          for s in")),
    (rule_shards, "linux: all of lab/tests", lambda: linux('$(python3 -I lab/shard.py "$SHARD")', "lab/tests")),
    (rule_shards, "linux: no set -eu in the container", lambda: linux("        set -eu\n", "")),
    (
        rule_shards,
        "linux: files not handed on",
        lambda: linux("--junitxml=/tmp/junit.xml $PYTEST_ARGS $files", "--junitxml=/tmp/junit.xml"),
    ),
    (rule_shards, "macos: leg missing", lambda: ci("part: [shared, exclusive]", "part: [shared]")),
    (rule_shards, "macos: leg not from env", lambda: ci("ONLY: ${{ matrix.part }}", "ONLY: shared")),
    (
        rule_shards,
        "macos: red script hidden",
        lambda: ci("run: sh scripts/lab-macos.sh", "run: sh scripts/lab-macos.sh || true"),
    ),
    (
        rule_shards,
        "macos: the weights of Linux",
        lambda: mac('--only shared --system macos >"$work/files-$k"', '--only shared --system linux >"$work/files-$k"'),
    ),
    (rule_shards, "macos: no coverage check", lambda: mac('cmp -s "$work/expected" "$work/dealt"', "true")),
    (
        rule_shards,
        "macos: shared files not dealt apart",
        lambda: mac('--only shared --system macos >"$work/files-$k"', '>"$work/files-$k"'),
    ),
    (
        rule_shards,
        "a second list of exclusive files",
        lambda: mac("exclusive=$(", 'exclusive="test_shsu_attack.py"; x=$('),
    ),
    (rule_shld_binary, "linux: no build", lambda: ci('"sh lab/build-linux.sh"', '"echo skipped"', all_=True)),
    (rule_shld_binary, "linux: no null control", lambda: ci('"sh lab/build-null-linux.sh"', '"echo skipped"')),
    (
        rule_shld_binary,
        "linux: no SHLD_BIN for the container runs",
        lambda: linux("-e SHLD_BIN=/work/target/linux/shld sshield-lab", "sshield-lab"),
    ),
    (
        rule_shld_binary,
        "linux: no SHLD_BIN for the tests",
        lambda: linux("-e SHLD_BIN=/work/target/linux/shld -e SHARD", "-e SHARD"),
    ),
    (
        rule_shld_binary,
        "macos-lab: no build before the lab steps",
        lambda: ci("      - name: cargo build\n        run: cargo build --locked\n", ""),
    ),
    (
        rule_shld_binary,
        "macos-tests: no build",
        lambda: mac("step cargo-build cargo build --locked", "step cargo-build true"),
    ),
    (rule_no_continue_on_error, "job level", lambda: ci(JOB_HEAD, JOB_HEAD + "    continue-on-error: true\n")),
    (
        rule_no_continue_on_error,
        "step level",
        lambda: ci("      - name: lab runs\n", "      - name: lab runs\n        continue-on-error: true\n"),
    ),
    (
        rule_no_continue_on_error,
        "tier: step level",
        lambda: tier("      - name: tier\n", "      - name: tier\n        continue-on-error: true\n"),
    ),
    (
        rule_concurrency,
        "no cancel",
        lambda: ci("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", "cancel-in-progress: false"),
    ),
    (rule_triggers, "extra trigger", lambda: ci("  push:\n", "  workflow_dispatch:\n  push:\n")),
    (rule_no_retry, "reruns", lambda: linux("--timeout=30 --junitxml", "--reruns 2 --timeout=30 --junitxml")),
    (rule_no_retry, "timeout 0", lambda: mac("--timeout=30 -v", "--timeout=0 -v")),
]


@pytest.mark.parametrize("rule,what,make", NULL_CONTROLS, ids=lambda x: x if isinstance(x, str) else "")
def test_null_control_fails_the_rule(rule, what, make) -> None:
    problems = rule(make())
    assert problems, f"{rule.__name__}: {what} was not caught"
    assert problems[0].startswith(rule.__name__.removeprefix("rule_").replace("_", "-")), problems


def test_every_rule_has_a_null_control() -> None:
    assert {r for r, _, _ in NULL_CONTROLS} == set(RULES)


# --- the shell logic of the check job


def check_script() -> str:
    st = steps(load(TEXT), "check")
    runs = [s for s in st if "run" in s]
    assert len(runs) == 1
    return runs[0]["run"]


CHECK_ENV = ("RUST_RESULT", "LINUX_TESTS_RESULT", "LINUX_LAB_RESULT", "MACOS_TESTS_RESULT", "MACOS_LAB_RESULT")


def run_check(event: str, *results: str, script: str | None = None) -> subprocess.CompletedProcess[str]:
    env = {"PATH": "/usr/bin:/bin", "EVENT": event, **dict(zip(CHECK_ENV, results, strict=True))}
    return subprocess.run(
        ["sh", "-c", script or check_script()], env=env, capture_output=True, text=True, timeout=20, check=False
    )


def test_check_env_names_match_the_workflow() -> None:
    env = load(TEXT)["jobs"]["check"]["steps"][-1]["env"]
    assert env == {
        "EVENT": "${{ github.event_name }}",
        "RUST_RESULT": "${{ needs.rust.result }}",
        "LINUX_TESTS_RESULT": "${{ needs.linux-tests.result }}",
        "LINUX_LAB_RESULT": "${{ needs.linux-lab.result }}",
        "MACOS_TESTS_RESULT": "${{ needs.macos-tests.result }}",
        "MACOS_LAB_RESULT": "${{ needs.macos-lab.result }}",
    }


@pytest.mark.parametrize("event", ["pull_request", "push"])
def test_check_green_when_all_succeed(event: str) -> None:
    p = run_check(event, *["success"] * 5)
    assert p.returncode == 0, p.stderr


@pytest.mark.parametrize("bad", ["failure", "skipped", "cancelled", "", "Success", "success "])
@pytest.mark.parametrize("where", range(5))
def test_check_red_for_anything_but_success_on_a_pull_request(bad: str, where: int) -> None:
    results = ["success"] * 5
    results[where] = bad
    p = run_check("pull_request", *results)
    assert p.returncode != 0
    assert "not success" in p.stderr


@pytest.mark.parametrize("where", range(1, 5))
def test_check_accepts_skipped_on_a_push_for_the_lab_jobs(where: int) -> None:
    results = ["success"] * 5
    results[where] = "skipped"
    p = run_check("push", *results)
    assert p.returncode == 0, p.stderr


def test_check_accepts_all_lab_jobs_skipped_on_a_push() -> None:
    assert run_check("push", "success", *["skipped"] * 4).returncode == 0


def test_check_is_red_on_a_push_when_rust_is_skipped() -> None:
    p = run_check("push", *["skipped"] * 5)
    assert p.returncode != 0
    assert "rust is not success (skipped)" in p.stderr


@pytest.mark.parametrize("bad", ["failure", "cancelled", "", "Skipped"])
@pytest.mark.parametrize("where", range(5))
def test_check_is_red_on_a_push_for_everything_but_success_and_skipped(bad: str, where: int) -> None:
    results = ["success"] * 5
    results[where] = bad
    assert run_check("push", *results).returncode != 0


@pytest.mark.parametrize("event", ["", "pull_request_target", "workflow_dispatch", "Push", "push "])
def test_check_accepts_skipped_for_no_other_event(event: str) -> None:
    assert run_check(event, "success", *["skipped"] * 4).returncode != 0


def test_null_control_check_script_that_accepts_skipped_on_any_event_is_caught() -> None:
    """Without the event condition the script is green for skipped on a pull request: the rows above turn red on it."""
    weak = check_script().replace('[ "$EVENT" = push ] && ', "")
    assert weak != check_script()
    assert run_check("pull_request", "success", *["skipped"] * 4, script=weak).returncode == 0
    assert run_check("pull_request", "success", *["skipped"] * 4).returncode != 0


def test_null_control_check_script_that_accepts_skipped_for_rust_is_caught() -> None:
    weak = check_script().replace(' && [ "$name" != rust ]', "")
    assert weak != check_script()
    assert run_check("push", "skipped", *["success"] * 4, script=weak).returncode == 0
    assert run_check("push", "skipped", *["success"] * 4).returncode != 0


def test_null_control_check_script_that_ignores_skipped_is_caught() -> None:
    """A weaker script (only 'failure' is red) must pass the skipped row, so the rows above can tell it apart."""
    weak = 'for r in "$RUST_RESULT" "$LINUX_LAB_RESULT" "$MACOS_LAB_RESULT"; do [ "$r" != failure ] || exit 1; done'
    env = {
        "PATH": "/usr/bin:/bin",
        "RUST_RESULT": "skipped",
        "LINUX_LAB_RESULT": "success",
        "MACOS_LAB_RESULT": "success",
    }
    p = subprocess.run(["sh", "-c", weak], env=env, capture_output=True, text=True, timeout=20, check=False)
    assert p.returncode == 0


def test_build_linux_gives_the_files_of_root_back() -> None:
    """The container of lab/build-linux.sh runs as root: its files under target/linux go back to the caller (also
    after a failed build), or a later step on a Linux runner would meet files it may not change."""
    text = (ROOT / "lab" / "build-linux.sh").read_text(encoding="utf-8")
    assert '-e HOST_UID="$(id -u)"' in text and '-e HOST_GID="$(id -g)"' in text
    assert 'chown -R "$HOST_UID:$HOST_GID" /out; exit $status' in text
    assert text.index("cargo build --locked") < text.index("chown -R")
