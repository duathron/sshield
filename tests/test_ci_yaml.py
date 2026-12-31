"""Rules for .github/workflows/ci.yml. Every rule has a null control: a changed copy of the text must fail it.

The rules are plain functions from workflow text to a list of problems. The shipped file must give an empty list,
and each changed copy must give a problem that names the rule.
"""

import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
TEXT = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

JOBS = ("rust", "linux-tests", "linux-lab", "macos-tests", "macos-lab", "check")
TEST_JOBS = ("linux-tests", "macos-tests")
SHARDS = 3
LINUX_BIN = "SHLD_BIN=/work/target/linux/shld"
SHA = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"\b[0-9a-f]{64}\b")
ALLOWED_ACTIONS = ("actions/checkout", "astral-sh/setup-uv")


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


# --- rules


def rule_pinned_actions(text: str) -> list[str]:
    wf = load(text)
    bad = []
    for job, v in wf["jobs"].items():
        for s in v["steps"]:
            if "uses" not in s:
                continue
            name, _, ref = s["uses"].partition("@")
            if name not in ALLOWED_ACTIONS:
                bad.append(f"pinned-actions: {job} uses {name}, not on the allow list")
            if not SHA.match(ref):
                bad.append(f"pinned-actions: {job} uses {s['uses']} without a 40-digit sha")
    return bad


def rule_permissions(text: str) -> list[str]:
    wf = load(text)
    bad = [] if wf.get("permissions") == {"contents": "read"} else ["permissions: top level is not contents: read"]
    bad += [f"permissions: job {j} sets its own" for j, v in wf["jobs"].items() if "permissions" in v]
    return bad


def rule_check_job(text: str) -> list[str]:
    wf = load(text)
    jobs = wf["jobs"]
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


def rule_timeouts(text: str) -> list[str]:
    wf = load(text)
    bad = []
    for j, v in wf["jobs"].items():
        t = v.get("timeout-minutes")
        if not isinstance(t, int) or not 1 <= t <= 15:
            bad.append(f"timeouts: job {j} has timeout-minutes {t!r}")
    return bad


def rule_runners(text: str) -> list[str]:
    wf = load(text)
    want = {
        "rust": "ubuntu-24.04-arm",
        "linux-tests": "ubuntu-24.04-arm",
        "linux-lab": "ubuntu-24.04-arm",
        "macos-tests": "macos-15",
        "macos-lab": "macos-15",
        "check": "ubuntu-24.04-arm",
    }
    return [
        f"runners: {j} runs on {wf['jobs'][j].get('runs-on')!r}"
        for j in want
        if wf["jobs"][j].get("runs-on") != want[j]
    ]


def rule_no_expression_in_run(text: str) -> list[str]:
    return [f"no-expression-in-run: {where}" for where, run in run_texts(load(text)) if "${{" in run]


def rule_tier_step(text: str) -> list[str]:
    wf = load(text)
    st = steps(wf, "rust")
    bad = []
    if not st[0].get("uses", "").startswith("actions/checkout@"):
        bad.append("tier-step: first step of rust is not checkout")
    tier = st[1]
    if tier.get("name") != "tier" or tier.get("if") != "github.event_name == 'pull_request'":
        bad.append("tier-step: second step is not the tier step for pull requests")
    run = tier.get("run", "")
    if "python3 -I -" not in run or 'show "origin/$BASE_REF:scripts/tier.py"' not in run:
        bad.append("tier-step: does not run the base branch copy with python3 -I")
    if tier.get("env", {}).get("PR_BODY") != "${{ github.event.pull_request.body }}":
        bad.append("tier-step: PR body does not come in through env")
    if "scripts/check.sh" not in " ".join(s.get("run", "") for s in st[2:]):
        bad.append("tier-step: check.sh missing after it")
    return bad


def rule_cargo_deny(text: str) -> list[str]:
    wf = load(text)
    runs = " ".join(s.get("run", "") + str(s.get("env", "")) for s in steps(wf, "rust"))
    bad = []
    if "0.22.3" not in runs or "aarch64-unknown-linux-musl" not in runs:
        bad.append("cargo-deny: version or platform not pinned")
    if not HEX64.search(runs) or "sha256sum -c" not in runs:
        bad.append("cargo-deny: archive is not checked against a pinned sha-256")
    if "cargo install" in runs:
        bad.append("cargo-deny: compiled instead of downloaded")
    return bad


def job_runs(wf: dict, job: str) -> list[tuple[str, str]]:
    """(name, run text) of the steps with a `run`, in order."""
    return [(s.get("name", ""), s["run"]) for s in steps(wf, job) if "run" in s]


def rule_lab_jobs(text: str) -> list[str]:
    """What each lab job runs. The container steps never have the network and mount the source read-only."""
    wf = load(text)
    lin = " ".join(r for _, r in job_runs(wf, "linux-lab"))
    mac = " ".join(r for _, r in job_runs(wf, "macos-lab"))
    bad = []
    for need in (
        "docker build",
        "--network none",
        ":ro",
        "lab/matrix.py --server inetd",
        "--target shld --repeat 10",
        "lab/screens.py --server inetd --target shld",
    ):
        if need not in lin:
            bad.append(f"lab-jobs: linux-lab lacks {need!r}")
    for need in (
        "cargo build --locked",
        "lab/matrix.py --server loopback",
        "--target shld --repeat 10",
    ):
        if need not in mac:
            bad.append(f"lab-jobs: macos-lab lacks {need!r}")
    # `--target ssh` is a prefix of `--target ssh-forced`: each is looked for as a whole word, in its own step.
    for job, runs, server in (("linux-lab", lin, "inetd"), ("macos-lab", mac, "loopback")):
        for target in ("ssh", "ssh-forced"):
            if not re.search(rf"--server {server} --target {target}(?![\w-])", runs):
                bad.append(f"lab-jobs: {job} lacks a run against {target}")
    # The plain run against shld is a step of its own, apart from the repeat run (whose text contains it).
    for job, server in (("linux-lab", "inetd"), ("macos-lab", "loopback")):
        plain = [r for _, r in job_runs(wf, job) if f"lab/run.py --server {server} --target shld" in r]
        if not any("--repeat" not in r for r in plain):
            bad.append(f"lab-jobs: {job} lacks a run of the cases against shld")
    for job in ("linux-tests", "linux-lab", "macos-tests", "macos-lab"):
        names = [n for n, _ in job_runs(wf, job)]
        if len(set(names)) != len(names) or "" in names:
            bad.append(f"lab-jobs: {job} steps are not separate and named")
    for job in ("linux-tests", "linux-lab"):
        for name, run in job_runs(wf, job):
            if "docker run" in run and "lab/build-linux.sh" not in run and "--network none" not in run:
                bad.append(f"lab-jobs: step {name} of {job} runs a container with the network")
            if "docker run" in run and "lab/build-linux.sh" not in run and ":/work:ro" not in run:
                bad.append(f"lab-jobs: step {name} of {job} does not mount the source read-only")
    return bad


def rule_no_install(text: str) -> list[str]:
    """Nothing is installed on a runner: no tmux on the macOS runner (the test that needs it skips), no packages."""
    wf = load(text)
    words = ("brew ", "apt-get", "apt install", "pip install", "port install", "cargo install")
    return [
        f"no-install: step {name} of {job} installs something"
        for job in wf["jobs"]
        if job != "rust"
        for name, run in job_runs(wf, job)
        if any(w in run for w in words)
    ]


def rule_lab_count(text: str) -> list[str]:
    """The step that runs the lab tests writes a junit file and then counts it with scripts/junit_count.py."""
    wf = load(text)
    bad = []
    for job in TEST_JOBS:
        runs = [r for _, r in job_runs(wf, job) if "pytest" in r]
        if len(runs) != 1:
            bad.append(f"lab-count: {job} has {len(runs)} steps that run pytest, not one")
            continue
        run = runs[0]
        if "--junitxml" not in run or "scripts/junit_count.py" not in run:
            bad.append(f"lab-count: {job} does not count the junit file of the lab tests")
        elif run.index("--junitxml") > run.index("scripts/junit_count.py"):
            bad.append(f"lab-count: {job} counts before pytest wrote the junit file")
        if "--timeout=30" not in run:
            bad.append(f"lab-count: {job} runs pytest without the timeout of 30 s")
    return bad


def rule_shards(text: str) -> list[str]:
    """Both test jobs run the shards 1/N to N/N, each once, and take the file list of their shard from lab/shard.py
    with a failing list stopping the step (`files=$(...)` under `set -eu`), so pytest never runs without files."""
    wf = load(text)
    bad = []
    for job in TEST_JOBS:
        j = wf["jobs"][job]
        got = j.get("strategy", {}).get("matrix", {}).get("shard")
        want = [f"{k}/{SHARDS}" for k in range(1, SHARDS + 1)]
        if got != want:
            bad.append(f"shards: {job} runs the shards {got!r}, want {want!r}")
        if j.get("strategy", {}).get("fail-fast") is not False:
            bad.append(f"shards: {job} does not set fail-fast: false")
        step = [s for s in steps(wf, job) if "pytest" in s.get("run", "")]
        if len(step) != 1:
            bad.append(f"shards: {job} has no single pytest step")
            continue
        run = step[0]["run"]
        if step[0].get("env", {}).get("SHARD") != "${{ matrix.shard }}":
            bad.append(f"shards: {job} does not take the shard through env SHARD")
        if 'files=$(python3 -I lab/shard.py "$SHARD")' not in run or "set -eu" not in run:
            bad.append(f"shards: {job} does not make its file list with lab/shard.py under set -eu")
        elif run.index("set -eu") > run.index("files=$("):
            bad.append(f"shards: {job} makes the file list before set -eu")
        if "$files" not in run.split("pytest", 1)[1]:
            bad.append(f"shards: {job} does not hand the file list to pytest")
        if "lab/tests" in run:
            bad.append(f"shards: {job} names lab/tests, which would run all of it in every shard")
    return bad


def rule_shld_binary(text: str) -> list[str]:
    """`shld` is built before the lab steps: cargo build on macOS, lab/build-linux.sh for the container, whose runs
    then get SHLD_BIN. A step of the Linux jobs that runs the lab on shld without SHLD_BIN would take the wrong one."""
    wf = load(text)
    bad = []
    for job in ("macos-tests", "macos-lab"):
        names = [r for _, r in job_runs(wf, job)]
        build = [i for i, r in enumerate(names) if "cargo build --locked" in r]
        lab = [i for i, r in enumerate(names) if "lab/" in r or "pytest" in r]
        if not build or not lab or min(lab) < build[0]:
            bad.append(f"shld-binary: {job} does not run cargo build --locked before its lab steps")
    for job in ("linux-tests", "linux-lab"):
        names = [r for _, r in job_runs(wf, job)]
        build = [i for i, r in enumerate(names) if r.strip() == "sh lab/build-linux.sh"]
        runs = [i for i, r in enumerate(names) if "sshield-lab" in r and "docker build" not in r]
        if len(build) != 1 or not runs or min(runs) < build[0]:
            bad.append(f"shld-binary: {job} does not run lab/build-linux.sh before its container runs")
        for name, run in job_runs(wf, job):
            if "sshield-lab" in run and "docker build" not in run:
                needs_bin = "--target shld" in run or "pytest" in run
                if needs_bin and LINUX_BIN not in run:
                    bad.append(f"shld-binary: step {name} of {job} does not set {LINUX_BIN}")
    return bad


def rule_no_continue_on_error(text: str) -> list[str]:
    """`continue-on-error` makes a red job report `success` to `needs`, so the check job would stay green."""
    wf = load(text)
    bad = [f"no-continue-on-error: job {j} sets it" for j, v in wf["jobs"].items() if "continue-on-error" in v]
    bad += [
        f"no-continue-on-error: step {s.get('name', i)} of job {j} sets it"
        for j, v in wf["jobs"].items()
        for i, s in enumerate(v["steps"])
        if "continue-on-error" in s
    ]
    return bad


def rule_concurrency(text: str) -> list[str]:
    c = load(text).get("concurrency", {})
    ok = "github.ref" in str(c.get("group")) and "pull_request" in str(c.get("cancel-in-progress"))
    return [] if ok else ["concurrency: older run of the same pull request is not cancelled"]


def rule_triggers(text: str) -> list[str]:
    wf = load(text)
    on = wf.get("on", wf.get(True))
    ok = isinstance(on, dict) and set(on) == {"pull_request", "push"} and on["push"] == {"branches": ["main"]}
    return [] if ok else ["triggers: not pull_request plus push to main only"]


RULES = [
    rule_pinned_actions,
    rule_permissions,
    rule_check_job,
    rule_timeouts,
    rule_runners,
    rule_no_expression_in_run,
    rule_tier_step,
    rule_cargo_deny,
    rule_lab_jobs,
    rule_no_install,
    rule_lab_count,
    rule_shards,
    rule_shld_binary,
    rule_no_continue_on_error,
    rule_concurrency,
    rule_triggers,
]


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.__name__)
def test_shipped_workflow_passes(rule) -> None:
    assert rule(TEXT) == []


def once(old: str, new: str, all_: bool = False) -> str:
    assert TEXT.count(old) >= 1, old
    return TEXT.replace(old, new, -1 if all_ else 1)


SHA_RE = re.compile(r"(uses: actions/checkout@)[0-9a-f]{40}")

NULL_CONTROLS = [
    (rule_pinned_actions, "tag instead of sha", lambda: SHA_RE.sub(r"\1v7", TEXT, count=1)),
    (rule_pinned_actions, "short sha", lambda: SHA_RE.sub(r"\g<1>3d3c42e", TEXT, count=1)),
    (rule_pinned_actions, "other action", lambda: once("astral-sh/setup-uv@", "someone/else@")),
    (rule_permissions, "write", lambda: once("contents: read", "contents: write")),
    (
        rule_permissions,
        "job level",
        lambda: once("    timeout-minutes: 15\n", "    timeout-minutes: 15\n    permissions: write-all\n"),
    ),
    (
        rule_check_job,
        "needs missing",
        lambda: once(
            "needs: [rust, linux-tests, linux-lab, macos-tests, macos-lab]", "needs: [rust, linux-lab, macos-lab]"
        ),
    ),
    (
        rule_check_job,
        "matrix job missing from needs",
        lambda: once(
            "needs: [rust, linux-tests, linux-lab, macos-tests, macos-lab]",
            "needs: [rust, linux-lab, macos-tests, macos-lab]",
        ),
    ),
    (rule_check_job, "not always", lambda: once("if: always()", "if: success()")),
    (rule_timeouts, "20 minutes", lambda: once("timeout-minutes: 15", "timeout-minutes: 20")),
    (rule_timeouts, "none", lambda: once("    timeout-minutes: 15\n", "")),
    (rule_runners, "macos-latest", lambda: once("runs-on: macos-15", "runs-on: macos-latest")),
    (
        rule_no_expression_in_run,
        "expression in run",
        lambda: once("sh scripts/check.sh", "echo ${{ github.head_ref }}"),
    ),
    (rule_tier_step, "no -I", lambda: once("python3 -I -", "python3 -")),
    (rule_tier_step, "body inline", lambda: once("${{ github.event.pull_request.body }}", "x")),
    (
        rule_tier_step,
        "tier not second",
        lambda: once("      - name: tier\n", "      - run: echo first\n      - name: tier\n"),
    ),
    (rule_cargo_deny, "no checksum", lambda: once("sha256sum -c", "cat")),
    (rule_cargo_deny, "compiled", lambda: once("sha256sum -c", "cargo install cargo-deny # sha256sum -c")),
    (rule_cargo_deny, "wrong platform", lambda: TEXT.replace("aarch64-unknown-linux-musl", "x86")),
    (rule_cargo_deny, "old version", lambda: TEXT.replace("0.22.3", "0.22.2")),
    (rule_lab_jobs, "network", lambda: once("--network none", "--network host", all_=True)),
    (rule_lab_jobs, "writable mount", lambda: once(":ro", ":rw", all_=True)),
    (rule_lab_jobs, "no cargo build", lambda: once("cargo build --locked", "echo skipped", all_=True)),
    (rule_lab_jobs, "wrong server", lambda: once("--server loopback --target ssh", "--server inetd --target ssh")),
    (
        rule_lab_jobs,
        "linux: no ssh-forced",
        lambda: once("lab/run.py --server inetd --target ssh-forced", "lab/run.py --server inetd --target ssh"),
    ),
    (
        rule_lab_jobs,
        "macos: no ssh-forced",
        lambda: once("--server loopback --target ssh-forced", "--server loopback --target ssh"),
    ),
    (
        rule_lab_jobs,
        "linux: no plain ssh",
        lambda: once("lab/run.py --server inetd --target ssh\n", "lab/run.py --server inetd --target ssh-forced\n"),
    ),
    (rule_lab_jobs, "linux: no J2", lambda: once("--target shld --repeat 10", "--target shld --repeat 1")),
    (rule_lab_jobs, "linux: no screens", lambda: once("lab/screens.py --server inetd --target shld", "lab/run.py")),
    (rule_lab_jobs, "linux: no run against shld", lambda: once("lab/run.py --server inetd --target shld\n", "x\n")),
    (
        rule_lab_jobs,
        "macos: no run against shld",
        lambda: once("run: uv run python lab/run.py --server loopback --target shld\n", "run: echo\n"),
    ),
    (
        rule_lab_jobs,
        "unnamed step",
        lambda: once("      - name: matrix.py\n        run: uv run python", "      - run: uv run python"),
    ),
    (rule_no_install, "brew", lambda: once("run: cargo build --locked", "run: brew install tmux", all_=True)),
    (rule_no_install, "apt-get", lambda: once("run: sh lab/build-linux.sh", "run: apt-get install tmux")),
    (
        rule_lab_count,
        "linux: no junit count",
        lambda: once("\n            python3 -I scripts/junit_count.py /tmp/junit.xml'", "'"),
    ),
    (rule_lab_count, "linux: no junit file", lambda: once("--junitxml=/tmp/junit.xml ", "")),
    (
        rule_lab_count,
        "macos: no junit count",
        lambda: once('python3 -I scripts/junit_count.py "$RUNNER_TEMP/junit.xml"', "echo counted"),
    ),
    (rule_lab_count, "macos: no junit file", lambda: once('--junitxml="$RUNNER_TEMP/junit.xml" ', "")),
    (
        rule_lab_count,
        "macos: count before pytest",
        lambda: once(
            'uv run pytest -p no:cacheprovider --timeout=30 --junitxml="$RUNNER_TEMP/junit.xml" $files\n'
            '          python3 -I scripts/junit_count.py "$RUNNER_TEMP/junit.xml"',
            'python3 -I scripts/junit_count.py "$RUNNER_TEMP/junit.xml"\n'
            '          uv run pytest -p no:cacheprovider --timeout=30 --junitxml="$RUNNER_TEMP/junit.xml" $files',
        ),
    ),
    (rule_lab_count, "linux: no timeout", lambda: once("--timeout=30 --junitxml=/tmp", "--junitxml=/tmp")),
    (rule_lab_count, "macos: no timeout", lambda: once('--timeout=30 --junitxml="$RUNNER', '--junitxml="$RUNNER')),
    (rule_shards, "shard 3 missing", lambda: once('shard: ["1/3", "2/3", "3/3"]', 'shard: ["1/3", "2/3"]')),
    (rule_shards, "shard twice", lambda: once('shard: ["1/3", "2/3", "3/3"]', 'shard: ["1/3", "1/3", "3/3"]')),
    (
        rule_shards,
        "shards of another count",
        lambda: once('shard: ["1/3", "2/3", "3/3"]', 'shard: ["1/4", "2/4", "3/4"]'),
    ),
    (rule_shards, "fail-fast on", lambda: once("      fail-fast: false\n", "      fail-fast: true\n")),
    (rule_shards, "no fail-fast line", lambda: once("      fail-fast: false\n", "")),
    (rule_shards, "shard not from env", lambda: once("SHARD: ${{ matrix.shard }}", "SHARD: 1/3")),
    (rule_shards, "all of lab/tests", lambda: once('$(python3 -I lab/shard.py "$SHARD")', "lab/tests")),
    (rule_shards, "no set -eu (mac)", lambda: once("          set -eu\n          files=", "          files=")),
    (rule_shards, "no set -eu (linux)", lambda: once("            set -eu\n", "")),
    (rule_shards, "files not handed on", lambda: once("--junitxml=/tmp/junit.xml $files", "--junitxml=/tmp/junit.xml")),
    (rule_shld_binary, "linux: no build", lambda: once("run: sh lab/build-linux.sh", "run: echo skipped", all_=True)),
    (
        rule_shld_binary,
        "linux: no SHLD_BIN for the tests",
        lambda: once("-e SHLD_BIN=/work/target/linux/shld -e SHARD", "-e SHARD"),
    ),
    (
        rule_shld_binary,
        "linux: no SHLD_BIN for J2",
        lambda: once(
            "-e SHLD_BIN=/work/target/linux/shld sshield-lab python3 lab/run.py --server inetd --target shld --repeat",
            "sshield-lab python3 lab/run.py --server inetd --target shld --repeat",
        ),
    ),
    (
        rule_shld_binary,
        "macos: build after the tests",
        lambda: once(
            "      - name: cargo build\n        run: cargo build --locked\n      # The runner has no tmux",
            "      # The runner has no tmux",
        ),
    ),
    (
        rule_no_continue_on_error,
        "job level",
        lambda: once("    timeout-minutes: 15\n", "    timeout-minutes: 15\n    continue-on-error: true\n"),
    ),
    (
        rule_no_continue_on_error,
        "step level",
        lambda: once("      - name: build image\n", "      - name: build image\n        continue-on-error: true\n"),
    ),
    (
        rule_concurrency,
        "no cancel",
        lambda: once("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", "cancel-in-progress: false"),
    ),
    (rule_triggers, "extra trigger", lambda: once("  push:\n", "  workflow_dispatch:\n  push:\n")),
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


def run_check(*results: str) -> subprocess.CompletedProcess[str]:
    env = {"PATH": "/usr/bin:/bin", **dict(zip(CHECK_ENV, results, strict=True))}
    return subprocess.run(
        ["sh", "-c", check_script()], env=env, capture_output=True, text=True, timeout=20, check=False
    )


def test_check_env_names_match_the_workflow() -> None:
    env = load(TEXT)["jobs"]["check"]["steps"][-1]["env"]
    assert env == {
        "RUST_RESULT": "${{ needs.rust.result }}",
        "LINUX_TESTS_RESULT": "${{ needs.linux-tests.result }}",
        "LINUX_LAB_RESULT": "${{ needs.linux-lab.result }}",
        "MACOS_TESTS_RESULT": "${{ needs.macos-tests.result }}",
        "MACOS_LAB_RESULT": "${{ needs.macos-lab.result }}",
    }


def test_check_green_when_all_succeed() -> None:
    p = run_check(*["success"] * 5)
    assert p.returncode == 0, p.stderr


@pytest.mark.parametrize("bad", ["failure", "skipped", "cancelled", "", "Success", "success "])
@pytest.mark.parametrize("where", range(5))
def test_check_red_for_anything_but_success(bad: str, where: int) -> None:
    results = ["success"] * 5
    results[where] = bad
    p = run_check(*results)
    assert p.returncode != 0
    assert "not success" in p.stderr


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
