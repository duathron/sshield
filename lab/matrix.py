"""The fault matrix: proof that every one of the terminal cases can turn red for the right reason.

    python3 lab/matrix.py --server inetd|loopback [--json FILE] [--run-timeout SECONDS] [--jobs N]

Runs `run.py` against the target `fault:none` (all four groups) and against each fault of `cases.FAULTS`, each fault
only with the groups its table row needs, at most 4 runs at once, each under a time limit. Per fault it shows the
required cases that are red, the required cases that are NOT red (an error), and the additional red cases.
A case that is red only because of "not run: needs ..." does not count as red.
For an unexpected result (`none` not all ok, a required case not red) it also prints the detail text of the cases
involved, and the JSON file holds the same in `details`.

Exit 0: `none` passes every case, every fault turns at least its row red, every case is in the table.
Exit 1: one of those is not true. Exit 2: a run failed as a driver (exit 2, time limit, no result file), or interrupt.
Python 3.12+, standard library only.
"""

from __future__ import annotations

import argparse
import json
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cases import CASES, FAULTS
from run import TERM_WAIT, end_worker, end_workers, exited, json_path_problem, scrub, write_json

MAX_JOBS = 4
# A fault can leave the remote shell busy (a `sleep` that ctrl-c did not kill), and then every later case of the group
# waits for its own time limit, so a faulty group needs more than the 60 s of a green run. Still a limit: a hanging
# group ends after GROUP_TIMEOUT seconds, a whole run.py after RUN_TIMEOUT.
GROUP_TIMEOUT = 150.0
RUN_TIMEOUT = 175.0
# What run.py needs after its SIGTERM: it ends all its workers at once and waits TERM_WAIT for them, then leaves. The
# matrix waits for run.py longer than that, or it would kill run.py while run.py still waits for a worker's cleanup.
RUN_SLACK = 2.0
RUN_END_WAIT = TERM_WAIT + RUN_SLACK
NOT_RUN = "not run: needs"  # the start of the detail of a case that was skipped, not run


def table_problems(table: dict[str, tuple[str, ...]]) -> list[str]:
    """What is wrong with a fault table: empty rows, names that are no case, cases no fault turns red."""
    known = {c for names in CASES.values() for c in names}
    problems = []
    for fault, row in table.items():
        if not row:
            problems.append(f"fault {fault!r} has no case in its row")
        problems += [f"fault {fault!r}: {c!r} is not a case" for c in row if c not in known]
    covered = {c for row in table.values() for c in row}
    problems += [f"case {c!r} is in no row of the table" for group in CASES.values() for c in group if c not in covered]
    return problems


def groups_for(fault: str) -> list[str]:
    """The groups that a run needs for this fault: `none` all, the others those of their row, in group order."""
    if fault == "none":
        return list(CASES)
    return [g for g, names in CASES.items() if set(names) & set(FAULTS[fault])]


@dataclass
class Job:
    name: str
    required: tuple[str, ...]
    groups: list[str]
    proc: subprocess.Popen[bytes] | None = None
    out_path: Path | None = None
    json_path: Path | None = None
    started: float = 0.0
    timed_out: bool = False
    code: int | None = None
    rows: list[dict[str, Any]] = field(default_factory=list)
    problem: str = ""


def _start(job: Job, kind: str, run_script: Path, work: Path, group_timeout: float) -> None:
    job.out_path, job.json_path = work / f"{job.name}.out", work / f"{job.name}.json"
    cmd = [sys.executable, str(run_script), "--server", kind, "--target", f"fault:{job.name}"]
    cmd += ["--group-timeout", str(group_timeout), "--json", str(job.json_path)]
    if job.name != "none":
        for group in job.groups:
            cmd += ["--group", group]
    with job.out_path.open("wb") as out:
        job.proc = subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, start_new_session=True
        )
    job.started = time.monotonic()


def _finish(job: Job, run_timeout: float) -> None:
    """Read what a finished run left: its exit code and its json file."""
    assert job.proc is not None and job.out_path is not None and job.json_path is not None
    job.code = job.proc.returncode
    if job.timed_out:
        job.problem = f"TIMEOUT after {run_timeout:g} s, run ended"
        return
    tail = scrub(job.out_path.read_text(errors="replace"))[-400:].strip().replace("\n", " | ")
    if job.code not in (0, 1):
        job.problem = f"run.py exit {job.code}: {tail}"
        return
    try:
        job.rows = json.loads(job.json_path.read_text())["cases"]
    except (OSError, ValueError, KeyError) as exc:
        job.problem = f"no usable result file ({type(exc).__name__}): {tail}"


def real_red(rows: list[dict[str, Any]]) -> list[str]:
    """Cases that are red for their own reason; a case skipped through the needs rule is not red here."""
    return [r["case"] for r in rows if not r["ok"] and not r["detail"].startswith(NOT_RUN)]


def _ordered(names: set[str] | list[str]) -> list[str]:
    order = [c for group in CASES.values() for c in group]
    return sorted(names, key=order.index)


def _evaluate(job: Job) -> tuple[list[str], list[str], list[str], str]:
    """(required and red, required but not red, additionally red, failure text or '')."""
    red = real_red(job.rows)
    hit = [c for c in _ordered(job.required) if c in red]
    missed = [c for c in _ordered(job.required) if c not in red]
    extra = [c for c in red if c not in job.required]
    if job.name == "none":
        wanted = sum(len(names) for names in CASES.values())
        failure = (
            "" if len(job.rows) == wanted and not any(not r["ok"] for r in job.rows) else f"not {wanted} of {wanted} ok"
        )
        return hit, missed, extra, failure
    return hit, missed, extra, ("a required case is not red" if missed else "")


def _unexpected(job: Job, missed: list[str], extra: list[str], failure: str) -> list[dict[str, Any]]:
    """The rows that explain a failed job: for `none` every red case; for a fault the required cases that are not red
    (their own detail, e.g. a "not run: needs ..." text) and the additionally red cases, which are the likely cause."""
    if not failure:
        return []
    if job.name == "none":
        return [r for r in job.rows if not r["ok"]]
    by_case = {r["case"]: r for r in job.rows}
    return [by_case[c] for c in (*missed, *extra) if c in by_case]


def _list(names: list[str]) -> str:
    return ", ".join(names) if names else "-"


def run_matrix(kind: str, run_script: Path, jobs: int, run_timeout: float, group_timeout: float, json_file: str | None):
    work = Path(tempfile.mkdtemp(prefix="shl-matrix-"))
    queue = deque(Job(n, () if n == "none" else FAULTS[n], groups_for(n)) for n in ("none", *FAULTS))
    all_jobs = list(queue)
    running: list[Job] = []
    interrupted = False

    def interrupt(_signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, interrupt)
    signal.signal(signal.SIGTERM, interrupt)
    try:
        while queue or running:
            while queue and len(running) < jobs:
                job = queue.popleft()
                _start(job, kind, run_script, work, group_timeout)
                running.append(job)
            for job in list(running):
                assert job.proc is not None
                if exited(job.proc):
                    job.proc.wait()
                elif time.monotonic() - job.started > run_timeout:
                    job.timed_out = True
                    end_worker(job.proc, RUN_END_WAIT)  # SIGTERM to its group, SIGKILL after a wait
                else:
                    continue
                running.remove(job)
                _finish(job, run_timeout)
            time.sleep(0.1)
    except KeyboardInterrupt:
        interrupted = True
    finally:
        signal.signal(signal.SIGINT, signal.SIG_IGN)  # ending the runs must not be cut short
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        end_workers([job.proc for job in running if job.proc], RUN_END_WAIT)
        if interrupted:
            shutil.rmtree(work, ignore_errors=True)
    if interrupted:
        print("INTERRUPTED: runs ended")
        return 2
    try:
        return _report(all_jobs, kind, json_file)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _report(all_jobs: list[Job], kind: str, json_file: str | None) -> int:
    lines = [f"{'fault':<16} exit  verdict"]
    failures: list[str] = []
    problems: list[str] = []
    data = []
    for job in all_jobs:
        hit, missed, extra, failure = _evaluate(job) if not job.problem else ([], [], [], "")
        details = _unexpected(job, missed, extra, failure)
        if job.problem:
            problems.append(f"{job.name}: {job.problem}")
            lines.append(f"{job.name:<16} {job.code!s:<5} ERROR {job.problem.split(':')[0]}")
        else:
            lines.append(f"{job.name:<16} {job.code!s:<5} {'FAIL ' + failure if failure else 'ok'}")
            if failure:
                failures.append(f"{job.name}: {failure}")
            for label, value in (
                ("required and red:", hit),
                ("required but NOT red:", missed),
                ("additionally red:", extra),
            ):
                lines.append(f"  {label:<23}{_list(value)}")
            for row in details:
                text = row["detail"] or ("(green, no detail)" if row["ok"] else "(red, no detail)")
                lines.append(f"  detail {row['case']}: {text}")
        data.append(
            {
                "name": job.name,
                "required": list(job.required),
                "red": hit + extra,
                "exit": job.code,
                "details": [{"case": r["case"], "ok": r["ok"], "detail": r["detail"]} for r in details],
            }
        )
    code = 2 if problems else 1 if failures else 0
    lines += [f"PROBLEM {p}" for p in problems + failures]
    lines.append(
        f"matrix: {len(all_jobs) - len(problems) - len(failures)} of {len(all_jobs)} runs as expected, exit {code}"
    )
    print(scrub("\n".join(lines)))
    if json_file:
        text = scrub(json.dumps({"server": kind, "faults": data, "exit": code}, indent=2)) + "\n"
        if why := write_json(json_file, text):
            print(f"matrix.py: --json could not be written: {why}", file=sys.stderr)
            return 2
    return code


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="matrix.py")
    ap.add_argument("--server", choices=("inetd", "loopback"), required=True)
    ap.add_argument("--json", dest="json_file")
    ap.add_argument("--jobs", type=int, default=MAX_JOBS, choices=range(1, MAX_JOBS + 1), metavar=f"1..{MAX_JOBS}")
    ap.add_argument("--run-timeout", type=float, default=RUN_TIMEOUT, help="seconds for one run.py")
    ap.add_argument("--group-timeout", type=float, default=GROUP_TIMEOUT, help="passed to run.py")  # see the note above
    ap.add_argument("--run-script", default=str(Path(__file__).with_name("run.py")), help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    if args.json_file and (why := json_path_problem(args.json_file)):
        print(f"matrix.py: --json {why}", file=sys.stderr)
        return 2
    problems = table_problems(FAULTS)
    if problems:
        print("\n".join(f"PROBLEM {p}" for p in problems))
        return 1
    return run_matrix(
        args.server, Path(args.run_script), args.jobs, args.run_timeout, args.group_timeout, args.json_file
    )


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
