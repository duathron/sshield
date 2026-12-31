"""Run the terminal cases against a target.

    python3 lab/run.py --server inetd|loopback --target ssh|ssh-forced|shld|shld-forced|fault:NAME [--group G ...]
    [--json FILE]
                       [--group-timeout SECONDS]
    python3 lab/run.py --server inetd|loopback --target NAME --repeat N

`--repeat N` runs no table case but N times "Ctrl-Z at the passphrase prompt, `fg`, passphrase" (J2), in one worker.

The targets `shld` and `shld-forced` run the binary of `SHLD_BIN` (default `target/debug/shld`). `shld` logs in on a
lab sshd without `ForceCommand`: the remote shell is the bash that the tool starts itself. `ssh-forced` and `shld-
forced` use
a lab sshd with `ForceCommand` (see `cases.TARGETS`).

Each group runs in a worker subprocess (a process group of its own, with its own lab), all four at once.
Exit 0: every expected case came exactly once and is ok. 1: a case is red. 2: driver error, time limit,
missing or doubled case, interrupt. User name, home directory and the lab passphrase are replaced in all output.
Python 3.12+, standard library only.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import selectors
import signal
import subprocess
import sys
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

from cases import CASES, Result, lookup_target, repeat_cases, run_group, run_repeat
from server import STOP_BUDGET, lab
from term import CLOSE_BUDGET, signal_group

GROUP_TIMEOUT = 60.0
REPEAT = "repeat"  # the name of the one group of `--repeat N`
REPEAT_SECONDS = 10.0  # time allowed for each of its runs
# Seconds between SIGTERM and SIGKILL for a worker: its cleanup is one `Terminal.close()` (a worker has one terminal
# open at a time), then the stop of the lab daemon, then the removal of the directory and the exit (CLEANUP_SLACK).
# Built from the constants of those steps, so that changing one of them changes this wait too.
CLEANUP_SLACK = 2.0
TERM_WAIT = CLOSE_BUDGET + STOP_BUDGET + CLEANUP_SLACK
SCRIPT = os.path.abspath(sys.argv[0])  # workers start through the same script


class Terminated(BaseException):
    """Raised in a worker by SIGTERM or SIGINT so that `finally` blocks (terminal close, lab stop) run."""


def scrub(text: str, replace: tuple[tuple[str, str], ...] = ()) -> str:
    """Replace the given (secret, word) pairs, then the home directory and the user name."""
    for secret, word in replace:
        if secret:
            text = text.replace(secret, word)
    home = Path.home()
    for h in {str(home), str(home.resolve())}:
        text = text.replace(h, "HOME")
    user = getpass.getuser()
    return text.replace(user, "USER") if user else text


def json_path_problem(path: str) -> str | None:
    """Why `path` cannot be written as the result file, or None. Looked at before a run, so a run is not wasted."""
    target = Path(path)
    if target.is_dir():
        return f"{path}: is a directory"
    if target.exists():
        return None if os.access(target, os.W_OK) else f"{path}: not writable"
    parent = target.parent
    if not parent.is_dir():
        return f"{path}: the directory {parent} does not exist"
    return None if os.access(parent, os.W_OK | os.X_OK) else f"{path}: the directory {parent} is not writable"


def write_json(path: str, text: str) -> str | None:
    """Write the result file; the reason as text if that fails."""
    try:
        Path(path).write_text(text)
    except OSError as exc:
        return f"{path}: {exc.strerror}"
    return None


# --- worker: one group, one lab


def _worker(group: str, kind: str, target_name: str, runs: int) -> int:
    def stop(_signum: int, _frame: Any) -> None:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)  # cleanup must finish: a second signal is ignored
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        raise Terminated

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    secrets: tuple[tuple[str, str], ...] = ()
    emitted = 0

    def emit(res: Result) -> None:
        nonlocal emitted
        emitted += 1
        data = asdict(res)
        data["detail"] = scrub(data["detail"], secrets)[:700]
        print("R " + json.dumps(data), flush=True)

    try:
        target = lookup_target(target_name)
        with lab(kind, force_command=target.force_command, sshd_options=target.sshd_options) as lb:
            secrets = ((lb.passphrase, "PASSPHRASE"), (str(lb.dir), "LAB"))
            if group == REPEAT:
                run_repeat(runs, target, lb, on_result=emit)
            else:
                results = run_group(group, target, lb, on_result=emit)
                for res in results[emitted:]:  # a run_group that does not call on_result
                    emit(res)
        print("D", flush=True)
        return 0
    except Terminated:
        return 143
    except Exception as exc:
        print("E " + scrub(f"{type(exc).__name__}: {exc}", secrets)[:700], flush=True)
        return 2


# --- parent


def exited(proc: subprocess.Popen[bytes]) -> bool:
    """True if the process has ended; the zombie stays, so its pid cannot be reused before we signal."""
    return os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None


def end_workers(procs: list[subprocess.Popen[bytes]], wait: float = TERM_WAIT) -> None:
    """SIGTERM to the group of every child that started with `start_new_session`, all at once; SIGKILL to those that
    are still there after `wait` seconds. `matrix.py` ends its run.py children the same way, with a longer wait."""
    alive = [p for p in procs if not exited(p)]
    for proc in alive:
        signal_group(proc.pid, signal.SIGTERM)
    end = time.monotonic() + wait
    while time.monotonic() < end and not all(exited(p) for p in alive):
        time.sleep(0.05)
    for proc in alive:
        if not exited(proc):
            signal_group(proc.pid, signal.SIGKILL)
    for proc in procs:
        proc.wait()


def end_worker(proc: subprocess.Popen[bytes], wait: float = TERM_WAIT) -> None:
    end_workers([proc], wait)


class _Group:
    def __init__(self, name: str, proc: subprocess.Popen[bytes]) -> None:
        self.name = name
        self.proc = proc
        self.buf = b""
        self.results: list[Result] = []
        self.error: str | None = None
        self.done = False
        self.eof = False
        self.noise = ""

    def feed(self, data: bytes) -> None:
        self.buf += data
        *lines, self.buf = self.buf.split(b"\n")
        for raw in lines:
            line = raw.decode(errors="replace")
            if line.startswith("R "):
                self.results.append(Result(**json.loads(line[2:])))
            elif line.startswith("E "):
                self.error = line[2:]
            elif line == "D":
                self.done = True
            else:
                self.noise = (self.noise + line + "\n")[-300:]


def _spawn(group: str, kind: str, target: str, runs: int = 0) -> _Group:
    cmd = [sys.executable, SCRIPT, "--worker", group, "--server", kind, "--target", target]
    if runs:
        cmd += ["--repeat", str(runs)]
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    return _Group(group, proc)


def _collect(groups: list[_Group], limit: float) -> set[str]:
    """Read all workers until they finish or the limit passes. Returns the names of the groups that timed out."""
    sel = selectors.DefaultSelector()
    for g in groups:
        assert g.proc.stdout is not None
        os.set_blocking(g.proc.stdout.fileno(), False)
        sel.register(g.proc.stdout, selectors.EVENT_READ, g)
    deadline = time.monotonic() + limit
    open_groups = len(groups)
    try:
        while open_groups and time.monotonic() < deadline:
            for key, _ in sel.select(timeout=min(0.2, max(deadline - time.monotonic(), 0))):
                g: _Group = key.data
                try:
                    data = os.read(key.fd, 65536)
                except BlockingIOError:
                    continue
                if data:
                    g.feed(data)
                else:
                    g.eof = True
                    sel.unregister(key.fileobj)
                    open_groups -= 1
    finally:
        sel.close()
    return {g.name for g in groups if not g.eof}


def _problems_and_rows(
    groups: list[_Group], timed_out: set[str], wanted: list[str], table: dict[str, tuple[str, ...]]
) -> tuple[list[str], list[dict]]:
    problems: list[str] = []
    rows: list[dict] = []
    for name in wanted:
        g = next(x for x in groups if x.name == name)
        by_name: dict[str, list[Result]] = {}
        for r in g.results:
            by_name.setdefault(r.case, []).append(r)
        for case in by_name:
            if case not in table[name]:
                problems.append(f"{name}: unexpected case {case!r}")
        if name in timed_out:
            why = "TIMEOUT"
        elif g.error:
            why = f"ERROR {g.error}"
        elif not g.done:
            why = f"worker ended without finishing (status {g.proc.returncode}) {g.noise.strip()}"
        else:
            why = "missing"
        if why != "missing" or any(case not in by_name for case in table[name]):
            problems.append(f"{name}: {why}")
        for case in table[name]:
            found = by_name.get(case, [])
            if len(found) > 1:
                problems.append(f"{name}: case {case!r} came twice")
            if found:
                r = found[0]
                rows.append({"group": name, "case": case, "ok": r.ok, "detail": r.detail, "seconds": r.seconds})
            else:
                detail = why if why in ("TIMEOUT", "missing") else f"missing ({why})"
                rows.append({"group": name, "case": case, "ok": False, "detail": detail, "seconds": 0.0})
    return problems, rows


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="run.py")
    ap.add_argument("--server", choices=("inetd", "loopback"), required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--group", action="append", choices=sorted(CASES), help="repeat for several groups")
    ap.add_argument("--repeat", type=int, default=0, metavar="N", help="J2: N runs of ctrl-z, fg, passphrase")
    ap.add_argument("--json", dest="json_file")
    ap.add_argument("--group-timeout", type=float, default=GROUP_TIMEOUT)
    ap.add_argument("--worker", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)

    if args.worker:
        return _worker(args.worker, args.server, args.target, args.repeat)
    if args.repeat < 0 or (args.repeat and args.group):
        print("run.py: --repeat takes a positive number and no --group", file=sys.stderr)
        return 2
    try:
        lookup_target(args.target)
    except ValueError as exc:
        print(f"run.py: {exc}", file=sys.stderr)
        return 2
    if args.json_file and (why := json_path_problem(args.json_file)):
        print(f"run.py: --json {why}", file=sys.stderr)
        return 2

    wanted = [g for g in CASES if g in args.group] if args.group else list(CASES)  # table order, each once
    table, limit = CASES, args.group_timeout
    if args.repeat:
        wanted = [REPEAT]
        table = {REPEAT: repeat_cases(args.repeat)}
        limit = max(limit, REPEAT_SECONDS * args.repeat)
    groups: list[_Group] = []
    timed_out: set[str] = set()
    interrupted = False

    def interrupt(_signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    try:
        groups = [_spawn(g, args.server, args.target, args.repeat) for g in wanted]
        timed_out = _collect(groups, limit)
    except KeyboardInterrupt:
        interrupted = True
    finally:
        signal.signal(signal.SIGINT, signal.SIG_IGN)  # ending the workers must not be cut short
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        end_workers([g.proc for g in groups])
        for g in groups:
            if g.proc.stdout:
                g.feed(g.proc.stdout.read() or b"")  # what the worker wrote while it was being ended
                g.proc.stdout.close()
    if interrupted:
        print("INTERRUPTED: workers ended")
        return 2

    problems, rows = _problems_and_rows(groups, timed_out, wanted, table)
    lines = []
    for row in rows:
        mark = "ok" if row["ok"] else "FAIL"
        lines.append(f"{row['group']:<10} {row['case']:<36} {mark:<5} {row['seconds']:>5.1f}s {row['detail']}".rstrip())
    red = sum(1 for r in rows if not r["ok"])
    if problems:
        code = 2
    elif red:
        code = 1
    else:
        code = 0
    lines += [f"PROBLEM {p}" for p in problems]
    lines.append(f"{len(rows) - red} of {len(rows)} ok, exit {code}")
    print(scrub("\n".join(lines)))
    if args.json_file:
        data = {"server": args.server, "target": args.target, "cases": rows, "exit": code}
        if why := write_json(args.json_file, scrub(json.dumps(data, indent=2)) + "\n"):
            print(f"run.py: --json could not be written: {why}", file=sys.stderr)
            return 2
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
